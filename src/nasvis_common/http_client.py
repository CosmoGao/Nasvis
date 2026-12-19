"""标准库 HTTP 客户端。仅在明确的只读路径重试。"""

import json
import random
import ssl
import time
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from http.client import HTTPException
from urllib.error import HTTPError
from urllib.request import HTTPRedirectHandler, HTTPSHandler, Request, build_opener

from nasvis_common.errors import Exit, Failure, remote_failure


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def retry_delay(header, attempt):
    if header:
        try:
            if header.strip().isdigit():
                return min(30, int(header))
            date = parsedate_to_datetime(header)
            return min(30, max(0, (date - datetime.now(timezone.utc)).total_seconds()))
        except (ValueError, TypeError, OverflowError):
            pass
    return random.uniform(0, min(20, 1.5 * 2**attempt))


def decode_json(response, *, object_pairs_hook=None):
    content = response.read()
    return json.loads(content, object_pairs_hook=object_pairs_hook) if content else None


class HttpClient:
    def __init__(self, config, headers, warn):
        self.config = config
        self.headers = headers
        self.warn = warn
        try:
            context = ssl.create_default_context(cafile=config.ca)
        except (OSError, ValueError):
            raise Failure(Exit.CONFIG, "无法加载 CA 证书") from None
        if not config.verify:
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
        self.opener = build_opener(NoRedirect(), HTTPSHandler(context=context))

    def request(self, method, path, data=None, *, headers=None, decode=decode_json, readonly=False, rpc=None):
        if not path.startswith("/") or path.startswith("//") or "\\" in path:
            raise Failure(Exit.SAFETY, "只允许本站相对路径")
        request = Request(
            self.config.url + path, data=data, method=method, headers={**self.headers, **(headers or {})}
        )
        safe = readonly and (method == "GET" or (method == "POST" and rpc in ("initialize", "tools/list")))
        transient = limited = 0
        while True:
            retry_after = None
            try:
                with self.opener.open(request, timeout=self.config.timeout) as response:
                    return decode(response)
            except HTTPError as exc:
                with exc:
                    status = exc.code
                    retry_after = exc.headers.get("Retry-After")
                    try:
                        detail = exc.read().decode("utf-8", errors="replace")
                    except (OSError, HTTPException):
                        raise Failure(Exit.NETWORK, "错误响应中断") from None
                failure = remote_failure(status, detail)
                if "risk_circuit_open" in detail.lower() or "upstream_auth_expired" in detail.lower():
                    raise failure from None
            except (OSError, HTTPException) as exc:
                if isinstance(getattr(exc, "reason", exc), ssl.SSLCertVerificationError):
                    raise Failure(Exit.NETWORK, "TLS 证书校验失败，请检查 CA") from None
                status = None
                failure = Failure(Exit.NETWORK, "网络异常，请检查 DNS、代理、TLS 与超时")
            except ValueError:
                raise Failure(Exit.SERVICE, "响应格式错误") from None
            if safe and status == 429 and limited < 4:
                attempt = limited
                limited += 1
            elif safe and status in (None, 502, 503, 504) and transient < 2:
                attempt = transient
                transient += 1
            else:
                raise failure
            delay = retry_delay(retry_after, attempt)
            self.warn(f"只读请求暂时失败，{delay:.2f} 秒后重试")
            time.sleep(delay)
