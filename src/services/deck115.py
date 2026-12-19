"""115Deck 分级 Key 专用客户端。仅访问公开健康检查和无状态 MCP。"""

import argparse
import hashlib
import json
import re
from urllib.parse import urlsplit

from nasvis_common.cli_base import Parser, Service
from nasvis_common.config import ConfigSpec, load_config
from nasvis_common.errors import Exit, Failure
from nasvis_common.guards import Operation, authorize
from nasvis_common.http_client import HttpClient
from nasvis_common.mcp_client import McpClient
from nasvis_common.redact import MASK, Redactor

SKILL = "115deck"
STATUS = "deck_get_status"
DOWNLOAD = "deck_create_download_task"
OFFLINE = "deck_submit_offline_task"
DEPLOY = (
    "请按 https://github.com/CosmoGao/115deck 部署或备份后升级至 v0.3.0+，"
    "在 WebUI 设置中签发 read API Key（触发任务才需 operate），"
    "在同一站点配置 DECK115_URL 和 DECK115_API_KEY。"
)

# 只声明允许的字段。即使服务新增了工具、参数或改变了注解，也不能扩大权限。
BOOLEANS = {
    "only_dirs",
    "include_jobs",
    "include_acknowledged",
    "fixable",
    "include_quota",
    "include_remote",
    "verify_sha1",
    "use_cache",
}
RANGES = {
    "offset": (0, None),
    "limit": (1, 200),
    "page": (1, None),
    "page_size": (1, 200),
    "recent_runs_limit": (0, 50),
    "max_depth": (1, 5),
    "min_size": (0, None),
    "ext_limit": (1, 100),
    "remote_page": (1, None),
    "expected_size": (0, None),
    "concurrency": (1, 4),
    "rate_limit_kbps": (0, None),
}
ENUMS = {
    "type": "conflict naming_blocked all",
    "section": "all overview duplicates top_dirs types temperature",
    "category": "matched local_only remote_only conflict_sha1 moved_or_renamed",
    "severity": "error warning",
    "source_type": "local remote_snapshot",
    "mode": "auto export_dir paged_bfs",
    "conflict_policy": "skip_and_record rename_with_suffix",
}
DOWNLOAD_KEYS = {
    "file": ["account_id", "pick_code", "file_name"],
    "dir": ["account_id", "remote_cid"],
    "compare_remote_only": ["compare_run_id"],
}


def deck_field(key):
    if key in BOOLEANS:
        return {"type": "boolean"}
    if key in RANGES:
        low, high = RANGES[key]
        return {"type": "integer", "minimum": low, "maximum": high or 2**63 - 1}
    if key in ENUMS:
        return {"type": "string", "enum": ENUMS[key].split()}
    if key in ("exclude_rules", "urls", "item_ids"):
        item = {"type": "integer", "minimum": 1} if key == "item_ids" else {"type": "string"}
        return {"type": "array", "items": item}
    return {"type": "string"}


def deck_operation(fields="", required="", impact="", target=()):
    props = {key: deck_field(key) for key in fields.split()}
    schema = {
        "type": "object",
        "properties": props,
        "required": required.split(),
        "additionalProperties": False,
    }
    if "pick_code" in props:
        props["source_type"]["enum"] = list(DOWNLOAD_KEYS)
        schema["oneOf"] = [
            {"properties": {"source_type": {"const": mode}}, "required": keys}
            for mode, keys in DOWNLOAD_KEYS.items()
        ]
    if "mode" in props:
        props["page_size"].update(minimum=50, maximum=1150)
    if "include_quota" in props:
        props["page_size"]["maximum"] = 100
    if "task_id" in props or "section" in props:
        props["limit"]["maximum"] = 100
    return Operation("L1" if impact else "L0", schema, target, impact or "只读查询")


DECK_OPERATIONS = {
    STATUS: deck_operation(),
    "deck_list_accounts": deck_operation(),
    "deck_list_remote_dirs": deck_operation("account_id cid offset limit only_dirs", "account_id"),
    "deck_get_sync_summary": deck_operation("include_jobs recent_runs_limit"),
    "deck_list_sync_issues": deck_operation("job_id type include_acknowledged page page_size"),
    "deck_get_insights_summary": deck_operation("account_id"),
    "deck_get_storage_insights": deck_operation(
        "account_id root_cid section parent_cid max_depth limit min_size search page page_size ext_limit",
        "account_id",
    ),
    "deck_get_compare_report": deck_operation(
        "run_id account_id status category search min_size page page_size limit"
    ),
    "deck_get_naming_audit": deck_operation(
        "run_id account_id source_type status severity rule_code fixable search page page_size limit"
    ),
    "deck_list_download_tasks": deck_operation("task_id account_id status search page page_size limit"),
    "deck_list_offline_tasks": deck_operation(
        "account_id status include_quota include_remote remote_page page page_size"
    ),
    "deck_trigger_sync": deck_operation(
        "job_id", "job_id", "启动一次增量同步，可能新增云端文件并占用配额", ("job_id",)
    ),
    "deck_start_snapshot": deck_operation(
        "account_id root_cid root_path_display mode page_size",
        "account_id",
        "扫描云端子树并写入元数据快照，注意请求量",
        ("account_id", "root_cid"),
    ),
    "deck_start_compare": deck_operation(
        "account_id snapshot_id sync_job_id local_root remote_cid remote_path_display verify_sha1 exclude_rules",
        "account_id",
        "启动只读源与快照比对，可能产生大量磁盘读取",
        ("account_id",),
    ),
    "deck_start_naming_audit": deck_operation(
        "source_type account_id snapshot_id sync_job_id local_root remote_cid remote_path_display exclude_rules",
        "source_type",
        "启动命名体检并记录结果，不改名",
        ("source_type",),
    ),
    DOWNLOAD: deck_operation(
        "source_type account_id name pick_code file_id file_name remote_path expected_size expected_sha1 "
        "remote_cid remote_path_display use_cache compare_run_id item_ids dest_subdir conflict_policy "
        "concurrency rate_limit_kbps",
        "source_type",
        "提交补全任务，仅写隔离下载卷，先核对体量和卷余量",
        ("source_type",),
    ),
    OFFLINE: deck_operation(
        "account_id url urls target_cid target_path_display",
        "account_id",
        "新增云端离线任务，先核对链接、目标目录、配额和云端余量",
        ("account_id", "target_cid"),
    ),
}

# 快捷命令、MCP 工具、位置参数。其余字段作为同名长选项。
DECK_COMMANDS = {
    "status": (STATUS, None),
    "accounts": ("deck_list_accounts", None),
    "dirs": ("deck_list_remote_dirs", "account_id"),
    "sync-summary": ("deck_get_sync_summary", None),
    "sync-issues": ("deck_list_sync_issues", None),
    "insights": ("deck_get_insights_summary", None),
    "storage": ("deck_get_storage_insights", "account_id"),
    "compare": ("deck_get_compare_report", "run_id"),
    "naming": ("deck_get_naming_audit", "run_id"),
    "downloads": ("deck_list_download_tasks", None),
    "offline": ("deck_list_offline_tasks", None),
    "sync-trigger": ("deck_trigger_sync", "job_id"),
    "snapshot-start": ("deck_start_snapshot", "account_id"),
    "compare-start": ("deck_start_compare", "account_id"),
    "naming-start": ("deck_start_naming_audit", "source_type"),
    "download-create": (DOWNLOAD, "source_type"),
    "offline-submit": (OFFLINE, "account_id"),
}


def deck_version(value):
    if isinstance(value, str):
        match = re.fullmatch(r"[vV]?(\d{1,8}\.\d{1,8}\.\d{1,8})(?:\+[a-zA-Z0-9.-]+)?", value)
        if match and tuple(map(int, match[1].split("."))) >= (0, 3, 0):
            return match[1]
    raise Failure(Exit.CONFIG, "115Deck 版本过低或无法核实，最低要求正式版 v0.3.0。")


def deck_health(data):
    db, lock = data.get("db"), data.get("lock")
    if (
        data.get("status") != "ok"
        or not isinstance(db, dict)
        or db.get("status") != "ok"
        or str(db.get("journal_mode")).lower() != "wal"
        or not isinstance(lock, dict)
        or lock.get("held") is not True
        or lock.get("status") != "ok"
    ):
        raise Failure(Exit.SERVICE, "请核实 115Deck 服务、SQLite WAL 和 flock 独占锁状态")


def unique_object(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError
    return result


def deck_payload(result):
    """v0.3 将对象放在唯一的文本块中，拒绝重复键和相互矛盾的结果。"""
    content = result.get("content")
    try:
        if not isinstance(content, list) or len(content) != 1 or content[0]["type"] != "text":
            raise ValueError
        payload = json.loads(content[0]["text"], object_pairs_hook=unique_object)
        if not isinstance(payload, dict):
            raise TypeError
        if result.get("structuredContent", payload) != payload:
            raise ValueError
    except (KeyError, TypeError, ValueError):
        return None
    return payload


DECK_CONFLICTS = {
    "upstream_rate_limited": "上游限流，请暂停请求并等待限流解除",
    "job_already_running": "同步任务已在运行，请先用 sync-summary 核实已有任务",
    "snapshot_already_running": "快照任务已在运行，请先用 insights 核实已有任务",
}


def deck_check_conflict(packet):
    """在公共 MCP 层收起错误正文前，仅按结构化错误码分类。"""
    result, error = packet.get("result"), packet.get("error")
    if isinstance(error, dict) and error.get("code") == -32603:
        detail = error.get("data")
    elif "error" not in packet and isinstance(result, dict) and result.get("isError") is True:
        detail = (deck_payload(result) or {}).get("error")
    else:
        return
    code = detail.get("code") if isinstance(detail, dict) else None
    if isinstance(code, str) and code in DECK_CONFLICTS:
        raise Failure(Exit.CONFLICT, f"{code}，{DECK_CONFLICTS[code]}")


class DeckHttp(HttpClient):
    """健康探测不携带凭据，拒绝意外会话和有歧义的协议帧。"""

    def request(self, method, path, data=None, **kwargs):
        original = kwargs.get("decode")

        def decode(response):
            if response.headers.get("Mcp-Session-Id") is not None:
                raise Failure(Exit.SERVICE, "115Deck 只允许无状态 MCP")
            if original and response.headers.get_content_type() == "text/event-stream":
                return original(response)
            body = response.read()
            if body:
                return json.loads(body, object_pairs_hook=unique_object)
            return None

        kwargs["decode"] = decode
        packet = super().request(method, path, data, **kwargs)
        if (
            kwargs.get("rpc") == "tools/call"
            and isinstance(packet, dict)
            and packet.get("jsonrpc") == "2.0"
            and packet.get("id") == json.loads(data)["id"]
        ):
            deck_check_conflict(packet)
        return packet


class DeckMcp(McpClient):
    def _post(self, method, params, notify=False):
        try:
            return super()._post(method, params, notify)
        except Failure as exc:
            if "upstream_auth_expired" in str(exc):
                raise Failure(Exit.CONFLICT, "upstream_auth_expired，请在 115Deck WebUI 扫码续期") from None
            raise


class DeckRedactor(Redactor):
    site = None

    def text(self, value):
        if value != self.site and value != DEPLOY:
            value = re.sub(r"(?i)(?:(?:https?|ftp|ed2k|thunder)://|magnet:\?)[^\s]+", MASK, value)
        return super().text(value)

    def clean(self, value):
        if isinstance(value, dict):
            value = {
                k: MASK
                if k.lower()
                in ("pick_code", "remote_pick_code", "local_root", "raw_url", "source_url", "urls", "app_id")
                and not isinstance(v, dict)
                else v
                for k, v in value.items()
            }
        return super().clean(value)


def deck_schema(schema, operation):
    if not isinstance(schema, dict) or schema.get("type") != "object":
        raise Failure(Exit.SERVICE, "无效的 MCP 对象 Schema")
    properties, required = schema.get("properties", {}), schema.get("required", [])
    if (
        not isinstance(properties, dict)
        or not isinstance(required, list)
        or not all(isinstance(k, str) and k in properties for k in required)
        or not all(isinstance(rule, dict) for rule in properties.values())
        or any(
            rule.get("type") != operation.schema["properties"][key]["type"]
            for key, rule in properties.items()
            if key in operation.schema["properties"]
        )
        or any(not isinstance(rule.get("enum", []), list) for rule in properties.values())
        or ("oneOf" in schema and schema["oneOf"] != operation.schema.get("oneOf"))
        or set(required) - operation.schema["properties"].keys()
        or set(operation.schema["required"]) - properties.keys()
    ):
        raise Failure(Exit.SERVICE, "工具 Schema 与 115Deck 契约不兼容")
    return schema


def deck_validate(schema, arguments):
    """公共闸门处理顶层类型和枚举，这里检查 v0.3 的范围、数组和下载分支。"""

    def check(rule, value):
        if isinstance(value, str) and (not value or value.strip() != value or not value.isprintable()):
            raise Failure(Exit.CONFIG, "请清除空值、首尾空白和控制字符")
        if type(value) is int and not rule.get("minimum", 0) <= value <= rule.get("maximum", 2**63 - 1):
            raise Failure(Exit.CONFIG, "整数超出允许范围")
        if isinstance(value, list):
            item = rule.get("items", {})
            expected = {"integer": int, "string": str}.get(item.get("type"))
            if not value or not expected or any(type(v) is not expected for v in value):
                raise Failure(Exit.CONFIG, "数组内容或类型无效")
            for v in value:
                check(item, v)

    for key, value in arguments.items():
        if key not in schema.get("properties", {}):
            raise Failure(Exit.CONFIG, "服务未声明该参数")
        check(schema["properties"][key], value)
    if "oneOf" in schema and not set(DOWNLOAD_KEYS[arguments["source_type"]]) <= arguments.keys():
        raise Failure(Exit.CONFIG, "请核对下载来源与对应的必填参数")


def deck_path(path):
    parts = path.split("/")
    if any(c in path for c in "\\:%") or any(p in ("", ".", "..") or p.strip() != p for p in parts):
        raise Failure(Exit.SAFETY, "路径必须是隔离卷内明确的相对路径，禁止越界")


def deck_constraints(name, args):
    for key, value in args.items():
        if (key.endswith(("_cid", "_id")) or key == "cid") and (
            not re.fullmatch(r"[\w.-]+", value) or value in (".", "..")
        ):
            raise Failure(Exit.CONFIG, "请指定单个明确的对象标识")
    if (
        name == "deck_list_offline_tasks"
        and (args.get("include_quota") or args.get("include_remote"))
        and not args.get("account_id")
    ):
        raise Failure(Exit.CONFIG, "远端查询需指定 account_id")
    if name == "deck_start_compare" or (name == "deck_start_naming_audit" and args["source_type"] == "local"):
        if ("local_root" in args) == ("sync_job_id" in args):
            raise Failure(Exit.CONFIG, "请指定 sync_job_id 或只读 local_root，二选一")
        if "local_root" in args:
            if not args["local_root"].startswith("/sources/"):
                raise Failure(Exit.SAFETY, "仅允许 /sources 下的只读挂载")
            deck_path(args["local_root"][len("/sources/") :])
    elif name == "deck_start_naming_audit" and (
        not args.get("account_id") or "local_root" in args or "sync_job_id" in args
    ):
        raise Failure(Exit.CONFIG, "远端体检须指定账号，不接受本地源")
    if name == DOWNLOAD:
        if "file_name" in args and "/" in args["file_name"]:
            raise Failure(Exit.SAFETY, "文件名不能包含路径")
        for key in ("dest_subdir", "file_name", "remote_path"):
            if key in args:
                deck_path(args[key])
        if "expected_sha1" in args and not re.fullmatch("[a-fA-F0-9]{40}", args["expected_sha1"]):
            raise Failure(Exit.CONFIG, "请核对文件摘要格式")
        if args["source_type"] != "compare_remote_only" and ("item_ids" in args or "compare_run_id" in args):
            raise Failure(Exit.CONFIG, "仅按比对结果下载时可指定比对批次及条目")
    if name == OFFLINE:
        if ("url" in args) == ("urls" in args):
            raise Failure(Exit.CONFIG, "请指定 url 或 urls，二选一")
        links = args.get("urls", [args.get("url")])
        if len(links) > 50:
            raise Failure(Exit.CONFIG, "每次最多 50 条离线链接")
        for link in links:
            if len(link.encode()) > 4096 or not re.fullmatch(
                r"(?i)(?:(?:https?|ftp|ed2k|thunder)://|magnet:\?)\S+", link
            ):
                raise Failure(Exit.CONFIG, "离线链接协议或长度无效")
            if link.lower().startswith(("http:", "https:", "ftp:")):
                try:
                    parts = urlsplit(link)
                    if not parts.hostname or "@" in parts.netloc:
                        raise ValueError
                except ValueError:
                    raise Failure(Exit.SAFETY, "拒绝不明目标或含身份信息的链接") from None


class DeckService(Service):
    spec = ConfigSpec(
        "115deck",
        "DECK115",
        aliases={
            "URL": ("NASVIS_115DECK_URL",),
            "API_KEY": ("NASVIS_115DECK_API_KEY",),
        },
    )
    operations = DECK_OPERATIONS
    mcp_path = "/api/v1/mcp"

    def _reset_invocation(self):
        super()._reset_invocation()
        self.redactor = DeckRedactor()

    def parse(self, argv):
        # 批量核对信息只在客户端使用，不能混入发给上游的工具参数。
        parser = Parser(add_help=False, allow_abbrev=False)
        for flag in ("batch-count", "batch-bytes", "free-bytes"):
            parser.add_argument("--" + flag, type=int)
        figures, rest = parser.parse_known_args(argv)
        self.figures = vars(figures)
        return super().parse(rest)

    def add_commands(self, commands):
        for cmd, (tool, positional) in DECK_COMMANDS.items():
            parser = commands.add_parser(cmd, allow_abbrev=False)
            if tool in (DOWNLOAD, OFFLINE):
                parser.epilog = "批量核对使用 --batch-count 文件数 --batch-bytes 体积 --free-bytes 空间余量"
            schema = self.operations[tool].schema
            for key, rule in schema["properties"].items():
                if key == positional:
                    parser.add_argument(key, **({} if key in schema["required"] else {"nargs": "?"}))
                    continue
                if key == "url":
                    continue  # --url 是公共服务地址，离线链接用可重复的 --link。
                option = "--link" if key == "urls" else "--" + key.replace("_", "-")
                options = {"dest": key, "default": None}
                if rule["type"] == "integer":
                    options["type"] = int
                if rule["type"] == "boolean":
                    options["action"] = argparse.BooleanOptionalAction
                if rule["type"] == "array":
                    options.update(action="append", type=int if key == "item_ids" else str)
                parser.add_argument(option, **options)

    def resolve(self, args):
        if args.command == "call":
            return super().resolve(args)
        tool, _ = DECK_COMMANDS[args.command]
        keys = self.operations[tool].schema["properties"]
        return tool, {key: vars(args)[key] for key in keys if key != "url" and vars(args)[key] is not None}

    def connect(self):
        if self.http is not None:
            return
        if self.config is None:
            self.config = load_config(self.spec, self.args, self.redactor, self.warn)
        self.redactor.site = self.config.url
        http = DeckHttp(self.config, {}, self.warn)
        health = http.request("GET", "/api/v1/health", readonly=True)
        if not isinstance(health, dict):
            raise Failure(Exit.SERVICE, "未收到有效的 115Deck 健康信息")
        self.version = deck_version(health.get("version")) if "version" in health else None
        deck_health(health)
        http.headers = self.headers()
        self.http = http
        self.mcp = DeckMcp(http, self.mcp_path, self.redactor)
        self.mcp.version = "2025-03-26"

    def discover(self):
        self.connect()
        hello = self.mcp.initialize()
        peer, caps = hello.get("serverInfo"), hello.get("capabilities")
        if (
            self.mcp.version not in ("2025-03-26", "2024-11-05")
            or not isinstance(peer, dict)
            or peer.get("name") != SKILL
            or not isinstance(caps, dict)
            or not isinstance(caps.get("tools"), dict)
        ):
            raise Failure(Exit.SERVICE, "请核实 115Deck MCP 握手、协议和工具支持")
        version = deck_version(peer.get("version"))
        if self.version and version != self.version:
            raise Failure(Exit.CONFIG, "健康端点和 MCP 版本不一致，请核对代理与部署")
        tools = {}
        for item in self.mcp.tools():
            name = item["name"]
            if name not in self.operations:
                continue
            if name in tools:
                raise Failure(Exit.SERVICE, "MCP 工具重复")
            op = self.operations[name]
            tools[name] = {
                "name": name,
                "level": op.level,
                "description": op.impact,
                "inputSchema": deck_schema(item.get("inputSchema"), op),
                "localSchema": op.schema,
            }
        if STATUS not in tools:
            raise Failure(Exit.PERMISSION, "缺少状态查询权限，无法核实 Key 能力")

        # v0.3 的握手没有 scope。只读状态返回实际主体，不能用工具数或注解代替。
        packet = self.mcp.call(STATUS, {}, raw=True)
        status = deck_payload(packet["result"])
        if status is None:
            raise Failure(Exit.SERVICE, "无法核实唯一的 115Deck 状态结果")
        if deck_version(status.get("version")) != version:
            raise Failure(Exit.CONFIG, "115Deck 状态与握手版本不一致")
        deck_health(status)
        auth = status.get("auth")
        if (
            not isinstance(auth, dict)
            or auth.get("kind") != "api_key"
            or auth.get("is_admin") is not False
            or auth.get("scopes") not in (["read"], ["read", "operate"], ["operate", "read"])
        ):
            raise Failure(Exit.PERMISSION, "无法确认分级 API Key 的 read 或 operate 权限")
        scope = "operate" if "operate" in auth["scopes"] else "read"
        if scope == "read":
            tools = {k: v for k, v in tools.items() if v["level"] == "L0"}
        self.status_packet = packet
        self.storage = status.get("download_storage")
        self.scope = scope
        self.version = version
        return tools

    def catalog(self):
        return list(self.discover().values())

    def inspect(self):
        tools = self.discover()
        return {
            "server_version": self.version,
            "auth_scope": self.scope,
            "tool_count": len(tools),
            "protocol_version": self.mcp.version,
            "stateful": False,
            "tools": list(tools),
        }

    def doctor(self):
        checks, remediation = [], []
        code, step = Exit.OK, "config"
        try:
            self.config = load_config(self.spec, self.args, self.redactor, self.warn)
            self.redactor.site = self.config.url
            checks.append({"name": step, "ok": True, "sources": self.config.sources, "url": self.config.url})
            step = "health"
            self.connect()
            checks.append(
                {"name": step, "ok": True, "wal": True, "flock": True, "tls_verify": self.config.verify}
            )
            step = "mcp"
            info = self.inspect()
            checks.extend(
                [
                    {"name": step, "ok": True, "protocol": self.mcp.version, "stateful": False},
                    {"name": "version", "ok": True, "version": self.version},
                    {"name": "auth", "ok": True, "scope": self.scope},
                ]
            )
            step = "tools"
            missing = [
                k
                for k, v in self.operations.items()
                if (self.scope == "operate" or v.level == "L0") and k not in info["tools"]
            ]
            checks.append({"name": step, "ok": not missing, "count": info["tool_count"], "missing": missing})
            if missing:
                code = Exit.PERMISSION
                remediation.append("部分基线工具不可见，请检查服务模块和 Key 权限")
        except Failure as exc:
            code = exc.code
            checks.append({"name": step, "ok": False, "code": code})
            remediation.append(str(exc))
            if code in (Exit.CONFIG, Exit.SERVICE, Exit.NETWORK, Exit.PERMISSION):
                remediation.append(DEPLOY)
            self.warn(exc)
        self.emit({"checks": checks, "remediation": remediation}, self.args.compact)
        return code

    def plan_transfer(self, plan):
        args = plan["arguments"]
        is_download = plan["operation"] == DOWNLOAD
        count = len(args.get("urls", []))
        bulk = args["source_type"] != "file" if is_download else count > 1
        if is_download:
            plan["target"] += "/" + args.get("compare_run_id", args.get("account_id", ""))
            if "remote_cid" in args:
                plan["target"] += "/" + args["remote_cid"]
        if not bulk and not any(n is not None for n in self.figures.values()):
            return
        # v0.3 只报告挂载隔离和可写性，不报告剩余字节。绑定核实值、站点和完整参数。
        figures = self.figures
        ready = (
            all(n is not None and n > 0 for n in figures.values())
            and figures["batch_count"] >= max(count, len(args.get("item_ids", [])))
            and figures["free_bytes"] >= figures["batch_bytes"]
        )
        plan["capacity"] = {**figures, "sufficient": ready}
        plan["requires_confirmation"] = True

    def confirm_target(self, plan, bridge):
        name, args = plan["operation"], plan["arguments"]
        if name in (DOWNLOAD, OFFLINE):
            self.plan_transfer(plan)
        if name in ("deck_start_compare", "deck_start_naming_audit", DOWNLOAD, OFFLINE):
            material = [self.config.url, self.args.profile, name, args, self.figures]
            digest = hashlib.sha256(json.dumps(material, sort_keys=True).encode()).hexdigest()[:20]
            plan["target"] += "/" + digest
        if self.args.dry_run:
            return
        if plan.get("requires_confirmation") and (
            bridge or not plan["capacity"]["sufficient"] or not self.args.confirm
        ):
            raise Failure(
                Exit.SAFETY,
                "批量任务须在独立 CLI 核实 --batch-count、--batch-bytes 和 --free-bytes，"
                "预览后获授权并指定匹配的 --confirm",
            )
        if self.args.confirm is not None and self.args.confirm != plan["target"]:
            raise Failure(Exit.SAFETY, "确认值与预览目标不符")

    def dispatch(self, name, arguments, bridge=False):
        op = self.policy(name, arguments)
        if isinstance(arguments, dict):
            if name == "deck_start_snapshot":
                arguments = {"root_cid": "0", **arguments}
            if name == OFFLINE:
                arguments = {"target_cid": "0", **arguments}
        plan = authorize(name, op, arguments, self.args, bridge)
        deck_validate(op.schema, arguments)
        deck_constraints(name, arguments)
        if self.config is None:
            self.config = load_config(self.spec, self.args, self.redactor, self.warn)
        self.redactor.site = self.config.url
        for link in arguments.get("urls", []):
            self.redactor.register(link)
        self.redactor.register(arguments.get("url"))
        if op.level == "L1":
            self.confirm_target(plan, bridge)
        if self.args.dry_run:
            plan.update(url=self.config.url, profile=self.args.profile)
            return plan
        return self.execute(name, arguments, op)

    def check_submission(self, result, expected):
        # MCP 正常返回只说明请求已处理，受理与否以逐条提交统计为准。
        payload = deck_payload(result) or {}
        submitted, failed = payload.get("submitted_count"), payload.get("failed_count")
        advice = "请用 offline 逐项复核，禁止整批重发"
        if (
            type(submitted) is not int
            or type(failed) is not int
            or min(submitted, failed) < 0
            or submitted + failed != expected
        ):
            raise Failure(Exit.SERVICE, f"无法核实离线任务受理数量，{advice}")
        if submitted == 0:
            raise Failure(Exit.SERVICE, f"离线任务全部被拒绝，失败 {failed} 项。{advice}")
        if failed:
            self.warn(f"离线任务部分受理，已受理 {submitted} 项，失败 {failed} 项。{advice}")

    def execute(self, name, arguments, operation):
        # 长连接也重新读取实际授权，避免同一进程沿用旧的 operate 或下载卷状态。
        tools = self.discover()
        if name not in tools:
            raise Failure(Exit.PERMISSION, "当前 Key 不可调用该工具，触发任务需 operate 且工具可见")
        schema = tools[name]["inputSchema"]
        authorize(name, Operation("L0", schema), arguments, self.args)
        deck_validate(schema, arguments)
        if name == STATUS:
            return self.status_packet if self.args.raw else self.status_packet["result"]
        if name == DOWNLOAD and (
            not isinstance(self.storage, dict)
            or self.storage.get("mount_status") != "rw"
            or not all(self.storage.get(k) is True for k in ("configured", "isolated", "enabled"))
        ):
            raise Failure(Exit.SAFETY, "未核实独立且可写的 /downloads 卷，停止补全下载")
        if operation.level == "L1":
            self.warn(operation.impact)
        response = super().execute(name, arguments, operation)
        if name == OFFLINE:
            expected = len(arguments["urls"]) if "urls" in arguments else 1
            self.check_submission(response["result"] if self.args.raw else response, expected)
        return response


if __name__ == "__main__":
    raise SystemExit(DeckService().main())
