"""Streamable HTTP 会话和 JSON-RPC 帧。"""

import json
from itertools import chain

from nasvis_common.errors import Exit, Failure, remote_failure
from nasvis_common.http_client import decode_json


def mcp_object(pairs):
    """每层对象都在同名字段覆盖前停止，不回显上游字段或值。"""
    result = {}
    for key, value in pairs:
        if key in result:
            raise Failure(Exit.SAFETY, "MCP 响应含重复字段，已停止，请核实上游结果")
        result[key] = value
    return result


def sse_result(response, request_id):
    data = []
    # 流末可能没有空行，最后一个事件也须核对响应身份。
    for raw in chain(response, (b"\n",)):
        line = raw.decode("utf-8").rstrip("\r\n")
        if line.startswith("data:") and line[5:].strip():
            data.append(line[5:].lstrip(" "))
        elif not line and data:
            message = json.loads("\n".join(data), object_pairs_hook=mcp_object)
            if isinstance(message, dict) and message.get("id") == request_id and "method" not in message:
                return message
            data.clear()
    raise Failure(Exit.SERVICE, "未收到对应的 SSE 响应")


class McpClient:
    def __init__(self, http, path, redactor):
        self.http = http
        self.path = path
        self.redactor = redactor
        self._initialized = False
        self.session_id = None
        self.version = "2025-06-18"
        self.counter = 0
        self.server = {}

    def headers(self):
        headers = {"Accept": "application/json, text/event-stream", "Content-Type": "application/json"}
        if self.session_id:
            headers["Mcp-Session-Id"] = self.session_id
        if self._initialized:
            headers["MCP-Protocol-Version"] = self.version
        return headers

    def _post(self, method, params, notify=False):
        message = {"jsonrpc": "2.0", "method": method, "params": params}
        if not notify:
            self.counter += 1
            message["id"] = self.counter

        def decode(response):
            if method == "initialize":
                self.session_id = response.headers.get("Mcp-Session-Id")
                self.redactor.register(self.session_id)
            if notify:
                return None
            if response.headers.get_content_type() == "text/event-stream":
                return sse_result(response, message["id"])
            return decode_json(response, object_pairs_hook=mcp_object)

        response = self.http.request(
            "POST",
            self.path,
            json.dumps(message).encode("utf-8"),
            headers=self.headers(),
            readonly=method in ("initialize", "tools/list"),
            rpc=method,
            decode=decode,
        )
        if notify:
            return None
        if (
            not isinstance(response, dict)
            or response.get("jsonrpc") != "2.0"
            or response.get("id") != message["id"]
        ):
            raise Failure(Exit.SERVICE, "JSON-RPC 响应无效")
        if "error" in response:
            error = response["error"]
            raise remote_failure(error.get("code"), error)
        result = response.get("result")
        if not isinstance(result, dict):
            raise Failure(Exit.SERVICE, "缺少 MCP 结果")
        if result.get("isError"):
            raise remote_failure(1, result)
        return response

    def initialize(self):
        if not self._initialized:
            result = self._post(
                "initialize",
                {
                    "protocolVersion": self.version,
                    "capabilities": {},
                    "clientInfo": {"name": "nasvis", "version": "0.1.0"},
                },
            )["result"]
            if not isinstance(result.get("protocolVersion"), str):
                raise Failure(Exit.SERVICE, "无效的 MCP 版本")
            self.version = result["protocolVersion"]
            self.server = result
            self._initialized = True
            try:
                self._post("notifications/initialized", {}, notify=True)
            except Exception:
                self._initialized = False
                raise
        return self.server

    def tools(self):
        self.initialize()
        params, items, seen = {}, [], set()
        while True:
            page = self._post("tools/list", params)["result"]
            if not isinstance(page.get("tools"), list) or not all(
                isinstance(item, dict) and isinstance(item.get("name"), str) for item in page["tools"]
            ):
                raise Failure(Exit.SERVICE, "无效的 MCP 工具列表")
            items.extend(page["tools"])
            cursor = page.get("nextCursor")
            if not cursor:
                return items
            if cursor in seen:
                raise Failure(Exit.SERVICE, "工具分页游标重复")
            seen.add(cursor)
            params = {"cursor": cursor}

    def call(self, name, arguments, raw=False):
        self.initialize()
        packet = self._post("tools/call", {"name": name, "arguments": arguments})
        return packet if raw else packet["result"]

    def close(self):
        if self.session_id:
            try:
                self.http.request("DELETE", self.path, headers=self.headers(), decode=lambda _: None)
            except Failure:
                self.http.warn("MCP 会话清理失败，请核实会话状态")
        self.session_id = None
        self._initialized = False
