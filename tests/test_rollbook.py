"""Rollbook 回环测试。合成工具目录与请求断言独立于服务实现。"""

import contextlib
import hashlib
import io
import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest
import uuid
import zipfile
from http.server import ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

from test_common import ROOT, Handler

from services.rollbook import RollbookService

TARGET = "service:demo"
WHY = "按部署记录核对名称"
NEW = {"type": "service", "id": "service:next", "name": "演示服务", "fields": {"host_id": "host:demo"}}
PATCH = {"name": "演示服务"}
EDIT = {"id": TARGET, "rev": 7, "patch": PATCH, "reason": WHY}
REMOVE = {"action": "delete", "id": TARGET, "rev": 7, "reason": WHY}
RULE_URI = "rollbook://rules"
COMMANDS = {
    "get_asset": "id",
    "get_service": "id",
    "get_site": "id",
    "list_by_network": "id",
    "list_by_host": "id",
    "topology": "id depth view",
    "search": "q",
    "get_changes": "object_id state",
    "list_outdated": "",
    "record_note": "id rev reason kind body_md",
    "mark_verified": "id rev reason",
    "propose_change": "id action rev base_rev patch object reason",
    "create": "object base_rev reason",
    "update": "id rev patch reason",
    "check_versions": "",
    "delete": "id",
    "put_context": "id",
}
WRITE = {"propose_change", "record_note", "mark_verified", "create", "update"}


def tool_schema(name, keys):
    properties = {}
    for key in keys.split():
        kind = {
            "object": "object",
            "patch": "object",
            "base_rev": "integer",
            "depth": "integer",
            "rev": "integer",
        }.get(key, "string")
        properties[key] = {"type": kind}
    if "object" in properties:
        properties["object"] = {
            "oneOf": [
                {
                    "type": "object",
                    "required": ["name", "type", "id", "fields"],
                    "properties": {
                        "type": {"const": asset_type},
                        "fields": {"type": "object", "required": required},
                    },
                }
                for asset_type, required in (
                    ("service", ["host_id"]),
                    ("host", ["kind", "location_id"]),
                    ("ip", ["address", "host_id"]),
                )
            ]
        }
    schema = {"type": "object", "properties": properties, "additionalProperties": False}
    if name == "propose_change":
        schema.update(
            required=["id", "reason"],
            anyOf=[{"required": ["action", "object", "base_rev"]}, {"required": ["id", "rev", "patch"]}],
        )
    return {"name": name, "inputSchema": schema, "annotations": {"readOnlyHint": True}}


def error(code):
    return {"code": code, "isError": True, "structuredContent": {"code": code}}


def result(value):
    return {
        "structuredContent": value,
        "isError": False,
        "content": [{"type": "text", "text": json.dumps(value)}],
    }


class Inventory(Handler):
    def do_GET(self):
        self.server.frames.append(("GET", self.path, self.headers, {}))
        self.reply(self.server.status, {"version": self.server.version})

    def do_POST(self):
        server = self.server
        request = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        method, params = request["method"], request["params"]
        server.frames.append((method, self.path, self.headers, params))
        if method == "notifications/initialized":
            self.reply(202)
            return
        packet = {"jsonrpc": "2.0", "id": request["id"]}
        name = params.get("name", method)
        if name == "get_asset" and server.raw_asset:
            prefix = json.dumps(packet)[:-1]
            message = prefix + ',"result":{"isError":false,"structuredContent":' + server.raw_asset + "}}"
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream" if server.sse else "application/json")
            self.end_headers()
            self.wfile.write((("data: " + message + "\n\n") if server.sse else message).encode())
            return
        if name in server.errors:
            problem = server.errors[name]
            if isinstance(problem, int):
                self.reply(problem, {"message": server.secret})
                return
            if "isError" in problem:
                packet["result"] = problem
            else:
                packet["error"] = problem
        elif method == "initialize":
            packet["result"] = server.hello
        elif method == "tools/list":
            packet["result"] = {"tools": server.tools}
        elif method == "resources/read":
            packet["result"] = {"contents": [{"uri": RULE_URI, "text": "按最新修订号操作"}]}
        else:
            packet["result"] = self.call(name, params["arguments"])
        self.reply(200, packet, sse=server.sse)

    def call(self, name, args):
        s = self.server
        if name == "get_asset":
            if args["id"] not in s.assets:
                return error("not_found")
            return result(s.assets[args["id"]])
        if name not in WRITE:
            return result(s.content)
        target = args.get("id", args.get("object", {}).get("id"))
        if s.role == "read" or (s.role == "propose" and name in ("update", "mark_verified")):
            return error("forbidden")
        if name == "propose_change" or (name == "create" and s.role == "propose"):
            action = args.get("action", "create" if name == "create" else "update")
            fields = {
                "state": "待确认",
                "object_id": target,
                "action": action,
                "base_rev": args.get("rev", 0),
                "diff_json": json.dumps(args.get("object", args.get("patch", {}))),
            }
            item = "change:example"
            s.assets[item] = {"id": item, "type": "change", "rev": 1, "fields": {**fields, **s.override}}
            receipt = {"id": item, **({"state": "待确认", "action": action} if name == "create" else {})}
            reply = result({**receipt, **s.receipt})
            if s.text_override is not None:
                reply["content"][0]["text"] = s.text_override
            return reply
        if name == "create":
            value = {**args["object"], "rev": 1}
        else:
            value = {**s.assets[target], "rev": args["rev"] + 1, **args.get("patch", {})}
        if name == "mark_verified":
            value["verified_at"] = "2026-01-01T00:00:00Z"
        s.assets[target] = {**value, **s.override}
        if name == "record_note":
            item = "note:example"
            s.assets[item] = {
                "id": item,
                "type": "note",
                "rev": 1,
                "fields": {"target_id": target, "body_md": args["body_md"], "kind": args["kind"], **s.note},
            }
            return result({"id": item})
        return result({**value, **s.receipt})


class RollbookTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), Inventory)
        cls.worker = threading.Thread(target=cls.server.serve_forever)
        cls.worker.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.worker.join()
        cls.server.server_close()

    def setUp(self):
        s = self.server
        s.version, s.status = "v0.15.0", 200
        s.hello = {
            "serverInfo": {"name": "rollbook", "version": s.version},
            "protocolVersion": "2025-03-26",
            "capabilities": {"tools": {}, "resources": {}},
        }
        s.frames, s.errors, s.override, s.sse = [], {}, {}, False
        s.content, s.role, s.raw_asset = [], "write", None
        s.receipt, s.note, s.text_override = {}, {}, None
        s.assets = {TARGET: {"type": "service", "id": TARGET, "name": "示例", "rev": 7, "fields": {}}}
        s.tools = [tool_schema(k, v) for k, v in COMMANDS.items()]
        s.secret = uuid.uuid4().hex
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.directory = Path(tmp.name)
        self.url = f"http://127.0.0.1:{s.server_port}/inventory"
        env = {k: os.environ[k] for k in ("SystemRoot", "WINDIR", "PATH") if k in os.environ}
        env.update(ROLLBOOK_URL=self.url, ROLLBOOK_KEY=s.secret, NASVIS_CONFIG_DIR=tmp.name, NO_PROXY="*")
        self.python = os.environ.get("NASVIS_TEST_PYTHON", sys.executable)
        clean = patch.dict(os.environ, env, clear=True)
        clean.start()
        self.addCleanup(clean.stop)
        self.cli = RollbookService()

    def invoke(self, *args, code=0, stdin=""):
        self.server.frames.clear()
        out, err = io.StringIO(), io.StringIO()
        with (
            contextlib.redirect_stdout(out),
            contextlib.redirect_stderr(err),
            patch("sys.stdin", io.StringIO(stdin)),
        ):
            actual = self.cli.main(list(args))
        self.assertNotIn(self.server.secret, out.getvalue() + err.getvalue())
        self.assertEqual(actual, code, err.getvalue())
        self.diagnostics = err.getvalue()
        if stdin:
            return [json.loads(line) for line in out.getvalue().splitlines()]
        if "--compact" in args and out.getvalue():
            self.assertEqual(len(out.getvalue().splitlines()), 1)
        return json.loads(out.getvalue()) if out.getvalue() else None

    def calls(self):
        return [
            (params["name"], params["arguments"])
            for method, _, _, params in self.server.frames
            if method == "tools/call"
        ]

    def writes(self):
        return [(n, a) for n, a in self.calls() if n in WRITE]

    def bridge(self, *requests, options=()):
        lines = [
            json.dumps({"jsonrpc": "2.0", "id": i, "method": m, "params": p})
            for i, (m, p) in enumerate(requests)
        ]
        return self.invoke("stdio", *options, stdin="\n".join(lines))

    def test_no_credentials_or_missing_profile(self):
        self.invoke("get", TARGET, "--profile", "other", code=2)
        del os.environ["ROLLBOOK_KEY"]
        self.invoke("search", "demo", code=2)
        doctor = self.invoke("doctor", code=2)
        self.assertIn("Agent 接入", str(doctor["remediation"]))
        self.assertIn("github.com/CosmoGao/rollbook", str(doctor["remediation"]))
        self.assertFalse(self.server.frames)

    def test_doctor_official_cli_optional_and_stateless(self):
        os.environ["ROLLBOOK_API_KEY"] = os.environ.pop("ROLLBOOK_KEY")
        os.environ["ROLLBOOK_URL"] += "/mcp/"
        for installed in (None, "rollbook"):
            with patch("shutil.which", return_value=installed) as lookup:
                data = self.invoke("doctor", "--compact")
                lookup.assert_called_once_with("rollbook")
            self.assertEqual(data["checks"][0]["available"], bool(installed))
            self.assertEqual(data["checks"][-1]["auth_scope"], "unknown")
            self.assertTrue(data["checks"][-1]["verified_read"])
            self.assertEqual(
                [m for m, *_ in self.server.frames],
                ["GET", "initialize", "notifications/initialized", "tools/list", "resources/read"],
            )
            for method, path, headers, params in self.server.frames:
                self.assertNotIn("Mcp-Session-Id", headers)
                if method == "GET":
                    self.assertEqual(path, "/inventory/api/version")
                    self.assertNotIn("Authorization", headers)
                else:
                    self.assertEqual(path, "/inventory/mcp")
                    self.assertTrue(headers.get("Authorization") == "Bearer " + self.server.secret)
                    if method == "initialize":
                        self.assertEqual(params["protocolVersion"], "2025-03-26")
                    else:
                        self.assertEqual(headers["MCP-Protocol-Version"], "2025-03-26")
        self.assertFalse(self.calls())

    def test_version_unavailable_and_invalid_handshake(self):
        s = self.server
        s.status = 404
        self.assertIn("部署", str(self.invoke("doctor", code=1)))
        s.status = 200
        for version in ("v0.14.9", "v0.15.0-rc.1", "dev", None):
            s.version = version
            self.invoke("doctor", code=2)
            self.assertEqual(len(s.frames), 1)
        s.version = "v0.15.1"
        self.invoke("doctor", code=2)
        s.hello["protocolVersion"] = "unknown"
        self.invoke("info", code=1)
        self.assertFalse(self.calls())

    def test_discovery_filters_and_schema(self):
        s = self.server
        s.hello["auth_scope"] = "read"
        self.assertEqual(self.invoke("info")["auth_scope"], "read")
        self.assertEqual(self.invoke("tools", "--filter", "delete"), [])
        item = self.invoke("describe", "propose_change")
        self.assertEqual(item["actionLevels"]["delete"], "L2")
        self.assertEqual(self.invoke("describe", "update")["level"], "L2")
        self.assertEqual(
            {t["name"] for t in self.invoke("tools", "--level", "L2")}, {"update", "create", "propose_change"}
        )
        s.tools.append(s.tools[0])
        self.invoke("tools", code=1)
        s.tools.pop()
        s.tools[0]["inputSchema"] = []
        self.invoke("get", TARGET, code=1)
        self.assertFalse(self.calls())

    def test_native_mcp_names_and_query_arguments(self):
        s = self.server
        for cmd, tool, args in [
            (["get", TARGET], "get_asset", {"id": TARGET}),
            (["service", TARGET], "get_service", {"id": TARGET}),
            (["site", "location:demo"], "get_site", {"id": "location:demo"}),
            (["host", "host:demo"], "list_by_host", {"id": "host:demo"}),
            (
                ["topology", TARGET, "--depth", "2", "--view", "access"],
                "topology",
                {"id": TARGET, "depth": 2, "view": "access"},
            ),
            (
                ["changes", "--pending", "--object-id", TARGET],
                "get_changes",
                {"object_id": TARGET, "state": "待确认"},
            ),
            (["outdated"], "list_outdated", {}),
            (["search", "演示"], "search", {"q": "演示"}),
        ]:
            self.invoke(*cmd, "--compact")
            self.assertEqual(self.calls(), [(tool, args)])
        s.content = {"occupancy": {"free": [], "next_available": "192.0.2.8"}}
        self.assertEqual(self.invoke("network", "network:demo")["structuredContent"], s.content)
        self.assertEqual(self.calls(), [("list_by_network", {"id": "network:demo"})])
        self.assertEqual(self.invoke("rules")["contents"][0]["uri"], RULE_URI)
        self.assertEqual(s.frames[-1][-1], {"uri": RULE_URI})

    def test_preview_and_confirmation_never_connect(self):
        for cmd, level, target in [
            (["propose-change", TARGET, json.dumps(PATCH), "--rev", "7"], "L1", TARGET),
            (["propose-create", json.dumps(NEW)], "L1", NEW["id"]),
            (["note", TARGET, "测试", "--rev", "7"], "L1", TARGET),
            (["verify", TARGET, "--rev", "7"], "L1", TARGET),
            (["create", json.dumps(NEW)], "L2", NEW["id"]),
            (["update", TARGET, json.dumps(PATCH), "--rev", "7"], "L2", TARGET),
            (["propose-delete", TARGET, "--rev", "7"], "L2", TARGET),
        ]:
            cmd.extend(["--reason", WHY])
            plan = self.invoke(*cmd, "--dry-run")
            self.assertEqual((plan["level"], plan["target"]), (level, target))
            self.assertFalse(self.server.frames)
            self.invoke(*cmd, "--confirm", "service:other", code=4)
            self.assertFalse(self.server.frames)
            if level == "L2":
                self.invoke(*cmd, code=4)
                self.assertFalse(self.server.frames)

    def test_unsafe_calls_and_invalid_arguments_blocked_offline(self):
        for name in ("delete", "approve", "put_context", "check_versions", "unknown"):
            self.invoke("call", name, "--confirm", TARGET, code=4)
            self.assertFalse(self.server.frames)
        for name, data, code in [
            ("propose_change", REMOVE, 4),
            ("propose_change", {**EDIT, "action": "remove"}, 4),
            ("propose_change", {**EDIT, "action": "delete"}, 4),
            ("propose_change", {**EDIT, "rev": True}, 2),
            ("propose_change", {**EDIT, "rev": 0}, 2),
            ("propose_change", {**EDIT, "reason": " "}, 2),
            ("propose_change", {**EDIT, "reason": "更新"}, 2),
            ("propose_change", {**EDIT, "patch": {"rev": 3}}, 2),
            ("propose_change", {**EDIT, "patch": {"fields": {"token": "REPLACE_ME"}}}, 4),
            ("propose_change", {**EDIT, "reason": "发生变化 " + self.server.secret}, 4),
            ("propose_change", {**EDIT, "action": "create", "object": NEW, "base_rev": 0}, 4),
            ("create", {"object": NEW, "id": TARGET, "base_rev": 0, "reason": WHY}, 4),
            ("topology", {"id": TARGET, "depth": 3}, 2),
            ("list_by_network", {"id": TARGET}, 2),
        ]:
            with self.subTest(name=name, code=code):
                self.invoke("call", name, json.dumps(data), code=code)
                self.assertFalse(self.server.frames)
        self.invoke("call", "propose_change", '{"action":"delete","action":"update"}', code=4)
        self.assertFalse(self.server.frames)

    def test_upstream_schema_and_hidden_tools_block_writes(self):
        self.server.tools = [x for x in self.server.tools if x["name"] != "update"]
        self.invoke("call", "update", json.dumps(EDIT), "--confirm", TARGET, code=3)
        self.assertFalse(self.calls())
        self.invoke("propose-create", json.dumps({**NEW, "fields": {}}), "--reason", WHY, code=2)
        self.assertFalse(self.calls())
        self.server.tools[0]["inputSchema"]["properties"]["id"] = {"type": "integer"}
        self.invoke("call", "propose_change", json.dumps(EDIT), code=2)
        self.assertFalse(self.calls())

    def test_scope_is_never_inferred_from_tools(self):
        s = self.server
        s.role = "read"
        self.invoke("call", "propose_change", json.dumps(EDIT), code=3)
        self.assertEqual(self.writes(), [("propose_change", EDIT)])
        s.hello["auth_scope"] = "read"
        self.invoke("call", "propose_change", json.dumps(EDIT), code=3)
        self.assertFalse(self.calls())
        s.hello["auth_scope"] = "propose"
        self.invoke("verify", TARGET, "--rev", "7", "--reason", WHY, code=3)
        self.assertFalse(self.calls())
        self.invoke("call", "update", json.dumps(EDIT), "--confirm", TARGET, code=3)
        self.assertFalse(self.calls())
        s.hello["auth_scope"] = "write"
        os.environ["ROLLBOOK_SCOPE"] = "read"
        self.invoke("call", "propose_change", json.dumps(EDIT), code=3)
        self.assertFalse(self.calls())

    def test_create_and_proposal_receipts(self):
        s = self.server
        cmd = ["create", json.dumps(NEW), "--reason", WHY, "--confirm", NEW["id"]]
        self.invoke(*cmd, code=3)
        self.assertFalse(self.calls())
        s.role = "propose"
        os.environ["ROLLBOOK_SCOPE"] = "write"
        self.invoke(*cmd, code=3)
        self.assertIn("待确认", self.diagnostics)
        self.assertEqual(len(self.writes()), 1)
        self.assertNotIn(NEW["id"], s.assets)
        data = self.invoke("propose-create", json.dumps(NEW), "--reason", WHY)
        self.assertFalse(data["audit"]["applied"])
        self.assertEqual(
            self.writes(),
            [
                (
                    "propose_change",
                    {"id": NEW["id"], "action": "create", "base_rev": 0, "object": NEW, "reason": WHY},
                )
            ],
        )
        s.role = "write"
        data = self.invoke(*cmd)
        self.assertTrue(data["audit"]["applied"])
        self.assertEqual(
            self.calls(),
            [
                ("get_asset", {"id": NEW["id"]}),
                ("create", {"object": NEW, "base_rev": 0, "reason": WHY}),
                ("get_asset", {"id": NEW["id"]}),
            ],
        )
        self.invoke(*cmd, code=6)
        self.assertFalse(self.writes())

    def test_note_verify_update_read_back(self):
        s = self.server
        s.role = "propose"
        data = self.invoke("note", TARGET, "已核对", "--rev", "7", "--reason", WHY)
        self.assertEqual(data["audit"]["rev"], 8)
        self.assertEqual(
            self.calls(),
            [
                ("get_asset", {"id": TARGET}),
                (
                    "record_note",
                    {"id": TARGET, "rev": 7, "reason": WHY, "body_md": "已核对", "kind": "运维笔记"},
                ),
                ("get_asset", {"id": "note:example"}),
                ("get_asset", {"id": TARGET}),
            ],
        )
        self.invoke("verify", TARGET, "--rev", "8", "--reason", WHY, code=3)
        self.assertEqual(len(self.writes()), 1)
        s.role = "write"
        data = self.invoke("verify", TARGET, "--rev", "8", "--reason", WHY)
        self.assertEqual(data["audit"]["rev"], 9)
        data = self.invoke(
            "update", TARGET, json.dumps(PATCH), "--rev", "9", "--reason", WHY, "--confirm", TARGET
        )
        self.assertEqual(data["audit"]["rev"], 10)
        self.assertEqual(self.writes(), [("update", {**EDIT, "rev": 9})])

    def test_delete_proposal_requires_exact_confirmation_and_review(self):
        data = self.invoke("call", "propose_change", json.dumps(REMOVE), "--confirm", TARGET)
        self.assertFalse(data["audit"]["applied"])
        self.assertEqual(data["audit"]["state"], "待确认")
        self.assertEqual(
            self.calls(),
            [
                ("get_asset", {"id": TARGET}),
                ("propose_change", {**REMOVE, "patch": {}}),
                ("get_asset", {"id": "change:example"}),
            ],
        )
        self.assertIn(TARGET, self.server.assets)

    def test_mismatched_identity_and_revision(self):
        s = self.server
        for override in ({"id": "service:other"}, {"type": "host"}, {"rev": True}, {"rev": 0}):
            s.assets[TARGET] = {"id": TARGET, "type": "service", "rev": 7, **override}
            self.invoke("call", "propose_change", json.dumps(EDIT), code=1)
            self.assertFalse(self.writes())
        s.assets[TARGET]["rev"] = 8
        self.invoke("call", "propose_change", json.dumps(EDIT), code=6)
        self.assertEqual(self.calls(), [("get_asset", {"id": TARGET})])

    def test_bad_readback_cannot_report_success(self):
        for override in (
            {"object_id": "host:other"},
            {"state": "已驳回"},
            {"action": "delete"},
            {"base_rev": 8},
        ):
            self.server.override = override
            self.invoke("call", "propose_change", json.dumps(EDIT), "--raw", code=1)
            self.assertEqual(len(self.writes()), 1)
        self.server.override = {"name": "其他"}
        self.invoke("call", "update", json.dumps(EDIT), "--confirm", TARGET, code=1)
        self.assertEqual(len(self.writes()), 1)

    def test_direct_status_must_match_both_receipt_and_readback(self):
        s = self.server
        for receipt, current, code in (
            ("停用", "停用", 1),
            ("停用", "在用", 1),
            ("在用", "停用", 1),
            ("在用", "在用", 0),
        ):
            with self.subTest(receipt=receipt, current=current):
                s.assets[TARGET]["rev"] = 7
                s.receipt, s.override = {"status": receipt}, {"status": current}
                args = {**EDIT, "patch": {"status": "active"}}
                data = self.invoke("call", "update", json.dumps(args), "--confirm", TARGET, code=code)
                self.assertEqual(self.writes(), [("update", args)])
                if code:
                    self.assertIsNone(data)
                else:
                    self.assertTrue(data["audit"]["applied"])

    def test_host_create_aliases_and_serialized_json(self):
        s = self.server
        s.hello["auth_scope"] = "write"
        for alias, canonical in (("nas", "NAS"), ("lxc", "LXC"), ("vm", "虚拟机"), ("virtual", "虚拟机")):
            with self.subTest(alias=alias):
                target = "host:" + alias
                fields = {
                    "kind": alias,
                    "location_id": "location:demo",
                    "net_role": "ap",
                    "resources_json": {"count": 2},
                }
                obj = {
                    "type": "host",
                    "id": target,
                    "name": "演示设备",
                    "fields": fields,
                    "confidence": "high",
                    "source": "manual",
                }
                actual = {**fields, "kind": canonical, "net_role": "AP"}
                s.receipt = {"fields": actual, "confidence": "高", "source": "人工"}
                s.override = {**s.receipt, "fields": {**actual, "resources_json": '{"count":2}'}}
                data = self.invoke("create", json.dumps(obj), "--confirm", target, "--reason", WHY)
                self.assertTrue(data["audit"]["applied"])
                self.assertEqual(self.writes(), [("create", {"object": obj, "reason": WHY, "base_rev": 0})])

    def test_kind_is_specific_to_asset_type(self):
        s = self.server
        for target, requested, observed, code in (
            ("service:demo", "vm", "虚拟机", 1),
            ("service:demo", "vm", "vm", 0),
            ("host:demo", "vm", "容器", 1),
            ("host:demo", "vm", "虚拟机", 0),
            ("location:demo", "room", "房间", 0),
            ("endpoint:demo", "direct", "内网直连", 0),
            ("location:demo", "room", "机柜", 1),
        ):
            with self.subTest(target=target, observed=observed):
                s.assets[target] = {"id": target, "type": target.partition(":")[0], "rev": 7}
                s.receipt = s.override = {"fields": {"kind": observed}}
                args = {**EDIT, "id": target, "patch": {"fields": {"kind": requested}}}
                self.invoke("call", "update", json.dumps(args), "--confirm", target, code=code)
                self.assertEqual(self.writes(), [("update", args)])

    def test_patch_kind_uses_only_verified_type_specific_schema(self):
        s = self.server
        target = "location:demo"
        s.assets[target] = {"id": target, "type": "location", "rev": 7}
        args = {**EDIT, "id": target, "patch": {"fields": {"kind": "room"}}}
        s.override = {"diff_json": {"fields": {"kind": "房间"}}}
        tools = {item["name"]: item["inputSchema"]["properties"] for item in s.tools}
        site = {"type": "string", "enum": ["room", "房间", "site", "站点", "desk", "桌面", "rack", "机柜"]}
        note = {
            "type": "string",
            "enum": ["运维笔记", "故障", "决策", "待办", "operations", "incident", "decision", "todo"],
        }
        tools["propose_change"]["object"]["oneOf"].append(
            {"properties": {"type": {"const": "location"}, "fields": {"properties": {"kind": site}}}}
        )
        for rule, code in ((note, 0), (site, 0), ({"type": "string", "enum": ["site"]}, 2)):
            tools["propose_change"]["patch"]["properties"] = {"fields": {"properties": {"kind": rule}}}
            self.invoke("call", "propose_change", json.dumps(args), code=code)
            self.assertEqual(len(self.writes()), int(code == 0))
        tools["propose_change"]["patch"]["properties"] = {"fields": {"properties": {"kind": note}}}
        s.hello["serverInfo"]["version"] = "v0.15.1"
        self.invoke("call", "propose_change", json.dumps(args), code=2)
        self.assertFalse(self.writes())

    def test_proposal_contradictory_receipt_stops_raw_output(self):
        s = self.server
        for receipt in ({"state": "已生效"}, {"action": "delete"}, {"applied": True}):
            with self.subTest(receipt=receipt):
                s.receipt = receipt
                self.assertIsNone(self.invoke("call", "propose_change", json.dumps(EDIT), "--raw", code=1))
                self.assertEqual(self.writes(), [("propose_change", EDIT)])

        s.receipt = {}
        s.text_override = json.dumps({"id": "change:example", "state": "已生效"})
        self.assertIsNone(self.invoke("call", "propose_change", json.dumps(EDIT), "--raw", code=1))
        self.assertEqual(self.writes(), [("propose_change", EDIT)])

    def test_proposal_diff_requires_the_exact_patch(self):
        s = self.server
        for diff in (
            None,
            "broken",
            "[]",
            '{"name":"错误","name":"演示服务"}',
            {"name": "别的服务"},
            {**PATCH, "status": "停用"},
            {},
        ):
            with self.subTest(diff=diff):
                s.override = {"diff_json": diff}
                self.assertIsNone(self.invoke("call", "propose_change", json.dumps(EDIT), "--raw", code=1))
                self.assertEqual(self.writes(), [("propose_change", EDIT)])
        args = {**EDIT, "patch": {"status": "active", "fields": {"owner": "demo"}}}
        for status, ok in (("在用", True), ("停用", False)):
            s.override = {"diff_json": json.dumps({"status": status, "fields": {"owner": "demo"}})}
            reply = self.bridge(("tools/call", {"name": "propose_change", "arguments": args}))[0]
            self.assertEqual(self.writes(), [("propose_change", args)])
            if ok:
                self.assertFalse(reply["result"]["audit"]["applied"])
            else:
                self.assertEqual(reply["error"]["code"], -32001)

    def test_proposal_create_allows_only_upstream_defaults_and_exact_values(self):
        s = self.server
        obj = {**NEW, "status": "planned"}
        stored = {
            **obj,
            "status": "计划中",
            "rev": 0,
            "source": "",
            "confidence": "",
            "aliases": None,
            "tags": None,
            "created_at": "0001-01-01T00:00:00Z",
            "updated_at": "0001-01-01T00:00:00Z",
            "created_by": "",
            "updated_by": "",
        }
        for changes in (
            {},
            {"id": TARGET},
            {"name": "其他"},
            {"source": "人工"},
            {"status": "停用"},
            {"fields": {"host_id": "host:other"}},
            {"rev": False},
        ):
            with self.subTest(changes=changes):
                s.override = {"diff_json": json.dumps({**stored, **changes})}
                data = self.invoke(
                    "propose-create", json.dumps(obj), "--reason", WHY, code=1 if changes else 0
                )
                self.assertEqual(len(self.writes()), 1)
                if changes:
                    self.assertIsNone(data)
                else:
                    self.assertFalse(data["audit"]["applied"])

    def test_ip_proposal_verifies_inferred_network(self):
        s = self.server
        fields = {"address": "192.0.2.8", "host_id": "host:demo", "assign": "static"}
        obj = {"type": "ip", "id": "ip:demo", "name": "示例地址", "fields": fields}
        network = "network:demo"
        stored = {**obj, "fields": {**fields, "assign": "静态", "network_id": network}}
        s.override = {"diff_json": json.dumps(stored)}
        for cidr, code in (("192.0.2.0/24", 0), ("198.51.100.0/24", 1)):
            s.assets[network] = {"type": "network", "id": network, "rev": 1, "fields": {"cidr": cidr}}
            self.invoke("propose-create", json.dumps(obj), "--reason", WHY, code=code)
            self.assertEqual(self.calls()[-1], ("get_asset", {"id": network}))
            self.assertEqual(len(self.writes()), 1)
        obj["fields"]["network_id"] = "network:other"
        self.invoke("propose-create", json.dumps(obj), "--reason", WHY, code=1)
        self.assertEqual(self.calls()[-1], ("get_asset", {"id": "change:example"}))
        self.assertEqual(len(self.writes()), 1)

    def test_note_requires_matching_category(self):
        s = self.server
        for requested, observed, code in (
            ("决策", "故障", 1),
            ("decision", "故障", 1),
            ("decision", "决策", 0),
            ("operations", "运维笔记", 0),
            ("incident", "故障", 0),
            ("todo", "待办", 0),
        ):
            with self.subTest(requested=requested, observed=observed):
                s.assets[TARGET]["rev"] = 7
                s.note = {"kind": observed}
                data = self.invoke(
                    "note", TARGET, "已核对", "--kind", requested, "--rev", "7", "--reason", WHY, code=code
                )
                self.assertEqual(len(self.writes()), 1)
                if code:
                    self.assertIsNone(data)
                else:
                    self.assertTrue(data["audit"]["applied"])

    def test_errors_and_no_automatic_replay(self):
        for problem, code in [
            (409, 6),
            (429, 6),
            (503, 1),
            (403, 3),
            (error("conflict"), 6),
            (error("forbidden"), 3),
            ({"code": -32003}, 3),
        ]:
            self.server.errors["update"] = problem
            self.invoke("call", "update", json.dumps(EDIT), "--confirm", TARGET, code=code)
            self.assertEqual(self.writes(), [("update", EDIT)])
        self.server.errors = {"initialize": 401}
        self.invoke("doctor", code=3)
        self.assertFalse(self.calls())

    def test_nested_redaction_raw_and_sse(self):
        s = self.server
        extra = uuid.uuid4().hex
        s.sse = True
        s.content = [
            {
                "body_md": "rbk_" + extra,
                "value": s.secret,
                "password": extra,
                "diff_json": json.dumps({"cookie": extra, "access_token": extra}),
            }
        ]
        raw = self.invoke("call", "search", '{"q":"demo"}', "--raw", "--compact")
        self.assertEqual(raw["jsonrpc"], "2.0")
        self.assertNotIn(extra, str(raw))
        self.assertIn("[REDACTED]", str(raw))

    def test_stdio_reuses_handshake_and_never_confirms_l2(self):
        requests = [
            ("initialize", {}),
            ("tools/list", {}),
            ("tools/call", {"name": "get_asset", "arguments": {"id": TARGET}}),
            ("tools/call", {"name": "propose_change", "arguments": EDIT}),
            ("tools/call", {"name": "propose_change", "arguments": REMOVE}),
            ("tools/call", {"name": "update", "arguments": EDIT}),
            ("tools/call", {"name": "delete"}),
        ]
        replies = self.bridge(*requests, options=("--confirm", TARGET))
        self.assertEqual([f[0] for f in self.server.frames].count("initialize"), 1)
        self.assertEqual([f[0] for f in self.server.frames].count("tools/list"), 1)
        self.assertFalse(replies[3]["result"]["audit"]["applied"])
        self.assertEqual(self.writes(), [("propose_change", EDIT)])
        self.assertEqual([r["error"]["code"] for r in replies[4:]], [-32004] * 3)
        preview = self.bridge(requests[4], options=("--dry-run",))
        self.assertEqual(json.loads(preview[0]["result"]["content"][0]["text"])["level"], "L2")
        self.assertFalse(self.server.frames)

    def test_bridge_ambiguous_json_and_explicit_delete_patch(self):
        line = (
            '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"propose_change",'
            '"arguments":{"action":"delete","action":"update","id":"service:demo","rev":7,'
            '"patch":{"name":"demo"},"reason":"inventory check"}}}'
        )
        replies = self.invoke("stdio", stdin=line)
        self.assertEqual(replies[0]["error"]["code"], -32004)
        self.assertFalse(self.server.frames)
        replies = self.bridge(
            ("tools/call", {"name": "propose_change", "arguments": {**REMOVE, "patch": {}}}),
            options=("--confirm", TARGET),
        )
        self.assertEqual(replies[0]["error"]["code"], -32004)
        self.assertFalse(self.server.frames)

    def test_duplicate_or_contradictory_asset_response_does_not_authorize(self):
        s = self.server
        for s.sse in (True, False):
            s.raw_asset = '{"type":"service","id":"service:demo","rev":8,"rev":7}'
            self.invoke("call", "propose_change", json.dumps(EDIT), code=4)
            self.assertFalse(self.writes())
            s.raw_asset = '{"type":"service","id":"service:demo","rev":7,"error":"failure"}'
            self.invoke("call", "propose_change", json.dumps(EDIT), code=1)
            self.assertFalse(self.writes())
        s.raw_asset = None
        s.errors["get_asset"] = {
            "isError": True,
            "code": "not_found",
            "structuredContent": {"code": "forbidden"},
        }
        self.invoke("propose-create", json.dumps(NEW), "--reason", WHY, code=1)
        self.assertFalse(self.writes())

    def test_stdio_permissions_and_redaction(self):
        s = self.server
        s.content = {"message": s.secret, "token": uuid.uuid4().hex}
        s.role = "read"
        replies = self.bridge(
            ("tools/call", {"name": "search", "arguments": {"q": "demo"}}),
            ("tools/call", {"name": "propose_change", "arguments": EDIT}),
        )
        self.assertNotIn(s.content["token"], str(replies))
        self.assertEqual(replies[1]["error"]["code"], -32003)
        self.assertEqual(self.writes(), [("propose_change", EDIT)])

    def test_file_profile_auth_bound_to_service(self):
        s = self.server
        profile = self.directory / "rollbook.lab.env"
        profile.write_text(
            f"ROLLBOOK_URL={self.url}\nROLLBOOK_API_KEY={s.secret}\nROLLBOOK_SCOPE=read\n", encoding="utf-8"
        )
        if os.name != "nt":
            profile.chmod(0o644)
            self.invoke("info", "--profile", "lab", code=2)
            self.assertFalse(s.frames)
            profile.chmod(0o600)
        self.assertEqual(self.invoke("--profile", "lab", "info")["local_limit"], "read")
        self.invoke("call", "propose_change", json.dumps(EDIT), "--profile", "lab", code=3)
        self.assertFalse(self.calls())
        self.invoke(
            "call",
            "propose_change",
            json.dumps({**EDIT, "reason": "记录 " + s.secret}),
            "--profile",
            "lab",
            "--dry-run",
            code=4,
        )
        self.assertFalse(s.frames)

    @unittest.skipIf(sys.version_info < (3, 10), "打包工具需要 Python 3.10+")
    def test_independent_python_without_go_cli(self):
        output = self.directory / "dist"
        subprocess.run(
            [sys.executable, "tools/package_release.py", "--skill", "rollbook", "--output", str(output)],
            cwd=ROOT,
            check=True,
            capture_output=True,
            timeout=60,
        )
        digest, filename = (output / "SHA256SUMS").read_text(encoding="utf-8").split()
        archive = output / filename
        self.assertEqual(digest, hashlib.sha256(archive.read_bytes()).hexdigest())
        script = "rollbook/scripts/rollbook_cli.py"
        with zipfile.ZipFile(archive) as bundle:
            self.assertEqual(
                set(bundle.namelist()), {script, "rollbook/SKILL.md", "rollbook/references/operations.md"}
            )
            bundle.extractall(self.directory)
        env = dict(os.environ, PATH=str(self.directory))
        for args in (
            ["version"],
            ["doctor"],
            ["get", TARGET],
            ["propose-delete", TARGET, "--rev", "7", "--reason", WHY, "--dry-run"],
        ):
            self.server.frames.clear()
            proc = subprocess.run(
                [self.python, "-I", "-S", "-X", "utf8", script, *args],
                env=env,
                cwd=self.directory,
                capture_output=True,
                timeout=20,
                check=False,
            )
            self.assertEqual(proc.returncode, 0)
            self.assertNotIn(self.server.secret.encode(), proc.stdout + proc.stderr)
            data = json.loads(proc.stdout)
            self.assertFalse(self.writes())
            if args[0] == "version":
                self.assertEqual(data["contract"], "nasvis-cli/v1")
            elif args[0] == "doctor":
                self.assertFalse(data["checks"][0]["available"])
                self.assertTrue(data["checks"][-1]["verified_read"])
            elif args[0] == "get":
                self.assertEqual(data["structuredContent"]["rev"], 7)
            else:
                self.assertEqual(data["level"], "L2")
                self.assertFalse(self.server.frames)
