"""使用合成数据和回环 MCP，核对每条出站请求及拦截位置。"""

import contextlib
import io
import json
import os
import sys
import tempfile
import threading
import unittest
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from services.moviepilot_mcp import MoviePilot


def tool(name, **args):
    return {"name": name, "arguments": args}


def api(op, **params):
    return tool("moviepilot_api", operation_id=op, **params)


def db(action, **params):
    return tool("database_operation", action=action, arguments=params)


def message(value):
    return {"content": [{"type": "text", "text": json.dumps(value)}]}


def transfer(preview):
    return api(
        "transfer.file",
        body={
            "preview": preview,
            "transfer_type": "copy",
            "fileitem": {"storage": "demo", "type": "file", "path": "/demo.mkv"},
        },
    )


def preview_data():
    return {
        "success": True,
        "data": {
            "summary": {"total": 1, "success": 1, "failed": 0},
            "items": [
                {
                    "source": "/demo.mkv",
                    "source_storage": "demo",
                    "success": True,
                    "target": "/library/demo.mkv",
                    "target_dir": "/library",
                }
            ],
        },
    }


def call_args(params):
    return ["call", params["name"], json.dumps(params["arguments"])]


def api_args(params):
    return [
        "api",
        params["arguments"]["operation_id"],
        json.dumps({k: v for k, v in params["arguments"].items() if k != "operation_id"}),
    ]


def catalog():
    branches = [
        {
            "properties": {"operation_id": {"const": name}, "query": {"$ref": "#/$defs/Page"}},
            "description": desc,
        }
        for name, desc in (
            ("transfer.history", "归位记录"),
            ("transfer.history.delete", "删除记录"),
            ("media.search", "媒体查询"),
            ("system.restart", "safe_read"),
        )
    ]
    return [
        {
            "name": "moviepilot_api",
            "inputSchema": {
                "oneOf": branches,
                "$defs": {"Page": {"type": "object"}, "Unused": {"type": "string"}},
            },
        },
        {
            "name": "mediaserver_operation",
            "inputSchema": {"properties": {"action": {"enum": ["libraries.list", "library.scan"]}}},
        },
        {"name": "query_doctor_report", "inputSchema": {"type": "object"}},
        {"name": "execute_command", "inputSchema": {"type": "object"}},
    ]


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def handle_rpc(self):
        server = self.server
        data = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))) or b"{}")
        kind = data.get("method", self.command)
        server.requests.append((kind, self.path, self.headers, data))
        if kind in ("notifications/initialized", "DELETE"):
            self.send_response(204)
            self.end_headers()
            return
        packet = {"jsonrpc": "2.0", "id": data["id"]}
        if kind == "initialize":
            result = {
                "protocolVersion": server.protocol,
                "serverInfo": {"version": "3.0"},
                "auth_scope": "read",
            }
        elif kind == "tools/list":
            result = {"tools": server.tools}
        else:
            result = server.responses.pop(0) if server.responses else message({"success": True})
        if isinstance(result, int):
            self.send_response(result)
            self.end_headers()
            self.wfile.write(server.secret.encode())
            return
        if isinstance(result, bytes):
            # 原样拼入响应字段，避免 Mock 先把重复键合并。
            body = json.dumps(packet)[:-1] + "," + result.decode() + "}"
        else:
            fields = {"error": result["rpc_error"]} if "rpc_error" in result else {"result": result}
            body = json.dumps({**packet, **fields})
        self.send_response(200)
        if kind == "initialize":
            self.send_header("Mcp-Session-Id", server.session)
        self.send_header("Content-Type", "text/event-stream" if server.sse else "application/json")
        self.end_headers()
        if server.sse:
            body = "data: " + body + ("" if server.sse == "eof" else "\n\n")
        self.wfile.write(body.encode())

    do_POST = do_DELETE = handle_rpc


class MoviePilotTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        cls.thread = threading.Thread(target=cls.server.serve_forever)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.thread.join()
        cls.server.server_close()

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.server.requests = []
        self.server.tools = catalog()
        self.server.protocol = "2025-11-25"
        self.server.responses = []
        self.server.sse = False
        self.server.session = uuid.uuid4().hex
        self.server.secret = uuid.uuid4().hex
        self.url = f"http://127.0.0.1:{self.server.server_port}/proxy"
        env = patch.dict(
            os.environ,
            {
                "NASVIS_CONFIG_DIR": tmp.name,
                "NO_PROXY": "*",
                "MP_URL": self.url,
                "MP_API_KEY": self.server.secret,
            },
            clear=True,
        )
        env.start()
        self.addCleanup(env.stop)

    def invoke(self, args, expected=0, stdin=""):
        out, err = io.StringIO(), io.StringIO()
        self.server.requests.clear()
        with (
            patch.object(sys, "stdin", io.StringIO(stdin)),
            contextlib.redirect_stdout(out),
            contextlib.redirect_stderr(err),
        ):
            code = MoviePilot().main(["--compact", *args])
        self.out, self.err = out.getvalue(), err.getvalue()
        for value in (self.server.secret, self.server.session):
            self.assertFalse(value in self.out + self.err)
        self.assertEqual(code, expected, self.err)
        if "stdio" in args:
            return [json.loads(line) for line in self.out.splitlines()]
        if expected and "doctor" not in args:
            self.assertFalse(self.out)
            self.assertTrue(self.err)
            return
        self.assertEqual(len(self.out.splitlines()), 1)
        return json.loads(self.out)

    def bridge(self, *calls, flags=()):
        lines = [
            json.dumps({"id": n, "jsonrpc": "2.0", "method": "tools/call", "params": params})
            for n, params in enumerate(calls)
        ]
        return self.invoke(["stdio", *flags], stdin="\n".join(lines))

    def calls(self):
        return [d["params"] for k, _, _, d in self.server.requests if k == "tools/call"]

    def test_local_doctor_version_and_missing_config(self):
        self.assertEqual(self.invoke(["version"])["contract"], "nasvis-cli/v1")
        self.assertFalse(self.invoke(["doctor"])["remediation"])
        self.invoke(["--profile", "absent", "info"], 2)
        for key in ("MP_URL", "MP_API_KEY"):
            with patch.dict(os.environ):
                del os.environ[key]
                self.assertTrue(self.invoke(["doctor"], 2)["remediation"])
                self.invoke(["directories"], 2)
        self.assertFalse(self.server.requests)

    def test_session_headers_sse_remote_diagnosis_and_cleanup(self):
        self.server.sse = True
        for suffix in ("", "/api/v1", "/api/v1/mcp/"):
            os.environ["MP_URL"] = self.url + suffix
            out = self.invoke(["doctor", "--remote"])
            self.assertTrue(all(c["ok"] for c in out["checks"]))
            self.assertEqual(self.calls(), [tool("query_doctor_report")])
            self.assertEqual(
                [r[0] for r in self.server.requests],
                ["initialize", "notifications/initialized", "tools/list", "tools/call", "DELETE"],
            )
            for method, path, headers, data in self.server.requests:
                self.assertEqual(path, "/proxy/api/v1/mcp")
                self.assertTrue(headers.get("X-API-KEY") == self.server.secret)
                self.assertTrue(headers.get("Authorization") == "Bearer " + self.server.secret)
                if method == "initialize":
                    self.assertEqual(data["params"]["protocolVersion"], "2025-11-25")
                    self.assertNotIn("Mcp-Session-Id", headers)
                else:
                    self.assertTrue(headers.get("Mcp-Session-Id") == self.server.session)
                    self.assertEqual(headers.get("MCP-Protocol-Version"), "2025-11-25")
        info = self.invoke(["info"])
        self.assertEqual((info["tool_count"], info["auth_scope"], info["server_version"]), (3, "read", "3.0"))

    def test_discovery_filters_and_schema(self):
        rows = self.invoke(["ops", "--prefix", "transfer.", "--search", "记录", "--effect", "safe_read"])
        self.assertEqual([r["name"] for r in rows], ["transfer.history"])
        self.assertEqual(self.invoke(["ops", "--level", "L2"])[0]["name"], "transfer.history.delete")
        self.assertEqual(self.invoke(["ops", "--prefix", "system."]), [])
        result = self.invoke(["describe", "transfer.history"])
        self.assertEqual(result["upstream"]["$defs"], {"Page": {"type": "object"}})
        self.assertEqual(result["level"], "L0")
        self.assertEqual(self.invoke(["describe", "libraries.list"])["tool"], "mediaserver_operation")
        tools = self.invoke(["tools", "--level", "L0", "--filter", "moviepilot"])
        self.assertEqual(tools[0]["levels"], {"transfer.history": "L0", "media.search": "L0"})
        self.assertNotIn("delete", json.dumps(tools))
        self.invoke(["describe", "system.restart"], 2)
        self.server.tools[0]["inputSchema"] = {"oneOf": [{}]}
        self.invoke(["ops"], 1)
        self.assertFalse(self.calls())

    def test_protocol_mismatch_stops_before_writes(self):
        self.server.protocol = "unknown"
        self.invoke(["mediaserver", "library.scan", "--server", "demo"], 1)
        self.assertEqual(
            [r[0] for r in self.server.requests], ["initialize", "notifications/initialized", "DELETE"]
        )

    def test_bridge_discovery_and_session_reuse(self):
        messages = [
            ("initialize", {"protocolVersion": "2025-11-25"}),
            ("tools/list", {}),
            ("tools/call", api("transfer.history")),
            ("tools/call", api("system.restart")),
        ]
        lines = [
            json.dumps({"id": i, "jsonrpc": "2.0", "method": method, "params": params})
            for i, (method, params) in enumerate(messages)
        ]
        replies = self.invoke(["stdio"], stdin="\n".join(lines))
        self.assertEqual(replies[0]["result"]["protocolVersion"], "2025-11-25")
        self.assertNotIn("system.restart", json.dumps(replies[1]))
        self.assertNotIn("execute_command", json.dumps(replies[1]))
        self.assertIn("result", replies[2])
        self.assertEqual(replies[3]["error"]["code"], -32004)
        self.assertEqual(self.calls(), [api("transfer.history")])
        self.assertEqual(
            [r[0] for r in self.server.requests],
            ["initialize", "notifications/initialized", "tools/list", "tools/call", "DELETE"],
        )

    def test_shortcuts(self):
        page = {"page": 1, "count": 20}
        for args, expected in [
            (["directories"], api("storage.settings", query=page)),
            (["libraries"], tool("mediaserver_operation", action="libraries.list", arguments={})),
            (
                ["ls", "/demo", "--storage", "sample"],
                api("storage.list", query=page, body={"path": "/demo", "storage": "sample"}),
            ),
            (["history"], api("transfer.history", query=page)),
            (["queue", "--count", "2"], api("transfer.queue", query={"page": 1, "count": 2})),
            (["search", "示例"], api("media.search", query={**page, "title": "示例"})),
            (["db-tables"], db("tables")),
            (["logs", "--tail", "3"], tool("read_log", logfile="moviepilot.log", tail=3)),
            (
                ["downloader", "tasks.list", '{"limit":5}'],
                tool("downloader_operation", action="tasks.list", arguments={"limit": 5}),
            ),
        ]:
            with self.subTest(args=args):
                self.invoke(args)
                self.assertEqual(self.calls(), [expected])

    def test_offline_change_plans(self):
        for args in [
            ["mediaserver", "library.scan", "--server", "demo"],
            ["downloader", "tasks.stop", '{"task_id":"abc"}', "--client", "demo"],
            ["downloader", "tasks.start", '{"task_id":"abc"}', "--client", "demo"],
            ["api", "subscription.add", "--body", '{"media_source":"tmdb","media_id":"1","type":"movie"}'],
            ["api", "subscription.update", "--body", '{"id":1,"quality":"demo"}'],
            [
                "api",
                "media.scrape",
                "--path-params",
                '{"storage":"demo"}',
                "--body",
                '{"storage":"demo","path":"/demo.mkv","type":"file"}',
            ],
            api_args(transfer(False)),
        ]:
            with self.subTest(args=args):
                plan = self.invoke([*args, "--dry-run"])
                self.assertEqual(plan["level"], "L1")
                self.assertTrue(plan["target"])
                self.assertFalse(self.server.requests)

    def test_previews_before_transfer_all_entrypoints(self):
        for entry in (api_args, call_args, None):
            with self.subTest(entry=entry):
                self.server.responses = [message(preview_data()), message({"success": True})]
                request = transfer(False)
                del request["arguments"]["body"]["transfer_type"]
                if entry:
                    self.invoke(entry(request))
                else:
                    self.assertIn("result", self.bridge(request)[0])
                self.assertEqual(self.calls(), [transfer(True), transfer(False)])
                self.assertEqual(
                    [r[0] for r in self.server.requests],
                    ["initialize", "notifications/initialized", "tools/call", "tools/call", "DELETE"],
                )
        self.server.responses = [message(preview_data())]
        self.invoke(api_args(transfer(True)))
        self.assertEqual(self.calls(), [transfer(True)])

    def test_bad_transfer_preview_never_writes(self):
        wrong = preview_data()
        wrong["data"]["items"][0]["source"] = "/wrong.mkv"
        other_storage = preview_data()
        other_storage["data"]["items"][0]["source_storage"] = "other"
        failed = preview_data()
        failed["data"]["summary"]["failed"] = 1
        for response, code in [
            (message({"success": False}), 1),
            (message({"success": True}), 4),
            (message(wrong), 4),
            (message(other_storage), 4),
            (message(failed), 4),
            (message({**preview_data(), "execution_outcome": "unknown"}), 1),
            (message({**preview_data(), "tool_result_truncated": True}), 4),
            ({"content": [{"type": "text", "text": "ok"}]}, 4),
            ({"isError": True, **message(preview_data())}, 1),
        ]:
            self.server.responses = [response]
            self.invoke([*call_args(transfer(False)), "--raw"], code)
            self.assertEqual(self.calls(), [transfer(True)])
            self.assertEqual(self.server.requests[-1][0], "DELETE")

    def test_transfer_identity_target_and_skip_on_every_entry(self):
        request = transfer(False)
        body = request["arguments"]["body"]
        source = body["fileitem"]
        source.update(fileid="f1", drive_id="d1")
        body.update(
            target_path="/library",
            target_storage="out",
            media_source="tmdb",
            media_id="7",
            season=1,
            type_name="tv",
        )
        preview = api("transfer.file", body={**body, "preview": True})
        for change in [
            {"source_item": {**source, "fileid": "f2"}},
            {"source_item": {**source, "drive_id": "d2"}},
            {"source_item": {**source, "path": "/other.mkv"}},
            {"source_item": {**source, "type": "dir"}},
            {"source_item": None},
            {"target": "/library-other/demo.mkv"},
            {"target": "/library/../other/demo.mkv"},
            {"target_dir": "/other"},
            {"target_storage": "other"},
            {"target": None},
            {"season": 2},
            {"media_id": "8"},
            {"type": "电影"},
            {"overwrite_skipped": True},
            {"failure_stage": "conflict"},
            {},
        ]:
            for entry in (api_args, call_args, None):
                with self.subTest(change=change, entry=entry):
                    data = preview_data()
                    item = data["data"]["items"][0]
                    item.update(
                        source_item=source, target_storage="out", season=1, media_id="7", type="电视剧"
                    )
                    item.update(change)
                    self.server.responses = [message(data)]
                    if entry:
                        self.invoke(entry(request), 4 if change else 0)
                    else:
                        reply = self.bridge(request)[0]
                        if change:
                            self.assertEqual(reply["error"]["code"], -32004)
                        else:
                            self.assertIn("result", reply)
                    self.assertEqual(self.calls(), [preview] if change else [preview, request])

    def test_history_confirmation_includes_file_flags_and_id(self):
        for flags, target in [
            ({}, "history:7"),
            ({"deletesrc": True}, "history:7:src"),
            ({"deletedest": True}, "history:7:dest"),
            ({"deletedest": True, "deletesrc": True}, "history:7:src:dest"),
        ]:
            request = api("transfer.history.delete", query=flags, body={"id": 7})
            plan = self.invoke(["--dry-run", *api_args(request)])
            self.assertEqual((plan["level"], plan["target"]), ("L2", target))
            self.assertFalse(self.server.requests)
            for args in [api_args(request), call_args(request)]:
                self.invoke(args, 4)
                self.assertFalse(self.server.requests)
                self.invoke([*args, "--confirm", "history:7" if flags else "history:8"], 4)
                self.assertFalse(self.server.requests)
            self.assertEqual(self.bridge(request, flags=["--confirm", target])[0]["error"]["code"], -32004)
            self.assertFalse(self.server.requests)
            self.invoke([*api_args(request), "--confirm", target])
            self.assertEqual(self.calls(), [request])

    def test_task_and_storage_delete(self):
        args = ["downloader", "tasks.delete", "--client", "demo", '{"task_id":"abc","delete_files":true}']
        self.invoke([*args, "--confirm", "demo:abc:task"], 4)
        self.assertFalse(self.server.requests)
        self.invoke([*args, "--confirm", "demo:abc:files"])
        self.assertEqual(
            self.calls(),
            [
                tool(
                    "downloader_operation",
                    action="tasks.delete",
                    client="demo",
                    arguments={"task_id": "abc", "delete_files": True},
                )
            ],
        )
        request = api("storage.delete", body={"storage": "demo", "path": "/a.mkv", "type": "file"})
        plan = self.invoke(["--dry-run", *call_args(request)])
        self.assertEqual(plan["level"], "L2")
        self.assertFalse(self.server.requests)
        self.server.responses = [message({"success": True, "data": [request["arguments"]["body"]]})]
        self.invoke([*api_args(request), "--confirm", plan["target"]])
        self.assertEqual(
            self.calls(),
            [
                api(
                    "storage.list",
                    body={"storage": "demo", "path": "/", "type": "dir"},
                    query={"keyword": "a.mkv"},
                ),
                request,
            ],
        )
        request["arguments"]["body"]["path"] = "/b.mkv"
        self.invoke([*api_args(request), "--confirm", plan["target"]], 4)
        self.assertFalse(self.server.requests)

    def deletion_case(self):
        item = {"storage": "demo", "type": "file", "path": "/demo/example", "fileid": "f1", "drive_id": "d1"}
        request = api("storage.delete", body=item)
        lookup = api(
            "storage.list",
            body={"storage": "demo", "type": "dir", "path": "/demo", "drive_id": "d1"},
            query={"keyword": "example"},
        )
        target = self.invoke(["--dry-run", *api_args(request)])["target"]
        self.assertFalse(self.server.requests)
        return request, lookup, target

    def test_storage_delete_requires_unique_verified_file(self):
        request, lookup, target = self.deletion_case()
        item = request["arguments"]["body"]
        self.invoke(api_args(request), 4)
        self.assertFalse(self.server.requests)
        for entry in (api_args, call_args):
            for data in [
                [],
                [item, item],
                [{**item, "type": "dir"}],
                [{**item, "storage": "other"}],
                [{**item, "path": "/other"}],
                [{**item, "drive_id": "d2"}],
                [{**item, "fileid": "f2"}],
                [{k: v for k, v in item.items() if k != "fileid"}],
                None,
            ]:
                self.server.responses = [message({"success": True, "data": data})]
                self.invoke([*entry(request), "--confirm", target], 4)
                self.assertEqual(self.calls(), [lookup])
            for response, code in [
                (message({"success": True, "data": [item], "tool_result_truncated": True}), 4),
                (message({"success": True, "data": [item], "collection": {"total_count": 2}}), 4),
                (message({"success": False}), 1),
                (403, 3),
            ]:
                self.server.responses = [response]
                self.invoke([*entry(request), "--confirm", target], code)
                self.assertEqual(self.calls(), [lookup])
            for outcome, code in [(503, 1), (message({"success": True}), 0)]:
                self.server.responses = [message({"success": True, "data": [item]}), outcome]
                self.invoke([*entry(request), "--confirm", target], code)
                self.assertEqual(self.calls(), [lookup, request])

    def test_duplicate_preflight_fields_never_write(self):
        request, lookup, target = self.deletion_case()
        listing = {"success": True, "data": [request["arguments"]["body"]]}
        delete_args = [*api_args(request), "--confirm", target]
        preview = transfer(True)
        for args, expected, data, good, bad in (
            (delete_args, lookup, listing, '"fileid": "f1"', '"fileid": "f2"'),
            (call_args(transfer(False)), preview, preview_data(), '"source": "/demo.mkv"', '"source": "/other.mkv"'),
        ):
            for pair in (bad + "," + good, good + "," + bad):
                raw = json.dumps(data).replace(good, pair)
                self.assertIn(pair, raw)
                for response in (
                    {"content": [{"type": "text", "text": raw}]},
                    ('"result":{"structuredContent":' + raw + "}").encode(),
                ):
                    for sse in (False, True, "eof"):
                        with self.subTest(pair=pair, structured=isinstance(response, bytes), sse=sse):
                            self.server.sse = sse
                            self.server.responses = [response]
                            self.invoke(args, 4)
                            self.assertEqual(self.calls(), [expected])
            for sse in (False, True, "eof"):
                with self.subTest(outer=good, sse=sse):
                    self.server.sse = sse
                    self.server.responses = [b'"result":{},"result":' + json.dumps(message(data)).encode()]
                    self.invoke(args, 4)
                    self.assertEqual(self.calls(), [expected])

    def test_listing_counts_require_integer_one(self):
        request, lookup, target = self.deletion_case()
        args = [*call_args(request), "--confirm", target]
        listing = {"success": True, "data": [request["arguments"]["body"]]}
        counts = {"total_count": 1, "result_count": 1}
        for sse in (False, True, "eof"):
            self.server.sse = sse
            for key in ("total_count", "result_count"):
                for value in (True, 1.0, "1", None, 0, 2):
                    with self.subTest(key=key, value=value, sse=sse):
                        self.server.responses = [message({**listing, "collection": {key: value}})]
                        self.invoke(args, 4)
                        self.assertEqual(self.calls(), [lookup])
                self.server.responses = [message({**listing, "collection": counts, key: True})]
                self.invoke(args, 4)
                self.assertEqual(self.calls(), [lookup])
            self.server.responses = [{"structuredContent": {**listing, "collection": counts}}]
            self.invoke(args)
            self.assertEqual(self.calls(), [lookup, request])

    def test_duplicate_keys_do_not_fall_back_to_log_text(self):
        for text, code in (('{"data":[{"id":1,"id":1}]}', 4), ("[INFO] demo", 0)):
            self.server.responses = [{"content": [{"type": "text", "text": text}]}]
            result = self.invoke(["logs"], code)
            if not code:
                self.assertEqual(result["content"][0]["text"], text)

    def test_forbidden_arguments_and_schema_bypass(self):
        bad = [
            api("storage.list", body={"path": "/demo", "show_secrets": False}),
            api("media.search", query={"title": "demo"}, method="DELETE"),
            api("system.restart"),
            api("transfer.file", body={**transfer(False)["arguments"]["body"], "reorganize": True}),
            api("transfer.file", body={**transfer(False)["arguments"]["body"], "transfer_type": "move"}),
            api("storage.delete", body={"storage": "demo", "path": "/", "type": "file"}),
            api("storage.delete", body={"storage": "demo", "path": "/a/../b", "type": "file"}),
            api("transfer.history.delete", body={"id": 7, "deletesrc": True}),
            db("query", sql="SELECT 1", show_secrets=True),
            db("query", sql="SELECT 1", write=True),
            db("query", file="demo.sql"),
            tool("read_log", logfile="../demo.log"),
            tool("execute_command", command="demo"),
            tool("downloader_operation", client="demo", action="tasks.delete", arguments={"task_id": "all"}),
            tool(
                "mediaserver_operation", server="demo", action="libraries.list", arguments={"token": "demo"}
            ),
        ]
        for params in bad:
            with self.subTest(params=params):
                self.invoke(call_args(params), 4)
                self.assertFalse(self.server.requests)
                if params["name"] == "moviepilot_api":
                    self.invoke(api_args(params), 4)
                    self.assertFalse(self.server.requests)
        replies = self.bridge(*bad)
        self.assertEqual([row["error"]["code"] for row in replies], [-32004] * len(bad))
        self.assertFalse(self.server.requests)
        for args in [
            ["call", "moviepilot_api", "[]"],
            ["api", "transfer.history.delete", "--body", '{"id":true}'],
            ["api", "transfer.history.delete", "--body", '{"id":1}', "--query", '{"deletesrc":"false"}'],
            ["api", "transfer.file", "--body", '{"preview":false}'],
            ["downloader", "tasks.start", '{"task_id":"abc"}'],
            ["logs", "--tail", "999"],
        ]:
            self.invoke(args, 2)
            self.assertFalse(self.server.requests)
        self.invoke(["api", "media.search", '{"operation_id":"storage.delete"}'], 4)
        self.invoke(["db", "SELECT 1", "--show-secrets"], 4)
        self.invoke(["downloader", "tasks.list", '{"delete_files":true}'], 4)
        self.assertFalse(self.server.requests)

    def test_read_sql_subset_and_mixed_statements(self):
        for sql in (
            "SELECT 1",
            "SELECT COUNT(*) AS total FROM downloadhistory",
            "SELECT id,title FROM transferhistory WHERE status = 0 ORDER BY id DESC LIMIT 10;",
        ):
            self.invoke(["db", sql])
            self.assertEqual(self.calls(), [db("query", sql=sql, limit=100)])
        for sql in [
            "UPDATE subscribe SET state='R' WHERE id=3",
            "SELECT 1; DELETE FROM subscribe",
            "SELECT 1; /*demo*/ SELECT 1",
            "SELECT 1 -- demo",
            "SELECT id FROM systemconfig",
            "WITH x AS (SELECT 1) SELECT 1",
            "SELECT load_extension('demo')",
            "SELECT * FROM subscribe",
            "SELECT id FROM subscribe INTO OUTFILE 'demo'",
            "SELECT id FROM subscribe LIMIT 201",
            "SELECT id FROM subscribe UNION SELECT id FROM site",
            "PRAGMA user_version",
        ]:
            with self.subTest(sql=sql):
                self.invoke(["db", sql], 4)
                self.assertFalse(self.server.requests)
                self.invoke(call_args(db("query", sql=sql)), 4)
                self.assertFalse(self.server.requests)
                self.assertIn("error", self.bridge(db("query", sql=sql))[0])
                self.assertFalse(self.server.requests)

    def test_database_write_requires_both_gates(self):
        sql = "UPDATE subscribe SET state='R' WHERE id=3"
        request = db("write", sql=sql)
        for args in (["db", sql], call_args(request)):
            for flags in ([], ["--write"], ["--confirm", "DB-WRITE"], ["--write", "--confirm", "wrong"]):
                self.invoke([*args, *flags], 4)
                self.assertFalse(self.server.requests)
            plan = self.invoke([*args, "--write", "--dry-run"])
            self.assertEqual((plan["level"], plan["target"]), ("L2", "DB-WRITE"))
            self.assertFalse(self.server.requests)
            self.invoke([*args, "--write", "--confirm", "DB-WRITE"])
            self.assertEqual(self.calls(), [request])
        for unsafe in (sql + "; DELETE FROM subscribe", "UPDATE subscribe SET state='R'", "DROP TABLE site"):
            self.invoke(["db", unsafe, "--write", "--confirm", "DB-WRITE"], 4)
            self.assertFalse(self.server.requests)
        self.assertIn("error", self.bridge(request, flags=["--confirm", "DB-WRITE"])[0])
        self.assertFalse(self.server.requests)

    def test_only_one_write_on_failure_and_permission_mapping(self):
        for response, code in [
            (503, 1),
            (403, 3),
            (429, 6),
            ({"rpc_error": {"code": -32003}}, 3),
            ({"isError": True, **message({"error": "insufficient_scope"})}, 3),
            (message({"success": False, "error": "permission_denied"}), 3),
            (message({"success": False, "error": "invalid_input"}), 2),
            (message({"success": False, "error": "conflict"}), 6),
        ]:
            self.server.responses = [response]
            self.invoke(["mediaserver", "library.scan", "--server", "demo"], code)
            self.assertEqual(
                self.calls(),
                [tool("mediaserver_operation", action="library.scan", arguments={}, server="demo")],
            )
            self.assertEqual(self.server.requests[-1][0], "DELETE")
        self.server.responses = [message(preview_data()), 503]
        self.invoke(api_args(transfer(False)), 1)
        self.assertEqual(self.calls(), [transfer(True), transfer(False)])
        self.server.responses = [403]
        self.assertTrue(self.invoke(["doctor", "--remote"], 3)["remediation"])

    def test_raw_logs_bridge_and_sensitive_arguments(self):
        extra = uuid.uuid4().hex
        response = message(
            {
                "api_key": extra,
                "log": self.server.secret,
                "nested": {"cookie": extra},
                "details": "session " + self.server.session,
                "line": "mpm_" + extra,
            }
        )
        self.server.responses = [response, response]
        raw = self.invoke(["--raw", "logs"])
        self.assertIn("jsonrpc", raw)
        self.assertNotIn(extra, json.dumps(raw))
        rows = self.bridge(tool("read_log", logfile="moviepilot.log"), api("transfer.history"))
        self.assertNotIn(extra, json.dumps(rows))
        self.assertEqual(
            [r[0] for r in self.server.requests],
            ["initialize", "notifications/initialized", "tools/call", "tools/call", "DELETE"],
        )
        self.invoke(["search", "Bearer " + extra, "--dry-run"], 4)
        self.assertFalse(self.server.requests)
        preview = self.bridge(transfer(False), flags=["--dry-run"])[0]
        self.assertIn("L1", preview["result"]["content"][0]["text"])
        self.assertFalse(self.server.requests)

    def test_cookie_in_logs_raw_and_bridge(self):
        line = "Cookie: first=DEMO_FIRST; sid=DEMO_SECOND\nnext event"
        for response in (message({"line": line}), {"content": [{"type": "text", "text": line}]}):
            for entry in ("logs", "raw", "stdio"):
                with self.subTest(entry=entry, response=response):
                    self.server.responses = [response]
                    if entry == "stdio":
                        result = self.bridge(tool("read_log", logfile="moviepilot.log"))[0]["result"]
                    elif entry == "raw":
                        result = self.invoke(["logs", "--raw"])["result"]
                    else:
                        result = self.invoke(["logs"])
                    self.assertEqual([call["name"] for call in self.calls()], ["read_log"])
                    text = result["content"][0]["text"]
                    for stream in (self.out, self.err, text):
                        self.assertNotIn("DEMO_FIRST", stream)
                        self.assertNotIn("DEMO_SECOND", stream)
                    self.assertIn("[REDACTED]", text)
                    self.assertIn("next event", text)

    def test_personal_key_next_to_chinese_is_redacted(self):
        secret = uuid.uuid4().hex
        text = "个人密钥是" + "mpm_" + secret + "已停用"
        for response in [message({"line": text}), {"content": [{"type": "text", "text": text}]}]:
            self.server.responses = [response] * 3
            for result in (
                self.invoke(["logs"]),
                self.invoke(["logs", "--raw"]),
                self.bridge(tool("read_log", logfile="moviepilot.log")),
            ):
                output = json.dumps(result, ensure_ascii=False)
                self.assertFalse(secret in output)
                self.assertIn("个人密钥是[REDACTED]已停用", output)

    def test_permission_errors_in_business_and_mcp_results(self):
        request = api("subscription.update", body={"id": 7, "search_interval": 12})
        for response in [
            message({"error": "api_error", "status_code": 403, "message": self.server.secret}),
            message({"success": False, "error": "api_error", "status_code": 401}),
            {"isError": True, **message({"error": "api_error", "status_code": 403})},
            {
                "isError": True,
                "content": [
                    {
                        "type": "text",
                        "text": "全局 API_TOKEN 当前在 MCP 入口已禁用写操作和敏感读取，" + self.server.secret,
                    }
                ],
            },
        ]:
            for sse in (False, True):
                self.server.sse = sse
                self.server.responses = [response] * 3
                for args in (api_args(request), [*call_args(request), "--raw"]):
                    self.invoke(args, 3)
                    self.assertEqual(self.calls(), [request])
                self.assertEqual(self.bridge(request)[0]["error"]["code"], -32003)
                self.assertEqual(self.calls(), [request])


if __name__ == "__main__":
    unittest.main()
