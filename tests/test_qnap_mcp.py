"""QNAP 协议回归，只连接回环 Mock，按实际 HTTP 帧检查闸门。"""

import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest
import uuid
from http.server import ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

from test_common import ROOT, Handler

from services.qnap_mcp import QnapService

JOB_ID = {"job_id": "task-7"}
PROTOCOL = "2025-03-26"
TOOLS = (
    "list_storages",
    "list_disks",
    "list_shared_folder",
    "get_system_info",
    "hbs_list_jobs",
    "hbs_list_accounts",
    "hbs_get_job",
    "list_files",
    "list_event_logs",
    "list_access_logs",
    "appcenter_list_apps",
    "get_securitycenter_report",
    "hbs_start_job",
    "hbs_stop_job",
    "securitycheckup_scan",
    "malware_scan",
    "hbs_create_backup_job",
    "hbs_create_sync_job",
    "hbs_modify_job",
    "generate_share_link",
    "set_security_policy",
    "create_user",
    "new_tool",
)
FIELDS = {
    "hbs_get_job": ("job_id",),
    "hbs_start_job": ("job_id",),
    "hbs_stop_job": ("job_id",),
    "hbs_create_sync_job": ("job_name", "source_path", "destination_path", "delete_extra_files"),
    "hbs_create_backup_job": ("job_name", "source_path", "destination_path"),
    "hbs_modify_job": ("job_id", "delete_extra_files"),
    "generate_share_link": ("path", "expiry_days"),
    "set_security_policy": ("policy", "enabled"),
}


def as_text(record):
    return {"content": [{"type": "text", "text": json.dumps(record)}]}


class QnapHandler(Handler):
    def reply_raw_result(self, request_id, raw_result):
        # 直接拼接原始 JSON，不能先用字典构造带重复键的测试数据。
        body = f'{{"jsonrpc":"2.0","id":{request_id},"result":{raw_result}}}'
        self.send_response(200)
        if self.server.sse:
            self.send_header("Content-Type", "text/event-stream; charset=utf-8")
            body = 'data: {"method":"notice"}\n\ndata: ' + body.replace(',"result"', ',\ndata: "result"')
            body += "\n\n"
        else:
            self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(body.encode("utf-8"))

    def serve_rpc(self):
        server = self.server
        request = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))) or b"{}")
        method = request.get("method", self.command)
        params = request.get("params", {})
        server.frames.append((method, self.path, self.headers, params))
        headers = {}
        if method in ("notifications/initialized", "DELETE"):
            self.reply(202)
            return
        if method == "initialize":
            if server.session:
                headers["Mcp-Session-Id"] = server.session
            result = {
                "protocolVersion": server.protocol,
                "serverInfo": {"version": "demo"},
                "auth_scope": "test",
                "capabilities": {"tools": {}},
            }
        elif method == "tools/list":
            result = {"tools": server.tools}
        elif params["name"] in server.raw_results:
            self.reply_raw_result(request["id"], server.raw_results[params["name"]])
            return
        else:
            result = server.results.get(params["name"], as_text({"ok": True}))

        packet = {"jsonrpc": "2.0", "id": request["id"], "result": result}
        error = server.errors.get(params.get("name", method))
        if isinstance(error, int):
            self.reply(error, {"message": server.secret})
            return
        if error:
            packet.pop("result")
            packet["error"] = error
        self.reply(200, packet, headers, server.sse)

    do_POST = do_DELETE = serve_rpc


class QnapTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), QnapHandler)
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
        self.directory = Path(tmp.name)
        s = self.server
        s.frames, s.results, s.errors, s.raw_results = [], {}, {}, {}
        s.tools = [
            {
                "name": name,
                "inputSchema": {"type": "object", "properties": {k: {} for k in FIELDS.get(name, ())}},
            }
            for name in TOOLS
        ]
        s.session, s.secret = uuid.uuid4().hex, uuid.uuid4().hex
        s.protocol, s.sse = PROTOCOL, False
        self.interpreter = os.environ.get("NASVIS_TEST_PYTHON", sys.executable)
        env = {k: os.environ[k] for k in ("SystemRoot", "WINDIR", "PATH") if k in os.environ}
        self.url = f"http://127.0.0.1:{s.server_port}"
        env.update(NASVIS_CONFIG_DIR=tmp.name, NO_PROXY="*", QNAP_URL=self.url, QNAP_API_KEY=s.secret)
        local = patch.dict(os.environ, env, clear=True)
        local.start()
        self.addCleanup(local.stop)
        self.cli = QnapService()

    def invoke(self, *argv, code=0, stdin=""):
        self.server.frames.clear()
        out, err = io.StringIO(), io.StringIO()
        with (
            contextlib.redirect_stdout(out),
            contextlib.redirect_stderr(err),
            patch("sys.stdin", io.StringIO(stdin)),
        ):
            actual = self.cli.main(list(argv))
        self.stdout, self.stderr = out.getvalue(), err.getvalue()
        for secret in (self.server.secret, self.server.session):
            if secret:
                self.assertNotIn(secret, self.stdout + self.stderr)
        self.assertEqual(code, actual, self.stderr)
        if "--compact" in argv:
            self.assertLessEqual(len(self.stdout.splitlines()), 1)
        if "stdio" in argv:
            return [json.loads(line) for line in self.stdout.splitlines()]
        return json.loads(self.stdout) if self.stdout else None

    def call(self, name, arguments, *flags, code=0):
        return self.invoke("call", name, json.dumps(arguments), *flags, code=code)

    def calls(self):
        return [(p["name"], p["arguments"]) for m, _, _, p in self.server.frames if m == "tools/call"]

    def bridge(self, requests, *flags):
        lines = [
            json.dumps({"jsonrpc": "2.0", "id": num, "method": method, "params": params})
            for num, (method, params) in enumerate(requests)
        ]
        return self.invoke("stdio", *flags, stdin="\n".join(lines))

    def test_stateful_handshake_bearer_sse_and_cleanup(self):
        self.server.sse = True
        os.environ["QNAP_URL"] = self.url + "/gateway/mcp/"
        info = self.invoke("--compact", "info")
        self.assertEqual(
            (info["server_version"], info["auth_scope"], info["protocol_version"]), ("demo", "test", PROTOCOL)
        )
        self.assertEqual(info["tool_count"], len(TOOLS) - 2)
        frames = self.server.frames
        self.assertEqual(
            [m for m, *_ in frames], ["initialize", "notifications/initialized", "tools/list", "DELETE"]
        )
        self.assertEqual(frames[0][-1]["protocolVersion"], PROTOCOL)
        for name, path, headers, _ in frames:
            self.assertEqual(path, "/gateway/mcp")
            self.assertEqual(headers["Authorization"], "Bearer " + self.server.secret)
            if name != "initialize":
                self.assertEqual(headers["Mcp-Session-Id"], self.server.session)
                self.assertEqual(headers["MCP-Protocol-Version"], PROTOCOL)
        self.assertTrue(all(c["ok"] for c in self.invoke("doctor")["checks"]))

    def test_invalid_session_protocol_and_schema(self):
        self.server.protocol = "unknown"
        self.invoke("storages", code=1)
        self.assertFalse(self.calls())
        self.server.protocol = PROTOCOL
        self.server.session = None
        self.invoke("storages", code=1)
        self.assertFalse(self.calls())
        self.server.session = uuid.uuid4().hex
        self.server.tools[0]["inputSchema"] = []
        self.invoke("storages", code=1)
        self.assertFalse(self.calls())

    def test_profile_isolation_and_credentials(self):
        for profile in ("missing", "mcp", ""):
            self.invoke("--profile", profile, "sysinfo", code=2)
            self.assertFalse(self.server.frames)
        self.invoke("--url", "https://other.example.invalid", "sysinfo", code=2)
        self.assertFalse(self.server.frames)
        self.invoke("--profile", "missing", "--dry-run", "call", "malware_scan", code=2)
        self.assertFalse(self.server.frames)
        path = self.directory / "qnap.lab.env"
        path.write_text(f"QNAP_URL={self.url}/lab\nQNAP_API_KEY=REPLACE_ME\n", encoding="utf-8")
        path.chmod(0o600)
        self.invoke("sysinfo", "--profile", "lab")
        for _, route, headers, _ in self.server.frames:
            self.assertEqual(route, "/lab/mcp")
            self.assertEqual(headers["Authorization"], "Bearer REPLACE_ME")
        os.environ.pop("QNAP_API_KEY")
        self.assertTrue(self.invoke("doctor", code=2)["remediation"])
        self.assertFalse(self.server.frames)
        os.environ["QNAP_MCP_KEY"] = self.server.secret
        os.environ["QNAP_MCP_URL"] = os.environ.pop("QNAP_URL")
        self.invoke("sysinfo")

    def test_read_shortcuts_and_untrusted_hints(self):
        cases = (
            (["storages"], "list_storages", {}),
            (
                ["disks", "--health", "--attrs"],
                "list_disks",
                {"include_health": True, "include_attributes": True},
            ),
            (["shares", "--detailed"], "list_shared_folder", {"detailed": True}),
            (["sysinfo"], "get_system_info", {}),
            (
                ["hbs-jobs", "--type", "sync", "--resolve-accounts"],
                "hbs_list_jobs",
                {"type": "sync", "resolve_accounts": True},
            ),
            (["hbs-accounts"], "hbs_list_accounts", {}),
            (["files", "demo"], "list_files", {"path": "demo", "limit": 50, "offset": 0}),
            (["logs"], "list_event_logs", {"limit": 50, "offset": 0}),
            (["logs", "--kind", "access", "--limit", "2"], "list_access_logs", {"limit": 2, "offset": 0}),
            (["apps"], "appcenter_list_apps", {}),
            (["security-report"], "get_securitycenter_report", {}),
        )
        for tool in self.server.tools:
            tool["annotations"] = {"destructiveHint": True}
        for args, name, expected in cases:
            with self.subTest(command=name):
                self.invoke(*args)
                self.assertEqual(self.calls(), [(name, expected)])
        listed = self.invoke("tools", "--filter", "storages", "--level", "L0", "--json")
        self.assertEqual([t["name"] for t in listed], ["list_storages"])
        self.assertEqual(self.invoke("describe", "hbs_modify_job")["level"], "L2")
        for tool in self.server.tools:
            tool.pop("annotations")
        self.call("list_storages", {})
        self.assertEqual(self.calls(), [("list_storages", {})])
        self.assertEqual(self.invoke("describe", "malware_scan")["level"], "L1")

    def test_schema_and_scope(self):
        self.server.tools = [{"name": "hbs_stop_job", "inputSchema": {"type": "object"}}]
        self.call("hbs_stop_job", JOB_ID, code=2)
        self.assertFalse(self.calls())
        schema = {
            "type": "object",
            "properties": {"scope": {"type": "string"}},
            "required": ["scope"],
            "$defs": {},
        }
        self.server.tools = [{"name": "malware_scan", "inputSchema": schema}]
        self.assertEqual(self.invoke("describe", "malware_scan")["inputSchema"], schema)
        self.call("malware_scan", {}, code=2)
        self.assertFalse(self.calls())
        self.invoke("sysinfo", code=3)
        self.assertFalse(self.calls())
        self.server.tools = []
        self.assertTrue(self.invoke("doctor", code=3)["remediation"])
        self.server.errors["initialize"] = 401
        self.invoke("doctor", code=3)
        self.assertFalse(self.calls())
        self.server.errors = {"tools/list": 403}
        self.invoke("tools", code=3)
        self.assertFalse(self.calls())

    def test_no_go_and_invalid_arguments_never_connect(self):
        for name in ("new_tool", "create_user", "set_acl", "hbs_delete_job", "set_password"):
            self.call(name, {}, "--confirm", "any", "--raw", code=4)
            self.assertFalse(self.server.frames)
        for name, args in (
            ("list_files", {"path": "demo", "delete": True}),
            ("list_event_logs", {"limit": True}),
            ("hbs_start_job", {"job_id": "../bad"}),
            ("hbs_start_job", {**JOB_ID, "delete_extra_files": False}),
            ("generate_share_link", {"path": "/"}),
            ("generate_share_link", {"path": "demo/%2e%2e"}),
            ("set_security_policy", {"policy": "grant_admin", "enabled": True}),
            ("hbs_modify_job", JOB_ID),
            ("hbs_create_sync_job", {"job_name": "   "}),
        ):
            self.call(name, args, "--dry-run", code=2)
            self.assertFalse(self.server.frames)
        self.call("list_files", {"path": "demo", "password": "x"}, code=4)
        self.assertFalse(self.server.frames)
        self.call("generate_share_link", {"path": "demo/password=sample"}, "--dry-run", code=4)
        self.assertFalse(self.server.frames)

    def test_hbs_start_always_reads_config_and_escalates(self):
        start, read = "hbs_start_job", "hbs_get_job"
        self.server.results[read] = as_text({**JOB_ID, "options": {"delete_extra_files": False}})
        plan = self.call(start, JOB_ID, "--dry-run")
        self.assertEqual(plan["level"], "L1")
        self.assertIn("I/O", plan["impact"])
        self.assertEqual(self.calls(), [(read, JOB_ID)])
        self.call(start, JOB_ID)
        self.assertEqual(self.calls(), [(read, JOB_ID), (start, JOB_ID)])
        self.assertIn("I/O", self.stderr)
        self.server.results[read] = {
            "structuredContent": {"job": {**JOB_ID, "config": {"delete_extra_files": True}}}
        }
        plan = self.call(start, JOB_ID, "--raw", "--dry-run")
        self.assertEqual((plan["level"], plan["target"]), ("L2", JOB_ID["job_id"]))
        self.assertIn("delete_extra_files", plan["impact"])
        self.assertEqual(self.calls(), [(read, JOB_ID)])
        for flags in ((), ("--raw",), ("--confirm", "another")):
            self.call(start, JOB_ID, *flags, code=4)
            self.assertEqual(self.calls(), [(read, JOB_ID)])
        self.call(start, JOB_ID, "--confirm", plan["target"], "--raw")
        self.assertEqual(self.calls(), [(read, JOB_ID), (start, JOB_ID)])

    def test_hbs_untrusted_or_missing_config_blocks_even_confirmed(self):
        for result in (
            {},
            as_text(JOB_ID),
            as_text({"delete_extra_files": "false"}),
            as_text({"delete_extra_files": 0}),
            as_text({"ok": False, "delete_extra_files": False}),
            as_text({"status": "failed", "delete_extra_files": False}),
            as_text({"job_id": "other", "delete_extra_files": False}),
            as_text({"history": {"delete_extra_files": False}}),
            as_text({"delete_extra_files": False, "overwrite": True}),
            as_text({"delete_extra_files": False, "sync_options": {"delete_extra_files": True}}),
            {"structuredContent": {"delete_extra_files": True}, **as_text({"delete_extra_files": False})},
            {"content": [{"type": "text", "text": "not JSON"}]},
            {"content": [{"type": "text", "text": '{"delete_extra_files":true,"delete_extra_files":false}'}]},
        ):
            with self.subTest(result=result):
                self.server.results["hbs_get_job"] = result
                self.call("hbs_start_job", JOB_ID, "--confirm", JOB_ID["job_id"], code=4)
                self.assertEqual(self.calls(), [("hbs_get_job", JOB_ID)])
        self.server.errors["hbs_get_job"] = {"code": -32003, "message": self.server.secret}
        self.call("hbs_start_job", JOB_ID, "--dry-run", code=3)
        self.assertEqual(self.calls(), [("hbs_get_job", JOB_ID)])

    def test_duplicate_fields_in_wire_response_block_start(self):
        self.server.raw_results["hbs_get_job"] = (
            '{"structuredContent":{"job_id":"task-7","delete_extra_files":true,"delete_extra_files":false}}'
        )
        start = ("tools/call", {"name": "hbs_start_job", "arguments": JOB_ID})
        for sse in (False, True):
            self.server.sse = sse
            for flags in ((), ("--dry-run",), ("--confirm", "task-7")):
                for raw in ((), ("--raw",)):
                    with self.subTest(sse=sse, flags=flags, raw=raw):
                        self.call("hbs_start_job", JOB_ID, *flags, *raw, code=4)
                        self.assertEqual(self.calls(), [("hbs_get_job", JOB_ID)])
                with self.subTest(sse=sse, flags=flags, bridge=True):
                    reply = self.bridge([start], *flags)[0]
                    self.assertEqual(self.calls(), [("hbs_get_job", JOB_ID)])
                    self.assertEqual(reply["error"]["code"], -32004)

    def test_l1_previews_and_no_write_retries(self):
        for name, args in (("hbs_stop_job", JOB_ID), ("malware_scan", {}), ("securitycheckup_scan", {})):
            preview = self.call(name, args, "--dry-run")
            self.assertEqual(preview["level"], "L1")
            self.assertFalse(self.server.frames)
            self.server.errors[name] = 503
            self.call(name, args, code=1)
            self.assertEqual(self.calls(), [(name, args)])
            self.server.errors[name] = 429
            self.call(name, args, code=6)
            self.assertEqual(self.calls(), [(name, args)])
        self.server.errors["hbs_stop_job"] = {"code": -32001, "message": self.server.secret}
        self.call("hbs_stop_job", JOB_ID, code=3)
        self.assertEqual(self.calls(), [("hbs_stop_job", JOB_ID)])

    def test_l2_requires_precise_target_and_redacts_links(self):
        create = {"job_name": "copy", "source_path": "demo-a", "destination_path": "demo-b"}
        self.server.results["generate_share_link"] = as_text({"link": "private-value"})
        for name, args, target in (
            ("hbs_create_backup_job", create, "copy"),
            ("hbs_create_sync_job", {**create, "delete_extra_files": True}, "copy"),
            ("hbs_modify_job", {**JOB_ID, "delete_extra_files": False}, "task-7"),
            ("generate_share_link", {"path": "demo/item", "expiry_days": 1}, "demo%2Fitem"),
            ("set_security_policy", {"policy": "auto_block", "enabled": True}, "auto_block"),
        ):
            with self.subTest(name=name):
                plan = self.call(name, args, "--dry-run")
                self.assertEqual((plan["level"], plan["target"], plan["arguments"]), ("L2", target, args))
                self.assertFalse(self.server.frames)
                for flags in ((), ("--raw", "--confirm", "wrong")):
                    self.call(name, args, *flags, code=4)
                    self.assertFalse(self.server.frames)
                result = self.call(name, args, "--raw", "--confirm", target)
                self.assertNotIn("private-value", str(result))
                self.assertEqual(self.calls(), [(name, args)])
                self.server.errors[name] = 503
                self.call(name, args, "--confirm", target, code=1)
                self.assertEqual(self.calls(), [(name, args)])

    def test_bridge_shares_local_policy_and_one_session(self):
        self.server.results["hbs_get_job"] = as_text({**JOB_ID, "delete_extra_files": True})
        start = ("tools/call", {"name": "hbs_start_job", "arguments": JOB_ID})
        replies = self.bridge(
            [
                ("initialize", {}),
                ("tools/list", {}),
                ("tools/call", {"name": "list_storages"}),
                ("tools/call", {"name": "create_user"}),
                ("tools/call", {"name": "new_tool"}),
                (
                    "tools/call",
                    {"name": "hbs_modify_job", "arguments": {**JOB_ID, "delete_extra_files": True}},
                ),
                start,
                start,
                ("unrestricted", {}),
            ],
            "--confirm",
            "task-7",
        )
        self.assertEqual(len(replies), 9)
        self.assertNotIn("create_user", str(replies[1]))
        self.assertIn("result", replies[2])
        for reply in replies[3:]:
            self.assertEqual(reply["error"]["code"], -32004)
        self.assertEqual(
            self.calls(), [("list_storages", {}), ("hbs_get_job", JOB_ID), ("hbs_get_job", JOB_ID)]
        )
        for method in ("initialize", "notifications/initialized", "tools/list", "DELETE"):
            self.assertEqual(sum(frame[0] == method for frame in self.server.frames), 1)
        response = self.bridge([start], "--dry-run")[0]["result"]
        self.assertEqual(json.loads(response["content"][0]["text"])["level"], "L2")
        self.assertEqual(self.calls(), [("hbs_get_job", JOB_ID)])

    def test_redact_raw_bridge_errors_and_preview(self):
        s = self.server
        s.results["list_event_logs"] = as_text(
            {"password": "sample-value", "msg": s.secret + " " + s.session}
        )
        result = self.invoke("logs", "--raw", "--compact")
        self.assertIn("[REDACTED]", str(result["result"]))
        self.assertNotIn("sample-value", str(result))
        result = self.bridge([("tools/call", {"name": "list_event_logs"})])
        self.assertNotIn("sample-value", str(result))
        self.call("list_files", {"path": s.secret}, "--dry-run")
        s.results["list_event_logs"] = {"isError": True, **as_text({"message": s.secret})}
        self.invoke("logs", "--raw", code=1)
        s.errors["list_event_logs"] = 403
        self.invoke("logs", code=3)

    def test_file_key_cannot_leak_through_confirmation_error(self):
        value = os.environ.pop("QNAP_API_KEY")
        os.environ.pop("QNAP_URL")
        path = self.directory / "qnap.env"
        path.write_text(f"QNAP_URL={self.url}\nQNAP_API_KEY={value}\n", encoding="utf-8")
        path.chmod(0o600)
        args = {"job_id": value, "delete_extra_files": False}
        self.call("hbs_modify_job", args, code=4)
        self.assertFalse(self.server.frames)
        self.call("hbs_modify_job", args, "--dry-run")
        self.assertFalse(self.server.frames)

    def test_log_text_masks_all_cookie_pairs_and_credentials(self):
        markers = [uuid.uuid4().hex for _ in range(3)]
        self.server.results["list_event_logs"] = {
            "content": [
                {"type": "text", "text": "Cookie: locale=zh; sid=" + markers[0]},
                {"type": "text", "text": "credential=" + markers[1]},
                {"type": "text", "text": "event: Set-Cookie: a=b; c=" + markers[2] + "\nnext event"},
            ]
        }
        for sse in (False, True):
            self.server.sse = sse
            for entry in ("logs", "raw", "stdio"):
                with self.subTest(sse=sse, entry=entry):
                    if entry == "stdio":
                        self.bridge([("tools/call", {"name": "list_event_logs"})])
                    elif entry == "raw":
                        self.invoke("logs", "--raw")
                    else:
                        self.invoke("logs")
                    self.assertEqual(len(self.calls()), 1)
                    for stream in (self.stdout, self.stderr):
                        self.assertFalse(any(marker in stream for marker in markers))
                    self.assertNotIn("locale=zh", self.stdout)
                    self.assertIn("next event", self.stdout)
                    self.assertGreaterEqual(self.stdout.count("[REDACTED]"), 3)

    def test_generated_script_isolated_runtime(self):
        script = self.directory / "qnap_mcp.py"
        script.write_bytes((ROOT / "skills/qnap-mcp/scripts/qnap_mcp.py").read_bytes())
        self.server.results["hbs_get_job"] = as_text({**JOB_ID, "delete_extra_files": True})

        def run(*args):
            proc = subprocess.run(
                [self.interpreter, "-I", "-S", "-X", "utf8", script.name, *args],
                check=False,
                cwd=self.directory,
                capture_output=True,
                timeout=20,
                encoding="utf-8",
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertNotIn(self.server.secret, proc.stdout + proc.stderr)
            return json.loads(proc.stdout)

        self.assertEqual(run("version")["contract"], "nasvis-cli/v1")
        self.assertEqual(run("doctor")["remediation"], [])
        self.assertEqual(run("call", "hbs_start_job", json.dumps(JOB_ID), "--dry-run")["level"], "L2")
        self.assertEqual(self.calls(), [("hbs_get_job", JOB_ID)])
