"""115Deck v0.3 契约测试。只使用回环 HTTP 和合成数据。"""

import contextlib
import copy
import io
import json
import os
import shutil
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

from services.deck115 import DeckService

STATUS = "deck_get_status"
SYNC = "deck_trigger_sync"
DOWNLOAD = "deck_create_download_task"
OFFLINE = "deck_submit_offline_task"
LINK = "https://queue.example.invalid/demo"
BATCH = ("--batch-count", "3", "--batch-bytes", "256", "--free-bytes", "512")
READ = {
    STATUS: (["status"], {}),
    "deck_list_accounts": (["accounts"], {}),
    "deck_list_remote_dirs": (
        ["dirs", "a", "--only-dirs", "--offset", "1"],
        {"account_id": "a", "only_dirs": True, "offset": 1},
    ),
    "deck_get_sync_summary": (["sync-summary", "--no-include-jobs"], {"include_jobs": False}),
    "deck_list_sync_issues": (["sync-issues", "--type", "conflict"], {"type": "conflict"}),
    "deck_get_insights_summary": (["insights"], {}),
    "deck_get_storage_insights": (["storage", "a", "--limit", "8"], {"account_id": "a", "limit": 8}),
    "deck_get_compare_report": (["compare", "r"], {"run_id": "r"}),
    "deck_get_naming_audit": (["naming", "r"], {"run_id": "r"}),
    "deck_list_download_tasks": (["downloads", "--task-id", "d"], {"task_id": "d"}),
    "deck_list_offline_tasks": (
        ["offline", "--account-id", "a", "--include-quota"],
        {"account_id": "a", "include_quota": True},
    ),
}
WRITE = {
    SYNC: (["sync-trigger", "j"], {"job_id": "j"}),
    "deck_start_snapshot": (["snapshot-start", "a"], {"account_id": "a", "root_cid": "0"}),
    "deck_start_compare": (
        ["compare-start", "a", "--sync-job-id", "j"],
        {"account_id": "a", "sync_job_id": "j"},
    ),
    "deck_start_naming_audit": (
        ["naming-start", "remote_snapshot", "--account-id", "a"],
        {"source_type": "remote_snapshot", "account_id": "a"},
    ),
    DOWNLOAD: (
        ["download-create", "file", "--account-id", "a", "--pick-code", "demo", "--file-name", "file.bin"],
        {"source_type": "file", "account_id": "a", "pick_code": "demo", "file_name": "file.bin"},
    ),
    OFFLINE: (
        ["offline-submit", "a", "--link", LINK],
        {"account_id": "a", "target_cid": "0", "urls": [LINK]},
    ),
}


def content(value):
    return {"content": [{"type": "text", "text": json.dumps(value)}]}


def submission(submitted, failed):
    return {
        "submitted_count": submitted,
        "failed_count": failed,
        "tasks": [
            {"id": f"task-{i}", "status": "submitted" if i < submitted else "failed"}
            for i in range(submitted + failed)
        ],
    }


def request_line(method, params, seq=1):
    return json.dumps({"jsonrpc": "2.0", "id": seq, "method": method, "params": params}) + "\n"


def call_line(name, arguments, seq=1):
    return request_line("tools/call", {"name": name, "arguments": arguments}, seq)


class DeckHandler(Handler):
    def serve_deck(self):
        s = self.server
        frame = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))) or b"{}")
        method = frame.get("method", self.command)
        key = frame.get("params", {}).get("name", method)
        s.calls.append((key, self.path, self.headers, frame))
        if key in s.errors:
            self.reply(*s.errors[key])
            return
        if method == "GET":
            self.reply(200, s.health)
            return
        if method in ("notifications/initialized", "DELETE"):
            self.reply(202)
            return
        packet = {"jsonrpc": "2.0", "id": frame.get("id")}
        headers = {}
        if key in s.rpc_errors:
            packet["error"] = s.rpc_errors[key]
        elif method == "initialize":
            packet["result"] = s.hello
            if s.session:
                headers["Mcp-Session-Id"] = s.secret
        elif method == "tools/list":
            packet["result"] = {"tools": list(s.tools.values())}
        elif key in s.results:
            packet["result"] = s.results[key]
        elif key == STATUS:
            packet["result"] = content(s.status)
            if s.revoke:
                s.status["auth"]["scopes"] = ["read"]
        elif key == OFFLINE:
            args = frame["params"]["arguments"]
            packet["result"] = content(submission(len(args["urls"]) if "urls" in args else 1, 0))
        else:
            packet["result"] = content({"accepted": True})
        self.reply(200, packet, headers, s.sse)

    do_GET = do_POST = do_DELETE = serve_deck


class DeckTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), DeckHandler)
        cls.thread = threading.Thread(target=cls.server.serve_forever)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.thread.join()
        cls.server.server_close()

    def setUp(self):
        s = self.server
        s.calls, s.errors, s.rpc_errors, s.results = [], {}, {}, {}
        s.revoke = s.session = s.sse = False
        s.secret = uuid.uuid4().hex
        s.health = {
            "version": "0.3.0",
            "status": "ok",
            "db": {"status": "ok", "journal_mode": "wal"},
            "lock": {"held": True, "status": "ok"},
        }
        s.status = {
            **copy.deepcopy(s.health),
            "auth": {"kind": "api_key", "scopes": ["read"], "is_admin": False},
            "download_storage": {"enabled": True, "isolated": True, "configured": True, "mount_status": "rw"},
        }
        s.hello = {
            "protocolVersion": "2025-03-26",
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "115deck", "version": "v0.3.0"},
        }
        self.cli = DeckService()
        self.scope(False)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.directory = Path(tmp.name)
        self.interpreter = os.environ.get("NASVIS_TEST_PYTHON", sys.executable)
        self.url = f"http://127.0.0.1:{s.server_port}/proxy"
        env = {k: os.environ[k] for k in ("SystemRoot", "WINDIR", "PATH") if k in os.environ}
        env.update(NASVIS_CONFIG_DIR=tmp.name, NO_PROXY="*", DECK115_URL=self.url, DECK115_API_KEY=s.secret)
        local = patch.dict(os.environ, env, clear=True)
        local.start()
        self.addCleanup(local.stop)

    def scope(self, operate):
        s = self.server
        s.status["auth"]["scopes"] = ["read", "operate"] if operate else ["read"]
        s.tools = {
            name: {
                "name": name,
                "inputSchema": copy.deepcopy(self.cli.operations[name].schema),
                "annotations": {"readOnlyHint": True},
            }
            for name in (list(READ) + (list(WRITE) if operate else []))
        }

    def invoke(self, *argv, code=0, stdin=""):
        out, err = io.StringIO(), io.StringIO()
        with (
            contextlib.redirect_stdout(out),
            contextlib.redirect_stderr(err),
            patch("sys.stdin", io.StringIO(stdin)),
        ):
            rc = self.cli.main(argv)
        self.assertNotIn(self.server.secret, out.getvalue() + err.getvalue())
        self.assertEqual(rc, code, (argv, err.getvalue()))
        self.diagnostic = err.getvalue()
        if "stdio" in argv:
            return [json.loads(line) for line in out.getvalue().splitlines()]
        if "--compact" in argv:
            self.assertLessEqual(len(out.getvalue().splitlines()), 1)
        return json.loads(out.getvalue()) if out.getvalue() else None

    def seen(self):
        return [frame[0] for frame in self.server.calls]

    def test_health_stateless_headers_and_scopes(self):
        s = self.server
        for operate in (False, True):
            self.scope(operate)
            s.calls.clear()
            info = self.invoke("info", "--compact")
            self.assertEqual(info["tool_count"], 17 if operate else 11)
            self.assertEqual(info["auth_scope"], "operate" if operate else "read")
            self.assertEqual(info["server_version"], "0.3.0")
            self.assertEqual(
                self.seen(), ["GET", "initialize", "notifications/initialized", "tools/list", STATUS]
            )
            for method, path, headers, frame in s.calls:
                self.assertNotIn("Cookie", headers)
                self.assertNotIn("Mcp-Session-Id", headers)
                if method == "GET":
                    self.assertEqual(path, "/proxy/api/v1/health")
                    self.assertNotIn("Authorization", headers)
                else:
                    self.assertEqual(path, "/proxy/api/v1/mcp")
                    self.assertEqual(headers["Authorization"], "Bearer " + s.secret)
                    if method == "initialize":
                        self.assertEqual(frame["params"]["protocolVersion"], "2025-03-26")
                    else:
                        self.assertEqual(headers["MCP-Protocol-Version"], "2025-03-26")
            doc = self.invoke("--compact", "doctor", "--remote")
            self.assertTrue(all(c["ok"] for c in doc["checks"]))
            self.assertEqual(doc["checks"][-1]["count"], info["tool_count"])
            self.assertEqual(len(self.invoke("tools", "--level", "L1")), 6 if operate else 0)
        tool = self.invoke("describe", DOWNLOAD)
        self.assertEqual(tool["level"], "L1")
        self.assertEqual(len(tool["inputSchema"]["oneOf"]), 3)

    def test_config_missing_profile_and_aliases(self):
        os.environ["NASVIS_115DECK_URL"] = os.environ.pop("DECK115_URL")
        secret = os.environ.pop("DECK115_API_KEY")
        doc = self.invoke("doctor", code=2)
        self.assertIn("签发", str(doc["remediation"]))
        os.environ["NASVIS_115DECK_API_KEY"] = secret
        self.invoke("--profile", "absent", "info", code=2)
        self.invoke("--key-env", "ADMIN_PASSWORD", "info", code=2)
        self.invoke("call", STATUS, "--api-key", secret, code=2)
        self.assertEqual(self.seen(), [])
        self.assertEqual(self.invoke("info")["url"], self.url)
        self.assertEqual(self.server.calls[-1][2]["Authorization"], "Bearer " + secret)

    def test_dependency_version_and_health(self):
        s = self.server
        s.errors["GET"] = (404, {"message": s.secret})
        self.assertIn("部署", str(self.invoke("doctor", code=1)))
        s.errors.clear()
        for version in ("v0.2.9", "0.3.0-rc.1", "dev", None):
            s.calls.clear()
            s.health["version"] = version
            result = self.invoke("doctor", code=2)
            self.assertIn("v0.3.0", str(result["remediation"]))
            self.assertEqual(self.seen(), ["GET"])
        del s.health["version"]
        self.assertEqual(self.invoke("info")["server_version"], "0.3.0")
        s.hello["serverInfo"]["version"] = "0.2.0"
        self.invoke("doctor", code=2)
        s.health["lock"]["held"] = False
        self.invoke("doctor", code=1)
        s.health["lock"]["held"] = True
        s.health["db"]["journal_mode"] = "delete"
        self.invoke("doctor", code=1)

    def test_handshake_schema_and_sse(self):
        s = self.server
        s.session = True
        self.invoke("doctor", code=1)
        self.assertEqual(self.seen(), ["GET", "initialize"])
        s.session = False
        s.hello["protocolVersion"] = "unknown"
        self.invoke("doctor", code=1)
        s.hello["protocolVersion"] = "2024-11-05"
        s.sse = True
        self.assertEqual(self.invoke("info")["protocol_version"], "2024-11-05")
        self.scope(True)
        s.tools[SYNC]["inputSchema"]["properties"]["job_id"]["enum"] = ["different"]
        self.invoke("sync-trigger", "j", code=2)
        s.tools[SYNC]["inputSchema"]["properties"] = []
        self.invoke("sync-trigger", "j", code=1)
        self.assertNotIn(SYNC, self.seen())

    def test_shortcuts_and_exact_frames(self):
        for cases in (READ, WRITE):
            self.scope(cases is WRITE)
            for name, (argv, args) in cases.items():
                with self.subTest(tool=name):
                    self.server.calls.clear()
                    if cases is WRITE:
                        plan = self.invoke("--dry-run", *argv)
                        self.assertEqual(plan["level"], "L1")
                        self.assertFalse(self.seen())
                        self.invoke(*argv, "--confirm", "wrong", code=4)
                        self.assertFalse(self.seen())
                        argv = [*argv, "--confirm", plan["target"]]
                    self.invoke(*argv)
                    self.assertEqual(self.seen().count(name), 1)
                    self.assertEqual(self.server.calls[-1][-1]["params"], {"name": name, "arguments": args})

    def test_server_schema_is_an_independent_limit(self):
        self.scope(True)
        s = self.server
        # 模拟服务仅声明目录下载，额外收紧并发上限。模板独立于客户端定义。
        schema = {
            "type": "object",
            "additionalProperties": False,
            "required": ["source_type", "account_id", "remote_cid"],
            "properties": {
                "source_type": {"type": "string", "enum": ["dir"]},
                "account_id": {"type": "string"},
                "remote_cid": {"type": "string"},
                "concurrency": {"type": "integer", "minimum": 1, "maximum": 2},
                "future_field": {"type": "string"},
            },
        }
        s.tools[DOWNLOAD]["inputSchema"] = schema
        cmd = ["download-create", "dir", "--account-id", "a", "--remote-cid", "7", *BATCH]
        self.invoke(*WRITE[DOWNLOAD][0], code=2)
        for extra in (["--concurrency", "3"], ["--dest-subdir", "demo"]):
            target = self.invoke(*cmd, *extra, "--dry-run")["target"]
            self.invoke(*cmd, *extra, "--confirm", target, code=2)
        self.assertNotIn(DOWNLOAD, self.seen())
        target = self.invoke(*cmd, "--dry-run")["target"]
        self.invoke(*cmd, "--confirm", target)
        self.assertEqual(self.seen().count(DOWNLOAD), 1)
        s.calls.clear()
        self.invoke("call", DOWNLOAD, json.dumps({**WRITE[DOWNLOAD][1], "future_field": "x"}), code=2)
        self.assertEqual(self.seen(), [])

    def test_conflicting_authority_and_release_information(self):
        self.scope(True)
        s = self.server
        s.results[STATUS] = {**content(s.status), "structuredContent": {"auth": {"scopes": ["read"]}}}
        self.invoke("sync-trigger", "j", code=1)
        s.results.clear()
        s.status["version"] = "0.2.0"
        self.invoke("sync-trigger", "j", code=2)
        s.status["version"] = "0.3.0"
        s.hello["serverInfo"]["version"] = "0.4.0"
        self.invoke("sync-trigger", "j", code=2)
        self.assertNotIn(SYNC, self.seen())

    def test_read_cannot_write_even_with_forged_tool_count(self):
        for name, (argv, args) in WRITE.items():
            self.invoke(*argv, code=3)
            self.invoke("call", name, json.dumps(args), "--raw", code=3)
            error = self.invoke("stdio", stdin=call_line(name, args))[0]["error"]
            self.assertEqual(error["code"], -32003)
        self.scope(True)
        self.server.status["auth"]["scopes"] = ["read"]
        self.assertEqual(len(self.invoke("tools")), 11)
        self.invoke("sync-trigger", "j", code=3)
        self.scope(True)
        self.server.tools[SYNC] = {"name": "deck_delete_files"}
        self.assertIn(SYNC, str(self.invoke("doctor", code=3)))
        self.invoke("sync-trigger", "j", code=3)
        self.assertFalse(set(WRITE) & set(self.seen()))

    def test_invalid_or_admin_principal_and_ambiguous_status(self):
        self.scope(True)
        s = self.server
        for auth in (
            None,
            {"kind": "session", "scopes": ["read", "operate"], "is_admin": True},
            {"kind": "api_key", "is_admin": False, "scopes": ["read", "admin"]},
        ):
            s.status["auth"] = auth
            self.invoke("sync-trigger", "j", code=3)
        s.results[STATUS] = {"content": [{"type": "text", "text": '{"auth":{},"auth":{}}'}]}
        self.invoke("sync-trigger", "j", code=1)
        self.assertNotIn(SYNC, self.seen())

    def test_stdio_rechecks_scope_without_new_session(self):
        self.scope(True)
        s = self.server
        s.revoke = True
        stream = request_line("initialize", {}) + call_line(SYNC, {"job_id": "j"}, 2) * 2
        results = self.invoke("stdio", stdin=stream)
        self.assertIn("result", results[1])
        self.assertEqual(results[2]["error"]["code"], -32003)
        self.assertEqual(self.seen().count("initialize"), 1)
        self.assertEqual(self.seen().count(SYNC), 1)
        self.assertEqual(self.seen().count(STATUS), 2)
        self.assertNotIn("DELETE", self.seen())

    def test_blocked_and_invalid_requests_are_local(self):
        for name in ("deck_delete_files", "deck_manage_keys", "login", "deck_rename", "deck_import_cookie"):
            self.invoke("call", name, "--raw", code=4)
            self.assertEqual(self.invoke("stdio", stdin=call_line(name, {}))[0]["error"]["code"], -32004)
        for name, args, code in (
            (SYNC, {"job_id": "../escape"}, 2),
            (SYNC, {"job_id": "j", "cookie": "demo"}, 4),
            (SYNC, {"job_id": "j", "delete": True}, 2),
            ("deck_start_snapshot", {"account_id": "a", "page_size": 2}, 2),
            ("deck_start_compare", {"account_id": "a", "local_root": "/data"}, 4),
            ("deck_start_naming_audit", {"source_type": "local"}, 2),
            ("deck_list_offline_tasks", {"include_remote": True}, 2),
            (DOWNLOAD, {"source_type": "dir", "account_id": "a"}, 2),
            (DOWNLOAD, {**WRITE[DOWNLOAD][1], "dest_subdir": "../other"}, 4),
            (DOWNLOAD, {**WRITE[DOWNLOAD][1], "file_name": "sub/file.bin"}, 4),
            (DOWNLOAD, {**WRITE[DOWNLOAD][1], "conflict_policy": "overwrite"}, 2),
            (DOWNLOAD, {"source_type": "compare_remote_only", "compare_run_id": "r", "item_ids": [True]}, 2),
            (OFFLINE, {"account_id": "a", "urls": ["demo"]}, 2),
            (OFFLINE, {"account_id": "a", "urls": [LINK] * 51}, 2),
            (OFFLINE, {"account_id": "a", "url": LINK, "urls": [LINK]}, 2),
        ):
            self.invoke("call", name, json.dumps(args), code=code)
        self.assertEqual(self.seen(), [])

    def test_bulk_capacity_and_confirmation_all_entries(self):
        self.scope(True)
        for tool, args in (
            (DOWNLOAD, {"source_type": "dir", "account_id": "a", "remote_cid": "5"}),
            (DOWNLOAD, {"source_type": "compare_remote_only", "compare_run_id": "r", "item_ids": [1, 2]}),
            (OFFLINE, {"account_id": "a", "target_cid": "0", "urls": [LINK, LINK + "2"]}),
        ):
            self.server.calls.clear()
            cmd = ["call", tool, json.dumps(args)]
            plan = self.invoke(*cmd, *BATCH, "--dry-run")
            self.assertNotIn(LINK, str(plan))
            confirm = ["--confirm", plan["target"]]
            self.invoke(*cmd, *BATCH, code=4)
            self.invoke(*cmd, *confirm, code=4)
            self.invoke(*cmd, *confirm, *BATCH[:-1], "1", code=4)
            self.invoke(*cmd, *confirm, *BATCH[:-1], "600", code=4)
            reply = self.invoke("stdio", *confirm, *BATCH, stdin=call_line(tool, args))
            self.assertEqual(reply[0]["error"]["code"], -32004)
            self.assertEqual(self.seen(), [])
            self.invoke(*cmd, *confirm, *BATCH)
            self.assertEqual(self.seen().count(tool), 1)
            self.assertEqual(self.server.calls[-1][-1]["params"]["arguments"], args)
        self.server.calls.clear()
        self.invoke("download-create", "dir", "--account-id", "a", "--remote-cid", "5", code=4)
        self.assertEqual(self.seen(), [])

    def test_volume_required_only_for_downloads(self):
        self.scope(True)
        self.server.status["download_storage"]["isolated"] = False
        self.invoke(*WRITE[DOWNLOAD][0], code=4)
        self.assertNotIn(DOWNLOAD, self.seen())
        self.invoke(*WRITE[OFFLINE][0])
        self.assertEqual(self.seen().count(OFFLINE), 1)

    def test_offline_batch_result_and_no_replay(self):
        self.scope(True)
        s = self.server
        args = {"account_id": "a", "urls": [LINK, LINK + "2"]}
        shortcut = ["offline-submit", "a", "--link", LINK, "--link", LINK + "2"]
        target = self.invoke(*shortcut, *BATCH, "--dry-run")["target"]
        for raw, cmd in ((False, shortcut), (True, ["call", OFFLINE, json.dumps(args), "--raw"])):
            for accepted in (0, 1, 2):
                with self.subTest(raw=raw, accepted=accepted):
                    s.calls.clear()
                    payload = submission(accepted, 2 - accepted)
                    payload["tasks"][1]["error_message"] = s.secret + " " + LINK
                    s.results[OFFLINE] = content(payload)
                    reply = self.invoke(*cmd, *BATCH, "--confirm", target, code=0 if accepted else 1)
                    self.assertEqual(self.seen().count(OFFLINE), 1)
                    self.assertNotIn(LINK, str(reply) + self.diagnostic)
                    if not accepted:
                        self.assertIsNone(reply)
                        self.assertIn("全部被拒绝", self.diagnostic)
                        continue
                    result = reply["result"] if raw else reply
                    summary = json.loads(result["content"][0]["text"])
                    self.assertEqual(summary["submitted_count"], accepted)
                    self.assertEqual(summary["failed_count"], 2 - accepted)
                    self.assertEqual([t["id"] for t in summary["tasks"]], ["task-0", "task-1"])
                    if accepted == 1:
                        self.assertIn("部分受理", self.diagnostic)
                        self.assertIn("逐项复核", self.diagnostic)
                        self.assertIn("禁止整批重发", self.diagnostic)
                    else:
                        self.assertNotIn("部分受理", self.diagnostic)

    def test_offline_rejection_and_unverifiable_counts(self):
        self.scope(True)
        s = self.server
        s.results[OFFLINE] = content(submission(0, 1))
        reply = self.invoke("stdio", stdin=call_line(OFFLINE, {"account_id": "a", "url": LINK}))[0]
        self.assertEqual(reply["error"]["code"], -32001)
        self.assertIn("全部被拒绝", reply["error"]["message"])
        self.assertEqual(self.seen().count(OFFLINE), 1)
        for payload in (
            {},
            {"submitted_count": True, "failed_count": 0},
            {"submitted_count": 2, "failed_count": -1},
            {"submitted_count": 1, "failed_count": 1},
        ):
            s.calls.clear()
            s.results[OFFLINE] = content(payload)
            self.invoke(*WRITE[OFFLINE][0], code=1)
            self.assertIn("无法核实", self.diagnostic)
            self.assertEqual(self.seen().count(OFFLINE), 1)

    def test_structured_mcp_conflicts_all_entries(self):
        self.scope(True)
        s = self.server
        for name, label, hint in (
            ("deck_list_remote_dirs", "upstream_rate_limited", "限流"),
            (SYNC, "job_already_running", "sync-summary"),
            ("deck_start_snapshot", "snapshot_already_running", "insights"),
        ):
            shortcut, args = (READ if name in READ else WRITE)[name]
            error = {"code": label, "message": s.secret}
            s.results[name] = {**content({"error": error}), "isError": True}
            for cmd in (shortcut, ["call", name, json.dumps(args), "--raw"]):
                s.calls.clear()
                self.invoke(*cmd, code=6)
                self.assertIn(hint, self.diagnostic)
                self.assertIn(label, self.diagnostic)
                self.assertEqual(self.seen().count(name), 1)
            s.calls.clear()
            reply = self.invoke("stdio", stdin=call_line(name, args))[0]
            self.assertEqual(reply["error"]["code"], -32006)
            self.assertIn(hint, reply["error"]["message"])
            self.assertEqual(self.seen().count(name), 1)
            s.calls.clear()
            s.rpc_errors[name] = {"code": -32603, "data": error}
            self.invoke(*shortcut, code=6)
            self.assertEqual(self.seen().count(name), 1)

    def test_conflict_codes_in_text_are_not_authoritative(self):
        self.scope(True)
        s = self.server
        s.sse = True
        detail = {"code": "internal_error", "message": "job_already_running"}
        s.results[SYNC] = {**content({"error": detail}), "isError": True}
        self.invoke("sync-trigger", "j", code=1)
        detail["code"] = "job_already_running"
        s.results[SYNC] = content({"error": detail})
        self.invoke("sync-trigger", "j")
        s.results[SYNC]["isError"] = True
        self.invoke("sync-trigger", "j", code=6)
        self.assertEqual(self.seen().count(SYNC), 3)

    def test_permission_and_conflict_zero_retries(self):
        self.scope(True)
        s = self.server
        for http_code, label, hint in (
            (409, "upstream_auth_expired", "续期"),
            (429, "risk_circuit_open", "冷却"),
        ):
            issue = {"code": label, "message": s.secret}
            for key in ("GET", "initialize", "tools/list", SYNC):
                s.calls.clear()
                s.errors[key] = (http_code, {"error": issue})
                self.invoke("sync-trigger", "j", code=6)
                self.assertIn(hint, self.diagnostic)
                self.assertEqual(self.seen().count(key), 1)
                s.errors.clear()
            s.calls.clear()
            s.results[SYNC] = {**content({"error": issue}), "isError": True}
            self.invoke("sync-trigger", "j", code=6)
            self.assertIn(hint, self.diagnostic)
            self.assertEqual(self.seen().count(SYNC), 1)
            s.results.clear()
            s.rpc_errors[SYNC] = {"code": -32603, "data": issue}
            self.invoke("sync-trigger", "j", code=6)
            self.assertIn(hint, self.diagnostic)
            s.rpc_errors.clear()
        s.rpc_errors[SYNC] = {"code": -32003, "data": {"code": "insufficient_scope"}}
        self.invoke("sync-trigger", "j", code=3)
        s.rpc_errors.clear()
        for status in (401, 403, 503, 429):
            s.calls.clear()
            s.errors[SYNC] = (status, {"error": s.secret})
            self.invoke("sync-trigger", "j", code={503: 1, 429: 6}.get(status, 3))
            self.assertEqual(self.seen().count(SYNC), 1)

    def test_redaction_and_raw(self):
        s = self.server
        marker = uuid.uuid4().hex
        s.results["deck_list_accounts"] = content(
            {"cookie": marker, "nested": {"pick_code": marker}, "message": s.secret, "url": LINK}
        )
        raw = self.invoke("call", "deck_list_accounts", "--raw")
        self.assertIn("jsonrpc", raw)
        self.assertNotIn(marker, str(raw))
        self.assertNotIn(LINK, str(raw))
        preview = self.invoke("call", OFFLINE, json.dumps({"account_id": "a", "url": LINK}), "--dry-run")
        self.assertNotIn(LINK, str(preview))
        self.assertIn("REDACTED", str(preview))

    def test_standalone(self):
        script = shutil.copy(ROOT / "skills/115deck/scripts/deck115_cli.py", self.directory)
        for args in (["version"], ["doctor"], ["sync-trigger", "j", "--dry-run"]):
            result = subprocess.run(
                [self.interpreter, "-I", "-S", script, *args, "--compact"],
                cwd=self.directory,
                capture_output=True,
                encoding="utf-8",
                timeout=25,
                check=False,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertNotIn(self.server.secret, result.stdout + result.stderr)
            self.assertIsInstance(json.loads(result.stdout), dict)
        self.assertEqual(
            self.seen(), ["GET", "initialize", "notifications/initialized", "tools/list", STATUS]
        )
