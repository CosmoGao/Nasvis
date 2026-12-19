"""公共契约只与回环 Mock 交互，永不读取用户配置。"""

import contextlib
import io
import json
import os
import ssl
import sys
import tempfile
import threading
import unittest
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import ClassVar
from unittest.mock import patch
from urllib.error import URLError

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from nasvis_common.cli_base import Service
from nasvis_common.config import ConfigSpec, config_dir
from nasvis_common.errors import Exit, Failure
from nasvis_common.guards import Operation
from nasvis_common.http_client import retry_delay
from nasvis_common.redact import MASK, Redactor


class MockService(Service):
    spec = ConfigSpec("sample", "SAMPLE", aliases={"API_KEY": ("SAMPLE_ALIAS",)})
    mcp_path = "/mcp"
    operations: ClassVar[dict] = {
        "find": Operation("L0"),
        "start": Operation("L1"),
        "remove": Operation("L2", {"required": ["node", "id"]}, ("node", "id"), "删除"),
        "account": Operation("No-Go"),
    }

    def add_commands(self, commands):
        commands.add_parser("drop").add_argument("item")

    def resolve(self, args):
        if args.command == "drop":
            return "remove", {"node": "test", "id": args.item}
        return super().resolve(args)


class RestService(MockService):
    mcp_path = None

    def inspect(self):
        result = self.http.request("GET", "/status", readonly=True)
        return {**result, "op_count": len(self.catalog())}

    def execute(self, name, arguments, operation):
        return self.http.request("POST", "/" + name, b"{}")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def reply(self, status, data=None, headers=None, sse=False):
        self.send_response(status)
        for key, value in (headers or {}).items():
            self.send_header(key, value)
        self.send_header("Content-Type", "text/event-stream; charset=utf-8" if sse else "application/json")
        self.end_headers()
        if isinstance(data, bytes):
            self.wfile.write(data)
        elif data is not None:
            text = json.dumps(data)
            if sse:
                text = (
                    ': keep-alive\r\ndata: {"method":"notice"}\r\n\r\n'
                    "event: message\ndata: " + text.replace(", ", ",\ndata: ", 1) + "\n\n"
                )
            self.wfile.write(text.encode())

    def handle_request(self):
        server = self.server
        body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))) or b"{}")
        method = body.get("method", self.command)
        server.calls.append((method, self.headers, body))
        if server.errors.get(method):
            self.reply(*server.errors[method].pop(0))
            return
        if method == "GET":
            self.reply(200, {"server_version": "1", "auth_scope": "read"})
            return
        if method in ("DELETE", "notifications/initialized"):
            self.reply(202)
            return
        headers = {}
        if method == "initialize":
            result = {"protocolVersion": "2025-06-18", "serverInfo": {"version": "1"}}
            if server.session:
                headers["Mcp-Session-Id"] = server.session
        elif method == "tools/list":
            schema = {"required": ["item"], "$defs": {"item": {"type": "string"}}}
            result = {
                "tools": [
                    {"name": name, "inputSchema": schema}
                    for name in ("find", "start", "remove", "account", "unknown")
                ]
            }
        else:
            result = server.result
        payload = {"id": body.get("id"), "jsonrpc": "2.0", "result": result}
        if server.rpc_error and method == "tools/call":
            payload["error"] = server.rpc_error
            del payload["result"]
        self.reply(200, payload, headers, server.sse)

    do_GET = do_POST = do_DELETE = handle_request


class ContractTest(unittest.TestCase):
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
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)
        self.url = "http://127.0.0.1:" + str(self.server.server_port)
        self.secret = uuid.uuid4().hex
        env = {
            "NASVIS_CONFIG_DIR": self.tmp.name,
            "NO_PROXY": "*",
            "SAMPLE_URL": self.url,
            "SAMPLE_API_KEY": self.secret,
        }
        replacement = patch.dict(os.environ, env, clear=True)
        replacement.start()
        self.addCleanup(replacement.stop)
        self.server.calls = []
        self.server.session = None
        self.server.sse = False
        self.server.errors = {}
        self.server.rpc_error = None
        self.server.result = {"content": [{"type": "text", "text": "ok"}]}

    def configure(self, content, filename="sample.env", mode=0o600):
        path = self.dir / filename
        path.write_text(content, encoding="utf-8")
        path.chmod(mode)
        return path

    def invoke(self, *argv, code=0, service=MockService, stdin=""):
        out, err = io.StringIO(), io.StringIO()
        self.cli = service()
        with (
            contextlib.redirect_stdout(out),
            contextlib.redirect_stderr(err),
            patch("sys.stdin", io.StringIO(stdin)),
        ):
            actual = self.cli.main(list(argv))
        self.out, self.err = out.getvalue(), err.getvalue()
        self.assertNotIn(self.secret, self.out + self.err)
        self.assertEqual(actual, code, self.err)
        if "stdio" in argv:
            return [json.loads(line) for line in self.out.splitlines()]
        if self.out:
            return json.loads(self.out)

    def methods(self):
        return [method for method, _, _ in self.server.calls]

    def test_version_and_diagnosis(self):
        del os.environ["SAMPLE_URL"]
        result = self.invoke("--compact", "version")
        self.assertEqual(result["contract"], "nasvis-cli/v1")
        self.assertEqual(len(self.out.splitlines()), 1)
        result = self.invoke("doctor", "--compact", code=2)
        self.assertFalse(result["checks"][-1]["ok"])
        self.assertTrue(result["remediation"])
        self.assertEqual(self.methods(), [])

    def test_file_chain_and_whitelist(self):
        del os.environ["SAMPLE_URL"], os.environ["SAMPLE_API_KEY"]
        self.configure("SAMPLE_URL=" + self.url + "\nSAMPLE_API_KEY=low", "env")
        self.configure("export SAMPLE_ALIAS='" + self.secret + "' # note\nOTHER_KEY=ignored")
        info = self.invoke("info")
        self.assertEqual(info["config_source"]["URL"], "global")
        self.assertEqual(info["config_source"]["auth"], "service")
        self.assertNotIn("OTHER_KEY", os.environ)
        self.assertNotIn("OTHER_KEY", self.cli.config.sources)
        self.assertEqual(self.cli.config.key, self.secret)
        os.environ["SAMPLE_API_KEY"] = "higher"
        self.invoke("info")
        self.assertEqual(self.cli.config.key, "higher")
        self.invoke("info", "--key-env", "OTHER_KEY", code=2)

    def test_profile_never_falls_back(self):
        self.invoke("info", "--profile", "backup", code=2)
        self.invoke("--profile", "../other", "info", code=2)
        os.environ["SAMPLE_BACKUP_URL"] = self.url
        self.invoke("info", "--profile", "backup", code=2)
        self.configure("SAMPLE_BACKUP_API_KEY=" + self.secret, "env")
        self.invoke("info", "--profile", "backup", code=2)
        self.assertEqual(self.methods(), [])
        del os.environ["SAMPLE_BACKUP_URL"]
        self.configure("SAMPLE_BACKUP_URL=" + self.url + "\nSAMPLE_BACKUP_API_KEY=" + self.secret, "env")
        info = self.invoke("--profile", "backup", "info")
        self.assertEqual(info["profile"], "backup")
        self.configure('SAMPLE_URL="' + self.url + '"\nSAMPLE_API_KEY=dedicated', "sample.backup.env")
        self.invoke("info", "--profile", "backup")
        self.assertEqual(self.cli.config.key, "dedicated")
        os.environ["SAMPLE_BACKUP_API_KEY"] = "higher"
        self.invoke("--profile", "backup", "info")
        self.assertEqual(self.cli.config.key, "higher")

    def test_never_load_working_directory(self):
        del os.environ["SAMPLE_API_KEY"]
        self.configure("SAMPLE_API_KEY=" + self.secret, ".env")
        old = Path.cwd()
        try:
            os.chdir(self.dir)
            self.invoke("info", code=2)
        finally:
            os.chdir(old)

    def test_explicit_sources(self):
        self.invoke("info", "--key-env", "SAMPLE_API_KEY", "--url", "https://other.example.invalid", code=2)
        self.invoke("call", "start", "--dry-run", "--profile", "missing", code=2)
        self.assertFalse(self.methods())
        del os.environ["SAMPLE_URL"]
        self.invoke("--url", self.url, "info", "--key-env", "SAMPLE_API_KEY")
        self.assertEqual(self.cli.config.sources["URL"], "cli")
        del os.environ["SAMPLE_API_KEY"]
        path = self.configure(f"SAMPLE_URL={self.url}\nSAMPLE_API_KEY={self.secret}", "chosen")
        self.invoke("info", "--env-file", str(path))
        self.assertEqual(self.cli.config.sources["auth"], "env-file")
        self.invoke("call", "start", json.dumps({"note": self.secret}), "--dry-run", "--env-file", str(path))
        self.assertIn(MASK, self.out)

    def test_unbound_credentials_cannot_follow_explicit_file(self):
        del os.environ["SAMPLE_URL"]
        other = self.configure(f"SAMPLE_URL={self.url}\nSAMPLE_API_KEY={uuid.uuid4().hex}", "other")
        for default in ("", "https://a.example.invalid"):
            if default:
                self.configure(f"SAMPLE_URL={default}\nSAMPLE_API_KEY={self.secret}")
            for flags in ([], ["--key-env", "SAMPLE_API_KEY"]):
                self.invoke("info", "--env-file", str(other), *flags, code=2)
                self.assertEqual(self.methods(), [])

        # 两个文件明确指向同一站点，环境变量仍可更新该站点的凭据。
        self.configure(f"SAMPLE_URL={self.url}/")
        self.invoke("info", "--env-file", str(other))
        self.assertEqual(self.server.calls[0][1]["Authorization"], "Bearer " + self.secret)

    def test_tls_and_options_belong_to_selected_site(self):
        settings = "\nSAMPLE_TLS_VERIFY=false\nSAMPLE_CA_CERT=sample.crt\nSAMPLE_ENDPOINT_ID=7"
        with patch.object(MockService, "spec", ConfigSpec("sample", "SAMPLE", options=("ENDPOINT_ID",))):
            self.configure("SAMPLE_URL=https://a.example.invalid" + settings)
            self.invoke("call", "find", "--dry-run")
            self.assertTrue(self.cli.config.verify)
            self.assertIsNone(self.cli.config.ca)
            self.assertEqual(self.cli.config.options, {})
            self.configure("SAMPLE_URL=" + self.url + settings)
            self.invoke("call", "find", "--dry-run")
            self.assertFalse(self.cli.config.verify)
            self.assertEqual(self.cli.config.ca, "sample.crt")
            self.assertEqual(self.cli.config.options, {"ENDPOINT_ID": "7"})
        self.assertEqual(self.methods(), [])

    def test_repeated_main_resolves_profile_and_rebuilds_clients(self):
        cli = MockService()
        self.server.session = uuid.uuid4().hex
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(cli.main(["info"]), 0)
            self.assertEqual(self.methods()[-1], "DELETE")
            self.server.calls.clear()
            self.assertEqual(cli.main(["--profile", "missing", "info"]), 2)
            self.assertEqual(self.methods(), [])
            self.assertIsNone(cli.config)
            self.assertIsNone(cli.mcp)
            self.assertIsNone(cli.http)
            replacement = uuid.uuid4().hex
            os.environ.update(SAMPLE_OTHER_URL=self.url, SAMPLE_OTHER_API_KEY=replacement)
            self.assertEqual(cli.main(["info", "--profile", "other"]), 0)
            self.assertEqual(self.server.calls[0][1]["Authorization"], "Bearer " + replacement)
            self.assertNotIn(self.secret, cli.redactor.values)

    def test_split_token_and_profile_alias(self):
        with patch.object(MockService, "spec", ConfigSpec("sample", "SAMPLE", "API_TOKEN", split_token=True)):
            os.environ["SAMPLE_TOKEN_ID"] = "test"
            self.invoke("info", code=2)
            os.environ["SAMPLE_TOKEN_SECRET"] = self.secret
            self.server.result = {"text": self.secret}
            self.invoke("call", "find")
            self.assertEqual(self.cli.config.key, "test=" + self.secret)
        with patch.object(
            MockService, "spec", ConfigSpec("sample", "SAMPLE", aliases={"URL": ("SAMPLE_ALT_URL",)})
        ):
            self.invoke("info", "--profile", "alt", code=2)
            os.environ["SAMPLE_ALT_URL"] = "https://a.example.invalid"
            self.invoke("info", code=2)

    def test_doctor_and_tls(self):
        report = self.invoke("doctor", service=RestService)
        self.assertTrue(all(check["ok"] for check in report["checks"]))
        self.assertEqual(report["remediation"], [])
        self.assertTrue(self.cli.config.verify)
        self.assertEqual(len(self.invoke("ops", "--level", "L1", service=RestService)), 1)
        with patch(
            "nasvis_common.http_client.ssl.create_default_context", return_value=ssl.create_default_context()
        ) as ca:
            self.invoke("--ca-cert", "sample.crt", "info")
            ca.assert_called_once_with(cafile="sample.crt")
        self.invoke("--insecure", "info")
        self.assertIn("TLS", self.err)
        with patch(
            "urllib.request.OpenerDirector.open",
            side_effect=URLError(ssl.SSLCertVerificationError(self.secret)),
        ) as request:
            report = self.invoke("doctor", service=RestService, code=5)
            self.assertFalse(report["checks"][-1]["ok"])
            self.assertTrue(report["remediation"])
            self.assertEqual(request.call_count, 1)

    @patch("nasvis_common.http_client.time.sleep")
    def test_connection_failure(self, sleep):
        with patch("urllib.request.OpenerDirector.open", side_effect=URLError(self.secret)) as request:
            self.invoke("info", service=RestService, code=5)
            self.assertEqual(request.call_count, 3)
            self.invoke("drop", "1", "--confirm", "test/1", service=RestService, code=5)
            self.assertEqual(request.call_count, 4)
        self.assertEqual(sleep.call_count, 2)

    def test_invalid_configuration(self):
        for bad in (
            "no equals",
            "SAMPLE_API_KEY=$(echo test)",
            "SAMPLE_API_KEY=" + chr(96),
            'SAMPLE_API_KEY="broken',
            "SAMPLE_URL=x\nSAMPLE_URL=y",
        ):
            self.configure(bad)
            self.invoke("info", code=2)
        self.configure("")
        for argv in (
            ["--url", "https://other.example.invalid"],
            ["--timeout", "nan"],
            ["--env-file", str(self.dir / "missing")],
            ["--ca-cert", "missing"],
            ["--api-key", self.secret],
            ["--key-env", "SAMPLE_URL"],
        ):
            self.invoke("info", *argv, code=2)
        self.assertEqual(self.methods(), [])

    @unittest.skipIf(os.name == "nt", "Windows 使用 ACL")
    def test_permissions(self):
        path = self.configure("", mode=0o644)
        self.invoke("info", code=2)
        self.assertIn("600", self.err)
        path.chmod(0o600)
        self.invoke("info")
        path.rename(self.dir / "other")
        path.symlink_to(self.dir / "other")
        self.invoke("info", code=2)

    def test_windows(self):
        self.assertEqual(config_dir({"APPDATA": self.tmp.name}, "nt"), self.dir / "nasvis")
        self.assertEqual(config_dir({"USERPROFILE": self.tmp.name}, "nt"), self.dir / ".config/nasvis")
        if os.name == "nt":
            self.configure("")
            self.invoke("info")
            self.assertIn("ACL", self.err)

    def test_redaction(self):
        redactor = Redactor()
        redactor.register(self.secret)
        alt = uuid.uuid4().hex
        value = [
            self.secret,
            {"Env": ["NAME=" + alt], "nested": {"password": alt}},
            "Bearer " + alt,
            "PVEAPI" + "Token=" + alt,
            "dk_" + "live_" + alt,
            "X-API-Key: " + alt,
            json.dumps({"secret": alt}),
        ]
        output = str(redactor.clean(value))
        self.assertNotIn(self.secret, output)
        self.assertNotIn(alt, output)
        self.server.result = {"content": [{"text": self.secret}], "token": alt}
        self.invoke("call", "find", "--raw")
        self.assertIn(MASK, self.out)
        self.assertNotIn(alt, self.out)
        with patch.object(
            MockService, "inspect", side_effect=Failure(Exit.SERVICE, self.secret + " Bearer " + alt)
        ):
            self.invoke("info", code=1)
            self.assertNotIn(alt, self.err)
        with patch.object(MockService, "inspect", side_effect=RuntimeError(self.secret)):
            self.invoke("info", code=1)
        with patch.object(MockService, "inspect", side_effect=KeyboardInterrupt()):
            self.invoke("info", code=130)

    def test_cookie_header_boundaries_and_nested_json(self):
        redactor = Redactor()
        redactor.register(self.secret)
        composite = "DEMO_PART+cookie=DEMO_VALUE"
        redactor.register(composite)
        self.assertEqual(redactor.text(composite), MASK)
        line = "Cookie: first=DEMO_FIRST; sid=DEMO_SECOND"
        for header in (
            line,
            'cOoKiE \t:\tfirst="DEMO_FIRST";sid=DEMO_SECOND',
            "SET-COOKIE: first=DEMO_FIRST; sid=DEMO_SECOND; Path=/",
            "Cookie=first=DEMO_FIRST; sid=DEMO_SECOND",
        ):
            for newline in ("\n", "\r\n", "\r"):
                with self.subTest(header=header, newline=newline):
                    log = "INFO " + header + newline + "next event"
                    self.assertEqual(redactor.text(log), "INFO " + MASK + newline + "next event")
        payload = {"headers": {"Cookie": line}, "events": [line, "ready", self.secret]}
        nested = redactor.clean({"content": [{"text": json.dumps(payload)}]})
        self.assertEqual(
            json.loads(nested["content"][0]["text"]),
            {"headers": {"Cookie": MASK}, "events": [MASK, "ready", MASK]},
        )

    def test_cookie_header_in_diagnostics(self):
        message = "failed Cookie: first=DEMO_FIRST; sid=DEMO_SECOND\nnext event"
        with patch.object(MockService, "inspect", side_effect=Failure(Exit.SERVICE, message)):
            self.invoke("info", code=1)
        self.assertFalse(self.out)
        self.assertEqual(self.err, "failed " + MASK + "\nnext event\n")

    def test_service_key_fields_blocked_and_redacted(self):
        for field in ("ROLLBOOK_KEY", "QNAP_MCP_KEY", "MOVIEPILOT_MCP_KEY", "sample-backup-key"):
            with self.subTest(field=field):
                value = uuid.uuid4().hex
                payload = {"nested": [{field: value}]}
                params = {"name": "find", "arguments": payload}
                request = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": params}
                self.server.calls.clear()
                for flags in ([], ["--dry-run"], ["--raw"]):
                    self.invoke("call", "find", json.dumps(payload), *flags, code=4)
                    self.assertNotIn(value, self.out + self.err)
                response = self.invoke("stdio", stdin=json.dumps(request))[0]
                self.assertEqual(response["error"]["code"], -32004)
                self.assertEqual(self.methods(), [])
                self.server.result = {
                    "structuredContent": payload,
                    "content": [{"text": json.dumps(payload)}, {"text": f"{field}={value}"}],
                }
                self.invoke("call", "find", "--raw")
                self.assertNotIn(value, self.out + self.err)
                self.assertIn(MASK, self.out)
                self.assertNotIn(value, Redactor().text(f"错误 {field}: {value}"))
        self.assertEqual(Redactor().clean({"monkey": "ok"}), {"monkey": "ok"})

    def test_preview_confirmation_and_no_go(self):
        args = '{"node":"test","id":42}'
        self.invoke("drop", "42", code=4)
        self.invoke("call", "remove", args, "--confirm", "test/43", code=4)
        self.invoke("call", "account", "--dry-run", code=4)
        self.invoke("call", "unknown", code=4)
        self.invoke("call", "find", '{"password":"x"}', code=4)
        self.invoke("call", "remove", "{}", code=2)
        self.invoke("call", "remove", "[]", code=2)
        with patch.dict(
            MockService.operations,
            {
                "find": Operation(
                    "L0", {"properties": {"count": {"type": "integer"}}, "additionalProperties": False}
                )
            },
        ):
            self.invoke("call", "find", '{"count":true}', code=2)
            self.invoke("call", "find", '{"extra":1}', code=2)
        preview = self.invoke("--dry-run", "drop", "42")
        self.assertEqual(preview["target"], "test/42")
        self.assertEqual(self.methods(), [])
        self.invoke("--confirm", "test/42", "call", "remove", args)
        self.assertEqual(self.methods().count("tools/call"), 1)
        self.assertEqual(self.server.calls[-1][2]["params"]["arguments"], json.loads(args))

    def test_stateless_and_stateful_sse(self):
        for session in (None, uuid.uuid4().hex):
            self.server.calls.clear()
            self.server.session = session
            self.server.sse = bool(session)
            self.server.result = {"detail": session}
            result = self.invoke("info")
            self.assertEqual(result["tool_count"], 3)
            methods = ["initialize", "notifications/initialized", "tools/list"]
            self.assertEqual(self.methods(), methods + (["DELETE"] if session else []))
            for _, headers, _ in self.server.calls[1:]:
                self.assertEqual(headers.get("Mcp-Session-Id"), session)
                self.assertEqual(headers["MCP-Protocol-Version"], "2025-06-18")
            tools = self.invoke("tools", "--filter", "fi", "--level", "L0", "--json")
            self.assertEqual([item["name"] for item in tools], ["find"])
            self.assertIn("$defs", self.invoke("describe", "find")["inputSchema"])
            self.invoke("call", "find")
            if session:
                self.assertNotIn(session, self.out)

    def test_mcp_duplicate_fields_in_json_and_sse(self):
        for fields in (
            '"id":0,"id":2,"result":{}',
            '"id":2,"result":{},"result":{}',
            r'"id":2,"result":{"structuredContent":{"items":[{"id":0,"i\u0064":1}]}}',
        ):
            packet = ('{"jsonrpc":"2.0",' + fields + "}").encode()
            for framing in (None, b"\n\n", b""):
                with self.subTest(fields=fields, framing=framing):
                    self.server.calls.clear()
                    body = packet if framing is None else b"data: " + packet + framing
                    self.server.errors["tools/call"] = [(200, body, {}, framing is not None)]
                    self.invoke("call", "find", code=4)
                    self.assertEqual(self.methods(), ["initialize", "notifications/initialized", "tools/call"])

    def test_sse_final_frame_must_be_a_matching_response(self):
        for fields, code in (('"id":2', 0), ('"id":3', 1), ('"id":2,"method":"notice"', 1)):
            body = ('data: {"jsonrpc":"2.0",' + fields + ',"result":{}}').encode()
            self.server.errors["tools/call"] = [(200, body, {}, True)]
            self.invoke("call", "find", code=code)

    def test_stdio_shared_policy(self):
        def rpc(index, name, arguments):
            return json.dumps(
                {
                    "id": index,
                    "jsonrpc": "2.0",
                    "method": "tools/call",
                    "params": {"name": name, "arguments": arguments},
                }
            )

        blocked = [
            rpc(1, "remove", {"node": "test", "id": 42, "confirm": "test/42"}),
            rpc(2, "account", {}),
            rpc(3, "unknown", {}),
        ]
        replies = self.invoke("stdio", "--confirm", "test/42", stdin="\n".join(blocked))
        self.assertEqual([r["error"]["code"] for r in replies], [-32004] * 3)
        preview = self.invoke("stdio", "--dry-run", stdin=blocked[0])
        self.assertIn("dry_run", preview[0]["result"]["content"][0]["text"])
        self.assertEqual(self.methods(), [])
        requests = [
            json.dumps({"jsonrpc": "2.0", "id": 0, "method": "initialize"}),
            json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}),
            rpc(1, "find", {}),
            rpc(2, "find", {}),
        ]
        replies = self.invoke("stdio", stdin="\n".join(requests))
        self.assertEqual([r["id"] for r in replies], [0, 1, 2])
        self.assertEqual(self.methods().count("initialize"), 1)
        self.assertEqual(self.methods().count("tools/call"), 2)

    @patch("nasvis_common.http_client.time.sleep")
    def test_rate_limit(self, sleep):
        self.server.errors["tools/list"] = [(429, {}, {"Retry-After": "75"})]
        self.invoke("tools")
        sleep.assert_called_once_with(30)
        self.server.errors["GET"] = [(429, {})] * 5
        self.invoke("info", service=RestService, code=6)
        self.assertEqual(self.methods().count("GET"), 5)
        self.assertLessEqual(retry_delay(None, 9), 20)
        self.assertEqual(retry_delay("Thu, 01 Jan 1970 00:00:00 GMT", 0), 0)

    @patch("nasvis_common.http_client.time.sleep")
    def test_retries_and_circuit(self, sleep):
        self.server.errors["GET"] = [(503, {})] * 3
        self.invoke("info", service=RestService, code=1)
        self.assertEqual(self.methods().count("GET"), 3)
        self.assertEqual(sleep.call_count, 2)
        for status, msg, code in (
            (429, "risk_circuit_open", 6),
            (409, "upstream_auth_expired", 6),
            (403, self.secret, 3),
            (401, self.secret, 3),
        ):
            self.server.errors["GET"] = [(status, {"error": msg})]
            self.server.calls.clear()
            self.invoke("info", service=RestService, code=code)
            self.assertEqual(self.methods(), ["GET"])
        for status in (503, 429):
            self.server.calls.clear()
            self.server.errors["tools/call"] = [(status, {})]
            self.invoke("call", "start", code=6 if status == 429 else 1)
            self.assertEqual(self.methods().count("tools/call"), 1)
        self.server.errors["POST"] = [(503, {})]
        self.invoke("drop", "1", "--confirm", "test/1", service=RestService, code=1)
        self.assertEqual(self.methods().count("POST"), 1)

    def test_rpc_errors_and_redirect(self):
        self.server.errors["GET"] = [(302, {}, {"Location": self.url + "/other"})]
        self.invoke("info", service=RestService, code=1)
        self.assertEqual(self.methods(), ["GET"])
        self.server.rpc_error = {"code": -32003, "message": self.secret}
        self.invoke("call", "find", code=3)
        self.server.rpc_error = None
        self.server.result = {"isError": True, "content": [{"text": self.secret}]}
        self.invoke("call", "start", code=1)
        self.server.result = {"isError": True, "content": [{"text": "risk_circuit_open"}]}
        self.invoke("call", "find", code=6)
        self.assertEqual(self.methods().count("tools/call"), 3)
