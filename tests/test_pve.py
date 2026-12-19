"""使用回环 HTTP 和临时配置验证 PVE 的两种调用入口。"""

import contextlib
import hashlib
import io
import json
import os
import ssl
import subprocess
import sys
import tempfile
import threading
import unittest
import uuid
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch
from urllib.error import URLError
from urllib.parse import quote

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from nasvis_common.redact import MASK
from services.pve import PveService

NODE = "/nodes/demo"
VM = NODE + "/qemu/101"
CT = NODE + "/lxc/102"
SCOPE = {"/vms/101": {"VM.Audit": 0}}


def job(worker, vmid):
    return f"UPID:demo:00000001:00000002:00000003:{worker}:{vmid}:observer@pve!demo:"


JOB = job("qmstart", 101)
TASK = NODE + "/tasks/" + quote(JOB, safe="")
RUNNING = {"upid": JOB, "node": "demo", "type": "qmstart", "id": "101", "status": "running"}
FINISHED = {**RUNNING, "status": "stopped", "exitstatus": "OK"}


class PveHandler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def respond(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        self.server.requests.append((self.command, self.path, body, self.headers))
        status, data = self.server.replies.pop(0) if self.server.replies else (500, None)
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(json.dumps({"data": data}).encode())

    do_GET = do_POST = do_DELETE = do_PUT = respond


class PveTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), PveHandler)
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
        self.url = "http://127.0.0.1:" + str(self.server.server_port)
        self.identity = "observer@pve!demo"
        self.secret = str(uuid.uuid4())
        self.credential = self.identity + "=" + self.secret
        self.env = {
            "NASVIS_CONFIG_DIR": tmp.name,
            "PVE_URL": self.url,
            "PVE_API_TOKEN": self.credential,
            "NO_PROXY": "*",
        }
        self.runtime = os.environ.get("NASVIS_TEST_PYTHON", sys.executable)
        self.system_env = {k: os.environ[k] for k in ("SystemRoot", "WINDIR", "PATH") if k in os.environ}
        env = patch.dict(os.environ, {**self.system_env, **self.env}, clear=True)
        env.start()
        self.addCleanup(env.stop)
        self.server.requests = []
        self.server.replies = []

    def reply(self, *values):
        self.server.replies.extend((200, value) for value in values)

    def invoke(self, *args, code=0):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            actual = PveService().main(list(args))
        self.out, self.err = out.getvalue(), err.getvalue()
        self.assertNotIn(self.secret, self.out + self.err)
        self.assertEqual(actual, code, self.err)
        if self.out:
            if "--compact" in args:
                self.assertEqual(len(self.out.splitlines()), 1)
            return json.loads(self.out)

    def check_calls(self, *expected):
        calls = []
        for method, path, data, headers in self.server.requests:
            self.assertEqual(headers.get("Authorization"), "PVEAPIToken=" + self.credential)
            self.assertNotIn("Cookie", headers)
            if method == "POST":
                self.assertEqual(headers.get_content_type(), "application/x-www-form-urlencoded")
            calls.append((method, path, data))
        self.assertEqual(
            calls, [(m, "/api2/json" + path, body[0] if body else b"") for m, path, *body in expected]
        )
        self.assertEqual(self.server.replies, [])
        self.server.requests.clear()

    def test_catalog_and_schema_offline(self):
        del os.environ["PVE_API_TOKEN"]
        self.assertEqual(self.invoke("version")["contract"], "nasvis-cli/v1")
        self.assertEqual(
            {x["name"] for x in self.invoke("ops", "--level", "L2", "--json")},
            {"vm-stop", "vm-reset", "snapshot-rollback", "snapshot-delete"},
        )
        result = self.invoke("--compact", "describe", "snapshot-create")
        self.assertEqual(result["level"], "L1")
        self.assertIn("snapname", result["inputSchema"]["required"])
        self.assertEqual(result["method"], "POST")
        self.check_calls()

    def test_info_split_and_profile(self):
        self.reply({"version": "7.4-1"}, SCOPE)
        os.environ.update(
            PVE_LAB_URL=self.url + "/api2/json/",
            PVE_LAB_TOKEN_ID=self.identity,
            PVE_LAB_TOKEN_SECRET=self.secret,
        )
        os.environ["PVE_API_TOKEN"] = "REPLACE_ME"
        info = self.invoke("info", "--profile", "lab", "--compact")
        self.assertEqual(info["auth_scope"], SCOPE)
        self.assertEqual(info["protocol"], "REST")
        self.assertEqual(info["server_version"], "7.4-1")
        self.assertEqual(info["op_count"], len(self.invoke("ops")))
        self.check_calls(("GET", "/version"), ("GET", "/access/permissions"))
        del os.environ["PVE_LAB_TOKEN_SECRET"]
        self.invoke("nodes", "--profile", "lab", code=2)
        self.invoke("nodes", "--profile", "unknown", code=2)
        self.invoke("nodes", code=2)
        self.check_calls()

    def test_doctor(self):
        self.reply({"version": "8.3.1"}, SCOPE)
        result = self.invoke("doctor", "--compact")
        self.assertEqual(result["remediation"], [])
        self.assertTrue(all(check["ok"] for check in result["checks"]))
        self.check_calls(("GET", "/version"), ("GET", "/access/permissions"))
        self.reply({"version": "6.4"})
        self.assertIn("7.x", self.invoke("doctor", code=2)["remediation"][0])
        self.check_calls(("GET", "/version"))
        self.reply({"version": "8.3"}, {})
        self.assertIn("ACL", self.invoke("doctor", code=3)["remediation"][0])
        self.check_calls(("GET", "/version"), ("GET", "/access/permissions"))
        self.reply({"version": "7.2"})
        self.server.replies.append((403, self.secret))
        self.assertIn("ACL", self.invoke("doctor", code=3)["remediation"][0])
        self.check_calls(("GET", "/version"), ("GET", "/access/permissions"))
        del os.environ["PVE_API_TOKEN"]
        self.assertIn("PVE_API_TOKEN", self.invoke("doctor", code=2)["remediation"][0])
        self.invoke("vm-start", "demo", "101", code=2)
        self.check_calls()

    def test_ca_and_url(self):
        os.environ["PVE_CA_CERT"] = str(self.directory / "missing.pem")
        self.assertIn("PVE_CA_CERT", self.invoke("doctor", code=2)["remediation"][0])
        with patch("ssl.create_default_context", return_value=ssl.create_default_context()) as context:
            self.reply([])
            self.invoke("nodes")
            context.assert_called_once_with(cafile=os.environ["PVE_CA_CERT"])
        self.check_calls(("GET", "/nodes"))
        del os.environ["PVE_CA_CERT"]
        os.environ["PVE_URL"] = "https://compute.example.invalid"
        with patch(
            "urllib.request.OpenerDirector.open", side_effect=URLError(ssl.SSLCertVerificationError())
        ) as send:
            result = self.invoke("doctor", code=5)
            self.assertIn("PVE_CA_CERT", result["remediation"][0])
            self.assertEqual(send.call_count, 1)
        for suffix in ("/access", "/api2/json/../access", "/%2e%2e"):
            os.environ["PVE_URL"] = self.url + suffix
            self.invoke("nodes", code=2)
        self.check_calls()

    def test_read_routes(self):
        for command, path in [
            ("cluster-status", "/cluster/status"),
            ("nodes", "/nodes"),
            ("node-status demo", NODE + "/status"),
            ("resources --type storage", "/cluster/resources?type=storage"),
            ("vms demo", NODE + "/qemu"),
            ("lxcs demo", NODE + "/lxc"),
            ("vm-status demo 101", VM + "/status/current"),
            ("vm-config demo 102 --type lxc", CT + "/config"),
            ("snapshots demo 102 --type lxc", CT + "/snapshot"),
            ("storages demo", NODE + "/storage"),
            ("tasks demo", NODE + "/tasks"),
            ("task-log demo " + JOB + " --start 2 --limit 5", TASK + "/log?start=2&limit=5"),
        ]:
            with self.subTest(command=command):
                self.reply({"ok": True})
                self.assertEqual(self.invoke(*command.split()), {"ok": True})
                self.check_calls(("GET", path))
        self.reply(RUNNING)
        self.assertEqual(self.invoke("task-status", "demo", JOB), RUNNING)
        self.check_calls(("GET", TASK + "/status"))
        for command, kind in (("vms", "qemu"), ("lxcs", "lxc")):
            self.reply([{"type": "qemu"}, {"type": "lxc"}])
            self.assertEqual(self.invoke(command), [{"type": kind}])
            self.check_calls(("GET", "/cluster/resources?type=vm"))
        self.reply([])
        self.invoke("api", "GET", "/api2/json/cluster/resources", '{"type":"node"}')
        self.check_calls(("GET", "/cluster/resources?type=node"))

    def test_redacted_config_log_and_error(self):
        self.reply({"args": "hidden", "cipassword": "hidden", "url": self.secret, "cores": 2})
        data = self.invoke("api", "GET", VM + "/config", "--raw")["data"]
        self.assertEqual(data, {"args": MASK, "cipassword": MASK, "url": MASK, "cores": 2})
        self.reply([{"t": "password=hidden"}, {"t": "PVEAPIToken=" + self.credential}])
        self.invoke("task-log", "demo", JOB, "--compact", "--raw")
        self.assertNotIn("hidden", self.out)
        self.server.replies.append((401, self.secret))
        self.invoke("nodes", code=3)
        self.check_calls(("GET", VM + "/config"), ("GET", TASK + "/log"), ("GET", "/nodes"))

    def test_cookie_in_task_log_raw_and_api(self):
        line = "Cookie: first=DEMO_FIRST; sid=DEMO_SECOND"
        for args in (
            ("task-log", "demo", JOB),
            ("task-log", "demo", JOB, "--raw"),
            ("api", "GET", NODE + "/tasks/" + JOB + "/log"),
        ):
            with self.subTest(args=args):
                self.reply([{"t": line}, {"t": "next event"}])
                result = self.invoke(*args)
                self.check_calls(("GET", TASK + "/log"))
                for stream in (self.out, self.err):
                    self.assertNotIn("DEMO_FIRST", stream)
                    self.assertNotIn("DEMO_SECOND", stream)
                rows = result["data"] if "--raw" in args else result
                self.assertEqual(rows, [{"t": MASK}, {"t": "next event"}])

    def test_l1_preview_and_execution(self):
        for name, action in [("vm-start", "start"), ("vm-shutdown", "shutdown"), ("vm-reboot", "reboot")]:
            path = CT + "/status/" + action
            args = [name, "demo", "102", "--type", "lxc"]
            plan = self.invoke(*args, "--wait", "--dry-run")
            self.assertEqual(plan["level"], "L1")
            self.assertEqual(plan, self.invoke("--dry-run", "api", "POST", path))
            self.check_calls()
            upid = job("vz" + action, 102)
            self.reply(upid)
            self.assertEqual(self.invoke(*args), {"upid": upid, "status": "submitted"})
            self.check_calls(("POST", path))
        for cmd in (
            ["snapshot-create", "demo", "101", "pre"],
            ["api", "POST", VM + "/snapshot", '{"snapname":"pre"}'],
        ):
            self.assertEqual(self.invoke(*cmd, "--dry-run")["target"], "demo/101/pre")
            self.check_calls()
            self.reply(job("qmsnapshot", 101))
            self.invoke(*cmd)
            self.check_calls(("POST", VM + "/snapshot", b"snapname=pre"))

    def test_l2_both_entries(self):
        for command, method, path, target, upid in [
            ("vm-stop demo 102 --type lxc", "POST", CT + "/status/stop", "demo/102", job("vzstop", 102)),
            ("vm-reset demo 101", "POST", VM + "/status/reset", "demo/101", job("qmreset", 101)),
            (
                "snapshot-delete demo 101 pre",
                "DELETE",
                VM + "/snapshot/pre",
                "pre",
                job("qmdelsnapshot", 101),
            ),
            (
                "snapshot-rollback demo 102 pre --type lxc",
                "POST",
                CT + "/snapshot/pre/rollback",
                "pre",
                job("vzrollback", 102),
            ),
        ]:
            for args in (command.split(), ["api", method, path]):
                with self.subTest(args=args):
                    plan = self.invoke(*args, "--dry-run")
                    self.assertEqual((plan["level"], plan["target"]), ("L2", target))
                    self.invoke(*args, code=4)
                    self.invoke(*args, "--confirm", target + "2", code=4)
                    self.check_calls()
                    self.reply(upid)
                    self.invoke(*args, "--confirm", target)
                    self.check_calls((method, path))

    def test_forbidden_routes_and_overrides(self):
        for method, path in [
            ("DELETE", VM),
            ("DELETE", CT),
            ("DELETE", VM + "/snapshot"),
            ("POST", "/access/users"),
            ("PUT", "/access/acl"),
            ("GET", "/access/users"),
            ("POST", "/access/permissions"),
            ("POST", CT + "/status/reset"),
            ("GET", VM + "/status/stop"),
            ("POST", NODE + "/other/101/status/start"),
            ("POST", VM + "/status/stop?force=1"),
            ("POST", VM + "/config"),
            ("GET", "//compute.example.invalid/nodes"),
            ("GET", "https://compute.example.invalid/nodes"),
            ("POST", VM + "/snapshot/pre/../rollback"),
        ]:
            self.invoke("api", method, path, "--confirm", "demo/101", code=4)
        for path, params in [
            ("/status/shutdown", '{"forceStop":1}'),
            ("/status/start", '{"skiplock":1}'),
            ("/status/stop", '{"vmid":102}'),
            ("/snapshot", '{"node":"other","snapname":"pre"}'),
            ("/snapshot/pre/rollback", '{"snapname":"other"}'),
        ]:
            self.invoke("api", "POST", VM + path, params, "--confirm", "demo/101", code=4)
        self.invoke("api", "GET", "/access/permissions", '{"userid":"other"}', code=4)
        self.invoke("api", "POST", VM + "/snapshot", '{"snapname":"a","snapname":"b"}', code=2)
        self.invoke("api", "POST", VM + "/snapshot", '{"snapname":false}', code=2)
        self.invoke("api", "POST", VM + "/snapshot", code=2)
        self.invoke("api", "GET", "/nodes", "--wait", code=2)
        self.invoke("api", "GET", "/cluster/resources", '{"type":"anything"}', code=2)
        self.invoke("snapshot-delete", "demo", "101", "current", "--confirm", "current", code=4)
        for bad in ("..", "a/b", "demo%2f", "demo?", "demo#", "demo\n", "demo\\"):
            self.invoke("vm-start", bad, "101", code=2)
            self.invoke(
                "api", "DELETE", VM + "/snapshot/" + bad, "--confirm", bad, code=4 if "/" in bad else 2
            )
        for vmid in ("0101", "99", "101%2f", "101;stop"):
            self.invoke("vm-start", "demo", vmid, code=2)
        self.invoke("task-status", "other", JOB, code=2)
        self.invoke("task-log", "demo", JOB, "--limit", "0", code=2)
        for duration in ("nan", "inf", "0", "-1"):
            self.invoke("vm-start", "demo", "101", "--wait", "--wait-timeout", duration, code=2)
        self.check_calls()

    def test_writes_not_retried(self):
        for status, code in [(503, 1), (429, 6), (403, 3)]:
            self.server.replies.append((status, self.secret))
            self.invoke("snapshot-delete", "demo", "101", "pre", "--confirm", "pre", "--wait", code=code)
            self.check_calls(("DELETE", VM + "/snapshot/pre"))
        self.server.replies.append((503, self.secret))
        self.invoke("vm-start", "demo", "101", "--wait", code=1)
        self.check_calls(("POST", VM + "/status/start"))

    def test_wait_success_and_resume(self):
        self.reply(JOB, {**RUNNING, "exitstatus": "OK"}, FINISHED)
        with patch("services.pve.time.sleep") as sleep:
            result = self.invoke("api", "POST", VM + "/status/start", "--wait")
            sleep.assert_called_once()
        self.assertEqual(result, FINISHED)
        self.check_calls(("POST", VM + "/status/start"), ("GET", TASK + "/status"), ("GET", TASK + "/status"))
        self.reply(FINISHED)
        self.assertEqual(self.invoke("task-status", "demo", JOB, "--wait", "--raw"), {"data": FINISHED})
        self.check_calls(("GET", TASK + "/status"))

    def test_invalid_upid(self):
        for bad in (
            None,
            "no-task",
            "UPID:demo:x",
            "UPID:demo:../bad",
            JOB.replace("demo:", "other:"),
            JOB[:-1],
            JOB.replace("00000001", "0000000G"),
            JOB.replace("00000002", "2"),
            JOB.replace("00000003", ""),
            job("", 101),
            JOB.replace("observer@pve!demo", ""),
        ):
            self.reply(bad)
            self.invoke("vm-start", "demo", "101", code=1)
            self.assertFalse(self.out)
            self.check_calls(("POST", VM + "/status/start"))
            if bad:
                self.invoke("task-status", "demo", bad, "--wait", code=2)
                self.check_calls()

    def test_wrong_task_after_write(self):
        path = VM + "/status/stop"
        for wrong in (
            job("qmstart", 102),
            job("qmstop", 102),
            JOB,
            job("vzstop", 101),
            job("qmstop", ""),
            job("hastart", 101),
            job("unknown", 101),
        ):
            for args in (["api", "POST", path, "--wait"], ["vm-stop", "demo", "101", "--raw"]):
                with self.subTest(wrong=wrong, args=args):
                    self.reply(wrong)
                    self.invoke(*args, "--confirm", "demo/101", code=1)
                    self.assertFalse(self.out)
                    self.assertIn("复核", self.err)
                    self.check_calls(("POST", path))
        self.reply(job("vzsnapshot", 102))
        self.invoke("snapshot-delete", "demo", "102", "pre", "--type", "lxc", "--confirm", "pre", code=1)
        self.check_calls(("DELETE", CT + "/snapshot/pre"))

    def test_wait_matching_guest_and_ha(self):
        for path, worker, vmid in [
            (VM + "/status/stop", "qmstop", 101),
            (VM + "/status/stop", "hastop", 101),
            (CT + "/status/shutdown", "hastop", 102),
            (CT + "/status/start", "hastart", 102),
            (VM + "/snapshot/pre/rollback", "qmrollback", 101),
        ]:
            upid = job(worker, vmid).replace("00000002", "100000002")
            result = {**FINISHED, "upid": upid, "type": worker, "id": vmid}
            self.reply(upid, result)
            confirm = "pre" if worker == "qmrollback" else f"demo/{vmid}"
            self.assertEqual(self.invoke("api", "POST", path, "--confirm", confirm, "--wait"), result)
            self.check_calls(("POST", path), ("GET", NODE + "/tasks/" + quote(upid, safe="") + "/status"))

    def test_status_identity_required_on_every_read(self):
        missing = [{k: v for k, v in FINISHED.items() if k != key} for key in ("upid", "node", "type", "id")]
        for state in [
            *missing,
            {"status": "stopped", "exitstatus": "OK"},
            {**FINISHED, "upid": JOB.replace("00000001", "00000009")},
            {**FINISHED, "node": "other"},
            {**FINISHED, "id": 102},
            {**FINISHED, "type": "qmstop"},
            {**RUNNING, "id": "102"},
        ]:
            with self.subTest(state=state):
                self.reply(JOB, state)
                self.invoke("vm-start", "demo", "101", "--wait", code=1)
                self.assertIn("复核", self.err)
                self.assertFalse(self.out)
                self.check_calls(("POST", VM + "/status/start"), ("GET", TASK + "/status"))
        self.reply({**FINISHED, "type": "qmstop"})
        self.invoke("api", "GET", NODE + "/tasks/" + JOB + "/status", "--raw", code=1)
        self.check_calls(("GET", TASK + "/status"))

    def test_wait_failed_or_unknown(self):
        for state in [
            {**FINISHED, "exitstatus": self.secret},
            {**RUNNING, "status": "stopped"},
            {**FINISHED, "status": "paused"},
        ]:
            self.reply(JOB, state)
            self.invoke("vm-start", "demo", "101", "--wait", code=1)
            self.assertIn(JOB, self.err)
            self.check_calls(("POST", VM + "/status/start"), ("GET", TASK + "/status"))

    def test_wait_timeout(self):
        self.reply(JOB, RUNNING)
        with patch("services.pve.time") as clock:
            clock.monotonic.return_value = 0
            clock.sleep.side_effect = lambda seconds: setattr(clock.monotonic, "return_value", seconds)
            self.invoke("vm-start", "demo", "101", "--wait", "--wait-timeout", "0.5", code=5)
            clock.sleep.assert_called_once_with(0.5)
        self.assertIn("超时", self.err)
        self.check_calls(("POST", VM + "/status/start"), ("GET", TASK + "/status"))

    @unittest.skipIf(sys.version_info < (3, 10), "打包工具需要 Python 3.10+")
    def test_standalone_zip(self):
        output = self.directory / "package"
        subprocess.run(
            [sys.executable, "tools/package_release.py", "--skill", "pve", "--output", str(output)],
            cwd=ROOT,
            check=True,
            capture_output=True,
            timeout=45,
        )
        digest, filename = (output / "SHA256SUMS").read_text(encoding="utf-8").split()
        archive = output / filename
        self.assertEqual(digest, hashlib.sha256(archive.read_bytes()).hexdigest())
        with zipfile.ZipFile(archive) as bundle:
            self.assertEqual(
                set(bundle.namelist()),
                {"pve/SKILL.md", "pve/references/minimal-role.md", "pve/scripts/pve_cli.py"},
            )
            bundle.extractall(self.directory)

        def run(*args, code=0):
            result = subprocess.run(
                [self.runtime, "-I", "-S", "pve/scripts/pve_cli.py", *args, "--compact"],
                cwd=self.directory,
                env={**self.system_env, **self.env},
                capture_output=True,
                timeout=15,
                check=False,
            )
            self.assertEqual(result.returncode, code, result.stderr)
            self.assertNotIn(self.secret.encode(), result.stdout + result.stderr)
            if code:
                self.assertFalse(result.stdout)
                self.assertIn("复核", result.stderr.decode())
                return None
            return json.loads(result.stdout)

        self.reply({"version": "8.2"}, SCOPE)
        self.assertEqual(run("version")["contract"], "nasvis-cli/v1")
        self.assertFalse(run("doctor")["remediation"])
        self.assertEqual(run("vm-stop", "demo", "101", "--dry-run")["target"], "demo/101")
        self.check_calls(("GET", "/version"), ("GET", "/access/permissions"))

        path = VM + "/status/stop"
        args = ("api", "POST", path, "--confirm", "demo/101", "--wait")
        self.reply(job("qmstart", 102))
        run(*args, code=1)
        self.check_calls(("POST", path))
        upid = job("qmstop", 101)
        task_path = NODE + "/tasks/" + quote(upid, safe="") + "/status"
        self.reply(upid, {"status": "stopped", "exitstatus": "OK"})
        run(*args, code=1)
        self.check_calls(("POST", path), ("GET", task_path))
        stopped = {**FINISHED, "upid": upid, "type": "qmstop"}
        self.reply(upid, stopped)
        self.assertEqual(run(*args), stopped)
        self.check_calls(("POST", path), ("GET", task_path))
