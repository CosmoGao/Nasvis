"""只使用回环 HTTP 和临时生成的数据，断言方法、路径、内容及请求次数。"""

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
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from nasvis_common.redact import MASK
from services.portainer import Portainer

API = "/api/endpoints"
ENGINE = API + "/7/docker"
APP = ENGINE + "/containers/demo"
CID = "a" * 64
STACK_PATH = "/api/stacks/4"
VOLUME_NAME = "suite_state"
VOLUME_PATH = ENGINE + "/volumes/" + VOLUME_NAME


def frame(stream, chunk):
    return bytes([stream, 0, 0, 0]) + len(chunk).to_bytes(4, "big") + chunk


class PortainerMock(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def handle_request(self):
        server = self.server
        url = urlsplit(self.path)
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        server.requests.append((self.command, url.path, parse_qs(url.query), body, self.headers))
        status, value = server.responses.get((self.command, url.path), (404, {}))
        binary = isinstance(value, bytes)
        data = value if binary else json.dumps(value).encode()
        self.send_response(status)
        self.send_header(
            "Content-Type", "application/vnd.docker.raw-stream" if binary else "application/json"
        )
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    do_GET = do_POST = do_PUT = do_DELETE = handle_request


class PortainerTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), PortainerMock)
        thread = threading.Thread(target=cls.server.serve_forever)
        thread.start()
        cls.addClassCleanup(cls.server.server_close)
        cls.addClassCleanup(thread.join)
        cls.addClassCleanup(cls.server.shutdown)

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.url = "http://127.0.0.1:" + str(self.server.server_port)
        self.key, self.hidden = uuid.uuid4().hex, uuid.uuid4().hex
        keep = ("SystemRoot", "WINDIR", "PATH", "NASVIS_TEST_PYTHON", "PYTHONUTF8", "TEMP", "TMP")
        self.env = {
            **{k: os.environ[k] for k in keep if k in os.environ},
            "NASVIS_CONFIG_DIR": temp.name,
            "NO_PROXY": "*",
            "PORTAINER_URL": self.url,
            "PORTAINER_API_KEY": self.key,
            "PORTAINER_ENDPOINT_ID": "7",
        }
        clean = patch.dict(os.environ, self.env, clear=True)
        clean.start()
        self.addCleanup(clean.stop)
        self.calls = self.server.requests = []
        self.server.responses = {}
        self.endpoint = {"Id": 7, "Name": "sandbox", "Type": 1, "Status": 1, "Snapshots": [self.hidden]}
        self.answer(API, [self.endpoint])
        self.answer("/api/system/status", {"Version": "2.33.7", "InstanceID": self.hidden})
        self.answer(ENGINE + "/version", {"Version": "28.0.0"})
        self.answer(ENGINE + "/info", {"Swarm": {"LocalNodeState": "inactive"}})
        self.volume = {
            "Name": VOLUME_NAME,
            "Driver": "local",
            "Options": None,
            "Scope": "local",
            "Labels": {"com.docker.compose.project": "suite", "com.docker.compose.volume": "state"},
        }
        self.answer(VOLUME_PATH, self.volume)
        self.container = {
            "Id": CID,
            "Name": "/demo",
            "HostConfig": {"Privileged": False},
            "Config": {"Image": "sample:v1", "Env": ["DSN=" + self.hidden], "Cmd": [self.hidden]},
            "State": {"Status": "running", "Health": {"Status": "healthy", "Log": [self.hidden]}},
        }
        self.answer(APP + "/json", self.container)
        self.stack = {
            "Id": 4,
            "Name": "suite",
            "EndpointId": 7,
            "Type": 2,
            "Env": [{"name": "DB_DSN", "value": self.hidden}],
        }
        self.content = (
            'version: "3.8"\nservices:\n  demo:\n    image: sample:v1\n    restart: always\n'
            '    ports:\n      - "8080:80"\n    volumes:\n      - state:/data\n'
            "    environment:\n      DB_PASS: " + self.hidden + "\nvolumes:\n  state: {}\n"
        )
        self.answer(STACK_PATH, self.stack)
        self.file(self.content)
        self.client = Portainer()

    def answer(self, path, data, status=200, method="GET"):
        self.server.responses[method, path] = (status, data)

    def file(self, content):
        self.answer(STACK_PATH + "/file", {"StackFileContent": content})

    def invoke(self, *args, code=0, compact=True):
        self.calls.clear()
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            result = self.client.main(["--compact", *args] if compact else list(args))
        for secret in (self.hidden, self.key):
            self.assertNotIn(secret, out.getvalue() + err.getvalue(), "输出包含敏感内容")
        self.assertEqual(result, code, err.getvalue())
        for _, _, _, _, headers in self.calls:
            self.assertEqual(headers.get("X-API-Key"), self.key)
            self.assertNotIn("Authorization", headers)
            self.assertNotIn("Cookie", headers)
        if code:
            self.assertTrue(err.getvalue())
        if code and "doctor" not in args:
            self.assertFalse(out.getvalue())
            return None
        if compact:
            self.assertEqual(len(out.getvalue().splitlines()), 1)
        return json.loads(out.getvalue())

    def paths(self):
        return [(method, path) for method, path, *_ in self.calls]

    def test_offline_discovery(self):
        self.assertEqual(self.invoke("version")["contract"], "nasvis-cli/v1")
        self.assertEqual(len(self.invoke("ops", "--json")), 20)
        self.assertEqual(len(self.invoke("ops", "--level", "L2")), 4)
        self.assertEqual(len(self.invoke("ops", "--filter", "container-")), 7)
        op = self.invoke("describe", "stack-redeploy")
        self.assertEqual((op["method"], op["level"]), ("PUT", "L1"))
        self.assertFalse(op["inputSchema"]["additionalProperties"])
        self.assertEqual(op["inputSchema"]["required"], ["endpoint", "stack_id"])
        self.assertFalse(self.calls)

    def test_info_and_doctor(self):
        info = self.invoke("info")
        self.assertEqual(
            (info["server_version"], info["endpoint_count"], info["default_endpoint"]), ("2.33.7", 1, 7)
        )
        self.assertEqual(self.paths(), [("GET", "/api/system/status"), ("GET", API)])
        checks = self.invoke("doctor")["checks"]
        self.assertEqual(checks[-1]["name"], "docker_version_read")
        self.assertEqual(len(self.calls), 3)
        self.answer(ENGINE + "/version", {"message": self.hidden}, 403)
        self.assertTrue(self.invoke("doctor", "--raw", code=3)["remediation"])
        self.assertEqual(len(self.calls), 3)
        self.answer("/api/system/status", {"Version": "1.0.0"})
        self.invoke("doctor", code=2)
        self.assertEqual(len(self.calls), 1)

    def test_config_and_authorization_failure(self):
        with patch.dict(os.environ, PORTAINER_API_KEY=""):
            self.assertTrue(self.invoke("doctor", code=2)["remediation"])
            self.assertFalse(self.calls)
        self.invoke("containers", "--profile", "unknown", code=2)
        self.assertFalse(self.calls)
        self.answer(API, {"message": self.hidden + self.key}, 401)
        self.invoke("container-start", "demo", code=3)
        self.assertEqual(self.paths(), [("GET", API)])
        self.answer(API, [])
        self.invoke("doctor", code=3)
        self.assertEqual(len(self.calls), 2)

    def test_deny_untrusted_base_and_non_docker_endpoint(self):
        for suffix in ("/api/users", "/api/settings", "/api/backup", "/%2e%2e", "/../other"):
            with patch.dict(os.environ, PORTAINER_URL=self.url + suffix):
                self.invoke("image-prune", "--confirm", "7/dangling", code=2)
                self.assertFalse(self.calls)
        self.endpoint["Type"] = 5
        self.invoke("stack-stop", "4", code=4)
        self.assertEqual(self.paths(), [("GET", API)])

    def test_endpoint_is_mandatory_and_not_inferred(self):
        del os.environ["PORTAINER_ENDPOINT_ID"]
        self.assertTrue(self.invoke("doctor")["remediation"])
        self.invoke("containers", code=2)
        self.assertFalse(self.calls)
        self.assertEqual(self.invoke("endpoints")[0]["Id"], 7)
        self.invoke("container-start", "demo", "--endpoint", "8", code=4)
        self.assertEqual(self.paths(), [("GET", API)])
        self.endpoint["Status"] = 2
        self.invoke("image-prune", "--endpoint", "7", "--confirm", "7/dangling", code=6)
        self.assertEqual(self.paths(), [("GET", API)])

    def test_reject_unknown_routes_parameters_and_targets_offline(self):
        for args, code in [
            (("users",), 2),
            (("settings",), 2),
            (("backup",), 2),
            (("container-create", "--privileged"), 2),
            (("request", "POST", "/api/users"), 2),
            (("container-stop", "../demo"), 4),
            (("container-start", "demo%2fstart"), 4),
            (("container-start", "demo?force=true"), 4),
            (("stack-delete", "-1"), 2),
            (("volume-remove", "data", "--endpoint", "7/../8"), 2),
            (("container-remove", "demo", "--volumes"), 2),
            (("containers", "--filter", ".*"), 4),
            (("container-logs", "demo", "--tail", "1001"), 2),
            (("container-logs", "demo", "--since", "-1"), 2),
            (("stack-redeploy", "4", "--image", "demo=sample"), 4),
            (("stack-redeploy", "4", "--image", "demo=sample:latest"), 4),
        ]:
            with self.subTest(action=args[0]):
                self.invoke(*args, code=code)
                self.assertFalse(self.calls)

    def test_read_projections_and_filters(self):
        self.answer(
            ENGINE + "/containers/json", [{"Id": CID, "Names": ["/demo"], "Labels": {"x": self.hidden}}]
        )
        result = self.invoke("containers", "--endpoint", "7", "--running", "--filter", "demo")
        self.assertEqual(result, [{"Id": CID, "Names": ["/demo"]}])
        self.assertEqual(self.calls[-1][2]["all"], ["0"])
        self.assertEqual(json.loads(self.calls[-1][2]["filters"][0]), {"name": ["demo"]})
        self.assertEqual(self.invoke("container-inspect", "demo", "--raw")["Config"]["Env"], MASK)
        self.answer(
            APP + "/stats", {"cpu_stats": {"cpu_usage": {"total_usage": 90}}, "memory_stats": {"usage": 42}}
        )
        self.assertEqual(self.invoke("container-stats", "demo")["memory"]["usage"], 42)
        self.assertEqual(self.calls[-1][2], {"stream": ["false"]})
        self.answer("/api/stacks", [self.stack, {"Id": 9, "EndpointId": 8}])
        self.assertEqual([s["Id"] for s in self.invoke("stacks")], [4])
        self.assertEqual(json.loads(self.calls[-1][2]["filters"][0]), {"EndpointID": 7})
        self.assertEqual(self.invoke("stack-file", "4")["services"]["demo"]["image"], "sample:v1")
        for name, route, data in [
            ("images", "images/json", [{"Id": "one", "RepoTags": None, "Labels": {"x": self.hidden}}]),
            ("networks", "networks", [{"Name": "bridge", "Options": {"x": self.hidden}}]),
            ("volumes", "volumes", {"Volumes": [{"Name": "data", "Mountpoint": self.hidden}]}),
        ]:
            self.answer(ENGINE + "/" + route, data)
            self.assertEqual(len(self.invoke(name)), 1)
            self.assertEqual(self.paths(), [("GET", API), ("GET", ENGINE + "/" + route)])

    def test_swarm_and_compose_discovery(self):
        swarm = {"Type": 1, "SwarmId": "cluster-a", "EndpointId": 7, "Id": 5}
        self.answer(
            "/api/stacks", [self.stack, swarm, dict(swarm, EndpointId=8, Id=6), dict(swarm, EndpointId=None)]
        )
        self.answer(ENGINE + "/info", {"Swarm": {"LocalNodeState": "active", "Cluster": {"ID": "cluster-a"}}})
        items = self.invoke("stacks", "--endpoint", "7")
        self.assertEqual([item["Id"] for item in items], [4, 5])
        self.assertEqual(self.paths(), [("GET", API), ("GET", ENGINE + "/info"), ("GET", "/api/stacks")])
        self.assertEqual(
            json.loads(self.calls[-1][2]["filters"][0]), {"EndpointID": 7, "SwarmID": "cluster-a"}
        )
        self.answer(ENGINE + "/info", {"Swarm": {"LocalNodeState": "active", "ControlAvailable": False}})
        self.assertEqual(self.invoke("stacks"), items)
        self.assertEqual(self.calls[-1][2], {})

    def test_interleaved_frames_keep_stream_boundaries(self):
        for channel in (1, 2):
            for prefix, value in (
                (b"DB_PASS=", self.hidden.encode()),
                (b"DB_PA", b"SS=" + self.hidden.encode()),
                (self.key[:10].encode(), self.key[10:].encode()),
            ):
                body = (
                    frame(channel, prefix) + frame(3 - channel, b"notice\n") + frame(channel, value + b"\n")
                )
                self.answer(APP + "/logs", body)
                for flags in ([], ["--raw"]):
                    self.assertEqual(
                        self.invoke("container-logs", "demo", *flags, compact=bool(flags))["logs"], MASK
                    )
        self.answer(
            APP + "/logs",
            frame(1, b"ready\nDB_PA")
            + frame(1, b"SS=" + self.hidden.encode() + b"\n")
            + frame(2, b"notice\n"),
        )
        self.assertEqual(self.invoke("container-logs", "demo")["logs"], "ready\n" + MASK + "\nnotice")

    def test_multiline_secret_not_exposed(self):
        for indicator in ("|-", "|+", ">-", ">2+", "|2- # text"):
            self.answer(APP + "/logs", f"password: {indicator}\n  {self.hidden}\n".encode())
            self.assertEqual(self.invoke("container-logs", "demo", compact=False)["logs"], MASK)
        body = frame(2, b"password: begin\n") + frame(1, b"notice\n") + frame(2, b"  " + self.hidden.encode())
        self.answer(APP + "/logs", body)
        self.assertEqual(self.invoke("container-logs", "demo", "--raw")["logs"], MASK)

    def test_logs_split_frames_utf8_and_boundaries(self):
        # 第二个帧头分布在两个 64 KiB 读取块，中文和敏感字段也跨帧。
        content = "日志\n".encode()
        payload = b"x" * (65536 - 12) + content[:1]
        body = frame(1, payload) + frame(1, content[1:] + b"DB_AU") + frame(2, b"TH=" + self.hidden.encode())
        body += frame(2, b"\n" + self.key[:12].encode()) + frame(1, self.key[12:].encode() + b"\ndone\n")
        self.answer(APP + "/logs", body)
        data = self.invoke("container-logs", "demo", "--raw", "--tail", "30", "--since", "25")
        self.assertEqual(data["logs"], "x" * (65536 - 12) + "日志\n" + MASK + "\n" + MASK + "\ndone")
        self.assertEqual(
            self.calls[-1][2],
            {
                "stdout": ["1"],
                "stderr": ["1"],
                "follow": ["0"],
                "tail": ["30"],
                "since": ["25"],
            },
        )
        self.assertEqual(len(self.calls), 2)

    def test_plain_log_redaction_and_truncated_frames(self):
        lines = ["ok", "ready"] + [
            f"{k}={self.hidden}"
            for k in ("PRIVATE_KEY", "SECRET", "TOKEN", "DB_PASS", "PWD", "COOKIE", "DSN", "AUTH")
        ]
        lines.extend(['{"password":"' + self.hidden + '"}', "db://test:" + self.hidden + "@example.invalid"])
        self.answer(APP + "/logs", "\n".join(lines).encode())
        self.assertIn("ok\nready", self.invoke("container-logs", "demo")["logs"])
        for prefix in ("Cookie:\n", 'AUTH="abc\n', "-----BEGIN DATA-----\n", "ENV: [\n"):
            self.answer(APP + "/logs", (prefix + self.hidden).encode())
            self.assertEqual(self.invoke("container-logs", "demo")["logs"], MASK)
        for broken in (b"\x01\0", frame(2, self.hidden.encode())[:-2], frame(1, b"ready") + b"\x03"):
            self.answer(APP + "/logs", broken)
            self.invoke("container-logs", "demo", code=1)
            self.assertEqual(len(self.calls), 2)

    def test_l2_confirmation_and_preview_no_requests(self):
        for command, obj, target in [
            ("container-remove", ["demo"], "demo"),
            ("stack-delete", ["4"], "4"),
            ("volume-remove", ["state"], "state"),
            ("image-prune", [], "dangling"),
        ]:
            with self.subTest(command=command):
                plan = self.invoke("--dry-run", command, *obj)
                self.assertEqual(plan["target"], "7/" + target)
                self.assertFalse(self.calls)
                for confirm in (
                    [],
                    ["--confirm", target],
                    ["--confirm", "8/" + target],
                    ["--confirm", "7/other"],
                ):
                    self.invoke(command, *obj, *confirm, code=4)
                    self.assertFalse(self.calls)

    def test_container_pin_writes_and_keep_volumes(self):
        exact = ENGINE + "/containers/" + CID
        for action in ("start", "stop", "restart"):
            self.answer(exact + "/" + action, {"opaque": self.hidden}, method="POST")
            self.assertTrue(self.invoke("container-" + action, "demo")["accepted"])
            self.assertEqual(
                self.paths(), [("GET", API), ("GET", APP + "/json"), ("POST", exact + "/" + action)]
            )
        self.answer(exact, b"", 204, "DELETE")
        self.invoke("container-remove", "demo", "--confirm", "7/demo")
        self.assertEqual(self.paths(), [("GET", API), ("GET", APP + "/json"), ("DELETE", exact)])
        self.assertEqual(self.calls[-1][2], {"v": ["false"], "force": ["false"]})
        self.container["Name"] = "/other"
        self.invoke("container-remove", "demo", "--confirm", "7/demo", code=4)
        self.assertEqual(len(self.calls), 2)

    def test_deny_unsafe_container_actions(self):
        for host in (
            {"Privileged": True},
            {"Binds": ["/:/app:ro"]},
            {"Binds": ["/data/..:/app"]},
            {"Binds": ["C:\\:D:\\app"]},
            {"Binds": ["C:/:D:/app"]},
            {"Mounts": [{"Type": "bind", "Source": "/"}]},
            {"Mounts": [{"Type": "bind", "Source": "C:\\"}]},
            {"Mounts": [{"Type": "volume", "VolumeOptions": {"DriverConfig": {"Name": "custom"}}}]},
            {"VolumesFrom": ["other"]},
            {"AutoRemove": True},
        ):
            self.container["HostConfig"] = {"Privileged": False, **host}
            self.invoke("container-restart", "demo", code=4)
            self.assertEqual(self.paths(), [("GET", API), ("GET", APP + "/json")])

    def test_volume_source_rechecked_before_writes(self):
        self.container["Mounts"] = [
            {"Type": "volume", "Driver": "local", "Name": VOLUME_NAME, "Source": "/example/state/_data"}
        ]
        self.container["HostConfig"]["Binds"] = [VOLUME_NAME + ":/data:rw"]
        revision = self.invoke("stack-redeploy", "4", "--dry-run")["revision"]
        self.assertEqual(self.paths()[-1], ("GET", VOLUME_PATH))
        self.volume["Options"] = {"type": "none", "o": "bind", "device": "/"}
        for args in (
            ("container-start", "demo"),
            ("container-restart", "demo"),
            ("stack-start", "4"),
            ("stack-redeploy", "4", "--revision", revision),
            ("stack-redeploy", "4", "--dry-run"),
        ):
            with self.subTest(command=args[0]):
                self.invoke(*args, code=4)
                self.assertEqual(self.paths()[-1], ("GET", VOLUME_PATH))
                self.assertTrue(all(call[0] == "GET" for call in self.calls))
        self.volume.update(Options={}, CreatedAt="changed")
        self.invoke("stack-redeploy", "4", "--revision", revision, code=6)
        self.assertTrue(all(call[0] == "GET" for call in self.calls))
        action = ENGINE + "/containers/" + CID + "/restart"
        self.answer(action, b"", 204, "POST")
        self.invoke("container-restart", "demo")
        self.assertEqual(
            self.paths(), [("GET", API), ("GET", APP + "/json"), ("GET", VOLUME_PATH), ("POST", action)]
        )

    def test_unknown_volume_source_is_not_trusted(self):
        for change in (
            {"Driver": "custom"},
            {"Name": "other"},
            {"Scope": "global"},
            {"Options": {"type": "unknown"}},
            {"Mountpoint": "/"},
            {"Labels": {}},
        ):
            self.answer(VOLUME_PATH, {**self.volume, **change})
            self.invoke("stack-start", "4", code=4)
            self.assertTrue(all(call[0] == "GET" for call in self.calls))
        del self.volume["Options"]
        self.answer(VOLUME_PATH, self.volume)
        for config in (
            {"Binds": [VOLUME_NAME + ":/data"]},
            {"Mounts": [{"Type": "volume", "Source": VOLUME_NAME}]},
        ):
            self.container["HostConfig"] = {"Privileged": False, **config}
            self.invoke("container-start", "demo", code=4)
            self.assertEqual(self.paths(), [("GET", API), ("GET", APP + "/json"), ("GET", VOLUME_PATH)])
        self.answer(VOLUME_PATH, {"error": self.hidden}, 403)
        self.invoke("container-restart", "demo", code=3)
        self.assertEqual(self.paths(), [("GET", API), ("GET", APP + "/json"), ("GET", VOLUME_PATH)])
        self.container["HostConfig"] = {"Privileged": False}
        self.container["Mounts"] = [{"Type": "volume", "Name": "../other"}]
        self.invoke("container-start", "demo", code=4)
        self.assertEqual(self.paths(), [("GET", API), ("GET", APP + "/json")])

    def test_volumes_and_dangling_only(self):
        volume = "state"
        path = ENGINE + "/volumes/" + volume
        self.answer(path, {"Name": "other"})
        self.invoke("volume-remove", volume, "--confirm", "7/state", code=4)
        self.assertEqual(self.paths(), [("GET", API), ("GET", path)])
        self.answer(path, {"Name": volume})
        self.answer(path, b"", 204, "DELETE")
        self.invoke("volume-remove", volume, "--confirm", "7/state")
        self.assertEqual(self.paths(), [("GET", API), ("GET", path), ("DELETE", path)])
        self.assertEqual(self.calls[-1][2], {"force": ["false"]})
        self.answer(ENGINE + "/images/prune", {"ImagesDeleted": [self.hidden]}, method="POST")
        self.invoke("image-prune", "--confirm", "7/dangling")
        self.assertEqual(self.paths(), [("GET", API), ("POST", ENGINE + "/images/prune")])
        self.assertEqual(json.loads(self.calls[-1][2]["filters"][0]), {"dangling": ["true"]})

    def test_write_failure_never_replayed(self):
        for status, code in [(429, 6), (503, 1), (403, 3), (409, 6)]:
            self.answer(STACK_PATH, {"message": self.hidden}, status, "DELETE")
            self.invoke("stack-delete", "4", "--confirm", "7/4", code=code)
            self.assertEqual(self.paths(), [("GET", API), ("GET", STACK_PATH), ("DELETE", STACK_PATH)])
            self.assertEqual(self.calls[-1][2], {"endpointId": ["7"]})

    def test_stack_scope_and_lifecycle(self):
        self.stack["EndpointId"] = 8
        for args in (
            ("stack-file", "4"),
            ("stack-start", "4"),
            ("stack-redeploy", "4", "--dry-run"),
            ("stack-delete", "4", "--confirm", "7/4"),
        ):
            self.invoke(*args, code=4)
            self.assertEqual(self.paths(), [("GET", API), ("GET", STACK_PATH)])
        self.stack["EndpointId"] = 7
        for action in ("start", "stop"):
            self.answer(STACK_PATH + "/" + action, self.stack, method="POST")
            self.invoke("stack-" + action, "4")
            self.assertEqual(self.calls[-1][:3], ("POST", STACK_PATH + "/" + action, {"endpointId": ["7"]}))
            self.assertEqual(len(self.calls), 5 if action == "start" else 3)

    def test_stack_preview_and_apply(self):
        args = ("stack-redeploy", "4", "--image", "demo=sample:v2", "--restart-policy", "demo=no")
        preview = self.invoke(*args, "--dry-run")
        reads = [("GET", API), ("GET", STACK_PATH), ("GET", STACK_PATH + "/file"), ("GET", VOLUME_PATH)]
        self.assertEqual(self.paths(), reads)
        self.assertEqual(preview["images"], {"demo": "sample:v2"})
        self.assertEqual(
            [(c["before"], c["after"]) for c in preview["changes"]],
            [("sample:v1", "sample:v2"), ("always", "no")],
        )
        self.assertFalse(preview["pull_image"])
        self.answer(STACK_PATH, self.stack, method="PUT")
        revision = preview["revision"]
        self.invoke(*args, "--revision", revision)
        self.assertEqual(self.paths(), reads + [("PUT", STACK_PATH)])
        method, path, query, body, headers = self.calls[-1]
        self.assertEqual((method, path, query), ("PUT", STACK_PATH, {"endpointId": ["7"]}))
        self.assertEqual(headers["Content-Type"], "application/json")
        expected = self.content.replace("sample:v1", '"sample:v2"').replace("always", '"no"')
        self.assertEqual(
            json.loads(body),
            {
                "StackFileContent": expected,
                "Env": self.stack["Env"],
                "PullImage": False,
                "Prune": False,
                "RepullImageAndRedeploy": False,
            },
        )
        self.invoke(*args, code=6)
        self.assertEqual(self.paths(), reads)
        self.invoke(*args[:2], "--revision", revision, code=6)
        self.assertEqual(self.paths(), reads)
        self.file(self.content + "# changed\n")
        self.invoke(*args, "--revision", revision, code=6)
        self.assertEqual(self.paths(), reads)

    def test_fail_closed_on_unsafe_compose(self):
        for field in (
            "privileged: true",
            '"privileged": true',
            "privileged: yes",
            "privileged: ${MODE}",
            "volumes:\n      - /:/root:ro",
            "volumes:\n      - type: bind\n        source: /",
            "extends: base",
            "pull_policy: always",
            "build: .",
            "<<: *alias",
            "image: sample:v2",
        ):
            self.file("services:\n  demo:\n    image: sample:v1\n    " + field + "\n")
            for command in ("stack-start", "stack-redeploy"):
                self.invoke(command, "4", code=4)
                self.assertEqual([c[0] for c in self.calls], ["GET"] * 3)
        for ref in ("sample", "sample:latest", "sample:${TAG}"):
            self.file(self.content.replace("sample:v1", ref))
            self.invoke("stack-redeploy", "4", "--dry-run", code=4)
            self.assertEqual(len(self.calls), 3)
            self.assertFalse(self.invoke("stack-file", "4")["supported"])
        self.stack["AdditionalFiles"] = ["extra.yml"]
        self.invoke("stack-start", "4", code=4)
        self.assertEqual(len(self.calls), 2)

    def test_redeploy_requires_preservable_environment(self):
        del self.stack["Env"]
        self.invoke("stack-redeploy", "4", "--dry-run", code=4)
        for field in (
            {"name": "DB_PASS", "value": "*****"},
            {"name": "DB_PASS"},
            {"name": "COMPOSE_FILE", "value": "other.yml"},
        ):
            self.stack["Env"] = [field]
            self.invoke("stack-redeploy", "4", code=4)
            self.assertEqual(self.paths(), [("GET", API), ("GET", STACK_PATH)])

    @unittest.skipIf(sys.version_info < (3, 10), "打包工具需要 Python 3.10+")
    def test_isolated_package(self):
        output = self.root / "dist"
        subprocess.run(
            [sys.executable, "tools/package_release.py", "--output", str(output), "--skill", "portainer"],
            cwd=ROOT,
            check=True,
            capture_output=True,
            timeout=60,
        )
        with zipfile.ZipFile(output / "nasvis-portainer-v0.1.0.zip") as bundle:
            self.assertTrue(all(p.startswith("portainer/") for p in bundle.namelist()))
            bundle.extractall(self.root)
        interpreter = os.getenv("NASVIS_TEST_PYTHON", sys.executable)
        script = "portainer/scripts/portainer_cli.py"
        for args, expected, count in (
            (("version",), {"contract": "nasvis-cli/v1"}, 0),
            (("doctor",), {"remediation": []}, 3),
            (("container-stop", "demo", "--dry-run"), {"target": "7/demo", "dry_run": True}, 0),
            (("stack-redeploy", "4", "--dry-run"), {"target": "7/4", "changes": [], "dry_run": True}, 4),
        ):
            self.calls.clear()
            result = subprocess.run(
                [interpreter, "-I", "-S", script, "--compact", *args],
                check=False,
                cwd=self.root,
                capture_output=True,
                timeout=20,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            output = json.loads(result.stdout)
            self.assertEqual({k: output[k] for k in expected}, expected)
            self.assertEqual(len(self.calls), count)
            self.assertNotIn(self.hidden.encode(), result.stdout + result.stderr)
            self.assertNotIn(self.key.encode(), result.stdout + result.stderr)
            self.assertTrue(all(c[0] == "GET" for c in self.calls))


if __name__ == "__main__":
    unittest.main()
