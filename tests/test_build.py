"""所有服务、违规样本和压缩包只存在于测试自己的临时工作树。"""

import base64
import hashlib
import json
import os
import shutil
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

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

from build_skills import build
from package_release import package
from test_common import Handler
from validate import LIMIT, audit_python, scan, validate, validated_release

SOURCE = """from nasvis_common.cli_base import Service
from nasvis_common.config import ConfigSpec
from nasvis_common.guards import Operation

SKILL = "sample-mcp"


class Sample(Service):
    spec = ConfigSpec("sample", "SAMPLE")
    mcp_path = "/mcp"
    operations = {"find": Operation("L0"), "remove": Operation("L2", target=("id",))}


if __name__ == "__main__":
    raise SystemExit(Sample().main())
"""
DOCUMENT = """---
name: sample-mcp
description: "临时验证"
metadata:
  version: "0.1.0"
  suite: nasvis
  contract: nasvis-cli/v1
  license: Apache-2.0
  category: nas
  prerequisite: none
---
## 前置要求
## 配置
## 安全分级
## 常用 L0 命令
## 动态发现
## 审计
"""


class BuildTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        for name in ("LICENSE", "NOTICE"):
            shutil.copyfile(ROOT / name, self.root / name)
        shutil.copytree(
            ROOT / "src/nasvis_common",
            self.root / "src/nasvis_common",
            ignore=shutil.ignore_patterns("__pycache__"),
        )
        self.source = self.root / "src/services/sample_mcp.py"
        self.source.parent.mkdir()
        self.source.write_text(SOURCE, encoding="utf-8")
        self.skill = self.root / "skills/sample-mcp"
        self.skill.mkdir(parents=True)
        self.document = self.skill / "SKILL.md"
        self.document.write_text(DOCUMENT, encoding="utf-8")
        self.script = self.skill / "scripts/sample_mcp.py"

    def test_build_and_drift(self):
        with self.assertRaises(ValueError):
            build(self.root, check=True)
        build(self.root)
        first = self.script.read_bytes()
        self.assertIn(b"Source SHA-256", first)
        self.assertNotIn(b"from nasvis_common", first)
        build(self.root, check=True)
        self.script.write_bytes(first + b"\n")
        with self.assertRaises(ValueError):
            validate(self.root)
        build(self.root)
        self.assertEqual(first, self.script.read_bytes())
        self.source.write_text(SOURCE + "\n", encoding="utf-8")
        with self.assertRaises(ValueError):
            build(self.root, check=True)
        self.source.unlink()
        with self.assertRaises(ValueError):
            build(self.root, check=True)

    def test_multiple_services(self):
        extra = self.source.with_name("deck115.py")
        extra.write_text(SOURCE.replace("sample-mcp", "115deck"), encoding="utf-8")
        services = build(self.root)
        self.assertEqual(services["115deck"][1].name, "deck115_cli.py")
        self.assertEqual(services["sample-mcp"][1], self.script)
        self.assertNotEqual(services["115deck"][1].read_bytes(), self.script.read_bytes())

    def test_dependency_gate(self):
        with self.source.with_name("other.py").open("w", encoding="utf-8") as stream:
            stream.write("import external_package\n")
        with self.assertRaisesRegex(ValueError, "标准库"):
            validate(self.root)
        self.source.with_name("other.py").unlink()
        self.source.write_text(SOURCE + "\nimport external_package\n", encoding="utf-8")
        build(self.root)
        with self.assertRaisesRegex(ValueError, "标准库"):
            audit_python(self.script.read_text(encoding="utf-8"))
        for source in (
            "from external_package import item",
            "import fcntl",
            "import tomllib",
            "open('example')",
            "path.read_text()",
            "path.write_text('sample')",
            "__import__('external_package')",
        ):
            with self.subTest(source=source), self.assertRaises(ValueError):
                audit_python(source)

    def test_document_and_structure(self):
        build(self.root)
        for wrong in ("license", "name", "description", "安全分级", "metadata", "contract"):
            self.document.write_text(DOCUMENT.replace(wrong, "wrong"), encoding="utf-8")
            with self.subTest(wrong=wrong), self.assertRaises(ValueError):
                validate(self.root)
        self.document.write_text(DOCUMENT, encoding="utf-8")
        refs = self.skill / "references"
        refs.mkdir()
        for file in ("SKILL.md", ".hidden", "data.bin", "large.md"):
            target = refs / file
            target.write_bytes(b"x" * (LIMIT if file == "large.md" else 1))
            with self.subTest(file=file), self.assertRaises(ValueError):
                validate(self.root)
            target.unlink()
        (self.root / "LICENSE").write_bytes(b"wrong")
        with self.assertRaises(ValueError):
            validate(self.root)

    def test_scan(self):
        for octets in ((10, 0, 0, 1), (172, 31, 20, 1), (192, 168, 1, 2)):
            for suffix in ("", ".", "。"):
                with self.assertRaises(ValueError):
                    scan(".".join(map(str, octets)) + suffix, "example.md")
        for text in (
            "/" + "Users" + "/sample",
            "/" + "share" + "/folder",
            "dk_" + "live_" + "sample",
            "PVEAPI" + "Token=" + "example",
            "ey" + "Jabc.def.xyz",
            "-----BEGIN " + "PRIVATE KEY-----",
            "mention" + "://issue/example",
            "SPDX-License-" + "Identifier: " + "G" + "PL-3.0",
            "https:" + "//sample" + ".invalid",
            "SAMPLE_KEY=" + "generated",
            "PVE_API_" + "TOKEN=demo@sample!test=" + uuid.uuid4().hex,
            "SAMPLE_" + "API_KEY=" + base64.b64encode(uuid.uuid4().bytes).decode("ascii"),
        ):
            with self.assertRaises(ValueError):
                scan(text, "example.md")
        scan("https://lab.example.invalid\nhttps://192.0.2.1\n", "example.md")
        scan('export SAMPLE_API_KEY="REPLACE_ME" # example', "env.example")
        build(self.root)
        (self.root / "extra.md").write_text("/" + "home" + "/sample", encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "本机路径"):
            validate(self.root)

    def test_ignored_files_excluded_from_release(self):
        subprocess.run(["git", "init", "-q"], cwd=self.root, check=True)
        shutil.copyfile(ROOT / ".gitignore", self.root / ".gitignore")
        build(self.root)
        hidden = self.skill / "references/lab.env.md"
        hidden.parent.mkdir()
        hidden.write_text("local only", encoding="utf-8")
        subprocess.run(["git", "check-ignore", "-q", str(hidden)], cwd=self.root, check=True)
        output = self.root / "dist"
        for name in ("sample-mcp", None):
            with self.assertRaisesRegex(ValueError, "未通过仓库扫描"):
                package(self.root, output, name)
            self.assertFalse(output.exists())
        hidden.unlink()
        with (self.root / ".gitignore").open("a", encoding="utf-8") as stream:
            stream.write("\nREADME.md\n")
        (self.root / "README.md").write_text("local only", encoding="utf-8")
        # 不完整的开发目录只允许构建单包，不能再静默跳过套件必需文件。
        with self.assertRaisesRegex(ValueError, "README.md"):
            package(self.root, output)
        self.assertFalse(output.exists())
        package(self.root, output, "sample-mcp")
        with zipfile.ZipFile(output / "nasvis-sample-mcp-v0.1.0.zip") as archive:
            self.assertNotIn("README.md", archive.namelist())

    def test_archive_uses_scanned_bytes(self):
        build(self.root)
        snapshot = validated_release(self.root)
        self.document.write_text("changed", encoding="utf-8")
        output = self.root / "dist"
        with patch("package_release.validated_release", return_value=snapshot):
            package(self.root, output, "sample-mcp")
        for path in output.glob("*.zip"):
            with zipfile.ZipFile(path) as archive:
                doc = next(item for item in archive.namelist() if item.endswith("SKILL.md"))
                self.assertEqual(archive.read(doc).decode().splitlines(), DOCUMENT.splitlines())

    def test_packaged_site_and_secret_isolation(self):
        build(self.root)
        output = self.root / "dist"
        package(self.root, output, "sample-mcp")
        with tempfile.TemporaryDirectory() as tmp, zipfile.ZipFile(next(output.glob("*.zip"))) as archive:
            archive.extractall(tmp)
            server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
            self.addCleanup(server.server_close)
            server.session = server.rpc_error = None
            server.errors, server.calls, server.sse = {}, [], False
            marker = uuid.uuid4().hex
            server.result = {"structuredContent": {"ROLLBOOK_KEY": marker}}
            thread = threading.Thread(target=server.serve_forever)
            thread.start()
            self.addCleanup(thread.join)
            self.addCleanup(server.shutdown)
            address = f"http://127.0.0.1:{server.server_port}"
            secret = uuid.uuid4().hex
            for filename, url, key in (
                ("sample.env", "https://a.example.invalid", secret),
                ("other", address, uuid.uuid4().hex),
            ):
                path = Path(tmp) / filename
                path.write_text(f"SAMPLE_URL={url}\nSAMPLE_API_KEY={key}", encoding="utf-8")
                path.chmod(0o600)
            python = os.environ.get("NASVIS_TEST_PYTHON", sys.executable)
            env = {k: os.environ[k] for k in ("SystemRoot", "WINDIR", "PATH") if k in os.environ}
            env.update(NASVIS_CONFIG_DIR=tmp, NO_PROXY="*", SAMPLE_API_KEY=secret)

            def invoke(*args):
                return subprocess.run(
                    [python, "-I", "-S", "sample-mcp/scripts/sample_mcp.py", *args],
                    cwd=tmp,
                    env=env,
                    capture_output=True,
                    check=False,
                    timeout=15,
                )

            self.assertEqual(invoke("info", "--env-file", "other").returncode, 2)
            self.assertFalse(server.calls)
            del env["SAMPLE_API_KEY"]
            result = invoke("call", "find", "--raw", "--env-file", "other")
            self.assertEqual(result.returncode, 0)
            self.assertEqual(
                json.loads(result.stdout)["result"]["structuredContent"]["ROLLBOOK_KEY"], "[REDACTED]"
            )
            self.assertNotIn(marker.encode(), result.stdout + result.stderr)

    def test_standalone_and_reproducible_packages(self):
        governance = self.root / "skills/nasvis-ops"
        governance.mkdir()
        (governance / "SKILL.md").write_text(
            DOCUMENT.replace("sample-mcp", "nasvis-ops").replace("category: nas", "category: governance"),
            encoding="utf-8",
        )
        build(self.root)
        dist = self.root / "dist"
        first, second = dist / "one", dist / "two"
        for output in (first, second):
            self.assertEqual(len(package(self.root, output, "sample-mcp")), 1)
            self.assertEqual(
                sorted(p.name for p in output.iterdir()), ["SHA256SUMS", "nasvis-sample-mcp-v0.1.0.zip"]
            )
        sums = (first / "SHA256SUMS").read_bytes()
        self.assertEqual(sums, (second / "SHA256SUMS").read_bytes())
        for line in sums.decode().splitlines():
            digest, name = line.split()
            data = (first / name).read_bytes()
            self.assertEqual(hashlib.sha256(data).hexdigest(), digest)
            self.assertEqual(data, (second / name).read_bytes())
            with zipfile.ZipFile(first / name) as archive:
                self.assertEqual(archive.namelist(), sorted(archive.namelist()))
                for member in archive.infolist():
                    self.assertEqual(member.date_time, (1980, 1, 1, 0, 0, 0))
                    mode = 0o755 if member.filename.endswith(".py") else 0o644
                    self.assertEqual((member.external_attr >> 16) & 0o777, mode)
        with tempfile.TemporaryDirectory() as tmp:
            with zipfile.ZipFile(first / "nasvis-sample-mcp-v0.1.0.zip") as archive:
                self.assertEqual(
                    archive.namelist(), ["sample-mcp/SKILL.md", "sample-mcp/scripts/sample_mcp.py"]
                )
                archive.extractall(tmp)
            python = os.environ.get("NASVIS_TEST_PYTHON", sys.executable)
            env = {k: os.environ[k] for k in ("SystemRoot", "WINDIR", "PATH") if k in os.environ}
            env["NASVIS_CONFIG_DIR"] = tmp
            script = "sample-mcp/scripts/sample_mcp.py"
            for args, code, field in (
                (["version"], 0, "contract"),
                (["doctor"], 2, "remediation"),
                (["call", "remove", '{"id":42}', "--dry-run"], 0, "dry_run"),
            ):
                if "--dry-run" in args:
                    env.update(SAMPLE_URL="https://lab.example.invalid", SAMPLE_API_KEY=uuid.uuid4().hex)
                proc = subprocess.run(
                    [python, "-I", "-S", "-X", "utf8", script, *args],
                    capture_output=True,
                    check=False,
                    cwd=tmp,
                    env=env,
                    timeout=15,
                )
                self.assertEqual(proc.returncode, code)
                self.assertTrue(json.loads(proc.stdout)[field])
