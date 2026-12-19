"""验证候选产物和导入格式。只在临时目录安装，不导入工作区或触发发布。"""

import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PYTHON = os.environ.get("NASVIS_TEST_PYTHON", sys.executable)
TAG = "v0.1.0"
# 各服务选一个无需在线预检的 L1 动作。HBS 启动即使预览也会读取远端任务。
PREVIEWS = {
    "moviepilot-mcp": ("mediaserver", "library.scan", "--server", "demo"),
    "qnap-mcp": ("call", "hbs_stop_job", '{"job_id":"task-7"}'),
    "pve": ("snapshot-create", "demo", "101", "before_update"),
    "portainer": ("container-restart", "demo", "--endpoint", "7"),
    "rollbook": (
        "propose-change",
        "service:demo",
        '{"name":"演示服务"}',
        "--rev",
        "7",
        "--reason",
        "已核对部署登记表中的服务名称",
    ),
    "115deck": ("sync-trigger", "job-1"),
}
SINGLES = {f"nasvis-{name}-{TAG}.zip": name for name in PREVIEWS}
SINGLES[f"nasvis-ops-{TAG}.zip"] = "nasvis-ops"
SUITE = f"nasvis-suite-{TAG}.zip"
EXTRAS = {
    "README.md",
    "README.en.md",
    "CHANGELOG.md",
    "LICENSE",
    "NOTICE",
    "examples/env.example",
    "examples/profiles.env.example",
    "installers/install.py",
    "installers/install.sh",
    "installers/install.ps1",
}


def build_candidate(root, output, tag=TAG):
    return subprocess.run(
        [sys.executable, "tools/package_release.py", "--tag", tag, "--output", output],
        cwd=root,
        capture_output=True,
        timeout=120,
        check=False,
    )


def snapshot(directory):
    return {p.relative_to(directory).as_posix(): p.read_bytes() for p in directory.rglob("*") if p.is_file()}


def sandbox(home):
    env = {k: os.environ[k] for k in ("PATH", "SystemRoot", "WINDIR") if k in os.environ}
    env.update(HOME=str(home), USERPROFILE=str(home), NASVIS_CONFIG_DIR=str(home))
    return env


class PackagingSmokeTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        cls.temp = Path(temp.name).resolve()
        cls.first = cls.temp / "first"
        cls.second = cls.temp / "second"
        for output in (cls.first, cls.second):
            build_candidate(ROOT, output).check_returncode()

    def test_reproducible_archives_and_complete_manifest(self):
        expected = set(SINGLES) | {SUITE}
        manifest = []
        for name in sorted(expected):
            data = (self.first / name).read_bytes()
            self.assertTrue(data == (self.second / name).read_bytes(), name)
            manifest.append(f"{hashlib.sha256(data).hexdigest()}  {name}\n")
            with zipfile.ZipFile(self.first / name) as archive:
                self.assertEqual(archive.namelist(), sorted(set(archive.namelist())))
                self.assertIsNone(archive.testzip())
                for entry in archive.infolist():
                    self.assertEqual(entry.date_time, (1980, 1, 1, 0, 0, 0))
                    mode = 0o100755 if entry.filename.endswith((".py", ".sh")) else 0o100644
                    self.assertEqual(entry.external_attr >> 16, mode)
        for output in (self.first, self.second):
            self.assertEqual({p.name for p in output.iterdir()}, expected | {"SHA256SUMS"})
            self.assertEqual((output / "SHA256SUMS").read_bytes(), "".join(manifest).encode())

    def test_single_import_layout_and_cli(self):
        for filename, name in SINGLES.items():
            with self.subTest(skill=name), tempfile.TemporaryDirectory() as tmp:
                base = Path(tmp).resolve()
                package = self.first / filename
                self.assertLess(package.stat().st_size, 16 * 1024 * 1024)
                with zipfile.ZipFile(package) as archive:
                    names = archive.namelist()
                    self.assertLessEqual(len(names), 512)
                    self.assertLess(sum(i.file_size for i in archive.infolist()), 8 * 1024 * 1024)
                    self.assertEqual(
                        [p for p in names if p.lower().endswith("/skill.md")], [f"{name}/SKILL.md"]
                    )
                    for entry in archive.infolist():
                        self.assertLess(entry.file_size, 1024 * 1024)
                        self.assertRegex(
                            entry.filename,
                            rf"^{name}/(SKILL\.md|references/[a-z-]+\.md|scripts/[a-z0-9_]+\.py)$",
                        )
                        archive.read(entry).decode("utf-8")
                    archive.extractall(base)
                skill = base / name
                self.assertTrue(snapshot(skill) == snapshot(ROOT / "skills" / name))
                doc = (skill / "SKILL.md").read_text(encoding="utf-8")
                self.assertIn(f"\nname: {name}\n", doc)
                self.assertIn(f'\n  version: "{TAG[1:]}"\n', doc)
                refs = list((skill / "references").glob("*.md"))
                self.assertTrue(refs)
                for ref in refs:
                    self.assertIn(f"](references/{ref.name})", doc)
                if name == "nasvis-ops":
                    self.assertFalse((skill / "scripts").exists())
                    self.assertEqual({p.stem for p in refs}, {"safety-gates", "workflow-playbooks"})
                    continue

                (script,) = (skill / "scripts").glob("*.py")
                self.assertIn(f"scripts/{script.name} version", doc)
                self.check_cli(script, name, base)

    def check_cli(self, script, name, base):
        def invoke(*args, code=0):
            proc = subprocess.run(
                [PYTHON, "-I", "-S", "-X", "utf8", script, *args],
                cwd=base,
                env=sandbox(base),
                capture_output=True,
                timeout=15,
                check=False,
            )
            self.assertEqual(proc.returncode, code)
            self.assertNotIn(b"REPLACE_ME", proc.stdout + proc.stderr)
            return json.loads(proc.stdout)

        version = invoke("version")
        self.assertEqual(version["version"], TAG[1:])
        self.assertEqual(version["contract"], "nasvis-cli/v1")
        diagnosis = invoke("doctor", code=2)
        self.assertTrue(diagnosis["remediation"])
        self.assertIn({"name": "config", "ok": False, "code": 2}, diagnosis["checks"])
        config = base / "env"
        config.write_bytes((ROOT / "examples/env.example").read_bytes())
        config.chmod(0o600)
        plan = invoke(*PREVIEWS[name], "--dry-run")
        self.assertIs(plan["dry_run"], True)
        self.assertEqual(plan["level"], "L1")
        self.assertTrue(plan["target"])

    def test_suite_and_local_presets(self):
        with zipfile.ZipFile(self.first / SUITE) as archive:
            expected = {path: (ROOT / path).read_bytes() for path in EXTRAS}
            for filename in SINGLES:
                with zipfile.ZipFile(self.first / filename) as single:
                    expected.update({"skills/" + path: single.read(path) for path in single.namelist()})
            self.assertEqual(set(archive.namelist()), set(expected))
            for path, data in expected.items():
                self.assertTrue(archive.read(path) == data, path)
            suite = self.temp / "local suite"
            archive.extractall(suite)
        for doc in ("README.md", "README.en.md"):
            text = (suite / doc).read_text(encoding="utf-8")
            for filename in (*SINGLES, SUITE, "SHA256SUMS"):
                self.assertIn(filename, text)
            self.assertIn(
                "skill import --url https://github.com/CosmoGao/Nasvis/tree/main/skills/nasvis-ops", text
            )
            self.assertIn(f"skill import --file nasvis-ops-{TAG}.zip", text)
        home = self.temp / "empty home"
        home.mkdir()
        skills = snapshot(suite / "skills")
        for agent in ("claude", "codex", "cursor", "openclaw", "workbuddy"):
            with self.subTest(agent=agent):
                subprocess.run(
                    [
                        PYTHON,
                        "-I",
                        "-S",
                        "-X",
                        "utf8",
                        suite / "installers/install.py",
                        "--agent",
                        agent,
                        "--all",
                    ],
                    cwd=home,
                    env=sandbox(home),
                    capture_output=True,
                    timeout=30,
                    check=True,
                )
                directory = ".agents" if agent == "codex" else "." + agent
                self.assertTrue(snapshot(home / directory / "skills") == skills)

    def test_rejected_tags(self):
        for tag in ("", "0.1.0", "v0.1", "v00.1.0", "v0.1.0-rc.1", "v0.1.0+meta", "v0.1.1"):
            with self.subTest(tag=tag):
                output = self.temp / "rejected"
                self.assertNotEqual(build_candidate(ROOT, output, tag).returncode, 0)
                self.assertFalse(output.exists())

    def test_rejected_inputs(self):
        # 完整复制打包输入到无 Git 的隔离树，先确认同一命令可成功，逐项破坏后再还原。
        tree = self.temp / "source"
        for folder in ("tools", "src", "skills", "examples", "installers"):
            shutil.copytree(ROOT / folder, tree / folder, ignore=shutil.ignore_patterns("__pycache__"))
        for path in EXTRAS:
            if "/" not in path:
                shutil.copyfile(ROOT / path, tree / path)
        build_candidate(tree, self.temp / "baseline").check_returncode()
        marker = b"synthetic" + b"Only"
        for relative, change in (
            ("CHANGELOG.md", lambda data: data.replace(b"v0.1.0", b"v0.2.0")),
            ("skills/nasvis-ops/SKILL.md", lambda data: data.replace(b"0.1.0", b"0.2.0")),
            ("skills/pve/SKILL.md", lambda data: data.replace(b"0.1.0", b"0.2.0")),
            ("installers/install.ps1", None),
            ("skills/pve/references/minimal-role.md", None),
            ("examples/env.example", lambda data: data.replace(b"REPLACE_ME", marker)),
            ("LICENSE", lambda data: data + b"changed"),
        ):
            with self.subTest(path=relative):
                file = tree / relative
                original = file.read_bytes()
                if change:
                    file.write_bytes(change(original))
                else:
                    file.unlink()
                output = self.temp / "refused"
                result = build_candidate(tree, output)
                file.write_bytes(original)
                self.assertNotEqual(result.returncode, 0)
                self.assertNotIn(marker, result.stdout + result.stderr)
                self.assertFalse(output.exists())
