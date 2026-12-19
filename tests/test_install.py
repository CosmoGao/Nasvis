"""只在临时用户目录内测试真实分发包和安装入口。"""

import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PYTHON = os.environ.get("NASVIS_TEST_PYTHON", sys.executable)
POWERSHELL = shutil.which("pwsh") or shutil.which("powershell")


def snapshot(root):
    return {p.relative_to(root): p.read_bytes() if p.is_file() else None for p in root.rglob("*")}


class InstallTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        cls.dist = Path(temp.name).resolve() / "packages"
        subprocess.run(
            [sys.executable, "tools/package_release.py", "--output", str(cls.dist)],
            cwd=ROOT,
            check=True,
            stdout=subprocess.PIPE,
        )

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.home = self.root / "test home"
        self.home.mkdir()
        self.suite = self.root / "suite with spaces"
        with zipfile.ZipFile(next(self.dist.glob("nasvis-suite-v*.zip"))) as archive:
            archive.extractall(self.suite)

    def test_standalone_governance(self):
        with zipfile.ZipFile(next(self.dist.glob("nasvis-ops-v*.zip"))) as archive:
            self.assertEqual(
                set(archive.namelist()),
                {
                    "nasvis-ops/SKILL.md",
                    "nasvis-ops/references/safety-gates.md",
                    "nasvis-ops/references/workflow-playbooks.md",
                },
            )
            archive.extractall(self.root / "single")
        skill = self.root / "single/nasvis-ops"
        self.assertEqual(snapshot(skill), snapshot(ROOT / "skills/nasvis-ops"))
        entry = skill / "SKILL.md"
        linked = set()
        for doc in skill.rglob("*.md"):
            for relative in re.findall(r"\]\(([^)]+)\)", doc.read_text(encoding="utf-8")):
                path = (doc.parent / relative).resolve(strict=True)
                self.assertIn(skill, path.parents)
                self.assertTrue(path.is_file())
                if doc == entry:
                    linked.add(path)
        self.assertEqual(linked, set((skill / "references").glob("*.md")))

    def installer(self, command):
        def run(*options, ok=True):
            # 不继承真实服务配置，也不让桌面环境的缓存落入实际用户目录。
            env = {
                k: os.environ[k]
                for k in (
                    "PATH",
                    "SystemRoot",
                    "WINDIR",
                    "PATHEXT",
                    "DOTNET_SYSTEM_GLOBALIZATION_INVARIANT",
                )
                if k in os.environ
            }
            env.update(
                HOME=str(self.home),
                USERPROFILE=str(self.home),
                APPDATA=str(self.home / "roaming"),
                LOCALAPPDATA=str(self.home / "app"),
                POWERSHELL_TELEMETRY_OPTOUT="1",
                POWERSHELL_UPDATECHECK="Off",
                PYTHONUTF8="1",
            )
            result = subprocess.run(
                [*command, *options],
                cwd=self.suite,
                env=env,
                capture_output=True,
                timeout=30,
                check=False,
            )
            self.assertEqual(result.returncode == 0, ok, result.stderr)
            return result

        return run

    def check_incomplete(self, name, relative=None):
        run = self.installer([PYTHON, "-I", "-S", "-B", "-X", "utf8", "installers/install.py"])
        existing = self.root / "existing dir"
        if not existing.exists():
            (existing / "empty folder").mkdir(parents=True)
            (existing / "keep").write_bytes(b"untouched")
        before = snapshot(existing)
        unused = self.root / "unused dir"
        for selection in (("--skill", name), ("--all",)):
            for dest in (unused, existing):
                with self.subTest(skill=name, file=relative, selection=selection, dest=dest.name):
                    result = run("--dest", dest, *selection, ok=False)
                    self.assertIn(name.encode(), result.stderr.split())
                    if relative:
                        self.assertIn(relative.encode(), result.stderr)
                    self.assertFalse(unused.exists())
                    self.assertEqual(snapshot(existing), before)

    def test_required_files(self):
        # 从实际解压内容取文件名，独立检查安装器清单。覆盖六个脚本、八份引用和七个入口。
        source = self.suite / "skills"
        for directory in sorted(source.iterdir()):
            for path in sorted(directory.rglob("*")):
                if not path.is_file():
                    continue
                relative = path.relative_to(directory).as_posix()
                original = path.read_bytes()
                for content in (None, b"", " \t\n\u3000".encode()):
                    with self.subTest(content=content):
                        if content is None:
                            path.unlink()
                        else:
                            path.write_bytes(content)
                        self.check_incomplete(directory.name, relative)
                path.write_bytes(original)

    def test_missing_skill_directory(self):
        source = self.suite / "skills"
        for directory in sorted(source.iterdir()):
            saved = directory.rename(self.root / directory.name)
            self.check_incomplete(directory.name)
            saved.rename(directory)

    def test_wrong_service_filenames(self):
        # 改名后的文件即使不允许分发，也要指出原本缺少的必需路径。
        source = self.suite / "skills"
        for name, relative, other in (
            ("115deck", "scripts/deck115_cli.py", "115deck_cli.py"),
            ("moviepilot-mcp", "scripts/moviepilot_mcp.py", "moviepilot_cli.py"),
            ("qnap-mcp", "scripts/qnap_mcp.py", "qnap_cli.py"),
            ("pve", "references/minimal-role.md", "operations.md"),
            ("pve", "scripts/pve_cli.py", "pve.py"),
            ("pve", "scripts/pve_cli.py", "pve_cli.py.bak"),
            ("pve", "references/minimal-role.md", "minimal-role.md.bak"),
            ("nasvis-ops", "SKILL.md", ".SKILL.md"),
        ):
            with self.subTest(renamed=other):
                path = source / name / relative
                saved = path.rename(path.with_name(other))
                self.check_incomplete(name, relative)
                saved.rename(path)

    def test_reject_extra_file_with_complete_skill(self):
        run = self.installer([PYTHON, "-I", "-S", "-B", "-X", "utf8", "installers/install.py"])
        dest = self.root / "empty dir"
        extra = self.suite / "skills/pve/scripts/pve_cli.py.bak"
        extra.write_bytes(b"backup")
        for selection in (("--skill", "pve"), ("--all",)):
            result = run("--dest", dest, *selection, ok=False)
            self.assertIn("非分发文件".encode(), result.stderr)
            self.assertFalse(dest.exists())

    def check_installer(self, command, prefix):
        run = self.installer(command)
        agent, dest, skill, all_skills = (prefix + arg for arg in ("agent", "dest", "skill", "all"))
        source = self.suite / "skills"
        script = source / "pve/scripts/pve_cli.py"
        saved = script.rename(self.root / script.name)
        result = run(dest, "./empty dir", all_skills, ok=False)
        self.assertEqual(result.returncode, 1)
        self.assertIn(b"pve_cli.py", result.stderr)
        self.assertFalse((self.suite / "empty dir").exists())
        # 单装不依赖其他服务完整。
        run(dest, "./one skill", skill, "115deck")
        self.assertEqual(snapshot(self.suite / "one skill/115deck"), snapshot(source / "115deck"))
        saved.rename(script)

        full = self.suite / "empty dir"
        run(dest, "./empty dir", all_skills)
        self.assertEqual(len(list(full.iterdir())), 7)
        self.assertEqual(snapshot(full), snapshot(source))
        for entry in full.glob("*/SKILL.md"):
            os.utime(entry, (1000000000, 1000000000))
        result = run(dest, "./empty dir", all_skills)
        self.assertEqual(len(result.stdout.splitlines()), 7)
        self.assertEqual(snapshot(full), snapshot(source))
        for entry in full.glob("*/SKILL.md"):
            self.assertEqual(entry.stat().st_mtime, 1000000000)

        # 排在治理包之前，验证后续检查失败时不会写入已排队的 Skill。
        sample = source / "example"
        sample.mkdir()
        (sample / "SKILL.md").write_text("sample", encoding="utf-8")
        scripts = sample / "scripts"
        scripts.mkdir()
        (scripts / "sample_cli.py").write_text("# sample", encoding="utf-8")
        profile = self.home / ".profile"
        profile.write_bytes(b"untouched")
        single = (agent, "codex", skill, "nasvis-ops")
        run(*single)
        target = self.home / ".agents/skills"
        self.assertEqual([p.name for p in target.iterdir()], ["nasvis-ops"])
        installed = target / "nasvis-ops"
        self.assertEqual(snapshot(installed), snapshot(source / "nasvis-ops"))
        entry = installed / "SKILL.md"
        os.utime(entry, (1000000000, 1000000000))
        run(*single)
        self.assertEqual(entry.stat().st_mtime, 1000000000)

        entry.write_bytes(b"local edit")
        before = snapshot(target)
        run(agent, "codex", all_skills, ok=False)
        self.assertEqual(snapshot(target), before)
        self.assertEqual(profile.read_bytes(), b"untouched")
        self.assertFalse((self.home / ".config/nasvis").exists())

        unused = self.root / "unused"
        existing = self.root / "existing"
        existing.mkdir()
        (existing / "keep").write_bytes(b"untouched")
        refs = source / "nasvis-ops/references"
        for missing in (refs, refs / "safety-gates.md", refs / "workflow-playbooks.md"):
            saved = missing.rename(self.root / missing.name)
            for selection in ((skill, "nasvis-ops"), (all_skills,)):
                for directory in (unused, existing):
                    with self.subTest(missing=missing.name, selection=selection, dest=directory.name):
                        run(dest, str(directory), *selection, ok=False)
                        self.assertFalse(unused.exists())
                        self.assertEqual(list(existing.iterdir()), [existing / "keep"])
                        self.assertEqual((existing / "keep").read_bytes(), b"untouched")
            saved.rename(missing)

        custom = self.root / "alternate path" / "skills"
        run(dest, str(custom), all_skills)
        self.assertEqual(snapshot(custom), snapshot(source))
        conflict = self.root / "conflict"
        conflict.mkdir()
        (conflict / sample.name).write_bytes(b"keep")
        run(dest, str(conflict), all_skills, ok=False)
        self.assertEqual(snapshot(conflict), {Path(sample.name): b"keep"})

        run(dest, str(unused), skill, "../installers", ok=False)
        run(dest, str(unused), skill, "missing", ok=False)
        (sample / ".env").write_bytes(b"")
        run(dest, str(unused), all_skills, ok=False)
        source.rename(self.suite / "missing")
        run(dest, str(unused), all_skills, ok=False)
        self.assertFalse(unused.exists())

    @unittest.skipIf(os.name == "nt", "POSIX 入口在 Linux 和 macOS 运行")
    def test_shell(self):
        self.check_installer(["sh", self.suite / "installers/install.sh"], "--")

    @unittest.skipUnless(POWERSHELL, "未安装 PowerShell")
    def test_powershell(self):
        self.check_installer(
            [
                POWERSHELL,
                "-NoProfile",
                "-NonInteractive",
                "-File",
                self.suite / "installers/install.ps1",
            ],
            "-",
        )

    @unittest.skipIf(os.name == "nt", "Windows 创建符号链接需要额外权限")
    def test_reject_links(self):
        dest = self.root / "dest"
        dest.mkdir()
        link = dest / "nasvis-ops"
        link.symlink_to(self.home, target_is_directory=True)
        cmd = [sys.executable, "-I", "-S", self.suite / "installers/install.py", "--dest", dest, "--all"]
        for location in (link, self.suite / "skills/nasvis-ops/references/link.md"):
            if location != link:
                link.unlink()
                location.symlink_to(ROOT / "README.md")
            result = subprocess.run(cmd, capture_output=True, timeout=15, check=False)
            self.assertNotEqual(result.returncode, 0)
            self.assertTrue(location.is_symlink())
            self.assertEqual(snapshot(self.home), {})
            self.assertEqual(list(dest.iterdir()), [link] if location == link else [])
