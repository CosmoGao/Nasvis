"""公开前门禁。只报告规则与位置，避免在日志回显命中内容。"""

import ast
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

from build_skills import NAME, ROOT, build

LICENSE_SHA = "cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30"
LIMIT = 1024 * 1024
SUITE_FILES = (
    "README.md",
    "README.en.md",
    "CHANGELOG.md",
    "LICENSE",
    "NOTICE",
    "installers/install.sh",
    "installers/install.ps1",
    "installers/install.py",
    "examples/env.example",
    "examples/profiles.env.example",
)
RULES = {
    "私网地址": r"(?<![\d.])(?:10\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])|192\.168)"
    r"(?:\.\d{1,3}){2}(?!\d|\.\d)|(?<![\w:])f[cd][\da-f]{2}:[\da-f:]+:",
    "本机路径": r"(?:/(?:share|Users|home|volume\d+|mnt|Volumes)/|[a-z]:[\\/]+Users[\\/]+)[\w.-]+",
    "内部链接": r"(?:mention|file)://|\b(?!env\.local\b)[\w.-]+\.(?:local|lan|internal)\b",
    "凭据": r"\bdk_live_[\w-]+|\bPVEAPIToken=[^\s'\x22]+|eyJ[\w-]+\.[\w-]+\.[\w-]+|"
    r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----|(?:gh[pousr]_|github_pat_)[\w]{10,}|"
    r"https?://[^/\s]+:[^/\s]+@|\bBearer\s+(?!REPLACE_ME\b)[\w.-]{10,}",
    "明文配置": r"""(?m)^\s*(?:export\s+)?(?:\w+_)?(?:API_KEY|TOKEN|SECRET|KEY|PASSWORD|COOKIE)"""
    r"""\s*=\s*["']?(?!REPLACE_ME(?:["']?\s*(?:#.*)?$)|["'$<\s])[\w+/.@!=-]{6,}\s*["']?\s*(?:#.*)?$""",
    "许可": r"GNU (?:Affero )?General Public License|(?:SPDX-License-Identifier|license)[:=]\s*['\x22]?[AL]?GPL\b",
}
UNAVAILABLE = {"tomllib", "distutils", "imp", "asyncore", "asynchat", "smtpd"}
PLATFORM_SPECIFIC = {"fcntl", "grp", "pwd", "resource", "termios", "tty", "posix", "msvcrt", "winreg"}
SECTIONS = ("前置", "配置", "安全分级", "L0", "发现", "审计")


def scan(text, relative):
    for rule, pattern in RULES.items():
        match = re.search(pattern, text, re.IGNORECASE)
        if match:
            number = text.count("\n", 0, match.start()) + 1
            raise ValueError(f"{relative}:{number} 未通过{rule}检查")
    for host in re.findall(r"https?://([\w.-]+)(?=[:/\s\x22')\x60]|$)", text, re.IGNORECASE):
        if host.lower() in ("github.com", "www.apache.org", "apache.org", "example.invalid"):
            continue
        if host.lower().endswith(".example.invalid"):
            continue
        if re.fullmatch(r"(?:192\.0\.2|198\.51\.100|203\.0\.113)\.\d{1,3}", host):
            continue
        if relative.startswith("tests/") and host in ("localhost", "127.0.0.1"):
            continue
        raise ValueError(f"{relative} 含未经核对的地址")


def audit_python(script, *, source=False):
    tree = ast.parse(script, feature_version=(3, 9))
    for node in ast.walk(tree):
        if isinstance(node, (ast.ImportFrom, ast.Import)):
            if (
                source
                and isinstance(node, ast.ImportFrom)
                and (node.module or "").startswith("nasvis_common.")
            ):
                continue
            if isinstance(node, ast.ImportFrom) and node.level:
                raise ValueError("脚本含外部相对导入")
            names = [node.module] if isinstance(node, ast.ImportFrom) else [x.name for x in node.names]
            for name in names:
                base = name.split(".")[0]
                if base not in sys.stdlib_module_names or base in UNAVAILABLE:
                    raise ValueError("运行时仅允许 Python 3.9+ 标准库")
                if node in tree.body and base in PLATFORM_SPECIFIC:
                    raise ValueError("禁止顶层导入平台专属模块")
        if isinstance(node, ast.Call):
            fn = getattr(node.func, "id", getattr(node.func, "attr", ""))
            if fn in ("__import__", "import_module", "exec", "eval"):
                raise ValueError("脚本不允许动态加载代码")
            if fn not in ("open", "read_text", "write_text"):
                continue
            if (
                fn == "open"
                and isinstance(node.func, ast.Attribute)
                and (
                    getattr(node.func.value, "id", None) == "os"
                    or getattr(node.func.value, "attr", None) == "opener"
                )
            ):
                continue
            kwargs = {k.arg: k.value for k in node.keywords}
            if fn == "open":
                mode_index = 0 if isinstance(node.func, ast.Attribute) else 1
                mode = kwargs.get("mode", node.args[mode_index] if len(node.args) > mode_index else None)
                if "b" in str(getattr(mode, "value", "")):
                    continue
            if getattr(kwargs.get("encoding"), "value", "") not in ("utf-8", "utf-8-sig"):
                raise ValueError("文本读写必须明确指定 UTF-8")


def frontmatter(document, name):
    """只接受模板需要的 YAML 子集，两层映射、单行纯量，无别名或标签。"""
    parts = document.split("\n---\n", 1)
    if not document.startswith("---\n") or len(parts) != 2:
        raise ValueError("缺少文档头")
    fields, metadata = {}, {}
    target = fields
    for line in parts[0].splitlines()[1:]:
        if line == "metadata:" and target is fields:
            target = metadata
            continue
        indent = "" if target is fields else "  "
        match = re.fullmatch(indent + r"([a-z][a-z_-]*): +(\S.*)", line)
        if not match:
            raise ValueError("文档头格式错误")
        key, value = match.groups()
        if value.startswith('"'):
            value = json.loads(value)
        elif value.startswith("'") and re.fullmatch(r"'(?:[^']|'')*'", value):
            value = value[1:-1].replace("''", "'")
        elif not re.fullmatch(r"[\w][^#\n]*", value) or ": " in value:
            raise ValueError("复杂字段请使用双引号")
        if key in target or not value.strip():
            raise ValueError("字段重复或为空")
        target[key] = value
    if fields.get("name") != name or not fields.get("description"):
        raise ValueError("Skill 名称或描述不合规")
    expected = {"suite": "nasvis", "contract": "nasvis-cli/v1", "license": "Apache-2.0"}
    if (
        not expected.items() <= metadata.items()
        or not re.fullmatch(r"\d+\.\d+\.\d+", metadata.get("version", ""))
        or metadata.get("category")
        not in {"governance", "ssot", "nas", "virtualization", "containers", "media", "cloud-drive"}
        or metadata.get("prerequisite") not in ("none", "self-hosted-upstream")
    ):
        raise ValueError("缺少或无效的 Skill 元数据")
    if name == "nasvis-ops":
        if metadata["category"] != "governance" or not parts[1].strip():
            raise ValueError("治理 Skill 分类错误")
    else:
        headings = re.findall(r"^##\s+(.+)$", parts[1], re.MULTILINE)
        if len(headings) < 6 or not all(any(key in h for h in headings) for key in SECTIONS):
            raise ValueError("文档缺少服务标准章节")
    return metadata


def skill_files(directory, script, scanned):
    paths = []
    total = 0
    for path in sorted(directory.rglob("*")):
        rel = path.relative_to(directory)
        if path.is_symlink() or path.name.startswith(".") or path.name in ("__MACOSX", "__pycache__"):
            raise ValueError("Skill 含隐藏、缓存或链接文件")
        if path.is_dir():
            continue
        if (
            rel.as_posix() != "SKILL.md"
            and path != script
            and not (
                rel.parts[0] == "references" and path.suffix == ".md" and path.name.lower() != "skill.md"
            )
        ):
            raise ValueError("分发目录含未声明文件或嵌套 Skill")
        if path not in scanned:
            raise ValueError("Skill 含未通过仓库扫描的文件，请检查忽略规则")
        data = scanned[path]
        size = len(data)
        total += size
        if size >= LIMIT or total >= 8 * LIMIT or len(paths) >= 512:
            raise ValueError("超出 Skill 体积或文件数量上限")
        if b"\0" in data:
            raise ValueError("禁止二进制文件")
        text = data.decode("utf-8")
        if path == script:
            audit_python(text)
        paths.append(path)
    doc = directory / "SKILL.md"
    if doc not in paths or len(scanned[doc]) >= 10 * 1024:
        raise ValueError("SKILL.md 缺失或过大")
    metadata = frontmatter(scanned[doc].decode("utf-8").replace("\r\n", "\n"), directory.name)
    return paths, metadata["version"]


def repository_files(root):
    if (root / ".git").exists():
        names = subprocess.check_output(
            ["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"], cwd=root
        )
        return [root / os.fsdecode(name) for name in names.split(b"\0") if name]
    return [
        p
        for p in root.rglob("*")
        if p.is_file() and not {"dist", "__pycache__", ".venv"}.intersection(p.relative_to(root).parts)
    ]


def smoke(script, content, version):
    with tempfile.TemporaryDirectory() as tmp:
        target = Path(tmp) / script.name
        target.write_bytes(content)
        env = {k: os.environ[k] for k in ("SystemRoot", "WINDIR", "PATH") if k in os.environ}
        env["NASVIS_CONFIG_DIR"] = tmp
        interpreter = os.environ.get("NASVIS_TEST_PYTHON", sys.executable)
        for command, expected in (("version", 0), ("doctor", 2)):
            proc = subprocess.run(
                [interpreter, "-I", "-S", "-X", "utf8", target.name, command],
                cwd=tmp,
                env=env,
                capture_output=True,
                timeout=15,
                check=False,
            )
            if proc.returncode != expected:
                raise ValueError("独立运行退出码错误")
            result = json.loads(proc.stdout)
            if command == "version":
                if result.get("contract") != "nasvis-cli/v1":
                    raise ValueError("CLI 契约错误")
                if result.get("version") != version:
                    raise ValueError("CLI 与 Skill 版本不一致")
            if command == "doctor" and not (result.get("checks") and result.get("remediation")):
                raise ValueError("缺配置时诊断不完整")


def validated_release(root):
    """只保留实际通过扫描的分发字节，避免打包时重新读入未检查的文件。"""
    license_data = (root / "LICENSE").read_bytes().replace(b"\r\n", b"\n")
    notice = (root / "NOTICE").read_text(encoding="utf-8")
    if hashlib.sha256(license_data).hexdigest() != LICENSE_SHA or not all(
        word in notice for word in ("Copyright", "Nasvis", "Apache License 2.0")
    ):
        raise ValueError("许可或归属声明无效")
    scanned = {}
    for path in repository_files(root):
        if path.is_symlink() or not path.is_file():
            raise ValueError("仓库文件缺失或为符号链接")
        relative = path.relative_to(root).as_posix()
        scan(relative, "文件名")
        if path.name == "env" or path.name.endswith((".env", ".pem", ".key", ".p12", ".pfx")):
            raise ValueError("仓库中禁止提交私有配置或凭据文件")
        data = path.read_bytes()
        content = data.decode("utf-8")
        scan(content, relative)
        if relative.startswith("skills/") or relative in SUITE_FILES:
            scanned[path] = data
        if relative.startswith("src/") and path.suffix == ".py":
            audit_python(content, source=True)
    services = build(root, check=True)
    skills = {}
    for directory in sorted((root / "skills").glob("*")):
        name = directory.name
        if not directory.is_dir() or not NAME.fullmatch(name) or directory.is_symlink():
            raise ValueError("skills 下仅允许规范命名的 Skill 目录")
        if name not in services and name != "nasvis-ops":
            raise ValueError("Skill 缺少服务声明")
        script = services[name][1] if name in services else None
        skills[name] = skill_files(directory, script, scanned)
        if script:
            smoke(script, scanned[script], skills[name][1])
    return skills, scanned


def validate(root):
    return validated_release(root)[0]


if __name__ == "__main__":
    try:
        print(f"校验通过，共 {len(validate(ROOT))} 个 Skill")
    except (OSError, SyntaxError, subprocess.SubprocessError, UnicodeError):
        sys.exit("文件、语法或独立运行校验失败")
    except ValueError as exc:
        sys.exit(str(exc))
