"""从已验证的目录生成可复现 ZIP 与校验清单，不发布产物。"""

import argparse
import hashlib
import posixpath
import re
import subprocess
import sys
import zipfile
from pathlib import Path
from urllib.parse import unquote

from build_skills import ROOT
from validate import SUITE_FILES, validated_release

RELEASE_SKILLS = {"nasvis-ops", "moviepilot-mcp", "qnap-mcp", "pve", "portainer", "rollbook", "115deck"}
TAG = re.compile(r"v(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)")


def check_links(files):
    """在归档的虚拟根目录校验 Markdown 行内链接，不借用仓库里的其他文件。"""
    linked = set()
    for name, data in files.items():
        if not data.strip() or b"\0" in data:
            raise ValueError("分发文件为空或含二进制内容")
        if not name.endswith(".md"):
            continue
        for link in re.findall(r"\]\(([^)]+)\)", data.decode("utf-8")):
            if link.startswith(("https://", "#")):
                continue
            path = unquote(link.partition("#")[0])
            target = posixpath.normpath(posixpath.join(posixpath.dirname(name), path))
            if target not in files:
                raise ValueError(f"{name} 含无效的包内引用")
            if name.endswith("/SKILL.md"):
                linked.add(target)
    if any("/references/" in name and name not in linked for name in files):
        raise ValueError("存在未在 Skill 入口引用的参考文件")


def check_suite(skills, suite, tag):
    if skills.keys() != RELEASE_SKILLS:
        raise ValueError("套件必须包含治理 Skill 和六项服务")
    versions = {version for _, version in skills.values()}
    if len(versions) != 1:
        raise ValueError("套件内版本不一致")
    expected = "v" + versions.pop()
    if not TAG.fullmatch(expected) or (tag is not None and tag != expected):
        raise ValueError("正式标签与 Skill 版本不一致")
    headings = [line for line in suite["CHANGELOG.md"].decode("utf-8").splitlines() if line.startswith("## ")]
    if not headings or headings[0] != f"## {expected}":
        raise ValueError("CHANGELOG.md 首个版本与套件不一致")
    check_links(suite)
    return expected


def archive(destination, files):
    with zipfile.ZipFile(destination, "w", compression=zipfile.ZIP_STORED) as bundle:
        for name, data in sorted(files.items()):
            entry = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
            entry.create_system = 3
            entry.external_attr = (0o100755 if name.endswith((".py", ".sh")) else 0o100644) << 16
            bundle.writestr(entry, data)
    return hashlib.sha256(destination.read_bytes()).hexdigest()


def package(root, output, skill=None, *, tag=None):
    if tag is not None and (skill is not None or not TAG.fullmatch(tag)):
        raise ValueError("完整发布预检需要正式标签 vX.Y.Z")
    skills, scanned = validated_release(root)
    if skill:
        if skill not in skills:
            raise ValueError("未找到指定的 Skill")
        skills = {skill: skills[skill]}
    if not skills:
        raise ValueError("没有可打包的 Skill")
    if output.exists() and any(output.iterdir()):
        raise ValueError("请使用空的输出目录")
    packages, suite = {}, {}
    for name, (paths, version) in skills.items():
        files = {path.relative_to(root / "skills").as_posix(): scanned[path] for path in paths}
        check_links(files)
        slug = name if name == "nasvis-ops" else "nasvis-" + name
        filename = f"{slug}-v{version}.zip"
        if filename in packages or slug == "nasvis-suite":
            raise ValueError("压缩包名称冲突")
        packages[filename] = files
        suite.update({"skills/" + key: data for key, data in files.items()})
    if not skill:
        for relative in SUITE_FILES:
            if root / relative not in scanned:
                raise ValueError(f"套件缺少必需文件 {relative}")
            suite[relative] = scanned[root / relative]
        release = check_suite(skills, suite, tag)
        packages[f"nasvis-suite-{release}.zip"] = suite

    output.mkdir(parents=True, exist_ok=True)
    lines = [
        f"{archive(output / filename, files)}  {filename}\n" for filename, files in sorted(packages.items())
    ]
    (output / "SHA256SUMS").write_bytes("".join(lines).encode("utf-8"))
    return lines


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    selection = parser.add_mutually_exclusive_group()
    selection.add_argument("--skill", help="仅构建指定名称的单包")
    selection.add_argument("--tag", help="预检完整套件并比对正式标签 vX.Y.Z，不创建标签")
    parser.add_argument("--output", type=Path, default=ROOT / "dist")
    args = parser.parse_args()
    try:
        print("".join(package(ROOT, args.output, args.skill, tag=args.tag)), end="")
    except (UnicodeError, OSError, SyntaxError, subprocess.SubprocessError):
        sys.exit("无法安全打包，请运行公开前校验")
    except ValueError as exc:
        sys.exit(str(exc))
