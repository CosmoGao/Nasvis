"""从已验证的目录生成可复现 ZIP 与校验清单，不发布产物。"""

import argparse
import hashlib
import sys
import zipfile
from pathlib import Path

from build_skills import ROOT
from validate import SUITE_FILES, validated_release


def archive(destination, files):
    with zipfile.ZipFile(destination, "w", compression=zipfile.ZIP_STORED) as bundle:
        for name, data in sorted(files.items()):
            entry = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
            entry.create_system = 3
            entry.external_attr = (0o100755 if name.endswith((".py", ".sh")) else 0o100644) << 16
            bundle.writestr(entry, data)
    return hashlib.sha256(destination.read_bytes()).hexdigest()


def package(root, output, skill=None):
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
        slug = name if name == "nasvis-ops" else "nasvis-" + name
        filename = f"{slug}-v{version}.zip"
        if filename in packages or slug == "nasvis-suite":
            raise ValueError("压缩包名称冲突")
        packages[filename] = files
        suite.update({"skills/" + key: data for key, data in files.items()})
    if not skill:
        versions = {version for _, version in skills.values()}
        if len(versions) != 1:
            raise ValueError("套件内版本不一致")
        for relative in SUITE_FILES:
            if root / relative in scanned:
                suite[relative] = scanned[root / relative]
        packages[f"nasvis-suite-v{versions.pop()}.zip"] = suite

    output.mkdir(parents=True, exist_ok=True)
    lines = [
        f"{archive(output / filename, files)}  {filename}\n" for filename, files in sorted(packages.items())
    ]
    (output / "SHA256SUMS").write_bytes("".join(lines).encode("utf-8"))
    return lines


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--skill", help="仅构建指定名称的单包")
    parser.add_argument("--output", type=Path, default=ROOT / "dist")
    args = parser.parse_args()
    try:
        print("".join(package(ROOT, args.output, args.skill)), end="")
    except (UnicodeError, OSError, SyntaxError):
        sys.exit("无法安全打包，请运行公开前校验")
    except ValueError as exc:
        sys.exit(str(exc))
