"""从本地仓库或已解压的套件安装 Skill，保留所有已有文件。"""

import argparse
import os
import re
import stat
import sys
import tempfile
from pathlib import Path

SOURCE = Path(__file__).resolve().parents[1] / "skills"
AGENTS = {
    "claude": ".claude",
    "codex": ".agents",
    "cursor": ".cursor",
    "openclaw": ".openclaw",
    "workbuddy": ".workbuddy",
}
NAME = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*")
# 解压套件不含构建工具。除共同入口 SKILL.md 外，各项还必须带齐以下文件。
REQUIRED_FILES = {
    "115deck": ("scripts/deck115_cli.py", "references/tasks.md"),
    "moviepilot-mcp": ("scripts/moviepilot_mcp.py", "references/operations.md"),
    "nasvis-ops": ("references/safety-gates.md", "references/workflow-playbooks.md"),
    "portainer": ("scripts/portainer_cli.py", "references/stack.md"),
    "pve": ("scripts/pve_cli.py", "references/minimal-role.md"),
    "qnap-mcp": ("scripts/qnap_mcp.py", "references/operations.md"),
    "rollbook": ("scripts/rollbook_cli.py", "references/operations.md"),
}


def checked_stat(path):
    try:
        info = path.lstat()
    except FileNotFoundError:
        return None
    if (
        stat.S_ISLNK(info.st_mode)
        or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
    ):
        raise ValueError("拒绝符号链接或重解析点，请使用普通目录和文件")
    return info


def destination(args):
    if args.agent:
        home = os.environ.get("USERPROFILE" if os.name == "nt" else "HOME")
        if not home or not Path(home).is_absolute():
            raise ValueError("缺少用户目录，请显式指定目标目录")
        dest = Path(home) / AGENTS[args.agent] / "skills"
    else:
        if not args.dest.strip():
            raise ValueError("目标目录不能为空")
        dest = Path(args.dest).absolute()
    for part in (*reversed(dest.parents), dest):
        info = checked_stat(part)
        if info and not stat.S_ISDIR(info.st_mode):
            raise ValueError("目标路径被文件占用")
    dest = dest.resolve()
    if dest == SOURCE or SOURCE in dest.parents:
        raise ValueError("请勿安装到源目录内")
    return dest


def contents(directory):
    """只接收分发结构中的普通文件，逐层检查后再进入子目录。"""
    info = checked_stat(directory)
    if not info or not stat.S_ISDIR(info.st_mode):
        raise ValueError(f"{directory.name} 目录不存在或被文件占用")
    files = {}
    size = 0
    layout_error = None

    def visit(folder):
        nonlocal size, layout_error
        for path in folder.iterdir():
            rel = path.relative_to(directory)
            item = checked_stat(path)
            if not item:
                raise ValueError("安装期间目录已变化")
            # 不读取或进入违规条目。先核齐必需文件，避免改名后的条目掩盖缺件。
            if path.name.startswith(".") or ".env." in path.name or path.name in ("__pycache__", "__MACOSX"):
                layout_error = "目录含隐藏文件、本地配置或缓存"
            elif stat.S_ISDIR(item.st_mode) and rel.parts[0] in ("references", "scripts"):
                visit(path)
            elif stat.S_ISREG(item.st_mode) and (
                rel == Path("SKILL.md")
                or (rel.parts[0] == "references" and path.suffix == ".md" and path.name.lower() != "skill.md")
                or (rel.parent == Path("scripts") and path.name.endswith(("_cli.py", "_mcp.py")))
            ):
                size += item.st_size
                if item.st_size >= 1024 * 1024 or size >= 8 * 1024 * 1024:
                    raise ValueError("文件或目录超出 Skill 分发大小限制")
                files[rel.as_posix()] = path.read_bytes()
            else:
                layout_error = "目录含非分发文件，请检查源目录或保留已有安装"

    visit(directory)
    for relative in ("SKILL.md", *REQUIRED_FILES.get(directory.name, ())):
        data = files.get(relative, b"")
        if not data.decode("utf-8-sig").strip():
            raise ValueError(f"{directory.name} 的必需文件 {relative} 缺失或为空")
    if layout_error:
        raise ValueError(layout_error)
    return files


def install(args):
    dest = destination(args)
    source = checked_stat(SOURCE)
    if not source or not stat.S_ISDIR(source.st_mode):
        raise ValueError("找不到 skills 目录，请使用仓库或完整解压的套件")
    if args.skill is not None:
        names = [args.skill]
    else:
        names = sorted(p.name for p in SOURCE.iterdir())
        missing = REQUIRED_FILES.keys() - set(names)
        if missing:
            raise ValueError("套件缺少 Skill 目录 " + "、".join(sorted(missing)))
    if not all(NAME.fullmatch(name) for name in names):
        raise ValueError("未找到 Skill 或名称无效")

    # 批量安装前先检查所有源和目标，避免已知冲突导致部分安装。
    pending = {}
    for name in names:
        files = contents(SOURCE / name)
        target = dest / name
        if checked_stat(target) is None:
            pending[target] = files
        elif contents(target) == files:
            print(f"已安装，跳过 {name}")
        else:
            raise ValueError(f"{name} 与已有安装不同，请先核对并移走旧版")

    if pending:
        dest.mkdir(parents=True, exist_ok=True)
    for target, files in pending.items():
        # 同一文件系统内完整写入后再改名，避免暴露半成品。
        with tempfile.TemporaryDirectory(prefix=".nasvis-", dir=dest) as tmp:
            stage = Path(tmp) / target.name
            for rel, data in files.items():
                path = stage / rel
                path.parent.mkdir(parents=True, exist_ok=True)
                with path.open("xb") as stream:
                    stream.write(data)
            if checked_stat(target) is not None:
                raise ValueError("安装期间目标已变化，请重新检查")
            stage.rename(target)
        print(f"已安装 {target.name}")


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    location = parser.add_mutually_exclusive_group(required=True)
    location.add_argument("--agent", choices=AGENTS)
    location.add_argument("--dest", help="自定义 skills 父目录")
    selection = parser.add_mutually_exclusive_group(required=True)
    selection.add_argument("--skill", help="单个 Skill 名称")
    selection.add_argument("--all", action="store_true", help="安装全部 Skill，须包含治理和六项服务")
    try:
        install(parser.parse_args())
    except ValueError as exc:
        sys.exit(str(exc))
    except OSError:
        sys.exit("安装失败，请检查目录结构、权限和剩余空间")


if __name__ == "__main__":
    main()
