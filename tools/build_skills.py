"""按源码依赖顺序合成单文件 CLI，不导入或执行待构建的服务。"""

import argparse
import ast
import hashlib
import re
import sys
from graphlib import TopologicalSorter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
NAME = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*")


def discover(root):
    services = {}
    for source in sorted((root / "src/services").glob("*.py")):
        if source.name == "__init__.py":
            continue
        statements = ast.parse(source.read_text(encoding="utf-8")).body
        names = [
            node.value.value
            for node in statements
            if isinstance(node, ast.Assign)
            and isinstance(node.value, ast.Constant)
            and len(node.targets) == 1
            and getattr(node.targets[0], "id", None) == "SKILL"
        ]
        if len(names) != 1 or not isinstance(names[0], str) or not NAME.fullmatch(names[0]):
            raise ValueError("服务必须声明唯一的 SKILL 字符串")
        name = names[0]
        if name in services or name == "nasvis-ops":
            raise ValueError("Skill 名称重复或保留")
        stem = source.stem if source.stem.endswith("_mcp") else source.stem + "_cli"
        services[name] = (source, root / "skills" / name / "scripts" / (stem + ".py"))
    return services


def combine(root, service):
    sources, graph, exports, required = {}, {}, {}, []
    for path in [*sorted((root / "src/nasvis_common").glob("*.py")), service]:
        name = path.stem
        if name in sources:
            raise ValueError("重复的模块名")
        source = path.read_text(encoding="utf-8")
        lines = source.splitlines(keepends=True)
        graph[name] = list(sources) if path == service else []
        for node in ast.parse(source, feature_version=(3, 9)).body:
            if isinstance(node, ast.ImportFrom):
                module = node.module or ""
                if module.startswith("nasvis_common.") or node.level:
                    dep = module.removeprefix("nasvis_common.")
                    graph[name].append(dep)
                    for item in node.names:
                        if item.asname or item.name == "*":
                            raise ValueError("内部导入不支持别名或通配符")
                        required.append((dep, item.name))
                elif module != "__future__":
                    continue
                for line in range(node.lineno - 1, node.end_lineno):
                    lines[line] = ""
            if isinstance(node, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
                defined = [node.name]
            elif isinstance(node, ast.Assign):
                defined = [target.id for target in node.targets if isinstance(target, ast.Name)]
            else:
                continue
            for symbol in defined:
                if symbol in exports:
                    raise ValueError("合成时顶层符号重复")
                exports[symbol] = name
        sources[name] = (source, "".join(lines).strip())
    if any(exports.get(symbol) != dep for dep, symbol in required):
        raise ValueError("内部导入与定义不一致")
    digest = hashlib.sha256()
    blocks = []
    for name in TopologicalSorter(graph).static_order():
        if name not in sources:
            raise ValueError("缺少依赖模块")
        source, body = sources[name]
        digest.update((name + "\0" + source + "\0").encode())
        blocks.append(f"# ---- {name}.py ----\n{body}\n")
    header = (
        "#!/usr/bin/env python3\n# AUTO-GENERATED — DO NOT EDIT DIRECTLY\n"
        f"# Source SHA-256: {digest.hexdigest()}\nfrom __future__ import annotations\n\n"
    )
    return (header + "\n".join(blocks)).encode("utf-8")


def build(root, check=False):
    services = discover(root)
    expected = {target for _, target in services.values()}
    existing = set((root / "skills").glob("*/scripts/*.py"))
    if existing - expected:
        raise ValueError("发现无对应源码的分发脚本")
    for name, (source, target) in services.items():
        if any(p.is_symlink() for p in (target, target.parent, target.parent.parent, root / "skills")):
            raise ValueError("分发路径不得使用符号链接")
        script = combine(root, source)
        if check:
            if not target.is_file() or target.read_bytes() != script:
                raise ValueError(f"{name} 脚本缺失或漂移，请重新构建")
        else:
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(script)
    return services


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    try:
        count = len(build(ROOT, parser.parse_args().check))
        print(f"脚本检查完成，共 {count} 个服务")
    except (ValueError, OSError, SyntaxError):
        sys.exit("构建失败，请核对服务声明、源码导入及脚本同步")
