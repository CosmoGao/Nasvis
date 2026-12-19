"""Portainer 2.x 与 Docker 代理。仅开放静态路由，响应按用途选取字段。"""

import hashlib
import json
import re
from dataclasses import dataclass
from posixpath import normpath
from typing import ClassVar
from urllib.parse import urlencode, urlsplit

from nasvis_common.cli_base import Service
from nasvis_common.config import ConfigSpec, load_config
from nasvis_common.errors import Exit, Failure
from nasvis_common.guards import Operation
from nasvis_common.redact import MASK

SKILL = "portainer"
DOCKER = "/api/endpoints/{endpoint}/docker"
CONTAINER = DOCKER + "/containers/{cid}"
STACK = "/api/stacks/{stack_id}"
OBJECT_NAME = r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,254}"
IMAGE_REF = re.compile(
    r"(?:[a-z0-9.-]+(?::[0-9]+)?/)?(?:[a-z0-9][a-z0-9._-]*/)*[a-z0-9][a-z0-9._-]*"
    r"(?::(?P<tag>[\w][\w.-]{0,127}))?(?P<digest>@sha256:[0-9a-f]{64})?",
    re.ASCII,
)
RESTART = r"no|always|unless-stopped|on-failure(?::[1-9][0-9]*)?"


@dataclass(frozen=True)
class Route:
    method: str
    path: str
    level: str = "L0"
    impact: str = "只读"
    options: tuple = ()


ROUTES = {
    "endpoints": Route("GET", "/api/endpoints"),
    "containers": Route("GET", DOCKER + "/containers/json", options=("running", "filter")),
    "container-inspect": Route("GET", CONTAINER + "/json"),
    "container-logs": Route("GET", CONTAINER + "/logs", options=("tail", "since")),
    "container-stats": Route("GET", CONTAINER + "/stats"),
    "stacks": Route("GET", "/api/stacks"),
    "stack-file": Route("GET", STACK + "/file"),
    "images": Route("GET", DOCKER + "/images/json"),
    "volumes": Route("GET", DOCKER + "/volumes"),
    "networks": Route("GET", DOCKER + "/networks"),
    "container-start": Route("POST", CONTAINER + "/start", "L1", "启动现有容器"),
    "container-stop": Route("POST", CONTAINER + "/stop", "L1", "停止容器，服务中断"),
    "container-restart": Route("POST", CONTAINER + "/restart", "L1", "重启容器，服务短时中断"),
    "stack-start": Route("POST", STACK + "/start", "L1", "启动整组服务，可能下载缺失镜像"),
    "stack-stop": Route("POST", STACK + "/stop", "L1", "停止整组服务"),
    "stack-redeploy": Route(
        "PUT",
        STACK,
        "L1",
        "更新配置并重新部署，可能重建容器和下载缺失镜像",
        ("image", "restart_policy", "revision"),
    ),
    "container-remove": Route("DELETE", CONTAINER, "L2", "删除已停容器及可写层，保留卷"),
    "stack-delete": Route("DELETE", STACK, "L2", "删除 Stack 及其服务，请先备份配置与数据"),
    "volume-remove": Route("DELETE", DOCKER + "/volumes/{volume}", "L2", "卷内数据不可恢复"),
    "image-prune": Route("POST", DOCKER + "/images/prune", "L2", "清理端点上全部悬空镜像，可能失去回滚镜像"),
}
FIELDS = {
    "endpoint": {"type": "integer", "minimum": 1, "description": "端点 ID，默认读取 PORTAINER_ENDPOINT_ID"},
    "cid": {"type": "string", "pattern": "^" + OBJECT_NAME + "$", "description": "写入须完整 ID 或精确名称"},
    "stack_id": {"type": "integer", "minimum": 1},
    "volume": {"type": "string", "pattern": "^" + OBJECT_NAME + "$"},
    "scope": {"type": "string", "enum": ["dangling"]},
    "running": {"type": "boolean"},
    "filter": {"type": "string", "pattern": "^" + OBJECT_NAME + "$", "description": "按容器名称片段筛选"},
    "tail": {"type": "integer", "minimum": 1, "maximum": 1000, "default": 100},
    "since": {"type": "integer", "minimum": 0, "description": "Unix 时间戳（秒）"},
    "image": {"type": "string", "description": "服务名=带版本标签或摘要的镜像"},
    "restart_policy": {"type": "string", "description": "服务名=重启策略，修改已有字段"},
    "revision": {"type": "string", "pattern": "^[0-9a-f]{64}$", "description": "执行时传入预览的 revision"},
}


def portainer_operation(name, route):
    target = () if name == "endpoints" else ("endpoint",)
    if name == "image-prune":
        target += ("scope",)
    target += tuple(key for key in ("cid", "stack_id", "volume") if "{" + key + "}" in route.path)
    return Operation(
        route.level,
        {
            "type": "object",
            "required": list(target),
            "properties": {key: FIELDS[key] for key in target + route.options},
            "additionalProperties": False,
        },
        target,
        route.impact,
    )


def public_fields(record, *keys):
    # 未知嵌套字段（如标签、挂载源目录或凭据）不进入输出。
    return {k: record[k] for k in keys if k in record and type(record[k]) in (int, str, bool, float)}


def resource_id(value):
    if not re.fullmatch("[1-9][0-9]{0,9}", str(value)):
        raise Failure(Exit.CONFIG, "请用 --endpoint 或配置指定端点，端点与 Stack ID 必须为正整数")
    return int(value)


def read_logs(response, redactor):
    """限制总量，跨网络分段和帧拼接后才解码、脱敏，截断时不输出残片。"""
    limit = 2 * 1024 * 1024
    raw = bytearray()
    while True:
        chunk = response.read(65536)
        if not chunk:
            break
        raw.extend(chunk)
        if len(raw) > limit:
            raise Failure(Exit.SERVICE, "日志超过 2 MiB，请缩小 --tail 或 --since 范围")
    if raw and (
        raw[0] in (0, 1, 2)
        or response.headers.get_content_type() == "application/vnd.docker.multiplexed-stream"
    ):
        data = bytearray()
        streams = (bytearray(), bytearray())
        last = None
        interleaved = False
        pos = 0
        while pos < len(raw):
            header = raw[pos : pos + 8]
            if len(header) != 8 or header[0] not in (0, 1, 2) or header[1:4] != bytes(3):
                raise Failure(Exit.SERVICE, "Docker 日志帧头无效")
            pos += 8
            end = pos + int.from_bytes(header[4:], "big")
            if end > len(raw):
                raise Failure(Exit.SERVICE, "Docker 日志帧不完整")
            # Docker 将 0 也写入 stdout。另一条流的换行不能结束当前流的敏感字段。
            channel = int(header[0] == 2)
            if end > pos:
                if last != channel and data and not data.endswith(b"\n"):
                    interleaved = True
                chunk = raw[pos:end]
                streams[channel].extend(chunk)
                data.extend(chunk)
                last = channel
            pos = end
        # 逐流检查交错片段，同时保留按到达顺序跨帧、跨流分割的凭据检查。
        # 中途切流时无法将脱敏后的字符安全映射回原字节范围，遇敏感内容整段隐藏。
        if all(streams):
            for stream in streams:
                text = clean_log_text(stream)
                if log_summary(text, interleaved=interleaved) is None:
                    return MASK
                if interleaved and redactor.text(text) != text:
                    return MASK
        raw = data
    result = log_summary(clean_log_text(raw))
    return MASK if result is None else result


def clean_log_text(data):
    return re.sub(r"\x1b\[[0-?]*[ -/]*[@-~]", "", data.decode("utf-8", errors="replace"))


LOG_SENSITIVE = re.compile(
    r"key|secret|token|pass|pwd|cookie|dsn|auth|credential|session|bearer|basic\s|"
    r"connection.?string|://[^/\s]*@|\benv(?:ironment)?\b|[?&]\w+=|口令|密码|密钥|令牌",
    re.IGNORECASE,
)


def log_summary(text, *, interleaved=False):
    """不能确认敏感值的结束位置时返回 None，调用方须隐藏整段。"""
    # 凭据可能包含空格、引号、换行，宁可隐藏整行。PEM 及多行敏感值不返回片段。
    if "-----BEGIN " in text:
        return None
    lines = text.splitlines()
    for index, line in enumerate(lines):
        if LOG_SENSITIVE.search(line):
            if (
                interleaved
                or re.search(r"[:=]\s*(?:[|>{\[#]|$)", line)
                or line.rstrip().endswith("\\")
                or (index + 1 < len(lines) and lines[index + 1].startswith((" ", "\t")))
                or line.count('"') % 2
                or line.count("'") % 2
            ):
                return None
            lines[index] = MASK
    return "\n".join(lines)


def unsafe_compose():
    raise Failure(Exit.SAFETY, "Stack 配置超出可验证范围，禁止特权、主机挂载或未核实的部署，请人工检查")


def check_image(image):
    match = IMAGE_REF.fullmatch(image)
    if not match or (not match["digest"] and (match["tag"] or "latest").lower() == "latest"):
        raise Failure(Exit.SAFETY, "必须明确镜像版本或摘要，禁止 latest、隐式标签与动态镜像")


def literal(value):
    """仅接受单行字面量，不解释锚点、转义或多行结构。"""
    if re.fullmatch(r"'[^']*'", value) or re.fullmatch(r'"[^"\\]*"', value):
        return value[1:-1]
    if not re.fullmatch(r"[a-zA-Z0-9_./$][a-zA-Z0-9_.:/@+={}%$-]*", value):
        unsafe_compose()
    return value


def compose_fields(content):
    """只识别可逐行核对的 Compose 子集。保留原行位置，更新时不重写无关配置。"""
    services, volumes, used = {}, set(), set()
    section = service = field = None
    top = set()
    for index, raw in enumerate(content.split("\n")):
        line = raw.removesuffix("\r")
        if re.search(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]", line):
            unsafe_compose()
        line = line.rstrip(" ")
        if not line or line.lstrip(" ").startswith("#"):
            continue
        item = line.lstrip(" ")
        indent = len(line) - len(item)
        key, sep, value = item.partition(":")
        value = value.lstrip(" ")
        if not indent:
            if not sep or key in top or key not in ("version", "services", "volumes"):
                unsafe_compose()
            if key == "version":
                if not re.fullmatch(r"[23](?:\.[0-9]+)?", literal(value)):
                    unsafe_compose()
            elif value:
                unsafe_compose()
            section, service, field = key, None, None
            top.add(key)
        elif indent == 2 and section in ("services", "volumes"):
            if not sep or not re.fullmatch(OBJECT_NAME, key):
                unsafe_compose()
            if section == "volumes":
                if value not in ("", "{}") or key in volumes:
                    unsafe_compose()
                volumes.add(key)
                continue
            if value or key in services:
                unsafe_compose()
            service = services[key] = {}
            field = None
        elif indent == 4 and service is not None:
            if not sep or key in service:
                unsafe_compose()
            field = key
            if key in ("environment", "ports", "volumes", "depends_on"):
                if value:
                    unsafe_compose()
                service[key] = []
                continue
            scalar = literal(value)
            if key == "image":
                check_image(scalar)
            elif key == "restart":
                if not re.fullmatch(RESTART, scalar):
                    unsafe_compose()
            elif key == "container_name":
                if not re.fullmatch(OBJECT_NAME, scalar):
                    unsafe_compose()
            elif key == "privileged" and scalar == "false":
                pass
            elif key != "pull_policy" or scalar not in ("never", "missing", "if_not_present"):
                unsafe_compose()
            service[key] = (index, scalar)
        elif indent == 6 and field in ("environment", "ports", "volumes", "depends_on"):
            if item.startswith("- "):
                entry = literal(item[2:])
                if field == "volumes":
                    mount = re.fullmatch(r"(" + OBJECT_NAME + r"):/[\w./-]+(?::(?:ro|rw))?", entry)
                    if not mount:
                        unsafe_compose()
                    used.add(mount[1])
                else:
                    patterns = {
                        "ports": r"[0-9:]+(?:/tcp|/udp)?",
                        "depends_on": OBJECT_NAME,
                        "environment": r"[a-zA-Z_]\w*=.*",
                    }
                    if not re.fullmatch(patterns[field], entry):
                        unsafe_compose()
            elif field == "environment" and sep and re.fullmatch(r"[a-zA-Z_]\w*", key):
                literal(value)
            else:
                unsafe_compose()
            service[field].append(index)
        else:
            unsafe_compose()
    if not services or not used <= volumes or any("image" not in spec for spec in services.values()):
        unsafe_compose()
    return services, used


def stack_summary(content):
    # 不回显源文件，未知 YAML 中的嵌套、行内凭据和命令行无法可靠脱敏。
    summary = {"content": MASK, "lines": len(content.splitlines())}
    try:
        services, _ = compose_fields(content)
    except Failure:
        return {**summary, "supported": False}
    return {
        **summary,
        "supported": True,
        "services": {
            service: {
                "image": spec["image"][1],
                "restart": spec.get("restart", (None, None))[1],
                "fields": sorted(spec),
                "environment_count": len(spec.get("environment", ())),
                "mount_count": len(spec.get("volumes", ())),
            }
            for service, spec in services.items()
        },
    }


def deployment(content, args):
    services, _ = compose_fields(content)
    lines = content.split("\n")
    changes = []
    for option, field in (("image", "image"), ("restart_policy", "restart")):
        if option not in args:
            continue
        service, value = args[option].split("=", 1)
        if field not in services.get(service, {}):
            raise Failure(Exit.CONFIG, "服务或待修改字段不存在，请检查 stack-file")
        index, original = services[service][field]
        if original != value:
            changes.append({"service": service, "field": field, "before": original, "after": value})
            lines[index] = f'    {field}: "{value}"' + ("\r" if lines[index].endswith("\r") else "")
    result = "\n".join(lines)
    updated, volumes = compose_fields(result)
    return (
        result,
        volumes,
        {
            "changes": changes,
            "images": {name: spec["image"][1] for name, spec in updated.items()},
            "pull_image": False,
            "prune": False,
            "preserve_environment": True,
        },
    )


def unsafe_volume():
    raise Failure(Exit.SAFETY, "无法确认卷为无额外挂载选项的本地卷，已停止操作，请人工核验来源")


def check_host_path(source):
    if not isinstance(source, str):
        unsafe_volume()
    path = re.sub(r"^[a-zA-Z]:", "", source.replace("\\", "/"))
    if not path.startswith("/") or not normpath(path).strip("/"):
        raise Failure(Exit.SAFETY, "禁止挂载宿主机根目录或无法识别的挂载")


def container_volumes(record):
    """分别核对 Docker 的运行时挂载、结构化配置和短语法。按实际卷名去重。"""
    host = record["HostConfig"]
    names = set()
    for spec in host.get("Binds") or []:
        if re.match(r"^[A-Za-z]:[\\/]", spec):
            check_host_path(spec[2:].partition(":")[0])
            if spec[2] == "\\":
                continue
        source = spec.partition(":")[0]
        if re.fullmatch(OBJECT_NAME, source):
            names.add(source)
        else:
            check_host_path(source)
    for runtime, mounts in ((True, record.get("Mounts")), (False, host.get("Mounts"))):
        for mount in mounts or []:
            if (mount.get("VolumeOptions") or {}).get("DriverConfig"):
                unsafe_volume()
            kind = mount.get("Type")
            if kind == "volume":
                if mount.get("Driver", "local") != "local":
                    unsafe_volume()
                name = mount.get("Name" if runtime else "Source")
                if not isinstance(name, str) or not re.fullmatch(OBJECT_NAME, name):
                    unsafe_volume()
                names.add(name)
                if runtime and mount.get("Source"):
                    check_host_path(mount["Source"])
            elif kind == "bind":
                check_host_path(mount.get("Source"))
            elif kind != "tmpfs" or mount.get("Source"):
                unsafe_volume()
    return names


class Portainer(Service):
    spec = ConfigSpec(SKILL, "PORTAINER", options=("ENDPOINT_ID",))
    operations: ClassVar[dict] = {name: portainer_operation(name, route) for name, route in ROUTES.items()}

    def add_commands(self, commands):
        for name, op in self.operations.items():
            parser = commands.add_parser(name, help=op.impact, allow_abbrev=False)
            for key, field in op.schema["properties"].items():
                if key == "scope":
                    continue
                if key != "endpoint" and key in op.target:
                    parser.add_argument(key)
                    continue
                kwargs = {"help": field.get("description")}
                if field["type"] == "boolean":
                    kwargs["action"] = "store_true"
                elif key in ("tail", "since"):
                    kwargs["type"] = int
                parser.add_argument("--" + key.replace("_", "-"), **kwargs)

    def catalog(self):
        return [
            {
                **item,
                "method": ROUTES[item["name"]].method,
                "path": ROUTES[item["name"]].path,
                "impact": self.operations[item["name"]].impact,
                "target": self.operations[item["name"]].target,
            }
            for item in super().catalog()
        ]

    def headers(self):
        return {"X-API-Key": self.config.key}

    def resolve(self, args):
        fields = self.operations[args.command].schema["properties"]
        values = {k: getattr(args, k) for k in fields if getattr(args, k, None) is not None}
        if "stack_id" in values:
            values["stack_id"] = resource_id(values["stack_id"])
        if "scope" in fields:
            values["scope"] = "dangling"
        if "endpoint" in fields:
            self.config = load_config(self.spec, args, self.redactor, self.warn)
            values["endpoint"] = resource_id(values.get("endpoint", self.config.options.get("ENDPOINT_ID")))
        return args.command, values

    def policy(self, name, arguments):
        op = super().policy(name, arguments)
        if not op or not isinstance(arguments, dict):
            return op
        for key, field in op.schema["properties"].items():
            if key not in arguments:
                continue
            value = arguments[key]
            if "pattern" in field and (
                not isinstance(value, str) or not re.fullmatch(field["pattern"], value)
            ):
                raise Failure(Exit.SAFETY, "对象或筛选参数无效，禁止自定义路径")
            if field["type"] == "integer" and (
                type(value) is not int or not field["minimum"] <= value <= field.get("maximum", 9999999999)
            ):
                raise Failure(Exit.CONFIG, "参数超出允许范围，请检查 describe")
            if key in ("image", "restart_policy"):
                service, _, setting = value.partition("=")
                if not re.fullmatch(OBJECT_NAME, service) or not setting:
                    raise Failure(Exit.CONFIG, "请使用 服务名=值 指定变更")
                if key == "image":
                    check_image(setting)
                elif not re.fullmatch(RESTART, setting):
                    raise Failure(Exit.CONFIG, "重启策略无效")
        return op

    def connect(self):
        super().connect()
        base = urlsplit(self.config.url).path
        if base and (not re.fullmatch(r"(?:/[\w-]+)+", base) or "api" in base.lower().split("/")):
            raise Failure(Exit.CONFIG, "请提供站点基址，去除 /api 和特殊路径")

    def visible(self, endpoint=None):
        items = self.http.request("GET", "/api/endpoints", readonly=True)
        if not isinstance(items, list):
            raise Failure(Exit.SERVICE, "端点列表格式错误")
        if not items:
            raise Failure(Exit.PERMISSION, "没有可见端点，请申请指定端点的读取权限")
        if endpoint is not None:
            matches = [e for e in items if type(e.get("Id")) is int and e["Id"] == endpoint]
            if len(matches) != 1:
                raise Failure(Exit.SAFETY, "指定端点不可见或不唯一，请核对 endpoints 和授权")
            selected = matches[0]
            engine = selected.get("ContainerEngine")
            if selected.get("Type") not in (1, 2, 4) or engine not in (None, "", "docker"):
                raise Failure(Exit.SAFETY, "请核实 Docker 端点类型")
            if selected.get("Status") != 1:
                raise Failure(Exit.CONFLICT, "端点不在线，请先检查端点状态")
        return [public_fields(e, "Id", "Name", "Type", "Status") for e in items]

    def inspect(self):
        status = self.http.request("GET", "/api/system/status", readonly=True)
        version = status.get("Version")
        if not isinstance(version, str) or not re.fullmatch(r"2\.\d+\.\d+[-+.\w]*", version):
            raise Failure(Exit.CONFIG, "请核对站点和 Portainer 2.x 版本")
        default = self.config.options.get("ENDPOINT_ID")
        self.endpoint = resource_id(default) if default is not None else None
        items = self.visible(self.endpoint)
        return {
            "server_version": version,
            "auth_scope": "可列出授权端点，写权限未探测",
            "endpoint_count": len(items),
            "default_endpoint": self.endpoint,
            "op_count": len(ROUTES),
        }

    def extra_checks(self, checks, remediation):
        checks.append({"name": "endpoints", "ok": True, "default_endpoint": self.endpoint})
        if self.endpoint is None:
            remediation.append("未配置默认端点，使用 endpoints 核对后显式传 --endpoint")
            return
        version = self.http.request("GET", DOCKER.format(endpoint=self.endpoint) + "/version", readonly=True)
        if not isinstance(version, dict) or not version.get("Version"):
            raise Failure(Exit.SERVICE, "请检查 Docker 代理的版本读取权限")
        checks.append({"name": "docker_version_read", "ok": True})

    def dispatch(self, name, arguments, bridge=False):
        result = super().dispatch(name, arguments, bridge)
        if self.args.dry_run:
            route = ROUTES[name]
            result.update(method=route.method, path=route.path.format(**arguments))
            if name in ("stack-redeploy", "stack-start"):
                self.connect()
                self.visible(arguments["endpoint"])
                _, plan = self.prepare_stack(name, arguments)
                result.update(plan)
        return result

    def stack(self, args):
        stack = self.http.request("GET", STACK.format(**args), readonly=True)
        for key, value in (("Id", args["stack_id"]), ("EndpointId", args["endpoint"])):
            if type(stack.get(key)) is not int or stack[key] != value:
                raise Failure(Exit.SAFETY, "Stack 或所属端点与目标不符")
        return stack

    def stack_file(self, args):
        data = self.http.request("GET", STACK.format(**args) + "/file", readonly=True)
        content = data.get("StackFileContent")
        if not isinstance(content, str) or not content.strip():
            raise Failure(Exit.SERVICE, "未收到 Stack 配置")
        return content

    def verify_volume(self, endpoint, name, project=None, key=None):
        # Docker 的 local 驱动也能通过 Options 绑定宿主目录。仅凭挂载点无法判断来源。
        if not re.fullmatch(OBJECT_NAME, name):
            unsafe_volume()
        path = DOCKER.format(endpoint=endpoint) + "/volumes/" + name
        volume = self.http.request("GET", path, readonly=True)
        if (
            not isinstance(volume, dict)
            or volume.get("Name") != name
            or volume.get("Driver") != "local"
            or volume.get("Scope", "local") != "local"
            or "Options" not in volume
            or volume["Options"] not in (None, {})
        ):
            unsafe_volume()
        if "Mountpoint" in volume:
            check_host_path(volume["Mountpoint"])
        if project is not None:
            labels = volume.get("Labels") or {}
            if (
                labels.get("com.docker.compose.project") != project
                or labels.get("com.docker.compose.volume") != key
            ):
                unsafe_volume()
        return name, volume.get("CreatedAt")

    def prepare_stack(self, name, args):
        stack = self.stack(args)
        if stack.get("Type") not in (1, 2):
            raise Failure(Exit.SAFETY, "只允许操作 Docker Stack")
        if name not in ("stack-start", "stack-redeploy"):
            return None, {}
        if stack.get("Type") != 2 or any(
            stack.get(key) for key in ("GitConfig", "AdditionalFiles", "AutoUpdate", "FromAppTemplate")
        ):
            raise Failure(Exit.SAFETY, "仅允许独立、单文件的 Compose Stack 启动与重部署")
        # 缺失或被上游遮蔽的环境不能当成空值覆盖。拒绝可能改变部署来源的控制变量。
        if "Env" not in stack or (stack["Env"] is not None and not isinstance(stack["Env"], list)):
            unsafe_compose()
        env = stack["Env"] or []
        for item in env:
            if (
                not isinstance(item, dict)
                or not isinstance(item.get("name"), str)
                or not isinstance(item.get("value"), str)
            ):
                unsafe_compose()
            if (
                item["name"].upper().startswith(("COMPOSE_", "DOCKER_"))
                or item["value"] == MASK
                or re.fullmatch(r"\*+", item["value"])
            ):
                unsafe_compose()
        content = self.stack_file(args)
        result, keys, plan = deployment(content, args)
        # 仅支持默认项目名和卷名，拒绝依赖名称归一化的猜测。预览和执行都重新查询。
        volumes = []
        if keys:
            project = stack.get("Name")
            if not isinstance(project, str) or not re.fullmatch(r"[a-z0-9][a-z0-9_-]*", project):
                unsafe_volume()
            for key in sorted(keys):
                volumes.append(self.verify_volume(args["endpoint"], f"{project}_{key}", project, key))
        if name == "stack-start":
            return None, {"images": plan["images"]}
        # 绑定站点、对象、上游配置和拟提交内容。确认后任一项变化都要重新预览。
        payload = {
            "StackFileContent": result,
            "Env": env,
            "Prune": False,
            "PullImage": False,
            "RepullImageAndRedeploy": False,
        }
        baseline = [
            self.config.url,
            args["endpoint"],
            args["stack_id"],
            stack.get("UpdateDate"),
            volumes,
            content,
            payload,
        ]
        revision = hashlib.sha256(json.dumps(baseline, sort_keys=True).encode()).hexdigest()
        if not self.args.dry_run and args.get("revision") != revision:
            raise Failure(Exit.CONFLICT, "缺少或不匹配的 --revision，请重新 --dry-run 核对配置和镜像变化")
        return payload, {**plan, "revision": revision}

    def pin_container(self, name, args):
        record = self.http.request("GET", CONTAINER.format(**args) + "/json", readonly=True)
        cid = record.get("Id", "")
        if not re.fullmatch(r"[0-9a-f]{64}", cid) or args["cid"] not in (
            cid,
            record.get("Name", "").lstrip("/"),
        ):
            raise Failure(Exit.SAFETY, "容器不匹配，写入请使用完整 ID 或精确名称")
        host = record.get("HostConfig") or {}
        if name in ("container-start", "container-restart"):
            if host.get("Privileged") is not False or host.get("VolumesFrom"):
                raise Failure(Exit.SAFETY, "禁止特权容器或无法核实的继承挂载")
            for volume in sorted(container_volumes(record)):
                self.verify_volume(args["endpoint"], volume)
        if name in ("container-stop", "container-restart") and host.get("AutoRemove"):
            raise Failure(Exit.SAFETY, "自动删除容器可能丢失数据，请人工处理")
        return {**args, "cid": cid}

    def execute(self, name, arguments, operation):
        if name == "endpoints":
            return self.visible()
        endpoint = arguments["endpoint"]
        self.visible(endpoint)
        route = ROUTES[name]
        if route.method == "GET":
            return self.read_resource(name, arguments, route.path.format(**arguments))

        query, payload = {}, None
        if "cid" in arguments:
            arguments = self.pin_container(name, arguments)
            if name == "container-remove":
                query.update(v="false", force="false")
        elif "stack_id" in arguments:
            payload, _ = self.prepare_stack(name, arguments)
            query["endpointId"] = endpoint
        elif name == "volume-remove":
            volume = self.http.request("GET", route.path.format(**arguments), readonly=True)
            if volume.get("Name") != arguments["volume"]:
                raise Failure(Exit.SAFETY, "卷名称不匹配，请重新检查")
            query["force"] = "false"
        elif name == "image-prune":
            query["filters"] = json.dumps({"dangling": ["true"]})
        path = route.path.format(**arguments)
        if query:
            path += "?" + urlencode(query)
        # 写入只发一次。上游成功响应也可能含环境、路径或会话，不透传。
        self.http.request(
            route.method,
            path,
            json.dumps(payload).encode() if payload else None,
            headers={"Content-Type": "application/json"} if payload else {},
            decode=lambda response: response.read(),
        )
        return {
            "operation": name,
            "target": "/".join(str(arguments[k]) for k in operation.target),
            "accepted": True,
            "verification": "请用 L0 复查实际状态、健康和影响后记录审计",
        }

    def read_resource(self, name, args, path):
        query = {}
        if name == "stack-file":
            self.stack(args)
            return stack_summary(self.stack_file(args))
        if name == "container-logs":
            query.update(stdout=1, stderr=1, follow=0, tail=args.get("tail", 100), since=args.get("since", 0))
            text = self.http.request(
                "GET",
                path + "?" + urlencode(query),
                decode=lambda response: read_logs(response, self.redactor),
                readonly=True,
            )
            return {"logs": text}
        if name == "container-stats":
            query["stream"] = "false"
        elif name == "containers":
            query["all"] = 0 if args.get("running") else 1
            if "filter" in args:
                query["filters"] = json.dumps({"name": [re.escape(args["filter"])]})
        elif name == "stacks":
            # Portainer 按 EndpointID 筛 Compose，按 SwarmID 筛 Swarm。
            info = self.http.request("GET", DOCKER.format(**args) + "/info", readonly=True)
            swarm = info.get("Swarm") or {}
            cluster = (swarm.get("Cluster") or {}).get("ID")
            filters = {"EndpointID": args["endpoint"]}
            if cluster:
                filters["SwarmID"] = cluster
            # 工作节点可能没有集群 ID。此时从当前 Key 可见的集合中本地筛选，避免静默漏列。
            if cluster or swarm.get("LocalNodeState") == "inactive":
                query["filters"] = json.dumps(filters)
        if query:
            path += "?" + urlencode(query)
        data = self.http.request("GET", path, readonly=True)
        if name == "container-inspect":
            return {
                **public_fields(data, "Id", "Name", "Created", "RestartCount"),
                "Config": {**public_fields(data["Config"], "Image", "Tty"), "Env": MASK},
                "State": public_fields(
                    data["State"], "Status", "Running", "ExitCode", "StartedAt", "FinishedAt"
                ),
                "Health": public_fields(data["State"].get("Health", {}), "Status", "FailingStreak"),
                "HostConfig": public_fields(data.get("HostConfig", {}), "Privileged", "AutoRemove"),
            }
        if name == "container-stats":
            cpu = data["cpu_stats"]
            return {
                **public_fields(data, "id", "name", "read"),
                "cpu": {
                    **public_fields(cpu, "online_cpus", "system_cpu_usage"),
                    **public_fields(cpu["cpu_usage"], "total_usage"),
                },
                "memory": public_fields(data["memory_stats"], "usage", "limit", "max_usage"),
                "pids": public_fields(data.get("pids_stats", {}), "current", "limit"),
            }
        if name == "containers":
            return [
                {
                    **public_fields(item, "Id", "Image", "State", "Status", "Created"),
                    "Names": [n for n in item.get("Names", []) if isinstance(n, str)],
                }
                for item in data
            ]
        if name == "images":
            return [
                {
                    **public_fields(item, "Id", "Size", "Created"),
                    "RepoTags": [tag for tag in item.get("RepoTags") or [] if isinstance(tag, str)],
                }
                for item in data
            ]
        if name == "networks":
            return [public_fields(item, "Id", "Name", "Driver", "Scope", "Internal") for item in data]
        if name == "volumes":
            return [
                public_fields(item, "Name", "Driver", "Scope", "CreatedAt") for item in data["Volumes"] or []
            ]
        if name == "stacks":
            return [
                public_fields(item, "Id", "Name", "Type", "EndpointId", "Status", "UpdateDate")
                for item in data
                if type(item.get("EndpointId")) is int
                and item["EndpointId"] == args["endpoint"]
                and item.get("Type") in (1, 2)
            ]
        raise Failure(Exit.SAFETY, "未开放该操作")


if __name__ == "__main__":
    raise SystemExit(Portainer().main())
