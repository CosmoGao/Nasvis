"""Proxmox VE 7/8 的受控 REST 客户端。"""

import json
import math
import re
import time
from dataclasses import dataclass
from typing import ClassVar
from urllib.parse import quote, urlencode, urlsplit

from nasvis_common.cli_base import Service
from nasvis_common.config import ConfigSpec
from nasvis_common.errors import Exit, Failure
from nasvis_common.guards import Operation
from nasvis_common.redact import MASK

SKILL = "pve"
API_ROOT = "/api2/json"
GUEST = "/nodes/{node}/{kind}/{vmid}"
PVE_FIELDS = {
    "node": {"type": "string", "pattern": r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"},
    "kind": {"type": "string", "enum": ["qemu", "lxc"], "default": "qemu"},
    "vmid": {"type": "string", "pattern": r"[1-9][0-9]{2,8}"},
    "snapname": {"type": "string", "pattern": r"[A-Za-z][A-Za-z0-9_-]{0,39}"},
    "upid": {"type": "string", "pattern": r"UPID:[A-Za-z0-9-]+:[A-Za-z0-9_.:@!+-]{1,512}"},
    "type": {"type": "string", "enum": ["vm", "storage", "node"]},
    "start": {"type": "integer", "minimum": 0, "maximum": 2**31 - 1},
    "limit": {"type": "integer", "minimum": 1, "maximum": 1000},
}


@dataclass(frozen=True)
class Route:
    method: str
    path: str
    level: str = "L0"
    impact: str = ""
    params: tuple = ()

    @property
    def fields(self):
        return re.findall(r"{(\w+)}", self.path)

    def operation(self):
        fields = self.fields
        required = fields.copy()
        target = ()
        if self.method != "GET":
            target = ("node", "vmid")
            if "snapname" in fields:
                target = ("snapname",)
            elif "snapname" in self.params:
                required.append("snapname")
                target += ("snapname",)
        properties = {k: PVE_FIELDS[k] for k in fields + list(self.params)}
        schema = {
            "type": "object",
            "properties": properties,
            "required": required,
            "additionalProperties": False,
        }
        return Operation(self.level, schema, target, self.impact)


PVE_ROUTES = {
    "server-version": Route("GET", "/version"),
    "permissions": Route("GET", "/access/permissions"),
    "nodes": Route("GET", "/nodes"),
    "node-status": Route("GET", "/nodes/{node}/status"),
    "cluster-status": Route("GET", "/cluster/status"),
    "resources": Route("GET", "/cluster/resources", params=("type",)),
    "vms": Route("GET", "/nodes/{node}/qemu"),
    "lxcs": Route("GET", "/nodes/{node}/lxc"),
    "vm-status": Route("GET", GUEST + "/status/current"),
    "vm-config": Route("GET", GUEST + "/config"),
    "storages": Route("GET", "/nodes/{node}/storage"),
    "snapshots": Route("GET", GUEST + "/snapshot"),
    "tasks": Route("GET", "/nodes/{node}/tasks"),
    "task-status": Route("GET", "/nodes/{node}/tasks/{upid}/status"),
    "task-log": Route("GET", "/nodes/{node}/tasks/{upid}/log", params=("start", "limit")),
    "snapshot-create": Route("POST", GUEST + "/snapshot", "L1", "创建快照，占用存储", ("snapname",)),
    "vm-start": Route("POST", GUEST + "/status/start", "L1", "启动实例，消耗资源"),
    "vm-shutdown": Route("POST", GUEST + "/status/shutdown", "L1", "优雅关机，服务下线"),
    "vm-reboot": Route("POST", GUEST + "/status/reboot", "L1", "重启中断服务，可能应用待定配置"),
    "vm-stop": Route("POST", GUEST + "/status/stop", "L2", "硬停止可能丢失未落盘数据"),
    "vm-reset": Route("POST", "/nodes/{node}/qemu/{vmid}/status/reset", "L2", "硬重置可能损坏数据"),
    "snapshot-rollback": Route("POST", GUEST + "/snapshot/{snapname}/rollback", "L2", "覆盖快照后的变化"),
    "snapshot-delete": Route("DELETE", GUEST + "/snapshot/{snapname}", "L2", "永久删除恢复点"),
}


def api_operation(method, path, text):
    """仅从完整匹配的本地模板重建请求，参数不能覆盖路径中的对象。"""

    def unique_params(pairs):
        if len(dict(pairs)) != len(pairs):
            raise ValueError
        return dict(pairs)

    if path.startswith(API_ROOT + "/"):
        path = path[len(API_ROOT) :]
    for name, route in PVE_ROUTES.items():
        if route.method != method:
            continue
        pattern = re.sub(r"{(\w+)}", r"(?P<\1>[^/]+)", route.path)
        match = re.fullmatch(pattern, path)
        if match and match.groupdict().get("kind", "qemu") in PVE_FIELDS["kind"]["enum"]:
            try:
                params = json.loads(text, object_pairs_hook=unique_params)
            except ValueError:
                raise Failure(Exit.CONFIG, "请提供无重名字段的 JSON 对象") from None
            if not isinstance(params, dict) or params.keys() - set(route.params):
                raise Failure(Exit.SAFETY, "该路由不允许这些参数，请检查 describe")
            return name, {**match.groupdict(), **params}
    raise Failure(Exit.SAFETY, "方法或路径不在 PVE 白名单中，请检查 ops")


def valid_upid(node, upid):
    return (
        isinstance(upid, str)
        and upid.startswith(f"UPID:{node}:")
        and re.fullmatch(PVE_FIELDS["upid"]["pattern"], upid)
    )


class PveService(Service):
    spec = ConfigSpec(SKILL, "PVE", auth="API_TOKEN", split_token=True)
    operations: ClassVar[dict] = {name: route.operation() for name, route in PVE_ROUTES.items()}

    def catalog(self):
        entries = super().catalog()
        for item in entries:
            route = PVE_ROUTES[item["name"]]
            op = self.operations[item["name"]]
            item.update(
                method=route.method, path=route.path, params=route.params, target=op.target, impact=op.impact
            )
        return entries

    def add_commands(self, commands):
        for name, route in PVE_ROUTES.items():
            parser = commands.add_parser(
                name, allow_abbrev=False, description=route.method + " " + route.path
            )
            for key in route.fields:
                if key == "kind":
                    parser.add_argument(
                        "--type", dest="kind", choices=PVE_FIELDS[key]["enum"], default="qemu"
                    )
                elif name in ("vms", "lxcs"):
                    parser.add_argument("node", nargs="?", help="省略时筛选集群资源")
                else:
                    parser.add_argument(key)
            for key in route.params:
                if key == "snapname":
                    parser.add_argument(key)
                elif key == "type":
                    parser.add_argument("--type", choices=PVE_FIELDS[key]["enum"])
                else:
                    parser.add_argument("--" + key, type=int)
            if route.method != "GET" or name == "task-status":
                self.wait_options(parser)
        api = commands.add_parser("api", allow_abbrev=False, help="按 ops 白名单调用 REST 接口")
        api.add_argument("method")
        api.add_argument("path")
        api.add_argument("params", nargs="?", default="{}", help="允许的查询或表单参数，JSON 对象")
        self.wait_options(api)

    @staticmethod
    def wait_options(parser):
        parser.add_argument("--wait", action="store_true", help="等待任务停止并检查退出状态")
        parser.add_argument("--wait-timeout", type=float, help="等待秒数，默认 300")

    def resolve(self, args):
        name = args.command
        if name == "api":
            return api_operation(args.method, args.path, args.params)
        if name in ("vms", "lxcs") and args.node is None:
            return "resources", {"type": "vm"}
        keys = self.operations[name].schema["properties"]
        return name, {key: getattr(args, key) for key in keys if getattr(args, key) is not None}

    def policy(self, name, arguments):
        op = super().policy(name, arguments)
        if not op:
            return None
        for key, value in arguments.items():
            rule = PVE_FIELDS.get(key, {})
            if "pattern" in rule and (not isinstance(value, str) or not re.fullmatch(rule["pattern"], value)):
                raise Failure(Exit.CONFIG, "目标格式无效，请检查 " + key)
            if "minimum" in rule and (
                type(value) is not int or not rule["minimum"] <= value <= rule["maximum"]
            ):
                raise Failure(Exit.CONFIG, "分页参数越界")
        if arguments.get("snapname") == "current":
            raise Failure(Exit.SAFETY, "禁止使用当前状态占位名 current")
        if "upid" in arguments and not valid_upid(arguments.get("node"), arguments["upid"]):
            raise Failure(Exit.CONFIG, "UPID 与节点不匹配")
        if getattr(self.args, "wait", False) and op.level == "L0" and name != "task-status":
            raise Failure(Exit.CONFIG, "仅变更或任务状态支持 --wait")
        seconds = getattr(self.args, "wait_timeout", None)
        if seconds is not None and (not self.args.wait or not math.isfinite(seconds) or seconds <= 0):
            raise Failure(Exit.CONFIG, "--wait-timeout 须与 --wait 同用且为正数")
        return op

    def headers(self):
        url = urlsplit(self.config.url)
        if url.path not in ("", API_ROOT) or (
            url.scheme != "https" and url.hostname not in ("127.0.0.1", "::1")
        ):
            raise Failure(Exit.CONFIG, "PVE_URL 须为 HTTPS 服务根地址或 /api2/json 地址")
        if not re.fullmatch(r"[\w.+-]+@[\w.-]+![\w.-]+=[\w.-]+", self.config.key, re.ASCII):
            raise Failure(Exit.CONFIG, "请检查 PVE_API_TOKEN 的用户、域、令牌 ID 和密钥格式")
        return {"Authorization": "PVEAPIToken=" + self.config.key}

    def connect(self):
        try:
            super().connect()
        except Failure as exc:
            if "CA" in str(exc):
                raise Failure(exc.code, "请将受信任的 PVE 根证书 PEM 文件路径配置到 PVE_CA_CERT") from None
            raise

    def request(self, name, arguments, *, polling=False):
        route = PVE_ROUTES[name]
        prefix = "" if self.config.url.endswith(API_ROOT) else API_ROOT
        path = prefix + route.path.format(**{k: quote(arguments[k], safe="") for k in route.fields})
        params = urlencode({k: arguments[k] for k in route.params if k in arguments})
        if route.method == "GET" and params:
            path += "?" + params
        body = params.encode("ascii") if route.method == "POST" else None
        try:
            response = self.http.request(
                route.method, path, body, readonly=route.method == "GET" and not polling
            )
        except Failure as exc:
            if exc.code == Exit.PERMISSION:
                raise Failure(
                    exc.code, "请核对令牌有效期及用户与令牌的 ACL 交集，查阅 minimal-role.md"
                ) from None
            if "CA" in str(exc):
                raise Failure(exc.code, "请核对主机名并将可信集群根证书导出到 PVE_CA_CERT") from None
            raise
        if not isinstance(response, dict) or response.get("data") is None or response.get("errors"):
            raise Failure(Exit.SERVICE, "PVE 返回错误或缺少 data，请检查任务和服务状态")
        return response

    def inspect(self):
        version = self.request("server-version", {})["data"]
        number = version.get("version") if isinstance(version, dict) else None
        if not isinstance(number, str) or not re.fullmatch(r"[78]\.[0-9]+(?:[.-][0-9]+)*", number):
            raise Failure(Exit.CONFIG, "请核对服务版本，本客户端面向 Proxmox VE 7.x 和 8.x")
        scope = self.request("permissions", {})["data"]
        if not isinstance(scope, dict) or any(not isinstance(group, dict) for group in scope.values()):
            raise Failure(Exit.SERVICE, "无法解析 PVE 权限映射")
        # 权限值为是否向下传播，0 同样表示当前路径有该权限。
        if self.args.command == "doctor" and not any(
            {"Sys.Audit", "VM.Audit", "Datastore.Audit"} & group.keys() for group in scope.values()
        ):
            raise Failure(Exit.PERMISSION, "未发现审计权限，请按 minimal-role.md 核对用户和令牌的 ACL")
        return {"server_version": number, "auth_scope": scope, "op_count": len(self.operations)}

    def execute(self, name, arguments, operation):
        if name == "task-status" and self.args.wait:
            return self.wait_task(arguments["node"], arguments["upid"])
        response = self.request(name, arguments)
        data = response["data"]
        if operation.level != "L0":
            node = arguments["node"]
            if not valid_upid(node, data):
                raise Failure(Exit.SERVICE, "未收到匹配节点的 UPID，请先查 tasks，勿重复提交")
            if self.args.wait:
                return self.wait_task(node, data)
            return response if self.args.raw else {"upid": data, "status": "submitted"}
        if name == "resources" and self.args.command in ("vms", "lxcs"):
            kind = "qemu" if self.args.command == "vms" else "lxc"
            response["data"] = [row for row in data if row.get("type") == kind]
        if name == "vm-config" and isinstance(data, dict):
            for key in ("args", "sshkeys", "lxc", "description"):
                if key in data:
                    data[key] = MASK
        return response if self.args.raw else response["data"]

    def wait_task(self, node, upid):
        deadline = time.monotonic() + (self.args.wait_timeout or 300)
        timeout = self.config.timeout
        self.warn(f"跟踪任务 {upid}，中断或超时后请用 task-status 复核，勿重复提交")
        try:
            while time.monotonic() < deadline:
                # 单次读取也受剩余预算限制，轮询时禁止公共层额外退避。
                self.config.timeout = min(timeout, max(0.001, deadline - time.monotonic()))
                response = self.request("task-status", {"node": node, "upid": upid}, polling=True)
                state = response["data"]
                if time.monotonic() >= deadline:
                    break
                if (
                    not isinstance(state, dict)
                    or state.get("upid", upid) != upid
                    or state.get("node", node) != node
                ):
                    raise Failure(Exit.SERVICE, "任务响应与请求不符")
                if state.get("status") == "stopped":
                    if state.get("exitstatus") != "OK":
                        raise Failure(Exit.SERVICE, "任务未成功，请查 task-log")
                    return response if self.args.raw else {"upid": upid, **state}
                if state.get("status") != "running":
                    raise Failure(Exit.SERVICE, "无法识别任务状态")
                time.sleep(min(1, max(0, deadline - time.monotonic())))
        finally:
            self.config.timeout = timeout
        raise Failure(Exit.NETWORK, "等待任务超时，任务可能仍在运行")


if __name__ == "__main__":
    raise SystemExit(PveService().main())
