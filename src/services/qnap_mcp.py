"""QNAP MCP 的本地操作范围与 HBS 任务预检。"""

import json
import re
from dataclasses import replace
from itertools import chain
from urllib.parse import quote, urlsplit

from nasvis_common.cli_base import Service
from nasvis_common.config import ConfigSpec, load_config
from nasvis_common.errors import Exit, Failure
from nasvis_common.guards import Operation, authorize, reject_secrets
from nasvis_common.http_client import HttpClient
from nasvis_common.mcp_client import McpClient
from nasvis_common.redact import MASK, Redactor

SKILL = "qnap-mcp"

# 只开放明确的工具和参数。服务端注解、描述及新增工具都不能扩大这个集合。
TEXT = {"type": "string"}
FLAG = {"type": "boolean"}
NUMBER = {"type": "integer"}
PAGE = {"limit": NUMBER, "offset": NUMBER}
JOB = {"job_id": TEXT}
JOB_FIELDS = {"source_path": TEXT, "destination_path": TEXT, "account_id": TEXT, "delete_extra_files": FLAG}
SCAN_IMPACT = "扫描会增加磁盘 I/O 与 CPU 负载，请避开备份和业务高峰"
SYNC_IMPACT = "会改变同步范围，delete_extra_files 可能删除目标端额外文件，请核实恢复点"


def qnap_op(fields=None, required=(), *, level="L0", target=(), impact=""):
    schema = {
        "type": "object",
        "properties": fields or {},
        "required": list(required),
        "additionalProperties": False,
    }
    return Operation(level, schema, target, impact)


def job_change(create):
    if create:
        fields = {"job_name": TEXT, **JOB_FIELDS}
        required = ("job_name", "source_path", "destination_path")
    else:
        fields = {**JOB, **JOB_FIELDS}
        required = ("job_id",)
    return qnap_op(fields, required, level="L2", target=required[:1], impact=SYNC_IMPACT)


SHORTCUTS = {
    "storages": "list_storages",
    "disks": "list_disks",
    "shares": "list_shared_folder",
    "sysinfo": "get_system_info",
    "hbs-jobs": "hbs_list_jobs",
    "hbs-accounts": "hbs_list_accounts",
    "files": "list_files",
    "logs": "list_event_logs",
    "apps": "appcenter_list_apps",
    "security-report": "get_securitycenter_report",
}

QNAP_OPERATIONS = {
    **{
        name: qnap_op()
        for name in (
            "list_storages",
            "get_system_info",
            "get_system_server_name",
            "query_load_avg",
            "query_top_processes",
            "check_firmware_update",
            "appcenter_list_apps",
            "list_power_schedule",
            "hbs_list_accounts",
            "list_online_users",
            "get_log_config",
            "get_securitycenter_report",
            "get_security_policy_detail",
            "securitycheckup_scan_report",
            "malware_scan_report",
            "antivirus_scan_report",
            "list_photo_facets",
        )
    },
    **{
        name: qnap_op(PAGE)
        for name in (
            "list_event_logs",
            "list_access_logs",
            "get_qvr_logs",
            "list_users",
            "list_groups",
            "list_file_tasks",
            "list_albums",
            "list_photos",
        )
    },
    "list_disks": qnap_op({"include_health": FLAG, "include_attributes": FLAG}),
    "get_pool_usage_history": qnap_op({"pool_id": TEXT}, ("pool_id",)),
    "get_qts_volume_usage_history": qnap_op({"volume_id": TEXT}, ("volume_id",)),
    "list_shared_folder": qnap_op({"detailed": FLAG}),
    "get_shared_folder": qnap_op({"name": TEXT}, ("name",)),
    "get_shared_folder_permission_acl": qnap_op({"name": TEXT}, ("name",)),
    "get_shared_folder_permission_details": qnap_op({"name": TEXT}, ("name",)),
    "get_subfolder_permission_acl": qnap_op({"path": TEXT}, ("path",)),
    "list_files": qnap_op({"path": TEXT, **PAGE}, ("path",)),
    "search_files": qnap_op({"path": TEXT, "keyword": TEXT, **PAGE}, ("keyword",)),
    "hbs_list_jobs": qnap_op({"type": TEXT, "resolve_accounts": FLAG}),
    "hbs_get_job": qnap_op(JOB, ("job_id",)),
    "hbs_get_job_history": qnap_op({**JOB, **PAGE}, ("job_id",)),
    "hbs_list_logs": qnap_op({**JOB, **PAGE}),
    "hbs_browse_folders": qnap_op({"account_id": TEXT, "path": TEXT}, ("account_id",)),
    "hbs_start_job": qnap_op(
        JOB,
        ("job_id",),
        level="L1",
        target=("job_id",),
        impact="启动将增加磁盘 I/O 和网络负载，按现有任务配置重新定级",
    ),
    "hbs_stop_job": qnap_op(
        JOB,
        ("job_id",),
        level="L1",
        target=("job_id",),
        impact="中止当前传输，需复查未完成文件",
    ),
    "securitycheckup_scan": qnap_op(level="L1", impact=SCAN_IMPACT),
    "malware_scan": qnap_op(level="L1", impact=SCAN_IMPACT),
    "hbs_create_backup_job": job_change(True),
    "hbs_create_sync_job": job_change(True),
    "hbs_modify_job": job_change(False),
    "generate_share_link": qnap_op(
        {"path": TEXT, "expiry_days": NUMBER},
        ("path",),
        level="L2",
        target=("path",),
        impact="外链会扩大文件访问范围，请核对有效期和撤销方式",
    ),
    "set_security_policy": qnap_op(
        {"policy": {"type": "string", "enum": ["auto_block", "network_access_protection"]}, "enabled": FLAG},
        ("policy", "enabled"),
        level="L2",
        target=("policy",),
        impact="安全策略可影响网络访问，请先确认备用管理通道和恢复办法",
    ),
}


def unsafe_job():
    return Failure(Exit.SAFETY, "无法核实 HBS 任务目标或删改配置，已停止。请只读检查 hbs_get_job")


def qnap_object(pairs):
    # 先检查原始键值对，避免同名字段覆盖前面的删改策略。
    record = dict(pairs)
    if len(record) != len(pairs):
        raise Failure(Exit.SAFETY, "MCP 工具响应含重复字段，已停止，请核实上游结果")
    return record


def decode_qnap_call(response, request_id):
    """工具响应在首次解码时检查每层对象，包括 SSE 事件内的 structuredContent。"""
    if response.headers.get_content_type() != "text/event-stream":
        return json.loads(response.read(), object_pairs_hook=qnap_object)

    # 拼接同一事件的多行 data，流结束时也检查最后一个未带空行的事件。
    data = []
    for raw in chain(response, (b"\n",)):
        line = raw.decode("utf-8").rstrip("\r\n")
        if line.startswith("data:") and line[5:].strip():
            data.append(line[5:].lstrip(" "))
        elif not line and data:
            message = json.loads("\n".join(data), object_pairs_hook=qnap_object)
            if isinstance(message, dict) and message.get("id") == request_id and "method" not in message:
                return message
            data.clear()
    raise Failure(Exit.SERVICE, "未收到对应的 SSE 工具响应")


class QnapHttpClient(HttpClient):
    def request(self, method, path, data=None, *, rpc=None, **options):
        # 只替换 tools/call 解码，握手、会话、错误处理和重试规则仍由公共客户端负责。
        if rpc == "tools/call":
            request_id = json.loads(data)["id"]
            options["decode"] = lambda response: decode_qnap_call(response, request_id)
        return super().request(method, path, data, rpc=rpc, **options)


class QnapRedactor(Redactor):
    # Cookie 可包含多对分号分隔的值。保留日志前缀和后续行，遮蔽本行剩余内容。
    private_field = re.compile(r"""(?i)(?<![\w-])[\w-]*(?:cookie|credentials?)["']?[ \t]*[:=][^\r\n]*""")

    def text(self, value):
        return super().text(self.private_field.sub(MASK, value))


def deletion_flags(record, job_id):
    if (
        not isinstance(record, dict)
        or record.get("success", True) is not True
        or record.get("ok", True) is not True
        or record.get("error")
        or record.get("isError")
        or record.get("status") in ("error", "failed")
    ):
        raise unsafe_job()
    if record.get("job_id", job_id) != job_id or record.get("id", job_id) != job_id:
        raise unsafe_job()
    for key, value in record.items():
        if key == "delete_extra_files":
            if type(value) is not bool:
                raise unsafe_job()
            yield value
        elif key in (
            "data",
            "result",
            "job",
            "config",
            "options",
            "settings",
            "sync",
            "sync_options",
            "policy",
        ):
            yield from deletion_flags(value, job_id)
        elif isinstance(value, (dict, list)) or (
            value is not False and re.search("delete|remove|overwrite|purge", key, re.IGNORECASE)
        ):
            # 不从未知子树推断当前配置，也不忽略未识别的删改开关。
            raise unsafe_job()


def job_risk(result, job_id):
    """只从单任务的明确配置判断风险。缺字段、格式不明或多份结果矛盾均停止。"""
    records = []
    if "structuredContent" in result:
        records.append(result["structuredContent"])
    content = result.get("content", [])
    if not isinstance(content, list) or len(content) > 1:
        raise unsafe_job()
    for item in content:
        if not isinstance(item, dict) or item.get("type") != "text":
            raise unsafe_job()
        try:
            records.append(json.loads(item.get("text"), object_pairs_hook=qnap_object))
        except (ValueError, TypeError):
            raise unsafe_job() from None

    decisions = [set(deletion_flags(record, job_id)) for record in records]
    if not decisions or any(len(values) != 1 or values != decisions[0] for values in decisions):
        raise unsafe_job()
    return True in decisions[0]


class QnapService(Service):
    spec = ConfigSpec(
        "qnap",
        "QNAP",
        aliases={
            "URL": ("QNAP_MCP_URL",),
            "API_KEY": ("QNAP_MCP_API_KEY", "QNAP_MCP_KEY"),
        },
    )
    mcp_path = "/mcp"
    operations = QNAP_OPERATIONS

    def _reset_invocation(self):
        super()._reset_invocation()
        self.redactor = QnapRedactor()

    def add_commands(self, commands):
        for name in SHORTCUTS:
            parser = commands.add_parser(name, allow_abbrev=False)
            if name == "disks":
                parser.add_argument("--health", action="store_true", dest="include_health")
                parser.add_argument("--attrs", action="store_true", dest="include_attributes")
            elif name == "shares":
                parser.add_argument("--detailed", action="store_true")
            elif name == "hbs-jobs":
                parser.add_argument("--type")
                parser.add_argument("--resolve-accounts", action="store_true")
            elif name == "files":
                parser.add_argument("path")
            elif name == "logs":
                parser.add_argument("--kind", choices=("event", "access"), default="event")
            if name in ("files", "logs"):
                parser.add_argument("--limit", type=int, default=50)
                parser.add_argument("--offset", type=int, default=0)

    def resolve(self, args):
        if args.command == "call":
            return super().resolve(args)
        name = SHORTCUTS[args.command]
        if args.command == "logs" and args.kind == "access":
            name = "list_access_logs"
        keys = self.operations[name].schema["properties"]
        return name, {key: vars(args)[key] for key in keys if vars(args)[key] is not None}

    def connect(self):
        if self.mcp is None:
            if self.config is None:
                self.config = load_config(self.spec, self.args, self.redactor, self.warn)
            self.http = QnapHttpClient(self.config, self.headers(), self.warn)
            self.mcp = McpClient(self.http, self.mcp_path, self.redactor)
            self._tools = None
            # 同时接收服务根地址与已经带 /mcp 的端点，保留反向代理前缀。
            if urlsplit(self.config.url).path.endswith(self.mcp_path):
                self.config.url = self.config.url.removesuffix(self.mcp_path)
            self.mcp.version = "2025-03-26"
        self.mcp.initialize()
        if not self.mcp.session_id or self.mcp.version not in ("2025-03-26", "2025-06-18"):
            raise Failure(Exit.SERVICE, "请检查 QNAP MCP 协议版本与有状态会话支持")

    def catalog(self):
        self.connect()
        if self._tools is None:
            tools = {}
            for item in super().catalog():
                name = item["name"]
                schema = item.get("inputSchema")
                if (
                    name in tools
                    or not isinstance(schema, dict)
                    or schema.get("type", "object") != "object"
                    or not isinstance(schema.get("properties", {}), dict)
                    or not isinstance(schema.get("required", []), list)
                    or not all(isinstance(k, str) for k in schema.get("required", []))
                    or not all(isinstance(rule, dict) for rule in schema.get("properties", {}).values())
                ):
                    raise Failure(Exit.SERVICE, "MCP 工具重复或参数 Schema 无效")
                operation = self.operations[name]
                tools[name] = {
                    "name": name,
                    "level": operation.level,
                    "inputSchema": schema,
                    "localSchema": operation.schema,
                    "description": operation.impact or "只读查询",
                }
            self._tools = tools
        return list(self._tools.values())

    def inspect(self):
        info = super().inspect()
        if not info["tool_count"]:
            raise Failure(Exit.PERMISSION, "没有可用的已知工具，请核对 MCP 模块和 Key 的最小授权")
        return {**info, "protocol_version": self.mcp.version, "stateful": True}

    def extra_checks(self, checks, remediation):
        checks.append({"name": "stateful_mcp", "ok": True, "tools": len(self._tools)})

    def policy(self, name, arguments):
        operation = super().policy(name, arguments)
        if not operation or not isinstance(arguments, dict):
            return operation
        for key, value in arguments.items():
            if isinstance(value, str):
                if not value.strip() or value != value.strip() or not value.isprintable():
                    raise Failure(Exit.CONFIG, "参数不可为空或包含控制字符、首尾空白")
                if key in ("job_id", "job_name", "policy", "account_id") and (
                    not re.fullmatch(r"[\w.-]+", value) or value in (".", "..")
                ):
                    raise Failure(Exit.CONFIG, "请指定单个明确的对象标识")
                if (
                    key.endswith("path")
                    and operation.level == "L2"
                    and (
                        set(value.removeprefix("/").split("/")) & {"", ".", ".."}
                        or any(c in value for c in "\\*?[]%")
                    )
                ):
                    raise Failure(Exit.CONFIG, "拒绝根目录、通配符或不明确的路径")
            if type(value) is int and (
                (key == "limit" and not 1 <= value <= 500)
                or (key == "offset" and value < 0)
                or (key == "expiry_days" and value < 1)
            ):
                raise Failure(Exit.CONFIG, "请核对页大小、偏移量和有效期")
        if name == "hbs_modify_job" and not arguments.keys() & JOB_FIELDS.keys():
            raise Failure(Exit.CONFIG, "请指定要修改的任务字段")
        return operation

    def dispatch(self, name, arguments, bridge=False):
        operation = self.policy(name, arguments)
        # 确认失败时公共闸门会指出目标，须先将文件中的凭据注册到脱敏器。
        if operation and self.config is None and (operation.level == "L2" or self.args.dry_run):
            self.config = load_config(self.spec, self.args, self.redactor, self.warn)
        # 公共确认值用 / 分隔多个对象。只编码外链的确认值，保留原始路径用于预览和请求。
        checked = arguments
        if (
            name == "generate_share_link"
            and isinstance(arguments, dict)
            and isinstance(arguments.get("path"), str)
        ):
            reject_secrets(arguments)
            checked = {**arguments, "path": quote(arguments["path"], safe="")}
        plan = authorize(name, operation, checked, self.args, bridge)
        if name == "hbs_start_job":
            # 即使仅预览也必须读取配置。每次启动都重新获取，不复用上次或桥接缓存的风险判断。
            result = self.execute("hbs_get_job", arguments, self.operations["hbs_get_job"])
            if job_risk(result["result"] if self.args.raw else result, arguments["job_id"]):
                operation = replace(operation, level="L2", impact=operation.impact + "。" + SYNC_IMPACT)
                plan = authorize(name, operation, arguments, self.args, bridge)
        if self.args.dry_run:
            plan.update(url=self.config.url, profile=self.args.profile, arguments=arguments)
            return plan
        if operation.level == "L1" and self.args.confirm is not None and self.args.confirm != plan["target"]:
            raise Failure(Exit.SAFETY, "确认值与预览目标不符")
        return self.execute(name, arguments, operation)

    def execute(self, name, arguments, operation):
        self.catalog()
        if name not in self._tools:
            raise Failure(Exit.PERMISSION, "当前 Key 不可见该工具，请核实模块和授权范围")
        schema = self._tools[name]["inputSchema"]
        # 服务的 Schema 只能进一步限制本地允许的参数，不能授权新字段。
        if operation.level != "L0" and arguments.keys() - schema.get("properties", {}).keys():
            raise Failure(Exit.CONFIG, "服务未声明全部变更参数，请核实 describe")
        authorize(name, Operation("L0", schema), arguments, self.args)
        if operation.level != "L0":
            self.warn(operation.impact)
        result = super().execute(name, arguments, operation)
        if name == "generate_share_link":
            # 外链本身就是访问凭据，连同文本、二维码和原始包中的链接一并隐藏。
            safe = {"content": [{"type": "text", "text": "请在管理端核实外链，链接已隐藏 " + MASK}]}
            return {"jsonrpc": "2.0", "id": result["id"], "result": safe} if self.args.raw else safe
        return result


if __name__ == "__main__":
    raise SystemExit(QnapService().main())
