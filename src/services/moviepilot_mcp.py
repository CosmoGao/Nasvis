"""MoviePilot v3。只允许固定的 MCP 操作及其参数子集。"""

import json
import re
import sys
from urllib.parse import quote, urlsplit

from nasvis_common.cli_base import Parser, Service, parse_arguments
from nasvis_common.config import ConfigSpec, load_config
from nasvis_common.errors import Exit, Failure, remote_failure
from nasvis_common.guards import Operation, authorize, reject_secrets
from nasvis_common.http_client import HttpClient
from nasvis_common.mcp_client import McpClient, mcp_object
from nasvis_common.redact import MASK, Redactor

SKILL = "moviepilot-mcp"
PROTOCOL = "2025-11-25"
API = "moviepilot_api"
MEDIA = "mediaserver_operation"
DOWNLOAD = "downloader_operation"
DATABASE = "database_operation"
LOG = "read_log"
REPORT = "query_doctor_report"
SELECTORS = {API: "operation_id", MEDIA: "action", DOWNLOAD: "action", DATABASE: "action"}


class MoviePilotRedactor(Redactor):
    """日志里也可能出现其他用户的个人 MCP 密钥。"""

    def text(self, value):
        return re.sub(r"mpm_[\w.-]+", MASK, super().text(value), flags=re.ASCII)


def obj(required=(), **fields):
    return {"type": "object", "required": list(required), "properties": fields, "additionalProperties": False}


def literal(value):
    return {"type": "string", "const": value}


def check_fields(value, schema):
    """仅解释下方本地声明用到的规则，远端 Schema 不能放宽它们。"""
    kind = schema["type"]
    if (
        type(value)
        is not {"object": dict, "string": str, "integer": int, "boolean": bool, "array": list}[kind]
    ):
        raise Failure(Exit.CONFIG, "参数类型错误，请查看 describe")
    if kind == "object":
        if value.keys() - schema["properties"].keys():
            raise Failure(Exit.SAFETY, "禁止透传未列入白名单的参数")
        if not set(schema["required"]) <= value.keys():
            raise Failure(Exit.CONFIG, "缺少必要参数，请查看 describe")
        for key, child in value.items():
            check_fields(child, schema["properties"][key])
    elif kind == "array":
        for child in value:
            check_fields(child, schema["items"])
    elif kind == "integer":
        if value < schema.get("minimum", 0) or value > schema.get("maximum", value):
            raise Failure(Exit.CONFIG, "数字超出范围")
    elif kind == "string" and (
        not value.strip() or value != value.strip() or re.search(r"[\x00-\x1f\x7f]", value)
    ):
        raise Failure(Exit.CONFIG, "参数不能为空或含控制字符、首尾空白")
    if ("const" in schema and value != schema["const"]) or ("enum" in schema and value not in schema["enum"]):
        raise Failure(Exit.SAFETY, "禁止的参数值，请查看 describe")


TEXT = {"type": "string"}
BOOL = {"type": "boolean"}
NUMBER = {"type": "integer", "minimum": 0}
POSITIVE = {"type": "integer", "minimum": 1}
LIMIT = {**POSITIVE, "maximum": 200}
PAGE = {"page": POSITIVE, "count": LIMIT}
IDENTITY = {"media_source": TEXT, "media_id": TEXT}
ITEM = obj(
    ("storage", "path", "type"), storage=TEXT, path=TEXT, type=literal("file"), fileid=TEXT, drive_id=TEXT
)
SUBSCRIPTION = dict(
    name=TEXT,
    type=TEXT,
    year=TEXT,
    season=NUMBER,
    search_interval=POSITIVE,
    quality=TEXT,
    resolution=TEXT,
    **IDENTITY,
)


def api_op(name, level, impact="", required=(), **fields):
    schema = obj(("operation_id", *required), operation_id=literal(name), **fields)
    return Operation(level, schema, impact=impact)


def native(action, level, args, impact="", **instance):
    required = ("action",) if level == "L0" and not args["required"] else ("action", "arguments", *instance)
    return Operation(level, obj(required, action=literal(action), arguments=args, **instance), impact=impact)


# 同一个工具可以跨级。发现、预览、桥接和直调均按这里的分支判定。
RULES = {
    API: {
        "storage.settings": api_op(
            "storage.settings", "L0", query=obj(**PAGE, directory_type=TEXT, storage_type=TEXT, name=TEXT)
        ),
        "storage.list": api_op(
            "storage.list",
            "L0",
            required=("body",),
            query=obj(**PAGE, keyword=TEXT),
            body=obj(
                ("path",),
                path=TEXT,
                storage=TEXT,
                fileid=TEXT,
                drive_id=TEXT,
                type={**TEXT, "enum": ["dir", "file"]},
            ),
        ),
        "transfer.history": api_op("transfer.history", "L0", query=obj(**PAGE, title=TEXT, status=BOOL)),
        "transfer.queue": api_op("transfer.queue", "L0", query=obj(**PAGE)),
        "media.search": api_op(
            "media.search",
            "L0",
            required=("query",),
            query=obj(
                ("title",), title=TEXT, type=TEXT, **PAGE, media_source={"type": "array", "items": TEXT}
            ),
        ),
        "subscription.list": api_op("subscription.list", "L0", query=obj(**PAGE)),
        "subscription.add": api_op(
            "subscription.add",
            "L1",
            "创建订阅，可能触发下载",
            ("body",),
            body=obj(("media_source", "media_id", "type"), **SUBSCRIPTION),
        ),
        "subscription.update": api_op(
            "subscription.update",
            "L1",
            "更新单条订阅",
            ("body",),
            body=obj(("id",), id=POSITIVE, **SUBSCRIPTION),
        ),
        "media.scrape": api_op(
            "media.scrape",
            "L1",
            "刷新文件元数据",
            ("path_params", "body"),
            path_params=obj(("storage",), storage=TEXT),
            body=ITEM,
            query=obj(type_name=TEXT, **IDENTITY),
        ),
        "transfer.file": api_op(
            "transfer.file",
            "L1",
            "先校验归位预览，成功后才可复制",
            ("body",),
            body=obj(
                ("fileitem", "preview"),
                fileitem=ITEM,
                preview=BOOL,
                transfer_type=literal("copy"),
                scrape=BOOL,
                season=NUMBER,
                type_name=TEXT,
                target_storage=TEXT,
                target_path=TEXT,
                **IDENTITY,
            ),
        ),
        "transfer.history.delete": api_op(
            "transfer.history.delete",
            "L2",
            "删除归位历史",
            ("body",),
            body=obj(("id",), id=POSITIVE),
            query=obj(deletesrc=BOOL, deletedest=BOOL),
        ),
        "storage.delete": api_op("storage.delete", "L2", "永久删除存储文件", ("body",), body=ITEM),
    },
    MEDIA: {
        "instances.list": native("instances.list", "L0", obj()),
        "libraries.list": native("libraries.list", "L0", obj(hidden=BOOL), server=TEXT),
        "library.scan": native("library.scan", "L1", obj(), "扫描指定媒体服务器的媒体库", server=TEXT),
    },
    DOWNLOAD: {
        "instances.list": native("instances.list", "L0", obj()),
        "tasks.list": native(
            "tasks.list", "L0", obj(task_id=TEXT, status=TEXT, offset=NUMBER, limit=LIMIT), client=TEXT
        ),
        "tasks.start": native("tasks.start", "L1", obj(("task_id",), task_id=TEXT), "启动下载", client=TEXT),
        "tasks.stop": native("tasks.stop", "L1", obj(("task_id",), task_id=TEXT), "暂停下载", client=TEXT),
        "tasks.delete": native(
            "tasks.delete",
            "L2",
            obj(("task_id",), task_id=TEXT, delete_files=BOOL),
            "删除下载任务",
            client=TEXT,
        ),
    },
    DATABASE: {
        "tables": native("tables", "L0", obj()),
        "schema": native("schema", "L0", obj(("table_name",), table_name=TEXT)),
        "query": native("query", "L0", obj(("sql",), sql=TEXT, limit=LIMIT, write={**BOOL, "const": False})),
        "write": native("write", "L2", obj(("sql",), sql=TEXT), "直接修改单条订阅，须先备份"),
    },
    LOG: {
        LOG: Operation(
            "L0", obj(("logfile",), logfile=literal("moviepilot.log"), tail=LIMIT, keyword=TEXT, level=TEXT)
        )
    },
    REPORT: {REPORT: Operation("L0", obj())},
}


# 限定到显式的媒体列。不接受 SQL 文件、注释、引号标识符、嵌套查询或任意函数。
COLUMNS = {
    "transferhistory": "id title year type date status src dest mode media_source media_id",
    "downloadhistory": "id title year type date path torrent_site media_source media_id",
    "subscribe": "id name type year season state search_interval media_source media_id",
}
SQL_ID = r"[a-z_][a-z_0-9]*"
SQL_READ = re.compile(
    rf"select +(?P<fields>count\( *\* *\)(?: +as +{SQL_ID})?|{SQL_ID}(?: *, *{SQL_ID})*)"
    rf" +from +(?P<table>{SQL_ID})"
    rf"(?: +where +(?P<where>{SQL_ID}) *(?:=|!=|<>|>=|<=|>|<) *(?:[0-9]+|'[\w .-]+'))?"
    rf"(?: +order +by +(?P<order>{SQL_ID})(?: +(?:asc|desc))?)?"
    r"(?: +limit +(?P<limit>[1-9][0-9]{0,2}))? *;?",
    re.IGNORECASE | re.ASCII,
)
SQL_WRITE = re.compile(
    r"update +subscribe +set +(?:state *= *'(?-i:[NRS])'|search_interval *= *[1-9][0-9]{0,2})"
    r" +where +id *= *[1-9][0-9]* *;?",
    re.IGNORECASE | re.ASCII,
)


def check_database(action, params, write):
    if action == "write":
        if not write or not SQL_WRITE.fullmatch(params["sql"]):
            raise Failure(Exit.SAFETY, "写入仅支持 --write 和按 id 修正单条订阅，请先核对备份")
    elif action == "schema" and params["table_name"] not in COLUMNS:
        raise Failure(Exit.SAFETY, "只允许查询媒体业务表结构")
    elif action == "query":
        sql = params["sql"]
        if re.fullmatch(r"select +1 *;?", sql, re.IGNORECASE | re.ASCII):
            return
        match = SQL_READ.fullmatch(sql)
        if match and int(match["limit"] or 100) <= 200:
            columns = COLUMNS.get(match["table"].lower(), "").split()
            fields = match["fields"].lower()
            names = [] if fields.startswith("count(") else re.split(" *, *", fields)
            names.extend(match[k].lower() for k in ("where", "order") if match[k])
            if columns and set(names) <= set(columns):
                return
        raise Failure(Exit.SAFETY, "默认只读，仅允许受限媒体 SELECT 单条查询，请查看操作参考")


def check_path(path):
    if (
        not path.startswith("/")
        or path == "/"
        or re.search(r"[\\*?\[\]]", path)
        or any(part in ("", ".", "..") for part in path.split("/")[1:])
    ):
        raise Failure(Exit.SAFETY, "需使用从服务查得的单一完整路径，禁止根目录、通配符和路径跳转")


def target_label(*parts):
    return ":".join(quote(str(part), safe="") for part in parts)


def target_and_impact(action, args, impact):
    """确认值同时标识目标和删除范围，不接受调用方自行填入的确认字段。"""
    query, body = args.get("query", {}), args.get("body", {})
    inner = args.get("arguments", {})
    if action == "transfer.history.delete":
        flags = [s for s in ("src", "dest") if query.get("delete" + s)]
        if flags:
            impact += "，同时永久删除" + "和".join("源文件" if s == "src" else "目标文件" for s in flags)
        return target_label("history", body["id"], *flags), impact
    if action == "tasks.delete":
        files = inner.get("delete_files", False)
        if files:
            impact += "及任务数据文件"
        return target_label(args["client"], inner["task_id"], "files" if files else "task"), impact
    if action == "write":
        return "DB-WRITE", impact
    if action in ("storage.delete", "transfer.file", "media.scrape"):
        item = body.get("fileitem", body)
        check_path(item["path"])
        if action == "media.scrape" and item["storage"] != args["path_params"]["storage"]:
            raise Failure(Exit.SAFETY, "存储标识不一致")
        if "target_path" in body:
            check_path(body["target_path"])
        parts = ["storage", item["storage"], item["path"]]
        for key in ("drive_id", "fileid"):
            if key in item:
                parts.extend((key, item[key]))
        return target_label(*parts), impact
    if action in ("tasks.start", "tasks.stop"):
        return target_label(args["client"], inner["task_id"]), impact
    if action == "library.scan":
        return target_label(args["server"]), impact
    if action == "subscription.add":
        return target_label(body["media_source"], body["media_id"]), impact
    if action == "subscription.update":
        if len(body) == 1:
            raise Failure(Exit.CONFIG, "请指定要更新的字段")
        return target_label("subscription", body["id"]), impact
    return "", impact


def tool_values(result):
    values = []
    if "structuredContent" in result:
        values.append(result["structuredContent"])
    for block in result.get("content", []):
        if block.get("type") == "text":
            try:
                values.append(json.loads(block["text"], object_pairs_hook=mcp_object))
            except json.JSONDecodeError:
                values.append(block["text"])
    return values


def check_permission(value):
    if isinstance(value, dict):
        if value.get("status_code") in (401, 403) or value.get("code") in (401, 403):
            raise Failure(Exit.PERMISSION, "MoviePilot 拒绝访问，请核对身份和操作权限")
        value = str(value.get("error", "")) + str(value.get("message", ""))
    if isinstance(value, str) and re.search(
        r"permission|forbidden|unauthorized|operation_unavailable|权限|未授权|已禁用(?:写操作|敏感读取)",
        value,
        re.IGNORECASE,
    ):
        raise Failure(Exit.PERMISSION, "操作不可用，请核对 MCP 权限及服务版本")


class MoviePilotHttp(HttpClient):
    """在公共 MCP 客户端丢弃 isError 详情前识别 MoviePilot 的只读拒绝。"""

    def request(self, *args, **kwargs):
        packet = super().request(*args, **kwargs)
        if kwargs.get("rpc") == "tools/call" and isinstance(packet, dict):
            result = packet.get("result")
            if isinstance(result, dict) and result.get("isError"):
                for value in tool_values(result):
                    check_permission(value)
        return packet


def business_result(result):
    """HTTP 和 MCP 均成功后，仍需识别文本块内的业务拒绝和不确定回执。"""
    values = tool_values(result)
    if not values:
        raise Failure(Exit.SERVICE, "缺少工具结果，请只读复核")
    for value in values:
        if not isinstance(value, dict):
            continue
        if value.get("success") is False or value.get("error"):
            check_permission(value)
            detail = str(value.get("error", "")) + str(value.get("message", ""))
            if "invalid_input" in detail:
                raise Failure(Exit.CONFIG, "参数不符合服务端 Schema，请查看 describe")
            raise remote_failure(value.get("code", 1), value)
        if value.get("execution_outcome") in ("unknown", "replayed", "failed"):
            raise Failure(Exit.SERVICE, "本次执行未确认成功，请只读复核，禁止重放")
    return values


def require_file(expected, actual):
    if not isinstance(actual, dict) or any(actual.get(k) != v for k, v in expected.items()):
        raise Failure(Exit.SAFETY, "服务端文件身份与请求不符，已停止")


def require_listing(values, file):
    """按完整文件名查询父目录，任何缺失、重名、截断或非文件结果都不得触发删除。"""
    for value in values:
        if (
            not isinstance(value, dict)
            or value.get("success") is not True
            or value.get("tool_result_truncated")
        ):
            raise Failure(Exit.SAFETY, "无法核实完整的存储列表")
        data = value.get("data")
        collection = value.get("collection", {})
        if not isinstance(data, list) or len(data) != 1 or not isinstance(collection, dict):
            raise Failure(Exit.SAFETY, "无法定位唯一文件，已停止删除")
        for counts in (value, collection):
            for key in ("total_count", "result_count"):
                if key in counts and (type(counts[key]) is not int or counts[key] != 1):
                    raise Failure(Exit.SAFETY, "存储列表计数不明确，已停止删除")
        require_file(file, data[0])


def check_destination(item, body):
    target, directory = item.get("target"), item.get("target_dir")
    if not isinstance(target, str) or (directory is not None and not isinstance(directory, str)):
        raise Failure(Exit.SAFETY, "无法核实归位目标路径")
    check_path(target)
    if directory is not None:
        check_path(directory)
        if not target.startswith(directory + "/"):
            raise Failure(Exit.SAFETY, "预览目标文件与目录不一致")
    root = body.get("target_path")
    if root and (
        not target.startswith(root + "/")
        or not directory
        or (directory != root and not directory.startswith(root + "/"))
    ):
        raise Failure(Exit.SAFETY, "预览目标超出指定目录或缺少目录信息")
    if "target_storage" in body and item.get("target_storage") != body["target_storage"]:
        raise Failure(Exit.SAFETY, "无法核实指定的目标存储")


def require_preview(values, body):
    source = body["fileitem"]
    for value in values:
        if (
            not isinstance(value, dict)
            or value.get("success") is not True
            or value.get("execution_outcome") not in (None, "success", "succeeded")
            or value.get("tool_result_truncated")
        ):
            raise Failure(Exit.SAFETY, "归位预览不完整，已停止")
        data = value.get("data")
        summary = data.get("summary") if isinstance(data, dict) else None
        items = data.get("items") if isinstance(data, dict) else None
        expected = {"total": 1, "success": 1, "failed": 0}
        if (
            not isinstance(summary, dict)
            or any(type(summary.get(k)) is not int or summary[k] != n for k, n in expected.items())
            or not isinstance(items, list)
            or len(items) != 1
            or not isinstance(items[0], dict)
        ):
            raise Failure(Exit.SAFETY, "未获得单项成功预览，已停止")
        item = items[0]
        if (
            item.get("source") != source["path"]
            or item.get("source_storage") != source["storage"]
            or item.get("success") is not True
            or item.get("error")
            or item.get("failure_stage")
            or item.get("overwrite_skipped", False) is not False
            or item.get("state") in ("skipped", "failed", "conflict")
        ):
            raise Failure(Exit.SAFETY, "未获得与源文件匹配的单项成功预览，已停止")
        if item.get("source_item") is not None or "fileid" in source or "drive_id" in source:
            require_file(source, item.get("source_item"))
        for key in ("media_source", "media_id", "season", "type_name", "transfer_type", "scrape"):
            if key in body and key in item and item[key] != body[key]:
                raise Failure(Exit.SAFETY, "归位预览与请求参数不一致")
        if "type_name" in body and item.get("type") is not None:
            labels = {"电影": "movie", "电视剧": "tv", "音乐": "music"}
            expected_type = body["type_name"].lower()
            actual_type = str(item["type"]).lower()
            if labels.get(expected_type, expected_type) != labels.get(actual_type, actual_type):
                raise Failure(Exit.SAFETY, "预览媒体类型与请求不一致")
        check_destination(item, body)


def visible_actions(tool, schema):
    """取实时 oneOf 和本地可用操作的交集，兼容只返回枚举的紧凑目录。"""
    selector = SELECTORS.get(tool)
    if not selector:
        return {tool: schema}
    choices = schema.get("properties", {}).get(selector, {}).get("enum")
    if choices is not None and (
        not isinstance(choices, list) or not all(isinstance(k, str) for k in choices)
    ):
        raise Failure(Exit.SERVICE, "上游操作枚举无效")
    if "oneOf" in schema:
        branches = {}
        for branch in schema["oneOf"]:
            name = branch["properties"][selector]["const"]
            if name in branches:
                raise Failure(Exit.SERVICE, "上游操作声明重复")
            if choices is None or name in choices:
                branches[name] = branch
        return branches
    if not isinstance(choices, list):
        raise Failure(Exit.SERVICE, "工具缺少操作 Schema，请检查 MoviePilot v3 接口")
    return {name: obj((selector,), **{selector: literal(name)}) for name in choices}


def branch_schema(branch, definitions):
    """只带回分支引用的定义，避免把全部上游模型塞进单项说明。"""
    pending, used = [branch], {}
    while pending:
        item = pending.pop()
        if isinstance(item, dict):
            ref = item.get("$ref", "")
            if ref.startswith("#/$defs/"):
                key = ref[8:]
                if key not in used:
                    used[key] = definitions[key]
                    pending.append(used[key])
            pending.extend(item.values())
        elif isinstance(item, list):
            pending.extend(item)
    return {**branch, "$defs": used}


def effect(name, level):
    if level == "L2":
        return "destructive_write"
    if level == "L0":
        return "safe_read"
    return "reversible_write" if name.startswith(("subscription.", "tasks.")) else "external_side_effect"


class MoviePilot(Service):
    mcp_path = "/api/v1/mcp"
    spec = ConfigSpec(
        SKILL,
        "MP",
        aliases={
            "URL": ("MOVIEPILOT_MCP_URL", "MP_MCP_URL", "MOVIEPILOT_URL"),
            "API_KEY": ("MOVIEPILOT_MCP_KEY", "MOVIEPILOT_API_KEY"),
        },
    )

    def _reset_invocation(self):
        super()._reset_invocation()
        self.redactor = MoviePilotRedactor()

    def parse(self, argv):
        args = sys.argv[1:] if argv is None else argv
        if any(a.partition("=")[0] in ("--show-secrets", "--show_secrets") for a in args):
            raise Failure(Exit.SAFETY, "禁止显示密钥")
        # Python 3.9/3.10 不接受两个位置参数之间的选项（第二个参数为可选 JSON）。
        # 保留子命令的选项校验和帮助，仅统一排列顺序。
        flags = Parser(add_help=False, allow_abbrev=False)
        flags.add_argument("--client")
        flags.add_argument("--server")
        flags.add_argument("--write", action="store_true")
        options, rest = flags.parse_known_args(args)
        for key in ("client", "server"):
            if getattr(options, key) is not None:
                rest.append("--" + key + "=" + getattr(options, key))
        if options.write:
            rest.append("--write")
        return super().parse(rest)

    def headers(self):
        return {**super().headers(), "X-API-KEY": self.config.key}

    def connect(self):
        if not self.http:
            self.config = load_config(self.spec, self.args, self.redactor, self.warn)
            path = urlsplit(self.config.url).path
            for suffix in (self.mcp_path, "/api/v1"):
                if path.endswith(suffix):
                    self.config.url = self.config.url[: -len(suffix)]
                    break
            self.http = MoviePilotHttp(self.config, self.headers(), self.warn)
            self.mcp = McpClient(self.http, self.mcp_path, self.redactor)
            self.mcp.version = PROTOCOL

    def ensure_protocol(self):
        self.mcp.initialize()
        if self.mcp.version not in (PROTOCOL, "2025-06-18", "2024-11-05"):
            raise Failure(Exit.SERVICE, "服务返回不支持的 MCP 协议版本，请核对 MoviePilot v3")

    def doctor(self):
        checks, remediation = [], []
        code = Exit.OK
        step = "config"
        try:
            self.connect()
            checks.extend(
                [
                    {"name": "config", "ok": True, "sources": self.config.sources},
                    {"name": "url", "ok": True, "url": self.config.url},
                    {"name": "tls", "ok": True, "verify": self.config.verify},
                ]
            )
            if self.args.remote:
                step = "connection"
                info = self.inspect()
                checks.append({"name": step, "ok": True, **info})
                step = REPORT
                report = self.dispatch(REPORT, {})
                checks.append({"name": step, "ok": True, "result": report})
        except Failure as exc:
            code = exc.code
            checks.append({"name": step, "ok": False, "code": code})
            remediation.extend([str(exc), "核对 MoviePilot v3 地址、MP_API_KEY、TLS 和工具可见权限"])
            self.warn(exc)
        self.emit({"checks": checks, "remediation": remediation}, self.args.compact)
        return code

    def add_commands(self, commands):
        ops = commands.add_parser("ops")
        for name in ("prefix", "search", "effect", "filter"):
            ops.add_argument("--" + name, default="")
        ops.add_argument("--level", choices=("L0", "L1", "L2"))
        ops.add_argument("--json", action="store_true")
        for command in ("directories", "history", "queue", "search", "ls"):
            parser = commands.add_parser(command)
            parser.add_argument("--page", type=int, default=1)
            parser.add_argument("--count", type=int, default=20)
            if command == "ls":
                parser.add_argument("path")
                parser.add_argument("--storage", default="local")
            elif command == "search":
                parser.add_argument("title")
        commands.add_parser("libraries").add_argument("--server")
        logs = commands.add_parser("logs")
        logs.add_argument("--tail", type=int, default=50)
        logs.add_argument("--keyword")
        logs.add_argument("--level")
        commands.add_parser("db-tables")
        db = commands.add_parser("db", allow_abbrev=False)
        db.add_argument("sql")
        db.add_argument("--limit", type=int)
        for parser in (db, commands.choices["call"]):
            parser.allow_abbrev = False
            parser.add_argument("--write", action="store_true")
        api = commands.add_parser("api", allow_abbrev=False)
        api.add_argument("operation")
        api.add_argument("payload", nargs="?", default="{}")
        for option in ("query", "body", "path-params"):
            api.add_argument("--" + option)
        for command, instance in (("mediaserver", "server"), ("downloader", "client")):
            parser = commands.add_parser(command, allow_abbrev=False)
            parser.add_argument("action")
            parser.add_argument("payload", nargs="?", default="{}")
            parser.add_argument("--" + instance)

    def resolve(self, args):
        command = args.command
        if command == "call":
            return super().resolve(args)
        if command == "api":
            params = parse_arguments(args.payload)
            if "operation_id" in params:
                raise Failure(Exit.SAFETY, "不可覆盖操作名")
            for field in ("path_params", "query", "body"):
                if getattr(args, field) is not None:
                    if field in params:
                        raise Failure(Exit.CONFIG, "重复的参数组")
                    params[field] = parse_arguments(getattr(args, field))
            return API, {"operation_id": args.operation, **params}
        if command == "logs":
            params = {"logfile": "moviepilot.log", "tail": args.tail}
            for key in ("level", "keyword"):
                if getattr(args, key) is not None:
                    params[key] = getattr(args, key)
            return LOG, params
        if command == "db-tables":
            return DATABASE, {"action": "tables", "arguments": {}}
        if command == "db":
            inner = {"sql": args.sql}
            if not args.write or args.limit is not None:
                inner["limit"] = 100 if args.limit is None else args.limit
            return DATABASE, {"action": "write" if args.write else "query", "arguments": inner}
        if command in ("mediaserver", "libraries", "downloader"):
            tool, instance = (DOWNLOAD, "client") if command == "downloader" else (MEDIA, "server")
            params = {
                "action": getattr(args, "action", "libraries.list"),
                "arguments": parse_arguments(getattr(args, "payload", "{}")),
            }
            if getattr(args, instance) is not None:
                params[instance] = getattr(args, instance)
            return tool, params
        op = {
            "directories": "storage.settings",
            "history": "transfer.history",
            "queue": "transfer.queue",
            "ls": "storage.list",
            "search": "media.search",
        }[command]
        params = {"operation_id": op, "query": {"page": args.page, "count": args.count}}
        if command == "ls":
            params["body"] = {"path": args.path, "storage": args.storage}
        elif command == "search":
            params["query"]["title"] = args.title
        return API, params

    def discover(self):
        self.connect()
        self.ensure_protocol()
        for tool in self.mcp.tools():
            name = tool["name"]
            if name not in RULES:
                continue
            try:
                schema = tool["inputSchema"]
                if not isinstance(schema, dict):
                    raise TypeError
                branches = visible_actions(name, schema)
                actions = {key: op for key, op in RULES[name].items() if key in branches}
                if actions:
                    yield name, actions, branches, schema.get("$defs", {})
            except (KeyError, AttributeError, TypeError):
                raise Failure(Exit.SERVICE, "上游工具 Schema 格式无效") from None

    def catalog(self):
        tools = []
        for name, actions, _, _ in self.discover():
            level = self.args.level if self.args.command == "tools" else None
            levels = {k: op.level for k, op in actions.items() if not level or op.level == level}
            if levels:
                schemas = [actions[k].schema for k in levels]
                tools.append(
                    {
                        "name": name,
                        "level": max(levels.values()),
                        "levels": levels,
                        "inputSchema": schemas[0]
                        if len(schemas) == 1
                        else {"type": "object", "oneOf": schemas},
                    }
                )
        return tools

    def run(self):
        args = self.args
        if args.command == "ops":
            result = []
            for tool, actions, branches, _ in self.discover():
                if tool == API:
                    for key, op in actions.items():
                        description = branches[key].get("description", "")
                        kind = effect(key, op.level)
                        if (
                            key.startswith(args.prefix)
                            and args.filter.lower() in key.lower()
                            and args.search.lower() in (key + " " + description).lower()
                            and (not args.level or args.level == op.level)
                            and (not args.effect or args.effect == kind)
                        ):
                            result.append(
                                {"name": key, "level": op.level, "effect": kind, "description": description}
                            )
            return result
        if args.command == "describe" and args.target not in RULES:
            for name, actions, branches, definitions in self.discover():
                for key, op in actions.items():
                    if args.target in (key, name + "." + key):
                        return {
                            "name": key,
                            "tool": name,
                            "level": op.level,
                            "impact": op.impact,
                            "inputSchema": op.schema,
                            "upstream": branch_schema(branches[key], definitions),
                        }
            raise Failure(Exit.CONFIG, "未发现允许的操作")
        return super().run()

    def bridge_result(self, method, params):
        result = super().bridge_result(method, params)
        if method == "initialize" and params.get("protocolVersion") == PROTOCOL:
            result["protocolVersion"] = PROTOCOL
        return result

    def dispatch(self, name, arguments, bridge=False):
        if not isinstance(arguments, dict) or not isinstance(name, str):
            raise Failure(Exit.CONFIG, "需提供工具名和 JSON 对象")
        selector = SELECTORS.get(name)
        action = arguments.get(selector) if selector else name
        if not isinstance(action, str) or action not in RULES.get(name, {}):
            raise Failure(Exit.SAFETY, "未知或禁用的工具或操作")
        rule = RULES[name][action]
        reject_secrets(arguments)
        check_fields(arguments, rule.schema)
        write = getattr(self.args, "write", False)
        if write and (name != DATABASE or action != "write"):
            raise Failure(Exit.SAFETY, "--write 仅用于数据库写操作")
        if name == DATABASE:
            check_database(action, arguments.get("arguments", {}), write)
        if name == DOWNLOAD and action in ("tasks.start", "tasks.stop", "tasks.delete"):
            task = arguments["arguments"]["task_id"]
            if task.lower() == "all" or not re.fullmatch(r"[\w.-]+", task):
                raise Failure(Exit.SAFETY, "必须指定单个下载任务标识")
        if name == API:
            for group in (arguments.get("body", {}), arguments.get("query", {})):
                if ("media_source" in group) != ("media_id" in group) and action != "media.search":
                    raise Failure(Exit.CONFIG, "媒体来源和媒体标识须成对传入")
            if action == "transfer.file":
                arguments = {**arguments, "body": {**arguments["body"], "transfer_type": "copy"}}

        # 确认目标只能由通过校验的业务参数派生，绝不把本地控制字段发往服务端。
        target, impact = target_and_impact(action, arguments, rule.impact)
        level = rule.level
        if action == "transfer.file" and arguments["body"]["preview"]:
            level, impact = "L0", "仅请求服务端归位预览"
        operation = Operation(level, target=("target",) if target else (), impact=impact)
        self.connect()  # 只加载本地配置和 TLS 上下文，首次 MCP 调用才发起握手。
        plan = authorize(action, operation, {"target": target}, self.args, bridge)
        if self.args.dry_run:
            plan.update(tool=name, arguments=arguments, url=self.config.url, profile=self.args.profile)
            return plan
        return self.execute(name, arguments, operation)

    def execute(self, name, arguments, operation):
        self.ensure_protocol()
        if name == API and arguments["operation_id"] == "storage.delete":
            file = arguments["body"]
            parent, _, filename = file["path"].rpartition("/")
            folder = {"type": "dir", "storage": file["storage"], "path": parent or "/"}
            if "drive_id" in file:
                folder["drive_id"] = file["drive_id"]
            lookup = {"operation_id": "storage.list", "body": folder, "query": {"keyword": filename}}
            require_listing(business_result(self.mcp.call(API, lookup)), file)
        if name == API and arguments["operation_id"] == "transfer.file" and operation.level == "L1":
            preview = {**arguments, "body": {**arguments["body"], "preview": True}}
            result = self.mcp.call(API, preview)
            require_preview(business_result(result), preview["body"])
        response = super().execute(name, arguments, operation)
        result = response["result"] if self.args.raw else response
        business_result(result)
        return response


if __name__ == "__main__":
    raise SystemExit(MoviePilot().main())
