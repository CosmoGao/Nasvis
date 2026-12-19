"""受保护的配置链。只从显式白名单读取，不污染进程环境。"""

import math
import os
import re
import shlex
import stat
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

from nasvis_common.errors import Exit, Failure


@dataclass(frozen=True)
class ConfigSpec:
    service: str
    prefix: str
    auth: str = "API_KEY"
    aliases: dict = field(default_factory=dict)
    options: tuple = ()
    split_token: bool = False

    def names(self, profile):
        base = self.prefix + "_"
        marker = profile.upper() + "_" if profile else ""
        fields = ("URL", self.auth, "TLS_VERIFY", "CA_CERT") + self.options
        if self.split_token:
            fields += ("TOKEN_ID", "TOKEN_SECRET")
        names = {}
        for key in fields:
            canonical = base + marker + key
            # 别名仅用于默认站点，避免把兼容前缀误认为同名 profile。
            aliases = self.aliases.get(key, ()) if not profile else ()
            if profile and any(canonical in group for group in self.aliases.values()):
                raise Failure(Exit.CONFIG, "profile 与默认站点别名冲突")
            names[key] = (canonical, *aliases)
        names.update(timeout=("NASVIS_TIMEOUT",), ca=("NASVIS_CA_CERT",))
        return names


@dataclass
class Config:
    url: str
    key: str = field(repr=False)
    sources: dict
    options: dict
    verify: bool
    ca: str
    timeout: float


def config_dir(env, platform):
    if env.get("NASVIS_CONFIG_DIR"):
        directory = Path(env["NASVIS_CONFIG_DIR"])
        if not directory.is_absolute():
            raise Failure(Exit.CONFIG, "配置目录须使用绝对路径")
        return directory
    if platform == "nt":
        if env.get("APPDATA"):
            return Path(env["APPDATA"]) / "nasvis"
        if env.get("USERPROFILE"):
            return Path(env["USERPROFILE"]) / ".config" / "nasvis"
    return Path.home() / ".config" / "nasvis"


def read_env(path, allowed, warn, required=False):
    try:
        if path.is_symlink():
            raise Failure(Exit.CONFIG, "配置文件不允许符号链接")
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        with open(path, encoding="utf-8-sig", opener=lambda p, _: os.open(p, flags)) as stream:
            meta = os.fstat(stream.fileno())
            if not stat.S_ISREG(meta.st_mode):
                raise Failure(Exit.CONFIG, "配置必须是普通文件")
            if os.name == "nt":
                warn("Windows 请检查配置文件 ACL，仅允许当前用户访问")
            elif meta.st_uid != os.geteuid() or stat.S_IMODE(meta.st_mode) != 0o600:
                raise Failure(Exit.CONFIG, "请检查配置文件属主并执行 chmod 600")
            values = {}
            for line in stream:
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                key, sep, raw = re.sub(r"^export\s+", "", line).partition("=")
                key = key.strip()
                if not sep or not re.fullmatch(r"[A-Za-z_]\w*", key):
                    raise ValueError
                if key not in allowed:
                    continue
                if "$(" in raw or chr(96) in raw or "\0" in raw or key in values:
                    raise ValueError
                lexer = shlex.shlex(raw, posix=True)
                lexer.whitespace_split = True
                lexer.escape = ""
                parts = list(lexer)
                if len(parts) > 1:
                    raise ValueError
                values[key] = parts[0] if parts else ""
            return values
    except FileNotFoundError:
        if not required:
            return {}
    except (OSError, ValueError):
        pass
    raise Failure(Exit.CONFIG, "无法安全读取配置，请检查文件及 KEY=VALUE 语法")


def service_url(value):
    try:
        parts = urlsplit(value)
        if (
            parts.scheme in ("http", "https")
            and parts.hostname
            and not parts.username
            and not any(c in value for c in "@?#\\")
            and not re.search(r"[\s\x00-\x1f]", value)
            and parts.port != 0
        ):
            return value.rstrip("/")
    except ValueError:
        pass
    raise Failure(Exit.CONFIG, "请配置有效的服务 URL，不含凭据、参数或片段")


def site_values(layers, spec):
    """先确定地址，再检查凭据归属。只对同一站点按字段取优先值。"""
    addresses = {label: service_url(layer["URL"]) for label, layer in layers if "URL" in layer}
    owner = next(iter(addresses), None)
    url = addresses.get(owner)
    defaults = {value for label, value in addresses.items() if label != "env-file"}
    unbound = url is not None and defaults != {url}
    values, sources = {}, {}
    for label, layer in layers:
        address = addresses.get(label)
        if spec.auth in layer and spec.auth not in values:
            # 无地址的高优先级凭据可覆盖唯一的默认站点，但不能被显式文件重定向。
            if address is None and ("URL" in values or unbound):
                raise Failure(Exit.CONFIG, "无法确定凭据归属，请在同一来源指定地址和凭据")
            if address is not None and address != url:
                raise Failure(Exit.CONFIG, "地址与凭据来源不匹配，请同时指定同站点凭据")
        # 不继承其他站点的 TLS、CA 或端点选项。多地址时也不能猜测无地址层的归属。
        if address is not None and address != url:
            continue
        for key, value in layer.items():
            if address is None and (unbound or "URL" in values) and key not in ("timeout", "ca"):
                continue
            if key not in values:
                values[key], sources[key] = value, label
    return values, sources


def load_config(spec, args, redactor, warn):
    profile = args.profile
    if profile is not None and not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_]{0,63}", profile):
        raise Failure(Exit.CONFIG, "profile 只能使用字母、数字和下划线")
    names = spec.names(profile)
    allowed = {name for group in names.values() for name in group}
    directory = config_dir(os.environ, os.name)
    layers = []

    def collect(label, data, mapping):
        layer = {}
        if len({service_url(data[k]) for k in mapping["URL"] if k in data}) > 1:
            raise Failure(Exit.CONFIG, "同一来源存在多个站点地址，请检查服务别名")
        for key, candidates in mapping.items():
            for name in candidates:
                if name in data:
                    layer[key] = data[name]
                    break
        if spec.split_token and spec.auth not in layer and {"TOKEN_ID", "TOKEN_SECRET"} & layer.keys():
            if not layer.get("TOKEN_ID") or not layer.get("TOKEN_SECRET"):
                raise Failure(Exit.CONFIG, "需在同一来源配置完整的 Token 组合")
            layer[spec.auth] = layer["TOKEN_ID"] + "=" + layer["TOKEN_SECRET"]
        if spec.auth in layer:
            redactor.register(layer[spec.auth])
            if spec.split_token:
                redactor.register(layer[spec.auth].partition("=")[2])
        layers.append((label, layer))

    environment = names.copy()
    if args.key_env is not None:
        if args.key_env not in names[spec.auth] or not os.environ.get(args.key_env):
            raise Failure(Exit.CONFIG, "请指定本服务和站点已设置的密钥环境变量名")
        environment[spec.auth] = (args.key_env,)
    collect("environment", os.environ, environment)
    if args.env_file is not None:
        collect("env-file", read_env(Path(args.env_file), allowed, warn, True), names)
    if profile:
        dedicated = spec.names(None)
        path = directory / f"{spec.service}.{profile}.env"
        keys = {name for group in dedicated.values() for name in group}
        collect("profile", read_env(path, keys, warn), dedicated)
    for label, filename in (("service", spec.service + ".env"), ("global", "env")):
        collect(label, read_env(directory / filename, allowed, warn), names)

    values, sources = site_values(layers, spec)
    if args.key_env is not None:
        sources[spec.auth] = "key-env"
    key = values.get(spec.auth)
    if not key or re.search(r"[\r\n\x00]", key):
        raise Failure(Exit.CONFIG, "缺少有效凭据，请检查所选站点的 " + names[spec.auth][0])
    if args.url is None:
        url = service_url(values.get("URL", ""))
    else:
        url = service_url(args.url)
        if ("URL" in values and url != service_url(values["URL"])) or (
            "URL" not in values and (profile or sources[spec.auth] not in ("environment", "key-env"))
        ):
            raise Failure(Exit.CONFIG, "禁止将已有凭据发送到其他站点，请单独配置 profile")
        sources["URL"] = "cli"
    try:
        timeout = float(args.timeout if args.timeout is not None else values.get("timeout", 15))
        if not math.isfinite(timeout) or timeout <= 0:
            raise ValueError
    except ValueError:
        raise Failure(Exit.CONFIG, "超时须为正数") from None
    tls = values.get("TLS_VERIFY", "true").lower()
    if tls not in ("true", "false", "1", "0"):
        raise Failure(Exit.CONFIG, "TLS_VERIFY 需使用布尔值")
    verify = not args.insecure and tls in ("true", "1")
    if not verify:
        warn("已显式关闭 TLS 校验，请优先使用 --ca-cert")
    ca = args.ca_cert or values.get("CA_CERT") or values.get("ca")
    options = {k: values[k] for k in spec.options if k in values}
    sources["auth"] = sources.pop(spec.auth)
    return Config(url, key, sources, options, verify, ca, timeout)
