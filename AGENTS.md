# Nasvis 贡献约定

使用简体中文编写文档和注释。以受保护的 `main` 为基线，每项改动建独立分支、提交 PR，经过独立审查和 CI。勿直推、强推、绕过保护或擅自发布。

## 新增服务

- 运行时只用 Python 3.9+ 标准库，工程工具使用 Python 3.10+。文本读写明确使用 UTF-8，源码与分发脚本统一 LF。测试不得访问真实服务。
- 在 `src/services/<module>.py` 顶层写一个 `SKILL = "服务目录名"` 字面量。构建器按文件发现服务。模块名以 `_mcp` 结尾时生成同名脚本，其余追加 `_cli`。例如 `deck115.py` 声明 `SKILL = "115deck"`，生成 `skills/115deck/scripts/deck115_cli.py`。
- 只编辑 `src/` 中的源码。内部引用用顶层的 `from nasvis_common.<module> import <symbol>`，逐个列出所需符号，勿用别名或通配符。合成后共用一个命名空间，避免顶层重名。生成脚本须随源码提交。
- 在 `skills/<name>/SKILL.md` 写入口，在 `references/` 放扩展 Markdown。治理 Skill `nasvis-ops` 使用 `governance` 分类，不声明服务、不带脚本。禁止嵌套 Skill、隐藏文件、链接、二进制、缓存和真实配置。每个文件小于 1 MiB，单目录小于 8 MiB，入口小于 10 KiB。

文档头采用两层 YAML 映射。把下例的名称、触发描述和分类替换为实际值。生态服务使用 `self-hosted-upstream` 并补充公开的 `upstream` 链接。

```yaml
---
name: sample-mcp
description: "服务、协议、触发条件与限制"
metadata:
  version: "0.1.0"
  suite: "nasvis"
  contract: "nasvis-cli/v1"
  license: "Apache-2.0"
  category: "nas"
  prerequisite: "none"
---
```

服务入口按六个二级标题组织，依次包含「前置要求」「配置」「安全分级」「常用 L0 命令」「动态发现与受控执行」「避坑、零密钥与审计」。治理入口说明触发条件、路由、确认与回写。

## 实现 nasvis-cli/v1

继承 `nasvis_common.cli_base.Service`，在主入口调用 `raise SystemExit(服务类().main())`。可运行的最小示例见 `tests/test_build.py` 的临时源码，REST 和 MCP 适配示例见 `tests/test_common.py`。

1. 用 `ConfigSpec(service, prefix)` 声明配置文件基名和变量前缀。通过 `auth`、`aliases`、`options` 与 `split_token` 声明认证后缀、完整别名、非敏感选项后缀与组合令牌。只按服务和站点白名单读取，禁止密钥参数或回显。
2. 在 `operations` 中按操作名声明 `Operation(level, schema, target, impact)`。目标元组指定参数键，按顺序用斜杠拼接为确认值。公共层检查必填项、顶层基本类型、枚举和额外字段限制。服务负责更复杂的 Schema、规范化目标、按真实参数在 `policy` 中分级，严禁直接信任上游注解。
3. 使用 `add_commands` 定义快捷命令，`resolve` 返回操作名和参数字典。解析阶段不得联网。通用入口、快捷命令与桥接须经过 `dispatch`，仅在 `execute` 实际执行操作。无本地白名单或标记为 `No-Go` 的操作一律拒绝。
4. MCP 设置 `mcp_path`，必要时覆写 `headers`。提供 `tools`、`call <tool> '[JSON对象]'` 和逐行 JSON-RPC 的 `stdio`。REST 提供 `ops`，覆写 `headers`、`inspect` 和 `execute`，校验方法、相对路径和参数。只给 L0 GET 传 `readonly=True`。MCP 仅初始化和工具列表可自动重试。写操作和风控熔断不重试。
5. 共用 `version`、`info`、`doctor`、`describe <target>`。在 `inspect` 返回版本、权限和可见操作数，在 `extra_checks` 追加依赖检查和修复建议。错误抛出 `Failure(Exit.类别, 安全提示)`。退出码为成功 0、业务 1、配置 2、权限 3、安全 4、网络 5、冲突或限流 6、中断 130。
6. 使用 `--compact` 输出单行 JSON，MCP `call --raw` 保留脱敏后的响应包。统一通过 `emit` 输出结果、`warn` 输出诊断。额外凭据和会话标识用 `redactor.register` 注册，禁止直出原始头、异常、环境、日志或响应体。

## 配置和变更

配置目录默认为 `~/.config/nasvis`，Windows 优先用 `%APPDATA%\nasvis`，可用 `NASVIS_CONFIG_DIR` 指定绝对目录。Unix 要求当前用户持有且权限为 `0600`。Windows 请单独核对 ACL。只解析键值，不执行 shell，不自动搜索当前目录。

进程环境优先，其后依次为显式 `--env-file`、站点专属文件、服务文件及全局 `env`。选择 `--profile backup` 时，`<service>.backup.env` 可用本站的普通服务键，其他来源须用 `<PREFIX>_BACKUP_*`。缺少站点配置即失败。禁止将已有凭据重定向到其他站点。用 `--key-env` 选择本服务已声明的环境变量，`--url` 只能指定匹配地址或补充环境凭据缺少的默认地址。TLS 默认验证，优先用 `--ca-cert` 指定 CA，避免 `--insecure`。

跨站切换请在同一来源同时设置地址和凭据。仅提供密钥的环境变量可以覆盖唯一明确的默认站点。若显式文件改指其他站点，先移除不带地址的旧环境密钥。服务专属的 TLS、CA 和端点设置应与所属地址一起配置。

L0 用原生接口只读核实。L1 先用 `--dry-run` 预览，说明影响与回滚办法，核实用户授权。预览会解析配置，不发变更请求。L2 另须逐项列出目标、风险和备份状态，在本轮获二次确认后用独立 CLI 进程传入 `--confirm <目标>`。长连接桥接只允许预览 L2，防止确认值被复用。高敏操作交管理员人工处理。执行后复查任务和实际状态，持久变更向 Rollbook 提交脱敏审计提案。

## 公开前检查

只用合成值、`REPLACE_ME` 和 `.example.invalid` 示例域名。禁止私网地址、个人域名、真实主机、用户及 NAS 路径、内部链接、真实业务数据、凭据或受限许可代码进入仓库、PR、日志与压缩包。违规测试样本在临时目录动态构造。保留 Apache-2.0 许可与归属声明，逐项复核新增链接和第三方来源。

```sh
python3 tools/build_skills.py
python3 tools/build_skills.py --check
python3 tools/validate.py
python3 -m unittest discover -s tests
git diff --cached --check
```

CI 另用 Gitleaks 扫描。可通过 `NASVIS_TEST_PYTHON` 指定目标解释器的绝对路径，在净空环境用 `-I -S` 运行生成脚本。新增服务须测试成功、错误、无权限、预览、确认不符、禁用操作和写失败的请求次数。

已有 Skill 时运行 `python3 tools/package_release.py --output dist/all` 构建单包、套件和 `SHA256SUMS`。加 `--skill <name>` 只构建一个单包。使用空的输出目录，解压后脱离仓库复验。打包工具不会创建标签或上传产物。
