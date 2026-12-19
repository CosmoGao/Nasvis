# 04 · 为新服务实现 nasvis-cli/v1

用户应能只下载一个 Skill，解压后在没有仓库源码或第三方包的环境运行。开发者在 `src/` 维护公共逻辑和服务适配器，由构建器生成自包含脚本。治理包 `nasvis-ops` 只有文档，不注册服务。完整贡献规则见 [AGENTS.md](../AGENTS.md)。

## 1. 定义入口和边界

先明确服务的最低版本、认证方式、只读入口、禁止操作、可唯一定位对象的字段和验证结果的方法。生态服务只连接用户已部署的上游，不复制上游实现。缺依赖时在 `doctor` 给出安装、升级和最小授权建议。

在 `skills/<name>/SKILL.md` 写两层文档头。示例只演示字段，替换为实际名称、触发条件和分类。

```yaml
---
name: sample-mcp
description: "通过 MCP 查询示例服务的作业状态，适用于排查队列，不管理账号。"
metadata:
  version: "0.1.0"
  suite: "nasvis"
  contract: "nasvis-cli/v1"
  license: "Apache-2.0"
  category: "nas"
  prerequisite: "none"
---
```

依赖另行部署的生态服务使用 `prerequisite: "self-hosted-upstream"`，添加公开的 `upstream` 链接。正文用六个二级标题组织「前置要求」「配置」「安全分级」「常用 L0 命令」「动态发现与受控执行」「避坑、零密钥与审计」。扩展说明放在 `references/`，仅用包内相对引用。入口小于 10 KiB，单文件小于 1 MiB，单包内容小于 8 MiB。

## 2. 编写唯一源码

在 `src/services/<module>.py` 顶层声明字面量 `SKILL = "sample-mcp"`。模块名以 `_mcp` 结尾则保留，否则追加 `_cli`，生成至 `skills/<name>/scripts/`。内部依赖使用顶层具名导入，例如 `from nasvis_common.cli_base import Service`。只用 Python 3.9+ 标准库，避免合成时发生重名。可运行的最小适配器见 [构建测试](../tests/test_build.py)。

- 继承 `Service`，声明 `ConfigSpec` 的文件基名、前缀、认证、别名与允许选项。只读白名单键，遵循[配置隔离](03-credential-isolation.md)。主入口以 `raise SystemExit(服务类().main())` 返回状态。
- 用 `Operation(level, schema, target, impact)` 声明白名单。`target` 按顺序指定目标参数，确认值以斜杠连接。拒绝模糊定位。`policy` 根据实际参数收紧分级并检查复杂 Schema，不能直接采用上游的风险注解。
- `add_commands` 和 `resolve` 只做本地解析。快捷命令、通用入口和桥接统一走 `dispatch`。预览解析配置并返回脱敏计划，禁止写请求。只有通过检查才进入 `execute`。未知动作、No-Go 和确认目标不符必须在请求前拒绝。
- REST 校验方法、本站相对路径、对象和参数。MCP 声明 `mcp_path`，支持 JSON 与 SSE，兼容有状态和无状态握手。有会话时退出清理。禁止用会话 ID 的有无推断是否已初始化。

## 3. 保持公共接口可预测

| 入口 | 要验证的行为 |
|---|---|
| `version`、`info` | 离线报告版本和契约，连接后报告站点、配置来源、协议、上游版本和权限 |
| `doctor` | 结构化 `checks` 与 `remediation`，包含前置依赖、版本与权限检查 |
| `tools` 或 `ops`、`describe <target>` | 列出允许的 MCP 工具或 REST 操作，说明参数 Schema 与分级 |
| MCP `call`、`stdio` | 共享同一白名单。桥接只能预览 L2，实际 L2 须独立 CLI 和匹配的 `--confirm` |
| `--compact`、`--raw`、`--dry-run` | 单行 JSON、MCP 调用的脱敏原始响应、零写入预览。通用参数支持放在子命令前后 |

stdout 仅出结构化结果，stderr 出诊断。密钥和会话标识要注册到脱敏器，覆盖错误、日志、嵌套字段和原始响应。退出码依次为 `0` 成功、`1` 业务、`2` 配置或参数、`3` 权限、`4` 安全拦截、`5` 网络、`6` 限流或冲突、`130` 中断。

只有明确只读的 GET 和 MCP `initialize`、`tools/list` 可有界退避。普通 429 优先参考 `Retry-After`，最多重试四次。瞬态网络或 502、503、504 最多重试两次。写入、风控熔断和上游授权过期不自动重试。超时后通过 L0 查询结果。

## 4. 验证分发物

用 Python 3.10+ 开发工具，在合成服务和临时配置中验证成功、权限不足、profile 缺失、脱敏、零写预览、L2 目标不符、禁用操作、冲突和写入失败。断言调用次数和内容。以下最后一行中的名称需换成实际服务名，输出目录须为空。

```sh
python3 tools/build_skills.py
python3 tools/build_skills.py --check
python3 tools/validate.py
python3 -m unittest discover -s tests
python3 tools/package_release.py --skill sample-mcp --output dist/one
```

核对 `SHA256SUMS`，解压单包并在脱离源码的临时目录用 `python3 -I -S` 运行生成脚本的版本、无配置诊断与合成配置预览。检查相对引用和导入结构。把源码、生成脚本、文档和测试一起提交，禁止手改生成物。仅使用示例域名和占位符，复核所有文件、日志和压缩包不含真实站点、路径、凭据和受限许可代码。
