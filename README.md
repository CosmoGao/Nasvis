# Nasvis

[English](README.en.md) · [治理 Skill](skills/nasvis-ops/SKILL.md) · [方法论手册](https://github.com/CosmoGao/Nasvis/tree/main/methodology) · [Apache-2.0](LICENSE)

Nasvis（NAS + Jarvis）帮助 AI Agent 管理个人服务器、NAS、媒体库和网盘。它把一次运维请求拆成可核实的步骤，先定位资产，再用服务原生接口核对事实，按风险决定能否执行，最后复核实际结果。

**建议从 `nasvis-ops` 开始。** 这是纯文档治理 Skill，包含[分级检查表](skills/nasvis-ops/references/safety-gates.md)和[工作案例](skills/nasvis-ops/references/workflow-playbooks.md)。无需账号、凭据或 Python 即可阅读和手动安装。[v0.1.0](CHANGELOG.md) 另有六个独立服务 Skill，每个都自带单文件 CLI。

## 先试一个只读问题

安装后在新会话中试问「媒体任务提示空间不足。请用 nasvis-ops 列出应先核实的资产和证据，只做排查，不清理。」

Agent 应先查 Rollbook 或确认事实来源。缺少工具时，它会说明需要的服务、权限和人工核查步骤。只有已接入获授权的只读接口才可报告实测结论。安装治理包不会自动连接设备。

## 选择安装方式

- **单目录**可直接复制仓库中的 `skills/<名称>/`。保留 `SKILL.md`、`references/` 和服务包的 `scripts/`。
- **单包**含一个 `<名称>/SKILL.md` 入口，可直接上传或解压后复制整个目录。治理包为 `nasvis-ops-v0.1.0.zip`，六个服务包见下表。
- **套件** `nasvis-suite-v0.1.0.zip` 供本地批量安装。完整解压后在套件根目录运行安装器。不要把套件当单个 Skill 上传。

导入前从可信来源取得同版本的 `SHA256SUMS`。下载齐八个 ZIP 后在清单所在目录用 `sha256sum -c SHA256SUMS` 或 `shasum -a 256 -c SHA256SUMS` 逐个检查。仅下载单包时，可用 PowerShell 的 `Get-FileHash -Algorithm SHA256 .\nasvis-ops-v0.1.0.zip` 与对应行比对。

受管环境以管理员指定的目录和允许列表为准。导入后在客户端确认入口、参考资料和服务脚本可见。下表给出目录和格式要求，客户端识别与权限需在目标环境核实。

| Agent | 单项导入或手动放置 | 仓库或套件安装器参数 |
|---|---|---|
| Multica | 按下例选单目录 URL 或本地单包。导入后按需绑定到 Agent | 每次导入一个 Skill，不能靠本地复制完成工作区导入 |
| WorkBuddy | 在技能页选择「添加技能 → 上传技能」并选单包，或复制到 `~/.workbuddy/skills/` | `--agent workbuddy` |
| Claude Code | 复制到 `~/.claude/skills/` 或项目 `.claude/skills/` | `--agent claude` |
| Codex | 复制到 `~/.agents/skills/` 或项目 `.agents/skills/` | `--agent codex` |
| Cursor | 复制到 `~/.cursor/skills/` 或项目 `.cursor/skills/` | `--agent cursor` |
| OpenClaw | 解压单包，复制到工作区 `skills/` 或本机共享目录 `~/.openclaw/skills/` | `--agent openclaw` |

以下 Multica 命令任选其一，均会写入当前工作区。URL 跟随主干，需要固定版本时用已核验的单包。服务包替换末尾目录名或文件名。

```sh
multica skill import --url https://github.com/CosmoGao/Nasvis/tree/main/skills/nasvis-ops
multica skill import --file nasvis-ops-v0.1.0.zip
```

本地安装的两个入口都使用随附的 `installers/install.py`，需要 Python 3.9+ 标准库。选择一个用户级目标或用 `--dest` 指定技能根目录。以下命令各自独立，`--all` 安装套件中的七项 Skill。

```sh
sh installers/install.sh --agent codex --skill nasvis-ops
sh installers/install.sh --dest "./demo project/.claude/skills" --all
```

```powershell
.\installers\install.ps1 -Agent codex -Skill nasvis-ops
.\installers\install.ps1 -Dest ".\demo project\.claude\skills" -All
```

安装器在写入前检查所有选中项和目标冲突。`--all` 要求治理和六项服务的目录齐全，`--skill` 只检查指定项。每项都须有 `SKILL.md`，治理包须有两份引用，服务包须有对应的脚本和引用。必需文件缺失、为空或只有空白时，安装器会指出缺件，返回非零退出码，目标目录保持原状。

预检通过后，安装器会创建缺失的目标目录，跳过内容相同的安装。文件冲突、本地改动、符号链接或重解析点会使预检失败。升级前请核对差异并把旧版备份到技能目录之外。安装器不下载服务、不写凭据、不改 shell 启动文件。

## 服务单包和前置条件

点击名称查看对应的 `SKILL.md`。服务 CLI 仅需 Python 3.9+ 标准库。在该 Skill 目录运行 `version` 和 `doctor`，例如 `python3 scripts/pve_cli.py version`。缺配置时 `doctor` 返回 2 并给出修复建议，配置后可能连接目标服务。MoviePilot 需显式使用 `doctor --remote` 才做远程诊断。

| Skill | 单包 | 需要的服务与接口 |
|---|---|---|
| [moviepilot-mcp](skills/moviepilot-mcp/SKILL.md) | `nasvis-moviepilot-mcp-v0.1.0.zip` | MoviePilot v3，启用 MCP 与 API Key |
| [qnap-mcp](skills/qnap-mcp/SKILL.md) | `nasvis-qnap-mcp-v0.1.0.zip` | QNAP NAS 上可用的 MCP 服务与 API Key |
| [pve](skills/pve/SKILL.md) | `nasvis-pve-v0.1.0.zip` | Proxmox VE REST API 与限定范围的 API Token |
| [portainer](skills/portainer/SKILL.md) | `nasvis-portainer-v0.1.0.zip` | Portainer 2.x REST API、有效端点和 API Key |
| [rollbook](skills/rollbook/SKILL.md) | `nasvis-rollbook-v0.1.0.zip` | 另行部署 [Rollbook](https://github.com/CosmoGao/rollbook) v0.15.0+，从只读 Key 开始 |
| [115deck](skills/115deck/SKILL.md) | `nasvis-115deck-v0.1.0.zip` | 另行部署 [115Deck](https://github.com/CosmoGao/115deck) v0.3.0+，使用 MCP 和分级 Key，禁止管理员会话回退 |

桌面 Agent 可能不继承终端变量。参考[默认配置](examples/env.example)和[多站点配置](examples/profiles.env.example)，只在受保护的本机副本中填值。进程环境优先，其后为显式 `--env-file`、站点文件、服务文件和全局 `env`。Unix 默认目录为 `~/.config/nasvis/`，文件须本人持有且权限 `0600`。Windows 优先用 `%APPDATA%\nasvis` 并限制 ACL。显式 `--profile` 缺配置时返回 2，不会回退到默认站点。不要把密钥放在命令、聊天、项目或 Skill 内。

## 变更边界

L0 只读。L1 先预览、说明影响与恢复方案并核实具体授权。L2 另须逐项说明备份和不可逆风险，取得本轮二次确认并核验目标。高敏管理操作交管理员人工处理。不得绕过服务直接改文件。执行后核验任务和业务状态，持久变更按授权向 Rollbook 提交脱敏提案。

## 从源码验证与打包

以下命令仅在仓库中运行，需要 Python 3.10+，输出目录须为空。上述包名为本地构建示例，不表示已发布。导入前用 `SHA256SUMS` 核对包的完整性。

```sh
python3 tools/build_skills.py --check
python3 tools/validate.py
python3 -m unittest discover -s tests
python3 tools/package_release.py --skill nasvis-ops --output dist/one
python3 tools/package_release.py --tag v0.1.0 --output dist/all
(cd dist/all && sha256sum -c SHA256SUMS)
```

`--tag` 只比对版本，不操作 Git。预检从单包解压验证各 CLI、检查导入格式并在临时目录安装套件，不调用真实客户端导入。PR 只做预检。获准创建正式版本标签后，发布工作流会重跑三平台检查，核对版本、标签指向和校验清单后发布八个 ZIP 与清单。
