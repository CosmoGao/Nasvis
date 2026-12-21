# Nasvis · 让 AI 帮你照看 NAS

[English](README.en.md) · [下载 Nasvis](https://github.com/CosmoGao/Nasvis/releases) · [更新记录](CHANGELOG.md) · [Apache-2.0](LICENSE)

**“电影明明下载好了，为什么电视上还看不到？”**

以前，你可能会先翻下载记录，再看媒体库，最后打开 NAS 查剩余空间。有了 Nasvis，你可以把这个问题直接交给常用的 AI 助手。

Nasvis 是一套给 AI 助手用的技能（Skill）。装上基础包，助手就能带你一步步排查。接入你正在用的服务后，它还能帮你查记录、找出卡在哪一步，并告诉你哪些地方还需要确认。

> **你可以这样问**
>
> 昨晚下载的电影还没出现在媒体库里。帮我看下下载和整理记录，再查查目标盘的空间。只查原因，别移动或删除文件。
>
> **接入 MoviePilot 和 QNAP 后，一种可能的回答**
>
> 下载已完成。昨晚 22:14，MoviePilot 把电影放进媒体库时提示空间不足。目标卷只剩 3 GB，这部电影有 12 GB。建议先确认媒体库选对了存储卷。我没有改动任何文件。

以上是示例。实际能查到什么，取决于你接入的服务和授予的权限。

## 第一次用，先试一个问题

1. **下载基础包。** 在 [下载页](https://github.com/CosmoGao/Nasvis/releases) 展开 v0.1.0 的 **Assets**，选 `nasvis-ops-v0.1.0.zip` 和校验文件 `SHA256SUMS`。先按下方说明核对文件。手动安装基础包无需 Python、设备账号或密钥。
2. **装到你的 AI 助手里。** 支持上传技能的客户端可以直接选单个 ZIP。手动复制时，解压后把整个 `nasvis-ops` 文件夹放到对应位置。也可以直接从仓库复制[基础包目录](https://github.com/CosmoGao/Nasvis/tree/main/skills/nasvis-ops)。
3. **新开一次对话，复制这句话。**

> 请用 nasvis-ops 帮我排查“下载完成但媒体库找不到电影”。先不连接设备，给我三步检查清单，每一步告诉我去哪儿看、看到什么就可以停。

只装基础包时，你会得到一份排查清单。想看自家设备的实际情况，再按需加装下方的服务包。

<details>
<summary>怎么核对下载的文件？</summary>

用下面对应系统的命令查看 ZIP 的校验值，与同一版本 `SHA256SUMS` 中同名文件那一行比对。下载其他包时换成对应文件名。结果不一致就停止安装，重新下载。

```sh
# Linux
sha256sum nasvis-ops-v0.1.0.zip
# macOS
shasum -a 256 nasvis-ops-v0.1.0.zip
```

```powershell
Get-FileHash -Algorithm SHA256 .\nasvis-ops-v0.1.0.zip
```

</details>

<details>
<summary>Multica、WorkBuddy、Claude Code、Codex、Cursor 和 OpenClaw 分别怎么装？</summary>

| 你用的助手 | 安装一个技能 |
|---|---|
| Multica | 将一个 ZIP 或单个技能目录的网址导入工作区，再把技能绑定到你用的助手 |
| WorkBuddy | 打开「技能 → 添加技能 → 上传技能」，选择单个 ZIP，也可复制到 `~/.workbuddy/skills/` |
| Claude Code | 复制到 `~/.claude/skills/`，仅当前项目使用时放进项目的 `.claude/skills/` |
| Codex | 复制到 `~/.agents/skills/`，仅当前项目使用时放进项目的 `.agents/skills/` |
| Cursor | 复制到 `~/.cursor/skills/`，仅当前项目使用时放进项目的 `.cursor/skills/` |
| OpenClaw | 复制到工作区的 `skills/` 或本机的 `~/.openclaw/skills/` |

手动复制后，打开技能文件夹就应看到 `SKILL.md`，请保留旁边的参考资料和脚本。团队环境请按管理员指定的位置和权限安装。

使用 Multica 命令行时，下面两条任选一条，都会写入当前工作区。第一条导入已核对的版本，第二条跟随仓库主分支。

```sh
multica skill import --file nasvis-ops-v0.1.0.zip
multica skill import --url https://github.com/CosmoGao/Nasvis/tree/main/skills/nasvis-ops
```

</details>

## 你想让助手帮什么忙？

在同一下载页选用得上的包，安装方式和基础包一样。点击服务名可查看它的连接方法和权限要求。

| 试着这样问 | 已经在用的服务 | 对应下载文件 |
|---|---|---|
| 这部电影整理到哪儿了？有没有失败记录？ | [MoviePilot v3](skills/moviepilot-mcp/SKILL.md) | `nasvis-moviepilot-mcp-v0.1.0.zip` |
| 哪个存储卷快满了？昨晚的备份任务状态怎么样？ | [QNAP](skills/qnap-mcp/SKILL.md) | `nasvis-qnap-mcp-v0.1.0.zip` |
| 升级前，帮我看看这台虚拟机有哪些快照。 | [Proxmox VE](skills/pve/SKILL.md) | `nasvis-pve-v0.1.0.zip` |
| 这个服务又掉线了，帮我看看容器状态和最近的报错。 | [Portainer 2.x](skills/portainer/SKILL.md) | `nasvis-portainer-v0.1.0.zip` |
| 这项服务装在哪台机器上？还依赖哪些服务？ | [Rollbook 清册](skills/rollbook/SKILL.md) | `nasvis-rollbook-v0.1.0.zip` |
| 最近哪些文件同步冲突了？先列出来，别重试。 | [115Deck](skills/115deck/SKILL.md) | `nasvis-115deck-v0.1.0.zip` |

### 以 MoviePilot 为例，查一次真实记录

1. 给助手装好 MoviePilot 服务包。在运行助手的电脑或服务器上准备 Python 3.9 或更高版本，无需另装第三方库。
2. 在 MoviePilot v3 中开启 MCP（供助手访问服务的接口），为查询创建一个只读密钥。按下方说明把服务地址和密钥保存在本机。
3. 新开对话，问 **“请用 MoviePilot 查最近 5 条整理记录，告诉我哪些失败了、原因是什么。只查询。”** 如果权限不足，请让助手列出还缺什么，别把密钥发到聊天里。

<details>
<summary>服务地址和密钥放在哪里？</summary>

在运行助手的用户账号下新建名为 `env` 的文件。macOS 和 Linux 用 `~/.config/nasvis/env`，文件须归本人所有、权限设为 `0600`。Windows 用 `%APPDATA%\nasvis\env`，只允许本人访问。不要放在项目或技能目录里。

从[配置示例](examples/env.example)只复制需要的几行，在本机文件里换成自己的地址和密钥。例如 MoviePilot 用下面两行。

```dotenv
MP_URL=https://media.example.invalid
MP_API_KEY=REPLACE_ME
```

QNAP 也需要启用 MCP。Proxmox VE 和 Portainer 需要相应的访问令牌或密钥。[Rollbook](https://github.com/CosmoGao/rollbook) 需另行部署 v0.15.0+，[115Deck](https://github.com/CosmoGao/115deck) 需另行部署 v0.3.0+ 并使用分级密钥，不能用管理员登录会话代替。

管理多台设备时，参考[多站点示例](examples/profiles.env.example)。优先读取助手进程的环境变量，其次是显式指定的文件、站点文件、服务文件和全局 `env`。指定站点缺少配置时会停止，避免连到默认设备。

</details>

## 哪些事由你决定？

- **只想查原因**，就说“只读排查”。助手应列出查过的记录、时间和还不能确定的地方，查完就停。
- **准备做改动**，可以先说“预览一下重启这个容器会影响谁，先别执行”。确认对象、影响和恢复办法后，再授权执行。完成后还要查服务是否真的恢复。
- **涉及删除等高风险操作**，需要逐项核对目标、备份和不可恢复的后果，并在本轮再次确认。账号和权限管理留给管理员。

更多例子见[排查和变更案例](skills/nasvis-ops/references/workflow-playbooks.md)与[操作前检查表](skills/nasvis-ops/references/safety-gates.md)。

## 常见问题

**助手找不到刚装的技能？** 检查文件夹有没有多套一层，确认当前助手已启用该技能，然后新开对话。使用 Multica 时还要检查工作区绑定。

**能给建议，却查不到设备？** 确认对应服务包已安装、助手所在环境能访问该服务，并有读取权限。可让助手运行该包的 `doctor` 检查配置。配置后诊断可能联网，MoviePilot 默认只查本地，远程诊断需用 `doctor --remote`。

**想一次装齐？** 选 `nasvis-suite-v0.1.0.zip`，它包含七个技能、示例和安装工具。完整解压后在本地使用。客户端的单技能上传入口只接受单包。

<details>
<summary>整套安装、升级与从源码验证</summary>

本地安装工具需要 Python 3.9+。在解压后的套件根目录或仓库根目录运行。以下以 Codex 为例，可将 `codex` 换为 `claude`、`cursor`、`openclaw` 或 `workbuddy`。

```sh
sh installers/install.sh --agent codex --all
```

```powershell
.\installers\install.ps1 -Agent codex -All
```

只装基础包时把 `--all` 换为 `--skill nasvis-ops`，PowerShell 使用 `-Skill nasvis-ops`。自定义目录可用 `--dest` 或 `-Dest` 替换助手选项。

安装工具会先检查所选文件。缺少必要的说明、脚本或引用，文件为空，或与已有安装冲突时，会在写入前停止。相同版本且内容一致会跳过。升级前先比较差异，把旧版备份到技能目录之外。

从源码验证需要在仓库中使用 Python 3.10+ 和空的输出目录。下面的 `--tag` 只核对版本，不创建标签。

```sh
python3 tools/build_skills.py --check
python3 tools/validate.py
python3 -m unittest discover -s tests
python3 tools/package_release.py --tag v0.1.0 --output dist/all
(cd dist/all && sha256sum -c SHA256SUMS)
```

</details>

[基础包使用说明](skills/nasvis-ops/SKILL.md) · [运维手册](https://github.com/CosmoGao/Nasvis/tree/main/methodology) · [反馈问题](https://github.com/CosmoGao/Nasvis/issues)
