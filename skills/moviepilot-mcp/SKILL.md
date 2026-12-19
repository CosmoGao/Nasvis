---
name: moviepilot-mcp
description: "通过 MoviePilot v3 的 MCP 查询媒体库、任务、归位历史和日志，预览单文件整理，在明确授权下扫描、刮削、管理订阅与下载。禁止凭据管理和宿主机文件操作。"
metadata:
  version: "0.1.0"
  suite: "nasvis"
  contract: "nasvis-cli/v1"
  license: "Apache-2.0"
  category: "media"
  prerequisite: "none"
---

# MoviePilot 媒体管理

## 前置要求

使用 Python 3.9+ 标准库。先从 Rollbook 或用户核实站点、存储与媒体服务器的关系，确认已部署 MoviePilot v3 并启用 [Streamable HTTP MCP](https://github.com/jxxghp/MoviePilot/blob/v3/docs/mcp-api.md)。以下命令从本 Skill 目录运行。

优先为查询签发只读、限范围的个人 MCP 密钥。部分实例只暴露业务网关，下载器、媒体服务器、日志和数据库工具可能不可见。实例级密钥权限较大，只在受信内网使用并尽量关闭写入。权限不足时停止，请管理员核对所需最小范围，严禁改用管理员登录、SQL 或操作系统绕过限制。

## 配置

必填 `MP_URL` 和 `MP_API_KEY`，同一来源配置同一站点。将以下占位符替换在受保护的本地配置中，不向聊天或命令行提供密钥。

```dotenv
MP_URL=https://media.example.invalid
MP_API_KEY=REPLACE_ME
```

进程环境优先，随后依次读取显式 `--env-file`、站点文件、`moviepilot-mcp.env`、全局 `env`。默认目录为 Unix 的 `~/.config/nasvis` 或 Windows 的 `%APPDATA%\nasvis`，可用 `NASVIS_CONFIG_DIR` 指定绝对目录。Unix 文件须本人持有且权限为 `0600`，Windows 限制 ACL。不会读取工作目录下的配置。使用 `--profile demo` 时，在 `moviepilot-mcp.demo.env` 填普通键，其他来源用 `MP_DEMO_URL` 和 `MP_DEMO_API_KEY`，缺失即停止。

保留反向代理前缀，地址可含完整 `/api/v1/mcp`。客户端补全端点，使用 Bearer 与 `X-API-KEY` 请求头，按 `2025-11-25` 发起协商，有会话时复用并在退出时释放。默认校验 TLS，私有 CA 使用 `--ca-cert` 或 `MP_CA_CERT`。

## 安全分级

| 级别 | 可做什么 | 执行条件 |
|---|---|---|
| L0 | 查询、诊断、受限 SELECT、服务端归位预览 | 核对站点和可见范围，尽量小窗口读取 |
| L1 | 扫描、刮削、增改订阅、启停单个下载任务、复制归位 | 先查现状，用 `--dry-run` 核对目标、影响与恢复办法，取得明确授权 |
| L2 | 删除归位历史及选定文件、删除下载任务或存储文件、单条订阅 SQL 修正 | 逐项列出对象、不可逆影响、备份和恢复条件，当轮获二次确认后，用独立 CLI 传入预览中的 `--confirm` 值 |
| 禁止 | 显示密钥、读 SQL 文件、管理账号、任意 HTTP、运行命令、直接修改宿主机文件 | 停止并转交管理员 |

## 常用 L0 命令

```sh
python3 scripts/moviepilot_mcp.py version
python3 scripts/moviepilot_mcp.py doctor
python3 scripts/moviepilot_mcp.py info
python3 scripts/moviepilot_mcp.py doctor --remote
python3 scripts/moviepilot_mcp.py directories
python3 scripts/moviepilot_mcp.py libraries
python3 scripts/moviepilot_mcp.py ls /demo --storage sample
python3 scripts/moviepilot_mcp.py history --count 5
python3 scripts/moviepilot_mcp.py queue
python3 scripts/moviepilot_mcp.py search "示例影片"
python3 scripts/moviepilot_mcp.py logs --tail 10
python3 scripts/moviepilot_mcp.py db-tables
python3 scripts/moviepilot_mcp.py db "SELECT COUNT(*) FROM transferhistory"
```

`doctor` 只检查本地配置与 TLS 设置。`info` 握手并发现工具。`doctor --remote` 另调用 `query_doctor_report`，检查 `checks` 和 `remediation`。工具可见不代表所有动作均获授权。

## 动态发现与受控执行

```sh
python3 scripts/moviepilot_mcp.py tools --level L0 --compact
python3 scripts/moviepilot_mcp.py ops --prefix transfer. --effect safe_read
python3 scripts/moviepilot_mcp.py ops --search media
python3 scripts/moviepilot_mcp.py describe transfer.file
python3 scripts/moviepilot_mcp.py api subscription.list --query '{"page":1,"count":5}'
python3 scripts/moviepilot_mcp.py call moviepilot_api '{"operation_id":"transfer.queue"}'
python3 scripts/moviepilot_mcp.py mediaserver library.scan --server demo --dry-run
python3 scripts/moviepilot_mcp.py downloader tasks.list '{"limit":5}'
```

`tools` 和 `ops` 取本地白名单与实时目录的交集。工具级别取所列动作的最高级别，按 `levels` 查看分项。用 `describe` 核对本地 `inputSchema` 与服务端分支。快捷命令、`api`、`call` 和逐行 JSON-RPC 桥接 `stdio` 统一校验。桥接不得执行 L2。详见[操作参数、归位与恢复](references/operations.md)。

## 避坑、零密钥与审计

`--dry-run` 生成离线计划。归位还要检查服务端 `preview: true` 的识别结果、源文件、目标和冲突。不得把任务受理、超时或 `pending` 当作完成。失败或结果未知时不重复提交，先用历史、队列、媒体库或下载任务复查。

`--compact` 输出单行 JSON，`--raw` 保留脱敏后的 MCP 调用包。诊断在 stderr。不要转发原始日志、查询结果、路径、会话或配置。持久变更复核后向 Rollbook 提交脱敏提案，记录站点别名、时间、操作、授权范围、前后状态、验证依据和恢复办法。无写入渠道时提供待登记摘要，注明尚未回写。
