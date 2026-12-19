---
name: 115deck
description: "通过 115Deck v0.3.0+ 无状态 MCP 巡检云盘、同步、盘库、比对、命名、下载和离线任务。仅获授权时触发任务。禁止登录、管理凭据或删改云端文件。"
metadata:
  version: "0.1.0"
  suite: "nasvis"
  contract: "nasvis-cli/v1"
  license: "Apache-2.0"
  category: "cloud-drive"
  prerequisite: "self-hosted-upstream"
  upstream: "https://github.com/CosmoGao/115deck"
---

# 115Deck 云盘巡检与受控任务

## 前置要求

需要独立部署的 [115Deck](https://github.com/CosmoGao/115deck) 和 Python 3.9+ 标准库。
以下命令在本 Skill 目录运行。客户端不包含上游服务，无需安装上游命令行工具。

- 最低正式版本为 [v0.3.0](https://github.com/CosmoGao/115deck/releases/tag/v0.3.0)。
  请管理员按发布说明部署。旧版本先停机冷备完整数据卷、配置和密钥，再由管理员升级。
- 在 WebUI 设置的 API Key 面板为该站点单独签发短期 Key。巡检使用默认的 `read`，
  只有明确获准触发任务时才使用 `operate`。不要把 Key 粘贴到对话、命令行或审计记录。
- 有 Rollbook 时先查询站点、服务、账号代号与只读源映射。与用户描述不一致时暂停核实。
- 需要下载时由管理员预先挂载独立可写的 `/downloads`，与数据卷和只读源物理隔离。
  云端离线提交消耗云盘配额，不需要本地下载卷。

## 配置

在 Agent 的进程环境或受保护配置文件设置下列两项。此处仅演示占位值。

```dotenv
DECK115_URL=https://drive.example.invalid
DECK115_API_KEY=REPLACE_ME
```

使用服务根地址，可含代理前缀，不追加 API 路径。默认站点也识别
`NASVIS_115DECK_URL` 与 `NASVIS_115DECK_API_KEY`。同一来源成对设置，不混用不同站点。
默认校验 HTTPS，私有 CA 可用 `--ca-cert` 指定。禁止用管理员会话、Cookie 或网盘令牌替代。

配置目录默认为 `~/.config/nasvis`，Windows 优先用 `%APPDATA%\nasvis`。
可用 `NASVIS_CONFIG_DIR` 指定绝对目录。Unix 文件仅限当前用户持有并设为 `0600`，Windows 核对 ACL。
优先检查进程环境、显式 `--env-file`、站点文件、`115deck.env`、全局 `env`，不搜索工作目录。
使用 `--profile lab` 时，`115deck.lab.env` 可使用普通键，其他来源使用
`DECK115_LAB_URL` 和 `DECK115_LAB_API_KEY`。缺失即停止，全部命令保持相同站点。

```sh
python3 scripts/deck115_cli.py version
python3 scripts/deck115_cli.py doctor --compact
python3 scripts/deck115_cli.py info
```

先读 `checks` 和 `remediation`。公开健康检查不附带 Key。随后仅用 Bearer 访问
`/api/v1/mcp`，从握手、工具目录和状态结果核实版本、主体及权限。
`version` 只报告本地客户端版本。核对服务端请看 `info` 的 `server_version`。

健康信息缺少版本时，继续核对握手和状态中的正式版本。低版本、未知版本或版本冲突均停止。
检查 `auth_scope` 与实际工具名。基线缺项时查看 `doctor` 的 `missing` 列表，排查授权和模块。
即使目录列出所有触发工具，只有 `read` 的 Key 也不能提交任务。

## 安全分级

| 级别 | 范围 | 执行条件 |
|---|---|---|
| L0 | 11 个查询、工具发现、配置检查与本地预览 | read 即可，按需限制页数与范围 |
| L1 | 同步、快照、比对、命名体检、补全下载、离线新增 | operate 且工具可见，先预览并核实授权 |
| 批量 L1 | 目录或比对补全、一次提交多条离线链接 | 另须核对文件数、字节数和可用空间，用独立 CLI 确认 |
| L2 | 无此级别的操作入口 | 批量确认不提升权限 |
| No-Go | 账号与凭据管理、云端删除、改名、覆盖或越界下载 | 不可用通用调用、原始包或桥接绕过 |

## 常用 L0 命令

```sh
python3 scripts/deck115_cli.py status
python3 scripts/deck115_cli.py accounts
python3 scripts/deck115_cli.py dirs demo --cid 0 --only-dirs --limit 20
python3 scripts/deck115_cli.py sync-summary
python3 scripts/deck115_cli.py sync-issues --type conflict
python3 scripts/deck115_cli.py insights --account-id demo
python3 scripts/deck115_cli.py storage demo --section overview
python3 scripts/deck115_cli.py compare run-1 --category remote_only
python3 scripts/deck115_cli.py naming run-2 --severity error
python3 scripts/deck115_cli.py downloads --limit 10
python3 scripts/deck115_cli.py offline --account-id demo --include-quota
```

`compare` 和 `naming` 省略批次 ID 时列出历史。容量分析使用缓存，注明快照时间。
目录浏览、离线配额与远端进度会访问上游，避免频繁轮询。

## 动态发现与受控执行

```sh
python3 scripts/deck115_cli.py tools --level L0 --filter sync
python3 scripts/deck115_cli.py describe deck_create_download_task
python3 scripts/deck115_cli.py call deck_get_compare_report '{"run_id":"run-1"}' --raw
python3 scripts/deck115_cli.py sync-trigger job-1 --dry-run
python3 scripts/deck115_cli.py snapshot-start demo --root-cid 7 --dry-run
python3 scripts/deck115_cli.py compare-start demo --sync-job-id job-1 --dry-run
python3 scripts/deck115_cli.py naming-start remote_snapshot --account-id demo --dry-run
python3 scripts/deck115_cli.py download-create dir --account-id demo --remote-cid 7 --dry-run
python3 scripts/deck115_cli.py offline-submit demo --link https://queue.example.invalid/item --dry-run
```

1. 先用 L0 确认范围和现状，比较 `inputSchema` 与 `localSchema`。只使用两者都允许的参数。
2. `--dry-run` 仅验证本地配置、参数和计划，不联网，不证明权限或磁盘余量。
   汇报站点、`target`、影响、带宽和配额、恢复或停止办法。确认授权具体覆盖该任务。
3. 普通 L1 核实后移除 `--dry-run`。如传 `--confirm`，必须与预览目标一致。
   批量任务必须先按[批量核对与协议参考](references/tasks.md)取得实测数值和本轮授权。
4. `stdio` 按行接收 JSON-RPC，支持工具发现与受控调用。批量执行只允许独立 CLI。
   不要拆分批次规避确认。单链接含大批文件时也先核实体量、空间和授权，无法确定就暂停。

## 避坑、零密钥与审计

- `409 upstream_auth_expired` 提示管理员在 115Deck WebUI 扫码续期。
  `429 risk_circuit_open` 立即停止，等待风控窗口结束。两者退出码均为 6，不自动重试。
- `upstream_rate_limited` 时暂停请求。`job_already_running` 和 `snapshot_already_running`
  分别用 `sync-summary` 和 `insights` 核实已有任务。三者均返回 6，桥接返回 `-32006`，不重试。
- 离线提交须核对 `submitted_count` 和 `failed_count`。全部拒绝或计数无法核实时返回 1，
  桥接返回 `-32001`。部分受理时返回 0 并提示失败数，按任务 ID 用 `offline` 逐项复核，禁止整批重发。
- 任务提交后依据批次或任务 ID 查询结果。超时、冲突或失败先核实原任务，禁止盲目重发。
  不把提交成功当成完成，不因命名异常自动改名，不用其他接口绕过服务。
- 避免携带签名、口令或访问令牌的链接。输出已脱敏，仍须人工复核自由文本、文件名及路径。
  不保存原始包、私人链接、提取码、凭据、个人标识或真实目录。
- 记录时间、站点代号、级别、授权依据、脱敏目标、体量、任务代号和复核结论。
  持久变更向 Rollbook 提交审计提案，注明仍在运行或待核实的事项。
