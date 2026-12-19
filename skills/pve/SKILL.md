---
name: pve
description: "通过 Proxmox VE 7/8 REST API 巡检集群、QEMU 与 LXC，查配置、存储、快照和任务，按授权执行电源与快照操作。禁止删机和修改权限。"
metadata:
  version: "0.1.0"
  suite: "nasvis"
  contract: "nasvis-cli/v1"
  license: "Apache-2.0"
  category: "virtualization"
  prerequisite: "none"
---

# Proxmox VE

## 前置要求

使用 Python 3.9+ 标准库，入口为 [pve_cli.py](scripts/pve_cli.py)。以下命令在本 Skill 目录运行。
需要已部署并可访问的 PVE 7.x 或 8.x，以及管理员签发的专用 API Token。
先查 Rollbook 或用户确认的资产记录，核对站点、节点、实例类型、VMID 和依赖。
不扫描网络，不绕过 PVE 改磁盘或配置文件。

- 按[最小权限指南](references/minimal-role.md)启用权限分离，从目标路径上的审计权限开始。
- 首次使用先做下列检查。缺配置、TLS 失败、版本不符、权限不足或目标不明确时停止变更。
- `version` 离线可用。`doctor` 和 `info` 读取 `/version`、`/access/permissions`，不创建会话。
- `doctor` 检查能否找到审计权限。用 `info` 看具体路径和权限，并实际做 L0 复核。

```sh
python3 scripts/pve_cli.py version
python3 scripts/pve_cli.py doctor --compact
python3 scripts/pve_cli.py info
```

## 配置

| 配置项 | 用途 |
|---|---|
| `PVE_URL` | HTTPS 根地址，例如 `https://compute.example.invalid:8006`。自动补齐 `/api2/json` |
| `PVE_API_TOKEN` | 在本机受保护的配置中设置，格式为 `<用户>@<域>!<令牌名>=<密钥>`，不含请求头前缀 |
| `PVE_TOKEN_ID`、`PVE_TOKEN_SECRET` | 不用组合值时在同一来源分别配置等号前后的两部分 |
| `PVE_CA_CERT` | 本地可信 PEM 文件路径。也可用 `--ca-cert` 或全局 `NASVIS_CA_CERT` |
| `PVE_TLS_VERIFY` | 默认开启。证书报错时核对主机名和 CA，避免关闭校验 |
| `NASVIS_TIMEOUT` | 单次 HTTP 超时秒数，默认 15，可用 `--timeout` 覆盖 |

进程环境优先，之后依次为显式 `--env-file`、站点文件、`pve.env` 和全局 `env`。
默认目录为 `~/.config/nasvis/`，Windows 优先用 `%APPDATA%\nasvis`，可用 `NASVIS_CONFIG_DIR` 指定绝对目录。
Unix 文件须本人持有且权限为 `0600`，Windows 只允许本人访问。
桌面 Agent 可从保护目录读取配置，不依赖 shell 启动文件，禁止把配置放进 Skill。

地址和凭据放在同一来源。`--profile lab` 优先使用环境中的 `PVE_LAB_URL`、`PVE_LAB_API_TOKEN` 等站点键。
也可在 `pve.lab.env` 使用普通 `PVE_*` 键。选定站点缺配置时返回 2，不回退。
每一步沿用同一 profile。全局选项可放在命令前后，`--compact` 输出单行 JSON。

## 安全分级

| 级别 | 范围 | 执行条件 |
|---|---|---|
| L0 | 白名单 GET、操作发现、变更预览 | 只读核实，记录时间与权限盲区 |
| L1 | `snapshot-create`、`vm-start`、`vm-shutdown`、`vm-reboot` | 先预览，说明空间、停机和恢复步骤，核实具体授权 |
| L2 | `vm-stop`、`vm-reset` | 硬停止或重置可能损坏数据，当轮二次确认后传 `--confirm <node>/<vmid>` |
| L2 | `snapshot-rollback`、`snapshot-delete` | 回滚覆盖后续变化，删除丢失恢复点，当轮二次确认后传 `--confirm <snapname>` |
| No-Go | 删机、管理账号、修改 ACL、绕过锁、强制关机参数及其他未列出的请求 | 拒绝执行，交管理员人工处理 |

实例命令默认 QEMU，LXC 须带 `--type lxc`。只有 QEMU 支持 `vm-reset`。
L2 逐项列出站点、节点、类型、VMID、快照名、不可逆风险和可恢复备份。
快照名可在不同实例间重复，必须单独核实完整对象。目标变化、备份不明或确认缺失时停止。
不要把脚本的确认值当作用户授权，也不要把操作发现列表当作实际权限。

## 常用 L0 命令

示例节点 `demo`、VMID 和快照名都是合成值，运行前替换为已核实的目标。

```sh
python3 scripts/pve_cli.py cluster-status
python3 scripts/pve_cli.py nodes
python3 scripts/pve_cli.py node-status demo
python3 scripts/pve_cli.py resources --type vm
python3 scripts/pve_cli.py vms
python3 scripts/pve_cli.py lxcs demo
python3 scripts/pve_cli.py vm-status demo 101
python3 scripts/pve_cli.py vm-config demo 102 --type lxc
python3 scripts/pve_cli.py storages demo
python3 scripts/pve_cli.py snapshots demo 101
python3 scripts/pve_cli.py tasks demo
```

`resources` 可选 `--type vm|storage|node`。`vms`、`lxcs` 省略节点时从集群资源筛选，指定节点时查询节点实例列表。
从任务记录原样取得 UPID，按一个参数传递，注意 shell 引号。以下为命令格式。

```text
task-status <node> <upid> [--wait] [--wait-timeout 秒数]
task-log <node> <upid> [--start 起始行] [--limit 行数]
```

## 动态发现与受控执行

用 `ops` 和 `describe` 查看方法、路径模板、参数、目标与影响。
`api <METHOD> <path> [JSON对象]` 只接受大写方法、本站路径和对应的 `params` 字段。
路径可带 `/api2/json` 前缀，不带查询串。路径字段禁止在 JSON 中重复指定。
GET 参数编码为查询串，创建快照的 `snapname` 编码为 POST 表单。原生路径中的 `{kind}` 填 `qemu` 或 `lxc`。

```sh
python3 scripts/pve_cli.py ops --level L2
python3 scripts/pve_cli.py describe snapshot-create
python3 scripts/pve_cli.py api GET /cluster/resources '{"type":"storage"}'
python3 scripts/pve_cli.py snapshot-create demo 101 before_update --dry-run
python3 scripts/pve_cli.py vm-shutdown demo 102 --type lxc --dry-run
python3 scripts/pve_cli.py vm-stop demo 101 --dry-run
python3 scripts/pve_cli.py api DELETE /nodes/demo/qemu/101/snapshot/before_update --dry-run
```

预览仅读配置和生成计划，无法证明权限、目标存在或存储支持快照。
变更前复查状态、待定配置、任务锁、容量和备份。快照无法替代独立备份。
授权后重新核对目标，移除 `--dry-run` 并加 `--wait`，L2 另须在独立进程给出匹配确认。
电源命令均接 `<node> <vmid>`，快照变更再接 `<snapname>`。关机超时不得擅自升级为硬停止。

## 避坑、零密钥与审计

- 不接受明文密钥参数，不在聊天中索要令牌。即使使用脱敏的 `--raw` 也不要转发完整响应、UPID、配置或日志。
- 变更只提交一次。`submitted` 表示收到结构完整且节点、VMID、任务类型与请求相符的 UPID。高可用模式下，硬停止和优雅关机都可能返回 `hastop`。快照任务的 UPID 不含快照名，须另查快照列表。
- 每次查状态都核对 `upid`、`node`、`type` 和 `id`。缺失或冲突时返回 1，先查 `tasks` 和实际对象，勿重复提交。`--wait` 还要求任务到达 `stopped` 且 `exitstatus` 为 `OK`。
- 等待默认 300 秒，可用 `--wait-timeout` 调整。超时、中断或结果异常时保留任务标识，用 `task-status` 和 `task-log` 排查，禁止盲目重试。
- 退出码依次为成功 0、服务或任务失败 1、配置或参数 2、权限 3、安全拦截 4、网络或超时 5、限流或冲突 6、中断 130。
- 再查实例状态、快照列表及业务健康。结果不符时停止变更，恢复动作须重新分级和授权。
- 持久变化按授权向 Rollbook 提交脱敏提案，带上记录版本、目标别名、时点、前后差异、验证结果及恢复建议。缺权限时仅交付待提交摘要。
