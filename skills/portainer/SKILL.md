---
name: portainer
description: "用 Portainer 2.x REST API 和 Docker 代理排查端点、容器日志与 Stack 配置，按授权启停、重部署或清理资源。不管理账号、设置、备份或特权部署。"
metadata:
  version: "0.1.0"
  suite: "nasvis"
  contract: "nasvis-cli/v1"
  license: "Apache-2.0"
  category: "containers"
  prerequisite: "none"
---

# Portainer 容器与 Stack 管理

## 前置要求

使用 Python 3.9+ 标准库和包内的 `scripts/portainer_cli.py`。
在本 Skill 目录执行下列命令。Windows 可把 `python3` 换为 `py -3`。

- 目标是支持 API Key 的 Portainer CE / BE 2.x 和已纳管的 Docker 端点。
- 先在 Rollbook 或已有资产记录中核对站点、端点、依赖和维护窗口。
- 用单独的 Portainer 用户签发 Access Token，只授权所需端点与资源。
  BE 查询优先 Read-Only，确需操作时才申请 Operator 等合适角色。
  CE 的 Key 继承用户权限，按任务分开读写身份。禁止用管理员账号换会话。
- CLI 只向配置站点的 `/api` 发送 `X-API-Key`。不连接宿主机 Docker Socket。

## 配置

| 变量 | 含义 |
|---|---|
| `PORTAINER_URL` | 必填，站点基址，如 `https://portainer.example.invalid`，不带 `/api` |
| `PORTAINER_API_KEY` | 必填，通过受保护的配置注入，严禁在命令行传值 |
| `PORTAINER_ENDPOINT_ID` | 可选，默认端点正整数 ID。未配置时逐次传 `--endpoint` |
| `PORTAINER_CA_CERT` | 可选，受信 CA 文件，亦可使用 `--ca-cert` |
| `PORTAINER_TLS_VERIFY` | 可选，默认开启校验，保持开启 |

按进程环境、显式 `--env-file`、站点文件、服务文件 `portainer.env`、全局文件 `env` 的顺序读取。
配置目录为 `~/.config/nasvis/`，Windows 优先 `%APPDATA%\nasvis`，可用 `NASVIS_CONFIG_DIR` 指向绝对目录。
文件使用 UTF-8 的 `变量名=值` 格式，Unix 仅当前用户持有且权限为 `0600`，Windows 限制 ACL。
不搜索工作目录。地址、Key 和端点尽量在同一来源配置。

多站点用 `--profile lab`。站点文件 `portainer.lab.env` 使用普通键名，其他来源使用
`PORTAINER_LAB_URL`、`PORTAINER_LAB_API_KEY`、`PORTAINER_LAB_ENDPOINT_ID` 等。缺少该站点配置即停止。

```sh
python3 scripts/portainer_cli.py version
python3 scripts/portainer_cli.py doctor --compact
python3 scripts/portainer_cli.py info
python3 scripts/portainer_cli.py endpoints
```

`doctor` 检查配置、系统版本、可见端点和默认端点的 Docker 版本读取权限。
未配置默认值时只检查端点列表，按提示选定后再做资源查询。端点可见不代表可写。
显式 `--endpoint` 优先，选错、无权或离线时停止，不能改试其他端点。

## 安全分级

| 等级 | 范围 | 执行条件 |
|---|---|---|
| L0 | 端点、容器、限量日志、统计、Stack 摘要、镜像、卷、网络 | 确认站点和读取范围 |
| L1 | `container-start`、`container-stop`、`container-restart` | 预览，核实对象、影响和恢复方式，取得具体授权 |
| L1 | `stack-start`、`stack-stop`、`stack-redeploy` | 核对整组服务、镜像、配置、维护窗口和授权 |
| L2 | `container-remove`、`stack-delete`、`volume-remove`、`image-prune` | 逐项核对备份、影响和目标，用户当轮二次确认 |
| No-Go | 用户、设置、备份管理、特权部署、宿主机根目录挂载 | 停止并交管理员人工处理 |

无任意 REST 路由、容器创建、强制删除或附带删卷入口。禁止使用外部工具绕开限制。
操作名和参数以 `ops` 和 `describe` 为准，`--raw` 不解除字段筛选和脱敏。

## 常用 L0 命令

以下端点和对象均为示例。以查询结果中的完整 ID 或精确名称定位容器。

```sh
python3 scripts/portainer_cli.py containers --endpoint 7 --running --filter demo
python3 scripts/portainer_cli.py container-inspect demo --endpoint 7
python3 scripts/portainer_cli.py container-logs demo --endpoint 7 --tail 30 --since 1700000000
python3 scripts/portainer_cli.py container-stats demo --endpoint 7
python3 scripts/portainer_cli.py stacks --endpoint 7
python3 scripts/portainer_cli.py stack-file 4 --endpoint 7
python3 scripts/portainer_cli.py images --endpoint 7
python3 scripts/portainer_cli.py volumes --endpoint 7
python3 scripts/portainer_cli.py networks --endpoint 7
```

- 容器列表默认包含停止的容器，`--filter` 匹配名称片段。统计取一次样本，CPU 为累计量。
- 日志按帧区分标准输出和错误流。`--since` 使用 Unix 秒，`--tail` 默认 100，限 1–1000。
  总量超过 2 MiB 或帧损坏时停止。敏感行会隐藏，切流或多行值导致边界不确定时隐藏整段。
- `stacks` 读取端点的 Docker `/info`，按端点和集群 ID 查询 Compose 与 Swarm Stack。
  工作节点未返回集群 ID 时，在当前 Key 可见的列表里筛选。仅输出所属端点匹配的摘要。
- `stack-file` 仅显示配置摘要，隐藏环境值及原文。遇到未知结构只给行数和不支持标识。
  需要完整配置时请管理员在上游核对，不要索取或粘贴原文。

## 动态发现与受控执行

```sh
python3 scripts/portainer_cli.py ops --level L1 --filter stack --json
python3 scripts/portainer_cli.py describe stack-redeploy
python3 scripts/portainer_cli.py container-restart demo --endpoint 7 --dry-run
python3 scripts/portainer_cli.py stack-redeploy 4 --endpoint 7 --image demo=sample:v2 --dry-run
python3 scripts/portainer_cli.py container-remove demo --endpoint 7 --dry-run
```

1. 先做 L0 检查。预览无写请求，只有 Stack 启动和重新部署预览会读取在线配置。
   其他预览基于本地参数，执行前另行核对端点和对象。
   容器启动、重启及 Stack 启动、重部署需要在同一端点读取挂载的命名卷详情。
   仅接受无额外驱动选项的本地卷，无法核实来源时停止。
2. L1 说明影响、停机窗口和恢复步骤，确认授权后仅去掉 `--dry-run`。
   重部署还须附上该次预览返回的 `--revision`，检查[配置与重部署限制](references/stack.md)。
   需要重启整个 Stack 时先验证启动条件，再分别预览、授权和复核停止与启动。
3. L2 展示 `target`、可恢复性和具体损失。当轮二次确认后才可在独立进程中
   将 `--dry-run` 替换为 `--confirm` 和完整目标值，例如 `7/demo`。不得批量复用确认。
   删容器保留卷，仍会失去容器可写层。删卷不可恢复。删 Stack 影响整组服务。
   `image-prune` 的目标为 `7/dangling` 这类端点范围，清理全部悬空镜像，范围可能变化。

## 避坑、零密钥与审计

- 切勿把 Key、Cookie、环境配置或未经复核的日志写入聊天、提案或文件附件。
  日志可能包含无标记的业务数据，按需少取，人工复核后只报告必要事实。
- 退出码 `0` 成功、`1` 服务异常、`2` 参数或配置、`3` 权限、`4` 安全拦截、
  `5` 网络、`6` 限流或冲突、`130` 中断。错误看 stderr，结果从 stdout 读 JSON。
- 写入不自动重试。超时或中断时先按结果未知处理，用 L0 检查，禁止盲目重发。
  `accepted` 仅表示上游响应成功，需复查容器健康、日志、Stack 状态、镜像与下游业务。
- 记录时间、站点代号、端点、目标、基线、变更、验证结果、残留风险和恢复建议。
  持久变更查 Rollbook 当前修订后提交脱敏提案，待审批并复核。无权限时交付摘要并标明未提交。
