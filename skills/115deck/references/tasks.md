# 任务核对与接口参考

以 [v0.3.0 的 API 契约](https://github.com/CosmoGao/115deck/blob/v0.3.0/docs/api.md)为基线。
以下对应关系用于查找工具。执行前用当前站点的 `tools` 和 `describe` 核对可用参数。

| 快捷命令 | MCP 工具 | 核对重点 |
|---|---|---|
| `status` | `deck_get_status` | 版本、WAL、锁、授权、模块和下载卷 |
| `accounts` | `deck_list_accounts` | 账号代号、配额与风控 |
| `dirs` | `deck_list_remote_dirs` | 账号必填，限定 CID 和页长 |
| `sync-summary` | `deck_get_sync_summary` | 已有同步任务、方向与近期批次 |
| `sync-issues` | `deck_list_sync_issues` | 哈希冲突与命名阻断 |
| `insights` | `deck_get_insights_summary` | 元数据快照与巡检 |
| `storage` | `deck_get_storage_insights` | 账号必填，缓存容量与重复项 |
| `compare` | `deck_get_compare_report` | 批次、分类和筛选条目 |
| `naming` | `deck_get_naming_audit` | 批次与命名体检结果 |
| `downloads` | `deck_list_download_tasks` | 隔离、队列和文件校验 |
| `offline` | `deck_list_offline_tasks` | 本地历史，查远端时指定账号 |
| `sync-trigger` | `deck_trigger_sync` | 核对任务 ID 与同步范围，复查同步摘要和异常 |
| `snapshot-start` | `deck_start_snapshot` | 默认扫描根目录，优先限定子树，复查分析总览 |
| `compare-start` | `deck_start_compare` | 选定账号和只读源，复查比对报告 |
| `naming-start` | `deck_start_naming_audit` | 本地只读源或指定账号的云端快照，复查体检报告 |
| `download-create` | `deck_create_download_task` | 文件、目录或比对补全，复查下载任务 |
| `offline-submit` | `deck_submit_offline_task` | 仅新增，复查云端配额和进度 |

## 批量核对

整目录、`compare_remote_only` 和多链接提交均执行批量检查。先确认数据来源、文件数、
预计总字节数、目标和本轮授权。下载查独立卷的可用空间，离线提交查目标云盘余量和离线配额。
留出其他任务和临时文件的空间。上游状态仅提供卷隔离和挂载状态，无法从中推断可用字节。
向管理员或受信只读监控核实。信息不足、空间不足或结果已过时就停止。

将核实值分别传入 `--batch-count`、`--batch-bytes`、`--free-bytes`。以下为合成预览。

```sh
python3 scripts/deck115_cli.py download-create compare_remote_only --compare-run-id run-1 \
  --batch-count 3 --batch-bytes 4096 --free-bytes 16384 --dry-run
python3 scripts/deck115_cli.py offline-submit demo --target-cid 7 \
  --link https://queue.example.invalid/a --link https://queue.example.invalid/b \
  --batch-count 2 --batch-bytes 2048 --free-bytes 8192 --dry-run
```

`capacity.sufficient` 只比较输入值。核对其为真并获用户确认后，在独立 CLI 中保留相同站点、
参数和核对值，将 `--dry-run` 换为 `--confirm` 加本次预览返回的完整 `target`。
任一项变化都要重新预览。三个核对值不会发送给服务。不得将机器生成的目标值当作用户授权。

## 参数边界

- 比对和本地体检优先通过 `--sync-job-id` 选择既有只读源。也可指定服务容器内
  `/sources` 下一个已核实的只读子目录，两者不能混用。检查全量哈希读取的 I/O 影响。
- 单文件补全需要 `account_id`、`pick_code`、`file_name`。目录补全需要 `account_id`
  和 `remote_cid`。按比对结果补全需要 `compare_run_id`，可用重复的 `--item-ids` 限定条目。
  `dest_subdir` 只能是下载卷内相对目录。只允许跳过并记录冲突或加后缀保留双方。
- 离线提交在快捷命令中重复使用 `--link`，通用调用使用 `url` 或 `urls`，不能混用。
  每次最多 50 条，默认目标 CID 为 0。`--url` 始终表示服务地址。
- 预检依次使用公开 `GET /api/v1/health` 和 Bearer `POST /api/v1/mcp`。
  协商 `2025-03-26` 或 `2024-11-05`，不接受会话 ID。对照 `tools/list` 和
  `deck_get_status` 中的分级 Key 主体。发现新工具不会自动加入本地允许清单。
- 退出码 0 表示本次请求成功，1 表示服务或协议错误，2 表示配置、参数或版本问题，
  3 表示认证或权限问题，4 表示安全拦截，5 表示网络故障，6 表示冲突、限流或熔断，130 表示中断。
  只有健康检查、初始化和工具发现可能对普通瞬态故障有限重试。工具调用均不重放。
