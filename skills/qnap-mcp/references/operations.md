# QNAP 操作参考

## 接口与边界

`tools` 显示本地策略与当前会话可见工具的交集。`level` 是基础级别。
`describe` 保留上游 Schema 中的必填项和 `$defs`，另列本地支持的参数。
参数采用单个 JSON 对象。客户端校验本地字段、上游顶层必填项、基本类型和枚举。
变更参数还必须在上游 `properties` 中声明。复杂引用、范围和格式约束需逐项对照。
若字段或语义不匹配，停止并在管理端核实，禁止猜测参数、复用其他站点的配置或改走原始协议。

## 只读排查

- 用 `list_storages` 先查池和卷，再核对 `list_disks` 的 `include_health` 和 `include_attributes`。
- 通过 `get_shared_folder_permission_acl` 查看指定共享的权限，通过 `search_files` 在指定范围检索。
- 结合 `query_load_avg`、`query_top_processes` 和 `appcenter_list_apps` 了解负载来源。
- 用 `list_event_logs`、`list_access_logs` 或 `list_online_users` 确认异常时间窗口。分页大小为 1 至 500。
- 用 `get_securitycenter_report` 核实已有报告，再按需查询 `securitycheckup_scan_report` 或 `malware_scan_report`。
- HBS 先查 `hbs_list_jobs`、`hbs_list_accounts`，再按任务 ID 查询详情和历史。读取账户清单不授予管理能力。

```sh
python3 scripts/qnap_mcp.py call hbs_get_job_history '{"job_id":"task-7","limit":5}'
python3 scripts/qnap_mcp.py call hbs_list_logs '{"job_id":"task-7","limit":10}'
```

## 变更范围

下表是客户端接受的字段子集。实际站点须先通过工具发现和 Schema 核对。
任务 ID 与名称使用明确的单个标识，只接受字母、数字、下划线、点和连字符。禁止用名称猜测已有任务 ID。

| 工具 | 参数和目标 | 重点复核 |
|---|---|---|
| `hbs_start_job` | `job_id`，升至 L2 时确认该 ID | 目的端的额外文件是否会被清除、可用空间、带宽 |
| `hbs_stop_job` | `job_id` | 中断影响、部分文件、下次运行时间 |
| `securitycheckup_scan`、`malware_scan` | 无参数，按当前站点明确授权 | 磁盘 I/O、CPU、维护窗口和结果报告 |
| `hbs_create_backup_job`、`hbs_create_sync_job` | `job_name`、`source_path`、`destination_path`，确认新名称 | 源和目的方向、同名任务、恢复点、删改选项 |
| `hbs_modify_job` | 确认 `job_id`，另需至少一个变更字段 | 先读取旧配置，保存脱敏差异与恢复办法 |
| `generate_share_link` | `path`，可选正整数 `expiry_days`，确认编码后的完整路径 | 访问范围、有效期、撤销方式。返回的链接与二维码均隐藏 |
| `set_security_policy` | 确认 `policy`，`enabled` 为布尔值 | 本地仅接受 `auto_block` 和 `network_access_protection`，需预留恢复通道 |

任务字段限于 `source_path`、`destination_path`、已有 `account_id` 和布尔 `delete_extra_files`。
路径使用原始值，禁止根目录、通配符和路径跳转。仅外链确认值对路径作百分号编码。
例如传入 `demo/item` 时预览目标为 `demo%2Fitem`。禁止把链接当作普通日志写回。

## HBS 启动预检

每次预览和正式启动分别查询同一站点的 `hbs_get_job`，只传目标 `job_id`。
接受 `structuredContent` 或单个 `content` 文本中的 JSON 对象。例如以下合成响应会升为 L2。

```json
{"structuredContent":{"job_id":"task-7","options":{"delete_extra_files":true}}}
```

若两种结果同时存在，删改判断必须一致。缺少明确布尔值、目标冲突、未知嵌套结构或其他不明删改选项时停止。
启动与预检是两个请求，期间无法锁住配置。如其他人在编辑任务，暂停执行并重新核实。
停止任务不会恢复已删除的文件。涉及删除时先验证异地恢复点，结果异常时暂停后续任务并独立评估恢复操作。

## 故障处理

| 退出码 | 建议 |
|---|---|
| 1 | 复查协议、会话、Schema 和任务实际状态，勿直接重发 |
| 2 | 核实站点、配置权限、参数类型和工具的必填字段 |
| 3 | 核实 Key 的模块范围和目标权限，缺权限时转管理员 |
| 4 | 检查目标、确认值和删改配置。禁止项没有自动化入口 |
| 5 | 检查可信 CA、代理、连接和超时，先确认上次动作结果 |
| 6 | 限流或冲突，等待冷却并重新读取状态 |
| 130 | 操作被中断，核实任务终态 |
