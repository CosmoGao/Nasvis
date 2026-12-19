# 操作参数、归位与恢复

以下示例均使用合成标识。先在目标站点查到实际标识，再核对范围。所有 JSON 参数使用对象，数字、布尔值和字符串保持原类型。拒绝额外字段、字符串化请求体、密钥、未知工具和动作。

## 发现与调用

- `tools` 和 `ops` 支持 `--filter`、`--level L0|L1|L2` 和 `--json`。后者默认启用。`ops` 枚举业务网关，`--prefix` 匹配操作名开头，`--search` 搜索名称和描述，`--effect` 取 `safe_read`、`reversible_write`、`external_side_effect` 或 `destructive_write`。分级取自本地规则，不因服务端注解降低。
- `describe <工具名>` 查看允许的分支。`describe <操作名>` 或 `describe <工具名>.<动作>` 查看单项参数、影响、上游分支和引用的 `$defs`。只提供枚举的服务器无法显示完整的上游约束。两份声明有差异时仅使用双方都允许的字段。
- `api <操作名>` 接受含 `query`、`body`、`path_params` 的 JSON 对象，也可用 `--query`、`--body`、`--path-params` 分开传递，不能重复或覆盖操作名。`call moviepilot_api` 的 JSON 另含 `operation_id`。
- `mediaserver <动作> [JSON] --server demo` 与 `downloader <动作> [JSON] --client demo` 将 JSON 放在内层 `arguments`。先用 `instances.list` 查实例。查询可让服务端选唯一或默认实例，变更必须给出实例名。仅接受单个下载任务标识。
- 默认站点兼容地址别名 `MOVIEPILOT_MCP_URL`、`MP_MCP_URL`、`MOVIEPILOT_URL` 及凭据别名 `MOVIEPILOT_MCP_KEY`、`MOVIEPILOT_API_KEY`。建议仅设置标准键。不要用 `--url` 切换已有凭据所属站点。

## 先预览，再归位单个文件

从 `directories` 和 `ls` 核对存储、路径与文件类型，从 `search` 核对片名、年份、来源和来源内 ID。先执行服务端预览，检查是否命中预期影片、目标位置、冲突、可用空间与备份。以下第二条只演示离线计划。

```sh
python3 scripts/moviepilot_mcp.py api transfer.file --body '{"fileitem":{"storage":"sample","type":"file","path":"/demo.mkv"},"media_source":"tmdb","media_id":"7","type_name":"movie","preview":true}'
python3 scripts/moviepilot_mcp.py api transfer.file --body '{"fileitem":{"storage":"sample","type":"file","path":"/demo.mkv"},"media_source":"tmdb","media_id":"7","type_name":"movie","preview":false}' --dry-run
```

显式填写 `preview`。核实授权后移除第二条的 `--dry-run`。脚本固定使用 `transfer_type=copy`，不接受移动、批量或清理旧目标。执行前会在同一会话用相同参数再次请求预览，仅切换 `preview`。摘要与明细均须为单项成功。核对源存储、路径及已提供的文件和驱动器 ID，检查目标文件和目录的包含关系。若指定目标目录，两者均须在指定范围内。指定目标存储时，预览必须能回显匹配的存储，缺少该字段的实例无法按指定存储执行。预览缺失、截断、覆盖跳过或身份冲突时停止。通过 `history`、`queue`、`ls` 复核，恢复前先确认原文件保留情况，清理副本另按 L2 处理。

## 其他 L1 计划

```sh
python3 scripts/moviepilot_mcp.py api media.scrape --path-params '{"storage":"sample"}' --body '{"storage":"sample","path":"/demo.mkv","type":"file"}' --dry-run
python3 scripts/moviepilot_mcp.py api subscription.add --body '{"type":"movie","media_source":"tmdb","media_id":"7"}' --dry-run
python3 scripts/moviepilot_mcp.py api subscription.update --body '{"id":7,"search_interval":12}' --dry-run
python3 scripts/moviepilot_mcp.py downloader tasks.stop '{"task_id":"demo"}' --client sample --dry-run
python3 scripts/moviepilot_mcp.py downloader tasks.start '{"task_id":"demo"}' --client sample --dry-run
```

扫描和刮削可能覆盖已有元数据，先备份。修改订阅前查 `subscription.list` 保存原值，复核是否额外触发下载。启停后用 `tasks.list` 核对状态，恢复时同样先预览。日志仅可从 `read_log` 查询应用主日志，按 `--keyword`、`--level` 和 `--tail` 缩小窗口。

## L2 确认

```sh
python3 scripts/moviepilot_mcp.py api transfer.history.delete --body '{"id":7}' --query '{"deletesrc":true,"deletedest":false}' --dry-run
python3 scripts/moviepilot_mcp.py downloader tasks.delete '{"task_id":"demo","delete_files":true}' --client sample --dry-run
python3 scripts/moviepilot_mcp.py api storage.delete --body '{"storage":"sample","path":"/demo.mkv","type":"file"}' --dry-run
```

用本轮离线计划中的完整 `target` 作确认值。确认值会对路径等字段做百分号编码，不要自行拼接或重复使用。删历史始终为 L2，只删记录时示例目标为 `history:7`，同时删源文件为 `history:7:src`，同时删目标文件为 `history:7:dest`。删任务也区分是否删除数据。删存储仅允许明确文件，来源若有 `drive_id` 或 `fileid` 须一并核实。确认通过后、发送存储删除前，脚本用 `storage.list` 按完整文件名只读查询父目录。仅在唯一文件的存储、路径和所给 ID 均匹配时删除。目录、重名、列表截断或无权核实都会停止。核对与删除是两次请求，无法防止其间的并发替换。路径存在并发变更风险、无备份或范围发生变化时停止。用对应列表核验剩余内容，误删仅通过经核实的备份恢复。

## 受限数据库访问

优先用业务操作。`db-tables` 只列出表元数据。`call database_operation` 通过 `schema` 和 `arguments.table_name` 核实实际表结构。支持 `SELECT 1`、下表列名或 `COUNT(*)`，允许一个简单比较条件、单列排序和至多 200 行的 `LIMIT`，查询窗口 `--limit` 默认 100。禁止通配列、其他函数、子查询、注释、复合语句、配置表和任何明文密钥选项。

| 表 | 允许查询的列 |
|---|---|
| `transferhistory` | id, title, year, type, date, status, src, dest, mode, media_source, media_id |
| `downloadhistory` | id, title, year, type, date, path, torrent_site, media_source, media_id |
| `subscribe` | id, name, type, year, season, state, search_interval, media_source, media_id |

```sh
python3 scripts/moviepilot_mcp.py db "SELECT id,state FROM subscribe WHERE id = 7"
python3 scripts/moviepilot_mcp.py db "UPDATE subscribe SET state = 'R' WHERE id = 7" --write --dry-run
```

仅在明确授权的数据修复中，按正整数 `id` 修改一条 `subscribe` 的 `state`（N、R、S）或 `search_interval`（1 到 999）。先备份并核对版本、原值和字段含义，常规变更走订阅 API。独立 CLI 实际写入须同时有 `--write` 和 `--confirm DB-WRITE`，通用入口也必须使用 `database_operation` 的 `write` 动作，禁止在 `query` 中夹带写入。写后核对影响行数并用同一条件复查。

## 失败处理

退出码为成功 0、业务或协议 1、参数或配置 2、权限 3、安全拦截 4、网络 5、冲突或限流 6、中断 130。只对初始化和工具列表做有界退避。工具调用失败不自动重试。超时、限流或结果不确定时先只读复核，缩小查询窗口或按提示等待冷却。严禁通过其他工具、站点或账户重放变更。
