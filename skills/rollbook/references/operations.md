# 清册查询与变更核对

## 复用已有入口

已配置原生 MCP 时，可直接使用下表的只读工具。官方 Go CLI 的 `rollbook version` 显示本机版本，`rollbook mcp` 可作为已有客户端的桥接入口。先确认客户端指向同一站点和已授权的 Key。官方 CLI 与 Python 共享 `ROLLBOOK_URL`、`ROLLBOOK_KEY` 环境变量，使用服务根地址。Python 不读取官方客户端的登录配置，不启动其他可执行文件。若只有官方 profile 或原生 MCP，沿用其只读查询即可。

| Python 子命令 | 原生 MCP | 已安装的官方 CLI |
|---|---|---|
| `search 演示` | `search` 传 `q` | `rollbook search 演示` |
| `get service:demo` | `get_asset` | `rollbook get service:demo` |
| `service service:demo` | `get_service` | 完整关系用 MCP |
| `site location:demo` | `get_site` | `rollbook site location:demo` |
| `host host:demo` | `list_by_host` | 清单用 MCP |
| `network network:demo` | `list_by_network` | `rollbook network network:demo` |
| `topology service:demo --depth 2 --view access` | `topology` 传 `id`、`depth`、`view` | `rollbook topology service:demo --depth 2 --view access` |
| `changes --pending` | `get_changes` 传 `state=待确认` | `rollbook changes --pending` |
| `outdated` | `list_outdated` | `rollbook versions --outdated` |
| `rules` | `resources/read` 读取 `rollbook://rules` | 使用 MCP 资源 |

网络查询查看 `occupancy.used` 中的冲突、`free` 范围和可选的 `next_available`。登记缺失或没有候选地址时不得自行分配。拓扑默认图视图，`access` 查看入口到宿主的链路。MCP 深度为 0 至 2，官方 CLI 选 1 或 2。

## 写前核对

所有变更走受控 Python 入口，勿用已有工具绕过预览、权限或确认。以下示例均为离线预览，示例修订号不能直接沿用。

```sh
python3 scripts/rollbook_cli.py propose-create '{"type":"service","id":"service:next","name":"演示服务","fields":{"host_id":"host:demo"}}' --reason '核对部署清单，新增服务已上线' --dry-run
python3 scripts/rollbook_cli.py note service:demo '运行版本与登记一致' --kind 运维笔记 --rev 7 --reason '核对版本端点和发布记录' --dry-run
python3 scripts/rollbook_cli.py verify service:demo --rev 7 --reason '已核实服务版本和宿主关联' --dry-run
python3 scripts/rollbook_cli.py create '{"type":"location","id":"location:next","name":"演示站点","fields":{"kind":"站点"}}' --reason '已核对站点登记表' --dry-run
python3 scripts/rollbook_cli.py update service:demo '{"name":"演示服务"}' --rev 7 --reason '已核对部署登记名称' --dry-run
python3 scripts/rollbook_cli.py propose-delete service:demo --rev 7 --reason '已核对下线记录和依赖清单' --dry-run
```

- `propose_change` 创建传 `action=create`、`object`、`base_rev=0`、`reason`。修改传 `id`、`rev`、`patch`、`reason`，可显式写 `action=update`。删除传 `action=delete`、`id`、`rev`、`reason`。适配器为上游 Schema 自动补齐创建目标和删除所需的空补丁。删除前核查关联，引用未清理时可能被上游拒绝。
- `record_note` 使用 `kind` 和 `body_md`。追加笔记也会改变目标版本，下一步必须重新获取 `rev`。`mark_verified` 仅在有人工核实依据时使用。
- v0.15.0 的 `create` 会把提议级请求转成提案。上游未声明权限时，直接创建前须在「Agent 接入」核实并在本站配置中声明 `ROLLBOOK_SCOPE=write`。声明错误或 Key 已降级时仍可能产生待确认提案。客户端会报告提案号并返回权限错误，不再创建。普通新建优先 `propose-create`。
- `describe` 展示上游 `inputSchema` 和客户端 `localSchema`。v0.15.0 的通用补丁有时会列出另一类资产的整组 `kind` 枚举。仅在能从同一目录核实目标类型的 `object` 声明时，客户端才按该类型纠正此项。其他限制仍然有效。本地只允许单一明确目标。资产 ID 采用类型前缀及冒号分隔的名称，可含字母、数字、汉字、下划线、点和连字符。不要提交服务管理的修订或审计字段。

## 写后复查

- 提案回读 `change:` 记录，校验目标、动作、基础版本、待确认状态和 `diff_json` 中的实际差异。新建 IP 时若上游自动补全网段，还会读取网段核对地址范围。
- 笔记回读 `note:` 记录，核对目标、类别、正文和目标的新修订号。
- 直接写入按资产类型和字段将请求中的英文别名转换为上游规范值，再逐项与回执及最新资产核对。例如主机的 `nas` 对应 `NAS`，服务类别不会沿用主机映射。

输出中 `audit.applied=false` 表示未生效。`--raw` 保留脱敏响应包，状态写入诊断流。复核失败时通过 `changes --object-id` 查询历史，必要时在网页确认。

退出码 `0` 表示该命令成功，提案成功仍需审批。`1` 为服务或复核异常，`2` 为配置、版本或参数无效，`3` 为权限不足，`4` 为安全拦截，`5` 为网络问题，`6` 为限流或版本冲突，`130` 为中断。写请求只发送一次。
