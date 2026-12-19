# 预览与重部署

仅对 Portainer 中现有的单文件、独立 Docker Compose Stack 开放启动与重部署。
先核对站点和端点，检查 Stack ID 与所属端点。准备经过验证的恢复点，并记录先前版本。
Git、自动更新、多文件、模板和其他编排模式均交管理员核对。

## 支持的配置

CLI 只识别可逐行检查的 YAML 子集，按每层两个空格缩进。
配置须含 `services`，可有版本号和仅含空定义的命名卷。
服务须有显式 `image`，可带 `restart`、`container_name`、
`privileged: false`、`pull_policy`（仅 `never`、`missing` 或 `if_not_present`）。
`ports`、`depends_on` 和命名卷短语法使用分行列表。
`environment` 支持简单的键值映射或赋值列表，CLI 不显示其值。

```yaml
services:
  demo:
    image: sample:v1
    restart: always
    volumes:
      - state:/data
volumes:
  state: {}
```

拒绝特权运行、主机路径挂载、变量镜像、隐式标签、未固定摘要的 latest、
构建、合并键、锚点、行内注释、多行值和未识别的结构。不得删除无法识别的配置以通过检查。
显式版本标签也可能改变，优先使用可信来源的 SHA-256 镜像摘要。
先核实目标环境中的现有镜像。CLI 不请求强制拉取或清理，上游仍可能下载缺失镜像。

命名卷可能复用已有的宿主机挂载。预览及执行前会从同一端点逐个读取卷详情。
仅支持按默认规则命名的既有卷，例如 Stack `suite` 的 `state` 对应 `suite_state`。
核对卷名、Compose 项目与卷标签、`local` 驱动和空的 `Options`。
卷缺失、无读取权限、驱动选项指定了挂载来源或元数据不足时停止。请管理员在上游核验。

## 变更步骤

```sh
python3 scripts/portainer_cli.py stack-file 4 --endpoint 7
python3 scripts/portainer_cli.py stack-redeploy 4 --endpoint 7 --image demo=sample:v2 --restart-policy demo=unless-stopped --dry-run
```

- 可省略两个替换选项，按当前配置重部署。每项最多指定一个服务。
  只允许改已有字段，重启策略可选 `no`、`always`、`unless-stopped` 或 `on-failure`（可带正整数重试次数）。
- 核对 `changes` 的前后值、全部 `images`、`target` 和服务中断范围。
  保留原有 Stack 环境和其他文件内容，不传入额外凭据。
- 经授权后，保持参数不变，将预览开关换为 `--revision <预览值>`。
  工具会重新读取并比较端点、Stack、文件、环境、卷名与可用的创建时间、拟提交配置。变化时停止并重新核对。
  此检查无法锁定上游，最后一次读取至写入之间仍需避免并发编辑。
- 写入后重新读取文件摘要、服务状态和容器健康。无差异提交不保证强制重建。
  需要恢复时，按新的变更重新预览和授权，禁止自动回滚或再发请求。
