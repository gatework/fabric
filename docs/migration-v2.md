# Fabric 接入 NetOps v2

> 历史版本说明。下文的目录和覆盖参数适用于旧版。新版本请按 [Gatework 目录布局 v4](../README.md#gatework-目录布局-v4) 初始化独立根目录。

本文面向从 Fabric v0.27.0 切换的运维人员、CLI 脚本和 MCP 客户端。Go 模块名仍为 `github.com/gatework/fabric`。共享运行库使用 `github.com/gatework/netops/v2`，机器结果外层为 `gatework.operation.v2`，Fabric CLI 计划格式为 4。Motor 使用的 Fabric review SDK 文档格式为 3，意图 schema 为 2。这些版本独立演进。

## 切换前先隔离数据

1. 停止旧工具的采集和写任务。对未决执行保留原二进制、设置、计划、快照、执行日志和设备 checkpoint，先用原版本只读复核。新旧工具的租约目录不同，不可并行下发。
2. 将原有数据目录完整备份，旧库留作只读审计。默认新目录为 `~/.local/share/gatework/v2/`。指定 `GATEWORK_DATA_HOME`、`--plans` 或 `--journal` 时传入原始根目录，由工具追加版本目录。不要把旧数据库、计划或执行回执复制进新目录。
3. 核对 `~/.gatework/fabric.yml`、环境清单、凭据来源和 SSH 主机密钥。显式命令行选项优先于配置默认值，配置值无法转换成参数时命令失败。重新确认设备 ID、管理地址、平台、逻辑视图及预期主机名。设备显示名可改，设备替换或切换逻辑视图需新建历史。
4. 先在隔离环境预览采集范围。经授权重新采集，或将来源可核验的原始回显目录导入新环境，记录实际返回的快照 ID。旧版本计划一律重新规划和审批。

以下示例只预览目标或读取本地数据。将 `SNAPSHOT_ID` 换为新环境中已核对的快照 ID。

```sh
fabric collect --environment lab --intent intent.yaml --configured-members --dry-run --json
fabric snapshot list --environment lab --json
fabric status --environment lab --snapshot SNAPSHOT_ID --intent intent.yaml --json
fabric check --environment lab --snapshot SNAPSHOT_ID --intent intent.yaml --fail-on high --json
```

## 意图升级与写入权

保留原文件，迁移结果只写标准输出。请把 YAML 输出重定向到全新的文件名。JSON 结果用于程序审阅，包含 `result.source_digest` 与 `result.intent`。

```sh
fabric intent migrate --file intent.v1.yml --no-settings --json
fabric intent migrate --file intent.v1.yml --no-settings > intent.v2.yml
```

- 网络未指定成员时转换为 `placement: all`，非空名单转换为 `selected`。租户按原有网络推导的承载集合固化，原先没有网络的租户保留全体 VTEP 语义。原始文件含空名单、null、合并键或别名时先人工消除歧义。转换会重排 YAML 并丢失注释。
- `selected` 必须列出非空且不重复的 VTEP 名单。`none` 保留对象并取消放置，不能保留接入引用。缩小范围后，先独立审阅撤销计划和现网归属。不会把删除最后一个成员解释成全域发布。
- 同一区域允许两条已声明且名称和 L3VNI 均不同的 VRF 复用地址。同域、未知域、链路和管理地址冲突都需先解决。跨域查询用作用域限定。

环境配置示例放在 `~/.gatework/environments/lab.yml`。为便于说明，这里只列独立实验室的一台设备。实际部署需列出全部受影响设备和对端，生产网络需独立配置凭据和主机密钥。

```yaml
inventory: devices.yml
execution_owner: cli
```

同目录的 `devices.yml` 使用如下结构。

```yaml
devices:
  - id: leaf01
    name: DC1-LEF01
    mgmt: 198.51.100.11
    platform: cisco_nxos
    site: dc1
    execution_owner: cli
```

混合环境省略环境级执行方，按设备逐一指定 `cli` 或 `motor`。同一设备在各层的声明必须一致。缺失或冲突不能授权写入。配置文件、环境变量和 CLI 之间选出的环境与工具配置所声明的环境冲突时，选择对应设置文件或显式指定 `--no-settings`，并完整提供本次所需参数。

Motor 先应用迁移 42。旧成员默认为 `unassigned`，自动归组不会赋予写权限。管理员通过成员维护流程显式绑定设备，Motor 按自己的清单、身份代次、证据与审批建立变更。CLI 的摘要不能替代 Motor 审批。两边租约并不互通，必须确保托管设备的独立 CLI 凭据没有写权限。

移交时先停止旧执行方接单，排空租约与未决执行，在旧执行方撤销写权并收回对应设备写凭据。复核新旧清单和 vPC 两端身份，再启用新执行方。重新采集并规划，销毁过期审批的执行资格。切换期间两端保持只读。配置摘要不能识别完全相同的文件曾被改动又复原，移交后必须隔离旧计划目录。

```sh
fabric locate 10.10.100.20 --region dc1 --vrf PROD --environment lab --snapshot SNAPSHOT_ID --intent intent.v2.yml --json
fabric path 10.10.100.20 10.10.101.30 --src-region dc1 --src-vrf PROD --dst-region dc1 --dst-vrf PROD --environment lab --snapshot SNAPSHOT_ID --intent intent.v2.yml --json
```

## 采集与回放

环境读取先解析设备身份。需要实时读取时，配置与后续运行态探测复用一条会话，连接器验证配置后才归档。显式读取预算传至会话，失败回显保留在原始记录中。缓存命中无需请求设备凭据。按命令核对 `identity`、`collection_id`、观测时间、摘要和失败原因。配置与运行态可能来自不同次读取，不能用最近一条观测替代其他命令的证据。

`collect --max-age 5m` 只从当前环境 SQLite 已发布的完整观测中选择可复用数据，核对设备键、命令、时间和配置完整性。旧目录的 `collection.json` 不能作为自动复用来源。固定批次只读。跨快照差异和退化检查按环境、设备 ID、管理地址、平台及视图比较，身份不符的成员分开报告。

| 采集结果中的字段 | 读取方式 |
|---|---|
| `result.collection_id` | 环境库中的批次 ID，用来继续读取固定批次 |
| `result.receipts[].batch_stored` | 本次成员已随批次提交到环境库 |
| `result.receipts[].stored` | 当前快照中包含全部本次命令观测 |
| `result.receipts[].snapshot[]` | 按命令记录是否写入、已相同、被更新观测取代、保留上次成功或存储失败 |
| `close_failure`、`storage_failure` | 额外检查会话关闭和存储错误 |

导出目录的 `collection.json` 在环境库提交前写入，不能替代提交后的回执。进度输出失败仍会尝试持久化已收到的证据。遇到结果交付错误，先检查已有目录、批次和执行记录，再决定后续动作。

## CLI 和 MCP 的机器契约

使用 `--json`，从标准输出读取一个文档。先核对 `schema`、`operation`、`result_version`，再检查 `status`、`issues`、`evidence` 和 `result`。`fabric.locate` 和 `fabric.path` 的业务结果版本为 2，其余已登记操作为 1。保存 `request_id` 和执行 ID 便于排查。不要将诊断输出拼入 JSON。需要变更阶段诊断时设置 `GATEWORK_LOG_LEVEL=info`，也可选 `debug`、`warn`、`error` 或默认的 `off`。日志发往标准错误，常规日志不包含设备回显、配置或凭据。

| 操作 | 稳定代码 | 取值 |
|---|---|---|
| `fabric.status`、`fabric.switch.show` | 区域和设备的 `level_code` | `healthy`、`degraded`、`failed`、`unknown` |
| `fabric.impact` | `verdict_code` | `ready`、`risky`、`blocked`、`unknown` |
| `fabric.path` | `mode_code`、`verdict_code` | 模式为 `local`、`bridged`、`routed`、`separated` 或 `unknown`。结论为 `ok`、`fail` 或 `unknown` |
| `fabric.change.plan`、`fabric.change.rollback_plan`、计划详情 | 计划对象的 `risk_code` | `standard`、`normal`、`major` 或 `unknown` |

保留原中文标签供人阅读。状态报告遇到缺席设备、健康未知或必要维度缺失时，`--json` 或 `--fail-on` 返回退出码 1。证据完整且达到设置的发现阈值时返回 3。单纯文本浏览可查看不完整报告。自动化应对未知代码、失败或证据不完整停止放行。

## 变更计划、执行与恢复

- `change --plan` 默认预览，增加 `--save-plan` 才保存本地计划。参阅[变更脚本迁移](change-migration.md)。
- `change --plan --save-plan --save-startup` 把每台设备的 `items[].save_procedure` 摘要纳入计划 ID。checkpoint 恢复计划同样处理。普通变更和恢复计划的 `--ttl` 必须大于零，默认 24 小时，到期时刻即拒绝执行。`assign --save` 保存的是本地意图。
- 计划写入成功但索引登记失败时，保留 `plan_id`，按 `plan_index_pending` 的 `repair_route` 校验并修复索引。无需重复改动意图。
- MCP 的 `fabric.change.apply` 仅提供人工交接。服务端不能启用 Fabric 的托管写回调。仅在独立 CLI 环境中，由获授权的操作员在本地以 `fabric change --show PLAN_ID --json` 审阅命令、目标、风险与保存规程后，再使用 `fabric change --apply PLAN_ID --confirm PLAN_ID`。先检查执行窗口和租约，按需提供风险确认。
- 执行前核对驱动的实际保存规程和配置基线，变化时在创建 checkpoint 前停止。配置变更和健康检查通过后，再次核对运行配置指纹，按审批规程保存。任何失败或不确定都阻止后续波次。设备写入不得自动重放。
- 从执行结果或 `fabric change --show EXECUTION_ID --json` 查看逐设备 `save_receipt`。`attempted` 表示已尝试，`sent` 表示已发送，`confirmed` 表示设备肯定应答，`startup_verified` 只表示已独立核验启动配置，`uncertain` 表示结果不确定。设备肯定应答不能推导出启动配置已经核验。只有回执和持久化确认都齐全才认定 `saved`。
- 中断后先读取原执行日志和 checkpoint 回执，再以 `fabric change --verify EXECUTION_ID --json` 只读复核。若要恢复，应单独规划并重新审批。需要回退工具版本时，停止新任务并隔离新库，使用旧工具只读检查旧库。版本回退不会撤销已发生的设备变更。

## 离线验收

在同一组候选依赖的 Go 工作区内运行 `go test ./...`、`go test -race ./...` 和 `golangci-lint run ./...`。正式发版前另用可解析的固定依赖运行 `GOWORK=off make check`。合成会话只验证软件行为。真实设备的提示符、HA 角色、保存确认语义及启动配置一致性需要单独安排获授权的现场验收。
