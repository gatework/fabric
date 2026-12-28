# Fabric 的 MCP 能力与验收

AI 的字段授权、分页与固定批次风险查询见[原子运维指南](atomic-operations.md)。以下环境级入口保留给具备相应权限的工作流。设备范围受限的查询使用新版原子操作。

需要检查一次采集中的单机 VNI、邻居或转发表时，使用 `fabric.model`。需要评估多个交换机之间的连通性时，使用 `locate`、`path` 或 `topology`。固定采集模型提供当时观测到的事实。核查已登记意图可用 `fabric_intent_drift`，按区域复验或排障可用 `fabric_region_evaluate`、`fabric_path_trace` 和 `fabric_maintenance_assess`。见[操作边界](atomic-v3.md)。

## 从采集到操作目录

1. `internal/cli/commands.go` 的 `collectBatch` 记录采集进度和各设备回执。`internal/fleet/collect.go` 按实际执行的条件命令集生成证明，`internal/cli/environment_store.go` 的 `fabricMembers` 读取该批次快照并补充可用的单表证明。私库发布成功后才得到 `collection_id`。采集进度或终端日志不能替代观测证据。
2. `operator/operator.go` 先装配任务和资源操作，再追加独立的原生操作。它们没有 CLI 路由。共享包 `netops/operator/replay` 管理参数、批次、设备键、分页与返回信封。`operator/model.go` 只请求选定表对应的 NX-OS 探针，将唯一且有时间证明的响应交给 `vendors/nxos` 解码。条件命令组和单表回执同时存在时必须一致。
3. `Operations()` 支持请求指定 `environment`。`OperationsForEnvironment` 使用服务端绑定的环境，调用者不能覆盖。`operator/managed_access.go` 为这些原生操作声明环境范围权限，局部设备授权不能代替环境授权。
4. 新操作不通过文件工件传入配置，不读取任意命令，也不调用变更执行器。原有 `parse` 按授权读取工件，`switch.show` 汇总交换机视图，`change.verify` 核实执行回执，三者保留独立授权。

## 可独立调用的操作

| 操作 | 输入 | 结果与边界 |
| --- | --- | --- |
| `fabric.collect.preview` | 可选 `select`、`exclude`、`dimension` 数组，或 `all: true` | 返回 `targets` 和 `plan`，不连接设备、不发布批次 |
| `fabric.current` | 可选 `device_key`、`dimension` 数组、`offset`、`limit` | 最近尝试与最近有效观测分别列出。按 `attempt_id` 和 `collection_id` 回查，`fallback` 不能证明当前健康 |
| `fabric.collections` | 可选 `limit`、`before` | 列出本环境的 Fabric 批次、成员总数与失败计数。续页使用 `next_before` |
| `fabric.members` | 必填 `collection_id` | 查设备键、平台、观测数、采集来源和失败码 |
| `fabric.model` | 必填 `collection_id`、`device_key`，可选 `table` | 单个交换机、单张表、固定采集证据。不会访问设备或加载最新快照 |
| `fabric.refresh` | 必填非空 `select` 数组，可选 `exclude` 和 `dimension` 数组 | 需要 `collect` 权限。按选择器读取设备并发布新批次，不复用旧批次 |

批次、成员、模型和当前视图每页默认 50，范围 1 到 100。成员和模型还可传从零开始的 `offset`，续页采用 `next_offset`，保持前述标识与表名不变。模型 `total` 统计所有有效行。需受控复用时使用已有 `collect` 的时间参数。补采若返回 `publication_unconfirmed`，先检查已发布批次，避免盲目重试。

| `table` | 公开信息 | 解释 |
| --- | --- | --- |
| `nve_vnis`（默认） | NVE 接口、VNI、层级、运行状态，L2 另含 VLAN | L3 隐去 VRF 名 |
| `nve_peers` | NVE 接口、VTEP 对端地址、运行状态 | 地址不含本地区域标识 |
| `bgp` | EVPN 对端、AS 号、会话是否建立、已收前缀数 | 会话未建立时不推断前缀数为零 |
| `port_channels` | 聚合接口、状态、成员总数、已捆绑数 | 成员总数与实际承载流量的数量分别保留 |
| `interfaces`、`vpc`、`ospf`、`cdp` | 接口、vPC、邻接及发现记录 | 只返回允许的结构化字段 |
| `mac_ips`、`l2routes`、`config` | EVPN 绑定、二层路由及配置摘要 | 不提供原始配置 |
| `mac` | MAC、VLAN、本地端口或远端 VTEP、是否从对端学习 | vPC 对端学习不直接证明本机接入 |

## 预览和刷新

例如，向 `fabric.collect.preview` 传入 `{"select":["192.0.2.11"],"dimension":["bgp_evpn","interfaces"]}`。先核对 `targets` 和 `plan.dimensions` 的配置依赖。确认设备范围后，用相同参数调用具有采集权限的 `fabric.refresh`。刷新成功后以返回的 `collection_id` 调用 `fabric.members` 和 `fabric.model`。采集维度 `bgp_evpn` 对应模型表 `bgp`。维度名称和表名分别受各自的枚举约束。

需要受控复用时，给 `fabric.collect` 传 `max-age`。没有显式设备范围时需传 `all: true`。固定批次查询不会触发刷新。变更后的新鲜性和独立复验见[迁移说明](observation-migration.md)。

## 模型表回归

在模块目录执行 `go test ./operator -run TestModelTables`。下列子测试通过开放与绑定的注册表分别调用 `fabric.model`，核对首行、批次、设备键、观测 ID、总数和末页后的空页。

| 表 | 子测试 | 关键断言 |
| --- | --- | --- |
| `nve_vnis` | `TestModelTables/nve_vnis` | L2 的 VLAN 为 100，L3 不暴露 VRF 名 |
| `nve_peers` | `TestModelTables/nve_peers` | 明确保留对端关闭状态 |
| `bgp` | `TestModelTables/bgp` | 区分收到零前缀和计数未知 |
| `port_channels` | `TestModelTables/port_channels` | 区分已捆绑成员与全部成员 |
| `mac` | `TestModelTables/mac` | 正确返回远端 VTEP |

重复对端、未知 NVE 状态、非法 L2 VLAN 和控制器本地地址会留下解析缺口。路径无法从缺口推断链路故障。健康统计按唯一目标计数，冲突的对端不会写入跨域投影。重复命令只以末次结果作为路径证据，末次失败会移除旧答案。

## 可复现的调用

以下是紧凑目录中传给 `netops_operation_read` 的三个独立参数对象。展开目录中按服务实际暴露的工具名调用，例如将第三个对象的 `arguments` 交给 `fabric_model`。数据来自 `operator/model_test.go` 的临时环境 `lab`，在其他环境请用前两次响应中的标识替换示例值。

```json
{"operation":"fabric.collections","arguments":{"limit":1}}
```

```json
{"operation":"fabric.members","arguments":{"collection_id":"fabric-audit-run","limit":1}}
```

```json
{"operation":"fabric.model","arguments":{"collection_id":"fabric-audit-run","device_key":"9d41c07a7307860d5e75e1bbd7257e6ed705ef47eca84629734292162b6caaf9","offset":1,"limit":1}}
```

`TestModelPinnedRegistryCall` 将合成回执写入私库并通过 Go 注册表执行上述调用。第三次返回 `status=ok`、`total=2`，第二条为关闭的 L3 VNI，保留了 `false`。

```json
{"interface":"nve1","vni":50000,"layer":"L3","up":false}
```

## 覆盖缺口与判读

- `result.observations` 逐条标记来源和实际观测时刻。单命令维度的来源与时间必须和对应命令回执一致。
- `evidence` 保留批次与所选命令的原始观测 ID，不包含命令、配置、提示符或正文。`partial` 时检查 `issues` 再下结论。回执缺失、冲突、时间不明、表格仅部分解析和过滤异常行都影响证据完整性。缺证时不推断设备未配置该功能。
- 本入口只处理 NX-OS 的五张表。暂不包含 OSPF、vPC 会话、CDP 邻接、EVPN 路由明细或跨设备推断。MAC 表中可能有多条同一地址的观测，位置判断需结合 VLAN、对端和路径。
- 观测结果不能批准写入。`change.apply` 在通用注册表中仅提供人工交接。服务端绑定环境也不提供托管执行回调。独立环境的设备变更需要操作员在本地 CLI 审阅并确认完整摘要。Motor 托管目标只可走其自身审批链。未绑定、归属不明或混合批次必须停止交接，详见[迁移说明](migration-v2.md)。本轮只用合成证据验证读取和权限声明，未下发配置，也未连接设备。

## 地址复用与查询边界

`fabric.locate` 支持 `region`、`vrf`、`vlan`、`vni` 共同限定。路径的源和目的可分别提供 `src-region`、`src-vrf`、`dst-region`、`dst-vrf`。两者的结果版本均为 2。先检查操作状态、证据和问题，再看业务结果。出现 `ambiguous` 时请用户选择区域和路由域，不能用第一条结果继续规划。服务端只发布显式声明过的工具，本地 `intent migrate` 不进入目录。

区分资源操作的 `.save` 与 `change.plan` 的 `save` 参数。前者保存正式意图，要求预览返回的 revision 和 plan、save 权限。后者在计划中记录人工执行成功后是否保存启动配置，不触发设备操作。

## 操作与权限全表

当前 Fabric 目录声明 67 项操作。下表省略 `fabric.` 前缀，条目来自 [managed_access.go](../operator/managed_access.go)。实际返回的目录由传输、身份与授权共同决定。`operator_cli` 仅提供人工操作路径。对旧报告和跨域接口还需核对明文字段授权。

`device_filter` 表示在分页和汇总前应用设备范围。固定证据的补采预览只解析目标与维度。`refresh` 另验采集范围和许可。计划保存和回滚计划都需要显式 `save`。完整示例见[原子运维](atomic-operations.md)。

### 1 项 · 权限 `collect` · 效果 `collect` · 范围 `observation`

- `refresh`

### 2 项 · 权限 `collect` · 效果 `collect` · 范围 `environment`

- `cache.import`、`collect`

### 2 项 · 权限 `operator_cli` · 效果 `operator_cli` · 范围 `environment`

- `change.apply`、`settings.import`

### 12 项 · 权限 `plan+save` · 效果 `plan+save` · 范围 `environment`

- `adopt`、`assign.save`、`baseline.derive`、`change.plan`、`network.add.save`、`network.remove.save`
- `port.release.save`、`switch.add.save`、`switch.day0`、`switch.remove.save`、`template`、`tenant.add.save`

### 15 项 · 权限 `read` · 效果 `read` · 范围 `device_filter`

- `collect.preview`、`collections`、`diagnose`、`endpoint.attachments`、`evidence.explain`、`evpn.route`
- `fact.list`、`nve.peer`、`object.resolve`、`relation.list`、`risk.compare`、`risk.evaluate`
- `risk.list`、`segment.inspect`、`vpc.inspect`

### 1 项 · 权限 `plan` · 效果 `plan` · 范围 `device_filter`

- `change.preview`

### 24 项 · 权限 `read` · 效果 `read` · 范围 `environment`

- `assign`、`cache.status`、`capacity`、`check`、`current`、`diff`
- `impact`、`locate`、`members`、`model`、`network.add`、`network.remove`
- `path`、`port.free`、`port.release`、`reproject`、`snapshot.list`、`status`
- `switch.add`、`switch.remove`、`switch.show`、`template.list`、`tenant.add`、`topology`

### 8 项 · 权限 `sensitive_read` · 效果 `read` · 范围 `environment`

- `backup`、`cache.import.preview`、`change.show`、`parse`、`settings.import.preview`、`settings.show`
- `settings.validate`、`snapshot.show`

### 1 项 · 权限 `verify` · 效果 `verify` · 范围 `receipt`

- `change.verify`

### 1 项 · 权限 `verify+plan+save` · 效果 `verify+plan+save` · 范围 `environment`

- `change.rollback_plan`

## 离线验收

在启用配套 `netops` 的 Go 工作区中进入本仓。首条命令使用合成证据和临时目录复现上述调用，并检查两个目录的操作与权限。后续命令运行全仓回归、竞态检测和静态检查。

~~~sh
go test ./operator -run 'Test(Model|ReviewedCatalog)' -count=1
go test ./...
go test -race ./...
golangci-lint run ./...
~~~
