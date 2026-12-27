# Fabric VXLAN 工程审查和改造记录

## 一、总览与边界

审查基线为 Fabric v0.27.0。对照 business-v2 的未提交候选，保留共享运行库 v2、结构化结果、采集回执、按环境归档、保存规程及授权目录。继续处理旧实现和候选都没有闭合的问题。最严重的三个风险是空名单导致错误扩域、相同地址跨租户串联，以及两个独立执行器都能要求设备变更。这里的“已实现”只描述代码行为，现场上线还需要第三节的独立验收。

| 决策点 | 本轮约束 | 边界 |
|---|---|---|
| 设备和拓扑 | 多区域 Nexus NX-OS、VTEP、vPC、服务器接入 | NX-OS 文本由 vendors/nxos 解析渲染，跨厂商行为没有验收 |
| 期望和事实 | 意图显式声明放置，事实记录来源、时间、身份和完整性 | 证据不足可以只读诊断，无法据此批准写入 |
| 写入 | 每个环境和设备只能有一个执行方 | CLI 使用本地清单和共享文件租约，Motor 使用数据库成员、审批和租约 |
| AI 工具 | 诊断、预览、授权保存、只读复核 | Fabric 的 apply 只有人工命令提示，提示本身不构成授权 |
| 离线 | 支持导入、固定快照、按批次回放 | 当前缓存、固定快照和历史批次有各自的读取规则，不能混用来补齐证明 |

系统有两条主要链路。只读链路从环境、过滤条件和可用证据出发，按需读取配置和运行表，构建设备及区域视图，再计算状态、定位、路径和影响。变更链路从意图和固定证据出发，进行差异计算、配置模拟、命令回读校验和波次规划，绑定审批材料后交给唯一执行方。执行结果逐台归档，后续以新的证据复核业务恢复情况。

## 二、逐模块发现和落地

P0 影响变更范围或授权，P1 影响诊断与业务判断，P2 影响维护效率。表中列出可复查的文件或方法，便于从行为追踪到实现。

| 模块 | 发现及影响 | 改造与失败语义 | 核验入口 |
|---|---|---|---|
| 意图、租户和网络 P0 | 曾把空列表解释为全部，租户放置随最后一条网络删除而扩大 | schema 2 显式 all、selected、none。选定名单不可为空，历史派生集合在迁移时固化 | migration.go、validate.go、TestPlacementUpgradePreservesMembers |
| 地址分配 P0 | 全区域禁重叠与规划按 VRF 判断不一致 | Region.IsolatedVRFs 要求声明、名称和 L3VNI 独立。规划核对配置主备网段及保留地址，不认识的域不豁免 | internal/provision/scope_test.go、TestOverlappingGatewaysRequireDeclaredIsolation |
| 从现网反推 P1 | 独立投票会拼出不存在的网关和 ACL，未承载的设备可能混入名单 | 按同一个网关、VRF 与 ACL 组合选取，按胜出的 VNI 选择实际承载成员 | internal/adopt/adopt.go、scope_test.go |
| 服务器与 vPC P0 | 单侧缺失、遗留 VLAN 或开放 trunk 可能越过意图 | 受管 VLAN 复核放置、VNI、原生 VLAN 和双端条件。显式扩展只允许可证明未占用的选定网络。OOB 和非受管 VLAN 仍看本地证据 | internal/provision/placement.go、TestServerAccessRespectsNetworkPlacement |
| 设备与维度 P1 | 配置和运行表混读可造成错误推断 | device 只保存模型，探测列表由 NX-OS profile 提供。按操作选择维度，缺表与完整空表分别表达。聚合成员只使用活动观测 | device/domains.go、vendors/nxos/profile.go、internal/app |
| 运维状态 P1 | 同一 BGP 会话重复计数、区域完全缺席被遗漏、单端正常被当作双端健康 | 设备状态按会话去重，保留意图期望成员。维护分析复核 vPC 域、对端状态和聚合成员 | internal/status/sessions_test.go、internal/fleet.Fleet.ExpectDeclared、internal/maintenance |
| 容量 P1 | 池大小与分配算法不一致，端口缺证据仍可能被视为空闲 | 使用实际编号池和已占资源。端口空闲还需接口、MAC、聚合与邻居证据。未知数不可当成零 | internal/provision/usage.go、TestIdleNeedsBothNeighborAndBundleEvidence |
| 定位和路径 P1 | IP、MAC 和 VNI 可跨区复用，单靠相同值会连接错误站点 | 绑定与转发表双重过滤，端点独立限定区域和 VRF。语义包括 local、dual_homed、remote_only、ambiguous、conflict、incomplete、not_found | internal/endpoint、internal/reach、operator/collection_path_test.go |
| 规划和基线 P0 | 只对快照里的成员规划会漏掉缺席目标，基线可能与业务意图相矛盾 | 对预期范围核对证据，拒绝不完整目标，保留单独的新设备初始配置流程。拒绝项有稳定代码，删除复核原对象归属 | internal/review/planning.go、internal/plan、internal/baseline、TestPlanRefusesMissingDeclaredTargets |
| 业务复核 P0 | 仅检查原状态是否丢失，不能证明新增业务已建立 | 计划绑定 VNI 层次、VLAN 或 VRF、显式 EVPN 邻居的增加和移除。恢复计划独立审批。保留原邻接保护 | internal/rollout/services.go、TestReviewedServiceTransition |
| 本地执行 P0 | 环境变化、授权撤销或 vPC 对端变化可使原审批失效 | 计划格式 4 绑定环境、清单摘要、执行方、快照、基线和保存步骤。建连前和执行中复核，未绑定、跨环境、Motor 托管及冲突目标拒绝本地下发 | internal/cli/guard.go、operator.go、owner_test.go |
| 中断与恢复 P0 | 发命令后的异常可能被当作可重试失败 | checkpoint 和逐步回执进入日志，发送后失败保留 uncertain，后续波次标 skipped。保存确认与启动配置独立核验分列。索引失败保留原摘要供修复 | internal/deploy、TestWritePanicStopsAtUncertainRecord、TestSavedPlanIndexRecovery |
| 日志与错误 P1 | 文本拼接丢失原因，后台任务 panic 可导致整批终止 | 共享 log/slog、请求 ID、错误链和结构化问题。单任务回收 panic 并返回 internal，禁用该错误的自动重试。普通诊断走 stderr | netops/cli、netops/batch、internal/parallel、internal/cli/root.go |
| 配置与连接 P1 | 读取、导入与运行参数检查不一致，错误环境可能继承别处的意图及计划路径 | 共享严格 YAML 与版本目录，显式 parallel 使用 batch 的范围，按命令应用默认值。环境冲突拒绝或由绑定服务隔离。凭据在需要会话时加载 | internal/bootstrap/config.go、internal/cli/scope_test.go、net-connector/bootstrap |
| 缓存与回放 P1 | 旧成功可能遮住最近失败，无关成员损坏牵连本次查询 | 环境库按设备和命令取同一读取视图。最新失败可见，坏成员隔离。自动复用要求身份相符、摘要、时间与完整命令证据 | internal/app/store.go、netops/store/environment/scoped_replay_test.go |
| 统一 CLI P1 | 点分与冒号 MAC 表示不同，单一 IP→MAC 不能证明端口 | v2_locations 加区域、VRF、VNI。二跳核对批次、设备、域与两次有效观测，兼容旧视图的有限事实。无法证明返回 partial | netops-cli/suite/locate.go、locate_test.go |
| MCP P0 | 本地子命令可能被自动发现，声明与授权指纹可能漂移 | 仅发布显式声明。六个高频查询走类型化 Go 调用。参数和结果按版本校验，联动刷新共享设备与观测结构的授权清单指纹 | operator/inspect.go、operator/managed_access.go、net-mcp/cmd/net-mcp/contract_test.go |
| Motor P0 | 自动归组不证明写权限，设备替换或写后旧数据可误放行 | 迁移 42 默认未授权。显式人工成员绑定执行方与身份代次，复用地址绑定 VRF。写后记录失效界点、补采与恢复状态，旧告警退出当前视图 | motor/migrations/00042_fabric_execution_scope.sql、internal/netops/fabric/{membership,scope,refresh}.go |

### Go 实现约定

- 沿用 Cobra、Go 标准库、go.yaml.in/yaml/v3、现有 NetOps runtime、连接器和 MCP Go SDK。新的校验、读流程与设备执行逻辑都放在其所属模块，没有引入第二套配置、日志、缓存、重试或插件框架。
- 在请求入口创建 context，逐层传给文件、数据库、采集和执行。使用显式构造和依赖参数，按消费者需求定义接口。共享参数协议放在应用边界，领域模型不依赖 Cobra。
- 设备运行态与意图分离。新的交换机语法进入 vendors，设备会话只由 adapter 管理。新增包先登记 architecture.yaml。常用状态、检查、定位、路径、容量和影响查询复用读取及领域计算。其余部分操作仍经本进程的命令适配器进入业务流程。
- 日志只承担诊断。脚本读标准输出，检查 schema、operation、result_version、status、issues 和 evidence，再读取业务结果。不要把业务结果中的局部成功当作全局放行。对已发送后结果不确定的写入，先查原执行记录，禁止自动再次执行。

## 三、验收与剩余工作

1. 开发验收先在配套 go.work 运行单元和集成测试，再运行 Fabric 竞态、静态与架构检查。以相同合成快照核对 CLI 和调用目录。以独立临时 PostgreSQL 验证迁移、归属切换、失效和恢复。版本固定后的独立构建另行验证。
2. 数据切换按[迁移说明](migration-v2.md)进行。旧意图保留原件，旧回执只读保留。计划、执行审批和环境缓存重新生成。先只读对比设备身份、选择范围、VRF 分布和采集覆盖，再启用写权限。
3. 实机验收应覆盖 vPC 单边故障、身份不符、设备返回拒绝、命令已发且断链、保存后启动配置不一致、租约失效以及执行方移交。逐项记录预期停点、设备实际状态和原执行 ID。未闭环前保持只读。
4. 本轮不推测动态 EVPN 邻居范围的具体成员，也未为每个新增 OSPF 或 vPC 会话生成完整的自动验收目标。此类变更需要单独核验。后续可按已发布工具契约逐步移除其余命令适配，再用真实规模、已脱敏的采集样本验证性能和长期存储开销。
