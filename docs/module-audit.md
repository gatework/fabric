# 端口分配与全网巡检模块审查

本轮按 [ADR 0016](adr/0016-domain-and-review.md) 收窄公共接口，覆盖现有多区域 NX-OS 网络。命令入口为 `fabric template`、`fabric assign` 和 `fabric change --apply`。下表按包列出维护任务和回归时应检查的结果。

## 这轮查到的缺陷与回归

P0 表示可能越过审阅范围或误写设备，P1 表示可能给出错误的运维判断，P2 影响演进与维护成本。以下列出可在合成数据中复现的场景和修复后的预期。完整的试运行顺序见 [ADR 0016](adr/0016-domain-and-review.md)。

| 等级 | 原有问题与现场影响 | 修复后的行为 | 回归入口 |
|---|---|---|---|
| P0 | 端口缺少邻居表仍可分配，LLDP 占用也可能被漏判 | 查空闲、自动推荐、指定端口与下发前复核共用检查，缺证或冲突禁止分配 | `TestDiscoveryRequiredForAssignment` |
| P1 | 端口容量依赖固定的 CDP 证明 | 按实际采集协议保存引用，双表都在时核验两份，丢失引用拒绝回放 | `TestDiscoveryCapacityProofs` |
| P1 | 设备未支持首选协议可能导致整组无邻居信息 | 默认采集仅在会话健康、身份可信且拒绝范围明确时尝试 CDP | `TestAutomaticDiscoveryFallback` |
| P0 | 两个接线入口对缺失 VLAN 处理不同，一次端口申请可能改变网络承载范围 | 默认拒绝缺失 VLAN，显式扩展逐项绑定到本次计划，双叶分波 | `TestAssignExplicitPlacement` |
| P0 | 删除操作只覆盖快照中可见的设备，可能留下半组聚合或残缺的网络 | 指定快照时缺任一受影响成员就拒绝整批回收，同时核对原意图与现场对象的归属 | `TestMissingPeerPreventsPartialRetirement`、`TestRetirementRequiresObservedAndPreviousOwnership` |
| P0 | 旧计划缺少物理口复核信息，即使摘要匹配也可能接管已占用端口 | 新格式绑定接入条件和端点身份。不能通过重算旧摘要获得执行权 | `TestOldPlanWithoutPortEvidenceCannotOpenDevice` |
| P0 | vPC 邻接和保活正常时仍可能存在一致性失败，首波可能写入单侧 | 新接入在规划和执行时复核两端。首波写入前对端不一致就停止 | `TestQuickVPCCrossChecksPeerIdentity`、`TestInconsistentAccessPeerPreventsFirstCheckpoint` |
| P0 | 检查点、写入、启动配置保存跨会话，先前读到的基线可能已过期 | 检查点和保存所在会话复读配置，后续波次核对已完成端和窗口 | `TestDeviceSessionRejectsDriftBeforeNativeOperations`、`TestDeployChecksPeerAndExpiryBetweenWaves` |
| P0 | 按目标逐个解析已批载荷，后续目标的身份失配发现过晚 | Motor 在审批、入队和执行前核对整批范围，写入前重新模拟指定修复 | `TestIncrementBindsDeviceAndRepair`、Motor 的 `TestStoredPlanRequiresExactReview` |
| P1 | 模板覆盖值丢失，明确关闭 edge 后再次保存会恢复继承 | 指针表达可选覆盖，解析后的网络列表独立 | `TestOverridePresenceSurvivesRoundTrip` |
| P1 | 刷新失败时仍可看到旧表项，缺少 OSPF 或历史拓扑时可能误报冗余 | 重置对应维度，区分缺失、不适用、异常与已证实的路径 | `TestRecordReplacesForwardingEvidence`、`TestUnknownOSPFDoesNotProveAnIndependentExit` |
| P1 | 网关 MAC 没有 VLAN，却尝试将零值作为 VLAN 编码，导致解析命令无法输出 JSON | 保留 MAC 行，省略未观察到的 VLAN。十二类命令逐项回归 | `TestUnidentifiedShowJSON` |
| P2 | 跨仓直接引用底层规划和巡检实现，域模型调整会扩散到执行端 | 收窄至五个调用契约。审阅、只读判定与部署的依赖方向由架构检查约束 | `architecture.yaml` 与跨仓编译 |

## 从备份到计划

| 包 | 审查任务 | 验收条件 |
|---|---|---|
| `fabric` | 定义设备名、显式别名、物理口与聚合口引用 | 每个别名唯一；同一成员的长短接口名解析到同一条接线 |
| `device` | 统一查询端口状态、聚合成员、MAC 和邻居 | 同一观察可供多行申请复用；配置与运行态矛盾时仍能看到矛盾 |
| `vendors/nxos` | 解析接口与聚合表，回验生成的命令 | 有效空表与缺失表分开，渲染结果满足所申请对象的后置条件 |
| `adapter/snapshot` | 在同一入口打开固定采集或备份回执 | 命令选择、原始回执与缺失证据在读入后可追溯 |
| `internal/adopt` | 从观察推导多数值与 vPC 对端 | 2:1:1 保留冲突；只有同角色、同域且端点唯一互指才配对 |
| `internal/baseline` | 按适用设备和设备数归纳标量、NTP 与日志服务器 | 一个设备上的重复配置只计一票；缺少承载对象的设置不参评 |
| `internal/numbering` | 按剩余地址区间分配主机和对齐子网 | IPv4 末地址、IPv6 /0、混合分配均返回最低可用值或耗尽 |
| `internal/provision` | 从备份取样，按批次校验并分配 access、trunk、port-channel 与 vPC | 自动选口不重复占用；预期端点与可分配 VLAN、Po/vPC 编号分别有证据 |
| `internal/plan` | 从意图生成有界对象变更，核对服务器端口的前置条件 | 两侧 vPC 成员与 LACP 要求兼容；变更可模拟、可检查影响范围 |

## 从计划到执行

| 包 | 审查任务 | 验收条件 |
|---|---|---|
| `internal/fleet` | 将采集回执绑定到管理地址与设备清单 | 区分未采集、指令失败和配置已证明功能不存在 |
| `internal/review` | 固化拓扑、扩展范围、端点身份与配置摘要 | 回收不能遗漏对端，拒绝项不能保存或执行 |
| `internal/deploy` | 按已审计划执行，持久化回执并支持独立复核 | 配置或影响变化时停止，失败后不自动重试或恢复 |
| `review` | 校验单目标受限修复 | 重新生成操作并回验，拒绝替换源、目标或操作的载荷 |
| `operator` | 固定环境、输入工件和操作权限 | 导出物只返回引用，设备写入保留人工交接 |
| `internal/governance` | 按本地分钟判断维护窗口并汇总风险理由 | 历史计划中的 `9:00`、跨午夜、开始与结束边界均可正确判定 |
| `internal/rollout` | 检查 vPC 成员分波、spine 顺序及后续停波 | 同一 vPC 对不进同波；失败或结果不确定的波次阻断后续写入 |
| `adapter/netconnector` | 区分单命令拒绝、断线、取消和关闭错误 | 同会话保留逐命令结果；中断后的回执可区分已发起与未执行的动作 |
| `internal/parallel` | 将取消传给工作池并保持结果顺序 | 未启动项记录取消；每项结果仍对应原输入位置 |
| `internal/bootstrap` | 核对设置、环境、缓存、计划目录和凭据的优先级 | 显式环境只能打开该环境的快照；离线读取与帮助无需设备凭据 |
| `internal/cli` | 保持文本与 JSON 的保存状态、拒绝原因和退出码一致 | 配置已满足时可单独保存意图；被拒绝的布线申请不能写入意图 |
| `cmd/fabric` | 从真实二进制验证帮助、参数及信号 | 成功查询退出 0，参数错误退出 2，收到 SIGINT 的运行退出 130 |

## 全网巡检与容量

| 包 | 审查任务 | 验收条件 |
|---|---|---|
| `observation` | 向 Motor 和 swtele 提供只读投影 | 只更新当前观察维度，已失效的表项不能沿用 |
| `internal/assure` | 组装检查、定位、维护和快照对比 | 历史采集不借用当前布线证明过去的冗余 |
| `internal/check` | 按每条规则所读的角色和维度判定证据 | OOB 缺少 overlay 数据仍可检查 VTEP；相关设备缺证据则记录跳过和缺失维度 |
| `internal/endpoint` | 在区域、设备及 VLAN 范围内关联 MAC、IP 和接入口 | 相同 MAC 在不同 VLAN 的观察分别保留；跨区域命中可区分 |
| `internal/topology` | 检查物理链路与 LLDP/CDP、OSPF、EVPN 的证据和冗余 | 接口长短名一致；缺少一层证据的链路无法证明冗余 |
| `internal/maintenance` | 按角色评估维护影响及备用路径 | 维护前所需的上联、会话或端点证据缺失时给出原因 |
| `internal/reach` | 区分路径不通、多个落点和证据不足 | 未采集转发表时查询能指出缺失维度 |
| `internal/status` | 计算角色适用的指标并汇总区域健康 | OOB 无需 VXLAN 指标；区域报告保留关键故障和缺失证据 |
| `internal/capacity` | 按物理接口索引汇总使用与预留 | 部分观察可明确标为未知；聚合接口和子接口不占用额外物理口 |
| `internal/delta` | 比较同一设备、VLAN 与端点的变化 | 同 MAC 跨 VLAN 的新增、消失或移动可分别表示 |
| `internal/report` | 追踪领域模型到文本和机器输出 | 缺失维度、未知状态和已知故障可在报告中区分 |
| `internal/synth` | 复用确定的合成输入做回归与性能测量 | 端口发现、批量申请、容量和千台规模基准可独立重跑 |
| `internal/corpus` | 用外部备份闭环验证建模、规划、巡检与模板 | 只输出聚合数量；每种样式的示例可重新选入接线单 |

## 复验

`make check` 覆盖 race、静态检查、架构约束、依赖检查和短时模糊测试。将 `FABRIC_CORPUS` 指向外部采集目录，运行 `make corpus` 可复验备份闭环。性能测量的输入、参数和结果见 [基准对照](../bench/module-audit.md)。
