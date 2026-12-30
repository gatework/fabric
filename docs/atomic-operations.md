# Fabric 固定证据与 AI 运维

[采集质量、一次性补采、双批次复核与升级回退](collection-recovery.md)

## 第一轮 · 总体审查

目标是让同一次诊断可以重放。例子是值班人员想知道一个 VNI 的接入异常有没有恢复。先选择两个明确的采集批次，再比较同一转发域和同一规则下的对象，最后检查支撑判断的原始观测时间。直接比较两次命令输出、当前缓存或两份告警列表，都会把失访、权限收窄或证据过期误认成恢复。

主链路从 NX-OS 回执进入环境私有 SQLite。采集发布同时写入对象、事实、关系、证据引用和评估。查询只打开绑定环境的只读视图，本地扫描可为从未建索引的批次补建投影并归档变化。已有旧版投影需在隔离副本上显式升级。CLI 与 MCP 共用应用层。分析和预览不读取实时设备，不隐式切换到最新批次。不输出原始配置，不执行设备变更。

固定批次回答“当时观测到什么”。风险扫描使用内置规则集 `fabric.operational.v6`，覆盖单设备配置规则和下表中的运行条件。区域判定、基线、意图偏差、路径和维护使用本批次固定的审核文档，单独按需计算，结果保留来源和证据。任何检测结果都不能代替部署前检查。

## 第二轮 · 模块与数据契约

| 模块与主要实现 | 原先可能导致的误判或开销 | 处理方式 |
| --- | --- | --- |
| 设备运行时、采集与缓存，`internal/fleet`、`observation`、`internal/cli/environment_store.go` | 复用时间充当采集时间，单表时间与命令不一致 | 复用解析后的交换机，逐条核对命令、采集来源、身份和时间。失败、回退、重复响应单独处理 |
| 共享库，NetOps `store/environment` | 批次、评估和证据关联不清，旧查询可能选错策略 | 回执与私有索引同事务提交。评估头绑定批次和策略，零行也有身份。多版本要求显式评估，保留策略按关联级联清理 |
| 对象与关系，`internal/app/index.go`、`projection.go` | 相同地址或 VNI 被不同域复用，远端学习被当成本地服务器连接 | 对象区分设备、区域、VRF、VLAN、VNI、种类和本地标识。保留本地连接、对端学习、远端下一跳三种边。域不明时禁止由地址推断同一租户 |
| vPC 与服务器接入，`device/vpc.go`、`internal/endpoint`、`internal/rollout` | 邻接摘要正常仍可能无可用 peer-link，接口 Up 无法证明 VLAN 连续 | 结合双端接入、活动 VLAN、端口聚合及物理或虚拟 peer-link。区分未采集和已证实不可用 |
| 风险，`internal/app/compare_index.go`、`risk_window.go`、`risk_ledger.go` | 中间批次的某个维度可能比后一批更新 | 对齐设备、策略、规则和对象，按未结风险的各维度分别核对最新失败时间。扫描按来源整批保护，核销后释放相应引用 |
| 权限与输出，`operator/atomic.go`、NetOps `operator.Caller` | 可猜标识跨用户关联，分页泄漏未授权设备 | 按调用身份、环境和授权范围派生 HMAC 标识，先过滤授权再汇总和分页。托管环境不能被入参覆盖 |
| 变更，`internal/deploy`、`internal/review` | 保存意图后索引失败可能引发重复提交，已满足运行配置不等于已持久化 | 若回执有 `committed` 与 `do_not_retry`，保存已生效。人工按 `repair_route` 执行 `fabric intent repair`。复核启动配置和每波权限，不自动重发 |
| 性能，`device/segment.go`、`internal/check` | 只检查存在性却构建完整分段，反复复制接口 | 分段有独立存在性检查，完整合并保留冲突所有者。SVI 规则只排序目标接口键 |

### 操作选择

下表省略 `fabric.` 前缀。除 `risk.compare` 和 `risk.recheck` 外都要传 `collection_id`。对象、事实和风险读可传 `subject_id`、`region`、`vrf`、`vlan`、`vni`。各操作以自身输入契约为准。分页用 `limit` 和 `cursor`。默认 20 行，上限 100，比较每页最多 35 条。根据响应字节预算可提前结束当前页，继续使用完全相同的操作、身份、筛选值和页长，仅更新 `cursor`。不要依据当前页条数判断结束。

| 操作 | 输入补充 | AI 应读的字段 |
| --- | --- | --- |
| `object.resolve` | `kind`，以及获授权的 `ip`、`mac`、`name` 三选一 | `objects[].id`、`scope.device_id`、域信息 |
| `fact.list` | `attribute` 或互斥的 `fields` 数组（最多 16 个不同属性） | `facts[].subject`、`attribute`、`value`、`evidence_ids`。布尔 false 和数字 0 都是有效值 |
| `relation.list` | `predicate`，可用关系任一端的对象 ID | `relations[].from`、`predicate`、`to` |
| `evidence.explain` | 必填 `evidence_id`，使用该引用的原始批次 | `evidence[].observed_at`、`quality`、`identity`、`freshness` |
| `endpoint.attachments`、`evpn.route` | 按域或对象下钻 | 区分 `attached_to`、`peer_learned_on`、`next_hop`、`advertises` |
| `segment.inspect`、`vpc.inspect`、`nve.peer` | 按域或对象下钻 | 分段、邻接、聚合、活动 VLAN 等运行事实 |
| `risk.evaluate`、`risk.list`、`diagnose` | 可传 `rule_id`、`severity`、`evaluation_id` | evaluate 含通过项。list 和 diagnose 关注 fail 和 unknown，结合缺口和建议操作 |
| `risk.compare` | 必填 `before`、`after`，均为评估 ID | `findings[].transition`、`reason`、`evidence_ids`。未变化的通过项省略 |
| `change.preview` | 两个不同的交换机 ID 分别作 `source_id`、`target_id`，另传 `vni` 及 `change` | 仅支持 `svi_gateway_add` 和 `vlan_vni_add`，看 `preview.disposition` 和 `reason`。不保存计划 |
| `reference.list` | 只传批次 | 批次固定的 `kind`、`version`、`digest`、登记时间。无正文及登记人 |
| `baseline.evaluate`、`baseline.explain` | 设备 `subject_id`，解释可指定 `attribute` | `review.verdict` 与 `review.steps`。NTP 和日志服务器偏差按类别汇总 |
| `intent.drift` | 设备 `subject_id` | 按意图编译后检查差异，返回对象种类和动作，隐藏配置片段 |
| `region.evaluate` | `region`，可选区域 `rule_id`、`previous_collection_id` | 逐规则列出执行结果及缺证原因。回归需要同一清单、审核版本和严格递增的观测时钟 |
| `capacity.inspect` | 可指定设备或资源对象 | VLAN、聚合、物理口、MAC、NVE 对端分别给出观测，未采到的量不能按零计算 |
| `bgp.peer`、`ospf.neighbor` | 可指定设备或邻居对象 | 会话、前缀、邻接状态和证明 |
| `interface.inspect`、`portchannel.inspect` | 可指定设备、接口或聚合对象 | 接口状态、聚合和成员关系 |
| `path.trace` | 端点或 IP 绑定的 `source_id`、`target_id` | 同区域路径层次、方向、判定。跨区域转发证据不充分时保留未知 |
| `maintenance.assess` | 设备 `subject_id` | 单归属、双归属、隔离、退化和接管汇总，过期证据不能批准维护 |
| `risk.explain` | `rule_id`、`subject_id`，可选 `evaluation_id` | `explanation`、判定与支撑证明 |
| `risk.recheck` | `before`、`after`、`rule_id` 和 `subject_id` | 两次评估的指定对象，缺少对应判定时禁止销项 |
| `collection.quality` | 固定批次，可分页 | 分列核心和可选 VRF 命令，核对 `quality.interrupted`、`quality.runtime_span_ms` 和各设备缺证 |
| `retry.review` | `previous_collection_id` 和 `collection_id` | 逐台复核命令恢复，区分 `manual` 与 `verified` 来源，风险须独立复核 |
| `evidence.gaps` | 可选 `region`、`subject_id` | 按设备和维度分页读取采集缺口，摘要中的结构性阻断仍留在原操作 |
| `refresh.one` | 设备 `subject_id` 及非空的 `dimension` 数组 | 获得 collect 权限后按当前清单只读补采一台，包含配置，使用回执中的新批次 |

### 如何判断一条规则是否真正运行

带权限的 MCP 客户端可读取 `gatework://fabric/risk-rules`。目录由检查器注册表生成，含 24 条设备规则、18 条区域规则和两条投影专用规则。各项列出 `id`、`subject_kind`、`dimensions`、`severity`、`version` 和 `requirement`。目录描述程序具备的规则。判断某次采集是否运行了指定规则，还要核对该批次的实际评估。

- `pinned_observations` 表示按设备及业务对象核对固定证据。例如 `fabric.bgp_no_prefixes` 仅检查已建立、需要接收前缀的邻居。`fabric.vni_not_operational` 以已配置成员为起点，运行表完整但缺少该绑定时报告故障，运行表缺失则保留未知。
- 区域检查需要同一份完整成员清单，部分检查还要求固定的意图、基线或上一次采集。指定这些规则时，单设备归档返回 `regional_evidence_required`，原因字段指出所需证明。按区域使用 `region.evaluate`。只获取部分设备授权时，不能据此证明整个区域健康。
- `risk.evaluate` 和 `diagnose` 只读已归档判定。指定了规则却缺少适用对象或归档结果时，请查看 `rule_not_archived`。证据不足时查看 `rule_evidence_missing` 或各个维度的缺口。未知规则 ID 在参数校验阶段被拒绝。已通过的对象不会出现在只列故障和未知项的 `risk.list` 中。
- 比较结果分为 `new`、`persistent`、`resolved`、`incomparable`。未知、对象消失、策略改变、时间未推进都不足以宣告恢复。聚合组与物理口共同标识一条成员关系。把物理口从旧组移入正常的新组，无法证明旧组恢复。设备内对象 ID 只在同一身份、同一授权、同一域和密钥下稳定。
- `risk.compare` 和 `risk.recheck` 可比较未扫描的固定评估。当前恢复结论还会检查截至后一批的相关失败证据。只有每个必要维度都严格更新、完整且在过去 15 分钟内，才可能得到 `transition=resolved`。若与两批历史变化不同，额外返回 `historical_transition`。工单交接时保留 `reason` 和两侧证据。只有本地扫描可以核销，见[风险历史](risk-history.md)。

### 域、接管与预览

- `endpoint.attachments` 区分本地、对端学习和远端路径，过滤网关、管理平面和无效 VLAN 条目。通过配置及运行证据推导转发域的边带有 `source=derived` 和关联证明。映射矛盾时，限定域后仍会出现 `segment_mapping_conflict` 缺口。此时不能根据空结果断定终端不存在。
- VRF 的 L3VNI 与 `ip forward` 过渡 VLAN 共同承担路由功能。检查 L3 映射时可跟随 `vrf → mapped_to → l3_vni`。维护评估中的 `takeover` 记录备侧 VLAN、VNI、VRF 和运行绑定。已确认的故障阻断维护，无法核实的备用路径保留未知。
- `change.preview` 同时引用源、目标配置与可用的运行表。证据不足时即使可生成配置差异也返回 `unverified`，已知映射冲突或运行故障返回 `blocked`。只有满足预览条件才返回 `ready`，仍须分别完成计划、授权与执行前复核。


### 调用示例

统一紧凑目录和完整目录都直接列出已授权的 Fabric 原子工具。以下为 `tools/call` 的参数。占位值来自同一授权会话，失败或缺证时不要猜测 ID。

```json
{"name":"fabric_nve_peer","arguments":{"collection_id":"BATCH","limit":10}}
```

`gatework.operation.v2` 是操作信封。下面只展示 `result` 的相关字段，值为合成示例。

```json
{
  "collection_id": "BATCH",
  "evaluation_id": "EVALUATION",
  "coverage": "complete",
  "gap_count": 0,
  "facts": [
    {"id":"FACT","subject":{"id":"DEVICE.PEER","kind":"nve_peer","scope":{"device_id":"DEVICE","region":"dc1"}},"attribute":"up","value":false,"source":"observed","evidence_ids":["DEVICE.PROOF"]}
  ],
  "evidence": [
    {"id":"DEVICE.PROOF","collection_id":"BATCH","device_key":"DEVICE","dimension":"nve_peers","observed_at":"2026-12-26T10:01:00Z","identity":"matched","quality":"complete","freshness":"stale"}
  ]
}
```

此例证明当时有一个对端 Down。先用 `fabric.evidence.explain` 核对时间和身份，再用 `fabric.risk.evaluate` 限定同一 `subject_id`。证据新鲜度采用 15 分钟提示窗口，不能代替设备复核或各业务 TTL。覆盖和风险互相独立，`partial` 仍可能有已证实故障。普通响应最多展示 8 个缺口，总数看 `gap_count`，采集明细可用 `evidence.gaps` 翻页。遇到缺口先缩小范围，核对下一步所需权限。先以 `fabric.collect.preview` 核对设备和命令维度，再按授权调用 `fabric.refresh.one`。MCP 交互上限 64 台、并行 8，拒绝多设备整网匹配。核对新发布的批次 ID 后再比较。

## 第三轮 · 迁移、验收与回退

1. 先停止旧写入端和相关调度，备份私库、意图、执行回执与独立密钥，在隔离环境验证备份和历史。从未建索引的旧批次可通过首次扫描逐台核验证据并补建索引。投影 4 已登记的规则 v4、v5 可按原策略只读查询。已有旧投影的批次需在副本显式升级至投影 5 才能按本版扫描。没有索引时原子读返回 `projection_unavailable`，不在查询路径建表。检查旧引用后重新生成轮替预览。
2. 本地管理员执行下列命令。替换批次 ID，先后顺序按采集时间。指定批次重复扫描复用既有存档。默认密钥随第一次本地扫描在私库路径旁创建，也可预配 `GATEWORK_IDENTITY_KEY_FILE`，绝对路径、私有权限、32 个随机字节或其十六进制编码。
3. 个人 stdio 未预配密钥时使用进程内随机密钥，跨重启需要重新解析对象。HTTP 由服务保存身份密钥。IP、MAC、主机名、接口描述分别使用 `ip`、`mac`、`hostname`、`interface_description` 授权。旧报告不能安全拆分字段时需要完整字段权限。设备受限的 HTTP 身份须由上游提供已授权批次 ID。
4. 使用相同证据核对原生 CLI、套件 CLI、MCP 完整和紧凑目录。测试缺证、重复、过期、身份变化、权限变化、跨 VRF、失访和时间倒退。保存意图或计划要求 `plan+save`，回滚计划还需 `verify`。MCP 只提供人工交接。独立环境写入绑定清单和证据，Motor 托管设备只经 Motor 审批。
5. 上线前在目标管理节点复测千台、多会话并发、取消、存储增长、长稳与滚动升级。实机核对 NX-OS 版本、vPC 双端、服务器流量、失联恢复和人工执行交接。若回退，先停扫描和采集，封存新增记录，核对未决执行，在独立目录还原升级前私库及对应版本。避免直接让旧写入端接管新私库。

```sh
fabric risk scan --environment lab --collection-id BATCH --verify-history --json
fabric evidence object.resolve --environment lab --collection-id BATCH --kind switch --json
fabric risk list --environment lab --collection-id BATCH --limit 20 --json
netops evidence fabric.diagnose --environment lab --collection-id BATCH --json
fabric risk compare --environment lab --before EARLIER_EVALUATION --after LATER_EVALUATION --json
fabric risk schedule --environment lab --once --json
fabric risk schedule --environment lab --schedule '*/15 * * * *'
```

`--once` 处理最早可扫描的一批。自动队列会跳过不同版本的已有投影，记录 `migration_required` 警告。常驻调度使用 UTC，每次唤醒最多处理 100 个批次。每环境使用独立扫描锁。归档的 `previous_evaluation_id` 指向扫描时已经存档的最近较早批次。乱序补档不改写已归档历史，可用显式 `risk.compare` 重算指定两批的变化。轮替后原批次可能不可用，需按留存策略事先保护复盘所需批次。


### 在隔离副本升级到投影 5 或重建异常索引

先在隔离副本核实完整历史和备份，再由本地管理员按批次执行。命令只使用该批次的固定证据。

```sh
fabric risk scan --environment lab --collection-id BATCH --rebuild-index --verify-history --json
fabric risk evaluate --environment lab --collection-id BATCH --rule-id fabric.vni_not_operational --json
fabric risk evaluate --environment lab --collection-id BATCH --rule-id fabric.bgp_no_prefixes --json
```

重建保留原始证据和 NetOps 私有历史判定。规则版本变化会形成独立评估。相同版本重建时需将重新投影的结果与历史判定核对。证据不能回放或核对失败时事务回滚。保留失败批次以供调查，避免清空历史或使用新采集冒充原批次。完成后核对 `collection_id`、`evaluation_id` 与实际缺口，重新解析受对象身份变化影响的聚合成员和路由绑定。

## 调用方怎样恢复一次工作流

1. 保存首次响应中的 `collection_id`、`evaluation_id` 和 `policy_digest`，在同一身份与授权下分页。评估默认值发生变化时旧游标失效。同版本重建后也应重新开始分页。旧投影升级后在副本使用新 `evaluation_id`。要读取已退役的原评估，需在原库使用原 ID。跨策略比较会返回两个摘要，策略不同会得到 `incomparable`。
2. 通过 `object.resolve` 获取限定范围的对象，再向 `fact.list` 传 `fields` 数组，一次至多 16 个字段。出现 `ambiguous_object` 时补充区域、VRF、VLAN、VNI 或设备范围。不要按返回顺序挑选同名对象。
3. `diagnose` 接受单条 `rule_id` 或一种 `scenario`，可选 `endpoint`、`segment`、`overlay`、`connectivity`、`vpc`、`maintenance`。汇总只代表当前页。缺少观测时先检查 `next_actions` 中的 `fabric.collect.preview`，预览不会触发设备会话。授权补采后用新批次复验。
4. [资源操作](resource-migration.md)默认预览。保存时传入原 `revision` 和 `confirm`，后者取自 `preview_digest`。自动选口须固定原 `snapshot`。有设备配置变更时，归属混合或未绑定须拆分或补齐清单并重新预览。本地脚本和 JSON 还须传入唯一 `idempotency-key`。同一身份、环境、意图文件、键和参数会取回原回执，换参复用键会失败。受管 MCP 保存与交互式终端可由服务根据请求生成键。
5. 首次保存可能包含分配明细，重复提交只返回历史提交凭据。以 `result.request_id`、`intent_digest` 和可选 `plan_id` 关联回执，外层 `request_id` 标识每次调用。`committed` 成立但发布未完成时按 `repair_route` 在本地修复。回执不授予下发权限。备份意图时一并保存相邻的 `.bak`、`.save-*.json` 与计划目录，回执只保存请求摘要和发布状态。

`fabric.operational.v6` 的策略摘要覆盖规则目录、投影版本与恢复时限。设备档案与按需区域计算分开。已审核基线和意图以批次引用为准，独立 baseline 仅关联已有评估。详见[版本登记、迁移及试点](atomic-v3.md)。升级、故障批次、备份与过期恢复见[离线风险扫描、归档与恢复](risk-history.md)。
