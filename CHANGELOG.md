# Changelog

## Unreleased

## v0.30.0（2026-12-27）

- 按设备和十二种维度规划采集，根据配置决定是否执行条件命令。实时巡检在连接前重新校验最终目标授权。
- 分开报告入库与交付状态。按设备、逻辑视图、规则和对象核对前后证据，缺失或身份不符时不能判定恢复。
- 依赖默认全量的 `fabric collect` 脚本请补上 `--all`，部分采集使用 `--host` 或重复传入 `--select`。变更后请独立复验受影响对象。

[采集契约和迁移说明](docs/observation-migration.md)

## v0.29.0（2026-12-27）

- 按用途管理采集批次、配置归档和受审变更。调整意图引用和发布路径以支持同版本停写搬迁。
- 使用显式的固定快照路径和环境内 SSH 信任文件。保留执行归属、现场复核及分波停止规则。

**目录切换要求**：默认根为 `~/.gatework`，可通过 `GATEWORK_HOME` 选择全新绝对路径。先停止旧写入者并保留只读副本。用新版 NetOps CLI 执行 `netops settings migrate --from-config DIR --dry-run --json` 预览配置。重新部署凭据并重建缓存，旧记录只用原工具查看。参阅[布局和迁移步骤](https://github.com/gatework/netops/blob/v2.4.0/docs/layout-v3.md)。

## v0.28.0（2026-12-26）

- 意图升级至 schema 2。租户和网络使用显式放置，支持明确隔离的 VRF 复用网段。新增 `fabric intent migrate --file FILE`，只输出迁移结果。定位和路径可以按区域与 VRF 限定，结果版本升至 2。
- 变更绑定环境清单、执行方、固定证据及新增和移除的 VNI 与 EVPN 邻居。拒绝跨范围写入，Motor 托管设备继续由 Motor 独立审批。Fabric review SDK 文档升级至格式 3。
- 接入 NetOps v2，运行数据隔离到 v2 目录。切换前保留旧库，重新采集并审批计划。详见[迁移说明](docs/migration-v2.md)。
- CLI 计划格式升为 4。逐台绑定 NX-OS 保存规程，保存前复查配置指纹，执行日志和中断恢复保留设备应答、不确定性和启动配置核验状态。拒绝非正有效期，计划到期即失效。MCP 不提供设备执行回调。
- 配置与运行态查询传递显式预算、身份和逐命令采集标识。仅从当前环境库复用已发布的完整批次。采集区分当前快照和批次的写入结果，进度显示失败仍持久化已收证据。历史比较区分换机、逻辑视图和环境。
- JSON 外层升级为 `gatework.operation.v2`，增加健康、路径、维护和风险代码。状态自动化检查在缺席设备或证据不足时返回 1。配置默认值转换失败会报告错误。可通过 `GATEWORK_LOG_LEVEL` 启用执行阶段的结构化诊断。

## v0.27.0（2026-12-26）

- 最低构建版本统一为 Go 1.27.0，CI 使用 Go 1.27.x。预编译包仅提供 macOS arm64 和 Linux amd64。

## v0.26.1（2026-12-26）

- 升级至 netops v1.2.1，修复并发首次打开同一环境库时，SQLite 切换 WAL 模式可能导致写入失败的问题。保留已有数据格式，无需迁移。

## v0.26.0（2026-12-26）

- 新增只读操作 `fabric.reproject`。指定 `collection_id` 和 `device_key`，从 NX-OS 原始回执分页重建网段、地址绑定或对端，返回解析器版本和证据引用，不改写历史批次。
- 修复启用输出预算时配置查询绕过完整性校验和归档的问题。成功回显只计费一次，按设备视图保存配置及观测时间。配置不完整或预算耗尽时只记录失败尝试。
- NX-OS 聚合口解析遵守请求取消和输入上限。未知标志或状态冲突会降低证据完整性，端口状态和成员选中情况按已识别的原生状态判定。
- 发布包提供 macOS arm64、Linux amd64 和 Linux arm64 版本。

## v0.25.0（2026-12-26）

- 新增离线端点定位、按预期成员评估、来源复核与运行健康比较，适用于调用方管理采集和审批的场景。配置和运行态的 VLAN 到 VNI 映射冲突时保留两条声明，端点不再拼接冲突的域。见[增量审阅](docs/adr/0016-domain-and-review.md)。

- `fabric locate` 补充所选范围内未采集的成员，路径分析不再以不同区域的同名 VRF 或相同 VNI 推断互通。内部运行报告新增可选 `bundles` 字段，严格解码的报告读取端需先升级。

## v0.24.0（2026-12-26）



- 采集在私有环境库发布固定批次的观测投影。路径报告保留最早和最晚观测时间。通过 `fabric.collections`、`fabric.members`、`fabric.model` 分页核对设备证据，显式调用 `fabric.refresh` 创建新批次。
- 通过 `netparse` 解析 NX-OS 聚合端口，冲突的 NVE 状态、无效端点和失败的末次读取保留证据缺口。缓存复用须通过驱动配置正文核验。
- 写入前逐设备复查主机名、逻辑视图、授权与变更窗口。检查点和保存操作单独记录在共享执行回执中。升级前使用原版工具处理在途执行，保留旧版回执与读取工具。

## v0.23.0（2026-12-25）

- 服务器接入统一为 `assign`。默认只使用已就绪的 VLAN，按次选择 `--extend-networks` 才能扩展已声明网络。旧脚本、接线模板和 Go 调用方迁移见 [ADR 0016](docs/adr/0016-domain-and-review.md)。
- 收窄 Go API。共享接入意图、观测和受限增量审阅，通用规划与执行移入 `internal`。Motor 保留审批与执行控制。
- 计划格式升级到 2。缺少新证据的旧计划须重新规划、复核及审批。加强 vPC 双端租约、波间健康检查、端点身份和保存前指纹复核。
- 修复不完整观测、重复采样、跨区域路径和不安全的部分回收。单机 day-0 导出增加配置模拟及命令回验。
- 执行中断、执行故障和授权拒绝分别记录。独立复核仍要求完整且与执行绑定的证据。
- 执行故障报告新增可选字段 `execution_failure`。共享报告目录时请先升级读取端，旧版的严格解码器会拒绝包含该字段的报告。
- 设备查找复用本次部署的名称索引。操作目录为每个调用方保留独立的结果声明。
- 依赖 netops v0.26.0 和 net-connector v0.22.0。使用旧版连接器的 Go 应用需先完成会话接口迁移。

## v0.22.0（2026-12-25）

- IP 地址池使用 `netops/set/ipset` 计算空闲区间，保留最低可用地址和对齐子网分配策略。
- 编号池、设备配置和端口计划使用 `github.com/gatework/netops/set`。调用 `numbering.Lowest` 时传入集合值，用零值表示尚未占用任何编号。`numbering.Of` 返回集合值。
- 保留 JSON 和 YAML 的区间字符串。未指定编号池时沿用默认范围，显式空池不分配编号。Trunk 的 `nil` 允许全部 VLAN，显式空集禁止全部 VLAN。
- 每个区间列表输入上限为 8 MiB、65,536 项，合并前的重复项也计入上限。
- 端口反向计划独立保存允许列表，重新解码时不会改动原计划。

## v0.21.1（2026-12-04）

- `collect --max-age` 按环境和完整设备身份复用时限内的已验证证据，并保留原始观测时间。
- 联机检查在建连前按区域、交换机缩小采集范围。命名文件导出支持取消和原子替换。

## v0.21.0（2026-12-04）

- CLI 和 MCP 复用工件收取、发布与环境选择。固定采集路径按 code 和 device_key 报告证据缺口，原生 JSON 参数错误携带结构化原因。

## v0.20.0（2026-12-03）

- 专业操作按环境绑定。资源预览、意图保存、快照查询及人工执行交接均提供结构化参数和结果。
- 保存设备计划后同步登记环境索引；登记失败可用 `change --show PLAN_ID --repair-index` 校验并恢复原计划。
- 可在 Go 中按固定环境采集记录、设备选择器和两端 VRF 回放路径。

## v0.19.0（2026-12-03）

- 采集返回环境数据库中的采集 ID，离线查询能回放所选设备的回显，设备导出使用 `.txt`。
- 公开 Go 操作目录，查询、采集、变更审阅沿用专业 CLI 的输入和结果。计划和执行回执登记到所选环境，支持 `netops change` 按 ID 路由。

## v0.18.0（2026-12-03）

- 采集支持预览，并可限定为意图中登记的 Fabric 成员。

## v0.17.0（2026-12-03）

- `fabric diff` 支持用 `--select` 和 `--exclude` 同时筛选两份固定快照。可按清单属性、交换机别名和意图中的 `labels` 选取设备。
- 固定快照中的一台交换机回显损坏时，`fabric status` 仍列出其他设备的结果，并以退出码 1 提示证据不完整。缺少对端地址时，对应的 EVPN 会话或 NVE 对端总数显示为未知。
- `check`、`backup` 和 `status` 支持 `--fail-on`。巡检脚本可保留低级别发现，只在达到指定级别时以 3 退出。
- `collect` 支持在设置中指定默认并发数 `parallel`，并将逐设备结果保存到批次目录的 `collection.json`，供中断后核查。

## v0.16.0（2026-12-03）

- `fabric change` 通过 `--plan`、`--show REF`、`--apply PLAN_ID --confirm PLAN_ID` 和 `--verify EXECUTION_ID` 选择动作。恢复 checkpoint 时用 `--plan --rollback-from EXECUTION_ID --switch IP` 生成单独的恢复计划。
- 批量端口分配复用接口、转发表及聚合成员索引。配置样式和目标端口的证据缺失会反映在模板或计划回执中。

## v0.15.0（2026-12-02）

- 恢复 `port assign --dry-run`。普通端口、聚合与 vPC 分配均可先预览，意图文件和计划目录保持只读。顶层 `assign` 仍默认预览，显式 `--save` 保存本地接线方案。
- 服务器接线和其他变更均通过 `change apply ID --confirm ID` 执行。以前传给 `deploy apply --plan PATH` 的目录拆为计划 ID 和 `--plans DIR`，确认摘要仍须与已审方案一致。

## v0.14.0（2026-12-02）

- `fabric template` 从 NX-OS 配置备份提取普通接口、port-channel 和 vPC 样式，生成可填写的 YAML 或 Excel 服务器接线表。
- `fabric assign` 预览逐设备配置，支持 access、trunk、自动选择空闲端口，以及业务、管理、存储和带外平面的独立或共享接线。
- `assign --save` 在整批通过模拟和命令回验后登记意图与计划。执行时重新核对端口占用与预期终端身份，vPC 两端分批变更；独立二层带外交换机可使用 `oob` 角色。

## v0.13.0（2026-12-02）

- 按设备和命令显示采集结果。一条 VRF 查询被拒绝时，保留同批次的成功回显，并标明缺少的证据。
- 帮助按 Fabric 运维任务分组，计划和回执写入所选环境的工具目录。

## v0.12.0（2026-12-02）

- `fabric collect` 保存所有 VRF 的 IPv4 BGP 和路由摘要原文。设备拒绝其中一条命令时，快照仍保留其他结果以及失败回执。
- 更新 Net Connector 至 v0.18.0。

## v0.11.0（2026-12-02）

- 查询默认读取设置中的固定快照，`--offline` 可在当前缓存为空时重放相同结果与观测时间。备份核查独立使用 `backup_snapshot`。
- 通过环境和固定快照 ID 复核 VXLAN 运行证据。变更与回滚方案统一使用 `change plan/show/apply/verify`，确认时提供完整摘要。

## v0.10.2（2026-12-02）

- 更新 NetOps v0.17.0 与 Net Connector v0.16.2。配置驱动的 NX-OS 状态查询和运行配置复用同一套读取契约。

## v0.10.1（2026-12-02）

- 更新 Net Connector v0.16.1，复用驱动对配置正文的完整性检查及逐命令回执。

## v0.10.0（2026-12-01）

- 查询先读取配置，再按配置和查询范围选择运行命令。可按环境复用已验证的数据，回执区分缓存、回退和本次采集。

## v0.9.1（2026-12-01）

- 固定快照排除明确标记失败的命令回显，避免将截断输出计入健康分析。兼容未记录成功标志的旧快照。

## v0.9.0（2026-12-01）

- status 和 check 共用环境与选择器，支持自动、实时和离线读取。部分失败时保留可用设备结果。JSON 输出报告每台设备的最早观测时间。

- 历史快照查询和命令补全只读取运行设置；设备凭据在联机操作需要时加载。环境采集支持用 `--env-file` 覆盖环境指定的凭据文件。

- collect 可通过 --environment 和 --select 选择清单成员。同一 SSH 会话先取得运行配置，再按启用的特性采集运行状态。

## v0.7.1（2026-12-01）

- `adopt`、`baseline derive` 和 `switch day0` 支持同时指定 `--output FILE --json`。文件保存原生内容，JSON 回执提供 `.result.path` 和 `.result.bytes`。

## v0.7.0（2026-12-01）

- 快照导入使用 `snapshot import DIR`。原 `--backup-dir` 在本次版本仍可使用。拓扑和差异检查在两种输出格式下均以 3 报告发现。
- 普通 JSON 查询使用 `--json` 或 `--format json`，脚本从 `.result` 取数。设置路径由 `.path` 迁移至 `.result.path`。
- 与其他运维工具共享中文帮助、补全、凭据文件和终端契约。

## v0.6.0（2026-12-01）

- 新增共享设置命令和离线备份快照导入。路径追踪与部署报告统一处理不完整结果和格式错误。

## [0.5.1] - 2026-11-30

- locate 无匹配时文本与 JSON 均返回 3。部署确认写入 stderr，支持在等待输入时取消。
- NetOps v0.7.0, Net Connector v0.13.0.

## [0.5.0] - 2026-11-30

- 统一运行设置入口 `--settings FILE` 和版本查询 `--version`。拒绝多余的位置参数，JSON 使用公共终端编码器。
- 更新 NetOps v0.5.4 和 Net Connector v0.12.1。

## [0.4.0] - 2026-11-30

- 新增 `fabric adopt` 生成意图草稿，保留 `fabric import` 别名。
- 更新 NetOps v0.5.3、Net Connector v0.12.0、Expect v0.4.1。

### Added

- `fabric impact` 对 border 增加南北向评估。列出本机 VRF 的出口路由（静态路由及下一跳），并逐条判断同区域其他 border 能否接替：
  - 有自己的 fabric 外 FULL 邻接：有效备份；
  - 有自己的外部链路且 up、启用了 OSPF，但当前无邻接：通常是主备防火墙的备机，判为有风险并提示核实；
  - 唯一的外部邻居就是本机：判为不可维护。

  同时列出 fabric 外的 OSPF 邻接。

- `fabric path` 增加 MTU 检查：底层互联最小 MTU 减去 VXLAN 封装的 50 字节，连标准 1500 字节报文都承载不了时判为断点；接入端口或网关 SVI 显式配置的 MTU 超过底层承载能力时给出警告（例如 SVI 与底层同为 9216 时，大于 9166 字节的报文会被丢弃）。network-qos 设定的二层口 MTU 未采集，不做判断。

- `fabric diff --from <旧快照>`：两次采集之间的变化（ADR 0015）。
  - 逐台交换机按配置块对比运行配置，ACL 条目顺序敏感；密码、community 等敏感内容已遮蔽，密钥变化单独标为“已更改”。
  - 两份快照都采集了运行状态时，再比较端口 up/down、OSPF FULL、BGP EVPN、NVE 对端的丢失与新增，以及本地终端的迁移、出现与消失。
  - 有丢失项的交换机排在最前；`--switch`、`-v` 显示明细。

- `fabric path <源> <目的>`：两个终端（MAC 或 IP）之间的路径追踪（ADR 0014）。
  - 判断转发模式：二层桥接（同一 L2VNI）、三层路由（同一 VRF，经 anycast 网关与 L3VNI）或跨 VRF。
  - 双向逐跳验证：接入端口与 VLAN 放行、L2VNI、网关 SVI、L3VNI、入口 VTEP 的 EVPN 路由及下一跳、NVE 对端、两端上行与 ECMP、目的端口。
  - 指出第一个断点并给出建议；只有路径完整时退出码为 0。

- `fabric impact <交换机>`：维护影响评估，回答该交换机重启、升级或下线期间会断什么（ADR 0013）。
  - spine：列出只剩本机一条健康上行的 VTEP（会失联）、EVPN 会话只建在本机上的 VTEP，以及会失去冗余的 VTEP。
  - leaf / border：本机学到的终端按端口归并，附描述、VLAN 和 IP，分为单归（会中断）与 vPC 双归（由对端接管）；同时检查 vPC 对端能否独自承载（上行冗余、peer、keepalive、一致性、对应 vPC 是否 up）；外部设备单独列出。
  - 结论为 可以维护 / 有风险 / 不可维护 / 无法判断，并给出维护前要做的事；只有 可以维护 时退出码为 0。

### Fixed

- `fabric port assign` 不再分配已接入的端口：端口链路 up 或学到 MAC 时拒绝分配，以免把接着未登记服务器的端口改掉。纳管已有服务器的端口要显式加 `--adopt`。新交换机上线时，spine 侧端口同样受此检查。
- `fabric port free` 原来把 up 的端口也算作可分配；现在分三组显示：可直接分配、已接入未纳管（up 或学到 MAC，需 `--adopt`）、有描述但未接入的预留口。端口按编号自然排序（1/2 排在 1/10 之前）。

### Changed

- `fabric capacity` 把以太网端口占用拆成 up 与预留（down 但有描述、地址或聚合配置），并给出区域的 up、预留、空闲合计；表格按中文字宽对齐。`fabric.switch_scale` 的端口发现同样注明拆分。

### Changed

- `fabric topology` 默认输出改为拓扑图：两台 spine 为左右母线，每台 VTEP 一行，连线标出两端端口与速率；粗线表示满速，细线表示低速，虚线加 ✗ 表示故障，并标出最低失败层。行尾注明原因、冗余等级与速率不对称，vPC 对用括号标出。`--switch` 以该交换机为根画出邻居树：fabric 互联（OSPF、BGP EVPN 状态）、vPC peer-link、fabric 内其他交换机、CDP 发现的外部设备与管理网。spine 的树会列出仅剩本机一条上行的 VTEP（本机维护前须先恢复）。故障详情改为 `--detail` 显示。`fabric switch show` 使用同一棵邻居树。
- CDP 邻居按用途分类，带本地 port-channel 与端口速率；每台 VTEP 到每台 spine 的 BGP EVPN 会话按 router-id 匹配。

### Added

- `fabric topology` 逐层验证每条 fabric 互联：物理（两端端口状态与原因）→ CDP 邻居 → 配置（三层路由口、未 shutdown、意图地址、两端 MTU/OSPF/子网一致）→ OSPF（每个已采集端都 FULL）。故障定位到最低失败层，给出两端 L2/L3、互联地址、状态、速率、MTU、原因、影响与处置建议。默认只列问题；`--matrix` 显示 leaf × spine 矩阵（含上行数与冗余等级），`--switch` 查看一台交换机的全部 fabric 端口，`--all` 列出全部互联（ADR 0012）。
- 上行冗余：每台 VTEP 的健康上行、可达与失去的 spine，等级为冗余正常 / 降级 / 单上行 / 孤立 / 未知；每台 spine 的健康下联；健康上行速率不一致（ECMP 不对称）告警；意图中有但快照中没有的交换机。
- `fabric switch show <名称>`（别名 `inspect`）：单台交换机全景，包括健康评分、上行或下联、互联明细、OSPF 与 BGP EVPN 会话（显示对端名称）、NVE 对端与 VNI、vPC、聚合，以及按标题归并的本机发现。
- `fabric check --switch`、`--severity`；`fabric status` 增加“主要问题”列，表格按中文字宽对齐。
- 每个视图末尾给出下一步命令；`--switch`、`--region`、`--severity` 与 `switch show` 支持 Tab 补全。

### Fixed

- 下发授权使用的设备角色写成了枚举的原始字节，授权策略中的 `role=leaf` 等范围永远匹配不到；现在使用角色名称。

### Added

- `fabric deploy` 与 `fabric rollback` 取跨工具设备租约（netops `lease`，按管理地址，存放在 `~/.local/share/gatework/leases`，可用 `$GATEWORK_LEASES_DIR` 覆盖）。另一工具（wireless、firemon）正在修改的交换机所在批次直接失败并报告占用者，后续批次停止。`--lease-ttl` 设定租约时长，默认 1 小时；进程异常退出后租约到期自动释放。
- `--authz <策略文件>`：按 netops `authz` 检查 `$USER` 的 `deploy`、`rollback` 权限。任何一台越权，整个计划都会被拒绝，不连接设备（报告 `denied`）。省略此参数时不做权限检查，行为与之前一致。
- 示例策略 `examples/authz.yml`。
- 共享运维内核更新至 netops v0.5.2。

## [0.3.1] - 2026-11-21

- 更新设备会话依赖至 net-connector v0.10.3，更新共享运维内核至 netops v0.4.0。

## [0.3.0] - 2026-11-20

### Added

- `fabric.yml` 可配置意图、基线、策略、快照及输出目录。凭据可保存在同目录、权限为 0600 的 `.env`。
- `fabric backup` 读取 `backup_snapshot` 指定的备份快照，可直接按区域检查或输出 JSON。

### Changed

- 采集、规划和执行记录默认写入 `~/.local/share/gatework/fabric/` 下的 `snapshots`、`plans` 和 `executions`。
- 配置了默认意图时，`collect --host` 只采集显式指定的主机。同时显式传入 `--intent` 可将意图中的交换机加入目标。

### Fixed

- `--help` 和 `help` 在配置无效或缺失时仍可显示帮助。

## [0.2.1] - 2026-11-20

- 将共享运维内核 netops 更新到 v0.3.0。

## [0.2.0] - 2026-11-20

- 公开编号池、设备模型和规划操作的区间类型现来自 `github.com/gatework/netops/set`。调用方同步更新 import；配置文件的区间编码保持一致。

## v0.1.0 - 2026-11-20

- 设备会话改由 net-connector v0.10.0 `connector` 提供（x/crypto/ssh 进程内实现，NX-OS 分页、检查点、回滚与保存由其 NX-OS 驱动负责）；`adapter/netconnector` 改写为基于 `connector.Dialer`，`vendors/nxos` 不再声明传输行为。
- 移除 go-netops 依赖：下发改用 netops `apply.Run` + `change.Plan.Precheck`，执行记录写入 netops `store/journal`，快照、计划与报告目录改用 netops `store.NewBatch`（批次命名不变）。
- `nxos.ParseConfig`/`Assemble`/`Observe` 接受 `context.Context`。

### 保障、治理、容量与性能

- `status` 健康评分、`locate` 终端定位、`topology` 布线审计、`capacity` 容量、`report deploy` 变更复盘。
- 新规则：互联缺失/错接/未声明/两端不一致、leaf–spine 全互联、重复 IP、资源池利用率、单机规模（共 42 条）。
- 计划影响分析与变更等级；变更记录（工单、申请人、原因、窗口、有效期）参与计划 ID；下发闸门；回滚后健康复核。
- 性能：并行与按需加载、去正则表解析；1000 台加载 2.18s→0.35s，检查 145ms→64ms；语料解析结果逐行一致。

### 日常业务与 underlay 纳管

- 业务命令：`network add/remove`、`tenant add`、`switch add/remove/day0`、`port assign/release/free`；自动分配 VLAN/VNI/loopback/互联子网/vPC 域/port-channel；写回意图并只规划本次变更。
- 意图支持 underlay（OSPF、互联、BGP 邻居设计、地址池）、vPC 对、互联链路、端口模板，以及单口 / LACP 聚合 / 跨 vPC 聚合接入。
- 按角色编译 day-0 状态并新增对应操作；`nxos.Day0` 生成出厂交换机完整配置，回读无差异。
- 存量导入推断 underlay：语料 4 个站点全部纳管、150 条互联，规划不改动任何 underlay 对象。
- 修复：意图 YAML 丢失全部地址/前缀字段（yaml.v3 的 omitempty 把 netip 值视为空），此前 `import` 生成的意图没有网关。

首个版本，取代 go-vxlan。

- 意图模型（区域、交换机、vPC、租户、网络、接入端口）与完整的一次性校验。
- NX-OS 解析：running-config 类型化模型；11 个 show 命令按表头解析，兼容 7.0(3)I7 到 10.6 的列宽与列序差异；未识别内容计入证据状态，不静默丢弃。
- 检查：34 条规则覆盖配置链、运行状态、vPC/VTEP、安全、跨 VTEP 一致性、意图与基线偏差、相对上次采集的退化。
- 存量纳管：从现网反推意图草稿，分歧以冲突列出。
- 基线：分层黄金配置、按多数值生成草稿、偏差检测与纠正计划。
- 规划：有序类型化操作、模拟收敛、地址重叠与 VNI 冲突安全检查、渲染与回读一致性；计划使用 go-netops 信封持久化，加载时重新渲染并校验摘要。
- 下发：分批（金丝雀、vPC 对拆批、border/spine 逐台），checkpoint、逐行写入、回读验证、健康门限，任一失败停止；显式原子回滚。
