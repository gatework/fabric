# 离线风险扫描、归档与恢复

[采集质量、一次性补采、双批次复核与升级回退](collection-recovery.md)

以下命令适用于已有私有环境库的本地管理员。扫描只读取该环境的存量证据并写入索引、评估和回执。扫描不会连接设备、触发补采或下发变更。JSON 只写入标准输出，调度日志走诊断流。查询字段授权及身份密钥见[固定证据查询说明](atomic-operations.md)。

## 从固定批次开始

新采集使用 Fabric 私有投影 **6** 和规则集 **`fabric.operational.v7`**。投影定义归档事实，规则集决定如何评估这些事实。两者都与 Gatework 项目布局 v4、NetOps 配置历史索引和公开 JSON 的版本分开。旧批次先按文末的兼容表核对。

1. 由采集回执取得 `collection_id`。已建立投影的批次可直接查询。即使尚未扫描，`risk list` 也能返回该批次的 `evaluation_id`。它由批次和策略摘要确定。策略摘要覆盖规则集、投影版本、恢复时限及归档规则目录。
2. 用两个不同的评估 ID 做只读比较。按批次先后填写 `--before`、`--after`。可再用原风险的 `rule_id` 和 `subject_id` 缩小范围。CLI 与 MCP 的 `risk.compare`、`risk.recheck` 都不创建扫描回执，也不释放引用。
3. 需要归档时，由本地管理员按时间从早到晚逐批扫描。首次核对历史时开启完整校验。回执中的 `recovered` 才是这次扫描确认的核销数。重复扫描复用原回执，不能把同一回执重复计入统计。

```sh
fabric risk list --environment lab --collection-id EARLIER_BATCH --limit 20 --json
fabric risk list --environment lab --collection-id LATER_BATCH --limit 20 --json
fabric risk compare --environment lab --before EARLIER_EVALUATION --after LATER_EVALUATION --json
fabric risk recheck --environment lab --before EARLIER_EVALUATION --after LATER_EVALUATION --rule-id RULE --subject-id OBJECT --json

fabric risk scan --environment lab --collection-id EARLIER_BATCH --verify-history --json
fabric risk scan --environment lab --collection-id LATER_BATCH --verify-history --json
```

## 区分两批变化与未结风险

固定批次按结束时间排序，缺少结束时间时使用开始时间，同刻再按 `collection_id` 排序。判断证据是否更新时逐项看**实际采样时间**。批次结束、重复扫描和复用缓存都不能让命令的采样时间前移。

同一策略、设备、规则、对象的一次未结风险，从失败开始，到有充分证据的扫描核销为止。每个必要维度分别保留本段失败中的最新有效采样时间。部分维度推进可以更新关联证据，不能当作一次完整的再次确认。已知的 `unknown` 批次可以跨越，既不推进失败时间，也不能证明通过。核销后再次出现失败会开启新的一段。迟到的旧批次不会改写已关闭段的回执。

以同一 VNI 为例，假设以下证据身份都匹配，复核时间为 10:12。

| 批次 | 配置采样 | VNI 运行表采样 | 归档判定 |
|---|---|---|---|
| A | 10:01 | 10:03 | 失败 |
| B | 10:01 | 10:06 | 失败，配置沿用 A |
| C | 10:02 | 10:05 | 通过，但运行表早于 B |
| D | 10:04 | 10:08 | 通过，两个维度均已推进 |

- 比较 A 与 C 时，两批单看已有改善。复核会检查截至 C 的相关失败，包含 B 这类已有冻结判定但尚未扫描的批次。此时返回 `historical_transition=resolved`、`transition=incomparable`，并附原因。D 的证据不影响 A 与 C 的比较。两种判定一致时省略 `historical_transition`。
- 比较 A 与 D 可以得到 `transition=resolved`。仍须扫描才能核销。扫描还会阻止用迟到的通过批次关闭已知存在更新失败的风险。若中间失败记录被回收且缺少核验依据，或相关索引不可信，保持待核或返回校验错误。先核对备份和完整历史。
- 用于恢复的正面判定必须来自同一批次，每个必要维度都须完整、身份匹配、严格晚于该维度的失败时间，采样时间不能晚于复核时刻，距复核时刻也不能超过 15 分钟。不能从多批各选一项通过证据拼出恢复。比较按查询时刻复核，扫描按归档时刻复核。过期后重新查询的结论可能与旧回执不同。

| 比较原因 `reason` | 复核动作 |
|---|---|
| `not_newer`、`support_not_newer`、`evidence_not_advanced` | 分别检查主命令、支持配置或各资源依赖的实际采样时间和完整性，必要时授权补采 |
| `stale_evidence`、`future_evidence` | 检查设备和采集端时钟，取得有效期内的新证据 |
| `missing_failure_history` | 查验未结段失败记录和引用，检查历史备份。后续补采不能还原被回收的失败时间 |
| `policy_changed` | 核对策略摘要。跨策略或旧策略不能确认当前恢复，需在同一现行策略下重新核验 |

## 读取扫描回执

| 扫描回执字段 | 解释 |
|---|---|
| `scanned_at` 和 `reused` | 归档判断时刻及是否复用原回执。重复处理原批次不会使证据变新。空队列返回 `reused=true` 且无批次 ID |
| `previous_evaluation_id` | 归档时可用的最近一次较早的同规则评估。补录较早批次不改写已归档结果 |
| `failures`、`unknown`、`gaps` | 已确认失败、无法判定的规则及不完整或缺失的维度。零失败且有缺口时仍不能断言健康 |
| `historical_changes` | 仅比较两个固定批次在当时的变化 |
| `changes` | 对历史变化应用时效和未结风险证据检查。未获核销的改善归入 `incomparable` |
| `stale_evidence` | 因时效不足或时钟超前而被拦下的恢复判定数 |
| `recovered`、`reopened` | 本批凭新证据关闭的风险数、恢复后再次出现的风险数。中间批次存在证据缺口时，生命周期计数可能与相邻批次比较不同 |
| `deferred_batches`、`next_retry_at` | 当前策略已推迟批次数和最早重试时间。跳过的旧投影不计入重试 |

私库 `fabric_risk_history` 保存首次发现、最后确认、连续确认次数、复发次数、恢复时间和证明引用。健康且没有待关闭风险的对象不会重复生成生命周期记录。轮替可能移除历史事件，长期报告需另行登记所依赖的批次。

## 核对 vPC 成员恢复

成员健康、经对端转发两条规则同时引用配置和运行表，按域号、成员号和规范化端口核对。允许 `Po10` 对应 `port-channel10`。缺行、未声明的运行成员、重复编号、重复端口、互换绑定或已关闭的端口不能证明恢复。正常转发的单行无法弥补整组绑定冲突。核对同步链路时按[物理与虚拟模式](collection-recovery.md)分别检查。

普通部署要求成员绑定完整、每条腿本地转发，失败时在检查点之前停止。已审核的同步链路修复继续使用原有门禁。恢复原检查点时，只有原检查点和恢复后的配置、健康表都能证明原有成员完整，才允许撤销新增成员。原有成员、活动 VLAN 和其他邻接仍逐项检查。执行和独立核验使用同一判断。

## 逐项核对容量

`fabric.switch_scale` 按设备和资源分别生成 `capacity` 对象。`resources` 给出每项的证据维度、阈值和固定上限，物理口数量取自该批次配置。默认利用率达到 80% 时报告风险。固定上限是内置策略的假设，现场启用前须核实设备型号与实际配置。配置无法证明的硬件余量不在此判定范围内。

| 资源 | 配置以外的必要证据 | 默认上限 |
|---|---|---|
| `vlans` | 无 | 3967 |
| `port_channels` | 无 | 511 |
| `ports` | `interfaces`、`macs`、`port_channels`、`cdp` | 配置中的物理以太网接口数 |
| `macs` | `macs` | 90000 |
| `nve_peers` | `nve_peers`，仅 VTEP | 256 |

先查指定规则的各项结果，复核时保留同一资源的 `subject_id`。只有每个必要维度都完整、身份匹配且观测时间独立推进，才可确认恢复。证据缺失、重复命令、上限未知或无法判定接口是否闲置时，对应资源为 `unknown`，省略 `used`。例如，205 个 NVE 对端已超过默认阈值，后续批次只更新配置或复用了旧对端表时，风险保持未关闭。补齐新对端观测且使用率确已回落后，才可关闭该项风险。

## 周期巡检

```sh
fabric risk schedule --environment lab --once --json
fabric risk schedule --environment lab --schedule '*/15 * * * *'
```

默认不启动后台任务。`--once` 尝试归档一个可处理批次。有批次推迟时仍保留成功批次回执，返回不完整状态。常驻进程按 UTC 调度，每轮最多成功处理 100 批。相同环境通过文件锁串行归档。启动后首次执行及此后每 24 小时执行一次完整历史核验，传 `--verify-history` 可要求每轮核验。任务历史在托管环境的 `data/jobs/fabric` 中，保留最近 100 轮。

调度只读取已有采集。遇到已有投影且版本与当前版本不同的批次，自动队列跳过该批次并记录含 `reason=migration_required` 和跳过批次数 `batches` 的警告，不改变 `deferred_batches` 和 `next_retry_at`。空队列不能证明所有旧批次都已迁移。显式指定旧投影执行普通扫描会被拒绝。

自动队列处理可扫描批次失败时先回滚，再以分类码、失败次数和下次重试时刻写入私库 `fabric_scan_failures`。首次推迟 15 分钟，此后逐次加倍，上限 24 小时。其他批次可继续。调度器将有待处理缺口的一轮记录为失败。排查时核对平台支持、原始证据完整性和索引版本。修正后可对该批次执行显式扫描，成功会移除待重试记录。无法证明的批次继续保留缺口。

开启调试日志可查看 `parse_us`、`index_us`、`lock_wait_us`、`db_wait_us` 和 `rules_us`。这些按批记录的微秒耗时分别覆盖读取解析、成员索引、扫描锁等待、数据库写入准备和事务内规则归档。各阶段有包含关系，不能相加推导总耗时。诊断不记录设备、IP、命令原文或批次标识。

## 历史核验、轮替与恢复

### 查看整批保护和容量

扫描用 `fabric_risk` 引用保护各必要维度最新失败证据所在的**整批采集**。同一风险可能保护多批，一批也可能同时支持多项风险。某维度更新时转移对应引用，核销时释放本段的相关引用。引用、失败时钟、生命周期和回执在同一事务提交，失败时一起回滚。不能手动解除仍有未结风险依赖的引用。审批、报告和其他未结风险的独立引用仍然有效。

```sh
netops history holds --environment lab --kind fabric_risk --limit 100 --offset 0 --json
netops history prune --environment lab --dry-run
netops history verify --environment lab --json
```

`holds` 逐条列出私有引用，结果只供本地核查。配套 NetOps 的**文本预览**显示全部引用和其中 Fabric 未结风险的保护批数、整批正文逻辑字节数。各自按批去重，不能跨类别相加。逻辑字节包含共享正文，不能当成 SQLite 文件大小或可立即释放的空间。公开 JSON 保持既有契约。常规配置版本数与整批保护分开计量。轮替前先完成可处理批次的扫描，避免未扫描失败被移除后留下无法核实的历史缺口。

正式报告依赖的所有批次要单独登记 `report` 引用，包含前序和中间证据。保存一致备份、原版本程序、配置、独立身份密钥和任务记录，限制目录及文件权限。暂停所有写入者、调度和自动轮替。运行中的 SQLite 可能仍有 WAL，不能只复制主文件。以下示例的 `$PRIVATE` 为私有目录，备份文件须为新路径。

```sh
netops history hold --environment lab --collection-id BATCH --kind report --owner "$REPORT_ID" --json
netops history rehearse --environment lab --backup "$PRIVATE/rehearsal.sqlite" --json
```

### 按批次核对兼容性

| 库中状态 | 处理方式 |
|---|---|
| 原始采集可核验，尚无 Fabric 投影 | 原子查询不自动建表。首次扫描可从原始证据创建投影 |
| 投影 1 至 3 | 保留旧库及匹配版本的读取端。在隔离副本上明确指定批次重建 |
| 投影 4，已登记的 `fabric.operational.v4` 或 `fabric.operational.v5` | 新读取端可在原库按原评估 ID 只读查询。规则解释沿用冻结的目录与依赖，例如 v4 成员规则只依赖运行表，v5 还依赖配置。不能用旧策略确认当前恢复 |
| 投影 5，`fabric.operational.v6` | 原评估可读。端口容量沿用当时的 CDP 依赖。要使用 LLDP 证据，先在隔离副本中显式重建 |
| 投影 6，`fabric.operational.v7` | 普通扫描归档或复用回执。同版本重建仅修复风险派生行，逐项核对冻结判定、时钟和引用，不修改评估 ID |
| 未识别的投影 4 或 5 策略摘要或更高版本投影 | 停止升级，检查来源并用匹配版本核验。禁止手改版本号或策略摘要 |

### 在隔离副本上显式升级

1. 原库保留只读，另建工作副本。将以下命令的 `lab` 指向副本，核实环境根目录、身份密钥、文件权限和可用磁盘空间。先核对原评估 ID、判定数、扫描回执及依赖的批次。只有本地管理员可发起重建，普通读取、MCP 与自动调度不会升级旧投影。
2. 先核验 NetOps 配置历史索引。仅当预览提示需要升级时，在停写的副本执行第二条命令，使用该次预览的摘要和新的备份路径。这一步不升级 Fabric 投影。

```sh
netops history index --environment lab --dry-run --json
netops history index --environment lab --apply --writers-stopped --digest HASH --backup "$PRIVATE/before-index.sqlite" --json
```

3. 按原始批次的时间从早到晚，每次只指定一个批次。重建独占写入，按实测预留 WAL 增长和维护时间。

```sh
fabric risk scan --environment lab --collection-id BATCH --rebuild-index --verify-history --json
fabric risk list --environment lab --collection-id BATCH --evaluation-id NEW_EVALUATION --json
netops history verify --environment lab --json
netops history prune --environment lab --dry-run
```

4. 升级保留 `collection_id`、原始命令、旧私有冻结判定及已有扫描回执。旧投影关联存入 `fabric_retired_versions`，用原证据生成新策略的独立评估和扫描回执。核对重建回执中的新 `evaluation_id`，在 CLI 与 MCP 重新获取对象、证据引用和游标。同版本重建后也应重新从第一页读取风险。旧 ID 不会映射到新判定。需要原样查询时使用未升级的原库。副本中的旧私有判定可由本地程序通过 `environment.EvaluatedOutcomes` 按原 ID 核对。旧风险需逐项对照，不能跨策略核销。
5. 事务内原始证据、身份或冻结判定无法核实时回滚。`--verify-history` 在重建**提交后**执行全库核验，若其他批次异常，应先检查目标批次是否已经提交。保留现场并按批处理。重新预览轮替，核对保护占用和待核记录。补扫、补录生命周期或新增失败回执都可能改变候选摘要，旧预览和备份不能授权清理新增记录。

回退时停止新版写入，封存升级后新增的采集、任务及回执。在隔离位置成套恢复同一代数据库、配置、身份密钥、配套目录和匹配程序。完整核验后抽查前序评估、变化及引用，再恢复写入和调度。公开查询导出不包含恢复所需的全部私有内容。禁止由旧写入端接管已升级的数据库。
