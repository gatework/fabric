# 离线风险扫描、归档与恢复

[采集质量、一次性补采、双批次复核与升级回退](collection-recovery.md)

以下命令适用于已有私有环境库的本地管理员。扫描只读取该环境的存量证据并写入索引、评估和回执。扫描不会连接设备、触发补采或下发变更。JSON 只写入标准输出，调度日志走诊断流。查询字段授权及身份密钥见[固定证据查询说明](atomic-operations.md)。

## 从固定批次开始

将 `BATCH` 换成实际采集回执中的 `collection_id`。第一次核对历史时使用完整校验。

```sh
fabric risk scan --environment lab --collection-id BATCH --verify-history --json
fabric risk list --environment lab --collection-id BATCH --limit 20 --json
fabric risk compare --environment lab --before EARLIER_EVALUATION --after LATER_EVALUATION --json
```

比较使用回执中的两个不同 `evaluation_id`，顺序按观测时间。每份评估绑定采集批次与规则策略。不同设备、对象、策略，或时间没有推进的证据不可用来证明恢复。支持维度的时钟同样必须推进。

| 扫描回执字段 | 解释 |
|---|---|
| `scanned_at` 和 `reused` | 归档判断时刻及是否复用原回执。重复处理原批次不会使证据变新。空队列返回 `reused=true` 且无批次 ID |
| `previous_evaluation_id` | 归档时可用的最近一次较早的同规则评估。补录较早批次不改写已归档结果 |
| `failures`、`unknown`、`gaps` | 已确认失败、无法判定的规则及不完整或缺失的维度。零失败且有缺口时仍不能断言健康 |
| `historical_changes` | 仅比较两个固定批次在当时的变化 |
| `changes` | 在扫描时应用恢复有效期后的比较。证据过期或时间超前时，历史上的恢复归入 `incomparable` |
| `stale_evidence` | 因时效不足或时钟超前而被拦下的恢复判定数 |
| `recovered`、`reopened` | 本批凭新证据关闭的风险数、恢复后再次出现的风险数。中间批次存在证据缺口时，生命周期计数可能与相邻批次比较不同 |
| `deferred_batches`、`next_retry_at` | 尚未完成的调度批次总数和最早重试时间，反映当前待处理队列 |

例如，三天前相隔一分钟的 Down、Up 可以构成历史改善。扫描时用于关闭风险的正面观测及必要支持维度都须在过去 15 分钟内，未来时间戳同样不可采用。历史归档保留当时的判断，当前查询会重新检查有效期。缺少后续观测时，不会推断故障已消失。

私库 `fabric_risk_history` 按策略、设备、规则和对象保留首次发现、最后确认、连续确认次数、复发次数、恢复时间和主次证明引用。只为新增或再次确认的失败、获证恢复写入事件。正常且没有待关闭风险的对象不会重复生成生命周期记录。轮替可能移除历史事件，长期报告需明确登记相关批次引用。

## 逐项核对容量

投影 4 使用 `fabric.operational.v4`。其中 `fabric.switch_scale` 按设备和资源分别生成 `capacity` 对象。`resources` 给出每项的证据维度、阈值和固定上限，物理口数量取自该批次配置。默认利用率达到 80% 时报告风险。固定上限是内置策略的假设，现场启用前须核实设备型号与实际配置。配置无法证明的硬件余量不在此判定范围内。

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

失败批次先回滚，再以分类码、失败次数和下次重试时刻写入私库 `fabric_scan_failures`。首次推迟 15 分钟，此后逐次加倍，上限 24 小时。其他批次可继续。调度器将有待处理缺口的一轮记录为失败。排查时核对平台支持、原始证据完整性和索引版本。修正后可对该批次执行显式扫描，成功会移除待重试记录。无法证明的批次继续保留缺口。

开启调试日志可查看 `parse_us`、`index_us`、`lock_wait_us`、`db_wait_us` 和 `rules_us`。这些按批记录的微秒耗时分别覆盖读取解析、成员索引、扫描锁等待、数据库写入准备和事务内规则归档。各阶段有包含关系，不能相加推导总耗时。诊断不记录设备、IP、命令原文或批次标识。

## 历史核验、轮替与恢复

1. 使用私有目录保存备份，限制目录及文件访问权限。暂停有关写入者、调度和自动轮替，记录当前版本与需要保留的批次。运行中的 SQLite 可能仍有 WAL，应使用工具生成一致备份。
2. 在独立副本核验并演练恢复。正式报告依赖的每个批次分别登记 `hold`，包含用于比较的前序批次。将下方环境变量替换为实际私有目录和报告编号。
3. 预览轮替后检查候选。补扫、补录生命周期或新增失败回执都可能改变候选摘要。旧的预览或备份不能授权删除新增记录，需重新核验并使用不同的备份文件名。

```sh
netops history verify --environment lab --json
netops history hold --environment lab --collection-id BATCH --kind report --owner "$REPORT_ID" --json
netops history rehearse --environment lab --backup "$PRIVATE/rehearsal.sqlite" --json
netops history prune --environment lab --dry-run --json
```

### 从投影 1 或 2 迁移

1. 升级前按上文暂停写入、登记引用并备份，在副本上演练。保留旧版二进制、环境配置及原密钥。升级所有读取和写入同一私库的组件，确保 NetOps 支持多维证据。已发布的旧版 SDK 不能读取新增的 `assess.Observation.Evidence`，也不能完整核验新依赖。Go 调用方需将 `Observation` 的直接相等比较改为按字段比较，使用设备、规则和对象组成映射键。写入多维证据时使用版本化的 `environment.IndexEvaluation`，空评估通过 `environment.RegisterEvaluation` 登记。旧的单评估接口拒绝多维证据，以免静默丢失依赖。
2. 按原始批次时间从早到晚，逐批执行下方重建命令。已有旧投影时，普通扫描和 MCP 读取不会自行升级。重建在一个事务中校验旧投影、保留原有私有判定和扫描回执、归档旧版本对应关系、切换派生索引并生成本版评估。v1 缺少后续版本的索引登记信息，迁移以可核验的原始采集和旧评估为准。
3. 比对旧评估 ID 对应的判定数量，抽查新规则与证据引用。历史私有判定可通过 `environment.EvaluatedOutcomes` 按原 ID 读取。所有对外查询切换到新投影，重新取得 `evaluation_id`、游标及对象引用。旧的设备级容量失败不会被新规则自动关闭，需人工逐项对照。重新生成轮替预览，核验后再恢复调度。
4. 回退时停止新版写入并封存当前私库。按文末步骤一起恢复迁移前私库和旧组件，重新核验。迁移后新增的批次需单独保留，等待重新导入。禁止在同一已升级的数据库上启动旧写入端。

历史核验会查找私有评估与派生索引之间的缺行、判定、策略及证据错配。出现索引错误时先封存现场。在隔离副本对明确的批次执行下列命令。

```sh
fabric risk scan --environment lab --collection-id BATCH --rebuild-index --verify-history --json
netops history verify --environment lab --json
```

当前版本重建仅重算风险派生行，再与冻结的私有判定核对。旧投影格式需要显式升级，由原始证据重建该批次的对象和索引，并为新策略生成独立评估，保留原私有判定。原始命令、身份或判定无法核对时，重建事务回滚。重建提交后另行执行全库核验，若其他批次仍有错误，需分别处置。

恢复整个环境时应停止写入，保留故障现场，在隔离位置恢复同一代私有数据库、环境配置、身份密钥及配套目录。先运行历史核验，再抽查指定批次的扫描回执、前序评估、变化和引用。以原始证据为准，公开导出的查询视图不包含恢复所需的私有内容。核验完成后再恢复匹配版本的写入端和调度。
