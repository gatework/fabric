# 采集中断、补采与离线复核

## 一、判读原始批次

先看 `committed` 和 `collection_id`。未发布的结果不可用于组补采。采集回执中的 `parallel_source` 区分默认值、设置、显式参数及调用方限制，`execution.peak_parallel` 只统计实际同时读设备的峰值。复用数据保留原采样时间。`sample_span_ms` 包括配置及原始补充命令，`runtime_span_ms` 取已取得的运行表，跨越五分钟的运行证据不能证明同一时刻可接管。

```sh
fabric evidence collection.quality --collection-id ORIGINAL --environment lab --json
fabric evidence gaps --collection-id ORIGINAL --environment lab --json
fabric collect retry-preview --collection-id ORIGINAL --environment lab --json
```

`quality` 的统计只涉及当前身份有权读取的原批成员。按 `next_cursor` 读取明细。每台的 `core` 和 `optional_vrf` 分列实际尝试、成功和失败的命令数。`dimension_gaps` 表示全量诊断缺证维度，按需采集可以有未请求项。命令成功也可能存在解析缺口。`interrupted` 是证据满足中断特征的设备数，能否补采还须预览时复核。

- 配置须在同次采集中先取得并匹配身份。仅最后一条命令超时或会话中断可进入补采。拒绝、凭据问题、身份冲突、关闭或存储失败、回退、重复命令和证明不全均不自动重试。
- 可选 VRF 查询失败保留整批缺口。通过独立身份、时间、摘要、来源及本次解析验证的命令仍可支持只读诊断。维护和变更继续要求完整证据。
- 旧版没有固化原始请求维度及并发上限。允许重放和比较两个显式指定的批次，禁止用已返回的命令猜测授权范围或生成可执行的补采票据。

## 二、凭预览显式提交

`retry-preview` 仅生成本地私有票据。有效期 10 分钟，记录原环境、设备快照摘要、维度、是否包含可选 VRF 及并发上限。人工或获权流程显式选定预览后方可提交。用预览的 `job_id` 作为 `--preview-id`。本地提交在前台运行，可从另一终端查进度或取消。

```sh
fabric collect retry-submit --environment lab --preview-id JOB --digest DIGEST --json
fabric collect retry-status --environment lab --job-id JOB --json
fabric collect retry-cancel --environment lab --job-id JOB --json
```

提交前重新核对清单、原批次、身份和授权，拒绝替换选择器或扩大维度。并发上限为 2，原上限更低时沿用原上限。CLI 和托管网关通过同一环境数据库争用一次性执行权。已提交的源批次和补采子批次均不可再次补采。取消未提交的预览不消耗原批次。进程异常退出、结果保存不明或未核实发布时保留未确认状态，先检查历史批次和任务记录，不自动重发。任务清单按环境保存在私库同级 `fabric-retries` 目录，按运维审计策略留存。

托管 MCP 需要 `collect` 和 `collect_bulk`。在统一目录使用 `fabric_collection_plan`，唯一输入为 `retry_collection_id`。后续使用同一身份的 `fabric_collection_submit`、`fabric_collection_status`、`fabric_collection_cancel`。按队列回执中的批次逐个复核。个人 stdio 仍只提供其已获权的单机采集能力。任一入口均不执行设备写入。

## 三、复核采集与风险

```sh
fabric evidence retry.review --environment lab --previous-collection-id ORIGINAL --collection-id SUPPLEMENT --json
fabric risk compare --environment lab --before EARLIER_EVALUATION --after LATER_EVALUATION --json
```

`quality.lineage=verified` 需要子批次绑定原批次和已认领的任务。手工指定的历史批次显示 `manual` 和缺口。两个批次都按历史设备分别鉴权。`commands_recovered` 仅表示同一设备的原命令在更晚的采集中全部取得有效响应。补采未覆盖的候选仍保留缺口。跨批次查看最新状态会保留不完整提示。

`risk compare` 使用两个评估 ID。两个采集批次已有投影时，未扫描也可以比较。它会保留两批历史变化，并按截至后一批的相关失败证据复核当前恢复。若 `historical_transition=resolved`、`transition=incomparable`，需查看 `reason`，不能销项。仅有新批次、复用了旧配置或单条命令恢复，均不足以关闭风险。每个必要维度必须严格晚于本段各自最新的失败证据，且都在最近 15 分钟内。只有本地扫描才写入核销记录。详见[同一 VNI 的四批实例和扫描回执](risk-history.md)。

### 采集结果判读

| 现场现象 | 判定与操作 |
| --- | --- |
| 纯虚拟 peer-link | 核对域号和运行表中的虚拟模式、邻接、保活及一致性。源和目的必须是有效、不同的 IPv4 单播地址。缺少源或只有目的时待核。未声明逻辑口可无端口行，若有回显仍须唯一、Up 且无冲突 |
| 声明了逻辑聚合口的虚拟 peer-link | 满足虚拟模式全部条件，并有唯一匹配的 Up 行。逻辑口不能绑定物理成员、兼作服务器成员或处于管理关闭状态 |
| 物理 peer-link | 配置与运行模式一致，唯一配置的同步聚合口与唯一 Up 行匹配。按维护任务另核聚合成员和活动 VLAN。三种模式都不能凭缺证放行 |
| 成员 `down*` | 单列本地冗余降级，保留成员、经对端转发与一致性适用性。无审核接入意图时端到端影响待核验。普通 Down 和实际一致性失败单独报告 |
| 空聚合表 | 只有查询成功且完整配置能证明没有聚合口、成员或 vPC 依赖时才确认空表。自动复用还需本次选中同一设备、同一视图且身份已核实的配置和表回执。命令缺失、拒绝、解析损坏或失败回退不能作为空表依据 |
| L2 或 MAC-IP 路由 | Local、HMM 可含 `Local` 或完整的以太网口、聚合口。远端逐项验证 IPv4 或 IPv6 下一跳及可选标签。ECMP 中任一项损坏，整条路由留缺口，其他有效行仍可查询。解析、组装和重新投影都不能将损坏的下一跳当作 VTEP |
| 同一 IP 对应多个 MAC | 在同一区域、同一转发域内核对，优先使用 VRF，缺少 VRF 时依次使用 VNI、VLAN。同一 MAC 被多台设备重复通告不算冲突。区域规则 `fabric.endpoint_duplicate_ip` 需要配置及 MAC-IP 表 |
| L2 VNI 为 `Down [UC]` | 保留 Down 和未绑定 VLAN 的事实，不虚构 VLAN。NVE 对端缺失、显式 Down 和缺证分开统计 |
| 端口容量 | 使用量为链路 up 加预留，分别列出 up、预留、确认空闲和未知数。预留口不能直接回收，未知口不能计为空闲 |
| 多台设备配置不一致 | 没有严格多数时列出各组配置供复核，不能按第一条观测或零值指定整改目标 |
| 无审核意图 | `topology --offline` 离线查询优先选择新鲜完整的邻居表，同等条件下优先 LLDP，兼容 CDP。完整空表保留为空表。双 Spine 区域按两端端口绘图，`--matrix` 附匹配数量，`--all` 附明细，`-v` 展开管理网邻居。整个区域无邻居表时，文本视图用虚线表示两端配置中唯一匹配的 IPv4 /30 或 /31 路由端口，问号表示无法匹配。推断不参与校验。默认汇总过期和缺失提示，使用 `--detail` 逐台查看。未获权邻居隐藏身份，不能据此认定错接或冗余达标 |

### 迁移和回退

新采集使用私有投影 6 和 `fabric.operational.v7`。原库中投影 4 的规则 v4、v5 和投影 5 的规则 v6 保持只读。发现 `migration_required` 时，先核对版本和原始证据，再按[风险历史迁移步骤](risk-history.md)停写、备份和校验。仅在隔离副本中，按时间顺序显式选定批次，执行 `fabric risk scan --environment lab --collection-id BATCH --rebuild-index --verify-history --json`。副本保留冻结判定及扫描回执，CLI 与 MCP 重新取得评估 ID、对象引用和游标。原库保留供历史查询。

如需回退，停采并排空队列，隔离升级后新增库与任务记录，先核对未确认任务，再成套还原升级前备份、密钥、配置、程序和套件锁。保留升级后的原始证据供单独复核。回退前已下发的任务不能因还原旧库再提交。现场试点和长稳门槛见[上线手册](atomic-v3.md)。
