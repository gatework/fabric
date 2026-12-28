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

`quality.lineage=verified` 需要子批次绑定原批次和已认领的任务。手工指定的历史批次显示 `manual` 和缺口。两个批次都按历史设备分别鉴权。`commands_recovered` 仅表示同一设备的原命令在更晚的采集中全部取得有效响应。补采未覆盖的候选仍保留缺口。核销风险另需同策略、同对象、有效期内且证明齐全的新正向观测。跨批次查看最新状态会保留不完整提示。

| 现场现象 | 判定与操作 |
| --- | --- |
| 虚拟 peer-link | 必须核对显式配置、唯一逻辑聚合口、域和运行状态。物理模式仍核对成员。缺证不放行维护 |
| 成员 `down*` | 单列本地冗余降级，保留成员、经对端转发与一致性适用性。无审核接入意图时端到端影响待核验。普通 Down 和实际一致性失败单独报告 |
| 空聚合表 | 需要已执行成功的查询和匹配配置，且无聚合口、成员或 vPC 依赖。缺命令、拒绝、损坏或冲突仍未知 |
| L2 VNI 为 `Down [UC]` | 保留 Down 和未绑定 VLAN 的事实，不虚构 VLAN。NVE 对端缺失、显式 Down 和缺证分开统计 |
| 端口容量 | 使用量为链路 up 加预留，分别列出 up、预留、确认空闲和未知数。预留口不能直接回收，未知口不能计为空闲 |
| 无审核意图 | `topology --offline` 只报告可见 CDP 实测邻接，预期拓扑未知。未获权邻居隐藏身份，不能据此认定错接或冗余达标 |

### 迁移和回退

候选 v3 的诊断投影和冻结规则升为第 4 版。先停止发布任务并做 SQLite 一致性备份，连同独立身份密钥、配置和任务状态保存在受限目录。先在副本上按时间顺序逐批执行 `fabric risk scan --environment lab --collection-id ID --rebuild-index --verify-history --json`。核对历史评估、批次成员和异常分布，刷新客户端契约与游标。重建独占写入，按副本实测预留 WAL 空间和维护窗口。仅获授权的本地运维可重建。

如需回退，停采并排空队列，隔离升级后新增库与任务记录，先核对未确认任务，再成套还原升级前备份、密钥、配置、程序和套件锁。保留升级后的原始证据供单独复核。回退前已下发的任务不能因还原旧库再提交。现场试点和长稳门槛见[上线手册](atomic-v3.md)。
