# Fabric 原子运维 v3 上线手册

[采集质量、一次性补采、双批次复核与升级回退](collection-recovery.md)

## 一、服务边界

固定批次提供设备事实和规则判定。运维在本地登记已审核文件并单独激活，采集开始时读取审核版本集合，与证据在同一事务落库。查询使用该批次的内容，后续切换激活版本只影响下一次采集。无索引、无审核记录、缺少证明或权限不足时，保留缺口。切勿用当前文件回填历史。

| 契约 | 变更 | 调用方迁移 |
| --- | --- | --- |
| 操作信封 | `gatework.operation.v2` 不变 | 先检查 `status`、`issues` 和 `result_version`，再读取结果 |
| 原有操作 | `object.resolve`、`fact.list`、`relation.list`、`evidence.explain`、`endpoint.attachments`、`segment.inspect`、`vpc.inspect`、`evpn.route`、`nve.peer`、`risk.evaluate`、`risk.list`、`risk.compare`、`diagnose`、`change.preview` 升到结果 v2 | 重新按身份解析对象和证据，丢弃旧游标。地址、主机名互斥，单字段和字段列表互斥，诊断场景与规则互斥 |
| 新增操作 | [目录](atomic-operations.md) 中从 `reference.list` 到 `refresh.one` 共 18 个结果 v1。套件另有 `netops.fabric.compliance` v1 | 只读工具按设备权限展示，预览变更要求 plan，补采要求 collect，独立合规关联要求双方授权 |
| 运行规则与投影 | `fabric.operational.v7` 和投影 6 | 五类容量资源分别核对全部依赖。未结风险按各维度最新失败证据复核。历史策略只读，不能跨策略确认恢复 |
| 参考文档 | Fabric 分层基线 YAML schema 1、意图 YAML schema 2 | 版本在同一环境同一种类下唯一，摘要取原始字节。重新排版也要登记新版本。文档正文仅保存在环境私库 |

### 本机登记、激活和核对

先由运维在审批流程核验文件内容。登记人取本机有效 UID，CLI 保留版本与摘要供审计。登记作为运维确认，软件不代替审核人。下面以 `lab` 为例，替换文件、版本号和回执中的完整摘要。只把明确获准的配置文件存入环境私库和备份。

```sh
fabric reference register --environment lab --kind baseline --version b-001 --file reviewed-baseline.yaml --json
fabric reference register --environment lab --kind intent --version i-001 --file reviewed-intent.yaml --json
fabric reference show --environment lab --kind baseline --version b-001 --json
fabric reference activate --environment lab --kind baseline --version b-001 --digest BASELINE_DIGEST --json
fabric reference activate --environment lab --kind intent --version i-001 --digest INTENT_DIGEST --json
fabric reference list --environment lab --json
```

本机管理命令的输出标识为 `fabric.registry.*`，批次级查询为 `fabric.reference.list`。两个激活动作各自提交。成对切换时先暂停采集，核对两份激活回执后恢复。批次中若只登记了一种依据，只能使用匹配该依据的检查。激活仅选择审核文档，不会更改设备、采集清单、执行策略或 Motor 的审批状态。补采若只选一台设备，新批次不能直接证明整个区域的健康。

## 二、单项检查与排障

通过 `tools/list` 获取当前身份的可用工具。统一紧凑目录直接展示获权的 Fabric 原子工具。HTTP 使用 `/mcp`，stdio 使用默认目录。完整输出结构由操作的 schema 资源提供，规则元数据在 `gatework://fabric/risk-rules`。输入不接收命令文本、本地路径或额外环境覆盖。托管身份的权限以每次调用为准。更换身份、授权范围、筛选条件、批次或页长后重新从第一页查询。

先取 `fabric_collections`，再使用同一身份返回的 ID。以下各行是独立的 `tools/call` 参数。大写占位符来自先前的响应。

```jsonl
{"name":"fabric_reference_list","arguments":{"collection_id":"BATCH"}}
{"name":"fabric_object_resolve","arguments":{"collection_id":"BATCH","region":"dc1","kind":"switch","limit":10}}
{"name":"fabric_baseline_evaluate","arguments":{"collection_id":"BATCH","subject_id":"DEVICE"}}
{"name":"fabric_baseline_explain","arguments":{"collection_id":"BATCH","subject_id":"DEVICE","attribute":"feature.bgp"}}
{"name":"fabric_intent_drift","arguments":{"collection_id":"BATCH","subject_id":"DEVICE"}}
{"name":"fabric_region_evaluate","arguments":{"collection_id":"BATCH","region":"dc1","previous_collection_id":"PREVIOUS","rule_id":"fabric.regression"}}
{"name":"fabric_diagnose","arguments":{"collection_id":"BATCH","subject_id":"DEVICE","scenario":"overlay"}}
{"name":"fabric_evidence_gaps","arguments":{"collection_id":"BATCH","subject_id":"DEVICE"}}
{"name":"fabric_collect_preview","arguments":{"collection_id":"BATCH","subject_id":"DEVICE","dimension":["bgp_evpn","nve_peers"]}}
```

核对预览后，有 collect 授权且确实需要新证据时，才单独调用 `fabric_refresh_one`，参数同上。它包含配置、强制新采集、复核实际设备并发布新批次。检查返回的新 `collection_id`，原始观测时间、缺口和设备身份均需核实。补采失败或取消后先查发布回执，避免重复采集。

| 业务 | 核查顺序 | 禁止据此断言成功的情况 |
| --- | --- | --- |
| 设备基线 | `reference.list` → `baseline.evaluate` → `baseline.explain` → `intent.drift` | 无审核版本、配置与设备身份不符、设置不适用 |
| 多区域 | 每区独立执行 `region.evaluate`，回归显式传前一批次 | 清单不全、隐藏成员、参考版本改变、时钟未推进。相同的 VRF 名或 VNI 不能证明跨区连通 |
| 服务器接入、vPC | `object.resolve` → `endpoint.attachments` → `interface.inspect` → `portchannel.inspect` → `vpc.inspect` | 多候选未消歧、仅有对端学习或远端下一跳、成员与聚合关系变化 |
| VXLAN / EVPN | `segment.inspect`、`evpn.route`、`bgp.peer`、`ospf.neighbor`、`nve.peer`，最后用两个端点 ID 执行 `path.trace` | 运行表缺失、邻接冲突、路由域或转发模式不明 |
| 容量和维护 | `capacity.inspect`、`risk.explain`、`maintenance.assess` | 无资源上限、缺少成员证明、过期或不能证明接管 |
| 变更复验 | `change.preview` → 获权后保存计划 → 人工 CLI 或 Motor 审批执行 → 新批次 → `risk.compare` → `risk.recheck` | 预览、保存和审批分开。只读复验保留历史变化，核销需本地扫描确认 |

用 `risk.recheck` 时传 `before`、`after` 两个评估 ID，以及旧风险的 `rule_id`、`subject_id`。普通响应抽样缺口，`evidence.gaps` 用于分页查完整采集缺口。每页最多 100 条，字节预算可缩短页面。继续条件为存在 `next_cursor`。诊断中的计数只代表当前页。运行判定取自评估档案，按需检查取自 `review`，独立 baseline 的统计来自下述单独查询。不同来源的判定保留原始含义，禁止相互抵消。

基线按区域、角色和设备配置判断适用项。无适用项或审核意图与历史设备身份冲突时返回未知。未公开的特性名以当前身份范围内的引用表示，可直接传给解释工具。空差异还需通过组播和 peer-link 等目标前提验证。区域运行证据采样跨度超过 5 分钟时，不能由这批样本断言维护就绪。

```sh
fabric evidence reference.list --environment lab --collection-id BATCH --json
fabric evidence baseline.evaluate --environment lab --collection-id BATCH --subject-id DEVICE --json
fabric risk explain --environment lab --collection-id BATCH --subject-id OBJECT --rule-id fabric.nve_peer_down --json
netops evidence netops.fabric.compliance --environment lab --fabric-collection-id BATCH --baseline-collection-id BASE --subject-id DEVICE --evaluation-id EVALUATION --json
```

各客户端沿用各自获权身份下的设备引用。独立 Baseline 关联只读已保存结果，核对设备、配置正文、采集时间窗和评估证明，输出两个批次及独立计数。未关联、过期或多版本未指定时保留缺口。MCP 不可登记审核版本、写设备或绕过 Motor 审批。

## 三、升级、准入和回退

1. 停止旧写入端、扫描和补采，核对未决计划与执行回执。用现有备份流程制作一致的私库快照并验证，单独保护身份密钥、审核文件、授权策略和回执。禁止在线只拷贝 SQLite 主文件。
2. 依次构建 NetOps v2、Fabric、netops-cli、net-mcp。每层固定已发布的上游版本，执行独立模块验收并重建套件锁。工作区联验不能证明公开版本已经包含新 API。
3. 按[风险历史迁移步骤](risk-history.md)核对版本，在隔离副本按时间顺序逐批执行 `fabric risk scan --environment lab --collection-id BATCH --rebuild-index --verify-history --json`。核对新旧评估数量、规则摘要、历史留存及未决风险。投影重建不会补写缺失的审核历史。用旧版本只读打开升级前备份复验。
4. 本地登记并激活审核依据，重新采集试点设备。验收授权目录、限权身份、离线重放、故障与恢复、手工交接、取消以及 CLI 与两种 MCP 传输的结果一致性。
5. 现场试点按区域逐步扩大。先选择非关键单机、完整 vPC 对、跨区同名对象、服务器双归属和 spine / leaf 各角色。按实际 NX-OS 版本抽核配置、学习位置、路由和邻接。对照现场人工结论，错判健康、越权、泄露原文或错误销项均立即停止扩量。
6. 建议上线门槛为 1000 台、20 个并发身份，离线检查每次不超过 150 ms，列表和比较 P95 分别不超过 150 和 250 ms，HTTP 常用查询 P95 不超过 300 ms。连续 24 小时执行分页、取消、失联重试、采集与留存轮替，记录延迟分布、堆、goroutine、描述符、SQLite 等待与磁盘水位。要求零错误销项、零越权、无持续增长或无法恢复的阻塞。现场及长稳需单独记录实测，自动回放仅验证测试数据。
7. 回退先停写并封存新增历史、计划、执行回执。仅审核依据有误时，按登记摘要重新激活旧版本并重新采集。涉及投影或二进制时，在独立目录复原升级前私库和匹配的整套版本、配置与密钥，核对未决执行、恢复抽查和授权，再切换服务。保留升级后快照供审计，避免旧写入端打开新版私库。
