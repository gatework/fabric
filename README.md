# fabric

从[按对象诊断、检修影响与证据复核](docs/workflows.md)开始。接入和变更脚本升级前请核对[资源保存迁移](docs/resource-migration.md)和[计划保存迁移](docs/change-migration.md)。

值班复核使用 `fabric review --fabric west --before "$OLD" --after "$NEW" --json` 或 MCP `fabric_review`。核对同区域、设备和意图的邻接与网关。双归部分路径异常按冗余降级处理。来源不足时保留待核，比较不核销风险，也不能证明端到端恢复。

[多 Fabric 值班手册](docs/duty.md)覆盖终端定位、路径、邻接、分布式网关、IPv4 点查及 MCP 交接。

固定批次的 AI 运维入口见[原子操作目录](docs/atomic-operations.md)与[审核登记、版本迁移及回退](docs/atomic-v3.md)。

## Gatework 目录布局 v4

默认根目录为 `~/.gatework`，主配置为 `gatework.yml`，可用绝对路径 `GATEWORK_HOME` 更换整个根目录。首次安装可执行 `netops settings init --environment lab`。已有旧版配置时，先停写并核对未决执行，运行 `netops settings migrate --from-config ~/.gatework --dry-run --json` 预览，单独归档旧目录后再全新初始化。历史只用原工具只读查阅，凭据单独交付，缓存重新采集。

以下路径相对 `environments/<环境>/`。共享配置在 `config/environment.yml`，本模块设置在 `config/fabric.yml`。选择环境使用 `--environment lab` 或 `GATEWORK_ENVIRONMENT=lab`。设置文件及其策略、清单等引用须保留在当前环境的 `config/`。相对路径按所在文件解析，私密凭据另存 `secrets/`。以下涉及保存意图的示例假定当前目录是 `$GATEWORK_HOME/environments/lab/config/fabric` 且已选中 `lab` 环境。

执行 `netops settings paths --module fabric --environment lab --json` 核对位置。可选诊断日志保存到 `logs/fabric/`，与业务证据分开保留。变更计划保存在 `data/changes/fabric/plans/`，执行摘要与附件保存在 `data/changes/fabric/attempts/<执行 ID>/`。

多区域 Cisco Nexus VXLAN EVPN Fabric 控制器。支持采集、巡检、意图与基线规划、逐波下发，以及经独立审阅的单机 checkpoint 恢复。取代 go-vxlan（见 [ADR 0001](docs/adr/0001-replace-go-vxlan.md)）。

[本轮工程审查与验收](docs/vxlan-engineering.md) · [迁移到 NetOps v2](docs/migration-v2.md) · [MCP 操作、权限与固定批次示例](docs/mcp-readiness.md)

## 能做什么

| 能力 | 命令 | 说明 |
|---|---|---|
| 采集 | `fabric collect --all` | 逐台保存验证过的配置和按需读取的运行态回显，分别报告快照合并和批次发布结果 |
| 交换机详情 | `fabric switch show <名称>` | 健康评分、上行/下联与互联明细、OSPF 与 BGP EVPN 会话（按对端名称）、NVE、vPC、聚合、本机发现；长表只列异常，`-v` 显示全部 |
| 变更对比 | `fabric diff --from <旧快照>` | 两次采集之间变了什么：逐台配置变更（按配置块，敏感值遮蔽）与运行状态变化（端口、OSPF、BGP EVPN、NVE、终端迁移） |
| 路径追踪 | `fabric path <源> <目的>` | 两个终端（MAC/IP）间的转发路径：二层桥接 / 三层路由 / 跨 VRF；双向逐跳验证端口、VNI、网关、EVPN 路由与下一跳、NVE 对端、ECMP，指出断点 |
| 维护影响 | `fabric impact <名称>` | 重启/升级/下线前评估：spine 会让哪些 VTEP 失联或失去 EVPN 会话；leaf 的单归终端（端口、描述、IP）与由 vPC 对端接管的双归终端，对端能否承载。分别显示采样时和当前结论 |
| 拓扑 | `fabric topology` | 无意图时默认绘制双 Spine 母线图，标出端口、vPC 配对与不对称上行，其他邻居按树展示。`--all` 附问题和端口表。无可用邻居表时按同一 `/30` 或 `/31` 的配置推断连接，上行数量不对称仅提示核实。提供意图时展示 spine–VTEP 拓扑图：两端端口、速率、故障层与原因、冗余与速率对称、vPC 对；`--switch` 画单机邻居树（fabric 互联、vPC peer-link、外部设备、管理网）；`--detail` 列故障两端详情、原因与处置建议；每条互联按 物理 → LLDP/CDP → 配置 → OSPF 逐层验证 |
| 检查 | `fabric check` | 42 条规则：VNI 配置链、运行状态、vPC/VTEP、安全、跨 VTEP 一致性、意图/基线偏差、相对上次采集的退化 |
| 存量纳管 | `fabric adopt` | 从现网反推意图草稿，分歧列为冲突，不猜测 |
| 基线 | `fabric baseline derive` | 按现网多数值生成黄金配置草稿（默认 → 角色 → 区域 → 区域内角色） |
| 规划 | `fabric change --plan` | 离线预览命令、风险与波次，增加 `--save-plan` 才生成可审阅的本地计划 |
| 下发 | `fabric change --apply PLAN_ID --confirm PLAN_ID` | 先持久化 checkpoint 回执，再逐行写入并回读。健康检查或启动配置保存失败会停止后续批次。 |
| 恢复规划 | `fabric change --plan --save-plan --live --rollback-from EXECUTION_ID --switch IP` | 授权实时只读回查并保存独立恢复计划，执行前须再次审阅 |
| 互斥与授权 | `--authz`、`--lease-ttl` | 下发与回滚前取跨工具设备租约（与 wireless、firemon 共享）；可选按角色和站点授权，见 `examples/authz.yml` |

所有视图先给结论再给明细，末尾给出下一步命令。`check` 支持 `--switch`、`--severity` 过滤；`status` 列出每台交换机的主要问题。交换机名、区域名与级别支持 Tab 补全（`fabric completion zsh|bash|fish`），补全读取 `--intent` 或 `fabric.yml` 中的意图。

## 变更边界

新意图使用 schema 2。租户和网络必须声明 `placement`。历史文件先运行 `fabric intent migrate --file intent.v1.yml --no-settings > intent.v2.yml`，人工核对范围后再使用。独立 CLI 执行要求设备属于当前环境清单，执行方为 `cli`，计划绑定同环境的固定快照。Motor 托管设备在 Motor 内重新规划审批。未绑定、归属冲突和混合批次只能分析或预览。详情见[迁移步骤](docs/migration-v2.md)。

## 日常变更

本地意图保存操作要求文件位于当前环境的 `config/` 下。以下示例假定已进入该目录，并已选择环境。

```sh
# 预览新增分布式网关。可用 --switch 限定承载范围
fabric network add --intent intent.yaml --snapshot SNAPSHOT_ID --region dc1 --name db --tenant PROD --gateway 10.10.60.1/24
# 预览新 leaf 上线（自动分配 loopback、互联 /31、vPC 域）
fabric switch add  --intent intent.yaml --snapshot SNAPSHOT_ID --region dc1 --name LEF31 --mgmt 10.0.0.31 --role leaf \
                   --vpc-peer LEF30 --uplink Ethernet1/49=SPN01:Ethernet1/31 --uplink Ethernet1/50=SPN02:Ethernet1/31
# 按预览回执保存新设备后，方可用正式意图导出它的 day-0 配置
fabric switch day0 --intent intent.yaml --name LEF31 -o LEF31.cfg
# 预览服务器双归 vPC 接入，按双方证据自动分配聚合号
fabric port free   --intent intent.yaml --snapshot SNAPSHOT_ID --switch LEF01
fabric assign      --intent intent.yaml --snapshot SNAPSHOT_ID --member LEF01:Eth1/10 --member LEF02:Eth1/10 \
                   --profile server-trunk --description DB-01
```

`network add/remove`、`tenant add`、`switch add/remove`、`port release` 和 `assign` 默认只预览，保留 `--dry-run`。正式保存需在原申请上加 `--save --revision SHA256 --confirm PREVIEW_DIGEST`。两个摘要分别取自预览回执的 `revision` 与 `preview_digest`。执行归属混合或未绑定时，有设备变更的申请须先拆分或补齐归属再预览。JSON 或非交互调用还要指定 `--idempotency-key REQUEST_ID`。按预览结果固定 `--snapshot SNAPSHOT_ID`，尤其是自动选口。保存会保留 `.bak`，不会连接设备。请按回执中的 `handoff` 交接给相应执行方。见[脚本迁移与回执核验](docs/resource-migration.md)。

## 保障与治理

```sh
fabric status   --snapshot SNAPSHOT_ID --intent intent.yaml           # 全网健康评分（证据不全显示未知）
fabric locate   10.1.44.23 --snapshot SNAPSHOT_ID --intent intent.yaml # 终端在哪台交换机哪个口
fabric topology --snapshot SNAPSHOT_ID --intent intent.yaml           # 布线审计 + leaf×spine 矩阵
fabric capacity --snapshot SNAPSHOT_ID --intent intent.yaml           # 资源池与单机规模
fabric change --plan --snapshot SNAPSHOT_ID --intent intent.yaml --save-plan --ticket CHG-123 --reason "新增 DB 网段" --window 22:00-06:00
fabric change --show ID
fabric change --apply ID --confirm ID [--ack-risk] [--emergency --emergency-reason ...]
fabric change --show EXECUTION_ID --format markdown  # 变更复盘
```

计划自动标注影响（VLAN、租户、端口、vPC、underlay、受影响在线终端）与变更等级（标准/常规/重大）；重大变更逐台下发并需 `--ack-risk`；执行前核对有效期和窗口。使用 `--require-ticket` 时还会检查工单。

## 自动化调用

运行 `bin/fabric commands` 查看功能分组，用 `bin/fabric <命令> --help` 查看参数。查询默认显示文本摘要。原来依赖 `parse`、`evidence`、`risk`、`reference` 默认输出 JSON 的脚本，请显式加 `--json` 或 `--format json`。持续运行的 `risk schedule` 需配合 `--once` 才能输出单次结果。

```sh
bin/fabric commands --json | jq '.result.commands[] | select(.runnable) | .path'
bin/fabric parse --file vendors/nxos/testdata/leaf.cfg --json | jq '.result.hostname'
bin/fabric topology --offline --json > topology.json
```

**短命令脚本迁移**　个人终端的 `status`、`locate`、`path`、`impact`、`peers`、`gateway` 在可自动选择授权批次时，文本和 JSON 均使用 `fabric.workflow`。固定旧结构可用 `--direct --json`。运行 `fabric evidence collections` 查看授权批次，使用 `fabric workflow --collection-id ID --json` 固定来源。

单次调用的标准输出为一份 `gatework.operation.v2` 文档。诊断信息写入标准错误，脚本请分开读取。按 `operation` 和 `result_version` 选择业务结果，先检查 `status`、`issues` 和退出码，再读 `result`。`capacity` 汇总存在不完整设备、`port free` 存在缺证或邻居冲突的候选口时，均保留已有结果并返回 `partial`（退出码 1）。固定快照状态未知或缺少应采成员时，`fabric status` 文本和 JSON 均返回 1，仍可包含部分数据。无意图的拓扑同样返回 1，区域内的 `neighbors` 来自邻居表，`configured_links` 仅为无可用邻居表时按配置推断的端口对，不能证明链路已通或冗余达标。

导出和补全命令默认保留可重定向的原始文件内容。指定 `--json` 后，补全脚本位于 `result.script`，基线、意图草稿和模板分别位于 `result.baseline`、`result.intent` 和 `result.template`，是否落盘看 `result.saved`。

MCP 的设备下发仅提供人工交接。格式 4 计划绑定环境、清单版本、执行方、固定证据、业务变化和保存规程，执行回执区分设备肯定应答与启动配置核验。旧计划需要重新生成并审批。

## 快速开始

```sh
export NC_DEVICE_USERNAME=... NC_DEVICE_PASSWORD=...
export GATEWORK_ENVIRONMENT=lab
# 先配置 lab 环境及清单。导入的回显可用于分析，执行前还需核对清单和身份
# 导入已有采集目录，在回执中取得 SNAPSHOT_ID
fabric cache import ./captures --environment lab
fabric adopt  --snapshot SNAPSHOT_ID -o intent.yaml        # 审阅冲突，改区域名
fabric baseline derive --snapshot SNAPSHOT_ID --intent intent.yaml -o baseline.yaml
fabric check   --snapshot SNAPSHOT_ID --intent intent.yaml --baseline baseline.yaml
# 在 intent.yaml 中新增网络后：
fabric change --plan --snapshot SNAPSHOT_ID --intent intent.yaml
fabric change --plan --snapshot SNAPSHOT_ID --intent intent.yaml --save-plan
fabric change --show PLAN_ID
# 以下执行示例仅适用于已绑定固定证据、归属 cli 且通过人工审阅的设备
fabric change --apply PLAN_ID --confirm PLAN_ID
fabric change --verify EXECUTION_ID  # 明确授权实时只读复验
fabric change --show EXECUTION_ID    # 离线查看原执行与复验历史，业务需独立复测
# 仅在需要恢复且获准实时回查时生成新计划
fabric change --plan --save-plan --live --rollback-from EXECUTION_ID --switch 198.51.100.11
# 独立审阅恢复计划和原始 checkpoint 后，再决定是否恢复
fabric change --show ROLLBACK_PLAN_ID
fabric change --apply ROLLBACK_PLAN_ID --confirm ROLLBACK_PLAN_ID
```

详见[变更参数迁移、执行归属与复验](docs/change-migration.md)。

从 v0.15.0 迁移脚本时，在 `change` 后为动作名加上 `--`。每次只选择一个动作。普通计划和 checkpoint 恢复计划都需要先审阅，再使用同一个 `--apply PLAN_ID --confirm PLAN_ID` 入口执行。

旧脚本的 `fabric report deploy` 复盘入口已迁至 `fabric change --show EXECUTION_ID --format markdown`。执行 ID 由 `change --apply` 返回，可用同一 ID 查看逐台结果、健康变化和回滚指引。

执行配置变更时，连接器核对设备提示符与预期主机名。受管环境同时校验清单 ID、管理地址、平台和逻辑视图。执行前应确保清单主机名可与设备提示符匹配。每次写入前复查变更窗口、环境清单和授权。若发生变更或撤权，请根据执行回执复核已完成的命令，再决定如何恢复。

使用 `--authz` 时，vPC 两端都在计划中的变更要求双方均有 `view` 和 `deploy` 权限。只读依赖的未变更对端只需 `view`。每波启动和写入前重新检查。若缺少必要权限，本波停止，后续波次跳过。

对 `change --plan --save-plan --save-startup` 生成的计划，运行配置已经满足时，Fabric 在同一只读会话内核对运行配置和启动配置。只有设备身份、保存规程和配置指纹均匹配才继续，且不会再次发送保存命令。独立核验通过时，`save_receipt.startup_verified` 为真，`attempted`、`sent`、`confirmed` 均为假。设备不支持读取、输出缺失或指纹不匹配时，结果为 `save_failed` 并停止后续波次。保留执行 ID 并用 `change --verify EXECUTION_ID` 只读复核。复核无法替代跳过设备的执行。

`change --show EXECUTION_ID` 和 `change --verify EXECUTION_ID` 都按设备检查执行汇总与独立账本。出现冲突时保留原始文件、账本和 checkpoint 回执，停止自动化处理并人工核对。

恢复原生 checkpoint 时，先用 `fabric change --plan --save-plan --live --rollback-from EXECUTION_ID --switch IP` 生成恢复计划。请保留原计划、执行记录和 checkpoint 回执，复核会比对交换机身份、配置指纹和变更前的邻接状态。仅在设备上手工创建的 checkpoint 缺少这些证据，需按现场恢复流程处理。

在 [fabric.yml](examples/fabric.yml) 配置 `intent`、`baseline`、`policy`、`snapshot` 和 `known_hosts`。用环境配置的 `env_file: ../secrets/devices.env` 引用凭据。采集批次写入 `data/collections/fabric/batches/`，已发布视图为相邻的 `latest`。显式 `collect --output DIR` 另存导出副本。变更记录在 `data/changes/fabric/`，其中 `plans/` 保存计划。移除旧版的 `snapshots`、`plans` 和 `journal` 目录设置。

选定环境并在模块配置中填写 `snapshot`，日常查询和 `--offline` 就使用该环境里的固定快照。用 `--live` 临时改为实时查询。备份核查单独读取 `backup_snapshot`。

用 `fabric cache import DIR --environment lab` 导入 NX-OS 备份或运行回显。`fabric snapshot list --environment lab` 列出固定快照 ID，`fabric snapshot show ID --environment lab` 显示成员与摘要。

将已导入的备份快照 ID 配置为 `backup_snapshot` 后，运行 `fabric backup` 即可检查备份；`--json`、`--region` 等选项与 `fabric check` 相同。

固定快照支持按清单属性、意图中的 `labels` 和主机别名选择设备。例如，`fabric diff --from OLD_ID --snapshot NEW_ID --select label:rack=blue` 对两份快照使用同一选择条件。

### 按设备和维度采集

先用 `--dry-run` 查看 `result.targets` 和 `result.plan`，再按已授权范围执行。只有确实要采集全部设备时才用 `--all`。省略 `--dimension` 会请求所有适用维度与可选 VRF 信息。

```sh
fabric collect --environment lab --all --dry-run --json
fabric collect --environment lab --select 192.0.2.11 --select 192.0.2.12 --dimension bgp_evpn --dimension interfaces --dry-run --json
fabric collect --environment lab --select 192.0.2.11 --dimension configuration --json
```

自动化脚本应同时检查 `committed`、`collection_id`、`failed` 和 `delivery_failures`。详见[采集与复验迁移说明](docs/observation-migration.md)和 [MCP 操作说明](docs/mcp-readiness.md)。

独立运行 `fabric collect` 时，连接和回显预留额度按最终并发数配置。上游限制仍然生效，变更、定时任务和服务调用保留原有共享限制。

`check`、`backup` 和 `status` 可用 `--fail-on high` 在高危及以上发现时返回 3，证据不完整时优先返回 1。`--severity` 控制检查报告显示的级别。采集并发由环境的 `collect.modules.fabric.parallel` 覆盖根默认值。命令行 `--parallel` 可临时调整，仍受共享上限和宿主限制。用 `fabric collect --all --kind runtime --dry-run --json` 查看计划及运行配置依赖。`fabric collect --all --max-age 5m` 可复用同一环境、设备和逻辑视图上完整且未超过五分钟的已存观测；缺少有效观测时才采集该设备。默认重新采集。环境开启按需复用时，运行态默认有效 2 小时，配置默认有效 48 小时，MAC 与 MAC/IP 表默认有效 30 分钟。整批依赖取最短有效期。`fabric diff --environment lab --from SNAPSHOT_ID` 用旧快照与环境已存观测比较，使用 `--snapshot CURRENT_ID` 可固定两端。联机检查的 `--region`、`--switch` 在建立会话前限制目标。每次采集的输出目录包含 `collection.json`，记录各目标的完成状态。

`fabric collect --all --json` 返回 `result.collection_id`。私有环境库按设备保存 `gatework.observation.v2`，供 SWTele 按该 ID 读取。投影记录每个维度对应的原始命令序号和观察时间，保留缺失、失败以及配置已确认该功能未启用的区别。重复命令以最后一次响应为准。公开位置索引与私有投影复用同一次解码。

新采集使用 Fabric 私有投影 6 和规则 `fabric.operational.v7`。旧库保留原判定和原 ID，重建只在已核验的副本上逐批显式执行。详见[风险历史与重建步骤](docs/risk-history.md)。`risk compare` 保留两批之间的变化，另按后一批之前的历史核对恢复条件。只有 `risk scan` 能核销风险。各项恢复证据都要在 15 分钟内，且分别晚于本次未结风险对应的最新失败。该门槛独立于缓存复用时长。缺少依据时保持待核。

按 IP 查找终端时，同区域同 VRF 的多 MAC 宣告会报告冲突，跨 VRF 复用请限定查询范围。双归还要求同一桥域、两端 vPC 成员和活动 VLAN 均可核实。虚拟 peer-link 的两个端点须互为源和目的，配置逻辑口时还要看到唯一匹配的 Up 行。

意图示例见 [testdata/intent.yaml](testdata/intent.yaml)，整体设计见 [docs/design.md](docs/design.md)，术语见 [GLOSSARY.md](GLOSSARY.md)。

## 服务器端口快速分配

`assign` 默认从运行快照预览布线和每台设备的配置差异。按网络名推荐时，`--dual` 要求已登记的 vPC 对，两端都须有可用端口。多个候选可用时，用 `--region`、`--tenant`、`--vlan`、`--plane`、`--switch` 或 `--vpc-domain` 缩小范围。选定 `--plane` 时，设备的 `labels.plane` 必须与指定值一致。也可直接指定端口。单口默认 access，同一台交换机的聚合成员组成 port-channel，跨两台交换机的成员须属于已登记的 vPC 对。

```sh
fabric assign --server APP01 --network PROD --dual
fabric assign --switch LEAF01 --port Eth1/10 --vlans 100
fabric assign --switch LEAF01 --port auto --vlans 100 --server app01 --link mgmt
fabric assign --member LEAF01:Eth1/10,LEAF01:Eth1/11 --mode trunk --vlans 100,200
fabric assign --member LEAF01:Eth1/10,LEAF02:Eth1/10 --mode trunk --vlans 100,200
```

从已有配置取样时用 `template --list` 查看样式编号、样本数及限制。可重复指定参考物理口、聚合口或样式编号，每个选择在模板中生成一组待填接线。默认读取设置中的 `backup_snapshot`，未配置时使用 `snapshot`，显式 `--snapshot` 优先。

```sh
fabric template --list
fabric template --reference LEAF01:Po20 --reference LEAF01:Po30 --reference OOB01:Eth1/5 -o servers.xlsx
fabric template --style STYLE -o servers.yaml
fabric assign --file servers.xlsx
fabric assign --file servers.xlsx --snapshot SNAPSHOT_ID --save --revision SHA256 --confirm PREVIEW_DIGEST --idempotency-key REQUEST_ID --json
```

例如，一台服务器可用三组接线覆盖四个平面。Excel 的“接入”表填写服务器、组名、平面、VLAN 和端口策略；“成员”表将组关联到网卡、交换机和端口。YAML 使用同一个模型。

| 接线组 | 平面填写示例 | 接入方式 | 成员 |
|---|---|---|---|
| shared | 业务=100;管理=200 | vPC trunk，允许 100、200 | 两台 leaf 各一根 |
| storage | 存储 | vPC access，VLAN 300 | 两台 leaf 各一根 |
| bmc | 带外 | access，VLAN 400 | `oob` 角色的交换机一根 |

默认要求每个目标交换机已具备申请的 VLAN。迁移旧的 `port assign` 脚本时改用 `assign`，双归关系从 `--member` 和意图中的 vPC 对推导。需要同时扩展网络时，预览和保存都要显式传 `--extend-networks`。此选项也适用于 `--file`，不会随接线单保存。

扩展限于本区域已声明且原来只在其他 VTEP 上承载的网络。检查 JSON 的 `.result.extensions`，逐条确认交换机、VLAN 与 VNI。已有配置冲突、意图原本已覆盖却缺失的网络、全 VLAN trunk、带外交换机缺少的 VLAN 都不能借此补建。先单独处理这些差异，再重新采集。

`port free` 的 `available` 为真才可作为空闲口候选。端口可按布线单指定，或填 `auto` 根据完整配置、接口、MAC、聚合及邻居证据推荐。缺少两种邻居表或目标口邻居冲突时，手工指定也不能放行。已有连接须填写预期 MAC 或邻居。MAC 须由该端口动态学习，邻居须由该端口的 LLDP 或 CDP 记录证实。聚合号还会与两端适用的运行表核对。基础设施与 L3VNI 使用的 VLAN 不能分给服务器。样板中的全 VLAN trunk 需要显式确认，未能表达的设置在模板中逐项列出。CLI 的 `--file` 与直接描述接线的参数互斥。

整批通过配置模拟与命令回验后，显式保存可更新本地意图及其 `.bak`，并将需要变更的布线、逐设备脚本和波次固化到计划。以 `.result.saved`、`.result.committed` 和可选的 `.result.plan_id` 核验保存结果。若有计划，先按 `.result.handoff` 审阅和交接。执行由获授权的人工操作员或 Motor 负责。写入前须重新核对配置指纹和实际端口占用。

规划和下发会同时校验管理地址与 running-config 中的主机名。设备清单的 `name` 是布线单使用的名称。如果交换机具有另一个已知主机名，可在该设备的意图中显式声明，例如 `aliases: [leaf01-legacy]`。别名按大小写无关比较，在同一份意图内必须唯一。

若设备配置已满足申请，保存仅登记本地接线意图，回执中的 `handoff.action` 为 `unchanged`，无需下发。

## 退出码

`0` 成功；`1` 证据不完整（部分规则未运行或采集失败）；`2` 错误；`3` 存在发现或意图草稿未通过校验；`4` 变更执行结论待复核；`130` 中断。

## 开发

遵循 [gatework Go 工程规范](https://github.com/gatework/go-standards/blob/main/STANDARD.md)，仓库特定约定见 [AGENTS.md](AGENTS.md)。

```sh
make check-integration                       # 联调同级 netops、expect、netparse、net-connector 工作树
make check                                   # 格式、静态分析、架构边界、race 测试、fuzz、漏洞扫描
FABRIC_CORPUS=/path/to/snapshots make corpus # 在私有快照语料上跑闭环（只输出汇总）
```

跨仓接口、接入迁移和旧计划处理见 [ADR 0016](docs/adr/0016-domain-and-review.md)。联调通过后仍须使用发布版本依赖通过 `make check`。

## 工具运行设置

设备选择、缓存与快照、输出格式和退出码遵循[网络运维 CLI 契约](https://github.com/gatework/netops/blob/v2.4.0/docs/cli-contract.md)。

`fabric settings show --json` 显示配置路径及来源。`fabric settings validate FILE` 校验设置文件的字段与类型。

用 `fabric settings import FILE --dry-run` 预览默认位置，去掉 `--dry-run` 即可导入。默认位置的符号链接引用源文件，配置中的相对路径和相邻凭据继续从源目录读取。重复导入同一文件可直接成功，替换其他已有设置需加 `--replace`。

## 在固定批次中重建观测

使用统一 CLI 的 `netops evidence fabric.reproject --environment lab --collection-id ID --device-key KEY --json`，或调用完整 MCP 目录的 `fabric_reproject`。从同一领域的成员页取得设备键。可查询 `segments`（默认）、`bindings`、`peers`。通过 `table` 选择表，使用 `limit` 和 `offset` 分页。

本次查询在内存中从逐命令证明重新解析，不覆盖已保存的私有投影。结果包含解析契约 `fabric.observation/1` 及可核对的原观测引用。请同时查看缺口。证据不足时，空行集不能证明设备没有对应对象。新采集必须另行调用 `fabric.refresh` 并给出 `select`。
