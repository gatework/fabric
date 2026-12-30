# Fabric 业务流程

## 从准备检修一台 Leaf 开始

网络团队要知道哪些接入会中断、哪些链路能接管、检查结论能否用于今天的维护窗口。先问“LEAF01 检修影响哪些业务”，或在个人终端执行 `fabric impact LEAF01`。需要跨入口复核时，用下表的工作流命令固定已授权范围。示例对象均为演示值。

| 目标 | 明确走工作流的命令 | 首先关注 |
| --- | --- | --- |
| 查区域风险 | `fabric workflow status --region dc1` | 本批设备数、全范围已确认风险与待核数 |
| 找一个终端 | `fabric workflow locate 192.0.2.8 --allow-field ip` | 本地接入、远端学习、转发域和冲突 |
| 核查路径 | `fabric workflow path 192.0.2.8 192.0.2.9 --allow-field ip` | 双向路径、双归分支、断点与未核实环节 |
| 评估检修 | `fabric workflow impact LEAF01 --allow-field hostname,ip,mac` | 单归端口、双归接管条件、观测时间 |
| 查邻接 | `fabric workflow peers --region dc1` | 协议、链路与异常方向 |
| 核查网关 | `fabric workflow gateway --vni 10100` | 网段归属和网关差异 |

使用 `--detail` 展开证据。个人终端的常用短命令在存在本地身份密钥且没有指定其他数据源、专业筛选或脚本格式时可进入同一流程。显式快照与原有 JSON 脚本保留各自契约。新脚本用 `fabric workflow ... --json`，或使用 `netops evidence fabric.workflow --task locate --target 192.0.2.8 --allow-field ip --json`。在 AI 工具目录中查找 `fabric.workflow`，对应工具为 `fabric_workflow`。

工作流使用已部署的私有身份密钥。个人 CLI 读取 `GATEWORK_IDENTITY_KEY_FILE` 或数据库旁的 `.identity-key` 文件。单次指定 `--identity-key-file` 时，跨命令复核需沿用同一密钥。普通查询不会初始化配置、生成密钥或连接设备。仅在已获授权的个人环境使用 `--allow-field`。受管会话由服务端独立核对设备和字段权限。

## 先看结论，再决定下一步

- 首屏展示判断、范围、主要风险和一项建议。没有批次或没有评估记录时显示“未评估”。可用 `netops evidence fabric.collections --limit 5` 查询有权读取的历史批次。
- 检修时同时查看 `sampled_verdict_code` 和 `current_verdict_code`。执行未决时先核对执行回执。历史证据早于或等于设备变更时间时，当前判断转为待核。变更后需采到有效的新证据。
- 默认选择最近的可见批次，并比较最近八批的授权设备清单。批次缩小或同等规模设备更换时保留范围提示。存在历史候选时，`historical_collection_id` 仅供回查。这里无法证明从未采过的设备是否在线。
- 跨区域、设备名称或转发域有多个匹配时，个人交互终端才询问编号。脚本和 MCP 读取 `choose`、`candidates`，携带原批次，把对应的源或目的操作数换为 `source_id` 或 `target_id`。

## 沿用原问题

对象确定后，读取结果中的 `context_ref`。它保留原任务、对象、筛选范围、固定批次和页大小。引用按调用身份、环境和字段权限隔离，最长有效 30 分钟。续查不会延长有效期。授权变化或引用过期时，从原问题重新开始。

```sh
fabric workflow --context-ref REF --allow-field hostname,ip,mac
fabric workflow --context-ref REF --recheck --allow-field hostname,ip,mac
fabric workflow --context-ref REF --access-cursor CURSOR --allow-field hostname,ip,mac
```

直接传引用回看原批次。维护完成后，使用 `--recheck` 在原范围对照最新已有批次，不会联网采集。没有新批次时返回未评估，不能宣称恢复。引用与新的任务条件互斥。每次只使用一种续查参数。CLI 输出可复制的命令，AI 和脚本可直接取 `next_actions` 中的操作和参数，再按当前权限调用。

| 查看内容 | 结果字段 | 续查参数 |
|---|---|---|
| 诊断明细 | `next_cursor` | `--cursor` |
| 检修端口和地址 | `next_access_cursor` | `--access-cursor` |
| 单机补缺建议 | `next_refresh_cursor` | `--refresh-cursor` |

`access_total` 是接入端口数，`access_first` 和 `access_last` 为本页端口序号。每页最多八段。一个端口有多组 VLAN 或地址时，`offset` 从零开始表示分段序号，`more` 表示还有后续分段。IP 和 MAC 独立列出，不能按位置配对。端口数也不能当成服务器数或业务数。

## 证据不足时

只需核对一个缺项时，使用 `fabric.collect.preview` 和经授权的 `fabric.refresh.one`。需要重算原任务时，预览原范围和必要维度，明确授权后再采集。详见[任务补采与复核](refresh.md)。

```sh
fabric workflow-refresh --context-ref REF --allow-field hostname,ip,mac
```

新证据完整、旧批次缺项时，允许报告当前检查结果，同时保留 `verification.comparison=incomparable`。只有两批的对象、成员、版本、观测质量和时间均满足条件，才标记为 `recomputed`。应进一步查看当前判断，重算成功本身不代表风险消失。

## 从接入风险追到业务

按获准字段从 `result.access` 选择需复核的终端。`netops locate 地址` 可核对接入，明确业务两端后用 `netops path 源地址 目的地址`。路径结果中的 `impact` 分项说明接入、地址登记、监控、策略和业务状态。重放历史批次时不借用当前登记。监控需要受管入口的授权、唯一设备与端口绑定以及同期观测。知道服务和快照时，在路径命令中加 `--policy-snapshot 快照摘要 --service tcp/443`。系统按指定方向和查询时间核对该版本的物理防火墙策略。返回允许或拒绝，仅描述所选快照。缺少绑定或业务实测时记录待核，不能凭网络侧通过宣布业务恢复。

## 接入和变更

资源申请默认仅预览。确认正式意图版本、预览摘要、适用的固定快照和幂等键后才能明确保存。详见[七项操作与旧脚本迁移](resource-migration.md)。完整变更先用 `change --plan`，确认后增加 `--save-plan`。AI 可以协助核对范围、生成预览和跟踪复验，设备下发由人工按归属审批执行。详见[计划、交接与复验](change-migration.md)。
