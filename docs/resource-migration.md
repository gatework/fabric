# 资源申请与旧脚本迁移

## 哪些调用会改变行为

以下规则同时适用于独立的 `fabric` 和 `netops fabric`。旧脚本只观察退出码可能把预览误当成提交。升级时应先停用旧的写入步骤，迁移后在临时意图副本上核对预览、首次保存和原请求重试。

| 操作 | 省略保存参数 | 明确保存 |
|---|---|---|
| `network add`、`network remove` | 返回拟增删网络、影响范围和预判结果 | 更新正式意图，有设备变更时生成计划 |
| `tenant add` | 返回 VRF 及分配结果 | 登记 VRF |
| `switch add`、`switch remove` | 预览设备、地址与互联变化 | 登记或移除设备 |
| `port release` | 展示回收对象。指定任一成员会涉及整个逻辑聚合 | 更新端口归属 |
| `assign` | 返回接线、逐设备命令和推荐依据 | 登记接线，按需生成本地计划 |

七项操作均保留 `--dry-run`，不能与 `--save` 同用。即使传 `--dry-run=false`，也须显式指定 `--save` 才能保存。不带 `--save` 却指定 `--revision`、`--confirm` 或幂等键会报错。受管环境中可用草稿预览，保存时应选择所在环境配置目录内的正式意图，并用该文件重新预览。

所有保存均须传 `--save --revision SHA256 --confirm PREVIEW_DIGEST`，其中 SHA256 来自预览的 `result.revision`，PREVIEW_DIGEST 来自 `result.preview_digest`。前者校验原始意图文件，后者校验环境、目标文件、原始版本、快照、申请参数、接线表解析内容、分配结果、设备计划、执行归属和变更窗口。摘要不包含重算时的创建时间，也不授予设备操作权限。命令行 JSON 模式及非交互调用必须提供非空 `--idempotency-key`，最长 160 字节。交互终端和受管 MCP 允许用固定请求生成键。调用方可提供自己的唯一业务申请号，避免在不同申请中重复使用。只要原文发生变化，即使仅增加一行注释，也需重新预览和核准。

## 把预览和提交分为两个步骤

下例使用 Bash 与 jq。示例假设已选择正确的环境和正式意图，存在一个名为 PROD 的网络，且已配置运行快照。按实际部署选用 `fabric` 或 `netops fabric`。预览与保存必须使用相同入口、环境、意图和业务参数。

```bash
set -euo pipefail
request=(fabric assign --server APP01 --network PROD --dual)
"${request[@]}" --json > preview.json
jq -e '.status == "ok" and .result.dry_run and (.result.saved == false)
       and .result.recommendation.state == "selected"
       and .result.handoff.action == "preview" and .result.preview_digest' preview.json
jq '.result | {revision, preview_digest, snapshot, recommendation, wiring, commands, handoff}' preview.json
```

审阅接线及配置命令后，使用获准的原申请参数和预览回执保存。脚本应保留失败回执供核对。

```bash
set -euo pipefail
request=(fabric assign --server APP01 --network PROD --dual)
rev=$(jq -er '.result.revision' preview.json)
confirm=$(jq -er '.result.preview_digest' preview.json)
snapshot=$(jq -er '.result.snapshot' preview.json)
request_id=CHG-001-APP01-01
if ! "${request[@]}" --save --revision "$rev" --confirm "$confirm" --snapshot "$snapshot" \
     --idempotency-key "$request_id" --json > receipt.json
then
  jq '.result, .issues' receipt.json >&2
  exit 1
fi
jq -e --arg digest "$confirm" '.status == "ok" and .result.committed and .result.saved
       and .result.confirmed and .result.preview_digest == $digest
       and ((.result.plan_id == null) or .result.indexed)' receipt.json
jq '.result | {request_id, preview_digest, confirmed, intent_digest, plan_id, handoff, replayed}' receipt.json
```

其余六项操作也采用这两步。将请求替换为原资源命令，预览检查 `result.changes`、`result.refused` 和 `result.unobserved`。只有使用快照时才有 `result.snapshot`，应在保存时沿用它。单纯保存意图不代表设备状态已核实。

## 怎样判断推荐是否可用

- `--network` 匹配意图中的网络名。重名时先用 `--region`、`--tenant`、`--vlan` 限定网络。租户名不会自动解释为网络名。
- 按网络推荐时，`--profile` 指向目标区域的接入模板。模板声明的 VLAN 集合必须与所选单一网络一致，端口模式、MTU 和边缘端口设置不得冲突。`profile_not_found` 表示未找到模板，`profile_conflict` 表示配置矛盾。多网络接入请用接线表。
- `--dual` 选择已登记的 vPC 对。可用 `--vpc-domain` 指定组，或用 `--switch` 限定其中一个成员。单归省略 `--dual`。使用 `--plane` 时要求设备 `labels.plane` 精确匹配。双归两端的平面标签须一致。
- 每端检查配置身份、网络落点、VLAN 与 VNI、接口状态、MAC 和聚合证据。双归再检查 vPC 健康、对端身份和共用聚合编号。自动推荐不扩网，不接管在用端口。同一台设备按接口自然顺序选择首个已确认空闲的物理口。
- `result.recommendation.state` 为 `network_ambiguous` 或 `targets_ambiguous` 时，核对 `networks` 或 `candidates` 并缩小范围。`network_not_found` 表示没有匹配声明。`no_eligible_target` 时核对各端的 `reason` 和 `excluded`。意图预留、已配置、未确认空闲、聚合成员或独立链路状态缺失、观测不完整分别计数。以上情况均不会保存。
- 没有运行快照或观测不全时，`candidates[].targets[]` 按 `switch` 列出 `missing_dimensions`。先核对可用的现存快照。确需补采时，先预览范围并取得授权，限定所列设备与缺失维度，补齐后用新快照重新预览。推荐本身不发起采集。
- 推荐选口、`--port auto`、`--member 设备:auto` 和文件中的自动选口在保存时都须显式提供原始 `--snapshot`。改用新快照或修改接线表后应重新预览、核准并使用新申请键。需要显式接管或扩网时，改用逐口申请或接线表，单独核实身份和授权范围。

## 按回执交接与恢复

保存仅修改本地文件。预览里的 `plan.id`、命令片段和退出码均不能证明计划已发布。首次保存核对 `result.committed`、`saved`、`confirmed`、`preview_digest` 和 `intent_digest`，有 `plan_id` 时还应核对 `indexed`。以 `result.handoff.action` 选择后续步骤。

| 结果 | 后续处理 |
|---|---|
| `preview`、`blocked` | 尚未提交。先审阅或排除阻塞 |
| `intent_only` | 只登记意图。新设备可单独导出 day-0，取得运行证据后再规划 |
| `unchanged` | 已核验的设备符合申请，无需下发 |
| `cli_review` | 本地授权操作员按计划 ID 审阅风险、审批和窗口，再决定是否执行 |
| `motor_review` | 转 Motor 重新规划、审批并执行。禁止在本地下发 |
| `owner_unconfirmed` | 有设备变更的申请禁止保存。核对清单和 vPC 两端归属，按执行方拆分后重新预览 |
| `preview_again` | `preview_changed` 表示申请、证据或规划结果发生变化。此次未保存，请重新预览、核准并使用新的申请键 |
| `receipt_only` | 原请求的历史回执。以保存请求 ID 关联首次结果，执行前另查有效计划 |

网络超时且未知提交状态时，在同一身份和环境中使用原键及完全相同的参数重试。重放回执的 `replayed` 为真，可能只有提交凭据。相同键更换参数会失败。外层 `request_id` 是本次调用标识，内层 `result.request_id` 才是保存请求标识。若返回 `intent_changed`，先核对当前意图和上次保存结果。若 `do_not_retry` 为真或已提交但发布、索引未完成，停止重复保存，保留本地意图、相邻的 `.bak`、`.save-*.json` 和计划目录，由本地操作员核对回执中的 `repair_route` 并执行 `fabric intent repair`。

## 工件与 MCP

`adopt`、`baseline derive`、`template` 和 `switch day0` 省略输出路径时，文本模式打印草稿，JSON 模式返回 `preview`、`bytes`、`digest`、`dry_run=true` 与 `saved=false`。明确指定 `--output FILE` 才写出工件。接线模板默认 YAML，导出 Excel 须指定 `.xlsx`。选择独立的输出路径，不能覆盖已选意图、备份、设置、策略或基线。工件导出不会自动登记正式意图。

MCP 继续以七个只读操作预览，使用对应的 `.save` 操作保存，需具备 `plan+save` 授权。沿用原业务参数和快照，将 `result.revision` 传给 `revision`，将 `result.preview_digest` 传给 `confirm`。恢复旧脚本前应对未提交的申请重新预览，已提交的旧申请先按历史回执核对。保存使用所选环境的正式意图，不能通过传入草稿引用更换目的文件。已有工件导出操作仍以受控相对引用交付。AI 侧只查询、预览、按授权保存本地申请和审阅回执，设备变更仍由人工负责。

资源 `--save` 表示登记本地意图。对于 `change --plan`，保存计划使用 `--save-plan`，要求后续执行时保存设备启动配置使用 `--save-startup`。
