# 变更脚本迁移与复验

## 先预览，再保存

以新增网段为例，先指定同一环境的固定快照和意图文件。预览不保存计划，不登记索引，也不会连接设备。确认范围、风险与波次后，沿用原参数并增加 `--save-plan`。预览和保存分别规划，审阅时以保存回执中的完整摘要为准。

```sh
fabric change --environment lab --plan --snapshot SNAPSHOT_ID --intent intent.yaml
fabric change --environment lab --plan --snapshot SNAPSHOT_ID --intent intent.yaml --save-plan
fabric change --environment lab --show PLAN_ID
```

| 目标 | 参数 | 对应操作 |
|---|---|---|
| 预览完整变更 | `--plan` | `fabric.change.plan_preview`，使用 plan 权限 |
| 保存本地审阅计划 | `--plan --save-plan` | `fabric.change.plan`，使用 plan 和 save 权限 |
| 将启动配置保存规程纳入计划 | 在预览和保存时都增加 `--save-startup` | 上述两种操作的 `save-startup` 参数，实际设备写入在单独获批执行后发生 |
| 生成独立恢复计划 | `--plan --save-plan --live --rollback-from EXECUTION_ID --switch IP` | `fabric.change.rollback_plan`，需要 verify、plan 和 save 权限 |

原 `change --plan --save` 改用 `change --plan --save-plan --save-startup`。旧 `change --save` 会报错。资源命令的 `--save` 仍用于登记本地意图。设备级 VNI 预览仍使用 `fabric.change.preview`。

自动化先检查 `status`、`issues`、`result.saved` 和 `result.handoff`。拒绝规划或无需变更时不生成可执行计划。索引失败时按 `plan_index_pending` 回执的 `repair_route` 修复，不重复规划。计划内的 `plan.save` 只表示设备启动配置保存要求。

## 按归属交接

| 归属 | 处理方式 |
|---|---|
| `cli` | 人工审阅完整摘要、脚本、风险、工单和窗口。由获授权的操作员使用 `change --apply PLAN_ID --confirm PLAN_ID` 确认执行。 |
| `motor` | 本地计划供审阅，交由 Motor 重新规划、审批和执行。 |
| `mixed` | 暂停下发，核对 vPC 两端的归属，按执行方拆分后重新规划。 |
| 未绑定或无法确认 | 暂停下发，核对当前环境与清单后重新规划。 |

AI 的 `fabric.change.apply` 只提供人工审阅入口。保存、审阅或复验都不会自动下发。恢复计划也必须独立审阅和确认。

## 分开核实设备与业务

`change --show EXECUTION_ID` 离线展示原始执行回执及按时间排序的 `verification_history`，支持 `--format markdown`。没有复验回执时历史为空。经授权后使用 `change --verify EXECUTION_ID` 实时只读复验，保留本次 `verification_id`。每次复验独立记录逐台设备的 `verified` 或 `unconfirmed`，原执行结果保持不变。回执摘要、计划、设备或执行标识冲突时停止判读。

| 分项 | 说明 |
|---|---|
| `execution` | 绑定至最初执行回执的状态 |
| `running` | 本次重新读取运行配置并校验 |
| `health` | 本次核实邻接和健康条件 |
| `startup` | 要求保存启动配置时独立重新读取。未要求保存时为 `not_requested` |

若启动配置未能独立验证，即使原保存操作已确认，也保留 `unconfirmed`。历史版本仅记录汇总结论的回执仍能查阅，分项标注为未记录。

设备核验通过后，`service_status` 仍为 `not_verified`。按业务验收流程另行检查端到端连通性和实际应用交易，保留独立的验收依据。

## 维护窗口前重新核对

`impact` 同时返回 `sampled_verdict_code` 和 `current_verdict_code`，`verdict_code` 与当前结论一致。按区域内各命令的采样时间评估，快照导入和回放不会延长有效期。命令观测缺失、超过 15 分钟、时间在未来或运行态采样跨度超过 5 分钟时，采样时的 `ready` 降为 `unknown`。已识别的风险和阻断继续保留。查看 `time_gaps` 后，经授权重新采集并复核。
