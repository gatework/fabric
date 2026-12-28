# 采集、证据和复验迁移

## 先迁移脚本

- 原生 `fabric collect --dry-run --json` 的操作名改为 `fabric.collect.preview`，结果版本保持 1。有效选择器未匹配设备时会得到 `ok` 和空的 `result.targets`，提交前仍应确认目标非空。托管入口保留授权设备引用，不能用原生清单替代授权范围。
- 将依赖默认清单的全量调用改为 `fabric collect --all`。小范围调用用 `--host` 或重复 `--select`。它们与 `--all` 互斥。显式 `--intent` 和 `--configured-members` 继续支持。`--exclude` 单独使用不能确认采集范围。预览可省略确认参数。
- `--dimension` 可重复，接受 `configuration`、`cdp`、`nve_peers`、`nve_vnis`、`bgp_evpn`、`ospf`、`vpc`、`interfaces`、`port_channels`、`macs`、`l2routes`、`mac_ips`。配置始终先读，预览中的 `required` 和 `conditional` 列出必要维度和按配置决定是否执行的维度。省略维度时还会请求 `optional` 中的两条 VRF 补充命令。单条可选命令遭拒会保留回执，连接或预算中断仍会中止采集。
- 默认刷新，`--max-age 5m` 允许复用同一环境、设备、逻辑视图上五分钟内身份已核实的完整命令。只校验所选范围及依赖。沿用原采样时间，失败、缺项和受变更影响的设备需要重新采集。不会把旧批次的成功答案拼到新批次缺失的维度中。
- CLI 和 MCP 复用同一规划器。先检查 `--dry-run --json` 的 `result.targets` 和 `result.plan`，再提交同一范围。MCP 的 `dimension` 是字符串数组。详见 [MCP 操作](mcp-readiness.md)。

Fabric 使用共享文件写入接口导出的计划等文件，首次写入和覆盖时权限均为 `0600`。以前对旧文件授予的组读取权限只对旧副本有效。需要共享时，先核对内容，再通过授权的交付流程提供副本。取消操作保留原文件和原权限。

## 确认提交和交付

管理环境中的 SQLite 批次是发布依据。机器结果中 `committed` 和 `collection_id` 确认是否提交，`devices`、`receipts` 和 `failed` 反映各设备结果。`latest` 表示本次是否更新最新视图。后完成的交付不能把视图指回旧批次。

若命令退出异常且 `committed` 为真，记录批次 ID 并检查 `delivery_failures`。可包含 `manifest`、`latest`、`export` 或 `progress`。先按原 ID 核查成员和回执，再从原批次恢复派生文件。不要仅因导出失败重新下发设备命令。

显式 `--output` 导出在写入最终清单前通过环境库登记引用。类别为 `fabric-export`，所有者为导出批次绝对目录名的 `evidence.DigestString`。清单写入结果不确定时保留保护。删除导出及其所有副本、确认不再引用后，管理程序方可用原三元组调用 `DB.SetHolds(ctx, holds, false)`。旧导出需在启用回收前登记并验证引用。普通环境内批次目录按环境保留策略管理。

## 判断和变更

`topology --region` 和 `--switch` 在读取前限定意图内的设备和相关对端。即使输出只看一台交换机，验证上行冗余时仍可能读取关联的交换机。选择器或授权限制导致证据不足、缺失邻接、运行态采样相差超过五分钟或回退时，不能据此判断全部健康。配置按自身有效期检查。

`check --previous` 使用本次策略重新评估两侧，按设备、规则和对象比较 BGP 会话、前缀数量、NVE 对端和 VNI。只有更新且身份匹配的完整正面证据才能说明恢复。对象消失、规则未运行或回退不能证明恢复。

原有执行归属、审批、租约和写入范围继续生效。执行前在 `data/changes/fabric/observation-boundaries.json` 登记待定设备。写入后，受影响设备的旧采样不可用于当前离线读取或采集复用。固定历史快照仍可审计。使用 `fabric change --verify EXECUTION_ID --json` 独立复验，保存 `verification_id`。复验状态保存在该执行目录的 `verifications/`，不会改写原回执。复验后需要当前观测时另行刷新。

恢复时停止写入，从同一时间点的备份恢复环境数据库、批次、配置、任务、变更和执行目录。对旧版未决变更，先用原始回执复核，完成新采集后再使用当前视图。

## 局部刷新后的查询

用 `netops evidence fabric.current --environment lab --dimension cdp --dimension configuration --json` 逐设备查看各维度最近尝试和可用证据。仅刷新配置后，CDP 仍显示原批次及采样时间。遇到失败要同时查看 `attempt_id`、`member_failure` 和 `fallback`。需要明细时按该维度的 `collection_id` 回放。

环境诊断和 `--max-age` 复用按每台设备最后一次采集检查所需命令。联合读取多台交换机时，不同环境批次、运行态采样相差超过五分钟、过期或失败的证据会使结果标为不完整。仍可单独查看各设备。需要作出联合判断时，在同一批次补采有关设备和维度。相同设备会话名不能替代同一环境批次。回退、设备身份无法核实、会话关闭失败或持久化失败均不能证明问题已恢复。

复验时，单条命令沿用旧值就足以使所属维度的比较结果为 `unknown`。同一设备任一命令出现身份冲突时，其他维度也不能证明问题已恢复。`fabric diff` 在所选范围任一侧有身份冲突时返回 `drifted`，避免把冲突报告成设备新增或移除。仍可用 `--switch` 单查其他可信设备。

分页读取 `fabric.current` 时先省略偏移，后续保持交换机和维度筛选条件不变。将 `result.next_offset` 与 `result.revision` 一并传给下次调用的 `offset` 和 `revision`。遇到 `revision_changed` 时丢弃先前分页，从头读取。固定批次回放不受该分页规则影响。

托管采集的并发数受宿主和配置上限约束。NX-OS 配置和聚合口解析区分 `timeout`、`cancelled` 和 `limit_exceeded`。出现这些问题时，禁止把空表解读为没有邻居、链路或配置。核实原始采样的覆盖范围后再复验。
