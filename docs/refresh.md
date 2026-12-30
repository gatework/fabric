# Fabric 任务补采与复核

以定位终端为例。上次采集缺少 MAC 表时，排障人员可以选择只查一台设备的缺项，或把原任务重新核查一遍。两者采集范围不同。

| 目的 | 先预览 | 明确授权后 | 回执说明 |
| --- | --- | --- | --- |
| 复核原任务 | `fabric.workflow.refresh.preview` | `fabric.workflow.refresh` | 原授权范围内的设备一次采集到同一新批次，按原任务和条件重算 |
| 只补一台设备的证据 | `fabric.collect.preview` | `fabric.refresh.one` | 固定设备、配置及选定维度。回执的 `scope=single_device_only` 不提供整项任务结论 |

## 个人命令行

先读已有证据。无须连接设备。

```sh
fabric workflow locate 192.0.2.10 --environment lab --allow-field ip
```

有缺项时，可复制结果中的补采预览命令。下例中的 `REF` 是任务引用，沿用原批次、目标、区域和筛选条件。需使用同一环境、身份密钥和字段许可。任务引用最多有效 30 分钟。过期后重新查询。

```sh
fabric workflow-refresh --environment lab --allow-field ip --context-ref REF
```

先核对设备数、设备引用和所需维度。预览不采集。也可以显式指定任务、对象和原批次生成预览。

```sh
fabric workflow-refresh locate 192.0.2.10 --environment lab --allow-field ip --collection-id OLD
```

取得授权后，复制预览输出的提交命令。其中 `PREVIEW_REF` 和 `DIGEST` 使用本次预览的值。只有同时提供 `--submit` 和匹配的 `--digest` 才发起只读采集。请勿把预览和提交无条件串联。

```sh
fabric workflow-refresh --environment lab --allow-field ip --context-ref PREVIEW_REF --submit --digest DIGEST
```

使用统一入口时把 `fabric` 换为 `netops fabric`。脚本可追加 `--json`。任务引用不与对象、范围或页大小参数混用。手动回查已知批次可运行下列命令。

```sh
fabric workflow locate 192.0.2.10 --environment lab --allow-field ip --collection-id NEW --previous-collection-id OLD
```

## AI 和托管入口

1. 调用 `fabric.workflow`。结果中的 `review_task_refresh` 指向只读预览，按其 `arguments` 调用 `fabric.workflow.refresh.preview`。
2. 查看 `target_count`、`targets`、`dimensions` 和 `source_collection_id`。确认请求范围，经明确授权后使用预览给出的 `context_ref`、`digest` 调用 `fabric.workflow.refresh`。执行需要采集许可，托管入口还要验证设备读取权限。服务已绑定环境时不传 `environment`。
3. 只使用本次已提交的 `collection_id` 复核。无提交回执、提交结果不唯一、缺少设备、采集失败或证据不完整时，查看 `issue`。系统不自动重试，不从其他批次补齐数据。

MCP 交互一次最多 64 台设备，包含多台设备并命中整份清单的采集会被拒绝。确需按原范围复核时，由具备相应权限的人员在本地 CLI 重新预览和提交。切换身份后须重新建立任务，不能沿用其他调用者的引用或摘要。拆成多次单机补采无法证明同一时段的整网状态。

## 怎样读结果

- `workflow` 是本次核查。核对 `workflow.collection_id` 是否等于外层 `collection_id`，对照批次见 `workflow.verification.previous_collection_id`。
- `comparison=recomputed` 要求对象、授权设备、策略与引用相同，所需的适用证据完整，采样时间均已推进。旧批次缺项、新批次完整时，当前仍可单独判读，`comparison=incomparable` 和 `comparison_reason=previous_incomplete` 表示无法证明历史变化。
- `change_pending` 表示执行未决，先检查原执行回执和复验记录。`change_invalidated` 表示证据采集时间早于或等于变更完成时间。采样时结论可供追溯，当前维护条件需在写入后重新核查。
- 业务复测单列为 `service=not_verified`。设备状态和路径模型不能证明应用已经恢复。
