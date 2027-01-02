# bin/fabric 命令执行与交互审查

2027-01-02 在隔离目录中检查本地构建。使用合成配置、固定快照、批次和路由回执。未连接设备，未运行设备下发、真实补采或持续调度。

## 结论

命令目录有 104 个入口，包含根命令和分组。逐一检查文本帮助、两种 JSON 帮助和两种错误参数调用，共 520 次。91 个可执行入口各选择一条业务路径运行。下表记录主轮的 JSON 状态，每个入口只计一次，补测写在备注里。

- 52 个返回 `ok`，9 个返回 `findings`，29 个返回 `partial`。
- 1 个返回 `failed`。先取消预览，再提交同一任务，验证拒绝执行。未测试实际连接设备的成功路径。
- 所有主轮结果均可解析为单份 `gatework.operation.v2` 文档。程序能返回结果与设备健康是两个不同结论。

## 默认交互与复测

1. **同一查询使用同一来源。** 已逐个比对六个日常短命令的文本、`--json` 和 `--format json`。在合成环境中三者选择相同批次并返回相同退出码。沿用旧 JSON 结构的脚本须加 `--direct`。固定快照的 `status` 缺证时统一退出 1。
2. **下一步能直接执行。** `evidence collections` 支持按区域查找、翻页及结构化输出。已验证跨区域和未授权批次不能作为游标。巡检翻页保留范围，切换到明细时从首页开始。
3. **先看结论，再看证据。** 状态与巡检按设备展示问题，工作流合并同类缺证。无可用邻接的大量设备在非双 Spine 图中合并计数，`--detail` 展开。邻居查询优先采用可用 LLDP，保留 CDP 回退和单独筛选。旧索引没有单独的 LLDP 历史列，无法证明同协议可比时不宣称恢复。
4. **变更保留显式操作。** 对比基准、备份快照、已审批计划和设备变更仍由操作者选择。巡检和工作流只读取已有证据。

## 逐项记录

| 子命令 | 退出码 | JSON 状态 | 场景或限制 |
|---|---:|---|---|
| `adopt` | 3 | `findings` | 返回草稿和冲突，草稿未通过校验 |
| `assign` | 1 | `partial` | 旧快照没有邻居表，未选口、未保存。完整证据另用合成测试验证 |
| `backup` | 1 | `partial` | 固定备份快照，部分规则缺证 |
| `baseline derive` | 0 | `ok` | 仅预览生成内容 |
| `cache import` | 0 | `ok` | 仅向临时环境导入三台合成设备的回显 |
| `cache status` | 0 | `ok` | 离线查询 |
| `capacity` | 1 | `partial` | 旧快照中部分端口缺少邻居证据，空闲数不含待核口 |
| `change` | 1 | `partial` | --plan，部分预期设备未观测，plan_refused |
| `check` | 1 | `partial` | 部分检查缺证，不能判定健康 |
| `collect` | 0 | `ok` | --all --dry-run，核对设备和并发限制 |
| `collect retry-cancel` | 1 | `partial` | 取消未提交的预览，任务状态 cancelled |
| `collect retry-preview` | 0 | `ok` | 合成中断批次，预览两台设备 |
| `collect retry-status` | 0 | `ok` | 读取预览生成的任务 ID |
| `collect retry-submit` | 1 | `failed` | 取消后用原摘要提交，按预期拒绝，retry_cancelled |
| `collect route` | 0 | `ok` | --dry-run，核对单机、VRF、地址 |
| `commands` | 0 | `ok` | 离线查询 |
| `completion` | 0 | `ok` | Bash 脚本封装 |
| `diff` | 0 | `ok` | 同一快照对照，验证无变化路径 |
| `evidence baseline.evaluate` | 1 | `partial` | 批次未绑定基线，补测已绑定基线返回 findings |
| `evidence baseline.explain` | 1 | `partial` | 批次未绑定基线，补测已绑定基线返回 ok |
| `evidence bgp.peer` | 0 | `ok` | 离线查询 |
| `evidence capacity.inspect` | 0 | `ok` | 离线查询 |
| `evidence change.preview` | 1 | `partial` | 首轮不具备两个设备，补测双设备返回 ready |
| `evidence collection.quality` | 1 | `partial` | 批次命令不完整 |
| `evidence collections` | 0 | `ok` | 按完成时间列出授权批次，补测按区域翻页 |
| `evidence diagnose` | 3 | `findings` | 合成批次存在已确认异常 |
| `evidence endpoint.attachments` | 0 | `ok` | 离线查询 |
| `evidence endpoint.lookup` | 0 | `ok` | 离线查询 |
| `evidence evpn.route` | 0 | `ok` | 离线查询 |
| `evidence explain` | 0 | `ok` | 离线查询 |
| `evidence fact.list` | 0 | `ok` | 离线查询 |
| `evidence gaps` | 0 | `ok` | 离线查询 |
| `evidence gateway.inspect` | 0 | `ok` | 离线查询 |
| `evidence intent.drift` | 1 | `partial` | 批次未绑定意图，补测已绑定意图返回 ok |
| `evidence interface.inspect` | 0 | `ok` | 离线查询 |
| `evidence maintenance.assess` | 1 | `partial` | 补测绑定意图后，维护条件仍待核 |
| `evidence nve.peer` | 0 | `ok` | 离线查询 |
| `evidence object.resolve` | 0 | `ok` | 离线查询 |
| `evidence ospf.neighbor` | 0 | `ok` | 离线查询 |
| `evidence path.trace` | 1 | `partial` | 补测绑定意图和端点 ID 后，端点仍待核 |
| `evidence peers.inspect` | 3 | `findings` | 合成批次存在已确认异常 |
| `evidence portchannel.inspect` | 0 | `ok` | 离线查询 |
| `evidence reference.list` | 1 | `partial` | 批次没有固定引用，补测已绑定引用返回 ok |
| `evidence region.evaluate` | 1 | `partial` | 补测绑定意图后返回 findings，缺前次批次 |
| `evidence relation.list` | 0 | `ok` | 离线查询 |
| `evidence retry.review` | 1 | `partial` | 两个独立批次不能证明补采关系 |
| `evidence route.lookup` | 1 | `partial` | 合成路由回执已过期，保留历史结果 |
| `evidence route.receipts` | 1 | `partial` | 合成路由回执已过期，保留历史结果 |
| `evidence segment.inspect` | 0 | `ok` | 离线查询 |
| `evidence vpc.inspect` | 0 | `ok` | 离线查询 |
| `gateway` | 1 | `partial` | 关联证据不完整 |
| `impact` | 1 | `partial` | 维护影响待核 |
| `intent migrate` | 0 | `ok` | 使用 schema 1 样本，核对迁移结果 |
| `intent repair` | 0 | `ok` | 临时配置目录中核对原文件备份和新版本摘要，未恢复设备计划 |
| `locate` | 1 | `partial` | 缺少完整端点证据 |
| `network add` | 0 | `ok` | 仅预览资源变更 |
| `network remove` | 0 | `ok` | 仅预览资源变更 |
| `parse` | 0 | `ok` | 合成 Leaf 配置 |
| `path` | 1 | `partial` | 端点证据不完整，提示分别定位 |
| `patrol` | 1 | `partial` | 缺少两次可比较的常规巡检 |
| `peers` | 1 | `partial` | 关联证据不完整 |
| `port free` | 1 | `partial` | 旧快照缺邻居表，5 个端口待核，0 个可直接分配 |
| `port release` | 0 | `ok` | 仅预览资源变更 |
| `reference activate` | 0 | `ok` | 用登记摘要激活临时版本 |
| `reference list` | 0 | `ok` | 离线查询 |
| `reference register` | 0 | `ok` | 在临时库登记合成意图 |
| `reference show` | 0 | `ok` | 离线查询 |
| `review` | 1 | `partial` | 缺少两次可比较的常规巡检 |
| `risk compare` | 3 | `findings` | 合成批次存在已确认异常 |
| `risk evaluate` | 3 | `findings` | 合成批次存在已确认异常 |
| `risk explain` | 3 | `findings` | 合成批次存在已确认异常 |
| `risk list` | 3 | `findings` | 合成批次存在已确认异常 |
| `risk recheck` | 3 | `findings` | 合成批次存在已确认异常 |
| `risk scan` | 0 | `ok` | 仅向临时环境写入评估 |
| `risk schedule` | 0 | `ok` | --once，单次离线扫描 |
| `route` | 1 | `partial` | 合成路由回执已过期，保留历史结果 |
| `settings import` | 0 | `ok` | --dry-run 校验候选文件 |
| `settings show` | 0 | `ok` | 离线查询 |
| `settings validate` | 0 | `ok` | 校验当前环境设置 |
| `snapshot list` | 0 | `ok` | 离线查询 |
| `snapshot show` | 0 | `ok` | 使用导入回执的快照 ID |
| `status` | 1 | `partial` | 固定快照，设备评分未知 |
| `switch add` | 0 | `ok` | 仅预览资源变更 |
| `switch day0` | 0 | `ok` | 仅预览生成内容 |
| `switch remove` | 0 | `ok` | 仅预览资源变更 |
| `switch show` | 0 | `ok` | 离线查询 |
| `template` | 0 | `ok` | 仅预览生成内容 |
| `tenant add` | 0 | `ok` | 仅预览资源变更 |
| `topology` | 1 | `partial` | 无意图，返回示意，冗余待核 |
| `workflow` | 3 | `findings` | 读取固定批次的 status 任务，另测省略任务名 |
| `workflow-refresh` | 0 | `ok` | 只预览补采范围 |
