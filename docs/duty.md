# VXLAN Fabric 值班手册

先确认工单涉及的环境、Fabric 和租户。只有 IP 或 MAC 时，先在一个环境的全部 Fabric 中找候选，再按区域和转发域缩小范围。接入位置确定后，分别检查两端路径、邻接、网关和目标路由。记录未核实的部分，避免把某一层正常当作业务已恢复。

## 选范围和证据

下例用已有的 `lab` 环境，地址和名称均为示例。请替换为工单值。可将开头的 `fabric` 换成 `netops fabric`。普通查询默认离线，示例显式使用 `--offline` 标明读取边界。

```sh
export GATEWORK_ENVIRONMENT=lab
fabric status --offline
fabric locate 10.10.100.22 --offline
fabric locate 10.10.100.22 --fabric dc1 --vrf PROD --detail --offline
```

- **环境**决定使用哪套清单和本地数据。省略 `--fabric` 只搜索当前环境、当前证据源及所选设备范围，不跨环境。
- **Fabric** 对应意图里的一个 Region。`--fabric dc1` 与 `--region dc1` 等价，同传时必须一致。没有意图时，优先使用清单的 `site`，缺失时可能按管理地址前缀推断。推断结果需核对。路由点查按设备的 `site` 筛选，部署时请让它与 Region 同名。
- **证据源**可选已导入的 `--snapshot` 快照 ID，或给 `locate`、`path`、`peers`、`gateway` 指定 `--collection` 采集批次 ID。固定批次使用当批成员和绑定意图，不能与 `--snapshot`、`--intent` 或 `--live` 合用。交接时优先固定批次，避免两人看到不同时间的结果。下文 `$BATCH` 取自 Fabric 采集回执的 `collection_id`。

## 跨班次核对学习记录

在 NetOps 中运行 `netops diagnose endpoint 10.10.100.22 --collection fabric="$BATCH" --json`，检查 `replay.fabric_learning` 中的区域、VRF、VLAN、VNI、观测区间和本地、远端、对端学习表项数。再用 `fabric locate 10.10.100.22 --collection "$BATCH" --detail --json` 核对相同范围的分组。总览可能因时效或覆盖不足显示不完整，分组仍会保留历史冲突。不要把表项数量当作设备数量。部分覆盖和截断时应缩小范围复核，接入端口与业务可用性需另取证。

## 从终端追到端口

```sh
fabric locate 0050.56ab.cdef --fabric dc1 --vni 10100 --detail --offline
fabric locate 10.10.100.22 --collection "$BATCH" --detail --json
fabric path 10.10.100.22 10.10.110.33 --fabric dc1 --src-vrf PROD --dst-vrf PROD --offline
fabric path 10.10.100.22 10.20.100.33 --src-fabric dc1 --dst-fabric dc2 --offline
```

看总状态和绑定表覆盖率，再看每组的 MAC-IP 绑定、L2RIB 和本地 MAC 观测。优先按 VRF 和 VNI 区分租户及二层网段。`--vlan` 只适合限定本地 VLAN，同一 VNI 在不同设备上可能使用不同 VLAN。

| 观测 | 值班动作 |
|---|---|
| 本地学习或 vPC 双归 | 核对本地接口、聚合和 vPC 两端。经 peer-link 学到的记录不能单独证明接入端口。 |
| 仅远端学习 | 沿 VTEP 归属查对应设备的本地表和 NVE 邻接。 |
| 多域命中或冲突 | 不同 Fabric 或 VRF 可以重复使用地址。先缩小范围，再核实同域多 MAC、地址迁移和采样时间。 |
| 未观测到或待核 | 检查缺测设备、绑定表及时间。即使表完整，未命中也不能证明终端已关机。 |

`path` 对照两端接入、分段、网关及隧道证据，分别检查去程和回程。跨 Fabric 可定位两端，缺少域间转发证据时需另查边界路由。模型通过不能证明实际报文到达或具体 ECMP 选路。

## 排除邻接和分布式网关风险

```sh
fabric peers --fabric dc1 --layer underlay --issues --offline
fabric peers --fabric dc1 --protocol ospf --peer SPN01 --detail --offline
fabric peers --fabric dc1 --layer overlay --issues --offline
fabric peers --fabric dc1 --protocol nve --failures-only --offline
fabric gateway --fabric dc1 --vrf PROD --vni 10100 --issues --offline
fabric gateway --fabric dc1 --collection "$BATCH" --detail --json
```

1. **Underlay** 先看物理端口、CDP 和互联配置，再看 OSPF。对声明的链路核实双方接口、进程、VRF、Router ID、邻居地址及 FULL 状态。单向正常仍需检查反向。用 `--switch` 只读一台时可能缺对端证据。
2. **Overlay** 用 `--protocol bgp` 查 BGP EVPN 会话，按角色检查前缀。用 `nve` 查隧道对端与 VNI 状态，用 `vpc` 查双归。无底层设计时，已观测的邻居不能证明所有预期会话都齐全。
3. **分布式网关** 按声明的部署成员核对 SVI 地址、VRF、Anycast、网关 MAC、L2/L3 VNI 及运行状态。`--vni` 选择二层 VNI。受管网络按声明值筛选，可找出实际配置错放的成员。没有意图时比较同域同 VNI 的观测，差异需与设计核对。纯配置备份无法确认 SVI 或 VNI 已上线。

`--issues` 显示异常、观测差异和缺证，`--failures-only` 仅显示确认异常，两者互斥。两者都保留范围总计和退出码。若总览待核且已有失败，先处置已确认的失败，再补齐缺测项。空明细不能单独作为放行依据。

## 核对 IPv4 最佳路由

```sh
fabric route 10.20.30.40 --offline
fabric route 10.20.30.40 --fabric dc1 --switch LEF01 --vrf PROD --detail --offline
fabric collect route 10.20.30.40 --fabric dc1 --switch LEF01 --vrf PROD --dry-run
```

`route` 仅查本地，按设备、视图、VRF 和原目标 IP 查看最近一次点查。即使两个目标落在同一前缀，也要分别取证。没有点查记录、回显残缺或证据过期时，当前结论待核。设备明确报告无路由、下一跳为丢弃，以及只命中默认路由是三种不同情况。

预览不连接设备。核对唯一的 NX-OS 目标、VRF 和两项读取内容。默认路由域也需显式写 `--vrf default`。**仅在已授权读取运行配置及该目标路由时**，由操作员在 CLI 单独执行以下命令。去掉 `--dry-run` 会立即连接设备。

```sh
fabric collect route 10.20.30.40 --fabric dc1 --switch LEF01 --vrf PROD --json
```

将点查回执的 `collection_id` 赋给 `POINT`，按原地址复查。该批次独立保存，不替代常规 Fabric 运行态批次，不参与风险扫描。

```sh
fabric route 10.20.30.40 --vrf PROD --collection "$POINT" --detail
```

结果只覆盖 IPv4 RIB 中该目标的最佳前缀和活动下一跳。需另核验硬件 FIB、EVPN 前缀来源及实际转发。

## 给脚本与 MCP 交接

`locate --json` 保留原有结构，`locate --detail --json` 使用分组结构 `fabric.locate.detail.v1`。日常查询退出码 0 表示命令完成，可能只有观测。1 表示运行错误或结果不完整，2 表示参数或配置错误，3 表示有发现。脚本同时检查状态、缺证及明细。

四个固定批次动作均只读。MCP 使用服务端授予的环境、设备和字段权限。以下工具名适用于开放对应能力的目录。

| CLI 子命令 | MCP 工具 | 传入字段 |
|---|---|---|
| `evidence endpoint.lookup` | `fabric_endpoint_lookup` | `collection_id`，已授权的 `ip` 或 `mac` 二选一，可按 `region`、`vrf`、`vni`、`vlan` 缩小范围 |
| `evidence peers.inspect` | `fabric_peers_inspect` | `collection_id`，可选 `region` 或设备 `subject_id` |
| `evidence gateway.inspect` | `fabric_gateway_inspect` | `collection_id`，可选 `region`、`vrf`、`vni`、`vlan` |
| `evidence route.lookup` | `fabric_route_lookup` | 点查 `collection_id`、原目标 `ip`、`vrf`，可选 `region` |

本地 `evidence` 命令需已有环境身份密钥，或显式指定 `--identity-key-file`。只按授权开放所需字段。以下示例假设允许使用 IP。

```sh
fabric evidence endpoint.lookup --collection-id "$BATCH" --region dc1 --ip 10.10.100.22 --allow-field ip --limit 10 --json
fabric evidence route.lookup --collection-id "$POINT" --ip 10.20.30.40 --vrf PROD --allow-field ip --json
```

先读 `review` 的全范围结论，再读当前页 `rows`、`gaps` 和 `evidence`。若有 `next_cursor`，同一调用者保留原条件并传入 `cursor` 续读。缺权限或缺证时记录限制，交由有权人员复核。四项工具均不启动补采、不改配置、不核销风险。

## 结束工单前

- 核对采样时间。默认 MAC、MAC-IP 可复用 30 分钟，其他运行态 120 分钟，运行配置 48 小时。常规 CLI 查询以环境显式配置为准。运行表采样跨度超过 5 分钟时，重新核对同时段证据。历史批次结论只描述当时的观测。
- 普通路由查询、固定批次点查和证据回查共用环境运行态有效期，项目默认 2 小时。旧式独立环境文件未填写 `runtime_ttl` 时沿用配置窗口，建议显式填写 `runtime_ttl: 2h`。过期的未命中和丢弃记录仍供回看，不能确认当前故障。
- 在工单中留下环境、区域、VRF、目标、设备、批次 ID、采样时间、确认异常及待核项。复核后再决定是否恢复业务。
- 当前风险核销要求必要证据在 15 分钟内，并按各维度超过本次未结风险的有效失败时间。`risk compare` 和 `risk recheck` 仅供复核。写入扫描结论及核销见[风险归档与恢复](risk-history.md)。
