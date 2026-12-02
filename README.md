# fabric

多区域 Cisco Nexus VXLAN EVPN Fabric 控制器：采集与检查 fabric，按声明式意图与基线规划配置，分批次安全下发，并支持按已审计划原子回滚。取代 go-vxlan（见 [ADR 0001](docs/adr/0001-replace-go-vxlan.md)）。

## 能做什么

| 能力 | 命令 | 说明 |
|---|---|---|
| 采集 | `fabric collect` | 每台交换机一个目录：running-config 与 11 个 show 命令的原始回显（与现有快照格式兼容） |
| 交换机详情 | `fabric switch show <名称>` | 健康评分、上行/下联与互联明细、OSPF 与 BGP EVPN 会话（按对端名称）、NVE、vPC、聚合、本机发现；长表只列异常，`-v` 显示全部 |
| 变更对比 | `fabric diff --from <旧快照>` | 两次采集之间变了什么：逐台配置变更（按配置块，敏感值遮蔽）与运行状态变化（端口、OSPF、BGP EVPN、NVE、终端迁移） |
| 路径追踪 | `fabric path <源> <目的>` | 两个终端（MAC/IP）间的转发路径：二层桥接 / 三层路由 / 跨 VRF；双向逐跳验证端口、VNI、网关、EVPN 路由与下一跳、NVE 对端、ECMP，指出断点 |
| 维护影响 | `fabric impact <名称>` | 重启/升级/下线前评估：spine 会让哪些 VTEP 失联或失去 EVPN 会话；leaf 的单归终端（端口、描述、IP）与由 vPC 对端接管的双归终端，对端能否承载；结论与维护前步骤 |
| 拓扑 | `fabric topology` | spine–VTEP 拓扑图：两端端口、速率、故障层与原因、冗余与速率对称、vPC 对；`--switch` 画单机邻居树（fabric 互联、vPC peer-link、外部设备、管理网）；`--detail` 列故障两端详情、原因与处置建议；每条互联按 物理 → CDP → 配置 → OSPF 逐层验证 |
| 检查 | `fabric check` | 42 条规则：VNI 配置链、运行状态、vPC/VTEP、安全、跨 VTEP 一致性、意图/基线偏差、相对上次采集的退化 |
| 存量纳管 | `fabric adopt` | 从现网反推意图草稿，分歧列为冲突，不猜测 |
| 基线 | `fabric baseline derive` | 按现网多数值生成黄金配置草稿（默认 → 角色 → 区域 → 区域内角色） |
| 规划 | `fabric change plan` | 意图（+基线）→ 每台交换机有序操作 → 模拟收敛 + 安全检查 → NX-OS 命令与回滚脚本 → 分批 |
| 下发 | `fabric change apply PLAN_ID --confirm PLAN_ID` | 先持久化 checkpoint 回执，再逐行写入并回读。健康检查或启动配置保存失败会停止后续批次。 |
| 回滚 | `fabric change plan rollback EXECUTION_ID --switch IP` | `rollback running-config checkpoint <名> atomic` |
| 互斥与授权 | `--authz`、`--lease-ttl` | 下发与回滚前取跨工具设备租约（与 wireless、firemon 共享）；可选按角色和站点授权，见 `examples/authz.yml` |

所有视图先给结论再给明细，末尾给出下一步命令。`check` 支持 `--switch`、`--severity` 过滤；`status` 列出每台交换机的主要问题。交换机名、区域名与级别支持 Tab 补全（`fabric completion zsh|bash|fish`），补全读取 `--intent` 或 `fabric.yml` 中的意图。

## 日常业务（类似无线控制器的集中管理）

```sh
# 新增分布式网关：所有 VTEP 无差别下发 VLAN + L2VNI + anycast 网关，主机就近接入、本地转发
fabric network add --intent intent.yaml --snapshot snap/ --region dc1 --name db --tenant PROD --gateway 10.10.60.1/24
# 新 leaf 上线（自动分配 loopback、互联 /31、vPC 域），导出 day-0 配置
fabric switch add  --intent intent.yaml --snapshot snap/ --region dc1 --name LEF31 --mgmt 10.0.0.31 --role leaf \
                   --vpc-peer LEF30 --uplink Ethernet1/49=SPN01:Ethernet1/31 --uplink Ethernet1/50=SPN02:Ethernet1/31
fabric switch day0 --intent intent.yaml --name LEF31 -o LEF31.cfg
# 服务器双归 vPC 接入（po/vPC 号自动分配，所需网络自动扩展）
fabric port free   --intent intent.yaml --snapshot snap/ --switch LEF01
fabric port assign --intent intent.yaml --snapshot snap/ --vpc LEF01 --member LEF01:Eth1/10 --member LEF02:Eth1/10 \
                   --profile server-trunk --description DB-01
```

每条命令：校验（意图 + 现网）→ 自动分配 → 更新意图（保留 .bak）→ 只为这次变更生成计划（不夹带存量偏差）→ `fabric change apply` 分批下发。

## 保障与治理

```sh
fabric status   --snapshot snap/ --intent intent.yaml           # 全网健康评分（证据不全显示未知）
fabric locate   10.1.44.23 --snapshot snap/ --intent intent.yaml # 终端在哪台交换机哪个口
fabric topology --snapshot snap/ --intent intent.yaml           # 布线审计 + leaf×spine 矩阵
fabric capacity --snapshot snap/ --intent intent.yaml           # 资源池与单机规模
fabric change plan ... --ticket CHG-123 --reason "新增 DB 网段" --window 22:00-06:00
fabric change apply ID --confirm ID [--ack-risk] [--emergency --emergency-reason ...]
fabric change show EXECUTION_ID --format markdown  # 变更复盘
```

计划自动标注影响（VLAN、租户、端口、vPC、underlay、受影响在线终端）与变更等级（标准/常规/重大）；重大变更逐台下发并需 `--ack-risk`；过期、窗口外、缺工单的计划在连接设备前即被拒绝。

## 快速开始

```sh
export NC_DEVICE_USERNAME=... NC_DEVICE_PASSWORD=...
fabric collect --host 198.51.100.11 --host 198.51.100.12 -o snapshots
fabric adopt  --snapshot snapshots/<批次> -o intent.yaml        # 审阅冲突，改区域名
fabric baseline derive --snapshot snapshots/<批次> --intent intent.yaml -o baseline.yaml
fabric check   --snapshot snapshots/<批次> --intent intent.yaml --baseline baseline.yaml
# 在 intent.yaml 中新增网络后：
fabric change plan --snapshot SNAPSHOT_ID --intent intent.yaml --save
fabric change show PLAN_ID
fabric change apply PLAN_ID --confirm PLAN_ID
fabric change verify EXECUTION_ID
fabric change plan rollback EXECUTION_ID --switch 198.51.100.11
fabric change apply ROLLBACK_PLAN_ID --confirm ROLLBACK_PLAN_ID
```

旧脚本的 `fabric report deploy` 复盘入口已迁至 `fabric change show EXECUTION_ID --format markdown`。执行 ID 由 `change apply` 返回，可用同一 ID 查看逐台结果、健康变化和回滚指引。

恢复原生 checkpoint 时，先用 `fabric change plan rollback EXECUTION_ID --switch IP` 生成恢复计划。请保留原计划、执行记录和 checkpoint 回执，复核会比对交换机身份、配置指纹和变更前的邻接状态。仅在设备上手工创建的 checkpoint 缺少这些证据，需按现场恢复流程处理。

常用文件写进 `~/.gatework/fabric.yml` 后可省略对应参数：`intent`、`baseline`、`policy`、`snapshot`、`known_hosts` 是同名参数的默认值，在 `lab` 环境中，采集批次、计划与执行记录默认写到 `~/.local/share/gatework/environments/lab/tools/fabric/{snapshots,plans,executions}`；凭据放在同目录的 `.env`（0600）。用 `--settings FILE` 指定工具运行设置。省略时按 `$FABRIC_CONFIG` → `./fabric.yml` → `~/.gatework/fabric.yml` 查找，示例见 [examples/fabric.yml](examples/fabric.yml)。

在设置中同时填写 `environment` 和 `snapshot`，日常查询和 `--offline` 就使用该环境里的固定快照。用 `--live` 临时改为实时查询。备份核查单独读取 `backup_snapshot`。

用 `fabric cache import DIR --environment lab` 导入 NX-OS 备份或运行回显。`fabric snapshot list --environment lab` 列出固定快照 ID，`fabric snapshot show ID --environment lab` 显示成员与摘要。

将备份快照目录配置为 `backup_snapshot` 后，运行 `fabric backup` 即可检查备份；`--json`、`--region` 等选项与 `fabric check` 相同。

意图示例见 [testdata/intent.yaml](testdata/intent.yaml)，整体设计见 [docs/design.md](docs/design.md)，术语见 [GLOSSARY.md](GLOSSARY.md)。

## 退出码

`0` 成功；`1` 证据不完整（部分规则未运行或采集失败）；`2` 错误；`3` 存在发现或意图草稿未通过校验；`4` 变更执行结论待复核；`130` 中断。

## 开发

遵循 [gatework Go 工程规范](https://github.com/gatework/go-standards/blob/main/STANDARD.md)，仓库特定约定见 [AGENTS.md](AGENTS.md)。

```sh
make check                                   # 格式、静态分析、架构边界、race 测试、fuzz、漏洞扫描
FABRIC_CORPUS=/path/to/snapshots make corpus # 在私有快照语料上跑闭环（只输出汇总）
```

## 工具运行设置

设备选择、缓存与快照、输出格式和退出码遵循[网络运维 CLI 契约](https://github.com/gatework/netops/blob/v0.18.0/docs/cli-contract.md)。

`fabric settings show --json` 显示配置路径及来源。`fabric settings validate FILE` 校验设置文件的字段与类型。

用 `fabric settings import FILE --dry-run` 预览默认位置，去掉 `--dry-run` 即可导入。默认位置的符号链接引用源文件，配置中的相对路径和相邻凭据继续从源目录读取。重复导入同一文件可直接成功，替换其他已有设置需加 `--replace`。
