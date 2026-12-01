# fabric

多区域 Cisco Nexus VXLAN EVPN Fabric 控制器：采集与检查 fabric，按声明式意图与基线规划配置，分批次安全下发，并支持一键原子回滚。取代 go-vxlan（见 [ADR 0001](docs/adr/0001-replace-go-vxlan.md)）。

查询默认读取 `~/.local/share/gatework/fabric/latest`。运行 `fabric health` 查看已有观测，运行 `fabric health --collect` 先采集再评估。用 `fabric collection status` 查看最近一次完成的采集或导入，即使全部目标失败也可检查其覆盖度、观测时间和失败目标。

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
| 规划 | `fabric deploy plan` | 意图（+基线）→ 每台交换机有序操作 → 模拟收敛 + 安全检查 → NX-OS 命令与回滚脚本 → 分批 |
| 下发 | `fabric deploy` | 以 `fabric deploy apply --plan <目录> --confirm <计划ID>` 执行。checkpoint → 逐行写入 → 回读验证 → 健康门限；任一失败停止后续批次 |
| 回滚 | `fabric rollback plan`、`fabric rollback apply` | `rollback running-config checkpoint <名> atomic` |
| 互斥与授权 | `--authz`、`--lease-ttl` | 下发与回滚前取跨工具设备租约（与 wireless、firemon 共享）；可选按角色和站点授权，见 `examples/authz.yml` |

所有视图先给结论再给明细，末尾给出下一步命令。`check` 支持 `--switch`、`--severity` 过滤；`health` 列出每台交换机的主要问题。交换机名、区域名与级别支持 Tab 补全（`fabric completion zsh|bash|fish`），补全读取 `--intent` 或 `fabric.yml` 中的意图。

## 日常业务（类似无线控制器的集中管理）

```sh
# 新增分布式网关：所有 VTEP 无差别下发 VLAN + L2VNI + anycast 网关，主机就近接入、本地转发
fabric network add apply --intent intent.yaml --snapshot snap/ --region dc1 --name db --tenant PROD --gateway 10.10.60.1/24
# 新 leaf 上线（自动分配 loopback、互联 /31、vPC 域），导出 day-0 配置
fabric switch add apply  --intent intent.yaml --snapshot snap/ --region dc1 --name LEF31 --mgmt 10.0.0.31 --role leaf \
                   --vpc-peer LEF30 --uplink Ethernet1/49=SPN01:Ethernet1/31 --uplink Ethernet1/50=SPN02:Ethernet1/31
fabric switch day0 --intent intent.yaml --name LEF31 -o LEF31.cfg
# 服务器双归 vPC 接入（po/vPC 号自动分配，所需网络自动扩展）
fabric port free   --intent intent.yaml --snapshot snap/ --switch LEF01
fabric port assign apply --intent intent.yaml --snapshot snap/ --vpc LEF01 --member LEF01:Eth1/10 --member LEF02:Eth1/10 \
                   --profile server-trunk --description DB-01
```

每个意图操作都支持 `plan` 预览和 `apply` 更新本地意图。例如 `fabric network add plan` 展示候选变更，`fabric network add apply` 保存意图及其备份，并为受影响的交换机生成计划。用 `fabric deploy apply` 单独执行设备下发。

## 保障与治理

```sh
fabric health   --snapshot snap/ --intent intent.yaml           # 全网健康评分（证据不全显示未知）
fabric health   --collect --intent intent.yaml --json --quiet   # 在线采集，输出健康数据与本批回执
fabric locate   10.1.44.23 --snapshot snap/ --intent intent.yaml # 终端在哪台交换机哪个口
fabric topology --snapshot snap/ --intent intent.yaml           # 布线审计 + leaf×spine 矩阵
fabric capacity --snapshot snap/ --intent intent.yaml           # 资源池与单机规模
fabric deploy plan ... --ticket CHG-123 --reason "新增 DB 网段" --window 22:00-06:00
fabric deploy apply --plan DIR --confirm ID [--ack-risk] [--emergency --emergency-reason ...]
fabric report deploy --journal executions/<批次> --format markdown  # 变更复盘
```

计划自动标注影响（VLAN、租户、端口、vPC、underlay、受影响在线终端）与变更等级（标准/常规/重大）；重大变更逐台下发并需 `--ack-risk`；过期、窗口外、缺工单的计划在连接设备前即被拒绝。

## 快速开始

```sh
export NC_DEVICE_USERNAME=... NC_DEVICE_PASSWORD=...
fabric collect --select 198.51.100.11 --select 198.51.100.12
fabric adopt  -o intent.yaml        # 审阅冲突，改区域名
fabric baseline derive --intent intent.yaml -o baseline.yaml
fabric check   --intent intent.yaml --baseline baseline.yaml
# 在 intent.yaml 中新增网络后：
fabric deploy plan --intent intent.yaml -o plans
fabric deploy plan --plan plans/<计划目录>                          # 预览
fabric deploy apply --plan plans/<计划目录> --confirm <计划ID>
```

`collect` 使用意图中的交换机清单。`--select` 和 `--exclude` 对采集、本地查询和批次比较使用同一组选项。两者都可重复，支持名称、管理地址、网段、地址范围、厂家、型号、站点、角色和标签。排除优先。例如 `fabric health --select "site=dc1,role=leaf" --exclude "label:maintenance=yes"` 检查 dc1 中未标记维护的叶交换机，配合 `--collect` 时只连接这些设备。标签来自意图的 `switches[].labels` 或采集回执。`health --collect --max-age 10m` 可复用经过完整性校验、所有适用维度均完整且在十分钟内的观测。复用还会比对批次环境、设备 ID、平台及逻辑视图。缺少身份回执的旧快照可以离线查看，再次采集时会重新读取。设备拒绝命令、会话中断或证据损坏时，结果标出失败和受影响的维度。依赖选区外交换机的健康指标显示为未知。

命名环境可以先运行 `fabric cache import DIR --environment lab` 导入设备回显，再用 `fabric health --environment lab` 或 `fabric check --environment lab --offline` 读取相同清单中的已存证据。环境缺少回显时，结果标出缺失设备。显式 `--collect` 或兼容参数 `--live` 才连接设备。

文本采集在 stderr 输出并发、进度和耗时，在 stdout 输出一次采集目录。`--parallel 16` 覆盖设置项 `parallel`。`--collection-dir DIR` 指定批次根目录。按 Ctrl+C 后输出一次数量汇总。自动化可用 `--json --quiet`，其中 `result` 是领域结果。带采集的查询在 `freshness.collection.devices` 中给出设备、命令、维度、观测时间、证据来源和落盘回执。`freshness.path` 是可重放的批次路径。

常用文件写进 `~/.gatework/fabric.yml` 后可省略对应参数：`intent`、`baseline`、`policy`、`snapshot`、`known_hosts` 是同名参数的默认值，`collection_dir` 可覆盖本工具的采集目录。配置与运行状态放在同一批次，默认通过 `~/.local/share/gatework/fabric/latest` 读取。每次正常结束且有可读设备回显时更新此入口，设备范围与本次采集目标一致。`GATEWORK_COLLECTIONS_DIR` 可更改公共根目录。计划与执行记录分别保存在 `~/.local/share/gatework/fabric/{plans,executions}`；凭据放在设置文件旁的 `.env`（0600）。用 `--settings FILE` 指定工具运行设置。省略时按 `$FABRIC_CONFIG` → `./fabric.yml` → `~/.gatework/fabric.yml` 查找，示例见 [examples/fabric.yml](examples/fabric.yml)。

用 `fabric snapshot import <目录>` 导入 NX-OS 配置备份或逐设备的运行态快照。对于命令快照，导入会核验文件字节数与摘要，并保留每条命令的原始时间和失败回执。它使用公共备份清单与文件校验器，将原始观测时间写入快照。最新导入批次可用 `fabric check` 检查。查看指定历史批次可用 `fabric check --snapshot <批次目录>`。配置备份仅能提供配置维度的证据。

`fabric diff --from <旧快照> --environment lab` 用该环境中已保存的配置与旧快照逐设备比较，`--select` 和 `--exclude` 同时限定两侧的范围。

意图示例见 [testdata/intent.yaml](testdata/intent.yaml)，整体设计见 [docs/design.md](docs/design.md)，术语见 [GLOSSARY.md](GLOSSARY.md)。

## 退出码

`0` 表示报告完成。`1` 表示执行失败或证据不完整。`2` 表示用法或配置有误。`check` 和 `health` 接受显式阈值，例如 `--fail-on high`。证据完整且有发现达到阈值时返回 `3`。中断返回 `130`。

## 开发

遵循 [gatework Go 工程规范](https://github.com/gatework/go-standards/blob/main/STANDARD.md)，仓库特定约定见 [AGENTS.md](AGENTS.md)。

```sh
make check                                   # 格式、静态分析、架构边界、race 测试、fuzz、漏洞扫描
FABRIC_CORPUS=/path/to/snapshots make corpus # 在私有快照语料上跑闭环（只输出汇总）
```

## 工具运行设置

`fabric settings show --json` 显示配置路径及来源。`fabric settings validate FILE` 校验设置文件的字段与类型。

用 `fabric settings import FILE --dry-run` 预览默认位置，去掉 `--dry-run` 即可导入。默认位置的符号链接引用源文件，配置中的相对路径和相邻凭据继续从源目录读取。重复导入同一文件可直接成功，替换其他已有设置需加 `--replace`。
