# 系统与环境兼容性矩阵 (`docs/compatibility.md`)

> **诚实兼容性声明**：以下矩阵严格区分“经真实内核/容器环境实测验证”、“架构级兼容支持”与“需要特定物理硬件验证”的场景，绝不未经验证宣称 100% 无条件兼容。

## 1. OpenWrt 发行版与版本兼容性

| 系统版本 | 默认防火墙后端 | LuCI 架构 | 软件包格式 | 支持状态 | 验证方式与备注 |
|---|---|---|---|---|---|
| OpenWrt 21.02 | Firewall3 (`iptables` + `ip6tables` + `ipset`) | LuCI JS (`luci-base`) | `.ipk` | **支持** | 已通过 `iptables` + `ip6tables` + `ipset` 隔离网络命名空间抓包实测 |
| OpenWrt 22.03 | Firewall4 (`nftables`) | LuCI JS | `.ipk` | **完整支持（推荐）** | `table inet ocks` 独立表与 `ruleset-post` 0ms 重载保护实测通过 |
| OpenWrt 23.05 | Firewall4 (`nftables`) | LuCI JS | `.ipk` | **完整支持（推荐）** | 全特性支持 |
| OpenWrt 24.10 | Firewall4 (`nftables`) | LuCI JS (`ucode`) | `.ipk` / `.apk` | **完整支持（推荐）** | 无 Lua 遗留依赖，兼容 `ucode` 版 LuCI 与 APK 包管理器 |
| OpenWrt Snapshot (25.x+) | Firewall4 (`nftables`) | LuCI JS (`ucode`) | `.apk` | **支持** | 提供 `.apk` 构建产物，建议随主线 snapshot 实机核验 |
| ImmortalWrt (21.02–24.10) | fw3 / fw4 | LuCI JS | `.ipk` / `.apk` | **完整支持** | 与上游 OpenWrt 防火墙及 OpenClash 目录结构一致 |
| iStoreOS (22.03 / 24.10) | Firewall4 (`nftables`) | LuCI JS + Argon/iStore 主题 | `.ipk` | **支持** | 响应式 CSS 兼容 Argon / Bootstrap 主题 |

---

## 2. 硬件架构兼容性

本软件包为平台无关纯架构包（`PKGARCH:=all`），不依赖私有闭源二进制：

| 架构 | 代表设备 | 支持状态 | 说明 |
|---|---|---|---|
| `x86_64` | 软路由工控机、PVE/ESXi 虚拟机 | **已验证支持** | 性能充裕，轻松支持数百受保护终端 |
| `aarch64` (`ARM64`) | R2S/R4S/R5S/R6S、Filogic MT798x、IPQ807x | **已验证支持** | 在 `aarch64` Linux 内核环境完成 `netns` 全量实测 |
| `arm_cortex-a7` / `ARM32` | IPQ40xx、BCM470x | **架构兼容（需实机核验）** | 纯 POSIX Shell + `nft`/`ipset` 实现，无字节序或浮点问题 |
| `mipsel` / `mips` | MT7621 等小闪存老设备 | **受限支持（需实机核验）** | 建议在全局设置中关闭 `stats_enabled` 并保持内存日志以降低负载 |

---

## 3. 防火墙后端支持矩阵

| 后端环境 | 自动识别 | 双层防护 | 重载泄漏窗口 | 已知限制说明 |
|---|---|---|---|---|
| Firewall4 + `nftables` | 已验证 | 完整支持 | **0 ms（无泄漏窗口）** | `fw4 reload` / `restart` 不触碰 `table inet ocks`；`fw4 flush+start` 由 `ruleset-post` 同事务加载 |
| Firewall3 + `iptables-legacy` + `ipset` | 已验证 | 完整支持 | **极短毫秒级窗口** | 若外部脚本执行全表 `iptables -F FORWARD` 后才运行 `firewall.include`，在 `flush` 与 `include` 之间可能存在数毫秒窗口，建议旁路由叠加主路由侧规则 |
| `iptables-nft` 兼容层 | 已验证 | 完整支持 | 取决于调用方式 | 自动识别 `iptables --version` 中的 `nf_tables` 后端并正确维护顶层挂载 |
| 无 `nft` 且无 `iptables` 环境 | 自动拦截 | 安全退出 | 不适用 | 预检报错并拒绝伪装为受保护状态 |

---

## 4. 网络拓扑支持与安全边界矩阵

| 拓扑场景 | 自动识别 | 软路由本地能否 100% 拦截 | 完整防泄漏要求 | 验证等级 |
|---|---|---|---|---|
| 主路由模式 | 支持 | **能（完整拦截）** | 本插件即可独立闭环 | 已通过 `netns` 抓包验证 |
| 双网口旁路由（独立下游网段） | 支持 | **能（完整拦截）** | 本插件即可独立闭环 | 已通过 `netns` 抓包验证 |
| 独立 VLAN 模式 | 支持 | **能（完整拦截）** | 交换机正确隔离受保护 VLAN | 需结合物理交换机 VLAN 核验 |
| 单网口同网段旁路由 | 支持 | **仅能拦截经旁路由的流量** | **必须配合主路由防火墙隔离规则**（内置生成器提供） | 二层同网段绕过与主路由拦截均已在 `netns` 桥接拓扑实测验证 |
| 单臂路由模式 | 支持 | 视 VLAN 是否隔离而定 | 同二层时需配合主路由规则 | 架构支持 |
| 多 LAN / 多 WAN / 双栈网络 | 支持 | 能（经软路由流量） | 开启 `ipv4_protect=1` 与 `ipv6_protect=1` | 双栈 IPv4/IPv6 已实测验证 |
| 硬件流量卸载 (Hardware PPE Offload) | 自动检测告警 | **可能绕过软件钩子** | 建议对受保护设备网段关闭 `flow_offloading_hw` | **需要真实 SoC 硬件验证** |

---

## 5. OpenClash 运行模式支持矩阵

| OpenClash 模式 (`en_mode`) | TCP 保护路径 | UDP 保护路径 | `DIRECT` 回退防护 | 测试状态 |
|---|---|---|---|---|
| `fake-ip` (REDIRECT + TProxy) | `INPUT` DNAT 管控 + `FORWARD` 永封 | `INPUT` `0x162` 管控 + `FORWARD` 永封 | Mihomo API/连接审计 + 可选 `OUTPUT` 锁定 | **已实测通过** |
| `redir-host` (REDIRECT + TProxy) | 同上 | 同上 | 同上 | **已实测通过** |
| `fake-ip-tun` (`utun` 全流量) | `FORWARD` 仅许 `oif utun`+`0x162` | `FORWARD` 仅许 `oif utun`+`0x162` | 同上 | **已实测通过** |
| `redir-host-tun` (`utun` 全流量) | 同上 | 同上 | 同上 | **已实测通过** |
| `fake-ip-mix` (TCP Redir + UDP TUN) | `FORWARD` 禁 TCP；`INPUT` 控 Redir | `FORWARD` 仅许 UDP/ICMP `oif utun`+`0x162` | 同上 | **已实测通过** |
| `redir-host-mix` | 同上 | 同上 | 同上 | **已实测通过** |
