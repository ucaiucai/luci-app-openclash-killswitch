# OpenClash Kill Switch 技术架构设计 (`ARCHITECTURE.md`)

## 1. 系统定位与核心原则

`luci-app-openclash-killswitch`（服务名 `openclash-killswitch`）是面向 OpenWrt 软路由/主路由/旁路由的独立生产级防泄漏熔断系统。

核心不变量（Invariants）：

1. **Fail Closed（故障闭合）**：任何初始化阶段、未验证状态、OpenClash 停止/崩溃、防火墙异常、配置冲突或出口校验失败时，受保护终端一律阻断外部互联网访问。
2. **双层防火墙解耦架构**：
   - **第一层（Layer 1：永久防直连基础保护层）**：独立于健康检测守护进程常驻内核 Netfilter，永久禁止受保护设备流量未经授权绕过代理从 WAN / 上游主路由接口转发直连。守护进程退出或崩溃**不会**卸载第一层。
   - **第二层（Layer 2：动态健康熔断层）**：开机初始即处于激活阻断态（`INITIALIZING` / `BLOCKED`），阻断受保护设备进入 OpenClash 本地 REDIRECT/TProxy/SOCKS/HTTP/DNS 端口以及 `utun` 隧道接口；仅当状态机进入 `HEALTHY` 时才原子化放行第二层，一旦故障立即闭合且主动清理受保护设备的已建立 `conntrack` 表项。
3. **零修改 OpenClash 源码**：完全基于外部解耦联动，通过 UCI（`/etc/config/openclash`）、运行态 YAML、Mihomo External Controller REST API、Netfilter 状态及 procd/hotplug 机制协同运行。
4. **诚实安全边界**：对单网口同二层旁路由未经过软路由的流量、加密 DNS/ECH 域名识别边界、动态节点 IP 的 `OUTPUT` 限制边界，均在后端状态与前端 UI 中显式分级提示，绝不虚假宣称“完全受保护”。

---

## 2. 上游实证依据（Verified Upstream Facts）

基于 `vernesong/OpenClash`、`openwrt/firewall4`、`openwrt/luci` 与 `MetaCubeX/mihomo` 官方源码核实：

### 2.1 OpenClash 真实运行机制
- **服务脚本与启动顺序**：`/etc/init.d/openclash`（`START=99`，`STOP=15`，`USE_PROCD=1`），额外注册独立 `openclash-watchdog` 服务。
- **UCI 核心字段（`/etc/config/openclash` -> `openclash.config`）**：
  - 端口：`proxy_port`（REDIRECT，默认 `7892`）、`tproxy_port`（TProxy，默认 `7895`）、`mixed_port`（默认 `7893`）、`socks_port`（默认 `7891`）、`http_port`（默认 `7890`）、`dns_port`（默认 `7874`）、`cn_port`（REST API，默认 `9090`）、`dashboard_password`（API Secret）。
  - 模式：`en_mode` 取值为 `fake-ip`、`redir-host`、`fake-ip-tun`（`en_mode_tun=1`）、`redir-host-tun`（`en_mode_tun=1`）、`fake-ip-mix`（`en_mode_tun=2`）、`redir-host-mix`（`en_mode_tun=2`）；`ipv6_enable` + `ipv6_mode`（`0`=TProxy, `1`=Redirect, `2`=TUN, `3`=Mix）。
  - Fake-IP 网段：`fakeip_range` 默认 `198.18.0.1/16`，`fakeip_range6` 默认 `2001:2::1/64`。
  - 流量标记与路由：策略路由 `PROXY_FWMARK="0x162"`、`PROXY_ROUTE_TABLE="0x162"`；TUN 虚拟网卡固定命名为 `utun`；Mihomo 进程以 `group="nogroup"`（`skgid == 65534`）运行，并在非 owner 兼容场景设置 `routing-mark: 6666`（`0x1a0a`）。
- **OpenClash 原生防火墙重载泄漏窗口（关键发现）**：
  - OpenClash 在 `/etc/init.d/openclash` 的 `reload_service()`（由 `/var/etc/openclash.include` 触发）第 4001 行执行 **`sleep 5`** 后才异步重建 `inet fw4` 内的 `openclash*` 链！
  - 在这 5 秒以上窗口内，`inet fw4` 已完成重建并默认放行 `lan -> wan` 转发，而 `openclash` 重定向链尚未插入，导致受保护终端产生严重明文直连泄漏。

### 2.2 Firewall4 (`fw4`) 与 Netfilter 机制
- `fw4` 服务 `START=19`。
- `fw4 reload` 仅执行 `table inet fw4; flush table inet fw4`，`fw4 restart` 执行 `nft delete table inet fw4` 后重新加载 `main.uc`；**独立表 `table inet ocks` 在 `fw4 reload` 与 `fw4 restart` 全程驻留内核，泄漏窗口为 0ms**。
- 当执行 `fw4 flush && fw4 start` 时，`fw4` 通过 `/usr/share/nftables.d/ruleset-post/*.nft` 在同一个 `nft -f` 原子事务中加载扩展规则；同时注意 `fw4` 的 `main.uc` 在执行 `type='script'` include 时注入了 `config() { exit 1; }` 陷阱，因此脚本型 include 必须在独立子进程中调用外部命令。

---

## 3. 双层防火墙数据平面设计

### 3.1 OpenClash 各运行模式的真实报文路径区分

| OpenClash 模式 | TCP 正常代理路径 | UDP 正常代理路径 | 异常/绕过时的泄漏路径 | Kill Switch Layer 1 策略 | Kill Switch Layer 2（熔断时）策略 |
|---|---|---|---|---|---|
| `fake-ip` / `redir-host` (REDIRECT + TProxy) | `PREROUTING(dstnat)` REDIRECT 至 `:proxy_port` -> `INPUT` -> Clash 进程 -> `OUTPUT` | `PREROUTING(mangle)` `mark 0x162` TProxy 至 `:tproxy_port` -> `INPUT` -> Clash 进程 -> `OUTPUT` | 未命中 REDIRECT/TProxy 时落入 `FORWARD` 发往 WAN 或旁路由回程网关 | `FORWARD` 永久丢弃受保护设备一切非局域网白名单转发报文（无论 `utun` 与否） | `INPUT` 丢弃受保护设备发往代理端口/`mark 0x162`/DNS 端口报文 + 清理 `conntrack` |
| `fake-ip-tun` / `redir-host-tun` (TUN) | `PREROUTING(mangle)` `mark 0x162` -> 策略路由 `0x162` -> `FORWARD (oifname "utun")` -> Clash TUN -> `OUTPUT` | 同左（`oifname "utun"`） | OpenClash 停止/重载时 `utun` 消失或未打标，报文落入 `FORWARD (oifname != "utun")` 直连出站 | `FORWARD` 仅允许受保护设备在 `oifname == tun_dev` 且 `mark == 0x162` 时通过，永久丢弃一切 `oifname != tun_dev` 外部转发 | `ocks_dyn_fwd` 立即丢弃发往 `utun` 的转发报文，同时 `ocks_dyn_in` 阻断本地代理及 DNS |
| `fake-ip-mix` / `redir-host-mix` (Mixed) | TCP 走 `dstnat` REDIRECT -> `INPUT`（严禁走 `FORWARD`） | UDP + ICMP Echo 走 `mark 0x162` -> `FORWARD (oifname "utun")` | TCP 落入 `FORWARD`（哪怕去往非预期接口）或 UDP 落入 `oifname != "utun"` | `FORWARD` 中**禁止受保护设备 TCP 转发**，仅允许 UDP/ICMP 在 `oifname == tun_dev` 且 `mark == 0x162` 时通过；其余一律永久丢弃 | 同时闭合 `ocks_dyn_in`（阻断 TCP REDIRECT/代理端口）与 `ocks_dyn_fwd`（阻断 UDP `utun`） |

### 3.2 `fw4` (`nftables`) 独立命名空间设计
- 独立表：`table inet ocks`（绝不修改或清空 `inet fw4` 或无关软件包表）。
- 集合（Sets）：
  - `@ocks_protected_v4` (`ipv4_addr`, `flags interval`)：受保护 IPv4 设备/网段/范围。
  - `@ocks_protected_v6` (`ipv6_addr`, `flags interval`)：受保护 IPv6 设备/前缀。
  - `@ocks_protected_mac` (`ether_addr`)：受保护 MAC 地址集合。
  - `@ocks_manual_block_v4` / `@ocks_manual_block_v6` / `@ocks_manual_block_mac`：设备级/设备组级独立手动熔断集合。
  - `@ocks_monitor_only_v4` / `@ocks_monitor_only_v6`：仅检测告警（不阻断）策略关联设备集合。
  - `@ocks_lan_allow_v4` / `@ocks_lan_allow_v6`：局域网通信/软路由管理/主路由管理白名单集合。
  - `@ocks_dest_allow_v4` / `@ocks_dest_allow_v6`：特定目标白名单集合。
  - `@ocks_dns_allow_v4` / `@ocks_dns_allow_v6`：受信任 DNS 白名单集合。
  - `@ocks_domain_target_v4` / `@ocks_domain_target_v6`：指定域名/应用强制保护目标 IP 集合（配合 dnsmasq `nftset`/`ipset` 与预置静态 CIDR）。
  - `@ocks_proxy_servers_v4` / `@ocks_proxy_servers_v6`：可选严格 `OUTPUT` 限制下的上游代理节点服务器 IP 集合。
- 链优先级（Hook Priority）：
  - `chain prerouting_raw` (`type filter hook prerouting priority raw;`)：可选对受保护设备禁用/绕过软件/硬件 Flowtable Offload 风险，并统计匹配流量。
  - `chain input` (`type filter hook input priority filter - 5; policy accept;`)：先于 `inet fw4 input` 执行！在 `ct state established` 之前执行 `jump ocks_dns_guard` 与 `jump ocks_dyn_in`，确保一旦熔断，存量连接和本地代理访问立即被截断；始终优先放行软路由自身管理端口（SSH/LuCI HTTP/HTTPS，当 `allow_soft_router_admin=1` 时）以防锁死设备。
  - `chain forward` (`type filter hook forward priority filter - 5; policy accept;`)：先于 `inet fw4 forward`（含第 141 行 `flow offload @ft` 和 OpenClash 第 1771 行 `oifname utun accept`）执行！依次调用：
    1. `ocks_lan_exempt`（局域网/指定目标精确豁免）
    2. `ocks_device_block`（设备级手动熔断）
    3. `ocks_dyn_fwd`（Layer 2 动态熔断链：熔断态下丢弃所有受保护外部转发，含 `utun`）
    4. `ocks_base_fwd`（Layer 1 永久防直连链：按当前代理模式严格校验 `utun`/`0x162`/协议，永久丢弃一切非代理直连转发）
  - `chain output` (`type filter hook output priority filter - 5; policy accept;`)：当启用严格代理进程 `OUTPUT` 出口白名单时，校验 `skgid 65534` / `mark 0x1a0a` 是否仅发往合法上游代理节点集合，阻止 Mihomo 自身 `DIRECT` 直连网站。

### 3.3 `fw3` (`iptables` + `ip6tables` + `ipset`) 对等设计
- 使用 `flock` + `iptables -w 5` / `iptables-restore --noflush` 批量原子提交，避免 `xtables lock` 竞争，绝不清空系统基础链。
- 独立自定义链：
  - `filter` 表：`OCKS_IN`（挂载于 `INPUT` 第 1 条）、`OCKS_FWD`（挂载于 `FORWARD` 第 1 条，始终压制 OpenClash 的 `-I FORWARD -o utun -j ACCEPT`）、`OCKS_BASE_FWD`、`OCKS_DYN_FWD`、`OCKS_DYN_IN`、`OCKS_DNS_GUARD`、`OCKS_OUT`。
- `ipset` 集合：`ocks_prot_v4` (`hash:net`)、`ocks_prot_v6` (`hash:net family inet6`)、`ocks_prot_mac` (`hash:mac`)、`ocks_mblk_v4`、`ocks_mblk_v6`、`ocks_lan_v4`、`ocks_lan_v6`、`ocks_dns_v4`、`ocks_dns_v6`、`ocks_dom_v4`、`ocks_dom_v6`。
- 同时自动识别 `iptables-legacy` 与 `iptables-nft`（通过 `iptables --version`、`/proc/net/ip_tables_names` 与 `nft list tables` 实际活跃规则集联合判定，绝不仅仅依赖 `command -v nft`）。

---

## 4. 守护进程与有限状态机（FSM）

守护进程由 `procd` 托管（`/etc/init.d/openclash-killswitch`，`START=18`，早于 `firewall` `START=19` 和 `openclash` `START=99`）。

### 4.1 九状态定义与安全阻断语义

| 状态 | Layer 1 基础防直连 | Layer 2 动态熔断 | 含义 |
|---|---|---|---|
| `DISABLED` | 关闭（仅用户显式完全停用） | 关闭 | 插件被用户显式停用 |
| `INITIALIZING` | **开启** | **开启（阻断）** | 冷启动/服务启动预检与规则装载中 |
| `BLOCKED` | **开启** | **开启（阻断）** | 检测到故障或出口违规，已执行熔断并切断外部连接 |
| `CHECKING` | **开启** | 保持进入前状态（默认阻断） | 首次或周期性健康探测执行中 |
| `HEALTHY` | **开启** | **解除（放行代理路径）** | 防火墙完整 + 代理健康 + 出口白名单通过 + 无强制阻断风险 |
| `DEGRADED` | **开启** | 依模式（严格模式转 `BLOCKED`，智能/告警模式保持告警） | 非关键指标劣化（延迟偏高、次要探测波动、未验证旁路警告） |
| `RECOVERING` | **开启** | **开启（阻断）** | 故障恢复观察期（累积连续成功次数 `1..N-1` 或持续健康秒数未满，防抖） |
| `MANUAL_BLOCKED` | **开启** | **开启（阻断）** | 用户通过 CLI 或 LuCI 全局紧急手动熔断，仅人工 `unblock` 可解除 |
| `ERROR` | **开启** | **开启（阻断）** | 配置冲突、防火墙后端异常、内部状态无法验证（严格模式强制闭合） |

### 4.2 状态转换表

| 当前状态 | 触发事件 | 下一状态 | 动作 |
|---|---|---|---|
| `*` | `enabled=0` 且确认停用 | `DISABLED` | 移除动态/基础规则（若为 `stop` 仅停守护进程则保留 Layer 1！） |
| `DISABLED` / 冷启动 | `boot` / `start` | `INITIALIZING` | 环境预检 + 冲突检测 -> 原子装载 Layer 1 + Layer 2（默认阻断） |
| `INITIALIZING` | 预检配置冲突/防火墙失败 | `ERROR` | 保持阻断（不锁死管理口），记录错误并告警 |
| `INITIALIZING` | 预检通过 | `CHECKING` | 进入首次健康检测（若 `boot_block=1` 保持 Layer 2 阻断） |
| `CHECKING` / `HEALTHY` / `DEGRADED` | 关键检测达到 `fail_threshold` / OpenClash 停止 / 出口不匹配 / `DIRECT` 违规 | `BLOCKED` | 立即激活 Layer 2 + 清理受保护设备 `conntrack` + 记录熔断事件 + 触发通知 |
| `CHECKING` | 全部必选检测通过 + 防火墙完整 + 出口合规 | `HEALTHY` | 解除 Layer 2（保留 Layer 1） |
| `HEALTHY` | 次要检测失败/延迟超限（非严格立即熔断项） | `DEGRADED` | 记录告警（若严格模式下命中必选阈值则直接转 `BLOCKED`） |
| `BLOCKED` | 冷却时间结束且单次探测恢复成功 (`auto_recover=1`) | `RECOVERING` | 保持 Layer 2 阻断，累加连续成功计数 `recover_streak` |
| `RECOVERING` | 探测再次失败 | `BLOCKED` | 重置 `recover_streak=0`，刷新冷却计时 |
| `RECOVERING` | `recover_streak >= recover_threshold` 且持续健康时长达标 + 防火墙完整 + 出口匹配 | `HEALTHY` | 原子解除 Layer 2，记录恢复时长与统计，发送恢复通知 |
| `*` | 用户执行全局 `block` | `MANUAL_BLOCKED` | 激活 Layer 2 + 清理 `conntrack`，忽略自动恢复直至显式 `unblock` |
| `MANUAL_BLOCKED` | 用户执行 `unblock` | `CHECKING` | 重新执行完整健康与出口校验，通过后方才进入 `HEALTHY` |
| `*` | 防火墙规则丢失且自愈失败 / 未定义状态 | `ERROR` | 强制写入紧急阻断规则，告警通知 |

---

## 5. 模块分层与目录职责

- `root/usr/lib/openclash-killswitch/`
  - `core.sh`：公共常量、安全校验函数（IP/CIDR/MAC/URL/路径/UCI 标识符校验）、无 `eval` 安全工具、文件锁（`flock` / 原子 `mkdir` 锁回退）、JSON 转义输出。
  - `logging.sh`：分级内存环形日志（`/tmp/openclash-killswitch/ocks.log`）、自动轮转、syslog 对接、可选持久化、敏感字段自动脱敏。
  - `config.sh`：UCI 模型读取、版本校验、迁移升级、危险配置与管理 IP 冲突检测、快照备份、带限时确认的原子应用与自动回滚（`apply_safe` / `confirm` / `rollback`）。
  - `network.sh`：防火墙后端真实运行态识别（fw4/fw3/iptables-nft/legacy）、网络拓扑自动识别（主路由/单网口旁路由/双网口旁路由/单臂 VLAN/多 WAN/双栈）、路由表与网关探测、流量卸载检测。
  - `devices.sh`：多维度受保护对象解析（IPv4/范围/CIDR/IPv6/前缀/MAC/DHCP 静态租约/主机名/接口/Zone/VLAN/设备组）、在线设备聚合发现（DHCP leases + `ip neigh` + ARP）、重叠规则优先级消解（设备显式规则 > 设备组规则 > 策略规则 > 全局默认）。
  - `openclash.sh`：OpenClash UCI + 运行态 YAML + Mihomo REST API（`/version`, `/configs`, `/proxies`, `/group`, `/rules`, `/connections`, `/proxies/{name}/delay`）安全读取、运行模式映射、`DIRECT` 规则与活跃直连连接审计及阻断。
  - `dns.sh`：TCP/UDP 53、DoT 853、Fake-IP 兼容、dnsmasq 重定向审计、域名策略 `nftset`/`ipset` 同步及 DoH/QUIC/ECH 边界风险评估。
  - `ipv6.sh`：IPv6 四种保护模式、RA (`Router Advertisement`) / DHCPv6 / SLAAC 临时地址 / 主路由 IPv6 默认路由绕过检测。
  - `firewall.sh`：平台无关双层防火墙调度门面、规则完整性校验、计数器采集、`conntrack` 精准清理、重载自愈钩子。
  - `firewall-nft.sh`：Firewall4 / `nftables` `table inet ocks` 原子规则生成器与动态集合热更新引擎。
  - `firewall-iptables.sh`：Firewall3 / `iptables` + `ip6tables` + `ipset` 幂等批量更新引擎（`iptables-restore -n`）。
  - `health.sh`：多配置组并发健康检测引擎（服务/进程/端口/SOCKS5/HTTP/HTTPS/DNS/Mihomo API/指定目标/公网出口 IP/防火墙完整性）、5 种判定逻辑（任意/全部/多数/关键/权重）、代理通道强制绑定（严禁直连探测误判）。
  - `state-machine.sh`：9 状态机持久化（tmpfs `/tmp/openclash-killswitch/state.json`）、防抖与冷却控制、24h/7d/30d 统计与事件序列记录、CSV/JSON 导出。
  - `notification.sh`：9 种通知渠道（Telegram/企业微信/钉钉/飞书/Bark/Server 酱/Webhook/SMTP/Syslog）、冷却限频、消息模板渲染、防代理绕过与失败隔离。
  - `diagnostics.sh`：一键全景诊断、旁路由 10 项专项审计、6 类主路由防火墙规则生成器（OpenWrt fw4/fw3、RouterOS v7、pfSense、OPNsense、UniFi、通用路由器）、非破坏性故障注入模拟器与脱敏诊断报告生成。
  - `monitor.sh`：procd 守护主循环、信号处理（`SIGHUP` 热重载、`SIGTERM`/`SIGINT` 安全退出保留 Layer 1、`SIGUSR1` 立即检测）、非阻塞并发子任务收割（防僵尸进程）。
- `root/usr/bin/openclash-killswitch`：统一 CLI 入口（支持全部子命令、`--json`、`--dry-run`、设备/组/策略筛选、明确退出码）。
- `root/usr/libexec/rpcd/openclash-killswitch` + `root/usr/share/rpcd/acl.d/luci-app-openclash-killswitch.json`：最小权限 ubus RPC 后端。
- `htdocs/luci-static/resources/view/openclash-killswitch/*.js`：现代原生 LuCI 客户端 JS 视图（仪表盘、全局配置、设备管理、保护策略与预置模板、健康检测与出口 IP、旁路由专项与主路由规则生成器、定时与告警、统计历史、诊断与故障模拟）。
