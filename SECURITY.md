# 安全边界、威胁建模与已知风险 (`SECURITY.md`)

## 1. 威胁模型（Threat Model）

### 1.1 防护资产与核心目标
- **受保护终端**：指定 IPv4/IPv6、CIDR、MAC、VLAN、接口或设备组内的客户端终端。
- **核心安全属性**：**防直连泄漏（Non-Bypassability）**——在代理故障、重启、配置重载、节点掉线、出口 IP 漂移或规则回退时，受保护终端的任何互联网业务报文不得以真实宽带公网 IP 直连互联网。

### 1.2 威胁场景矩阵

| 编号 | 威胁场景 | 攻击面 / 故障根因 | 本插件防护机制 | 保护完备度 |
|---|---|---|---|---|
| T-01 | OpenClash 进程崩溃 / 服务被停止 | `openclash` 退出并清理自身防火墙链，路由恢复默认直连 | Layer 1 独立表 `table inet ocks` / `OCKS_FWD` 永久阻断直连转发；Layer 2 立即闭合 | **完整阻断** |
| T-02 | 防火墙重载泄漏窗口 | `fw4 reload` 后 OpenClash `reload_service` 存在 `sleep 5` 延迟 | `table inet ocks` 在 `fw4 reload/restart` 中不丢失（0ms 窗口），`ruleset-post` 保障 `flush+start` 同事务恢复 | **完整阻断（fw4 0ms）** |
| T-03 | 软路由冷启动窗口 | `S20 network` 已启动转发，而 `S99 openclash` 尚未启动 | 本服务 `START=18` 早于 `firewall(19)` 与 `network(20)`，开机默认阻断（`boot_block=1`） | **完整阻断（软路由路径）** |
| T-04 | 节点闪断或回退 `DIRECT` | Mihomo 规则存在 `MATCH,DIRECT` 或策略组回退直连 | Mihomo API 规则与 `/connections` 实时 `DIRECT` 链审计及断流 + 可选 `OUTPUT` 上游代理 IP 白名单锁死 | **分层阻断（见 2.2 边界说明）** |
| T-05 | 已建立长连接继续泄漏 | `ct state established accept` 放行故障前已建立连接 | Layer 2 位于 `established` 放行之前，且状态切入 `BLOCKED` 时主动清理受保护设备 `conntrack` | **完整阻断** |
| T-06 | 软件/硬件 Flow Offloading 绕过 | `flow offload @ft` 使后续报文绕过 `forward` 链 | `ocks` `forward` 优先级 `-5` 先于 `inet fw4` 的 `flow offload @ft`，并对开启硬件卸载的环境告警/联动清理 | **完整检测与前置拦截** |
| T-07 | DNS / DoT / DoH / QUIC 泄漏 | 客户端硬编码 `8.8.8.8:53/853` 或使用 HTTPS DoH / UDP 443 QUIC | 拦截非白名单 53/853 转发与直连；通过设备级全流量强制代理管控 DoH 与 QUIC | **设备级全流量模式下完整管控** |
| T-08 | IPv6 RA / SLAAC / 默认路由绕过 | 主路由广播 IPv6 RA，终端直接经主路由 IPv6 出站 | 软路由侧 IPv6 四模式防护 + 旁路由 RA/DHCPv6 风险检测 + 主路由侧 IPv6 隔离规则生成 | **软路由路径完整；同二层需配合上游隔离** |
| T-09 | 单网口同网段旁路由二层绕过 | 终端手动修改网关为主路由 IP，或主路由发送 ICMP Redirect | 旁路由诊断识别风险、自动检测 ICMP Redirect、生成主路由防火墙强隔离规则并标记状态为“仅旁路由路径受保护/存在绕过风险” | **需配合主路由规则或独立 VLAN 闭环** |
| T-10 | 管理界面与后端提权/注入 | 命令注入、UCI 注入、XSS、越权 RPC、敏感凭据泄漏 | 全参数白名单正则校验、零 `eval` 用户输入、DOM 安全构建无 `innerHTML` 拼接、细粒度 `rpcd` ACL、日志与诊断默认脱敏 | **代码级内建防护** |

---

## 2. 明确安全边界声明（Explicit Security Boundaries）

### 2.1 单网口同二层旁路由物理限制
- **客观规律**：在单网口同网段旁路由拓扑（如主路由 `192.168.1.1`、旁路由 `192.168.1.2`、终端 `192.168.1.100` 同处一个二层交换网络）中，若终端将默认网关指向 `192.168.1.1`，或通过主路由 IPv6 RA 获取默认路由，二层以太网帧直接发往主路由 MAC，**根本不会经过旁路由网卡**。
- **插件行为**：本插件**绝不**将未经验证的单网口旁路由显示为“完全安全”，而是明确标记为 `仅旁路由路径受到保护` 或 `存在绕过风险`，并提供主路由防火墙隔离规则生成器（OpenWrt / RouterOS / pfSense / OPNsense / UniFi）及独立 VLAN / 双网口隔离方案。

### 2.2 代理进程自身 `OUTPUT` 与 `DIRECT` 回退限制
- Mihomo 内核在建立代理隧道时使用本地 `OUTPUT`（`skgid 65534` / `mark 0x1a0a`）。
- 当上游代理节点配置为静态 IP/CIDR 且开启 `strict_output_restriction=1` 时，本插件可在 Netfilter `OUTPUT` 链严格限制 Clash 进程仅能连接代理节点服务器 IP。
- 若订阅节点使用动态域名（CDN / DDNS）而无法静态锁定全部节点 IP，内核层无法单凭报头区分“加密代理握手”与“Clash 进程发起的 DIRECT 业务连接”。此时本插件通过 **Mihomo 配置规则审计 + `/connections` 活跃连接实时审计与强制断流** 防护，并在安全状态中如实标注该边界。

### 2.3 仅按域名保护模式（Domain-Only Policy）的固有局限
- 受限于 CDN 共享 IP、DNS 缓存、クライアント内置 DoH、TLS 1.3 ECH（Encrypted Client Hello）及 QUIC，单纯基于域名列表（如预置 AI 模板）无法像设备级全流量策略那样提供 100% 数学级防泄漏保证。
- 因此本插件默认启用并强烈推荐 **设备级全流量防直连保护**，在用户选用域名级策略时于 UI 显著提示风险。

### 2.4 防锁死（Anti-Lockout）安全机制
- 当默认受保护 IP（如 `192.168.1.100`）与软路由自身 LAN IP、主路由网关 IP 发生冲突时，预检模块自动拒绝危险配置生效并告警。
- 默认开启 `allow_soft_router_admin=1`，确保在最严苛的全局熔断态下，局域网管理员依然可以访问软路由 SSH 与 LuCI 页面恢复故障；同时提供带倒计时自动回滚的安全配置应用机制。
