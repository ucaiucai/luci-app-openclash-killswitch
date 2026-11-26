# 双层防火墙设计白皮书 (`docs/firewall-design.md`)

## 1. 为什么必须采用双层防火墙架构？

传统简单的“定时脚本检测失败后插入一条 `iptables -I FORWARD -j DROP`”存在三大致命缺陷：
1. **检测间隔泄漏**：在故障发生到下一次脚本轮询之间的数秒内，OpenClash 进程或链已消失，流量全部明文直连泄漏。
2. **防火墙重载空窗**：核查 OpenClash 源码（`/etc/init.d/openclash` 第 4001 行）证实，OpenClash 响应防火墙重载时固定执行 `sleep 5` 后才重建规则。若防泄漏规则不在独立层常驻，每次 WAN 重连或应用防火墙都会产生 5 秒以上明文直连！
3. **守护进程单点失效**：一旦监控脚本自身退出或卡死，无人阻断流量。

因此本插件严格拆分两层：
- **第一层（Layer 1：`ocks_base_fwd`，永久防直连基础层）**：系统启动阶段（`START=18`）即写入内核并永久驻留。**无论 OpenClash 是否健康、无论守护进程是否存活**，受保护终端任何未经代理封装（非 `utun`+`0x162`）的外部转发包一律在内核直接丢弃。
- **第二层（Layer 2：`ocks_dyn_in` + `ocks_dyn_fwd`，动态健康熔断层）**：开机初始闭合；当代理节点闪断、延迟超标、出口 IP 不符或命中 `DIRECT` 时立即闭合，同时阻断本地 REDIRECT/TProxy/SOCKS/Mixed/DNS 入口与 `utun` 转发，并主动清理受保护设备的 `conntrack` 状态表。恢复健康时**仅清空 Layer 2，绝不触碰 Layer 1**。

---

## 2. Netfilter Hook 优先级与防绕过细节

在 Firewall4 (`nftables`) 下，本插件创建独立表 `table inet ocks`：
- `chain input` / `chain forward` / `chain output` 均挂载在 **`priority -5`（即 `filter - 5`）**，严格早于 `table inet fw4`（`priority 0`）执行：
  1. **早于 `flow offload @ft`**：阻止未授权流量进入软件或硬件 Flowtable 快径。
  2. **早于 OpenClash `oifname utun accept`**：在 Netfilter 多表机制中，任一表的 `forward` 链给出 `drop` 判决即立即丢弃数据包，即使后续 `inet fw4` 存在 `accept` 也无法放行。
  3. **DNS 守卫先于局域网 RFC1918 豁免**：在 `ocks_protect_fwd` 中，`ocks_dns_fwd` 严格排在 `@ocks_lan_allow_v4` 之前执行，彻底封堵受保护终端通过主路由 `192.168.1.1:53` 泄漏明文 DNS 请求的旁路。
  4. **防管理锁死精确识别**：在 `input` 链通过 `ip daddr <soft_router_ip> tcp dport { 22, 80, 443 } ct status != dnat accept` 精确区分“管理员直接访问软路由 LuCI/SSH”与“被 OpenClash `dstnat` 重定向到本地端口的受保护设备出站 HTTPS 请求”。
