# 旁路由专项部署与主路由隔离方案 (`docs/bypass-router.md`)

## 1. 典型旁路由网络拓扑分析

以最常见的家庭/工作室同网段单网口旁路由为例：

- **主路由（负责宽带拨号与默认网关）**：`192.168.1.1`
- **OpenWrt 旁路由（运行 OpenClash + Kill Switch）**：`192.168.1.2`
- **受保护终端（如 AI 开发工作站）**：`192.168.1.100`
- **普通家庭终端（电视、智能家居，不受影响）**：`192.168.1.101 ~ 192.168.1.250`

### 1.1 为什么仅靠单网口旁路由自身不能 100% 阻止二层绕过？

在以太网二层交换网络中，`192.168.1.1`、`192.168.1.2` 与 `192.168.1.100` 位于同一广播域（同一交换机/网桥）：
1. **当流量经过旁路由（网关指向 `192.168.1.2`）时**：本插件在旁路由内核中通过 Layer 1 + Layer 2 **100% 拦截一切直连转发与故障泄漏**（即使旁路由重启 OpenClash 或重载防火墙，也绝不会把 `192.168.1.100` 的包直接转发给 `192.168.1.1`）。
2. **当流量根本不经过旁路由时**：
   - 终端手动把默认网关改为 `192.168.1.1`；
   - 主路由 DHCP 租约刷新时把网关覆盖回 `192.168.1.1`；
   - 主路由发送 IPv6 Router Advertisement (RA)，终端通过 SLAAC 获得主路由的 IPv6 默认路由 `fe80::...` 直连公网 IPv6；
   - 主路由发送 ICMP Redirect 报文诱导终端直接发往主路由 MAC。
   在上述情形下，二层数据帧从终端网卡直接进入交换机并发往主路由 MAC，**物理上未经过旁路由网卡**。

---

## 2. 生产级闭环解决方案（三选一，推荐方案一或方案二）

### 方案一：旁路由 Kill Switch + 主路由防火墙强隔离规则（无需改布线，最实用）

核心思想：**主路由只允许旁路由（`192.168.1.2`）访问 WAN 外网，禁止受保护终端（`192.168.1.100` / 指定 MAC）直接从主路由访问 WAN 外网与主路由 53 端口！**

为什么不会误伤正常代理上网？
- 当受保护终端正常通过旁路由 OpenClash 上网时，终端连接终止于旁路由 Clash 内核，由旁路由以 **`192.168.1.2`（源 IP）+ 旁路由 MAC（源 MAC）** 向外建立加密代理隧道。主路由看到的是 `192.168.1.2`，完美放行！
- 一旦 OpenClash 崩溃（旁路由本插件已阻断）**或者**终端试图绕过旁路由直接连接主路由，主路由看到的源 IP 是 `192.168.1.100`（源 MAC 是终端 MAC），主路由防火墙立即 `REJECT/DROP`！
- 普通家庭设备（如 `192.168.1.150`）不在受保护列表内，直连主路由完全不受影响！

您可直接在本插件 **LuCI → 服务 → OpenClash Kill Switch → 旁路由专项防护** 页面或通过 CLI 一键生成对应主路由规则：

```sh
openclash-killswitch upstream-rules --platform openwrt_fw4
openclash-killswitch upstream-rules --platform openwrt_fw3
openclash-killswitch upstream-rules --platform routeros
openclash-killswitch upstream-rules --platform pfsense
openclash-killswitch upstream-rules --platform opnsense
openclash-killswitch upstream-rules --platform unifi
openclash-killswitch upstream-rules --platform generic
```

### 方案二：独立 VLAN 隔离（零二层绕过路径）
1. 在交换机与 OpenWrt 软路由创建受保护专用 VLAN（如 `VLAN 20`，网段 `192.168.20.0/24`）。
2. OpenWrt 软路由作为 `VLAN 20` 的**唯一网关**（`192.168.20.1`），主路由不接入 `VLAN 20`。
3. 所有 `VLAN 20` 内设备在物理二层上无法触达主路由，100% 流量必经软路由本插件双层防火墙。

### 方案三：双网口旁路由 / 二级网关隔离
1. 软路由 `eth1` 接主路由 LAN 口（上游），`eth0` 接独立交换机或 AP（下游 `192.168.2.0/24`）。
2. 受保护终端全部接入下游网段，本插件自动识别为 `dual_nic_bypass` 并实现完整路径闭环保护。
