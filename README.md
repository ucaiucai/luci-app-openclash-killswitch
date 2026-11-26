# OpenClash Kill Switch (`luci-app-openclash-killswitch`)

**生产级 OpenWrt + OpenClash 双层故障闭合（Fail-Closed）防直连泄漏插件**

[![License](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](./LICENSE)
[![OpenWrt](https://img.shields.io/badge/OpenWrt-21.02%20%7C%2022.03%20%7C%2023.05%20%7C%2024.10%2B-green.svg)](./docs/compatibility.md)

[English Documentation](./README_EN.md) | [系统架构](./ARCHITECTURE.md) | [兼容性矩阵](./docs/compatibility.md) | [旁路由专项部署](./docs/bypass-router.md) | [双层防火墙设计](./docs/firewall-design.md) | [故障排查](./docs/troubleshooting.md) | [测试报告](./TEST_REPORT.md)

---

## 一、项目简介

在使用 OpenClash 的软路由/主路由/旁路由环境中，当遇到**节点闪断、Mihomo 内核崩溃、服务重启、订阅更新、防火墙重载（OpenClash 原生存在 `sleep 5` 重建窗口）或软路由冷启动**时，受保护终端极易在空窗期绕过代理直接以宽带真实公网 IP 访问互联网。

**OpenClash Kill Switch** 独立于 OpenClash 运行（零修改 OpenClash 源码），通过 **内核态双层防火墙强管控 + 状态机健康防抖守护 + 旁路由主路由协同隔离**，严格实现 **“宁可断网，绝不意外直连泄漏”**。

### 核心特性

- **双层解耦防火墙（支持 `fw4/nftables` 与 `fw3/iptables+ipset`）**：
  - **第一层（永久防直连基础层）**：常驻独立命名空间 `table inet ocks` / `OCKS_FWD`，早于 `inet fw4` 与流量卸载执行；即使监控守护进程退出或崩溃，受保护设备也绝无法明文直连转发；`fw4 reload/restart` 期间 **0ms 零泄漏窗口**。
  - **第二层（动态健康熔断层）**：开机默认阻断（`START=18`）；代理异常、出口 IP 不匹配或触发 `DIRECT` 回退时瞬间闭合本地代理端口与 `utun` 转发，并主动清理受保护设备存量 `conntrack` 连接。
- **全模式差异化适配**：精确区分 OpenClash 的 `fake-ip` / `redir-host`（REDIRECT + TProxy）、`fake-ip-tun` / `redir-host-tun`（`utun` + `0x162`）与 `fake-ip-mix` / `redir-host-mix`（TCP Redir + UDP TUN）真实报文路径。
- **旁路由专项安全诊断与主路由规则生成器**：自动识别单网口旁路由二层绕过、DHCP 网关、ICMP Redirect 与 IPv6 RA 风险，内置 **OpenWrt fw4/fw3、RouterOS v7、pfSense、OPNsense、UniFi 及通用路由器** 防绕过规则一键生成器。
- **精细化多设备与策略管理**：支持 IPv4、范围、CIDR、IPv6、前缀、MAC、DHCP 租约、主机名、接口、VLAN、Zone 与设备组，底层采用 `nft set` / `ipset` 高性能承载 100+ 终端；内置 Claude、Claude Code、ChatGPT、Codex、Cursor、Gemini、通用 AI 及全流量策略模板。
- **多层组合健康探测与公网出口 IP 白名单**：全部探针强制绑定本地代理通道执行，支持 5 种判定逻辑、固定公网出口 IP 白名单校验、防抖恢复及 9 种消息通知渠道。
- **现代全中文 LuCI 管理界面与完整 CLI**：位于 `服务 → OpenClash Kill Switch`，提供防锁死 60 秒限时确认自动回滚机制与非破坏性故障模拟演练中心。

---

## 二、快速安装

### 方式一：安装预构建软件包（`.ipk` / `.apk`）

```sh
# OpenWrt 21.02 / 22.03 / 23.05 / ImmortalWrt / iStoreOS (opkg)
opkg update
opkg install luci-app-openclash-killswitch_1.0.0-r1_all.ipk

# OpenWrt 24.10+ / Snapshot (apk)
apk add --allow-untrusted luci-app-openclash-killswitch-1.0.0-r1.apk
```

### 方式二：使用安装脚本一键部署（自动预检与备份）

```sh
sh ./scripts/doctor.sh
sh ./scripts/install.sh
```

### 方式三：OpenWrt SDK / 源码编译

```sh
# 独立构建通用 .ipk / .apk 及 SHA256 校验文件
./scripts/build.sh

# 或放入 OpenWrt SDK 编译
OPENWRT_SDK_DIR=/path/to/openwrt-sdk ./scripts/build.sh
```

---

## 三、默认安全参数（首次安装）

安装后将先执行环境与管理 IP 冲突预检，安全通过后启用以下默认策略（均可在 LuCI 修改）：

- 插件启用：是 ｜ 严格防泄漏模式：是 ｜ 开机默认阻断：是
- IPv4 / IPv6 / DNS 泄漏保护：是 ｜ 禁止 `DIRECT` 回退：是 ｜ 防火墙重载保护：是
- 默认受保护设备：`192.168.1.100`（若与软路由或主路由地址冲突将自动拦截并告警）
- 出口 IP 白名单：空（不限制，可在界面一键锁定当前代理出口 IP）
- 检测间隔：`2 秒` ｜ 超时：`2 秒` ｜ 连续失败熔断：`1 次` ｜ 连续成功恢复：`5 次`

---

## 四、CLI 常用命令

```sh
openclash-killswitch status                 # 查看实时保护状态与风险摘要
openclash-killswitch status --json          # 输出完整状态 JSON
openclash-killswitch block                  # 全局紧急手动熔断
openclash-killswitch block --device dev_pc  # 指定单台设备手动熔断
openclash-killswitch unblock                # 触发恢复校验并解除手动熔断（保留防直连基础层）
openclash-killswitch check                  # 立即执行健康与出口校验
openclash-killswitch check --validate       # 校验配置文件合法性与 IP 冲突
openclash-killswitch diagnose               # 输出完整脱敏安全诊断报告
openclash-killswitch rules                  # 查看生效规则与命中计数器
openclash-killswitch rules --dry-run        # 仅预览渲染规则不修改内核
openclash-killswitch devices                # 查看受保护终端及在线发现设备
openclash-killswitch logs --limit 50        # 查看最近脱敏运行与熔断日志
openclash-killswitch upstream-rules --platform routeros  # 生成主路由隔离规则
openclash-killswitch stop                   # 停止后台检测守护（保留第一层永久防直连保护！）
openclash-killswitch teardown --confirm-unprotected      # 显式确认后完全解除防火墙保护
```

---

## 五、卸载说明

```sh
# 保留用户配置文件卸载
sh ./scripts/uninstall.sh --keep-config --yes

# 彻底卸载并清除配置文件
sh ./scripts/uninstall.sh --purge-config --yes
```

> **注意**：卸载插件将移除本插件建立的防直连防火墙规则，但绝不会删除或修改任何 OpenClash 数据及系统其他防火墙配置。

---

## 六、开源许可

本项目基于 [Apache License 2.0](./LICENSE) 开源发布。
