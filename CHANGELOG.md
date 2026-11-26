# Changelog (`CHANGELOG.md`)

本项目遵循语义化版本规范（Semantic Versioning `MAJOR.MINOR.PATCH`）：
- `MAJOR`：UCI 配置模型不兼容变更（配套 `ocks_config_migrate` 自动迁移器）。
- `MINOR`：向后兼容的新增防火墙后端特性、检测协议、通知渠道或 LuCI 页面。
- `PATCH`：安全加固、缺陷修复与性能优化。

## [1.0.0] - 2026-11-25

### Added
- **双层防泄漏防火墙核心**：支持 Firewall4 (`nftables` `table inet ocks` + `ruleset-post`) 与 Firewall3 (`iptables` + `ip6tables` + `ipset`)，完整适配 OpenClash `fake-ip`、`redir-host`、`fake-ip-tun`、`redir-host-tun`、`fake-ip-mix`、`redir-host-mix` 模式，消除防火墙重载 5 秒泄漏窗口。
- **9 状态机 `procd` 守护进程**：开机 `START=18` 早启动默认阻断、防抖冷却、连续健康恢复门禁、进程异常自动拉起、崩溃保留 Layer 1 基础保护。
- **多层健康探测与出口 IP 白名单**：支持 12 种探测方法、5 种判定逻辑、Mihomo API 与 `/connections` `DIRECT` 回退实时拦截、公网出口 IPv4/CIDR/IPv6/前缀白名单校验。
- **旁路由专项审计与主路由规则生成器**：10 项旁路风险识别与 OpenWrt / RouterOS / pfSense / OPNsense / UniFi / 通用路由器隔离规则生成。
- **现代 LuCI 管理界面与最小权限 RPC**：8 大功能页面、在线设备发现与批量导入、9 套预置策略模板、9 种告警通知渠道、24h/7d/30d 统计导出、非破坏性故障模拟与 60 秒防失联自动回滚。
- **全套工具链与自动化测试**：统一 CLI 工具、`Makefile`、`install.sh`/`uninstall.sh`/`build.sh`/`doctor.sh`、GitHub Actions 多架构 CI 及 Linux `netns` + `tcpdump` 抓包防泄漏测试矩阵。
