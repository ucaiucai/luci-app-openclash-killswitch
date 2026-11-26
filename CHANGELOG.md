# Changelog (`CHANGELOG.md`)

本项目遵循语义化版本规范（Semantic Versioning `MAJOR.MINOR.PATCH`）：
- `MAJOR`：UCI 配置模型不兼容变更（配套 `ocks_config_migrate` 自动迁移器）。
- `MINOR`：向后兼容的新增防火墙后端特性、检测协议、通知渠道或 LuCI 页面。
- `PATCH`：安全加固、缺陷修复与性能优化。

## [1.1.0-r3] - 2026-11-26

### Fixed & Improved
- **BUG-021**：修复“受保护终端规则列表”添加设备时输入 IP（如 `192.168.10.7`）提示 `请输入：有效 UCI 标识符` 的体验问题（改为 `anonymous = true`，点“添加”直接弹出完整配置弹窗）。
- 在“设备与分组管理”页新增 **刷新在线设备** 按钮（实时重新拉取 ARP 邻居表与 DHCP 租约，无需整页刷新）以及 **手动输入 IP / CIDR / MAC 快速添加** 栏。

## [1.1.0-r2] - 2026-11-26

### Fixed
- **BUG-020**：修复 Claude 专项防护“一键锁定当前代理节点”后，节点名称包含空格或特殊字符（如 `美国 Grande&RCN 66.167.10.102 · 主线`）被 Shell 分词导致误报 `代理节点已切换` 的问题。

## [1.1.0] - 2026-11-26

### Added
- **Claude / Claude Code 专项防封保护模块 (`claude.sh` + LuCI `Claude 专项防护` 独立页面 + CLI `claude` 子命令)**：
  - **Claude 域名与 IP 零 DIRECT 实时审计**：即使 OpenClash 处于 `rule` 国内分流模式，只要受保护设备访问 `claude.ai`、`anthropic.com`、`claudeusercontent.com`、`clau.de`、`claude.com` 或 Anthropic IP 段（`160.79.104.0/23`、`2607:6bc0::/48`）命中 `DIRECT`，立即 `DELETE /connections/<id>` 强杀并触发熔断。
  - **Anthropic 不支持地区漂移熔断**：严格经本地 OpenClash 代理探测出口 GeoIP（支持无 `jq` 的 `jsonfilter`/`awk` 解析与缓存），出口漂移至 `CN/HK/MO/RU/BY/KP/IR/SY/CU` 或允许国家白名单之外时立即熔断。
  - **一键锁定当前出口 IP 与代理节点**：防止住宅/静态落地 IP 漂移或节点自动切换引发 Claude 账号风控。
  - **OpenClash Claude 强制代理规则生成器**：在 LuCI 与 CLI 一键生成可粘贴至 OpenClash 自定义规则的完整 `DOMAIN-SUFFIX` + `IP-CIDR` / `IP-CIDR6` 规则片段。
- 补全 `presets.json` 中 Claude 与 Claude Code 最新域名（`platform.claude.com`、`code.claude.com`、`docs.anthropic.com`、`mcp-proxy.anthropic.com`、`a-cdn.anthropic.com`、`clau.de` 等）。

## [1.0.0-r5] - 2026-11-26

### Fixed
- **BUG-018**：修复 OpenClash `rule` 分流模式下国内直连规则触发 `DIRECT` 单连接审计反复误熔断的问题；代理级直连回退（`proxy_mode=direct` / 主策略组选 `DIRECT`）始终拦截，单连接 `DIRECT` 严控在 `global` 模式下自动启用，并在 LuCI 新增 `forbid_direct_connections` 独立开关。
- **BUG-019**：修复代理正常返回 `HTTP 204` 但偶发高延迟触发误熔断的问题；`max_latency_ms` 默认调整为 `0`（不因延迟偏高误断网，如需按延迟熔断可手动填上限），默认探测超时放宽至 `5s`。

## [1.0.0-r4] - 2026-11-26

### Fixed
- **BUG-016**：自动兼容 OpenClash SOCKS5/HTTP(S) 代理认证（读取 UCI `config authentication` 与运行态 YAML `authentication:`，在健康探测与出口 IP 查询时携带 `--proxy-user`，解决开启代理认证时返回 `HTTP 407` 误熔断问题；凭据不输出至日志或 RPC）。
- **BUG-017**：修复 `opkg` 覆盖升级时 `prerm` 误触发 `teardown` 将 `enabled` 置 `0` 导致升级后服务停在 `INITIALIZING` 且防火墙规则缺失的问题；升级后自动保留启用状态并重启守护进程。

## [1.0.0-r3] - 2026-11-26

### Fixed
- **BUG-015**：健康检测 `socks5_https` 与公网出口 IP 探测新增本地代理端口自动选择与回退（`socks_port -> mixed_port (SOCKS5h / HTTP) -> http_port`，严格绑定本地 OpenClash 端口，绝不直连），并保留 `curl` 退出码与错误摘要便于排查；`local_port` 展示实际监听端口列表。
- 诊断页 nftables 计数器过滤未命名占位 `rule` 行，仅展示带 `ocks_cnt_` 标记的防泄漏统计项。

## [1.0.0-r2] - 2026-11-26

### Fixed
- **BUG-013**：离线安装 `.ipk` 报 `cannot find dependency jq/conntrack` 与 `incompatible with the architectures configured`。软件包依赖精简为 `libc, luci-base, rpcd`，运行时改用 OpenWrt 自带的 `ucode` / `jsonfilter` / `awk`，`jq`、`conntrack`、`curl` 变为可选（缺少 `curl` 时健康检测失败并保持熔断，不会放行直连）。
- **BUG-014**：`teardown` 与 `init.d stop` 在 `enabled=0` 时无限互相递归（卸载时进程风暴），已加入重入保护。

### Added
- `tests/integration/test_opkg_offline_install.sh`：在官方 OpenWrt rootfs 容器中离线 `opkg install/remove` 回归测试。

## [1.0.0] - 2026-11-25

### Added
- **双层防泄漏防火墙核心**：支持 Firewall4 (`nftables` `table inet ocks` + `ruleset-post`) 与 Firewall3 (`iptables` + `ip6tables` + `ipset`)，完整适配 OpenClash `fake-ip`、`redir-host`、`fake-ip-tun`、`redir-host-tun`、`fake-ip-mix`、`redir-host-mix` 模式，消除防火墙重载 5 秒泄漏窗口。
- **9 状态机 `procd` 守护进程**：开机 `START=18` 早启动默认阻断、防抖冷却、连续健康恢复门禁、进程异常自动拉起、崩溃保留 Layer 1 基础保护。
- **多层健康探测与出口 IP 白名单**：支持 12 种探测方法、5 种判定逻辑、Mihomo API 与 `/connections` `DIRECT` 回退实时拦截、公网出口 IPv4/CIDR/IPv6/前缀白名单校验。
- **旁路由专项审计与主路由规则生成器**：10 项旁路风险识别与 OpenWrt / RouterOS / pfSense / OPNsense / UniFi / 通用路由器隔离规则生成。
- **现代 LuCI 管理界面与最小权限 RPC**：8 大功能页面、在线设备发现与批量导入、9 套预置策略模板、9 种告警通知渠道、24h/7d/30d 统计导出、非破坏性故障模拟与 60 秒防失联自动回滚。
- **全套工具链与自动化测试**：统一 CLI 工具、`Makefile`、`install.sh`/`uninstall.sh`/`build.sh`/`doctor.sh`、GitHub Actions 多架构 CI 及 Linux `netns` + `tcpdump` 抓包防泄漏测试矩阵。
