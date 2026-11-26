# 配置参考手册 (`docs/configuration.md`)

配置文件路径：`/etc/config/openclash-killswitch`（权限固定为 `0600`）。所有配置均可通过 **LuCI → 服务 → OpenClash Kill Switch** 图形化完成，无需手动编辑脚本。

## 1. `config global 'global'` 全局配置项

| 参数名 | 默认值 | 可选值 | 说明 |
|---|---|---|---|
| `enabled` | `1` | `0` / `1` | 是否启用插件保护 |
| `mode` | `strict` | `strict` / `smart` / `monitor_only` | 严格模式禁止一切直连豁免组合 |
| `strict_no_leak` | `1` | `0` / `1` | 严格模式下强制为 `1` |
| `ipv4_protect` | `1` | `0` / `1` | IPv4 防泄漏开关 |
| `ipv6_protect` | `1` | `0` / `1` | IPv6 防泄漏开关 |
| `ipv6_mode` | `block_wan` | `block_wan` / `proxy_all` / `lan_only` / `allowlist` | IPv6 具体管控策略 |
| `boot_block` | `1` | `0` / `1` | 开机初始化阶段默认阻断 |
| `auto_recover` | `1` | `0` / `1` | 健康恢复达标后自动解除第二层动态熔断 |
| `firewall_backend` | `auto` | `auto` / `fw4` / `fw3` | 防火墙后端自动识别或手动指定 |
| `topology` | `auto` | `auto` / `main_router` / `single_nic_bypass` / `dual_nic_bypass` / `router_on_a_stick` / `isolated_vlan` / `multi_lan` / `multi_wan` | 网络拓扑识别模式 |
| `dns_leak_protect` | `1` | `0` / `1` | 拦截非授权 53/853 转发并配合全流量代理管控 DoH |
| `forbid_direct` | `1` | `0` / `1` | 审计并阻断 OpenClash `DIRECT` 规则与活跃直连连接 |
| `reload_protect` | `1` | `0` / `1` | 防火墙重载无窗口保护 |
| `check_interval` | `2` | 正整数（秒） | 后台健康检测周期 |
| `check_timeout` | `2` | 正整数（秒） | 单次探测连接超时 |
| `fail_threshold` | `1` | 正整数 | 连续失败多少次立即触发熔断 |
| `recover_threshold` | `5` | 正整数 | 连续成功多少次才解除动态熔断 |
| `cooldown_seconds` | `3` | 正整数（秒） | 熔断后最小防抖冷却时间 |
| `allow_lan` | `1` | `0` / `1` | 是否保留 RFC1918 / ULA 局域网内部访问 |
| `allow_soft_router_admin` | `1` | `0` / `1` | 熔断时保留对软路由 SSH/LuCI 的管理访问（防锁死） |
| `allow_main_router_admin` | `0` | `0` / `1` | 是否允许受保护终端直接访问主路由管理 IP |
| `log_enabled` | `1` | `0` / `1` | 是否启用运行日志 |
| `log_level` | `INFO` | `DEBUG` / `INFO` / `WARN` / `ERROR` | 日志级别 |
| `confirm_timeout` | `60` | `>=15`（秒） | 危险配置限时确认自动回滚超时秒数 |

## 2. 其他核心配置段

- `config openclash 'openclash'`：OpenClash 自动探测与手动端口/接口/标记覆盖。
- `config device '<id>'`：单台设备、IP 范围、CIDR、IPv6、前缀、MAC、主机名、DHCP 租约、接口、VLAN、Zone 保护定义；支持 `priority` 优先级与 `manual_block` 独立熔断。
- `config device_group '<id>'`：设备组定义及整组熔断开关。
- `config policy '<id>'`：7 种流量保护范围与预置模板关联。
- `config health_check '<id>'`：多组检测方式、5 种判定逻辑（`any_fail`/`critical_fail`/`majority_fail`/`all_fail`/`weighted`）及 TLS 证书验证。
- `config exit_ip '<id>'`：公网出口 IPv4/CIDR/IPv6/前缀白名单与突变响应策略（`block`/`manual_confirm`/`alert`）。
- `config schedule '<id>'`：全天/工作日/自定义星期/时间段/临时熔断/暂停检测。
- `config notification '<id>'`：9 种通知渠道配置。
- `config allowlist '<id>'`：局域网、受信任 DNS 与特定目标白名单。
