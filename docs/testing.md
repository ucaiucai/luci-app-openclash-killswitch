# 自动化测试与防泄漏实测指南 (`docs/testing.md`)

本项目构建了四级自动化测试验证体系，严禁伪造测试结果或仅以模拟返回值代替真实网络路径验证。

## 1. 测试套件结构

- `tests/unit/test_unit_all.sh`：单元测试（UCI 解析、IPv4/IPv6/CIDR/Range/MAC/URL 注入校验、CIDR 区间分解、9 状态机转换、5 种健康判定逻辑、出口白名单匹配、日志轮转与脱敏、配置迁移与回滚）。
- `tests/integration/test_lifecycle_all.sh`：集成与生命周期测试（OpenClash 启动/崩溃/重启/节点切换/`DIRECT` 回退拦截、多设备优先级消解、120 台大规模设备性能基准、安装/升级保留配置/卸载/回滚、RPC 接口调用）。
- `tests/security/test_security_audit.sh`：安全审计测试（Shell 命令注入载荷拦截、零危险 `eval` 扫描、LuCI XSS/DOM 安全扫描、rpcd ACL 最小权限核验、配置文件 `0600` 权限与凭据脱敏校验）。
- `tests/firewall/test_netns_leak_matrix.sh` + `tests/firewall/run_docker_netns_tests.sh`：**真实 Linux 内核网络命名空间防泄漏专项抓包测试**。

## 2. 防泄漏专项测试网络拓扑（Linux `ip netns` + `veth` + `tcpdump`）

在特权 Linux 容器或虚拟机中自动构建完整隔离网络：

- `ns_client`：受保护终端（`192.168.50.100` / `fd50::100`）与非受保护普通终端（`192.168.50.150`）
- `ns_softrouter`：OpenWrt 旁路由/软路由节点（运行真实 `nftables` `fw4` 与 `iptables`/`ip6tables`/`ipset` `fw3`、`utun` 虚拟隧道、本地代理端口与 Kill Switch 双层规则）
- `ns_mainrouter`：主路由与公网网关模拟器（桥接同二层旁路测试 + WAN 转发器）
- `ns_internet`：模拟外部互联网目标服务器与 `tcpdump` 抓包探针（实时监控 WAN 侧是否存在哪怕 **1 个明文直连数据包**）

逐项验证 10 大核心防泄漏场景：
1. 正常状态下受保护终端流量经代理隧道（REDIRECT / TUN `utun`）正常通信，非受保护终端正常直连。
2. OpenClash 崩溃/停止瞬间，受保护终端 TCP / UDP / QUIC(`UDP 443`) / ICMP **0 包明文泄漏至 WAN**。
3. 防火墙重载（`fw4 reload` 模拟清空 `inet fw4`）高频连续发包期间，`table inet ocks` 保持 **0 包泄漏窗口**。
4. Kill Switch 守护进程被 `kill -9` 强制杀死期间，Layer 1 永久防直连保护依然 100% 阻断直连。
5. OpenClash 恢复健康并满足防抖次数后，安全解除 Layer 2 恢复代理通信，且 Layer 1 未被删除。
6. 故障发生前已建立的存量长连接在熔断瞬间被阻断（验证无 `conntrack established` 残余直连泄漏）。
7. IPv6 流量在 `block_wan` 下无法绕过 IPv4 保护泄漏至外部 IPv6 网络。
8. 同二层网络终端强行将默认网关改为主路由时的二层绕过复现，以及加载本插件生成的**主路由隔离规则**后的 100% 闭环阻断验证。
9. 明文 DNS (`UDP/TCP 53`) 与 DoT (`TCP 853`) 发往主路由或公网 DNS 时的拦截验证。
10. OpenClash 进程自身 `OUTPUT` 尝试不经代理服务器 IP 直连目标网站时的严格拦截验证。

## 3. 运行全部测试

```sh
# 运行本地静态检查 + 单元 + 集成 + 安全审计 + Docker Linux netns 抓包测试
./tests/run_all.sh
```
