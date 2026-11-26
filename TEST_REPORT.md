# 真实测试与性能验证报告 (`TEST_REPORT.md`)

## 1. 测试执行环境

- **宿主机环境**：macOS (`Darwin arm64`) + `/bin/dash` + Node.js `v24.14.1` + `jq`
- **隔离 Linux 内核网络测试环境**：Docker Desktop `29.4.0` (`aarch64` Linux Kernel VM, Debian Bookworm 容器 `ocks-netns-test:bookworm`)
  - 真实运行内核组件：`iproute2` (`ip netns`, `veth`, `bridge`, `dummy utun`, policy routing `fwmark 0x162`), `nftables` (`nft`), `iptables` / `ip6tables`, `ipset`, `conntrack`, `tcpdump`, `shellcheck`, `dash`

---

## 2. 自动化测试套件执行汇总

可通过 `./tests/run_all.sh` 一键复现全部结果：

| 测试套件 | 脚本路径 | 用例数 | 通过 | 失败 | 状态 |
|---|---|---:|---:|---:|---|
| 静态语法与规范检查 | `ShellCheck` (31 Shell 脚本) + `dash -n` + `node --check` (9 JS 视图) + `jq` | 43 | 43 | 0 | **已通过 (PASSED)** |
| 单元测试套件 | `tests/unit/test_unit_all.sh` | 59 | 59 | 0 | **已通过 (PASSED)** |
| 集成与生命周期套件 | `tests/integration/test_lifecycle_all.sh` | 14 | 14 | 0 | **已通过 (PASSED)** |
| 安全审计与注入 Fuzzing | `tests/security/test_security_audit.sh` | 6 | 6 | 0 | **已通过 (PASSED)** |
| Linux Netns + `tcpdump` 防泄漏专项 | `tests/firewall/test_netns_leak_matrix.sh` | 11 | 11 | 0 | **已通过 (PASSED)** |
| **合计** | `./tests/run_all.sh` | **133** | **133** | **0** | **全部通过** |

---

## 3. 防泄漏专项抓包实测明细（6 节点 `ip netns` + `tcpdump` 报文级验证）

构建了包含二层以太网交换机 (`ocks_sw/br_lan`)、受保护客户端 (`192.168.50.100` / `fd50::100`)、普通非受保护客户端 (`192.168.50.150`)、OpenWrt 旁路由 (`192.168.50.2` / `fd50::2`)、主路由 (`192.168.50.1` <-> `203.0.113.1`) 及外部互联网目标服务器 (`203.0.113.80` / `2001:db8:99::80`) 的真实内核转发拓扑：

| 编号 | 防泄漏验证项 | 实测验证方法与抓包证据 | 结果分类 |
|---|---|---|---|
| L-01 | 正常态受保护终端经代理通信，非受保护终端正常直连 | 受保护客户端经 `dstnat -> :7892` 获取 `INTERNET_OK`，`tcpdump` 确认主路由侧 **0 原始直连包**；`192.168.50.150` 直连成功 | **已通过 (PASSED)** |
| L-02 | OpenClash 崩溃/停止期间无未授权直连泄漏 | 清空 OpenClash 重定向并闭合 Layer 2，连续发送 TCP(`8080`)、UDP(`9999`)、QUIC(`UDP 443`)、ICMP，`tcpdump` 捕获 **0 泄漏包** | **已通过 (PASSED)** |
| L-03 | 防火墙重载 (`fw4 reload` + OpenClash 5s 缺失窗口) 无泄漏窗口 | 每 20ms 高频发包持续 1.6s 期间清空并重建放行态 `table inet fw4`（无 OpenClash 规则），`table inet ocks` 驻留内核，`tcpdump` 捕获 **0 泄漏包（0ms 窗口）** | **已通过 (PASSED)** |
| L-04 | 守护进程被 `kill -9` 强制杀死期间基础防护持续生效 | `kill -9` 终止守护进程且无 OpenClash 规则下发起 TCP/ICMP 直连，`tcpdump` 捕获 **0 泄漏包** | **已通过 (PASSED)** |
| L-05 | OpenClash 恢复后安全解除动态熔断且保留永久防直连层 | `ocks_fw_set_breaker 0` 后代理 TCP 恢复正常，同时未走代理的直连 UDP 仍被 `ocks_base_fwd` 100% 丢弃（**0 泄漏包**） | **已通过 (PASSED)** |
| L-06 | TUN 模式正常转发与已建立流在熔断瞬间截断 | `fake-ip-tun` 下 `utun`+`0x162` 命中 `ocks_cnt_l1_tun_v4_ok`；闭合熔断后同五元组后续报文命中 `ocks_cnt_l2_fwd_drop` 被立即截断 | **已通过 (PASSED)** |
| L-07 | IPv6 外部流量防绕过验证 | 受保护客户端从 `fd50::100` 向 `2001:db8:99::80` 发起 IPv6 连接，被 `ocks_base_fwd` 拦截，主路由侧 **0 外部 IPv6 包** | **已通过 (PASSED)** |
| L-08 | 同二层直接修改默认网关绕过旁路由复现与主路由隔离闭环 | 客户端网关改为 `192.168.50.1` 时复现二层绕过（证实单网口旁路由物理边界告警准确性）；在主路由加载生成的隔离规则后，客户端直连 **100% 阻断**，而旁路由 `192.168.50.2` 隧道与普通客户端 `192.168.50.150` 均正常通行 | **已通过 (PASSED)** |
| L-09 | 保留局域网通信同时阻断网关/公网明文 DNS (`53`/`853`) | 发送未授权 UDP 53 查询，在 RFC1918 局域网白名单规则前被 `ocks_dns_fwd` 精确丢弃（`ocks_cnt_dns_fwd_drop` 递增） | **已通过 (PASSED)** |
| L-10 | Firewall3 (`iptables` + `ip6tables` + `ipset`) 对等零泄漏验证 | 切换至 `fw3` 后端执行 `ipset restore` + `iptables-restore --noflush` + `ip6tables-restore --noflush`，实测 IPv4/IPv6 **0 泄漏包**且普通客户端正常直连 | **已通过 (PASSED)** |
| L-11 | SoC 硬件级 PPE 流量卸载 (`flow_offloading_hw`) 兼容性 | 软件 `flow offload @ft` 已通过 `priority -5` 前置拦截验证；MTK/QCA 专用硬件寄存器级 PPE 需物理路由器芯片验证 | **需要真实设备验证 (HARDWARE_REQUIRED)** |
| L-12 | 跨物理网管交换机 802.1Q VLAN 端口隔离 | Linux 内核接口与 VLAN 子接口匹配已验证；外部物理交换机 Tag/Untag 需现场交换机核验 | **需要真实设备验证 (HARDWARE_REQUIRED)** |

---

## 4. 不同设备规模与操作模式性能基准测试报告

在 Linux 内核网络命名空间中实测从配置校验、单趟 `awk` 集合编译到真实内核 `nft -f` / `ipset + iptables-restore` 装载耗时与内存占用：

| 受保护设备数量 | `fw4` (`nftables` 全量校验+原子装载) | `fw4` 动态熔断层热切换 (Layer 2 Toggle) | `fw3` (`ipset` + `iptables-restore` 全量装载) | Shell 进程峰值内存 (VmRSS) |
|---:|---:|---:|---:|---:|
| 1 台 | 190 ms | 119 ms | 216 ms | 1,428 KB (~1.4 MB) |
| 25 台 | 227 ms | 118 ms | 266 ms | 1,496 KB (~1.5 MB) |
| 100 台（设计目标） | 380 ms | 129 ms | 430 ms | 1,496 KB (~1.5 MB) |
| 250 台（超规格压测） | 682 ms | 169 ms | 866 ms | 1,496 KB (~1.5 MB) |

**检测频率资源评估**：
- 默认 `check_interval=2s` 下，常驻守护进程仅维持单个轻量 POSIX `sh` 循环（内存 ~1.5 MB，空闲期 0% CPU），所有状态文件与环形日志位于 `tmpfs`（`/tmp/openclash-killswitch`），**日常运行零 Flash 擦写**。
- 低性能 MIPS 路由器可将 `check_interval` 调至 `5s` 并设 `stats_enabled='0'`，进一步降低探测开销，同时 **第一层永久防直连保护在内核以 `O(1)` 哈希集合线速运行，不受检测间隔影响**。

---

## 5. 构建产物校验结果

执行 `./scripts/build.sh` 生成的可安装软件包：

- `dist/luci-app-openclash-killswitch_1.0.0-r1_all.ipk`（适用于 OpenWrt 21.02 / 22.03 / 23.05 / ImmortalWrt / iStoreOS `opkg`）
- `dist/luci-app-openclash-killswitch-1.0.0-r1.apk`（适用于 OpenWrt 24.10+ / Snapshot `apk`）
- `dist/luci-app-openclash-killswitch-1.0.0-src.tar.gz`（完整源码归档）
- `dist/SHA256SUMS`（SHA-256 完整性校验清单）
