# 系统架构详解 (`docs/architecture.md`)

## 1. 设计总览

`luci-app-openclash-killswitch` 采用 **内核态双层防火墙强管控 + 用户态非阻塞有限状态机守护 + 最小权限 LuCI/RPC 控制台** 的三层分离架构：

```text
+-------------------------------------------------------------------------+
|                        LuCI 客户端 JS 管理界面                            |
|  仪表盘 | 全局与联动 | 设备与分组 | 策略与模板 | 健康与出口 | 旁路由 | 诊断 |
+------------------------------------+------------------------------------+
                                     | ubus RPC (ACL 最小权限读写分离)
                                     v
+-------------------------------------------------------------------------+
|               /usr/libexec/rpcd/openclash-killswitch                    |
|               /usr/bin/openclash-killswitch (统一 CLI)                  |
+-----------------+------------------+------------------+-----------------+
                  |                  |                  |
                  v                  v                  v
       +------------------+ +------------------+ +------------------+
       |   procd 守护进程   | | OpenClash 联动层  | | 旁路由安全诊断器  |
       |  9 状态机 + 防抖  | | UCI/YAML/API审计 | | 6平台主路由生成器 |
       +--------+---------+ +--------+---------+ +------------------+
                |                    |
                v                    v
+-------------------------------------------------------------------------+
|                  Linux Netfilter 双层防泄漏数据平面                        |
|  [Layer 1: 永久防直连基础层]  ocks_base_fwd (独立于守护进程常驻内核)       |
|  [Layer 2: 动态健康熔断层]    ocks_dyn_in + ocks_dyn_fwd + conntrack清理  |
|  支持后端: Firewall4 (nftables `table inet ocks`) / Firewall3 (iptables)|
+-------------------------------------------------------------------------+
```

## 2. 关键可靠性机制

1. **进程崩溃安全**：Layer 1 常驻于内核 `table inet ocks`（或 `OCKS_FWD`）。即便 `openclash-killswitch` 守护进程被 `kill -9` 或异常退出，受保护设备的直连流量依然被 Layer 1 100% 阻断。
2. **重载零空窗**：OpenClash 原生防火墙重载存在 `sleep 5` 延迟。本插件独立于 `inet fw4` 表存在，`fw4 reload` 与 `fw4 restart` 期间规则零中断（0ms 窗口），并通过 `/usr/share/nftables.d/ruleset-post/` 覆盖 `fw4 flush && start`。
3. **启动顺序抢占**：`/etc/init.d/openclash-killswitch` 设定 `START=18`，早于 `firewall(19)`、`network(20)` 和 `openclash(99)`，开机即处于闭合阻断态，直至 OpenClash 启动并通过连续健康校验后才放行代理路径。
4. **防 Flash 磨损**：高频状态快照（`state.json`、`fsm.env`）、健康探测明细、环形日志与趋势统计默认全部存储于 `/tmp/openclash-killswitch`（`tmpfs` 内存文件系统）。
