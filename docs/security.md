# 安全审计报告、已知限制与优化路线图 (`docs/security.md`)

## 1. 安全审计检查项（对照安全规范逐项核验）

| 审计维度 | 实现措施 | 审计结论 |
|---|---|---|
| Shell 命令注入防护 | 全代码库禁止对外部输入执行 `eval`；所有 UCI、RPC、CLI、DHCP 主机名、URL 参数均通过 `core.sh` 白名单函数（`ocks_valid_*`）严格校验 | **通过** |
| LuCI XSS 防护 | 全部 8 个前端视图采用原生 `E('tag', attrs, children)` DOM API 构建文本节点，零 `innerHTML` / `document.write` 拼接不可信字符串 | **通过** |
| RPC 最小权限控制 | `acl.d/luci-app-openclash-killswitch.json` 严格分离 `read` 与 `write` ubus 方法；后端 `/usr/libexec/rpcd/openclash-killswitch` 仅接受固定枚举动作，不提供任意 Shell 执行接口 | **通过** |
| 任意文件读写防护 | `ocks_valid_safe_path` 拒绝一切相对路径、`..` 目录穿越及白名单目录外访问 | **通过** |
| 敏感凭据防泄漏 | `/etc/config/openclash-killswitch` 强制 `0600` 权限；`ocks_redact_sensitive` 自动脱敏 Bearer Secret、Bot Token、Webhook URL、SMTP 密码，普通日志与诊断报告不含明文密钥 | **通过** |
| TLS 证书校验 | 健康检测与出口查询默认开启严格 TLS 证书验证（`tls_verify=1`）；严格模式下强制校验 CA 证书链 | **通过** |
| 并发锁与竞争防护 | 防火墙更新、配置导入回滚与守护进程单实例均通过 `ocks_lock_acquire`（PID 存活校验原子锁）与 `iptables -w 5` / `nft -f` 原子事务保护 | **通过** |

---

## 2. 已知客观技术限制（Known Limitations）

1. **单网口同二层旁路由物理边界**：若受保护终端未将流量发往旁路由（如手工改主路由网关、接收主路由 IPv6 RA 或连接手机热点），单靠旁路由本地网卡无法物理截获报文。必须部署“旁路由专项防护”生成的主路由防火墙规则，或采用独立 VLAN / 双网口物理隔离。
2. **冷启动早期内核微窗口**：在系统上电到 `S18 openclash-killswitch` 执行前，`S20 network` 尚未启用接口转发，正常情况下无转发流量；若特殊定制固件在 `S10` 提前开启网桥或硬件交换直通，需依赖上游主路由规则兜底。
3. **动态域名代理节点的 `OUTPUT` 区分边界**：当代理订阅节点使用 CDN 动态域名而非固定 IP 时，Linux 内核 Netfilter 无法仅凭加密载荷区分 Mihomo 发起的代理握手与 `DIRECT` 连接，此时依赖 Mihomo API 规则与 `/connections` 实时连接链审计及强制断流保护。
4. **域名分流策略边界**：由于 CDN 共享 IP、DNS 缓存、内置 DoH 与 TLS ECH，预置应用域名模板（如 Claude/ChatGPT）仅作为辅助，强烈建议对高敏感终端使用默认的**设备级全流量防直连策略**。
5. **硬件级流量卸载（Hardware PPE Offload）**：部分 MTK/QCA SoC 开启硬件 PPE 后可能绕过后续软件钩子，建议在受保护环境中关闭硬件流量卸载并在真实硬件上复核。

---

## 3. 后续版本演进与优化计划（Roadmap）

1. **cgroup v2 / eBPF Socket 级进程出站审计**：在支持 eBPF (`CONFIG_BPF_LSM` / `cgroup_skb`) 的高版本 OpenWrt 24.10+ 内核上，通过可选 eBPF 钩子精确追踪 Mihomo 套接字标记。
2. **主路由状态主动探针**：支持从旁路由周期发送带标记的受控探测验证主路由隔离规则是否仍然在线生效。
3. **更多语言包支持**：基于 `po/templates/openclash-killswitch.pot` 扩展繁体中文（`zh_Hant`）、日文（`ja`）等社区翻译。
