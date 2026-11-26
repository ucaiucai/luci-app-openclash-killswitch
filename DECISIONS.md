# 关键技术决策记录 (`DECISIONS.md`)

本文档记录项目开发过程中的核心架构与实现决策及其技术依据。

## ADR-001：使用独立 `table inet ocks` + `nftables.d/ruleset-post` 消除防火墙重载泄漏窗口
- **背景**：核实 OpenClash 官方 `/etc/init.d/openclash` 发现，其在响应防火墙重载（`reload_service firewall`）时硬编码 `sleep 5` 后再异步恢复 `inet fw4` 中的 `openclash*` 链，导致每次 `fw4 reload` / WAN 重连存在 5 秒以上的明文直连窗口。
- **决策**：
  1. 在 `fw4` 环境下，所有 Kill Switch 规则置于独立命名空间表 `table inet ocks`，Hook 优先级设为 `filter - 5`（`-5`），先于 `inet fw4`（优先级 `0`）和 `flow offload @ft` 执行。
  2. 由于 `fw4 reload` 与 `fw4 restart` 仅操作 `table inet fw4`，`table inet ocks` 在重载期间驻留内核**零中断（0ms 窗口）**。
  3. 同时将渲染后的规则集软链接至 `/usr/share/nftables.d/ruleset-post/99-openclash-killswitch.nft`，确保即便执行 `fw4 flush && fw4 start`，`table inet ocks` 也在与 `table inet fw4` 同一个 `nft -f` 原子事务中恢复。
  4. 注意 `fw4` `main.uc` 在运行 `type='script'` include 时注入 `config() { exit 1; }`，因此我们的 `/usr/share/openclash-killswitch/firewall.include` 采用独立进程调用 `/usr/bin/openclash-killswitch firewall-sync`，彻底规避 `config()` 冲突。

## ADR-002：针对不同 OpenClash 运行模式（REDIRECT / TProxy / TUN / Mixed）设计差异化规则路径
- **背景**：在 REDIRECT 和 TProxy 模式下，正常代理流量经 `PREROUTING` 后进入本地 `INPUT` 链，绝不经过 `FORWARD`；而在 TUN（`fake-ip-tun`/`redir-host-tun`）和 Mixed（`*-mix` 的 UDP）模式下，代理流量被打上 `0x162` 标记后通过策略路由进入 `FORWARD` 且出接口为 `utun`，并且 OpenClash 会在 `inet fw4 forward` 顶部插入 `oifname utun accept`。
- **决策**：
  - 绝不使用单一粗糙的 `FORWARD DROP`。
  - 在 `REDIRECT/TProxy` 模式下，Layer 1 永久阻断受保护设备的全部外部 `FORWARD`；Layer 2 在熔断时于 `INPUT` 阻断代理端口及 `mark 0x162`。
  - 在 `TUN` 模式下，Layer 1 在 `ocks` `forward`（优先级 `-5`）仅放行 `oifname == tun_device` 且携带 `mark 0x162` 的报文（由后续链完成转发），永久丢弃一切 `oifname != tun_device` 的直连转发；Layer 2 在熔断时于 `ocks_dyn_fwd` 直接丢弃 `oifname == tun_device`，由于 Netfilter 跨表任一 `drop` 即丢弃报文，可精准压制 `inet fw4` 中的 `oifname utun accept`。
  - 在 `Mixed` 模式下，Layer 1 在 `FORWARD` 禁止受保护设备的 TCP 流量，仅对 UDP/ICMP 允许受控 `utun` 路径。

## ADR-003：开机启动顺序设为 `START=18`（早于 `firewall` `START=19` 与 `openclash` `START=99`）
- **背景**：OpenWrt 中 `/etc/init.d/firewall` 为 `START=19`，`/etc/init.d/network` 为 `START=20`，`/etc/init.d/openclash` 为 `START=99`。从网络就绪（`S20`）到 OpenClash 启动完成（`S99` + `delay_start` + 内核初始化）之间存在数十秒空窗期。
- **决策**：将 `/etc/init.d/openclash-killswitch` 设为 `START=18`、`STOP=91`。开机时第一时间装载 Layer 1 + Layer 2（当 `boot_block=1` 时默认闭合），确保网卡 up 之前防泄漏规则已就绪；直到 OpenClash 完成启动并通过连续健康校验后，状态机才解除 Layer 2。

## ADR-004：引入 `/usr/libexec/rpcd/openclash-killswitch` 实现最小权限 RPC 接口
- **背景**：建议目录结构包含 `root/usr/share/rpcd/`（存放 `acl.d/*.json`），而现代无 Lua 依赖的客户端 LuCI JS 应用需要后端 ubus RPC 对象来执行受控操作，且安全规范严禁向前端暴露任意命令执行接口（如通用 `fs.exec`）。
- **决策**：在保留建议目录结构全部路径的基础上，增加标准 OpenWrt `rpcd` 可执行插件目录 `root/usr/libexec/rpcd/openclash-killswitch`，仅暴露白名单化的固定方法与固定 JSON 参数，并在 `root/usr/share/rpcd/acl.d/luci-app-openclash-killswitch.json` 中严格拆分 `read` 与 `write` 权限。

## ADR-005：POSIX Shell + 原生 LuCI Client-Side JS 实现全架构零交叉编译门槛
- **背景**：需兼容 OpenWrt 21.02 / 22.03 / 23.05 / 24.10+ 及 ImmortalWrt / iStoreOS，覆盖 x86_64、ARM64、ARM32 等架构。
- **决策**：核心后端全部采用严格通过 ShellCheck 校验的 POSIX `/bin/sh`（兼容 BusyBox `ash` 与 `dash`），前端采用现代 LuCI 客户端 JavaScript（`view`、`form`、`ui`、`rpc`、`uci`、`poll`），`PKGARCH:=all` 平台无关；同时在 `Makefile` 中支持标准 OpenWrt SDK 编译，并提供 `scripts/build.sh` 支持独立生成标准 `.ipk` 与 `.apk` 软件包。

## ADR-006：`stop`、`unblock` 与 `disable-protection` 语义严格分离
- **背景**：核心原则要求守护进程停止或崩溃时基础防直连保护（Layer 1）不得自动消失。
- **决策**：
  - `openclash-killswitch stop`：仅停止健康检测守护进程并默认切入安全阻断或维持 Layer 1 永久防直连规则，**绝不删除 Layer 1**。
  - `openclash-killswitch unblock`：解除 `MANUAL_BLOCKED` 手动熔断并触发健康重检，**绝不删除 Layer 1**。
  - 仅显式执行 `openclash-killswitch teardown --confirm-unprotected`（或在卸载脚本/LuCI 明确停用插件确认后）才会移除 Layer 1 防直连保护。

## ADR-007：开源许可证选用 Apache-2.0
- **背景**：OpenWrt LuCI 官方应用（如 `luci.mk`、`luci-app-firewall`、`luci-app-banip`）采用 `Apache-2.0`，且本项目不复制或衍生 OpenClash（GPL-3.0）或 Mihomo（GPL-3.0）源码，仅通过系统配置与标准 HTTP REST API 交互。
- **决策**：采用 `Apache-2.0` 许可证，清晰友好且完全符合 OpenWrt/LuCI 生态规范。
