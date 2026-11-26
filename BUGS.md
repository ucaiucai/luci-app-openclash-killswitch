# 缺陷与问题跟踪记录 (`BUGS.md`)

本文档如实记录开发、自测、防火墙实测与安全审计过程中发现的所有问题、根因及修复状态。

| 编号 | 发现阶段 | 严重度 | 问题描述与根因 | 状态 | 修复方案 |
|---|---|---|---|---|---|
| BUG-000 | 阶段一调研 | 高（上游机制风险） | OpenClash `/etc/init.d/openclash` 在防火墙重载时执行 `sleep 5` 后才重建自身规则，若本插件挂载在 `inet fw4` 内会一同被清空导致 5s 泄漏 | 已在设计阶段规避 | 使用独立 `table inet ocks` + `/usr/share/nftables.d/ruleset-post/`，并避免在 `fw4` 脚本型 include 顶层调用 `config_load` |
| BUG-001 | 阶段六自测 | 中 | `ocks_valid_url` 中 POSIX ERE 字符类 `[...\[\]...]` 在非 GNU `grep` 下不支持反斜杠转义 `\]`，导致提前闭合字符类报错 | 已修复 | 将 `]` 置于字符类首位 `^[]A-Za-z0-9._~:/?#@!$&()*+,;=%[-]+$`，兼容所有 POSIX/BusyBox/BSD/GNU `grep` |
| BUG-002 | 阶段六自测 | 低 | 系统首次未初始化运行目录时直接执行 `openclash-killswitch status` 未创建 `/tmp/openclash-killswitch` 导致写入 `state.json` 失败 | 已修复 | 在 `ocks_fsm_write_state_json` 入口补充调用 `ocks_ensure_dirs` |
| BUG-003 | 阶段十一单测 | 高 | `ocks_ipv4_in_cidr` 调用 `ocks_valid_ipv4` 时共用未加前缀的全局变量 `_ip`，导致原输入 IP 被覆盖引起误匹配 | 已修复 | 为 `core.sh` 各校验与计算函数隔离独立命名前缀变量（`_v4_*`、`_c4_*`、`_in_*`） |
| BUG-004 | 阶段十一单测 | 高 | `ocks_valid_url` 中 `case` 字符集对 `$` 转义在不同 POSIX Shell 下存在差异且正则字符类仍允许 `$` | 已修复 | 改为显式逐项 `case` 拦截 `*'$'*` / `*'`'*` / `*';'*` 等全部元字符并从正则移除 `$` 與 `&` |
| BUG-005 | 阶段十一单测 | 中 | `ocks_redact_sensitive` 使用 GNU `sed` 扩展的 `/gi` 修饰符，在 BSD/BusyBox `sed` 下不识别导致 Bearer 与 Telegram Bot URL 未脱敏 | 已修复 | 移除非标准 `/i` 标志，改用纯 POSIX ERE 模式匹配所有敏感凭据格式 |
| BUG-006 | 阶段十一集成 | 低 | `scripts/doctor.sh` 中 `printf '---...'` 以连字符开头被 POSIX `printf` 识别为非法选项 | 已修复 | 改为 `printf -- '---...\n'` |
| BUG-007 | 阶段十一单测 | 低 | `ocks_fsm_save` 在开启 `set -u` 的调用者未先执行 `ocks_fsm_load` 时访问未定义 `FSM_*` 变量报错 | 已修复 | 为 `ocks_fsm_save` 与 `ocks_fsm_write_state_json` 所有状态变量提供安全默认值 `${FSM_*:-...}` |
| BUG-008 | 阶段十一集成 | 中 | `firewall-iptables.sh` 中 `printf '-F %s\n'` 未加 `--` 被 POSIX `printf` 当作选项报错 | 已修复 | 改为 `printf -- '-F %s\n' "$_ch"` |
| BUG-009 | 阶段十二 ShellCheck | 高 | `core.sh` `ocks_valid_safe_path` 中 `case` 字符类 `[\n\r]` 将字面字母 `'n'` 和 `'r'` 误判为非法字符，拒绝包含 `n`/`r` 的合法路径 | 已修复 | 改用字面换行/回车变量匹配并移除字符类中的 `\n\r` |
| BUG-010 | 阶段十二 ShellCheck | 低 | `openclash-killswitch` CLI `devices` 子命令中 `printf '--- ...'` 未加 `--` 触发 POSIX `SC3045` 告警 | 已修复 | 改为 `printf -- '--- ...'` |
| BUG-011 | 阶段十一防泄漏实测 | 高 | 双栈环境下触发熔断清理 `conntrack` 时，`ocks_valid_ipv6` 内部变量 `_rc`（右侧冒号计数）覆盖了 `firewall.sh` 调用栈外层的退出码变量 `_rc=0`，导致 `ocks_fw_set_breaker 1` 虽已生效却误返回 `1` | 已修复 | 将 `ocks_valid_ipv6` 内部变量重命名为 `_v6_lc`/`_v6_rc`，并将 `firewall.sh` 返回码隔离为 `_fw_rc`/`_brk_rc` |
| BUG-012 | 阶段十一防泄漏实测 | 低 | 仅编译目标集合后直接切换到 `fw3` 后端装载 `ipset` 时，若尚未调用 `ocks_oc_extract_proxy_servers`，`proxy_servers_v4/v6.list` 文件未创建触发 `awk` 文件不存在提示 | 已修复 | 在 `_ocks_ipset_populate_script` 入口自动确保提取代理服务器列表并增加文件存在判断 |
| BUG-013 | 真机离线安装反馈 | 高（无法安装） | iStoreOS / OpenWrt 离线上传 `.ipk` 时 `opkg` 报 `cannot find dependency jq / conntrack` 及 `incompatible with the architectures configured`。根因：`Depends:` 声明了 stock 固件未预装、且离线无软件源可解析的 `jq`、`conntrack`、`curl`、`ip-full`、`ca-bundle`；任一依赖无法解析时 opkg 会拒绝候选包并输出误导性的"架构不兼容"信息（`Architecture: all` 本身无误） | 已修复（1.0.0-r2） | `Depends` 精简为 `libc, luci-base, rpcd`；新增 `json-helper.uc`（ucode）与 `ocks_json_valid` / `ocks_json_tpl_values`（jsonfilter），移除全部运行时 `jq` 硬依赖；CSV 导出改为纯 awk；`conntrack` 原本即为可选（Layer 2 位于 `ct state established` 之前）。新增 `tests/integration/test_opkg_offline_install.sh` 在官方 OpenWrt 21.02/22.03/23.05/24.10 rootfs 中离线 `opkg install` 回归 |
| BUG-014 | BUG-013 容器回归测试 | 严重（卸载时进程风暴） | `openclash-killswitch teardown` 先写 `enabled=0` 再调用 `/etc/init.d/openclash-killswitch stop`，而 `stop_service` 在 `enabled=0` 时又调用 `teardown`，形成无限互相递归，`opkg remove`（prerm）或 LuCI 解除保护时会持续派生进程 | 已修复 | 双向 `OCKS_IN_TEARDOWN=1` 重入保护；回归测试在 30s 看门狗下验证 `opkg remove` 正常结束且无残留进程 |
| BUG-015 | iStoreOS 24.10.7 真机实测 | 高（误熔断与诊断不透明） | 真机 OpenClash 正常运行时 `socks5_https` 探测持续 0ms 失败（且出口 IP 为空），因 `health.sh` 固定连接 `socks_port (7891)` 未在 7891 未监听/认证失败时回退至本地 `mixed_port (7893)`，且丢弃 `curl` 错误码与 stderr；同时 `firewall-nft.sh` 计数器输出包含无 `comment` 的占位行 `rule` | 已修复（1.0.0-r3） | 新增 `ocks_resolve_proxy_uri` 自动选择活跃本地代理端口（`socks_port -> mixed_port -> http_port`，绝不回退直连），探测失败时回退本地 `mixed_port` 并输出 `curl_rc` 与 stderr 摘要；`ocks_fw_nft_counters` 仅输出带 `ocks_cnt_` 标记的计数项 |
