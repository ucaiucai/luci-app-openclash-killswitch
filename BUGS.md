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
