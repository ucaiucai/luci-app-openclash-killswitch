# 缺陷与问题跟踪记录 (`BUGS.md`)

本文档如实记录开发、自测、防火墙实测与安全审计过程中发现的所有问题、根因及修复状态。

| 编号 | 发现阶段 | 严重度 | 问题描述与根因 | 状态 | 修复方案 |
|---|---|---|---|---|---|
| BUG-000 | 阶段一调研 | 高（上游机制风险） | OpenClash `/etc/init.d/openclash` 在防火墙重载时执行 `sleep 5` 后才重建自身规则，若本插件挂载在 `inet fw4` 内会一同被清空导致 5s 泄漏 | 已在设计阶段规避 | 使用独立 `table inet ocks` + `/usr/share/nftables.d/ruleset-post/`，并避免在 `fw4` 脚本型 include 顶层调用 `config_load` |
| BUG-001 | 阶段六自测 | 中 | `ocks_valid_url` 中 POSIX ERE 字符类 `[...\[\]...]` 在非 GNU `grep` 下不支持反斜杠转义 `\]`，导致提前闭合字符类报错 | 已修复 | 将 `]` 置于字符类首位 `^[]A-Za-z0-9._~:/?#@!$&()*+,;=%[-]+$`，兼容所有 POSIX/BusyBox/BSD/GNU `grep` |
| BUG-002 | 阶段六自测 | 低 | 系统首次未初始化运行目录时直接执行 `openclash-killswitch status` 未创建 `/tmp/openclash-killswitch` 导致写入 `state.json` 失败 | 已修复 | 在 `ocks_fsm_write_state_json` 入口补充调用 `ocks_ensure_dirs` |
