#!/bin/sh
# shellcheck shell=sh
# OpenClash Kill Switch - Comprehensive Unit Test Suite
# Covers: UCI parser, validators, CIDR/IPv6 math, conflict check, config rollback, FSM, 5 health judgments, exit IP, logging, rule rendering.

set -eu

SCRIPT_DIR="$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)"
PROJECT_ROOT="$(CDPATH='' cd -- "${SCRIPT_DIR}/../.." && pwd)"

PASS=0
FAIL=0

assert_eq() {
	_actual="$1"
	_expected="$2"
	_msg="$3"
	if [ "$_actual" = "$_expected" ]; then
		PASS=$(( PASS + 1 ))
		printf '[ PASS ] %s\n' "$_msg"
	else
		FAIL=$(( FAIL + 1 ))
		printf '[ FAIL ] %s (expected="%s", actual="%s")\n' "$_msg" "$_expected" "$_actual" >&2
	fi
}

assert_ok() {
	_msg="$1"
	shift
	if "$@"; then
		PASS=$(( PASS + 1 ))
		printf '[ PASS ] %s\n' "$_msg"
	else
		FAIL=$(( FAIL + 1 ))
		printf '[ FAIL ] %s\n' "$_msg" >&2
	fi
}

assert_fail() {
	_msg="$1"
	shift
	if "$@"; then
		FAIL=$(( FAIL + 1 ))
		printf '[ FAIL ] %s (expected failure, got 0)\n' "$_msg" >&2
	else
		PASS=$(( PASS + 1 ))
		printf '[ PASS ] %s\n' "$_msg"
	fi
}

SANDBOX="$(mktemp -d)"
trap 'rm -rf "$SANDBOX"' EXIT INT TERM

setup_sandbox() {
	rm -rf "${SANDBOX:?}/"*
	mkdir -p "${SANDBOX}/etc/openclash"
	cp -R "${PROJECT_ROOT}/root/"* "${SANDBOX}/"
	cp "${PROJECT_ROOT}/tests/fixtures/mock_openclash.uci" "${SANDBOX}/etc/config/openclash"
	cp "${PROJECT_ROOT}/tests/fixtures/mock_config.yaml" "${SANDBOX}/etc/openclash/prod.yaml"
	cat > "${SANDBOX}/etc/config/network" <<'EOF'
config interface 'lan'
	option device 'br-lan'
	option ipaddr '192.168.1.2'
	option gateway '192.168.1.1'
EOF
	export OCKS_ROOT="$SANDBOX"
	export OCKS_LIB_DIR="${SANDBOX}/usr/lib/openclash-killswitch"
	export OCKS_CONF_DIR="${SANDBOX}/etc/config"
	export OCKS_CONF_FILE="${SANDBOX}/etc/config/openclash-killswitch"
	export OCKS_SHARE_DIR="${SANDBOX}/usr/share/openclash-killswitch"
	export OCKS_PRESETS_FILE="${OCKS_SHARE_DIR}/templates/presets.json"
	export OCKS_DATA_DIR="${SANDBOX}/etc/openclash-killswitch"
	export OCKS_BACKUP_DIR="${OCKS_DATA_DIR}/backups"
	export OCKS_RUN_DIR="${SANDBOX}/tmp/openclash-killswitch"
	export OCKS_VAR_ETC_DIR="${SANDBOX}/var/etc/openclash-killswitch"
	export OCKS_MOCK_FW_BACKEND="fw4"
	export OCKS_MOCK_FW_DRY="1"
	export OCKS_MOCK_NOTIFY_DRY="1"
}

setup_sandbox
# shellcheck source=../../root/usr/lib/openclash-killswitch/core.sh
. "${OCKS_LIB_DIR}/core.sh"
# shellcheck source=../../root/usr/lib/openclash-killswitch/logging.sh
. "${OCKS_LIB_DIR}/logging.sh"
# shellcheck source=../../root/usr/lib/openclash-killswitch/config.sh
. "${OCKS_LIB_DIR}/config.sh"
# shellcheck source=../../root/usr/lib/openclash-killswitch/network.sh
. "${OCKS_LIB_DIR}/network.sh"
# shellcheck source=../../root/usr/lib/openclash-killswitch/devices.sh
. "${OCKS_LIB_DIR}/devices.sh"
# shellcheck source=../../root/usr/lib/openclash-killswitch/openclash.sh
. "${OCKS_LIB_DIR}/openclash.sh"
# shellcheck source=../../root/usr/lib/openclash-killswitch/firewall.sh
. "${OCKS_LIB_DIR}/firewall.sh"
# shellcheck source=../../root/usr/lib/openclash-killswitch/health.sh
. "${OCKS_LIB_DIR}/health.sh"
# shellcheck source=../../root/usr/lib/openclash-killswitch/state-machine.sh
. "${OCKS_LIB_DIR}/state-machine.sh"

printf '=== 1. 参数校验与网段数学计算测试 ===\n'
assert_ok   "合法 IPv4 校验 (192.168.1.100)" ocks_valid_ipv4 "192.168.1.100"
assert_fail "拒绝越界 IPv4 (192.168.1.256)" ocks_valid_ipv4 "192.168.1.256"
assert_fail "拒绝前导零 IPv4 (192.168.01.1)" ocks_valid_ipv4 "192.168.01.1"
assert_fail "拒绝注入字符 IPv4" ocks_valid_ipv4 "192.168.1.1;id"

assert_ok   "合法 CIDR4 校验 (10.0.0.0/8)" ocks_valid_cidr4 "10.0.0.0/8"
assert_fail "拒绝非法掩码 CIDR4 (10.0.0.0/33)" ocks_valid_cidr4 "10.0.0.0/33"

assert_ok   "IPv4 属于 CIDR 匹配成功" ocks_ipv4_in_cidr "192.168.1.100" "192.168.1.0/24"
assert_fail "IPv4 不属于 CIDR 匹配拒绝" ocks_ipv4_in_cidr "192.168.2.100" "192.168.1.0/24"

assert_ok   "合法 IPv4 Range 校验" ocks_valid_ipv4_range "192.168.1.10-192.168.1.13"
assert_eq   "$(ocks_range_to_cidrs "192.168.1.10-192.168.1.13" | tr '\n' ',')" "192.168.1.10/31,192.168.1.12/31," "IPv4 Range 精确分解为最小 CIDR 集合"

assert_ok   "合法压缩 IPv6 校验 (2606:4700:4700::1111)" ocks_valid_ipv6 "2606:4700:4700::1111"
assert_fail "拒绝双 :: 非法 IPv6 (2001::1::2)" ocks_valid_ipv6 "2001::1::2"
assert_ok   "IPv6 前缀位匹配成功 (/32)" ocks_ipv6_in_prefix "2606:4700:1234::1" "2606:4700::/32"
assert_fail "IPv6 前缀位不匹配拒绝 (/32)" ocks_ipv6_in_prefix "2606:4701::1" "2606:4700::/32"

assert_ok   "合法 MAC 校验" ocks_valid_mac "AA:BB:CC:11:22:33"
assert_eq   "$(ocks_norm_mac "AA:BB:CC:11:22:33")" "aa:bb:cc:11:22:33" "MAC 归一化转小写"
assert_fail "拒绝非法 MAC" ocks_valid_mac "GG:BB:CC:11:22:33"

assert_ok   "合法 HTTPS URL 校验" ocks_valid_url "https://cp.cloudflare.com/generate_204"
assert_fail "拒绝携带命令替换的恶意 URL" ocks_valid_url 'https://example.com/$(reboot)'
assert_fail "拒绝目录穿越路径" ocks_valid_safe_path "/etc/openclash/../../etc/shadow"

printf '\n=== 2. UCI 读写、严格模式约束、冲突检测与超时回滚测试 ===\n'
assert_eq "$(ocks_uci_get openclash-killswitch global mode)" "strict" "读取默认全局模式为 strict"
assert_eq "$(ocks_uci_get openclash-killswitch default_dev target)" "192.168.1.100" "读取默认保护设备 192.168.1.100"
assert_ok "默认 UCI 配置通过安全预检" ocks_config_validate

# Test IP conflict detection against soft_router_ip (192.168.1.2) and main_router_ip (192.168.1.1)
ocks_uci_set openclash-killswitch default_dev target "192.168.1.2"
assert_fail "保护目标与软路由自身 IP (192.168.1.2) 冲突时拦截拒绝" ocks_config_validate
ocks_uci_set openclash-killswitch default_dev target "192.168.1.1"
assert_fail "保护目标与主路由网关 IP (192.168.1.1) 冲突时拦截拒绝" ocks_config_validate
ocks_uci_set openclash-killswitch default_dev target "192.168.1.100"

# Test strict mode forbids direct_internet=1
ocks_uci_set openclash-killswitch default_dev direct_internet "1"
assert_fail "严格模式下拒绝开启设备级直连豁免 (direct_internet=1)" ocks_config_validate
ocks_uci_set openclash-killswitch default_dev direct_internet "0"
assert_ok "恢复合法设置后重新通过预检" ocks_config_validate

# Test timed confirmation auto-rollback
ocks_config_begin_confirm_window 15
ocks_uci_set openclash-killswitch global check_interval "99"
assert_eq "$(ocks_uci_get openclash-killswitch global check_interval)" "99" "修改后待确认配置已写入"
# Force expire deadline
sed -i.bak 's/"deadline":[0-9]*/"deadline":1/' "$OCKS_PENDING_CONFIRM_FILE" && rm -f "${OCKS_PENDING_CONFIRM_FILE}.bak"
assert_ok "检测到超时未确认触发自动回滚" ocks_config_check_pending_rollback
assert_eq "$(ocks_uci_get openclash-killswitch global check_interval)" "2" "自动回滚成功恢复 check_interval=2"

printf '\n=== 3. 日志轮转与敏感信息脱敏测试 ===\n'
ocks_log_info "SYSTEM" "测试日志 Bearer super-secret-oc-token-123 以及 api_secret=my_pass_999 与 https://api.telegram.org/bot123456:ABCDEF/sendMessage"
_logged="$(cat "$OCKS_LOG_FILE")"
case "$_logged" in
	*super-secret-oc-token-123*|*my_pass_999*|*bot123456:ABCDEF*)
		FAIL=$(( FAIL + 1 ))
		printf '[ FAIL ] 敏感信息未完全脱敏: %s\n' "$_logged" >&2
		;;
	*REDACTED*)
		PASS=$(( PASS + 1 ))
		printf '[ PASS ] 日志自动脱敏 Bearer / api_secret / Telegram Bot Token 成功\n'
		;;
esac

printf '\n=== 4. 五种健康判定逻辑与出口 IP 白名单测试 ===\n'
export OCKS_MOCK_OC_RUNNING="1"
export OCKS_MOCK_OPEN_PORTS="7891 7892 7893"
OCKS_MOCK_PROBE_RESULT="$(printf '204\t42\t')"
export OCKS_MOCK_PROBE_RESULT
mkdir -p "${SANDBOX}/mock_api"
printf '{"version":"v1.18.9"}\n' > "${SANDBOX}/mock_api/_version.json"
printf '{"proxies":{"GLOBAL":{"type":"Selector","now":"US-Static-Node-01"},"Proxy":{"type":"Selector","now":"US-Static-Node-01"}}}\n' > "${SANDBOX}/mock_api/_proxies.json"
printf '{"connections":[]}\n' > "${SANDBOX}/mock_api/_connections.json"
export OCKS_MOCK_API_DIR="${SANDBOX}/mock_api"

ocks_fw_apply_all 1 0 >/dev/null
assert_ok "所有探针正常时 any_fail 健康判定通过" ocks_health_run_profile "default_hc" >/dev/null

# Simulate HTTP probe failure, test any_fail vs majority_fail
OCKS_MOCK_PROBE_RESULT="$(printf '000\t0\tTIMEOUT')"
export OCKS_MOCK_PROBE_RESULT
assert_fail "单探针超时在 any_fail 模式下立即判定失败" ocks_health_run_profile "default_hc" >/dev/null

ocks_uci_set openclash-killswitch default_hc judge_mode "majority_fail"
assert_ok "单次非关键 HTTP 超时在 majority_fail (5/6 通过) 下保持通过" ocks_health_run_profile "default_hc" >/dev/null

# Verify hard safety override: even in majority_fail, OpenClash core crash MUST fail!
export OCKS_MOCK_OC_RUNNING="0"
assert_fail "即使在 majority_fail 模式下，OpenClash 内核停止仍强制触发熔断" ocks_health_run_profile "default_hc" >/dev/null
export OCKS_MOCK_OC_RUNNING="1"
OCKS_MOCK_PROBE_RESULT="$(printf '204\t35\t')"
export OCKS_MOCK_PROBE_RESULT
ocks_uci_set openclash-killswitch default_hc judge_mode "any_fail"

# Exit IP whitelist tests
export OCKS_MOCK_EXIT_IPV4="198.51.100.10"
assert_ok "一键将当前出口 IP (198.51.100.10) 加入白名单" ocks_exit_ip_whitelist_current "default_exit"
assert_ok "出口 IP 命中白名单校验通过" ocks_check_exit_ip "default_exit" 1 >/dev/null
export OCKS_MOCK_EXIT_IPV4="203.0.113.77"
assert_fail "出口 IP 漂移至非白名单地址 (203.0.113.77) 时严格阻断" ocks_check_exit_ip "default_exit" 1 >/dev/null
export OCKS_MOCK_EXIT_IPV4="198.51.100.10"

printf '\n=== 5. 九状态机转换、防抖冷却与连续 5 次恢复门禁测试 ===\n'
rm -f "$OCKS_FSM_ENV_FILE"
ocks_uci_set openclash-killswitch global cooldown_seconds "1"
ocks_uci_set openclash-killswitch global recover_threshold "5"

# Step from cold INITIALIZING -> HEALTHY
# shellcheck disable=SC2034
{
FSM_STATE="INITIALIZING"
FSM_DYN_BLOCKED=1
FSM_RECOVER_STREAK=4
}
ocks_fsm_save
ocks_fsm_step || true
ocks_fsm_load
assert_eq "$FSM_STATE" "HEALTHY" "连续达标后状态机进入 HEALTHY"
assert_eq "$FSM_DYN_BLOCKED" "0" "HEALTHY 状态下解除第二层动态阻断"

# Trigger failure -> immediate BLOCKED (fail_threshold=1)
export OCKS_MOCK_OC_RUNNING="0"
ocks_fsm_step || true
ocks_fsm_load
assert_eq "$FSM_STATE" "BLOCKED" "OpenClash 崩溃单次即切入 BLOCKED"
assert_eq "$FSM_DYN_BLOCKED" "1" "BLOCKED 状态下立即闭合第二层阻断"

# Restore OpenClash, wait 1s cooldown, verify 1..4 checks stay RECOVERING (blocked!), 5th check enters HEALTHY!
export OCKS_MOCK_OC_RUNNING="1"
sleep 2
for i in 1 2 3 4; do
	ocks_fsm_step || true
	ocks_fsm_load
	assert_eq "$FSM_STATE" "RECOVERING" "恢复第 ${i}/5 次保持 RECOVERING 防抖观察态"
	assert_eq "$FSM_DYN_BLOCKED" "1" "恢复第 ${i}/5 次期间保持第二层阻断不提前放行"
done
ocks_fsm_step || true
ocks_fsm_load
assert_eq "$FSM_STATE" "HEALTHY" "第 5/5 次成功检测后正式进入 HEALTHY"
assert_eq "$FSM_DYN_BLOCKED" "0" "第 5/5 次成功后安全放行代理层"

# Manual block & corrupted state fail-closed check
ocks_fsm_manual_block "单元测试手动熔断"
ocks_fsm_step || true
ocks_fsm_load
assert_eq "$FSM_STATE" "MANUAL_BLOCKED" "MANUAL_BLOCKED 状态忽略自动恢复保持锁死"
ocks_fsm_manual_unblock || true
ocks_fsm_load
assert_eq "$FSM_STATE" "HEALTHY" "显式 unblock 并校验通过后恢复 HEALTHY"

sed -i.bak 's/^FSM_STATE=.*/FSM_STATE=CORRUPTED_BOGUS_STATE/' "$OCKS_FSM_ENV_FILE" && rm -f "${OCKS_FSM_ENV_FILE}.bak"
ocks_fsm_load
assert_eq "$FSM_STATE" "ERROR" "异常未定义状态自动闭合进入安全 ERROR 状态"
assert_eq "$FSM_DYN_BLOCKED" "1" "ERROR 状态下强制闭合动态熔断层"

printf '\n=== 6. 不同 OpenClash 模式 (REDIRECT/TUN/Mixed) 防火墙规则差异化生成验证 ===\n'
ocks_uci_set openclash config en_mode "fake-ip"
_nft_redir="$(ocks_fw_nft_render 0)"
printf '%s' "$_nft_redir" | grep -q 'ocks_cnt_l1_v4_direct_drop' && \
	! printf '%s' "$_nft_redir" | grep -q 'ocks_cnt_l1_tun_v4_ok'
assert_eq "$?" "0" "fake-ip (REDIRECT/TProxy) 模式 FORWARD 禁止一切 IPv4 外部转发（不含 utun 放行）"

ocks_uci_set openclash config en_mode "fake-ip-tun"
_nft_tun="$(ocks_fw_nft_render 0)"
printf '%s' "$_nft_tun" | grep -q 'oifname "utun" meta mark 0x162 counter return comment "ocks_cnt_l1_tun_v4_ok"'
assert_eq "$?" "0" "fake-ip-tun 模式精确放行携带 0x162 标记的 utun 接口并丢弃其余转发"

ocks_uci_set openclash config en_mode "fake-ip-mix"
_nft_mix="$(ocks_fw_nft_render 0)"
printf '%s' "$_nft_mix" | grep -q 'meta l4proto { udp, icmp } oifname "utun" meta mark 0x162 counter return comment "ocks_cnt_l1_mix_v4_ok"'
assert_eq "$?" "0" "fake-ip-mix 混合模式在 FORWARD 仅允许 UDP/ICMP 经 utun，禁止 TCP 绕过 REDIRECT"

printf '\n=== 7. Claude / Claude Code 专项防封保护测试 (地区/IP/节点/零DIRECT) ===\n'
ocks_uci_set openclash-killswitch claude enabled "1"
ocks_uci_set openclash-killswitch claude block_unsupported_regions "1"
ocks_uci_set openclash-killswitch claude audit_claude_direct "1"
mkdir -p "${OCKS_RUN_DIR}/compiled" "${SANDBOX}/claude_mock_api"
printf '192.168.1.100\n' > "${OCKS_RUN_DIR}/compiled/protected_v4.list"
printf '{"version":"v1.19.0"}\n' > "${SANDBOX}/claude_mock_api/_version.json"
printf '{"proxies":{"Proxy":{"type":"Selector","now":"US-Static-01"}}}\n' > "${SANDBOX}/claude_mock_api/_proxies.json"
printf '{"connections":[{"id":"cn-1","metadata":{"sourceIP":"192.168.1.100","destinationIP":"223.5.5.5","host":"baidu.com"},"chains":["DIRECT"]}]}\n' > "${SANDBOX}/claude_mock_api/_connections.json"
export OCKS_MOCK_API_DIR="${SANDBOX}/claude_mock_api"

OCKS_MOCK_CLAUDE_GEOIP="$(printf 'ip=66.167.10.102\ncountry=US\nregion=California\ncity=San Jose\norg=AS12345 Example\nchecked_at=1790000000')"
export OCKS_MOCK_CLAUDE_GEOIP
assert_ok "Claude 合规美国出口 + rule 模式国内直连不误熔断" ocks_claude_check 1

OCKS_MOCK_CLAUDE_GEOIP="$(printf 'ip=1.2.3.4\ncountry=HK\nregion=Hong Kong\ncity=Hong Kong\norg=AS9999 HK\nchecked_at=1790000000')"
export OCKS_MOCK_CLAUDE_GEOIP
assert_fail "Claude 出口漂移至不支持地区 (HK) 立即触发熔断" ocks_claude_check 1

OCKS_MOCK_CLAUDE_GEOIP="$(printf 'ip=66.167.10.102\ncountry=US\nregion=California\ncity=San Jose\norg=AS12345 Example\nchecked_at=1790000000')"
export OCKS_MOCK_CLAUDE_GEOIP
ocks_uci_set openclash-killswitch claude lock_exit_ip "1"
ocks_uci_add_list openclash-killswitch claude allowed_exit_ips "198.51.100.10"
assert_fail "Claude 出口 IP 漂移不在锁定白名单时立即触发熔断" ocks_claude_check 1
ocks_uci_add_list openclash-killswitch claude allowed_exit_ips "66.167.10.102"
assert_ok "Claude 出口 IP 命中白名单时校验通过" ocks_claude_check 1

printf '{"proxies":{"Proxy":{"type":"Selector","now":"美国 Grande&RCN 66.167.10.102 · 主线"}}}\n' > "${SANDBOX}/claude_mock_api/_proxies.json"
ocks_uci_set openclash-killswitch claude lock_proxy_node "1"
ocks_uci_add_list openclash-killswitch claude allowed_nodes "美国 Grande&RCN 66.167.10.102 · 主线"
assert_ok "Claude 锁定含空格与特殊字符的节点名校验通过 (BUG-020)" ocks_claude_check 1
ocks_uci_set openclash-killswitch claude lock_proxy_node "0"

printf '{"connections":[{"id":"cl-leak-1","metadata":{"sourceIP":"192.168.1.100","destinationIP":"160.79.104.10","host":"api.anthropic.com"},"chains":["DIRECT"]}]}\n' > "${SANDBOX}/claude_mock_api/_connections.json"
assert_fail "rule 模式下受保护设备访问 api.anthropic.com 命中 DIRECT 时立即强杀并熔断" ocks_claude_check 1

_cl_rules="$(ocks_claude_generate_openclash_rules "Claude-US")"
printf '%s' "$_cl_rules" | grep -q 'DOMAIN-SUFFIX,claude.ai,Claude-US' && \
	printf '%s' "$_cl_rules" | grep -q 'IP-CIDR,160.79.104.0/23,Claude-US,no-resolve'
assert_eq "$?" "0" "OpenClash Claude 强制代理规则生成器输出完整域名与 IP-CIDR"

unset OCKS_MOCK_CLAUDE_GEOIP OCKS_MOCK_API_DIR

printf '\n=============================================\n'
printf '单元测试汇总: PASS=%d | FAIL=%d\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
