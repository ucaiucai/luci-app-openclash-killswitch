#!/bin/sh
# shellcheck shell=sh
# OpenClash Kill Switch - 9-State Finite State Machine, Debounce & Statistics Engine
# Copyright (c) 2026 OpenClash Kill Switch Contributors
# Licensed under the Apache License, Version 2.0

[ -n "${_OCKS_FSM_LOADED:-}" ] && return 0
_OCKS_FSM_LOADED=1

# shellcheck source=core.sh
. "${OCKS_LIB_DIR:-${OCKS_ROOT:-}/usr/lib/openclash-killswitch}/core.sh"
# shellcheck source=logging.sh
. "${OCKS_LIB_DIR:-${OCKS_ROOT:-}/usr/lib/openclash-killswitch}/logging.sh"
# shellcheck source=network.sh
. "${OCKS_LIB_DIR:-${OCKS_ROOT:-}/usr/lib/openclash-killswitch}/network.sh"
# shellcheck source=dns.sh
. "${OCKS_LIB_DIR:-${OCKS_ROOT:-}/usr/lib/openclash-killswitch}/dns.sh"
# shellcheck source=ipv6.sh
. "${OCKS_LIB_DIR:-${OCKS_ROOT:-}/usr/lib/openclash-killswitch}/ipv6.sh"
# shellcheck source=openclash.sh
. "${OCKS_LIB_DIR:-${OCKS_ROOT:-}/usr/lib/openclash-killswitch}/openclash.sh"
# shellcheck source=firewall.sh
. "${OCKS_LIB_DIR:-${OCKS_ROOT:-}/usr/lib/openclash-killswitch}/firewall.sh"
# shellcheck source=health.sh
. "${OCKS_LIB_DIR:-${OCKS_ROOT:-}/usr/lib/openclash-killswitch}/health.sh"
# shellcheck source=notification.sh
. "${OCKS_LIB_DIR:-${OCKS_ROOT:-}/usr/lib/openclash-killswitch}/notification.sh"

OCKS_FSM_ENV_FILE="${OCKS_RUN_DIR}/fsm.env"
OCKS_HISTORY_FILE="${OCKS_RUN_DIR}/history.jsonl"

ocks_fsm_valid_state() {
	case "${1:-}" in
		DISABLED|INITIALIZING|BLOCKED|CHECKING|HEALTHY|DEGRADED|RECOVERING|MANUAL_BLOCKED|ERROR) return 0 ;;
		*) return 1 ;;
	esac
}

ocks_fsm_load() {
	FSM_STATE="INITIALIZING"
	FSM_DYN_BLOCKED=1
	FSM_FAIL_STREAK=0
	FSM_RECOVER_STREAK=0
	FSM_BLOCKED_SINCE=0
	FSM_RECOVER_SINCE=0
	FSM_COOLDOWN_UNTIL=0
	FSM_TODAY_YMD="$(ocks_today_ymd)"
	FSM_TODAY_BLOCKS=0
	FSM_TODAY_BLOCKED_SEC=0
	FSM_TOTAL_BLOCKS=0
	FSM_TOTAL_BLOCKED_SEC=0
	FSM_MAX_BLOCKED_SEC=0
	FSM_RECOVERY_COUNT=0
	FSM_SUM_RECOVERY_SEC=0
	FSM_LAST_CHECK_TS=0
	FSM_LAST_LATENCY_MS=0
	FSM_LAST_BLOCK_REASON=""
	FSM_LAST_RECOVERY_TS=0

	if [ -f "$OCKS_FSM_ENV_FILE" ]; then
		while IFS='=' read -r _k _v; do
			case "$_k" in
				FSM_STATE)             FSM_STATE="$_v" ;;
				FSM_DYN_BLOCKED)       FSM_DYN_BLOCKED="$_v" ;;
				FSM_FAIL_STREAK)       FSM_FAIL_STREAK="$_v" ;;
				FSM_RECOVER_STREAK)    FSM_RECOVER_STREAK="$_v" ;;
				FSM_BLOCKED_SINCE)     FSM_BLOCKED_SINCE="$_v" ;;
				FSM_RECOVER_SINCE)     FSM_RECOVER_SINCE="$_v" ;;
				FSM_COOLDOWN_UNTIL)    FSM_COOLDOWN_UNTIL="$_v" ;;
				FSM_TODAY_YMD)         FSM_TODAY_YMD="$_v" ;;
				FSM_TODAY_BLOCKS)      FSM_TODAY_BLOCKS="$_v" ;;
				FSM_TODAY_BLOCKED_SEC) FSM_TODAY_BLOCKED_SEC="$_v" ;;
				FSM_TOTAL_BLOCKS)      FSM_TOTAL_BLOCKS="$_v" ;;
				FSM_TOTAL_BLOCKED_SEC) FSM_TOTAL_BLOCKED_SEC="$_v" ;;
				FSM_MAX_BLOCKED_SEC)   FSM_MAX_BLOCKED_SEC="$_v" ;;
				FSM_RECOVERY_COUNT)    FSM_RECOVERY_COUNT="$_v" ;;
				FSM_SUM_RECOVERY_SEC)  FSM_SUM_RECOVERY_SEC="$_v" ;;
				FSM_LAST_CHECK_TS)     FSM_LAST_CHECK_TS="$_v" ;;
				FSM_LAST_LATENCY_MS)   FSM_LAST_LATENCY_MS="$_v" ;;
				FSM_LAST_BLOCK_REASON) FSM_LAST_BLOCK_REASON="$_v" ;;
				FSM_LAST_RECOVERY_TS)  FSM_LAST_RECOVERY_TS="$_v" ;;
			esac
		done < "$OCKS_FSM_ENV_FILE"
	fi

	# Roll daily counters at midnight
	_cur_ymd="$(ocks_today_ymd)"
	if [ "$FSM_TODAY_YMD" != "$_cur_ymd" ]; then
		FSM_TODAY_YMD="$_cur_ymd"
		FSM_TODAY_BLOCKS=0
		FSM_TODAY_BLOCKED_SEC=0
	fi

	# Strict mode safety: any undefined/corrupted state immediately enters ERROR + BLOCKED
	if ! ocks_fsm_valid_state "$FSM_STATE"; then
		ocks_log_error "SYSTEM" "检测到未定义状态 (${FSM_STATE})，严格模式强制切入安全阻断状态 ERROR"
		FSM_STATE="ERROR"
		FSM_DYN_BLOCKED=1
	fi
}

_ocks_record_history_point() {
	_h_type="$1"
	_h_state="$2"
	_h_lat="${3:-0}"
	_h_dur="${4:-0}"
	_h_rsn="${5:-}"
	[ "$(ocks_uci_get openclash-killswitch global stats_enabled "1")" = "1" ] || return 0
	ocks_ensure_dirs
	ocks_log_rotate_if_needed "$OCKS_HISTORY_FILE"
	_ip4=""
	[ -f "$OCKS_EXIT_CACHE_FILE" ] && _ip4="$(awk -F= '$1=="exit_ipv4"{print $2}' "$OCKS_EXIT_CACHE_FILE")"
	printf '{"ts":"%s","epoch":%s,"type":"%s","state":"%s","latency_ms":%s,"duration_sec":%s,"exit_ipv4":"%s","reason":"%s"}\n' \
		"$(ocks_now_iso)" "$(ocks_now_epoch)" \
		"$(ocks_json_escape "$_h_type")" "$(ocks_json_escape "$_h_state")" \
		"${_h_lat:-0}" "${_h_dur:-0}" "$(ocks_json_escape "$_ip4")" "$(ocks_json_escape "$_h_rsn")" \
		>> "$OCKS_HISTORY_FILE" 2>/dev/null || true
}

# Derive truthful 11-way UI status code & label (Section 5.1: never claim protected solely from process/probe!)
ocks_fsm_derive_ui_status() {
	_st="$1"
	_fw_ok="$2"
	_bypass="$3"

	case "$_st" in
		DISABLED)       printf 'disabled\t未启用' ;;
		INITIALIZING)   printf 'initializing\t初始化中' ;;
		MANUAL_BLOCKED) printf 'manual_blocked\t手动熔断' ;;
		RECOVERING)     printf 'recovering\t恢复检测中' ;;
		BLOCKED)        printf 'blocked\t已熔断' ;;
		DEGRADED)       printf 'proxy_fault\t代理故障' ;;
		ERROR)
			if [ "$_fw_ok" = "0" ]; then
				printf 'firewall_error\t防火墙异常'
			else
				printf 'config_error\t配置异常'
			fi
			;;
		CHECKING)
			if [ "$FSM_DYN_BLOCKED" = "1" ]; then
				printf 'initializing\t初始化中'
			else
				printf 'protected\t已保护'
			fi
			;;
		HEALTHY)
			if [ "$_fw_ok" != "1" ]; then
				printf 'firewall_error\t防火墙异常'
			elif [ "$_bypass" = "bypass_risk" ] || [ "$_bypass" = "only_soft_router_path" ] || [ "$_bypass" = "upstream_configured_unverified" ]; then
				printf 'bypass_risk\t存在绕过风险'
			elif [ "$_bypass" = "unverified" ]; then
				printf 'unknown\t未知或无法验证'
			else
				printf 'protected\t已保护'
			fi
			;;
		*)
			printf 'unknown\t未知或无法验证'
			;;
	esac
}

ocks_fsm_save() {
	ocks_ensure_dirs
	_tmp_env="${OCKS_FSM_ENV_FILE}.tmp.$$"
	cat > "$_tmp_env" <<EOF
FSM_STATE=${FSM_STATE:-INITIALIZING}
FSM_DYN_BLOCKED=${FSM_DYN_BLOCKED:-1}
FSM_FAIL_STREAK=${FSM_FAIL_STREAK:-0}
FSM_RECOVER_STREAK=${FSM_RECOVER_STREAK:-0}
FSM_BLOCKED_SINCE=${FSM_BLOCKED_SINCE:-0}
FSM_RECOVER_SINCE=${FSM_RECOVER_SINCE:-0}
FSM_COOLDOWN_UNTIL=${FSM_COOLDOWN_UNTIL:-0}
FSM_TODAY_YMD=${FSM_TODAY_YMD:-$(ocks_today_ymd)}
FSM_TODAY_BLOCKS=${FSM_TODAY_BLOCKS:-0}
FSM_TODAY_BLOCKED_SEC=${FSM_TODAY_BLOCKED_SEC:-0}
FSM_TOTAL_BLOCKS=${FSM_TOTAL_BLOCKS:-0}
FSM_TOTAL_BLOCKED_SEC=${FSM_TOTAL_BLOCKED_SEC:-0}
FSM_MAX_BLOCKED_SEC=${FSM_MAX_BLOCKED_SEC:-0}
FSM_RECOVERY_COUNT=${FSM_RECOVERY_COUNT:-0}
FSM_SUM_RECOVERY_SEC=${FSM_SUM_RECOVERY_SEC:-0}
FSM_LAST_CHECK_TS=${FSM_LAST_CHECK_TS:-0}
FSM_LAST_LATENCY_MS=${FSM_LAST_LATENCY_MS:-0}
FSM_LAST_BLOCK_REASON=$(printf '%s' "${FSM_LAST_BLOCK_REASON:-}" | tr '\r\n=' '   ')
FSM_LAST_RECOVERY_TS=${FSM_LAST_RECOVERY_TS:-0}
EOF
	mv "$_tmp_env" "$OCKS_FSM_ENV_FILE"
	ocks_fsm_write_state_json
}

# Write comprehensive real-time dashboard JSON snapshot to tmpfs (`state.json`)
ocks_fsm_write_state_json() {
	ocks_ensure_dirs
	_now="$(ocks_now_epoch)"
	_be="$(ocks_detect_firewall_backend)"
	_topo="$(ocks_detect_topology)"
	_bypass="$(ocks_assess_bypass_protection_state)"
	_fw_ok=0
	ocks_fw_verify_integrity && _fw_ok=1

	_ui="$(ocks_fsm_derive_ui_status "$FSM_STATE" "$_fw_ok" "$_bypass")"
	_ui_code="$(printf '%s' "$_ui" | awk -F '\t' '{print $1}')"
	_ui_label="$(printf '%s' "$_ui" | awk -F '\t' '{print $2}')"

	_oc_env="$(ocks_oc_get_env)"
	_oc_proc="$(ocks_oc_check_process || true)"
	_oc_svc="$(printf '%s\n' "$_oc_proc" | awk -F= '$1=="service_running"{print $2}')"
	_oc_core="$(printf '%s\n' "$_oc_proc" | awk -F= '$1=="core_running"{print $2}')"
	_en_mode="$(printf '%s\n' "$_oc_env" | awk -F= '$1=="en_mode"{print $2}')"
	_dp_mode="$(printf '%s\n' "$_oc_env" | awk -F= '$1=="datapath_mode"{print $2}')"
	_socks_p="$(printf '%s\n' "$_oc_env" | awk -F= '$1=="socks_port"{print $2}')"
	_redir_p="$(printf '%s\n' "$_oc_env" | awk -F= '$1=="redir_port"{print $2}')"
	_mixed_p="$(printf '%s\n' "$_oc_env" | awk -F= '$1=="mixed_port"{print $2}')"

	_node=""
	_grp=""
	if [ -f "$OCKS_OC_SNAPSHOT_FILE" ]; then
		_node="$(awk -F= '$1=="node"{print $2}' "$OCKS_OC_SNAPSHOT_FILE")"
	fi

	_exit_ip4=""
	_exit_ip6=""
	if [ -f "$OCKS_EXIT_CACHE_FILE" ]; then
		_exit_ip4="$(awk -F= '$1=="exit_ipv4"{print $2}' "$OCKS_EXIT_CACHE_FILE")"
		_exit_ip6="$(awk -F= '$1=="exit_ipv6"{print $2}' "$OCKS_EXIT_CACHE_FILE")"
	fi

	_prot_cnt=0
	_mblk_cnt=0
	if [ -f "${OCKS_RUN_DIR}/compiled/active_devices.tsv" ]; then
		_prot_cnt="$(wc -l < "${OCKS_RUN_DIR}/compiled/active_devices.tsv" | tr -d ' ')"
		_mblk_cnt="$(awk -F '\t' '$5=="1"{c++} END{print c+0}' "${OCKS_RUN_DIR}/compiled/active_devices.tsv")"
	fi
	if [ "${FSM_DYN_BLOCKED:-1}" = "1" ]; then
		_blocked_dev_cnt="$_prot_cnt"
	else
		_blocked_dev_cnt="$_mblk_cnt"
	fi

	_live_today_sec="${FSM_TODAY_BLOCKED_SEC:-0}"
	if [ "${FSM_DYN_BLOCKED:-1}" = "1" ] && [ "${FSM_BLOCKED_SINCE:-0}" -gt 0 ]; then
		_live_today_sec=$(( _live_today_sec + (_now - FSM_BLOCKED_SINCE) ))
	fi

	_dns_r="$(ocks_dns_assess_risk)"
	_dns_risk="$(printf '%s\n' "$_dns_r" | awk -F= '$1=="dns_risk"{print $2}')"
	_dns_det="$(printf '%s\n' "$_dns_r" | awk -F= '$1=="dns_detail"{sub(/^dns_detail=/,"",$0); print $0}')"

	_v6_r="$(ocks_ipv6_assess_risk)"
	_v6_risk="$(printf '%s\n' "$_v6_r" | awk -F= '$1=="ipv6_risk"{print $2}')"
	_v6_det="$(printf '%s\n' "$_v6_r" | awk -F= '$1=="ipv6_detail"{sub(/^ipv6_detail=/,"",$0); print $0}')"

	_pending_confirm="false"
	[ -f "$OCKS_PENDING_CONFIRM_FILE" ] && _pending_confirm="true"

	_tmp_json="${OCKS_STATE_FILE}.tmp.$$"
	cat > "$_tmp_json" <<EOF
{
  "version": "${OCKS_VERSION}",
  "updated_at": "${_now}",
  "updated_iso": "$(ocks_now_iso)",
  "enabled": $( [ "$(ocks_uci_get openclash-killswitch global enabled "1")" = "1" ] && echo true || echo false ),
  "protection_mode": "$(ocks_json_escape "$(ocks_uci_get openclash-killswitch global mode "strict")")",
  "fsm_state": "${FSM_STATE:-INITIALIZING}",
  "ui_status_code": "${_ui_code}",
  "ui_status_label": "$(ocks_json_escape "$_ui_label")",
  "layer1_permanent_active": $( [ "${FSM_STATE:-INITIALIZING}" != "DISABLED" ] && echo true || echo false ),
  "layer2_dynamic_blocked": $( [ "${FSM_DYN_BLOCKED:-1}" = "1" ] && echo true || echo false ),
  "openclash_running": $( [ "${_oc_svc:-0}" = "1" ] && echo true || echo false ),
  "mihomo_core_running": $( [ "${_oc_core:-0}" = "1" ] && echo true || echo false ),
  "firewall_backend": "${_be}",
  "topology": "${_topo}",
  "proxy_mode": "$(ocks_json_escape "$_en_mode")",
  "datapath_mode": "${_dp_mode}",
  "proxy_ports": {
    "redir": ${_redir_p:-7892},
    "socks": ${_socks_p:-7891},
    "mixed": ${_mixed_p:-7893}
  },
  "active_node": "$(ocks_json_escape "${_node:--}")",
  "active_group": "$(ocks_json_escape "${_grp:-GLOBAL}")",
  "exit_ipv4": "$(ocks_json_escape "${_exit_ip4:--}")",
  "exit_ipv6": "$(ocks_json_escape "${_exit_ip6:--}")",
  "latency_ms": ${FSM_LAST_LATENCY_MS:-0},
  "last_check_epoch": ${FSM_LAST_CHECK_TS:-0},
  "consecutive_success": ${FSM_RECOVER_STREAK:-0},
  "consecutive_fail": ${FSM_FAIL_STREAK:-0},
  "protected_devices_count": ${_prot_cnt:-0},
  "blocked_devices_count": ${_blocked_dev_cnt:-0},
  "today_block_count": ${FSM_TODAY_BLOCKS:-0},
  "today_blocked_seconds": ${_live_today_sec:-0},
  "total_block_count": ${FSM_TOTAL_BLOCKS:-0},
  "last_block_reason": "$(ocks_json_escape "${FSM_LAST_BLOCK_REASON:--}")",
  "last_recovery_epoch": ${FSM_LAST_RECOVERY_TS:-0},
  "firewall_integrity_ok": $( [ "$_fw_ok" = "1" ] && echo true || echo false ),
  "dns_leak_risk": "${_dns_risk}",
  "dns_leak_detail": "$(ocks_json_escape "$_dns_det")",
  "ipv6_leak_risk": "${_v6_risk}",
  "ipv6_leak_detail": "$(ocks_json_escape "$_v6_det")",
  "bypass_protection_state": "${_bypass}",
  "pending_safe_confirm": ${_pending_confirm}
}
EOF
	mv "$_tmp_json" "$OCKS_STATE_FILE"
}

# Internal helper to enter BLOCKED state cleanly with Layer 2 closure + stats + alerts
_ocks_fsm_enter_blocked() {
	_new_state="$1"
	_reason="$2"
	_now="$(ocks_now_epoch)"
	_prev_state="$FSM_STATE"

	FSM_STATE="$_new_state"
	FSM_RECOVER_STREAK=0
	FSM_RECOVER_SINCE=0
	FSM_LAST_BLOCK_REASON="$_reason"

	_cd="$(ocks_uci_get openclash-killswitch global cooldown_seconds "3")"
	ocks_valid_uint "$_cd" || _cd=3
	FSM_COOLDOWN_UNTIL=$(( _now + _cd ))

	if [ "$FSM_DYN_BLOCKED" != "1" ] || [ "$_prev_state" = "HEALTHY" ] || [ "$_prev_state" = "DEGRADED" ]; then
		FSM_DYN_BLOCKED=1
		FSM_BLOCKED_SINCE="$_now"
		FSM_TODAY_BLOCKS=$(( FSM_TODAY_BLOCKS + 1 ))
		FSM_TOTAL_BLOCKS=$(( FSM_TOTAL_BLOCKS + 1 ))
		ocks_fw_set_breaker 1 || ocks_fw_apply_all 1 0 || true
		ocks_log_error "BREAKER" "触发动态熔断 (${_prev_state} -> ${_new_state}): ${_reason}"
		_ocks_record_history_point "blocked" "$_new_state" "$FSM_LAST_LATENCY_MS" 0 "$_reason"
		ocks_notify_event "blocked" "ERROR" "$_new_state" "$_reason" "" ""
	else
		# Ensure Layer 2 remains locked
		FSM_DYN_BLOCKED=1
		[ "$FSM_BLOCKED_SINCE" -eq 0 ] && FSM_BLOCKED_SINCE="$_now"
		ocks_fw_set_breaker 1 >/dev/null 2>&1 || true
	fi
}

# Internal helper to enter HEALTHY state cleanly (unlocking ONLY Layer 2, keeping Layer 1!)
_ocks_fsm_enter_healthy() {
	_now="$(ocks_now_epoch)"
	_prev_state="$FSM_STATE"
	_dur=0
	if [ "${FSM_BLOCKED_SINCE:-0}" -gt 0 ]; then
		_dur=$(( _now - FSM_BLOCKED_SINCE ))
		[ "$_dur" -lt 0 ] && _dur=0
		FSM_TODAY_BLOCKED_SEC=$(( FSM_TODAY_BLOCKED_SEC + _dur ))
		FSM_TOTAL_BLOCKED_SEC=$(( FSM_TOTAL_BLOCKED_SEC + _dur ))
		[ "$_dur" -gt "${FSM_MAX_BLOCKED_SEC:-0}" ] && FSM_MAX_BLOCKED_SEC="$_dur"
		FSM_RECOVERY_COUNT=$(( FSM_RECOVERY_COUNT + 1 ))
		FSM_SUM_RECOVERY_SEC=$(( FSM_SUM_RECOVERY_SEC + _dur ))
	fi

	# Final mandatory gate: firewall Layer 1 MUST be intact before opening Layer 2!
	if ! ocks_fw_verify_integrity; then
		ocks_log_warn "FIREWALL" "恢复前检测到基础防火墙规则不完整，先执行原子修复"
		ocks_fw_apply_all 1 0 || {
			_ocks_fsm_enter_blocked "ERROR" "防火墙规则恢复失败，拒绝解除动态熔断"
			return 1
		}
	fi

	if ! ocks_fw_set_breaker 0; then
		_ocks_fsm_enter_blocked "ERROR" "解除动态熔断层失败，保持安全阻断"
		return 1
	fi

	FSM_STATE="HEALTHY"
	FSM_DYN_BLOCKED=0
	FSM_FAIL_STREAK=0
	FSM_BLOCKED_SINCE=0
	FSM_LAST_RECOVERY_TS="$_now"

	if [ "$_prev_state" != "HEALTHY" ]; then
		ocks_log_info "RECOVERY" "网络健康恢复验证通过 (${_prev_state} -> HEALTHY，本次阻断时长 ${_dur}s，Layer 1 防直连持续生效)"
		_ocks_record_history_point "recovered" "HEALTHY" "$FSM_LAST_LATENCY_MS" "$_dur" "连续健康校验达标"
		ocks_notify_event "recovered" "INFO" "HEALTHY" "代理与防火墙恢复健康（阻断持续 ${_dur}s）" "" ""
	fi
	return 0
}

# Execute one deterministic FSM evaluation step
ocks_fsm_step() {
	ocks_fsm_load
	_now="$(ocks_now_epoch)"

	if [ "$(ocks_uci_get openclash-killswitch global enabled "1")" != "1" ]; then
		FSM_STATE="DISABLED"
		FSM_DYN_BLOCKED=0
		ocks_fsm_save
		return 0
	fi

	# Manual global block holds until explicit `unblock`
	if [ "$FSM_STATE" = "MANUAL_BLOCKED" ]; then
		FSM_DYN_BLOCKED=1
		FSM_LAST_CHECK_TS="$_now"
		ocks_fw_verify_integrity || ocks_fw_apply_all 1 0 || true
		ocks_fsm_save
		return "$OCKS_EXIT_BLOCKED"
	fi

	# Self-heal firewall if reload_protect is enabled and rules disappeared
	if ! ocks_fw_verify_integrity; then
		if [ -f "$OCKS_SIM_FILE" ] && grep -q '^sim_fw_missing=1$' "$OCKS_SIM_FILE" 2>/dev/null; then
			_ocks_fsm_enter_blocked "ERROR" "故障模拟：防火墙防泄漏规则丢失"
			ocks_fsm_save
			return "$OCKS_EXIT_BLOCKED"
		fi
		ocks_log_warn "FIREWALL" "检测到内核防火墙规则缺失，立即执行自动原子恢复"
		if ! ocks_fw_apply_all 1 0; then
			_ocks_fsm_enter_blocked "ERROR" "防火墙规则丢失且自动重建失败"
			ocks_notify_event "fw_error" "ERROR" "ERROR" "防火墙规则异常且恢复失败" "" ""
			ocks_fsm_save
			return "$OCKS_EXIT_FIREWALL_ERROR"
		fi
	fi

	# Run health check profile
	_hc_out="$(ocks_health_run_profile "default_hc" || true)"
	_hc_ok="$(printf '%s\n' "$_hc_out" | awk -F= '$1=="healthy"{print $2}')"
	_hc_lat="$(printf '%s\n' "$_hc_out" | awk -F= '$1=="latency_ms"{print $2}')"
	_hc_rsn="$(printf '%s\n' "$_hc_out" | awk -F= '$1=="reason"{sub(/^reason=/,"",$0); print $0}')"

	FSM_LAST_CHECK_TS="$_now"
	FSM_LAST_LATENCY_MS="${_hc_lat:-0}"

	_fail_th="$(ocks_uci_get openclash-killswitch global fail_threshold "1")"
	_rec_th="$(ocks_uci_get openclash-killswitch global recover_threshold "5")"
	_rec_hold="$(ocks_uci_get openclash-killswitch global recover_hold_seconds "0")"
	_auto_rec="$(ocks_uci_get openclash-killswitch global auto_recover "1")"
	_g_mode="$(ocks_uci_get openclash-killswitch global mode "strict")"
	ocks_valid_uint "$_fail_th" || _fail_th=1
	ocks_valid_uint "$_rec_th" || _rec_th=5
	ocks_valid_uint "$_rec_hold" || _rec_hold=0

	if [ "$_hc_ok" = "1" ]; then
		FSM_FAIL_STREAK=0
		case "$FSM_STATE" in
			HEALTHY)
				FSM_RECOVER_STREAK=$(( FSM_RECOVER_STREAK + 1 ))
				_ocks_record_history_point "sample" "HEALTHY" "$FSM_LAST_LATENCY_MS" 0 "ok"
				;;
			INITIALIZING|CHECKING)
				FSM_RECOVER_STREAK=$(( FSM_RECOVER_STREAK + 1 ))
				if [ "$FSM_DYN_BLOCKED" = "0" ] || [ "$_rec_th" -le 1 ] || [ "$FSM_RECOVER_STREAK" -ge "$_rec_th" ]; then
					_ocks_fsm_enter_healthy
				else
					FSM_STATE="RECOVERING"
					[ "$FSM_RECOVER_SINCE" -eq 0 ] && FSM_RECOVER_SINCE="$_now"
				fi
				;;
			DEGRADED)
				FSM_RECOVER_STREAK=$(( FSM_RECOVER_STREAK + 1 ))
				if [ "$FSM_RECOVER_STREAK" -ge "$_rec_th" ]; then
					_ocks_fsm_enter_healthy
				fi
				;;
			BLOCKED|RECOVERING|ERROR)
				if [ "$_auto_rec" != "1" ]; then
					ocks_log_debug "HEALTH" "检测通过但已禁用自动恢复 (auto_recover=0)，保持阻断等待人工恢复"
				elif [ "$_now" -lt "${FSM_COOLDOWN_UNTIL:-0}" ]; then
					ocks_log_debug "HEALTH" "处于防抖冷却窗口期，暂不计入恢复"
				else
					[ "$FSM_STATE" != "RECOVERING" ] && FSM_RECOVER_SINCE="$_now"
					FSM_STATE="RECOVERING"
					FSM_RECOVER_STREAK=$(( FSM_RECOVER_STREAK + 1 ))
					_held=$(( _now - FSM_RECOVER_SINCE ))
					ocks_log_info "HEALTH" "恢复验证进度: ${FSM_RECOVER_STREAK}/${_rec_th} 次 (持续健康 ${_held}/${_rec_hold}s)"
					if [ "$FSM_RECOVER_STREAK" -ge "$_rec_th" ] && [ "$_held" -ge "$_rec_hold" ]; then
						_ocks_fsm_enter_healthy
					fi
				fi
				;;
		esac
	else
		FSM_RECOVER_STREAK=0
		FSM_RECOVER_SINCE=0
		FSM_FAIL_STREAK=$(( FSM_FAIL_STREAK + 1 ))
		if [ "$FSM_FAIL_STREAK" -ge "$_fail_th" ]; then
			if [ "$_g_mode" = "monitor_only" ]; then
				FSM_STATE="DEGRADED"
				FSM_DYN_BLOCKED=0
				FSM_LAST_BLOCK_REASON="$_hc_rsn"
				ocks_log_warn "HEALTH" "仅检测告警模式发现异常: ${_hc_rsn}"
				_ocks_record_history_point "degraded" "DEGRADED" "$FSM_LAST_LATENCY_MS" 0 "$_hc_rsn"
			else
				_ocks_fsm_enter_blocked "BLOCKED" "$_hc_rsn"
			fi
		else
			if [ "$FSM_STATE" = "HEALTHY" ]; then
				FSM_STATE="DEGRADED"
				ocks_log_warn "HEALTH" "代理检测波动 (${FSM_FAIL_STREAK}/${_fail_th}): ${_hc_rsn}"
			fi
		fi
	fi

	ocks_fsm_save
	[ "$FSM_DYN_BLOCKED" = "0" ]
}

ocks_fsm_manual_block() {
	_reason="${1:-用户手动触发全局紧急熔断}"
	ocks_fsm_load
	_ocks_fsm_enter_blocked "MANUAL_BLOCKED" "$_reason"
	ocks_fsm_save
}

ocks_fsm_manual_unblock() {
	ocks_fsm_load
	rm -f "$OCKS_EXIT_PENDING_CONFIRM_FILE" 2>/dev/null || true
	FSM_STATE="CHECKING"
	FSM_COOLDOWN_UNTIL=0
	# Satisfy immediate recovery once current check passes
	FSM_RECOVER_STREAK=999
	ocks_fsm_save
	ocks_fsm_step
}

# Statistics aggregator for 24h / 7d / 30d windows + export (Section 十)
ocks_stats_query_json() {
	ocks_fsm_load
	_now="$(ocks_now_epoch)"
	_avg_rec=0
	if [ "${FSM_RECOVERY_COUNT:-0}" -gt 0 ]; then
		_avg_rec=$(( FSM_SUM_RECOVERY_SEC / FSM_RECOVERY_COUNT ))
	fi
	if [ ! -f "$OCKS_HISTORY_FILE" ]; then
		cat <<EOF
{"enabled":true,"blocks_24h":${FSM_TODAY_BLOCKS:-0},"blocks_7d":${FSM_TOTAL_BLOCKS:-0},"blocks_30d":${FSM_TOTAL_BLOCKS:-0},"total_blocked_seconds":${FSM_TOTAL_BLOCKED_SEC:-0},"max_blocked_seconds":${FSM_MAX_BLOCKED_SEC:-0},"avg_recovery_seconds":${_avg_rec},"recent_events":[]}
EOF
		return 0
	fi

	awk -v now="$_now" \
		-v tot_sec="${FSM_TOTAL_BLOCKED_SEC:-0}" \
		-v max_sec="${FSM_MAX_BLOCKED_SEC:-0}" \
		-v avg_rec="$_avg_rec" '
	BEGIN { b24 = 0; b7 = 0; b30 = 0; n = 0 }
	{
		ep = 0
		if (match($0, /"epoch":[0-9]+/)) {
			s = substr($0, RSTART + 8, RLENGTH - 8)
			ep = s + 0
		}
		is_blk = (index($0, "\"type\":\"blocked\"") > 0)
		age = now - ep
		if (is_blk) {
			if (age <= 86400)   b24++
			if (age <= 604800)  b7++
			if (age <= 2592000) b30++
		}
		rows[++n] = $0
	}
	END {
		printf "{\"enabled\":true,\"blocks_24h\":%d,\"blocks_7d\":%d,\"blocks_30d\":%d,\"total_blocked_seconds\":%d,\"max_blocked_seconds\":%d,\"avg_recovery_seconds\":%d,\"recent_events\":[",
			b24, b7, b30, tot_sec, max_sec, avg_rec
		start = (n > 100) ? (n - 99) : 1
		first = 1
		for (i = start; i <= n; i++) {
			if (!first) printf ","
			printf "%s", rows[i]
			first = 0
		}
		printf "]}\n"
	}' "$OCKS_HISTORY_FILE"
}

ocks_stats_export_csv() {
	printf 'timestamp,epoch,type,state,latency_ms,duration_sec,exit_ipv4,reason\n'
	[ -f "$OCKS_HISTORY_FILE" ] || return 0
	# Pure awk JSONL -> CSV (no jq dependency). Only flat string/number fields are extracted.
	awk '
	function jget(line, key,    re, s, v) {
		re = "\"" key "\"[ \t]*:[ \t]*"
		if (!match(line, re)) return ""
		s = substr(line, RSTART + RLENGTH)
		if (substr(s, 1, 1) == "\"") {
			s = substr(s, 2); v = ""
			while (length(s) > 0) {
				c = substr(s, 1, 1)
				if (c == "\\") { v = v substr(s, 2, 1); s = substr(s, 3); continue }
				if (c == "\"") break
				v = v c; s = substr(s, 2)
			}
			return v
		}
		if (match(s, /^[^,}]*/)) { v = substr(s, 1, RLENGTH); gsub(/[ \t]/, "", v); if (v == "null") v = ""; return v }
		return ""
	}
	function q(v) { gsub(/"/, "\"\"", v); return "\"" v "\"" }
	NF {
		printf "%s,%s,%s,%s,%s,%s,%s,%s\n", q(jget($0,"ts")), q(jget($0,"epoch")), q(jget($0,"type")), q(jget($0,"state")), q(jget($0,"latency_ms")), q(jget($0,"duration_sec")), q(jget($0,"exit_ipv4")), q(jget($0,"reason"))
	}' "$OCKS_HISTORY_FILE" 2>/dev/null || true
}

ocks_stats_clear() {
	rm -f "$OCKS_HISTORY_FILE" 2>/dev/null || true
	ocks_fsm_load
	FSM_TODAY_BLOCKS=0
	FSM_TODAY_BLOCKED_SEC=0
	FSM_TOTAL_BLOCKS=0
	FSM_TOTAL_BLOCKED_SEC=0
	FSM_MAX_BLOCKED_SEC=0
	FSM_RECOVERY_COUNT=0
	FSM_SUM_RECOVERY_SEC=0
	ocks_fsm_save
	ocks_log_info "SYSTEM" "已清除历史统计记录"
}
