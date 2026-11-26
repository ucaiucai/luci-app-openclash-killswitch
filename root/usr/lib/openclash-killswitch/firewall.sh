#!/bin/sh
# shellcheck shell=sh
# OpenClash Kill Switch - Unified Firewall Facade, Conntrack Flush & Reload Guard
# Copyright (c) 2026 OpenClash Kill Switch Contributors
# Licensed under the Apache License, Version 2.0

[ -n "${_OCKS_FIREWALL_LOADED:-}" ] && return 0
_OCKS_FIREWALL_LOADED=1

# shellcheck source=core.sh
. "${OCKS_LIB_DIR:-${OCKS_ROOT:-}/usr/lib/openclash-killswitch}/core.sh"
# shellcheck source=logging.sh
. "${OCKS_LIB_DIR:-${OCKS_ROOT:-}/usr/lib/openclash-killswitch}/logging.sh"
# shellcheck source=config.sh
. "${OCKS_LIB_DIR:-${OCKS_ROOT:-}/usr/lib/openclash-killswitch}/config.sh"
# shellcheck source=network.sh
. "${OCKS_LIB_DIR:-${OCKS_ROOT:-}/usr/lib/openclash-killswitch}/network.sh"
# shellcheck source=devices.sh
. "${OCKS_LIB_DIR:-${OCKS_ROOT:-}/usr/lib/openclash-killswitch}/devices.sh"
# shellcheck source=dns.sh
. "${OCKS_LIB_DIR:-${OCKS_ROOT:-}/usr/lib/openclash-killswitch}/dns.sh"
# shellcheck source=firewall-nft.sh
. "${OCKS_LIB_DIR:-${OCKS_ROOT:-}/usr/lib/openclash-killswitch}/firewall-nft.sh"
# shellcheck source=firewall-iptables.sh
. "${OCKS_LIB_DIR:-${OCKS_ROOT:-}/usr/lib/openclash-killswitch}/firewall-iptables.sh"

# Flush established conntrack entries for protected clients when tripping circuit breaker
ocks_fw_flush_protected_conntrack() {
	[ -n "${OCKS_MOCK_FW_DRY:-}" ] && return 0
	_cdir="${OCKS_COMPILED_DIR}"
	[ -f "${_cdir}/protected_v4.list" ] || return 0

	if command -v conntrack >/dev/null 2>&1; then
		while IFS= read -r _ip; do
			if ocks_valid_ipv4 "$_ip" || ocks_valid_cidr4 "$_ip"; then
				conntrack -D -s "$_ip" >/dev/null 2>&1 || true
				conntrack -D -d "$_ip" >/dev/null 2>&1 || true
			fi
		done < "${_cdir}/protected_v4.list"
		if [ -f "${_cdir}/protected_v6.list" ]; then
			while IFS= read -r _ip6; do
				if ocks_valid_ipv6 "$_ip6" || ocks_valid_cidr6 "$_ip6"; then
					conntrack -f ipv6 -D -s "$_ip6" >/dev/null 2>&1 || true
				fi
			done < "${_cdir}/protected_v6.list"
		fi
	fi
}

# Full atomic compile + firewall apply (both Layer 1 and Layer 2)
# $1 = dyn_blocked (1 = Layer 2 closed/blocked, 0 = Layer 2 open/healthy)
# $2 = dry_run (1 = print rendered rules only, 0 = apply to kernel)
ocks_fw_apply_all() {
	_dyn="${1:-1}"
	_dry="${2:-0}"

	if ! ocks_config_validate >/dev/null 2>&1; then
		ocks_log_error "FIREWALL" "配置未通过安全/冲突预检，拒绝应用可能造成危险或锁死的规则"
		return "$OCKS_EXIT_CONFIG_ERROR"
	fi

	_be="$(ocks_detect_firewall_backend)"
	if [ "$_be" = "unsupported" ]; then
		ocks_log_error "FIREWALL" "当前系统未检测到受支持的防火墙后端 (fw4/nftables 或 fw3/iptables)，安全退出"
		return "$OCKS_EXIT_FIREWALL_ERROR"
	fi

	ocks_lock_acquire "firewall" 15 || {
		ocks_log_error "FIREWALL" "获取防火墙互斥锁超时"
		return "$OCKS_EXIT_FIREWALL_ERROR"
	}

	ocks_compile_targets
	if [ "$_dry" != "1" ]; then
		ocks_dns_sync_domain_sets "$_be"
	fi

	if [ "${OCKS_MOCK_FW_DRY:-0}" = "1" ] && [ "$_dry" = "0" ]; then
		mkdir -p "$OCKS_RUN_DIR"
		printf 'backend=%s\ndyn_blocked=%s\napplied_at=%s\n' "$_be" "$_dyn" "$(ocks_now_epoch)" > "${OCKS_RUN_DIR}/mock_fw_state.env"
		ocks_lock_release "firewall"
		return 0
	fi

	_fw_rc=0
	if [ "$_be" = "fw4" ]; then
		ocks_fw_nft_apply "$_dyn" "$_dry" || _fw_rc=$?
	else
		ocks_fw_ipt_apply "$_dyn" "$_dry" || _fw_rc=$?
	fi

	if [ "$_fw_rc" -eq 0 ] && [ "$_dry" != "1" ] && [ "$_dyn" = "1" ]; then
		ocks_fw_flush_protected_conntrack
	fi

	ocks_lock_release "firewall"
	return "$_fw_rc"
}

# Fast atomic Layer 2 circuit-breaker transition (NEVER deletes Layer 1 base anti-direct rules!)
ocks_fw_set_breaker() {
	_dyn="${1:-1}"
	_be="$(ocks_detect_firewall_backend)"
	[ "$_be" = "unsupported" ] && return "$OCKS_EXIT_FIREWALL_ERROR"

	ocks_lock_acquire "firewall" 10 || return "$OCKS_EXIT_FIREWALL_ERROR"

	if [ "${OCKS_MOCK_FW_DRY:-0}" = "1" ]; then
		printf 'backend=%s\ndyn_blocked=%s\napplied_at=%s\n' "$_be" "$_dyn" "$(ocks_now_epoch)" > "${OCKS_RUN_DIR}/mock_fw_state.env"
		ocks_lock_release "firewall"
		return 0
	fi

	_brk_rc=0
	if [ "$_be" = "fw4" ]; then
		ocks_fw_nft_set_dynamic_block "$_dyn" || _brk_rc=$?
	else
		ocks_fw_ipt_set_dynamic_block "$_dyn" || _brk_rc=$?
	fi

	if [ "$_brk_rc" -eq 0 ] && [ "$_dyn" = "1" ]; then
		ocks_fw_flush_protected_conntrack
	fi

	ocks_lock_release "firewall"
	return "$_brk_rc"
}

# Verify firewall rule integrity (honoring non-destructive fault simulation if active!)
ocks_fw_verify_integrity() {
	if [ -f "$OCKS_SIM_FILE" ] && grep -q '^sim_fw_missing=1$' "$OCKS_SIM_FILE" 2>/dev/null; then
		return 1
	fi
	if [ "${OCKS_MOCK_FW_DRY:-0}" = "1" ]; then
		[ -f "${OCKS_RUN_DIR}/mock_fw_state.env" ]
		return $?
	fi
	_be="$(ocks_detect_firewall_backend)"
	case "$_be" in
		fw4) ocks_fw_nft_check_integrity ;;
		fw3) ocks_fw_ipt_check_integrity ;;
		*)   return 1 ;;
	esac
}

ocks_fw_get_counters() {
	_be="$(ocks_detect_firewall_backend)"
	case "$_be" in
		fw4) ocks_fw_nft_counters ;;
		fw3) ocks_fw_ipt_counters ;;
		*)   return 0 ;;
	esac
}

ocks_fw_dump_rules() {
	_be="$(ocks_detect_firewall_backend)"
	case "$_be" in
		fw4)
			if [ "${OCKS_MOCK_FW_DRY:-0}" = "1" ]; then
				ocks_fw_nft_render "1"
			else
				nft -a list table inet "$OCKS_NFT_TABLE" 2>/dev/null || ocks_fw_nft_render "1"
			fi
			;;
		fw3)
			if [ "${OCKS_MOCK_FW_DRY:-0}" = "1" ]; then
				_ocks_ipt_render_family "v4" "1" "1"
			else
				iptables -w 2 -t filter -nvL OCKS_IN OCKS_FWD OCKS_PROT_FWD OCKS_DNS_FWD OCKS_DYN_FWD OCKS_BASE_FWD 2>/dev/null || true
			fi
			;;
	esac
}

# Explicit teardown ONLY when user confirms disabling all protection or uninstalling
ocks_fw_teardown_all() {
	ocks_lock_acquire "firewall" 15 || return 1
	ocks_dns_cleanup
	rm -f "${OCKS_RUN_DIR}/mock_fw_state.env" 2>/dev/null || true
	if [ "${OCKS_MOCK_FW_DRY:-0}" != "1" ]; then
		ocks_fw_nft_teardown 2>/dev/null || true
		ocks_fw_ipt_teardown 2>/dev/null || true
	fi
	ocks_log_warn "FIREWALL" "已移除本插件创建的全部防火墙表、链与集合（受保护设备不再受防直连规则约束）"
	ocks_lock_release "firewall"
	return 0
}
