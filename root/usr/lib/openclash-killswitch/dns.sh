#!/bin/sh
# shellcheck shell=sh
# OpenClash Kill Switch - DNS Leak Protection, Fake-IP Compatibility & Domain Set Sync
# Copyright (c) 2026 OpenClash Kill Switch Contributors
# Licensed under the Apache License, Version 2.0

[ -n "${_OCKS_DNS_LOADED:-}" ] && return 0
_OCKS_DNS_LOADED=1

# shellcheck source=core.sh
. "${OCKS_LIB_DIR:-${OCKS_ROOT:-}/usr/lib/openclash-killswitch}/core.sh"
# shellcheck source=logging.sh
. "${OCKS_LIB_DIR:-${OCKS_ROOT:-}/usr/lib/openclash-killswitch}/logging.sh"

ocks_dnsmasq_conf_dir() {
	if [ -n "${OCKS_DNSMASQ_DIR:-}" ]; then
		printf '%s' "$OCKS_DNSMASQ_DIR"
		return 0
	fi
	printf '%s/tmp/dnsmasq.d' "$OCKS_ROOT"
}

# Sync domain-based policies into dnsmasq nftset/ipset rules when domain_app policies are active
ocks_dns_sync_domain_sets() {
	_backend="${1:-fw4}"
	_dom_file="${OCKS_RUN_DIR}/compiled/domain_names.list"
	_conf_dir="$(ocks_dnsmasq_conf_dir)"
	_out_conf="${_conf_dir}/dnsmasq_openclash_killswitch.conf"

	if [ ! -s "$_dom_file" ]; then
		if [ -f "$_out_conf" ]; then
			rm -f "$_out_conf" 2>/dev/null || true
			[ -z "$OCKS_ROOT" ] && [ -x /etc/init.d/dnsmasq ] && /etc/init.d/dnsmasq reload >/dev/null 2>&1 || true
		fi
		return 0
	fi

	mkdir -p "$_conf_dir" 2>/dev/null || true
	_tmp="${_out_conf}.tmp.$$"
	: > "$_tmp"
	while IFS= read -r _dom; do
		ocks_valid_domain "$_dom" || continue
		if [ "$_backend" = "fw4" ]; then
			printf 'nftset=/%s/4#inet#%s#ocks_domain_v4,6#inet#%s#ocks_domain_v6\n' \
				"$_dom" "$OCKS_NFT_TABLE" "$OCKS_NFT_TABLE" >> "$_tmp"
		else
			printf 'ipset=/%s/ocks_dom_v4,ocks_dom_v6\n' "$_dom" >> "$_tmp"
		fi
	done < "$_dom_file"

	if ! cmp -s "$_tmp" "$_out_conf" 2>/dev/null; then
		mv "$_tmp" "$_out_conf"
		[ -z "$OCKS_ROOT" ] && [ -x /etc/init.d/dnsmasq ] && /etc/init.d/dnsmasq reload >/dev/null 2>&1 || true
	else
		rm -f "$_tmp" 2>/dev/null || true
	fi
}

ocks_dns_cleanup() {
	_conf_dir="$(ocks_dnsmasq_conf_dir)"
	rm -f "${_conf_dir}/dnsmasq_openclash_killswitch.conf" 2>/dev/null || true
}

# Comprehensive DNS Leak Risk Assessment (Section 6.6)
# Note: Never claim blocking 53/853 alone stops all DNS leaks; evaluate DoH/QUIC/ECH + full-traffic proxy coverage!
ocks_dns_assess_risk() {
	_dns_prot="$(ocks_uci_get openclash-killswitch global dns_leak_protect "1")"
	_mode="$(ocks_uci_get openclash-killswitch global mode "strict")"
	_oc_redir_dns="$(ocks_uci_get openclash config enable_redirect_dns "1")"
	_oc_en_mode="$(ocks_uci_get openclash config en_mode "fake-ip")"

	_risk="low"
	_reasons=""

	if [ "$_dns_prot" != "1" ]; then
		_risk="high"
		_reasons="未开启 DNS 泄漏保护 (dns_leak_protect=0)"
	fi

	if [ "$_oc_redir_dns" = "0" ]; then
		[ "$_risk" = "low" ] && _risk="medium"
		_reasons="${_reasons:+${_reasons}; }OpenClash 未启用 DNS 劫持 (enable_redirect_dns=0)"
	fi

	# Check if user relies on domain_app without device_all_proxy
	_has_full_dev_policy=0
	_has_domain_only=0
	for _psec in $(ocks_uci_list_sections openclash-killswitch policy); do
		[ "$(ocks_uci_get openclash-killswitch "$_psec" enabled "1")" = "1" ] || continue
		_sc="$(ocks_uci_get openclash-killswitch "$_psec" scope "device_all_proxy")"
		case "$_sc" in
			device_all_proxy|device_no_direct|global|vlan_iface) _has_full_dev_policy=1 ;;
			domain_app) _has_domain_only=1 ;;
		esac
	done

	if [ "$_has_domain_only" -eq 1 ] && [ "$_has_full_dev_policy" -eq 0 ]; then
		_risk="medium"
		_reasons="${_reasons:+${_reasons}; }仅使用按域名分流策略：加密 DoH (TCP/UDP 443) 与 TLS ECH 可能绕过纯 53/853 端口拦截"
	fi

	if [ "$_mode" = "monitor_only" ]; then
		_risk="high"
		_reasons="${_reasons:+${_reasons}; }当前处于仅检测告警模式，未对直连 DNS/DoT/DoH 执行阻断"
	fi

	[ -z "$_reasons" ] && _reasons="已拦截非授权 TCP/UDP 53 与 DoT 853 直连转发，且通过设备全流量代理管控 DoH/QUIC (${_oc_en_mode})"

	printf 'dns_risk=%s\ndns_detail=%s\n' "$_risk" "$_reasons"
}
