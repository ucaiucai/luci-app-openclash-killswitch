#!/bin/sh
# shellcheck shell=sh
# OpenClash Kill Switch - IPv6 Leak Protection & RA / DHCPv6 / Default Route Risk Audit
# Copyright (c) 2026 OpenClash Kill Switch Contributors
# Licensed under the Apache License, Version 2.0

[ -n "${_OCKS_IPV6_LOADED:-}" ] && return 0
_OCKS_IPV6_LOADED=1

# shellcheck source=core.sh
. "${OCKS_LIB_DIR:-${OCKS_ROOT:-}/usr/lib/openclash-killswitch}/core.sh"
# shellcheck source=network.sh
. "${OCKS_LIB_DIR:-${OCKS_ROOT:-}/usr/lib/openclash-killswitch}/network.sh"

# Comprehensive IPv6 Leak Risk Assessment (Section 6.6 & Section 七)
ocks_ipv6_assess_risk() {
	_v6_prot="$(ocks_uci_get openclash-killswitch global ipv6_protect "1")"
	_v6_mode="$(ocks_uci_get openclash-killswitch global ipv6_mode "block_wan")"
	_oc_v6="$(ocks_uci_get openclash config ipv6_enable "0")"
	_topo="$(ocks_detect_topology)"

	_has_v6_default=0
	_v6_gw_dev=""
	if [ -z "$OCKS_ROOT" ] && command -v ip >/dev/null 2>&1; then
		_v6_def_line="$(ip -6 route show default 2>/dev/null | head -n 1)"
		if [ -n "$_v6_def_line" ]; then
			_has_v6_default=1
			_v6_gw_dev="$(printf '%s\n' "$_v6_def_line" | awk '{for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1); exit}}')"
		fi
	fi

	_ra_status="disabled"
	_dhcpv6_status="disabled"
	if [ -f "${OCKS_CONF_DIR}/dhcp" ]; then
		_ra_status="$(ocks_uci_get dhcp lan ra "disabled")"
		_dhcpv6_status="$(ocks_uci_get dhcp lan dhcpv6 "disabled")"
	fi

	_risk="low"
	_reasons=""

	if [ "$_v6_prot" != "1" ] && [ "$_has_v6_default" -eq 1 ]; then
		_risk="high"
		_reasons="检测到活跃 IPv6 默认路由 (${_v6_gw_dev})，但未开启 IPv6 防泄漏保护"
	fi

	if [ "$_v6_mode" = "proxy_all" ] && [ "$_oc_v6" != "1" ]; then
		[ "$_risk" = "low" ] && _risk="medium"
		_reasons="${_reasons:+${_reasons}; }IPv6 模式设为全部强制代理，但 OpenClash ipv6_enable=0，防火墙将自动阻断外部 IPv6 转发以防直连"
	fi

	if [ "$_topo" = "single_nic_bypass" ] || [ "$_topo" = "router_on_a_stick" ]; then
		_ack="$(ocks_uci_get openclash-killswitch global upstream_isolated_ack "0")"
		if [ "$_ack" != "2" ]; then
			[ "$_risk" = "low" ] && _risk="medium"
			_reasons="${_reasons:+${_reasons}; }同二层旁路由拓扑下，若主路由开启 IPv6 RA/DHCPv6 广播，受保护终端可能获取主路由 IPv6 默认网关直接绕过旁路由"
		fi
	fi

	if [ "$_oc_v6" = "0" ] && { [ "$_ra_status" = "server" ] || [ "$_dhcpv6_status" = "server" ]; }; then
		[ "$_risk" = "low" ] && _risk="medium"
		_reasons="${_reasons:+${_reasons}; }OpenClash 未启用 IPv6 代理，但本地 LAN 启用了 RA(${_ra_status})/DHCPv6(${_dhcpv6_status})"
	fi

	[ -z "$_reasons" ] && _reasons="IPv6 防泄漏规则已生效 (模式=${_v6_mode}，默认路由=${_has_v6_default})"

	printf 'ipv6_risk=%s\nipv6_mode=%s\nhas_ipv6_default=%d\nra_service=%s\ndhcpv6_service=%s\nipv6_detail=%s\n' \
		"$_risk" "$_v6_mode" "$_has_v6_default" "$_ra_status" "$_dhcpv6_status" "$_reasons"
}
