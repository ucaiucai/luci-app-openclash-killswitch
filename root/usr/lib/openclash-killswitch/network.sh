#!/bin/sh
# shellcheck shell=sh
# OpenClash Kill Switch - Firewall Backend, Network Topology, Routing & Offload Detection
# Copyright (c) 2026 OpenClash Kill Switch Contributors
# Licensed under the Apache License, Version 2.0

[ -n "${_OCKS_NETWORK_LOADED:-}" ] && return 0
_OCKS_NETWORK_LOADED=1

# shellcheck source=core.sh
. "${OCKS_LIB_DIR:-${OCKS_ROOT:-}/usr/lib/openclash-killswitch}/core.sh"
# shellcheck source=logging.sh
. "${OCKS_LIB_DIR:-${OCKS_ROOT:-}/usr/lib/openclash-killswitch}/logging.sh"

# Detect actual running firewall backend (never rely solely on `command -v nft`)
# Outputs: fw4 | fw3 | unsupported
ocks_detect_firewall_backend() {
	_cfg_be="$(ocks_uci_get openclash-killswitch global firewall_backend "auto")"
	if [ -n "${OCKS_MOCK_FW_BACKEND:-}" ]; then
		printf '%s' "$OCKS_MOCK_FW_BACKEND"
		return 0
	fi
	if [ "$_cfg_be" = "fw4" ] || [ "$_cfg_be" = "fw3" ]; then
		printf '%s' "$_cfg_be"
		return 0
	fi

	# 1. Explicit OpenWrt fw4 runtime verification
	if [ -x /sbin/fw4 ] || command -v fw4 >/dev/null 2>&1; then
		if [ -f /var/run/fw4.state ] || nft list table inet fw4 >/dev/null 2>&1; then
			printf 'fw4'
			return 0
		fi
	fi

	# 2. Explicit OpenWrt fw3 runtime verification
	if [ -x /sbin/fw3 ] || command -v fw3 >/dev/null 2>&1; then
		if [ -f /var/run/fw3.state ] || iptables-save -t filter 2>/dev/null | grep -q 'zone_'; then
			printf 'fw3'
			return 0
		fi
	fi

	# 3. Generic Linux kernel netns / container verification:
	# Check active kernel tables rather than mere binary presence
	_has_nft_active=0
	_has_ipt_active=0
	if command -v nft >/dev/null 2>&1 && nft list tables >/dev/null 2>&1; then
		_nft_tables="$(nft list tables 2>/dev/null || true)"
		if printf '%s\n' "$_nft_tables" | grep -Eq '^table (inet fw4|inet ocks)'; then
			printf 'fw4'
			return 0
		fi
		_has_nft_active=1
	fi
	if command -v iptables >/dev/null 2>&1 && iptables -w 2 -t filter -nL >/dev/null 2>&1; then
		if iptables-save -t filter 2>/dev/null | grep -Eq ':(zone_lan|OCKS_FWD)'; then
			printf 'fw3'
			return 0
		fi
		_has_ipt_active=1
	fi

	if [ "$_has_nft_active" -eq 1 ] && [ "${OCKS_PREFER_IPTABLES:-0}" != "1" ]; then
		printf 'fw4'
		return 0
	fi
	if [ "$_has_ipt_active" -eq 1 ]; then
		printf 'fw3'
		return 0
	fi

	printf 'unsupported'
	return 1
}

# Detailed firewall backend capabilities (legacy vs iptables-nft, ip6tables, ipset)
ocks_firewall_backend_details() {
	_be="$(ocks_detect_firewall_backend)"
	_ipt_variant="none"
	_has_ip6tables=0
	_has_ipset=0
	_has_nft=0

	if command -v nft >/dev/null 2>&1 && nft list tables >/dev/null 2>&1; then
		_has_nft=1
	fi
	if command -v iptables >/dev/null 2>&1; then
		_ver="$(iptables --version 2>/dev/null || true)"
		case "$_ver" in
			*nf_tables*) _ipt_variant="iptables-nft" ;;
			*legacy*)    _ipt_variant="iptables-legacy" ;;
			*)           _ipt_variant="iptables" ;;
		esac
	fi
	if command -v ip6tables >/dev/null 2>&1 && ip6tables -w 2 -t filter -nL >/dev/null 2>&1; then
		_has_ip6tables=1
	fi
	if command -v ipset >/dev/null 2>&1; then
		_has_ipset=1
	fi

	printf 'backend=%s\niptables_variant=%s\nhas_nft=%d\nhas_ip6tables=%d\nhas_ipset=%d\n' \
		"$_be" "$_ipt_variant" "$_has_nft" "$_has_ip6tables" "$_has_ipset"
}

# Detect flow offloading status (software / hardware flowtable)
ocks_detect_flow_offloading() {
	_sw=0
	_hw=0
	_nft_ft=0
	if [ -f "${OCKS_CONF_DIR}/firewall" ]; then
		_sw="$(ocks_norm_bool "$(ocks_uci_get firewall @defaults[0] flow_offloading 0)")"
		_hw="$(ocks_norm_bool "$(ocks_uci_get firewall @defaults[0] flow_offloading_hw 0)")"
	fi
	if command -v nft >/dev/null 2>&1; then
		if nft list flowtables 2>/dev/null | grep -q 'flowtable'; then
			_nft_ft=1
		fi
	fi
	printf 'sw_offload=%d\nhw_offload=%d\nactive_flowtable=%d\n' "$_sw" "$_hw" "$_nft_ft"
}

# Discover LAN and WAN interfaces, gateways, and local router addresses
ocks_network_discover() {
	_lan_ifaces="$(ocks_uci_get openclash-killswitch network lan_interfaces "")"
	_wan_ifaces="$(ocks_uci_get openclash-killswitch network wan_interfaces "")"
	_soft_ip="$(ocks_uci_get openclash-killswitch network soft_router_ip "")"
	_main_ip="$(ocks_uci_get openclash-killswitch network main_router_ip "")"
	_main_mac="$(ocks_uci_get openclash-killswitch network main_router_mac "")"

	if [ -z "$_lan_ifaces" ]; then
		if [ -f "${OCKS_CONF_DIR}/network" ]; then
			_lan_ifaces="$(ocks_uci_get network lan device "")"
			[ -z "$_lan_ifaces" ] && _lan_ifaces="$(ocks_uci_get network lan ifname "")"
		fi
		if [ -z "$_lan_ifaces" ] && command -v ip >/dev/null 2>&1; then
			if ip link show br-lan >/dev/null 2>&1; then
				_lan_ifaces="br-lan"
			else
				_lan_ifaces="$(ip -4 -o addr show scope global 2>/dev/null | awk '$2 != "lo" && $2 != "utun" {print $2; exit}')"
			fi
		fi
	fi

	_def_dev=""
	_def_gw=""
	if command -v ip >/dev/null 2>&1; then
		_def_line="$(ip -4 route show default 2>/dev/null | head -n 1)"
		_def_gw="$(printf '%s\n' "$_def_line" | awk '{for(i=1;i<=NF;i++) if($i=="via"){print $(i+1); exit}}')"
		_def_dev="$(printf '%s\n' "$_def_line" | awk '{for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1); exit}}')"
	fi

	if [ -z "$_wan_ifaces" ]; then
		if [ -f "${OCKS_CONF_DIR}/network" ]; then
			_wan_ifaces="$(ocks_uci_get network wan device "")"
			[ -z "$_wan_ifaces" ] && _wan_ifaces="$(ocks_uci_get network wan ifname "")"
		fi
		if [ -z "$_wan_ifaces" ] && [ -n "$_def_dev" ] && [ "$_def_dev" != "$_lan_ifaces" ]; then
			_wan_ifaces="$_def_dev"
		fi
	fi

	if [ -z "$_soft_ip" ]; then
		if [ -f "${OCKS_CONF_DIR}/network" ]; then
			_soft_ip="$(ocks_uci_get network lan ipaddr "" | cut -d'/' -f1)"
		fi
		if [ -z "$_soft_ip" ] && [ -n "$_lan_ifaces" ] && command -v ip >/dev/null 2>&1; then
			_first_lan="${_lan_ifaces%% *}"
			_soft_ip="$(ip -4 -o addr show dev "$_first_lan" 2>/dev/null | awk '{print $4}' | cut -d'/' -f1 | head -n 1)"
		fi
	fi

	if [ -z "$_main_ip" ]; then
		if [ -f "${OCKS_CONF_DIR}/network" ]; then
			_main_ip="$(ocks_uci_get network lan gateway "")"
		fi
		[ -z "$_main_ip" ] && _main_ip="$_def_gw"
	fi

	if [ -z "$_main_mac" ] && [ -n "$_main_ip" ] && command -v ip >/dev/null 2>&1; then
		_main_mac="$(ip neigh show "$_main_ip" 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="lladdr"){print $(i+1); exit}}')"
	fi

	_has_v4=0
	_has_v6=0
	[ -n "$_soft_ip" ] && _has_v4=1
	if command -v ip >/dev/null 2>&1; then
		if ip -6 -o addr show scope global 2>/dev/null | grep -vq ' lo '; then
			_has_v6=1
		elif ip -6 route show default 2>/dev/null | grep -q 'default'; then
			_has_v6=1
		fi
	fi
	_stack="ipv4_only"
	[ "$_has_v4" -eq 1 ] && [ "$_has_v6" -eq 1 ] && _stack="dual_stack"
	[ "$_has_v4" -eq 0 ] && [ "$_has_v6" -eq 1 ] && _stack="ipv6_only"

	printf 'lan_ifaces=%s\nwan_ifaces=%s\ndefault_dev=%s\ndefault_gw=%s\nsoft_router_ip=%s\nmain_router_ip=%s\nmain_router_mac=%s\nip_stack=%s\n' \
		"$_lan_ifaces" "$_wan_ifaces" "$_def_dev" "$_def_gw" "$_soft_ip" "$_main_ip" "$_main_mac" "$_stack"
}

# Detect network topology automatically (or honor manual override)
# Outputs: main_router | single_nic_bypass | dual_nic_bypass | router_on_a_stick | isolated_vlan | multi_lan | multi_wan
ocks_detect_topology() {
	_cfg_topo="$(ocks_uci_get openclash-killswitch global topology "auto")"
	if [ -n "${OCKS_MOCK_TOPOLOGY:-}" ]; then
		printf '%s' "$OCKS_MOCK_TOPOLOGY"
		return 0
	fi
	if [ "$_cfg_topo" != "auto" ] && [ -n "$_cfg_topo" ]; then
		printf '%s' "$_cfg_topo"
		return 0
	fi

	_info="$(ocks_network_discover)"
	_lan_if="$(printf '%s\n' "$_info" | awk -F= '$1=="lan_ifaces"{print $2}')"
	_wan_if="$(printf '%s\n' "$_info" | awk -F= '$1=="wan_ifaces"{print $2}')"
	_def_dev="$(printf '%s\n' "$_info" | awk -F= '$1=="default_dev"{print $2}')"
	_def_gw="$(printf '%s\n' "$_info" | awk -F= '$1=="default_gw"{print $2}')"
	_lan_gw=""
	[ -f "${OCKS_CONF_DIR}/network" ] && _lan_gw="$(ocks_uci_get network lan gateway "")"

	# Check multi-WAN first if multiple default routes exist
	if command -v ip >/dev/null 2>&1; then
		_def_cnt="$(ip -4 route show default 2>/dev/null | wc -l | tr -d ' ')"
		if [ "${_def_cnt:-0}" -gt 1 ]; then
			printf 'multi_wan'
			return 0
		fi
	fi

	# Single-NIC bypass router: no distinct WAN interface, or default route exits via LAN bridge/interface
	if [ -z "$_wan_if" ] || [ "$_def_dev" = "$_lan_if" ] || [ -n "$_lan_gw" ]; then
		case "$_lan_if" in
			*.*) printf 'router_on_a_stick' ;;
			*)   printf 'single_nic_bypass' ;;
		esac
		return 0
	fi

	# VLAN subinterface isolation check
	case "$_lan_if $_wan_if" in
		*.*|*vlan*)
			printf 'isolated_vlan'
			return 0
			;;
	esac

	# Distinguish main_router (PPPoE or public WAN or DHCP server active) vs dual_nic_bypass
	case "$_wan_if" in
		pppoe-*|wan*)
			printf 'main_router'
			return 0
			;;
	esac
	if [ -n "$_def_gw" ] && ocks_ipv4_in_cidr "$_def_gw" "192.168.0.0/16" || \
	   ocks_ipv4_in_cidr "${_def_gw:-0.0.0.0}" "10.0.0.0/8" || \
	   ocks_ipv4_in_cidr "${_def_gw:-0.0.0.0}" "172.16.0.0/12"; then
		# Upstream is a private subnet router while LAN is a separate interface
		if [ "$_wan_if" != "$_lan_if" ] && [ -f "${OCKS_CONF_DIR}/dhcp" ] && [ "$(ocks_uci_get dhcp lan ignore 0)" = "1" ]; then
			printf 'dual_nic_bypass'
			return 0
		fi
	fi

	printf 'main_router'
}

# Evaluate bypass risk state honestly (Section 七)
# Outputs one of:
#   full_path_protected | only_soft_router_path | upstream_configured_unverified | upstream_verified | bypass_risk | unverified
ocks_assess_bypass_protection_state() {
	_topo="$(ocks_detect_topology)"
	_ack="$(ocks_uci_get openclash-killswitch global upstream_isolated_ack "0")"

	case "$_topo" in
		main_router|dual_nic_bypass|isolated_vlan|multi_lan|multi_wan)
			printf 'full_path_protected'
			return 0
			;;
		single_nic_bypass|router_on_a_stick)
			# Check immediate L2 redirect / RA / DHCP conflict hazards
			_icmp_redir=0
			if [ -f /proc/sys/net/ipv4/conf/all/send_redirects ]; then
				_sr="$(cat /proc/sys/net/ipv4/conf/all/send_redirects 2>/dev/null || echo 0)"
				[ "$_sr" = "1" ] && _icmp_redir=1
			fi
			if [ "$_ack" = "2" ] && [ "$_icmp_redir" -eq 0 ]; then
				printf 'upstream_verified'
			elif [ "$_ack" = "1" ]; then
				printf 'upstream_configured_unverified'
			elif [ "$_icmp_redir" -eq 1 ]; then
				printf 'bypass_risk'
			else
				printf 'only_soft_router_path'
			fi
			return 0
			;;
		*)
			printf 'unverified'
			return 0
			;;
	esac
}
