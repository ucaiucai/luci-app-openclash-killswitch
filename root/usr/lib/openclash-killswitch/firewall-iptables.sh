#!/bin/sh
# shellcheck shell=sh
# OpenClash Kill Switch - Firewall3 / iptables + ip6tables + ipset Two-Layer Engine
# Copyright (c) 2026 OpenClash Kill Switch Contributors
# Licensed under the Apache License, Version 2.0

[ -n "${_OCKS_FW_IPT_LOADED:-}" ] && return 0
_OCKS_FW_IPT_LOADED=1

# shellcheck source=core.sh
. "${OCKS_LIB_DIR:-${OCKS_ROOT:-}/usr/lib/openclash-killswitch}/core.sh"
# shellcheck source=logging.sh
. "${OCKS_LIB_DIR:-${OCKS_ROOT:-}/usr/lib/openclash-killswitch}/logging.sh"
# shellcheck source=network.sh
. "${OCKS_LIB_DIR:-${OCKS_ROOT:-}/usr/lib/openclash-killswitch}/network.sh"
# shellcheck source=devices.sh
. "${OCKS_LIB_DIR:-${OCKS_ROOT:-}/usr/lib/openclash-killswitch}/devices.sh"
# shellcheck source=openclash.sh
. "${OCKS_LIB_DIR:-${OCKS_ROOT:-}/usr/lib/openclash-killswitch}/openclash.sh"

_ocks_ipt4() { iptables -w 5 "$@"; }
_ocks_ipt6() { ip6tables -w 5 "$@"; }

_ocks_ipset_populate_script() {
	_cdir="${OCKS_COMPILED_DIR}"
	cat <<'EOF'
create ocks_prot_v4 hash:net family inet hashsize 1024 maxelem 65536 -exist
flush ocks_prot_v4
create ocks_mblk_v4 hash:net family inet hashsize 1024 maxelem 65536 -exist
flush ocks_mblk_v4
create ocks_lan_v4 hash:net family inet hashsize 1024 maxelem 65536 -exist
flush ocks_lan_v4
create ocks_dest_v4 hash:net family inet hashsize 1024 maxelem 65536 -exist
flush ocks_dest_v4
create ocks_dns_v4 hash:net family inet hashsize 1024 maxelem 65536 -exist
flush ocks_dns_v4
create ocks_dom_v4 hash:net family inet hashsize 1024 maxelem 65536 -exist
flush ocks_dom_v4
create ocks_psrv_v4 hash:net family inet hashsize 1024 maxelem 65536 -exist
flush ocks_psrv_v4
create ocks_prot_mac hash:mac hashsize 1024 maxelem 65536 -exist
flush ocks_prot_mac
create ocks_mblk_mac hash:mac hashsize 1024 maxelem 65536 -exist
flush ocks_mblk_mac
create ocks_prot_v6 hash:net family inet6 hashsize 1024 maxelem 65536 -exist
flush ocks_prot_v6
create ocks_mblk_v6 hash:net family inet6 hashsize 1024 maxelem 65536 -exist
flush ocks_mblk_v6
create ocks_lan_v6 hash:net family inet6 hashsize 1024 maxelem 65536 -exist
flush ocks_lan_v6
create ocks_dest_v6 hash:net family inet6 hashsize 1024 maxelem 65536 -exist
flush ocks_dest_v6
create ocks_dns_v6 hash:net family inet6 hashsize 1024 maxelem 65536 -exist
flush ocks_dns_v6
create ocks_dom_v6 hash:net family inet6 hashsize 1024 maxelem 65536 -exist
flush ocks_dom_v6
create ocks_psrv_v6 hash:net family inet6 hashsize 1024 maxelem 65536 -exist
flush ocks_psrv_v6
EOF
	[ -f "${_cdir}/proxy_servers_v4.list" ] || ocks_oc_extract_proxy_servers >/dev/null 2>&1 || true
	awk 'NF { print "add ocks_prot_v4 " $1 " -exist" }' "${_cdir}/protected_v4_cidrs.list"
	awk 'NF { print "add ocks_mblk_v4 " $1 " -exist" }' "${_cdir}/manual_block_v4.list"
	awk 'NF { print "add ocks_lan_v4 "  $1 " -exist" }' "${_cdir}/lan_allow_v4.list"
	awk 'NF { print "add ocks_dest_v4 " $1 " -exist" }' "${_cdir}/dest_allow_v4.list"
	awk 'NF { print "add ocks_dns_v4 "  $1 " -exist" }' "${_cdir}/dns_allow_v4.list"
	awk 'NF { print "add ocks_dom_v4 "  $1 " -exist" }' "${_cdir}/domain_v4_cidrs.list"
	if [ -f "${_cdir}/proxy_servers_v4.list" ]; then
		awk 'NF { print "add ocks_psrv_v4 " $1 " -exist" }' "${_cdir}/proxy_servers_v4.list"
	fi
	awk 'NF { print "add ocks_prot_mac " $1 " -exist" }' "${_cdir}/protected_mac.list"
	awk 'NF { print "add ocks_mblk_mac " $1 " -exist" }' "${_cdir}/manual_block_mac.list"
	awk 'NF { print "add ocks_prot_v6 " $1 " -exist" }' "${_cdir}/protected_v6.list"
	awk 'NF { print "add ocks_mblk_v6 " $1 " -exist" }' "${_cdir}/manual_block_v6.list"
	awk 'NF { print "add ocks_lan_v6 "  $1 " -exist" }' "${_cdir}/lan_allow_v6.list"
	awk 'NF { print "add ocks_dest_v6 " $1 " -exist" }' "${_cdir}/dest_allow_v6.list"
	awk 'NF { print "add ocks_dns_v6 "  $1 " -exist" }' "${_cdir}/dns_allow_v6.list"
	awk 'NF { print "add ocks_dom_v6 "  $1 " -exist" }' "${_cdir}/domain_v6_cidrs.list"
	if [ -f "${_cdir}/proxy_servers_v6.list" ]; then
		awk 'NF { print "add ocks_psrv_v6 " $1 " -exist" }' "${_cdir}/proxy_servers_v6.list"
	fi
	return 0
}

# Render iptables-restore --noflush batch for IPv4 or IPv6
_ocks_ipt_render_family() {
	_fam="${1:-v4}"
	_dyn_block="${2:-1}"
	_has_ipset="${3:-1}"
	_cdir="${OCKS_COMPILED_DIR}"

	_g_mode="$(ocks_uci_get openclash-killswitch global mode "strict")"
	_v4_prot="$(ocks_uci_get openclash-killswitch global ipv4_protect "1")"
	_v6_prot="$(ocks_uci_get openclash-killswitch global ipv6_protect "1")"
	_v6_mode="$(ocks_uci_get openclash-killswitch global ipv6_mode "block_wan")"
	_dns_prot="$(ocks_uci_get openclash-killswitch global dns_leak_protect "1")"
	_allow_lan="$(ocks_uci_get openclash-killswitch global allow_lan "1")"
	_allow_main_adm="$(ocks_uci_get openclash-killswitch global allow_main_router_admin "0")"
	_allow_soft_adm="$(ocks_uci_get openclash-killswitch global allow_soft_router_admin "1")"

	_net="$(ocks_network_discover)"
	_soft_ip="$(printf '%s\n' "$_net" | awk -F= '$1=="soft_router_ip"{print $2}')"
	_main_ip="$(printf '%s\n' "$_net" | awk -F= '$1=="main_router_ip"{print $2}')"

	_oc="$(ocks_oc_get_env)"
	_dp_mode="$(printf '%s\n' "$_oc" | awk -F= '$1=="datapath_mode"{print $2}')"
	_oc_v6_en="$(printf '%s\n' "$_oc" | awk -F= '$1=="ipv6_enable"{print $2}')"
	_oc_v6_dp="$(printf '%s\n' "$_oc" | awk -F= '$1=="ipv6_datapath"{print $2}')"
	_tun_dev="$(printf '%s\n' "$_oc" | awk -F= '$1=="tun_device"{print $2}')"
	_fwmark="$(printf '%s\n' "$_oc" | awk -F= '$1=="fwmark"{print $2}')"
	_p_http="$(printf '%s\n' "$_oc" | awk -F= '$1=="http_port"{print $2}')"
	_p_socks="$(printf '%s\n' "$_oc" | awk -F= '$1=="socks_port"{print $2}')"
	_p_mixed="$(printf '%s\n' "$_oc" | awk -F= '$1=="mixed_port"{print $2}')"
	_p_redir="$(printf '%s\n' "$_oc" | awk -F= '$1=="redir_port"{print $2}')"
	_p_tproxy="$(printf '%s\n' "$_oc" | awk -F= '$1=="tproxy_port"{print $2}')"
	_p_dns="$(printf '%s\n' "$_oc" | awk -F= '$1=="dns_port"{print $2}')"

	printf '*filter\n'
	for _ch in OCKS_IN OCKS_PROT_IN OCKS_DYN_IN OCKS_FWD OCKS_PROT_FWD OCKS_DNS_FWD OCKS_DYN_FWD OCKS_BASE_FWD; do
		printf ':%s - [0:0]\n' "$_ch"
		printf -- '-F %s\n' "$_ch"
	done

	# Layer 2 Dynamic Chains
	if [ "$_dyn_block" = "1" ] && [ "$_g_mode" != "monitor_only" ]; then
		for _pr in tcp udp; do
			for _pt in 53 853 "$_p_http" "$_p_socks" "$_p_mixed" "$_p_redir" "$_p_tproxy" "$_p_dns"; do
				printf -- '-A OCKS_DYN_IN -p %s --dport %s -m comment --comment "ocks_cnt_l2_in_ports" -j DROP\n' "$_pr" "$_pt"
			done
		done
		printf -- '-A OCKS_DYN_IN -m conntrack --ctstate DNAT -m comment --comment "ocks_cnt_l2_in_dnat" -j DROP\n'
		printf -- '-A OCKS_DYN_IN -m mark --mark %s -m comment --comment "ocks_cnt_l2_in_tproxy" -j DROP\n' "$_fwmark"
		printf -- '-A OCKS_DYN_IN -i %s -m comment --comment "ocks_cnt_l2_in_tun" -j DROP\n' "$_tun_dev"
		printf -- '-A OCKS_DYN_FWD -m comment --comment "ocks_cnt_l2_fwd_drop" -j DROP\n'
	fi

	# DNS Leak Guard
	if [ "$_dns_prot" = "1" ] && [ "$_g_mode" != "monitor_only" ]; then
		if [ "$_has_ipset" = "1" ]; then
			_dns_set="ocks_dns_${_fam}"
			for _pr in udp tcp; do
				for _pt in 53 853; do
					printf -- '-A OCKS_DNS_FWD -p %s --dport %s -m set --match-set %s dst -j OCKS_DYN_FWD\n' "$_pr" "$_pt" "$_dns_set"
					printf -- '-A OCKS_DNS_FWD -p %s --dport %s -m set --match-set %s dst -j RETURN\n' "$_pr" "$_pt" "$_dns_set"
				done
			done
		fi
		if [ "$_dp_mode" = "tun" ]; then
			for _pr in udp tcp; do
				for _pt in 53 853; do
					printf -- '-A OCKS_DNS_FWD -o %s -m mark --mark %s -p %s --dport %s -j OCKS_DYN_FWD\n' "$_tun_dev" "$_fwmark" "$_pr" "$_pt"
					printf -- '-A OCKS_DNS_FWD -o %s -m mark --mark %s -p %s --dport %s -j RETURN\n' "$_tun_dev" "$_fwmark" "$_pr" "$_pt"
				done
			done
		fi
		printf -- '-A OCKS_DNS_FWD -p udp --dport 53 -m comment --comment "ocks_cnt_dns_fwd_drop" -j DROP\n'
		printf -- '-A OCKS_DNS_FWD -p tcp --dport 53 -m comment --comment "ocks_cnt_dns_fwd_drop" -j DROP\n'
		printf -- '-A OCKS_DNS_FWD -p tcp --dport 853 -m comment --comment "ocks_cnt_dns_fwd_drop" -j DROP\n'
		printf -- '-A OCKS_DNS_FWD -p udp --dport 853 -m comment --comment "ocks_cnt_dns_fwd_drop" -j DROP\n'
	fi

	# Layer 1 Base Chain
	if [ "$_g_mode" = "monitor_only" ]; then
		printf -- '-A OCKS_BASE_FWD -m comment --comment "ocks_cnt_monitor_fwd" -j RETURN\n'
	elif [ "$_fam" = "v4" ] && [ "$_v4_prot" = "1" ]; then
		case "$_dp_mode" in
			tun)
				printf -- '-A OCKS_BASE_FWD -o %s -m mark --mark %s -m comment --comment "ocks_cnt_l1_tun_v4_ok" -j RETURN\n' "$_tun_dev" "$_fwmark"
				printf -- '-A OCKS_BASE_FWD -m comment --comment "ocks_cnt_l1_v4_direct_drop" -j DROP\n'
				;;
			mixed)
				printf -- '-A OCKS_BASE_FWD -p udp -o %s -m mark --mark %s -m comment --comment "ocks_cnt_l1_mix_v4_ok" -j RETURN\n' "$_tun_dev" "$_fwmark"
				printf -- '-A OCKS_BASE_FWD -p icmp -o %s -m mark --mark %s -m comment --comment "ocks_cnt_l1_mix_v4_ok" -j RETURN\n' "$_tun_dev" "$_fwmark"
				printf -- '-A OCKS_BASE_FWD -m comment --comment "ocks_cnt_l1_v4_direct_drop" -j DROP\n'
				;;
			*)
				printf -- '-A OCKS_BASE_FWD -m comment --comment "ocks_cnt_l1_v4_direct_drop" -j DROP\n'
				;;
		esac
	elif [ "$_fam" = "v6" ] && [ "$_v6_prot" = "1" ]; then
		if [ "$_v6_mode" = "proxy_all" ] && [ "$_oc_v6_en" = "1" ]; then
			case "$_oc_v6_dp" in
				tun)
					printf -- '-A OCKS_BASE_FWD -o %s -m mark --mark %s -m comment --comment "ocks_cnt_l1_tun_v6_ok" -j RETURN\n' "$_tun_dev" "$_fwmark"
					printf -- '-A OCKS_BASE_FWD -m comment --comment "ocks_cnt_l1_v6_direct_drop" -j DROP\n'
					;;
				mixed)
					printf -- '-A OCKS_BASE_FWD -p udp -o %s -m mark --mark %s -m comment --comment "ocks_cnt_l1_mix_v6_ok" -j RETURN\n' "$_tun_dev" "$_fwmark"
					printf -- '-A OCKS_BASE_FWD -p ipv6-icmp -o %s -m mark --mark %s -m comment --comment "ocks_cnt_l1_mix_v6_ok" -j RETURN\n' "$_tun_dev" "$_fwmark"
					printf -- '-A OCKS_BASE_FWD -m comment --comment "ocks_cnt_l1_v6_direct_drop" -j DROP\n'
					;;
				*)
					printf -- '-A OCKS_BASE_FWD -m comment --comment "ocks_cnt_l1_v6_direct_drop" -j DROP\n'
					;;
			esac
		else
			printf -- '-A OCKS_BASE_FWD -m comment --comment "ocks_cnt_l1_v6_direct_drop" -j DROP\n'
		fi
	fi

	# OCKS_PROT_IN
	if [ "$_has_ipset" = "1" ]; then
		printf -- '-A OCKS_PROT_IN -m set --match-set ocks_mblk_%s src -m conntrack --ctstate DNAT -j DROP\n' "$_fam"
		printf -- '-A OCKS_PROT_IN -m set --match-set ocks_mblk_%s src -m mark --mark %s -j DROP\n' "$_fam" "$_fwmark"
		printf -- '-A OCKS_PROT_IN -m set --match-set ocks_mblk_mac src -m conntrack --ctstate DNAT -j DROP\n'
	fi
	printf -- '-A OCKS_PROT_IN -j OCKS_DYN_IN\n'

	# OCKS_PROT_FWD
	printf -- '-A OCKS_PROT_FWD -j OCKS_DNS_FWD\n'
	if [ "$_has_ipset" = "1" ]; then
		printf -- '-A OCKS_PROT_FWD -m set --match-set ocks_dest_%s dst -j RETURN\n' "$_fam"
	else
		while IFS= read -r _dst; do
			[ -n "$_dst" ] && printf -- '-A OCKS_PROT_FWD -d %s -j RETURN\n' "$_dst"
		done < "${_cdir}/dest_allow_${_fam}.list"
	fi
	if [ "$_fam" = "v4" ] && [ "$_allow_main_adm" = "0" ] && ocks_valid_ipv4 "$_main_ip" && [ "$_main_ip" != "$_soft_ip" ]; then
		printf -- '-A OCKS_PROT_FWD -d %s -m comment --comment "ocks_cnt_main_router_block" -j DROP\n' "$_main_ip"
	fi
	if [ "$_allow_lan" = "1" ]; then
		if [ "$_has_ipset" = "1" ]; then
			printf -- '-A OCKS_PROT_FWD -m set --match-set ocks_lan_%s dst -j RETURN\n' "$_fam"
		else
			while IFS= read -r _lnet; do
				[ -n "$_lnet" ] && printf -- '-A OCKS_PROT_FWD -d %s -j RETURN\n' "$_lnet"
			done < "${_cdir}/lan_allow_${_fam}.list"
		fi
	fi
	if [ "$_has_ipset" = "1" ]; then
		printf -- '-A OCKS_PROT_FWD -m set --match-set ocks_mblk_%s src -m comment --comment "ocks_cnt_mblk_fwd" -j DROP\n' "$_fam"
		printf -- '-A OCKS_PROT_FWD -m set --match-set ocks_mblk_mac src -m comment --comment "ocks_cnt_mblk_mac_fwd" -j DROP\n'
	else
		while IFS= read -r _mb; do
			[ -n "$_mb" ] && printf -- '-A OCKS_PROT_FWD -s %s -m comment --comment "ocks_cnt_mblk_fwd" -j DROP\n' "$_mb"
		done < "${_cdir}/manual_block_${_fam}.list"
	fi
	printf -- '-A OCKS_PROT_FWD -j OCKS_DYN_FWD\n'
	printf -- '-A OCKS_PROT_FWD -j OCKS_BASE_FWD\n'

	# Top-level OCKS_IN & OCKS_FWD
	printf -- '-A OCKS_IN -i lo -j RETURN\n'
	if [ "$_fam" = "v4" ]; then
		printf -- '-A OCKS_IN -p udp --sport 68 --dport 67 -j ACCEPT\n'
		if [ "$_allow_soft_adm" = "1" ]; then
			for _adm_p in 22 80 443; do
				if ocks_valid_ipv4 "$_soft_ip"; then
					printf -- '-A OCKS_IN -d %s -p tcp --dport %s -m conntrack ! --ctstate DNAT -m comment --comment "ocks_anti_lockout" -j ACCEPT\n' "$_soft_ip" "$_adm_p"
				else
					printf -- '-A OCKS_IN -p tcp --dport %s -m conntrack ! --ctstate DNAT -m comment --comment "ocks_anti_lockout" -j ACCEPT\n' "$_adm_p"
				fi
			done
		fi
	else
		printf -- '-A OCKS_IN -p ipv6-icmp -j ACCEPT\n'
	fi

	printf -- '-A OCKS_FWD -i %s -j OCKS_DYN_FWD\n' "$_tun_dev"
	printf -- '-A OCKS_FWD -i %s -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT\n' "$_tun_dev"

	if [ "$_has_ipset" = "1" ]; then
		printf -- '-A OCKS_IN -m set --match-set ocks_prot_%s src -j OCKS_PROT_IN\n' "$_fam"
		printf -- '-A OCKS_IN -m set --match-set ocks_prot_mac src -j OCKS_PROT_IN\n'
		printf -- '-A OCKS_FWD -m set --match-set ocks_prot_%s src -j OCKS_PROT_FWD\n' "$_fam"
		printf -- '-A OCKS_FWD -m set --match-set ocks_prot_mac src -j OCKS_PROT_FWD\n'
	else
		_plist="${_cdir}/protected_v4_cidrs.list"
		[ "$_fam" = "v6" ] && _plist="${_cdir}/protected_v6.list"
		while IFS= read -r _src; do
			[ -n "$_src" ] || continue
			printf -- '-A OCKS_IN -s %s -j OCKS_PROT_IN\n' "$_src"
			printf -- '-A OCKS_FWD -s %s -j OCKS_PROT_FWD\n' "$_src"
		done < "$_plist"
		while IFS= read -r _mac; do
			[ -n "$_mac" ] || continue
			printf -- '-A OCKS_IN -m mac --mac-source %s -j OCKS_PROT_IN\n' "$_mac"
			printf -- '-A OCKS_FWD -m mac --mac-source %s -j OCKS_PROT_FWD\n' "$_mac"
		done < "${_cdir}/protected_mac.list"
	fi

	while IFS= read -r _pif; do
		if ocks_valid_iface "$_pif"; then
			printf -- '-A OCKS_IN -i %s -j OCKS_PROT_IN\n' "$_pif"
			printf -- '-A OCKS_FWD -i %s -j OCKS_PROT_FWD\n' "$_pif"
		fi
	done < "${_cdir}/protected_ifaces.list"

	printf 'COMMIT\n'
}

_ocks_ipt_ensure_top_hook() {
	_cmd="$1"
	_base="$2"
	_target="$3"
	# Remove duplicate jumps then insert at position 1 so OCKS always precedes OpenClash & zone_lan_forward
	while $_cmd -t filter -C "$_base" -j "$_target" 2>/dev/null; do
		$_cmd -t filter -D "$_base" -j "$_target" 2>/dev/null || break
	done
	$_cmd -t filter -I "$_base" 1 -j "$_target"
}

ocks_fw_ipt_install_persistence() {
	_inc_path="${OCKS_SHARE_DIR}/firewall.include"
	[ -z "$OCKS_ROOT" ] && command -v uci >/dev/null 2>&1 || return 0
	if [ "$(ocks_uci_get openclash-killswitch global reload_protect "1")" = "1" ]; then
		uci -q set firewall.openclash_killswitch=include
		uci -q set firewall.openclash_killswitch.type='script'
		uci -q set firewall.openclash_killswitch.path="$_inc_path"
		uci -q set firewall.openclash_killswitch.reload='1'
		uci -q commit firewall
	else
		uci -q delete firewall.openclash_killswitch 2>/dev/null || true
		uci -q commit firewall 2>/dev/null || true
	fi
}

ocks_fw_ipt_apply() {
	_dyn_block="${1:-1}"
	_dry_run="${2:-0}"
	ocks_ensure_dirs
	[ -d "$OCKS_COMPILED_DIR" ] || ocks_compile_targets

	_use_ipset=0
	if command -v ipset >/dev/null 2>&1 && [ "${OCKS_DISABLE_IPSET:-0}" != "1" ]; then
		if [ "$_dry_run" = "1" ]; then
			_use_ipset=1
		elif _ocks_ipset_populate_script | ipset restore -! 2>/dev/null; then
			_use_ipset=1
		fi
	fi

	if [ "$_dry_run" = "1" ]; then
		[ "$_use_ipset" -eq 1 ] && _ocks_ipset_populate_script
		_ocks_ipt_render_family "v4" "$_dyn_block" "$_use_ipset"
		_ocks_ipt_render_family "v6" "$_dyn_block" "$_use_ipset"
		return 0
	fi

	_v4_batch="${OCKS_RUN_DIR}/ipt_v4.$$"
	_ocks_ipt_render_family "v4" "$_dyn_block" "$_use_ipset" > "$_v4_batch"
	if ! iptables-restore --noflush -w 5 < "$_v4_batch" 2>"${OCKS_RUN_DIR}/ipt_err.log"; then
		# Fallback without `-w` for older BusyBox/iptables-restore builds
		if ! iptables-restore --noflush < "$_v4_batch" 2>>"${OCKS_RUN_DIR}/ipt_err.log"; then
			ocks_log_error "FIREWALL" "iptables-restore 批量更新失败: $(cat "${OCKS_RUN_DIR}/ipt_err.log" 2>/dev/null)"
			rm -f "$_v4_batch"
			return "$OCKS_EXIT_FIREWALL_ERROR"
		fi
	fi
	rm -f "$_v4_batch"
	_ocks_ipt_ensure_top_hook "_ocks_ipt4" "INPUT" "OCKS_IN" || return "$OCKS_EXIT_FIREWALL_ERROR"
	_ocks_ipt_ensure_top_hook "_ocks_ipt4" "FORWARD" "OCKS_FWD" || return "$OCKS_EXIT_FIREWALL_ERROR"

	if command -v ip6tables >/dev/null 2>&1 && ip6tables -w 2 -t filter -nL >/dev/null 2>&1; then
		_v6_batch="${OCKS_RUN_DIR}/ipt_v6.$$"
		_ocks_ipt_render_family "v6" "$_dyn_block" "$_use_ipset" > "$_v6_batch"
		ip6tables-restore --noflush -w 5 < "$_v6_batch" 2>/dev/null || ip6tables-restore --noflush < "$_v6_batch" 2>/dev/null || true
		rm -f "$_v6_batch"
		_ocks_ipt_ensure_top_hook "_ocks_ipt6" "INPUT" "OCKS_IN" 2>/dev/null || true
		_ocks_ipt_ensure_top_hook "_ocks_ipt6" "FORWARD" "OCKS_FWD" 2>/dev/null || true
	fi

	ocks_fw_ipt_install_persistence
	return 0
}

# Toggle ONLY Layer 2 (`OCKS_DYN_IN` & `OCKS_DYN_FWD`), preserving Layer 1 (`OCKS_BASE_FWD`)!
ocks_fw_ipt_set_dynamic_block() {
	_dyn_block="${1:-1}"
	if ! _ocks_ipt4 -t filter -nL OCKS_BASE_FWD >/dev/null 2>&1; then
		ocks_fw_ipt_apply "$_dyn_block" 0
		return $?
	fi

	_g_mode="$(ocks_uci_get openclash-killswitch global mode "strict")"
	_oc="$(ocks_oc_get_env)"
	_tun_dev="$(printf '%s\n' "$_oc" | awk -F= '$1=="tun_device"{print $2}')"
	_fwmark="$(printf '%s\n' "$_oc" | awk -F= '$1=="fwmark"{print $2}')"
	_p_http="$(printf '%s\n' "$_oc" | awk -F= '$1=="http_port"{print $2}')"
	_p_socks="$(printf '%s\n' "$_oc" | awk -F= '$1=="socks_port"{print $2}')"
	_p_mixed="$(printf '%s\n' "$_oc" | awk -F= '$1=="mixed_port"{print $2}')"
	_p_redir="$(printf '%s\n' "$_oc" | awk -F= '$1=="redir_port"{print $2}')"
	_p_tproxy="$(printf '%s\n' "$_oc" | awk -F= '$1=="tproxy_port"{print $2}')"
	_p_dns="$(printf '%s\n' "$_oc" | awk -F= '$1=="dns_port"{print $2}')"

	for _ipt in "_ocks_ipt4" "_ocks_ipt6"; do
		if [ "$_ipt" = "_ocks_ipt6" ]; then
			command -v ip6tables >/dev/null 2>&1 && _ocks_ipt6 -t filter -nL OCKS_DYN_FWD >/dev/null 2>&1 || continue
		fi
		$_ipt -t filter -F OCKS_DYN_IN || return 1
		$_ipt -t filter -F OCKS_DYN_FWD || return 1
		if [ "$_dyn_block" = "1" ] && [ "$_g_mode" != "monitor_only" ]; then
			for _pr in tcp udp; do
				for _pt in 53 853 "$_p_http" "$_p_socks" "$_p_mixed" "$_p_redir" "$_p_tproxy" "$_p_dns"; do
					$_ipt -t filter -A OCKS_DYN_IN -p "$_pr" --dport "$_pt" -m comment --comment "ocks_cnt_l2_in_ports" -j DROP
				done
			done
			$_ipt -t filter -A OCKS_DYN_IN -m conntrack --ctstate DNAT -m comment --comment "ocks_cnt_l2_in_dnat" -j DROP
			$_ipt -t filter -A OCKS_DYN_IN -m mark --mark "$_fwmark" -m comment --comment "ocks_cnt_l2_in_tproxy" -j DROP
			$_ipt -t filter -A OCKS_DYN_IN -i "$_tun_dev" -m comment --comment "ocks_cnt_l2_in_tun" -j DROP
			$_ipt -t filter -A OCKS_DYN_FWD -m comment --comment "ocks_cnt_l2_fwd_drop" -j DROP
		fi
		# Guarantee top-of-chain jump integrity even if OpenClash inserted -I FORWARD 1 -o utun -j ACCEPT
		_ocks_ipt_ensure_top_hook "$_ipt" "INPUT" "OCKS_IN"
		_ocks_ipt_ensure_top_hook "$_ipt" "FORWARD" "OCKS_FWD"
	done
	return 0
}

ocks_fw_ipt_check_integrity() {
	# Verify OCKS_FWD is rule #1 in FORWARD and OCKS_BASE_FWD is populated
	_first_fwd="$(_ocks_ipt4 -t filter -S FORWARD 2>/dev/null | sed -n '2p')"
	case "$_first_fwd" in
		*"-j OCKS_FWD"*) ;;
		*) return 1 ;;
	esac
	_ocks_ipt4 -t filter -S OCKS_BASE_FWD 2>/dev/null | grep -Eq 'ocks_cnt_(l1_|monitor_fwd)' || return 1
	return 0
}

ocks_fw_ipt_counters() {
	_ocks_ipt4 -t filter -nvxL 2>/dev/null | awk '
	/\/\* ocks_cnt_/ {
		pkts = $1; bytes = $2; cmt = "rule"
		if (match($0, /ocks_cnt_[A-Za-z0-9_]+/)) {
			cmt = substr($0, RSTART, RLENGTH)
		}
		printf "%s\t%s\t%s\n", cmt, pkts, bytes
	}'
}

ocks_fw_ipt_teardown() {
	for _ipt in "_ocks_ipt4" "_ocks_ipt6"; do
		if [ "$_ipt" = "_ocks_ipt6" ] && ! command -v ip6tables >/dev/null 2>&1; then
			continue
		fi
		while $_ipt -t filter -C INPUT -j OCKS_IN 2>/dev/null; do
			$_ipt -t filter -D INPUT -j OCKS_IN 2>/dev/null || break
		done
		while $_ipt -t filter -C FORWARD -j OCKS_FWD 2>/dev/null; do
			$_ipt -t filter -D FORWARD -j OCKS_FWD 2>/dev/null || break
		done
		for _ch in OCKS_IN OCKS_PROT_IN OCKS_DYN_IN OCKS_FWD OCKS_PROT_FWD OCKS_DNS_FWD OCKS_DYN_FWD OCKS_BASE_FWD; do
			$_ipt -t filter -F "$_ch" 2>/dev/null || true
			$_ipt -t filter -X "$_ch" 2>/dev/null || true
		done
	done
	if command -v ipset >/dev/null 2>&1; then
		for _s in ocks_prot_v4 ocks_mblk_v4 ocks_lan_v4 ocks_dest_v4 ocks_dns_v4 ocks_dom_v4 ocks_psrv_v4 ocks_prot_mac ocks_mblk_mac \
		          ocks_prot_v6 ocks_mblk_v6 ocks_lan_v6 ocks_dest_v6 ocks_dns_v6 ocks_dom_v6 ocks_psrv_v6; do
			ipset destroy "$_s" 2>/dev/null || true
		done
	fi
	if [ -z "$OCKS_ROOT" ] && command -v uci >/dev/null 2>&1; then
		uci -q delete firewall.openclash_killswitch 2>/dev/null || true
		uci -q commit firewall 2>/dev/null || true
	fi
	return 0
}
