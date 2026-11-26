#!/bin/sh
# shellcheck shell=sh
# OpenClash Kill Switch - Multi-Mode Device Discovery, Priority Resolution & Target Compiler
# Copyright (c) 2026 OpenClash Kill Switch Contributors
# Licensed under the Apache License, Version 2.0

[ -n "${_OCKS_DEVICES_LOADED:-}" ] && return 0
_OCKS_DEVICES_LOADED=1

# shellcheck source=core.sh
. "${OCKS_LIB_DIR:-/usr/lib/openclash-killswitch}/core.sh"
# shellcheck source=logging.sh
. "${OCKS_LIB_DIR:-/usr/lib/openclash-killswitch}/logging.sh"
# shellcheck source=network.sh
. "${OCKS_LIB_DIR:-/usr/lib/openclash-killswitch}/network.sh"

OCKS_COMPILED_DIR="${OCKS_RUN_DIR}/compiled"

# Discover all online / known LAN clients from DHCP leases, static hosts, neighbor table & ARP
# Output format (tab-separated): ip \t mac \t hostname \t iface \t source \t ip6
ocks_devices_discover_online() {
	_tmp_disc="${OCKS_RUN_DIR}/discover.$$"
	ocks_ensure_dirs
	: > "$_tmp_disc"

	_lease_file="${OCKS_DHCP_LEASES_FILE:-${OCKS_ROOT}/tmp/dhcp.leases}"
	if [ -f "$_lease_file" ]; then
		awk '{
			mac = tolower($2); ip = $3; host = ($4 == "*" ? "" : $4)
			if (ip != "" && mac != "") printf "%s\t%s\t%s\tbr-lan\tdhcp_lease\t\n", ip, mac, host
		}' "$_lease_file" >> "$_tmp_disc" 2>/dev/null || true
	fi

	# Static DHCP reservations from /etc/config/dhcp
	if [ -f "${OCKS_CONF_DIR}/dhcp" ]; then
		for _hsec in $(ocks_uci_list_sections dhcp host); do
			_hip="$(ocks_uci_get dhcp "$_hsec" ip "")"
			_hmac="$(ocks_uci_get dhcp "$_hsec" mac "" | awk '{print tolower($1)}')"
			_hname="$(ocks_uci_get dhcp "$_hsec" name "")"
			if [ -n "$_hip" ] || [ -n "$_hmac" ]; then
				printf '%s\t%s\t%s\tbr-lan\tdhcp_static\t\n' "$_hip" "$_hmac" "$_hname" >> "$_tmp_disc"
			fi
		done
	fi

	# Live IPv4 / IPv6 neighbor table
	if [ -z "$OCKS_ROOT" ] && command -v ip >/dev/null 2>&1; then
		ip -4 neigh show 2>/dev/null | awk '
		$1 != "" && $0 ~ /lladdr/ {
			ip = $1; dev = ""; mac = ""
			for (i = 2; i <= NF; i++) {
				if ($i == "dev") dev = $(i+1)
				if ($i == "lladdr") mac = tolower($(i+1))
			}
			if (dev != "lo" && mac != "") printf "%s\t%s\t\t%s\tneigh_v4\t\n", ip, mac, dev
		}' >> "$_tmp_disc" 2>/dev/null || true

		ip -6 neigh show 2>/dev/null | awk '
		$1 != "" && $1 !~ /^fe80:/ && $0 ~ /lladdr/ {
			ip6 = $1; dev = ""; mac = ""
			for (i = 2; i <= NF; i++) {
				if ($i == "dev") dev = $(i+1)
				if ($i == "lladdr") mac = tolower($(i+1))
			}
			if (dev != "lo" && mac != "") printf "\t%s\t\t%s\tneigh_v6\t%s\n", mac, dev, ip6
		}' >> "$_tmp_disc" 2>/dev/null || true
	fi

	# Deduplicate and merge records by MAC / IP
	awk -F '\t' '
	{
		ip = $1; mac = $2; host = $3; dev = $4; src = $5; ip6 = $6
		key = (mac != "" ? mac : ip)
		if (key == "") next
		if (!(key in seen)) {
			seen[key] = ++cnt
			order[cnt] = key
		}
		if (ip != "" && m_ip[key] == "") m_ip[key] = ip
		if (mac != "" && m_mac[key] == "") m_mac[key] = mac
		if (host != "" && m_host[key] == "") m_host[key] = host
		if (dev != "" && m_dev[key] == "") m_dev[key] = dev
		if (src != "" && m_src[key] == "") m_src[key] = src
		if (ip6 != "" && index(m_ip6[key], ip6) == 0) {
			m_ip6[key] = (m_ip6[key] == "" ? ip6 : m_ip6[key] "," ip6)
		}
	}
	END {
		for (i = 1; i <= cnt; i++) {
			k = order[i]
			printf "%s\t%s\t%s\t%s\t%s\t%s\n", m_ip[k], m_mac[k], m_host[k], m_dev[k], m_src[k], m_ip6[k]
		}
	}' "$_tmp_disc"
	rm -f "$_tmp_disc" 2>/dev/null || true
}

# JSON output of discovered online devices
ocks_devices_discover_json() {
	ocks_devices_discover_online | awk -F '\t' '
	BEGIN { printf "["; first = 1 }
	{
		gsub(/"/, "\\\"", $3)
		if (!first) printf ","
		printf "{\"ip\":\"%s\",\"mac\":\"%s\",\"hostname\":\"%s\",\"interface\":\"%s\",\"source\":\"%s\",\"ipv6\":\"%s\"}",
			$1, $2, $3, $4, $5, $6
		first = 0
	}
	END { printf "]\n" }'
}

# Resolve a firewall zone name to physical/logical interface names
ocks_resolve_zone_ifaces() {
	_zname="${1:-}"
	ocks_valid_id "$_zname" || return 0
	if [ -f "${OCKS_CONF_DIR}/firewall" ] && [ -f "${OCKS_CONF_DIR}/network" ]; then
		for _zsec in $(ocks_uci_list_sections firewall zone); do
			if [ "$(ocks_uci_get firewall "$_zsec" name "")" = "$_zname" ]; then
				for _net in $(ocks_uci_get_list firewall "$_zsec" network); do
					_dev="$(ocks_uci_get network "$_net" device "")"
					[ -z "$_dev" ] && _dev="$(ocks_uci_get network "$_net" ifname "")"
					[ -n "$_dev" ] && printf '%s\n' "$_dev"
				done
			fi
		done
	fi
}

# Compile all enabled devices, groups, policies, schedules, and allowlists into atomic set files.
# Precedence:
#   1. Explicit manual_block=1 (device or its group) -> always forced into manual_block sets
#   2. Per-device explicit settings ordered by numeric `priority` ascending
#   3. Device group settings ordered by numeric `priority` ascending
#   4. Policy scope settings ordered by numeric `priority` ascending
#   5. Global configuration (`inherit` -> global.*)
# Strict Mode Guarantee: `direct_internet=1` or `monitor_only` is suppressed when global mode='strict' & strict_no_leak='1'.
ocks_compile_targets() {
	ocks_ensure_dirs
	_stage="${OCKS_COMPILED_DIR}.tmp.$$"
	mkdir -p "$_stage"

	for _f in \
		protected_v4.list protected_v4_cidrs.list protected_v6.list protected_mac.list protected_ifaces.list \
		manual_block_v4.list manual_block_v6.list manual_block_mac.list \
		monitor_only_v4.list monitor_only_v6.list \
		lan_allow_v4.list lan_allow_v6.list \
		dest_allow_v4.list dest_allow_v6.list \
		dns_allow_v4.list dns_allow_v6.list \
		domain_v4_cidrs.list domain_v6_cidrs.list domain_names.list \
		warnings.list active_devices.tsv; do
		: > "${_stage}/${_f}"
	done

	_g_mode="$(ocks_uci_get openclash-killswitch global mode "strict")"
	_g_v4="$(ocks_uci_get openclash-killswitch global ipv4_protect "1")"
	_g_v6="$(ocks_uci_get openclash-killswitch global ipv6_protect "1")"
	_g_allow_lan="$(ocks_uci_get openclash-killswitch global allow_lan "1")"
	_g_allow_main_adm="$(ocks_uci_get openclash-killswitch global allow_main_router_admin "0")"
	_g_allow_soft_adm="$(ocks_uci_get openclash-killswitch global allow_soft_router_admin "1")"

	_net_info="$(ocks_network_discover)"
	_soft_ip="$(printf '%s\n' "$_net_info" | awk -F= '$1=="soft_router_ip"{print $2}')"
	_main_ip="$(printf '%s\n' "$_net_info" | awk -F= '$1=="main_router_ip"{print $2}')"

	# 1. Populate LAN / DNS / Destination allowlists
	if [ "$_g_allow_lan" = "1" ]; then
		for _asec in $(ocks_uci_list_sections openclash-killswitch allowlist); do
			[ "$(ocks_uci_get openclash-killswitch "$_asec" enabled "1")" = "1" ] || continue
			_afam="$(ocks_uci_get openclash-killswitch "$_asec" family "ipv4")"
			_atype="$(ocks_uci_get openclash-killswitch "$_asec" type "lan")"
			_atgt="$(ocks_uci_get openclash-killswitch "$_asec" target "")"
			_old_ifs="$IFS"
			IFS=','
			# shellcheck disable=SC2086
			set -- $_atgt
			IFS="$_old_ifs"
			for _item in "$@"; do
				[ -n "$_item" ] || continue
				if [ "$_afam" = "ipv4" ] && { ocks_valid_ipv4 "$_item" || ocks_valid_cidr4 "$_item"; }; then
					case "$_atype" in
						lan)  printf '%s\n' "$_item" >> "${_stage}/lan_allow_v4.list" ;;
						dns)  printf '%s\n' "$_item" >> "${_stage}/dns_allow_v4.list" ;;
						dest) printf '%s\n' "$_item" >> "${_stage}/dest_allow_v4.list" ;;
					esac
				elif [ "$_afam" = "ipv6" ] && { ocks_valid_ipv6 "$_item" || ocks_valid_cidr6 "$_item"; }; then
					case "$_atype" in
						lan)  printf '%s\n' "$_item" >> "${_stage}/lan_allow_v6.list" ;;
						dns)  printf '%s\n' "$_item" >> "${_stage}/dns_allow_v6.list" ;;
						dest) printf '%s\n' "$_item" >> "${_stage}/dest_allow_v6.list" ;;
					esac
				fi
			done
		done
	fi

	# Always protect soft-router admin access when allow_soft_router_admin=1
	if [ "$_g_allow_soft_adm" = "1" ] && ocks_valid_ipv4 "$_soft_ip"; then
		printf '%s\n' "$_soft_ip" >> "${_stage}/lan_allow_v4.list"
	fi
	if [ "$_g_allow_main_adm" = "1" ] && ocks_valid_ipv4 "$_main_ip"; then
		printf '%s\n' "$_main_ip" >> "${_stage}/lan_allow_v4.list"
	fi

	# Cache online discovery once for hostname / dhcp_lease resolution
	_online_cache="${_stage}/online.tsv"
	ocks_devices_discover_online > "$_online_cache"

	# Check global policy scope (if a policy has scope='global' and enabled='1', add 0.0.0.0/0 & ::/0 excluding router IPs)
	_has_global_scope=0
	for _psec in $(ocks_uci_list_sections openclash-killswitch policy); do
		[ "$(ocks_uci_get openclash-killswitch "$_psec" enabled "1")" = "1" ] || continue
		_pscope="$(ocks_uci_get openclash-killswitch "$_psec" scope "device_all_proxy")"
		_ptpl="$(ocks_uci_get openclash-killswitch "$_psec" template "")"
		if [ "$_pscope" = "global" ]; then
			_has_global_scope=1
		fi
		if [ "$_pscope" = "vlan_iface" ]; then
			for _pif in $(ocks_uci_get_list openclash-killswitch "$_psec" interface); do
				ocks_valid_iface "$_pif" && printf '%s\n' "$_pif" >> "${_stage}/protected_ifaces.list"
			done
			for _pzn in $(ocks_uci_get_list openclash-killswitch "$_psec" zone); do
				ocks_resolve_zone_ifaces "$_pzn" >> "${_stage}/protected_ifaces.list"
			done
		fi
		if [ "$_pscope" = "domain_app" ]; then
			printf 'WARN: 策略 [%s] 使用域名级分流保护 (domain_app)，受限于 DoH/ECH/CDN 共享 IP，建议同时开启设备级全流量保护\n' "$_psec" >> "${_stage}/warnings.list"
			for _d in $(ocks_uci_get_list openclash-killswitch "$_psec" domain) $(ocks_uci_get_list openclash-killswitch "$_psec" domain_suffix); do
				ocks_valid_domain "$_d" && printf '%s\n' "${_d#.}" >> "${_stage}/domain_names.list"
			done
			for _dc4 in $(ocks_uci_get_list openclash-killswitch "$_psec" dest_ip) $(ocks_uci_get_list openclash-killswitch "$_psec" dest_cidr); do
				if ocks_valid_ipv4 "$_dc4" || ocks_valid_cidr4 "$_dc4"; then
					printf '%s\n' "$_dc4" >> "${_stage}/domain_v4_cidrs.list"
				fi
			done
			# Load preset template domains & CIDRs from presets.json / custom_presets.json
			if [ -n "$_ptpl" ] && command -v jq >/dev/null 2>&1; then
				for _tfile in "$OCKS_PRESETS_FILE" "$OCKS_CUSTOM_PRESETS_FILE"; do
					[ -f "$_tfile" ] || continue
					jq -r --arg id "$_ptpl" '.templates[]? | select(.id == $id) | (.domains[]?, .domain_suffixes[]?)' "$_tfile" 2>/dev/null | while IFS= read -r _td; do
						ocks_valid_domain "$_td" && printf '%s\n' "${_td#.}" >> "${_stage}/domain_names.list"
					done
					jq -r --arg id "$_ptpl" '.templates[]? | select(.id == $id) | .cidrs_v4[]?' "$_tfile" 2>/dev/null | while IFS= read -r _tc4; do
						ocks_valid_cidr4 "$_tc4" && printf '%s\n' "$_tc4" >> "${_stage}/domain_v4_cidrs.list"
					done
					jq -r --arg id "$_ptpl" '.templates[]? | select(.id == $id) | .cidrs_v6[]?' "$_tfile" 2>/dev/null | while IFS= read -r _tc6; do
						ocks_valid_cidr6 "$_tc6" && printf '%s\n' "$_tc6" >> "${_stage}/domain_v6_cidrs.list"
					done
				done
			fi
		fi
	done

	if [ "$_has_global_scope" -eq 1 ]; then
		_lan_if="$(printf '%s\n' "$_net_info" | awk -F= '$1=="lan_ifaces"{print $2}')"
		for _if in $_lan_if; do
			ocks_valid_iface "$_if" && printf '%s\n' "$_if" >> "${_stage}/protected_ifaces.list"
		done
	fi

	# 2. Sort device sections by ascending numeric priority so lower number wins on overlap
	_sorted_devs="$(
		for _dsec in $(ocks_uci_list_sections openclash-killswitch device); do
			_prio="$(ocks_uci_get openclash-killswitch "$_dsec" priority "100")"
			ocks_valid_uint "$_prio" || _prio=100
			printf '%06d\t%s\n' "$_prio" "$_dsec"
		done | sort -n | awk -F '\t' '{print $2}'
	)"

	for _dsec in $_sorted_devs; do
		_en="$(ocks_uci_get openclash-killswitch "$_dsec" enabled "1")"
		[ "$_en" = "1" ] || continue

		_dname="$(ocks_uci_get openclash-killswitch "$_dsec" name "$_dsec")"
		_mtype="$(ocks_uci_get openclash-killswitch "$_dsec" match_type "ipv4")"
		_tgt="$(ocks_uci_get openclash-killswitch "$_dsec" target "")"
		_grp="$(ocks_uci_get openclash-killswitch "$_dsec" group "")"
		_mblk="$(ocks_uci_get openclash-killswitch "$_dsec" manual_block "0")"
		_direct="$(ocks_uci_get openclash-killswitch "$_dsec" direct_internet "0")"
		_dv4="$(ocks_uci_get openclash-killswitch "$_dsec" ipv4_protect "inherit")"
		_dv6="$(ocks_uci_get openclash-killswitch "$_dsec" ipv6_protect "inherit")"
		_sched="$(ocks_uci_get openclash-killswitch "$_dsec" schedule_profile "")"

		[ "$_dv4" = "inherit" ] && _dv4="$_g_v4"
		[ "$_dv6" = "inherit" ] && _dv6="$_g_v6"

		# Inherit group manual_block if group is manually tripped
		if [ -n "$_grp" ]; then
			_gmblk="$(ocks_uci_get openclash-killswitch "$_grp" manual_block "0")"
			[ "$_gmblk" = "1" ] && _mblk="1"
		fi

		# Check schedule temp_block / active window
		if [ -n "$_sched" ] && [ "$(ocks_uci_get openclash-killswitch "$_sched" enabled "0")" = "1" ]; then
			_smode="$(ocks_uci_get openclash-killswitch "$_sched" mode "all_day")"
			if [ "$_smode" = "temp_block" ]; then
				_until="$(ocks_uci_get openclash-killswitch "$_sched" temp_until "0")"
				if [ "$_until" = "0" ] || [ "$(ocks_now_epoch)" -lt "$_until" ]; then
					_mblk="1"
				fi
			fi
		fi

		# Safety check: skip soft-router or main-router IP if accidentally matched
		if [ "$_mtype" = "ipv4" ] && { [ "$_tgt" = "$_soft_ip" ] || [ "$_tgt" = "$_main_ip" ]; }; then
			printf 'CONFLICT: 已自动跳过冲突设备 [%s] (%s)\n' "$_dsec" "$_tgt" >> "${_stage}/warnings.list"
			continue
		fi

		# Honor non-strict direct_internet=1 ONLY when global mode != strict
		if [ "$_direct" = "1" ] && [ "$_g_mode" != "strict" ] && [ "$_mblk" != "1" ]; then
			printf 'WARN: 非严格模式下设备 [%s] 开启了直连豁免\n' "$_dsec" >> "${_stage}/warnings.list"
			continue
		fi

		case "$_mtype" in
			ipv4)
				if ocks_valid_ipv4 "$_tgt" && [ "$_dv4" = "1" ]; then
					printf '%s\n' "$_tgt" >> "${_stage}/protected_v4.list"
					printf '%s/32\n' "$_tgt" >> "${_stage}/protected_v4_cidrs.list"
					[ "$_mblk" = "1" ] && printf '%s\n' "$_tgt" >> "${_stage}/manual_block_v4.list"
					[ "$_g_mode" = "monitor_only" ] && printf '%s\n' "$_tgt" >> "${_stage}/monitor_only_v4.list"
					printf '%s\t%s\t%s\t%s\t%s\n' "$_dsec" "$_dname" "$_mtype" "$_tgt" "$_mblk" >> "${_stage}/active_devices.tsv"
				fi
				;;
			ipv4_cidr)
				if ocks_valid_cidr4 "$_tgt" && [ "$_dv4" = "1" ]; then
					printf '%s\n' "$_tgt" >> "${_stage}/protected_v4.list"
					printf '%s\n' "$_tgt" >> "${_stage}/protected_v4_cidrs.list"
					[ "$_mblk" = "1" ] && printf '%s\n' "$_tgt" >> "${_stage}/manual_block_v4.list"
					printf '%s\t%s\t%s\t%s\t%s\n' "$_dsec" "$_dname" "$_mtype" "$_tgt" "$_mblk" >> "${_stage}/active_devices.tsv"
				fi
				;;
			ipv4_range)
				if ocks_valid_ipv4_range "$_tgt" && [ "$_dv4" = "1" ]; then
					printf '%s\n' "$_tgt" >> "${_stage}/protected_v4.list"
					ocks_range_to_cidrs "$_tgt" >> "${_stage}/protected_v4_cidrs.list"
					if [ "$_mblk" = "1" ]; then
						ocks_range_to_cidrs "$_tgt" >> "${_stage}/manual_block_v4.list"
					fi
					printf '%s\t%s\t%s\t%s\t%s\n' "$_dsec" "$_dname" "$_mtype" "$_tgt" "$_mblk" >> "${_stage}/active_devices.tsv"
				fi
				;;
			ipv6)
				if ocks_valid_ipv6 "$_tgt" && [ "$_dv6" = "1" ]; then
					printf '%s\n' "$_tgt" >> "${_stage}/protected_v6.list"
					[ "$_mblk" = "1" ] && printf '%s\n' "$_tgt" >> "${_stage}/manual_block_v6.list"
					printf 'WARN: 设备 [%s] 仅按单个 IPv6 地址匹配，终端启用 SLAAC 临时隐私地址时可能切换地址，建议配合 /64 前缀或 MAC 规则\n' "$_dsec" >> "${_stage}/warnings.list"
					printf '%s\t%s\t%s\t%s\t%s\n' "$_dsec" "$_dname" "$_mtype" "$_tgt" "$_mblk" >> "${_stage}/active_devices.tsv"
				fi
				;;
			ipv6_prefix)
				if ocks_valid_cidr6 "$_tgt" && [ "$_dv6" = "1" ]; then
					printf '%s\n' "$_tgt" >> "${_stage}/protected_v6.list"
					[ "$_mblk" = "1" ] && printf '%s\n' "$_tgt" >> "${_stage}/manual_block_v6.list"
					printf '%s\t%s\t%s\t%s\t%s\n' "$_dsec" "$_dname" "$_mtype" "$_tgt" "$_mblk" >> "${_stage}/active_devices.tsv"
				fi
				;;
			mac)
				if ocks_valid_mac "$_tgt"; then
					_nmac="$(ocks_norm_mac "$_tgt")"
					printf '%s\n' "$_nmac" >> "${_stage}/protected_mac.list"
					[ "$_mblk" = "1" ] && printf '%s\n' "$_nmac" >> "${_stage}/manual_block_mac.list"
					printf 'INFO: 设备 [%s] 使用 MAC 匹配 (%s)，注意跨三层路由网段无法识别原始二层 MAC，且需在终端关闭随机 MAC\n' "$_dsec" "$_nmac" >> "${_stage}/warnings.list"
					printf '%s\t%s\t%s\t%s\t%s\n' "$_dsec" "$_dname" "$_mtype" "$_nmac" "$_mblk" >> "${_stage}/active_devices.tsv"
				fi
				;;
			hostname|dhcp_lease)
				_resolved=0
				while IFS="$(printf '\t')" read -r _rip _rmac _rhost _rif _rsrc _rip6; do
					if [ "$_rhost" = "$_tgt" ] || [ "$_rip" = "$_tgt" ]; then
						if ocks_valid_ipv4 "$_rip" && [ "$_dv4" = "1" ]; then
							printf '%s\n' "$_rip" >> "${_stage}/protected_v4.list"
							printf '%s/32\n' "$_rip" >> "${_stage}/protected_v4_cidrs.list"
							[ "$_mblk" = "1" ] && printf '%s\n' "$_rip" >> "${_stage}/manual_block_v4.list"
							_resolved=1
						fi
						if ocks_valid_mac "$_rmac"; then
							printf '%s\n' "$_rmac" >> "${_stage}/protected_mac.list"
							[ "$_mblk" = "1" ] && printf '%s\n' "$_rmac" >> "${_stage}/manual_block_mac.list"
							_resolved=1
						fi
					fi
				done < "$_online_cache"
				if [ "$_resolved" -eq 0 ]; then
					printf 'WARN: 设备 [%s] 主机名/租约 (%s) 当前未在 DHCP 租约表中解析到活跃地址\n' "$_dsec" "$_tgt" >> "${_stage}/warnings.list"
				fi
				printf '%s\t%s\t%s\t%s\t%s\n' "$_dsec" "$_dname" "$_mtype" "$_tgt" "$_mblk" >> "${_stage}/active_devices.tsv"
				;;
			interface|vlan)
				if ocks_valid_iface "$_tgt"; then
					printf '%s\n' "$_tgt" >> "${_stage}/protected_ifaces.list"
					printf '%s\t%s\t%s\t%s\t%s\n' "$_dsec" "$_dname" "$_mtype" "$_tgt" "$_mblk" >> "${_stage}/active_devices.tsv"
				fi
				;;
			zone)
				ocks_resolve_zone_ifaces "$_tgt" >> "${_stage}/protected_ifaces.list"
				printf '%s\t%s\t%s\t%s\t%s\n' "$_dsec" "$_dname" "$_mtype" "$_tgt" "$_mblk" >> "${_stage}/active_devices.tsv"
				;;
		esac
	done

	# Deduplicate all generated set lists cleanly
	for _lf in "${_stage}"/*.list; do
		[ -f "$_lf" ] || continue
		sort -u "$_lf" > "${_lf}.u" && mv "${_lf}.u" "$_lf"
	done

	rm -rf "$OCKS_COMPILED_DIR" 2>/dev/null || true
	mv "$_stage" "$OCKS_COMPILED_DIR"
	return 0
}
