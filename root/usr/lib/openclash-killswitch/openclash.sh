#!/bin/sh
# shellcheck shell=sh
# OpenClash Kill Switch - OpenClash / Mihomo Runtime Discovery, REST API & DIRECT Fallback Guard
# Copyright (c) 2026 OpenClash Kill Switch Contributors
# Licensed under the Apache License, Version 2.0

[ -n "${_OCKS_OPENCLASH_LOADED:-}" ] && return 0
_OCKS_OPENCLASH_LOADED=1

# shellcheck source=core.sh
. "${OCKS_LIB_DIR:-${OCKS_ROOT:-}/usr/lib/openclash-killswitch}/core.sh"
# shellcheck source=logging.sh
. "${OCKS_LIB_DIR:-${OCKS_ROOT:-}/usr/lib/openclash-killswitch}/logging.sh"

OCKS_OC_SNAPSHOT_FILE="${OCKS_RUN_DIR}/oc_snapshot.env"

# Map OpenClash `en_mode` to canonical firewall datapath classification:
#   redirect_tproxy | tun | mixed
ocks_oc_map_datapath_mode() {
	case "${1:-fake-ip}" in
		fake-ip-tun|redir-host-tun|tun) printf 'tun' ;;
		fake-ip-mix|redir-host-mix|mixed|mix) printf 'mixed' ;;
		fake-ip|redir-host|redirect|tproxy|*) printf 'redirect_tproxy' ;;
	esac
}

# Map OpenClash `ipv6_mode` (0=TProxy, 1=Redirect, 2=TUN, 3=Mix)
ocks_oc_map_ipv6_datapath_mode() {
	case "${1:-0}" in
		2|tun)   printf 'tun' ;;
		3|mixed) printf 'mixed' ;;
		1|redirect) printf 'redirect' ;;
		0|tproxy|*) printf 'tproxy' ;;
	esac
}

# Discover all OpenClash configuration and runtime parameters (auto_detect + manual override)
ocks_oc_get_env() {
	_auto="$(ocks_uci_get openclash-killswitch openclash auto_detect "1")"
	_oc_uci="$(ocks_uci_get openclash-killswitch openclash uci_name "openclash")"
	ocks_valid_id "$_oc_uci" || _oc_uci="openclash"

	_install_dir="$(ocks_uci_get openclash-killswitch openclash install_dir "/etc/openclash")"
	ocks_valid_safe_path "$_install_dir" || _install_dir="/etc/openclash"
	[ -n "$OCKS_ROOT" ] && _install_dir="${OCKS_ROOT}/etc/openclash"

	_en_mode="$(ocks_uci_get openclash-killswitch openclash running_mode "")"
	_core_type="$(ocks_uci_get openclash-killswitch openclash core_type "")"
	_http_port="$(ocks_uci_get openclash-killswitch openclash http_port "")"
	_socks_port="$(ocks_uci_get openclash-killswitch openclash socks_port "")"
	_mixed_port="$(ocks_uci_get openclash-killswitch openclash mixed_port "")"
	_redir_port="$(ocks_uci_get openclash-killswitch openclash redir_port "")"
	_tproxy_port="$(ocks_uci_get openclash-killswitch openclash tproxy_port "")"
	_dns_port="$(ocks_uci_get openclash-killswitch openclash dns_port "")"
	_api_host="$(ocks_uci_get openclash-killswitch openclash api_host "")"
	_api_port="$(ocks_uci_get openclash-killswitch openclash api_port "")"
	_api_secret="$(ocks_uci_get openclash-killswitch openclash api_secret "")"
	_cfg_file="$(ocks_uci_get openclash-killswitch openclash config_file "")"
	_proxy_group="$(ocks_uci_get openclash-killswitch openclash proxy_group "")"
	_tun_dev="$(ocks_uci_get openclash-killswitch openclash tun_device "utun")"
	_fwmark="$(ocks_uci_get openclash-killswitch openclash fwmark "0x162")"
	_rmark="$(ocks_uci_get openclash-killswitch openclash routing_mark "6666")"
	_cgid="$(ocks_uci_get openclash-killswitch openclash core_gid "65534")"

	_oc_enabled="0"
	_proxy_mode="rule"
	_ipv6_enable="0"
	_ipv6_mode="0"
	_enable_udp="1"
	_fakeip_v4="198.18.0.1/16"
	_fakeip_v6="2001:2::1/64"

	if [ "$_auto" = "1" ] && [ -f "${OCKS_CONF_DIR}/${_oc_uci}" ]; then
		_oc_enabled="$(ocks_uci_get "$_oc_uci" config enable "0")"
		_proxy_mode="$(ocks_uci_get "$_oc_uci" config proxy_mode "rule")"
		_ipv6_enable="$(ocks_uci_get "$_oc_uci" config ipv6_enable "0")"
		_ipv6_mode="$(ocks_uci_get "$_oc_uci" config ipv6_mode "0")"
		_enable_udp="$(ocks_uci_get "$_oc_uci" config enable_udp_proxy "1")"
		_fk4="$(ocks_uci_get "$_oc_uci" config fakeip_range "")"
		[ -n "$_fk4" ] && [ "$_fk4" != "0" ] && _fakeip_v4="$_fk4"
		_fk6="$(ocks_uci_get "$_oc_uci" config fakeip_range6 "")"
		[ -n "$_fk6" ] && [ "$_fk6" != "0" ] && _fakeip_v6="$_fk6"

		[ -z "$_en_mode" ] && _en_mode="$(ocks_uci_get "$_oc_uci" config en_mode "fake-ip")"
		[ -z "$_core_type" ] && _core_type="$(ocks_uci_get "$_oc_uci" config core_type "Meta")"
		[ -z "$_http_port" ] && _http_port="$(ocks_uci_get "$_oc_uci" config http_port "7890")"
		[ -z "$_socks_port" ] && _socks_port="$(ocks_uci_get "$_oc_uci" config socks_port "7891")"
		[ -z "$_mixed_port" ] && _mixed_port="$(ocks_uci_get "$_oc_uci" config mixed_port "7893")"
		[ -z "$_redir_port" ] && _redir_port="$(ocks_uci_get "$_oc_uci" config proxy_port "7892")"
		[ -z "$_tproxy_port" ] && _tproxy_port="$(ocks_uci_get "$_oc_uci" config tproxy_port "7895")"
		[ -z "$_dns_port" ] && _dns_port="$(ocks_uci_get "$_oc_uci" config dns_port "7874")"
		[ -z "$_api_port" ] && _api_port="$(ocks_uci_get "$_oc_uci" config cn_port "9090")"
		[ -z "$_api_secret" ] && _api_secret="$(ocks_uci_get "$_oc_uci" config dashboard_password "")"
		if [ -z "$_cfg_file" ]; then
			_raw_cfg="$(ocks_uci_get "$_oc_uci" config config_path "")"
			if [ -n "$_raw_cfg" ]; then
				_base_cfg="$(basename "$_raw_cfg" 2>/dev/null)"
				if [ -f "${_install_dir}/${_base_cfg}" ]; then
					_cfg_file="${_install_dir}/${_base_cfg}"
				else
					_cfg_file="$_raw_cfg"
				fi
			fi
		fi
	fi

	# Safe defaults & validation
	[ -z "$_en_mode" ] && _en_mode="fake-ip"
	[ -z "$_core_type" ] && _core_type="Meta"
	ocks_valid_port "$_http_port" || _http_port="7890"
	ocks_valid_port "$_socks_port" || _socks_port="7891"
	ocks_valid_port "$_mixed_port" || _mixed_port="7893"
	ocks_valid_port "$_redir_port" || _redir_port="7892"
	ocks_valid_port "$_tproxy_port" || _tproxy_port="7895"
	ocks_valid_port "$_dns_port" || _dns_port="7874"
	ocks_valid_port "$_api_port" || _api_port="9090"
	[ -z "$_api_host" ] && _api_host="127.0.0.1"
	ocks_valid_iface "$_tun_dev" || _tun_dev="utun"
	ocks_valid_hex_mark "$_fwmark" || _fwmark="0x162"
	ocks_valid_hex_mark "$_rmark" || _rmark="6666"
	ocks_valid_uint "$_cgid" || _cgid="65534"

	# Fallback parse runtime YAML if api_secret or tun_dev overridden in YAML
	if [ -n "$_cfg_file" ] && [ -f "$_cfg_file" ]; then
		if [ -z "$_api_secret" ]; then
			_api_secret="$(awk -F ':' '/^[[:space:]]*secret[[:space:]]*:/ {
				val = substr($0, index($0, ":") + 1)
				gsub(/^[[:space:]"'\'']+|[[:space:]"'\'']+$/, "", val)
				print val; exit
			}' "$_cfg_file" 2>/dev/null || true)"
		fi
	fi

	_dp_mode="$(ocks_oc_map_datapath_mode "$_en_mode")"
	_dp_v6_mode="$(ocks_oc_map_ipv6_datapath_mode "$_ipv6_mode")"

	printf 'oc_installed=%d\noc_uci_enabled=%s\ninstall_dir=%s\nen_mode=%s\ndatapath_mode=%s\nproxy_mode=%s\ncore_type=%s\nhttp_port=%s\nsocks_port=%s\nmixed_port=%s\nredir_port=%s\ntproxy_port=%s\ndns_port=%s\napi_host=%s\napi_port=%s\napi_secret=%s\nconfig_file=%s\nproxy_group=%s\ntun_device=%s\nfwmark=%s\nrouting_mark=%s\ncore_gid=%s\nipv6_enable=%s\nipv6_mode=%s\nipv6_datapath=%s\nenable_udp_proxy=%s\nfakeip_v4=%s\nfakeip_v6=%s\n' \
		"$( [ -d "$_install_dir" ] || [ -f "${OCKS_CONF_DIR}/${_oc_uci}" ] && echo 1 || echo 0 )" \
		"$_oc_enabled" "$_install_dir" "$_en_mode" "$_dp_mode" "$_proxy_mode" "$_core_type" \
		"$_http_port" "$_socks_port" "$_mixed_port" "$_redir_port" "$_tproxy_port" "$_dns_port" \
		"$_api_host" "$_api_port" "$_api_secret" "$_cfg_file" "$_proxy_group" "$_tun_dev" \
		"$_fwmark" "$_rmark" "$_cgid" "$_ipv6_enable" "$_ipv6_mode" "$_dp_v6_mode" "$_enable_udp" \
		"$_fakeip_v4" "$_fakeip_v6"
}

# Read first active OpenClash SOCKS5/HTTP proxy credential ("username:password") if authentication is enabled.
# Kept separate from ocks_oc_get_env so credentials are never serialized to RPC/dashboard/logs.
ocks_oc_get_proxy_auth() {
	_oc_uci_file="${OCKS_CONF_DIR}/openclash"
	_auth=""
	if [ -f "$_oc_uci_file" ]; then
		_auth="$(awk '
			function flush() {
				if (in_a && en != "0" && u != "" && p != "") {
					print u ":" p
					done = 1
				}
			}
			/^config[ \t]+/ {
				flush()
				if (done) exit
				in_a = ($2 == "authentication")
				en = "1"; u = ""; p = ""
				next
			}
			in_a && /^[ \t]*option[ \t]+/ {
				k = $2
				sub(/^[ \t]*option[ \t]+[^ \t]+[ \t]+/, "")
				v = $0
				gsub(/^[ \t]*[\047"]|[\047"][ \t]*$/, "", v)
				if (k == "enabled") en = v
				else if (k == "username") u = v
				else if (k == "password") p = v
			}
			END { if (!done) flush() }
		' "$_oc_uci_file" 2>/dev/null || true)"
	fi
	if [ -z "$_auth" ]; then
		_cfg_f="$(ocks_oc_get_env | awk -F= '$1=="config_file"{sub(/^config_file=/,""); print; exit}')"
		if [ -n "$_cfg_f" ] && [ -f "$_cfg_f" ]; then
			_auth="$(awk '
				/^authentication[ \t]*:/ { in_a = 1; next }
				in_a && /^[^ \t#-]/ { in_a = 0 }
				in_a && /^[ \t]*-[ \t]*/ {
					v = $0
					sub(/^[ \t]*-[ \t]*/, "", v)
					sub(/[ \t]*#.*$/, "", v)
					gsub(/^[ \t]*[\047"]|[\047"][ \t]*$/, "", v)
					if (index(v, ":") > 1) { print v; exit }
				}
			' "$_cfg_f" 2>/dev/null || true)"
		fi
	fi
	printf '%s' "$_auth"
}

# Check OpenClash service & Clash/Mihomo kernel process status
ocks_oc_check_process() {
	if [ -n "${OCKS_MOCK_OC_RUNNING:-}" ]; then
		if [ "$OCKS_MOCK_OC_RUNNING" = "1" ]; then
			printf 'service_running=1\ncore_running=1\ncore_pid=9999\n'
			return 0
		else
			printf 'service_running=0\ncore_running=0\ncore_pid=\n'
			return 1
		fi
	fi

	_core_pid=""
	if command -v pidof >/dev/null 2>&1; then
		_core_pid="$(pidof clash clash_meta mihomo 2>/dev/null | awk '{print $1}')"
	fi
	if [ -z "$_core_pid" ]; then
		# shellcheck disable=SC2009
		_core_pid="$(ps -ef 2>/dev/null | awk '/\/etc\/openclash\/clash/ && !/awk/ {print $2; exit}')"
	fi

	_svc_run=0
	_core_run=0
	[ -n "$_core_pid" ] && _core_run=1
	if [ "$_core_run" -eq 1 ]; then
		_svc_run=1
	elif [ -x /etc/init.d/openclash ] && /etc/init.d/openclash running >/dev/null 2>&1; then
		_svc_run=1
	fi

	printf 'service_running=%d\ncore_running=%d\ncore_pid=%s\n' "$_svc_run" "$_core_run" "$_core_pid"
	[ "$_core_run" -eq 1 ]
}

# Call Mihomo External Controller REST API safely
ocks_oc_api_request() {
	_method="${1:-GET}"
	_endpoint="${2:-/version}"
	_timeout="${3:-2}"

	if [ -n "${OCKS_MOCK_API_DIR:-}" ]; then
		_mock_file="${OCKS_MOCK_API_DIR}/$(printf '%s' "$_endpoint" | tr '/?=' '___').json"
		if [ -f "$_mock_file" ]; then
			cat "$_mock_file"
			return 0
		fi
		return 1
	fi

	command -v curl >/dev/null 2>&1 || return 1
	_env="$(ocks_oc_get_env)"
	_host="$(printf '%s\n' "$_env" | awk -F= '$1=="api_host"{print $2}')"
	_port="$(printf '%s\n' "$_env" | awk -F= '$1=="api_port"{print $2}')"
	_sec="$(printf '%s\n' "$_env" | awk -F= '$1=="api_secret"{sub(/^api_secret=/,"",$0); print $0}')"

	_url="http://${_host}:${_port}${_endpoint}"
	if [ -n "$_sec" ]; then
		curl -fsS --noproxy "*" -m "$_timeout" \
			-X "$_method" \
			-H "Content-Type: application/json" \
			-H "Authorization: Bearer ${_sec}" \
			"$_url" 2>/dev/null
	else
		curl -fsS --noproxy "*" -m "$_timeout" \
			-X "$_method" \
			-H "Content-Type: application/json" \
			"$_url" 2>/dev/null
	fi
}

# Query current active proxy group, selected node, and Mihomo version
ocks_oc_get_node_status() {
	_env="$(ocks_oc_get_env)"
	_pref_grp="$(printf '%s\n' "$_env" | awk -F= '$1=="proxy_group"{print $2}')"
	_pmode="$(printf '%s\n' "$_env" | awk -F= '$1=="proxy_mode"{print $2}')"

	_ver_json="$(ocks_oc_api_request GET "/version" 2 || true)"
	_proxies_json="$(ocks_oc_api_request GET "/proxies" 2 || true)"

	if [ -z "$_ver_json" ] && [ -z "$_proxies_json" ]; then
		printf 'api_reachable=0\nmihomo_version=\nactive_group=\nactive_node=\nis_direct_selected=0\n'
		return 1
	fi

	_parsed=""
	if [ -n "$_proxies_json" ] && ocks_has_ucode_helper; then
		ocks_ensure_dirs
		_jh_v="${OCKS_RUN_DIR}/.jh_ver.$$"
		_jh_p="${OCKS_RUN_DIR}/.jh_proxies.$$"
		printf '%s' "$_ver_json" > "$_jh_v"
		printf '%s' "$_proxies_json" > "$_jh_p"
		_parsed="$(OCKS_JH_CMD=node OCKS_JH_VER="$_jh_v" OCKS_JH_PROXIES="$_jh_p" \
			OCKS_JH_PG="$_pref_grp" OCKS_JH_PM="$_pmode" ucode "$OCKS_JSON_HELPER" 2>/dev/null || true)"
		rm -f "$_jh_v" "$_jh_p"
	elif [ -n "$_proxies_json" ] && command -v jq >/dev/null 2>&1; then
		_ver="$(printf '%s' "$_ver_json" | jq -r '.version // ""' 2>/dev/null || true)"
		_parsed="mihomo_version=${_ver}
$(printf '%s' "$_proxies_json" | jq -r --arg pg "$_pref_grp" --arg pm "$_pmode" '
			.proxies as $p |
			(if $pg != "" and ($p[$pg] != null) then $pg
			 elif $pm == "global" and ($p["GLOBAL"] != null) then "GLOBAL"
			 else
			   ([ $p | to_entries[] | select(.value.type == "Selector" or .value.type == "URLTest" or .value.type == "Fallback") | .key ]
			    | map(select(. != "GLOBAL")) | .[0]) // "GLOBAL"
			 end) as $grp |
			($p[$grp].now // "") as $now |
			($p[$now].now // $now) as $leaf |
			"active_group=\($grp)\nactive_node=\($now)\nleaf_node=\($leaf)"
		' 2>/dev/null || true)"
	fi

	if [ -n "$_parsed" ]; then
		_ver="$(printf '%s\n' "$_parsed" | awk -F= '$1=="mihomo_version"{sub(/^[^=]*=/,""); print; exit}')"
		_agrp="$(printf '%s\n' "$_parsed" | awk -F= '$1=="active_group"{sub(/^[^=]*=/,""); print; exit}')"
		_anode="$(printf '%s\n' "$_parsed" | awk -F= '$1=="active_node"{sub(/^[^=]*=/,""); print; exit}')"
		_leaf="$(printf '%s\n' "$_parsed" | awk -F= '$1=="leaf_node"{sub(/^[^=]*=/,""); print; exit}')"
		_direct_sel=0
		if [ "$_pmode" = "direct" ] || [ "$_anode" = "DIRECT" ] || [ "$_leaf" = "DIRECT" ]; then
			_direct_sel=1
		fi
		printf 'api_reachable=1\nmihomo_version=%s\nactive_group=%s\nactive_node=%s\nleaf_node=%s\nis_direct_selected=%d\n' \
			"$_ver" "$_agrp" "$_anode" "$_leaf" "$_direct_sel"
		return 0
	fi

	printf 'api_reachable=1\nmihomo_version=\nactive_group=GLOBAL\nactive_node=unknown\nis_direct_selected=0\n'
	return 0
}

# Audit and prevent DIRECT fallback (Section 四 & 6.3):
# 1. Verify OpenClash proxy_mode != direct and active selector != DIRECT
# 2. Inspect Mihomo `/connections` for any active non-LAN connection from protected devices using chain "DIRECT";
#    if found, terminate the leaked connection via `DELETE /connections/<id>` and return non-zero to trigger BLOCKED!
ocks_oc_audit_direct_fallback() {
	_forbid="$(ocks_uci_get openclash-killswitch global forbid_direct "1")"
	[ "$_forbid" = "1" ] || return 0

	_env="$(ocks_oc_get_env)"
	_pmode="$(printf '%s\n' "$_env" | awk -F= '$1=="proxy_mode"{print $2}')"
	if [ "$_pmode" = "direct" ]; then
		ocks_log_error "OPENCLASH" "检测到 OpenClash 处于全局直连模式 (proxy_mode=direct)，触发禁止 DIRECT 回退保护"
		return 1
	fi

	_nstat="$(ocks_oc_get_node_status || true)"
	_is_dir="$(printf '%s\n' "$_nstat" | awk -F= '$1=="is_direct_selected"{print $2}')"
	if [ "$_is_dir" = "1" ]; then
		ocks_log_error "OPENCLASH" "检测到当前活动策略组节点回退至 DIRECT，触发熔断保护"
		return 1
	fi

	# Per-connection /connections DIRECT audit (BUG-018):
	# In OpenClash `rule` mode, domestic CN rules intentionally route to DIRECT.
	# Enforce zero-DIRECT connection killing automatically in `global` mode, or when
	# `forbid_direct_connections=1` is explicitly enabled by the user.
	_forbid_conn="$(ocks_uci_get openclash-killswitch global forbid_direct_connections "0")"
	if [ "$_pmode" != "global" ] && [ "$_forbid_conn" != "1" ]; then
		return 0
	fi

	# Inspect active connections in Mihomo API (ucode helper -> jq) if protected_v4.list available
	_prot_v4="${OCKS_RUN_DIR}/compiled/protected_v4.list"
	if [ -s "$_prot_v4" ] && { ocks_has_ucode_helper || command -v jq >/dev/null 2>&1; }; then
		_conns="$(ocks_oc_api_request GET "/connections" 2 || true)"
		if [ -n "$_conns" ]; then
			_leaked_ids=""
			if ocks_has_ucode_helper; then
				_jh_c="${OCKS_RUN_DIR}/.jh_conns.$$"
				printf '%s' "$_conns" > "$_jh_c"
				_leaked_ids="$(OCKS_JH_CMD=direct OCKS_JH_CONNS="$_jh_c" OCKS_JH_PROT="$_prot_v4" \
					ucode "$OCKS_JSON_HELPER" 2>/dev/null || true)"
				rm -f "$_jh_c"
			else
			_prot_ips_json="$(jq -R -s 'split("\n") | map(select(length > 0))' < "$_prot_v4" 2>/dev/null || echo '[]')"
			_leaked_ids="$(printf '%s' "$_conns" | jq -r --argjson pips "$_prot_ips_json" '
				.connections[]? |
				select((.metadata.sourceIP as $sip | ($pips | index($sip)) != null)) |
				select((.metadata.destinationIP // "") | test("^(10\\.|127\\.|192\\.168\\.|172\\.(1[6-9]|2[0-9]|3[0-1])\\.|169\\.254\\.|fc|fd|fe80:)") | not) |
				select((.chains // []) | index("DIRECT") != null) |
				"\(.id)\t\(.metadata.sourceIP)\t\(.metadata.host // .metadata.destinationIP)"
			' 2>/dev/null || true)"
			fi
			if [ -n "$_leaked_ids" ]; then
				printf '%s\n' "$_leaked_ids" | while IFS="$(printf '\t')" read -r _cid _csip _cdst; do
					[ -n "$_cid" ] || continue
					case "$_cid" in *[!A-Za-z0-9-]*) continue ;; esac
					ocks_oc_api_request DELETE "/connections/${_cid}" 1 >/dev/null 2>&1 || true
					ocks_log_error "OPENCLASH" "拦截并强制断开受保护终端 (${_csip} -> ${_cdst}) 的 Mihomo DIRECT 直连连接 (id=${_cid})" "$_csip"
				done
				return 1
			fi
		fi
	fi
	return 0
}

# Extract upstream proxy server static IPv4/IPv6 addresses from runtime YAML for optional strict OUTPUT pinning
ocks_oc_extract_proxy_servers() {
	_env="$(ocks_oc_get_env)"
	_cfg="$(printf '%s\n' "$_env" | awk -F= '$1=="config_file"{print $2}')"
	_out_v4="${OCKS_RUN_DIR}/compiled/proxy_servers_v4.list"
	_out_v6="${OCKS_RUN_DIR}/compiled/proxy_servers_v6.list"
	mkdir -p "${OCKS_RUN_DIR}/compiled" 2>/dev/null || true
	: > "$_out_v4"
	: > "$_out_v6"

	[ -n "$_cfg" ] && [ -f "$_cfg" ] || {
		printf 'pinning_supported=0\nhostname_nodes=0\nstatic_ip_nodes=0\n'
		return 0
	}

	_servers="$(awk '
	/server[[:space:]]*:/ {
		line = $0
		while (match(line, /server[[:space:]]*:[[:space:]]*[^,}[:space:]#]+/)) {
			seg = substr(line, RSTART, RLENGTH)
			sub(/^server[[:space:]]*:[[:space:]]*/, "", seg)
			gsub(/^["'\'']+|["'\'']+$/, "", seg)
			if (seg != "") print seg
			line = substr(line, RSTART + RLENGTH)
		}
	}' "$_cfg" 2>/dev/null | sort -u)"

	_host_cnt=0
	_ip_cnt=0
	for _srv in $_servers; do
		if ocks_valid_ipv4 "$_srv"; then
			printf '%s\n' "$_srv" >> "$_out_v4"
			_ip_cnt=$(( _ip_cnt + 1 ))
		elif ocks_valid_ipv6 "$_srv"; then
			printf '%s\n' "$_srv" >> "$_out_v6"
			_ip_cnt=$(( _ip_cnt + 1 ))
		else
			_host_cnt=$(( _host_cnt + 1 ))
		fi
	done

	_pin_ok=0
	if [ "$_ip_cnt" -gt 0 ] && [ "$_host_cnt" -eq 0 ]; then
		_pin_ok=1
	fi
	printf 'pinning_supported=%d\nhostname_nodes=%d\nstatic_ip_nodes=%d\n' "$_pin_ok" "$_host_cnt" "$_ip_cnt"
}

# Detect OpenClash lifecycle transitions (start, stop, restart, config reload, node switch, sub update)
ocks_oc_detect_lifecycle_events() {
	ocks_ensure_dirs
	_proc="$(ocks_oc_check_process || true)"
	_cur_pid="$(printf '%s\n' "$_proc" | awk -F= '$1=="core_pid"{print $2}')"
	_env="$(ocks_oc_get_env)"
	_cfg_file="$(printf '%s\n' "$_env" | awk -F= '$1=="config_file"{print $2}')"
	_cfg_mtime="0"
	[ -n "$_cfg_file" ] && [ -f "$_cfg_file" ] && _cfg_mtime="$(wc -c < "$_cfg_file" 2>/dev/null | tr -d ' ')"

	_nstat="$(ocks_oc_get_node_status || true)"
	_cur_node="$(printf '%s\n' "$_nstat" | awk -F= '$1=="active_node"{print $2}')"

	_sub_updating=0
	# shellcheck disable=SC2009
	if ps -ef 2>/dev/null | grep -v grep | grep -q '/usr/share/openclash/openclash.sh'; then
		_sub_updating=1
	fi

	_prev_pid=""
	_prev_mtime=""
	_prev_node=""
	_prev_sub="0"
	if [ -f "$OCKS_OC_SNAPSHOT_FILE" ]; then
		_prev_pid="$(awk -F= '$1=="pid"{print $2}' "$OCKS_OC_SNAPSHOT_FILE")"
		_prev_mtime="$(awk -F= '$1=="cfg_sig"{print $2}' "$OCKS_OC_SNAPSHOT_FILE")"
		_prev_node="$(awk -F= '$1=="node"{print $2}' "$OCKS_OC_SNAPSHOT_FILE")"
		_prev_sub="$(awk -F= '$1=="sub_updating"{print $2}' "$OCKS_OC_SNAPSHOT_FILE")"
	fi

	if [ -n "$_prev_pid" ] && [ -z "$_cur_pid" ]; then
		ocks_log_warn "OPENCLASH" "检测到 OpenClash 内核停止或退出 (旧 PID=${_prev_pid})"
		printf 'oc_stopped\n'
	elif [ -z "$_prev_pid" ] && [ -n "$_cur_pid" ]; then
		ocks_log_info "OPENCLASH" "检测到 OpenClash 内核启动 (新 PID=${_cur_pid})"
		printf 'oc_started\n'
	elif [ -n "$_prev_pid" ] && [ -n "$_cur_pid" ] && [ "$_prev_pid" != "$_cur_pid" ]; then
		ocks_log_warn "OPENCLASH" "检测到 OpenClash 内核重启/进程切换 (PID ${_prev_pid} -> ${_cur_pid})"
		printf 'oc_restarted\n'
	fi

	if [ -n "$_prev_mtime" ] && [ "$_prev_mtime" != "$_cfg_mtime" ]; then
		ocks_log_info "OPENCLASH" "检测到 OpenClash 运行配置文件变更"
		printf 'oc_config_reloaded\n'
	fi

	if [ -n "$_prev_node" ] && [ -n "$_cur_node" ] && [ "$_prev_node" != "$_cur_node" ]; then
		ocks_log_info "OPENCLASH" "检测到代理节点切换: ${_prev_node} -> ${_cur_node}"
		printf 'oc_node_switched\n'
	fi

	if [ "$_prev_sub" != "1" ] && [ "$_sub_updating" -eq 1 ]; then
		ocks_log_info "OPENCLASH" "检测到 OpenClash 正在执行订阅更新任务"
		printf 'oc_sub_updating\n'
	fi

	printf 'pid=%s\ncfg_sig=%s\nnode=%s\nsub_updating=%d\n' \
		"$_cur_pid" "$_cfg_mtime" "$_cur_node" "$_sub_updating" > "$OCKS_OC_SNAPSHOT_FILE"
}
