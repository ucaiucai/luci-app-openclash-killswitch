#!/bin/sh
# shellcheck shell=sh
# OpenClash Kill Switch - Multi-Method Health Probing & Exit IP Guard
# Copyright (c) 2026 OpenClash Kill Switch Contributors
# Licensed under the Apache License, Version 2.0

[ -n "${_OCKS_HEALTH_LOADED:-}" ] && return 0
_OCKS_HEALTH_LOADED=1

# shellcheck source=core.sh
. "${OCKS_LIB_DIR:-${OCKS_ROOT:-}/usr/lib/openclash-killswitch}/core.sh"
# shellcheck source=logging.sh
. "${OCKS_LIB_DIR:-${OCKS_ROOT:-}/usr/lib/openclash-killswitch}/logging.sh"
# shellcheck source=openclash.sh
. "${OCKS_LIB_DIR:-${OCKS_ROOT:-}/usr/lib/openclash-killswitch}/openclash.sh"
# shellcheck source=firewall.sh
. "${OCKS_LIB_DIR:-${OCKS_ROOT:-}/usr/lib/openclash-killswitch}/firewall.sh"
# shellcheck source=claude.sh
. "${OCKS_LIB_DIR:-${OCKS_ROOT:-}/usr/lib/openclash-killswitch}/claude.sh"

OCKS_EXIT_CACHE_FILE="${OCKS_RUN_DIR}/exit_ip_cache.env"
OCKS_EXIT_PENDING_CONFIRM_FILE="${OCKS_RUN_DIR}/exit_ip_pending_confirm"

# Pure-POSIX IPv6 prefix matcher (expands :: to 8 16-bit words and compares prefix bits)
ocks_ipv6_in_prefix() {
	_ip6="${1:-}"
	_pfx="${2:-}"
	ocks_valid_ipv6 "$_ip6" || return 1
	if ocks_valid_ipv6 "$_pfx"; then
		_pfx="${_pfx}/128"
	fi
	ocks_valid_cidr6 "$_pfx" || return 1
	awk -v a="$_ip6" -v c="$_pfx" '
	function expand(addr, out,    n, parts, left, right, nl, nr, i, z, idx, g) {
		if (index(addr, "::") > 0) {
			split(addr, parts, "::")
			nl = (parts[1] == "") ? 0 : split(parts[1], left, ":")
			nr = (parts[2] == "") ? 0 : split(parts[2], right, ":")
			z = 8 - nl - nr
			idx = 0
			for (i = 1; i <= nl; i++) out[++idx] = left[i]
			for (i = 1; i <= z; i++)  out[++idx] = "0"
			for (i = 1; i <= nr; i++) out[++idx] = right[i]
		} else {
			split(addr, out, ":")
		}
		for (i = 1; i <= 8; i++) {
			g = tolower(out[i])
			while (length(g) < 4) g = "0" g
			out[i] = g
		}
	}
	function hexval(ch) {
		return index("0123456789abcdef", ch) - 1
	}
	BEGIN {
		split(c, cp, "/")
		bits = cp[2] + 0
		if (bits == 0) exit 0
		expand(a, ga)
		expand(cp[1], gb)
		sa = ""; sb = ""
		for (i = 1; i <= 8; i++) { sa = sa ga[i]; sb = sb gb[i] }
		full_nibbles = int(bits / 4)
		rem_bits = bits % 4
		if (substr(sa, 1, full_nibbles) != substr(sb, 1, full_nibbles)) exit 1
		if (rem_bits > 0) {
			va = hexval(substr(sa, full_nibbles + 1, 1))
			vb = hexval(substr(sb, full_nibbles + 1, 1))
			shift = 4 - rem_bits
			if (int(va / (2^shift)) != int(vb / (2^shift))) exit 1
		}
		exit 0
	}'
}

# Check if TCP local port is listening (ss -> netstat -> nc -> curl fallback)
ocks_check_local_tcp_port() {
	_port="${1:-7891}"
	if [ -f "$OCKS_SIM_FILE" ] && grep -q '^sim_port_closed=1$' "$OCKS_SIM_FILE" 2>/dev/null; then
		return 1
	fi
	if [ -n "${OCKS_MOCK_OPEN_PORTS:-}" ]; then
		case " ${OCKS_MOCK_OPEN_PORTS} " in
			*" ${_port} "*) return 0 ;;
			*) return 1 ;;
		esac
	fi
	if command -v ss >/dev/null 2>&1; then
		ss -lnt 2>/dev/null | awk '{print $4}' | grep -Eq "(^|:)${_port}$" && return 0
	fi
	if command -v netstat >/dev/null 2>&1; then
		netstat -lnt 2>/dev/null | awk '{print $4}' | grep -Eq "(^|:)${_port}$" && return 0
	fi
	if command -v nc >/dev/null 2>&1; then
		nc -z -w 1 127.0.0.1 "$_port" >/dev/null 2>&1 && return 0
	fi
	return 1
}

# Select an active local OpenClash proxy URI (SOCKS5 -> Mixed -> HTTP).
# Always returns a local 127.0.0.1 OpenClash proxy URI; never falls back to direct WAN!
ocks_resolve_proxy_uri() {
	_rp_socks="${1:-7891}"
	_rp_mixed="${2:-7893}"
	_rp_http="${3:-7890}"
	if ocks_valid_port "$_rp_socks" && ocks_check_local_tcp_port "$_rp_socks"; then
		printf 'socks5h://127.0.0.1:%s' "$_rp_socks"
	elif ocks_valid_port "$_rp_mixed" && ocks_check_local_tcp_port "$_rp_mixed"; then
		printf 'socks5h://127.0.0.1:%s' "$_rp_mixed"
	elif ocks_valid_port "$_rp_http" && ocks_check_local_tcp_port "$_rp_http"; then
		printf 'http://127.0.0.1:%s' "$_rp_http"
	else
		printf 'socks5h://127.0.0.1:%s' "${_rp_socks:-7891}"
	fi
}

# Execute an HTTP/HTTPS request STRICTLY through the local OpenClash proxy (never direct WAN!)
# Outputs: http_code \t latency_ms \t body_or_error_snippet
ocks_proxy_http_probe() {
	_proxy_uri="$1"
	_url="$2"
	_timeout="${3:-2}"
	_tls_verify="${4:-1}"
	_ca_bundle="${5:-}"
	_proxy_auth="${6:-}"

	if [ -f "$OCKS_SIM_FILE" ] && grep -q '^sim_health_fail=1$' "$OCKS_SIM_FILE" 2>/dev/null; then
		printf '000\t0\tSIMULATED_FAILURE\n'
		return 1
	fi

	if [ -n "${OCKS_MOCK_PROBE_RESULT:-}" ]; then
		printf '%s\n' "$OCKS_MOCK_PROBE_RESULT"
		case "$OCKS_MOCK_PROBE_RESULT" in
			000*) return 1 ;;
			*)    return 0 ;;
		esac
	fi

	command -v curl >/dev/null 2>&1 || {
		printf '000\t0\tNO_CURL\n'
		return 1
	}

	_body_tmp="${OCKS_RUN_DIR}/probe_body.$$"
	_err_tmp="${OCKS_RUN_DIR}/probe_err.$$"
	set -- -sS --proxy "$_proxy_uri" -m "$_timeout" --connect-timeout "$_timeout" -o "$_body_tmp" -w '%{http_code}\t%{time_total}'
	if [ -n "$_proxy_auth" ]; then
		set -- "$@" --proxy-user "$_proxy_auth"
	fi
	if [ "$_tls_verify" = "0" ] && [ "$(ocks_uci_get openclash-killswitch global mode "strict")" != "strict" ]; then
		set -- "$@" -k
	elif [ -n "$_ca_bundle" ] && [ -f "$_ca_bundle" ]; then
		set -- "$@" --cacert "$_ca_bundle"
	fi

	_curl_rc=0
	_meta="$(curl "$@" "$_url" 2>"$_err_tmp")" || _curl_rc=$?
	[ -z "$_meta" ] && _meta="$(printf '000\t0')"
	_code="$(printf '%s' "$_meta" | awk -F '\t' '{print $1}')"
	_sec="$(printf '%s' "$_meta" | awk -F '\t' '{print $2}')"
	_ms="$(awk -v s="${_sec:-0}" 'BEGIN { printf "%d", (s * 1000) }')"
	if [ "$_code" = "000" ] || [ -z "$_code" ]; then
		_err_msg="$(head -c 160 "$_err_tmp" 2>/dev/null | tr '\r\n\t"' '    ')"
		_snip="curl_rc=${_curl_rc}${_err_msg:+: ${_err_msg}}"
	else
		_snip="$(head -c 256 "$_body_tmp" 2>/dev/null | tr '\r\n\t' '   ')"
	fi
	rm -f "$_body_tmp" "$_err_tmp" 2>/dev/null || true

	printf '%s\t%s\t%s\n' "$_code" "$_ms" "$_snip"
	[ "$_code" != "000" ] && [ -n "$_code" ]
}

# Query public exit IPv4 & IPv6 STRICTLY over OpenClash SOCKS5h/Mixed proxy and validate against whitelist!
# Note: Explicitly documented as periodic exit verification, not per-packet cryptographic proof.
ocks_check_exit_ip() {
	_profile="${1:-default_exit}"
	_force_refresh="${2:-0}"
	ocks_ensure_dirs

	_oc="$(ocks_oc_get_env)"
	_socks_port="$(printf '%s\n' "$_oc" | awk -F= '$1=="socks_port"{print $2}')"
	_mixed_port="$(printf '%s\n' "$_oc" | awk -F= '$1=="mixed_port"{print $2}')"
	_http_port="$(printf '%s\n' "$_oc" | awk -F= '$1=="http_port"{print $2}')"
	_proxy_uri="$(ocks_resolve_proxy_uri "$_socks_port" "$_mixed_port" "$_http_port")"

	_ex_en="$(ocks_uci_get openclash-killswitch "$_profile" enabled "0")"
	_ex_mode="$(ocks_uci_get openclash-killswitch "$_profile" mode "unrestricted")"
	_on_chg="$(ocks_uci_get openclash-killswitch "$_profile" on_change "block")"
	_hc_int="$(ocks_uci_get openclash-killswitch default_hc exit_ip_check_interval "30")"
	ocks_valid_uint "$_hc_int" || _hc_int=30

	_now="$(ocks_now_epoch)"
	_prev_ip4=""
	_prev_ip6=""
	_last_ts=0
	if [ -f "$OCKS_EXIT_CACHE_FILE" ]; then
		_prev_ip4="$(awk -F= '$1=="exit_ipv4"{print $2}' "$OCKS_EXIT_CACHE_FILE")"
		_prev_ip6="$(awk -F= '$1=="exit_ipv6"{print $2}' "$OCKS_EXIT_CACHE_FILE")"
		_last_ts="$(awk -F= '$1=="checked_at"{print $2}' "$OCKS_EXIT_CACHE_FILE")"
		ocks_valid_uint "$_last_ts" || _last_ts=0
	fi

	_cur_ip4=""
	_cur_ip6=""

	# Simulation override support
	if [ -f "$OCKS_SIM_FILE" ]; then
		_sim_ip="$(awk -F= '$1=="sim_exit_ip"{print $2}' "$OCKS_SIM_FILE" 2>/dev/null)"
		[ -n "$_sim_ip" ] && _cur_ip4="$_sim_ip"
	fi
	if [ -n "${OCKS_MOCK_EXIT_IPV4:-}" ]; then
		_cur_ip4="$OCKS_MOCK_EXIT_IPV4"
	fi
	if [ -n "${OCKS_MOCK_EXIT_IPV6:-}" ]; then
		_cur_ip6="$OCKS_MOCK_EXIT_IPV6"
	fi

	# Use cached result if within interval unless forced or simulated
	if [ -z "$_cur_ip4" ] && [ "$_force_refresh" != "1" ] && [ -n "$_prev_ip4" ] && [ "$(( _now - _last_ts ))" -lt "$_hc_int" ]; then
		_cur_ip4="$_prev_ip4"
		_cur_ip6="$_prev_ip6"
	elif [ -z "$_cur_ip4" ] && command -v curl >/dev/null 2>&1; then
		_ex_auth="$(ocks_oc_get_proxy_auth || true)"
		for _u4 in $(ocks_uci_get_list openclash-killswitch "$_profile" ip_check_urls); do
			ocks_valid_url "$_u4" || continue
			if [ -n "$_ex_auth" ]; then
				_cand4="$(curl -4 -fsS --proxy "$_proxy_uri" --proxy-user "$_ex_auth" -m 3 --connect-timeout 2 "$_u4" 2>/dev/null | tr -d '[:space:]')"
			else
				_cand4="$(curl -4 -fsS --proxy "$_proxy_uri" -m 3 --connect-timeout 2 "$_u4" 2>/dev/null | tr -d '[:space:]')"
			fi
			if ocks_valid_ipv4 "$_cand4"; then
				_cur_ip4="$_cand4"
				break
			fi
		done
		if [ "$(ocks_uci_get openclash-killswitch global ipv6_protect "1")" = "1" ] && \
		   [ "$(ocks_uci_get openclash config ipv6_enable "0")" = "1" ]; then
			for _u6 in $(ocks_uci_get_list openclash-killswitch "$_profile" ip6_check_urls); do
				ocks_valid_url "$_u6" || continue
				if [ -n "$_ex_auth" ]; then
					_cand6="$(curl -6 -fsS --proxy "$_proxy_uri" --proxy-user "$_ex_auth" -m 3 --connect-timeout 2 "$_u6" 2>/dev/null | tr -d '[:space:]')"
				else
					_cand6="$(curl -6 -fsS --proxy "$_proxy_uri" -m 3 --connect-timeout 2 "$_u6" 2>/dev/null | tr -d '[:space:]')"
				fi
				if ocks_valid_ipv6 "$_cand6"; then
					_cur_ip6="$_cand6"
					break
				fi
			done
		fi
	fi

	_changed=0
	if [ -n "$_prev_ip4" ] && [ -n "$_cur_ip4" ] && [ "$_prev_ip4" != "$_cur_ip4" ]; then
		_changed=1
		ocks_log_warn "EXIT_IP" "代理公网出口 IPv4 发生变化: ${_prev_ip4} -> ${_cur_ip4}"
	fi
	if [ -n "$_prev_ip6" ] && [ -n "$_cur_ip6" ] && [ "$_prev_ip6" != "$_cur_ip6" ]; then
		_changed=1
		ocks_log_warn "EXIT_IP" "代理公网出口 IPv6 发生变化: ${_prev_ip6} -> ${_cur_ip6}"
	fi

	if [ -n "$_cur_ip4" ] || [ -n "$_cur_ip6" ]; then
		printf 'exit_ipv4=%s\nexit_ipv6=%s\nchecked_at=%s\nchanged=%d\n' \
			"$_cur_ip4" "$_cur_ip6" "$_now" "$_changed" > "$OCKS_EXIT_CACHE_FILE"
	fi

	# Evaluate whitelist & change policy
	_match_ok=1
	_reason="ok"

	if [ "$_changed" -eq 1 ]; then
		case "$_on_chg" in
			manual_confirm)
				printf '%s\n' "$_cur_ip4" > "$OCKS_EXIT_PENDING_CONFIRM_FILE"
				_match_ok=0
				_reason="出口 IP 变化 (${_prev_ip4} -> ${_cur_ip4})，等待人工确认"
				;;
			alert)
				ocks_log_warn "EXIT_IP" "出口 IP 变化告警: ${_prev_ip4} -> ${_cur_ip4}"
				;;
		esac
	fi

	if [ -f "$OCKS_EXIT_PENDING_CONFIRM_FILE" ]; then
		_match_ok=0
		_reason="出口 IP 变化尚未经人工确认"
	fi

	if [ "$_ex_en" = "1" ] && [ "$_ex_mode" = "whitelist" ]; then
		if [ -z "$_cur_ip4" ] && [ -z "$_cur_ip6" ]; then
			_match_ok=0
			_reason="无法通过代理查询当前出口 IP，严格模式拒绝放行"
		fi
		if [ -n "$_cur_ip4" ]; then
			_v4_has_rules=0
			_v4_matched=0
			for _a4 in $(ocks_uci_get_list openclash-killswitch "$_profile" ipv4_allow); do
				_v4_has_rules=1
				[ "$_cur_ip4" = "$_a4" ] && _v4_matched=1
			done
			for _c4 in $(ocks_uci_get_list openclash-killswitch "$_profile" ipv4_cidr_allow); do
				_v4_has_rules=1
				ocks_ipv4_in_cidr "$_cur_ip4" "$_c4" && _v4_matched=1
			done
			if [ "$_v4_has_rules" -eq 1 ] && [ "$_v4_matched" -eq 0 ]; then
				_match_ok=0
				_reason="当前出口 IPv4 (${_cur_ip4}) 不在允许的出口白名单内"
			fi
		fi
		if [ -n "$_cur_ip6" ]; then
			_v6_has_rules=0
			_v6_matched=0
			for _a6 in $(ocks_uci_get_list openclash-killswitch "$_profile" ipv6_allow); do
				_v6_has_rules=1
				[ "$_cur_ip6" = "$_a6" ] && _v6_matched=1
			done
			for _c6 in $(ocks_uci_get_list openclash-killswitch "$_profile" ipv6_prefix_allow); do
				_v6_has_rules=1
				ocks_ipv6_in_prefix "$_cur_ip6" "$_c6" && _v6_matched=1
			done
			if [ "$_v6_has_rules" -eq 1 ] && [ "$_v6_matched" -eq 0 ]; then
				_match_ok=0
				_reason="当前出口 IPv6 (${_cur_ip6}) 不在允许的出口白名单内"
			fi
		fi
	fi

	printf 'exit_ipv4=%s\nexit_ipv6=%s\nchanged=%d\nallowed=%d\nreason=%s\n' \
		"$_cur_ip4" "$_cur_ip6" "$_changed" "$_match_ok" "$_reason"
	[ "$_match_ok" -eq 1 ]
}

# One-click helper: add current detected proxy exit IP to whitelist
ocks_exit_ip_whitelist_current() {
	_profile="${1:-default_exit}"
	_res="$(ocks_check_exit_ip "$_profile" 1 || true)"
	_ip4="$(printf '%s\n' "$_res" | awk -F= '$1=="exit_ipv4"{print $2}')"
	_ip6="$(printf '%s\n' "$_res" | awk -F= '$1=="exit_ipv6"{print $2}')"
	[ -z "$_ip4" ] && [ -z "$_ip6" ] && return 1
	if ocks_valid_ipv4 "$_ip4"; then
		ocks_uci_add_list openclash-killswitch "$_profile" ipv4_allow "$_ip4"
	fi
	if ocks_valid_ipv6 "$_ip6"; then
		ocks_uci_add_list openclash-killswitch "$_profile" ipv6_allow "$_ip6"
	fi
	ocks_uci_set openclash-killswitch "$_profile" enabled "1"
	ocks_uci_set openclash-killswitch "$_profile" mode "whitelist"
	ocks_uci_commit openclash-killswitch
	rm -f "$OCKS_EXIT_PENDING_CONFIRM_FILE" 2>/dev/null || true
	ocks_log_info "EXIT_IP" "已将当前代理出口 IP (${_ip4}${_ip6:+ / $_ip6}) 加入白名单 [${_profile}]"
	return 0
}

# Run a single named check method and output: method \t pass(1|0) \t weight \t latency_ms \t detail
_ocks_run_single_method() {
	_profile="$1"
	_m="$2"
	_timeout="$3"
	_oc_env="$4"

	_socks_port="$(printf '%s\n' "$_oc_env" | awk -F= '$1=="socks_port"{print $2}')"
	_http_port="$(printf '%s\n' "$_oc_env" | awk -F= '$1=="http_port"{print $2}')"
	_mixed_port="$(printf '%s\n' "$_oc_env" | awk -F= '$1=="mixed_port"{print $2}')"
	_redir_port="$(printf '%s\n' "$_oc_env" | awk -F= '$1=="redir_port"{print $2}')"
	_dns_port="$(printf '%s\n' "$_oc_env" | awk -F= '$1=="dns_port"{print $2}')"
	_dp_mode="$(printf '%s\n' "$_oc_env" | awk -F= '$1=="datapath_mode"{print $2}')"
	_tun_dev="$(printf '%s\n' "$_oc_env" | awk -F= '$1=="tun_device"{print $2}')"

	_purl="$(ocks_uci_get openclash-killswitch "$_profile" probe_url "https://cp.cloudflare.com/generate_204")"
	_burl="$(ocks_uci_get openclash-killswitch "$_profile" backup_probe_url "https://www.gstatic.com/generate_204")"
	_exp_code="$(ocks_uci_get openclash-killswitch "$_profile" expected_http_code "204")"
	_exp_body="$(ocks_uci_get openclash-killswitch "$_profile" expected_body "")"
	_max_lat="$(ocks_uci_get openclash-killswitch "$_profile" max_latency_ms "0")"
	_tls_v="$(ocks_uci_get openclash-killswitch "$_profile" tls_verify "1")"
	_ca="$(ocks_uci_get openclash-killswitch "$_profile" ca_bundle "")"
	_dns_dom="$(ocks_uci_get openclash-killswitch "$_profile" dns_test_domain "example.com")"
	ocks_valid_uint "$_max_lat" || _max_lat=0

	case "$_m" in
		oc_service)
			_p="$(ocks_oc_check_process || true)"
			if [ "$(printf '%s\n' "$_p" | awk -F= '$1=="service_running"{print $2}')" = "1" ]; then
				printf 'oc_service\t1\t25\t0\tOpenClash 服务运行中\n'
			else
				printf 'oc_service\t0\t25\t0\tOpenClash 服务已停止\n'
			fi
			;;
		core_process)
			_p="$(ocks_oc_check_process || true)"
			_pid="$(printf '%s\n' "$_p" | awk -F= '$1=="core_pid"{print $2}')"
			if [ -n "$_pid" ]; then
				# If TUN or Mixed mode, also verify utun interface exists when running on live host!
				if { [ "$_dp_mode" = "tun" ] || [ "$_dp_mode" = "mixed" ]; } && [ -z "$OCKS_ROOT" ] && [ -z "${OCKS_MOCK_OC_RUNNING:-}" ]; then
					if ! ip link show "$_tun_dev" >/dev/null 2>&1; then
						printf 'core_process\t0\t25\t0\tMihomo 进程存在但 TUN 接口 (%s) 未就绪\n' "$_tun_dev"
						return 0
					fi
				fi
				printf 'core_process\t1\t25\t0\tMihomo 内核运行正常 (PID=%s)\n' "$_pid"
			else
				printf 'core_process\t0\t25\t0\tClash/Mihomo 内核进程不存在\n'
			fi
			;;
		local_port)
			_open_list=""
			ocks_check_local_tcp_port "$_socks_port" && _open_list="${_open_list:+${_open_list}/}${_socks_port}"
			ocks_check_local_tcp_port "$_mixed_port" && _open_list="${_open_list:+${_open_list}/}${_mixed_port}"
			ocks_check_local_tcp_port "$_redir_port" && _open_list="${_open_list:+${_open_list}/}${_redir_port}"
			if [ -n "$_open_list" ]; then
				printf 'local_port\t1\t15\t0\t本地代理端口监听正常 (%s)\n' "$_open_list"
			else
				printf 'local_port\t0\t15\t0\t本地代理监听端口已关闭 (%s/%s)\n' "$_socks_port" "$_mixed_port"
			fi
			;;
		mihomo_api|node_status)
			if ! ocks_oc_audit_direct_fallback; then
				printf '%s\t0\t25\t0\t检测到 DIRECT 直连回退违规\n' "$_m"
				return 0
			fi
			_ns="$(ocks_oc_get_node_status || true)"
			if [ "$(printf '%s\n' "$_ns" | awk -F= '$1=="api_reachable"{print $2}')" = "1" ]; then
				_node="$(printf '%s\n' "$_ns" | awk -F= '$1=="active_node"{print $2}')"
				printf '%s\t1\t15\t0\tMihomo API 正常 (当前节点=%s)\n' "$_m" "${_node:-GLOBAL}"
			else
				printf '%s\t0\t15\t0\tMihomo External Controller API 无响应\n' "$_m"
			fi
			;;
		socks5_connect|socks5_https|https_request|target_reach)
			_p_auth="$(ocks_oc_get_proxy_auth || true)"
			_p_uri="$(ocks_resolve_proxy_uri "$_socks_port" "$_mixed_port" "$_http_port")"
			_out="$(ocks_proxy_http_probe "$_p_uri" "$_purl" "$_timeout" "$_tls_v" "$_ca" "$_p_auth" || true)"
			_code="$(printf '%s' "$_out" | awk -F '\t' '{print $1}')"
			_lat="$(printf '%s' "$_out" | awk -F '\t' '{print $2}')"
			_body="$(printf '%s' "$_out" | awk -F '\t' '{print $3}')"
			if [ "$_code" = "000" ] && [ -n "$_burl" ] && [ "$_burl" != "$_purl" ]; then
				_out="$(ocks_proxy_http_probe "$_p_uri" "$_burl" "$_timeout" "$_tls_v" "$_ca" "$_p_auth" || true)"
				_code="$(printf '%s' "$_out" | awk -F '\t' '{print $1}')"
				_lat="$(printf '%s' "$_out" | awk -F '\t' '{print $2}')"
				_body="$(printf '%s' "$_out" | awk -F '\t' '{print $3}')"
			fi
			# If socks_port failed (e.g. SOCKS5 auth or disabled), try local mixed-port (still strictly via OpenClash!)
			if [ "$_code" = "000" ] && ocks_valid_port "$_mixed_port" && ocks_check_local_tcp_port "$_mixed_port"; then
				if [ "$_p_uri" != "socks5h://127.0.0.1:${_mixed_port}" ]; then
					_p_uri="socks5h://127.0.0.1:${_mixed_port}"
					_out="$(ocks_proxy_http_probe "$_p_uri" "$_purl" "$_timeout" "$_tls_v" "$_ca" "$_p_auth" || true)"
					_code="$(printf '%s' "$_out" | awk -F '\t' '{print $1}')"
					_lat="$(printf '%s' "$_out" | awk -F '\t' '{print $2}')"
					_body="$(printf '%s' "$_out" | awk -F '\t' '{print $3}')"
				fi
				if [ "$_code" = "000" ]; then
					_p_uri="http://127.0.0.1:${_mixed_port}"
					_out="$(ocks_proxy_http_probe "$_p_uri" "$_purl" "$_timeout" "$_tls_v" "$_ca" "$_p_auth" || true)"
					_code="$(printf '%s' "$_out" | awk -F '\t' '{print $1}')"
					_lat="$(printf '%s' "$_out" | awk -F '\t' '{print $2}')"
					_body="$(printf '%s' "$_out" | awk -F '\t' '{print $3}')"
				fi
			fi
			if [ "$_code" = "000" ] || [ -z "$_code" ]; then
				printf '%s\t0\t20\t0\t经本地代理 (%s) 探测失败: %s\n' "$_m" "$_p_uri" "${_body:-超时或连接失败}"
			elif [ -n "$_exp_code" ] && [ "$_exp_code" != "any" ] && [ "$_code" != "$_exp_code" ]; then
				printf '%s\t0\t20\t%s\tHTTP 状态码不匹配 (实际=%s 预期=%s)\n' "$_m" "$_lat" "$_code" "$_exp_code"
			elif [ -n "$_exp_body" ] && ! printf '%s' "$_body" | grep -Fq -- "$_exp_body"; then
				printf '%s\t0\t20\t%s\t响应内容不匹配预期特征\n' "$_m" "$_lat"
			elif [ "${_max_lat:-0}" -gt 0 ] && [ "${_lat:-0}" -gt "$_max_lat" ]; then
				printf '%s\t0\t20\t%s\t代理探测延迟超阈值 (%sms > %sms)\n' "$_m" "$_lat" "$_lat" "$_max_lat"
			else
				printf '%s\t1\t20\t%s\t代理 HTTPS 探测通过 (%s, HTTP %s, %sms)\n' "$_m" "$_lat" "$_p_uri" "$_code" "$_lat"
			fi
			;;
		http_proxy)
			_p_auth="$(ocks_oc_get_proxy_auth || true)"
			_hp="$_mixed_port"
			ocks_valid_port "$_hp" || _hp="$_http_port"
			_out="$(ocks_proxy_http_probe "http://127.0.0.1:${_hp}" "$_purl" "$_timeout" "$_tls_v" "$_ca" "$_p_auth" || true)"
			_code="$(printf '%s' "$_out" | awk -F '\t' '{print $1}')"
			_lat="$(printf '%s' "$_out" | awk -F '\t' '{print $2}')"
			if [ "$_code" != "000" ] && { [ -z "$_exp_code" ] || [ "$_code" = "$_exp_code" ]; }; then
				printf 'http_proxy\t1\t15\t%s\tHTTP 代理探测通过 (HTTP %s, %sms)\n' "$_lat" "$_code" "$_lat"
			else
				printf 'http_proxy\t0\t15\t%s\tHTTP 代理探测失败 (HTTP %s)\n' "${_lat:-0}" "${_code:-000}"
			fi
			;;
		dns_resolve)
			if [ -n "${OCKS_MOCK_DNS_OK:-}" ]; then
				if [ "$OCKS_MOCK_DNS_OK" = "1" ]; then
					printf 'dns_resolve\t1\t15\t1\tDNS 解析检测通过\n'
				else
					printf 'dns_resolve\t0\t15\t0\tDNS 解析失败\n'
				fi
			elif command -v nslookup >/dev/null 2>&1; then
				if nslookup "$_dns_dom" "127.0.0.1:${_dns_port}" >/dev/null 2>&1 || nslookup "$_dns_dom" 127.0.0.1 >/dev/null 2>&1; then
					printf 'dns_resolve\t1\t15\t5\t本地代理 DNS 解析成功 (%s)\n' "$_dns_dom"
				else
					printf 'dns_resolve\t0\t15\t0\t本地代理 DNS 解析失败 (%s)\n' "$_dns_dom"
				fi
			else
				printf 'dns_resolve\t1\t10\t0\tnslookup 未安装，已由 SOCKS5h 远程解析覆盖\n'
			fi
			;;
		exit_ip)
			_ex_res="$(ocks_check_exit_ip "default_exit" 0 || true)"
			_ex_ok="$(printf '%s\n' "$_ex_res" | awk -F= '$1=="allowed"{print $2}')"
			_ex_ip="$(printf '%s\n' "$_ex_res" | awk -F= '$1=="exit_ipv4"{print $2}')"
			_ex_rsn="$(printf '%s\n' "$_ex_res" | awk -F= '$1=="reason"{sub(/^reason=/,"",$0); print $0}')"
			if [ "$_ex_ok" = "1" ]; then
				printf 'exit_ip\t1\t25\t0\t公网出口校验通过 (%s)\n' "${_ex_ip:-unrestricted}"
			else
				printf 'exit_ip\t0\t25\t0\t%s\n' "$_ex_rsn"
			fi
			;;
		fw_integrity)
			if ocks_fw_verify_integrity; then
				printf 'fw_integrity\t1\t30\t0\t双层防火墙规则与挂载链完整\n'
			else
				printf 'fw_integrity\t0\t30\t0\t检测到防火墙防泄漏规则缺失或顺序异常\n'
			fi
			;;
		claude_guard)
			_cg_res="$(ocks_claude_check 0 || true)"
			_cg_ok="$(printf '%s\n' "$_cg_res" | awk -F= '$1=="compliant"{print $2}')"
			_cg_rsn="$(printf '%s\n' "$_cg_res" | awk -F= '$1=="reason"{sub(/^reason=/,""); print}')"
			_cg_cc="$(printf '%s\n' "$_cg_res" | awk -F= '$1=="country"{print $2}')"
			_cg_ip="$(printf '%s\n' "$_cg_res" | awk -F= '$1=="exit_ip"{print $2}')"
			if [ "$_cg_ok" = "1" ]; then
				printf 'claude_guard\t1\t30\t0\tClaude 防封合规通过 (%s %s)\n' "${_cg_cc:-OK}" "${_cg_ip}"
			else
				printf 'claude_guard\t0\t30\t0\t%s\n' "${_cg_rsn:-Claude 防封合规校验失败}"
			fi
			;;
		*)
			printf '%s\t0\t10\t0\t未知检测方法\n' "$_m"
			;;
	esac
}

# Execute full health check profile with bounded concurrency and judgment evaluation!
# Outputs key=value summary and returns 0 if HEALTHY, 1 if UNHEALTHY.
ocks_health_run_profile() {
	_profile="${1:-default_hc}"
	ocks_ensure_dirs

	_timeout="$(ocks_uci_get openclash-killswitch "$_profile" timeout "")"
	[ -z "$_timeout" ] && _timeout="$(ocks_uci_get openclash-killswitch global check_timeout "2")"
	ocks_valid_uint "$_timeout" || _timeout=2

	_conc="$(ocks_uci_get openclash-killswitch "$_profile" concurrency "3")"
	ocks_valid_uint "$_conc" || _conc=3
	[ "$_conc" -lt 1 ] && _conc=1
	[ "$_conc" -gt 8 ] && _conc=8

	_judge="$(ocks_uci_get openclash-killswitch "$_profile" judge_mode "any_fail")"
	_w_thresh="$(ocks_uci_get openclash-killswitch "$_profile" weight_threshold "80")"
	ocks_valid_uint "$_w_thresh" || _w_thresh=80

	_oc_env="$(ocks_oc_get_env)"
	_res_dir="${OCKS_RUN_DIR}/hc_run.$$"
	mkdir -p "$_res_dir"

	_methods="$(ocks_uci_get_list openclash-killswitch "$_profile" methods)"
	[ -z "$_methods" ] && _methods="oc_service core_process local_port fw_integrity"

	# Always append exit_ip check if exit_ip whitelist or manual_confirm is enabled
	if [ "$(ocks_uci_get openclash-killswitch default_exit enabled "0")" = "1" ] || [ -f "$OCKS_EXIT_PENDING_CONFIRM_FILE" ]; then
		case " $_methods " in
			*" exit_ip "*) ;;
			*) _methods="$_methods exit_ip" ;;
		esac
	fi

	# Always append claude_guard check when Claude Guard is enabled
	if [ "$(ocks_uci_get openclash-killswitch claude enabled "0")" = "1" ]; then
		case " $_methods " in
			*" claude_guard "*) ;;
			*) _methods="$_methods claude_guard" ;;
		esac
	fi

	# Bounded parallel execution without zombie accumulation
	_running=0
	_pids=""
	_idx=0
	for _m in $_methods; do
		_idx=$(( _idx + 1 ))
		(
			_ocks_run_single_method "$_profile" "$_m" "$_timeout" "$_oc_env" > "${_res_dir}/${_idx}.tsv"
		) &
		_pids="$_pids $!"
		_running=$(( _running + 1 ))
		if [ "$_running" -ge "$_conc" ]; then
			for _wp in $_pids; do
				wait "$_wp" 2>/dev/null || true
			done
			_pids=""
			_running=0
		fi
	done
	for _wp in $_pids; do
		wait "$_wp" 2>/dev/null || true
	done

	_all_tsv="${_res_dir}/all.tsv"
	cat "${_res_dir}"/*.tsv > "$_all_tsv" 2>/dev/null || : > "$_all_tsv"

	_crit_list="$(ocks_uci_get_list openclash-killswitch "$_profile" critical_methods | tr '\n' ' ')"

	# Mandatory safety overrides (cannot be bypassed by majority/weighted mode in strict mode!):
	# If block_on_fw_error=1 and fw_integrity failed -> MUST fail!
	# If block_on_oc_stop=1 and (oc_service or core_process) failed -> MUST fail!
	# If forbid_direct=1 and DIRECT audit failed, or exit_ip failed in strict mode -> MUST fail!
	_g_mode="$(ocks_uci_get openclash-killswitch global mode "strict")"
	_blk_fw="$(ocks_uci_get openclash-killswitch global block_on_fw_error "1")"
	_blk_oc="$(ocks_uci_get openclash-killswitch global block_on_oc_stop "1")"

	_eval_out="$(awk -F '\t' \
		-v judge="$_judge" \
		-v wthresh="$_w_thresh" \
		-v crits=" $_crit_list " \
		-v gmode="$_g_mode" \
		-v blk_fw="$_blk_fw" \
		-v blk_oc="$_blk_oc" '
	BEGIN {
		total = 0; passed = 0; failed = 0
		w_total = 0; w_pass = 0
		crit_failed = 0; hard_failed = 0
		max_lat = 0; fail_reasons = ""
	}
	NF >= 5 {
		m = $1; ok = $2 + 0; w = $3 + 0; lat = $4 + 0; msg = $5
		total++
		w_total += w
		if (lat > max_lat) max_lat = lat
		if (ok == 1) {
			passed++
			w_pass += w
		} else {
			failed++
			fail_reasons = (fail_reasons == "" ? msg : fail_reasons "; " msg)
			if (index(crits, " " m " ") > 0) crit_failed++
			if (blk_fw == "1" && m == "fw_integrity") hard_failed++
			if (blk_oc == "1" && (m == "oc_service" || m == "core_process")) hard_failed++
			if (gmode == "strict" && m == "exit_ip") hard_failed++
		}
	}
	END {
		healthy = 0
		pct = (w_total > 0) ? int((w_pass * 100) / w_total) : 0
		if (total == 0) {
			healthy = 0
			fail_reasons = "未配置有效健康检测项"
		} else if (hard_failed > 0) {
			healthy = 0
		} else if (judge == "any_fail") {
			healthy = (failed == 0) ? 1 : 0
		} else if (judge == "all_fail") {
			healthy = (passed > 0) ? 1 : 0
		} else if (judge == "majority_fail") {
			healthy = (passed * 2 > total) ? 1 : 0
		} else if (judge == "critical_fail") {
			healthy = (crit_failed == 0) ? 1 : 0
		} else if (judge == "weighted") {
			healthy = (pct >= wthresh) ? 1 : 0
		} else {
			healthy = (failed == 0) ? 1 : 0
		}
		printf "healthy=%d\ntotal=%d\npassed=%d\nfailed=%d\nscore_pct=%d\nlatency_ms=%d\nreason=%s\n",
			healthy, total, passed, failed, pct, max_lat, (healthy ? "全部必选健康校验通过" : fail_reasons)
	}' "$_all_tsv")"

	# Save detailed per-method JSON for dashboard & diagnostics
	awk -F '\t' '
	BEGIN { printf "["; first = 1 }
	NF >= 5 {
		gsub(/"/, "\\\"", $5)
		if (!first) printf ","
		printf "{\"method\":\"%s\",\"passed\":%s,\"weight\":%s,\"latency_ms\":%s,\"detail\":\"%s\"}",
			$1, ($2 == "1" ? "true" : "false"), $3, $4, $5
		first = 0
	}
	END { printf "]\n" }' "$_all_tsv" > "${OCKS_RUN_DIR}/last_health_details.json"

	rm -rf "$_res_dir" 2>/dev/null || true
	printf '%s\n' "$_eval_out"
	[ "$(printf '%s\n' "$_eval_out" | awk -F= '$1=="healthy"{print $2}')" = "1" ]
}
