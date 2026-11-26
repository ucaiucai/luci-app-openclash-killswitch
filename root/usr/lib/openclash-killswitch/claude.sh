#!/bin/sh
# shellcheck shell=sh
# OpenClash Kill Switch - Claude / Claude Code Dedicated Anti-Ban & Anti-Leak Guard
# Protects Claude accounts from:
#   1. Proxy region drift to unsupported/high-risk countries (e.g. CN/HK/MO/RU/BY/IR/KP/SY/CU)
#   2. Proxy exit IP drift away from pinned residential/static IP whitelist
#   3. Unexpected OpenClash node switches
#   4. Claude/Anthropic domain or IP connections hitting DIRECT even when OpenClash is in `rule` mode
# Copyright (c) 2026 OpenClash Kill Switch Contributors
# Licensed under the Apache License, Version 2.0

[ -n "${_OCKS_CLAUDE_LOADED:-}" ] && return 0
_OCKS_CLAUDE_LOADED=1

# shellcheck source=core.sh
. "${OCKS_LIB_DIR:-${OCKS_ROOT:-}/usr/lib/openclash-killswitch}/core.sh"
# shellcheck source=logging.sh
. "${OCKS_LIB_DIR:-${OCKS_ROOT:-}/usr/lib/openclash-killswitch}/logging.sh"
# shellcheck source=openclash.sh
. "${OCKS_LIB_DIR:-${OCKS_ROOT:-}/usr/lib/openclash-killswitch}/openclash.sh"

OCKS_CLAUDE_GEO_CACHE="${OCKS_RUN_DIR}/claude_geoip.env"
OCKS_CLAUDE_STATUS_FILE="${OCKS_RUN_DIR}/claude_status.json"
OCKS_CLAUDE_DEFAULT_BLOCKED="CN HK MO RU BY KP IR SY CU"

# Extract a simple flat JSON string field safely (jsonfilter -> jq -> awk; zero eval)
_ocks_claude_json_field() {
	_cj_json="$1"
	_cj_key="$2"
	_cj_val=""
	if command -v jsonfilter >/dev/null 2>&1; then
		_cj_val="$(jsonfilter -s "$_cj_json" -e "@.${_cj_key}" 2>/dev/null || true)"
	elif command -v jq >/dev/null 2>&1; then
		_cj_val="$(printf '%s' "$_cj_json" | jq -r --arg k "$_cj_key" '.[$k] // empty' 2>/dev/null || true)"
	else
		_cj_val="$(printf '%s' "$_cj_json" | awk -v k="$_cj_key" '
		{
			re = "\"" k "\"[ \t]*:[ \t]*\""
			if (match($0, re)) {
				s = substr($0, RSTART + RLENGTH)
				v = ""
				while (length(s) > 0) {
					c = substr(s, 1, 1)
					if (c == "\\") { v = v substr(s, 2, 1); s = substr(s, 3); continue }
					if (c == "\"") break
					v = v c; s = substr(s, 2)
				}
				print v; exit
			}
		}' 2>/dev/null || true)"
	fi
	printf '%s' "$_cj_val" | tr '\r\n\t=' '    '
}

# Query proxy exit GeoIP (IP, country_code, region, city, org) STRICTLY through local OpenClash proxy.
# Outputs key=value lines and caches for check_interval seconds.
ocks_claude_probe_geoip() {
	_force="${1:-0}"
	ocks_ensure_dirs

	_int="$(ocks_uci_get openclash-killswitch claude check_interval "60")"
	ocks_valid_uint "$_int" || _int=60
	[ "$_int" -lt 10 ] && _int=10
	_now="$(ocks_now_epoch)"

	# Deterministic mock hook for unit/integration tests
	if [ -n "${OCKS_MOCK_CLAUDE_GEOIP:-}" ]; then
		printf '%s\n' "$OCKS_MOCK_CLAUDE_GEOIP"
		return 0
	fi

	# Serve from cache if still fresh
	if [ "$_force" != "1" ] && [ -f "$OCKS_CLAUDE_GEO_CACHE" ]; then
		_c_ts="$(awk -F= '$1=="checked_at"{print $2}' "$OCKS_CLAUDE_GEO_CACHE" 2>/dev/null)"
		_c_ip="$(awk -F= '$1=="ip"{print $2}' "$OCKS_CLAUDE_GEO_CACHE" 2>/dev/null)"
		ocks_valid_uint "$_c_ts" || _c_ts=0
		if [ -n "$_c_ip" ] && [ "$(( _now - _c_ts ))" -lt "$_int" ]; then
			cat "$OCKS_CLAUDE_GEO_CACHE"
			return 0
		fi
	fi

	_oc="$(ocks_oc_get_env)"
	_sp="$(printf '%s\n' "$_oc" | awk -F= '$1=="socks_port"{print $2}')"
	_mp="$(printf '%s\n' "$_oc" | awk -F= '$1=="mixed_port"{print $2}')"
	_hp="$(printf '%s\n' "$_oc" | awk -F= '$1=="http_port"{print $2}')"
	_p_uri="$(ocks_resolve_proxy_uri "$_sp" "$_mp" "$_hp")"
	_p_auth="$(ocks_oc_get_proxy_auth || true)"

	_ip=""; _cc=""; _reg=""; _city=""; _org=""; _src=""
	_urls="$(ocks_uci_get_list openclash-killswitch claude geoip_urls)"
	[ -z "$_urls" ] && _urls="https://ipinfo.io/json https://api.ip.sb/geoip"

	if command -v curl >/dev/null 2>&1; then
		for _gu in $_urls; do
			ocks_valid_url "$_gu" || continue
			if [ -n "$_p_auth" ]; then
				_resp="$(curl -4 -fsS --proxy "$_p_uri" --proxy-user "$_p_auth" -m 5 --connect-timeout 4 "$_gu" 2>/dev/null || true)"
			else
				_resp="$(curl -4 -fsS --proxy "$_p_uri" -m 5 --connect-timeout 4 "$_gu" 2>/dev/null || true)"
			fi
			[ -n "$_resp" ] || continue
			_cand_ip="$(_ocks_claude_json_field "$_resp" "ip")"
			ocks_valid_ipv4 "$_cand_ip" || continue
			_ip="$_cand_ip"
			_cc="$(_ocks_claude_json_field "$_resp" "country")"
			[ -z "$_cc" ] && _cc="$(_ocks_claude_json_field "$_resp" "country_code")"
			_cc="$(printf '%s' "$_cc" | tr '[:lower:]' '[:upper:]' | tr -cd 'A-Z' | cut -c1-2)"
			_reg="$(_ocks_claude_json_field "$_resp" "region")"
			_city="$(_ocks_claude_json_field "$_resp" "city")"
			_org="$(_ocks_claude_json_field "$_resp" "org")"
			[ -z "$_org" ] && _org="$(_ocks_claude_json_field "$_resp" "organization")"
			[ -z "$_org" ] && _org="$(_ocks_claude_json_field "$_resp" "isp")"
			_src="$_gu"
			break
		done
	fi

	if [ -n "$_ip" ]; then
		cat > "${OCKS_CLAUDE_GEO_CACHE}.tmp" <<EOF
ip=${_ip}
country=${_cc}
region=${_reg}
city=${_city}
org=${_org}
source=${_src}
checked_at=${_now}
EOF
		mv "${OCKS_CLAUDE_GEO_CACHE}.tmp" "$OCKS_CLAUDE_GEO_CACHE"
		cat "$OCKS_CLAUDE_GEO_CACHE"
		return 0
	fi

	printf 'ip=\ncountry=\nregion=\ncity=\norg=\nsource=\nchecked_at=%s\n' "$_now"
	return 1
}

# Claude-targeted DIRECT connection audit:
# Even when OpenClash is in `rule` mode (allowing CN domestic sites to go DIRECT),
# ANY connection from a protected device to Claude/Anthropic domains or IP ranges
# that hits chain "DIRECT" is killed immediately and triggers BLOCKED!
ocks_claude_audit_direct_connections() {
	_prot_v4="${OCKS_RUN_DIR}/compiled/protected_v4.list"
	[ -s "$_prot_v4" ] || return 0

	if ! ocks_has_ucode_helper && ! command -v jq >/dev/null 2>&1; then
		return 0
	fi

	_conns="$(ocks_oc_api_request GET "/connections" 2 || true)"
	[ -n "$_conns" ] || return 0

	_leaks=""
	if ocks_has_ucode_helper; then
		_jh_c="${OCKS_RUN_DIR}/.jh_claude_conns.$$"
		printf '%s' "$_conns" > "$_jh_c"
		_leaks="$(OCKS_JH_CMD=claude_direct OCKS_JH_CONNS="$_jh_c" OCKS_JH_PROT="$_prot_v4" \
			ucode "$OCKS_JSON_HELPER" 2>/dev/null || true)"
		rm -f "$_jh_c"
	else
		_prot_ips_json="$(jq -R -s 'split("\n") | map(select(length > 0))' < "$_prot_v4" 2>/dev/null || echo '[]')"
		_leaks="$(printf '%s' "$_conns" | jq -r --argjson pips "$_prot_ips_json" '
			.connections[]? |
			select((.metadata.sourceIP as $sip | ($pips | index($sip)) != null)) |
			select((.chains // []) | index("DIRECT") != null) |
			select(
				((.metadata.host // "") | test("(^|\\.)(claude\\.ai|anthropic\\.com|claudeusercontent\\.com|clau\\.de|claude\\.com)$"; "i")) or
				((.metadata.destinationIP // "") | test("^(160\\.79\\.10[45]\\.|2607:6bc0:)"; "i"))
			) |
			"\(.id)\t\(.metadata.sourceIP)\t\(.metadata.host // .metadata.destinationIP)"
		' 2>/dev/null || true)"
	fi

	if [ -n "$_leaks" ]; then
		printf '%s\n' "$_leaks" | while IFS="$(printf '\t')" read -r _cid _csip _cdst; do
			[ -n "$_cid" ] || continue
			case "$_cid" in *[!A-Za-z0-9-]*) continue ;; esac
			ocks_oc_api_request DELETE "/connections/${_cid}" 1 >/dev/null 2>&1 || true
			ocks_log_error "CLAUDE" "拦截并强制断开受保护终端 (${_csip} -> ${_cdst}) 命中 DIRECT 的 Claude 直连连接 (id=${_cid})" "$_csip"
		done
		return 1
	fi
	return 0
}

# Run full Claude Guard compliance check, persist JSON status, and return 0 if compliant / 1 if violation.
ocks_claude_check() {
	_force="${1:-0}"
	ocks_ensure_dirs

	_en="$(ocks_uci_get openclash-killswitch claude enabled "0")"
	_blk_reg="$(ocks_uci_get openclash-killswitch claude block_unsupported_regions "1")"
	_blk_cc="$(ocks_uci_get openclash-killswitch claude blocked_countries "$OCKS_CLAUDE_DEFAULT_BLOCKED")"
	_allow_cc="$(ocks_uci_get openclash-killswitch claude allowed_countries "")"
	_lock_ip="$(ocks_uci_get openclash-killswitch claude lock_exit_ip "0")"
	_lock_node="$(ocks_uci_get openclash-killswitch claude lock_proxy_node "0")"
	_audit_dir="$(ocks_uci_get openclash-killswitch claude audit_claude_direct "1")"

	_geo="$(ocks_claude_probe_geoip "$_force" || true)"
	_ip="$(printf '%s\n' "$_geo" | awk -F= '$1=="ip"{print $2}')"
	_cc="$(printf '%s\n' "$_geo" | awk -F= '$1=="country"{print $2}')"
	_reg="$(printf '%s\n' "$_geo" | awk -F= '$1=="region"{sub(/^region=/,""); print}')"
	_city="$(printf '%s\n' "$_geo" | awk -F= '$1=="city"{sub(/^city=/,""); print}')"
	_org="$(printf '%s\n' "$_geo" | awk -F= '$1=="org"{sub(/^org=/,""); print}')"
	_cts="$(printf '%s\n' "$_geo" | awk -F= '$1=="checked_at"{print $2}')"

	_nstat="$(ocks_oc_get_node_status || true)"
	_anode="$(printf '%s\n' "$_nstat" | awk -F= '$1=="active_node"{sub(/^active_node=/,""); print}')"
	_leaf="$(printf '%s\n' "$_nstat" | awk -F= '$1=="leaf_node"{sub(/^leaf_node=/,""); print}')"
	[ -z "$_leaf" ] && _leaf="$_anode"

	_ok=1
	_status="compliant"
	_reason="Claude 出口地区、IP 与直连审计正常"
	_region_ok=1
	_ip_ok=1
	_node_ok=1
	_direct_ok=1

	# 1. Claude-specific DIRECT connection audit
	if [ "$_audit_dir" = "1" ]; then
		if ! ocks_claude_audit_direct_connections; then
			_ok=0
			_direct_ok=0
			_status="direct_leak"
			_reason="检测到受保护终端的 Claude/Anthropic 连接命中 DIRECT，已强杀并触发熔断"
		fi
	fi

	# 2. Region compliance check (unsupported blacklist + optional allowed countries whitelist)
	if [ "$_blk_reg" = "1" ] || [ -n "$_allow_cc" ]; then
		if [ -z "$_cc" ]; then
			# Fail-closed when Claude Guard is actively enabled and GeoIP cannot be verified
			if [ "$_en" = "1" ]; then
				_ok=0
				_region_ok=0
				_status="geoip_unavailable"
				_reason="无法经代理获取公网出口归属地 (GeoIP 探测失败)"
			fi
		else
			if [ "$_blk_reg" = "1" ]; then
				for _bc in $(printf '%s' "$_blk_cc" | tr ',;' '  '); do
					_bc_up="$(printf '%s' "$_bc" | tr '[:lower:]' '[:upper:]')"
					[ -n "$_bc_up" ] || continue
					if [ "$_cc" = "$_bc_up" ]; then
						_ok=0
						_region_ok=0
						_status="unsupported_region"
						_reason="代理出口漂移至 Anthropic 不支持地区 (${_cc}, IP=${_ip})"
						break
					fi
				done
			fi
			if [ "$_region_ok" -eq 1 ] && [ -n "$_allow_cc" ]; then
				_in_allow=0
				for _ac in $(printf '%s' "$_allow_cc" | tr ',;' '  '); do
					_ac_up="$(printf '%s' "$_ac" | tr '[:lower:]' '[:upper:]')"
					[ -n "$_ac_up" ] || continue
					if [ "$_cc" = "$_ac_up" ]; then
						_in_allow=1
						break
					fi
				done
				if [ "$_in_allow" -eq 0 ]; then
					_ok=0
					_region_ok=0
					_status="region_not_allowed"
					_reason="代理出口地区 (${_cc}) 不在允许国家列表 (${_allow_cc}) 内"
				fi
			fi
		fi
	fi

	# 3. Pinned exit IPv4 / CIDR whitelist check
	if [ "$_lock_ip" = "1" ]; then
		_allow_ips="$(ocks_uci_get_list openclash-killswitch claude allowed_exit_ips)"
		if [ -z "$_ip" ]; then
			_ok=0
			_ip_ok=0
			[ "$_status" = "compliant" ] && _status="ip_unavailable" && _reason="无法获取当前代理公网 IP，无法通过 Claude 出口 IP 锁定校验"
		elif [ -n "$_allow_ips" ]; then
			_ip_match=0
			for _ai in $_allow_ips; do
				if ocks_valid_ipv4 "$_ai" && [ "$_ip" = "$_ai" ]; then
					_ip_match=1; break
				elif ocks_valid_cidr4 "$_ai" && ocks_ipv4_in_cidr "$_ip" "$_ai"; then
					_ip_match=1; break
				fi
			done
			if [ "$_ip_match" -eq 0 ]; then
				_ok=0
				_ip_ok=0
				[ "$_status" = "compliant" ] && _status="exit_ip_drift" && _reason="Claude 出口 IP 发生漂移 (${_ip} 不在已锁定白名单内)"
			fi
		fi
	fi

	# 4. Pinned proxy node check (line-by-line match; node names frequently contain spaces/symbols!)
	if [ "$_lock_node" = "1" ]; then
		_allow_nodes="$(ocks_uci_get_list openclash-killswitch claude allowed_nodes)"
		if [ -n "$_allow_nodes" ]; then
			_n_match=0
			if { [ -n "$_anode" ] && printf '%s\n' "$_allow_nodes" | grep -Fxq -- "$_anode"; } || \
			   { [ -n "$_leaf" ] && printf '%s\n' "$_allow_nodes" | grep -Fxq -- "$_leaf"; }; then
				_n_match=1
			fi
			if [ "$_n_match" -eq 0 ]; then
				_ok=0
				_node_ok=0
				[ "$_status" = "compliant" ] && _status="node_drift" && _reason="代理节点漂移 (${_leaf:-unknown} 不在 Claude 允许节点列表内)"
			fi
		fi
	fi

	if [ "$_en" != "1" ] && [ "$_ok" -eq 1 ]; then
		_status="disabled"
		_reason="Claude 专项防封保护未启用（当前仅展示体检结果）"
	fi

	cat > "${OCKS_CLAUDE_STATUS_FILE}.tmp" <<EOF
{
  "enabled": $( [ "$_en" = "1" ] && echo true || echo false ),
  "compliant": $( [ "$_ok" -eq 1 ] && echo true || echo false ),
  "status": "$(ocks_json_escape "$_status")",
  "reason": "$(ocks_json_escape "$_reason")",
  "exit_ip": "$(ocks_json_escape "$_ip")",
  "country": "$(ocks_json_escape "$_cc")",
  "region": "$(ocks_json_escape "$_reg")",
  "city": "$(ocks_json_escape "$_city")",
  "org": "$(ocks_json_escape "$_org")",
  "active_node": "$(ocks_json_escape "$_anode")",
  "leaf_node": "$(ocks_json_escape "$_leaf")",
  "checked_at": ${_cts:-0},
  "checks": {
    "region_ok": $( [ "$_region_ok" -eq 1 ] && echo true || echo false ),
    "exit_ip_ok": $( [ "$_ip_ok" -eq 1 ] && echo true || echo false ),
    "node_ok": $( [ "$_node_ok" -eq 1 ] && echo true || echo false ),
    "direct_audit_ok": $( [ "$_direct_ok" -eq 1 ] && echo true || echo false )
  }
}
EOF
	mv "${OCKS_CLAUDE_STATUS_FILE}.tmp" "$OCKS_CLAUDE_STATUS_FILE"

	printf 'compliant=%d\nstatus=%s\nexit_ip=%s\ncountry=%s\norg=%s\nleaf_node=%s\nreason=%s\n' \
		"$_ok" "$_status" "$_ip" "$_cc" "$_org" "$_leaf" "$_reason"

	[ "$_ok" -eq 1 ]
}

# One-click lock current proxy exit IP into claude.allowed_exit_ips & enable lock_exit_ip
ocks_claude_lock_current_ip() {
	_geo="$(ocks_claude_probe_geoip 1 || true)"
	_ip="$(printf '%s\n' "$_geo" | awk -F= '$1=="ip"{print $2}')"
	if ! ocks_valid_ipv4 "$_ip"; then
		printf '{"ok":false,"error":"无法经代理获取当前公网 IPv4，请确认 OpenClash 代理连通正常"}\n'
		return 1
	fi
	ocks_uci_set openclash-killswitch claude lock_exit_ip "1"
	ocks_uci_add_list openclash-killswitch claude allowed_exit_ips "$_ip"
	ocks_uci_commit openclash-killswitch
	ocks_log_info "CLAUDE" "已一键锁定当前代理公网 IP (${_ip}) 至 Claude 专属白名单"
	printf '{"ok":true,"exit_ip":"%s"}\n' "$_ip"
	return 0
}

# One-click lock current OpenClash active/leaf node into claude.allowed_nodes & enable lock_proxy_node
ocks_claude_lock_current_node() {
	_nstat="$(ocks_oc_get_node_status || true)"
	_leaf="$(printf '%s\n' "$_nstat" | awk -F= '$1=="leaf_node"{sub(/^leaf_node=/,""); print}')"
	_anode="$(printf '%s\n' "$_nstat" | awk -F= '$1=="active_node"{sub(/^active_node=/,""); print}')"
	_target="${_leaf:-$_anode}"
	if [ -z "$_target" ] || [ "$_target" = "unknown" ] || [ "$_target" = "DIRECT" ]; then
		printf '{"ok":false,"error":"无法识别有效代理节点（当前=%s），拒绝锁定"}\n' "$(ocks_json_escape "${_target:-empty}")"
		return 1
	fi
	ocks_uci_set openclash-killswitch claude lock_proxy_node "1"
	ocks_uci_add_list openclash-killswitch claude allowed_nodes "$_target"
	ocks_uci_commit openclash-killswitch
	ocks_log_info "CLAUDE" "已一键锁定当前 OpenClash 节点 (${_target}) 至 Claude 允许列表"
	printf '{"ok":true,"node":"%s"}\n' "$(ocks_json_escape "$_target")"
	return 0
}

# Generate OpenClash custom rule snippet forcing all Claude / Claude Code domains & IP ranges to a dedicated proxy group
ocks_claude_generate_openclash_rules() {
	_grp="${1:-Claude}"
	# Sanitize proxy group name (strip newlines/quotes/commas)
	_grp="$(printf '%s' "$_grp" | tr -d '\r\n,"'\''' | head -c 48)"
	[ -z "$_grp" ] && _grp="Claude"

	cat <<EOF
# =====================================================================
# OpenClash Kill Switch - Claude / Claude Code 专属强制代理规则片段
# 用法：粘贴至 OpenClash -> 覆写设置 -> 自定义规则 (rules:) 顶部
# 作用：确保即使 OpenClash 处于 rule 分流模式，全部 Claude 网页/API/CLI
#       域名与 Anthropic 官方 IP 段均严格走指定纯净节点组 [${_grp}]，绝不回退 DIRECT
# =====================================================================
rules:
  - DOMAIN-SUFFIX,claude.ai,${_grp}
  - DOMAIN-SUFFIX,anthropic.com,${_grp}
  - DOMAIN-SUFFIX,claudeusercontent.com,${_grp}
  - DOMAIN-SUFFIX,claude.com,${_grp}
  - DOMAIN-SUFFIX,clau.de,${_grp}
  - DOMAIN,api.anthropic.com,${_grp}
  - DOMAIN,console.anthropic.com,${_grp}
  - DOMAIN,platform.claude.com,${_grp}
  - DOMAIN,code.claude.com,${_grp}
  - DOMAIN,docs.anthropic.com,${_grp}
  - DOMAIN,mcp-proxy.anthropic.com,${_grp}
  - DOMAIN,statsig.anthropic.com,${_grp}
  - DOMAIN,a-cdn.anthropic.com,${_grp}
  - DOMAIN,servd-anthropic-website.b-cdn.net,${_grp}
  - IP-CIDR,160.79.104.0/23,${_grp},no-resolve
  - IP-CIDR6,2607:6bc0::/48,${_grp},no-resolve
EOF
}
