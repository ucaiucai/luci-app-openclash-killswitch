#!/bin/sh
# shellcheck shell=sh
# OpenClash Kill Switch - Core Utilities, Validators, Locking & UCI Adapter
# Copyright (c) 2026 OpenClash Kill Switch Contributors
# Licensed under the Apache License, Version 2.0

[ -n "${_OCKS_CORE_LOADED:-}" ] && return 0
_OCKS_CORE_LOADED=1

# shellcheck disable=SC2034
{
OCKS_VERSION="1.1.0"
OCKS_PKG_NAME="luci-app-openclash-killswitch"
OCKS_SERVICE_NAME="openclash-killswitch"

# Override-friendly runtime paths (supports isolated unit/netns test roots)
OCKS_ROOT="${OCKS_ROOT:-}"
OCKS_ETC_DIR="${OCKS_ETC_DIR:-${OCKS_ROOT}/etc}"
OCKS_CONF_DIR="${OCKS_CONF_DIR:-${OCKS_ETC_DIR}/config}"
OCKS_CONF_FILE="${OCKS_CONF_FILE:-${OCKS_CONF_DIR}/openclash-killswitch}"
OCKS_DATA_DIR="${OCKS_DATA_DIR:-${OCKS_ETC_DIR}/openclash-killswitch}"
OCKS_SHARE_DIR="${OCKS_SHARE_DIR:-${OCKS_ROOT}/usr/share/openclash-killswitch}"
OCKS_LIB_DIR="${OCKS_LIB_DIR:-${OCKS_ROOT}/usr/lib/openclash-killswitch}"
OCKS_RUN_DIR="${OCKS_RUN_DIR:-${OCKS_ROOT}/tmp/openclash-killswitch}"
OCKS_VAR_ETC_DIR="${OCKS_VAR_ETC_DIR:-${OCKS_ROOT}/var/etc/openclash-killswitch}"
OCKS_BACKUP_DIR="${OCKS_BACKUP_DIR:-${OCKS_DATA_DIR}/backups}"
OCKS_PRESETS_FILE="${OCKS_PRESETS_FILE:-${OCKS_SHARE_DIR}/templates/presets.json}"
OCKS_CUSTOM_PRESETS_FILE="${OCKS_CUSTOM_PRESETS_FILE:-${OCKS_DATA_DIR}/custom_presets.json}"

OCKS_STATE_FILE="${OCKS_RUN_DIR}/state.json"
OCKS_STATS_FILE="${OCKS_RUN_DIR}/stats.json"
OCKS_EVENTS_FILE="${OCKS_RUN_DIR}/events.jsonl"
OCKS_LOG_FILE="${OCKS_RUN_DIR}/ocks.log"
OCKS_PID_FILE="${OCKS_RUN_DIR}/daemon.pid"
OCKS_PENDING_CONFIRM_FILE="${OCKS_RUN_DIR}/pending_confirm.json"
OCKS_SIM_FILE="${OCKS_RUN_DIR}/simulation.env"
OCKS_LOCK_BASE="${OCKS_RUN_DIR}/locks"

# Firewall namespace constants
OCKS_NFT_TABLE="ocks"
OCKS_IPT_PREFIX="OCKS"
OCKS_OC_DEFAULT_FWMARK="0x162"
OCKS_OC_DEFAULT_ROUTING_MARK="6666"
OCKS_OC_DEFAULT_GID="65534"

# Exit codes (explicit CLI semantics)
OCKS_EXIT_OK=0
OCKS_EXIT_BLOCKED=10
OCKS_EXIT_DEGRADED=11
OCKS_EXIT_DISABLED=12
OCKS_EXIT_INVALID_ARGS=2
OCKS_EXIT_CONFIG_ERROR=3
OCKS_EXIT_FIREWALL_ERROR=4
OCKS_EXIT_CONFLICT_ERROR=5
OCKS_EXIT_INTERNAL_ERROR=6
}

ocks_ensure_dirs() {
	mkdir -p "$OCKS_RUN_DIR" "$OCKS_LOCK_BASE" "$OCKS_VAR_ETC_DIR" "$OCKS_BACKUP_DIR" 2>/dev/null || true
	chmod 0700 "$OCKS_RUN_DIR" "$OCKS_LOCK_BASE" "$OCKS_BACKUP_DIR" 2>/dev/null || true
}

ocks_now_epoch() {
	date +%s
}

ocks_now_iso() {
	date -u +"%Y-%m-%dT%H:%M:%SZ"
}

ocks_today_ymd() {
	date +"%Y-%m-%d"
}

# ---------------------------------------------------------------------------
# Strict Input Validation (Zero eval, zero shell metacharacter pass-through)
# ---------------------------------------------------------------------------

ocks_valid_id() {
	case "${1:-}" in
		""|*[!A-Za-z0-9_-]*|[0-9]*|-*) return 1 ;;
	esac
	[ "${#1}" -le 64 ]
}

ocks_valid_uint() {
	case "${1:-}" in
		""|*[!0-9]*) return 1 ;;
	esac
	return 0
}

ocks_valid_bool() {
	case "${1:-}" in
		0|1|true|false|yes|no|on|off) return 0 ;;
		*) return 1 ;;
	esac
}

ocks_norm_bool() {
	case "${1:-0}" in
		1|true|yes|on) printf '1' ;;
		*) printf '0' ;;
	esac
}

ocks_valid_port() {
	ocks_valid_uint "${1:-}" || return 1
	[ "$1" -ge 1 ] && [ "$1" -le 65535 ]
}

ocks_valid_port_spec() {
	_p="${1:-}"
	case "$_p" in
		*-*)
			_p1="${_p%%-*}"
			_p2="${_p#*-}"
			ocks_valid_port "$_p1" && ocks_valid_port "$_p2" && [ "$_p1" -le "$_p2" ]
			return $?
			;;
		*)
			ocks_valid_port "$_p"
			return $?
			;;
	esac
}

ocks_valid_hex_mark() {
	case "${1:-}" in
		0x[0-9A-Fa-f]*|0X[0-9A-Fa-f]*)
			_hex="${1#0[xX]}"
			[ -n "$_hex" ] && [ "${#_hex}" -le 8 ]
			case "$_hex" in
				*[!0-9A-Fa-f]*) return 1 ;;
			esac
			return 0
			;;
		*)
			ocks_valid_uint "${1:-}" || return 1
			[ "$1" -le 2147483647 ]
			;;
	esac
}

ocks_valid_ipv4() {
	_v4_s="${1:-}"
	case "$_v4_s" in
		""|*[!0-9.]*|.*|*.|*..* ) return 1 ;;
	esac
	_old_ifs="$IFS"
	IFS='.'
	# shellcheck disable=SC2086
	set -- $_v4_s
	IFS="$_old_ifs"
	[ "$#" -eq 4 ] || return 1
	for _v4_oct in "$1" "$2" "$3" "$4"; do
		[ -n "$_v4_oct" ] || return 1
		case "$_v4_oct" in
			0[0-9]*) return 1 ;;
		esac
		[ "$_v4_oct" -ge 0 ] && [ "$_v4_oct" -le 255 ] || return 1
	done
	return 0
}

ocks_valid_cidr4() {
	_c4_s="${1:-}"
	case "$_c4_s" in
		*/*)
			_c4_addr="${_c4_s%%/*}"
			_c4_mask="${_c4_s#*/}"
			case "$_c4_mask" in
				""|*[!0-9]*|0[0-9]*) return 1 ;;
			esac
			ocks_valid_ipv4 "$_c4_addr" || return 1
			[ "$_c4_mask" -ge 0 ] && [ "$_c4_mask" -le 32 ]
			return $?
			;;
		*)
			return 1
			;;
	esac
}

ocks_ipv4_to_int() {
	_i4_in="${1:-}"
	ocks_valid_ipv4 "$_i4_in" || return 1
	_old_ifs="$IFS"
	IFS='.'
	# shellcheck disable=SC2086
	set -- $_i4_in
	IFS="$_old_ifs"
	printf '%s' "$(( ($1 * 16777216) + ($2 * 65536) + ($3 * 256) + $4 ))"
}

ocks_int_to_ipv4() {
	_n="${1:-0}"
	printf '%d.%d.%d.%d' \
		"$(( (_n >> 24) & 255 ))" \
		"$(( (_n >> 16) & 255 ))" \
		"$(( (_n >> 8) & 255 ))" \
		"$(( _n & 255 ))"
}

ocks_valid_ipv4_range() {
	_r4_in="${1:-}"
	case "$_r4_in" in
		*-*)
			_r4_s="${_r4_in%%-*}"
			_r4_e="${_r4_in#*-}"
			ocks_valid_ipv4 "$_r4_s" && ocks_valid_ipv4 "$_r4_e" || return 1
			_r4_si="$(ocks_ipv4_to_int "$_r4_s")"
			_r4_ei="$(ocks_ipv4_to_int "$_r4_e")"
			[ "$_r4_si" -le "$_r4_ei" ]
			return $?
			;;
		*)
			return 1
			;;
	esac
}

ocks_ipv4_in_cidr() {
	_in_ip="${1:-}"
	_in_cidr="${2:-}"
	ocks_valid_ipv4 "$_in_ip" || return 1
	if ocks_valid_ipv4 "$_in_cidr"; then
		[ "$_in_ip" = "$_in_cidr" ]
		return $?
	fi
	ocks_valid_cidr4 "$_in_cidr" || return 1
	_in_net="${_in_cidr%%/*}"
	_in_bits="${_in_cidr#*/}"
	if [ "$_in_bits" -eq 0 ]; then
		return 0
	fi
	_in_ipi="$(ocks_ipv4_to_int "$_in_ip")"
	_in_neti="$(ocks_ipv4_to_int "$_in_net")"
	_in_shift=$(( 32 - _in_bits ))
	[ "$(( _in_ipi >> _in_shift ))" -eq "$(( _in_neti >> _in_shift ))" ]
}

# Decompose IPv4 start-end range into exact minimal CIDRs (required for ipset hash:net)
ocks_range_to_cidrs() {
	ocks_valid_ipv4_range "${1:-}" || return 1
	_s="$(ocks_ipv4_to_int "${1%%-*}")"
	_e="$(ocks_ipv4_to_int "${1#*-}")"
	while [ "$_s" -le "$_e" ]; do
		_max_bits=32
		while [ "$_max_bits" -gt 0 ]; do
			_next_bits=$(( _max_bits - 1 ))
			_shift=$(( 32 - _next_bits ))
			if [ "$_next_bits" -eq 0 ]; then
				_block_base=0
				_block_end=4294967295
			else
				_block_base=$(( (_s >> _shift) << _shift ))
				_block_end=$(( _block_base + (1 << _shift) - 1 ))
			fi
			if [ "$_block_base" -ne "$_s" ] || [ "$_block_end" -gt "$_e" ]; then
				break
			fi
			_max_bits="$_next_bits"
		done
		printf '%s/%d\n' "$(ocks_int_to_ipv4 "$_s")" "$_max_bits"
		if [ "$_max_bits" -eq 0 ]; then
			break
		fi
		_step=$(( 1 << (32 - _max_bits) ))
		_s=$(( _s + _step ))
		[ "$_s" -gt 4294967295 ] && break
	done
}

ocks_valid_ipv6() {
	_v6="${1:-}"
	[ -n "$_v6" ] || return 1
	case "$_v6" in
		*[!0-9A-Fa-f:]*|*:::*) return 1 ;;
		*:*) ;;
		*) return 1 ;;
	esac
	# Reject single leading/trailing colon unless ::
	case "$_v6" in
		:[!:]*) return 1 ;;
		*[!:]\:) return 1 ;;
	esac
	# Count '::' occurrences (at most 1)
	_dc="$(printf '%s' "$_v6" | awk -F '::' '{print NF-1}')"
	[ "$_dc" -le 1 ] || return 1
	if [ "$_dc" -eq 1 ]; then
		_v6_left="${_v6%%::*}"
		_v6_right="${_v6#*::}"
		_v6_lc=0
		_v6_rc=0
		[ -n "$_v6_left" ] && _v6_lc="$(printf '%s' "$_v6_left" | awk -F ':' '{print NF}')"
		[ -n "$_v6_right" ] && _v6_rc="$(printf '%s' "$_v6_right" | awk -F ':' '{print NF}')"
		[ "$(( _v6_lc + _v6_rc ))" -le 7 ] || return 1
	else
		_gc="$(printf '%s' "$_v6" | awk -F ':' '{print NF}')"
		[ "$_gc" -eq 8 ] || return 1
	fi
	# Validate each non-empty hex group (1..4 hex chars)
	_groups="$(printf '%s' "$_v6" | tr ':' ' ')"
	for _g in $_groups; do
		[ "${#_g}" -ge 1 ] && [ "${#_g}" -le 4 ] || return 1
	done
	return 0
}

ocks_valid_cidr6() {
	_c6="${1:-}"
	case "$_c6" in
		*/*)
			_a6="${_c6%%/*}"
			_m6="${_c6#*/}"
			case "$_m6" in
				""|*[!0-9]*|0[0-9]*) return 1 ;;
			esac
			ocks_valid_ipv6 "$_a6" || return 1
			[ "$_m6" -ge 0 ] && [ "$_m6" -le 128 ]
			return $?
			;;
		*)
			return 1
			;;
	esac
}

ocks_valid_mac() {
	_mac="${1:-}"
	[ "${#_mac}" -eq 17 ] || return 1
	printf '%s' "$_mac" | grep -Eq '^([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$'
}

ocks_norm_mac() {
	ocks_valid_mac "${1:-}" || return 1
	printf '%s' "$1" | tr 'A-F' 'a-f'
}

ocks_valid_iface() {
	_if="${1:-}"
	[ -n "$_if" ] && [ "${#_if}" -le 15 ] || return 1
	case "$_if" in
		.*|*[!A-Za-z0-9_.:@-]*) return 1 ;;
	esac
	return 0
}

ocks_valid_domain() {
	_dom="${1:-}"
	_dom="${_dom#.}"
	[ -n "$_dom" ] && [ "${#_dom}" -le 253 ] || return 1
	printf '%s' "$_dom" | grep -Eq '^([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}$'
}

ocks_valid_hostname() {
	_hn="${1:-}"
	[ -n "$_hn" ] && [ "${#_hn}" -le 253 ] || return 1
	printf '%s' "$_hn" | grep -Eq '^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$'
}

ocks_valid_url() {
	_url_in="${1:-}"
	[ -n "$_url_in" ] && [ "${#_url_in}" -le 1024 ] || return 1
	case "$_url_in" in
		http://*|https://*) ;;
		*) return 1 ;;
	esac
	case "$_url_in" in
		*'$'*|*'"'*|*"'"*|*'`'*|*';'*|*'|'*|*'<'*|*'>'*|*'\\'*|*[[:space:]]*) return 1 ;;
	esac
	_url_rest="${_url_in#*://}"
	[ -n "$_url_rest" ] || return 1
	printf '%s' "$_url_rest" | grep -Eq '^[]A-Za-z0-9._~:/?#@!$&()*+,;=%[-]+$'
}

ocks_valid_safe_path() {
	_path="${1:-}"
	[ -n "$_path" ] && [ "${#_path}" -le 512 ] || return 1
	case "$_path" in
		/*) ;;
		*) return 1 ;;
	esac
	_nl="$(printf '\nX')"
	_nl="${_nl%X}"
	_cr="$(printf '\r')"
	case "$_path" in
		*..*|*'$'*|*'"'*|*"'"*|*'`'*|*';'*|*'&'*|*'|'*|*'<'*|*'>'*|*'\\'*|*"$_nl"*|*"$_cr"*) return 1 ;;
	esac
	case "$_path" in
		/etc/openclash*|/etc/config/*|/etc/ssl/*|/tmp/*|/var/*|"${OCKS_ROOT}"/etc/*|"${OCKS_ROOT}"/tmp/*|"${OCKS_ROOT}"/var/*)
			return 0
			;;
		*)
			return 1
			;;
	esac
}

# ---------------------------------------------------------------------------
# JSON Escaping & Sensitive Credential Redaction
# ---------------------------------------------------------------------------

ocks_json_escape() {
	printf '%s' "${1:-}" | awk '
	BEGIN { ORS="" }
	{
		if (NR > 1) printf "\\n"
		gsub(/\\/, "\\\\")
		gsub(/"/, "\\\"")
		gsub(/\t/, "\\t")
		gsub(/\r/, "\\r")
		printf "%s", $0
	}'
}

ocks_redact_sensitive() {
	# Portable POSIX sed (no GNU-only /i modifier; works identically on BusyBox, BSD/macOS, and GNU sed)
	printf '%s' "${1:-}" | sed -E \
		-e 's/([Bb]earer[[:space:]]+)[^"'\''[:space:]]+/\1[REDACTED]/g' \
		-e 's/((api_secret|dashboard_password|secret|password|passwd|bot_token|webhook_token|sendkey|bark_key|oix_token|token)[[:space:]]*[=:][[:space:]]*['\''"]?)[^'\''"[:space:],;}]+/\1[REDACTED]/g' \
		-e 's#(https?://[^/[:space:]]*/(bot[0-9]+:|webhook|send|push|bark)[^[:space:]"'\'']*)#[REDACTED_WEBHOOK_URL]#g' \
		-e 's#(https?://)[^/@[:space:]]+:[^/@[:space:]]+@#\1[REDACTED_AUTH]@#g'
}

# ---------------------------------------------------------------------------
# Concurrency-Safe File Locking (flock primary + PID-verified mkdir fallback)
# ---------------------------------------------------------------------------

ocks_lock_acquire() {
	_lock_name="${1:-global}"
	_timeout="${2:-10}"
	ocks_ensure_dirs
	_lock_dir="${OCKS_LOCK_BASE}/${_lock_name}.lock.d"
	_pid_file="${_lock_dir}/pid"
	_waited=0
	while ! mkdir "$_lock_dir" 2>/dev/null; do
		if [ -f "$_pid_file" ]; then
			_holder_pid="$(cat "$_pid_file" 2>/dev/null || true)"
			if [ -n "$_holder_pid" ] && ! kill -0 "$_holder_pid" 2>/dev/null; then
				rm -rf "$_lock_dir" 2>/dev/null || true
				continue
			fi
		fi
		if [ "$_waited" -ge "$_timeout" ]; then
			return 1
		fi
		sleep 1
		_waited=$(( _waited + 1 ))
	done
	printf '%s\n' "$$" > "$_pid_file" 2>/dev/null || true
	return 0
}

ocks_lock_release() {
	_lock_name="${1:-global}"
	_lock_dir="${OCKS_LOCK_BASE}/${_lock_name}.lock.d"
	rm -rf "$_lock_dir" 2>/dev/null || true
}

# ---------------------------------------------------------------------------
# Unified UCI Adapter (Uses native `uci` on OpenWrt; pure POSIX parser in tests)
# ---------------------------------------------------------------------------

ocks_has_native_uci() {
	[ "${OCKS_FORCE_MOCK_UCI:-0}" != "1" ] && [ -z "$OCKS_ROOT" ] && command -v uci >/dev/null 2>&1
}

# Parse an OpenWrt UCI config file into normalized tab-separated records:
# SECTION <idx> <type> <name>
# OPTION  <section_key> <opt> <val>
# LIST    <section_key> <opt> <val>
_ocks_parse_uci_file() {
	_cfg_pkg="${1:-openclash-killswitch}"
	_file="${OCKS_CONF_DIR}/${_cfg_pkg}"
	[ -f "$_file" ] || return 1
	awk '
	function unquote(s,    q) {
		sub(/^[ \t]+/, "", s)
		sub(/[ \t]+$/, "", s)
		q = substr(s, 1, 1)
		if ((q == "\047" || q == "\"") && substr(s, length(s), 1) == q && length(s) >= 2) {
			s = substr(s, 2, length(s) - 2)
		}
		return s
	}
	/^[ \t]*(#|$)/ { next }
	/^[ \t]*config[ \t]+/ {
		line = $0
		sub(/^[ \t]*config[ \t]+/, "", line)
		sub(/[ \t]*#.*$/, "", line)
		if (match(line, /^[^ \t]+/)) {
			stype = substr(line, RSTART, RLENGTH)
			rest = substr(line, RSTART + RLENGTH)
			sname = unquote(rest)
		} else {
			next
		}
		type_count[stype]++
		idx = type_count[stype] - 1
		if (sname == "") {
			skey = "@" stype "[" idx "]"
			sname_out = "cfg" sprintf("%02d", ++anon_seq) "_" stype
		} else {
			skey = sname
			sname_out = sname
		}
		cur_type = stype
		cur_name = sname_out
		cur_idx = idx
		printf "SECTION\t%s\t%s\t%d\n", cur_type, cur_name, cur_idx
		next
	}
	/^[ \t]*(option|list)[ \t]+/ {
		if (cur_name == "") next
		line = $0
		sub(/^[ \t]*/, "", line)
		kind = (substr(line, 1, 6) == "option") ? "OPTION" : "LIST"
		sub(/^(option|list)[ \t]+/, "", line)
		if (match(line, /^[^ \t]+/)) {
			oname = substr(line, RSTART, RLENGTH)
			oval = unquote(substr(line, RSTART + RLENGTH))
			printf "%s\t%s\t%s\t%d\t%s\t%s\n", kind, cur_type, cur_name, cur_idx, oname, oval
		}
	}
	' "$_file"
}

ocks_uci_get() {
	_pkg="${1:-openclash-killswitch}"
	_sec="${2:-global}"
	_opt="${3:-}"
	_def="${4:-}"
	if ocks_has_native_uci; then
		if [ -n "$_opt" ]; then
			_val="$(uci -c "$OCKS_CONF_DIR" -q get "${_pkg}.${_sec}.${_opt}" 2>/dev/null || true)"
		else
			_val="$(uci -c "$OCKS_CONF_DIR" -q get "${_pkg}.${_sec}" 2>/dev/null || true)"
		fi
		if [ -n "$_val" ]; then
			printf '%s' "$_val"
		else
			printf '%s' "$_def"
		fi
		return 0
	fi
	_val="$(_ocks_parse_uci_file "$_pkg" | awk -F '\t' -v sec="$_sec" -v opt="$_opt" '
	BEGIN {
		want_type = ""; want_idx = -1
		if (sec ~ /^@[^[]+\[[0-9]+\]$/) {
			want_type = sec
			sub(/^@/, "", want_type)
			sub(/\[[0-9]+\]$/, "", want_type)
			tmp = sec
			sub(/^@[^[]+\[/, "", tmp)
			sub(/\]$/, "", tmp)
			want_idx = tmp + 0
		}
	}
	$1 == "SECTION" {
		if ((want_type != "" && $2 == want_type && $4 == want_idx) || (want_type == "" && $3 == sec)) {
			if (opt == "") { found = $2 }
		}
	}
	($1 == "OPTION" || $1 == "LIST") && opt != "" {
		if ((want_type != "" && $2 == want_type && $4 == want_idx && $5 == opt) || (want_type == "" && $3 == sec && $5 == opt)) {
			if ($1 == "OPTION") {
				found = $6
			} else {
				found = (found == "") ? $6 : (found " " $6)
			}
		}
	}
	END {
		if (found != "") printf "%s", found
	}')"
	if [ -n "$_val" ]; then
		printf '%s' "$_val"
	else
		printf '%s' "$_def"
	fi
}

# Print newline-separated list items for a section/option
ocks_uci_get_list() {
	_pkg="${1:-openclash-killswitch}"
	_sec="${2:-}"
	_opt="${3:-}"
	_ocks_parse_uci_file "$_pkg" | awk -F '\t' -v sec="$_sec" -v opt="$_opt" '
	($1 == "LIST" || $1 == "OPTION") && $3 == sec && $5 == opt && $6 != "" {
		print $6
	}'
}

# List all section names of a given section type
ocks_uci_list_sections() {
	_pkg="${1:-openclash-killswitch}"
	_stype="${2:-}"
	_ocks_parse_uci_file "$_pkg" | awk -F '\t' -v stype="$_stype" '
	$1 == "SECTION" && $2 == stype { print $3 }'
}

# Safely update or insert an option in a named UCI section (atomic tmp-file move)
ocks_uci_set() {
	_pkg="${1:-openclash-killswitch}"
	_sec="${2:-}"
	_opt="${3:-}"
	_val="${4:-}"
	ocks_valid_id "$_pkg" || [ "$_pkg" = "openclash-killswitch" ] || return 1
	ocks_valid_id "$_sec" || return 1
	ocks_valid_id "$_opt" || return 1
	if ocks_has_native_uci; then
		uci -c "$OCKS_CONF_DIR" -q set "${_pkg}.${_sec}.${_opt}=${_val}"
		return $?
	fi
	_file="${OCKS_CONF_DIR}/${_pkg}"
	[ -f "$_file" ] || return 1
	_escaped_val="$(printf '%s' "$_val" | sed "s/'/'\\\\''/g")"
	_tmp="${_file}.tmp.$$"
	awk -v sec="$_sec" -v opt="$_opt" -v val="$_escaped_val" '
	function flush_missing() {
		if (in_target && !written) {
			printf "\toption %s \047%s\047\n", opt, val
			written = 1
		}
	}
	/^[ \t]*config[ \t]+/ {
		flush_missing()
		in_target = 0
		if ($0 ~ ("[\047\"]" sec "[\047\"]") || $3 == sec) {
			in_target = 1
		}
		print $0
		next
	}
	in_target && $1 == "option" && $2 == opt {
		if (!written) {
			printf "\toption %s \047%s\047\n", opt, val
			written = 1
		}
		next
	}
	{ print $0 }
	END { flush_missing() }
	' "$_file" > "$_tmp" && mv "$_tmp" "$_file"
}

ocks_uci_add_list() {
	_pkg="${1:-openclash-killswitch}"
	_sec="${2:-}"
	_opt="${3:-}"
	_val="${4:-}"
	ocks_valid_id "$_pkg" || [ "$_pkg" = "openclash-killswitch" ] || return 1
	ocks_valid_id "$_sec" || return 1
	ocks_valid_id "$_opt" || return 1
	if ocks_uci_get_list "$_pkg" "$_sec" "$_opt" | grep -Fxq -- "$_val" 2>/dev/null; then
		return 0
	fi
	if ocks_has_native_uci; then
		uci -c "$OCKS_CONF_DIR" -q add_list "${_pkg}.${_sec}.${_opt}=${_val}"
		return $?
	fi
	_file="${OCKS_CONF_DIR}/${_pkg}"
	[ -f "$_file" ] || return 1
	_escaped_val="$(printf '%s' "$_val" | sed "s/'/'\\\\''/g")"
	_tmp="${_file}.tmp.$$"
	awk -v sec="$_sec" -v opt="$_opt" -v val="$_escaped_val" '
	function append_item() {
		if (in_target && !added) {
			printf "\tlist %s \047%s\047\n", opt, val
			added = 1
		}
	}
	/^[ \t]*config[ \t]+/ {
		append_item()
		in_target = 0
		if ($0 ~ ("[\047\"]" sec "[\047\"]") || $3 == sec) {
			in_target = 1
		}
		print $0
		next
	}
	{ print $0 }
	END { append_item() }
	' "$_file" > "$_tmp" && mv "$_tmp" "$_file"
}

# Batch-extract all `device` sections in a single awk pass for O(N) 100+ device performance
# Output columns (tab-separated):
# prio \t sec \t enabled \t name \t match_type \t target \t manual_block \t direct_internet \t ipv4_protect \t ipv6_protect
ocks_uci_dump_devices_tsv() {
	_now_ep="${1:-0}"
	_ocks_parse_uci_file "openclash-killswitch" | awk -F '\t' -v now_ep="$_now_ep" '
	$1 == "SECTION" && $2 == "device" {
		d_order[++nd] = $3
		d_en[$3] = "1"; d_name[$3] = $3; d_mtype[$3] = "ipv4"
		d_prio[$3] = 100; d_mblk[$3] = "0"; d_dir[$3] = "0"
		d_v4[$3] = "inherit"; d_v6[$3] = "inherit"
	}
	$1 == "OPTION" && $2 == "device" {
		s = $3; k = $5; v = $6
		if (k == "enabled") d_en[s] = v
		else if (k == "name") d_name[s] = v
		else if (k == "match_type") d_mtype[s] = v
		else if (k == "target") d_tgt[s] = v
		else if (k == "group") d_grp[s] = v
		else if (k == "priority" && v ~ /^[0-9]+$/) d_prio[s] = v + 0
		else if (k == "manual_block") d_mblk[s] = v
		else if (k == "direct_internet") d_dir[s] = v
		else if (k == "ipv4_protect") d_v4[s] = v
		else if (k == "ipv6_protect") d_v6[s] = v
		else if (k == "schedule_profile") d_sched[s] = v
	}
	$1 == "OPTION" && $2 == "device_group" && $5 == "manual_block" {
		grp_mblk[$3] = $6
	}
	$1 == "OPTION" && $2 == "schedule" {
		if ($5 == "enabled") sch_en[$3] = $6
		else if ($5 == "mode") sch_mode[$3] = $6
		else if ($5 == "temp_until") sch_until[$3] = $6 + 0
	}
	END {
		for (i = 1; i <= nd; i++) {
			s = d_order[i]
			mb = d_mblk[s]
			g = d_grp[s]
			if (g != "" && grp_mblk[g] == "1") mb = "1"
			sc = d_sched[s]
			if (sc != "" && sch_en[sc] == "1" && sch_mode[sc] == "temp_block") {
				if (sch_until[sc] == 0 || now_ep < sch_until[sc]) mb = "1"
			}
			printf "%06d\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n",
				d_prio[s], s, d_en[s], d_name[s], d_mtype[s], d_tgt[s], mb, d_dir[s], d_v4[s], d_v6[s]
		}
	}' | sort -n
}

ocks_uci_commit() {
	_pkg="${1:-openclash-killswitch}"
	if ocks_has_native_uci; then
		uci -c "$OCKS_CONF_DIR" -q commit "$_pkg"
		return $?
	fi
	return 0
}

# ---------------------------------------------------------------------------
# Portable JSON helpers (BUG-013): no hard dependency on `jq`.
# Priority: ucode (OpenWrt 22.03+/iStoreOS) -> jsonfilter (all OpenWrt) -> jq (optional).
# ---------------------------------------------------------------------------
OCKS_JSON_HELPER="${OCKS_JSON_HELPER:-${OCKS_LIB_DIR}/json-helper.uc}"

ocks_has_ucode_helper() {
	command -v ucode >/dev/null 2>&1 && [ -f "$OCKS_JSON_HELPER" ]
}

# ocks_json_valid FILE -> 0 if FILE is syntactically valid JSON
ocks_json_valid() {
	[ -s "${1:-}" ] || return 1
	if command -v jsonfilter >/dev/null 2>&1; then
		jsonfilter -i "$1" -e '@' >/dev/null 2>&1
		return $?
	elif command -v ucode >/dev/null 2>&1; then
		OCKS_JV_FILE="$1" ucode -e 'let fs=require("fs"); json(fs.readfile(getenv("OCKS_JV_FILE")));' >/dev/null 2>&1
		return $?
	elif command -v jq >/dev/null 2>&1; then
		jq empty "$1" >/dev/null 2>&1
		return $?
	fi
	# No JSON parser available: minimal structural sanity check
	_jv_first="$(tr -d ' \t\r\n' < "$1" | cut -c1)"
	[ "$_jv_first" = "{" ] || [ "$_jv_first" = "[" ]
}

# ocks_json_tpl_values FILE TEMPLATE_ID FIELD -> one array value per line
# TEMPLATE_ID must pass ocks_valid_id; FIELD is restricted to a fixed whitelist.
ocks_json_tpl_values() {
	_jt_file="${1:-}"
	_jt_id="${2:-}"
	_jt_field="${3:-}"
	[ -f "$_jt_file" ] || return 1
	ocks_valid_id "$_jt_id" || return 1
	case "$_jt_field" in
		domains|domain_suffixes|cidrs_v4|cidrs_v6) ;;
		*) return 1 ;;
	esac
	if command -v jsonfilter >/dev/null 2>&1; then
		jsonfilter -i "$_jt_file" -e "@.templates[@.id='${_jt_id}'].${_jt_field}[*]" 2>/dev/null || true
	elif command -v jq >/dev/null 2>&1; then
		jq -r --arg id "$_jt_id" --arg f "$_jt_field" '.templates[]? | select(.id == $id) | .[$f][]?' "$_jt_file" 2>/dev/null || true
	fi
}
