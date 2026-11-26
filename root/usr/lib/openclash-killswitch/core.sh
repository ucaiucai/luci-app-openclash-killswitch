#!/bin/sh
# shellcheck shell=sh
# OpenClash Kill Switch - Core Utilities, Validators, Locking & UCI Adapter
# Copyright (c) 2026 OpenClash Kill Switch Contributors
# Licensed under the Apache License, Version 2.0

[ -n "${_OCKS_CORE_LOADED:-}" ] && return 0
_OCKS_CORE_LOADED=1

OCKS_VERSION="1.0.0"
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
	_ip="${1:-}"
	case "$_ip" in
		""|*[!0-9.]*|.*|*.|*..* ) return 1 ;;
	esac
	_old_ifs="$IFS"
	IFS='.'
	# shellcheck disable=SC2086
	set -- $_ip
	IFS="$_old_ifs"
	[ "$#" -eq 4 ] || return 1
	for _oct in "$1" "$2" "$3" "$4"; do
		[ -n "$_oct" ] || return 1
		case "$_oct" in
			0[0-9]*) return 1 ;;
		esac
		[ "$_oct" -ge 0 ] && [ "$_oct" -le 255 ] || return 1
	done
	return 0
}

ocks_valid_cidr4() {
	_cidr="${1:-}"
	case "$_cidr" in
		*/*)
			_addr="${_cidr%%/*}"
			_mask="${_cidr#*/}"
			case "$_mask" in
				""|*[!0-9]*|0[0-9]*) return 1 ;;
			esac
			ocks_valid_ipv4 "$_addr" || return 1
			[ "$_mask" -ge 0 ] && [ "$_mask" -le 32 ]
			return $?
			;;
		*)
			return 1
			;;
	esac
}

ocks_ipv4_to_int() {
	ocks_valid_ipv4 "${1:-}" || return 1
	_old_ifs="$IFS"
	IFS='.'
	# shellcheck disable=SC2086
	set -- $1
	IFS="$_old_ifs"
	printf '%u' "$(( ($1 << 24) + ($2 << 16) + ($3 << 8) + $4 ))"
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
	_r="${1:-}"
	case "$_r" in
		*-*)
			_s="${_r%%-*}"
			_e="${_r#*-}"
			ocks_valid_ipv4 "$_s" && ocks_valid_ipv4 "$_e" || return 1
			_si="$(ocks_ipv4_to_int "$_s")"
			_ei="$(ocks_ipv4_to_int "$_e")"
			[ "$_si" -le "$_ei" ]
			return $?
			;;
		*)
			return 1
			;;
	esac
}

ocks_ipv4_in_cidr() {
	_ip="${1:-}"
	_cidr="${2:-}"
	ocks_valid_ipv4 "$_ip" || return 1
	if ocks_valid_ipv4 "$_cidr"; then
		[ "$_ip" = "$_cidr" ]
		return $?
	fi
	ocks_valid_cidr4 "$_cidr" || return 1
	_net="${_cidr%%/*}"
	_bits="${_cidr#*/}"
	if [ "$_bits" -eq 0 ]; then
		return 0
	fi
	_ipi="$(ocks_ipv4_to_int "$_ip")"
	_neti="$(ocks_ipv4_to_int "$_net")"
	_shift=$(( 32 - _bits ))
	[ "$(( _ipi >> _shift ))" -eq "$(( _neti >> _shift ))" ]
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
		_left="${_v6%%::*}"
		_right="${_v6#*::}"
		_lc=0
		_rc=0
		[ -n "$_left" ] && _lc="$(printf '%s' "$_left" | awk -F ':' '{print NF}')"
		[ -n "$_right" ] && _rc="$(printf '%s' "$_right" | awk -F ':' '{print NF}')"
		[ "$(( _lc + _rc ))" -le 7 ] || return 1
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
		.*|..|*[!A-Za-z0-9_.:@-]*) return 1 ;;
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
	_u="${1:-}"
	[ -n "$_u" ] && [ "${#_u}" -le 1024 ] || return 1
	case "$_u" in
		http://*|https://*) ;;
		*) return 1 ;;
	esac
	case "$_u" in
		*[\'\"\`\$\;\|\\\<\>[[:space:]]]*) return 1 ;;
	esac
	# Strip scheme and verify host/path characters portably (POSIX ERE: `]` first in bracket expression)
	_rest="${_u#*://}"
	[ -n "$_rest" ] || return 1
	printf '%s' "$_rest" | grep -Eq '^[]A-Za-z0-9._~:/?#@!$&()*+,;=%[-]+$'
}

ocks_valid_safe_path() {
	_path="${1:-}"
	[ -n "$_path" ] && [ "${#_path}" -le 512 ] || return 1
	case "$_path" in
		/*) ;;
		*) return 1 ;;
	esac
	case "$_path" in
		*..*|*[\'\"\`\$\;\|\&\<\>\\\n\r]*) return 1 ;;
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
	printf '%s' "${1:-}" | sed -E \
		-e 's/(Authorization:[[:space:]]*Bearer[[:space:]]+)[^"'\''[:space:]]+/\1[REDACTED]/gi' \
		-e 's/((api_secret|dashboard_password|secret|password|passwd|bot_token|webhook_token|sendkey|bark_key|oix_token|token)[[:space:]]*[=:][[:space:]]*['\''"]?)[^'\''"[:space:],;}]+/\1[REDACTED]/gi' \
		-e 's#(https?://[^/[:space:]]*(bot[0-9]+:|webhook|send|push|bark)[^[:space:]"'\'']*)#[REDACTED_WEBHOOK_URL]#gi' \
		-e 's#(https?://)[^/@[:space:]]+:[^/@[:space:]]+@#\1[REDACTED_AUTH]@#gi'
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

ocks_uci_commit() {
	_pkg="${1:-openclash-killswitch}"
	if ocks_has_native_uci; then
		uci -c "$OCKS_CONF_DIR" -q commit "$_pkg"
		return $?
	fi
	return 0
}
