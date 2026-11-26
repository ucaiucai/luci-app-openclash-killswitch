#!/bin/sh
# shellcheck shell=sh
# OpenClash Kill Switch - Structured Logging, Ring-Buffer Rotation & Secret Redaction
# Copyright (c) 2026 OpenClash Kill Switch Contributors
# Licensed under the Apache License, Version 2.0

[ -n "${_OCKS_LOGGING_LOADED:-}" ] && return 0
_OCKS_LOGGING_LOADED=1

# shellcheck source=core.sh
. "${OCKS_LIB_DIR:-${OCKS_ROOT:-}/usr/lib/openclash-killswitch}/core.sh"

ocks_log_level_num() {
	case "${1:-INFO}" in
		DEBUG|debug|0) printf '0' ;;
		INFO|info|1)   printf '1' ;;
		WARN|warn|2)   printf '2' ;;
		ERROR|error|3) printf '3' ;;
		*)             printf '1' ;;
	esac
}

ocks_log_rotate_if_needed() {
	_target="${1:-$OCKS_LOG_FILE}"
	[ -f "$_target" ] || return 0
	_max_kb="$(ocks_uci_get openclash-killswitch global log_max_kb 512)"
	ocks_valid_uint "$_max_kb" || _max_kb=512
	[ "$_max_kb" -lt 64 ] && _max_kb=64
	_keep="$(ocks_uci_get openclash-killswitch global log_rotate_keep 3)"
	ocks_valid_uint "$_keep" || _keep=3
	[ "$_keep" -lt 1 ] && _keep=1
	[ "$_keep" -gt 10 ] && _keep=10

	_size_bytes="$(wc -c < "$_target" 2>/dev/null | tr -d ' ')"
	ocks_valid_uint "$_size_bytes" || _size_bytes=0
	_limit_bytes=$(( _max_kb * 1024 ))
	if [ "$_size_bytes" -ge "$_limit_bytes" ]; then
		_idx="$_keep"
		while [ "$_idx" -gt 1 ]; do
			_prev=$(( _idx - 1 ))
			[ -f "${_target}.${_prev}" ] && mv "${_target}.${_prev}" "${_target}.${_idx}" 2>/dev/null || true
			_idx="$_prev"
		done
		mv "$_target" "${_target}.1" 2>/dev/null || : > "$_target"
		: > "$_target"
		chmod 0600 "$_target" 2>/dev/null || true
	fi
}

# Usage: ocks_log <LEVEL> <CATEGORY> <MESSAGE> [DEVICE]
ocks_log() {
	_lvl="${1:-INFO}"
	_cat="${2:-SYSTEM}"
	_msg="${3:-}"
	_dev="${4:-}"

	_enabled="$(ocks_uci_get openclash-killswitch global log_enabled 1)"
	[ "$_enabled" = "0" ] && [ "$_lvl" != "ERROR" ] && return 0

	_cfg_lvl="$(ocks_uci_get openclash-killswitch global log_level INFO)"
	_want_num="$(ocks_log_level_num "$_lvl")"
	_min_num="$(ocks_log_level_num "$_cfg_lvl")"
	[ "$_want_num" -lt "$_min_num" ] && return 0

	ocks_ensure_dirs
	_ts="$(ocks_now_iso)"
	_epoch="$(ocks_now_epoch)"
	_safe_msg="$(ocks_redact_sensitive "$_msg" | tr '\r\n' '  ')"
	_safe_cat="$(printf '%s' "$_cat" | tr -cd 'A-Za-z0-9_-')"
	_safe_dev="$(printf '%s' "$_dev" | tr -cd 'A-Za-z0-9_.:/-')"

	ocks_log_rotate_if_needed "$OCKS_LOG_FILE"
	if [ -n "$_safe_dev" ]; then
		_line="${_ts} [${_lvl}] [${_safe_cat}] [dev=${_safe_dev}] ${_safe_msg}"
	else
		_line="${_ts} [${_lvl}] [${_safe_cat}] ${_safe_msg}"
	fi
	printf '%s\n' "$_line" >> "$OCKS_LOG_FILE" 2>/dev/null || true
	chmod 0600 "$OCKS_LOG_FILE" 2>/dev/null || true

	# Structured event stream for dashboard/history filtering (keep bounded)
	if [ "$_safe_cat" != "DEBUG_TRACE" ] && [ "$_want_num" -ge 1 ]; then
		ocks_log_rotate_if_needed "$OCKS_EVENTS_FILE"
		printf '{"ts":"%s","epoch":%s,"level":"%s","category":"%s","device":"%s","message":"%s"}\n' \
			"$_ts" "$_epoch" "$(ocks_json_escape "$_lvl")" "$(ocks_json_escape "$_safe_cat")" \
			"$(ocks_json_escape "$_safe_dev")" "$(ocks_json_escape "$_safe_msg")" \
			>> "$OCKS_EVENTS_FILE" 2>/dev/null || true
		chmod 0600 "$OCKS_EVENTS_FILE" 2>/dev/null || true
	fi

	# Syslog integration for WARN/ERROR or critical categories (when not in isolated root test)
	if [ -z "$OCKS_ROOT" ] && command -v logger >/dev/null 2>&1; then
		if [ "$_want_num" -ge 2 ] || [ "$_safe_cat" = "BREAKER" ] || [ "$_safe_cat" = "RECOVERY" ]; then
			_prio="daemon.info"
			[ "$_lvl" = "WARN" ] && _prio="daemon.warning"
			[ "$_lvl" = "ERROR" ] && _prio="daemon.err"
			logger -p "$_prio" -t "$OCKS_SERVICE_NAME" "[${_safe_cat}] ${_safe_msg}" 2>/dev/null || true
		fi
	fi

	# Optional low-frequency persistent archive (only BREAKER/RECOVERY/FIREWALL/CONFIG ERRORs to protect Flash)
	_persist="$(ocks_uci_get openclash-killswitch global log_persist 0)"
	if [ "$_persist" = "1" ] && { [ "$_want_num" -ge 2 ] || [ "$_safe_cat" = "BREAKER" ] || [ "$_safe_cat" = "RECOVERY" ]; }; then
		_pdir="$(ocks_uci_get openclash-killswitch global log_persist_path "${OCKS_DATA_DIR}/logs")"
		if ocks_valid_safe_path "$_pdir"; then
			mkdir -p "$_pdir" 2>/dev/null || true
			chmod 0700 "$_pdir" 2>/dev/null || true
			ocks_log_rotate_if_needed "${_pdir}/critical.log"
			printf '%s\n' "$_line" >> "${_pdir}/critical.log" 2>/dev/null || true
		fi
	fi
}

ocks_log_debug() { ocks_log "DEBUG" "${1:-SYSTEM}" "${2:-}" "${3:-}"; }
ocks_log_info()  { ocks_log "INFO"  "${1:-SYSTEM}" "${2:-}" "${3:-}"; }
ocks_log_warn()  { ocks_log "WARN"  "${1:-SYSTEM}" "${2:-}" "${3:-}"; }
ocks_log_error() { ocks_log "ERROR" "${1:-SYSTEM}" "${2:-}" "${3:-}"; }

# Query recent logs with optional category, level, device, and tail limit
ocks_logs_query() {
	_q_cat="${1:-ALL}"
	_q_lvl="${2:-ALL}"
	_q_dev="${3:-}"
	_q_limit="${4:-100}"
	_q_json="${5:-0}"
	ocks_valid_uint "$_q_limit" || _q_limit=100
	[ "$_q_limit" -gt 1000 ] && _q_limit=1000

	if [ "$_q_json" = "1" ]; then
		if [ ! -f "$OCKS_EVENTS_FILE" ]; then
			printf '[]\n'
			return 0
		fi
		awk -v cat_f="$_q_cat" -v lvl_f="$_q_lvl" -v dev_f="$_q_dev" '
		{
			ok = 1
			if (cat_f != "" && cat_f != "ALL" && index($0, "\"category\":\"" cat_f "\"") == 0) ok = 0
			if (lvl_f != "" && lvl_f != "ALL" && index($0, "\"level\":\"" lvl_f "\"") == 0) ok = 0
			if (dev_f != "" && index($0, "\"device\":\"" dev_f "\"") == 0 && index($0, dev_f) == 0) ok = 0
			if (ok) lines[++n] = $0
		}
		END {
			printf "["
			start = (n > '"$_q_limit"') ? (n - '"$_q_limit"' + 1) : 1
			first = 1
			for (i = start; i <= n; i++) {
				if (i >= 1) {
					if (!first) printf ","
					printf "%s", lines[i]
					first = 0
				}
			}
			printf "]\n"
		}' "$OCKS_EVENTS_FILE"
		return 0
	fi

	[ -f "$OCKS_LOG_FILE" ] || return 0
	awk -v cat_f="$_q_cat" -v lvl_f="$_q_lvl" -v dev_f="$_q_dev" '
	{
		ok = 1
		if (cat_f != "" && cat_f != "ALL" && index($0, "[" cat_f "]") == 0) ok = 0
		if (lvl_f != "" && lvl_f != "ALL" && index($0, "[" lvl_f "]") == 0) ok = 0
		if (dev_f != "" && index($0, dev_f) == 0) ok = 0
		if (ok) lines[++n] = $0
	}
	END {
		start = (n > '"$_q_limit"') ? (n - '"$_q_limit"' + 1) : 1
		for (i = start; i <= n; i++) {
			if (i >= 1) print lines[i]
		}
	}' "$OCKS_LOG_FILE"
}
