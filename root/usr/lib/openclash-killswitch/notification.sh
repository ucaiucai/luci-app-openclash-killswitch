#!/bin/sh
# shellcheck shell=sh
# OpenClash Kill Switch - Multi-Channel Alert Notification Engine (Zero Leak / Cooldown / Redacted)
# Copyright (c) 2026 OpenClash Kill Switch Contributors
# Licensed under the Apache License, Version 2.0

[ -n "${_OCKS_NOTIFY_LOADED:-}" ] && return 0
_OCKS_NOTIFY_LOADED=1

# shellcheck source=core.sh
. "${OCKS_LIB_DIR:-${OCKS_ROOT:-}/usr/lib/openclash-killswitch}/core.sh"
# shellcheck source=logging.sh
. "${OCKS_LIB_DIR:-${OCKS_ROOT:-}/usr/lib/openclash-killswitch}/logging.sh"

_ocks_render_template() {
	_tpl="$1"
	_lvl="$2"
	_evt="$3"
	_st="$4"
	_rsn="$5"
	_ip4="$6"
	_node="$7"
	_ts="$(ocks_now_iso)"
	[ -z "$_tpl" ] && _tpl="[{level}] OpenClash Kill Switch 事件={event} 状态={state} 节点={node} 出口={exit_ip4} 原因={reason} 时间={time}"

	awk -v tpl="$_tpl" \
		-v lvl="$_lvl" -v evt="$_evt" -v st="$_st" \
		-v rsn="$_rsn" -v ip4="${_ip4:--}" -v node="${_node:--}" -v ts="$_ts" '
	BEGIN {
		gsub(/\{level\}/, lvl, tpl)
		gsub(/\{event\}/, evt, tpl)
		gsub(/\{state\}/, st, tpl)
		gsub(/\{reason\}/, rsn, tpl)
		gsub(/\{exit_ip4\}/, ip4, tpl)
		gsub(/\{node\}/, node, tpl)
		gsub(/\{time\}/, ts, tpl)
		printf "%s", tpl
	}'
}

_ocks_notify_http_post() {
	_url="$1"
	_payload="$2"
	_timeout="${3:-5}"
	_retries="${4:-1}"
	ocks_valid_url "$_url" || return 1
	command -v curl >/dev/null 2>&1 || return 1

	_attempt=0
	while [ "$_attempt" -le "$_retries" ]; do
		if curl -fsS -m "$_timeout" --connect-timeout "$_timeout" \
			-H "Content-Type: application/json" \
			-d "$_payload" "$_url" >/dev/null 2>&1; then
			return 0
		fi
		_attempt=$(( _attempt + 1 ))
		[ "$_attempt" -le "$_retries" ] && sleep 1
	done
	return 1
}

_ocks_dispatch_channel() {
	_nsec="$1"
	_chan="$2"
	_msg="$3"
	_timeout="$4"
	_retries="$5"
	_esc_msg="$(ocks_json_escape "$_msg")"

	if [ "${OCKS_MOCK_NOTIFY_DRY:-0}" = "1" ]; then
		printf '%s\t%s\t%s\n' "$_nsec" "$_chan" "$_msg" >> "${OCKS_RUN_DIR}/mock_notifications.log"
		return 0
	fi

	case "$_chan" in
		syslog)
			if command -v logger >/dev/null 2>&1; then
				logger -p daemon.notice -t "$OCKS_SERVICE_NAME" "$_msg" 2>/dev/null || true
			fi
			return 0
			;;
		telegram)
			_token="$(ocks_uci_get openclash-killswitch "$_nsec" bot_token "")"
			_chat="$(ocks_uci_get openclash-killswitch "$_nsec" chat_id "")"
			_api_base="$(ocks_uci_get openclash-killswitch "$_nsec" api_base "https://api.telegram.org")"
			[ -n "$_token" ] && [ -n "$_chat" ] || return 1
			_ocks_notify_http_post \
				"${_api_base}/bot${_token}/sendMessage" \
				"{\"chat_id\":\"$(ocks_json_escape "$_chat")\",\"text\":\"${_esc_msg}\"}" \
				"$_timeout" "$_retries"
			;;
		wecom)
			_wurl="$(ocks_uci_get openclash-killswitch "$_nsec" webhook_url "")"
			_ocks_notify_http_post "$_wurl" \
				"{\"msgtype\":\"text\",\"text\":{\"content\":\"${_esc_msg}\"}}" \
				"$_timeout" "$_retries"
			;;
		dingtalk)
			_wurl="$(ocks_uci_get openclash-killswitch "$_nsec" webhook_url "")"
			_ocks_notify_http_post "$_wurl" \
				"{\"msgtype\":\"text\",\"text\":{\"content\":\"${_esc_msg}\"}}" \
				"$_timeout" "$_retries"
			;;
		feishu)
			_wurl="$(ocks_uci_get openclash-killswitch "$_nsec" webhook_url "")"
			_ocks_notify_http_post "$_wurl" \
				"{\"msg_type\":\"text\",\"content\":{\"text\":\"${_esc_msg}\"}}" \
				"$_timeout" "$_retries"
			;;
		bark)
			_burl="$(ocks_uci_get openclash-killswitch "$_nsec" webhook_url "https://api.day.app")"
			_bkey="$(ocks_uci_get openclash-killswitch "$_nsec" bark_key "")"
			[ -n "$_bkey" ] || return 1
			_ocks_notify_http_post "${_burl%/}/push" \
				"{\"device_key\":\"$(ocks_json_escape "$_bkey")\",\"title\":\"OpenClash Kill Switch\",\"body\":\"${_esc_msg}\"}" \
				"$_timeout" "$_retries"
			;;
		serverchan)
			_skey="$(ocks_uci_get openclash-killswitch "$_nsec" sendkey "")"
			[ -n "$_skey" ] || return 1
			_ocks_notify_http_post "https://sctapi.ftqq.com/${_skey}.send" \
				"{\"title\":\"OpenClash Kill Switch\",\"desp\":\"${_esc_msg}\"}" \
				"$_timeout" "$_retries"
			;;
		webhook)
			_wurl="$(ocks_uci_get openclash-killswitch "$_nsec" webhook_url "")"
			_ocks_notify_http_post "$_wurl" \
				"{\"service\":\"openclash-killswitch\",\"message\":\"${_esc_msg}\",\"timestamp\":\"$(ocks_now_iso)\"}" \
				"$_timeout" "$_retries"
			;;
		smtp)
			_srv="$(ocks_uci_get openclash-killswitch "$_nsec" smtp_server "")"
			_from="$(ocks_uci_get openclash-killswitch "$_nsec" smtp_user "")"
			_pass="$(ocks_uci_get openclash-killswitch "$_nsec" smtp_pass "")"
			_to="$(ocks_uci_get openclash-killswitch "$_nsec" smtp_to "")"
			[ -n "$_srv" ] && [ -n "$_from" ] && [ -n "$_to" ] && command -v curl >/dev/null 2>&1 || return 1
			_mail_tmp="${OCKS_RUN_DIR}/mail.$$"
			printf 'From: %s\r\nTo: %s\r\nSubject: OpenClash Kill Switch Alert\r\n\r\n%s\r\n' "$_from" "$_to" "$_msg" > "$_mail_tmp"
			chmod 0600 "$_mail_tmp" 2>/dev/null || true
			curl -fsS -m "$_timeout" --ssl-reqd --url "$_srv" \
				--mail-from "$_from" --mail-rcpt "$_to" \
				--user "${_from}:${_pass}" --upload-file "$_mail_tmp" >/dev/null 2>&1
			_rc=$?
			rm -f "$_mail_tmp" 2>/dev/null || true
			return "$_rc"
			;;
		*)
			return 1
			;;
	esac
}

# Trigger alert notifications asynchronously (never blocks protection state transitions!)
# Usage: ocks_notify_event <EVENT> <LEVEL> <STATE> <REASON> [EXIT_IP4] [NODE] [SYNC=0|1]
ocks_notify_event() {
	_evt="$1"
	_lvl="${2:-WARN}"
	_st="${3:-BLOCKED}"
	_rsn="${4:-}"
	_ip4="${5:-}"
	_node="${6:-}"
	_sync="${7:-0}"

	ocks_ensure_dirs
	_now="$(ocks_now_epoch)"

	for _nsec in $(ocks_uci_list_sections openclash-killswitch notification); do
		[ "$(ocks_uci_get openclash-killswitch "$_nsec" enabled "0")" = "1" ] || continue

		if [ "$_evt" = "recovered" ] && [ "$(ocks_uci_get openclash-killswitch "$_nsec" notify_recovery "1")" != "1" ]; then
			continue
		fi

		_ev_list=" $(ocks_uci_get_list openclash-killswitch "$_nsec" events | tr '\n' ' ') "
		case "$_ev_list" in
			*" ${_evt} "*|*" all "*) ;;
			*) continue ;;
		esac

		_cd="$(ocks_uci_get openclash-killswitch "$_nsec" cooldown "30")"
		ocks_valid_uint "$_cd" || _cd=30
		_cd_file="${OCKS_RUN_DIR}/notify_cd_${_nsec}_${_evt}"
		if [ -f "$_cd_file" ]; then
			_last_sent="$(cat "$_cd_file" 2>/dev/null || echo 0)"
			ocks_valid_uint "$_last_sent" || _last_sent=0
			if [ "$(( _now - _last_sent ))" -lt "$_cd" ]; then
				continue
			fi
		fi
		printf '%s\n' "$_now" > "$_cd_file"

		_chan="$(ocks_uci_get openclash-killswitch "$_nsec" channel "syslog")"
		_timeout="$(ocks_uci_get openclash-killswitch "$_nsec" timeout "5")"
		_retries="$(ocks_uci_get openclash-killswitch "$_nsec" retries "1")"
		_tpl="$(ocks_uci_get openclash-killswitch "$_nsec" template "")"
		ocks_valid_uint "$_timeout" || _timeout=5
		ocks_valid_uint "$_retries" || _retries=1

		_rendered="$(_ocks_render_template "$_tpl" "$_lvl" "$_evt" "$_st" "$(ocks_redact_sensitive "$_rsn")" "$_ip4" "$_node")"
		if [ "$_sync" = "1" ] || [ "${OCKS_MOCK_NOTIFY_DRY:-0}" = "1" ]; then
			_ocks_dispatch_channel "$_nsec" "$_chan" "$_rendered" "$_timeout" "$_retries" || \
				ocks_log_warn "SYSTEM" "告警渠道 [${_nsec}/${_chan}] 发送失败（不影响网络保护状态）"
		else
			(
				_ocks_dispatch_channel "$_nsec" "$_chan" "$_rendered" "$_timeout" "$_retries" || \
					ocks_log_warn "SYSTEM" "告警渠道 [${_nsec}/${_chan}] 发送失败（不影响网络保护状态）"
			) >/dev/null 2>&1 &
		fi
	done
	return 0
}
