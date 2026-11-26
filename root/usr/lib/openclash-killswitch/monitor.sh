#!/bin/sh
# shellcheck shell=sh
# OpenClash Kill Switch - Background Monitor Daemon (procd managed)
# Copyright (c) 2026 OpenClash Kill Switch Contributors
# Licensed under the Apache License, Version 2.0

[ -n "${_OCKS_MONITOR_LOADED:-}" ] && return 0
_OCKS_MONITOR_LOADED=1

# shellcheck source=core.sh
. "${OCKS_LIB_DIR:-${OCKS_ROOT:-}/usr/lib/openclash-killswitch}/core.sh"
# shellcheck source=logging.sh
. "${OCKS_LIB_DIR:-${OCKS_ROOT:-}/usr/lib/openclash-killswitch}/logging.sh"
# shellcheck source=config.sh
. "${OCKS_LIB_DIR:-${OCKS_ROOT:-}/usr/lib/openclash-killswitch}/config.sh"
# shellcheck source=firewall.sh
. "${OCKS_LIB_DIR:-${OCKS_ROOT:-}/usr/lib/openclash-killswitch}/firewall.sh"
# shellcheck source=openclash.sh
. "${OCKS_LIB_DIR:-${OCKS_ROOT:-}/usr/lib/openclash-killswitch}/openclash.sh"
# shellcheck source=state-machine.sh
. "${OCKS_LIB_DIR:-${OCKS_ROOT:-}/usr/lib/openclash-killswitch}/state-machine.sh"

_OCKS_DAEMON_STOP=0
_OCKS_DAEMON_RELOAD=0

_ocks_on_term() {
	_OCKS_DAEMON_STOP=1
	# CRITICAL INVARIANT: Daemon exit/crash NEVER removes Layer 1 anti-direct firewall protection!
	ocks_log_warn "SYSTEM" "收到终止信号，守护进程即将退出（永久防直连基础保护层继续保留在内核中）"
}

_ocks_on_hup() {
	_OCKS_DAEMON_RELOAD=1
}

# Evaluate whether current wall-clock time is inside scheduled active window or pause_check mode
_ocks_schedule_mode_now() {
	_ssec="default_sched"
	[ "$(ocks_uci_get openclash-killswitch "$_ssec" enabled "1")" = "1" ] || {
		printf 'active'
		return 0
	}
	_smode="$(ocks_uci_get openclash-killswitch "$_ssec" mode "all_day")"
	case "$_smode" in
		pause_check)
			printf 'pause_check'
			return 0
			;;
		temp_block)
			printf 'temp_block'
			return 0
			;;
		workdays)
			_dow="$(date +%u)"
			if [ "$_dow" -ge 1 ] && [ "$_dow" -le 5 ]; then
				printf 'active'
			else
				printf 'inactive_window'
			fi
			return 0
			;;
		*)
			printf 'active'
			return 0
			;;
	esac
}

ocks_daemon_run() {
	ocks_ensure_dirs

	if ! ocks_lock_acquire "daemon" 2; then
		ocks_log_warn "SYSTEM" "守护进程已在运行中，拒绝重复启动多实例"
		return 0
	fi

	printf '%s\n' "$$" > "$OCKS_PID_FILE"
	trap '_ocks_on_term' INT TERM
	trap '_ocks_on_hup' HUP USR1

	ocks_config_migrate >/dev/null 2>&1 || true

	if [ "$(ocks_uci_get openclash-killswitch global enabled "1")" != "1" ]; then
		ocks_fsm_load
		FSM_STATE="DISABLED"
		FSM_DYN_BLOCKED=0
		ocks_fsm_save
		ocks_log_info "SYSTEM" "插件配置为未启用状态 (enabled=0)，守护进程待命退出"
		rm -f "$OCKS_PID_FILE" 2>/dev/null || true
		ocks_lock_release "daemon"
		return 0
	fi

	# Boot / Startup Initialization: Fail-Closed first!
	ocks_fsm_load
	FSM_STATE="INITIALIZING"
	_boot_blk="$(ocks_uci_get openclash-killswitch global boot_block "1")"
	FSM_DYN_BLOCKED="$_boot_blk"
	ocks_fsm_save

	# shellcheck disable=SC2034
	if ! ocks_config_validate >/dev/null 2>&1; then
		ocks_log_error "CONFIG" "启动预检发现配置错误或管理地址冲突，进入安全 ERROR 状态"
		FSM_STATE="ERROR"
		FSM_DYN_BLOCKED=1
		FSM_LAST_BLOCK_REASON="启动配置安全预检未通过"
		ocks_fsm_save
	else
		if ! ocks_fw_apply_all "$_boot_blk" 0; then
			ocks_log_error "FIREWALL" "初始化装载防火墙规则失败，进入 ERROR 状态"
			FSM_STATE="ERROR"
			FSM_DYN_BLOCKED=1
			FSM_LAST_BLOCK_REASON="初始化防火墙规则装载失败"
			ocks_fsm_save
		else
			FSM_STATE="CHECKING"
			ocks_fsm_save
			ocks_log_info "SYSTEM" "OpenClash Kill Switch 守护进程启动完成 (PID=$$, 开机默认阻断=${_boot_blk})"
		fi
	fi

	while [ "$_OCKS_DAEMON_STOP" -eq 0 ]; do
		# 1. Check timed safe-config rollback deadline
		if ocks_config_check_pending_rollback; then
			_OCKS_DAEMON_RELOAD=1
		fi

		# 2. Handle hot reload without dropping protection
		if [ "$_OCKS_DAEMON_RELOAD" -eq 1 ]; then
			_OCKS_DAEMON_RELOAD=0
			ocks_log_info "CONFIG" "执行守护进程配置热重载..."
			ocks_fsm_load
			if ocks_config_validate >/dev/null 2>&1; then
				ocks_fw_apply_all "${FSM_DYN_BLOCKED:-1}" 0 || true
			else
				ocks_log_error "CONFIG" "热重载配置校验失败，维持现有安全阻断保护"
			fi
		fi

		# 3. Detect OpenClash process / node / config lifecycle changes
		_oc_evts="$(ocks_oc_detect_lifecycle_events || true)"
		case "$_oc_evts" in
			*oc_stopped*)
				if [ "$(ocks_uci_get openclash-killswitch global block_on_oc_stop "1")" = "1" ]; then
					ocks_fsm_load
					_ocks_fsm_enter_blocked "BLOCKED" "OpenClash 服务停止或内核退出"
					ocks_fsm_save
				fi
				;;
		esac

		# 4. Evaluate schedule & run FSM step
		_sched_state="$(_ocks_schedule_mode_now)"
		if [ "$_sched_state" = "pause_check" ]; then
			# Requirement 5.10: In strict mode, pausing health check MUST NOT remove anti-direct protection!
			ocks_fw_verify_integrity || ocks_fw_apply_all "${FSM_DYN_BLOCKED:-1}" 0 || true
			ocks_log_debug "HEALTH" "定时策略处于暂停检测窗口 (pause_check)，严格保持防直连规则"
		elif [ "$_sched_state" = "temp_block" ]; then
			ocks_fsm_load
			_ocks_fsm_enter_blocked "BLOCKED" "定时策略临时熔断生效中"
			ocks_fsm_save
		else
			ocks_fsm_step || true
		fi

		# 5. Sleep in 1s ticks so SIGTERM/SIGHUP responds within <= 1s
		_intv="$(ocks_uci_get openclash-killswitch global check_interval "2")"
		ocks_valid_uint "$_intv" || _intv=2
		[ "$_intv" -lt 1 ] && _intv=1
		_slept=0
		while [ "$_slept" -lt "$_intv" ] && [ "$_OCKS_DAEMON_STOP" -eq 0 ] && [ "$_OCKS_DAEMON_RELOAD" -eq 0 ]; do
			sleep 1
			_slept=$(( _slept + 1 ))
		done
	done

	rm -f "$OCKS_PID_FILE" 2>/dev/null || true
	ocks_lock_release "daemon"
	return 0
}
