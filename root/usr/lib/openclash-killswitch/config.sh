#!/bin/sh
# shellcheck shell=sh
# OpenClash Kill Switch - UCI Config Validation, Conflict Detection, Migration & Atomic Rollback
# Copyright (c) 2026 OpenClash Kill Switch Contributors
# Licensed under the Apache License, Version 2.0

[ -n "${_OCKS_CONFIG_LOADED:-}" ] && return 0
_OCKS_CONFIG_LOADED=1

# shellcheck source=core.sh
. "${OCKS_LIB_DIR:-/usr/lib/openclash-killswitch}/core.sh"
# shellcheck source=logging.sh
. "${OCKS_LIB_DIR:-/usr/lib/openclash-killswitch}/logging.sh"

OCKS_SCHEMA_VERSION="1"

ocks_config_ensure_permissions() {
	[ -f "$OCKS_CONF_FILE" ] && chmod 0600 "$OCKS_CONF_FILE" 2>/dev/null || true
}

# Migrate older config versions idempotently without losing user settings
ocks_config_migrate() {
	[ -f "$OCKS_CONF_FILE" ] || return 1
	_ver="$(ocks_uci_get openclash-killswitch global config_version "")"
	if [ -z "$_ver" ]; then
		ocks_log_info "CONFIG" "检测到缺少 config_version，执行配置结构迁移至 v${OCKS_SCHEMA_VERSION}"
		ocks_uci_set openclash-killswitch global config_version "$OCKS_SCHEMA_VERSION"
		[ -z "$(ocks_uci_get openclash-killswitch global mode "")" ] && \
			ocks_uci_set openclash-killswitch global mode "strict"
		[ -z "$(ocks_uci_get openclash-killswitch global forbid_direct "")" ] && \
			ocks_uci_set openclash-killswitch global forbid_direct "1"
		[ -z "$(ocks_uci_get openclash-killswitch global reload_protect "")" ] && \
			ocks_uci_set openclash-killswitch global reload_protect "1"
		ocks_uci_commit openclash-killswitch
	fi
	ocks_config_ensure_permissions
	return 0
}

# Detect local router IPs and gateway IPs to prevent catastrophic lockout conflicts
ocks_config_get_critical_ips() {
	_soft_ip="$(ocks_uci_get openclash-killswitch network soft_router_ip "")"
	_main_ip="$(ocks_uci_get openclash-killswitch network main_router_ip "")"
	if [ -z "$_soft_ip" ] && [ -f "${OCKS_CONF_DIR}/network" ]; then
		_soft_ip="$(ocks_uci_get network lan ipaddr "" | cut -d'/' -f1)"
	fi
	if [ -z "$_soft_ip" ] && [ -z "$OCKS_ROOT" ] && command -v ip >/dev/null 2>&1; then
		_soft_ip="$(ip -4 -o addr show dev br-lan 2>/dev/null | awk '{print $4}' | cut -d'/' -f1 | head -n 1)"
	fi
	if [ -z "$_main_ip" ] && [ -f "${OCKS_CONF_DIR}/network" ]; then
		_main_ip="$(ocks_uci_get network lan gateway "")"
	fi
	if [ -z "$_main_ip" ] && [ -z "$OCKS_ROOT" ] && command -v ip >/dev/null 2>&1; then
		_main_ip="$(ip -4 route show default 2>/dev/null | awk '/ via / {for (i=1;i<=NF;i++) if ($i=="via") {print $(i+1); exit}}')"
	fi
	printf 'soft_router=%s\nmain_router=%s\n' "$_soft_ip" "$_main_ip"
}

# Validate entire configuration & detect conflicts.
# Prints human/JSON diagnostics and returns 0 if valid, non-zero on error/conflict.
ocks_config_validate() {
	_target_file="${1:-$OCKS_CONF_FILE}"
	if [ ! -f "$_target_file" ]; then
		printf 'ERROR: 配置文件不存在: %s\n' "$_target_file"
		return "$OCKS_EXIT_CONFIG_ERROR"
	fi

	# Temporarily point OCKS_CONF_DIR if validating an external candidate file
	_orig_conf_dir="$OCKS_CONF_DIR"
	_orig_conf_file="$OCKS_CONF_FILE"
	if [ "$_target_file" != "$OCKS_CONF_FILE" ]; then
		_tmp_val_dir="${OCKS_RUN_DIR}/validate.$$"
		mkdir -p "$_tmp_val_dir"
		cp "$_target_file" "${_tmp_val_dir}/openclash-killswitch"
		OCKS_CONF_DIR="$_tmp_val_dir"
		OCKS_CONF_FILE="${_tmp_val_dir}/openclash-killswitch"
	fi

	_errors=0
	_conflicts=0

	_mode="$(ocks_uci_get openclash-killswitch global mode "strict")"
	case "$_mode" in
		strict|smart|monitor_only) ;;
		*)
			printf 'ERROR: 非法的全局保护模式 mode=%s\n' "$_mode"
			_errors=$(( _errors + 1 ))
			;;
	esac

	_fw_be="$(ocks_uci_get openclash-killswitch global firewall_backend "auto")"
	case "$_fw_be" in
		auto|fw4|fw3) ;;
		*)
			printf 'ERROR: 非法的防火墙后端 firewall_backend=%s\n' "$_fw_be"
			_errors=$(( _errors + 1 ))
			;;
	esac

	_topo="$(ocks_uci_get openclash-killswitch global topology "auto")"
	case "$_topo" in
		auto|main_router|single_nic_bypass|dual_nic_bypass|router_on_a_stick|isolated_vlan|multi_lan|multi_wan) ;;
		*)
			printf 'ERROR: 非法的网络拓扑类型 topology=%s\n' "$_topo"
			_errors=$(( _errors + 1 ))
			;;
	esac

	for _num_opt in check_interval check_timeout fail_threshold recover_threshold cooldown_seconds log_max_kb confirm_timeout; do
		_v="$(ocks_uci_get openclash-killswitch global "$_num_opt" "1")"
		if ! ocks_valid_uint "$_v" || [ "$_v" -lt 1 ]; then
			printf 'ERROR: 全局数值参数非法 %s=%s\n' "$_num_opt" "$_v"
			_errors=$(( _errors + 1 ))
		fi
	done

	# Strict mode security invariant: forbid leak-enabling combinations
	_strict_no_leak="$(ocks_uci_get openclash-killswitch global strict_no_leak "1")"
	if [ "$_mode" = "strict" ] && [ "$_strict_no_leak" = "0" ]; then
		printf 'ERROR: 严格保护模式下不允许关闭 strict_no_leak\n'
		_errors=$(( _errors + 1 ))
	fi

	# Critical IP conflict check (soft router IP / main router IP)
	_crit="$(ocks_config_get_critical_ips)"
	_soft_ip="$(printf '%s\n' "$_crit" | awk -F= '$1=="soft_router"{print $2}')"
	_main_ip="$(printf '%s\n' "$_crit" | awk -F= '$1=="main_router"{print $2}')"

	for _dev_sec in $(ocks_uci_list_sections openclash-killswitch device); do
		_en="$(ocks_uci_get openclash-killswitch "$_dev_sec" enabled "1")"
		_mtype="$(ocks_uci_get openclash-killswitch "$_dev_sec" match_type "ipv4")"
		_tgt="$(ocks_uci_get openclash-killswitch "$_dev_sec" target "")"
		_direct="$(ocks_uci_get openclash-killswitch "$_dev_sec" direct_internet "0")"

		if [ "$_mode" = "strict" ] && [ "$_en" = "1" ] && [ "$_direct" = "1" ]; then
			printf 'ERROR: 严格模式下受保护设备 [%s] 不允许开启互联网直连权限 (direct_internet=1)\n' "$_dev_sec"
			_errors=$(( _errors + 1 ))
		fi

		case "$_mtype" in
			ipv4)
				if ! ocks_valid_ipv4 "$_tgt"; then
					printf 'ERROR: 设备 [%s] IPv4 地址格式错误: %s\n' "$_dev_sec" "$_tgt"
					_errors=$(( _errors + 1 ))
				elif [ "$_en" = "1" ]; then
					if [ -n "$_soft_ip" ] && [ "$_tgt" = "$_soft_ip" ]; then
						printf 'CONFLICT: 受保护设备 [%s] 地址 (%s) 与软路由自身 IP 冲突，拒绝生效以防网络死锁\n' "$_dev_sec" "$_tgt"
						_conflicts=$(( _conflicts + 1 ))
					fi
					if [ -n "$_main_ip" ] && [ "$_tgt" = "$_main_ip" ]; then
						printf 'CONFLICT: 受保护设备 [%s] 地址 (%s) 与主路由网关 IP 冲突，拒绝生效以防上游断流\n' "$_dev_sec" "$_tgt"
						_conflicts=$(( _conflicts + 1 ))
					fi
				fi
				;;
			ipv4_cidr)
				ocks_valid_cidr4 "$_tgt" || {
					printf 'ERROR: 设备 [%s] IPv4 CIDR 格式错误: %s\n' "$_dev_sec" "$_tgt"
					_errors=$(( _errors + 1 ))
				}
				;;
			ipv4_range)
				ocks_valid_ipv4_range "$_tgt" || {
					printf 'ERROR: 设备 [%s] IPv4 地址范围格式错误: %s\n' "$_dev_sec" "$_tgt"
					_errors=$(( _errors + 1 ))
				}
				;;
			ipv6)
				ocks_valid_ipv6 "$_tgt" || {
					printf 'ERROR: 设备 [%s] IPv6 地址格式错误: %s\n' "$_dev_sec" "$_tgt"
					_errors=$(( _errors + 1 ))
				}
				;;
			ipv6_prefix)
				ocks_valid_cidr6 "$_tgt" || {
					printf 'ERROR: 设备 [%s] IPv6 前缀格式错误: %s\n' "$_dev_sec" "$_tgt"
					_errors=$(( _errors + 1 ))
				}
				;;
			mac)
				ocks_valid_mac "$_tgt" || {
					printf 'ERROR: 设备 [%s] MAC 地址格式错误: %s\n' "$_dev_sec" "$_tgt"
					_errors=$(( _errors + 1 ))
				}
				;;
			interface|vlan)
				ocks_valid_iface "$_tgt" || {
					printf 'ERROR: 设备 [%s] 网络接口/VLAN 名称非法: %s\n' "$_dev_sec" "$_tgt"
					_errors=$(( _errors + 1 ))
				}
				;;
			zone|group|dhcp_lease)
				ocks_valid_id "$_tgt" || ocks_valid_hostname "$_tgt" || {
					printf 'ERROR: 设备 [%s] 标识符非法: %s\n' "$_dev_sec" "$_tgt"
					_errors=$(( _errors + 1 ))
				}
				;;
			hostname)
				ocks_valid_hostname "$_tgt" || {
					printf 'ERROR: 设备 [%s] 主机名格式错误: %s\n' "$_dev_sec" "$_tgt"
					_errors=$(( _errors + 1 ))
				}
				;;
			*)
				printf 'ERROR: 设备 [%s] 未知匹配方式: %s\n' "$_dev_sec" "$_mtype"
				_errors=$(( _errors + 1 ))
				;;
		esac
	done

	# Validate health_check URLs and TLS settings
	for _hc_sec in $(ocks_uci_list_sections openclash-killswitch health_check); do
		_purl="$(ocks_uci_get openclash-killswitch "$_hc_sec" probe_url "")"
		if [ -n "$_purl" ] && ! ocks_valid_url "$_purl"; then
			printf 'ERROR: 健康检测组 [%s] probe_url 非法: %s\n' "$_hc_sec" "$_purl"
			_errors=$(( _errors + 1 ))
		fi
		_tls="$(ocks_uci_get openclash-killswitch "$_hc_sec" tls_verify "1")"
		if [ "$_mode" = "strict" ] && [ "$_tls" = "0" ]; then
			printf 'WARN: 健康检测组 [%s] 在严格模式下禁用了 TLS 证书校验，存在中间人欺骗误判风险\n' "$_hc_sec"
		fi
	done

	# Validate exit_ip whitelist entries
	for _ex_sec in $(ocks_uci_list_sections openclash-killswitch exit_ip); do
		for _ip4 in $(ocks_uci_get_list openclash-killswitch "$_ex_sec" ipv4_allow); do
			ocks_valid_ipv4 "$_ip4" || {
				printf 'ERROR: 出口策略 [%s] IPv4 白名单格式错误: %s\n' "$_ex_sec" "$_ip4"
				_errors=$(( _errors + 1 ))
			}
		done
		for _c4 in $(ocks_uci_get_list openclash-killswitch "$_ex_sec" ipv4_cidr_allow); do
			ocks_valid_cidr4 "$_c4" || {
				printf 'ERROR: 出口策略 [%s] IPv4 CIDR 白名单格式错误: %s\n' "$_ex_sec" "$_c4"
				_errors=$(( _errors + 1 ))
			}
		done
		for _ip6 in $(ocks_uci_get_list openclash-killswitch "$_ex_sec" ipv6_allow); do
			ocks_valid_ipv6 "$_ip6" || {
				printf 'ERROR: 出口策略 [%s] IPv6 白名单格式错误: %s\n' "$_ex_sec" "$_ip6"
				_errors=$(( _errors + 1 ))
			}
		done
		for _c6 in $(ocks_uci_get_list openclash-killswitch "$_ex_sec" ipv6_prefix_allow); do
			ocks_valid_cidr6 "$_c6" || {
				printf 'ERROR: 出口策略 [%s] IPv6 前缀白名单格式错误: %s\n' "$_ex_sec" "$_c6"
				_errors=$(( _errors + 1 ))
			}
		done
		for _iu in $(ocks_uci_get_list openclash-killswitch "$_ex_sec" ip_check_urls); do
			ocks_valid_url "$_iu" || {
				printf 'ERROR: 出口策略 [%s] 查询 URL 非法: %s\n' "$_ex_sec" "$_iu"
				_errors=$(( _errors + 1 ))
			}
		done
	done

	if [ "$_target_file" != "$_orig_conf_file" ]; then
		rm -rf "$_tmp_val_dir" 2>/dev/null || true
		OCKS_CONF_DIR="$_orig_conf_dir"
		OCKS_CONF_FILE="$_orig_conf_file"
	fi

	if [ "$_conflicts" -gt 0 ]; then
		return "$OCKS_EXIT_CONFLICT_ERROR"
	fi
	if [ "$_errors" -gt 0 ]; then
		return "$OCKS_EXIT_CONFIG_ERROR"
	fi
	return 0
}

# ---------------------------------------------------------------------------
# Backup, Export, Import, Reset & Timed-Confirm Safe Apply / Auto-Rollback
# ---------------------------------------------------------------------------

ocks_config_backup() {
	_tag="${1:-manual}"
	_safe_tag="$(printf '%s' "$_tag" | tr -cd 'A-Za-z0-9_-')"
	[ -z "$_safe_tag" ] && _safe_tag="snapshot"
	ocks_ensure_dirs
	[ -f "$OCKS_CONF_FILE" ] || return 1
	_bfile="${OCKS_BACKUP_DIR}/openclash-killswitch.$(ocks_now_epoch).${_safe_tag}.uci"
	cp "$OCKS_CONF_FILE" "$_bfile" || return 1
	chmod 0600 "$_bfile" 2>/dev/null || true
	cp "$OCKS_CONF_FILE" "${OCKS_BACKUP_DIR}/last_known_good.uci" 2>/dev/null || true
	chmod 0600 "${OCKS_BACKUP_DIR}/last_known_good.uci" 2>/dev/null || true
	ocks_log_info "CONFIG" "已创建配置快照备份: $(basename "$_bfile")"
	printf '%s\n' "$_bfile"
}

ocks_config_export() {
	_redact="${1:-0}"
	[ -f "$OCKS_CONF_FILE" ] || return 1
	if [ "$_redact" = "1" ]; then
		ocks_redact_sensitive "$(cat "$OCKS_CONF_FILE")"
		printf '\n'
	else
		cat "$OCKS_CONF_FILE"
	fi
}

ocks_config_import() {
	_src_file="${1:-}"
	[ -f "$_src_file" ] || {
		ocks_log_error "CONFIG" "配置导入失败：源文件不存在"
		return "$OCKS_EXIT_INVALID_ARGS"
	}
	if ! ocks_config_validate "$_src_file"; then
		ocks_log_error "CONFIG" "拒绝导入：候选配置文件未通过安全与冲突校验"
		return "$OCKS_EXIT_CONFIG_ERROR"
	fi
	ocks_lock_acquire "config" 10 || return "$OCKS_EXIT_INTERNAL_ERROR"
	ocks_config_backup "pre_import" >/dev/null 2>&1 || true
	_tmp_dst="${OCKS_CONF_FILE}.import.$$"
	if cp "$_src_file" "$_tmp_dst" && chmod 0600 "$_tmp_dst" && mv "$_tmp_dst" "$OCKS_CONF_FILE"; then
		ocks_config_migrate >/dev/null 2>&1 || true
		ocks_log_info "CONFIG" "配置已成功原子导入并校验通过"
		ocks_lock_release "config"
		return 0
	fi
	rm -f "$_tmp_dst" 2>/dev/null || true
	ocks_lock_release "config"
	return "$OCKS_EXIT_INTERNAL_ERROR"
}

ocks_config_reset_defaults() {
	_factory="${OCKS_SHARE_DIR}/default.uci"
	if [ ! -f "$_factory" ]; then
		ocks_log_error "CONFIG" "未找到出厂默认配置模板: ${_factory}"
		return 1
	fi
	ocks_config_backup "pre_reset" >/dev/null 2>&1 || true
	cp "$_factory" "$OCKS_CONF_FILE" && chmod 0600 "$OCKS_CONF_FILE"
	ocks_log_warn "CONFIG" "已恢复默认 UCI 配置"
}

# Start a timed confirmation window before keeping a risky configuration change.
# If ocks_config_confirm is not called before deadline, monitor loop or timer rolls back automatically!
ocks_config_begin_confirm_window() {
	_timeout="${1:-}"
	if [ -z "$_timeout" ]; then
		_timeout="$(ocks_uci_get openclash-killswitch global confirm_timeout 60)"
	fi
	ocks_valid_uint "$_timeout" || _timeout=60
	[ "$_timeout" -lt 10 ] && _timeout=10
	ocks_ensure_dirs
	_snap="$(ocks_config_backup "safe_apply" | tail -n 1)"
	_now="$(ocks_now_epoch)"
	_deadline=$(( _now + _timeout ))
	printf '{"active":true,"created_at":%s,"deadline":%s,"timeout":%s,"snapshot":"%s"}\n' \
		"$_now" "$_deadline" "$_timeout" "$(ocks_json_escape "$_snap")" \
		> "$OCKS_PENDING_CONFIRM_FILE"
	chmod 0600 "$OCKS_PENDING_CONFIRM_FILE" 2>/dev/null || true
	ocks_log_warn "CONFIG" "已开启限时安全确认窗口（${_timeout}秒），逾期未确认将自动回滚至安全快照"
}

ocks_config_confirm() {
	if [ -f "$OCKS_PENDING_CONFIRM_FILE" ]; then
		rm -f "$OCKS_PENDING_CONFIRM_FILE" 2>/dev/null || true
		cp "$OCKS_CONF_FILE" "${OCKS_BACKUP_DIR}/last_known_good.uci" 2>/dev/null || true
		ocks_log_info "CONFIG" "用户已确认新配置生效，取消自动回滚计时器"
	fi
	return 0
}

ocks_config_rollback() {
	_snap="${1:-}"
	ocks_lock_acquire "config" 10 || return 1
	if [ -z "$_snap" ] && [ -f "$OCKS_PENDING_CONFIRM_FILE" ]; then
		_snap="$(sed -nE 's/.*"snapshot":"([^"]+)".*/\1/p' "$OCKS_PENDING_CONFIRM_FILE" | head -n 1)"
	fi
	if [ -z "$_snap" ] || [ ! -f "$_snap" ]; then
		_snap="${OCKS_BACKUP_DIR}/last_known_good.uci"
	fi
	if [ ! -f "$_snap" ]; then
		ocks_log_error "CONFIG" "配置回滚失败：不存在可用历史安全快照"
		ocks_lock_release "config"
		return 1
	fi
	cp "$_snap" "${OCKS_CONF_FILE}.rb.$$" && chmod 0600 "${OCKS_CONF_FILE}.rb.$$" && mv "${OCKS_CONF_FILE}.rb.$$" "$OCKS_CONF_FILE"
	rm -f "$OCKS_PENDING_CONFIRM_FILE" 2>/dev/null || true
	ocks_log_warn "CONFIG" "已执行原子回滚至安全配置快照: $(basename "$_snap")（保持 Fail-Closed 保护）"
	ocks_lock_release "config"
	return 0
}

ocks_config_check_pending_rollback() {
	[ -f "$OCKS_PENDING_CONFIRM_FILE" ] || return 1
	_deadline="$(sed -nE 's/.*"deadline":([0-9]+).*/\1/p' "$OCKS_PENDING_CONFIRM_FILE" | head -n 1)"
	ocks_valid_uint "$_deadline" || return 1
	_now="$(ocks_now_epoch)"
	if [ "$_now" -ge "$_deadline" ]; then
		ocks_log_error "CONFIG" "限时配置确认超时（deadline=${_deadline}），触发自动安全回滚！"
		ocks_config_rollback ""
		return 0
	fi
	return 1
}
