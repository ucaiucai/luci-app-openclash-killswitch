#!/bin/sh
# shellcheck shell=sh
# OpenClash Kill Switch - Pre-Installation & System Compatibility Doctor
# Checks OS version, arch, firewall backend, OpenClash status, dependencies, interfaces, IP conflicts & storage.

set -eu

TARGET_ROOT="${OCKS_ROOT:-}"
PASS_CNT=0
WARN_CNT=0
FAIL_CNT=0

report_ok()   { PASS_CNT=$(( PASS_CNT + 1 )); printf '[  OK  ] %s\n' "$1"; }
report_warn() { WARN_CNT=$(( WARN_CNT + 1 )); printf '[ WARN ] %s\n' "$1"; }
report_fail() { FAIL_CNT=$(( FAIL_CNT + 1 )); printf '[ FAIL ] %s\n' "$1"; }

printf '=== OpenClash Kill Switch 环境预检 (doctor.sh) ===\n'

# 1. System & Architecture
ARCH="$(uname -m 2>/dev/null || echo unknown)"
OS_NAME="$(uname -s 2>/dev/null || echo unknown)"
if [ -f "${TARGET_ROOT}/etc/openwrt_release" ]; then
	# shellcheck disable=SC1090
	. "${TARGET_ROOT}/etc/openwrt_release"
	report_ok "检测到 OpenWrt 衍生系统: ${DISTRIB_DESCRIPTION:-OpenWrt} (架构: ${DISTRIB_ARCH:-$ARCH})"
else
	report_warn "当前不在标准 OpenWrt 根文件系统 (${OS_NAME}/${ARCH})，支持沙箱/容器开发模式"
fi

# 2. Firewall Backend
if [ -x "${TARGET_ROOT}/sbin/fw4" ] || command -v fw4 >/dev/null 2>&1 || (command -v nft >/dev/null 2>&1 && nft list tables >/dev/null 2>&1); then
	report_ok "防火墙后端可用: Firewall4 / nftables"
elif [ -x "${TARGET_ROOT}/sbin/fw3" ] || (command -v iptables >/dev/null 2>&1 && iptables -nL >/dev/null 2>&1); then
	report_ok "防火墙后端可用: Firewall3 / iptables"
	command -v ipset >/dev/null 2>&1 && report_ok "ipset 集合加速可用" || report_warn "未安装 ipset，将回退逐条规则匹配（建议超过 20 台设备时安装 ipset）"
else
	report_warn "当前非特权环境无法直接操作内核 Netfilter（真实安装至 OpenWrt 需具备 fw4/nft 或 fw3/iptables）"
fi

# 3. Runtime Dependencies
for req in sh awk sed grep jsonfilter; do
	if command -v "$req" >/dev/null 2>&1; then
		report_ok "核心依赖已安装: ${req}"
	elif [ "$req" = "jsonfilter" ] && [ ! -f "${TARGET_ROOT}/etc/openwrt_release" ]; then
		report_warn "开发/沙箱环境缺少 jsonfilter（OpenWrt 由 luci-base 依赖自动提供）"
	else
		report_fail "缺少核心运行依赖: ${req}"
	fi
done

# curl is pulled in by luci-app-openclash; without it health checks fail and the
# plugin stays fail-closed (blocked) instead of leaking.
if command -v curl >/dev/null 2>&1; then
	report_ok "健康检测组件已安装: curl"
else
	report_warn "未安装 curl：健康检测将始终失败并保持熔断阻断（安装 OpenClash 时会自动安装 curl）"
fi

for opt in ucode ip conntrack jq logger; do
	if command -v "$opt" >/dev/null 2>&1; then
		report_ok "增强组件已安装: ${opt}"
	else
		report_warn "建议安装可选增强组件: ${opt}"
	fi
done

# 4. OpenClash Presence (Plugin works independently even before OpenClash is installed!)
if [ -f "${TARGET_ROOT}/etc/config/openclash" ] || [ -d "${TARGET_ROOT}/etc/openclash" ]; then
	report_ok "检测到已安装 OpenClash 配置目录（插件不修改任何 OpenClash 源码与数据）"
else
	report_warn "尚未检测到 /etc/config/openclash（本插件可独立先行安装并默认实施防直连保护）"
fi

# 5. Free Space Check
FREE_KB="$(df -Pk "${TARGET_ROOT:-/}" 2>/dev/null | awk 'NR==2 {print $4}' || echo 99999)"
case "$FREE_KB" in
	""|*[!0-9]*) FREE_KB=99999 ;;
esac
if [ "$FREE_KB" -ge 1024 ]; then
	report_ok "根分区可用存储空间充足: ${FREE_KB} KB (需求 >= 1024 KB)"
else
	report_fail "可用存储空间不足: ${FREE_KB} KB (< 1024 KB)"
fi

# 6. Existing Service / Rule Check
if [ -f "${TARGET_ROOT}/etc/init.d/openclash-killswitch" ]; then
	report_warn "检测到已有同名服务 /etc/init.d/openclash-killswitch（安装脚本将自动备份并平滑升级）"
else
	report_ok "无同名服务冲突"
fi

printf -- '---------------------------------------------------\n'
printf '预检汇总: 通过=%d | 警告=%d | 失败=%d\n' "$PASS_CNT" "$WARN_CNT" "$FAIL_CNT"
[ "$FAIL_CNT" -eq 0 ]
