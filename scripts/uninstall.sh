#!/bin/sh
# shellcheck shell=sh
# OpenClash Kill Switch - Safe Uninstaller
# Warns clearly before lifting network protection; never touches OpenClash files or unrelated firewall rules.

set -eu

DEST_ROOT="${OCKS_ROOT:-}"
PURGE_CONFIG=0
ASSUME_YES=0

while [ "$#" -gt 0 ]; do
	case "$1" in
		--root)         shift; DEST_ROOT="${1:-}" ;;
		--purge-config) PURGE_CONFIG=1 ;;
		--keep-config)  PURGE_CONFIG=0 ;;
		--yes|-y)       ASSUME_YES=1 ;;
		--help|-h)
			printf '用法: %s [--root <dir>] [--keep-config | --purge-config] [--yes]\n' "$0"
			exit 0
			;;
		*)
			printf '未知参数: %s\n' "$1" >&2
			exit 2
			;;
	esac
	shift
done

printf '=================================================================\n'
printf '安全警告：卸载 OpenClash Kill Switch 将移除防直连基础保护与熔断规则！\n'
printf '卸载后，当 OpenClash 故障或停止时，受保护设备将可能直接连接互联网。\n'
printf '本操作不会删除任何 OpenClash 配置文件或无关防火墙规则。\n'
printf '=================================================================\n'

if [ "$ASSUME_YES" -ne 1 ]; then
	printf '是否确认继续卸载并解除防泄漏保护？请输入 [yes/N]: '
	read -r ans
	if [ "$ans" != "yes" ]; then
		printf '已取消卸载，网络保护保持不变。\n'
		exit 0
	fi
fi

# 1. Stop daemon & remove ONLY our firewall table/chains/sets/includes
if [ -z "$DEST_ROOT" ]; then
	[ -x /etc/init.d/openclash-killswitch ] && /etc/init.d/openclash-killswitch disable 2>/dev/null || true
	[ -x /etc/init.d/openclash-killswitch ] && /etc/init.d/openclash-killswitch stop 2>/dev/null || true
	[ -x /usr/bin/openclash-killswitch ] && /usr/bin/openclash-killswitch teardown --confirm-unprotected >/dev/null 2>&1 || true
	if command -v uci >/dev/null 2>&1; then
		uci -q delete firewall.openclash_killswitch 2>/dev/null || true
		uci -q commit firewall 2>/dev/null || true
		uci -q delete ucitrack.@openclash-killswitch[-1] 2>/dev/null || true
		uci -q commit ucitrack 2>/dev/null || true
	fi
fi

# 2. Remove plugin files cleanly
rm -f  "${DEST_ROOT}/etc/init.d/openclash-killswitch" \
       "${DEST_ROOT}/etc/hotplug.d/iface/15-openclash-killswitch" \
       "${DEST_ROOT}/etc/uci-defaults/99-openclash-killswitch" \
       "${DEST_ROOT}/usr/bin/openclash-killswitch" \
       "${DEST_ROOT}/usr/libexec/rpcd/openclash-killswitch" \
       "${DEST_ROOT}/usr/share/luci/menu.d/luci-app-openclash-killswitch.json" \
       "${DEST_ROOT}/usr/share/rpcd/acl.d/luci-app-openclash-killswitch.json" \
       "${DEST_ROOT}/usr/share/nftables.d/ruleset-post/99-openclash-killswitch.nft" \
       "${DEST_ROOT}/tmp/dnsmasq.d/dnsmasq_openclash_killswitch.conf" 2>/dev/null || true

rm -rf "${DEST_ROOT}/usr/lib/openclash-killswitch" \
       "${DEST_ROOT}/usr/share/openclash-killswitch" \
       "${DEST_ROOT}/www/luci-static/resources/view/openclash-killswitch" \
       "${DEST_ROOT}/www/luci-static/resources/openclash-killswitch" \
       "${DEST_ROOT}/var/etc/openclash-killswitch" \
       "${DEST_ROOT}/tmp/openclash-killswitch" 2>/dev/null || true

if [ "$PURGE_CONFIG" -eq 1 ]; then
	rm -f "${DEST_ROOT}/etc/config/openclash-killswitch" 2>/dev/null || true
	rm -rf "${DEST_ROOT}/etc/openclash-killswitch" 2>/dev/null || true
	printf '已删除用户配置文件 /etc/config/openclash-killswitch。\n'
else
	printf '已保留用户配置文件 %s/etc/config/openclash-killswitch（如需彻底清除可使用 --purge-config）。\n' "$DEST_ROOT"
fi

if [ -z "$DEST_ROOT" ]; then
	rm -rf /tmp/luci-indexcache* /tmp/luci-modulecache 2>/dev/null || true
	[ -x /etc/init.d/rpcd ] && /etc/init.d/rpcd reload 2>/dev/null || true
fi

printf '卸载完成。\n'
