#!/bin/sh
# shellcheck shell=sh
# OpenClash Kill Switch - Safe Manual Installer, Upgrader & Rollback Script
# Never modifies OpenClash files; backs up existing config/files before upgrade; validates before enabling.

set -eu

SCRIPT_DIR="$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)"
PROJECT_ROOT="$(CDPATH='' cd -- "${SCRIPT_DIR}/.." && pwd)"

DEST_ROOT="${OCKS_ROOT:-}"
DRY_RUN=0
DO_ROLLBACK=0

while [ "$#" -gt 0 ]; do
	case "$1" in
		--root)      shift; DEST_ROOT="${1:-}" ;;
		--dry-run)   DRY_RUN=1 ;;
		--rollback)  DO_ROLLBACK=1 ;;
		--upgrade)   ;;
		--help|-h)
			printf '用法: %s [--root <dir>] [--upgrade] [--rollback] [--dry-run]\n' "$0"
			exit 0
			;;
		*)
			printf '未知参数: %s\n' "$1" >&2
			exit 2
			;;
	esac
	shift
done

ROLLBACK_ARCHIVE="${DEST_ROOT}/etc/openclash-killswitch/backups/pre_install_bundle.tar.gz"

if [ "$DO_ROLLBACK" -eq 1 ]; then
	if [ ! -f "$ROLLBACK_ARCHIVE" ]; then
		printf 'ERROR: 未找到可回滚的安装前备份包: %s\n' "$ROLLBACK_ARCHIVE" >&2
		exit 1
	fi
	printf '正在从备份包恢复上一版本文件与配置...\n'
	tar -xzf "$ROLLBACK_ARCHIVE" -C "${DEST_ROOT:-/}"
	if [ -z "$DEST_ROOT" ] && [ -x /usr/bin/openclash-killswitch ]; then
		/usr/bin/openclash-killswitch reload || true
	fi
	printf '版本与配置回滚完成。\n'
	exit 0
fi

# 1. Run preflight doctor check
OCKS_ROOT="$DEST_ROOT" sh "${SCRIPT_DIR}/doctor.sh"

if [ "$DRY_RUN" -eq 1 ]; then
	printf '[DRY-RUN] 预检通过，未向目标目录写入文件。\n'
	exit 0
fi

# 2. Backup existing installation if upgrading
if [ -f "${DEST_ROOT}/etc/config/openclash-killswitch" ] || [ -f "${DEST_ROOT}/usr/bin/openclash-killswitch" ]; then
	printf '检测到已安装版本，正在备份当前配置与程序以便随时回滚...\n'
	mkdir -p "${DEST_ROOT}/etc/openclash-killswitch/backups"
	chmod 0700 "${DEST_ROOT}/etc/openclash-killswitch/backups"
	cp -f "${DEST_ROOT}/etc/config/openclash-killswitch" "${DEST_ROOT}/etc/openclash-killswitch/backups/pre_upgrade.uci" 2>/dev/null || true
	(
		cd "${DEST_ROOT:-/}"
		_paths=""
		for _p in etc/config/openclash-killswitch etc/init.d/openclash-killswitch usr/bin/openclash-killswitch usr/lib/openclash-killswitch usr/libexec/rpcd/openclash-killswitch usr/share/openclash-killswitch www/luci-static/resources/view/openclash-killswitch www/luci-static/resources/openclash-killswitch; do
			[ -e "$_p" ] && _paths="$_paths $_p"
		done
		# shellcheck disable=SC2086
		[ -n "$_paths" ] && tar -czf "$ROLLBACK_ARCHIVE" $_paths 2>/dev/null || true
	)
fi

# 3. Copy files preserving existing user `/etc/config/openclash-killswitch` on upgrade!
EXISTING_CFG=""
if [ -f "${DEST_ROOT}/etc/config/openclash-killswitch" ]; then
	EXISTING_CFG="$(mktemp)"
	cp -f "${DEST_ROOT}/etc/config/openclash-killswitch" "$EXISTING_CFG"
fi

mkdir -p "${DEST_ROOT}/www" "${DEST_ROOT}/etc" "${DEST_ROOT}/usr"
cp -R "${PROJECT_ROOT}/root/"* "${DEST_ROOT}/"
cp -R "${PROJECT_ROOT}/htdocs/"* "${DEST_ROOT}/www/"

if [ -n "$EXISTING_CFG" ] && [ -f "$EXISTING_CFG" ]; then
	cp -f "$EXISTING_CFG" "${DEST_ROOT}/etc/config/openclash-killswitch"
	rm -f "$EXISTING_CFG"
	printf '升级保护：已完整保留用户现有 /etc/config/openclash-killswitch 配置。\n'
fi

# 4. Enforce strict permissions
chmod 0600 "${DEST_ROOT}/etc/config/openclash-killswitch"
chmod 0755 "${DEST_ROOT}/etc/init.d/openclash-killswitch"
chmod 0755 "${DEST_ROOT}/etc/hotplug.d/iface/15-openclash-killswitch"
chmod 0755 "${DEST_ROOT}/etc/uci-defaults/99-openclash-killswitch"
chmod 0755 "${DEST_ROOT}/usr/bin/openclash-killswitch"
chmod 0755 "${DEST_ROOT}/usr/libexec/rpcd/openclash-killswitch"
chmod 0755 "${DEST_ROOT}/usr/lib/openclash-killswitch/"*.sh
chmod 0755 "${DEST_ROOT}/usr/share/openclash-killswitch/firewall.include"

# 5. Migrate schema & run conflict check
if [ -z "$DEST_ROOT" ]; then
	/etc/uci-defaults/99-openclash-killswitch && rm -f /etc/uci-defaults/99-openclash-killswitch
else
	OCKS_ROOT="$DEST_ROOT" /bin/sh "${DEST_ROOT}/usr/bin/openclash-killswitch" check --validate >/dev/null
fi

printf '安装成功：luci-app-openclash-killswitch 已安全部署。\n'
