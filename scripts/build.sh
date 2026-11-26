#!/bin/sh
# shellcheck shell=sh
# OpenClash Kill Switch - Package Builder (.ipk for OpenWrt 21.02-23.05 & .apk for OpenWrt 24.10+/Snapshot + SHA256)
# Also supports delegating to an OpenWrt SDK when OPENWRT_SDK_DIR is set.

set -eu

SCRIPT_DIR="$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)"
PROJECT_ROOT="$(CDPATH='' cd -- "${SCRIPT_DIR}/.." && pwd)"
DIST_DIR="${PROJECT_ROOT}/dist"

PKG_NAME="luci-app-openclash-killswitch"
PKG_VERSION="$(awk -F ':=' '/^PKG_VERSION:=/ {print $2}' "${PROJECT_ROOT}/Makefile" | tr -d '[:space:]')"
PKG_RELEASE="$(awk -F ':=' '/^PKG_RELEASE:=/ {print $2}' "${PROJECT_ROOT}/Makefile" | tr -d '[:space:]')"
FULL_VER="${PKG_VERSION}-r${PKG_RELEASE}"

mkdir -p "$DIST_DIR"

# Optional mode: full OpenWrt SDK build if OPENWRT_SDK_DIR is provided
if [ -n "${OPENWRT_SDK_DIR:-}" ] && [ -d "${OPENWRT_SDK_DIR}" ]; then
	printf '=== 使用 OpenWrt SDK 编译 (%s) ===\n' "$OPENWRT_SDK_DIR"
	mkdir -p "${OPENWRT_SDK_DIR}/package/${PKG_NAME}"
	cp -R "${PROJECT_ROOT}/Makefile" "${PROJECT_ROOT}/root" "${PROJECT_ROOT}/htdocs" "${PROJECT_ROOT}/po" "${PROJECT_ROOT}/LICENSE" \
		"${OPENWRT_SDK_DIR}/package/${PKG_NAME}/"
	make -C "$OPENWRT_SDK_DIR" "package/${PKG_NAME}/compile" V=s
	find "${OPENWRT_SDK_DIR}/bin" -type f \( -name "${PKG_NAME}*.ipk" -o -name "${PKG_NAME}*.apk" \) -exec cp -f {} "$DIST_DIR/" \;
fi

# Portable reproducible builder for architecture-independent (`PKGARCH:=all`) .ipk and .apk packages
STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE"' EXIT INT TERM

DATA_DIR="${STAGE}/data"
CTRL_DIR="${STAGE}/control"
APK_DIR="${STAGE}/apk_root"
mkdir -p "${DATA_DIR}/www" "$CTRL_DIR" "$APK_DIR"

cp -R "${PROJECT_ROOT}/root/"* "$DATA_DIR/"
cp -R "${PROJECT_ROOT}/htdocs/"* "${DATA_DIR}/www/"

chmod 0600 "${DATA_DIR}/etc/config/openclash-killswitch"
chmod 0755 "${DATA_DIR}/etc/init.d/openclash-killswitch" \
           "${DATA_DIR}/etc/hotplug.d/iface/15-openclash-killswitch" \
           "${DATA_DIR}/etc/uci-defaults/99-openclash-killswitch" \
           "${DATA_DIR}/usr/bin/openclash-killswitch" \
           "${DATA_DIR}/usr/libexec/rpcd/openclash-killswitch" \
           "${DATA_DIR}/usr/share/openclash-killswitch/firewall.include"
chmod 0755 "${DATA_DIR}/usr/lib/openclash-killswitch/"*.sh

INSTALLED_BYTES="$(du -sk "$DATA_DIR" | awk '{print $1 * 1024}')"

cat > "${CTRL_DIR}/control" <<EOF
Package: ${PKG_NAME}
Version: ${FULL_VER}
Depends: libc, luci-base, rpcd
Section: luci
Category: LuCI
Architecture: all
Installed-Size: ${INSTALLED_BYTES}
Maintainer: OpenClash Kill Switch Contributors
License: Apache-2.0
Description: Production-grade two-layer Fail-Closed anti-leak Kill Switch for OpenWrt and OpenClash.
EOF

cat > "${CTRL_DIR}/conffiles" <<'EOF'
/etc/config/openclash-killswitch
EOF

cat > "${CTRL_DIR}/preinst" <<'EOF'
#!/bin/sh
if [ -z "${IPKG_INSTROOT:-}" ] && [ -f /etc/config/openclash-killswitch ]; then
	mkdir -p /etc/openclash-killswitch/backups
	if [ ! -f /etc/openclash-killswitch/backups/pre_upgrade.uci ] || grep -Eq "option[[:space:]]+enabled[[:space:]]+['\"]?1['\"]?" /etc/config/openclash-killswitch 2>/dev/null; then
		cp -f /etc/config/openclash-killswitch /etc/openclash-killswitch/backups/pre_upgrade.uci 2>/dev/null || true
	fi
fi
exit 0
EOF

cat > "${CTRL_DIR}/postinst" <<'EOF'
#!/bin/sh
if [ -z "${IPKG_INSTROOT:-}" ]; then
	if [ -x /etc/uci-defaults/99-openclash-killswitch ]; then
		/etc/uci-defaults/99-openclash-killswitch && rm -f /etc/uci-defaults/99-openclash-killswitch
	fi
	rm -rf /tmp/luci-indexcache* /tmp/luci-modulecache 2>/dev/null || true
	/etc/init.d/rpcd reload 2>/dev/null || true
fi
exit 0
EOF

cat > "${CTRL_DIR}/prerm" <<'EOF'
#!/bin/sh
if [ -z "${IPKG_INSTROOT:-}" ] && [ "${1:-}" != "upgrade" ]; then
	echo "WARNING: Uninstalling luci-app-openclash-killswitch removes Fail-Closed anti-leak protection!" >&2
	[ -x /etc/init.d/openclash-killswitch ] && /etc/init.d/openclash-killswitch stop 2>/dev/null || true
	[ -x /usr/bin/openclash-killswitch ] && /usr/bin/openclash-killswitch teardown --confirm-unprotected >/dev/null 2>&1 || true
fi
exit 0
EOF

cat > "${CTRL_DIR}/postrm" <<'EOF'
#!/bin/sh
if [ -z "${IPKG_INSTROOT:-}" ]; then
	rm -f /usr/share/nftables.d/ruleset-post/99-openclash-killswitch.nft 2>/dev/null || true
	rm -rf /var/etc/openclash-killswitch /tmp/openclash-killswitch 2>/dev/null || true
	rm -rf /tmp/luci-indexcache* /tmp/luci-modulecache 2>/dev/null || true
	/etc/init.d/rpcd reload 2>/dev/null || true
fi
exit 0
EOF

chmod 0755 "${CTRL_DIR}/preinst" "${CTRL_DIR}/postinst" "${CTRL_DIR}/prerm" "${CTRL_DIR}/postrm"

# Helper to pack tar archives with root:root (0:0) ownership across BSD/macOS tar and GNU tar
pack_root_tgz() {
	_src_dir="$1"
	_out_tgz="$2"
	if tar --version 2>/dev/null | grep -qi 'gnu'; then
		COPYFILE_DISABLE=1 tar --numeric-owner --owner=0 --group=0 -C "$_src_dir" -czf "$_out_tgz" .
	else
		COPYFILE_DISABLE=1 tar --uid 0 --gid 0 --uname root --gname root -C "$_src_dir" -czf "$_out_tgz" .
	fi
}

IPK_WORK="${STAGE}/ipk_outer"
mkdir -p "$IPK_WORK"
printf '2.0\n' > "${IPK_WORK}/debian-binary"
pack_root_tgz "$CTRL_DIR" "${IPK_WORK}/control.tar.gz"
pack_root_tgz "$DATA_DIR" "${IPK_WORK}/data.tar.gz"

IPK_FILE="${DIST_DIR}/${PKG_NAME}_${FULL_VER}_all.ipk"
if tar --version 2>/dev/null | grep -qi 'gnu'; then
	COPYFILE_DISABLE=1 tar --numeric-owner --owner=0 --group=0 -C "$IPK_WORK" -czf "$IPK_FILE" ./debian-binary ./control.tar.gz ./data.tar.gz
else
	COPYFILE_DISABLE=1 tar --uid 0 --gid 0 --uname root --gname root -C "$IPK_WORK" -czf "$IPK_FILE" ./debian-binary ./control.tar.gz ./data.tar.gz
fi

# Build .apk package (OpenWrt 24.10+ / APK format)
APK_FILE="${DIST_DIR}/${PKG_NAME}-${FULL_VER}.apk"
cp -R "$DATA_DIR/"* "$APK_DIR/"
cat > "${APK_DIR}/.PKGINFO" <<EOF
pkgname = ${PKG_NAME}
pkgver = ${PKG_VERSION}-r${PKG_RELEASE}
pkgdesc = Production-grade two-layer Fail-Closed anti-leak Kill Switch for OpenWrt and OpenClash
url = https://github.com/openwrt/luci
builddate = $(date +%s)
packager = OpenClash Kill Switch Contributors
size = ${INSTALLED_BYTES}
arch = noarch
license = Apache-2.0
depend = luci-base
depend = rpcd
EOF
pack_root_tgz "$APK_DIR" "$APK_FILE"

# Build clean source distribution tarball
SRC_TAR="${DIST_DIR}/${PKG_NAME}-${PKG_VERSION}-src.tar.gz"
git -C "$PROJECT_ROOT" archive --format=tar.gz --prefix="${PKG_NAME}-${PKG_VERSION}/" -o "$SRC_TAR" HEAD 2>/dev/null || \
	COPYFILE_DISABLE=1 tar --exclude='./.git' --exclude='./dist' -C "$PROJECT_ROOT" -czf "$SRC_TAR" .

# Generate SHA256SUMS
(
	cd "$DIST_DIR"
	if command -v sha256sum >/dev/null 2>&1; then
		sha256sum ./*.ipk ./*.apk ./*-src.tar.gz > SHA256SUMS
	else
		shasum -a 256 ./*.ipk ./*.apk ./*-src.tar.gz > SHA256SUMS
	fi
)

printf '=== 构建完成 ===\n'
ls -lh "$DIST_DIR"
cat "${DIST_DIR}/SHA256SUMS"
