#!/bin/sh
# shellcheck shell=sh
# BUG-013 regression: offline `opkg install` of the built .ipk on a stock OpenWrt rootfs
# (no `opkg update`, no jq / conntrack / curl), then exercise jq-free JSON code paths
# with the real OpenWrt ucode / jsonfilter / BusyBox binaries.
# Requires Docker. Usage: tests/integration/test_opkg_offline_install.sh [image]

set -eu

SCRIPT_DIR="$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)"
PROJECT_ROOT="$(CDPATH='' cd -- "${SCRIPT_DIR}/../.." && pwd)"
IMAGE="${1:-openwrt/rootfs:x86-64-23.05.5}"

command -v docker >/dev/null 2>&1 || { echo "SKIP: docker not available"; exit 0; }

IPK="$(find "${PROJECT_ROOT}/dist" -maxdepth 1 -name 'luci-app-openclash-killswitch_*_all.ipk' | sort | tail -1)"
[ -n "$IPK" ] || { echo "FAIL: no .ipk in dist/ (run scripts/build.sh first)"; exit 1; }

docker run --rm --platform linux/amd64 \
	-v "${IPK}:/tmp/is-root/tmp/pkg.ipk:ro" \
	-v "${SCRIPT_DIR}/opkg_container_checks.sh:/checks.sh:ro" \
	"$IMAGE" sh /checks.sh
