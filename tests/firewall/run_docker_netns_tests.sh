#!/bin/sh
# shellcheck shell=sh
# Runs ShellCheck + Real Linux Kernel Netns + nftables/iptables/ipset + tcpdump tests inside an isolated Docker container.

set -eu

SCRIPT_DIR="$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)"
PROJECT_ROOT="$(CDPATH='' cd -- "${SCRIPT_DIR}/../.." && pwd)"

if ! command -v docker >/dev/null 2>&1 || ! docker info >/dev/null 2>&1; then
	printf 'SKIP: Docker 未运行，跳过 Linux 内核容器抓包实测\n'
	exit 0
fi

IMG_TAG="ocks-netns-test:bookworm"
if ! docker image inspect "$IMG_TAG" >/dev/null 2>&1; then
	printf '=== 构建本地隔离 Linux 防火墙测试镜像 (%s) ===\n' "$IMG_TAG"
	docker build -t "$IMG_TAG" - <<'EOF'
FROM debian:bookworm-slim
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
    dash shellcheck jq curl ca-certificates python3 \
    iproute2 iputils-ping nftables iptables ipset conntrack tcpdump procps \
    && rm -rf /var/lib/apt/lists/*
EOF
fi

printf '=== 在隔离 Linux 容器中运行全量 ShellCheck 与 10 大场景 Netns 抓包防泄漏实测 ===\n'
docker run --rm --privileged \
	-e LC_ALL=C.UTF-8 \
	-v "${PROJECT_ROOT}:/workspace:ro" \
	"$IMG_TAG" sh -euc '
	cp -R /workspace /tmp/ocks-work
	cd /tmp/ocks-work

	echo "--- [1/2] ShellCheck 全代码库静态检查 ---"
	sc_count=0
	for f in \
		root/etc/hotplug.d/iface/* \
		root/etc/uci-defaults/* \
		root/usr/bin/openclash-killswitch \
		root/usr/libexec/rpcd/openclash-killswitch \
		root/usr/lib/openclash-killswitch/*.sh \
		root/usr/share/openclash-killswitch/firewall.include \
		scripts/*.sh \
		tests/run_all.sh \
		tests/unit/*.sh \
		tests/integration/*.sh \
		tests/security/*.sh \
		tests/firewall/*.sh; do
		[ -f "$f" ] || continue
		dash -n "$f"
		shellcheck -x -S warning -s sh "$f"
		sc_count=$(( sc_count + 1 ))
	done
	echo "[ PASS ] ShellCheck 零警告通过 (共检查 ${sc_count} 个 POSIX Shell 脚本)"

	echo ""
	echo "--- [2/2] Linux Kernel Netns + nftables/iptables + tcpdump 真实防泄漏抓包矩阵 ---"
	sh ./tests/firewall/test_netns_leak_matrix.sh
'
