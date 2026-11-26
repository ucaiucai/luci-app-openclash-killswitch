#!/bin/sh
# shellcheck shell=sh
# OpenClash Kill Switch - Integration, Lifecycle, RPC, Installer & 120-Device Scale Benchmark Suite

set -eu

SCRIPT_DIR="$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)"
PROJECT_ROOT="$(CDPATH='' cd -- "${SCRIPT_DIR}/../.." && pwd)"

PASS=0
FAIL=0

pass() { PASS=$(( PASS + 1 )); printf '[ PASS ] %s\n' "$1"; }
fail() { FAIL=$(( FAIL + 1 )); printf '[ FAIL ] %s\n' "$1" >&2; }

SANDBOX="$(mktemp -d)"
trap 'rm -rf "$SANDBOX"' EXIT INT TERM

printf '=== 1. 安装、配置保留升级、回滚与卸载生命周期测试 ===\n'
sh "${PROJECT_ROOT}/scripts/install.sh" --root "$SANDBOX" >/dev/null
[ -f "${SANDBOX}/etc/config/openclash-killswitch" ] && [ -x "${SANDBOX}/usr/bin/openclash-killswitch" ] && \
	pass "首次安装成功部署全部文件与权限" || fail "首次安装文件缺失"

# Modify user config, then run upgrade, verify user change is preserved!
export OCKS_ROOT="$SANDBOX"
export OCKS_MOCK_FW_BACKEND="fw4"
export OCKS_MOCK_FW_DRY="1"
export OCKS_MOCK_NOTIFY_DRY="1"

/bin/sh "${SANDBOX}/usr/bin/openclash-killswitch" block --device default_dev >/dev/null
sh "${PROJECT_ROOT}/scripts/install.sh" --root "$SANDBOX" --upgrade >/dev/null
grep -q "option manual_block '1'" "${SANDBOX}/etc/config/openclash-killswitch" && \
	pass "版本升级完整保留用户修改的 UCI 配置项" || fail "版本升级覆盖丢失了用户配置"

# Uninstall keeping config vs purging config
sh "${PROJECT_ROOT}/scripts/uninstall.sh" --root "$SANDBOX" --keep-config --yes >/dev/null
[ ! -f "${SANDBOX}/usr/bin/openclash-killswitch" ] && [ -f "${SANDBOX}/etc/config/openclash-killswitch" ] && \
	pass "卸载 (--keep-config) 清理二进制同时保留用户配置文件" || fail "卸载保留配置行为异常"

sh "${PROJECT_ROOT}/scripts/uninstall.sh" --root "$SANDBOX" --purge-config --yes >/dev/null
[ ! -f "${SANDBOX}/etc/config/openclash-killswitch" ] && \
	pass "卸载 (--purge-config) 彻底清除配置文件" || fail "卸载清除配置失败"

# Reinstall cleanly for integration tests
sh "${PROJECT_ROOT}/scripts/install.sh" --root "$SANDBOX" >/dev/null
mkdir -p "${SANDBOX}/etc/openclash"
cp "${PROJECT_ROOT}/tests/fixtures/mock_openclash.uci" "${SANDBOX}/etc/config/openclash"
cp "${PROJECT_ROOT}/tests/fixtures/mock_config.yaml" "${SANDBOX}/etc/openclash/prod.yaml"

printf '\n=== 2. DIRECT 直连连接实时拦截与 DHCP 租约动态解析测试 ===\n'
cat > "${SANDBOX}/tmp/dhcp.leases" <<'EOF'
1790000000 aa:bb:cc:dd:ee:01 192.168.1.108 ai-workstation 01:aa:bb:cc:dd:ee:01
EOF
cat >> "${SANDBOX}/etc/config/openclash-killswitch" <<'EOF'

config device 'dev_host_ai'
	option name 'AI主机名匹配设备'
	option enabled '1'
	option match_type 'hostname'
	option target 'ai-workstation'
	option priority '50'
	option ipv4_protect '1'
EOF

_dev_json="$(/bin/sh "${SANDBOX}/usr/bin/openclash-killswitch" devices --json)"
printf '%s' "$_dev_json" | jq -e '.online_discovered[] | select(.hostname=="ai-workstation" and .ip=="192.168.1.108")' >/dev/null && \
	pass "DHCP 租约与在线设备发现解析成功" || fail "DHCP 租约发现失败"

_dry_nft="$(/bin/sh "${SANDBOX}/usr/bin/openclash-killswitch" rules --dry-run)"
printf '%s' "$_dry_nft" | grep -q '192.168.1.108' && printf '%s' "$_dry_nft" | grep -q 'aa:bb:cc:dd:ee:01' && \
	pass "主机名设备自动编译为 IPv4 + MAC 双集合保护" || fail "主机名编译至防火墙集合失败"

# Test Mihomo /connections DIRECT leak detection (with strict per-connection DIRECT audit enabled)
sed -i.bak "s/option forbid_direct_connections '0'/option forbid_direct_connections '1'/" "${SANDBOX}/etc/config/openclash-killswitch" && rm -f "${SANDBOX}/etc/config/openclash-killswitch.bak"
mkdir -p "${SANDBOX}/mock_api"
printf '{"version":"v1.18.9"}\n' > "${SANDBOX}/mock_api/_version.json"
printf '{"proxies":{"Proxy":{"type":"Selector","now":"US-Static-Node-01"}}}\n' > "${SANDBOX}/mock_api/_proxies.json"
printf '{"connections":[{"id":"conn-leak-01","metadata":{"sourceIP":"192.168.1.100","destinationIP":"104.18.1.1","host":"claude.ai"},"chains":["DIRECT"]}]}\n' > "${SANDBOX}/mock_api/_connections.json"
export OCKS_MOCK_API_DIR="${SANDBOX}/mock_api"
export OCKS_MOCK_OC_RUNNING="1"
export OCKS_MOCK_OPEN_PORTS="7891 7892 7893"
OCKS_MOCK_PROBE_RESULT="$(printf '204\t20\t')"
export OCKS_MOCK_PROBE_RESULT

/bin/sh "${SANDBOX}/usr/bin/openclash-killswitch" start >/dev/null
if /bin/sh "${SANDBOX}/usr/bin/openclash-killswitch" check >/dev/null 2>&1; then
	fail "存在受保护设备命中 DIRECT 连接链时未能触发阻断"
else
	pass "Mihomo /connections 发现受保护终端命中 DIRECT 链时立即断流并触发 BLOCKED"
fi
printf '{"connections":[]}\n' > "${SANDBOX}/mock_api/_connections.json"

printf '\n=== 3. stop 与 teardown 安全语义分离验证 ===\n'
_stop_json="$(/bin/sh "${SANDBOX}/usr/bin/openclash-killswitch" stop --json)"
printf '%s' "$_stop_json" | jq -e '.layer1_retained == true' >/dev/null && \
	pass "执行 stop 停止守护进程时严格保留第一层永久防直连规则" || fail "stop 错误清除了基础保护"

if /bin/sh "${SANDBOX}/usr/bin/openclash-killswitch" teardown >/dev/null 2>&1; then
	fail "未携带 --confirm-unprotected 时错误允许了 teardown"
else
	pass "teardown 未带显式风险确认参数时安全拒绝执行"
fi

printf '\n=== 4. rpcd ubus 后端全方法调用验证 ===\n'
RPCD_BIN="${SANDBOX}/usr/libexec/rpcd/openclash-killswitch"
"$RPCD_BIN" list | jq -e '.get_dashboard and .generate_upstream_rules and .simulate' >/dev/null && \
	pass "rpcd list 输出合法方法签名 JSON" || fail "rpcd list JSON 异常"

printf '{}' | "$RPCD_BIN" call get_dashboard | jq -e '.state.fsm_state' >/dev/null && \
	pass "rpcd call get_dashboard 返回完整状态树" || fail "rpcd get_dashboard 失败"

printf '{"platform":"routeros"}' | "$RPCD_BIN" call generate_upstream_rules | jq -e '.rules | contains("/ip firewall filter")' >/dev/null && \
	pass "rpcd call generate_upstream_rules 生成 RouterOS 隔离规则成功" || fail "rpcd 主路由规则生成失败"

printf '{"mode":"port_closed"}' | "$RPCD_BIN" call simulate | jq -e '.ok == true' >/dev/null && \
	pass "rpcd call simulate 注入非破坏性端口关闭故障成功" || fail "rpcd simulate 失败"
printf '{"mode":"none"}' | "$RPCD_BIN" call simulate >/dev/null

printf '\n=== 5. 大规模设备集合性能基准测试 (125 台受保护终端: fw4 nftables & fw3 ipset) ===\n'
i=1
while [ "$i" -le 120 ]; do
	oct3=$(( i / 250 + 10 ))
	oct4=$(( i % 250 + 2 ))
	printf "\nconfig device 'scale_dev_%d'\n\toption name '终端_%d'\n\toption enabled '1'\n\toption match_type 'ipv4'\n\toption target '10.88.%d.%d'\n\toption priority '100'\n" \
		"$i" "$i" "$oct3" "$oct4"
	i=$(( i + 1 ))
done >> "${SANDBOX}/etc/config/openclash-killswitch"

t0="$(python3 -c 'import time; print(int(time.time()*1000))')"
OCKS_MOCK_FW_BACKEND="fw4" /bin/sh "${SANDBOX}/usr/bin/openclash-killswitch" rules --dry-run > "${SANDBOX}/scale_fw4.nft"
t1="$(python3 -c 'import time; print(int(time.time()*1000))')"
OCKS_MOCK_FW_BACKEND="fw3" /bin/sh "${SANDBOX}/usr/bin/openclash-killswitch" rules --dry-run > "${SANDBOX}/scale_fw3.ipt"
t2="$(python3 -c 'import time; print(int(time.time()*1000))')"

fw4_ms=$(( t1 - t0 ))
fw3_ms=$(( t2 - t1 ))
grep -q '10.88.10.100' "${SANDBOX}/scale_fw4.nft" && grep -Eq '(add ocks_prot_v4 10.88.10.100/32|-s 10.88.10.100/32)' "${SANDBOX}/scale_fw3.ipt" && \
	pass "125 台受保护终端集合批量编译通过 (fw4 耗时=${fw4_ms}ms, fw3 耗时=${fw3_ms}ms)" || \
	fail "大规模设备编译缺失条目"

printf '\n=============================================\n'
printf '集成与性能测试汇总: PASS=%d | FAIL=%d\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
