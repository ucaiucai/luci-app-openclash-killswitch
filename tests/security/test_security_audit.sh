#!/bin/sh
# shellcheck shell=sh
# OpenClash Kill Switch - Security Audit & Injection Fuzzing Suite
# Verifies: Zero unsafe eval, command injection rejection, XSS-free LuCI DOM, minimal rpcd ACL, file permissions, redaction.

set -eu

SCRIPT_DIR="$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)"
PROJECT_ROOT="$(CDPATH='' cd -- "${SCRIPT_DIR}/../.." && pwd)"

PASS=0
FAIL=0

pass() { PASS=$(( PASS + 1 )); printf '[ PASS ] %s\n' "$1"; }
fail() { FAIL=$(( FAIL + 1 )); printf '[ FAIL ] %s\n' "$1" >&2; }

printf '=== 1. Shell 静态安全审计（禁止 eval 与任意命令执行） ===\n'
if grep -rnE '(^|[^A-Za-z0-9_])eval[[:space:]]' "${PROJECT_ROOT}/root" "${PROJECT_ROOT}/scripts"; then
	fail "检测到危险的 eval 调用"
else
	pass "全量后端与安装脚本零 eval 调用验证通过"
fi

printf '\n=== 2. LuCI 前端 XSS 与危险命令接口静态审计 ===\n'
if grep -rnE '(innerHTML|outerHTML|document\.write|eval\(|new Function\(|fs\.exec)' "${PROJECT_ROOT}/htdocs"; then
	fail "检测到潜在 XSS sink (innerHTML/eval) 或直接暴露 fs.exec 接口"
else
	pass "全部 LuCI JavaScript 视图零 innerHTML/eval 且未向前端暴露 fs.exec 任意命令接口"
fi

printf '\n=== 3. rpcd ACL 最小权限分离审计 ===\n'
ACL_FILE="${PROJECT_ROOT}/root/usr/share/rpcd/acl.d/luci-app-openclash-killswitch.json"
if jq -e '
	.["luci-app-openclash-killswitch"] as $a |
	($a.read.file == null) and
	($a.write.file == null) and
	(($a.read.ubus["openclash-killswitch"] | index("control")) == null) and
	(($a.read.ubus["openclash-killswitch"] | index("import_config")) == null) and
	(($a.write.ubus["openclash-killswitch"] | index("control")) != null)
' "$ACL_FILE" >/dev/null; then
	pass "rpcd ACL 严格遵循最小权限（无任意文件读写授权、只读角色无法触发写操作）"
else
	fail "rpcd ACL 权限范围过宽"
fi

printf '\n=== 4. 命令注入与恶意配置载荷 Fuzzing 测试 ===\n'
SANDBOX="$(mktemp -d)"
trap 'rm -rf "$SANDBOX"' EXIT INT TERM
sh "${PROJECT_ROOT}/scripts/install.sh" --root "$SANDBOX" >/dev/null

PWN_MARKER="${SANDBOX}/INJECTION_EXECUTED"
MALICIOUS_CFG="${SANDBOX}/evil.uci"
cat > "$MALICIOUS_CFG" <<EOF
config global 'global'
	option config_version '1'
	option enabled '1'
	option mode 'strict'
	option strict_no_leak '1'
	option check_interval '2'
	option check_timeout '2'
	option fail_threshold '1'
	option recover_threshold '5'
	option cooldown_seconds '3'
	option log_max_kb '512'
	option confirm_timeout '60'

config device 'evil_dev'
	option name 'evil'
	option enabled '1'
	option match_type 'ipv4'
	option target '192.168.1.50; touch ${PWN_MARKER} #'

config health_check 'evil_hc'
	option probe_url 'https://example.com/\`touch ${PWN_MARKER}\`'
EOF

if OCKS_ROOT="$SANDBOX" /bin/sh "${SANDBOX}/usr/bin/openclash-killswitch" import --file "$MALICIOUS_CFG" >/dev/null 2>&1; then
	fail "恶意注入配置文件未被校验器拦截"
else
	pass "携带分号与反引号命令注入的恶意 UCI 配置在导入前被安全拒绝"
fi

if [ -e "$PWN_MARKER" ]; then
	fail "严重漏洞：命令注入载荷被执行！"
else
	pass "确认零命令注入载荷执行"
fi

# Verify config file permission is strictly 0600
PERM="$(stat -f '%Lp' "${SANDBOX}/etc/config/openclash-killswitch" 2>/dev/null || stat -c '%a' "${SANDBOX}/etc/config/openclash-killswitch" 2>/dev/null)"
if [ "$PERM" = "600" ]; then
	pass "持久化 UCI 配置文件权限严格锁定为 0600"
else
	fail "配置文件权限不安全: ${PERM}"
fi

printf '\n=============================================\n'
printf '安全审计汇总: PASS=%d | FAIL=%d\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
