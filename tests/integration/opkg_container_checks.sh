#!/bin/sh
# shellcheck shell=sh
# Runs INSIDE a stock OpenWrt rootfs container (see test_opkg_offline_install.sh).

PASS=0
FAIL=0
ok() { PASS=$((PASS + 1)); printf 'PASS: %s\n' "$1"; }
ng() { FAIL=$((FAIL + 1)); printf 'FAIL: %s\n' "$1"; }

mkdir -p /var/lock /var/run /tmp/lock

for b in jq conntrack; do
	command -v "$b" >/dev/null 2>&1 && ng "precondition: $b must NOT be installed" || ok "precondition: $b absent"
done
[ -d /var/opkg-lists ] && [ -n "$(ls -A /var/opkg-lists 2>/dev/null)" ] && ng "precondition: opkg lists must be empty" || ok "precondition: no opkg feed lists (offline)"

# 1. Offline install exactly like iStoreOS is-opkg
if opkg install /tmp/is-root/tmp/pkg.ipk >/tmp/opkg.out 2>&1; then
	ok "offline opkg install succeeded"
else
	ng "offline opkg install failed"; cat /tmp/opkg.out
fi
grep -q 'incompatible with the architectures' /tmp/opkg.out && ng "architecture error present" || ok "no architecture error"
opkg list-installed | grep -q '^luci-app-openclash-killswitch ' && ok "package registered in opkg status" || ng "package not registered"

L=/usr/lib/openclash-killswitch
[ -f "$L/json-helper.uc" ] && ok "json-helper.uc installed" || ng "json-helper.uc missing"
for f in "$L"/*.sh /usr/bin/openclash-killswitch /usr/libexec/rpcd/openclash-killswitch /etc/init.d/openclash-killswitch; do
	sh -n "$f" || ng "BusyBox ash syntax: $f"
done
ok "BusyBox ash syntax check of all scripts"

export OCKS_RUN_DIR=/tmp/ocks-test
mkdir -p "$OCKS_RUN_DIR/compiled"
# shellcheck disable=SC1091
. "$L/core.sh"

# 2. Template extraction via jsonfilter
_d="$(ocks_json_tpl_values /usr/share/openclash-killswitch/templates/presets.json claude domains | head -1)"
[ "$_d" = "claude.ai" ] && ok "preset template domains via jsonfilter" || ng "preset template domains ($_d)"
_c="$(ocks_json_tpl_values /usr/share/openclash-killswitch/templates/presets.json claude cidrs_v4)"
[ "$_c" = "160.79.104.0/23" ] && ok "preset template cidrs_v4 via jsonfilter" || ng "preset cidrs ($_c)"
ocks_json_tpl_values /usr/share/openclash-killswitch/templates/presets.json "x'];bad" domains >/dev/null 2>&1 && ng "injection id accepted" || ok "invalid template id rejected"

# 3. JSON validation
printf '{"templates":[]}' > /tmp/good.json; printf '{bad' > /tmp/bad.json
ocks_json_valid /tmp/good.json && ok "valid JSON accepted" || ng "valid JSON rejected"
ocks_json_valid /tmp/bad.json && ng "invalid JSON accepted" || ok "invalid JSON rejected"

# 4. ucode helper: Mihomo node status (ucode ships with OpenWrt 22.03+; 21.02 falls back to optional jq)
if ! command -v ucode >/dev/null 2>&1; then
	printf 'SKIP: ucode not available on this release (OpenWrt 21.02) - Mihomo API node/DIRECT audit needs optional jq; firewall layers unaffected\n'
else
cat > /tmp/ver.json <<'EOF'
{"meta":true,"version":"v1.19.0"}
EOF
cat > /tmp/prox.json <<'EOF'
{"proxies":{"GLOBAL":{"type":"Selector","now":"🚀 节点选择"},"🚀 节点选择":{"type":"Selector","now":"Auto"},"Auto":{"type":"URLTest","now":"HK-01"},"HK-01":{"type":"Vmess"}}}
EOF
_n="$(OCKS_JH_CMD=node OCKS_JH_VER=/tmp/ver.json OCKS_JH_PROXIES=/tmp/prox.json OCKS_JH_PG='🚀 节点选择' OCKS_JH_PM=rule ucode "$L/json-helper.uc")"
printf '%s\n' "$_n" | grep -qx 'mihomo_version=v1.19.0' && printf '%s\n' "$_n" | grep -qx 'active_node=Auto' && printf '%s\n' "$_n" | grep -qx 'leaf_node=HK-01' \
	&& ok "ucode node status parse (unicode group name)" || { ng "ucode node status"; printf '%s\n' "$_n"; }

# 5. ucode helper: DIRECT connection audit
printf '192.168.1.100\n' > /tmp/prot.list
cat > /tmp/conns.json <<'EOF'
{"connections":[
 {"id":"aaaa-1","metadata":{"sourceIP":"192.168.1.100","destinationIP":"1.1.1.1","host":"leak.example"},"chains":["DIRECT"]},
 {"id":"bbbb-2","metadata":{"sourceIP":"192.168.1.100","destinationIP":"8.8.8.8","host":"ok.example"},"chains":["HK-01","Auto"]},
 {"id":"cccc-3","metadata":{"sourceIP":"192.168.1.100","destinationIP":"192.168.1.5","host":""},"chains":["DIRECT"]},
 {"id":"dddd-4","metadata":{"sourceIP":"192.168.1.200","destinationIP":"1.1.1.1","host":"x"},"chains":["DIRECT"]}
]}
EOF
_l="$(OCKS_JH_CMD=direct OCKS_JH_CONNS=/tmp/conns.json OCKS_JH_PROT=/tmp/prot.list ucode "$L/json-helper.uc")"
[ "$_l" = "$(printf 'aaaa-1\t192.168.1.100\tleak.example')" ] && ok "ucode DIRECT leak audit" || { ng "ucode DIRECT leak audit"; printf '%s\n' "$_l"; }
fi

# 6. CSV export without jq
# shellcheck disable=SC1091
. "$L/logging.sh"; . "$L/config.sh" 2>/dev/null; . "$L/state-machine.sh"
OCKS_HISTORY_FILE=/tmp/hist.jsonl
printf '%s\n' '{"ts":"2026-01-01T00:00:00Z","epoch":1,"type":"block","state":"BLOCKED","latency_ms":0,"duration_sec":5,"exit_ipv4":"","reason":"probe \"x\" failed"}' > "$OCKS_HISTORY_FILE"
_csv="$(ocks_stats_export_csv | tail -1)"
[ "$_csv" = '"2026-01-01T00:00:00Z","1","block","BLOCKED","0","5","","probe ""x"" failed"' ] && ok "CSV export without jq" || { ng "CSV export"; printf '%s\n' "$_csv"; }

# 7. rpcd plugin contract
/usr/libexec/rpcd/openclash-killswitch list | jsonfilter -e '@.get_dashboard' >/dev/null && ok "rpcd list returns valid JSON" || ng "rpcd list"

# 8. Clean removal (BUG-014: teardown <-> init.d stop must not recurse). Watchdog 30s.
( opkg remove luci-app-openclash-killswitch >/tmp/rm.out 2>&1; echo "$?" > /tmp/rm.rc ) &
_i=0
while [ ! -f /tmp/rm.rc ] && [ "$_i" -lt 30 ]; do sleep 1; _i=$((_i + 1)); done
if [ -f /tmp/rm.rc ] && [ "$(cat /tmp/rm.rc)" = "0" ]; then
	ok "opkg remove succeeded in ${_i}s (no teardown recursion)"
else
	ng "opkg remove hung or failed (teardown recursion?)"; ps w | grep -c 'openclash-killswitch' ; cat /tmp/rm.out
	kill -9 -1 2>/dev/null
fi
_procs="$(ps w | grep -v grep | grep -c 'openclash-killswitch')"
[ "$_procs" -eq 0 ] && ok "no leftover plugin processes" || ng "leftover plugin processes: $_procs"

printf '\n=== opkg offline install: %d passed, %d failed ===\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
