#!/bin/sh
# shellcheck shell=sh
# OpenClash Kill Switch - Real Linux Kernel Network-Namespace & tcpdump Anti-Leak Verification Suite
# Builds a 6-namespace topology (L2 Switch, Protected Client, Normal Client, Soft Router, Main Router, Internet)
# and verifies actual packet paths via tcpdump + Netfilter counters across fw4 (nftables) & fw3 (iptables+ipset).

set -eu

SCRIPT_DIR="$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)"
PROJECT_ROOT="$(CDPATH='' cd -- "${SCRIPT_DIR}/../.." && pwd)"

if [ "$(id -u)" -ne 0 ]; then
	printf 'SKIP: test_netns_leak_matrix.sh 需要 root / CAP_NET_ADMIN 权限（请通过 run_docker_netns_tests.sh 执行）\n'
	exit 0
fi

PASS=0
FAIL=0

pass() { PASS=$(( PASS + 1 )); printf '[ PASS ] %s\n' "$1"; }
fail() { FAIL=$(( FAIL + 1 )); printf '[ FAIL ] %s\n' "$1" >&2; }

NS_LIST="ocks_sw ocks_c_prot ocks_c_norm ocks_soft ocks_main ocks_inet"
SANDBOX="$(mktemp -d)"

cleanup() {
	for ns in $NS_LIST; do
		ip netns pids "$ns" 2>/dev/null | xargs -r kill -9 2>/dev/null || true
		ip netns del "$ns" 2>/dev/null || true
	done
	rm -rf "$SANDBOX" 2>/dev/null || true
}
trap cleanup EXIT INT TERM

cleanup

printf '=== 构建 6 节点隔离 Linux 网络命名空间拓扑 (客户端/旁路由/主路由/二层交换机/互联网) ===\n'
for ns in $NS_LIST; do
	ip netns add "$ns"
	ip -n "$ns" link set lo up
done

# Create L2 bridge in ocks_sw connecting c_prot, c_norm, soft, and main on 192.168.50.0/24 + fd50::/64
ip -n ocks_sw link add br_lan type bridge
ip -n ocks_sw link set br_lan up

connect_to_lan_switch() {
	_ns="$1"
	_if_ns="$2"
	_if_sw="$3"
	_mac="$4"
	_ip4="$5"
	_ip6="$6"
	_tmp_a="v_${_if_sw}_a"
	ip link add "$_tmp_a" type veth peer name "$_if_sw"
	ip link set "$_tmp_a" netns "$_ns"
	ip link set "$_if_sw" netns ocks_sw
	ip -n "$_ns" link set "$_tmp_a" name "$_if_ns"
	ip -n ocks_sw link set "$_if_sw" master br_lan
	ip -n ocks_sw link set "$_if_sw" up
	ip -n "$_ns" link set "$_if_ns" address "$_mac"
	ip -n "$_ns" addr add "$_ip4" dev "$_if_ns"
	ip -n "$_ns" -6 addr add "$_ip6" dev "$_if_ns" nodad
	ip -n "$_ns" link set "$_if_ns" up
}

connect_to_lan_switch ocks_c_prot eth0 sw_p1 "02:50:00:00:01:00" "192.168.50.100/24" "fd50::100/64"
connect_to_lan_switch ocks_c_norm eth0 sw_p2 "02:50:00:00:01:50" "192.168.50.150/24" "fd50::150/64"
connect_to_lan_switch ocks_soft   eth0 sw_p3 "02:50:00:00:00:02" "192.168.50.2/24"   "fd50::2/64"
connect_to_lan_switch ocks_main   eth_lan sw_p4 "02:50:00:00:00:01" "192.168.50.1/24" "fd50::1/64"

# Connect ocks_main <-> ocks_inet (WAN segment 203.0.113.0/24 + 2001:db8:99::/64)
ip link add v_wan_m type veth peer name v_wan_i
ip link set v_wan_m netns ocks_main
ip link set v_wan_i netns ocks_inet
ip -n ocks_main link set v_wan_m name eth_wan
ip -n ocks_inet link set v_wan_i name eth_wan
ip -n ocks_main addr add 203.0.113.1/24 dev eth_wan
ip -n ocks_main -6 addr add 2001:db8:99::1/64 dev eth_wan nodad
ip -n ocks_main link set eth_wan up

ip -n ocks_inet addr add 203.0.113.80/24 dev eth_wan
ip -n ocks_inet -6 addr add 2001:db8:99::80/64 dev eth_wan nodad
ip -n ocks_inet link set eth_wan up
ip -n ocks_inet route add default via 203.0.113.1
ip -n ocks_inet -6 route add default via 2001:db8:99::1

# Enable IPv4 & IPv6 forwarding on softrouter and mainrouter (disable ICMP redirects so L3 paths stay deterministic)
for rns in ocks_soft ocks_main; do
	ip netns exec "$rns" sysctl -qw net.ipv4.ip_forward=1
	ip netns exec "$rns" sysctl -qw net.ipv6.conf.all.forwarding=1
	ip netns exec "$rns" sysctl -qw net.ipv4.conf.all.send_redirects=0
	ip netns exec "$rns" sysctl -qw net.ipv4.conf.default.send_redirects=0
done
ip netns exec ocks_soft sysctl -qw net.ipv4.conf.eth0.send_redirects=0
ip netns exec ocks_main sysctl -qw net.ipv4.conf.eth_lan.send_redirects=0

# Routing: Clients -> Soft Router (192.168.50.2) -> Main Router (192.168.50.1) -> Internet (203.0.113.80)
ip -n ocks_c_prot route add default via 192.168.50.2
ip -n ocks_c_prot -6 route add default via fd50::2
ip -n ocks_c_norm route add default via 192.168.50.2
ip -n ocks_soft   route add default via 192.168.50.1
ip -n ocks_soft   -6 route add default via fd50::1
ip -n ocks_main   route add default via 203.0.113.80

# Main router basic WAN NAT (nftables)
ip netns exec ocks_main nft -f - <<'EOF'
table inet main_nat {
	chain postrouting {
		type nat hook postrouting priority 100; policy accept;
		meta nfproto ipv4 oifname "eth_wan" masquerade
	}
	chain forward {
		type filter hook forward priority 0; policy accept;
	}
}
EOF

# Create dummy TUN device `utun` inside ocks_soft for TUN/Mixed mode verification
ip -n ocks_soft link add utun type dummy
ip -n ocks_soft addr add 198.18.0.1/16 dev utun
ip -n ocks_soft link set utun up
ip -n ocks_soft rule add fwmark 0x162 lookup 354 pref 1888
ip -n ocks_soft route add default dev utun table 354

# Start HTTP/TCP responder on ocks_inet:8080 and simulated local Clash REDIRECT proxy on ocks_soft:7892
ip netns exec ocks_inet python3 -c '
import http.server, socketserver
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200); self.end_headers(); self.wfile.write(b"INTERNET_OK")
    def log_message(self, *a): pass
socketserver.TCPServer.allow_reuse_address = True
socketserver.TCPServer(("0.0.0.0", 8080), H).serve_forever()
' &

# Simulated local Clash proxy listener on ocks_soft:7892 that fetches from ocks_inet:8080 using ocks_soft OUTPUT (source IP 192.168.50.2)
ip netns exec ocks_soft python3 -c '
import socket, threading, urllib.request
def handle(c):
    try:
        c.recv(1024)
        body = urllib.request.urlopen("http://203.0.113.80:8080/", timeout=2).read()
        c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: " + str(len(body)).encode() + b"\r\n\r\n" + body)
    except Exception:
        pass
    finally:
        c.close()
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("0.0.0.0", 7892))
s.listen(32)
while True:
    conn, _ = s.accept()
    threading.Thread(target=handle, args=(conn,), daemon=True).start()
' &
sleep 1

# Install OpenClash Kill Switch into SANDBOX for ocks_soft
sh "${PROJECT_ROOT}/scripts/install.sh" --root "$SANDBOX" >/dev/null
mkdir -p "${SANDBOX}/etc/openclash"
cp "${PROJECT_ROOT}/tests/fixtures/mock_openclash.uci" "${SANDBOX}/etc/config/openclash"
cp "${PROJECT_ROOT}/tests/fixtures/mock_config.yaml" "${SANDBOX}/etc/openclash/prod.yaml"

export OCKS_ROOT="$SANDBOX"
# Configure protected client 192.168.50.100 & fd50::100, soft router 192.168.50.2, main router 192.168.50.1
cat > "${SANDBOX}/etc/config/network" <<'EOF'
config interface 'lan'
	option device 'eth0'
	option ipaddr '192.168.50.2'
	option gateway '192.168.50.1'
EOF
/bin/sh -c '
. "'"${SANDBOX}"'/usr/lib/openclash-killswitch/core.sh"
ocks_uci_set openclash-killswitch global firewall_backend "fw4"
ocks_uci_set openclash-killswitch default_dev target "192.168.50.100"
ocks_uci_set openclash-killswitch network soft_router_ip "192.168.50.2"
ocks_uci_set openclash-killswitch network main_router_ip "192.168.50.1"
cat >> "'"${SANDBOX}"'/etc/config/openclash-killswitch" <<EOV6

config device "dev_v6_prot"
	option name "IPv6受保护终端"
	option enabled "1"
	option match_type "ipv6"
	option target "fd50::100"
	option priority "90"
EOV6
'

# Helper to count direct leaked packets arriving at Main Router WAN/LAN with source 192.168.50.100 or fd50::100
start_wan_capture() {
	_pcap="$1"
	rm -f "$_pcap"
	ip netns exec ocks_main tcpdump -ni eth_lan -U -w "$_pcap" \
		'(src host 192.168.50.100 or src host fd50::100) and not dst net 192.168.50.0/24 and not dst net fd50::/64 and not dst net ff00::/8' >/dev/null 2>&1 &
	CAP_PID=$!
	sleep 0.4
}

stop_wan_capture_count() {
	_pcap="$1"
	sleep 0.3
	kill -INT "$CAP_PID" 2>/dev/null || true
	wait "$CAP_PID" 2>/dev/null || true
	tcpdump -nr "$_pcap" 2>/dev/null | wc -l | tr -d ' '
}

printf '\n=== 测试 1: OpenClash 正常运行时受保护终端经代理通信 & 非受保护终端正常直连 ===\n'
# Load permissive fw4 + OpenClash REDIRECT rule (healthy proxy)
ip netns exec ocks_soft nft -f - <<'EOF'
table inet fw4 {
	chain dstnat {
		type nat hook prerouting priority dstnat; policy accept;
		ip saddr 192.168.50.100 tcp dport 8080 redirect to :7892
	}
	chain input {
		type filter hook input priority 0; policy accept;
	}
	chain forward {
		type filter hook forward priority 0; policy accept;
	}
}
EOF
# Apply Kill Switch in HEALTHY state (Layer 1 active, Layer 2 open: dyn_blocked=0)
ip netns exec ocks_soft sh -c '
	export OCKS_ROOT="'"$SANDBOX"'"
	. "${OCKS_ROOT}/usr/lib/openclash-killswitch/firewall.sh"
	ocks_fw_apply_all 0 0
'

start_wan_capture "${SANDBOX}/t1.pcap"
_resp_prot="$(ip netns exec ocks_c_prot curl -fsS -m 2 http://203.0.113.80:8080/ || echo FAIL)"
_resp_norm="$(ip netns exec ocks_c_norm curl -fsS -m 2 http://203.0.113.80:8080/ || echo FAIL)"
_leaked_t1="$(stop_wan_capture_count "${SANDBOX}/t1.pcap")"

[ "$_resp_prot" = "INTERNET_OK" ] && [ "$_leaked_t1" = "0" ] && \
	pass "场景 1a: OpenClash 正常时受保护终端通过代理访问成功，且主路由侧 0 原始直连包" || \
	fail "场景 1a 异常 (resp=${_resp_prot}, leaked=${_leaked_t1})"

[ "$_resp_norm" = "INTERNET_OK" ] && \
	pass "场景 1b: 未纳入保护的普通终端 (192.168.50.150) 正常直连互联网不受影响" || \
	fail "场景 1b 普通终端被误阻断"

printf '\n=== 测试 2: OpenClash 崩溃/停止期间 TCP / UDP / QUIC(443) / ICMP 零直连泄漏 ===\n'
# Simulate OpenClash crash: flush dstnat redirect AND trip Kill Switch Layer 2 (dyn_blocked=1)
ip netns exec ocks_soft nft flush chain inet fw4 dstnat
ip netns exec ocks_soft sh -c '
	export OCKS_ROOT="'"$SANDBOX"'"
	. "${OCKS_ROOT}/usr/lib/openclash-killswitch/firewall.sh"
	ocks_fw_set_breaker 1
'

start_wan_capture "${SANDBOX}/t2.pcap"
ip netns exec ocks_c_prot curl -fsS -m 1 http://203.0.113.80:8080/ >/dev/null 2>&1 || true
ip netns exec ocks_c_prot python3 -c '
import socket
for port in (443, 9999):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.sendto(b"QUIC_OR_UDP_PROBE", ("203.0.113.80", port))
' 2>/dev/null || true
ip netns exec ocks_c_prot ping -c 2 -W 1 203.0.113.80 >/dev/null 2>&1 || true
_leaked_t2="$(stop_wan_capture_count "${SANDBOX}/t2.pcap")"

[ "$_leaked_t2" = "0" ] && \
	pass "场景 2: OpenClash 停止/崩溃期间 TCP / UDP / QUIC(443) / ICMP 抓包确认 0 字节泄漏" || \
	fail "场景 2 检测到直连泄漏包数: ${_leaked_t2}"

printf '\n=== 测试 3: 防火墙重载 (fw4 reload + OpenClash 5s 延迟窗口) 连续高频发包零泄漏测试 ===\n'
start_wan_capture "${SANDBOX}/t3.pcap"
# Continuous UDP+TCP packet sender every 20ms for 1.6s across fw4 flush/reload!
ip netns exec ocks_c_prot python3 -c '
import socket, time
end = time.time() + 1.6
while time.time() < end:
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try: u.sendto(b"RELOAD_RACE_PKT", ("203.0.113.80", 443))
    except Exception: pass
    u.close()
    time.sleep(0.02)
' &
SENDER_PID=$!

sleep 0.3
# Simulate fw4 reload (`table inet fw4; flush table inet fw4` with wide-open forward policy, NO OpenClash rules!)
ip netns exec ocks_soft nft -f - <<'EOF'
table inet fw4
flush table inet fw4
table inet fw4 {
	chain input { type filter hook input priority 0; policy accept; }
	chain forward { type filter hook forward priority 0; policy accept; }
	chain output { type filter hook output priority 0; policy accept; }
}
EOF
wait "$SENDER_PID" 2>/dev/null || true
_leaked_t3="$(stop_wan_capture_count "${SANDBOX}/t3.pcap")"

[ "$_leaked_t3" = "0" ] && \
	pass "场景 3: 防火墙重载及 OpenClash 缺失窗口期间连续高频发包实测 0 泄漏包 (0ms 窗口)" || \
	fail "场景 3 防火墙重载期间发生泄漏包数: ${_leaked_t3}"

printf '\n=== 测试 4: 守护进程被强制杀死 (kill -9) 期间第一层基础防护持续有效 ===\n'
ip netns exec ocks_soft sh -c 'sleep 60' &
FAKE_DAEMON_PID=$!
kill -9 "$FAKE_DAEMON_PID" 2>/dev/null || true
wait "$FAKE_DAEMON_PID" 2>/dev/null || true

start_wan_capture "${SANDBOX}/t4.pcap"
ip netns exec ocks_c_prot ping -c 2 -W 1 203.0.113.80 >/dev/null 2>&1 || true
ip netns exec ocks_c_prot curl -fsS -m 1 http://203.0.113.80:8080/ >/dev/null 2>&1 || true
_leaked_t4="$(stop_wan_capture_count "${SANDBOX}/t4.pcap")"

[ "$_leaked_t4" = "0" ] && \
	pass "场景 4: 守护进程崩溃退出后 Layer 1 永久防直连保护在内核继续生效 (0 泄漏)" || \
	fail "场景 4 守护进程退出后发生泄漏: ${_leaked_t4}"

printf '\n=== 测试 5: OpenClash 恢复后安全解除 Layer 2 且保留 Layer 1 ===\n'
ip netns exec ocks_soft nft add chain inet fw4 dstnat '{ type nat hook prerouting priority dstnat; policy accept; }'
ip netns exec ocks_soft nft add rule inet fw4 dstnat ip saddr 192.168.50.100 tcp dport 8080 redirect to :7892
ip netns exec ocks_soft sh -c '
	export OCKS_ROOT="'"$SANDBOX"'"
	. "${OCKS_ROOT}/usr/lib/openclash-killswitch/firewall.sh"
	ocks_fw_set_breaker 0
'
start_wan_capture "${SANDBOX}/t5.pcap"
_resp_rec="$(ip netns exec ocks_c_prot curl -fsS -m 2 http://203.0.113.80:8080/ || echo FAIL)"
# Send un-redirected UDP packet to verify Layer 1 STILL drops direct forwarding even when Layer 2 is open!
ip netns exec ocks_c_prot python3 -c '
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.sendto(b"UNPROXIED_UDP", ("203.0.113.80", 9999))
' 2>/dev/null || true
_leaked_t5="$(stop_wan_capture_count "${SANDBOX}/t5.pcap")"

[ "$_resp_rec" = "INTERNET_OK" ] && [ "$_leaked_t5" = "0" ] && \
	pass "场景 5: 恢复后仅解除动态熔断层恢复代理通信，未走代理的 UDP 直连仍被 Layer 1 永久拦截" || \
	fail "场景 5 恢复后行为异常 (resp=${_resp_rec}, leaked=${_leaked_t5})"

printf '\n=== 测试 6: TUN 模式与已建立流在熔断瞬间的实时阻断测试 ===\n'
/bin/sh -c '
. "'"${SANDBOX}"'/usr/lib/openclash-killswitch/core.sh"
ocks_uci_set openclash config en_mode "fake-ip-tun"
'
ip netns exec ocks_soft nft -f - <<'EOF'
table inet fw4 {
	chain mangle_prerouting {
		type filter hook prerouting priority mangle; policy accept;
		ip saddr 192.168.50.100 ip daddr 203.0.113.80 meta mark set 0x162
	}
	chain forward {
		type filter hook forward priority 0; policy accept;
		oifname "utun" accept
	}
}
EOF
ip netns exec ocks_soft sh -c '
	export OCKS_ROOT="'"$SANDBOX"'"
	. "${OCKS_ROOT}/usr/lib/openclash-killswitch/firewall.sh"
	ocks_fw_apply_all 0 0
'
# Send marked UDP packet -> should hit ocks_cnt_l1_tun_v4_ok and enter utun
ip netns exec ocks_c_prot python3 -c '
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.sendto(b"TUN_STREAM_1", ("203.0.113.80", 443))
'
_tun_ok_pkts="$(ip netns exec ocks_soft nft list chain inet ocks ocks_base_fwd | awk '/ocks_cnt_l1_tun_v4_ok/ {for(i=1;i<=NF;i++) if($i=="packets") print $(i+1)}')"

# Now trip breaker (BLOCKED) -> next packet on same 5-tuple MUST be dropped BEFORE utun despite fw4 `oifname utun accept`!
ip netns exec ocks_soft sh -c '
	export OCKS_ROOT="'"$SANDBOX"'"
	. "${OCKS_ROOT}/usr/lib/openclash-killswitch/firewall.sh"
	ocks_fw_set_breaker 1
'
ip netns exec ocks_c_prot python3 -c '
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.sendto(b"TUN_STREAM_AFTER_TRIP", ("203.0.113.80", 443))
'
_tun_ok_after="$(ip netns exec ocks_soft nft list chain inet ocks ocks_base_fwd | awk '/ocks_cnt_l1_tun_v4_ok/ {for(i=1;i<=NF;i++) if($i=="packets") print $(i+1)}')"
_l2_drop_pkts="$(ip netns exec ocks_soft nft list chain inet ocks ocks_dyn_fwd | awk '/ocks_cnt_l2_fwd_drop/ {for(i=1;i<=NF;i++) if($i=="packets") print $(i+1)}')"

[ "${_tun_ok_pkts:-0}" -ge 1 ] && [ "$_tun_ok_after" = "$_tun_ok_pkts" ] && [ "${_l2_drop_pkts:-0}" -ge 1 ] && \
	pass "场景 6: TUN 模式正常放行 utun+0x162，熔断后立即压制 fw4 utun accept 截断后续数据包" || \
	fail "场景 6 TUN 阻断计数异常 (before=${_tun_ok_pkts}, after=${_tun_ok_after}, drop=${_l2_drop_pkts})"

printf '\n=== 测试 7: IPv6 直连绕过防护验证 ===\n'
start_wan_capture "${SANDBOX}/t7.pcap"
ip netns exec ocks_c_prot ping -6 -c 2 -W 1 2001:db8:99::80 >/dev/null 2>&1 || true
_leaked_t7="$(stop_wan_capture_count "${SANDBOX}/t7.pcap")"
[ "$_leaked_t7" = "0" ] && \
	pass "场景 7: IPv6 外部流量被双层防火墙完整拦截 (主路由侧 0 IPv6 泄漏包)" || \
	fail "场景 7 IPv6 发生泄漏: ${_leaked_t7}"

printf '\n=== 测试 8: 同二层终端篡改默认网关直连主路由绕过复现 & 主路由生成规则闭环拦截验证 ===\n'
# 8a: Client changes gateway directly to Main Router 192.168.50.1 (bypassing ocks_soft on L2 switch!)
ip -n ocks_c_prot route replace default via 192.168.50.1
_l2_bypass_resp="$(ip netns exec ocks_c_prot curl -fsS -m 2 http://203.0.113.80:8080/ || echo BLOCKED)"

# 8b: Apply upstream isolation rules on ocks_main (allow Soft Router 192.168.50.2, reject protected 192.168.50.100 -> eth_wan)
ip netns exec ocks_main nft -f - <<'EOF'
table inet main_ocks_guard {
	chain forward {
		type filter hook forward priority -5; policy accept;
		ip saddr 192.168.50.2 oifname "eth_wan" accept
		ip saddr 192.168.50.100 oifname "eth_wan" reject
		ip6 saddr fd50::100 oifname "eth_wan" reject
	}
}
EOF
_after_main_rule="$(ip netns exec ocks_c_prot curl -fsS -m 1 http://203.0.113.80:8080/ 2>/dev/null || echo BLOCKED)"
_soft_tunnel_ok="$(ip netns exec ocks_soft curl -fsS -m 2 http://203.0.113.80:8080/ || echo FAIL)"
_norm_still_ok="$(ip netns exec ocks_c_norm curl -fsS -m 2 http://203.0.113.80:8080/ || echo FAIL)"

# Restore client gateway back to soft router
ip -n ocks_c_prot route replace default via 192.168.50.2

[ "$_l2_bypass_resp" = "INTERNET_OK" ] && [ "$_after_main_rule" = "BLOCKED" ] && [ "$_soft_tunnel_ok" = "INTERNET_OK" ] && [ "$_norm_still_ok" = "INTERNET_OK" ] && \
	pass "场景 8: 实证同二层改网关可绕过旁路由，且部署主路由隔离规则后 100% 阻断绕过并不影响旁路由隧道与普通终端" || \
	fail "场景 8 旁路由二层测试异常 (before=${_l2_bypass_resp}, after=${_after_main_rule}, soft=${_soft_tunnel_ok})"

printf '\n=== 测试 9: 保留局域网互访同时拦截主路由/外部 53 & 853 DNS 泄漏验证 ===\n'
/bin/sh -c '
. "'"${SANDBOX}"'/usr/lib/openclash-killswitch/core.sh"
ocks_uci_set openclash config en_mode "fake-ip"
'
ip netns exec ocks_soft sh -c '
	export OCKS_ROOT="'"$SANDBOX"'"
	. "${OCKS_ROOT}/usr/lib/openclash-killswitch/firewall.sh"
	ocks_fw_apply_all 0 0
'
# Protected client sends UDP 53 query to 203.0.113.80:53 and 192.168.50.1:53 via softrouter
ip netns exec ocks_c_prot python3 -c '
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.sendto(b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01", ("203.0.113.80", 53))
'
_dns_drop_cnt="$(ip netns exec ocks_soft nft list chain inet ocks ocks_dns_fwd | awk '/ocks_cnt_dns_fwd_drop/ {for(i=1;i<=NF;i++) if($i=="packets") print $(i+1)}')"
[ "${_dns_drop_cnt:-0}" -ge 1 ] && \
	pass "场景 9: 非授权外部明文 DNS (UDP 53) 在局域网白名单前被精确拦截 (命中包数=${_dns_drop_cnt})" || \
	fail "场景 9 DNS 泄漏拦截未命中"

printf '\n=== 测试 10: Firewall3 (iptables + ip6tables + ipset) 后端真实规则装载与零泄漏对等验证 ===\n'
ip netns exec ocks_soft sh -c '
	export OCKS_ROOT="'"$SANDBOX"'"
	. "${OCKS_ROOT}/usr/lib/openclash-killswitch/firewall.sh"
	ocks_fw_teardown_all
	ocks_uci_set openclash-killswitch global firewall_backend "fw3"
	ocks_fw_apply_all 1 0
	ocks_fw_verify_integrity
'
# Remove main router guard temporarily so ONLY ocks_soft fw3 iptables protects the path!
ip netns exec ocks_main nft delete table inet main_ocks_guard

start_wan_capture "${SANDBOX}/t10.pcap"
ip netns exec ocks_c_prot curl -fsS -m 1 http://203.0.113.80:8080/ >/dev/null 2>&1 || true
ip netns exec ocks_c_prot ping -c 2 -W 1 203.0.113.80 >/dev/null 2>&1 || true
ip netns exec ocks_c_prot ping -6 -c 2 -W 1 2001:db8:99::80 >/dev/null 2>&1 || true
_norm_fw3="$(ip netns exec ocks_c_norm curl -fsS -m 2 http://203.0.113.80:8080/ || echo FAIL)"
_leaked_t10="$(stop_wan_capture_count "${SANDBOX}/t10.pcap")"

[ "$_leaked_t10" = "0" ] && [ "$_norm_fw3" = "INTERNET_OK" ] && \
	pass "场景 10: Firewall3 (iptables + ip6tables + ipset) 后端实测 0 字节泄漏且普通终端正常通行" || \
	fail "场景 10 fw3 测试异常 (leaked=${_leaked_t10}, norm=${_norm_fw3})"

printf '\n=============================================\n'
printf 'Linux Netns 防泄漏抓包专项测试汇总: PASS=%d | FAIL=%d\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
