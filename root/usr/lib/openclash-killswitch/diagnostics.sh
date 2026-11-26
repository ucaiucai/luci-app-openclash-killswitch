#!/bin/sh
# shellcheck shell=sh
# OpenClash Kill Switch - Bypass Router Security Audit, Main-Router Rule Generator & Fault Simulator
# Copyright (c) 2026 OpenClash Kill Switch Contributors
# Licensed under the Apache License, Version 2.0

[ -n "${_OCKS_DIAG_LOADED:-}" ] && return 0
_OCKS_DIAG_LOADED=1

# shellcheck source=core.sh
. "${OCKS_LIB_DIR:-${OCKS_ROOT:-}/usr/lib/openclash-killswitch}/core.sh"
# shellcheck source=logging.sh
. "${OCKS_LIB_DIR:-${OCKS_ROOT:-}/usr/lib/openclash-killswitch}/logging.sh"
# shellcheck source=config.sh
. "${OCKS_LIB_DIR:-${OCKS_ROOT:-}/usr/lib/openclash-killswitch}/config.sh"
# shellcheck source=network.sh
. "${OCKS_LIB_DIR:-${OCKS_ROOT:-}/usr/lib/openclash-killswitch}/network.sh"
# shellcheck source=devices.sh
. "${OCKS_LIB_DIR:-${OCKS_ROOT:-}/usr/lib/openclash-killswitch}/devices.sh"
# shellcheck source=dns.sh
. "${OCKS_LIB_DIR:-${OCKS_ROOT:-}/usr/lib/openclash-killswitch}/dns.sh"
# shellcheck source=ipv6.sh
. "${OCKS_LIB_DIR:-${OCKS_ROOT:-}/usr/lib/openclash-killswitch}/ipv6.sh"
# shellcheck source=openclash.sh
. "${OCKS_LIB_DIR:-${OCKS_ROOT:-}/usr/lib/openclash-killswitch}/openclash.sh"
# shellcheck source=firewall.sh
. "${OCKS_LIB_DIR:-${OCKS_ROOT:-}/usr/lib/openclash-killswitch}/firewall.sh"
# shellcheck source=health.sh
. "${OCKS_LIB_DIR:-${OCKS_ROOT:-}/usr/lib/openclash-killswitch}/health.sh"

# ---------------------------------------------------------------------------
# Bypass Router 10-Point Security Audit (Section 七)
# ---------------------------------------------------------------------------
ocks_bypass_audit_json() {
	ocks_compile_targets >/dev/null 2>&1 || true
	_topo="$(ocks_detect_topology)"
	_bstate="$(ocks_assess_bypass_protection_state)"
	_net="$(ocks_network_discover)"
	_lan_if="$(printf '%s\n' "$_net" | awk -F= '$1=="lan_ifaces"{print $2}')"
	_wan_if="$(printf '%s\n' "$_net" | awk -F= '$1=="wan_ifaces"{print $2}')"
	_soft_ip="$(printf '%s\n' "$_net" | awk -F= '$1=="soft_router_ip"{print $2}')"
	_main_ip="$(printf '%s\n' "$_net" | awk -F= '$1=="main_router_ip"{print $2}')"
	_main_mac="$(printf '%s\n' "$_net" | awk -F= '$1=="main_router_mac"{print $2}')"

	_dhcp_ignore="0"
	_dhcp_opts=""
	if [ -f "${OCKS_CONF_DIR}/dhcp" ]; then
		_dhcp_ignore="$(ocks_uci_get dhcp lan ignore "0")"
		_dhcp_opts="$(ocks_uci_get_list dhcp lan dhcp_option | tr '\n' ' ')"
	fi

	_send_redir4=0
	_accept_redir4=0
	_accept_redir6=0
	[ -f /proc/sys/net/ipv4/conf/all/send_redirects ] && _send_redir4="$(cat /proc/sys/net/ipv4/conf/all/send_redirects 2>/dev/null || echo 0)"
	[ -f /proc/sys/net/ipv4/conf/all/accept_redirects ] && _accept_redir4="$(cat /proc/sys/net/ipv4/conf/all/accept_redirects 2>/dev/null || echo 0)"
	[ -f /proc/sys/net/ipv6/conf/all/accept_redirects ] && _accept_redir6="$(cat /proc/sys/net/ipv6/conf/all/accept_redirects 2>/dev/null || echo 0)"

	_v6_audit="$(ocks_ipv6_assess_risk)"
	_v6_risk="$(printf '%s\n' "$_v6_audit" | awk -F= '$1=="ipv6_risk"{print $2}')"
	_ra_svc="$(printf '%s\n' "$_v6_audit" | awk -F= '$1=="ra_service"{print $2}')"

	_l2_warning="当前为非单臂同网段拓扑，软路由位于三层转发路径。"
	if [ "$_topo" = "single_nic_bypass" ] || [ "$_topo" = "router_on_a_stick" ]; then
		_l2_warning="重要安全提示：单网口同网段旁路由无法在二层拦截未经过旁路由的流量（如终端手动修改网关为主路由 ${_main_ip:-192.168.1.1}、主路由 DHCP 下发默认网关、或主路由 IPv6 RA 广播）。必须在主路由配置下游受保护终端禁止直连 WAN 规则，或采用独立 VLAN / 双网口物理隔离。"
	fi

	cat <<EOF
{
  "topology": "${_topo}",
  "protection_state": "${_bstate}",
  "soft_router_ip": "$(ocks_json_escape "${_soft_ip:-192.168.1.2}")",
  "main_router_ip": "$(ocks_json_escape "${_main_ip:-192.168.1.1}")",
  "main_router_mac": "$(ocks_json_escape "$_main_mac")",
  "lan_interfaces": "$(ocks_json_escape "$_lan_if")",
  "wan_interfaces": "$(ocks_json_escape "$_wan_if")",
  "dhcp_lan_ignore": "${_dhcp_ignore}",
  "dhcp_options": "$(ocks_json_escape "$_dhcp_opts")",
  "icmp_send_redirects": ${_send_redir4:-0},
  "icmp_accept_redirects": ${_accept_redir4:-0},
  "icmpv6_accept_redirects": ${_accept_redir6:-0},
  "ipv6_ra_service": "${_ra_svc}",
  "ipv6_risk": "${_v6_risk}",
  "l2_boundary_notice": "$(ocks_json_escape "$_l2_warning")"
}
EOF
}

# ---------------------------------------------------------------------------
# Upstream Main-Router Firewall Isolation Rule Generator (Section 七)
# Platforms: openwrt_fw4 | openwrt_fw3 | routeros | pfsense | opnsense | unifi | generic
# Accounts for: Soft Router IP/MAC (allowed proxy tunnel egress), Protected Client IPs/CIDRs/MACs,
# SNAT (`bypass_gateway_compatible`), IPv4 + IPv6 RA/Forward isolation!
# ---------------------------------------------------------------------------
ocks_generate_upstream_rules() {
	_platform="${1:-openwrt_fw4}"
	ocks_compile_targets >/dev/null 2>&1 || true

	_net="$(ocks_network_discover)"
	_soft_ip="$(printf '%s\n' "$_net" | awk -F= '$1=="soft_router_ip"{print $2}')"
	_main_ip="$(printf '%s\n' "$_net" | awk -F= '$1=="main_router_ip"{print $2}')"
	[ -z "$_soft_ip" ] && _soft_ip="192.168.1.2"
	[ -z "$_main_ip" ] && _main_ip="192.168.1.1"

	_prot_ips="$(awk 'NF{printf "%s ", $1}' "${OCKS_COMPILED_DIR}/protected_v4.list" 2>/dev/null | sed 's/ $//')"
	[ -z "$_prot_ips" ] && _prot_ips="192.168.1.100"
	_prot_csv="$(printf '%s' "$_prot_ips" | tr ' ' ',')"
	_prot_macs="$(awk 'NF{printf "%s ", $1}' "${OCKS_COMPILED_DIR}/protected_mac.list" 2>/dev/null | sed 's/ $//')"

	_oc_snat="$(ocks_uci_get openclash config bypass_gateway_compatible "0")"

	printf '# =====================================================================\n'
	printf '# OpenClash Kill Switch - 主路由侧防绕过隔离规则（需人工审查后在主路由执行）\n'
	printf '# 拓扑参数: 主路由=%s | 旁路由(OpenClash)=%s | 受保护终端=%s\n' "$_main_ip" "$_soft_ip" "$_prot_csv"
	if [ "$_oc_snat" = "1" ]; then
		printf '# [注意] 检测到旁路由开启了 bypass_gateway_compatible (SNAT)：\n'
		printf '#   1) 旁路由本插件 Layer 1 已在 SNAT 前丢弃受保护终端的非代理转发流量；\n'
		printf '#   2) 主路由以下规则进一步阻断受保护终端绕过旁路由直接发往主路由的 IPv4/IPv6/MAC 流量。\n'
	fi
	printf '# =====================================================================\n\n'

	case "$_platform" in
		openwrt_fw4)
			cat <<EOF
# [OpenWrt 22.03+ / Firewall4 (nftables) 主路由 UCI 配置命令]
# 作用：1. 放行旁路由 (${_soft_ip}) 自身发起的代理隧道出站连接；
#       2. 严禁受保护终端 (${_prot_csv}) 绕过旁路由从主路由 WAN 直接联网（含 IPv4 与 IPv6）。

uci -q delete firewall.ocks_allow_softrouter
uci set firewall.ocks_allow_softrouter=rule
uci set firewall.ocks_allow_softrouter.name='Allow-OpenClash-Bypass-Router-WAN'
uci set firewall.ocks_allow_softrouter.src='lan'
uci set firewall.ocks_allow_softrouter.dest='wan'
uci set firewall.ocks_allow_softrouter.src_ip='${_soft_ip}'
uci set firewall.ocks_allow_softrouter.proto='all'
uci set firewall.ocks_allow_softrouter.target='ACCEPT'

uci -q delete firewall.ocks_block_clients_v4
uci set firewall.ocks_block_clients_v4=rule
uci set firewall.ocks_block_clients_v4.name='Block-Protected-Clients-Direct-WAN-v4'
uci set firewall.ocks_block_clients_v4.src='lan'
uci set firewall.ocks_block_clients_v4.dest='wan'
uci set firewall.ocks_block_clients_v4.family='ipv4'
EOF
			for _ip in $_prot_ips; do
				printf "uci add_list firewall.ocks_block_clients_v4.src_ip='%s'\n" "$_ip"
			done
			for _mac in $_prot_macs; do
				printf "uci add_list firewall.ocks_block_clients_v4.src_mac='%s'\n" "$_mac"
			done
			cat <<EOF
uci set firewall.ocks_block_clients_v4.proto='all'
uci set firewall.ocks_block_clients_v4.target='REJECT'

uci -q delete firewall.ocks_block_clients_v6
uci set firewall.ocks_block_clients_v6=rule
uci set firewall.ocks_block_clients_v6.name='Block-Protected-Clients-Direct-WAN-v6'
uci set firewall.ocks_block_clients_v6.src='lan'
uci set firewall.ocks_block_clients_v6.dest='wan'
uci set firewall.ocks_block_clients_v6.family='ipv6'
uci set firewall.ocks_block_clients_v6.proto='all'
uci set firewall.ocks_block_clients_v6.target='REJECT'

# 关闭主路由 LAN 口 ICMP Redirect，防止主路由诱导终端绕过旁路由：
echo 0 > /proc/sys/net/ipv4/conf/all/send_redirects
echo 0 > /proc/sys/net/ipv4/conf/br-lan/send_redirects 2>/dev/null || true

uci commit firewall
/etc/init.d/firewall reload
EOF
			;;
		openwrt_fw3)
			cat <<EOF
# [OpenWrt 21.02 / Firewall3 (iptables) 主路由自定义防火墙规则 (/etc/firewall.user)]
iptables -I forwarding_lan_rule 1 -s ${_soft_ip} -j ACCEPT -m comment --comment "OCKS: Allow Soft Router"
EOF
			for _ip in $_prot_ips; do
				printf 'iptables -A forwarding_lan_rule -s %s -j REJECT -m comment --comment "OCKS: Block Direct Bypass"\n' "$_ip"
			done
			for _mac in $_prot_macs; do
				printf 'iptables -A forwarding_lan_rule -m mac --mac-source %s -j REJECT -m comment --comment "OCKS: Block MAC Direct"\n' "$_mac"
				printf 'ip6tables -I forwarding_lan_rule 1 -m mac --mac-source %s -j REJECT -m comment --comment "OCKS: Block IPv6 MAC Direct"\n' "$_mac"
			done
			printf 'sysctl -w net.ipv4.conf.all.send_redirects=0\n'
			;;
		routeros)
			cat <<EOF
# [MikroTik RouterOS v7 CLI 隔离规则]
/ip settings set send-redirects=no
/ip firewall address-list remove [find list="OCKS_PROTECTED"]
EOF
			for _ip in $_prot_ips; do
				printf '/ip firewall address-list add list="OCKS_PROTECTED" address="%s" comment="OpenClash KillSwitch Protected"\n' "$_ip"
			done
			cat <<EOF
/ip firewall filter add chain=forward src-address=${_soft_ip} out-interface-list=WAN action=accept place-before=0 comment="OCKS: Allow SoftRouter Proxy Tunnel"
/ip firewall filter add chain=forward src-address-list=OCKS_PROTECTED out-interface-list=WAN action=reject reject-with=icmp-admin-prohibited place-before=1 comment="OCKS: Block Protected Direct WAN"
/ip firewall filter add chain=input src-address-list=OCKS_PROTECTED protocol=udp dst-port=53 action=drop comment="OCKS: Prevent MainRouter DNS Leak"
/ip firewall filter add chain=input src-address-list=OCKS_PROTECTED protocol=tcp dst-port=53,853 action=drop comment="OCKS: Prevent MainRouter DoT/DNS Leak"
EOF
			for _mac in $_prot_macs; do
				printf '/ipv6 firewall filter add chain=forward src-mac-address=%s/FF:FF:FF:FF:FF:FF out-interface-list=WAN action=drop comment="OCKS: Block IPv6 Direct by MAC"\n' "$_mac"
			done
			;;
		pfsense|opnsense)
			cat <<EOF
# [${_platform} 防火墙配置步骤 (Firewall -> Rules -> LAN，按自上而下顺序创建)]
1. 创建 Alias [OCKS_PROTECTED_HOSTS] (Type: Host(s) / Network(s)):
   填入受保护地址: ${_prot_csv}
2. 规则 #1 (置顶放行旁路由自身代理连接):
   - Action: Pass
   - Interface: LAN
   - Address Family: IPv4+IPv6
   - Protocol: Any
   - Source: Single host -> ${_soft_ip}
   - Destination: Any
   - Description: OCKS Allow OpenClash Soft Router Outbound
3. 规则 #2 (拦截受保护设备向主路由查询明文 DNS):
   - Action: Reject / Block
   - Interface: LAN
   - Protocol: TCP/UDP
   - Source: OCKS_PROTECTED_HOSTS
   - Destination: This Firewall (self)
   - Destination Port: 53, 853
   - Description: OCKS Block Main Router DNS Leak
4. 规则 #3 (允许受保护设备局域网内部互访):
   - Action: Pass
   - Interface: LAN
   - Source: OCKS_PROTECTED_HOSTS
   - Destination: LAN net (或 RFC1918 Alias)
5. 规则 #4 (强制阻断受保护设备绕过旁路由直连互联网):
   - Action: Reject
   - Interface: LAN
   - Address Family: IPv4+IPv6
   - Protocol: Any
   - Source: OCKS_PROTECTED_HOSTS
   - Destination: Invert match (!) LAN net
   - Description: OCKS Fail-Closed Block Direct WAN
6. 系统高级设置 (System -> Advanced -> System Tunables):
   将 net.inet.ip.redirect 设为 0（禁用 ICMP Redirect）。
EOF
			;;
		unifi)
			cat <<EOF
# [UniFi Network (Settings -> Security -> Traffic & Firewall Rules)]
1. 创建 IP Group [OCKS Protected Clients]: ${_prot_csv}
2. 创建规则 1 - Allow Soft Router:
   - Type: Internet Out
   - Action: Allow
   - Source: IP Address ${_soft_ip}
   - Destination: Any
3. 创建规则 2 - Block Protected Direct Internet:
   - Type: Internet Out (同时建议创建 Internet Local 拦截 UDP/TCP 53)
   - Action: Drop / Reject
   - Source: IP Group [OCKS Protected Clients] (或受保护设备 MAC 对象)
   - Destination: Any
   - 确保规则优先级位于默认 Allow 规则之前、Allow Soft Router 之后。
4. DHCP 网关设置 (Networks -> Default/LAN -> DHCP Service Management):
   - 为受保护终端配置固定 IP，或通过独立 VLAN 将 Default Gateway 与 DNS Server 指向 ${_soft_ip}。
EOF
			;;
		*)
			cat <<EOF
# [通用家用路由器防绕过配置说明]
1. 固定 IP 绑定：在主路由（${_main_ip}）的 [DHCP 静态地址分配 / IP 与 MAC 绑定] 中，固定旁路由 IP 为 ${_soft_ip}，固定受保护终端 IP 为 ${_prot_csv}。
2. 家长控制 / 上网行为控制 / IP-MAC 访问控制：
   - 允许旁路由（${_soft_ip}）全天候访问外网；
   - 将受保护终端（${_prot_csv} ${_prot_macs:+/ MAC: $_prot_macs}）设置为 [禁止直接访问外网（WAN）]。
   - 原理：受保护终端正常上网时，流量发给旁路由 ${_soft_ip}，由旁路由重新发起代理连接访问外网，主路由看到的是旁路由 IP/MAC 因此正常放行；一旦终端绕过旁路由直接向主路由发包，立即被主路由阻断。
3. 关闭主路由 IPv6 或使用独立子网/VLAN 隔离 IPv6 RA 广播，防止终端通过 IPv6 绕过旁路由。
EOF
			;;
	esac
}

# ---------------------------------------------------------------------------
# Non-Destructive Fault Injection Simulator (Section 十一)
# ---------------------------------------------------------------------------
ocks_sim_set() {
	_mode="${1:-none}"
	ocks_ensure_dirs
	case "$_mode" in
		none|clear)
			rm -f "$OCKS_SIM_FILE" 2>/dev/null || true
			ocks_log_info "SYSTEM" "已清除所有故障模拟标志"
			;;
		health_fail)
			printf 'sim_health_fail=1\n' > "$OCKS_SIM_FILE"
			ocks_log_warn "SYSTEM" "已启用非破坏性模拟：代理健康探测失败 (sim_health_fail=1)"
			;;
		port_closed)
			printf 'sim_port_closed=1\n' > "$OCKS_SIM_FILE"
			ocks_log_warn "SYSTEM" "已启用非破坏性模拟：本地代理监听端口关闭 (sim_port_closed=1)"
			;;
		fw_missing)
			printf 'sim_fw_missing=1\n' > "$OCKS_SIM_FILE"
			ocks_log_warn "SYSTEM" "已启用非破坏性模拟：防火墙规则完整性异常 (sim_fw_missing=1)"
			;;
		exit_ip_change)
			printf 'sim_exit_ip=203.0.113.250\n' > "$OCKS_SIM_FILE"
			ocks_log_warn "SYSTEM" "已启用非破坏性模拟：公网出口 IP 突变为 203.0.113.250"
			;;
		*)
			return "$OCKS_EXIT_INVALID_ARGS"
			;;
	esac
	return 0
}

# ---------------------------------------------------------------------------
# Comprehensive Redacted Diagnostic Report (Section 十一)
# ---------------------------------------------------------------------------
ocks_diagnostics_run() {
	_fmt="${1:-text}"
	ocks_compile_targets >/dev/null 2>&1 || true

	_cfg_ok=0
	_cfg_msg="$(ocks_config_validate 2>&1)" && _cfg_ok=1
	_be_det="$(ocks_firewall_backend_details)"
	_be="$(printf '%s\n' "$_be_det" | awk -F= '$1=="backend"{print $2}')"
	_ipt_var="$(printf '%s\n' "$_be_det" | awk -F= '$1=="iptables_variant"{print $2}')"
	_offload="$(ocks_detect_flow_offloading)"
	_sw_off="$(printf '%s\n' "$_offload" | awk -F= '$1=="sw_offload"{print $2}')"
	_hw_off="$(printf '%s\n' "$_offload" | awk -F= '$1=="hw_offload"{print $2}')"
	_fw_ok=0
	ocks_fw_verify_integrity && _fw_ok=1
	_dns_r="$(ocks_dns_assess_risk)"
	_v6_r="$(ocks_ipv6_assess_risk)"
	_hc_r="$(ocks_health_run_profile "default_hc" || true)"
	_ex_r="$(ocks_check_exit_ip "default_exit" 0 || true)"
	_bypass_j="$(ocks_bypass_audit_json)"

	# Dependency check
	_deps=""
	for _bin in sh awk sed grep curl jsonfilter ucode jq nft iptables ip6tables ipset ip conntrack logger; do
		if command -v "$_bin" >/dev/null 2>&1; then
			_deps="${_deps}${_bin}:ok "
		else
			_deps="${_deps}${_bin}:missing "
		fi
	done

	if [ "$_fmt" = "json" ]; then
		cat <<EOF
{
  "generated_at": "$(ocks_now_iso)",
  "version": "${OCKS_VERSION}",
  "config_valid": $( [ "$_cfg_ok" -eq 1 ] && echo true || echo false ),
  "config_message": "$(ocks_json_escape "$(ocks_redact_sensitive "$_cfg_msg")")",
  "firewall_backend": "${_be}",
  "iptables_variant": "${_ipt_var}",
  "firewall_integrity_ok": $( [ "$_fw_ok" -eq 1 ] && echo true || echo false ),
  "sw_flow_offloading": ${_sw_off:-0},
  "hw_flow_offloading": ${_hw_off:-0},
  "dependencies": "$(ocks_json_escape "${_deps% }")",
  "dns_audit": "$(ocks_json_escape "$(printf '%s' "$_dns_r" | tr '\n' '; ')")",
  "ipv6_audit": "$(ocks_json_escape "$(printf '%s' "$_v6_r" | tr '\n' '; ')")",
  "health_summary": "$(ocks_json_escape "$(printf '%s' "$_hc_r" | tr '\n' '; ')")",
  "exit_ip_summary": "$(ocks_json_escape "$(ocks_redact_sensitive "$(printf '%s' "$_ex_r" | tr '\n' '; ')")")",
  "bypass_audit": ${_bypass_j}
}
EOF
		return 0
	fi

	cat <<EOF
================ OpenClash Kill Switch 脱敏诊断报告 ================
生成时间        : $(ocks_now_iso)
插件版本        : ${OCKS_VERSION}
配置安全校验    : $( [ "$_cfg_ok" -eq 1 ] && echo "通过" || echo "异常 (${_cfg_msg})" )
防火墙后端      : ${_be} (${_ipt_var})
防火墙完整性    : $( [ "$_fw_ok" -eq 1 ] && echo "完整有效" || echo "缺失或未装载" )
流量卸载状态    : 软件卸载=${_sw_off} | 硬件卸载=${_hw_off}
组件依赖状态    : ${_deps}
--------------------------------------------------------------------
[DNS 防泄漏审计]
$(ocks_redact_sensitive "$_dns_r")
--------------------------------------------------------------------
[IPv6 防泄漏审计]
$(ocks_redact_sensitive "$_v6_r")
--------------------------------------------------------------------
[代理健康探测摘要]
$(ocks_redact_sensitive "$_hc_r")
--------------------------------------------------------------------
[公网出口 IP 校验]
$(ocks_redact_sensitive "$_ex_r")
--------------------------------------------------------------------
[旁路由安全审计 (JSON)]
$(ocks_redact_sensitive "$_bypass_j")
====================================================================
EOF
}
