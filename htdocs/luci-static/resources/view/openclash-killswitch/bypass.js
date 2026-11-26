'use strict';
'require view';
'require form';
'require uci';
'require ui';
'require openclash-killswitch.api as api';

return view.extend({
	load: function() {
		api.loadCss();
		return Promise.all([
			uci.load('openclash-killswitch'),
			api.getBypassAudit(),
			api.generateUpstreamRules('openwrt_fw4')
		]);
	},

	render: function(loaded) {
		var audit = loaded[1] || {};
		var initRules = (loaded[2] && loaded[2].rules) ? loaded[2].rules : '';
		var rulePre = E('pre', { 'class': 'ocks-code' }, [initRules]);

		var platSelect = E('select', {
			'class': 'cbi-input-select',
			'style': 'max-width:280px;',
			'change': function(ev) {
				var plat = ev.target.value;
				rulePre.textContent = _('正在生成规则...');
				api.generateUpstreamRules(plat).then(function(res) {
					rulePre.textContent = (res && res.rules) ? res.rules : '';
				});
			}
		}, [
			E('option', { 'value': 'openwrt_fw4' }, ['OpenWrt 22.03+ (Firewall4 / nftables)']),
			E('option', { 'value': 'openwrt_fw3' }, ['OpenWrt 21.02 (Firewall3 / iptables)']),
			E('option', { 'value': 'routeros' }, ['MikroTik RouterOS v7']),
			E('option', { 'value': 'pfsense' }, ['pfSense']),
			E('option', { 'value': 'opnsense' }, ['OPNsense']),
			E('option', { 'value': 'unifi' }, ['Ubiquiti UniFi Network']),
			E('option', { 'value': 'generic' }, [_('通用家用路由器隔离配置说明')])
		]);

		var copyBtn = E('button', {
			'class': 'btn cbi-button cbi-button-apply',
			'click': function() {
				if (navigator.clipboard && navigator.clipboard.writeText) {
					navigator.clipboard.writeText(rulePre.textContent || '').then(function() {
						ui.addNotification(null, E('p', _('已复制主路由规则到剪贴板（请人工核对后在主路由执行）。')), 'info');
					});
				}
			}
		}, [_('一键复制主路由规则')]);

		var auditSection = E('div', { 'class': 'cbi-section' }, [
			E('h3', {}, [_('旁路由十项安全边界实时诊断')]),
			E('div', { 'class': 'ocks-banner ocks-banner-warn', 'style': 'margin-bottom:12px;' }, [
				audit.l2_boundary_notice || _('单网口同网段旁路由无法在二层拦截没有经过旁路由的流量，必须配合上游主路由防火墙控制、独立 VLAN 或物理双网口隔离才能彻底闭环。')
			]),
			E('table', { 'class': 'table cbi-section-table' }, [
				E('tr', { 'class': 'tr' }, [
					E('td', { 'class': 'td' }, [_('1. 当前检测网络拓扑')]),
					E('td', { 'class': 'td' }, [api.topologyLabel(audit.topology)])
				]),
				E('tr', { 'class': 'tr' }, [
					E('td', { 'class': 'td' }, [_('2. 旁路隔离保护分级')]),
					E('td', { 'class': 'td' }, [api.bypassStateLabel(audit.protection_state)])
				]),
				E('tr', { 'class': 'tr' }, [
					E('td', { 'class': 'td' }, [_('3. 识别主路由网关 / 旁路由地址')]),
					E('td', { 'class': 'td' }, [
						_('主路由: ') + (audit.main_router_ip || '-') +
						(audit.main_router_mac ? ' (' + audit.main_router_mac + ')' : '') +
						' ｜ ' + _('旁路由: ') + (audit.soft_router_ip || '-')
					])
				]),
				E('tr', { 'class': 'tr' }, [
					E('td', { 'class': 'td' }, [_('4. 本地 LAN DHCP 服务检查')]),
					E('td', { 'class': 'td' }, [
						audit.dhcp_lan_ignore === '1'
							? _('软路由已关闭 LAN DHCP（由主路由分配网关，需注意主路由重启或租约变更导致网关回退风险）')
							: _('软路由启用了 LAN DHCP（Options: ') + (audit.dhcp_options || _('默认')) + ')'
					])
				]),
				E('tr', { 'class': 'tr' }, [
					E('td', { 'class': 'td' }, [_('5. ICMP / ICMPv6 Redirect 风险检查')]),
					E('td', { 'class': 'td' }, [
						'send_redirects=' + String(audit.icmp_send_redirects || 0) +
						' | accept_redirects=' + String(audit.icmp_accept_redirects || 0) +
						' | ipv6_accept_redirects=' + String(audit.icmpv6_accept_redirects || 0)
					])
				]),
				E('tr', { 'class': 'tr' }, [
					E('td', { 'class': 'td' }, [_('6. IPv6 RA / 默认路由绕过风险')]),
					E('td', { 'class': 'td' }, [api.riskChip(audit.ipv6_risk || 'medium', 'LAN RA=' + (audit.ipv6_ra_service || 'disabled'))])
				])
			])
		]);

		var generatorSection = E('div', { 'class': 'cbi-section' }, [
			E('h3', {}, [_('7. 主路由防绕过防火墙规则生成器（禁止未经授权自动修改主路由）')]),
			E('p', {}, [_('选择您的主路由系统类型，自动结合当前旁路由 IP、受保护终端列表与 SNAT 状态生成精确防绕过规则（放行旁路由加密隧道，阻断受保护终端直连 WAN 与明文 DNS）：')]),
			E('div', { 'class': 'ocks-btn-row', 'style': 'margin-bottom:10px;' }, [platSelect, copyBtn]),
			rulePre
		]);

		var guidesSection = E('div', { 'class': 'cbi-section' }, [
			E('h3', {}, [_('8-10. 进阶物理 / VLAN / 终端侧隔离部署指导')]),
			E('div', { 'class': 'ocks-grid' }, [
				E('div', { 'class': 'ocks-card' }, [
					E('strong', {}, [_('8. 独立 VLAN 隔离方案')]),
					E('div', { 'class': 'ocks-card-sub', 'style': 'margin-top:6px;' }, [
						_('在交换机与主路由划分受保护 VLAN（如 VLAN 20），使受保护终端仅处于旁路由下游三层子网（如 192.168.20.0/24），主路由完全不向 VLAN 20 提供二层网关或 IPv6 RA，从拓扑层彻底根除二层绕过。')
					])
				]),
				E('div', { 'class': 'ocks-card' }, [
					E('strong', {}, [_('9. 双网口旁路由 / 二级路由隔离方案')]),
					E('div', { 'class': 'ocks-card-sub', 'style': 'margin-top:6px;' }, [
						_('软路由 eth1 连接主路由（上游），eth0/Wi-Fi AP 连接受保护终端（下游独立网段）。所有终端物理流量必经软路由 FORWARD 链，由本插件双层防火墙 100% 强制接管。')
					])
				]),
				E('div', { 'class': 'ocks-card' }, [
					E('strong', {}, [_('10. 终端侧双重防护（多网卡 / Wi-Fi 切换 / 热点回退）')]),
					E('div', { 'class': 'ocks-card-sub', 'style': 'margin-top:6px;' }, [
						_('注意笔记本同时插有线与连手机热点、Wi-Fi 自动漫游至非受控 SSID 等终端侧绕过场景。建议在开发机关闭随机 MAC、锁定受保护 SSID，并配置本机防火墙仅允许默认路由下一跳为旁路由 MAC。')
					])
				])
			])
		]);

		var m = new form.Map('openclash-killswitch', _('旁路由网络覆盖与上游隔离状态标记'));
		var s = m.section(form.NamedSection, 'global', 'global', _('上游主路由隔离状态确认'));
		var o = s.option(form.ListValue, 'upstream_isolated_ack', _('主路由隔离配置状态'),
			_('当您已在主路由应用上方生成的隔离规则并实测受保护终端修改网关为主路由无法直连外网后，可在此标记验证状态。'));
		o.value('0', _('未配置主路由隔离（仅旁路由路径受保护）'));
		o.value('1', _('已配置主路由隔离但尚未抓包验证'));
		o.value('2', _('已配置主路由隔离并完成断流实测验证'));
		o.default = '0';

		var sNet = m.section(form.NamedSection, 'network', 'network', _('手动网络拓扑地址覆盖（留空自动识别）'));
		sNet.option(form.Value, 'main_router_ip', _('主路由网关 IP')).placeholder = '192.168.1.1';
		sNet.option(form.Value, 'soft_router_ip', _('旁路由 / 软路由本机 LAN IP')).placeholder = '192.168.1.2';
		sNet.option(form.Value, 'lan_interfaces', _('受保护 LAN 接口名称')).placeholder = 'br-lan';
		sNet.option(form.Value, 'wan_interfaces', _('WAN 出接口名称（单臂旁路由留空）')).placeholder = 'eth1 / pppoe-wan';

		return m.render().then(function(mapEl) {
			return E('div', { 'class': 'ocks-wrap' }, [auditSection, generatorSection, guidesSection, mapEl]);
		});
	}
});
