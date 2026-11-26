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
			api.discoverDevices()
		]);
	},

	renderOnlineDiscoverySection: function(discData) {
		var online = Array.isArray(discData && discData.online_discovered) ? discData.online_discovered : [];
		var selected = {};
		var searchInput, tbody;

		function renderRows(keyword) {
			var kw = (keyword || '').toLowerCase().trim();
			var filtered = online.filter(function(item) {
				if (!kw) return true;
				var hay = [item.ip, item.mac, item.hostname, item.interface, item.ipv6].join(' ').toLowerCase();
				return hay.indexOf(kw) !== -1;
			});

			if (!filtered.length) {
				return [E('tr', { 'class': 'tr placeholder' }, [
					E('td', { 'class': 'td', 'colspan': 6 }, [_('未搜索到匹配的局域网在线设备（支持通过下方表单手动添加任意 IP/网段/MAC/接口）。')])
				])];
			}

			return filtered.map(function(dev, idx) {
				var key = dev.ip || dev.mac || ('row_' + idx);
				var cb = E('input', {
					'type': 'checkbox',
					'checked': selected[key] ? 'checked' : null,
					'change': function(ev) {
						selected[key] = ev.target.checked ? dev : null;
					}
				});
				return E('tr', { 'class': 'tr' }, [
					E('td', { 'class': 'td' }, [cb]),
					E('td', { 'class': 'td' }, [dev.hostname || _('未知终端')]),
					E('td', { 'class': 'td' }, [dev.ip || '-']),
					E('td', { 'class': 'td' }, [dev.mac || '-']),
					E('td', { 'class': 'td' }, [dev.interface || '-']),
					E('td', { 'class': 'td' }, [dev.ipv6 || '-'])
				]);
			});
		}

		tbody = E('tbody', {}, renderRows(''));
		searchInput = E('input', {
			'type': 'text',
			'class': 'cbi-input-text',
			'placeholder': _('搜索 IP / MAC / 主机名 / 接口...'),
			'style': 'max-width:280px;',
			'input': function(ev) {
				while (tbody.firstChild) tbody.removeChild(tbody.firstChild);
				renderRows(ev.target.value).forEach(function(r) { tbody.appendChild(r); });
			}
		});

		var refreshBtn = E('button', {
			'class': 'btn cbi-button cbi-button-action',
			'click': ui.createHandlerFn(this, function() {
				return api.discoverDevices().then(function(fresh) {
					online = Array.isArray(fresh && fresh.online_discovered) ? fresh.online_discovered : [];
					selected = {};
					while (tbody.firstChild) tbody.removeChild(tbody.firstChild);
					renderRows(searchInput.value).forEach(function(r) { tbody.appendChild(r); });
					ui.addNotification(null, E('p', _('已刷新局域网在线设备列表（共 ') + online.length + _(' 台）')), 'info');
				});
			})
		}, [_('刷新在线设备')]);

		var quickIpInput = E('input', {
			'type': 'text',
			'class': 'cbi-input-text',
			'placeholder': _('手动输入 IP / CIDR / MAC（如 192.168.10.7）'),
			'style': 'max-width:280px;'
		});

		var quickAddBtn = E('button', {
			'class': 'btn cbi-button cbi-button-positive',
			'click': function() {
				var target = (quickIpInput.value || '').trim();
				if (!target) {
					ui.addNotification(null, E('p', _('请输入要保护的 IP 地址、CIDR 网段或 MAC 地址。')), 'warning');
					return;
				}
				var mtype = 'ipv4';
				if (/^([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$/.test(target)) mtype = 'mac';
				else if (target.indexOf(':') !== -1) mtype = (target.indexOf('/') !== -1) ? 'ipv6_prefix' : 'ipv6';
				else if (target.indexOf('/') !== -1) mtype = 'ipv4_cidr';
				else if (target.indexOf('-') !== -1) mtype = 'ipv4_range';
				var sid = 'dev_' + target.replace(/[^A-Za-z0-9]/g, '_');
				if (!uci.get('openclash-killswitch', sid)) {
					uci.add('openclash-killswitch', 'device', sid);
				}
				uci.set('openclash-killswitch', sid, 'enabled', '1');
				uci.set('openclash-killswitch', sid, 'name', target);
				uci.set('openclash-killswitch', sid, 'match_type', mtype);
				uci.set('openclash-killswitch', sid, 'target', target);
				uci.set('openclash-killswitch', sid, 'priority', '100');
				uci.set('openclash-killswitch', sid, 'ipv4_protect', 'inherit');
				uci.set('openclash-killswitch', sid, 'ipv6_protect', 'inherit');
				uci.set('openclash-killswitch', sid, 'direct_internet', '0');
				uci.set('openclash-killswitch', sid, 'manual_block', '0');
				uci.save().then(function() {
					ui.addNotification(null, E('p', _('已添加受保护设备 ') + target + _('，请点击页面底部“保存并应用”生效。')), 'info');
					window.location.reload();
				});
			}
		}, [_('快速添加该地址')]);

		var batchAddBtn = E('button', {
			'class': 'btn cbi-button cbi-button-add',
			'click': function() {
				var items = Object.keys(selected).map(function(k) { return selected[k]; }).filter(Boolean);
				if (!items.length) {
					ui.addNotification(null, E('p', _('请先勾选至少一台在线设备。')), 'warning');
					return;
				}
				items.forEach(function(dev) {
					var target = dev.ip || dev.mac;
					var mtype = dev.ip ? 'ipv4' : 'mac';
					var sid = 'dev_' + target.replace(/[^A-Za-z0-9]/g, '_');
					if (!uci.get('openclash-killswitch', sid)) {
						uci.add('openclash-killswitch', 'device', sid);
					}
					uci.set('openclash-killswitch', sid, 'enabled', '1');
					uci.set('openclash-killswitch', sid, 'name', dev.hostname || target);
					uci.set('openclash-killswitch', sid, 'match_type', mtype);
					uci.set('openclash-killswitch', sid, 'target', target);
					uci.set('openclash-killswitch', sid, 'priority', '100');
					uci.set('openclash-killswitch', sid, 'ipv4_protect', 'inherit');
					uci.set('openclash-killswitch', sid, 'ipv6_protect', 'inherit');
					uci.set('openclash-killswitch', sid, 'direct_internet', '0');
					uci.set('openclash-killswitch', sid, 'manual_block', '0');
				});
				uci.save().then(function() {
					ui.addNotification(null, E('p', _('已批量加入受保护设备列表，请点击页面底部“保存并应用”生效。')), 'info');
					window.location.reload();
				});
			}
		}, [_('批量添加所选终端至受保护列表')]);

		return E('div', { 'class': 'cbi-section' }, [
			E('h3', {}, [_('局域网在线终端发现（DHCP 租约 + 邻居表 + 静态绑定）')]),
			E('div', { 'class': 'ocks-banner', 'style': 'margin-bottom:10px;' }, [
				_('优先级与寻址提示：1) 规则重叠时优先级数值越小越优先，且设备显式手动熔断最高优先；2) 旁路由关闭 DHCP 时仅能发现在 ARP 邻居表中通信过的终端，未出现的新设备可直接用下方“快速添加”或点表格“添加”手工录入；3) 跨三层路由网段无法获取原始终端二层 MAC；4) 开启 IPv6 临时隐私地址时请使用 /64 前缀或接口级保护。')
			]),
			E('div', { 'class': 'ocks-btn-row', 'style': 'margin-bottom:10px;' }, [searchInput, refreshBtn, batchAddBtn]),
			E('div', { 'class': 'ocks-btn-row', 'style': 'margin-bottom:10px;' }, [quickIpInput, quickAddBtn]),
			E('table', { 'class': 'table cbi-section-table' }, [
				E('thead', {}, [
					E('tr', { 'class': 'tr table-titles' }, [
						E('th', { 'class': 'th' }, [_('选择')]),
						E('th', { 'class': 'th' }, [_('主机名')]),
						E('th', { 'class': 'th' }, [_('IPv4 地址')]),
						E('th', { 'class': 'th' }, [_('MAC 地址')]),
						E('th', { 'class': 'th' }, [_('网络接口')]),
						E('th', { 'class': 'th' }, [_('IPv6 地址')])
					])
				]),
				tbody
			])
		]);
	},

	render: function(loaded) {
		var discData = loaded[1] || {};
		var m, s, o;

		m = new form.Map('openclash-killswitch', _('受保护设备与设备组管理'),
			_('支持按单个 IPv4、IPv4 范围、CIDR、IPv6、IPv6 前缀、MAC、DHCP 租约、主机名、接口、Zone、VLAN 及分组精细控制，底层自动编译为高性能 nftables set / ipset 集合（支持 100+ 终端）。'));

		/* ==================== 1. 受保护设备列表 ==================== */
		s = m.section(form.GridSection, 'device', _('受保护终端规则列表'));
		s.addremove = true;
		s.anonymous = true;
		s.sortable = false;

		s.tab('basic', _('基础匹配'));
		s.tab('override', _('策略继承与覆盖'));

		o = s.taboption('basic', form.Flag, 'enabled', _('启用保护'));
		o.editable = true;
		o.default = '1';

		o = s.taboption('basic', form.Value, 'name', _('设备名称'));
		o.rmempty = false;

		o = s.taboption('basic', form.ListValue, 'match_type', _('匹配方式'));
		o.value('ipv4', _('单个 IPv4 地址'));
		o.value('ipv4_range', _('IPv4 地址范围 (start-end)'));
		o.value('ipv4_cidr', _('IPv4 CIDR 网段'));
		o.value('ipv6', _('单个 IPv6 地址'));
		o.value('ipv6_prefix', _('IPv6 前缀 (/64 等)'));
		o.value('mac', _('MAC 地址'));
		o.value('dhcp_lease', _('DHCP 静态租约 / IP'));
		o.value('hostname', _('终端主机名'));
		o.value('interface', _('网络接口 (如 br-iot)'));
		o.value('vlan', _('独立 VLAN 接口 (如 br-lan.20)'));
		o.value('zone', _('防火墙 Zone 名称'));
		o.default = 'ipv4';

		o = s.taboption('basic', form.Value, 'target', _('匹配目标值'),
			_('示例: 192.168.1.100 | 192.168.1.100-192.168.1.150 | 192.168.2.0/24 | aa:bb:cc:dd:ee:ff | br-iot'));
		o.rmempty = false;

		o = s.taboption('basic', form.Value, 'priority', _('优先级 (越小越优先)'));
		o.datatype = 'uinteger';
		o.default = '100';

		o = s.taboption('basic', form.Flag, 'manual_block', _('独立手动熔断'),
			_('勾选后立即阻断该设备一切外部互联网访问，不受自动恢复影响。'));
		o.editable = true;
		o.default = '0';

		o = s.taboption('basic', form.Value, 'remark', _('备注'));
		o.optional = true;

		/* Overrides Tab */
		o = s.taboption('override', form.Value, 'group', _('所属设备分组 ID'));
		o.optional = true;

		o = s.taboption('override', form.ListValue, 'ipv4_protect', _('IPv4 保护覆盖'));
		o.value('inherit', _('继承全局设置'));
		o.value('1', _('强制开启'));
		o.value('0', _('关闭'));
		o.default = 'inherit';

		o = s.taboption('override', form.ListValue, 'ipv6_protect', _('IPv6 保护覆盖'));
		o.value('inherit', _('继承全局设置'));
		o.value('1', _('强制开启'));
		o.value('0', _('关闭'));
		o.default = 'inherit';

		o = s.taboption('override', form.ListValue, 'dns_protect', _('DNS 保护覆盖'));
		o.value('inherit', _('继承全局设置'));
		o.value('1', _('强制开启'));
		o.value('0', _('关闭'));
		o.default = 'inherit';

		o = s.taboption('override', form.Value, 'health_profile', _('关联健康检测配置组'));
		o.default = 'default_hc';

		o = s.taboption('override', form.Value, 'exit_ip_profile', _('关联出口 IP 策略组'));
		o.default = 'default_exit';

		o = s.taboption('override', form.Value, 'schedule_profile', _('关联定时策略组'));
		o.default = 'default_sched';

		o = s.taboption('override', form.Flag, 'direct_internet', _('允许互联网直连（仅非严格模式生效）'),
			_('严格模式下系统拒绝生效此开关，防止误配直连泄漏。'));
		o.default = '0';

		/* ==================== 2. 设备分组管理 ==================== */
		s = m.section(form.GridSection, 'device_group', _('设备分组管理'),
			_('支持对整组终端（如 AI 工作站组、IoT 隔离组）统一关联策略或一键整组紧急熔断。'));
		s.addremove = true;
		s.anonymous = false;

		o = s.option(form.Flag, 'enabled', _('启用'));
		o.editable = true;
		o.default = '1';

		o = s.option(form.Value, 'name', _('分组名称'));
		o.rmempty = false;

		o = s.option(form.Value, 'priority', _('分组优先级'));
		o.datatype = 'uinteger';
		o.default = '200';

		o = s.option(form.Value, 'policy', _('关联保护策略 ID'));
		o.default = 'default_policy';

		o = s.option(form.Flag, 'manual_block', _('整组手动熔断'));
		o.editable = true;
		o.default = '0';

		o = s.option(form.Value, 'remark', _('分组备注'));
		o.optional = true;

		var discDom = this.renderOnlineDiscoverySection(discData);
		return m.render().then(function(mapEl) {
			return E('div', { 'class': 'ocks-wrap' }, [discDom, mapEl]);
		});
	}
});
