'use strict';
'require view';
'require poll';
'require ui';
'require dom';
'require openclash-killswitch.api as api';

return view.extend({
	load: function() {
		api.loadCss();
		return api.getDashboard();
	},

	renderCard: function(label, val, sub) {
		return E('div', { 'class': 'ocks-card' }, [
			E('div', { 'class': 'ocks-card-label' }, [label]),
			E('div', { 'class': 'ocks-card-val' }, [val != null && val !== '' ? String(val) : '-']),
			sub ? E('div', { 'class': 'ocks-card-sub' }, [sub]) : E('span')
		]);
	},

	buildDashboardDom: function(data) {
		var self = this;
		var st = (data && data.state) ? data.state : {};
		var pc = (data && data.pending_confirm) ? data.pending_confirm : {};
		var hcList = Array.isArray(data && data.health_details) ? data.health_details : [];

		var uiCode = st.ui_status_code || 'unknown';
		var uiLabel = st.ui_status_label || _('未知或无法验证');
		var ports = st.proxy_ports || {};
		var portStr = 'Redir:' + (ports.redir || '-') + ' / SOCKS:' + (ports.socks || '-') + ' / Mixed:' + (ports.mixed || '-');

		var banners = [];
		if (pc && pc.active) {
			banners.push(E('div', { 'class': 'ocks-banner ocks-banner-warn' }, [
				E('strong', {}, [_('限时安全确认进行中：')]),
				_('您刚刚应用了可能影响网络访问的配置，请在确认管理连接正常后点击右侧按钮确认，否则到期将自动回滚至安全快照。 '),
				E('button', {
					'class': 'btn cbi-button cbi-button-apply',
					'click': ui.createHandlerFn(self, function() {
						return api.safeApply('confirm', 60).then(function() {
							ui.addNotification(null, E('p', _('已确认新配置生效。')), 'info');
							return self.refreshNow();
						});
					})
				}, [_('确认保留配置')]),
				' ',
				E('button', {
					'class': 'btn cbi-button cbi-button-reset',
					'click': ui.createHandlerFn(self, function() {
						return api.safeApply('rollback', 60).then(function() {
							ui.addNotification(null, E('p', _('已回滚至上一份安全配置快照。')), 'warning');
							return self.refreshNow();
						});
					})
				}, [_('立即回滚')])
			]));
		}

		if (st.bypass_protection_state === 'only_soft_router_path' || st.bypass_protection_state === 'bypass_risk' || st.bypass_protection_state === 'upstream_configured_unverified') {
			banners.push(E('div', { 'class': 'ocks-banner ocks-banner-warn' }, [
				E('strong', {}, [_('旁路由绕过风险提示：')]),
				_('当前处于同二层旁路由环境（') + api.bypassStateLabel(st.bypass_protection_state) + _('）。单网口旁路由只能拦截经过软路由转发的流量；若终端手动将网关改为主路由或接收主路由 IPv6 RA，可绕过软路由直连。请前往“旁路由专项防护”生成主路由隔离规则。')
			]));
		}

		if (st.protection_mode !== 'strict') {
			banners.push(E('div', { 'class': 'ocks-banner ocks-banner-danger' }, [
				E('strong', {}, [_('非严格模式运行警告：')]),
				_('当前保护模式为 ') + (st.protection_mode || '-') + _('。非严格或仅告警模式不能完全保证零泄漏，生产防泄漏场景建议启用“严格保护模式”。')
			]));
		}

		var headerBar = E('div', { 'class': 'ocks-header-bar' }, [
			E('div', {}, [
				E('div', { 'style': 'display:flex;align-items:center;gap:10px;flex-wrap:wrap;' }, [
					E('span', { 'style': 'font-size:18px;font-weight:700;' }, ['OpenClash Kill Switch']),
					E('span', { 'class': 'ocks-badge ocks-badge-' + uiCode }, [uiLabel]),
					E('span', { 'style': 'font-size:12px;opacity:0.75;' }, ['FSM: ' + (st.fsm_state || 'UNKNOWN')])
				]),
				E('div', { 'style': 'font-size:12px;opacity:0.8;margin-top:6px;' }, [
					_('第一层永久防直连：') + (st.layer1_permanent_active ? _('已常驻生效') : _('未启用')) +
					' ｜ ' + _('第二层动态熔断：') + (st.layer2_dynamic_blocked ? _('已闭合阻断外部连接') : _('健康放行代理通道'))
				])
			]),
			E('div', { 'class': 'ocks-btn-row' }, [
				E('button', {
					'class': 'btn cbi-button cbi-button-negative',
					'click': ui.createHandlerFn(self, function() {
						return api.control('block', '', 'global').then(function() {
							return self.refreshNow();
						});
					})
				}, [_('紧急全局熔断')]),
				E('button', {
					'class': 'btn cbi-button cbi-button-positive',
					'click': ui.createHandlerFn(self, function() {
						return api.control('unblock', '', 'global').then(function() {
							return self.refreshNow();
						});
					})
				}, [_('恢复检测并解封')]),
				E('button', {
					'class': 'btn cbi-button cbi-button-action',
					'click': ui.createHandlerFn(self, function() {
						return api.control('check', '', 'global').then(function() {
							return self.refreshNow();
						});
					})
				}, [_('立即检测')]),
				E('button', {
					'class': 'btn cbi-button cbi-button-reload',
					'click': ui.createHandlerFn(self, function() {
						return api.control('reload', '', 'global').then(function() {
							return self.refreshNow();
						});
					})
				}, [_('重载防火墙规则')])
			])
		]);

		var cards = E('div', { 'class': 'ocks-grid' }, [
			self.renderCard(_('插件运行状态'), uiLabel, _('模式: ') + (st.protection_mode || 'strict')),
			self.renderCard(_('OpenClash / Mihomo 内核'),
				(st.openclash_running ? _('运行中') : _('已停止')) + ' / ' + (st.mihomo_core_running ? _('内核在线') : _('内核离线')),
				_('代理模式: ') + (st.proxy_mode || '-') + ' (' + (st.datapath_mode || '-') + ')'),
			self.renderCard(_('当前防火墙后端'), (st.firewall_backend || '-').toUpperCase(),
				_('规则完整性: ') + (st.firewall_integrity_ok ? _('完整有效') : _('异常缺失'))),
			self.renderCard(_('当前网络拓扑'), api.topologyLabel(st.topology), api.bypassStateLabel(st.bypass_protection_state)),
			self.renderCard(_('当前代理节点与端口'), st.active_node || '-', portStr),
			self.renderCard(_('代理公网 IPv4 / IPv6'), (st.exit_ipv4 || '-') + ' / ' + (st.exit_ipv6 || '-'),
				_('注：出口 IP 为周期代理探测结果，非逐包密码学证明')),
			self.renderCard(_('探测延迟与检测时间'), (st.latency_ms || 0) + ' ms',
				_('上次检测: ') + api.formatEpoch(st.last_check_epoch)),
			self.renderCard(_('连续成功 / 失败次数'),
				String(st.consecutive_success || 0) + ' / ' + String(st.consecutive_fail || 0),
				_('防抖状态机实时计数')),
			self.renderCard(_('受保护设备 / 当前熔断设备'),
				String(st.protected_devices_count || 0) + ' 台 / ' + String(st.blocked_devices_count || 0) + ' 台',
				_('独立支持设备与分组覆盖')),
			self.renderCard(_('今日熔断次数 / 累计断网时长'),
				String(st.today_block_count || 0) + _(' 次 / ') + api.formatDuration(st.today_blocked_seconds),
				_('累计总熔断: ') + String(st.total_block_count || 0) + _(' 次')),
			self.renderCard(_('最近一次熔断原因'), st.last_block_reason || _('无'),
				_('最近恢复: ') + api.formatEpoch(st.last_recovery_epoch))
		]);

		var riskSection = E('div', { 'class': 'cbi-section' }, [
			E('h3', {}, [_('防泄漏风险实时评估')]),
			E('table', { 'class': 'table cbi-section-table' }, [
				E('tr', { 'class': 'tr' }, [
					E('td', { 'class': 'td' }, [_('防火墙规则完整性')]),
					E('td', { 'class': 'td' }, [
						api.riskChip(st.firewall_integrity_ok ? 'low' : 'high',
							st.firewall_integrity_ok ? _('双层独立规则链已挂载且计数器正常') : _('规则缺失，已触发紧急保护'))
					])
				]),
				E('tr', { 'class': 'tr' }, [
					E('td', { 'class': 'td' }, [_('DNS 泄漏风险')]),
					E('td', { 'class': 'td' }, [api.riskChip(st.dns_leak_risk, st.dns_leak_detail)])
				]),
				E('tr', { 'class': 'tr' }, [
					E('td', { 'class': 'td' }, [_('IPv6 泄漏风险')]),
					E('td', { 'class': 'td' }, [api.riskChip(st.ipv6_leak_risk, st.ipv6_leak_detail)])
				]),
				E('tr', { 'class': 'tr' }, [
					E('td', { 'class': 'td' }, [_('主路由绕过风险')]),
					E('td', { 'class': 'td' }, [
						api.riskChip(
							(st.bypass_protection_state === 'full_path_protected' || st.bypass_protection_state === 'upstream_verified') ? 'low' : 'medium',
							api.bypassStateLabel(st.bypass_protection_state)
						)
					])
				])
			])
		]);

		var hcRows = hcList.map(function(item) {
			return E('tr', { 'class': 'tr' }, [
				E('td', { 'class': 'td' }, [item.method || '-']),
				E('td', { 'class': 'td' }, [item.passed ? _('通过') : _('失败')]),
				E('td', { 'class': 'td' }, [String(item.latency_ms || 0) + ' ms']),
				E('td', { 'class': 'td' }, [String(item.weight || 0)]),
				E('td', { 'class': 'td' }, [item.detail || '-'])
			]);
		});
		if (!hcRows.length) {
			hcRows.push(E('tr', { 'class': 'tr placeholder' }, [
				E('td', { 'class': 'td', 'colspan': 5 }, [_('暂无最近探测记录，点击“立即检测”运行完整校验。')])
			]));
		}

		var hcTable = E('div', { 'class': 'cbi-section' }, [
			E('h3', {}, [_('最近一次多层健康检测明细')]),
			E('table', { 'class': 'table cbi-section-table' }, [
				E('tr', { 'class': 'tr table-titles' }, [
					E('th', { 'class': 'th' }, [_('检测项')]),
					E('th', { 'class': 'th' }, [_('结果')]),
					E('th', { 'class': 'th' }, [_('耗时')]),
					E('th', { 'class': 'th' }, [_('权重')]),
					E('th', { 'class': 'th' }, [_('诊断说明')])
				])
			].concat(hcRows))
		]);

		return E('div', { 'class': 'ocks-wrap' }, banners.concat([headerBar, cards, riskSection, hcTable]));
	},

	refreshNow: function() {
		var self = this;
		return api.getDashboard().then(function(data) {
			var container = document.getElementById('ocks-dashboard-root');
			if (container) {
				dom.content(container, self.buildDashboardDom(data));
			}
		});
	},

	render: function(data) {
		var self = this;
		var root = E('div', { 'id': 'ocks-dashboard-root' }, [this.buildDashboardDom(data)]);
		poll.add(function() {
			return self.refreshNow();
		}, 3);
		return root;
	},

	handleSaveApply: null,
	handleSave: null,
	handleReset: null
});
