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
			api.getClaudeStatus().catch(function() { return {}; }),
			api.generateClaudeRules('Claude').catch(function() { return { rules: '' }; })
		]);
	},

	renderStatusPanel: function(st) {
		var statusMap = {
			compliant: { text: _('合规受保护'), cls: 'ocks-risk-low' },
			disabled: { text: _('未启用（仅体检预览）'), cls: 'ocks-risk-medium' },
			unsupported_region: { text: _('高危：出口漂移至不支持地区'), cls: 'ocks-risk-high' },
			region_not_allowed: { text: _('高危：不在允许国家列表内'), cls: 'ocks-risk-high' },
			exit_ip_drift: { text: _('高危：出口 IP 已漂移'), cls: 'ocks-risk-high' },
			node_drift: { text: _('高危：代理节点已切换'), cls: 'ocks-risk-high' },
			direct_leak: { text: _('高危：检测到 Claude 命中 DIRECT'), cls: 'ocks-risk-high' },
			geoip_unavailable: { text: _('异常：无法获取出口归属地'), cls: 'ocks-risk-high' }
		};
		var info = statusMap[st.status] || { text: st.status || _('未知'), cls: 'ocks-risk-medium' };
		var checks = st.checks || {};
		var locParts = [st.country, st.region, st.city].filter(function(x) { return !!x; });
		var locText = locParts.length ? locParts.join(' / ') : '-';

		function badge(ok, label) {
			return E('span', {
				'class': 'ocks-risk-chip ' + (ok ? 'ocks-risk-low' : 'ocks-risk-high'),
				'style': 'margin-right:8px;margin-bottom:6px;display:inline-block;'
			}, (ok ? '✓ ' : '✗ ') + label);
		}

		return E('div', { 'class': 'cbi-section', 'id': 'ocks-claude-status-box' }, [
			E('h3', {}, _('Claude / Claude Code 账号防封实时体检')),
			E('div', { 'class': 'ocks-grid' }, [
				E('div', { 'class': 'ocks-card' }, [
					E('div', { 'class': 'ocks-card-label' }, _('Claude 专项保护状态')),
					E('div', { 'class': 'ocks-card-value' }, [
						E('span', { 'class': 'ocks-risk-chip ' + info.cls }, info.text)
					]),
					E('div', { 'class': 'ocks-card-sub' }, st.reason || '-')
				]),
				E('div', { 'class': 'ocks-card' }, [
					E('div', { 'class': 'ocks-card-label' }, _('当前代理公网 IP 与归属地')),
					E('div', { 'class': 'ocks-card-value' }, (st.exit_ip || '-') + ' (' + (st.country || '?') + ')'),
					E('div', { 'class': 'ocks-card-sub' }, locText + (st.org ? ' · ' + st.org : ''))
				]),
				E('div', { 'class': 'ocks-card' }, [
					E('div', { 'class': 'ocks-card-label' }, _('当前 OpenClash 活动节点')),
					E('div', { 'class': 'ocks-card-value' }, st.leaf_node || st.active_node || '-'),
					E('div', { 'class': 'ocks-card-sub' }, _('上次体检: ') + api.formatEpoch(st.checked_at))
				])
			]),
			E('div', { 'style': 'margin-top:10px;' }, [
				badge(checks.region_ok !== false, _('地区合规')),
				badge(checks.exit_ip_ok !== false, _('出口 IP 锁定')),
				badge(checks.node_ok !== false, _('代理节点锁定')),
				badge(checks.direct_audit_ok !== false, _('Claude 零 DIRECT 审计'))
			]),
			E('div', { 'class': 'ocks-actions', 'style': 'margin-top:12px;' }, [
				E('button', {
					'class': 'btn cbi-button cbi-button-action',
					'click': ui.createHandlerFn(this, function() {
						return api.checkClaude().then(function(res) {
							ui.addNotification(null, E('p', {}, _('Claude 合规体检完成: ') + (res.reason || res.status || 'OK')), res.compliant ? 'info' : 'warning');
							window.location.reload();
						});
					})
				}, _('立即执行 Claude 合规体检')),
				E('button', {
					'class': 'btn cbi-button cbi-button-positive',
					'click': ui.createHandlerFn(this, function() {
						return api.lockClaudeExitIp().then(function(res) {
							if (res && res.ok) {
								ui.addNotification(null, E('p', {}, _('已锁定当前公网出口 IP 至 Claude 白名单: ') + res.exit_ip), 'info');
								window.location.reload();
							} else {
								ui.addNotification(null, E('p', {}, (res && res.error) || _('锁定失败')), 'error');
							}
						});
					})
				}, _('一键锁定当前出口 IP')),
				E('button', {
					'class': 'btn cbi-button cbi-button-apply',
					'click': ui.createHandlerFn(this, function() {
						return api.lockClaudeNode().then(function(res) {
							if (res && res.ok) {
								ui.addNotification(null, E('p', {}, _('已锁定当前 OpenClash 节点: ') + res.node), 'info');
								window.location.reload();
							} else {
								ui.addNotification(null, E('p', {}, (res && res.error) || _('锁定失败')), 'error');
							}
						});
					})
				}, _('一键锁定当前代理节点'))
			])
		]);
	},

	render: function(data) {
		var st = data[1] || {};
		var rulesRes = data[2] || {};

		if (!uci.get('openclash-killswitch', 'claude')) {
			uci.add('openclash-killswitch', 'claude_guard', 'claude');
		}

		var m = new form.Map('openclash-killswitch', _('Claude / Claude Code 专项防封保护'),
			_('针对 Anthropic Claude 网页端、API 与 Claude Code CLI 的专项防封机制：即使 OpenClash 处于 rule 分流模式（允许国内直连），也能实时拦截 Claude 域名/IP 命中 DIRECT、阻止代理切入不支持地区（如 CN/HK/MO/RU）并监控住宅/静态出口 IP 漂移。'));

		var s = m.section(form.NamedSection, 'claude', 'claude_guard', _('Claude 专项防护策略配置'));
		s.anonymous = false;
		s.addremove = false;

		var o;
		o = s.option(form.Flag, 'enabled', _('启用 Claude 专项防封联动熔断'),
			_('开启后，将自动作为关键项纳入健康检测循环：一旦出口地区不合规、锁定 IP/节点漂移或 Claude 连接命中 DIRECT，立即触发熔断保护。'));
		o.default = '0';

		o = s.option(form.Flag, 'audit_claude_direct', _('Claude 域名与 IP 零 DIRECT 实时审计（推荐）'),
			_('即使 OpenClash 使用 rule 模式允许国内网站直连，只要受保护设备访问 claude.ai / anthropic.com / claudeusercontent.com / 160.79.104.0/23 却命中 DIRECT 链，立即强杀连接并熔断。'));
		o.default = '1';

		o = s.option(form.Flag, 'block_unsupported_regions', _('出口漂移至 Anthropic 不支持地区时立即熔断'),
			_('防止代理节点自动切换（URLTest/Fallback）切入香港、中国大陆、俄罗斯等 Anthropic 不支持或高危地区导致封号。'));
		o.default = '1';

		o = s.option(form.Value, 'blocked_countries', _('禁止的国家 / 地区代码（空格分隔）'),
			_('默认排除 CN HK MO RU BY KP IR SY CU（ISO 3166-1 alpha-2 代码）。'));
		o.default = 'CN HK MO RU BY KP IR SY CU';

		o = s.option(form.Value, 'allowed_countries', _('仅允许的国家 / 地区代码（可选，留空表示仅排除上方黑名单）'),
			_('例如填写 "US JP SG GB"，出口漂移到列表外国家即触发熔断。注意 GeoIP 数据库可能存在误差，固定 IP 场景建议配合下方出口 IP 锁定。'));
		o.optional = true;

		o = s.option(form.Flag, 'lock_exit_ip', _('严格锁定 Claude 专属公网出口 IP'),
			_('开启后，公网出口 IP 必须命中下方白名单，防止住宅/静态落地 IP 漂移引发账号风控。可使用上方“一键锁定当前出口 IP”。'));
		o.default = '0';

		o = s.option(form.DynamicList, 'allowed_exit_ips', _('允许的 Claude 公网出口 IPv4 / CIDR 白名单'));
		o.optional = true;

		o = s.option(form.Flag, 'lock_proxy_node', _('锁定允许的 OpenClash 代理节点名称'));
		o.default = '0';

		o = s.option(form.DynamicList, 'allowed_nodes', _('允许的 OpenClash 代理节点列表'));
		o.optional = true;

		o = s.option(form.Value, 'check_interval', _('GeoIP 归属地轮询缓存间隔（秒）'));
		o.datatype = 'min(10)';
		o.default = '60';

		o = s.option(form.DynamicList, 'geoip_urls', _('出口归属地查询 URL（严格经本地代理请求）'));
		o.optional = true;

		var grpInput = E('input', {
			'type': 'text',
			'class': 'cbi-input-text',
			'value': 'Claude',
			'placeholder': 'Claude'
		});
		var rulesPre = E('pre', { 'class': 'ocks-code', 'style': 'margin-top:10px;max-height:360px;overflow:auto;' }, rulesRes.rules || '');

		var rulesSection = E('div', { 'class': 'cbi-section' }, [
			E('h3', {}, _('OpenClash Claude 强制代理规则生成器')),
			E('p', {}, _('若 OpenClash 使用 rule 分流模式，强烈建议将以下规则粘贴到 OpenClash → 覆写设置 → 自定义规则顶部，确保全部 Claude / Claude Code 域名及 Anthropic IP 段走纯净节点组：')),
			E('div', { 'class': 'ocks-actions' }, [
				E('label', { 'style': 'margin-right:8px;' }, _('目标策略组名称:')),
				grpInput,
				E('button', {
					'class': 'btn cbi-button cbi-button-action',
					'style': 'margin-left:8px;',
					'click': ui.createHandlerFn(this, function() {
						var g = (grpInput.value || 'Claude').trim();
						return api.generateClaudeRules(g).then(function(r) {
							rulesPre.textContent = (r && r.rules) ? r.rules : '';
						});
					})
				}, _('生成规则')),
				E('button', {
					'class': 'btn cbi-button cbi-button-positive',
					'style': 'margin-left:8px;',
					'click': function() {
						if (navigator.clipboard && navigator.clipboard.writeText) {
							navigator.clipboard.writeText(rulesPre.textContent || '');
							ui.addNotification(null, E('p', {}, _('已复制 OpenClash Claude 规则片段到剪贴板')), 'info');
						}
					}
				}, _('一键复制规则'))
			]),
			rulesPre
		]);

		return m.render().then(L.bind(function(mapEl) {
			return E('div', {}, [
				this.renderStatusPanel(st),
				mapEl,
				rulesSection
			]);
		}, this));
	}
});
