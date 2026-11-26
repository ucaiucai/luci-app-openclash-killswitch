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
			api.getPresets()
		]);
	},

	renderPresetTemplatesBox: function(presetData) {
		var builtin = (presetData && presetData.builtin && Array.isArray(presetData.builtin.templates))
			? presetData.builtin.templates : [];
		var customObj = (presetData && presetData.custom) ? presetData.custom : { schema_version: 1, templates: [] };

		var cards = builtin.map(function(tpl) {
			return E('div', { 'class': 'ocks-card' }, [
				E('div', { 'style': 'display:flex;justify-content:space-between;align-items:center;gap:8px;' }, [
					E('strong', {}, [tpl.name || tpl.id]),
					E('span', { 'class': 'ocks-risk-chip ' + (tpl.strict_safe ? 'ocks-risk-low' : 'ocks-risk-medium') }, [
						tpl.strict_safe ? _('全流量严格级') : _('域名辅助级')
					])
				]),
				E('div', { 'class': 'ocks-card-sub', 'style': 'margin:8px 0;' }, [tpl.description || '']),
				E('button', {
					'class': 'btn cbi-button cbi-button-apply',
					'click': function() {
						var pid = 'pol_' + tpl.id;
						if (!uci.get('openclash-killswitch', pid)) {
							uci.add('openclash-killswitch', 'policy', pid);
						}
						uci.set('openclash-killswitch', pid, 'enabled', '1');
						uci.set('openclash-killswitch', pid, 'name', tpl.name || tpl.id);
						uci.set('openclash-killswitch', pid, 'scope', tpl.scope || 'device_all_proxy');
						uci.set('openclash-killswitch', pid, 'template', tpl.id);
						uci.set('openclash-killswitch', pid, 'priority', tpl.strict_safe ? '50' : '150');
						uci.save().then(function() {
							ui.addNotification(null, E('p', _('已从模板 [') + tpl.name + _('] 生成策略，请点击底部“保存并应用”生效。')), 'info');
							window.location.reload();
						});
					}
				}, [_('一键创建策略')])
			]);
		});

		var customArea = E('textarea', {
			'class': 'cbi-input-textarea',
			'rows': 6,
			'style': 'width:100%;font-family:monospace;font-size:12px;'
		}, [JSON.stringify(customObj, null, 2)]);

		return E('div', { 'class': 'cbi-section' }, [
			E('h3', {}, [_('预置保护策略模板库（Claude / Claude Code / ChatGPT / Codex / Cursor / Gemini / 通用 AI / 全流量）')]),
			E('div', { 'class': 'ocks-banner ocks-banner-warn', 'style': 'margin-bottom:12px;' }, [
				E('strong', {}, [_('重要说明：')]),
				_('应用域名列表从独立 JSON 模板加载，绝不硬编码于核心防火墙。由于共享 CDN、动态 IP、DNS 缓存、客户端内置 DoH、QUIC 与 TLS ECH 加密 SNI 的存在，纯域名匹配不能代替严格的“设备级全部互联网流量保护”。生产环境强烈建议以“全部互联网流量”作为设备主策略！')
			]),
			E('div', { 'class': 'ocks-grid', 'style': 'margin-bottom:14px;' }, cards),
			E('details', {}, [
				E('summary', { 'style': 'cursor:pointer;font-weight:600;margin-bottom:8px;' }, [_('展开编辑 / 导入 / 导出自定义策略模板 JSON')]),
				customArea,
				E('div', { 'class': 'ocks-btn-row', 'style': 'margin-top:8px;' }, [
					E('button', {
						'class': 'btn cbi-button cbi-button-save',
						'click': function() {
							return api.saveCustomPresets(customArea.value).then(function(res) {
								if (res && res.ok) {
									ui.addNotification(null, E('p', _('自定义模板 JSON 已保存。')), 'info');
								} else {
									ui.addNotification(null, E('p', _('JSON 格式无效，请检查语法后重试。')), 'danger');
								}
							});
						}
					}, [_('保存自定义模板 JSON')])
				])
			])
		]);
	},

	render: function(loaded) {
		var presetData = loaded[1] || {};
		var m, s, o;

		m = new form.Map('openclash-killswitch', _('流量保护策略与白名单管理'),
			_('支持建立多条保护策略并关联不同设备、设备组、健康检测配置和出口 IP 限制。'));

		/* ==================== 1. 流量保护策略 ==================== */
		s = m.section(form.GridSection, 'policy', _('流量保护策略列表'));
		s.addremove = true;
		s.anonymous = false;

		s.tab('main', _('策略范围与关联'));
		s.tab('match', _('自定义域名 / IP / 协议端口'));

		o = s.taboption('main', form.Flag, 'enabled', _('启用'));
		o.editable = true;
		o.default = '1';

		o = s.taboption('main', form.Value, 'name', _('策略名称'));
		o.rmempty = false;

		o = s.taboption('main', form.ListValue, 'scope', _('保护范围类型'));
		o.value('device_all_proxy', _('1. 指定设备全部互联网流量必须经过代理（推荐）'));
		o.value('device_no_direct', _('2. 指定设备全部外部流量禁止直连'));
		o.value('domain_app', _('3. 仅指定域名或应用的流量强制代理（受 CDN/ECH 限制）'));
		o.value('vlan_iface', _('4. 指定 VLAN 或网络接口整体保护'));
		o.value('group_breaker', _('5. 指定设备组整体保护与熔断'));
		o.value('global', _('6. 全局 LAN 保护模式'));
		o.value('monitor_only', _('7. 仅检测并告警（不阻断）'));
		o.default = 'device_all_proxy';

		o = s.taboption('main', form.Value, 'template', _('关联预置模板 ID'));
		o.placeholder = 'all_internet / claude / claude_code / chatgpt / codex / cursor / gemini / general_ai';
		o.optional = true;

		o = s.taboption('main', form.Value, 'priority', _('策略优先级'));
		o.datatype = 'uinteger';
		o.default = '100';

		o = s.taboption('main', form.DynamicList, 'device_ref', _('关联受保护设备 ID'));
		o.optional = true;

		o = s.taboption('main', form.DynamicList, 'group_ref', _('关联设备分组 ID'));
		o.optional = true;

		o = s.taboption('main', form.Value, 'health_profile', _('健康检测配置组'));
		o.default = 'default_hc';

		o = s.taboption('main', form.Value, 'exit_ip_profile', _('出口 IP 策略组'));
		o.default = 'default_exit';

		/* Match Tab */
		o = s.taboption('match', form.DynamicList, 'domain', _('精确域名列表'));
		o.optional = true;

		o = s.taboption('match', form.DynamicList, 'domain_suffix', _('域名后缀列表'));
		o.optional = true;

		o = s.taboption('match', form.DynamicList, 'dest_ip', _('目标 IP 地址'));
		o.optional = true;

		o = s.taboption('match', form.DynamicList, 'dest_cidr', _('目标 CIDR 网段'));
		o.optional = true;

		o = s.taboption('match', form.ListValue, 'proto', _('传输层协议'));
		o.value('all', _('全部协议 (ALL)'));
		o.value('tcp_udp', 'TCP + UDP');
		o.value('tcp', 'TCP');
		o.value('udp', 'UDP');
		o.default = 'all';

		o = s.taboption('match', form.DynamicList, 'dest_port', _('目标端口'));
		o.optional = true;

		o = s.taboption('match', form.DynamicList, 'interface', _('绑定网络接口'));
		o.optional = true;

		o = s.taboption('match', form.DynamicList, 'zone', _('绑定防火墙 Zone'));
		o.optional = true;

		/* ==================== 2. 局域网 / DNS / 特定目标白名单 ==================== */
		s = m.section(form.GridSection, 'allowlist', _('局域网 / 受信任 DNS / 特定目标白名单'));
		s.addremove = true;
		s.anonymous = false;

		o = s.option(form.Flag, 'enabled', _('启用'));
		o.editable = true;
		o.default = '1';

		o = s.option(form.Value, 'name', _('规则名称'));
		o.rmempty = false;

		o = s.option(form.ListValue, 'family', _('地址族'));
		o.value('ipv4', 'IPv4');
		o.value('ipv6', 'IPv6');
		o.default = 'ipv4';

		o = s.option(form.ListValue, 'type', _('白名单类别'));
		o.value('lan', _('局域网互访网段 (LAN)'));
		o.value('dns', _('允许的自定义 DNS 服务器（仅非熔断态放行）'));
		o.value('dest', _('特定目标访问白名单'));
		o.default = 'lan';

		o = s.option(form.Value, 'target', _('地址或 CIDR（逗号分隔）'));
		o.rmempty = false;

		var tplDom = this.renderPresetTemplatesBox(presetData);
		return m.render().then(function(mapEl) {
			return E('div', { 'class': 'ocks-wrap' }, [tplDom, mapEl]);
		});
	}
});
