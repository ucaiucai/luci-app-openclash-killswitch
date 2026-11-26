'use strict';
'require baseclass';
'require rpc';
'require ui';

return baseclass.extend({
	loadCss: function() {
		if (!document.getElementById('ocks-stylesheet')) {
			var link = E('link', {
				id: 'ocks-stylesheet',
				rel: 'stylesheet',
				href: L.resource('openclash-killswitch/ocks.css')
			});
			document.head.appendChild(link);
		}
	},

	getDashboard: rpc.declare({
		object: 'openclash-killswitch',
		method: 'get_dashboard',
		expect: {}
	}),

	discoverDevices: rpc.declare({
		object: 'openclash-killswitch',
		method: 'discover_devices',
		expect: {}
	}),

	getPresets: rpc.declare({
		object: 'openclash-killswitch',
		method: 'get_presets',
		expect: {}
	}),

	getBypassAudit: rpc.declare({
		object: 'openclash-killswitch',
		method: 'get_bypass_audit',
		expect: {}
	}),

	generateUpstreamRules: rpc.declare({
		object: 'openclash-killswitch',
		method: 'generate_upstream_rules',
		params: ['platform'],
		expect: {}
	}),

	getStats: rpc.declare({
		object: 'openclash-killswitch',
		method: 'get_stats',
		expect: {}
	}),

	getLogs: rpc.declare({
		object: 'openclash-killswitch',
		method: 'get_logs',
		params: ['category', 'level', 'device', 'limit'],
		expect: {}
	}),

	getRules: rpc.declare({
		object: 'openclash-killswitch',
		method: 'get_rules',
		expect: {}
	}),

	exportConfig: rpc.declare({
		object: 'openclash-killswitch',
		method: 'export_config',
		params: ['redact'],
		expect: {}
	}),

	control: rpc.declare({
		object: 'openclash-killswitch',
		method: 'control',
		params: ['action', 'target', 'scope'],
		expect: {}
	}),

	testHealth: rpc.declare({
		object: 'openclash-killswitch',
		method: 'test_health',
		params: ['profile'],
		expect: {}
	}),

	whitelistCurrentExitIp: rpc.declare({
		object: 'openclash-killswitch',
		method: 'whitelist_current_exit_ip',
		params: ['profile'],
		expect: {}
	}),

	runDiagnostics: rpc.declare({
		object: 'openclash-killswitch',
		method: 'run_diagnostics',
		expect: {}
	}),

	simulate: rpc.declare({
		object: 'openclash-killswitch',
		method: 'simulate',
		params: ['mode'],
		expect: {}
	}),

	safeApply: rpc.declare({
		object: 'openclash-killswitch',
		method: 'safe_apply',
		params: ['action', 'timeout'],
		expect: {}
	}),

	clearStats: rpc.declare({
		object: 'openclash-killswitch',
		method: 'clear_stats',
		expect: {}
	}),

	saveCustomPresets: rpc.declare({
		object: 'openclash-killswitch',
		method: 'save_custom_presets',
		params: ['content'],
		expect: {}
	}),

	importConfig: rpc.declare({
		object: 'openclash-killswitch',
		method: 'import_config',
		params: ['content'],
		expect: {}
	}),

	getClaudeStatus: rpc.declare({
		object: 'openclash-killswitch',
		method: 'get_claude_status',
		expect: {}
	}),

	checkClaude: rpc.declare({
		object: 'openclash-killswitch',
		method: 'check_claude',
		expect: {}
	}),

	lockClaudeExitIp: rpc.declare({
		object: 'openclash-killswitch',
		method: 'lock_claude_exit_ip',
		expect: {}
	}),

	lockClaudeNode: rpc.declare({
		object: 'openclash-killswitch',
		method: 'lock_claude_node',
		expect: {}
	}),

	generateClaudeRules: rpc.declare({
		object: 'openclash-killswitch',
		method: 'generate_claude_rules',
		params: ['group'],
		expect: {}
	}),

	formatDuration: function(sec) {
		var s = parseInt(sec || 0, 10);
		if (isNaN(s) || s <= 0) return '0 秒';
		if (s < 60) return s + ' 秒';
		var m = Math.floor(s / 60);
		var rem = s % 60;
		if (m < 60) return m + ' 分 ' + rem + ' 秒';
		var h = Math.floor(m / 60);
		return h + ' 小时 ' + (m % 60) + ' 分';
	},

	formatEpoch: function(ep) {
		var n = parseInt(ep || 0, 10);
		if (!n || n <= 0) return '-';
		return new Date(n * 1000).toLocaleString();
	},

	topologyLabel: function(t) {
		var map = {
			main_router: _('主路由模式'),
			single_nic_bypass: _('单网口旁路由模式'),
			dual_nic_bypass: _('双网口旁路由模式'),
			router_on_a_stick: _('单臂路由模式'),
			isolated_vlan: _('独立 VLAN 隔离模式'),
			multi_lan: _('多 LAN 网段模式'),
			multi_wan: _('多 WAN 模式')
		};
		return map[t] || t || _('未知');
	},

	bypassStateLabel: function(s) {
		var map = {
			full_path_protected: _('主转发路径完整受控'),
			only_soft_router_path: _('仅旁路由路径受到保护（存在二层绕过风险）'),
			upstream_configured_unverified: _('已配置上游隔离但尚未验证'),
			upstream_verified: _('已验证上游隔离'),
			bypass_risk: _('存在主路由绕过风险'),
			unverified: _('无法验证')
		};
		return map[s] || s || _('无法验证');
	},

	riskChip: function(risk, text) {
		var lvl = (risk === 'low' || risk === 'medium' || risk === 'high') ? risk : 'medium';
		var labels = { low: _('低风险'), medium: _('中风险 / 需关注'), high: _('高风险') };
		return E('span', { 'class': 'ocks-risk-chip ocks-risk-' + lvl, 'title': text || '' }, [
			labels[lvl] + (text ? ' · ' + text : '')
		]);
	}
});
