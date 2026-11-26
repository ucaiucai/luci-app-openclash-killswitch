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
			api.getStats(),
			api.getLogs('ALL', 'ALL', '', 100)
		]);
	},

	downloadBlob: function(filename, mime, content) {
		var blob = new Blob([content], { type: mime });
		var url = URL.createObjectURL(blob);
		var a = document.createElement('a');
		a.href = url;
		a.download = filename;
		document.body.appendChild(a);
		a.click();
		document.body.removeChild(a);
		URL.revokeObjectURL(url);
	},

	renderStatsAndLogs: function(stats, logRes) {
		var self = this;
		var st = stats || {};
		var logs = (logRes && Array.isArray(logRes.logs)) ? logRes.logs : [];

		var cards = E('div', { 'class': 'ocks-grid', 'style': 'margin-bottom:14px;' }, [
			E('div', { 'class': 'ocks-card' }, [
				E('div', { 'class': 'ocks-card-label' }, [_('最近 24 小时熔断次数')]),
				E('div', { 'class': 'ocks-card-val' }, [String(st.blocks_24h || 0) + _(' 次')])
			]),
			E('div', { 'class': 'ocks-card' }, [
				E('div', { 'class': 'ocks-card-label' }, [_('最近 7 天 / 30 天熔断统计')]),
				E('div', { 'class': 'ocks-card-val' }, [String(st.blocks_7d || 0) + ' / ' + String(st.blocks_30d || 0) + _(' 次')])
			]),
			E('div', { 'class': 'ocks-card' }, [
				E('div', { 'class': 'ocks-card-label' }, [_('累计熔断保护时长')]),
				E('div', { 'class': 'ocks-card-val' }, [api.formatDuration(st.total_blocked_seconds)])
			]),
			E('div', { 'class': 'ocks-card' }, [
				E('div', { 'class': 'ocks-card-label' }, [_('平均恢复时间 / 最长单次熔断')]),
				E('div', { 'class': 'ocks-card-val' }, [
					api.formatDuration(st.avg_recovery_seconds) + ' / ' + api.formatDuration(st.max_blocked_seconds)
				])
			])
		]);

		var logRows = logs.slice().reverse().map(function(entry) {
			return E('tr', { 'class': 'tr' }, [
				E('td', { 'class': 'td' }, [entry.ts || '-']),
				E('td', { 'class': 'td' }, [entry.level || '-']),
				E('td', { 'class': 'td' }, [entry.category || '-']),
				E('td', { 'class': 'td' }, [entry.device || '-']),
				E('td', { 'class': 'td' }, [entry.message || '-'])
			]);
		});
		if (!logRows.length) {
			logRows.push(E('tr', { 'class': 'tr placeholder' }, [
				E('td', { 'class': 'td', 'colspan': 5 }, [_('暂无事件日志记录。')])
			]));
		}

		return E('div', { 'class': 'cbi-section' }, [
			E('h3', {}, [_('网络健康趋势、熔断统计与脱敏事件日志')]),
			cards,
			E('div', { 'class': 'ocks-btn-row', 'style': 'margin-bottom:12px;' }, [
				E('button', {
					'class': 'btn cbi-button cbi-button-action',
					'click': function() {
						self.downloadBlob('ocks-stats.json', 'application/json', JSON.stringify(st, null, 2));
					}
				}, [_('导出历史统计 (JSON)')]),
				E('button', {
					'class': 'btn cbi-button cbi-button-action',
					'click': function() {
						var header = 'timestamp,epoch,type,state,latency_ms,duration_sec,exit_ipv4,reason\n';
						var rows = (st.recent_events || []).map(function(r) {
							return [r.ts, r.epoch, r.type, r.state, r.latency_ms, r.duration_sec, r.exit_ipv4, '"' + String(r.reason || '').replace(/"/g, '""') + '"'].join(',');
						}).join('\n');
						self.downloadBlob('ocks-stats.csv', 'text/csv', header + rows + '\n');
					}
				}, [_('导出历史统计 (CSV)')]),
				E('button', {
					'class': 'btn cbi-button cbi-button-reset',
					'click': function() {
						return api.clearStats().then(function() {
							ui.addNotification(null, E('p', _('历史统计数据已清空。')), 'info');
							window.location.reload();
						});
					}
				}, [_('清空统计记录')])
			]),
			E('table', { 'class': 'table cbi-section-table' }, [
				E('tr', { 'class': 'tr table-titles' }, [
					E('th', { 'class': 'th' }, [_('时间')]),
					E('th', { 'class': 'th' }, [_('级别')]),
					E('th', { 'class': 'th' }, [_('分类')]),
					E('th', { 'class': 'th' }, [_('终端')]),
					E('th', { 'class': 'th' }, [_('事件详情（敏感凭据自动脱敏）')])
				])
			].concat(logRows))
		]);
	},

	render: function(loaded) {
		var stats = loaded[1] || {};
		var logRes = loaded[2] || {};
		var m, s, o;

		m = new form.Map('openclash-killswitch', _('告警通知渠道管理'),
			_('支持配置多种独立告警渠道、触发事件、冷却防刷屏与恢复通知。告警发送采用异步故障隔离机制，即使告警不可达也绝不影响防直连保护，且不会成为业务流量绕过代理的通道。'));

		s = m.section(form.GridSection, 'notification', _('通知告警渠道列表'));
		s.addremove = true;
		s.anonymous = false;

		s.tab('general', _('渠道与触发条件'));
		s.tab('cred', _('接口凭据（日志自动脱敏）'));

		o = s.taboption('general', form.Flag, 'enabled', _('启用'));
		o.editable = true;
		o.default = '0';

		o = s.taboption('general', form.Value, 'name', _('通知配置名称'));
		o.rmempty = false;

		o = s.taboption('general', form.ListValue, 'channel', _('告警渠道类型'));
		o.value('syslog', _('系统日志 (Syslog)'));
		o.value('telegram', 'Telegram Bot');
		o.value('wecom', _('企业微信机器人'));
		o.value('dingtalk', _('钉钉机器人'));
		o.value('feishu', _('飞书机器人'));
		o.value('bark', 'Bark (iOS)');
		o.value('serverchan', _('Server 酱'));
		o.value('webhook', _('自定义 Webhook (JSON POST)'));
		o.value('smtp', _('SMTP 邮件通知'));
		o.default = 'syslog';

		o = s.taboption('general', form.MultiValue, 'events', _('告警触发事件'));
		o.value('blocked', _('触发动态熔断 (blocked)'));
		o.value('recovered', _('恢复健康联网 (recovered)'));
		o.value('exit_ip_change', _('代理出口 IP 变化 (exit_ip_change)'));
		o.value('fw_error', _('防火墙完整性异常 (fw_error)'));

		o = s.taboption('general', form.Flag, 'notify_recovery', _('恢复正常时发送恢复通知'));
		o.default = '1';

		o = s.taboption('general', form.Value, 'cooldown', _('同事件告警冷却时间（秒）'));
		o.datatype = 'uinteger';
		o.default = '60';

		o = s.taboption('general', form.Value, 'timeout', _('请求超时（秒）'));
		o.datatype = 'min(1)';
		o.default = '5';

		o = s.taboption('general', form.Value, 'retries', _('失败重试次数'));
		o.datatype = 'range(0,5)';
		o.default = '1';

		o = s.taboption('general', form.Value, 'template', _('自定义消息模板'));
		o.placeholder = '[{level}] 事件={event} 状态={state} 节点={node} 出口={exit_ip4} 原因={reason} 时间={time}';
		o.optional = true;

		/* Credentials Tab */
		o = s.taboption('cred', form.Value, 'webhook_url', _('Webhook / Bark 服务器 URL'));
		o.password = true;
		o.optional = true;

		o = s.taboption('cred', form.Value, 'bot_token', _('Telegram Bot Token'));
		o.password = true;
		o.depends('channel', 'telegram');

		o = s.taboption('cred', form.Value, 'chat_id', _('Telegram Chat ID'));
		o.depends('channel', 'telegram');

		o = s.taboption('cred', form.Value, 'bark_key', _('Bark Device Key'));
		o.password = true;
		o.depends('channel', 'bark');

		o = s.taboption('cred', form.Value, 'sendkey', _('Server 酱 SendKey'));
		o.password = true;
		o.depends('channel', 'serverchan');

		o = s.taboption('cred', form.Value, 'smtp_server', _('SMTP 服务器地址 (如 smtps://smtp.example.com:465)'));
		o.depends('channel', 'smtp');

		o = s.taboption('cred', form.Value, 'smtp_user', _('SMTP 发件账号'));
		o.depends('channel', 'smtp');

		o = s.taboption('cred', form.Value, 'smtp_pass', _('SMTP 密码 / 授权码'));
		o.password = true;
		o.depends('channel', 'smtp');

		o = s.taboption('cred', form.Value, 'smtp_to', _('收件人邮箱'));
		o.depends('channel', 'smtp');

		var statsDom = this.renderStatsAndLogs(stats, logRes);
		return m.render().then(function(mapEl) {
			return E('div', { 'class': 'ocks-wrap' }, [statsDom, mapEl]);
		});
	}
});
