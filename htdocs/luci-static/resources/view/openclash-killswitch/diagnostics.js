'use strict';
'require view';
'require ui';
'require openclash-killswitch.api as api';

return view.extend({
	load: function() {
		api.loadCss();
		return Promise.all([
			api.runDiagnostics(),
			api.getRules(),
			api.exportConfig(true)
		]);
	},

	render: function(loaded) {
		var diag = loaded[0] || {};
		var rulesData = loaded[1] || {};
		var exportedCfg = (loaded[2] && loaded[2].content) ? loaded[2].content : '';

		var diagOutput = E('pre', { 'class': 'ocks-code' }, [JSON.stringify(diag, null, 2)]);
		var rulesOutput = E('pre', { 'class': 'ocks-code' }, [rulesData.rules_text || _('暂无已加载规则。')]);
		var cfgTextarea = E('textarea', {
			'class': 'cbi-input-textarea',
			'rows': 10,
			'style': 'width:100%;font-family:monospace;font-size:12px;'
		}, [exportedCfg]);

		var counterRows = (Array.isArray(rulesData.counters) ? rulesData.counters : []).map(function(c) {
			return E('tr', { 'class': 'tr' }, [
				E('td', { 'class': 'td' }, [c.rule || '-']),
				E('td', { 'class': 'td' }, [String(c.packets || 0)]),
				E('td', { 'class': 'td' }, [String(c.bytes || 0) + ' B'])
			]);
		});
		if (!counterRows.length) {
			counterRows.push(E('tr', { 'class': 'tr placeholder' }, [
				E('td', { 'class': 'td', 'colspan': 3 }, [_('当前无命中规则计数器或运行于预览环境。')])
			]));
		}

		function triggerSim(mode, label) {
			return api.simulate(mode).then(function() {
				return api.control('check', '', 'global');
			}).then(function() {
				ui.addNotification(null, E('p', _('已执行非破坏性故障模拟：') + label + _('（可前往仪表盘观察状态机切换，完成后请点击“清除全部故障模拟”）。')), 'info');
			});
		}

		return E('div', { 'class': 'ocks-wrap' }, [
			/* 1. 一键全景诊断 */
			E('div', { 'class': 'cbi-section' }, [
				E('h3', {}, [_('一键安全诊断中心（自动脱敏 API Secret / Token / 密码）')]),
				E('div', { 'class': 'ocks-btn-row', 'style': 'margin-bottom:10px;' }, [
					E('button', {
						'class': 'btn cbi-button cbi-button-action',
						'click': function() {
							diagOutput.textContent = _('正在执行环境、代理连通性、DNS/IPv6/旁路由风险与防火墙规则全景诊断...');
							api.runDiagnostics().then(function(res) {
								diagOutput.textContent = JSON.stringify(res || {}, null, 2);
							});
						}
					}, [_('重新执行一键全景检测')]),
					E('button', {
						'class': 'btn cbi-button cbi-button-apply',
						'click': function() {
							var blob = new Blob([diagOutput.textContent || '{}'], { type: 'application/json' });
							var url = URL.createObjectURL(blob);
							var a = document.createElement('a');
							a.href = url;
							a.download = 'openclash-killswitch-diagnostic-report.json';
							document.body.appendChild(a);
							a.click();
							document.body.removeChild(a);
							URL.revokeObjectURL(url);
						}
					}, [_('下载脱敏诊断报告')])
				]),
				diagOutput
			]),

			/* 2. 非破坏性故障模拟中心 */
			E('div', { 'class': 'cbi-section' }, [
				E('h3', {}, [_('故障注入模拟演练（默认采用非破坏性安全模拟）')]),
				E('div', { 'class': 'ocks-banner', 'style': 'margin-bottom:10px;' }, [
					_('说明：以下模拟通过注入探针状态验证状态机熔断、防火墙第二层闭合与恢复防抖逻辑，不会停止您的真实 OpenClash 服务或删除第一层防直连基础规则。')
				]),
				E('div', { 'class': 'ocks-btn-row' }, [
					E('button', {
						'class': 'btn cbi-button cbi-button-negative',
						'click': function() { return triggerSim('health_fail', _('代理健康探测失败')); }
					}, [_('模拟代理探测失败')]),
					E('button', {
						'class': 'btn cbi-button cbi-button-negative',
						'click': function() { return triggerSim('port_closed', _('本地代理端口关闭')); }
					}, [_('模拟代理端口关闭')]),
					E('button', {
						'class': 'btn cbi-button cbi-button-negative',
						'click': function() { return triggerSim('fw_missing', _('防火墙规则异常告警')); }
					}, [_('模拟防火墙规则丢失检测')]),
					E('button', {
						'class': 'btn cbi-button cbi-button-negative',
						'click': function() { return triggerSim('exit_ip_change', _('公网出口 IP 突变 (203.0.113.250)')); }
					}, [_('模拟公网出口 IP 变化')]),
					E('button', {
						'class': 'btn cbi-button cbi-button-positive',
						'click': function() {
							return api.simulate('none').then(function() {
								return api.control('check', '', 'global');
							}).then(function() {
								ui.addNotification(null, E('p', _('已清除所有模拟标志并触发恢复重检。')), 'info');
							});
						}
					}, [_('清除全部故障模拟并触发恢复检测')])
				])
			]),

			/* 3. 实时双层防火墙规则与数据包计数器 */
			E('div', { 'class': 'cbi-section' }, [
				E('h3', {}, [_('双层防火墙规则计数器与内核规则详情')]),
				E('table', { 'class': 'table cbi-section-table', 'style': 'margin-bottom:12px;' }, [
					E('tr', { 'class': 'tr table-titles' }, [
						E('th', { 'class': 'th' }, [_('规则标识')]),
						E('th', { 'class': 'th' }, [_('命中包数 (Packets)')]),
						E('th', { 'class': 'th' }, [_('命中字节数 (Bytes)')])
					])
				].concat(counterRows)),
				E('details', {}, [
					E('summary', { 'style': 'cursor:pointer;font-weight:600;margin-bottom:8px;' }, [_('展开查看当前内核防火墙完整规则表')]),
					rulesOutput
				])
			]),

			/* 4. 配置备份、导入、导出与一键回滚 */
			E('div', { 'class': 'cbi-section' }, [
				E('h3', {}, [_('配置导入 / 导出 / 安全回滚')]),
				cfgTextarea,
				E('div', { 'class': 'ocks-btn-row', 'style': 'margin-top:10px;' }, [
					E('button', {
						'class': 'btn cbi-button cbi-button-save',
						'click': function() {
							return api.importConfig(cfgTextarea.value).then(function(res) {
								if (res && res.ok) {
									ui.addNotification(null, E('p', _('UCI 配置已通过安全校验并原子导入生效！')), 'info');
								} else {
									ui.addNotification(null, E('p', _('配置导入被拒绝：存在语法错误、严格模式违规或关键管理 IP 冲突。')), 'danger');
								}
							});
						}
					}, [_('校验并导入上方 UCI 配置')]),
					E('button', {
						'class': 'btn cbi-button cbi-button-reset',
						'click': function() {
							return api.safeApply('rollback', 60).then(function(res) {
								if (res && res.ok) {
									ui.addNotification(null, E('p', _('已回滚至上一份已知可用配置快照（保持 Fail-Closed 保护）。')), 'warning');
									window.location.reload();
								} else {
									ui.addNotification(null, E('p', _('暂无可回滚的历史快照。')), 'warning');
								}
							});
						}
					}, [_('回滚至上一份安全配置快照')])
				])
			])
		]);
	},

	handleSaveApply: null,
	handleSave: null,
	handleReset: null
});
