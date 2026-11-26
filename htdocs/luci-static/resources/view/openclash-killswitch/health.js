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
			api.getDashboard()
		]);
	},

	renderActionToolbar: function(dash) {
		var st = (dash && dash.state) ? dash.state : {};
		var testOutput = E('pre', { 'class': 'ocks-code', 'style': 'display:none;margin-top:10px;' }, []);

		return E('div', { 'class': 'cbi-section' }, [
			E('h3', {}, [_('即时探测验证与当前代理出口 IP 快捷操作')]),
			E('div', { 'class': 'ocks-banner', 'style': 'margin-bottom:10px;' }, [
				_('当前代理公网出口 IPv4: '), E('strong', {}, [st.exit_ipv4 || _('未获取')]),
				' ｜ IPv6: ', E('strong', {}, [st.exit_ipv6 || _('未获取')]),
				E('div', { 'style': 'margin-top:4px;opacity:0.85;' }, [
					_('安全声明：1) 所有健康探测与公网 IP 查询均强制绑定本地代理端口执行，防止软路由直连成功造成误判；2) 不建议高频请求 Claude 等业务接口作为默认探测地址（默认使用轻量 generate_204）；3) 周期性公网 IP 查询不等同于对每一个 TCP/UDP 连接出口的实时证明。')
				])
			]),
			E('div', { 'class': 'ocks-btn-row' }, [
				E('button', {
					'class': 'btn cbi-button cbi-button-action',
					'click': function() {
						testOutput.style.display = 'block';
						testOutput.textContent = _('正在通过代理执行组合健康探测，请稍候...');
						return api.testHealth('default_hc').then(function(res) {
							testOutput.textContent = JSON.stringify(res || {}, null, 2);
						});
					}
				}, [_('测试默认健康检测配置 (default_hc)')]),
				E('button', {
					'class': 'btn cbi-button cbi-button-apply',
					'click': function() {
						return api.whitelistCurrentExitIp('default_exit').then(function(res) {
							if (res && res.ok) {
								ui.addNotification(null, E('p', _('已将当前代理出口 IP 一键加入白名单并启用白名单模式！')), 'info');
								window.location.reload();
							} else {
								ui.addNotification(null, E('p', _('未能通过代理查询到有效公网出口 IP，请先确认 OpenClash 代理连通正常。')), 'warning');
							}
						});
					}
				}, [_('将当前代理出口 IP 一键加入白名单')])
			]),
			testOutput
		]);
	},

	render: function(loaded) {
		var dash = loaded[1] || {};
		var m, s, o;

		m = new form.Map('openclash-killswitch', _('健康检测配置组与出口 IP 管理'),
			_('支持配置多个检测组与多种探测方法组合判定；出口 IP 白名单在严格模式下校验失败时默认禁止恢复联网。'));

		/* ==================== 1. 健康检测配置组 ==================== */
		s = m.section(form.GridSection, 'health_check', _('健康检测配置组'));
		s.addremove = true;
		s.anonymous = false;

		s.tab('methods', _('检测方式与判定逻辑'));
		s.tab('params', _('超时 / 阈值 / TLS 校验'));

		o = s.taboption('methods', form.Flag, 'enabled', _('启用'));
		o.editable = true;
		o.default = '1';

		o = s.taboption('methods', form.Value, 'name', _('配置组名称'));
		o.rmempty = false;

		o = s.taboption('methods', form.MultiValue, 'methods', _('组合检测方式'));
		o.value('oc_service', _('OpenClash 服务状态检测'));
		o.value('core_process', _('Clash/Mihomo 内核进程及 utun 检测'));
		o.value('local_port', _('本地代理端口监听检测'));
		o.value('mihomo_api', _('Mihomo API 状态与禁止 DIRECT 审计'));
		o.value('socks5_https', _('SOCKS5h 代理实际 HTTPS 请求检测'));
		o.value('http_proxy', _('HTTP/Mixed 代理实际连接检测'));
		o.value('dns_resolve', _('本地代理 DNS 解析检测'));
		o.value('node_status', _('代理节点存活检测'));
		o.value('exit_ip', _('公网出口 IP 白名单校验'));
		o.value('fw_integrity', _('双层防火墙规则完整性校验'));

		o = s.taboption('methods', form.ListValue, 'judge_mode', _('熔断判定逻辑'));
		o.value('any_fail', _('任意一个检测失败即熔断（最严格，推荐）'));
		o.value('critical_fail', _('指定关键检测项失败即熔断'));
		o.value('majority_fail', _('多数检测项失败才熔断'));
		o.value('all_fail', _('所有检测项均失败才熔断'));
		o.value('weighted', _('按综合权重得分阈值判定'));
		o.default = 'any_fail';

		o = s.taboption('methods', form.DynamicList, 'critical_methods', _('关键检测项列表'));
		o.depends('judge_mode', 'critical_fail');

		o = s.taboption('methods', form.Value, 'weight_threshold', _('最低健康得分百分比 (1-100)'));
		o.datatype = 'range(1,100)';
		o.default = '80';
		o.depends('judge_mode', 'weighted');

		o = s.taboption('params', form.Value, 'probe_url', _('主探测目标 URL'));
		o.default = 'https://cp.cloudflare.com/generate_204';

		o = s.taboption('params', form.Value, 'backup_probe_url', _('备用探测目标 URL'));
		o.default = 'https://www.gstatic.com/generate_204';

		o = s.taboption('params', form.Value, 'expected_http_code', _('预期 HTTP 状态码'));
		o.default = '204';

		o = s.taboption('params', form.Value, 'expected_body', _('预期响应内容特征（可选）'));
		o.optional = true;

		o = s.taboption('params', form.Value, 'dns_test_domain', _('DNS 探测域名'));
		o.default = 'example.com';

		o = s.taboption('params', form.Value, 'timeout', _('单次请求超时（秒）'));
		o.datatype = 'min(1)';
		o.default = '5';

		o = s.taboption('params', form.Value, 'concurrency', _('最大并发探测任务数'));
		o.datatype = 'range(1,8)';
		o.default = '3';

		o = s.taboption('params', form.Value, 'max_latency_ms', _('最大允许延迟阈值（毫秒，0=不限）'),
			_('设为 0 时只要代理返回预期状态码即视为正常，避免跨国线路延迟抖动引发误熔断；如需按延迟熔断可填写毫秒上限。'));
		o.datatype = 'min(0)';
		o.default = '0';

		o = s.taboption('params', form.Value, 'exit_ip_check_interval', _('公网出口 IP 轮询间隔（秒）'));
		o.datatype = 'min(5)';
		o.default = '30';

		o = s.taboption('params', form.Flag, 'tls_verify', _('强制验证 TLS 证书（安全必选）'),
			_('禁止通过默认关闭 TLS 证书验证来掩盖探测异常；严格模式下系统强制启用证书校验。'));
		o.default = '1';

		o = s.taboption('params', form.Value, 'ca_bundle', _('自定义 CA 根证书路径'));
		o.default = '/etc/ssl/certs/ca-certificates.crt';

		/* ==================== 2. 出口 IP 白名单管理 ==================== */
		s = m.section(form.GridSection, 'exit_ip', _('代理公网出口 IP 管理'),
			_('支持固定静态住宅/专线 IP 校验；注意 ASN 与国家地区地理数据库可能存在滞后与误差，严格固定出口场景优先使用 IPv4/CIDR 白名单。'));
		s.addremove = true;
		s.anonymous = false;

		o = s.option(form.Flag, 'enabled', _('启用出口限制'));
		o.editable = true;
		o.default = '0';

		o = s.option(form.Value, 'name', _('策略名称'));
		o.rmempty = false;

		o = s.option(form.ListValue, 'mode', _('限制模式'));
		o.value('unrestricted', _('不限制代理出口 IP'));
		o.value('whitelist', _('仅允许白名单内公网出口 IP / 网段'));
		o.default = 'unrestricted';

		o = s.option(form.ListValue, 'on_change', _('出口 IP 变化响应动作'));
		o.value('block', _('不匹配或异常变化时立即熔断（推荐）'));
		o.value('manual_confirm', _('出口 IP 变化时熔断并等待人工确认恢复'));
		o.value('alert', _('仅记录日志与发送告警通知'));
		o.default = 'block';

		o = s.option(form.DynamicList, 'ipv4_allow', _('允许的单个公网 IPv4 白名单'));
		o.optional = true;

		o = s.option(form.DynamicList, 'ipv4_cidr_allow', _('允许的公网 IPv4 CIDR 白名单'));
		o.optional = true;

		o = s.option(form.DynamicList, 'ipv6_allow', _('允许的公网 IPv6 地址白名单'));
		o.optional = true;

		o = s.option(form.DynamicList, 'ipv6_prefix_allow', _('允许的公网 IPv6 前缀白名单'));
		o.optional = true;

		o = s.option(form.DynamicList, 'ip_check_urls', _('公网 IPv4 查询服务 URL（经代理请求）'));
		o.optional = true;

		var bar = this.renderActionToolbar(dash);
		return m.render().then(function(mapEl) {
			return E('div', { 'class': 'ocks-wrap' }, [bar, mapEl]);
		});
	}
});
