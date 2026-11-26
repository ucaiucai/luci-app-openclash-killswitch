'use strict';
'require view';
'require form';
'require uci';
'require ui';
'require openclash-killswitch.api as api';

return view.extend({
	load: function() {
		api.loadCss();
		return uci.load('openclash-killswitch');
	},

	render: function() {
		var m, s, o;

		m = new form.Map('openclash-killswitch', _('OpenClash Kill Switch - 全局与联动配置'),
			_('遵循 Fail-Closed 故障闭合原则：防火墙第一层永久阻断未经授权的直连转发，健康检测控制第二层动态熔断。所有参数修改保存后自动重载，危险配置提供限时自动回滚保护。'));

		/* ==================== 1. 全局核心配置 ==================== */
		s = m.section(form.NamedSection, 'global', 'global', _('全局防泄漏与系统策略'));
		s.tab('core', _('基础保护模式'));
		s.tab('lan', _('局域网与管理权限'));
		s.tab('recovery', _('熔断与恢复阈值'));
		s.tab('log', _('日志与安全确认'));

		o = s.taboption('core', form.Flag, 'enabled', _('启用 Kill Switch 保护'),
			_('警告：停用插件并在确认后应用将解除防直连防火墙规则。'));
		o.rmempty = false;

		o = s.taboption('core', form.ListValue, 'mode', _('保护运行模式'),
			_('严格模式下强制阻断一切潜在直连泄漏组合；非严格或仅告警模式存在泄漏风险。'));
		o.value('strict', _('严格保护模式（Fail-Closed，推荐）'));
		o.value('smart', _('智能保护模式（允许非严格设备级豁免，存在风险）'));
		o.value('monitor_only', _('仅检测告警模式（不执行阻断，仅记录告警！）'));
		o.default = 'strict';

		o = s.taboption('core', form.Flag, 'strict_no_leak', _('严格防泄漏锁定'),
			_('严格模式下必须保持开启，禁止任何为了恢复联网而放开直连的行为。'));
		o.default = '1';
		o.validate = function(section_id, value) {
			var mode = this.section.formvalue(section_id, 'mode');
			if (mode === 'strict' && value !== '1') {
				return _('严格保护模式下不允许关闭“严格防泄漏锁定”！');
			}
			return true;
		};

		o = s.taboption('core', form.ListValue, 'firewall_backend', _('防火墙后端选择'),
			_('自动识别实际活跃的 fw4 (nftables) 或 fw3 (iptables/ip6tables) 运行状态。'));
		o.value('auto', _('自动识别（推荐）'));
		o.value('fw4', _('强制 Firewall4 + nftables'));
		o.value('fw3', _('强制 Firewall3 + iptables/ipset'));
		o.default = 'auto';

		o = s.taboption('core', form.ListValue, 'topology', _('网络拓扑模式'),
			_('自动识别主路由/单网口旁路由/双网口旁路由/单臂路由/独立 VLAN，也可手动指定。'));
		o.value('auto', _('自动识别（推荐）'));
		o.value('main_router', _('主路由模式'));
		o.value('single_nic_bypass', _('单网口旁路由模式'));
		o.value('dual_nic_bypass', _('双网口旁路由模式'));
		o.value('router_on_a_stick', _('单臂路由模式'));
		o.value('isolated_vlan', _('独立 VLAN 隔离模式'));
		o.value('multi_lan', _('多 LAN 网段'));
		o.value('multi_wan', _('多 WAN 模式'));
		o.default = 'auto';

		o = s.taboption('core', form.Flag, 'boot_block', _('开机默认熔断阻断'),
			_('系统启动阶段（早于网络转发与 OpenClash 启动）即进入阻断态，待健康校验通过后才解除第二层动态熔断。'));
		o.default = '1';

		o = s.taboption('core', form.Flag, 'ipv4_protect', _('启用 IPv4 防泄漏保护'));
		o.default = '1';

		o = s.taboption('core', form.Flag, 'ipv6_protect', _('启用 IPv6 防泄漏保护'));
		o.default = '1';

		o = s.taboption('core', form.ListValue, 'ipv6_mode', _('IPv6 保护策略'));
		o.value('block_wan', _('禁止受保护设备 IPv6 互联网直连（仅保留局域网，最稳妥）'));
		o.value('proxy_all', _('IPv6 全部强制经代理（需 OpenClash 开启 IPv6 代理）'));
		o.value('lan_only', _('仅保留 IPv6 链路本地与局域网通信'));
		o.value('allowlist', _('按自定义 IPv6 白名单控制'));
		o.default = 'block_wan';
		o.depends('ipv6_protect', '1');

		o = s.taboption('core', form.Flag, 'dns_leak_protect', _('启用 DNS 泄漏保护'),
			_('拦截非授权 TCP/UDP 53 与 DoT 853 直连转发，并结合全流量代理封堵 DoH/QUIC 绕过。'));
		o.default = '1';

		o = s.taboption('core', form.Flag, 'forbid_direct', _('禁止 OpenClash DIRECT 回退'),
			_('当 OpenClash 切换至全局直连 (direct) 模式或主策略组节点回退至 DIRECT 时立即触发熔断保护。'));
		o.default = '1';

		o = s.taboption('core', form.Flag, 'forbid_direct_connections', _('规则模式下严禁单连接命中 DIRECT（仅全代理设备开启）'),
			_('OpenClash 处于 global 全局模式时自动生效；若处于 rule 分流模式且允许国内网站直连，请保持关闭以免误熔断。'));
		o.default = '0';

		o = s.taboption('core', form.Flag, 'strict_output_restriction', _('严格限制 Clash 进程自身 OUTPUT 出口（实验高级项）'),
			_('仅当所有代理节点服务器均为固定静态 IP 时可用：在内核 OUTPUT 链锁定 Clash 仅允许连接代理服务器 IP。动态域名节点请保持关闭以免影响节点解析。'));
		o.default = '0';

		o = s.taboption('core', form.Flag, 'reload_protect', _('防火墙重载无窗口保护'),
			_('通过独立 nftables 表与 ruleset-post / firewall.include 消除 OpenClash 重载 5 秒空窗泄漏。'));
		o.default = '1';

		o = s.taboption('core', form.Flag, 'fw_integrity_check', _('周期检查防火墙规则完整性'));
		o.default = '1';

		o = s.taboption('core', form.Flag, 'offload_check', _('流量卸载兼容性检查'));
		o.default = '1';

		/* LAN & Admin Tab */
		o = s.taboption('lan', form.Flag, 'allow_lan', _('保留局域网内部通信（打印机 / NAS / 内网服务）'),
			_('注意：即便保留局域网通信，受保护设备发往局域网网关 53/853 的外部 DNS 查询仍会被优先拦截防止泄漏。'));
		o.default = '1';

		o = s.taboption('lan', form.Flag, 'allow_soft_router_admin', _('始终允许访问软路由管理界面（防锁死推荐开启）'),
			_('在熔断期间保留对软路由 SSH(22) 与 LuCI(80/443) 的非 DNAT 本地管理访问。'));
		o.default = '1';

		o = s.taboption('lan', form.Flag, 'allow_main_router_admin', _('允许受保护设备直接访问主路由管理地址'),
			_('默认关闭，以防终端通过主路由 HTTP 代理或网关接口泄漏信息。'));
		o.default = '0';

		o = s.taboption('lan', form.Flag, 'allow_lan_services', _('允许访问局域网 NAS 及打印机网段'));
		o.default = '1';

		/* Recovery & Breaker Tab */
		o = s.taboption('recovery', form.Flag, 'auto_recover', _('代理恢复健康后自动解除动态熔断'),
			_('关闭后进入熔断状态需人工在仪表盘或 CLI 执行恢复确认。'));
		o.default = '1';

		o = s.taboption('recovery', form.Flag, 'block_on_fw_error', _('防火墙异常时强制熔断'));
		o.default = '1';

		o = s.taboption('recovery', form.Flag, 'block_on_oc_stop', _('OpenClash 停止或内核退出时立即熔断'));
		o.default = '1';

		o = s.taboption('recovery', form.Flag, 'block_on_cfg_error', _('配置异常时强制安全阻断'));
		o.default = '1';

		o = s.taboption('recovery', form.Value, 'check_interval', _('健康检测间隔（秒）'));
		o.datatype = 'uinteger';
		o.default = '2';

		o = s.taboption('recovery', form.Value, 'check_timeout', _('单次探测连接超时（秒）'));
		o.datatype = 'uinteger';
		o.default = '2';

		o = s.taboption('recovery', form.Value, 'fail_threshold', _('连续失败触发熔断次数'));
		o.datatype = 'min(1)';
		o.default = '1';

		o = s.taboption('recovery', form.Value, 'recover_threshold', _('连续成功解除熔断次数'));
		o.datatype = 'min(1)';
		o.default = '5';

		o = s.taboption('recovery', form.Value, 'recover_hold_seconds', _('恢复前需持续健康最短秒数'));
		o.datatype = 'uinteger';
		o.default = '0';

		o = s.taboption('recovery', form.Value, 'cooldown_seconds', _('防抖冷却时间（秒）'));
		o.datatype = 'uinteger';
		o.default = '3';

		/* Log & Safe Confirm Tab */
		o = s.taboption('log', form.Flag, 'log_enabled', _('启用运行日志记录'));
		o.default = '1';

		o = s.taboption('log', form.ListValue, 'log_level', _('日志记录级别'));
		o.value('DEBUG', 'DEBUG');
		o.value('INFO', 'INFO');
		o.value('WARN', 'WARN');
		o.value('ERROR', 'ERROR');
		o.default = 'INFO';

		o = s.taboption('log', form.Value, 'log_max_kb', _('内存日志大小上限（KB）'),
			_('默认保存在 tmpfs 内存文件系统并自动轮转，避免高频写入路由器 Flash。'));
		o.datatype = 'min(64)';
		o.default = '512';

		o = s.taboption('log', form.Flag, 'log_persist', _('将关键熔断/恢复事件同步归档至持久化目录'));
		o.default = '0';

		o = s.taboption('log', form.Flag, 'stats_enabled', _('启用历史统计与趋势采集'),
			_('超低内存路由器可关闭统计采样以节省资源。'));
		o.default = '1';

		o = s.taboption('log', form.Value, 'confirm_timeout', _('危险网络配置限时确认超时（秒）'),
			_('使用“限时安全应用”后，若超时未在页面确认连接正常，后台自动回滚至修改前快照。'));
		o.datatype = 'min(15)';
		o.default = '60';

		/* ==================== 2. OpenClash 联动参数 ==================== */
		s = m.section(form.NamedSection, 'openclash', 'openclash', _('OpenClash 联动配置'),
			_('默认自动读取 /etc/config/openclash 与运行态 YAML 及 Mihomo External Controller API；留空项自动探测，填写后以手动覆盖值为准。'));

		o = s.option(form.Flag, 'auto_detect', _('自动读取 OpenClash 配置与端口'));
		o.default = '1';

		o = s.option(form.Value, 'install_dir', _('OpenClash 安装目录'));
		o.placeholder = '/etc/openclash';

		o = s.option(form.Value, 'running_mode', _('手动指定代理运行模式（留空自动）'));
		o.placeholder = 'fake-ip / fake-ip-tun / fake-ip-mix / redir-host';

		o = s.option(form.Value, 'socks_port', _('SOCKS5 代理端口（留空自动）'));
		o.datatype = 'port';
		o.placeholder = '7891';

		o = s.option(form.Value, 'mixed_port', _('Mixed 混合端口（留空自动）'));
		o.datatype = 'port';
		o.placeholder = '7893';

		o = s.option(form.Value, 'redir_port', _('REDIRECT 端口（留空自动）'));
		o.datatype = 'port';
		o.placeholder = '7892';

		o = s.option(form.Value, 'tproxy_port', _('TProxy 端口（留空自动）'));
		o.datatype = 'port';
		o.placeholder = '7895';

		o = s.option(form.Value, 'dns_port', _('OpenClash DNS 端口（留空自动）'));
		o.datatype = 'port';
		o.placeholder = '7874';

		o = s.option(form.Value, 'api_host', _('External Controller 地址'));
		o.placeholder = '127.0.0.1';

		o = s.option(form.Value, 'api_port', _('External Controller 端口（留空自动）'));
		o.datatype = 'port';
		o.placeholder = '9090';

		o = s.option(form.Value, 'api_secret', _('External Controller API Secret（留空自动读取）'));
		o.password = true;

		o = s.option(form.Value, 'proxy_group', _('指定监控策略组名称（留空自动识别主策略组）'));
		o.placeholder = 'Proxy / GLOBAL';

		o = s.option(form.Value, 'tun_device', _('TUN 虚拟网卡名称'));
		o.default = 'utun';

		o = s.option(form.Value, 'fwmark', _('OpenClash 策略路由防火墙标记 (fwmark)'));
		o.default = '0x162';

		/* ==================== 3. 定时保护策略 ==================== */
		s = m.section(form.GridSection, 'schedule', _('定时策略管理'),
			_('严格模式下，“临时暂停检测”仅暂停主动探测，绝不会自动解除第一层永久防直连规则。'));
		s.addremove = true;
		s.anonymous = false;

		o = s.option(form.Flag, 'enabled', _('启用'));
		o.editable = true;
		o.default = '1';

		o = s.option(form.Value, 'name', _('策略名称'));
		o.rmempty = false;

		o = s.option(form.ListValue, 'mode', _('执行模式'));
		o.value('all_day', _('全天持续启用'));
		o.value('workdays', _('工作日启用（周一至周五）'));
		o.value('custom_days', _('指定星期启用'));
		o.value('time_ranges', _('指定时间段启用'));
		o.value('temp_block', _('临时强制熔断'));
		o.value('pause_check', _('临时暂停健康检测（保留防直连基础层）'));
		o.default = 'all_day';

		o = s.option(form.DynamicList, 'weekdays', _('指定星期 (1-7)'));
		o.depends('mode', 'custom_days');

		o = s.option(form.DynamicList, 'time_ranges', _('时间段 (HH:MM-HH:MM)'));
		o.depends('mode', 'time_ranges');

		return m.render().then(function(mapEl) {
			var safeBar = E('div', { 'class': 'ocks-banner', 'style': 'margin-bottom:12px;' }, [
				E('strong', {}, [_('防失联限时应用机制：')]),
				_('修改关键网络或接口参数后，您也可以点击右侧按钮开启带倒计时自动回滚的安全确认窗口： '),
				E('button', {
					'class': 'btn cbi-button cbi-button-action',
					'click': ui.createHandlerFn(this, function() {
						return m.save().then(function() {
							return api.safeApply('begin', 60);
						}).then(function() {
							ui.addNotification(null, E('p', _('已开启 60 秒安全确认窗口，请前往“运行状态仪表盘”点击“确认保留配置”，逾期未确认将自动回滚！')), 'warning');
						});
					})
				}, [_('保存并开启 60 秒限时确认应用')])
			]);
			return E('div', {}, [safeBar, mapEl]);
		});
	}
});
