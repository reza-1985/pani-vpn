'use strict';
'require view';
'require rpc';
'require ui';

var callStatus      = rpc.declare({ object: 'pani-vpn', method: 'status' });
var callCheckUpdate = rpc.declare({ object: 'pani-vpn', method: 'check_update' });
var callStart       = rpc.declare({ object: 'pani-vpn', method: 'start' });
var callStop        = rpc.declare({ object: 'pani-vpn', method: 'stop' });
var callTunOn       = rpc.declare({ object: 'pani-vpn', method: 'tun_on' });
var callTunOff      = rpc.declare({ object: 'pani-vpn', method: 'tun_off' });
var callRouterOn    = rpc.declare({ object: 'pani-vpn', method: 'router_on' });
var callRouterOff   = rpc.declare({ object: 'pani-vpn', method: 'router_off' });
var callUpdate      = rpc.declare({ object: 'pani-vpn', method: 'update' });

return view.extend({
	load: function() {
		return callStatus().catch(function() {
			return { running: false, tun_enabled: false, router_vpn: false, tun_up: false, dashboard_port: 10820, version: '', arch: '' };
		});
	},

	render: function(st) {
		var host = window.location.hostname || '192.168.20.1';
		var port = (st && st.dashboard_port) ? st.dashboard_port : 10820;
		var dashUrl = 'http://' + host + ':' + port + '/app/';
		var isHttps = window.location.protocol === 'https:';

		var badgeStyle = function(ok) {
			return 'display:inline-block;padding:4px 10px;border-radius:999px;font-weight:600;font-size:12px;margin-right:8px;' +
				(ok ? 'background:#16a34a;color:#fff;' : 'background:#64748b;color:#fff;');
		};

		var runAction = function(fn, label) {
			ui.showModal(_('Pani VPN'), [
				E('p', { 'class': 'spinning' }, label)
			]);
			fn().then(function(res) {
				if (res && res.ok === false) {
					ui.hideModal();
					ui.addNotification(null, E('p', res.error || 'Action failed'), 'error');
					return;
				}
				window.setTimeout(function() {
					ui.hideModal();
					window.location.reload();
				}, 1500);
			}).catch(function(err) {
				ui.hideModal();
				ui.addNotification(null, E('p', String(err)), 'error');
			});
		};

		var checkAndPromptUpdate = function() {
			ui.showModal(_('Pani VPN Update'), [
				E('p', { 'class': 'spinning' }, 'Checking for updates...')
			]);
			callCheckUpdate().then(function(res) {
				if (!res || res.ok === false) {
					ui.hideModal();
					ui.addNotification(null, E('p', (res && res.error) ? res.error : 'Could not check for updates.'), 'error');
					return;
				}
				if (res.up_to_date) {
					ui.showModal(_('Pani VPN Update'), [
						E('p', {}, 'You are already on the latest version (v' + res.current + ').'),
						E('div', { 'class': 'right' }, [
							E('button', {
								'class': 'btn cbi-button-positive',
								'click': ui.hideModal
							}, 'OK')
						])
					]);
					return;
				}
				ui.showModal(_('Pani VPN Update'), [
					E('p', {}, 'A new version is available: v' + res.latest + ' (installed: v' + (res.current || '?') + ').'),
					E('p', { 'style': 'opacity:0.8;' }, 'Your accounts and settings in /etc/pani-vpn will be preserved.'),
					E('div', { 'class': 'right', 'style': 'display:flex;justify-content:flex-end;gap:8px;' }, [
						E('button', {
							'class': 'btn',
							'click': ui.hideModal
						}, 'Cancel'),
						E('button', {
							'class': 'btn cbi-button-positive',
							'click': function() {
								runAction(callUpdate, 'Downloading and installing v' + res.latest + '...');
							}
						}, 'Update Now')
					])
				]);
			}).catch(function(err) {
				ui.hideModal();
				ui.addNotification(null, E('p', String(err)), 'error');
			});
		};

		var verLabel = st.version ? ('v' + st.version + (st.arch ? ' (' + st.arch + ')' : '')) : '';

		var controls = E('div', {
			'style': 'display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:10px;padding:12px 16px;margin-bottom:12px;border-radius:10px;background:var(--background-color-medium,#1e293b);border:1px solid rgba(148,163,184,0.2);'
		}, [
			E('div', { 'style': 'display:flex;align-items:center;flex-wrap:wrap;gap:6px;' }, [
				E('strong', { 'style': 'font-size:15px;margin-right:6px;' }, 'Pani VPN'),
				verLabel ? E('span', { 'style': 'font-size:12px;opacity:0.75;margin-right:8px;' }, verLabel) : '',
				E('span', { 'style': badgeStyle(st.running) }, st.running ? 'Core: Running' : 'Core: Stopped'),
				E('span', { 'style': badgeStyle(st.tun_enabled && st.tun_up) }, (st.tun_enabled && st.tun_up) ? 'LAN TUN: ON' : 'LAN TUN: OFF'),
				E('span', { 'style': badgeStyle(st.tun_enabled && st.tun_up && st.router_vpn) },
					st.router_vpn ? ((st.tun_enabled && st.tun_up) ? 'Router VPN: ON' : 'Router VPN: Standby') : 'Router VPN: OFF')
			]),
			E('div', { 'style': 'display:flex;flex-wrap:wrap;gap:8px;' }, [
				E('button', {
					'class': st.running ? 'btn cbi-button-negative' : 'btn cbi-button-positive',
					'click': function() {
						runAction(st.running ? callStop : callStart, st.running ? 'Stopping Pani VPN...' : 'Starting Pani VPN...');
					}
				}, st.running ? 'Turn Off Core' : 'Turn On Core'),
				E('button', {
					'class': st.tun_enabled ? 'btn cbi-button-reset' : 'btn cbi-button-apply',
					'click': function() {
						runAction(st.tun_enabled ? callTunOff : callTunOn, st.tun_enabled ? 'Disabling LAN TUN...' : 'Enabling LAN TUN...');
					}
				}, st.tun_enabled ? 'Disable LAN TUN' : 'Enable LAN TUN'),
				E('button', {
					'class': st.router_vpn ? 'btn cbi-button-reset' : 'btn cbi-button-apply',
					'click': function() {
						runAction(st.router_vpn ? callRouterOff : callRouterOn, st.router_vpn ? 'Disabling Router VPN...' : 'Enabling Router VPN...');
					}
				}, st.router_vpn ? 'Disable Router VPN' : 'Enable Router VPN'),
				E('button', {
					'class': 'btn cbi-button-neutral',
					'click': checkAndPromptUpdate
				}, 'Update'),
				E('a', {
					'class': 'btn cbi-button-action',
					'href': dashUrl,
					'target': '_blank',
					'rel': 'noopener'
				}, 'Open Fullscreen')
			])
		]);

		var body;
		if (!st.running) {
			body = E('div', { 'class': 'alert-message warning' },
				'Pani VPN core is currently stopped. Click "Turn On Core" above to start it.');
		} else if (isHttps) {
			body = E('div', { 'class': 'alert-message info' }, [
				E('p', {}, 'LuCI is open over HTTPS, so browsers block embedded HTTP iframes. Open LuCI via HTTP or click below:'),
				E('a', { 'class': 'btn cbi-button-apply', 'href': dashUrl, 'target': '_blank', 'rel': 'noopener' }, dashUrl)
			]);
		} else {
			body = E('iframe', {
				'src': dashUrl,
				'style': 'width:100%;height:78vh;min-height:620px;border:1px solid rgba(148,163,184,0.2);border-radius:10px;background:#0f172a;'
			});
		}

		return E('div', { 'class': 'cbi-map' }, [ controls, body ]);
	},

	handleSaveApply: null,
	handleSave: null,
	handleReset: null
});
