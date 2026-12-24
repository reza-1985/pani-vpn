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

var I18N = {
	en: {
		coreOn: 'Core: Running',
		coreOff: 'Core: Stopped',
		lanTun: 'LAN TUN',
		lanTunTip: 'Route all LAN devices through VPN',
		routerVpn: 'Router VPN',
		routerVpnTip: 'Also route router\u2019s own traffic through VPN',
		turnOffCore: 'Turn Off Core',
		turnOnCore: 'Turn On Core',
		update: 'Update',
		fullscreen: 'Fullscreen',
		langBtn: 'فارسی',
		stopping: 'Stopping Pani VPN Core...',
		starting: 'Starting Pani VPN Core...',
		enablingTun: 'Enabling LAN TUN...',
		disablingTun: 'Disabling LAN TUN...',
		enablingRouter: 'Enabling Router VPN...',
		disablingRouter: 'Disabling Router VPN...',
		checkingUpdate: 'Checking for updates...',
		upToDateTitle: 'Pani VPN Update',
		upToDateMsg: 'You are already on the latest version (v%s).',
		newVerMsg: 'A new version is available: v%s (installed: v%s).',
		preserveMsg: 'Your accounts and settings in /etc/pani-vpn will be preserved.',
		cancel: 'Cancel',
		updateNow: 'Update Now',
		downloading: 'Downloading and installing v%s...',
		ok: 'OK',
		coreStoppedWarn: 'Pani VPN core is currently stopped. Click "Turn On" above to start it.',
		httpsWarn: 'LuCI is open over HTTPS, so browsers block embedded HTTP iframes. Open LuCI via HTTP or click below:',
		ipFullBadge: 'ip-full missing',
		rtTableBadge: 'Route error (table 100)',
		ipFullMissingWarn: 'Warning: ip-full (iproute2) is not installed (%s detected). LAN TUN policy routing (table 100) will stay empty and raw IP traffic (e.g. Telegram Desktop) will leak outside the VPN. Run: apk update && apk add ip-full && /etc/init.d/pani-vpn restart (or opkg update && opkg install ip-full).',
		rtTableMissingWarn: 'Warning: Routing table 100 has no default route via pani0. Raw IP traffic is bypassing the VPN! Check logread -e pani-vpn or run /etc/init.d/pani-vpn status_detail.'
	},
	fa: {
		coreOn: 'هسته: فعال',
		coreOff: 'هسته: متوقف',
		lanTun: 'تونل کل شبکه (LAN)',
		lanTunTip: 'عبور ترافیک تمام دستگاه‌های شبکه از VPN',
		routerVpn: 'تونل خود روتر',
		routerVpnTip: 'عبور ترافیک خروجی خود روتر از VPN',
		turnOffCore: 'خاموش کردن هسته',
		turnOnCore: 'روشن کردن هسته',
		update: 'به‌روزرسانی',
		fullscreen: 'تمام‌صفحه',
		langBtn: 'EN',
		stopping: 'در حال توقف Pani VPN...',
		starting: 'در حال راه‌اندازی Pani VPN...',
		enablingTun: 'در حال فعال‌سازی تونل کل شبکه...',
		disablingTun: 'در حال غیرفعال‌سازی تونل کل شبکه...',
		enablingRouter: 'در حال فعال‌سازی VPN برای خود روتر...',
		disablingRouter: 'در حال غیرفعال‌سازی VPN برای خود روتر...',
		checkingUpdate: 'در حال بررسی نسخه جدید...',
		upToDateTitle: 'به‌روزرسانی Pani VPN',
		upToDateMsg: 'شما هم‌اکنون روی آخرین نسخه (v%s) هستید.',
		newVerMsg: 'نسخه جدید موجود است: v%s (نسخه فعلی: v%s).',
		preserveMsg: 'اکانت‌ها و تنظیمات شما در /etc/pani-vpn حفظ می‌شوند.',
		cancel: 'انصراف',
		updateNow: 'نصب آپدیت',
		downloading: 'در حال دانلود و نصب نسخه v%s...',
		ok: 'تأیید',
		coreStoppedWarn: 'هسته Pani VPN متوقف است. برای شروع، دکمه «شروع هسته» را بزنید.',
		httpsWarn: 'پنل LuCI با HTTPS باز شده و مرورگر نمایش iframe را مسدود کرده است. از لینک زیر استفاده کنید:',
		ipFullBadge: 'ip-full نصب نیست',
		rtTableBadge: 'خطای مسیر (جدول ۱۰۰)',
		ipFullMissingWarn: 'هشدار: بسته ip-full (iproute2) نصب نیست (نسخه فعلی: %s). جدول مسیریابی ۱۰۰ برای تونل LAN خالی می‌ماند و ترافیک IP خام (مثل تلگرام دسکتاپ) مستقیم خارج می‌شود. دستور رفع مشکل: apk update && apk add ip-full && /etc/init.d/pani-vpn restart (یا opkg update && opkg install ip-full).',
		rtTableMissingWarn: 'هشدار: جدول مسیریابی ۱۰۰ مسیر پیش‌فرض (default) روی pani0 ندارد و ترافیک IP خام از VPN عبور نمی‌کند! خروجی logread -e pani-vpn یا /etc/init.d/pani-vpn status_detail را بررسی کنید.'
	}
};

function getLang() {
	try {
		var saved = window.localStorage.getItem('pani_luci_lang');
		if (saved === 'fa' || saved === 'en') return saved;
	} catch (e) {}
	return (navigator.language && navigator.language.indexOf('fa') === 0) ? 'fa' : 'en';
}

return view.extend({
	load: function() {
		return callStatus().catch(function() {
			return { running: false, tun_enabled: false, router_vpn: false, tun_up: false, dashboard_port: 10820, version: '', arch: '' };
		});
	},

	render: function(st) {
		var lang = getLang();
		var t = I18N[lang] || I18N.en;
		var isRtl = (lang === 'fa');
		var host = window.location.hostname || '192.168.20.1';
		var port = (st && st.dashboard_port) ? st.dashboard_port : 10820;
		var dashUrl = 'http://' + host + ':' + port + '/app/?lang=' + lang;
		var isHttps = window.location.protocol === 'https:';

		var badgeStyle = function(ok) {
			return 'display:inline-flex;align-items:center;gap:5px;padding:3px 10px;border-radius:999px;font-weight:600;font-size:12px;' +
				(ok ? 'background:rgba(22,163,74,0.18);color:#4ade80;border:1px solid rgba(74,222,128,0.35);'
				    : 'background:rgba(100,116,139,0.2);color:#94a3b8;border:1px solid rgba(148,163,184,0.25);');
		};

		var makeSwitch = function(checked, label, tip, onToggle) {
			var trackBg = checked ? '#7c3aed' : 'rgba(100,116,139,0.45)';
			var knobPos = checked ? 'translateX(18px)' : 'translateX(0)';
			return E('label', {
				'title': tip,
				'style': 'display:inline-flex;align-items:center;gap:8px;padding:5px 11px;border-radius:999px;cursor:pointer;user-select:none;' +
					'background:' + (checked ? 'rgba(124,58,237,0.14)' : 'rgba(148,163,184,0.08)') + ';' +
					'border:1px solid ' + (checked ? 'rgba(167,139,250,0.45)' : 'rgba(148,163,184,0.22)') + ';',
				'click': function(ev) {
					ev.preventDefault();
					onToggle();
				}
			}, [
				E('span', {
					'style': 'position:relative;display:inline-block;width:36px;height:18px;border-radius:999px;background:' + trackBg + ';transition:background .15s;flex-shrink:0;direction:ltr;'
				}, [
					E('span', {
						'style': 'position:absolute;top:2px;left:2px;width:14px;height:14px;border-radius:50%;background:#fff;transition:transform .15s;transform:' + knobPos + ';'
					})
				]),
				E('span', { 'style': 'font-size:12.5px;font-weight:600;white-space:nowrap;' }, label)
			]);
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
				if (res && res.warning) {
					ui.addNotification(null, E('p', res.warning), 'warning');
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
			ui.showModal(t.upToDateTitle, [
				E('p', { 'class': 'spinning' }, t.checkingUpdate)
			]);
			callCheckUpdate().then(function(res) {
				if (!res || res.ok === false) {
					ui.hideModal();
					ui.addNotification(null, E('p', (res && res.error) ? res.error : 'Could not check for updates.'), 'error');
					return;
				}
				if (res.up_to_date) {
					ui.showModal(t.upToDateTitle, [
						E('p', { 'dir': isRtl ? 'rtl' : 'ltr' }, t.upToDateMsg.replace('%s', res.current)),
						E('div', { 'class': 'right' }, [
							E('button', {
								'class': 'btn cbi-button-positive',
								'click': ui.hideModal
							}, t.ok)
						])
					]);
					return;
				}
				ui.showModal(t.upToDateTitle, [
					E('p', { 'dir': isRtl ? 'rtl' : 'ltr' }, t.newVerMsg.replace('%s', res.latest).replace('%s', res.current || '?')),
					E('p', { 'dir': isRtl ? 'rtl' : 'ltr', 'style': 'opacity:0.8;' }, t.preserveMsg),
					E('div', { 'class': 'right', 'style': 'display:flex;justify-content:flex-end;gap:8px;' }, [
						E('button', {
							'class': 'btn',
							'click': ui.hideModal
						}, t.cancel),
						E('button', {
							'class': 'btn cbi-button-positive',
							'click': function() {
								runAction(callUpdate, t.downloading.replace('%s', res.latest));
							}
						}, t.updateNow)
					])
				]);
			}).catch(function(err) {
				ui.hideModal();
				ui.addNotification(null, E('p', String(err)), 'error');
			});
		};

		var verLabel = st.version ? ('v' + st.version + (st.arch ? ' (' + st.arch + ')' : '')) : '';

		var tunHealthy = !(st.tun_enabled && (st.ip_full === false || st.rt_table_ok === false));
		var warnBadgeStyle = 'display:inline-flex;align-items:center;gap:5px;padding:3px 10px;border-radius:999px;font-weight:600;font-size:12px;background:rgba(234,179,8,0.18);color:#facc15;border:1px solid rgba(250,204,21,0.4);';

		var controls = E('div', {
			'dir': isRtl ? 'rtl' : 'ltr',
			'style': 'display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:12px;padding:12px 16px;margin-bottom:12px;border-radius:10px;background:var(--background-color-medium,#1e293b);border:1px solid rgba(148,163,184,0.2);'
		}, [
			E('div', { 'style': 'display:flex;align-items:center;flex-wrap:wrap;gap:8px;' }, [
				E('strong', { 'style': 'font-size:15px;' }, 'Pani VPN'),
				verLabel ? E('span', { 'dir': 'ltr', 'style': 'font-size:12px;opacity:0.7;' }, verLabel) : '',
				E('span', { 'style': badgeStyle(st.running) }, st.running ? t.coreOn : t.coreOff),
				!tunHealthy ? E('span', { 'style': warnBadgeStyle }, st.ip_full === false ? t.ipFullBadge : t.rtTableBadge) : ''
			]),
			E('div', { 'style': 'display:flex;align-items:center;flex-wrap:wrap;gap:8px;' }, [
				makeSwitch(!!st.tun_enabled, t.lanTun, t.lanTunTip, function() {
					runAction(st.tun_enabled ? callTunOff : callTunOn, st.tun_enabled ? t.disablingTun : t.enablingTun);
				}),
				makeSwitch(!!st.router_vpn, t.routerVpn, t.routerVpnTip, function() {
					runAction(st.router_vpn ? callRouterOff : callRouterOn, st.router_vpn ? t.disablingRouter : t.enablingRouter);
				})
			]),
			E('div', { 'style': 'display:flex;flex-wrap:wrap;align-items:center;gap:6px;' }, [
				E('button', {
					'class': st.running ? 'btn cbi-button-negative' : 'btn cbi-button-positive',
					'click': function() {
						runAction(st.running ? callStop : callStart, st.running ? t.stopping : t.starting);
					}
				}, st.running ? t.turnOffCore : t.turnOnCore),
				E('button', {
					'class': 'btn cbi-button-neutral',
					'click': checkAndPromptUpdate
				}, t.update),
				E('a', {
					'class': 'btn cbi-button-action',
					'href': dashUrl,
					'target': '_blank',
					'rel': 'noopener'
				}, t.fullscreen),
				E('button', {
					'class': 'btn',
					'style': 'min-width:44px;font-weight:600;',
					'click': function() {
						try { window.localStorage.setItem('pani_luci_lang', isRtl ? 'en' : 'fa'); } catch (e) {}
						window.location.reload();
					}
				}, t.langBtn)
			])
		]);

		var warnings = [];
		if (st.tun_enabled && st.ip_full === false) {
			warnings.push(E('div', { 'class': 'alert-message warning', 'dir': isRtl ? 'rtl' : 'ltr', 'style': 'margin-bottom:10px;' },
				t.ipFullMissingWarn.replace('%s', st.ip_kind || 'busybox')));
		} else if (st.tun_enabled && st.rt_table_ok === false) {
			warnings.push(E('div', { 'class': 'alert-message warning', 'dir': isRtl ? 'rtl' : 'ltr', 'style': 'margin-bottom:10px;' },
				t.rtTableMissingWarn));
		}

		var body;
		if (!st.running) {
			body = E('div', { 'class': 'alert-message warning', 'dir': isRtl ? 'rtl' : 'ltr' }, t.coreStoppedWarn);
		} else if (isHttps) {
			body = E('div', { 'class': 'alert-message info', 'dir': isRtl ? 'rtl' : 'ltr' }, [
				E('p', {}, t.httpsWarn),
				E('a', { 'class': 'btn cbi-button-apply', 'href': dashUrl, 'target': '_blank', 'rel': 'noopener' }, dashUrl)
			]);
		} else {
			body = E('iframe', {
				'src': dashUrl,
				'style': 'width:100%;height:78vh;min-height:620px;border:1px solid rgba(148,163,184,0.2);border-radius:10px;background:#0f172a;'
			});
		}

		var nodes = [ controls ];
		for (var wi = 0; wi < warnings.length; wi++) nodes.push(warnings[wi]);
		nodes.push(body);
		return E('div', { 'class': 'cbi-map' }, nodes);
	},

	handleSaveApply: null,
	handleSave: null,
	handleReset: null
});
