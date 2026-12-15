'use strict';
'require baseclass';
'require fs';
'require rpc';

/*
 * Shared by the Status, Events and Settings pages of luci-app-igmpproxy-plus:
 * channel names, device names, the event log and its automatic analysis.
 */

var CHANNELS = '/etc/igmpproxy-channels.m3u';
var OCTET = '(?:25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)';
var MCAST = new RegExp('\\b(2(?:2[4-9]|3\\d)\\.' + OCTET + '\\.' + OCTET + '\\.' + OCTET + ')\\b');

var callLeases = rpc.declare({
	object: 'luci-rpc',
	method: 'getDHCPLeases',
	expect: { '': {} }
});

/*
 * Extracts the channel title after the #EXTINF header comma, ignoring commas
 * inside quoted attribute values (e.g. tvg-name="News, HD") while keeping
 * commas inside the channel title itself (e.g. "#EXTINF:-1,News, Live HD").
 */
function extinfTitle(line) {
	var inQuotes = false;
	for (var i = 0; i < line.length; i++) {
		var c = line.charAt(i);
		if (c === '"')
			inQuotes = !inQuotes;
		else if (c === ',' && !inQuotes)
			return line.slice(i + 1).trim();
	}
	return '';
}

/*
 * Channel list: M3U (#EXTINF title followed by a rtp://, udp:// or udpxy
 * http://.../rtp/ URL), or plain lines "239.1.1.1 Name", "239.1.1.1,Name",
 * "Name;239.1.1.1:5000". Returns { ip: name }.
 */
function parseChannels(text) {
	var map = {}, pending = null;
	(text || '').split(/\r?\n/).forEach(function(line) {
		line = line.trim();
		if (!line)
			return;
		if (/^#EXTINF/i.test(line)) {
			var title = extinfTitle(line), tvg = line.match(/tvg-name="([^"]+)"/i);
			pending = title || (tvg ? tvg[1].trim() : null);
			return;
		}
		if (line.charAt(0) == '#')
			return;
		var ip = line.match(MCAST);
		if (!ip) {
			pending = null;
			return;
		}
		var name = pending;
		if (!name) {
			var tokRe = new RegExp('[^\\s,;|]*\\b' + ip[1].replace(/\./g, '\\.') + '[^\\s,;|]*');
			name = line.replace(tokRe, '')
				.replace(/^[\s,;:|\t-]+|[\s,;:|\t-]+$/g, '').trim();
		}
		if (name)
			map[ip[1]] = name;
		pending = null;
	});
	return map;
}

function pad(n) { return (n < 10 ? '0' : '') + n; }

return baseclass.extend({
	CHANNELS: CHANNELS,
	parseChannels: parseChannels,

	loadChannelText: function() {
		return L.resolveDefault(fs.read(CHANNELS), '');
	},

	loadChannels: function() {
		return this.loadChannelText().then(parseChannels);
	},

	saveChannels: function(text) {
		return fs.write(CHANNELS, text || '');
	},

	fetchNames: function() {
		return L.resolveDefault(callLeases(), {}).then(function(res) {
			var names = {};
			(res.dhcp_leases || []).forEach(function(l) {
				if (l.ipaddr && l.hostname)
					names[l.ipaddr] = l.hostname;
			});
			return names;
		});
	},

	/* the whole event log; exec_direct streams over HTTP (no ubus size limit) */
	fetchEvents: function() {
		return fs.exec_direct('/usr/sbin/igmpproxy', ['-E'], 'text').then(function(text) {
			var events = [];
			(text || '').split('\n').forEach(function(line) {
				if (line)
					try { events.push(JSON.parse(line)); } catch (e) {}
			});
			if (events.length == 1 && events[0].error)
				return { error: events[0].error, events: [], raw: text };
			return { events: events, raw: text };
		}).catch(function(e) {
			return { error: e.message || _('IGMP proxy is not running'), events: [], raw: '' };
		});
	},

	localTime: function(ts) {
		var d = new Date(ts);
		if (isNaN(d))
			return ts;
		return '%d-%s-%s %s:%s:%s'.format(d.getFullYear(), pad(d.getMonth() + 1), pad(d.getDate()),
			pad(d.getHours()), pad(d.getMinutes()), pad(d.getSeconds()));
	},

	/* "RTP 1" with the address as tooltip, or the address (array-wrapped for XSS-safe text nodes) */
	channel: function(ip, channels) {
		var n = channels && channels[ip];
		return n ? E('span', { 'title': ip }, [ E('strong', {}, [ n ]), ' ', E('small', { 'style': 'opacity:.6' }, [ ip ]) ])
		         : E('code', {}, [ ip ]);
	},

	channelText: function(ip, channels) {
		return (channels && channels[ip]) ? '%s (%s)'.format(channels[ip], ip) : ip;
	},

	/* downstream and querier interfaces of a status object */
	networksOf: function(st) {
		return ((st && st.interfaces) || []).filter(function(i) {
			return i.state === 'downstream' || i.state === 'querier';
		});
	},

	/* streams with a member on one interface */
	groupsOn: function(groups, ifname) {
		return (groups || []).filter(function(g) {
			return g.members.some(function(m) { return m.interface === ifname; });
		});
	},

	policyOf: function(direction, whitelist, blacklist, channelNets) {
		var wl = L.toArray(whitelist).slice().sort(), bl = L.toArray(blacklist);
		var cn = (channelNets || []).slice().sort();
		if (direction === 'querier')
			return 'none';
		if (!wl.length && !bl.length)
			return 'all';
		if (!bl.length && cn.length && wl.join(' ') === cn.join(' '))
			return 'channels';
		return 'custom';
	},

	/* the /24 networks that hold routable channels of a list, for a group whitelist */
	whitelistFromChannels: function(map) {
		var nets = {};
		Object.keys(map || {}).forEach(function(ip) {
			if (!MCAST.test(ip) || /^224\.0\.0\./.test(ip))
				return;
			nets[ip.split('.').slice(0, 3).join('.') + '.0/24'] = true;
		});
		return Object.keys(nets).sort();
	},

	mbps: function(bps) {
		if (bps == null)
			return '…';
		if (bps < 1e6)
			return '%.0f kbit/s'.format(bps / 1e3);
		return '%.1f Mbit/s'.format(bps / 1e6);
	},

	/*
	 * Possible problems in the last 'hours' of the event log.
	 */
	analyze: function(events, names, channels, hours) {
		var self = this, issues = [], since = Date.now() - (hours || 24) * 3600e3;
		var ev = events.filter(function(e) { return Date.parse(e.ts) >= since; });
		var dev = function(ip) { return (ip && names && names[ip]) || ip || '?'; };
		var nets = {};
		ev.forEach(function(e) {
			if ((e.ev == 'join' || e.ev == 'forward_start') && e['if'])
				nets[e['if']] = true;
		});
		var multi = Object.keys(nets).length > 1;
		var where = function(e) { return (multi && e['if']) ? ' ' + _('(network %s)').format(e['if']) : ''; };
		var REASON = {
			timeout: _('no device reported in time'),
			no_answer: _('no device answered after a leave'),
			fast_leave: _('fast leave')
		};

		ev.forEach(function(e, i) {
			var t = Date.parse(e.ts);
			if (e.ev == 'forward_stop' && e.reason !== 'config_reload') {
				for (var j = i + 1; j < ev.length; j++) {
					var f = ev[j], dt = (Date.parse(f.ts) - t) / 1000;
					if (dt > 60)
						break;
					if ((f.ev == 'forward_start' || f.ev == 'join') && f.group == e.group && f['if'] == e['if']) {
						/* Skip normal channel surfing (host left, watched another channel, then zapped back) */
						var surfed = false;
						if (e.reason === 'fast_leave' || (e.reason === 'no_answer' && e.host === f.host)) {
							for (var z = Math.max(0, i - 10); z < j; z++) {
								var m = ev[z];
								if ((m.ev === 'join' || m.ev === 'forward_start') && m.host === f.host && m.group && m.group !== e.group) {
									surfed = true;
									break;
								}
							}
						}
						if (!surfed) {
							issues.push({ level: 'warn', ts: e.ts, text:
								_('%s stopped (%s) and %s asked for it again %d s later: a viewer probably saw a black screen').format(
									self.channelText(e.group, channels), REASON[e.reason] || e.reason, dev(f.host), Math.round(dt)) + where(e) });
						}
						break;
					}
				}
			}
			else if (e.ev == 'device_limit') {
				issues.push({ level: 'warn', ts: e.ts, text:
					_('%s asked for more than %d groups and was refused (Settings > Advanced > Groups per device): a misbehaving device, or one that really needs a higher limit').format(
						dev(e.host), e.limit) });
			}
			else if (e.ev == 'group_limit') {
				issues.push({ level: 'warn', ts: e.ts, text:
					_('The group limit (%d) was reached and new groups were refused, the last request from %s: possibly a device flooding IGMP reports').format(
						e.limit, dev(e.host)) });
			}
			else if (e.ev == 'stream_stalled') {
				issues.push({ level: 'warn', ts: e.ts, text:
					_('%s: no data from the provider for %d s while devices were receiving it (the cause is upstream: provider, modem or cable)').format(
						self.channelText(e.group, channels), e.silent_s) });
			}
			else if (e.ev == 'first_packet' && e.delay_ms >= 3000) {
				issues.push({ level: 'info', ts: e.ts, text:
					_('%s took %.1f s to start after it was requested from the provider').format(
						self.channelText(e.group, channels), e.delay_ms / 1000) });
			}
			else if (e.ev == 'host_timeout') {
				for (var k = i + 1; k < ev.length; k++) {
					var g = ev[k], dk = (Date.parse(g.ts) - t) / 1000;
					if (dk > 120)
						break;
					if (g.ev == 'join' && g.host == e.host && g.group == e.group && g['if'] == e['if']) {
						issues.push({ level: 'warn', ts: e.ts, text:
							_('%s timed out on %s but joined again %d s later: its reports are getting lost (Wi-Fi, switch or a busy device)').format(
								dev(e.host), self.channelText(e.group, channels), Math.round(dk)) + where(e) });
						break;
					}
				}
			}
		});

		var refused = {};
		ev.forEach(function(e) {
			if (e.ev == 'upstream_join_failed')
				refused[e.group] = e;
		});
		Object.keys(refused).forEach(function(g) {
			issues.push({ level: 'warn', ts: refused[g].ts, text:
				_('%s could not be requested from the provider (%s)').format(self.channelText(g, channels), refused[g].error) });
		});

		var starts = ev.filter(function(e) { return e.ev == 'start'; });
		if (starts.length > 1)
			issues.push({ level: 'info', ts: starts[starts.length - 1].ts, text:
				_('The proxy started %d times; every full restart briefly interrupts streams').format(starts.length) });

		return issues.sort(function(a, b) { return a.ts < b.ts ? 1 : (a.ts > b.ts ? -1 : 0); });
	},

	issueBox: function(issues, hours, max) {
		var self = this;
		if (!issues.length)
			return E('div', { 'class': 'alert-message notice', 'style': 'margin-bottom:1em' },
				[ _('No problems found in the last %d hours.').format(hours) ]);
		var list = issues.slice(0, max || 20);
		return E('div', { 'class': 'alert-message warning', 'style': 'margin-bottom:1em' }, [
			E('strong', {}, [ _('%d possible problem(s) in the last %d hours').format(issues.length, hours) ]),
			E('ul', { 'style': 'margin:.5em 0 0 1.2em' }, list.map(function(i) {
				return E('li', {}, [ E('span', { 'style': 'opacity:.7' }, [ self.localTime(i.ts) + ' ' ]), i.text ]);
			})),
			issues.length > list.length ? E('em', {}, [ _('and %d more').format(issues.length - list.length) ]) : ''
		]);
	}
});
