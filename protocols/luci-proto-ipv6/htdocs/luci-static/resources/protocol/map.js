'use strict';
'require dom';
'require ui';
'require uci';
'require form';
'require network';
'require rpc';
'require tools.mapcalc as mapcalc';
'require tools.widgets as widgets';

network.registerPatternVirtual(/^map-.+$/);

const callPortUsage = rpc.declare({
	object: 'luci.map',
	method: 'getPortUsage',
	params: [ 'address' ],
	expect: { '': {} }
});

/* last port usage per shared address, refreshed in the background while
 * the interface overview re-renders the status */
const usageCache = {};

function fetchUsage(address) {
	const c = usageCache[address] ??= { data: null, ts: 0, pending: null };

	if (!c.pending)
		c.pending = callPortUsage(address).then(function(res) {
			c.data = (L.isObject(res) && !res.error) ? res : null;
			c.ts = Date.now();
			c.pending = null;

			return c.data;
		}, function() {
			c.data = null;
			c.ts = Date.now();
			c.pending = null;

			return null;
		});

	return c.pending;
}

function cachedUsage(address) {
	const c = usageCache[address];

	if (!c || Date.now() - c.ts > 4000)
		fetchUsage(address);

	return c ? c.data : null;
}

/* fill colour of a usage ratio */
function fillColor(ratio) {
	return ratio >= 0.9 ? '#c62828' : (ratio >= 0.6 ? '#ef6c00' : '#2e7d32');
}

function meter(ratio, width) {
	return E('span', {
		'style': 'display:inline-block;vertical-align:middle;width:%s;height:.6em;margin:0 .4em;background:rgba(127,127,127,.25);border-radius:3px;overflow:hidden'.format(width || '6em')
	}, E('span', {
		'style': 'display:block;height:100%%;width:%.1f%%;background:%s'.format(Math.min(ratio, 1) * 100, fillColor(ratio))
	}));
}
network.registerErrorCode('INVALID_MAP_RULE', _('MAP rule is invalid'));
network.registerErrorCode('NO_MATCHING_PD',   _('No matching prefix delegation'));
network.registerErrorCode('UNSUPPORTED_TYPE', _('Unsupported MAP type'));

return network.registerProtocol('map', {
	getI18n: function() {
		return _('MAP / LW4over6');
	},

	getIfname: function() {
		return this._ubus('l3_device') || 'map-%s'.format(this.sid);
	},

	getPackageName: function() {
		return 'map-t';
	},

	isFloating: function() {
		return true;
	},

	isVirtual: function() {
		return true;
	},

	getDevices: function() {
		return null;
	},

	containsDevice: function(ifname) {
		return (network.getIfnameOf(ifname) == this.getIfname());
	},

	/* runtime data published by map.sh in the "map" object of ubus data */
	_getMapData: function() {
		const d = this._ubus('data');

		return (L.isObject(d) && L.isObject(d.map)) ? d.map : null;
	},

	_getMapRules: function() {
		const d = this._getMapData();

		return (d && Array.isArray(d.rule)) ? d.rule : [];
	},

	/* Basic Mapping Rule, "bmr" is a 1-based index into the rules */
	_getBMR: function() {
		const d = this._getMapData();
		const rules = this._getMapRules();

		if (d && typeof(d.bmr) == 'number' && d.bmr > 0 && d.bmr <= rules.length)
			return rules[d.bmr - 1];

		return null;
	},

	_getMapType: function() {
		const d = this._getMapData();

		switch (d ? d['map-type'] : null) {
		case 'map-e': return 'MAP-E';
		case 'map-t': return 'MAP-T';
		case 'lw4o6': return 'LW4over6';
		default:      return _('Unknown');
		}
	},

	_formatPrefix: function(p, with_mask) {
		if (!L.isObject(p) || !p.address)
			return null;

		return (with_mask && typeof(p.mask) == 'number') ? '%s/%d'.format(p.address, p.mask) : p.address;
	},

	/* number of subscribers sharing one IPv4 address */
	_getShareRatio: function(rule) {
		return (L.isObject(rule) && typeof(rule['psid-len']) == 'number') ? Math.pow(2, rule['psid-len']) : -1;
	},

	_formatRatio: function(ratio) {
		return ratio > 0 ? '1:%d'.format(ratio) : _('Unknown');
	},

	_formatRatioLong: function(ratio, psid) {
		if (!(ratio > 0))
			return _('Unknown');

		return '%s (%s)%s'.format(this._formatRatio(ratio),
			(ratio > 1) ? _('%d users per IPv4 address').format(ratio) : _('whole IPv4 address'),
			(psid != null && ratio > 1) ? ' · PSID %d'.format(psid) : '');
	},

	/* per port set: active translated ports and connections (conntrack),
	 * new connections (SNAT rule counters); overall: ports in use per
	 * protocol and whether fw4 spreads connections over the sets */
	_summarizeUsage: function(ports, usage) {
		if (!usage || !ports.ports.length)
			return null;

		const shift = 16 - ports.offset;
		const ranges = ports.ports.map((r) => ({
			start: r[0], end: r[1], a: r[0] >> shift, size: r[1] - r[0] + 1,
			ports: {}, conns: 0, created: 0, rules: 0
		}));
		const find = (port) => {
			for (const r of ranges)
				if (port >= r.start && port <= r.end)
					return r;
			return null;
		};
		const inuse = {};
		let conns = 0, foreign = 0;

		for (const key in (usage.conntrack?.ports ?? {})) {
			const [ proto, p ] = key.split('/');
			const n = usage.conntrack.ports[key];
			const r = find(+p);

			if (!r) {
				foreign += n;
				continue;
			}

			r.ports[proto] = (r.ports[proto] ?? 0) + 1;
			r.conns += n;
			inuse[proto] = (inuse[proto] ?? 0) + 1;
			conns += n;
		}

		let dist = null, spread = 0;

		if (Array.isArray(usage.rules)) {
			for (const rule of usage.rules) {
				const r = ranges.filter((x) => x.start == rule.start && x.end == rule.end)[0];

				if (r) {
					r.created += rule.packets;
					r.rules++;
				}

				if (rule.numgen)
					spread++;
			}

			const covered = ranges.filter((r) => r.rules > 0).length;

			if (!usage.rules.length)
				dist = 'none';
			else if (ranges.length < 2 || spread > 0)
				dist = (covered < ranges.length) ? 'partial' : 'spread';
			else
				dist = 'first';
		}

		/* the fullest protocol in each set */
		for (const r of ranges)
			r.fill = Math.max(0, ...Object.values(r.ports)) / r.size;

		return {
			ranges, inuse, conns, foreign, dist,
			busiest: Math.max(0, ...Object.values(inuse)),
			hot: ranges.filter((r) => r.fill >= 0.8)
		};
	},

	_renderInUse: function(ports, sum) {
		if (!sum)
			return null;

		const parts = [ 'tcp', 'udp', 'icmp' ].filter((p) => sum.inuse[p])
			.map((p) => '%s %d'.format(p.toUpperCase(), sum.inuse[p]));

		return E('span', {}, [
			_('%d of %d').format(sum.busiest, ports.portcount),
			meter(sum.busiest / ports.portcount),
			parts.length ? '(%s)'.format(parts.join(' · ')) : E('em', _('no active connections')),
			sum.hot.length ? E('span', { 'style': 'color:#ef6c00' }, ' · ⚠ ' + _('almost full: %s').format(
				sum.hot.slice(0, 3).map((r) => '%d-%d (%d%%)'.format(r.start, r.end, Math.round(r.fill * 100))).join(', ') +
				(sum.hot.length > 3 ? ' …' : ''))) : ''
		]);
	},

	_renderDistribution: function(ports, sum) {
		if (!sum || sum.dist == null)
			return null;

		switch (sum.dist) {
		case 'spread':
			return E('span', { 'style': 'color:#2e7d32' }, '✓ ' + _('spread over all %d ranges').format(ports.ports.length));
		case 'partial':
			return E('span', { 'style': 'color:#ef6c00' }, '⚠ ' + _('SNAT rules cover only %d of %d ranges').format(
				sum.ranges.filter((r) => r.rules > 0).length, ports.ports.length));
		case 'first':
			return E('span', { 'style': 'color:#c62828', 'title': 'OpenWrt #14449' },
				'⚠ ' + _('only the first range is used: firewall4 lacks the port set fix (OpenWrt #14449)'));
		default:
			return E('span', { 'style': 'color:#c62828' }, '⚠ ' + _('no SNAT rules for this address'));
		}
	},

	/* connections per port set */
	_renderUsageTable: function(sum) {
		if (!sum)
			return '';

		const maxc = Math.max(1, ...sum.ranges.map((r) => r.created));

		return E('div', { 'style': 'max-height:40vh;overflow:auto;margin:.5em 0' }, E('table', { 'class': 'table' }, [
			E('tr', { 'class': 'tr table-titles' }, [
				E('th', { 'class': 'th' }, _('Range')),
				E('th', { 'class': 'th' }, 'A'),
				E('th', { 'class': 'th' }, _('Ports in use')),
				E('th', { 'class': 'th' }, _('Active connections')),
				E('th', { 'class': 'th', 'title': _('Connections that took this range since the firewall rules were loaded') }, _('New connections'))
			]),
			...sum.ranges.map((r) => E('tr', { 'class': 'tr', 'data-range': r.start }, [
				E('td', { 'class': 'td', 'style': 'white-space:nowrap' }, '%d-%d'.format(r.start, r.end)),
				E('td', { 'class': 'td' }, r.a),
				E('td', { 'class': 'td', 'style': 'white-space:nowrap' }, [
					meter(r.fill, '4em'),
					Object.keys(r.ports).sort().map((p) => '%s %d'.format(p.toUpperCase(), r.ports[p])).join(' · ') || '-'
				]),
				E('td', { 'class': 'td' }, r.conns || '-'),
				E('td', { 'class': 'td', 'style': 'white-space:nowrap' }, r.rules ? [
					E('span', {
						'style': 'display:inline-block;vertical-align:middle;height:.6em;margin-right:.4em;background:#1565c0;width:%.1fem'.format(4 * r.created / maxc)
					}), '%d'.format(r.created)
				] : E('em', _('no rule')))
			]))
		]));
	},

	/* port sets of a rule as published by map.sh ("start-end"), in the
	 * shape of a mapcalc result for the shared renderers */
	_getPorts: function(rule) {
		const sets = (L.isObject(rule) && Array.isArray(rule['port-set'])) ? rule['port-set'] : [];
		const ports = sets.map((ps) => String(ps).split('-').map((n) => +n))
			.filter((r) => r.length == 2 && r.every(Number.isInteger))
			.sort((a, b) => a[0] - b[0]);
		const offset = (L.isObject(rule) && typeof(rule['psid-offset']) == 'number') ? rule['psid-offset'] : 6;

		return {
			ports, offset,
			rangesize: ports.length ? ports[0][1] - ports[0][0] + 1 : 0,
			portcount: ports.reduce((n, r) => n + r[1] - r[0] + 1, 0)
		};
	},

	/* the PSID is the last 16 bits of the MAP IPv6 address (RFC 7597 6) */
	_getPSID: function(rule) {
		const addr = mapcalc.parseIPv6(L.isObject(rule) && L.isObject(rule['ipv6-address']) ? rule['ipv6-address'].address : null);

		if (addr === null || !(rule['psid-len'] > 0))
			return null;

		const legacy = (this.get('legacymap') == '1');

		return Number((legacy ? (addr >> 8n) : addr) & 0xffffn);
	},

	_getBR: function() {
		const d = this._getMapData();
		const bmr = this._getBMR();

		return this._formatPrefix(bmr ? bmr['dmr-address'] : null, true) || (d ? d.remote : null) || null;
	},

	/* with a shared address MAP-T/MAP-E only SNAT to it, the interface
	 * itself may carry no IPv4 address */
	getIPAddrs: function() {
		const addrs = this.super('getIPAddrs', []);
		const bmr = this._getBMR();

		if (addrs.length || !bmr)
			return addrs;

		const addr = this._formatPrefix(bmr['ipv4-address'], true);

		return addr ? [ addr ] : [];
	},

	_showPortSets: function(rule) {
		const ports = this._getPorts(rule);
		const addr = this._formatPrefix(rule ? rule['ipv4-address'] : null, false);

		const render = L.bind(function(usage) {
			const sum = this._summarizeUsage(ports, usage);

			ui.showModal(_('Port sets') + ' » ' + this.getName(), [
				sum ? ui.itemlist(E('span'), [
					_('Ports in use'), this._renderInUse(ports, sum),
					_('Distribution'), this._renderDistribution(ports, sum),
					_('Other connections'), sum.foreign ? _('%d outside the port sets').format(sum.foreign) : null
				]) : '',
				...this._renderChecks(ports, null, null, sum),
				sum ? E('h5', {}, _('Connections per range')) : '',
				this._renderUsageTable(sum),
				E('div', { 'class': 'right' }, [
					addr ? E('button', {
						'class': 'cbi-button cbi-button-action',
						'click': () => fetchUsage(addr).then(render)
					}, _('Refresh')) : '',
					' ',
					E('button', { 'class': 'cbi-button cbi-button-neutral', 'click': ui.hideModal }, _('Close'))
				])
			]);
		}, this);

		if (!addr)
			return render(null);

		return fetchUsage(addr).then(render);
	},

	renderStatus: function(node, extended) {
		const d = this._getMapData();

		if (!d)
			return null;

		const bmr = this._getBMR();
		const ratio = this._getShareRatio(bmr);
		const ports = this._getPorts(bmr);
		const psid = this._getPSID(bmr);
		const addr = bmr ? this._formatPrefix(bmr['ipv4-address'], false) : null;
		const sum = (addr && ports.ports.length) ? this._summarizeUsage(ports, cachedUsage(addr)) : null;

		if (!extended)
			return ui.itemlist(node, [
				_('Type'),         this._getMapType(),
				_('Shared IPv4'),  addr,
				_('MAP IPv6'),     bmr ? this._formatPrefix(bmr['ipv6-address'], false) : null,
				_('Share ratio'),  this._formatRatioLong(ratio, psid),
				_('Port sets'),    ports.ports.length ? E('a', {
					'href': '#',
					'click': ui.createHandlerFn(this, '_showPortSets', bmr)
				}, _('%d ports in %d ranges').format(ports.portcount, ports.ports.length)) : null,
				_('Ports in use'), this._renderInUse(ports, sum),
				_('Distribution'), this._renderDistribution(ports, sum)
			]);

		const rows = this._getMapRules().map(L.bind(function(rule, idx) {
			return E('tr', { 'class': 'tr' }, [
				E('td', { 'class': 'td' }, '%d%s'.format(idx + 1, (idx + 1 == d.bmr) ? ' (BMR)' : '')),
				E('td', { 'class': 'td' }, rule.fmr ? _('yes') : _('no')),
				E('td', { 'class': 'td' }, this._formatRatio(this._getShareRatio(rule))),
				E('td', { 'class': 'td' }, this._formatPrefix(rule['ipv4-prefix'], true) || '-'),
				E('td', { 'class': 'td' }, this._formatPrefix(rule['ipv6-prefix'], true) || '-'),
				E('td', { 'class': 'td' }, this._formatPrefix(rule['ipv4-address'], false) || '-'),
				E('td', { 'class': 'td' }, this._formatPrefix(rule['ipv6-address'], false) || '-'),
				E('td', { 'class': 'td' }, this._formatPrefix(rule['dmr-address'], true) || '-')
			]);
		}, this));

		dom.content(node, [
			ui.itemlist(E('span'), [
				_('Type'),            this._getMapType(),
				_('Uplink'),          d.link || null,
				_('Shared IPv4'),     bmr ? this._formatPrefix(bmr['ipv4-address'], false) : null,
				_('MAP IPv6'),        bmr ? this._formatPrefix(bmr['ipv6-address'], false) : null,
				_('BR / DMR / AFTR'), this._getBR(),
				_('Share ratio'),     this._formatRatioLong(ratio, null),
				_('Ports in use'),    this._renderInUse(ports, sum),
				_('Distribution'),    this._renderDistribution(ports, sum),
				_('PSID offset'),     (bmr && typeof(bmr['psid-offset']) == 'number') ? bmr['psid-offset'] : null,
				_('PSID'),            (psid != null) ? '%d (0x%s)'.format(psid, psid.toString(16)) : null
			]),
			ports.ports.length ? E('h5', {}, _('Port sets')) : '',
			...this._renderChecks(ports, (d['map-type'] == 'map-t') ? this._getBR() : null, d['map-type'], sum),
			E('h5', {}, _('Mapping rules')),
			E('table', { 'class': 'table' }, [
				E('tr', { 'class': 'tr table-titles' }, [
					E('th', { 'class': 'th' }, _('Index')),
					E('th', { 'class': 'th' }, _('FMR')),
					E('th', { 'class': 'th' }, _('Share ratio')),
					E('th', { 'class': 'th' }, _('IPv4 prefix')),
					E('th', { 'class': 'th' }, _('IPv6 prefix')),
					E('th', { 'class': 'th' }, _('IPv4 address')),
					E('th', { 'class': 'th' }, _('IPv6 address')),
					E('th', { 'class': 'th' }, _('BR / DMR / AFTR'))
				]),
				...(rows.length ? rows : [ E('tr', { 'class': 'tr placeholder' }, E('td', { 'class': 'td' }, E('em', _('There are no rules')))) ])
			])
		]);

		return node;
	},

	renderFormOptions: function(s) {
		const opts = [ 'maptype', 'peeraddr', 'ipaddr', 'ip4prefixlen', 'ip6prefix', 'ip6prefixlen',
			'ealen', 'psidlen', 'offset', 'legacymap', '_pd' ];
		const proto = this;
		let o;

		/* current form values, for validation and the preview */
		const values = function(section_id) {
			const v = {};

			for (const name of opts) {
				const opt = s.children.filter((c) => c.option == name)[0];
				const val = opt ? opt.formvalue(section_id) : null;

				v[name] = (val != null) ? val : uci.get('network', section_id, name);
			}

			return v;
		};

		const calc = function(v, with_pd) {
			return mapcalc.calc({
				type: v.maptype, ip6prefix: v.ip6prefix, ip6prefixlen: v.ip6prefixlen,
				ipaddr: v.ipaddr, ip4prefixlen: v.ip4prefixlen, ealen: v.ealen,
				psidlen: v.psidlen, offset: v.offset, legacy: v.legacymap,
				pd: with_pd ? v._pd : null
			});
		};

		const update = function(section_id) {
			const node = document.getElementById('%s-map-preview'.format(section_id));

			if (node)
				proto._renderPreview(node, values(section_id), calc);
		};

		const onchange = function(ev, section_id) {
			update(section_id);
		};

		o = s.taboption('general', form.ListValue, 'maptype', _('Type'));
		o.value('map-e', 'MAP-E');
		o.value('map-t', 'MAP-T');
		o.value('lw4o6', 'LW4over6');
		o.onchange = onchange;

		o = s.taboption('general', form.Value, 'peeraddr', _('BR / DMR / AFTR'),
			_('MAP-T: the Default Mapping Rule (DMR) prefix of the BR, e.g. %s (RFC 7599 5.1, at most /96). MAP-E: the BR address. LW4over6: the AFTR address.')
				.format('<code>2001:db8:ffff::/64</code>'));
		o.rmempty = false;
		o.datatype = 'ip6addr';
		o.validate = function(section_id, value) {
			const m = String(value ?? '').match(/^[^/]+(?:\/(\d{1,3}))?$/);

			if (value && m && m[1] != null && values(section_id).maptype != 'map-t')
				return _('Only MAP-T takes a prefix here, MAP-E and LW4over6 take an address');

			if (value && m && m[1] != null && +m[1] > 96)
				return _('The DMR prefix length must not exceed 96');

			return true;
		};
		o.onchange = onchange;

		o = s.taboption('general', form.Value, 'ipaddr', _('IPv4 prefix'),
			_('Rule IPv4 prefix of the Basic Mapping Rule, shared by all CEs of the MAP domain.'));
		o.datatype = 'ip4addr';
		o.onchange = onchange;

		o = s.taboption('general', form.Value, 'ip4prefixlen', _('IPv4 prefix length'), _('The length of the IPv4 prefix in bits, the remainder is used in the IPv6 addresses.'));
		o.placeholder = '32';
		o.datatype    = 'range(0,32)';
		o.onchange = onchange;

		o = s.taboption('general', form.Value, 'ip6prefix', _('IPv6 prefix'), _('The IPv6 prefix assigned to the provider, usually ends with <code>::</code>'));
		o.rmempty  = false;
		o.datatype = 'ip6addr';
		o.onchange = onchange;

		o = s.taboption('general', form.Value, 'ip6prefixlen', _('IPv6 prefix length'), _('The length of the IPv6 prefix in bits'));
		o.placeholder = '16';
		o.datatype = 'or(range(0,64),128)';
		o.onchange = onchange;

		o = s.taboption('general', form.Value, 'ealen', _('EA-bits length'),
			_('Embedded Address bits: the IPv4 suffix (32 minus the IPv4 prefix length) followed by the PSID. Defaults to the end-user prefix length minus the IPv6 prefix length.'));
		o.datatype = 'range(0,48)';
		o.validate = function(section_id, value) {
			const v = values(section_id);

			/* only judge the combination once both rule prefixes are valid */
			if (!mapcalc.parsePrefix(v.ip6prefix, v.ip6prefixlen, 6) || !mapcalc.parsePrefix(v.ipaddr, v.ip4prefixlen || 32, 4))
				return true;

			if ((value == null || value === '') && v.maptype != 'lw4o6' && !v._pd)
				return true;

			v.ealen = value;

			const r = calc(v, true);

			return r.error ? r.error : true;
		};
		o.onchange = onchange;

		o = s.taboption('general', form.Value, 'psidlen', _('PSID-bits length'),
			_('Port Set ID length; leave empty to derive it from the EA-bits length. The sharing ratio is 2 to the power of this value.'));
		o.datatype = 'range(0,16)';
		o.onchange = onchange;

		o = s.taboption('general', form.Value, 'offset', _('PSID offset'),
			_('Number of most significant port bits (a) before the PSID; ports with these bits all zero (0-1023 with the default) are never used. Default 6, 0 for LW4over6.'));
		o.datatype = 'range(0,15)';
		o.placeholder = '6';
		o.onchange = onchange;

		o = s.taboption('general', form.Value, '_pd', _('End-user IPv6 prefix'),
			_('Only used for the preview below, not saved: the prefix delegated to this router, which the BMR maps to the IPv4 address and port set.'));
		o.datatype = 'cidr6';
		o.modalonly = true;
		o.placeholder = '2001:db8:12:3400::/56';
		o.load = function(section_id) {
			return proto._findPD(uci.get('network', section_id, 'ip6prefix'), uci.get('network', section_id, 'ip6prefixlen'));
		};
		o.write = o.remove = function() {};
		o.onchange = onchange;

		o = s.taboption('general', form.DummyValue, '_map_preview', _('Preview'));
		o.modalonly = true;
		o.cfgvalue = function(section_id) {
			const node = E('div', { 'id': '%s-map-preview'.format(section_id), 'class': 'cbi-value-description' });

			/* the form widgets exist only after rendering */
			window.requestAnimationFrame(function() { update(section_id); });

			return node;
		};
		o.write = o.remove = function() {};

		o = s.taboption('advanced', widgets.NetworkSelect, 'tunlink', _('Tunnel Link'));
		o.nocreate = true;
		o.exclude  = s.section;

		o = s.taboption('advanced', form.Value, 'ttl', _('Use TTL on tunnel interface'));
		o.placeholder = '64';
		o.datatype    = 'range(1,255)';

		o = s.taboption('advanced', form.Value, 'mtu', _('Use MTU on tunnel interface'));
		o.placeholder = '1280';
		o.datatype    = 'max(9200)';

		o = s.taboption('advanced', form.Flag, 'legacymap', _('Use legacy MAP'), _('Use legacy MAP interface identifier format (draft-ietf-softwire-map-00) instead of RFC7597'));
		o.onchange = onchange;
	},

	/* a delegated prefix inside the rule IPv6 prefix, if this router has one */
	_findPD: function(ip6prefix, ip6prefixlen) {
		const rule = mapcalc.parsePrefix(ip6prefix, ip6prefixlen, 6);

		if (!rule)
			return Promise.resolve(null);

		return network.getNetworks().then(function(nets) {
			const shift = BigInt(128 - rule.len);

			for (const net of nets) {
				const prefixes = (typeof(net.getIP6Prefixes) == 'function') ? net.getIP6Prefixes() : L.toArray(net.getIP6Prefix());

				for (const p of (prefixes || [])) {
					const pd = mapcalc.parsePrefix(p, null, 6);

					if (pd && pd.len >= rule.len && (pd.addr >> shift) == (rule.addr >> shift))
						return p;
				}
			}

			return null;
		}).catch(function() { return null; });
	},

	/* bit layout of the end-user prefix: rule prefix, IPv4 suffix, PSID, subnet */
	_renderBits: function(r) {
		const seg = function(len, label, color) {
			return len > 0 ? E('div', {
				'title': '%s: %d %s'.format(label, len, _('bits')),
				'style': 'flex:%d 1 0;min-width:2.5em;padding:.2em .3em;background:%s;color:#fff;text-align:center;white-space:nowrap;overflow:hidden;text-overflow:ellipsis'.format(len, color)
			}, '%s (%d)'.format(label, len)) : '';
		};
		const rest = Math.max(Math.max(r.pdlen ?? 64, 64) - r.eulen, 0);

		return E('div', { 'style': 'display:flex;font-size:90%;margin:.3em 0;border-radius:3px;overflow:hidden' }, [
			seg(r.eulen - r.ealen, _('Rule IPv6 prefix'), '#5c6b7a'),
			seg(r.suffixlen, _('IPv4 suffix'), '#2e7d32'),
			seg(r.psidlen, _('PSID'), '#1565c0'),
			seg(rest, _('Subnet'), '#9e9e9e')
		]);
	},

	/* whether a port is ours, where, how busy; else the closest sets */
	_describePort: function(r, port, sum) {
		const range = mapcalc.findPort(r, port);
		const shift = 16 - (r.offset ?? 6);
		const fmt = (x) => (x[0] == x[1]) ? '%d'.format(x[0]) : '%d-%d'.format(x[0], x[1]);

		if (range) {
			const u = sum ? sum.ranges.filter((x) => x.start == range[0])[0] : null;
			const busy = u ? Object.keys(u.ports).sort()
				.map((p) => '%s %d'.format(p.toUpperCase(), u.ports[p])).join(' · ') : null;

			return E('span', { 'style': 'color:#2e7d32' }, [
				'✓ ' + _('%d is yours: range %s (A = %d)').format(port, fmt(range), range[0] >> shift),
				u ? E('span', { 'style': 'color:inherit;opacity:.8' }, ' · ' + (u.conns
					? _('%d active connections in this range, ports in use: %s').format(u.conns, busy)
					: _('no active connections in this range'))) : ''
			]);
		}

		const sorted = (r.ports || []).slice().sort((a, b) => a[0] - b[0]);
		const below = sorted.filter((x) => x[1] < port).pop();
		const above = sorted.filter((x) => x[0] > port)[0];
		const near = [ below, above ].filter(Boolean).map(fmt);
		const excluded = r.offset > 0 && (port >> shift) == 0;

		return E('span', { 'style': 'color:#c62828' }, [
			'✗ ' + (excluded
				? _('%d is not yours: ports below %d (A = 0) are excluded (RFC 7597 5.1)').format(port, 1 << shift)
				: _('%d is not yours').format(port)),
			near.length ? E('span', { 'style': 'color:inherit;opacity:.8' }, ' · ' + _('closest: %s').format(near.join(', '))) : ''
		]);
	},

	_renderPortSets: function(ports, highlight) {
		return E('div', { 'style': 'display:flex;flex-wrap:wrap' }, ports.map(function(range) {
			const hit = highlight != null && highlight >= range[0] && highlight <= range[1];

			return E('span', {
				'class': 'ifacebadge',
				'style': 'margin:2px;%s'.format(hit ? 'outline:2px solid #2e7d32' : '')
			}, (range[0] == range[1]) ? '%d'.format(range[0]) : '%d-%d'.format(range[0], range[1]));
		}));
	},

	/* port and DMR checks, shared by the preview and the status dialog */
	_renderChecks: function(r, dmr, maptype, sum) {
		const portres = E('span');
		const dmrres = E('span');
		const ports = E('div');
		const rows = [];

		const checkPort = L.bind(function(ev) {
			const port = +ev.target.value;

			if (!ev.target.value) {
				dom.content(portres, '');
			}
			else if (!Number.isInteger(port) || port < 1 || port > 65535) {
				dom.content(portres, E('em', _('Invalid port')));
			}
			else {
				dom.content(portres, this._describePort(r, port, sum));
			}

			dom.content(ports, this._renderPortSets(r.ports, (port > 0) ? port : null));
		}, this);

		const checkDmr = function(ev) {
			const addr = ev.target.value ? mapcalc.dmrAddress(dmr, ev.target.value) : null;

			dom.content(dmrres, ev.target.value ? (addr ? E('code', addr) : E('em', _('Invalid IPv4 address or DMR prefix length'))) : '');
		};

		if (r.ports.length) {
			rows.push(E('p', {}, [
				_('Check port') + ' ',
				E('input', { 'type': 'number', 'min': 1, 'max': 65535, 'style': 'width:8em', 'input': checkPort }),
				' ', portres
			]));
		}

		if (maptype == 'map-t' && dmr) {
			rows.push(E('p', {}, [
				_('IPv4 destination to IPv6 (DMR, RFC 6052)') + ' ',
				E('input', { 'type': 'text', 'placeholder': '192.0.2.1', 'style': 'width:10em', 'input': checkDmr }),
				' ', dmrres
			]));
		}

		if (r.ports.length) {
			rows.push(E('p', {}, _('%d ports in %d ranges of %d; ports with A = 0 (0-%d) are excluded (RFC 7597 5.1).')
				.format(r.portcount, r.ports.length, r.rangesize, (1 << (16 - r.offset)) - 1)));
			dom.content(ports, this._renderPortSets(r.ports));
			rows.push(ports);
		}

		return rows;
	},

	_renderPreview: function(node, v, calc) {
		const r = calc(v, true);

		if (r.error) {
			dom.content(node, E('em', {}, r.error));
			return;
		}

		const hex = function(n, w) { return '0x' + n.toString(16).padStart(w, '0'); };

		dom.content(node, [
			this._renderBits(r),
			ui.itemlist(E('span'), [
				_('Rule IPv6 prefix'),       r.ip6prefix,
				_('Rule IPv4 prefix'),       r.ip4prefix,
				_('End-user prefix length'), (v.maptype != 'lw4o6') ? '/%d'.format(r.eulen) : null,
				_('EA-bits length'),         '%d = %d + %d'.format(r.ealen, r.suffixlen, r.psidlen),
				_('PSID offset / length'),   '%d / %d'.format(r.offset, r.psidlen),
				_('Share ratio'),            '1:%d'.format(r.ratio),
				_('IPv4 address'),           r.ipv4 ? ((r.ipv4len < 32) ? '%s/%d'.format(r.ipv4, r.ipv4len) : r.ipv4) : null,
				_('PSID'),                   (r.psid != null && r.psidlen > 0) ? '%d (%s)'.format(r.psid, hex(r.psid, Math.ceil(r.psidlen / 4))) : null,
				_('MAP IPv6 address'),       r.ipv6 || null,
				_('Information'),            r.ipv4 ? null : _('Enter the end-user IPv6 prefix to compute the IPv4 address and the port sets.')
			]),
			...this._renderChecks(r, v.peeraddr, v.maptype)
		]);
	},
});
