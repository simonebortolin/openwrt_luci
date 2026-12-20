'use strict';
'require dom';
'require ui';
'require form';
'require network';
'require tools.widgets as widgets';

network.registerPatternVirtual(/^map-.+$/);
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

	_getPortSets: function(rule) {
		return (L.isObject(rule) && Array.isArray(rule['port-set'])) ? rule['port-set'] : [];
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

	_renderPortSets: function(rule) {
		return E('div', {}, this._getPortSets(rule).map(function(range) {
			return E('span', { 'class': 'ifacebadge', 'style': 'margin:2px' }, '%s'.format(range));
		}));
	},

	_showPortSets: function(rule) {
		ui.showModal(_('Port sets') + ' » ' + this.getName(), [
			this._renderPortSets(rule),
			E('div', { 'class': 'right' }, [
				E('button', { 'class': 'cbi-button cbi-button-neutral', 'click': ui.hideModal }, _('Close'))
			])
		]);
	},

	renderStatus: function(node, extended) {
		const d = this._getMapData();

		if (!d)
			return null;

		const bmr = this._getBMR();
		const ratio = this._getShareRatio(bmr);
		const portsets = this._getPortSets(bmr);

		if (!extended)
			return ui.itemlist(node, [
				_('Type'),        this._getMapType(),
				_('Shared IPv4'), bmr ? this._formatPrefix(bmr['ipv4-address'], false) : null,
				_('MAP IPv6'),    bmr ? this._formatPrefix(bmr['ipv6-address'], false) : null,
				_('Share ratio'), this._formatRatio(ratio),
				_('Port sets'),   portsets.length ? E('a', {
					'href': '#',
					'click': ui.createHandlerFn(this, '_showPortSets', bmr)
				}, _('%d ranges').format(portsets.length)) : null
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
				_('Share ratio'),     this._formatRatio(ratio),
				_('PSID offset'),     (bmr && typeof(bmr['psid-offset']) == 'number') ? bmr['psid-offset'] : null
			]),
			portsets.length ? E('h5', {}, _('Port sets')) : '',
			portsets.length ? this._renderPortSets(bmr) : '',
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
		var o;

		o = s.taboption('general', form.ListValue, 'maptype', _('Type'));
		o.value('map-e', 'MAP-E');
		o.value('map-t', 'MAP-T');
		o.value('lw4o6', 'LW4over6');

		o = s.taboption('general', form.Value, 'peeraddr', _('BR / DMR / AFTR'));
		o.rmempty  = false;
		o.datatype = 'ip6addr';

		o = s.taboption('general', form.Value, 'ipaddr', _('IPv4 prefix'));
		o.datatype = 'ip4addr';

		o = s.taboption('general', form.Value, 'ip4prefixlen', _('IPv4 prefix length'), _('The length of the IPv4 prefix in bits, the remainder is used in the IPv6 addresses.'));
		o.placeholder = '32';
		o.datatype    = 'range(0,32)';

		o = s.taboption('general', form.Value, 'ip6prefix', _('IPv6 prefix'), _('The IPv6 prefix assigned to the provider, usually ends with <code>::</code>'));
		o.rmempty  = false;
		o.datatype = 'ip6addr';

		o = s.taboption('general', form.Value, 'ip6prefixlen', _('IPv6 prefix length'), _('The length of the IPv6 prefix in bits'));
		o.placeholder = '16';
		o.datatype = 'or(range(0,64),128)';

		o = s.taboption('general', form.Value, 'ealen', _('EA-bits length'));
		o.datatype = 'range(0,48)';

		o = s.taboption('general', form.Value, 'psidlen', _('PSID-bits length'));
		o.datatype = 'range(0,16)';

		o = s.taboption('general', form.Value, 'offset', _('PSID offset'));
		o.datatype = 'range(0,16)';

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
	}
});
