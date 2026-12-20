'use strict';
'require baseclass';

/*
 * MAP address and port set calculation (RFC 7597 section 5, RFC 7599),
 * following the semantics of OpenWrt's mapcalc so the preview shown in
 * LuCI matches what map.sh configures.
 *
 *   End-user IPv6 prefix:  | Rule IPv6 prefix (r6) | EA bits (o) | subnet |
 *   EA bits:               | IPv4 suffix (p)   | PSID (q) |
 *   Port:                  | A (a bits) | PSID (q bits) | j (m bits) |
 *   Interface identifier:  | 16 bits 0 | IPv4 address | PSID (16 bits) |
 */

const MASK128 = (1n << 128n) - 1n;

function parseIPv4(str) {
	const m = String(str ?? '').trim().match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);

	if (!m || m.slice(1).some((o) => +o > 255))
		return null;

	return m.slice(1).reduce((n, o) => (n << 8n) | BigInt(o), 0n);
}

function formatIPv4(n) {
	return [ 24n, 16n, 8n, 0n ].map((s) => String((n >> s) & 255n)).join('.');
}

function parseIPv6(str) {
	str = String(str ?? '').trim();

	if (!str.length || !(/^[0-9a-fA-F:.]+$/).test(str) || str.split('::').length > 2)
		return null;

	const parts = str.split('::');
	const groups = (s) => {
		if (!s.length)
			return [];

		const g = s.split(':');
		const last = g[g.length - 1];

		/* embedded IPv4 in the last 32 bits */
		if (last.indexOf('.') > -1) {
			const v4 = parseIPv4(last);

			if (v4 === null)
				return null;

			g.splice(-1, 1, (v4 >> 16n).toString(16), (v4 & 0xffffn).toString(16));
		}

		return g.every((x) => (/^[0-9a-fA-F]{1,4}$/).test(x)) ? g : null;
	};

	const head = groups(parts[0]);
	const tail = parts.length > 1 ? groups(parts[1]) : [];

	if (head === null || tail === null)
		return null;

	const fill = 8 - head.length - tail.length;

	if ((parts.length == 1 && fill != 0) || (parts.length == 2 && fill < 1))
		return null;

	return [ ...head, ...Array(parts.length == 2 ? fill : 0).fill('0'), ...tail ]
		.reduce((n, x) => (n << 16n) | BigInt(parseInt(x, 16)), 0n);
}

function formatIPv6(n) {
	const g = [];

	for (let s = 112n; s >= 0n; s -= 16n)
		g.push(Number((n >> s) & 0xffffn));

	/* compress the longest run of two or more zero groups */
	let best = -1, bestlen = 1;

	for (let i = 0; i < 8; i++) {
		let j = i;

		while (j < 8 && g[j] == 0)
			j++;

		if (j - i > bestlen) {
			best = i;
			bestlen = j - i;
		}
	}

	const hex = g.map((x) => x.toString(16));

	if (best < 0)
		return hex.join(':');

	return hex.slice(0, best).join(':') + '::' + hex.slice(best + bestlen).join(':');
}

/* "addr/len" or "addr" with a separate length */
function parsePrefix(str, len, family) {
	const m = String(str ?? '').trim().match(/^([^/]+)(?:\/(\d{1,3}))?$/);

	if (!m)
		return null;

	const addr = (family == 6) ? parseIPv6(m[1]) : parseIPv4(m[1]);
	const max = (family == 6) ? 128 : 32;
	const plen = (m[2] != null) ? +m[2] : ((len != null && len !== '') ? +len : max);

	if (addr === null || !Number.isInteger(plen) || plen < 0 || plen > max)
		return null;

	return { addr, len: plen };
}

function bits(value, width, offset, len) {
	/* `len` bits of a `width` wide value, starting `offset` bits from the MSB */
	if (len <= 0)
		return 0n;

	return (value >> BigInt(width - offset - len)) & ((1n << BigInt(len)) - 1n);
}

function toInt(v, dflt) {
	if (v == null || v === '')
		return dflt;

	const n = +v;

	return Number.isInteger(n) ? n : NaN;
}

return baseclass.extend({
	parseIPv4, formatIPv4, parseIPv6, formatIPv6, parsePrefix,

	/**
	 * Compute a MAP rule.
	 *
	 * @param {Object} o
	 * type ('map-e', 'map-t', 'lw4o6'), ip6prefix, ip6prefixlen, ipaddr,
	 * ip4prefixlen, ealen, psidlen, offset, psid, legacy and pd, the
	 * end-user IPv6 prefix ("addr/len"), all as found in the UCI options.
	 *
	 * @returns {Object}
	 * The derived parameters, or `{ error }` describing the first problem.
	 */
	calc(o) {
		const type = o.type || 'map-e';
		const lw4o6 = (type == 'lw4o6');
		const legacy = !!o.legacy && o.legacy != '0';

		const r6 = parsePrefix(o.ip6prefix, o.ip6prefixlen, 6);
		const r4 = parsePrefix(o.ipaddr, toInt(o.ip4prefixlen, 32), 4);

		if (!r6)
			return { error: _('Invalid rule IPv6 prefix') };

		if (!r4)
			return { error: _('Invalid rule IPv4 prefix') };

		let offset = toInt(o.offset, lw4o6 ? 0 : (legacy ? 4 : 6));
		let psidlen = toInt(o.psidlen, -1);
		let ealen = toInt(o.ealen, -1);
		let psid = toInt(o.psid, -1);
		const pd = (o.pd != null && String(o.pd).trim() !== '') ? parsePrefix(o.pd, null, 6) : null;

		if (o.pd != null && String(o.pd).trim() !== '' && !pd)
			return { error: _('Invalid end-user IPv6 prefix') };

		if ([ offset, psidlen, ealen, psid ].some(isNaN))
			return { error: _('Invalid numeric value') };

		if (offset < 0 || offset > 15)
			return { error: _('The PSID offset must be between 0 and 15') };

		if (lw4o6) {
			/* no EA bits: the IPv4 address and PSID are provisioned explicitly */
			if (psidlen < 0)
				psidlen = 0;

			ealen = psidlen;
		}

		if (pd && pd.len < r6.len)
			return { error: _('The end-user IPv6 prefix is shorter than the rule IPv6 prefix') };

		if (pd && bits(pd.addr, 128, 0, r6.len) != bits(r6.addr, 128, 0, r6.len))
			return { error: _('The end-user IPv6 prefix does not match the rule IPv6 prefix') };

		/* the EA bits fill the end-user prefix after the rule prefix */
		if (ealen < 0 && pd)
			ealen = pd.len - r6.len;

		if (ealen < 0)
			return { error: _('The EA-bits length is required without an end-user IPv6 prefix') };

		/* RFC 7597 5.2: o = p + q, p = 32 - r4 */
		const p = 32 - r4.len;

		if (psidlen <= 0)
			psidlen = Math.max(ealen - p, 0);

		if (psidlen > 16 || ealen < psidlen)
			return { error: _('EA-bits length and PSID length are inconsistent: the PSID length (%d) must be between 0 and 16 and not exceed the EA-bits length (%d)').format(psidlen, ealen) };

		if (!lw4o6 && ealen > 48)
			return { error: _('The EA-bits length must not exceed 48') };

		if (r6.len + ealen > 128)
			return { error: _('The rule IPv6 prefix length plus the EA-bits length exceed 128 bits') };

		if (psidlen > 0 && offset + psidlen > 16)
			return { error: _('The PSID offset plus the PSID length must not exceed 16') };

		const res = {
			type, legacy, offset, ealen, psidlen,
			ip6prefix: '%s/%d'.format(formatIPv6(r6.addr & (MASK128 << BigInt(128 - r6.len)) & MASK128), r6.len),
			ip4prefix: '%s/%d'.format(formatIPv4(r4.addr & ((0xffffffffn << BigInt(32 - r4.len)) & 0xffffffffn)), r4.len),
			suffixlen: ealen - psidlen,
			ratio: 1 << psidlen,
			eulen: r6.len + ealen,
			pdlen: pd ? pd.len : null
		};

		/* PSID: the last q EA bits, or provisioned */
		if (psid < 0 && pd && psidlen >= 0)
			psid = Number(bits(pd.addr, 128, r6.len + ealen - psidlen, psidlen));

		if (psid >= 0 && psidlen > 0 && psid >= (1 << psidlen))
			return { error: _('The PSID does not fit in %d bits').format(psidlen) };

		res.psid = (psid >= 0) ? psid : null;

		/* IPv4 address: rule IPv4 prefix + the first p EA bits */
		if (pd || ealen == psidlen) {
			const suffix = pd ? bits(pd.addr, 128, r6.len, ealen - psidlen) : 0n;
			const v4len = Math.min(r4.len + ealen - psidlen, 32);
			const shift = BigInt(Math.max(32 - r4.len - (ealen - psidlen), 0));
			const v4 = ((r4.addr >> BigInt(32 - r4.len)) << BigInt(32 - r4.len)) | (suffix << shift);

			res.ipv4 = formatIPv4(v4 & 0xffffffffn);
			res.ipv4len = v4len;
			res.ipv4suffix = Number(suffix);

			/* IPv6 address of the CE: end-user prefix with the interface identifier */
			if (pd) {
				/* the PSID is right-aligned in its 16 bit field (RFC 7597 6) */
				const psid16 = (res.psid != null && psidlen > 0) ? BigInt(res.psid) : 0n;
				let iid = (v4 << (legacy ? 24n : 16n)) | (legacy ? (psid16 << 8n) : psid16);
				const plen = BigInt(pd.len);
				const net = (pd.addr >> (128n - plen)) << (128n - plen);

				/* a prefix longer than /64 overwrites the most significant IID bits */
				if (plen > 64n)
					iid &= (1n << (128n - plen)) - 1n;

				res.ipv6 = formatIPv6((net | iid) & MASK128);
			}
		}

		/* port sets: every A except 0 (system ports) when the offset is not 0 */
		res.ports = [];

		if (psidlen > 0 && res.psid != null) {
			const m = 16 - offset - psidlen;

			for (let a = offset ? 1 : 0; a < (1 << offset); a++) {
				const start = (a << (16 - offset)) | (res.psid << m);

				res.ports.push([ start, start + (1 << m) - 1 ]);
			}

			res.rangesize = 1 << m;
		}

		res.portcount = res.ports.reduce((n, r) => n + r[1] - r[0] + 1, 0);

		return res;
	},

	/**
	 * Translate an IPv4 address to IPv6 with a DMR prefix (RFC 6052 2.2),
	 * as a MAP-T CE does for destinations outside the MAP domain.
	 */
	dmrAddress(dmr, ipv4) {
		const d = parsePrefix(dmr, null, 6);
		const v4 = parseIPv4(ipv4);

		if (!d || v4 === null || [ 32, 40, 48, 56, 64, 96 ].indexOf(d.len) < 0)
			return null;

		const net = (d.addr >> BigInt(128 - d.len)) << BigInt(128 - d.len);
		let addr;

		if (d.len == 96) {
			addr = net | v4;
		}
		else {
			/* the IPv4 address is split around the reserved u octet (bits 64-71) */
			const hibits = Math.min(64 - d.len, 32);
			const hi = v4 >> BigInt(32 - hibits);
			const lo = v4 & ((1n << BigInt(32 - hibits)) - 1n);

			addr = net | (hi << BigInt(128 - d.len - hibits));

			if (hibits < 32)
				addr |= lo << BigInt(56 - (32 - hibits));
		}

		return formatIPv6(addr & MASK128);
	},

	/** Whether `port` belongs to one of the port sets of a calc() result. */
	findPort(res, port) {
		port = +port;

		return (res && Array.isArray(res.ports)) ? (res.ports.find((r) => port >= r[0] && port <= r[1]) || null) : null;
	}
});
