// OpenClash Kill Switch - native JSON helper (ucode, ships with OpenWrt 22.03+ / iStoreOS)
// Removes the hard runtime dependency on `jq`.
// All inputs are passed via environment variables / file paths (never interpolated into code).
//   OCKS_JH_CMD=node    OCKS_JH_VER=<file> OCKS_JH_PROXIES=<file> OCKS_JH_PG=<group> OCKS_JH_PM=<mode>
//   OCKS_JH_CMD=direct  OCKS_JH_CONNS=<file> OCKS_JH_PROT=<file with one IP per line>

let fs = require('fs');

function load(path) {
	if (!path)
		return null;
	let raw = fs.readfile(path);
	if (raw == null || length(raw) == 0)
		return null;
	let d = null;
	try { d = json(raw); } catch (e) { d = null; }
	return d;
}

function clean(s) {
	// Strip newlines / tabs / '=' line-protocol breakers from untrusted API strings
	return replace(s == null ? '' : '' + s, /[\r\n\t]/g, ' ');
}

let cmd = getenv('OCKS_JH_CMD');

if (cmd == 'node') {
	let v = load(getenv('OCKS_JH_VER'));
	let pj = load(getenv('OCKS_JH_PROXIES'));
	let pg = getenv('OCKS_JH_PG') || '';
	let pm = getenv('OCKS_JH_PM') || '';
	let p = (type(pj) == 'object' && type(pj.proxies) == 'object') ? pj.proxies : {};
	let grp = null;

	if (pg != '' && p[pg] != null)
		grp = pg;
	else if (pm == 'global' && p['GLOBAL'] != null)
		grp = 'GLOBAL';
	else {
		for (let k in p) {
			let t = (type(p[k]) == 'object') ? p[k].type : null;
			if (k != 'GLOBAL' && (t == 'Selector' || t == 'URLTest' || t == 'Fallback')) {
				grp = k;
				break;
			}
		}
		if (grp == null)
			grp = 'GLOBAL';
	}

	let now = (type(p[grp]) == 'object' && p[grp].now != null) ? p[grp].now : '';
	let leaf = (now != '' && type(p[now]) == 'object' && p[now].now != null) ? p[now].now : now;
	let ver = (type(v) == 'object' && v.version != null) ? v.version : '';

	print('mihomo_version=', clean(ver), '\n');
	print('active_group=', clean(grp), '\n');
	print('active_node=', clean(now), '\n');
	print('leaf_node=', clean(leaf), '\n');
	exit(0);
}

if (cmd == 'direct') {
	let c = load(getenv('OCKS_JH_CONNS'));
	let raw = fs.readfile(getenv('OCKS_JH_PROT') || '') || '';
	let prot = {};
	for (let l in split(raw, '\n')) {
		l = trim(l);
		if (l != '')
			prot[l] = true;
	}
	let conns = (type(c) == 'object' && type(c.connections) == 'array') ? c.connections : [];
	let lan = /^(10\.|127\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[0-1])\.|169\.254\.|fc|fd|fe80:)/;
	for (let x in conns) {
		if (type(x) != 'object' || type(x.metadata) != 'object')
			continue;
		let sip = x.metadata.sourceIP || '';
		if (!prot[sip])
			continue;
		let dip = x.metadata.destinationIP || '';
		if (match(dip, lan))
			continue;
		let chains = (type(x.chains) == 'array') ? x.chains : [];
		if (index(chains, 'DIRECT') < 0)
			continue;
		let dst = x.metadata.host || dip;
		print(clean(x.id), '\t', clean(sip), '\t', clean(dst), '\n');
	}
	exit(0);
}

if (cmd == 'claude_direct') {
	let c = load(getenv('OCKS_JH_CONNS'));
	let raw = fs.readfile(getenv('OCKS_JH_PROT') || '') || '';
	let prot = {};
	for (let l in split(raw, '\n')) {
		l = trim(l);
		if (l != '')
			prot[l] = true;
	}
	let conns = (type(c) == 'object' && type(c.connections) == 'array') ? c.connections : [];
	let claude_host = /(^|\.)(claude\.ai|anthropic\.com|claudeusercontent\.com|clau\.de|claude\.com)$/i;
	let claude_ip = /^(160\.79\.10[45]\.|2607:6bc0:)/i;
	for (let x in conns) {
		if (type(x) != 'object' || type(x.metadata) != 'object')
			continue;
		let sip = x.metadata.sourceIP || '';
		if (!prot[sip])
			continue;
		let chains = (type(x.chains) == 'array') ? x.chains : [];
		if (index(chains, 'DIRECT') < 0)
			continue;
		let host = x.metadata.host || '';
		let dip = x.metadata.destinationIP || '';
		if (!match(host, claude_host) && !match(dip, claude_ip))
			continue;
		print(clean(x.id), '\t', clean(sip), '\t', clean(host || dip), '\n');
	}
	exit(0);
}

exit(2);
