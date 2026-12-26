/* Convertisseur Stormshield SNS <-> FortiGate.
 *
 * Chaque conf est lue vers un modèle commun (IR), puis écrite dans l'autre syntaxe.
 * Le modèle raisonne AVANT NAT, comme Stormshield : une règle qui publie un serveur
 * vise l'adresse publique, et la translation est décrite à part dans ir.nats.
 *
 * Principe : ne jamais élargir un accès en silence. Une règle qui ne peut pas être
 * traduite fidèlement est écrite DÉSACTIVÉE et signalée (sévérité "manual").
 */
(function (root) {
'use strict';

const MAX = 4294967295;
const PLACE_A = 'A_COMPLETER', PLACE_S = 'A_COMPLETER_SVC';
const PROTO = { icmp: 1, igmp: 2, tcp: 6, udp: 17, gre: 47, esp: 50, ah: 51, ospf: 89, vrrp: 112, sctp: 132 };
const PNAME = Object.fromEntries(Object.entries(PROTO).map(([k, v]) => [v, k]));

/* Services usuels, utilisés seulement si la conf ne les définit pas elle-même. */
const T = (...p) => p.map(x => ({ p: 6, a: x, b: x })), U = (...p) => p.map(x => ({ p: 17, a: x, b: x }));
const SNS_SVC = {
  http: T(80), https: T(443), ssh: T(22), telnet: T(23), ftp: T(21), smtp: T(25), smtps: T(465), pop3: T(110), pop3s: T(995),
  imap: T(143), imaps: T(993), ldap: T(389), ldaps: T(636), dns: [...T(53), ...U(53)], dns_udp: U(53), dns_tcp: T(53), ntp: U(123),
  snmp: U(161), syslog: U(514), 'microsoft-ds': T(445), 'microsoft-ts': T(3389), firewall_srv: T(1300), http_proxy: T(8080)
};
const FGT_SVC = {
  ALL_TCP: [{ p: 6, a: 1, b: 65535 }], ALL_UDP: [{ p: 17, a: 1, b: 65535 }], ALL_ICMP: [{ p: 1, a: 0, b: 255 }],
  HTTP: T(80), HTTPS: T(443), SSH: T(22), TELNET: T(23), FTP: T(21), SMTP: T(25), SMTPS: T(465), POP3: T(110), POP3S: T(995),
  IMAP: T(143), IMAPS: T(993), LDAP: [...T(389), ...U(389)], LDAPS: T(636), DNS: [...T(53), ...U(53)], NTP: [...T(123), ...U(123)],
  SNMP: [...T(161, 162), ...U(161, 162)], SYSLOG: U(514), SMB: T(445), RDP: T(3389), PING: [{ p: 1, a: 8, b: 8 }]
};
/* Noms de services probablement déjà présents sur un SNS : on préfixe pour ne rien écraser. */
const SNS_RESERVED = new Set([...Object.keys(SNS_SVC), 'any', 'internet', 'broadcast', 'ephemeral_fw', 'sip', 'mysql', 'mssql', 'bgp', 'rdp',
  'smb', 'dhcp', 'tftp', 'ike', 'radius', 'kerberos', 'nfs', 'rtsp', 'pptp', 'l2tp', 'samba', 'socks', 'squid', 'winrm', 'ping', 'traceroute', 'vnc', 'h323', 'irc', 'nntp', 'rip', 'whois', 'finger', 'gopher', 'talk', 'uucp', 'rlogin', 'rsh', 'rexec'].map(s => s.toLowerCase()));

/* ---------- outils ---------- */
const ip2n = s => {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(String(s || '').trim());
  if (!m || m.slice(1).some(x => +x > 255)) return null;
  return ((+m[1]) * 16777216) + (+m[2]) * 65536 + (+m[3]) * 256 + (+m[4]);
};
const n2ip = n => [n / 16777216, n / 65536, n / 256, n].map(x => Math.floor(x) % 256).join('.');
const len2mask = l => l <= 0 ? 0 : MAX - (Math.pow(2, 32 - l) - 1);
const mask2len = m => { const n = ip2n(m); if (n === null) return null; for (let l = 0; l <= 32; l++) if (len2mask(l) === n) return l; return null; };
const netStart = (n, l) => { const s = Math.pow(2, 32 - l); return Math.floor(n / s) * s; };
const cidr = s => {
  const m = /^([\d.]+)(?:[/ ]+([\d.]+))?$/.exec(String(s || '').trim()); if (!m) return null;
  const ip = ip2n(m[1]); if (ip === null) return null;
  const l = m[2] === undefined ? 32 : m[2].includes('.') ? mask2len(m[2]) : +m[2];
  return l === null || l > 32 ? null : { ip, len: l };
};
const uniq = a => [...new Set(a)];
const merge = iv => {
  const s = iv.slice().sort((x, y) => x[0] - y[0]), o = [];
  for (const [a, b] of s) { const l = o[o.length - 1]; if (l && a <= l[1] + 1) l[1] = Math.max(l[1], b); else o.push([a, b]); }
  return o;
};
const invert = iv => { let c = 0; const o = []; for (const [a, b] of merge(iv)) { if (a > c) o.push([c, a - 1]); c = b + 1; } if (c <= MAX) o.push([c, MAX]); return o; };
const inside = (n, iv) => iv.some(([a, b]) => n >= a && n <= b);
const covers = (A, B) => B.iv.every(([a, b]) => A.iv.some(([x, y]) => x <= a && y >= b)) && (A.all || [...B.op].every(t => A.op.has(t)));
const isF = S => [...S.op].some(t => t.startsWith('fqdn:'));
const overlaps = (A, B) => A.iv.some(([a, b]) => B.iv.some(([x, y]) => a <= y && x <= b)) || (A.all && B.op.size) || (B.all && A.op.size) || (A.ext && isF(B)) || (B.ext && isF(A)) || [...A.op].some(t => B.op.has(t));
const sCov = (A, B) => !A || (B && B.every(s => A.some(t => t.p === s.p && t.a <= s.a && t.b >= s.b)));
const sOver = (A, B) => !A || !B || A.some(s => B.some(t => t.p === s.p && t.a <= s.b && s.a <= t.b));
const ifCov = (A, B) => !A.length || (B.length && B.every(x => A.includes(x)));
const ifOver = (A, B) => !A.length || !B.length || A.some(x => B.includes(x));
const clean = s => String(s || '').replace(/["\r\n\\]+/g, ' ').trim();

function newIR(vendor) {
  return { vendor, addr: new Map(), agrp: new Map(), svc: new Map(), sgrp: new Map(), ifaces: new Map(), routes: [], rules: [], nats: [], issues: [], skipped: [] };
}
const RULE = () => ({ id: '', name: '', on: true, action: 'pass', src: ['any'], dst: ['any'], svc: ['any'], srcNeg: false, dstNeg: false, sif: [], dif: [], log: false, comment: '', flags: [], origin: '' });
/* flag : sev = manual (règle désactivée) | verify | info */
const flag = (r, sev, msg) => { if (!r.flags.some(f => f.msg === msg)) r.flags.push({ sev, msg }); };
const manual = r => r.flags.some(f => f.sev === 'manual');
const issue = (ir, sev, where, msg) => ir.issues.push({ sev, where, msg });

/* ---------- résolution ---------- */
function resolver(ir) {
  const ca = new Map(), cs = new Map();
  function addr(name, seen) {
    if (name === 'any') return { iv: [[0, MAX]], op: new Set(), all: true };
    if (ca.has(name)) return ca.get(name);
    let r = { iv: [], op: new Set() };
    if (name === 'internet') {
      const inn = internals(ir); r = inn.length ? { iv: invert(inn), op: new Set() } : { iv: [], op: new Set(['internet']) };
      r.ext = true; // un FQDN est présumé joignable côté internet
    } else if (ir.agrp.has(name)) {
      seen = seen || new Set();
      if (!seen.has(name)) { seen.add(name); r = list(ir.agrp.get(name).members, seen); seen.delete(name); }
    } else {
      const o = ir.addr.get(name);
      if (!o) r.missing = true;
      else if (o.kind === 'fqdn') r.op.add('fqdn:' + o.fqdn.toLowerCase());
      else if (o.kind === 'bad') r.missing = true;
      else r.iv.push([o.a, o.b]);
    }
    ca.set(name, r); return r;
  }
  function list(names, seen) {
    const r = { iv: [], op: new Set() };
    for (const n of names) { const x = addr(n, seen); r.iv.push(...x.iv); x.op.forEach(t => r.op.add(t)); if (x.all) r.all = true; if (x.ext) r.ext = true; if (x.missing) r.missing = true; }
    r.iv = merge(r.iv); return r;
  }
  function side(names, neg) {
    const r = list(names); if (!neg) return r;
    return { iv: invert(r.iv), op: r.op.size ? new Set(['!' + [...r.op].join()]) : new Set(), missing: r.missing };
  }
  function svcs(names, seen) { // null = tout
    if (names.includes('any')) return null;
    const o = []; seen = seen || new Set();
    for (const n of names) {
      if (ir.sgrp.has(n)) { if (!seen.has(n)) { seen.add(n); const x = svcs(ir.sgrp.get(n).members, seen); if (x === null) return null; o.push(...x); } }
      else { const s = ir.svc.get(n); if (s) { if (s.atoms === null) return null; o.push(...s.atoms); } }
    }
    return o;
  }
  const missSvc = names => names.filter(n => n !== 'any' && !ir.svc.has(n) && !ir.sgrp.has(n));
  return { side, svcs: n => { const k = n.join('\0'); if (!cs.has(k)) cs.set(k, svcs(n)); return cs.get(k); }, missSvc };
}
function internals(ir) {
  const o = [], inn = new Set();
  for (const i of ir.ifaces.values()) if (!i.wan && i.ip !== undefined) { inn.add(i.name); const s = netStart(i.ip, i.len); o.push([s, s + Math.pow(2, 32 - i.len) - 1]); }
  if (!o.length) return o;
  for (const r of ir.routes) if (r.on && r.len > 0 && inn.has(routeIf(ir, r))) o.push([r.net, r.net + Math.pow(2, 32 - r.len) - 1]);
  return o;
}
function routeIf(ir, r) {
  if (r.ifc) return r.ifc;
  if (r.gw !== null && r.gw !== undefined) for (const i of ir.ifaces.values()) if (i.ip !== undefined && netStart(i.ip, i.len) === netStart(r.gw, i.len)) return i.name;
  return null;
}
/* Interface derrière laquelle se trouve un intervalle, par routage. null = indécidable. */
function ifaceOf(ir, a, b) {
  if (!ir._rt) {
    ir._rt = [];
    for (const i of ir.ifaces.values()) if (i.ip !== undefined) ir._rt.push({ a: netStart(i.ip, i.len), l: i.len, i: i.name });
    for (const r of ir.routes) { const i = r.on && !r.blackhole && routeIf(ir, r); if (i) ir._rt.push({ a: r.net, l: r.len, i }); }
    if (ir._rt.length && !ir._rt.some(x => x.l === 0)) { const w = [...ir.ifaces.values()].filter(i => i.wan); if (w.length === 1) ir._rt.push({ a: 0, l: 0, i: w[0].name }); }
    ir._rt.sort((x, y) => y.l - x.l);
  }
  for (const r of ir._rt) {
    const e = r.a + Math.pow(2, 32 - r.l) - 1;
    if (a >= r.a && b <= e) return r.i;
    if (a <= e && b >= r.a) return null; // à cheval sur plusieurs réseaux
  }
  return null;
}
function inferIfs(ir, names, neg, R) {
  if (neg || names.includes('any')) return [];
  if (names.length === 1 && names[0] === 'internet') return [...ir.ifaces.values()].filter(i => i.wan).map(i => i.name);
  const s = R.side(names, false); if (s.op.size || s.missing || !s.iv.length) return [];
  const o = [];
  for (const [a, b] of s.iv) { const i = ifaceOf(ir, a, b); if (!i) return []; o.push(i); }
  return uniq(o);
}

/* ---------- lecture FortiGate ---------- */
function fgtTree(text) {
  const rootN = { sets: {}, cfg: [], edits: [] }, st = [{ n: rootN, t: 'root' }];
  const L = text.split(/\r?\n/); let bad = 0;
  const open = s => { let c = 0; for (let i = 0; i < s.length; i++) { if (s[i] === '\\') i++; else if (s[i] === '"') c++; } return c % 2 === 1; };
  for (let i = 0; i < L.length; i++) {
    let ln = L[i].trim(); if (!ln || ln[0] === '#') continue;
    if (open(ln)) { const parts = [ln]; while (++i < L.length) { parts.push(L[i]); if (open(L[i])) break; } ln = parts.join('\n'); }
    const tk = []; const re = /"((?:\\[\s\S]|[^"\\])*)"|([^\s"]+)/g; let m;
    while ((m = re.exec(ln))) tk.push(m[1] !== undefined ? m[1].replace(/\\([\s\S])/g, '$1') : m[2]);
    const cur = st[st.length - 1].n, k = tk[0];
    if (k === 'config') { const n = { sets: {}, cfg: [], edits: [] }; cur.cfg.push({ path: tk.slice(1).join(' '), n }); st.push({ n, t: 'config' }); }
    else if (k === 'edit') { const n = { sets: {}, cfg: [], edits: [], name: tk.slice(1).join(' ') }; cur.edits.push(n); st.push({ n, t: 'edit' }); }
    else if (k === 'next') { if (st[st.length - 1].t === 'edit') st.pop(); else bad++; }
    else if (k === 'end') { if (st[st.length - 1].t === 'edit') st.pop(); if (st[st.length - 1].t === 'config') st.pop(); else bad++; }
    else if (k === 'set') cur.sets[tk[1]] = tk.slice(2);
    else if (k === 'unset' || k === 'append' || k === 'select') { if (k !== 'unset') cur.sets[tk[1]] = (cur.sets[tk[1]] || []).concat(tk.slice(2)); }
  }
  return { root: rootN, bad: bad + st.length - 1 };
}
function fgtVdoms(text) {
  const t = fgtTree(text).root, o = [];
  for (const c of t.cfg) if (c.path === 'vdom') for (const e of c.n.edits) if (e.cfg.length && !o.includes(e.name)) o.push(e.name);
  return o;
}
function parsePorts(vals, p) {
  const atoms = []; let sp = false;
  for (const v of vals || []) {
    const [d, s] = v.split(':'), m = /^(\d+)(?:-(\d+))?$/.exec(d); if (!m) continue;
    atoms.push({ p, a: +m[1] || 1, b: m[2] ? +m[2] : (+m[1] || 65535) });
    if (s && !/^(0|1)-65535$/.test(s)) sp = true;
  }
  return { atoms, sp };
}
function parseFGT(text, opt) {
  opt = opt || {};
  const ir = newIR('fgt');
  if (/\u0000/.test(text)) { issue(ir, 'manual', 'Fichier', 'Fichier binaire, illisible ici. FortiGate : sauvegarde .conf non chiffrée. Stormshield : pas de sauvegarde .na, exporter les objets et les règles en CSV.'); return ir; }
  const { root: tree, bad } = fgtTree(text);
  if (bad) issue(ir, 'verify', 'Fichier', 'Blocs config/edit mal fermés : la conf est peut-être tronquée.');
  const vd = fgtVdoms(text), secs = [];
  const take = n => n.cfg.forEach(c => secs.push(c));
  if (vd.length) {
    const want = vd.includes(opt.vdom) ? opt.vdom : vd[0]; ir.vdom = want;
    if (vd.length > 1) issue(ir, 'info', 'VDOM', `Seul le VDOM « ${want} » est converti. Relancer la conversion pour : ${vd.filter(x => x !== want).join(', ')}.`);
    for (const c of tree.cfg) { if (c.path === 'global') take(c.n); if (c.path === 'vdom') c.n.edits.filter(e => e.name === want).forEach(take); }
  } else take(tree);
  const sec = p => secs.filter(c => c.path === p).flatMap(c => c.n.edits);
  const one = (e, k, d) => e.sets[k] ? e.sets[k].join(' ') : d;

  for (const e of sec('system interface')) {
    if (ir.vdom && one(e, 'vdom') && one(e, 'vdom') !== ir.vdom) continue;
    const c = cidr(one(e, 'ip', '')), i = { name: e.name, alias: one(e, 'alias', ''), wan: one(e, 'role') === 'wan' };
    if (c && c.ip) { i.ip = c.ip; i.len = c.len; }
    if (one(e, 'mode') === 'dhcp' || one(e, 'mode') === 'pppoe') i.dyn = true;
    ir.ifaces.set(i.name, i);
  }
  const zones = new Map(sec('system zone').map(e => [e.name, e.sets.interface || []]));

  for (const e of sec('firewall address')) {
    const t = one(e, 'type', 'ipmask'), o = { name: e.name, comment: one(e, 'comment', ''), kind: 'bad' };
    if (t === 'ipmask' || t === 'interface-subnet') {
      const c = cidr(one(e, 'subnet', '0.0.0.0 0.0.0.0'));
      if (c) { o.kind = 'ip'; o.a = netStart(c.ip, c.len); o.b = o.a + Math.pow(2, 32 - c.len) - 1; }
    } else if (t === 'iprange') { const a = ip2n(one(e, 'start-ip')), b = ip2n(one(e, 'end-ip')); if (a !== null && b !== null && b >= a) { o.kind = 'ip'; o.a = a; o.b = b; } }
    else if (t === 'fqdn' && one(e, 'fqdn') && !one(e, 'fqdn').includes('*')) { o.kind = 'fqdn'; o.fqdn = one(e, 'fqdn'); }
    if (o.kind === 'bad') o.why = t === 'fqdn' ? 'FQDN générique (*)' : 'type « ' + t + ' »';
    ir.addr.set(o.name, o);
  }
  for (const e of sec('firewall addrgrp')) {
    if (one(e, 'exclude') === 'enable') ir.addr.set(e.name, { name: e.name, kind: 'bad', why: 'groupe avec exclusions', comment: '' });
    else ir.agrp.set(e.name, { name: e.name, members: e.sets.member || [], comment: one(e, 'comment', '') });
  }
  const isAll = n => { const o = ir.addr.get(n); return n === 'all' || (o && o.kind === 'ip' && o.a === 0 && o.b === MAX); };
  const vips = new Map();
  for (const e of sec('firewall vip')) {
    const v = { name: e.name, bad: '', extif: one(e, 'extintf', 'any'), comment: one(e, 'comment', '') };
    const rng = s => { const [x, y] = String(s || '').split('-'), a = ip2n(x), b = y ? ip2n(y) : a; return a === null || b === null ? null : [a, b]; };
    v.ext = rng(one(e, 'extip')); v.map = rng((e.sets.mappedip || [])[0]);
    if (!v.ext || !v.map || (e.sets.mappedip || []).length > 1) v.bad = 'adresses non prises en charge';
    if (one(e, 'type', 'static-nat') !== 'static-nat') v.bad = 'type « ' + one(e, 'type') + ' »';
    if (e.sets['src-filter']) v.bad = 'filtre sur la source (src-filter)';
    if (one(e, 'portforward') === 'enable') {
      const p = one(e, 'protocol', 'tcp'), x = parsePorts([one(e, 'extport', '')], PROTO[p]).atoms[0], y = parsePorts([one(e, 'mappedport', one(e, 'extport', ''))], PROTO[p]).atoms[0];
      if (!x || !y || !['tcp', 'udp'].includes(p)) v.bad = 'redirection de port « ' + p + ' »'; else { v.ep = x; v.mp = { p: x.p, a: y.a, b: y.b === y.a && x.b > x.a ? y.a + x.b - x.a : y.b }; }
    }
    vips.set(v.name, v);
  }
  const vgrp = new Map(sec('firewall vipgrp').map(e => [e.name, e.sets.member || []]));
  const pools = new Map(sec('firewall ippool').map(e => [e.name, { a: ip2n(one(e, 'startip')), b: ip2n(one(e, 'endip')) }]));

  for (const [n, a] of Object.entries(FGT_SVC)) ir.svc.set(n, { name: n, atoms: a, comment: '', auto: true });
  for (const e of sec('firewall service custom')) {
    const p = one(e, 'protocol', 'TCP/UDP/SCTP').toUpperCase(), s = { name: e.name, atoms: [], comment: one(e, 'comment', '') };
    if (/^ICMP$/.test(p)) { const t = one(e, 'icmptype'); s.atoms = [t === undefined ? { p: 1, a: 0, b: 255 } : { p: 1, a: +t, b: +t }]; if (one(e, 'icmpcode') !== undefined) s.why = 'code ICMP précis'; }
    else if (p === 'IP') { const n = +one(e, 'protocol-number', '0'); s.atoms = n ? [{ p: n, a: 0, b: 65535 }] : null; }
    else if (/^TCP/.test(p)) {
      for (const [k, q] of [['tcp-portrange', 6], ['udp-portrange', 17], ['sctp-portrange', 132]]) { const x = parsePorts(e.sets[k], q); s.atoms.push(...x.atoms); if (x.sp) s.why = 'port source imposé'; }
      if (one(e, 'fqdn') || (one(e, 'iprange') && one(e, 'iprange') !== '0.0.0.0')) s.why = 'service limité à une destination';
    } else s.why = 'protocole « ' + p + ' »';
    if (s.atoms && !s.atoms.length && !s.why) s.why = 'aucun port';
    ir.svc.set(s.name, s);
  }
  for (const e of sec('firewall service group')) ir.sgrp.set(e.name, { name: e.name, members: e.sets.member || [], comment: one(e, 'comment', '') });

  for (const e of sec('router static')) {
    const r = { on: one(e, 'status') !== 'disable', gw: ip2n(one(e, 'gateway', '')), ifc: one(e, 'device', ''), comment: one(e, 'comment', ''), blackhole: one(e, 'blackhole') === 'enable' };
    let c = cidr(one(e, 'dst', '0.0.0.0 0.0.0.0'));
    if (one(e, 'dstaddr')) { const o = ir.addr.get(one(e, 'dstaddr')); const l = o && o.kind === 'ip' ? spanLen(o.a, o.b) : null; c = l === null ? null : { ip: o.a, len: l }; }
    if (!c || one(e, 'internet-service')) { issue(ir, 'manual', 'Route ' + e.name, 'Destination de route non prise en charge.'); continue; }
    r.net = netStart(c.ip, c.len); r.len = c.len; ir.routes.push(r);
    if (r.on && r.len === 0 && ir.ifaces.has(r.ifc)) ir.ifaces.get(r.ifc).wan = true;
  }

  if (secs.some(c => c.path === 'system settings' && one(c.n, 'central-nat') === 'enable'))
    issue(ir, 'manual', 'NAT central', 'Le mode central-nat est actif : la table central-snat-map et les VIP ne sont pas reprises automatiquement.');

  const newAddr = (base, a, b) => {
    for (const o of ir.addr.values()) if (o.kind === 'ip' && o.a === a && o.b === b) return o.name;
    let n = base, i = 2; while (ir.addr.has(n) || ir.agrp.has(n)) n = base + '_' + i++;
    ir.addr.set(n, { name: n, kind: 'ip', a, b, comment: '' }); return n;
  };
  const newSvc = atom => {
    const n = (PNAME[atom.p] || 'ip' + atom.p) + '_' + atom.a + (atom.b > atom.a ? '-' + atom.b : '');
    if (!ir.svc.has(n)) ir.svc.set(n, { name: n, atoms: [atom], comment: '' }); return n;
  };

  for (const e of sec('firewall policy')) {
    const r = RULE(); r.id = r.origin = e.name; r.name = one(e, 'name', ''); r.on = one(e, 'status') !== 'disable';
    r.action = one(e, 'action', 'deny') === 'accept' ? 'pass' : 'block'; r.comment = one(e, 'comments', '');
    if (one(e, 'action') === 'ipsec') flag(r, 'manual', 'Politique IPsec (mode policy-based) : tunnel à recréer.');
    const lt = one(e, 'logtraffic', r.action === 'pass' ? 'utm' : 'disable'); r.log = lt === 'all';
    const ifs = k => { const o = []; for (const n of e.sets[k] || []) { if (n === 'any') return []; o.push(...(zones.get(n) || [n])); } return uniq(o); };
    r.sif = ifs('srcintf'); r.dif = ifs('dstintf');
    [...r.sif, ...r.dif].forEach(n => { if (!ir.ifaces.has(n)) ir.ifaces.set(n, { name: n, alias: '', wan: false }); });
    r.srcNeg = one(e, 'srcaddr-negate') === 'enable'; r.dstNeg = one(e, 'dstaddr-negate') === 'enable';
    const src = e.sets.srcaddr || [], dst = (e.sets.dstaddr || []).flatMap(n => vgrp.get(n) || [n]);
    const norm = l => l.some(isAll) ? ['any'] : l;
    r.src = norm(src); r.svc = (e.sets.service || []).map(s => s === 'ALL' ? 'any' : s); if (r.svc.includes('any')) r.svc = ['any'];
    for (const [k, l] of [['groups', 'groupes d\'utilisateurs'], ['users', 'utilisateurs'], ['fsso-groups', 'groupes FSSO'], ['internet-service-name', 'Internet Service'], ['internet-service-id', 'Internet Service'], ['internet-service-src-name', 'Internet Service en source'], ['ztna-ems-tag', 'tags ZTNA']])
      if (e.sets[k]) flag(r, 'manual', `Critère non repris : ${l} (${e.sets[k].slice(0, 4).join(', ')}).`);
    if (one(e, 'internet-service') === 'enable' || one(e, 'internet-service-src') === 'enable') flag(r, 'manual', 'Critère non repris : Internet Service.');
    if (one(e, 'service-negate') === 'enable') flag(r, 'manual', 'Négation sur le service non reprise.');
    if (one(e, 'schedule', 'always') !== 'always') flag(r, 'manual', `Planning « ${one(e, 'schedule')} » à recréer.`);
    if (e.sets.srcaddr6 || e.sets.dstaddr6) flag(r, 'verify', 'Partie IPv6 de la règle non convertie.');
    const utm = ['av-profile', 'webfilter-profile', 'ips-sensor', 'application-list', 'dnsfilter-profile', 'emailfilter-profile', 'file-filter-profile', 'waf-profile', 'profile-group'].filter(k => e.sets[k]);
    if (utm.length) flag(r, 'verify', 'Profils de sécurité à recréer : ' + utm.map(k => k.replace(/-(profile|sensor|list)$/, '') + '=' + one(e, k)).join(', ') + '.');
    if (/deep/.test(one(e, 'ssl-ssh-profile', ''))) flag(r, 'verify', 'Déchiffrement SSL à recréer (' + one(e, 'ssl-ssh-profile') + ').');
    if (e.sets['traffic-shaper'] || e.sets['per-ip-shaper']) flag(r, 'info', 'Limitation de débit (shaper) non reprise.');

    const vipD = dst.filter(n => vips.has(n)), plain = dst.filter(n => !vips.has(n));
    if (vipD.length && r.dstNeg) flag(r, 'manual', 'Négation combinée à une VIP.');
    const nat = one(e, 'nat') === 'enable' && r.action === 'pass', pool = one(e, 'ippool') === 'enable' ? e.sets.poolname || [] : null;
    let poolObj = null;
    if (nat && pool) { const p = pools.get(pool[0]); if (p && p.a !== null && p.b !== null) poolObj = newAddr(pool[0], p.a, p.b); if (!poolObj || pool.length > 1) flag(r, 'verify', 'IP pool à vérifier : ' + pool.join(', ') + '.'); }
    const parts = [];
    if (plain.length || !dst.length) parts.push({ r: Object.assign({}, r, { dst: norm(plain) }) });
    for (const n of vipD) {
      const v = vips.get(n), q = Object.assign({}, r, { dif: [], flags: r.flags.slice() });
      if (v.bad) { flag(q, 'manual', `VIP « ${n} » non reprise : ${v.bad}.`); q.dst = []; parts.push({ r: q }); continue; }
      const fw = [...ir.ifaces.values()].find(i => i.ip === v.ext[0]);
      if (v.ext[0] === 0) { const i = ir.ifaces.get(v.extif); if (i && i.ip !== undefined) v.ext = [i.ip, i.ip]; else { flag(q, 'manual', `VIP « ${n} » : IP publique dynamique, à définir.`); q.dst = []; parts.push({ r: q }); continue; } }
      q.dst = [newAddr(fw ? 'IP_' + fw.name : 'PUB_' + n, v.ext[0], v.ext[1])];
      if (v.ep) {
        // FortiGate filtre sur le port APRÈS translation ; le modèle commun filtre avant.
        const at = resolver(ir).svcs(r.svc);
        if (!sCov(at, [v.mp])) flag(q, 'manual', sOver(at, [v.mp]) ? `Le service ne couvre qu'une partie des ports de la VIP « ${n} ».` : `Le service de la règle ne correspond pas au port interne de la VIP « ${n} » : elle ne laissait rien passer.`);
        q.svc = [newSvc(v.ep)];
      }
      parts.push({ r: q, v });
    }
    parts.forEach((p, k) => {
      const q = p.r; q.flags = q.flags.slice(); q.id = r.id + (parts.length > 1 ? String.fromCharCode(97 + k % 26) : '');
      for (const n of [...q.src, ...q.dst]) { const o = ir.addr.get(n); if (o && o.kind === 'bad') flag(q, 'manual', `Objet « ${n} » non convertible : ${o.why}.`); }
      ir.rules.push(q);
      const base = { id: q.id, on: q.on, src: q.src, dst: q.dst, svc: q.svc, srcNeg: q.srcNeg, dstNeg: q.dstNeg, sif: q.sif, rule: q, comment: 'Politique ' + r.id };
      if (p.v) {
        const v = p.v, n = Object.assign({}, base, { dif: [], toDst: newAddr('INT_' + v.name, v.map[0], v.map[1]) });
        if (v.ep && (v.ep.a !== v.mp.a || v.ep.b !== v.mp.b)) n.toDstPort = newSvc(v.mp);
        if (nat) { if (poolObj) n.toSrc = poolObj; else if (r.dif.length === 1) n.toSrc = '@if:' + r.dif[0]; else flag(q, 'verify', 'NAT source sur une VIP : interface de sortie ambiguë, à compléter.'); }
        if (q.action === 'pass') ir.nats.push(n);
      } else if (nat) {
        const outs = q.dif.length ? q.dif : [...ir.ifaces.values()].filter(i => i.wan).map(i => i.name);
        if (!q.dif.length) flag(q, 'verify', outs.length ? 'NAT vers « any » : appliqué aux interfaces WAN seulement.' : 'NAT vers « any » : interface de sortie inconnue, NAT non repris.');
        if (poolObj) ir.nats.push(Object.assign({}, base, { dif: outs.length === 1 ? outs : q.dif, toSrc: poolObj }));
        else for (const o of outs) ir.nats.push(Object.assign({}, base, { dif: [o], toSrc: '@if:' + o }));
      } else if (q.action === 'pass') ir.nats.push(Object.assign({}, base, { dif: q.dif, keep: true }));
    });
  }
  checkRefs(ir);
  // Une exception « sans NAT » n'est utile que si une règle de NAT plus bas attraperait le même flux.
  const R = resolver(ir), m = ir.nats.map(n => ({ n, s: R.side(n.src, n.srcNeg), d: R.side(n.dst, n.dstNeg), v: R.svcs(n.svc) }));
  ir.nats = m.filter((x, i) => !x.n.keep || (x.n.on && m.slice(i + 1).some(y => !y.n.keep && y.n.on && y.n.toSrc && ifOver(x.n.sif, y.n.sif) && ifOver(x.n.dif, y.n.dif) && sOver(x.v, y.v) && overlaps(x.s, y.s) && overlaps(x.d, y.d)))).map(x => x.n);

  const known = new Set(['system interface', 'system zone', 'firewall address', 'firewall addrgrp', 'firewall vip', 'firewall vipgrp', 'firewall ippool', 'firewall service custom', 'firewall service group', 'firewall service category', 'router static', 'firewall policy']);
  const LBL = { 'vpn ipsec phase1-interface': 'Tunnels IPsec', 'vpn ipsec phase1': 'Tunnels IPsec', 'vpn ssl settings': 'VPN SSL', 'router bgp': 'BGP', 'router ospf': 'OSPF', 'router policy': 'Routage par politique', 'system dhcp server': 'Serveurs DHCP', 'user local': 'Utilisateurs locaux', 'user group': 'Groupes d\'utilisateurs', 'user ldap': 'Serveurs LDAP', 'user radius': 'Serveurs RADIUS', 'firewall local-in-policy': 'Règles local-in', 'firewall schedule recurring': 'Plannings récurrents', 'firewall schedule onetime': 'Plannings ponctuels', 'firewall address6': 'Objets IPv6', 'firewall shaping-policy': 'Règles de QoS', 'firewall DoS-policy': 'Règles DoS', 'system ha': 'Haute disponibilité', 'system admin': 'Comptes administrateurs', 'system sdwan': 'SD-WAN', 'firewall central-snat-map': 'Table SNAT centrale' };
  for (const [p, l] of Object.entries(LBL)) { const n = secs.filter(c => c.path === p); const k = n.reduce((a, c) => a + (c.n.edits.length || (Object.keys(c.n.sets).length ? 1 : 0)), 0); if (k) ir.skipped.push({ what: l, count: k }); }
  const others = uniq(secs.map(c => c.path).filter(p => !known.has(p) && !LBL[p])); if (others.length) ir.skipped.push({ what: 'Autres sections : ' + others.slice(0, 12).join(', ') + (others.length > 12 ? '…' : ''), count: others.length });
  return ir;
}
const spanLen = (a, b) => { const l = 32 - Math.log2(b - a + 1); return Number.isInteger(l) && netStart(a, l) === a ? l : null; };

/* ---------- lecture Stormshield ---------- */
function csvRows(text, d) {
  const rows = []; let row = [], c = '', q = false;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (q) { if (ch === '"') { if (text[i + 1] === '"') { c += '"'; i++; } else q = false; } else c += ch; }
    else if (ch === '"') q = true; else if (ch === d) { row.push(c); c = ''; }
    else if (ch === '\n') { row.push(c.replace(/\r$/, '')); rows.push(row); row = []; c = ''; } else c += ch;
  }
  if (c || row.length) { row.push(c.replace(/\r$/, '')); rows.push(row); }
  return rows;
}
const kv = s => { const o = {}; const re = /([A-Za-z][\w]*)=(?:"([^"]*)"|(\S*))/g; let m; while ((m = re.exec(s))) o[m[1].toLowerCase()] = m[2] !== undefined ? m[2] : m[3]; return o; };
const ALIAS = { type_slot: 'type', slot: 'type', name: 'rulename', rule_name: 'rulename', from: 'srctarget', src: 'srctarget', source: 'srctarget', to: 'dsttarget', dst: 'dsttarget', destination: 'dsttarget', port: 'dstport', dst_port: 'dstport', src_port: 'srcport', protocol: 'ipproto', status: 'state', log: 'loglevel', log_level: 'loglevel', comments: 'comment', description: 'comment', src_if: 'srcif', dst_if: 'dstif', nat_src: 'natsrctarget', nat_dst: 'natdsttarget', nat_src_port: 'natsrcport', nat_dst_port: 'natdstport' };
const RULE_KEYS = new Set('type state action loglevel noconnlog count rate synproxy settos qosid ackqosid qosfairness route inspection antivirus sandboxing antispam ftpfiltering urlfiltering mailfiltering sslfiltering fwservice webportalexcept inbound schedule securityinspection tos ipstate ipproto icmptype icmpcode proto etherproto srcuser srcusertype srcuserdomain srcusermethod srctarget srcportop srcport srcif srcgeo srciprep srchostrep srchostrepop via dsttarget dstportop dstport dstif dstgeo dstiprep dsthostrep dsthostrepop natsrctarget natsrclb natsrcarp natsrcportop natsrcport natsrcportlb natdsttarget natdstlb natdstarp natdstportop natdstport natdstportlb beforevpn enforceipsecforward enforceipsecreverse comment rulename nohasync index position global output ruleid rankid folder smc_folder_prio'.split(' '));

function parseSNS(text, opt) {
  opt = opt || {};
  const ir = newIR('sns');
  if (/\u0000/.test(text)) { issue(ir, 'manual', 'Fichier', 'Fichier binaire : une sauvegarde .na ne peut pas être lue ici. Exporter plutôt les objets et les règles en CSV.'); return ir; }
  text = text.replace(/^\uFEFF/, '');
  const raw = [], csv = [], cli = []; let hdr = null, delim = ',', ini = null, ignored = 0; const unk = new Set();
  const addIP = (n, a, b, comment, x) => ir.addr.set(n, Object.assign({ name: n, kind: 'ip', a, b, comment: comment || '' }, x));
  const v6 = n => { ir.addr.set(n, { name: n, kind: 'bad', why: 'objet IPv6 seul', comment: '' }); };
  const setNet = (n, ip, mask, comment) => { const c = cidr(ip + '/' + mask); if (c) { const s = netStart(c.ip, c.len); addIP(n, s, s + Math.pow(2, 32 - c.len) - 1, comment); } else v6(n); };
  const setSvc = (n, proto, a, b, comment) => {
    const ps = /any/i.test(proto) ? [6, 17] : [PROTO[proto.toLowerCase()]]; if (!ps[0] || !(+a >= 0) || a === '') { ir.svc.set(n, { name: n, atoms: [], why: 'définition illisible', comment: '' }); return; }
    ir.svc.set(n, { name: n, atoms: ps.map(p => ({ p, a: +a, b: +(b || a) })), comment: comment || '' });
  };
  for (const [n, a] of Object.entries(SNS_SVC)) ir.svc.set(n, { name: n, atoms: a, comment: '', auto: true });

  const lines = text.split(/\r?\n/);
  for (const line0 of lines) {
    const line = line0.trim(); if (!line) continue; let m;
    if ((m = /^CONFIG\s+(.*)$/i.exec(line))) { cli.push(m[1]); hdr = null; continue; }
    if (/^(host|range|fqdn|network|service|protocol|group|servicegroup|router|time)[,;]/i.test(line) && !(hdr && hdr[0] !== 'type' && hdr.length > 12)) { csv.push(line); continue; } // avec une colonne type en tête, une règle commence par filter ou nat
    if (/#?type_slot|srctarget/i.test(line) && !/=/.test(line)) {
      delim = (line.match(/;/g) || []).length > (line.match(/,/g) || []).length ? ';' : ',';
      hdr = csvRows(line, delim)[0].map(h => { const k = h.trim().replace(/^#/, '').toLowerCase().replace(/[\s-]+/g, '_'); return ALIAS[k] || k; });
      hdr.forEach(h => { if (!RULE_KEYS.has(h)) unk.add(h); }); continue;
    }
    if (/^#?type,#?name/i.test(line)) continue;
    if (/\baction=/.test(line) && /\b(srctarget|dsttarget|position)=/.test(line)) { raw.push(kv(line)); continue; }
    if ((m = /^\[(.+)\]$/.exec(line))) { ini = /^(ethernet|vlan|bridge|agg|wifi|gretun|gretap|ipsec|loopback|dialup)\w*$/i.test(m[1]) ? { sec: m[1] } : null; if (ini) (ir._ini = ir._ini || []).push(ini); hdr = null; continue; }
    if (ini && (m = /^(\w+)=(.*)$/.exec(line))) { ini[m[1].toLowerCase()] = m[2].trim(); continue; }
    if (hdr) { const c = csvRows(line, delim)[0], o = {}; hdr.forEach((h, i) => { if (c[i] !== undefined && c[i] !== '') o[h] = c[i].trim(); }); if (o.action || o.srctarget) { raw.push(o); continue; } }
    if (line[0] !== '#') ignored++;
  }
  if (ignored) issue(ir, 'verify', 'Fichier', `${ignored} ligne(s) non reconnue(s), ignorée(s).`);
  if (unk.size) issue(ir, 'verify', 'CSV de règles', 'Colonnes inconnues, non prises en compte : ' + [...unk].join(', ') + '.');

  for (const l of csv) {
    const f = csvRows(l, l.split(';').length > l.split(',').length ? ';' : ',')[0], t = f[0].toLowerCase(), n = f[1], last = f[f.length - 1];
    if (t === 'host') { const a = ip2n(f[2]); if (a === null) v6(n); else addIP(n, a, a, last, { dyn: /dynamic/i.test(f[4] || '') }); }
    else if (t === 'range') { const a = ip2n(f[2]), b = ip2n(f[3]); if (a === null || b === null) v6(n); else addIP(n, a, b, last); }
    else if (t === 'fqdn') ir.addr.set(n, { name: n, kind: 'fqdn', fqdn: n, comment: last });
    else if (t === 'network') { if (f[2]) setNet(n, f[2], f[3] || f[4], last); else v6(n); }
    else if (t === 'service') { const p = f.slice(3, -1).filter(x => /^\d+$/.test(x)); setSvc(n, f[2] || '', p[0] || '', p[1], last); }
    else if (t === 'protocol') ir.svc.set(n, { name: n, atoms: [{ p: +f[2], a: 0, b: +f[2] === 1 ? 255 : 65535 }], comment: last });
    else if (t === 'group') ir.agrp.set(n, { name: n, members: (f[2] || '').split(',').map(x => x.trim()).filter(Boolean), comment: f[3] || '' });
    else if (t === 'servicegroup') ir.sgrp.set(n, { name: n, members: (f[2] || '').split(',').map(x => x.trim()).filter(Boolean), comment: f[3] || '' });
    else ir.addr.set(n, { name: n, kind: 'bad', why: t === 'router' ? 'objet routeur' : 'objet temps', comment: '' });
  }
  const slots = new Set(); const rawRoutes = []; let skippedCli = 0;
  for (const c of cli) {
    const o = kv(c), h = c.replace(/\s+\w+=.*$/, '').toUpperCase().trim();
    if (h === 'OBJECT HOST NEW') {
      if (o.begin) { const a = ip2n(o.begin), b = ip2n(o.end); a === null || b === null ? v6(o.name) : addIP(o.name, a, b, o.comment); }
      else { const a = ip2n(o.ip); a === null ? v6(o.name) : addIP(o.name, a, a, o.comment, { dyn: o.resolve === 'dynamic' }); }
    } else if (h === 'OBJECT NETWORK NEW') o.ip ? setNet(o.name, o.ip, o.mask || o.prefixlen, o.comment) : v6(o.name);
    else if (h === 'OBJECT FQDN NEW') ir.addr.set(o.name, { name: o.name, kind: 'fqdn', fqdn: o.name, comment: o.comment || '' });
    else if (h === 'OBJECT SERVICE NEW') setSvc(o.name, o.proto || 'any', o.port, o.toport, o.comment);
    else if (h === 'OBJECT PROTOCOL NEW') ir.svc.set(o.name, { name: o.name, atoms: [{ p: +o.protonumber, a: 0, b: +o.protonumber === 1 ? 255 : 65535 }], comment: o.comment || '' });
    else if (h === 'OBJECT GROUP NEW') ir.agrp.set(o.name, { name: o.name, members: [], comment: o.comment || '' });
    else if (h === 'OBJECT SERVICEGROUP NEW') ir.sgrp.set(o.name, { name: o.name, members: [], comment: o.comment || '' });
    else if (h === 'OBJECT GROUP ADDTO') { const g = ir.agrp.get(o.group); if (g) g.members.push(o.node); }
    else if (h === 'OBJECT SERVICEGROUP ADDTO') { const g = ir.sgrp.get(o.group); if (g) g.members.push(o.node); }
    else if (h === 'FILTER RULE INSERT') { slots.add(o.index); if (o.position && o.position !== 'end') ir._pos = true; raw.push(o); }
    else if (h === 'NETWORK ROUTE ADD') rawRoutes.push(o);
    else if (h === 'NETWORK DEFAULTROUTE SET') { if (o.type !== 'ipv6' && o.name) rawRoutes.push({ remote: 'any', gateway: o.name }); }
    else if (!/ACTIVATE|ADDSEP|FILTER (EXPLICIT|EXPORT)/.test(h)) skippedCli++;
  }
  if (skippedCli) ir.skipped.push({ what: 'Commandes CLI hors objets, règles et routes', count: skippedCli });
  if (slots.size > 1) issue(ir, 'verify', 'Règles', 'Plusieurs politiques (index) dans le fichier : elles sont mises bout à bout.');
  if (ir._pos) issue(ir, 'verify', 'Règles', 'Des commandes INSERT utilisent position= : l\'ordre repris est celui du fichier.');

  // Interfaces : fichier réseau (au mieux), noms vus dans les règles, puis saisie de l'utilisateur.
  for (const s of ir._ini || []) { const n = s.name || s.sec, c = s.address && s.mask ? cidr(s.address + '/' + s.mask) : null; const i = { name: n, alias: s.sec, wan: s.protected === '0' || /^(out|wan)/i.test(n) }; if (c) { i.ip = c.ip; i.len = c.len; } ir.ifaces.set(n, i); }
  const seeIf = n => { if (n && !/^(any|all)$/i.test(n) && !ir.ifaces.has(n)) ir.ifaces.set(n, { name: n, alias: '', wan: /^(out|wan|internet)/i.test(n) }); };
  const lst = v => (v || 'any').split(/[,|;]/).map(x => x.trim()).filter(Boolean);
  for (const o of raw) {
    lst(o.srcif).forEach(seeIf); lst(o.dstif).forEach(seeIf);
    for (const k of ['srctarget', 'dsttarget', 'natsrctarget', 'natdsttarget']) for (const n of lst(o[k])) { const m = /^!?(?:Firewall|Network)_(.+)$/i.exec(n); if (m && !/^(all|internals|bridge)$/i.test(m[1]) && !ir.addr.has(n.replace(/^!/, ''))) seeIf(m[1]); }
  }
  for (const o of rawRoutes) seeIf(o.interface);
  applyIf(ir, opt.ifaces);
  for (const i of ir.ifaces.values()) if (i.ip !== undefined) {
    if (!ir.addr.has('Firewall_' + i.name)) addIP('Firewall_' + i.name, i.ip, i.ip, 'Adresse du pare-feu', { fw: true });
    const s = netStart(i.ip, i.len); if (!ir.addr.has('Network_' + i.name)) addIP('Network_' + i.name, s, s + Math.pow(2, 32 - i.len) - 1, 'Réseau de l\'interface ' + i.name);
  }
  for (const o of ir.addr.values()) if (/^Firewall_/i.test(o.name)) o.fw = true;
  const hostIp = n => { const o = ir.addr.get(n); return ip2n(n) !== null ? ip2n(n) : o && o.kind === 'ip' && o.a === o.b ? o.a : null; };
  for (const o of rawRoutes) {
    const a = o.remote === 'any' ? { a: 0, b: MAX, kind: 'ip' } : ir.addr.get(o.remote), l = a && a.kind === 'ip' ? spanLen(a.a, a.b) : null, bh = /blackhole/.test((o.gateway || '') + (o.interface || '')), g = o.gateway && !bh ? hostIp(o.gateway) : null;
    if (l === null || (o.gateway && !bh && g === null)) { issue(ir, 'manual', 'Route ' + o.remote, 'Destination ou passerelle non résolue (groupe, routeur ou objet absent).'); continue; }
    ir.routes.push({ on: o.state !== '0', net: a.a, len: l, gw: g, ifc: o.interface && !bh ? o.interface : '', comment: o.comment || '', blackhole: bh });
  }
  const ints = [...ir.ifaces.values()].filter(i => !i.wan && i.ip !== undefined).map(i => 'Network_' + i.name);
  if (ints.length && !ir.agrp.has('Network_internals')) ir.agrp.set('Network_internals', { name: 'Network_internals', members: ints, comment: 'Réseaux internes' });

  let nf = 0, nn = 0;
  for (const o of raw) {
    const isNat = /nat/i.test(o.type || '') || o.action === 'nat', r = RULE(); r.id = r.origin = isNat ? 'NAT ' + (++nn) : String(++nf);
    r.name = o.rulename || ''; r.on = !/^(off|0|disabled?|false)$/i.test(o.state || 'on'); r.comment = o.comment || '';
    const act = (o.action || 'pass').toLowerCase(); r.action = act === 'pass' ? 'pass' : 'block'; r.reset = act === 'reset';
    const tgt = (k, neg) => { let l = lst(o[k]); if (l.some(x => x[0] === '!')) { r[neg] = true; if (l.length > 1) flag(r, 'verify', 'Négation sur plusieurs objets : appliquée à toute la liste.'); l = l.map(x => x.replace(/^!/, '')); } return l.map(x => /^(any|all)$/i.test(x) ? 'any' : /^internet$/i.test(x) ? 'internet' : x); };
    r.src = tgt('srctarget', 'srcNeg'); r.dst = tgt('dsttarget', 'dstNeg');
    if (r.src.includes('any')) r.src = ['any']; if (r.dst.includes('any')) r.dst = ['any'];
    r.sif = lst(o.srcif).filter(x => x !== 'any'); r.dif = lst(o.dstif).filter(x => x !== 'any');
    r.log = /^(log|minor|major)$/.test(o.loglevel || '');
    // services
    const pr = (o.ipproto || 'any').toLowerCase(), pn = PROTO[pr] || (ir.svc.get(pr) && ir.svc.get(pr).atoms.length === 1 && ir.svc.get(pr).atoms[0].p), op = (o.dstportop || 'eq').toLowerCase();
    r.svc = lst(o.dstport).map(x => x.toLowerCase() === 'any' ? 'any' : x); if (r.svc.includes('any')) r.svc = ['any'];
    const mk = (n, atoms) => { if (!ir.svc.has(n)) ir.svc.set(n, { name: n, atoms, comment: '' }); return n; };
    if (r.svc[0] === 'any' && pr !== 'any') {
      if (!pn) flag(r, 'manual', `Protocole IP « ${pr} » inconnu.`);
      else if (pn === 1) { const t = o.icmptype; r.svc = [t ? mk('icmp_type_' + t, [{ p: 1, a: +t, b: +t }]) : mk('icmp_all', [{ p: 1, a: 0, b: 255 }])]; if (o.icmpcode) flag(r, 'manual', 'Code ICMP précis non repris.'); }
      else r.svc = [mk(pn === 6 || pn === 17 ? pr + '_all' : 'proto_' + pr, [{ p: pn, a: pn === 6 || pn === 17 ? 1 : 0, b: 65535 }])];
    } else if (r.svc[0] !== 'any' && (pn === 6 || pn === 17)) {
      const at = resolver(ir).svcs(r.svc) || [], keep = at.filter(x => x.p === pn);
      if (keep.length && keep.length < at.length) r.svc = keep.map(x => mk(pr + '_' + x.a + (x.b > x.a ? '-' + x.b : ''), [x]));
    }
    if (op !== 'eq' && r.svc[0] !== 'any') {
      const at = resolver(ir).svcs(r.svc) || [];
      if (!at.length) flag(r, 'manual', `Opérateur de port « ${op} » non repris.`);
      else if (op === 'ne' ? at.length > 2 || new Set(at.map(x => x.a)).size > 1 : at.length > 2) flag(r, 'manual', `Opérateur de port « ${op} » sur plusieurs services.`);
      else r.svc = at.flatMap(x => (op === 'gt' ? [[x.b + 1, 65535]] : op === 'lt' ? [[1, x.a - 1]] : [[1, x.a - 1], [x.b + 1, 65535]]).filter(([a, b]) => a <= b).map(([a, b]) => mk(PNAME[x.p] + '_' + a + '-' + b, [{ p: x.p, a, b }])));
    }
    const set = (k, no) => o[k] !== undefined && o[k] !== '' && !(no || ['any', 'auto', 'none', '0', 'off']).includes(String(o[k]).toLowerCase());
    if (isNat) {
      const n = Object.assign(r, { keep: false }), t = k => o[k] && o[k] !== 'original' ? o[k] : '';
      n.dif = r.dif; const s = t('natsrctarget'), d = t('natdsttarget');
      if (s) { const m = /^Firewall_(.+)$/i.exec(s); n.toSrc = m && ir.ifaces.has(m[1]) ? '@if:' + m[1] : s; }
      if (d) { n.toDst = d; const p = t('natdstport'); if (p) n.toDstPort = /^\d+(-\d+)?$/.test(p) ? mk('port_' + p, ['6', '17'].map(q => ({ p: +q, a: +p.split('-')[0], b: +(p.split('-')[1] || p) }))) : p; }
      if (!s && !d) n.keep = true;
      if (/,/.test(s + d) || set('natdstlb') || (set('natsrclb') && o.natsrclb !== 'random')) flag(n, 'manual', 'Répartition de charge NAT non reprise.');
      ir.nats.push(n); continue;
    }
    if (!['pass', 'block', 'reset'].includes(act)) flag(r, 'manual', `Action « ${act} » sans équivalent direct.`);
    for (const [k, l] of [['srcuser', 'utilisateur'], ['srcgeo', 'géolocalisation source'], ['dstgeo', 'géolocalisation destination'], ['srciprep', 'réputation source'], ['dstiprep', 'réputation destination'], ['srchostrep', 'score de la machine source'], ['dsthostrep', 'score de la machine destination'], ['via', 'provenance (via)'], ['tos', 'champ DSCP'], ['fwservice', 'redirection vers un service du pare-feu'], ['srcport', 'port source'], ['etherproto', 'protocole Ethernet']])
      if (set(k)) flag(r, 'manual', `Critère non repris : ${l} (${o[k]}).`);
    if (set('schedule', ['anytime', 'any'])) flag(r, 'manual', `Planning « ${o.schedule} » à recréer.`);
    if (set('proto')) flag(r, 'verify', `Protocole applicatif « ${o.proto} » imposé : à reproduire avec le contrôle applicatif.`);
    if (set('route')) flag(r, 'verify', `Routage par politique vers « ${o.route} » à recréer (router policy).`);
    const utm = ['antivirus', 'sandboxing', 'antispam', 'ftpfiltering'].filter(k => o[k] === 'on').concat(['urlfiltering', 'mailfiltering', 'sslfiltering'].filter(k => o[k] !== undefined && o[k] !== ''));
    if (utm.length) flag(r, 'verify', 'Inspections à recréer en profils FortiGate : ' + utm.join(', ') + '.');
    if (o.inspection === 'firewall' || o.inspection === 'ids') flag(r, 'info', `Niveau d'inspection Stormshield : ${o.inspection}.`);
    if (set('qosid')) flag(r, 'info', 'QoS non reprise.');
    ir.rules.push(r);
  }
  for (const o of ir.addr.values()) if (o.dyn) issue(ir, 'info', 'Objet ' + o.name, 'Résolution DNS dynamique : converti avec son adresse IP actuelle.');
  checkRefs(ir);
  return ir;
}
function applyIf(ir, tbl) {
  for (const t of tbl || []) {
    if (!t.src) continue; const i = ir.ifaces.get(t.src) || { name: t.src, alias: '' }; ir.ifaces.set(t.src, i);
    if (t.wan !== undefined) i.wan = t.wan;
    if (t.ip !== undefined) { const c = cidr(t.ip); if (c && c.ip) { i.ip = c.ip; i.len = c.len; } else { delete i.ip; delete i.len; } }
    i.to = t.dst;
  }
  delete ir._rt;
}
function checkRefs(ir) {
  const R = resolver(ir);
  for (const r of [...ir.rules, ...ir.nats]) {
    if (!r.flags) continue;
    const special = n => n === 'any' || n === 'internet';
    const leaf = (n, seen) => { if (special(n)) return []; if (ir.agrp.has(n)) { if (seen.has(n)) return []; seen.add(n); return ir.agrp.get(n).members.flatMap(x => leaf(x, seen)); } const o = ir.addr.get(n); return !o ? [n + ' (absent)'] : o.kind === 'bad' ? [n + ' (' + o.why + ')'] : []; };
    const bad = uniq([...r.src, ...r.dst].flatMap(n => leaf(n, new Set())));
    if (bad.length) flag(r, 'manual', 'Objet non résolu : ' + bad.slice(0, 5).join(', ') + '.');
    if (!r.src.length || !r.dst.length) flag(r, 'manual', 'Source ou destination vide.');
    const sl = (n, seen) => { if (n === 'any') return []; if (ir.sgrp.has(n)) { if (seen.has(n)) return []; seen.add(n); return ir.sgrp.get(n).members.flatMap(x => sl(x, seen)); } const s = ir.svc.get(n); return !s ? [n + ' (absent)'] : s.why ? [n + ' (' + s.why + ')'] : []; };
    const bs = uniq(r.svc.flatMap(n => sl(n, new Set())));
    if (bs.length || !r.svc.length) flag(r, 'manual', 'Service non résolu : ' + (bs.slice(0, 5).join(', ') || 'vide') + '.');
  }
}

/* ---------- écriture ---------- */
function namer(max, opt) {
  const used = new Set(), map = new Map(); opt = opt || {};
  return {
    get(key, want) {
      if (map.has(key)) return map.get(key);
      let b = opt.sns ? want.normalize('NFD').replace(/[\u0300-\u036f]/g, '').replace(/[^A-Za-z0-9_.\-]+/g, '_') : want.replace(/["'\\<>()#\r\n]+/g, '_');
      if (opt.sns && (SNS_RESERVED.has(b.toLowerCase()) || /^(Firewall|Network)_/i.test(b))) b = 'FGT_' + b;
      if (!opt.sns && /^(all|none|always|ALL)$/i.test(b)) b = 'SNS_' + b;
      b = b.slice(0, max) || 'objet'; let n = b, i = 2;
      while (used.has(n.toLowerCase())) { const s = '_' + i++; n = b.slice(0, max - s.length) + s; }
      used.add(n.toLowerCase()); map.set(key, n); return n;
    }, map
  };
}
function usedSet(ir, all) {
  const a = new Set(), s = new Set();
  const ga = n => { if (a.has(n)) return; a.add(n); const g = ir.agrp.get(n); if (g) g.members.forEach(ga); }, gs = n => { if (s.has(n)) return; s.add(n); const g = ir.sgrp.get(n); if (g) g.members.forEach(gs); };
  for (const r of [...ir.rules, ...ir.nats]) { r.src.forEach(ga); r.dst.forEach(ga); r.svc.forEach(gs); if (r.toDst) ga(r.toDst); if (r.toSrc && r.toSrc[0] !== '@') ga(r.toSrc); if (r.toDstPort) gs(r.toDstPort); }
  if (all) { ir.addr.forEach((o, n) => { if (!/^(Firewall|Network)_/.test(n)) a.add(n); }); ir.agrp.forEach((g, n) => ga(n)); ir.svc.forEach((o, n) => { if (!o.auto) s.add(n); }); ir.sgrp.forEach((g, n) => gs(n)); }
  return { a, s };
}
function topo(grps, names) { const out = [], st = new Set(); const v = n => { if (st.has(n) || !grps.has(n)) return; st.add(n); grps.get(n).members.forEach(v); out.push(n); }; names.forEach(v); return out; }
const mapIf = (ir, n) => { const i = ir.ifaces.get(n); return (i && i.to) || n; };

/* Réécrit les règles pour FortiGate : VIP, NAT source et interfaces déduites. */
function writeFGT(ir, opt) {
  opt = opt || {}; const R = resolver(ir), out = [], q = s => '"' + String(s).replace(/(["\\])/g, '\\$1') + '"';
  const NA = namer(79), NS = namer(79), NP = namer(35), NV = namer(79), NR = namer(35);
  const okA = n => ir.agrp.has(n) || (ir.addr.has(n) && ir.addr.get(n).kind !== 'bad');
  const nets = ir.nats.filter(n => n.on), vips = [], pools = new Map(), extraSvc = new Map();
  let needPlace = false, needPlaceS = false;
  const atomName = a => { const n = (PNAME[a.p] || 'ip' + a.p) + '_' + a.a + (a.b > a.a ? '-' + a.b : ''); if (!extraSvc.has(n)) extraSvc.set(n, a); return '\u0001' + n; };

  // 1. Redirections (DNAT) -> VIP
  for (const n of nets.filter(x => x.toDst)) {
    const w = 'Règle ' + n.id, e = R.side(n.dst, n.dstNeg), t = R.side([n.toDst]), at = R.svcs(n.svc), pt = n.toDstPort ? R.svcs([n.toDstPort]) : null;
    const no = m => issue(ir, 'manual', w, 'Redirection non convertie : ' + m);
    if (n.flags.some(f => f.sev === 'manual')) { no(n.flags.filter(f => f.sev === 'manual').map(f => f.msg).join(' ')); continue; }
    if (e.op.size || e.all || n.dst.includes('internet') || n.dstNeg || e.iv.length !== 1) { no('la destination d\'origine doit être une adresse unique.'); continue; }
    if (t.op.size || t.iv.length !== 1 || t.iv[0][1] - t.iv[0][0] !== e.iv[0][1] - e.iv[0][0]) { no('adresses publique et interne de tailles différentes.'); continue; }
    if (at && at.some(a => a.p !== 6 && a.p !== 17)) { no('seuls TCP et UDP peuvent être redirigés par port.'); continue; }
    if (pt && (!at || at.some(a => { const x = pt.find(z => z.p === a.p) || pt[0]; return !x || x.b - x.a !== a.b - a.a; }))) { no('les ports publics et internes ne se correspondent pas un pour un.'); continue; }
    if (!R.side(n.src, n.srcNeg).all) issue(ir, 'verify', w, 'La redirection était limitée à certaines sources ; sur FortiGate cette limite est portée par la politique associée.');
    const list = at || [null];
    list.forEach((a, k) => {
      let mp = a; if (a && pt) { const x = pt.find(z => z.p === a.p) || pt[0]; mp = { p: a.p, a: x.a, b: x.a + a.b - a.a }; }
      vips.push({ name: NV.get(n.id + ':' + k, 'VIP_' + (n.name || n.toDst) + (a ? '_' + PNAME[a.p] + '_' + a.a : '')), ext: e.iv[0], map: t.iv[0], ep: a, mp, sif: n.sif, nat: n });
    });
  }
  // 2. Règles -> politiques
  const pol = [];
  const wans = [...ir.ifaces.values()].filter(i => i.wan).map(i => i.name);
  for (const r0 of ir.rules) {
    const r = r0, D = R.side(r.dst, r.dstNeg), at = R.svcs(r.svc), hits = [];
    if (!r.dstNeg) for (const v of vips) if (r.dst.some(n => n !== 'any' && n !== 'internet' && covers(R.side([n]), { iv: [v.ext], op: new Set() })) && sOver(at, v.ep ? [v.ep] : null) && ifOver(r.sif, v.sif)) hits.push(v);
    const pubs = r.dst.filter(n => { const o = ir.addr.get(n); return hits.some(v => o && o.kind === 'ip' && o.a === v.ext[0] && o.b === v.ext[1]); });
    const mk = x => Object.assign({ r, src: r.src, dst: r.dst, svc: r.svc, sif: r.sif, dif: r.dif, vip: null, flags: [] }, x);
    let used = false;
    for (const v of hits) {
      const p = mk({ vip: v, dif: [], svc: v.ep ? [atomName(v.mp)] : r.svc });
      if (v.ep && !sCov(at, [v.ep])) p.flags.push({ sev: 'manual', msg: 'Le service ne couvre qu\'une partie de la redirection.' });
      const ns = R.side(v.nat.src, v.nat.srcNeg), rs = R.side(r.src, r.srcNeg);
      if (!covers(ns, rs)) {
        if (!v.nat.srcNeg && !r.srcNeg && covers(rs, ns)) { p.src = v.nat.src; p.flags.push({ sev: 'verify', msg: 'La redirection était limitée à certaines sources : la politique est restreinte à ces sources.' }); }
        else p.flags.push({ sev: 'manual', msg: 'Les sources de la règle et de la redirection ne se recouvrent qu\'en partie.' });
      }
      if (opt.infer !== false) { const i = ifaceOf(ir, v.map[0], v.map[1]); if (i) p.dif = [i]; }
      pol.push(p); used = true;
    }
    const rest = r.dst.filter(n => !pubs.includes(n));
    if (!used || rest.length) pol.push(mk({ dst: used ? rest : r.dst }));
    void D;
  }
  // 3. Interfaces, objets spéciaux et NAT source
  const natInfo = nets.map(n => ({ n, s: R.side(n.src, n.srcNeg), d: R.side(n.dst, n.dstNeg), v: R.svcs(n.svc) }));
  for (const p of pol) {
    const r = p.r, f = (s, m) => { if (!p.flags.some(x => x.msg === m)) p.flags.push({ sev: s, msg: m }); };
    if (opt.infer !== false) { if (!p.sif.length) p.sif = inferIfs(ir, p.src, r.srcNeg, R); if (!p.dif.length && !p.vip) p.dif = inferIfs(ir, p.dst, r.dstNeg, R); }
    for (const [k, i, neg, l] of [['src', 'sif', r.srcNeg, 'source'], ['dst', 'dif', r.dstNeg, 'destination']]) if (p[k].includes('internet')) {
      if (p[k].length > 1 || neg || !wans.length || !(p[i].length && p[i].every(x => wans.includes(x)))) f('manual', `« internet » en ${l} : indiquer l'interface WAN dans le tableau des interfaces.`);
      else { p[k] = ['any']; f('info', `« internet » en ${l} traduit par « all » limité à l'interface WAN.`); }
    }
    if (!p.vip && p.dst.length && p.dst.every(n => (ir.addr.get(n) || {}).fw || n === 'Firewall_all')) f('manual', 'Trafic vers le pare-feu lui-même : à régler avec allowaccess ou une local-in-policy, pas une politique.');
    if (r.action === 'pass' && !p.vip && (r.dstNeg || p.dst.includes('any')) && vips.some(v => ifOver(v.sif, p.sif) && sOver(R.svcs(r.svc), v.ep ? [v.ep] : null)))
      f('verify', 'Cette règle large autorisait aussi l\'accès aux serveurs publiés ; sur FortiGate, « all » ne couvre pas les VIP : ajouter une politique dédiée si c\'est voulu.');
    if (r.action === 'pass') {
      if (p.vip) { if (p.vip.nat.toSrc) p.nat = p.vip.nat.toSrc; }
      else {
        const P = { s: R.side(p.src, r.srcNeg), d: R.side(p.dst, r.dstNeg), v: R.svcs(p.svc) }; let partial = false;
        for (const x of natInfo) {
          if (x.n.toDst || !ifOver(x.n.sif, p.sif) || !ifOver(x.n.dif, p.dif) || !sOver(x.v, P.v) || !overlaps(x.s, P.s) || !overlaps(x.d, P.d)) continue;
          const full = covers(x.s, P.s) && (covers(x.d, P.d) || (x.n.dst[0] === 'internet' && p.dif.length && p.dif.every(i => wans.includes(i)))) && sCov(x.v, P.v) && ifCov(x.n.sif, p.sif) && ifCov(x.n.dif, p.dif);
          if (x.n.keep) { if (full) break; partial = true; continue; }
          p.nat = x.n.toSrc; if (!full) partial = true; break;
        }
        if (partial) f('verify', p.nat ? 'Le NAT ne concernait qu\'une partie de ce flux ; ici il s\'applique à toute la politique.' : 'Une exception de NAT recouvre partiellement cette politique.');
        if (p.nat && p.nat[0] === '@' && p.dif.length && !p.dif.includes(p.nat.slice(4))) f('verify', 'L\'interface de NAT diffère de l\'interface de sortie.');
      }
      if (p.nat && p.nat[0] !== '@') {
        const o = R.side([p.nat]); if (o.iv.length === 1 && !o.op.size) { if (!pools.has(p.nat)) pools.set(p.nat, { name: NP.get(p.nat, 'POOL_' + p.nat), iv: o.iv[0] }); p.pool = pools.get(p.nat).name; } else f('manual', `Adresse de NAT « ${p.nat} » non résolue.`);
      }
    }
  }
  // 4. Écriture
  const u = usedSet(ir, opt.keepUnused), B = (h, items) => { if (!items.length) return; out.push('config ' + h); items.forEach(i => { out.push('    edit ' + i[0]); i[1].forEach(l => out.push('        set ' + l)); out.push('    next'); }); out.push('end', ''); };
  const cm = (k, c) => clean(c) ? [k + ' ' + q(clean(c).slice(0, 250))] : [];
  const aName = n => n === 'any' ? 'all' : NA.get(n, n), sName = n => n === 'any' ? 'ALL' : n[0] === '\u0001' ? NS.get(n, n.slice(1)) : NS.get(n, n);
  const addrs = [...u.a].filter(n => ir.addr.has(n) && okA(n)).map(n => {
    const o = ir.addr.get(n), l = o.kind === 'ip' ? spanLen(o.a, o.b) : 0;
    return [q(aName(n)), [...(o.kind === 'fqdn' ? ['type fqdn', 'fqdn ' + q(o.fqdn)] : l !== null ? ['subnet ' + n2ip(o.a) + ' ' + n2ip(len2mask(l))] : ['type iprange', 'start-ip ' + n2ip(o.a), 'end-ip ' + n2ip(o.b)]), ...cm('comment', o.comment)]];
  });
  const grp = topo(ir.agrp, [...u.a]).map(n => ({ n, m: uniq(ir.agrp.get(n).members.filter(okA)) }));
  grp.forEach(g => { if (g.m.length < uniq(ir.agrp.get(g.n).members).length || !g.m.length) issue(ir, 'verify', 'Groupe ' + g.n, 'Des membres non convertibles ont été retirés.'); if (!g.m.length) needPlace = true; });
  const svcDef = atoms => {
    const by = p => atoms.filter(a => a.p === p).map(a => a.a === a.b ? a.a : a.a + '-' + a.b).join(' '), o = [];
    if (atoms.every(a => [6, 17, 132].includes(a.p))) { for (const [p, k] of [[6, 'tcp'], [17, 'udp'], [132, 'sctp']]) if (by(p)) o.push(k + '-portrange ' + by(p)); return o; }
    if (atoms.length > 1) return null; const a = atoms[0];
    return a.p === 1 ? ['protocol ICMP', ...(a.a === a.b ? ['icmptype ' + a.a] : [])] : ['protocol IP', 'protocol-number ' + a.p];
  };
  const pols = pol.map((p, k) => {
    const r = p.r, fl = [...r.flags, ...p.flags], man = fl.some(x => x.sev === 'manual'); p.man = man; p.no = k + 1; p.all = fl;
    const A = l => { const o = uniq(l.filter(n => n === 'any' || okA(n)).map(aName)); if (!o.length) { needPlace = true; o.push(PLACE_A); } return o.map(q).join(' '); };
    const S = uniq(p.svc.filter(n => n === 'any' || n[0] === '\u0001' || ir.sgrp.has(n) || (ir.svc.has(n) && (ir.svc.get(n).atoms === null || ir.svc.get(n).atoms.length))).map(n => ir.svc.has(n) && ir.svc.get(n).atoms === null ? 'ALL' : sName(n))); if (!S.length) { needPlaceS = true; S.push(PLACE_S); }
    const I = l => l.length ? uniq(l.map(n => mapIf(ir, n))).map(q).join(' ') : '"any"';
    const L = ['name ' + q(NR.get('p' + k, r.name || clean(r.comment).slice(0, 28) || 'Regle_' + r.id)), 'srcintf ' + I(p.sif), 'dstintf ' + I(p.dif), 'action ' + (r.action === 'pass' ? 'accept' : 'deny'), 'srcaddr ' + A(p.src), 'dstaddr ' + (p.vip ? q(p.vip.name) : A(p.dst)), 'schedule "always"', 'service ' + S.map(q).join(' ')];
    if (r.srcNeg) L.push('srcaddr-negate enable'); if (r.dstNeg) L.push('dstaddr-negate enable');
    if (r.action === 'pass' || r.log) L.push('logtraffic ' + (r.log ? 'all' : 'utm'));
    if (r.reset) L.push('send-deny-packet enable');
    if (r.action === 'block' && !p.vip) L.push('match-vip enable');
    if (p.nat) { L.push('nat enable'); if (p.pool) L.push('ippool enable', 'poolname ' + q(p.pool)); }
    if (!r.on || man) L.push('status disable');
    L.push(...cm('comments', (man ? '[A VERIFIER] ' : '') + 'SNS regle ' + r.id + (r.comment ? ' - ' + r.comment : '')));
    return [k + 1, L];
  });
  const svcs = [...u.s].filter(n => ir.svc.has(n) && ir.svc.get(n).atoms && ir.svc.get(n).atoms.length).map(n => ({ n, d: svcDef(ir.svc.get(n).atoms), c: ir.svc.get(n).comment }));
  svcs.filter(s => !s.d).forEach(s => issue(ir, 'manual', 'Service ' + s.n, 'Mélange de protocoles à recréer en groupe.'));
  if (needPlace) addrs.push([q(PLACE_A), ['subnet 192.0.2.1 255.255.255.255', 'comment "Objet provisoire : a remplacer"']]);
  B('firewall address', addrs);
  B('firewall addrgrp', grp.map(g => [q(aName(g.n)), ['member ' + (g.m.length ? g.m.map(n => q(aName(n))).join(' ') : q(PLACE_A)), ...cm('comment', ir.agrp.get(g.n).comment)]]));
  B('firewall service custom', [...svcs.filter(s => s.d).map(s => [q(sName(s.n)), [...s.d, ...cm('comment', s.c)]]), ...[...extraSvc].map(([n, a]) => [q(sName('\u0001' + n)), svcDef([a])]), ...(needPlaceS ? [[q(PLACE_S), ['tcp-portrange 1', 'comment "Service provisoire : a remplacer"']]] : [])]);
  B('firewall service group', topo(ir.sgrp, [...u.s]).map(n => { const m = uniq(ir.sgrp.get(n).members.filter(x => ir.sgrp.has(x) || (ir.svc.has(x) && ir.svc.get(x).atoms && ir.svc.get(x).atoms.length))); return [q(sName(n)), ['member ' + m.map(x => q(sName(x))).join(' ')], m.length]; }).filter(x => x[2]));
  B('firewall ippool', [...pools.values()].map(p => [q(p.name), ['startip ' + n2ip(p.iv[0]), 'endip ' + n2ip(p.iv[1])]]));
  const rg = v => v[0] === v[1] ? n2ip(v[0]) : n2ip(v[0]) + '-' + n2ip(v[1]), pr = a => a.a === a.b ? '' + a.a : a.a + '-' + a.b;
  B('firewall vip', vips.map(v => [q(v.name), ['extip ' + rg(v.ext), 'mappedip ' + q(rg(v.map)), 'extintf ' + (v.sif.length === 1 ? q(mapIf(ir, v.sif[0])) : '"any"'), ...(v.ep ? ['portforward enable', 'protocol ' + PNAME[v.ep.p], 'extport ' + pr(v.ep), 'mappedport ' + pr(v.mp)] : [])]]));
  B('firewall policy', pols);
  const routes = []; const save = out.splice(0);
  B('router static', ir.routes.filter(r => r.len === 0 || r.gw !== null || r.ifc || r.blackhole).map((r, k) => { const i = routeIf(ir, r); if (!i && !r.blackhole) issue(ir, 'verify', 'Route ' + n2ip(r.net) + '/' + r.len, 'Interface de sortie inconnue : compléter « device ».'); return [k + 1, ['dst ' + n2ip(r.net) + ' ' + n2ip(len2mask(r.len)), ...(r.blackhole ? ['blackhole enable'] : [...(r.gw ? ['gateway ' + n2ip(r.gw)] : []), ...(i ? ['device ' + q(mapIf(ir, i))] : [])]), ...(r.on ? [] : ['status disable']), ...cm('comment', r.comment)]]; }));
  routes.push(...out.splice(0));
  return { files: [{ id: 'conf', name: 'fortigate-regles.conf', label: 'Objets et règles', text: save.join('\n') }, { id: 'routes', name: 'fortigate-routes.conf', label: 'Routes', text: routes.join('\n') }], trace: pol.map(p => ({ from: p.r.id, r: p.r, to: 'Politique ' + p.no, flags: p.all, off: p.man })), renamed: [...NA.map, ...NS.map].filter(([a, b]) => a !== b && a[0] !== '\u0001') };
}

function writeSNS(ir, opt) {
  opt = opt || {}; const R = resolver(ir), slot = opt.slot || 9, out = [], csv = [], q = s => /^[A-Za-z0-9_.\-,!:]+$/.test(s) ? s : '"' + clean(s) + '"', c$ = s => '"' + clean(s).slice(0, 200) + '"';
  const NA = namer(60, { sns: true }), NS = namer(60, { sns: true }), u = usedSet(ir, opt.keepUnused); let place = false;
  const okA = n => ir.agrp.has(n) || (ir.addr.has(n) && ir.addr.get(n).kind !== 'bad'), aN = n => n === 'any' ? 'any' : NA.get(n, n);
  const extra = new Map();
  const mkA = (n, a, b, c) => {
    const l = spanLen(a, b);
    if (a === b) { out.push(`CONFIG OBJECT HOST NEW name=${n} ip=${n2ip(a)} resolve=static comment=${c$(c)}`); csv.push(`host,${n},${n2ip(a)},,static,,${c$(c)}`); }
    else if (l !== null) { out.push(`CONFIG OBJECT NETWORK NEW name=${n} ip=${n2ip(a)} mask=${n2ip(len2mask(l))} comment=${c$(c)}`); csv.push(`network,${n},${n2ip(a)},${n2ip(len2mask(l))},${l},,,${c$(c)}`); }
    else { out.push(`CONFIG OBJECT HOST NEW name=${n} begin=${n2ip(a)} end=${n2ip(b)} comment=${c$(c)}`); csv.push(`range,${n},${n2ip(a)},${n2ip(b)},,,${c$(c)}`); }
  };
  for (const n of u.a) {
    const o = ir.addr.get(n); if (!o || o.kind === 'bad') continue;
    if (o.kind === 'fqdn') {
      const f = NA.get(n, o.fqdn); out.push(`CONFIG OBJECT FQDN NEW name=${f} ip=192.0.2.1 comment=${c$(o.comment)}`); csv.push(`fqdn,${f},192.0.2.1,,${c$(o.comment)}`);
      issue(ir, 'verify', 'Objet ' + n, 'Stormshield exige une IP initiale pour un FQDN : 192.0.2.1 est provisoire, à remplacer par l\'IP réelle.');
    } else if (!(o.a === 0 && o.b === MAX)) mkA(aN(n), o.a, o.b, o.comment);
  }
  // Un groupe Stormshield refuse deux sous-groupes ayant un élément commun : on aplatit dans ce cas.
  for (const n of topo(ir.agrp, [...u.a])) {
    const leaf = (x, s) => ir.agrp.has(x) ? (s.has(x) ? [] : (s.add(x), ir.agrp.get(x).members.flatMap(y => leaf(y, s)))) : [x];
    const g = ir.agrp.get(n), L = uniq(g.members).flatMap(x => leaf(x, new Set([n]))), dup = new Set(L).size < L.length, m = uniq(dup ? L : g.members).filter(okA).filter(x => { const o = ir.addr.get(x); return !(o && o.a === 0 && o.b === MAX); });
    out.push(`CONFIG OBJECT GROUP NEW name=${aN(n)} comment=${c$(g.comment)}`); m.forEach(x => out.push(`CONFIG OBJECT GROUP ADDTO group=${aN(n)} node=${aN(x)}`)); csv.push(`group,${aN(n)},"${m.map(aN).join(',')}",${c$(g.comment)}`);
    if (dup) issue(ir, 'info', 'Groupe ' + n, 'Sous-groupes avec éléments communs : groupe aplati.');
  }
  // Services : un objet Stormshield = un port ou une plage. Au-delà, on crée un groupe.
  const parts = new Map(), done = new Map(), svcOut = [];
  const mkS = (want, a, c) => { const k = a.p + ':' + a.a + '-' + a.b; if (done.has(k)) return done.get(k); const n = NS.get('@' + k, want); done.set(k, n); svcOut.push(`CONFIG OBJECT SERVICE NEW name=${n} port=${a.a} ${a.b > a.a ? 'toport=' + a.b + ' ' : ''}proto=${PNAME[a.p]} comment=${c$(c)}`); csv.push(`service,${n},${PNAME[a.p]},${a.a},${a.b > a.a ? a.b : ''},${c$(c)}`); return n; };
  const full = a => (a.p === 6 || a.p === 17) && a.a <= 1 && a.b >= 65535;
  for (const n of u.s) { const s = ir.svc.get(n); if (!s || !s.atoms) continue; const t = s.atoms.filter(a => (a.p === 6 || a.p === 17) && !full(a)); parts.set(n, t.map(a => mkS(t.length === 1 ? n : `${n}_${PNAME[a.p]}_${a.a}${a.b > a.a ? '-' + a.b : ''}`, a, s.comment))); }
  const sg = new Map(); const mkG = (key, want, nodes, c) => { if (!sg.has(key)) { const n = NS.get('g:' + key, want); sg.set(key, n); svcOut.push(`CONFIG OBJECT SERVICEGROUP NEW name=${n} comment=${c$(c)}`); nodes.forEach(x => svcOut.push(`CONFIG OBJECT SERVICEGROUP ADDTO group=${n} node=${x}`)); csv.push(`servicegroup,${n},"${nodes.join(',')}",${c$(c)}`); } return sg.get(key); };
  const flat = (n, s) => ir.sgrp.has(n) ? (s.has(n) ? [] : (s.add(n), ir.sgrp.get(n).members.flatMap(x => flat(x, s)))) : [n];
  /* -> liste de { ipproto, port, icmp } : une règle Stormshield par famille de protocole */
  const split = svc => {
    if (R.svcs(svc) === null) return [{}];
    const ports = [], o = [], seen = new Set();
    for (const n of svc) {
      const lv = flat(n, new Set()).filter(x => ir.svc.has(x)), pp = uniq(lv.flatMap(x => parts.get(x) || []));
      if (pp.length > 1) ports.push(mkG(n, n, pp, (ir.sgrp.get(n) || ir.svc.get(n) || {}).comment)); else ports.push(...pp);
      for (const a of lv.flatMap(x => ir.svc.get(x).atoms || [])) { const k = a.p + ':' + a.a + '-' + a.b; if (seen.has(k) || ((a.p === 6 || a.p === 17) && !full(a))) continue; seen.add(k); o.push(a.p === 1 ? { ipproto: 'icmp', icmp: a.a === a.b ? a.a : undefined } : { ipproto: PNAME[a.p] || protoObj(a.p) }); }
    }
    if (ports.length) o.unshift({ port: uniq(ports).join(',') });
    return o;
  };
  const protoObj = p => { const k = 'proto' + p; if (!extra.has(k)) { extra.set(k, NS.get(k, 'proto_' + p)); svcOut.push(`CONFIG OBJECT PROTOCOL NEW name=${extra.get(k)} protonumber=${p}`); } return extra.get(k); };
  const rules = [], trace = [], natR = [];
  const T$ = (l, neg) => { if (l.includes('any')) return 'any'; const o = uniq(l.filter(okA).map(aN)); if (!o.length) { place = true; o.push(PLACE_A); } return (neg ? '!' : '') + o.join(','); };
  let pos = 0;
  for (const r of ir.rules) {
    const man = manual(r); let sp = split(r.svc); if (!sp.length) { sp = [{ port: '' }]; }
    const S = r.sif.length ? uniq(r.sif.map(n => mapIf(ir, n))) : ['any'], D = r.dif.length ? uniq(r.dif.map(n => mapIf(ir, n))) : ['any'], first = pos + 1;
    if ((r.srcNeg && r.src.length > 1) || (r.dstNeg && r.dst.length > 1)) flag(r, 'verify', 'Négation sur plusieurs objets : vérifier la règle, ou regrouper les objets.');
    for (const s of S) for (const d of D) for (const x of sp) {
      pos++; const bad = x.port === ''; if (bad) x.port = PLACE_S;
      rules.push(`CONFIG FILTER RULE INSERT index=${slot} type=filter state=${r.on && !man ? 'on' : 'off'} action=${r.action} loglevel=${r.log ? 'log' : 'none'} srctarget=${T$(r.src, r.srcNeg)} srcif=${q(s)} dsttarget=${T$(r.dst, r.dstNeg)} dstif=${q(d)}` + (x.ipproto ? ` ipproto=${x.ipproto}` : '') + (x.icmp !== undefined ? ` icmptype=${x.icmp}` : '') + ` dstport=${x.port || 'any'}` + (r.name ? ` rulename=${c$(r.name)}` : '') + ` comment=${c$((man ? '[A VERIFIER] ' : '') + 'FGT politique ' + r.id + (r.comment ? ' - ' + r.comment : ''))}`);
      if (bad) x.port = '', extra.set('ps', 1);
    }
    trace.push({ from: r.id, r, to: first === pos ? 'Règle ' + first : `Règles ${first} à ${pos}`, flags: r.flags, off: man });
  }
  for (const n of ir.nats) {
    const sp = split(n.svc); if (!sp.length || (n.rule && manual(n.rule))) continue;
    for (const s of n.sif.length ? n.sif : ['any']) for (const d of n.dif.length ? n.dif : ['any']) for (const x of sp) {
      const ts = !n.toSrc ? 'original' : n.toSrc[0] === '@' ? 'Firewall_' + mapIf(ir, n.toSrc.slice(4)) : aN(n.toSrc);
      const tp = n.toDstPort ? (split([n.toDstPort])[0] || {}).port : '';
      natR.push(`CONFIG FILTER RULE INSERT index=${slot} type=nat state=${n.on ? 'on' : 'off'} action=nat srctarget=${T$(n.src, n.srcNeg)} srcif=${q(s === 'any' ? s : mapIf(ir, s))} dsttarget=${T$(n.dst, n.dstNeg)} dstif=${q(d === 'any' ? d : mapIf(ir, d))}` + (x.ipproto ? ` ipproto=${x.ipproto}` : '') + (x.icmp !== undefined ? ` icmptype=${x.icmp}` : '') + ` dstport=${x.port || 'any'} natsrctarget=${ts}` + (n.toSrc ? ' natsrcport=ephemeral_fw' : '') + ` natdsttarget=${n.toDst ? aN(n.toDst) : 'original'}` + (tp ? ` natdstport=${tp}` : '') + ` comment=${c$('FGT politique ' + n.id + (n.keep ? ' (sans NAT)' : ''))}`);
    }
  }
  if (place) mkA(PLACE_A, 3221225985, 3221225985, 'Objet provisoire : a remplacer');
  if (extra.has('ps')) { svcOut.push(`CONFIG OBJECT SERVICE NEW name=${PLACE_S} port=1 proto=tcp comment="Service provisoire : a remplacer"`); csv.push(`service,${PLACE_S},tcp,1,,"Service provisoire : a remplacer"`); }
  const rt = [], rob = new Set();
  const host = ip => { const n = 'GW_' + n2ip(ip).replace(/\./g, '_'); if (!rob.has(n)) { rob.add(n); rt.push(`CONFIG OBJECT HOST NEW name=${n} ip=${n2ip(ip)} resolve=static`); } return n; };
  const defs = ir.routes.filter(r => r.len === 0 && r.on);
  if (defs.length > 1) issue(ir, 'verify', 'Routes', `${defs.length} routes par défaut : seule la première est reprise, créer un objet routeur pour le multi-WAN.`);
  const rr = [];
  if (defs[0]) { if (defs[0].gw) rr.push(`CONFIG NETWORK DEFAULTROUTE SET type=ipv4 name=${host(defs[0].gw)}`); else issue(ir, 'verify', 'Routes', 'Route par défaut sans passerelle (DHCP/PPPoE ou tunnel) : à configurer.'); }
  for (const r of ir.routes.filter(x => x.len > 0)) {
    const n = 'RT_' + n2ip(r.net).replace(/\./g, '_') + '_' + r.len; if (!rob.has(n)) { rob.add(n); rt.push(r.len === 32 ? `CONFIG OBJECT HOST NEW name=${n} ip=${n2ip(r.net)} resolve=static` : `CONFIG OBJECT NETWORK NEW name=${n} ip=${n2ip(r.net)} mask=${n2ip(len2mask(r.len))}`); }
    rr.push(`CONFIG NETWORK ROUTE ADD remote=${n}` + (r.blackhole ? ' gateway=blackhole' : (r.gw ? ` gateway=${host(r.gw)}` : '') + (r.ifc ? ` interface=${q(mapIf(ir, r.ifc))}` : '')) + ` state=${r.on ? 1 : 0} comment=${c$(r.comment)}`);
  }
  if (rt.length) rt.push('CONFIG OBJECT ACTIVATE');
  return { files: [{ id: 'conf', name: 'stormshield-regles.txt', label: 'Objets et règles', text: [...out, ...svcOut, 'CONFIG OBJECT ACTIVATE', ...rules, ...natR, 'CONFIG FILTER ACTIVATE'].join('\n') + '\n' }, { id: 'routes', name: 'stormshield-routes.txt', label: 'Routes', text: [...rt, ...rr].join('\n') + (rr.length ? '\n' : '') }, { id: 'csv', name: 'stormshield-objets.csv', label: 'Objets (CSV)', text: csv.join('\n') + '\n' }], trace, renamed: [...NA.map, ...NS.map].filter(([a, b]) => a !== b && !/^(@|g:|proto)/.test(a)) };
}

/* ---------- audit ---------- */
function audit(ir) {
  const R = resolver(ir), f = [], add = (type, sev, id, msg) => f.push({ type, sev, id, msg });
  const m = ir.rules.filter(r => r.on && !manual(r)).map(r => ({ r, s: R.side(r.src, r.srcNeg), d: R.side(r.dst, r.dstNeg), v: R.svcs(r.svc) }));
  const RISK = { 23: 'Telnet', 445: 'SMB', 3389: 'RDP', 3306: 'MySQL', 1433: 'MSSQL', 5900: 'VNC', 22: 'SSH' };
  m.forEach((x, j) => {
    const r = x.r;
    for (let i = 0; i < j; i++) { const y = m[i]; if (ifCov(y.r.sif, r.sif) && ifCov(y.r.dif, r.dif) && sCov(y.v, x.v) && covers(y.s, x.s) && covers(y.d, x.d)) { add(y.r.action === r.action ? 'Redondante' : 'Masquée', y.r.action === r.action ? 'info' : 'high', r.id, y.r.action === r.action ? `Déjà couverte par la règle ${y.r.id}.` : `Jamais atteinte : la règle ${y.r.id} décide l'inverse avant elle.`); break; } }
    if (r.action !== 'pass') return;
    if (x.s.all && x.d.all && !x.v) add('Any vers any', 'high', r.id, 'Autorise tout, de partout vers partout.');
    else if (!x.v && x.d.all) add('Trop large', 'medium', r.id, 'Tous les services vers toutes les destinations.');
    else if (!x.v) add('Trop large', 'medium', r.id, 'Tous les services sont autorisés.');
    const fromNet = x.s.all && (!r.sif.length || r.sif.some(i => (ir.ifaces.get(i) || {}).wan)) || r.src.includes('internet');
    if (fromNet && x.v) { const h = uniq(Object.keys(RISK).filter(p => x.v.some(a => a.p === 6 && a.a <= +p && a.b >= +p)).map(p => RISK[p])); if (h.length) add('Service exposé', 'high', r.id, `${h.join(', ')} ouvert à toutes les sources.`); }
    if (!r.log) add('Sans log', 'info', r.id, 'Trafic autorisé non journalisé.');
  });
  ir.rules.filter(r => !r.on).forEach(r => add('Désactivée', 'info', r.id, 'Règle déjà désactivée dans la conf d\'origine.'));
  const u = usedSet(ir), dup = new Map();
  const gone = [...ir.addr.keys(), ...ir.agrp.keys()].filter(n => !u.a.has(n) && !/^(Firewall|Network)_/.test(n) && n !== 'all').concat([...ir.svc.values()].filter(s => !s.auto && !u.s.has(s.name) && s.name !== 'ALL').map(s => s.name), [...ir.sgrp.keys()].filter(n => !u.s.has(n)));
  if (gone.length) add('Inutilisés', 'info', '', `${gone.length} objet(s) jamais utilisé(s) : ${gone.slice(0, 15).join(', ')}${gone.length > 15 ? '…' : ''}`);
  for (const o of ir.addr.values()) if (o.kind === 'ip') { const k = o.a + '-' + o.b; dup.set(k, (dup.get(k) || []).concat(o.name)); }
  for (const l of dup.values()) if (l.length > 1 && !l.some(n => /^(Firewall|Network)_/.test(n))) add('Doublon', 'info', '', `Même adresse sous plusieurs noms : ${l.join(', ')}.`);
  const o = { high: 0, medium: 1, info: 2 }; return f.sort((a, b) => o[a.sev] - o[b.sev]);
}

/* ---------- contre-vérification : on relit la sortie et on rejoue des flux ---------- */
function verify(src, text, target, tbl) {
  const back = tbl.map(t => ({ src: t.dst || t.src, dst: t.src, ip: t.ip, wan: t.wan }));
  const routes = src.routes;
  const dst = target === 'fgt' ? parseFGT(text) : parseSNS(text, { ifaces: back });
  if (target === 'fgt') applyIf(dst, back);
  dst.routes = routes.map(r => Object.assign({}, r, { ifc: r.ifc ? mapIf(src, r.ifc) : '' })); delete dst._rt;
  const rev = new Map(tbl.map(t => [t.src, t.dst || t.src])), same1 = n => n;
  // Adresse de NAT source sous une forme comparable des deux côtés.
  const natSrc = (ir, R, t, name) => {
    if (t[0] === '@') { const n = t.slice(4), i = ir.ifaces.get(n); return i && i.ip !== undefined ? n2ip(i.ip) : 'interface ' + name(n); }
    const v = R.side([t]).iv[0]; return v ? n2ip(v[0]) + (v[1] > v[0] ? '-' + n2ip(v[1]) : '') : t;
  };
  const compile = (ir, name) => {
    const R = resolver(ir), base = r => ({ r, on: r.on, s: R.side(r.src, r.srcNeg), d: R.side(r.dst, r.dstNeg), v: R.svcs(r.svc) });
    return { ir, rules: ir.rules.map(base), nats: ir.nats.map(n => Object.assign(base(n), { ts: n.toSrc ? natSrc(ir, R, n.toSrc, name) : '', td: n.toDst ? R.side([n.toDst]).iv[0] : null, tp: n.toDstPort ? R.svcs([n.toDstPort]) : null })) };
  };
  const A = compile(src, n => rev.get(n) || n), B = compile(dst, same1);
  // « internet » sans réseau interne connu : c'est ce qui passe par une interface WAN.
  const hit = (C, S, x, t, i) => S.all || (t !== null ? S.op.has(t) || (S.ext && t.startsWith('fqdn:')) : inside(x, S.iv) || (S.op.has('internet') && !!i && !!(C.ir.ifaces.get(i) || {}).wan));
  const match = (C, c, k, i1, i2) => c.on && !(i1 && c.r.sif.length && !c.r.sif.includes(i1)) && !(i2 && c.r.dif.length && !c.r.dif.includes(i2)) &&
    (!c.v || c.v.some(a => a.p === k.p && k.port >= a.a && k.port <= a.b)) && hit(C, c.s, k.s, k.st, i1) && hit(C, c.d, k.d, k.dt, i2);
  const side = (k, conv) => conv ? [rev.get(k.si) || k.si, rev.get(k.di) || k.di] : [k.si, k.di];
  const run = (C, k, conv) => { const [i1, i2] = side(k, conv); return C.rules.find(c => match(C, c, k, i1, i2)) || null; };
  /* Translation subie par un flux autorisé. FortiGate : celle de la politique retenue ; Stormshield : première règle de NAT qui correspond. */
  const translate = (C, h, k, conv) => {
    const [i1, i2] = side(k, conv), x = C.nats.find(c => (C.ir.vendor !== 'fgt' || c.r.rule === h.r) && match(C, c, k, i1, i2)), o = [];
    if (!x || x.r.keep) return 'aucune';
    if (x.ts) o.push('source ' + x.ts);
    if (x.td) {
      const e = k.dt === null && x.d.iv.find(([a, b]) => k.d >= a && k.d <= b), to = e && e[1] - e[0] === x.td[1] - x.td[0] ? n2ip(x.td[0] + k.d - e[0]) : n2ip(x.td[0]) + (x.td[1] > x.td[0] ? '-' + n2ip(x.td[1]) : '');
      let port = k.port; if (x.tp && x.tp.length) { const t = x.tp.find(z => z.p === k.p) || x.tp[0], a = x.v && x.v.find(z => z.p === k.p && k.port >= z.a && k.port <= z.b); port = t.a === t.b || !a ? t.a : t.a + k.port - a.a; }
      o.push('destination ' + to + (k.p === 6 || k.p === 17 ? ':' + port : ''));
    }
    return o.join(', ') || 'aucune';
  };
  let seed = 7; const rnd = n => { seed = (seed * 1103515245 + 12345) % 2147483648; return Math.floor(seed / 2147483648 * n); };
  const nets = [...src.ifaces.values()].filter(i => i.ip !== undefined && i.len < 32).map(i => [netStart(i.ip, i.len), i.len]);
  // Pour « any », viser aussi les réseaux connus : un flux doit pouvoir venir d'une interface que la règle exclut.
  const pick = S => { if (S.all && nets.length && !rnd(3)) { const [a, l] = nets[rnd(nets.length)]; return [a + rnd(Math.pow(2, 32 - l)), null]; } const c = []; S.iv.forEach(([a, b]) => c.push([a, null], [b, null], [a + rnd(b - a + 1), null])); S.op.forEach(t => c.push([0, t])); return c.length ? c[rnd(c.length)] : null; };
  const near = S => { const v = S.iv[rnd(S.iv.length || 1)]; if (!v) return null; const n = rnd(2) ? v[0] - 1 : v[1] + 1; return n < 0 || n > MAX ? null : [n, null]; };
  const PORTS = [[6, 80], [6, 443], [6, 22], [17, 53], [1, 8], [6, 3389], [17, 40000], [47, 0]];
  const names = [...src.ifaces.keys()], wan = names.filter(n => src.ifaces.get(n).wan), any = l => l.length ? l[rnd(l.length)] : null;
  let n = 0, same = 0, nn = 0, ns = 0; const diff = new Map(), nd = new Map(), per = Math.max(6, Math.min(60, Math.floor(6000 / Math.max(1, A.rules.length))));
  for (const c of [...A.rules, ...A.nats.filter(x => x.on && !x.r.keep)]) for (let i = 0; i < per; i++) {
    const s = (i % 5 === 3 && near(c.s)) || pick(c.s), d = (i % 5 === 4 && near(c.d)) || pick(c.d); if (!s || !d) continue;
    let p, port; if (!c.v || !c.v.length || i % 6 === 5) [p, port] = PORTS[rnd(PORTS.length)]; else { const a = c.v[rnd(c.v.length)]; p = a.p; port = [a.a, a.b, a.a + rnd(a.b - a.a + 1)][rnd(3)]; }
    // Les interfaces suivent le routage ; à défaut celles de la règle testée (deux fois sur trois), le WAN pour un nom, ou une interface au hasard.
    const ifc = (x, l) => (x[1] === null && ifaceOf(src, x[0], x[0])) || (rnd(3) && any(l)) || (x[1] !== null && any(wan)) || any(names);
    const k = { s: s[0], st: s[1], d: d[0], dt: d[1], p, port, si: ifc(s, c.r.sif), di: ifc(d, c.r.dif) };
    const x = run(A, k, false), y = run(B, k, true), ax = x ? x.r.action : 'block', ay = y ? y.r.action : 'block'; n++;
    const ex = () => `${k.st || n2ip(k.s)} vers ${k.dt || n2ip(k.d)}, ${PNAME[p] || 'IP ' + p}${p === 6 || p === 17 ? '/' + port : ''}`;
    if (ax === ay) {
      same++; if (ax !== 'pass') continue;
      const tx = translate(A, x, k, false), ty = translate(B, y, k, true); nn++;
      if (tx === ty) { ns++; continue; }
      const key = x.r.id + tx.replace(/[\d.:]+/g, '') + '>' + ty.replace(/[\d.:]+/g, ''), e = nd.get(key) || { id: x.r.id, from: tx, to: ty, count: 0, ex: ex() }; e.count++; nd.set(key, e); continue;
    }
    const id = x ? x.r.id : 'refus implicite', key = id + ax; const e = diff.get(key) || { id, from: ax, to: ay, count: 0, wider: ay === 'pass', ex: ex() };
    e.count++; if (ay === 'pass') e.wider = true; diff.set(key, e);
  }
  return { n, same, diffs: [...diff.values()], nat: { n: nn, same: ns, diffs: [...nd.values()] }, blind: ![...src.ifaces.values()].some(i => i.ip !== undefined), rules: dst.rules.length };
}

function detect(text) {
  if (/^\s*config (system|firewall|vdom|global|router)\b/m.test(text)) return 'fgt';
  if (/^\s*CONFIG (OBJECT|FILTER|NETWORK) /m.test(text) || /type_slot|srctarget/i.test(text) || /^(host|network|service|range|group),/mi.test(text)) return 'sns';
  return null;
}
function convert(text, from, opt) {
  opt = opt || {}; const ir = from === 'fgt' ? parseFGT(text, opt) : parseSNS(text, opt);
  if (from === 'fgt') applyIf(ir, opt.ifaces);
  const target = from === 'fgt' ? 'sns' : 'fgt', au = audit(ir), res = target === 'fgt' ? writeFGT(ir, opt) : writeSNS(ir, opt);
  const tbl = [...ir.ifaces.values()].map(i => ({ src: i.name, alias: i.alias, dst: i.to || i.name, ip: i.ip !== undefined ? n2ip(i.ip) + '/' + i.len : '', wan: !!i.wan }));
  const safeOff = new Set(res.trace.filter(t => t.off).map(t => t.from));
  const ver = ir.rules.length ? verify(ir, res.files[0].text, target, tbl) : null;
  if (ver) ver.diffs.forEach(d => { d.expected = !d.wider && [...safeOff].includes(d.id); });
  if (ver) ver.nat.diffs.forEach(d => { d.known = res.trace.some(t => t.from === d.id && t.flags.some(f => f.sev !== 'info' && /NAT|VIP|redirection/i.test(f.msg))); });
  const by = new Map(); res.trace.forEach(t => { const w = t.off ? 2 : t.flags.some(f => f.sev === 'verify') ? 1 : 0; by.set(t.from, Math.max(by.get(t.from) || 0, w)); });
  const v = [...by.values()];
  return { ir, target, ifaces: tbl, files: res.files, trace: res.trace, renamed: res.renamed, audit: au, verify: ver, stats: { rules: v.length, ok: v.filter(x => x === 0).length, check: v.filter(x => x === 1).length, manual: v.filter(x => x === 2).length, addr: ir.addr.size + ir.agrp.size, svc: [...ir.svc.values()].filter(s => !s.auto).length + ir.sgrp.size, nats: ir.nats.filter(x => !x.keep).length, routes: ir.routes.length } };
}
root.FW = { convert, detect, parseFGT, parseSNS, fgtVdoms, audit, _: { ip2n, n2ip, mask2len, spanLen, invert, resolver, verify } };
})(typeof window !== 'undefined' ? window : globalThis);
