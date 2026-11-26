// IOS commands for IPv6 completion (Phase 10): IPv6 access lists and traffic filters, DHCPv6 server pools,
// relay and RA flags, show commands and traceroute ipv6.
import { fmtAce6, parseAce6, type Acl6 } from '../engine/acl6';
import { validPrefix } from '../engine/dhcp6';
import { isV6, norm6, parsePrefix6, traceroute6 } from '../engine/ipv6';
import { getIface } from '../engine/network';
import type { Device, Iface } from '../engine/types';
import type { CliCtx, IosMode } from './types';

interface Pat {
  p: string;
  modes: IosMode[];
  kinds?: ('router' | 'switch')[];
  changes?: boolean;
  run: (ctx: CliCtx, params: string[]) => string;
}
const EXEC: IosMode[] = ['exec', 'priv'];
const R: ('router')[] = ['router'];
const cur = (c: CliCtx) => getIface(c.dev, c.session.iface!)!;
const acl = (c: CliCtx) => c.dev.acls6!.find((a) => a.name === c.session.acl)!;
const nextSeq = (a: Acl6) => Math.max(0, ...a.rules.map((r) => r.seq)) + 10;
const srv = (d: Device) => (d.dhcp6Srv ??= { pools: [], bindings: [] });
const pool = (c: CliCtx) => srv(c.dev).pools.find((p) => p.name === c.session.pool)!;

function addAce(c: CliCtx, action: 'permit' | 'deny', rest: string, seq?: number) {
  const a = acl(c);
  const s = seq ?? nextSeq(a);
  if (a.rules.some((r) => r.seq === s)) return `% Duplicate sequence number ${s}`;
  const r = parseAce6(action, rest.split(/\s+/).filter(Boolean), s);
  if (typeof r === 'string') return r;
  a.rules.push(r);
  a.rules.sort((x, y) => x.seq - y.seq);
  return '';
}

function filterCmd(c: CliCtx, name: string, dir: string, remove: boolean) {
  const i = cur(c);
  const d = dir.toLowerCase();
  if (d !== 'in' && d !== 'out') return '% Invalid input: direction must be in or out';
  const key = d === 'in' ? 'acl6In' : 'acl6Out';
  if (remove) {
    if (i[key] === name) delete i[key];
    return '';
  }
  i[key] = name;
  return c.dev.acls6?.some((a) => a.name === name) ? '' : `(note: IPv6 access list ${name} does not exist yet – an undefined ACL permits everything)`;
}

export function showAcl6(d: Device, only?: string) {
  const list = (d.acls6 ?? []).filter((a) => !only || a.name === only);
  if (!list.length) return only ? '' : '(no IPv6 access lists configured)';
  return list.map((a) => [`IPv6 access list ${a.name}`, ...a.rules.map((r) => `    ${fmtAce6(r)}${r.hits ? ` (${r.hits} match${r.hits > 1 ? 'es' : ''})` : ''} sequence ${r.seq}`)].join('\n')).join('\n');
}

export const IOS6_PATTERNS: Pat[] = [
  // ---- IPv6 access lists
  { p: 'ipv6 access-list <word>', modes: ['config', 'acl6'], kinds: R, changes: true, run: (c, [n]) => {
    c.dev.acls6 ??= [];
    if (!c.dev.acls6.some((a) => a.name === n)) c.dev.acls6.push({ name: n, rules: [] });
    c.session.mode = 'acl6';
    c.session.acl = n;
    return '';
  } },
  { p: 'no ipv6 access-list <word>', modes: ['config'], kinds: R, changes: true, run: (c, [n]) => ((c.dev.acls6 = (c.dev.acls6 ?? []).filter((a) => a.name !== n)), '') },
  { p: 'permit <rest>', modes: ['acl6'], kinds: R, changes: true, run: (c, [r]) => addAce(c, 'permit', r) },
  { p: 'deny <rest>', modes: ['acl6'], kinds: R, changes: true, run: (c, [r]) => addAce(c, 'deny', r) },
  { p: 'sequence <num> permit <rest>', modes: ['acl6'], kinds: R, changes: true, run: (c, [n, r]) => addAce(c, 'permit', r, Number(n)) },
  { p: 'sequence <num> deny <rest>', modes: ['acl6'], kinds: R, changes: true, run: (c, [n, r]) => addAce(c, 'deny', r, Number(n)) },
  { p: 'no sequence <num>', modes: ['acl6'], kinds: R, changes: true, run: (c, [n]) => {
    const a = acl(c);
    const before = a.rules.length;
    a.rules = a.rules.filter((r) => r.seq !== Number(n));
    return before === a.rules.length ? `% Sequence ${n} not found` : '';
  } },
  { p: 'no permit <rest>', modes: ['acl6'], kinds: R, changes: true, run: (c, [r]) => removeAce(c, 'permit', r) },
  { p: 'no deny <rest>', modes: ['acl6'], kinds: R, changes: true, run: (c, [r]) => removeAce(c, 'deny', r) },
  { p: 'remark <rest>', modes: ['acl6'], kinds: R, changes: true, run: (c, [r]) => {
    const a = acl(c);
    a.rules.push({ seq: nextSeq(a), action: 'permit', proto: 'ipv6', src: { any: true }, dst: { any: true }, remark: r });
    return '';
  } },
  { p: 'ipv6 traffic-filter <word> <dir>', modes: ['if'], kinds: R, changes: true, run: (c, [n, d]) => filterCmd(c, n, d, false) },
  { p: 'no ipv6 traffic-filter <word> <dir>', modes: ['if'], kinds: R, changes: true, run: (c, [n, d]) => filterCmd(c, n, d, true) },
  { p: 'show ipv6 access-list', modes: EXEC, kinds: R, run: (c) => showAcl6(c.dev) },
  { p: 'show ipv6 access-list <word>', modes: EXEC, kinds: R, run: (c, [n]) => showAcl6(c.dev, n) },
  { p: 'clear ipv6 access-list counters', modes: ['priv'], kinds: R, changes: true, run: (c) => {
    for (const a of c.dev.acls6 ?? []) for (const r of a.rules) delete r.hits;
    return '';
  } },
  // ---- DHCPv6 server
  { p: 'ipv6 dhcp pool <word>', modes: ['config', 'dhcp6'], kinds: R, changes: true, run: (c, [n]) => {
    const s = srv(c.dev);
    if (!s.pools.some((p) => p.name === n)) s.pools.push({ name: n });
    c.session.mode = 'dhcp6';
    c.session.pool = n;
    return '';
  } },
  { p: 'no ipv6 dhcp pool <word>', modes: ['config'], kinds: R, changes: true, run: (c, [n]) => ((srv(c.dev).pools = srv(c.dev).pools.filter((p) => p.name !== n)), '') },
  { p: 'address prefix <word>', modes: ['dhcp6'], kinds: R, changes: true, run: (c, [w]) => setPrefix(c, w) },
  { p: 'address prefix <word> <rest>', modes: ['dhcp6'], kinds: R, changes: true, run: (c, [w]) => setPrefix(c, w) },
  { p: 'no address prefix <word>', modes: ['dhcp6'], kinds: R, changes: true, run: (c) => (delete pool(c).prefix, '') },
  { p: 'dns-server <word>', modes: ['dhcp6'], kinds: R, changes: true, run: (c, [a]) => (isV6(a) ? ((pool(c).dns = norm6(a)), '') : '% Invalid IPv6 address') },
  { p: 'no dns-server <word>', modes: ['dhcp6'], kinds: R, changes: true, run: (c) => (delete pool(c).dns, '') },
  { p: 'domain-name <word>', modes: ['dhcp6'], kinds: R, changes: true, run: (c, [d]) => ((pool(c).domain = d), '') },
  { p: 'ipv6 dhcp server <word>', modes: ['if'], kinds: R, changes: true, run: (c, [n]) => {
    const i = cur(c);
    if (i.dhcp6Relay?.length) return '% Interface is in DHCPv6 relay mode – remove "ipv6 dhcp relay destination" first';
    i.dhcp6Server = n;
    return srv(c.dev).pools.some((p) => p.name === n) ? '' : `(note: DHCPv6 pool ${n} does not exist yet)`;
  } },
  { p: 'no ipv6 dhcp server', modes: ['if'], kinds: R, changes: true, run: (c) => (delete cur(c).dhcp6Server, '') },
  { p: 'no ipv6 dhcp server <word>', modes: ['if'], kinds: R, changes: true, run: (c) => (delete cur(c).dhcp6Server, '') },
  { p: 'ipv6 dhcp relay destination <word>', modes: ['if'], kinds: R, changes: true, run: (c, [a]) => {
    if (!isV6(a)) return '% Invalid IPv6 address';
    const i = cur(c);
    if (i.dhcp6Server) return '% Interface is in DHCPv6 server mode – remove "ipv6 dhcp server" first';
    i.dhcp6Relay = [...new Set([...(i.dhcp6Relay ?? []), norm6(a)])];
    return '';
  } },
  { p: 'no ipv6 dhcp relay destination <word>', modes: ['if'], kinds: R, changes: true, run: (c, [a]) => {
    const i = cur(c);
    i.dhcp6Relay = (i.dhcp6Relay ?? []).filter((x) => x !== norm6(a));
    if (!i.dhcp6Relay.length) delete i.dhcp6Relay;
    return '';
  } },
  // ---- RA flags
  { p: 'ipv6 nd managed-config-flag', modes: ['if'], kinds: R, changes: true, run: (c) => ((cur(c).ndManaged = true), '') },
  { p: 'no ipv6 nd managed-config-flag', modes: ['if'], kinds: R, changes: true, run: (c) => (delete cur(c).ndManaged, '') },
  { p: 'ipv6 nd other-config-flag', modes: ['if'], kinds: R, changes: true, run: (c) => ((cur(c).ndOther = true), '') },
  { p: 'no ipv6 nd other-config-flag', modes: ['if'], kinds: R, changes: true, run: (c) => (delete cur(c).ndOther, '') },
  { p: 'ipv6 nd prefix <word> no-autoconfig', modes: ['if'], kinds: R, changes: true, run: (c, [w]) => noAuto(c, w, true) },
  { p: 'ipv6 nd prefix <word> <num> <num> no-autoconfig', modes: ['if'], kinds: R, changes: true, run: (c, [w]) => noAuto(c, w, true) },
  { p: 'no ipv6 nd prefix <word>', modes: ['if'], kinds: R, changes: true, run: (c, [w]) => noAuto(c, w, false) },
  { p: 'show ipv6 dhcp pool', modes: EXEC, kinds: R, run: (c) => {
    const s = c.dev.dhcp6Srv;
    if (!s?.pools.length) return '(no DHCPv6 pools configured)';
    return s.pools.map((p) => [`DHCPv6 pool: ${p.name}`, ...(p.prefix ? [`  Address allocation prefix: ${p.prefix.net.toUpperCase()}/${p.prefix.len} valid 172800 preferred 86400 (${s.bindings.filter((b) => b.pool === p.name).length} in use, 0 conflicts)`] : []), ...(p.dns ? [`  DNS server: ${p.dns.toUpperCase()}`] : []), ...(p.domain ? [`  Domain name: ${p.domain}`] : []), `  Active clients: ${s.bindings.filter((b) => b.pool === p.name).length}`].join('\n')).join('\n');
  } },
  { p: 'show ipv6 dhcp binding', modes: EXEC, kinds: R, run: (c) => {
    const b = c.dev.dhcp6Srv?.bindings ?? [];
    if (!b.length) return '(no DHCPv6 bindings)';
    return b.map((x) => `Client: ${x.host}\n  DUID: 00030001${x.mac.replace(/:/g, '').toUpperCase()}\n  IA NA: IA ID 0x00040001, T1 43200, T2 69120\n    Address: ${x.addr.toUpperCase()}\n            preferred lifetime 86400, valid lifetime 172800\n  Pool: ${x.pool}`).join('\n');
  } },
  { p: 'show ipv6 dhcp interface', modes: EXEC, kinds: R, run: (c) => {
    const rows = c.dev.ifaces.filter((i) => i.dhcp6Server || i.dhcp6Relay?.length).map((i) => (i.dhcp6Server ? `${i.name} is in server mode\n  Using pool: ${i.dhcp6Server}\n  Preference value: 0\n  Hint from client: ignored\n  Rapid-Commit: disabled` : `${i.name} is in relay mode\n  Relay destinations:\n${i.dhcp6Relay!.map((d) => `    ${d.toUpperCase()}`).join('\n')}`));
    return rows.join('\n') || '(no interface is in DHCPv6 server or relay mode)';
  } },
  { p: 'traceroute ipv6 <word>', modes: EXEC, run: (c, [a]) => iosTrace6(c, a) },
];

function removeAce(c: CliCtx, action: 'permit' | 'deny', rest: string) {
  const a = acl(c);
  const r = parseAce6(action, rest.split(/\s+/).filter(Boolean), 0);
  if (typeof r === 'string') return r;
  const want = fmtAce6(r);
  const before = a.rules.length;
  a.rules = a.rules.filter((x) => fmtAce6({ ...x, hits: undefined }) !== want);
  return before === a.rules.length ? '% Entry not found' : '';
}
function setPrefix(c: CliCtx, w: string) {
  const p = validPrefix(w);
  if (!p) return '% Invalid prefix (use X:X::/64)';
  pool(c).prefix = { net: norm6(p.net), len: p.len };
  return '';
}
function noAuto(c: CliCtx, w: string, on: boolean) {
  const i: Iface = cur(c);
  const key = w.toLowerCase() === 'default' ? 'default' : parsePrefix6(w) ? `${parsePrefix6(w)!.addr}/${parsePrefix6(w)!.prefix}` : null;
  if (!key) return '% Invalid prefix (use default or X:X::/64)';
  const list = (i.ndNoAuto ?? []).filter((x) => x !== key);
  if (on) list.push(key);
  if (list.length) i.ndNoAuto = list;
  else delete i.ndNoAuto;
  return '';
}

export function iosTrace6(ctx: CliCtx, raw: string) {
  if (!isV6(raw)) return '% Invalid IPv6 address';
  const dst = norm6(raw);
  const r = traceroute6(ctx.topo, ctx.dev.id, dst, 'udp');
  ctx.event = { kind: 'traceroute', dst, ok: !!r.hops.at(-1)?.reached, reason: r.reason };
  return ['Type escape sequence to abort.', `Tracing the route to ${dst.toUpperCase()}`, '', ...r.hops.map((h) => `  ${h.hop} ${h.ip ? h.ip.toUpperCase() + ' 1 msec 1 msec 1 msec' : '*  *  *'}`)].join('\n');
}

/** Interface lines for show running-config. */
export function run6Iface(i: Iface): string[] {
  const out: string[] = [];
  if (i.acl6In) out.push(` ipv6 traffic-filter ${i.acl6In} in`);
  if (i.acl6Out) out.push(` ipv6 traffic-filter ${i.acl6Out} out`);
  if (i.ndManaged) out.push(' ipv6 nd managed-config-flag');
  if (i.ndOther) out.push(' ipv6 nd other-config-flag');
  for (const p of i.ndNoAuto ?? []) out.push(` ipv6 nd prefix ${p === 'default' ? 'default' : p.toUpperCase()} no-autoconfig`);
  if (i.dhcp6Server) out.push(` ipv6 dhcp server ${i.dhcp6Server}`);
  for (const d of i.dhcp6Relay ?? []) out.push(` ipv6 dhcp relay destination ${d.toUpperCase()}`);
  return out;
}
/** Global lines for show running-config. */
export function run6Global(d: Device): string[] {
  const out: string[] = [];
  for (const p of d.dhcp6Srv?.pools ?? []) out.push(`ipv6 dhcp pool ${p.name}`, ...(p.prefix ? [` address prefix ${p.prefix.net.toUpperCase()}/${p.prefix.len}`] : []), ...(p.dns ? [` dns-server ${p.dns.toUpperCase()}`] : []), ...(p.domain ? [` domain-name ${p.domain}`] : []), '!');
  for (const a of d.acls6 ?? []) out.push(`ipv6 access-list ${a.name}`, ...a.rules.map((r) => ` sequence ${r.seq} ${fmtAce6(r)}`), '!');
  return out;
}
