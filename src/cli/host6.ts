// IPv6 commands for simulated Linux and Windows hosts.
import { addrs6, isLinkLocal, isV6, norm6, parsePrefix6, ping6, routes6, ndResolve, linkLocal } from '../engine/ipv6';
import { lostProbes, pathQuality } from '../engine/linkq';
import { getIface, operUp } from '../engine/network';
import type { Device } from '../engine/types';
import type { CliCtx } from './types';

export const looksV6 = (s: string | undefined) => !!s && isV6(s.split('%')[0]);

export function inet6Lines(ctx: CliCtx, d: Device, ifn: string) {
  const i = getIface(d, ifn)!;
  return addrs6(ctx.topo, d, i).map((a) => `    inet6 ${a.addr}/${a.prefix} scope ${a.scope}${a.origin === 'slaac' ? ' dynamic mngtmpaddr' : ''}\n       valid_lft forever preferred_lft forever`);
}

/** Linux: ip -6 … */
export function linuxIp6(ctx: CliCtx, args: string[], sudo: boolean): string {
  const { dev, topo } = ctx;
  const [sub = 'address', op = 'show', ...rest] = args;
  const need = () => (sudo ? null : 'RTNETLINK answers: Operation not permitted\n(simulator: changing network settings needs sudo)');
  const devArg = () => {
    const k = rest.indexOf('dev');
    return k >= 0 ? rest[k + 1] : undefined;
  };
  if ('address'.startsWith(sub)) {
    if (op === 'show' || op === 'list') return dev.ifaces.map((i, n) => `${n + 2}: ${i.name}: <BROADCAST,MULTICAST${i.adminUp ? ',UP' : ''}${operUp(topo, dev.id, i.name) ? ',LOWER_UP' : ''}> mtu 1500 state ${operUp(topo, dev.id, i.name) ? 'UP' : 'DOWN'}\n${inet6Lines(ctx, dev, i.name).join('\n')}`).join('\n');
    if (op === 'add' || op === 'del') {
      const deny = need();
      if (deny) return deny;
      const pp = parsePrefix6(rest[0] ?? '');
      const ifn = devArg() ?? dev.ifaces[0].name;
      const i = getIface(dev, ifn);
      if (!pp) return `Error: inet6 prefix is expected rather than "${rest[0] ?? ''}".`;
      if (!i) return `Cannot find device "${ifn}"`;
      if (op === 'add') {
        if ((i.v6 ?? []).some((a) => a.addr === pp.addr)) return 'RTNETLINK answers: File exists';
        i.v6 = [...(i.v6 ?? []), { addr: pp.addr, prefix: pp.prefix }];
      } else {
        const n = (i.v6 ?? []).length;
        i.v6 = (i.v6 ?? []).filter((a) => a.addr !== pp.addr);
        if (n === i.v6.length) return 'RTNETLINK answers: Cannot assign requested address';
      }
      ctx.changed = true;
      return '';
    }
  }
  if ('route'.startsWith(sub)) {
    if (op === 'show' || op === 'list') {
      return routes6(topo, dev).map((r) => (r.prefix === 0 ? `default via ${r.nextHop} dev ${r.iface} proto ${r.code === 'ND' ? 'ra' : 'static'} metric ${r.metric}` : `${r.net}/${r.prefix} dev ${r.iface} proto kernel metric 256`)).concat(dev.ifaces.filter((i) => linkLocal(dev, i) && operUp(topo, dev.id, i.name)).map((i) => `fe80::/64 dev ${i.name} proto kernel metric 256`)).join('\n');
    }
    if (op === 'add' || op === 'del' || op === 'delete') {
      const deny = need();
      if (deny) return deny;
      const isDef = rest[0] === 'default' || rest[0] === '::/0';
      if (!isDef) return '(simulator: only "ip -6 route add|del default via ADDR [dev IFACE]" is supported on hosts)';
      if (op !== 'add') {
        if (!dev.gw6) return 'RTNETLINK answers: No such process';
        delete dev.gw6;
        ctx.changed = true;
        return '';
      }
      const via = rest[rest.indexOf('via') + 1];
      if (!rest.includes('via') || !isV6(via ?? '')) return 'Error: inet6 address is expected rather than "' + (via ?? '') + '".';
      const ifn = devArg();
      if (isLinkLocal(via) && !ifn) return 'Error: Nexthop has invalid gateway.\n(simulator: a link-local gateway needs "dev eth0")';
      if (dev.gw6) return 'RTNETLINK answers: File exists';
      dev.gw6 = { ip: norm6(via), iface: ifn };
      ctx.changed = true;
      return '';
    }
  }
  if ('neighbour'.startsWith(sub) || 'neighbor'.startsWith(sub)) {
    const rows: string[] = [];
    for (const i of dev.ifaces) {
      for (const r of routes6(topo, dev).filter((x) => x.nextHop && x.iface === i.name)) {
        const nd = ndResolve(topo, dev, i.name, r.nextHop!);
        if (nd.dev) rows.push(`${r.nextHop} dev ${i.name} lladdr ${nd.iface!.mac} router REACHABLE`);
      }
    }
    return rows.join('\n');
  }
  return 'Usage: ip -6 { address | route | neigh } …';
}

export function linuxPing6(ctx: CliCtx, raw: string, count: number) {
  const [a, zone] = raw.split('%');
  const dst = norm6(a);
  if (isLinkLocal(dst) && !zone) return `ping: ${dst}: Invalid argument\n(simulator: link-local targets need an interface, e.g. ping ${dst}%eth0)`;
  const r = ping6(ctx.topo, ctx.dev.id, dst, zone, true);
  ctx.event = { kind: 'ping', dst, ok: r.ok, reason: r.reason, forward: r.forward, reply: r.reply };
  if (!r.forward.ok && r.forward.lastDeviceId === ctx.dev.id && /no IPv6 route/.test(r.reason ?? '')) return 'ping: connect: Network is unreachable';
  const lines = [`PING ${raw}(${dst}) 56 data bytes`];
  const q = r.ok ? pathQuality(ctx.topo, [...(r.forward.links ?? []), ...(r.reply?.links ?? [])]) : { loss: 1, latency: 0 };
  const lost = r.ok ? lostProbes(count, q.loss) : new Set(Array.from({ length: count }, (_, k) => k + 1));
  const hops = r.ok ? r.forward.path.length : 0;
  for (let s = 1; s <= count; s++) if (!lost.has(s)) lines.push(`64 bytes from ${dst}: icmp_seq=${s} ttl=${64 - Math.max(0, hops - 2)} time=${(0.4 + hops * 0.3 + q.latency).toFixed(3)} ms`);
  if (!r.ok && r.forward.lastDeviceId === ctx.dev.id) for (let s = 1; s <= count; s++) lines.push(`From ${r.srcIp ?? '::'} icmp_seq=${s} Destination unreachable: Address unreachable`);
  lines.push('', `--- ${raw} ping statistics ---`, `${count} packets transmitted, ${count - lost.size} received, ${Math.round((lost.size / count) * 100)}% packet loss`);
  return lines.join('\n');
}

export function windowsPing6(ctx: CliCtx, raw: string, count: number) {
  const [a, zone] = raw.split('%');
  const dst = norm6(a);
  const r = ping6(ctx.topo, ctx.dev.id, dst, zone ? ctx.dev.ifaces[0].name : undefined, true);
  ctx.event = { kind: 'ping', dst, ok: r.ok, reason: r.reason, forward: r.forward, reply: r.reply };
  const out = ['', `Pinging ${dst} with 32 bytes of data:`];
  if (!r.forward.ok && r.forward.lastDeviceId === ctx.dev.id && /no IPv6 route/.test(r.reason ?? '')) {
    for (let s = 0; s < count; s++) out.push('PING: transmit failed. General failure.');
    return [...out, '', `Ping statistics for ${dst}:`, `    Packets: Sent = ${count}, Received = 0, Lost = ${count} (100% loss),`].join('\n');
  }
  const q = r.ok ? pathQuality(ctx.topo, [...(r.forward.links ?? []), ...(r.reply?.links ?? [])]) : { loss: 1, latency: 0 };
  const lost = r.ok ? lostProbes(count, q.loss) : new Set(Array.from({ length: count }, (_, k) => k + 1));
  for (let s = 1; s <= count; s++) out.push(lost.has(s) ? (r.ok ? 'Request timed out.' : 'Destination host unreachable.') : `Reply from ${dst}: time${q.latency ? '=' + Math.round(1 + q.latency) + 'ms' : '<1ms'}`);
  const recv = count - lost.size;
  out.push('', `Ping statistics for ${dst}:`, `    Packets: Sent = ${count}, Received = ${recv}, Lost = ${lost.size} (${Math.round((lost.size / count) * 100)}% loss),`);
  return out.join('\n');
}

/** Lines for ipconfig on one adapter. */
export function ipconfig6(ctx: CliCtx, d: Device, ifn: string) {
  const i = getIface(d, ifn)!;
  const as = addrs6(ctx.topo, d, i);
  const idx = 11 + d.ifaces.indexOf(i);
  const out: string[] = [];
  for (const a of as.filter((x) => x.scope === 'global')) out.push(`   IPv6 Address. . . . . . . . . . . : ${a.addr}`);
  for (const a of as.filter((x) => x.scope === 'link')) out.push(`   Link-local IPv6 Address . . . . . : ${a.addr}%${idx}`);
  return out;
}
export function gateway6(ctx: CliCtx, d: Device) {
  const r = routes6(ctx.topo, d).find((x) => x.prefix === 0);
  return r?.nextHop ? `${r.nextHop}${isLinkLocal(r.nextHop) ? '%' + (11 + d.ifaces.findIndex((i) => i.name === r.iface)) : ''}` : undefined;
}

/** netsh interface ipv6 … */
export function netsh6(ctx: CliCtx, args: string[]): string | undefined {
  const low = args.map((a) => a.toLowerCase());
  if (low[0] !== 'interface' || low[1] !== 'ipv6') return undefined;
  const dev = ctx.dev;
  const ifName = (s?: string) => (s ?? '').replace(/^(interface=|name=)/i, '').replace(/"/g, '');
  const find = (s?: string) => dev.ifaces.find((i) => i.name.toLowerCase() === ifName(s).toLowerCase());
  if (low[2] === 'show' && low[3]?.startsWith('address')) return dev.ifaces.map((i) => `\nInterface ${11 + dev.ifaces.indexOf(i)}: ${i.name}\n\nAddr Type  DAD State   Valid Life Pref. Life Address\n---------  ----------- ---------- ---------- ------------------------\n${addrs6(ctx.topo, dev, i).map((a) => `${(a.origin === 'slaac' ? 'Public' : a.scope === 'link' ? 'Other' : 'Manual').padEnd(11)}Preferred    infinite   infinite ${a.addr}`).join('\n')}`).join('\n');
  if (low[2] === 'show' && low[3]?.startsWith('route')) return routes6(ctx.topo, dev).map((r) => `No       Manual    256  ${(r.net + '/' + r.prefix).padEnd(26)} ${r.nextHop ?? r.iface}`).join('\n');
  if ((low[2] === 'add' || low[2] === 'delete') && low[3] === 'address') {
    const i = find(args[4]);
    const pp = parsePrefix6((args[5] ?? '').replace(/^address=/i, ''));
    if (!i) return 'The filename, directory name, or volume label syntax is incorrect.';
    if (!pp) return 'The parameter is incorrect.';
    if (pp.prefix === 128 && !(args[5] ?? '').includes('/')) pp.prefix = 64;
    if (low[2] === 'add') i.v6 = [...(i.v6 ?? []).filter((a) => a.addr !== pp.addr), { addr: pp.addr, prefix: pp.prefix }];
    else i.v6 = (i.v6 ?? []).filter((a) => a.addr !== pp.addr);
    ctx.changed = true;
    return 'Ok.';
  }
  if ((low[2] === 'add' || low[2] === 'delete') && low[3] === 'route') {
    if (args[4] !== '::/0') return '(simulator: only the default route ::/0 is supported on hosts)';
    const i = find(args[5]);
    if (!i) return 'The filename, directory name, or volume label syntax is incorrect.';
    if (low[2] === 'delete') delete dev.gw6;
    else {
      const nh = (args[6] ?? '').replace(/^nexthop=/i, '');
      if (!isV6(nh)) return 'The parameter is incorrect.';
      dev.gw6 = { ip: norm6(nh), iface: i.name };
    }
    ctx.changed = true;
    return 'Ok.';
  }
  return '(supported: netsh interface ipv6 show addresses | show route | add address "IF" ADDR/LEN | add route ::/0 "IF" NEXTHOP)';
}

// ---------------- Phase 10: traceroute, DHCPv6 client, TCP/UDP over IPv6 ----------------
import { connect6, traceroute6 } from '../engine/ipv6';
import { dhcp6Release, dhcp6Request } from '../engine/dhcp6';

export function linuxTrace6(ctx: CliCtx, raw: string) {
  const dst = norm6(raw);
  const r = traceroute6(ctx.topo, ctx.dev.id, dst, 'udp');
  ctx.event = { kind: 'traceroute', dst, ok: !!r.hops.at(-1)?.reached, reason: r.reason };
  const lines = [`traceroute to ${dst} (${dst}) from ${r.hops.length ? '' : ''}, 30 hops max, 80 byte packets`.replace(' from ,', ',')];
  r.hops.forEach((h) => lines.push(h.ip ? ` ${h.hop}  ${h.ip} (${h.ip})  ${(0.5 + h.hop * 0.4).toFixed(3)} ms  ${(0.6 + h.hop * 0.4).toFixed(3)} ms  ${(0.7 + h.hop * 0.4).toFixed(3)} ms` : ` ${h.hop}  * * *`));
  if (!r.hops.at(-1)?.reached && r.hops.length < 30) lines.push('(simulator: stopped after the probes stopped getting answers)');
  return lines.join('\n');
}
export function windowsTrace6(ctx: CliCtx, raw: string) {
  const dst = norm6(raw);
  const r = traceroute6(ctx.topo, ctx.dev.id, dst, 'icmp');
  ctx.event = { kind: 'traceroute', dst, ok: !!r.hops.at(-1)?.reached, reason: r.reason };
  const out = ['', `Tracing route to ${dst} over a maximum of 30 hops`, ''];
  r.hops.forEach((h) => out.push(h.ip ? `  ${h.hop}    <1 ms    <1 ms    <1 ms  ${h.ip}` : `  ${h.hop}     *        *        *     Request timed out.`));
  out.push('', r.hops.at(-1)?.reached ? 'Trace complete.' : '(simulator: stopped after the probes stopped getting answers)');
  return out.join('\n');
}

/** Apply a DHCPv6 result to a host interface. */
function apply6(ctx: CliCtx, ifn: string, stateful: boolean) {
  const r = dhcp6Request(ctx.topo, ctx.dev.id, ifn, stateful);
  ctx.changed = true;
  const i = getIface(ctx.dev, ifn)!;
  if (!r.ok) return r;
  i.dhcp6 = { ...(stateful ? { addr: r.addr } : i.dhcp6?.addr ? { addr: i.dhcp6.addr } : {}), dns: r.dns, domain: r.domain, server: r.server };
  if (r.dns) ctx.dev.dns6 = r.dns;
  return r;
}

/** Linux: dhclient -6 [-S] [-r] IFACE */
export function linuxDhclient6(ctx: CliCtx, args: string[]) {
  const ifn = args.filter((a) => !a.startsWith('-'))[0] ?? ctx.dev.ifaces[0].name;
  const i = getIface(ctx.dev, ifn);
  if (!i) return `Cannot find device "${ifn}"`;
  if (args.includes('-r')) {
    dhcp6Release(ctx.topo, ctx.dev.id, ifn);
    delete i.dhcp6;
    delete ctx.dev.dns6;
    ctx.changed = true;
    return '';
  }
  const stateful = !args.includes('-S');
  const r = apply6(ctx, ifn, stateful);
  if (!r.ok) return `${stateful ? 'XMT: Solicit' : 'XMT: Info-Request'} on ${ifn}, interval 1010ms.\n${stateful ? 'XMT: Solicit' : 'XMT: Info-Request'} on ${ifn}, interval 2030ms.\n(simulator: ${r.reason})`;
  const via = `${r.serverAddr ?? r.server}${r.relay ? ` (relayed by ${r.relay})` : ''}`;
  const hint = !r.flags.managed && stateful ? '\n(note: the router does not set the M flag – hosts that follow RA flags, e.g. Windows, would not ask for an address)' : '';
  return stateful
    ? `XMT: Solicit on ${ifn}\nRCV: Advertise message on ${ifn} from ${via}.\nXMT: Request on ${ifn}\nRCV: Reply message on ${ifn} from ${via}.\nRCV:  | IA_NA: address ${r.addr}\n${r.dns ? `RCV:  | DNS server: ${r.dns}\n` : ''}PRC: Bound to lease ${r.addr}.${hint}`
    : `XMT: Info-Request on ${ifn}\nRCV: Reply message on ${ifn} from ${via}.\n${r.dns ? `RCV:  | DNS server: ${r.dns}\n` : 'RCV:  | (no DNS server in the reply)\n'}${r.domain ? `RCV:  | domain search: ${r.domain}\n` : ''}PRC: Stateless configuration applied (addresses come from SLAAC).`;
}

/** Windows: ipconfig /renew6 follows the RA flags (M → stateful, O → stateless). */
export function windowsRenew6(ctx: CliCtx) {
  const i = ctx.dev.ifaces[0];
  const ras = raOf(ctx, i.name);
  if (!ras.managed && !ras.other) return `\nWindows IP Configuration\n\nAn error occurred while renewing interface ${i.name} : the router does not ask hosts to use DHCPv6 (RA M and O flags are both 0).`;
  const r = apply6(ctx, i.name, ras.managed);
  if (!r.ok) return `\nWindows IP Configuration\n\nAn error occurred while renewing interface ${i.name} : unable to contact your DHCPv6 server. Request has timed out.\n(simulator: ${r.reason})`;
  return `\nWindows IP Configuration\n\nEthernet adapter ${i.name}:\n\n${r.addr ? `   IPv6 Address. . . . . . . . . . . : ${r.addr}\n` : ''}${ipconfig6(ctx, ctx.dev, i.name).filter((l) => !r.addr || !l.includes(r.addr)).join('\n')}${r.dns ? `\n   DNS Servers . . . . . . . . . . . : ${r.dns}` : ''}`;
}
export function windowsRelease6(ctx: CliCtx) {
  const i = ctx.dev.ifaces[0];
  dhcp6Release(ctx.topo, ctx.dev.id, i.name);
  delete i.dhcp6;
  delete ctx.dev.dns6;
  ctx.changed = true;
  return `\nWindows IP Configuration\n\nEthernet adapter ${i.name}:\n\n${ipconfig6(ctx, ctx.dev, i.name).join('\n')}`;
}
import { raSources } from '../engine/ipv6';
function raOf(ctx: CliCtx, ifn: string) {
  const ras = raSources(ctx.topo, ctx.dev, getIface(ctx.dev, ifn)!);
  return { managed: ras.some((r) => r.managed), other: ras.some((r) => r.other) };
}

/** nc / curl to an IPv6 literal. */
export function nc6(ctx: CliCtx, host: string, port: number, udp: boolean) {
  const c = connect6(ctx.topo, ctx.dev.id, norm6(host), udp ? 'udp' : 'tcp', port, true);
  ctx.event = { kind: 'connect', dst: norm6(host), ok: c.ok, reason: c.reason, forward: c.forward, reply: c.reply };
  if (c.ok) return `Connection to ${host} ${port} port [${udp ? 'udp' : 'tcp'}/*] succeeded!`;
  if (c.refused) return `nc: connect to ${host} port ${port} (${udp ? 'udp' : 'tcp'}) failed: Connection refused`;
  return `nc: connect to ${host} port ${port} (${udp ? 'udp' : 'tcp'}) failed: Connection timed out`;
}
export function curl6(ctx: CliCtx, url: string) {
  const m = url.match(/^(?:(https?):\/\/)?\[([0-9a-fA-F:]+)\](?::(\d+))?(\/.*)?$/);
  if (!m) return undefined;
  const port = m[3] ? Number(m[3]) : m[1] === 'https' ? 443 : 80;
  const c = connect6(ctx.topo, ctx.dev.id, norm6(m[2]), 'tcp', port, true);
  ctx.event = { kind: 'connect', dst: norm6(m[2]), ok: c.ok, reason: c.reason, forward: c.forward, reply: c.reply };
  if (c.ok) {
    const page = c.server!.sys?.fs['/var/www/html/index.html']?.c;
    return page ?? `<html><body><h1>${c.server!.hostname}</h1><p>(simulated page served over IPv6)</p></body></html>`;
  }
  if (c.refused) return `curl: (7) Failed to connect to ${m[2]} port ${port}: Connection refused`;
  return `curl: (28) Failed to connect to ${m[2]} port ${port}: Connection timed out\n(simulator: ${c.reason})`;
}
