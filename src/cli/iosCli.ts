// Cisco IOS-style CLI for simulated routers and switches (also accepts FRRouting/vtysh
// CIDR forms such as "ip route 10.0.0.0/24 192.168.1.1" and "ip address 10.0.0.1/24").
// Supports keyword abbreviation (sh ip int br, conf t, no shut) with real IOS-style errors.

import { isHostAddress, isValidIp, maskToPrefix, networkAddr, parseCidr, prefixToMask, inSubnet } from '../engine/ip';
import { fmtRule, parseAce } from '../engine/acl';
import { ifaceCounters, lostProbes, pathQuality } from '../engine/linkq';
import { ensureCrypto, tunnels } from '../engine/vpn';
import { addrs6, fmt6, in6, isLinkLocal, isV6, linkLocal, net6, norm6, ospf6Rid, ospf6State, parse6, parsePrefix6, ping6, routes6, withEui, deliver6 } from '../engine/ipv6';
import { bridgePriority, channels, portCarries, stp, stpEnabled, vlansInUse } from '../engine/l2';
import { hsrpActive, hsrpGroup, ospfState, parseOspfNetwork } from '../engine/l3proto';
import { broadcastDomain, getIface, ifaceStatus, operUp, ping, resolveIfaceName, routingTable, shortIfName, traceroute, linkFor, lookupRoute } from '../engine/network';
import type { CliCtx, IosMode } from './types';
import { L2SEC_PATTERNS, l2secRunGlobal, l2secRunIface } from './iosL2sec';
import { operTrunk } from '../engine/l2sec';
import { IOS6_PATTERNS, iosTrace6, run6Global, run6Iface } from './ios6';

type Kind = 'router' | 'switch';
interface Pat {
  p: string;
  modes: IosMode[];
  kinds?: Kind[];
  changes?: boolean;
  run: (ctx: CliCtx, params: string[]) => string;
}

const EXEC: IosMode[] = ['exec', 'priv'];
const PRIV: IosMode[] = ['priv'];
const CONF: IosMode[] = ['config', 'if', 'vlan', 'acl', 'dhcp', 'router', 'isakmp', 'tset', 'cmap', 'ospf6', 'acl6', 'dhcp6'];

export function iosPrompt(hostname: string, mode: IosMode) {
  return { exec: `${hostname}>`, priv: `${hostname}#`, config: `${hostname}(config)#`, if: `${hostname}(config-if)#`, vlan: `${hostname}(config-vlan)#`, acl: `${hostname}(config-nacl)#`, dhcp: `${hostname}(dhcp-config)#`, router: `${hostname}(config-router)#`, isakmp: `${hostname}(config-isakmp)#`, tset: `${hostname}(cfg-crypto-trans)#`, cmap: `${hostname}(config-crypto-map)#`, ospf6: `${hostname}(config-rtr)#`, acl6: `${hostname}(config-ipv6-acl)#`, dhcp6: `${hostname}(config-dhcpv6)#` }[mode];
}

function parseVlanList(s: string): number[] | null {
  const out: number[] = [];
  for (const part of s.split(',')) {
    const m = part.match(/^(\d+)(?:-(\d+))?$/);
    if (!m) return null;
    const a = Number(m[1]);
    const b = m[2] ? Number(m[2]) : a;
    if (a < 1 || b > 4094 || b < a) return null;
    for (let v = a; v <= b; v++) out.push(v);
  }
  return out;
}

function ensureVlan(ctx: CliCtx, id: number) {
  if (!ctx.dev.vlans.some((v) => v.id === id)) {
    ctx.dev.vlans.push({ id, name: `VLAN${String(id).padStart(4, '0')}` });
    ctx.dev.vlans.sort((a, b) => a.id - b.id);
    return true;
  }
  return false;
}

function curIf(ctx: CliCtx) {
  return getIface(ctx.dev, ctx.session.iface!)!;
}

function parseAddr(params: string[]): { ip: string; prefix: number } | string {
  if (params.length === 1) {
    const c = parseCidr(params[0]);
    return c ?? '% Invalid input detected: expected A.B.C.D/NN or A.B.C.D MASK';
  }
  const [ip, mask] = params;
  if (!isValidIp(ip)) return `% Invalid address ${ip}`;
  const p = maskToPrefix(mask);
  if (p === null) return `% Inconsistent address and mask (${mask} is not a valid subnet mask)`;
  return { ip, prefix: p };
}

function enterInterface(ctx: CliCtx, raw: string) {
  let name = resolveIfaceName(ctx.dev, raw);
  const po = raw.replace(/\s+/g, '').match(/^po(?:rt-channel)?(\d+)$/i);
  if (!name && po && ctx.dev.kind === 'switch') {
    name = `Port-channel${po[1]}`;
    if (!getIface(ctx.dev, name)) {
      ctx.dev.ifaces.push({ name, mac: ctx.dev.ifaces[0].mac, adminUp: true, virtual: true, mode: 'access', accessVlan: 1, allowedVlans: 'all' });
      ctx.changed = true;
    }
  }
  const sub = raw.replace(/\s+/g, '').match(/^([a-z]+[\d/]+)\.(\d{1,4})$/i);
  if (!name && sub && ctx.dev.kind === 'router') {
    const parent = resolveIfaceName(ctx.dev, sub[1]);
    if (!parent) return `% Invalid interface "${raw}"`;
    name = `${parent}.${sub[2]}`;
    const p = getIface(ctx.dev, parent)!;
    ctx.dev.ifaces.push({ name, mac: p.mac, adminUp: true, parent });
    ctx.changed = true;
  }
  if (!name) {
    if (/^vlan\s*\d+$/i.test(raw) || /^lo/i.test(raw)) return '% SVIs and loopbacks are planned for a later phase of the simulator.';
    return `% Invalid interface "${raw}". Available: ${ctx.dev.ifaces.map((i) => shortIfName(i.name)).join(', ')}`;
  }
  ctx.session.mode = 'if';
  ctx.session.iface = name;
  return '';
}

function routeCmd(ctx: CliCtx, params: string[], remove: boolean): string {
  let net: string, prefix: number, rest: string[];
  const c = parseCidr(params[0] ?? '');
  if (c) {
    net = c.ip;
    prefix = c.prefix;
    rest = params.slice(1);
  } else {
    if (!isValidIp(params[0] ?? '')) return "% Invalid input detected at '^' marker.";
    const p = maskToPrefix(params[1] ?? '');
    if (p === null) return '% Inconsistent address and mask';
    net = params[0];
    prefix = p;
    rest = params.slice(2);
  }
  if (networkAddr(net, prefix) !== net) return '%Inconsistent address and mask';
  const target = rest[0];
  const dev = ctx.dev;
  if (remove) {
    const n = dev.routes.length;
    dev.routes = dev.routes.filter((r) => !(r.network === net && r.prefix === prefix && (!target || r.nextHop === target || r.exitIface === resolveIfaceName(dev, target))));
    if (n === dev.routes.length) return '%No matching route to delete';
    ctx.changed = true;
    return '';
  }
  if (!target) return '% Incomplete command.';
  const route: { network: string; prefix: number; nextHop?: string; exitIface?: string } = { network: net, prefix };
  if (isValidIp(target)) {
    if (dev.ifaces.some((i) => i.ip === target)) return '%Invalid next hop address (it\'s this router)';
    route.nextHop = target;
  } else {
    const ifn = resolveIfaceName(dev, target);
    if (!ifn) return "% Invalid input detected at '^' marker.";
    route.exitIface = ifn;
    if (rest[1] && isValidIp(rest[1])) route.nextHop = rest[1];
  }
  dev.routes = dev.routes.filter((r) => !(r.network === net && r.prefix === prefix && r.nextHop === route.nextHop && r.exitIface === route.exitIface));
  dev.routes.push(route);
  ctx.changed = true;
  return '';
}

function showIpIntBrief(ctx: CliCtx) {
  const rows = ctx.dev.ifaces.map((i) => {
    const st = ifaceStatus(ctx.topo, ctx.dev.id, i.name);
    return `${i.name.padEnd(23)}${(i.ip ?? 'unassigned').padEnd(16)}YES ${(i.ip ? 'manual' : 'unset').padEnd(7)}${st.status.padEnd(22)}${st.protocol}`;
  });
  return ['Interface              IP-Address      OK? Method Status                Protocol', ...rows].join('\n');
}

function showIpRoute(ctx: CliCtx) {
  const t = routingTable(ctx.topo, ctx.dev);
  const def = t.find((r) => r.prefix === 0);
  const lines = [
    'Codes: L - local, C - connected, S - static, R - RIP, M - mobile, B - BGP',
    '       O - OSPF, IA - OSPF inter area, E2 - OSPF external type 2, * - candidate default',
    '',
    def ? `Gateway of last resort is ${def.nextHop ?? '0.0.0.0'} to network 0.0.0.0` : 'Gateway of last resort is not set',
    '',
  ];
  const sorted = [...t].sort((a, b) => (a.prefix === 0 ? -1 : b.prefix === 0 ? 1 : a.network.localeCompare(b.network, undefined, { numeric: true })));
  for (const r of sorted) {
    const net = `${r.network}/${r.prefix}`;
    if (r.code === 'C') {
      lines.push(`C        ${net} is directly connected, ${r.iface}`);
      const ip = getIface(ctx.dev, r.iface!)!.ip!;
      lines.push(`L        ${ip}/32 is directly connected, ${r.iface}`);
    } else {
      const ad = r.code.startsWith('O') ? `[110/${r.cost ?? 1}]` : '[1/0]';
      lines.push(`${r.code.padEnd(9)}${net} ${ad} ${r.nextHop ? 'via ' + r.nextHop : 'is directly connected'}${r.iface ? ', ' + r.iface : ''}`);
    }
  }
  return lines.join('\n');
}

function showRun(ctx: CliCtx) {
  const d = ctx.dev;
  const out = ['Building configuration...', '', 'Current configuration:', '!', `hostname ${d.hostname}`, '!'];
  if (d.v6routing) out.push('ipv6 unicast-routing', '!');
  if (d.kind === 'switch') {
    for (const v of d.vlans.filter((v) => v.id !== 1)) out.push(`vlan ${v.id}`, ` name ${v.name}`, '!');
  }
  for (const i of d.ifaces) {
    out.push(`interface ${i.name}`);
    if (i.description) out.push(` description ${i.description}`);
    if (d.kind === 'switch') {
      if (i.mode === 'trunk') {
        out.push(' switchport mode trunk');
        if (Array.isArray(i.allowedVlans)) out.push(` switchport trunk allowed vlan ${i.allowedVlans.join(',')}`);
      } else {
        if ((i.accessVlan ?? 1) !== 1) out.push(` switchport access vlan ${i.accessVlan}`);
        out.push(i.dtp ? ` switchport mode dynamic ${i.dtp}` : ' switchport mode access');
      }
      if (i.nativeVlan && i.nativeVlan !== 1) out.push(` switchport trunk native vlan ${i.nativeVlan}`);
      if (i.nonegotiate) out.push(' switchport nonegotiate');
    } else {
      if (i.vlan) out.push(` encapsulation dot1Q ${i.vlan}`);
      out.push(i.ip ? ` ip address ${i.ip} ${prefixToMask(i.prefix!)}` : ' no ip address');
      for (const h of i.helper ?? []) out.push(` ip helper-address ${h}`);
      if (i.aclIn) out.push(` ip access-group ${i.aclIn} in`);
      if (i.aclOut) out.push(` ip access-group ${i.aclOut} out`);
      if (i.nat) out.push(` ip nat ${i.nat}`);
      if (i.cryptoMap) out.push(` crypto map ${i.cryptoMap}`);
      if (i.v6enable) out.push(' ipv6 enable');
      if (i.v6ll) out.push(` ipv6 address ${i.v6ll.toUpperCase()} link-local`);
      for (const a of i.v6 ?? []) out.push(a.eui64 ? ` ipv6 address ${net6(a.addr, 64).toUpperCase()}/${a.prefix} eui-64` : ` ipv6 address ${a.addr.toUpperCase()}/${a.prefix}`);
      if (i.ospf6) out.push(` ipv6 ospf ${i.ospf6.pid} area ${i.ospf6.area}`);
      out.push(...run6Iface(i));
    }
    if (i.channelGroup) out.push(` channel-group ${i.channelGroup.id} mode ${i.channelGroup.mode}`);
    if (i.portfast) out.push(' spanning-tree portfast');
    if (i.bpduguard) out.push(' spanning-tree bpduguard enable');
    if (i.rootGuard) out.push(' spanning-tree guard root');
    if (d.kind === 'switch') out.push(...l2secRunIface(i));
    if (i.ospfCost) out.push(` ip ospf cost ${i.ospfCost}`);
    if (i.ospfHello) out.push(` ip ospf hello-interval ${i.ospfHello}`);
    if (i.ospfDead) out.push(` ip ospf dead-interval ${i.ospfDead}`);
    if (i.standby) {
      const sb = i.standby;
      if (sb.ip) out.push(` standby ${sb.group} ip ${sb.ip}`);
      if (sb.priority !== 100) out.push(` standby ${sb.group} priority ${sb.priority}`);
      if (sb.preempt) out.push(` standby ${sb.group} preempt`);
      if (sb.track) out.push(` standby ${sb.group} track ${sb.track.iface} ${sb.track.dec}`);
    }
    if (!i.adminUp) out.push(' shutdown');
    out.push('!');
  }
  if (d.kind === 'switch') {
    for (const v of d.stp?.disabledVlans ?? []) out.push(`no spanning-tree vlan ${v}`);
    for (const [v, p] of Object.entries(d.stp?.priority ?? {})) out.push(`spanning-tree vlan ${v} priority ${p}`);
    out.push(...l2secRunGlobal(d));
  }
  if (d.crypto) {
    for (const p of d.crypto.isakmp) out.push(`crypto isakmp policy ${p.seq}`, ` encryption ${p.enc}`, ` hash ${p.hash}`, ` authentication ${p.auth}`, ` group ${p.group}`, '!');
    for (const k of d.crypto.keys) out.push(`crypto isakmp key ${k.key} address ${k.peer}`);
    for (const t of d.crypto.tsets) out.push(`crypto ipsec transform-set ${t.name} ${t.enc} ${t.hash}`);
    for (const m of d.crypto.maps) out.push(`crypto map ${m.name} ${m.seq} ipsec-isakmp`, ...(m.peer ? [` set peer ${m.peer}`] : []), ...(m.tset ? [` set transform-set ${m.tset}`] : []), ...(m.acl ? [` match address ${m.acl}`] : []), '!');
  }
  out.push(...run6Global(d));
  for (const r of d.v6routes ?? []) out.push(`ipv6 route ${r.net.toUpperCase()}/${r.prefix}${r.iface ? ' ' + r.iface : ''}${r.nextHop ? ' ' + r.nextHop.toUpperCase() : ''}`);
  if (d.ospf6) out.push(`ipv6 router ospf ${d.ospf6.pid}`, ...(d.ospf6.routerId ? [` router-id ${d.ospf6.routerId}`] : []), ...(d.ospf6.defaultOriginate ? [' default-information originate'] : []), '!');
  if (d.ospf) {
    out.push(`router ospf ${d.ospf.pid}`);
    if (d.ospf.routerId) out.push(` router-id ${d.ospf.routerId}`);
    for (const p of d.ospf.passive) out.push(` passive-interface ${p}`);
    for (const r of d.ospf.ranges) out.push(` area ${r.area} range ${r.network} ${prefixToMask(r.prefix)}`);
    for (const n of d.ospf.networks) out.push(` network ${n.ip} ${n.wildcard} area ${n.area}`);
    if (d.ospf.defaultOriginate) out.push(' default-information originate');
    out.push('!');
  }
  for (const [a, b] of d.dhcp?.excluded ?? []) out.push(`ip dhcp excluded-address ${a}${b !== a ? ' ' + b : ''}`);
  for (const p of d.dhcp?.pools ?? []) {
    out.push(`ip dhcp pool ${p.name}`);
    if (p.network) out.push(` network ${p.network} ${prefixToMask(p.prefix!)}`);
    if (p.gateway) out.push(` default-router ${p.gateway}`);
    if (p.dns) out.push(` dns-server ${p.dns}`);
    out.push('!');
  }
  if (d.dnsServer) out.push('ip dns server');
  for (const h of d.dnsRecords ?? []) out.push(`ip host ${h.name} ${h.ip}`);
  if (d.nat?.overload) out.push(`ip nat inside source list ${d.nat.overload.acl} interface ${d.nat.overload.iface} overload`);
  for (const st of d.nat?.statics ?? []) out.push(`ip nat inside source static ${st.inside} ${st.outside}`);
  for (const a of d.acls ?? []) {
    if (/^\d+$/.test(a.name)) for (const r of a.rules) out.push(`access-list ${a.name} ${fmtRule(r, a.kind)}`);
    else {
      out.push(`ip access-list ${a.kind} ${a.name}`);
      for (const r of a.rules) out.push(` ${fmtRule(r, a.kind)}`);
    }
  }
  for (const r of d.routes) out.push(`ip route ${r.network} ${prefixToMask(r.prefix)}${r.exitIface ? ' ' + r.exitIface : ''}${r.nextHop ? ' ' + r.nextHop : ''}`);
  out.push('!', 'end');
  return out.join('\n');
}

function showVlanBrief(ctx: CliCtx) {
  const d = ctx.dev;
  const lines = ['VLAN Name                             Status    Ports', '---- -------------------------------- --------- -------------------------------'];
  for (const v of d.vlans) {
    const ports = d.ifaces.filter((i) => i.mode !== 'trunk' && (i.accessVlan ?? 1) === v.id).map((i) => shortIfName(i.name));
    lines.push(`${String(v.id).padEnd(5)}${v.name.padEnd(33)}active    ${ports.join(', ')}`);
  }
  const missing = [...new Set(d.ifaces.filter((i) => i.mode !== 'trunk' && !d.vlans.some((v) => v.id === (i.accessVlan ?? 1))).map((i) => i.accessVlan))];
  if (missing.length) lines.push(`% Ports assigned to non-existent VLAN(s) ${missing.join(', ')} are inactive`);
  return lines.join('\n');
}

function showTrunk(ctx: CliCtx) {
  const trunks = ctx.dev.ifaces.filter((i) => operTrunk(ctx.topo, ctx.dev, i));
  if (!trunks.length) return '';
  const lines = ['Port        Mode         Encapsulation  Status        Native vlan'];
  for (const t of trunks) lines.push(`${shortIfName(t.name).padEnd(12)}${(t.mode === 'trunk' ? (t.nonegotiate ? 'on (nonegotiate)' : 'on') : t.dtp ?? 'on').padEnd(13)}802.1q         ${ifaceStatus(ctx.topo, ctx.dev.id, t.name).protocol === 'up' ? 'trunking' : 'not-trunking'}      ${t.nativeVlan ?? 1}`);
  for (const t of trunks) {
    const peer = linkFor(ctx.topo, ctx.dev.id, t.name);
    const far = peer && (peer.a.dev === ctx.dev.id ? peer.b : peer.a);
    const fd = far && ctx.topo.devices.find((d) => d.id === far.dev);
    const fi = fd?.kind === 'switch' ? fd.ifaces.find((i) => i.name === far!.iface) : undefined;
    if (fi?.mode === 'trunk' && (fi.nativeVlan ?? 1) !== (t.nativeVlan ?? 1)) lines.push(`%CDP-4-NATIVE_VLAN_MISMATCH: Native VLAN mismatch discovered on ${shortIfName(t.name)} (${t.nativeVlan ?? 1}), with ${fd!.hostname} ${shortIfName(fi.name)} (${fi.nativeVlan ?? 1}).`);
  }
  lines.push('', 'Port        Vlans allowed on trunk');
  for (const t of trunks) lines.push(`${shortIfName(t.name).padEnd(12)}${t.allowedVlans === 'all' || !t.allowedVlans ? '1-4094' : t.allowedVlans.join(',')}`);
  return lines.join('\n');
}

function showArp(ctx: CliCtx) {
  const d = ctx.dev;
  const own = d.ifaces.filter((i) => i.ip && i.adminUp).map((i) => `Internet  ${i.ip!.padEnd(17)}-          ${i.mac.replace(/:/g, '').replace(/(.{4})(.{4})(.{4})/, '$1.$2.$3')}  ARPA   ${i.name}`);
  const learned = d.arp.map((a) => `Internet  ${a.ip.padEnd(17)}0          ${a.mac.replace(/:/g, '').replace(/(.{4})(.{4})(.{4})/, '$1.$2.$3')}  ARPA   ${a.iface}`);
  return ['Protocol  Address          Age (min)  Hardware Addr   Type   Interface', ...own, ...learned].join('\n');
}

function iosPing(ctx: CliCtx, dst: string) {
  if (isV6(dst.split('%')[0])) return iosPing6(ctx, dst);
  if (!isValidIp(dst)) {
    const h = ctx.dev.dnsRecords?.find((r) => r.name.toLowerCase() === dst.toLowerCase());
    if (!h) return `% Unrecognized host or address, or protocol not running.`;
    dst = h.ip;
  }
  const lk = lookupRoute(ctx.topo, ctx.dev, dst);
  const hadArp = lk.ok ? ctx.dev.arp.some((a) => a.ip === lk.hop.nextHop) || lk.hop.nextHop === dst && ctx.dev.ifaces.some((i) => i.ip === dst) : false;
  const r = ping(ctx.topo, ctx.dev.id, dst);
  ctx.event = { kind: 'ping', dst, ok: r.ok, reason: r.reason, forward: r.forward, reply: r.reply };
  let marks: string;
  if (r.ok) {
    const q = pathQuality(ctx.topo, [...(r.forward.links ?? []), ...(r.reply?.links ?? [])]);
    const lost = lostProbes(5, q.loss);
    marks = [1, 2, 3, 4, 5].map((k) => ((k === 1 && !hadArp) || lost.has(k) ? '.' : '!')).join('');
  }
  else if (!lk.ok) marks = '.....';
  else marks = r.forward.ok ? '.....' : r.forward.lastDeviceId !== ctx.dev.id ? 'U.U.U' : '.....';
  const succ = (marks.match(/!/g) ?? []).length;
  return ['Type escape sequence to abort.', `Sending 5, 100-byte ICMP Echos to ${dst}, timeout is 2 seconds:`, marks, `Success rate is ${succ * 20} percent (${succ}/5)${succ ? ', round-trip min/avg/max = 1/1/2 ms' : ''}`].join('\n');
}

function iosTrace(ctx: CliCtx, dst: string) {
  if (isV6(dst)) return iosTrace6(ctx, dst);
  if (!isValidIp(dst)) return '% Unrecognized host or address.';
  const r = traceroute(ctx.topo, ctx.dev.id, dst);
  ctx.event = { kind: 'traceroute', dst, ok: !!r.hops.at(-1)?.reached, reason: r.reason };
  return ['Type escape sequence to abort.', `Tracing the route to ${dst}`, '', ...r.hops.map((h) => `  ${h.ttl} ${h.ip ? h.ip + ' 1 msec 1 msec 1 msec' : '*  *  *'}`)].join('\n');
}

const PATTERNS: Pat[] = [
  ...L2SEC_PATTERNS,
  ...IOS6_PATTERNS,
  // ---- exec / priv ----
  { p: 'enable', modes: ['exec'], run: (c) => ((c.session.mode = 'priv'), '') },
  { p: 'disable', modes: ['priv'], run: (c) => ((c.session.mode = 'exec'), '') },
  { p: 'configure terminal', modes: PRIV, run: (c) => ((c.session.mode = 'config'), 'Enter configuration commands, one per line.  End with CNTL/Z.') },
  { p: 'show ip interface brief', modes: EXEC, run: showIpIntBrief },
  { p: 'show ip route', modes: EXEC, run: showIpRoute },
  { p: 'show running-config', modes: PRIV, run: showRun },
  { p: 'show vlan brief', modes: EXEC, kinds: ['switch'], run: showVlanBrief },
  { p: 'show interfaces trunk', modes: EXEC, kinds: ['switch'], run: showTrunk },
  { p: 'show ip arp', modes: EXEC, kinds: ['router'], run: showArp },
  { p: 'show arp', modes: EXEC, kinds: ['router'], run: showArp },
  { p: 'show version', modes: EXEC, run: (c) => `Simulated ${c.dev.kind === 'router' ? 'router (IOS/FRR-style CLI)' : 'L2 switch (IOS-style CLI)'} – Cyber Training Academy network engine\n${c.dev.hostname} uptime is simulated\nThis is NOT a real network operating system.` },
  { p: 'clear arp-cache', modes: PRIV, kinds: ['router'], changes: true, run: (c) => ((c.dev.arp = []), '') },
  { p: 'copy running-config startup-config', modes: PRIV, run: () => 'Destination filename [startup-config]? \nBuilding configuration...\n[OK]  (simulator note: all configuration is saved automatically)' },
  { p: 'write memory', modes: PRIV, run: () => 'Building configuration...\n[OK]  (simulator note: all configuration is saved automatically)' },
  { p: 'ping <ip>', modes: EXEC, run: (c, [ip]) => iosPing(c, ip) },
  { p: 'traceroute <ip>', modes: EXEC, run: (c, [ip]) => iosTrace(c, ip) },
  { p: 'exit', modes: EXEC, run: (c) => ((c.session.mode = 'exec'), '(session remains open in the simulator)') },
  // ---- global config ----
  { p: 'hostname <word>', modes: ['config'], changes: true, run: (c, [n]) => (/^[A-Za-z][\w-]{0,62}$/.test(n) ? ((c.dev.hostname = n), '') : '% Invalid hostname') },
  { p: 'interface <rest>', modes: ['config', 'if', 'vlan'], run: (c, [r]) => enterInterface(c, r) },
  { p: 'ip route <rest>', modes: ['config'], kinds: ['router'], run: (c, [r]) => routeCmd(c, r.split(/\s+/), false) },
  { p: 'no ip route <rest>', modes: ['config'], kinds: ['router'], run: (c, [r]) => routeCmd(c, r.split(/\s+/), true) },
  { p: 'ip routing', modes: ['config'], kinds: ['router'], run: () => '' },
  { p: 'vlan <num>', modes: ['config', 'vlan'], kinds: ['switch'], changes: true, run: (c, [n]) => {
      const id = Number(n);
      if (!Number.isInteger(id) || id < 1 || id > 4094) return '% Invalid VLAN id (1-4094)';
      ensureVlan(c, id);
      c.session.mode = 'vlan';
      c.session.vlanId = id;
      return '';
    } },
  { p: 'no vlan <num>', modes: ['config'], kinds: ['switch'], changes: true, run: (c, [n]) => {
      const id = Number(n);
      if (id === 1) return '%Default VLAN 1 may not be deleted.';
      c.dev.vlans = c.dev.vlans.filter((v) => v.id !== id);
      return '';
    } },
  { p: 'name <word>', modes: ['vlan'], kinds: ['switch'], changes: true, run: (c, [n]) => {
      const v = c.dev.vlans.find((x) => x.id === c.session.vlanId)!;
      v.name = n;
      return '';
    } },
  { p: 'exit', modes: ['config'], run: (c) => ((c.session.mode = 'priv'), '') },
  { p: 'exit', modes: ['if', 'vlan', 'acl', 'dhcp', 'router', 'isakmp', 'tset', 'cmap', 'ospf6', 'acl6', 'dhcp6'], run: (c) => ((c.session.mode = 'config'), (c.session.iface = undefined), '') },
  { p: 'end', modes: CONF, run: (c) => ((c.session.mode = 'priv'), (c.session.iface = undefined), '') },
  { p: 'do <rest>', modes: CONF, run: (c, [r]) => {
      const saved = c.session.mode;
      c.session.mode = 'priv';
      const out = dispatch(c, r);
      if (c.session.mode === 'priv') c.session.mode = saved;
      return out;
    } },
  // ---- interface config ----
  { p: 'ip address <ip> <mask>', modes: ['if'], kinds: ['router'], changes: true, run: (c, ps) => setAddr(c, ps) },
  { p: 'ip address <cidr>', modes: ['if'], kinds: ['router'], changes: true, run: (c, ps) => setAddr(c, ps) },
  { p: 'no ip address', modes: ['if'], kinds: ['router'], changes: true, run: (c) => {
      const i = curIf(c);
      delete i.ip;
      delete i.prefix;
      return '';
    } },
  { p: 'shutdown', modes: ['if'], changes: true, run: (c) => {
      const i = curIf(c);
      const was = i.adminUp;
      i.adminUp = false;
      return was ? `%LINK-5-CHANGED: Interface ${i.name}, changed state to administratively down` : '';
    } },
  { p: 'no shutdown', modes: ['if'], changes: true, run: (c) => {
      const i = curIf(c);
      const was = i.adminUp;
      i.adminUp = true;
      if (was) return '';
      const up = ifaceStatus(c.topo, c.dev.id, i.name).protocol === 'up';
      return up ? `%LINK-3-UPDOWN: Interface ${i.name}, changed state to up\n%LINEPROTO-5-UPDOWN: Line protocol on Interface ${i.name}, changed state to up` : `%LINK-3-UPDOWN: Interface ${i.name}, changed state to down${linkFor(c.topo, c.dev.id, i.name) ? '' : '   (no cable connected)'}`;
    } },
  { p: 'description <rest>', modes: ['if'], changes: true, run: (c, [r]) => ((curIf(c).description = r), '') },
  { p: 'switchport mode access', modes: ['if'], kinds: ['switch'], changes: true, run: (c) => ((curIf(c).mode = 'access'), delete curIf(c).dtp, '') },
  { p: 'switchport mode trunk', modes: ['if'], kinds: ['switch'], changes: true, run: (c) => ((curIf(c).mode = 'trunk'), delete curIf(c).dtp, '') },
  { p: 'switchport access vlan <num>', modes: ['if'], kinds: ['switch'], changes: true, run: (c, [n]) => {
      const id = Number(n);
      if (!Number.isInteger(id) || id < 1 || id > 4094) return '% Invalid VLAN id';
      curIf(c).accessVlan = id;
      return ensureVlan(c, id) ? `% Access VLAN does not exist. Creating vlan ${id}` : '';
    } },
  { p: 'switchport trunk allowed vlan <rest>', modes: ['if'], kinds: ['switch'], changes: true, run: (c, [r]) => {
      const i = curIf(c);
      const toks = r.split(/\s+/);
      if (toks[0] === 'all') return ((i.allowedVlans = 'all'), '');
      const op = ['add', 'remove', 'except'].includes(toks[0]) ? toks[0] : 'set';
      const list = parseVlanList(op === 'set' ? toks[0] : toks[1] ?? '');
      if (!list) return "% Invalid input detected at '^' marker.";
      const cur = i.allowedVlans === 'all' || !i.allowedVlans ? Array.from({ length: 4094 }, (_, k) => k + 1) : i.allowedVlans;
      let next: number[] = op === 'set' ? list : op === 'add' ? [...new Set([...cur, ...list])] : op === 'remove' ? cur.filter((v) => !list.includes(v)) : Array.from({ length: 4094 }, (_, k) => k + 1).filter((v) => !list.includes(v));
      next.sort((a, b) => a - b);
      i.allowedVlans = next.length === 4094 ? 'all' : next;
      return '';
    } },
  // ---- Phase 2: sub-interfaces, ACLs, NAT, DHCP, DNS ----
  { p: 'no interface <rest>', modes: ['config'], kinds: ['router'], changes: true, run: (c, [r]) => {
      const n = resolveIfaceName(c.dev, r) ?? c.dev.ifaces.find((i) => i.parent && shortIfName(i.name).toLowerCase() === r.replace(/\s+/g, '').toLowerCase())?.name;
      const i = n ? getIface(c.dev, n) : undefined;
      if (!i?.parent) return '% Only sub-interfaces can be removed';
      c.dev.ifaces = c.dev.ifaces.filter((x) => x !== i);
      return '';
    } },
  { p: 'encapsulation dot1q <num>', modes: ['if'], kinds: ['router'], changes: true, run: (c, [n]) => {
      const i = curIf(c);
      if (!i.parent) return '% Configuring IEEE 802.1Q encapsulation on the main interface is not supported – use a sub-interface (e.g. interface g0/0.10)';
      const v = Number(n);
      if (!Number.isInteger(v) || v < 1 || v > 4094) return '% Invalid VLAN id';
      if (c.dev.ifaces.some((x) => x !== i && x.parent === i.parent && x.vlan === v)) return `% Configuration of multiple subinterfaces of the same main interface with the same VID (${v}) is not permitted`;
      i.vlan = v;
      return '';
    } },
  { p: 'ip access-group <word> <word>', modes: ['if'], kinds: ['router'], changes: true, run: (c, [n, dir]) => {
      if (dir !== 'in' && dir !== 'out') return "% Invalid input detected at '^' marker. (in | out)";
      curIf(c)[dir === 'in' ? 'aclIn' : 'aclOut'] = n;
      return c.dev.acls?.some((a) => a.name === n) ? '' : `(note: ACL ${n} does not exist yet – an undefined ACL permits everything)`;
    } },
  { p: 'no ip access-group <word> <word>', modes: ['if'], kinds: ['router'], changes: true, run: (c, [, dir]) => {
      delete curIf(c)[dir === 'out' ? 'aclOut' : 'aclIn'];
      return '';
    } },
  { p: 'ip nat inside', modes: ['if'], kinds: ['router'], changes: true, run: (c) => ((curIf(c).nat = 'inside'), '') },
  { p: 'ip nat outside', modes: ['if'], kinds: ['router'], changes: true, run: (c) => ((curIf(c).nat = 'outside'), '') },
  { p: 'no ip nat <word>', modes: ['if'], kinds: ['router'], changes: true, run: (c) => (delete curIf(c).nat, '') },
  { p: 'ip helper-address <ip>', modes: ['if'], kinds: ['router'], changes: true, run: (c, [ip]) => {
      if (!isValidIp(ip)) return '% Invalid address';
      const i = curIf(c);
      i.helper = [...new Set([...(i.helper ?? []), ip])];
      return '';
    } },
  { p: 'no ip helper-address <ip>', modes: ['if'], kinds: ['router'], changes: true, run: (c, [ip]) => ((curIf(c).helper = (curIf(c).helper ?? []).filter((h) => h !== ip)), '') },
  { p: 'access-list <num> <rest>', modes: ['config'], kinds: ['router'], changes: true, run: (c, [n, r]) => {
      const num = Number(n);
      const kind = num >= 1 && num <= 99 ? 'standard' : num >= 100 && num <= 199 ? 'extended' : null;
      if (!kind) return '% Invalid access list number (1-99 standard, 100-199 extended)';
      const toks = r.split(/\s+/);
      const acl = ensureAcl(c, n, kind);
      if (toks[0] === 'remark') return (acl.rules.push({ action: 'permit', proto: 'ip', src: { any: true }, remark: toks.slice(1).join(' ') }), '');
      if (toks[0] !== 'permit' && toks[0] !== 'deny') return "% Invalid input detected at '^' marker. (permit | deny | remark)";
      const rule = parseAce(toks[0], kind, toks.slice(1));
      if (typeof rule === 'string') return rule;
      acl.rules.push(rule);
      return '';
    } },
  { p: 'no access-list <num>', modes: ['config'], kinds: ['router'], changes: true, run: (c, [n]) => ((c.dev.acls = (c.dev.acls ?? []).filter((a) => a.name !== n)), '') },
  { p: 'ip access-list <word> <word>', modes: ['config', 'acl'], kinds: ['router'], changes: true, run: (c, [kind, name]) => {
      if (kind !== 'standard' && kind !== 'extended') return "% Invalid input detected at '^' marker. (standard | extended)";
      const existing = c.dev.acls?.find((a) => a.name === name);
      if (existing && existing.kind !== kind) return `% ${name} already exists as a ${existing.kind} access list`;
      ensureAcl(c, name, kind);
      c.session.mode = 'acl';
      c.session.acl = name;
      return '';
    } },
  { p: 'no ip access-list <word> <word>', modes: ['config'], kinds: ['router'], changes: true, run: (c, [, name]) => ((c.dev.acls = (c.dev.acls ?? []).filter((a) => a.name !== name)), '') },
  { p: 'permit <rest>', modes: ['acl'], kinds: ['router'], changes: true, run: (c, [r]) => aclMode(c, 'permit', r) },
  { p: 'deny <rest>', modes: ['acl'], kinds: ['router'], changes: true, run: (c, [r]) => aclMode(c, 'deny', r) },
  { p: '<num> permit <rest>', modes: ['acl'], kinds: ['router'], changes: true, run: (c, [n, r]) => aclMode(c, 'permit', r, Number(n)) },
  { p: '<num> deny <rest>', modes: ['acl'], kinds: ['router'], changes: true, run: (c, [n, r]) => aclMode(c, 'deny', r, Number(n)) },
  { p: 'remark <rest>', modes: ['acl'], kinds: ['router'], changes: true, run: (c, [r]) => (c.dev.acls!.find((a) => a.name === c.session.acl)!.rules.push({ action: 'permit', proto: 'ip', src: { any: true }, remark: r }), '') },
  { p: 'no <num>', modes: ['acl'], kinds: ['router'], changes: true, run: (c, [n]) => {
      const acl = c.dev.acls!.find((a) => a.name === c.session.acl)!;
      const real = acl.rules.filter((r) => !r.remark);
      const idx = Number(n) / 10 - 1;
      if (!Number.isInteger(idx) || !real[idx]) return '% Sequence number not found (use show access-lists)';
      acl.rules = acl.rules.filter((r) => r !== real[idx]);
      return '';
    } },
  { p: 'ip nat inside source list <word> interface <word> overload', modes: ['config'], kinds: ['router'], changes: true, run: (c, [acl, ifr]) => {
      const ifn = resolveIfaceName(c.dev, ifr);
      if (!ifn) return '% Invalid interface';
      ensureNat(c).overload = { acl, iface: ifn };
      return '';
    } },
  { p: 'no ip nat inside source list <rest>', modes: ['config'], kinds: ['router'], changes: true, run: (c) => (delete ensureNat(c).overload, '') },
  { p: 'ip nat inside source static <ip> <ip>', modes: ['config'], kinds: ['router'], changes: true, run: (c, [a, b]) => {
      if (!isValidIp(a) || !isValidIp(b)) return '% Invalid address';
      const n = ensureNat(c);
      n.statics = [...n.statics.filter((s) => s.inside !== a && s.outside !== b), { inside: a, outside: b }];
      return '';
    } },
  { p: 'no ip nat inside source static <ip> <ip>', modes: ['config'], kinds: ['router'], changes: true, run: (c, [a]) => ((ensureNat(c).statics = ensureNat(c).statics.filter((s) => s.inside !== a)), '') },
  { p: 'ip dhcp pool <word>', modes: ['config', 'dhcp'], kinds: ['router'], changes: true, run: (c, [name]) => {
      const d = ensureDhcp(c);
      if (!d.pools.some((p) => p.name === name)) d.pools.push({ name });
      c.session.mode = 'dhcp';
      c.session.pool = name;
      return '';
    } },
  { p: 'no ip dhcp pool <word>', modes: ['config'], kinds: ['router'], changes: true, run: (c, [name]) => ((ensureDhcp(c).pools = ensureDhcp(c).pools.filter((p) => p.name !== name)), '') },
  { p: 'network <ip> <mask>', modes: ['dhcp'], kinds: ['router'], changes: true, run: (c, ps) => poolNet(c, ps) },
  { p: 'network <cidr>', modes: ['dhcp'], kinds: ['router'], changes: true, run: (c, ps) => poolNet(c, ps) },
  { p: 'default-router <ip>', modes: ['dhcp'], kinds: ['router'], changes: true, run: (c, [ip]) => (isValidIp(ip) ? ((pool(c).gateway = ip), '') : '% Invalid address') },
  { p: 'dns-server <ip>', modes: ['dhcp'], kinds: ['router'], changes: true, run: (c, [ip]) => (isValidIp(ip) ? ((pool(c).dns = ip), '') : '% Invalid address') },
  { p: 'ip dhcp excluded-address <ip>', modes: ['config'], kinds: ['router'], changes: true, run: (c, [a]) => excl(c, a, a) },
  { p: 'ip dhcp excluded-address <ip> <ip>', modes: ['config'], kinds: ['router'], changes: true, run: (c, [a, b]) => excl(c, a, b) },
  { p: 'no ip dhcp excluded-address <rest>', modes: ['config'], kinds: ['router'], changes: true, run: (c, [r]) => ((ensureDhcp(c).excluded = ensureDhcp(c).excluded.filter(([a]) => a !== r.split(/\s+/)[0])), '') },
  { p: 'clear ip dhcp binding <word>', modes: ['priv'], kinds: ['router'], changes: true, run: (c, [w]) => ((ensureDhcp(c).leases = w === '*' ? [] : ensureDhcp(c).leases.filter((l) => l.ip !== w)), '') },
  { p: 'ip dns server', modes: ['config'], kinds: ['router'], changes: true, run: (c) => ((c.dev.dnsServer = true), '') },
  { p: 'no ip dns server', modes: ['config'], kinds: ['router'], changes: true, run: (c) => ((c.dev.dnsServer = false), '') },
  { p: 'ip host <word> <ip>', modes: ['config'], kinds: ['router'], changes: true, run: (c, [n, ip]) => {
      if (!isValidIp(ip)) return '% Invalid address';
      c.dev.dnsRecords = [...(c.dev.dnsRecords ?? []).filter((r) => r.name.toLowerCase() !== n.toLowerCase()), { name: n, ip }];
      return '';
    } },
  { p: 'no ip host <word>', modes: ['config'], kinds: ['router'], changes: true, run: (c, [n]) => ((c.dev.dnsRecords = (c.dev.dnsRecords ?? []).filter((r) => r.name.toLowerCase() !== n.toLowerCase())), '') },
  { p: 'ip domain-lookup', modes: ['config'], kinds: ['router'], run: () => '' },
  { p: 'show access-lists', modes: EXEC, kinds: ['router'], run: showAcls },
  { p: 'show ip access-lists', modes: EXEC, kinds: ['router'], run: showAcls },
  { p: 'show ip nat translations', modes: EXEC, kinds: ['router'], run: (c) => ['Pro  Inside global      Inside local       Outside local      Outside global', ...(c.dev.nat?.statics ?? []).map((s) => `---  ${s.outside.padEnd(18)} ${s.inside.padEnd(18)} ---                ---`), ...(c.dev.nat?.translations ?? []).map((t) => `${t.proto.padEnd(4)} ${t.outside.padEnd(18)} ${t.inside.padEnd(18)} ${t.peer.padEnd(18)} ${t.peer}`)].join('\n') },
  { p: 'clear ip nat translation <word>', modes: ['priv'], kinds: ['router'], changes: true, run: (c) => (c.dev.nat && (c.dev.nat.translations = []), '') },
  { p: 'show ip dhcp binding', modes: EXEC, kinds: ['router'], run: (c) => ['IP address       Client-ID/Hardware address  Lease expiration   Type', ...(c.dev.dhcp?.leases ?? []).map((l) => `${l.ip.padEnd(17)}${('01' + l.mac.replace(/:/g, '')).replace(/(.{4})/g, '$1.').replace(/\.$/, '').padEnd(28)}Infinite           Automatic`)].join('\n') },
  { p: 'show ip dhcp pool', modes: EXEC, kinds: ['router'], run: (c) => (c.dev.dhcp?.pools ?? []).map((p) => `Pool ${p.name} :\n Network            : ${p.network ?? '(not set)'}${p.prefix !== undefined ? '/' + p.prefix : ''}\n Default router     : ${p.gateway ?? '(not set)'}\n DNS server         : ${p.dns ?? '(not set)'}\n Leased addresses   : ${(c.dev.dhcp?.leases ?? []).filter((l) => l.pool === p.name).length}`).join('\n\n') || '(no DHCP pools configured)' },
  { p: 'show hosts', modes: EXEC, kinds: ['router'], run: (c) => [`Name lookup view: Global   DNS server: ${c.dev.dnsServer ? 'enabled' : 'disabled'}`, 'Host                      Port  Flags      Age Type   Address(es)', ...(c.dev.dnsRecords ?? []).map((r) => `${r.name.padEnd(26)}None  (perm, OK)  0   IP     ${r.ip}`)].join('\n') },
  // ---- Part B: OSPF ----
  { p: 'router ospf <num>', modes: ['config', 'router'], kinds: ['router'], changes: true, run: (c, [n]) => {
      const pid = Number(n);
      if (!Number.isInteger(pid) || pid < 1 || pid > 65535) return '% Invalid process id';
      if (c.dev.ospf && c.dev.ospf.pid !== pid) return `% Only one OSPF process is simulated (process ${c.dev.ospf.pid} exists)`;
      c.dev.ospf ??= { pid, networks: [], passive: [], ranges: [] };
      c.session.mode = 'router';
      return '';
    } },
  { p: 'no router ospf <num>', modes: ['config'], kinds: ['router'], changes: true, run: (c) => (delete c.dev.ospf, '') },
  { p: 'network <rest>', modes: ['router'], kinds: ['router'], changes: true, run: (c, [r]) => {
      const n = parseOspfNetwork(r.split(/\s+/));
      if (typeof n === 'string') return n;
      const o = c.dev.ospf!;
      o.networks = [...o.networks.filter((x) => !(x.ip === n.ip && x.wildcard === n.wildcard)), n];
      return '';
    } },
  { p: 'no network <rest>', modes: ['router'], kinds: ['router'], changes: true, run: (c, [r]) => {
      const n = parseOspfNetwork(r.split(/\s+/));
      if (typeof n === 'string') return n;
      const o = c.dev.ospf!;
      const before = o.networks.length;
      o.networks = o.networks.filter((x) => !(x.ip === n.ip && x.wildcard === n.wildcard && x.area === n.area));
      return before === o.networks.length ? '% Network statement not found' : '';
    } },
  { p: 'router-id <ip>', modes: ['router'], kinds: ['router'], changes: true, run: (c, [ip]) => (isValidIp(ip) ? ((c.dev.ospf!.routerId = ip), '% OSPF: Reload or use "clear ip ospf process" command, for this to take effect\n(simulator: takes effect immediately)') : '% Invalid router-id') },
  { p: 'no router-id', modes: ['router'], kinds: ['router'], changes: true, run: (c) => (delete c.dev.ospf!.routerId, '') },
  { p: 'passive-interface <rest>', modes: ['router'], kinds: ['router'], changes: true, run: (c, [r]) => {
      const n = resolveIfaceName(c.dev, r);
      if (!n) return '% Invalid interface';
      c.dev.ospf!.passive = [...new Set([...c.dev.ospf!.passive, n])];
      return '';
    } },
  { p: 'no passive-interface <rest>', modes: ['router'], kinds: ['router'], changes: true, run: (c, [r]) => {
      const n = resolveIfaceName(c.dev, r);
      c.dev.ospf!.passive = c.dev.ospf!.passive.filter((x) => x !== n);
      return '';
    } },
  { p: 'area <num> range <rest>', modes: ['router'], kinds: ['router'], changes: true, run: (c, [a, r]) => {
      const x = parseAddr(r.split(/\s+/));
      if (typeof x === 'string') return x;
      if (networkAddr(x.ip, x.prefix) !== x.ip) return '% Invalid range – use the summary network address';
      const o = c.dev.ospf!;
      o.ranges = [...o.ranges.filter((y) => !(y.area === Number(a) && y.network === x.ip)), { area: Number(a), network: x.ip, prefix: x.prefix }];
      return '';
    } },
  { p: 'no area <num> range <rest>', modes: ['router'], kinds: ['router'], changes: true, run: (c, [a, r]) => ((c.dev.ospf!.ranges = c.dev.ospf!.ranges.filter((y) => !(y.area === Number(a) && y.network === r.split(/\s+|\//)[0]))), '') },
  { p: 'default-information originate', modes: ['router'], kinds: ['router'], changes: true, run: (c) => ((c.dev.ospf!.defaultOriginate = true), '') },
  { p: 'no default-information originate', modes: ['router'], kinds: ['router'], changes: true, run: (c) => ((c.dev.ospf!.defaultOriginate = false), '') },
  { p: 'ip ospf cost <num>', modes: ['if'], kinds: ['router'], changes: true, run: (c, [n]) => ((curIf(c).ospfCost = Math.max(1, Number(n))), '') },
  { p: 'no ip ospf cost', modes: ['if'], kinds: ['router'], changes: true, run: (c) => (delete curIf(c).ospfCost, '') },
  { p: 'ip ospf hello-interval <num>', modes: ['if'], kinds: ['router'], changes: true, run: (c, [n]) => ((curIf(c).ospfHello = Math.max(1, Number(n))), '') },
  { p: 'no ip ospf hello-interval', modes: ['if'], kinds: ['router'], changes: true, run: (c) => (delete curIf(c).ospfHello, '') },
  { p: 'ip ospf dead-interval <num>', modes: ['if'], kinds: ['router'], changes: true, run: (c, [n]) => ((curIf(c).ospfDead = Math.max(1, Number(n))), '') },
  { p: 'no ip ospf dead-interval', modes: ['if'], kinds: ['router'], changes: true, run: (c) => (delete curIf(c).ospfDead, '') },
  { p: 'show ip ospf neighbor', modes: EXEC, kinds: ['router'], run: (c) => {
      const st = ospfState(c.topo);
      const n = st.neighbors[c.dev.id] ?? [];
      return ['Neighbor ID     Pri   State           Dead Time   Address         Interface', ...n.map((x) => `${x.rid.padEnd(16)}1     FULL/${x.role.padEnd(9)} 00:00:3${(x.rid.length % 9)}    ${x.ip.padEnd(16)}${x.iface}`)].join('\n');
    } },
  { p: 'show ip ospf interface brief', modes: EXEC, kinds: ['router'], run: (c) => {
      const st = ospfState(c.topo);
      const ifs = st.ifs[c.dev.id] ?? [];
      return ['Interface    PID   Area            IP Address/Mask    Cost  State Nbrs F/C', ...ifs.map((i) => `${shortIfName(i.iface).padEnd(13)}${String(c.dev.ospf!.pid).padEnd(6)}${String(i.area).padEnd(16)}${(i.ip + '/' + i.prefix).padEnd(19)}${String(i.cost).padEnd(6)}${(i.passive ? 'P2P' : (st.neighbors[c.dev.id] ?? []).some((n) => n.iface === i.iface) ? 'DR' : 'WAIT').padEnd(6)}${(st.neighbors[c.dev.id] ?? []).filter((n) => n.iface === i.iface).length}/${(st.neighbors[c.dev.id] ?? []).filter((n) => n.iface === i.iface).length}`)].join('\n') + (c.dev.ospf?.passive.length ? `\n(passive: ${c.dev.ospf.passive.map(shortIfName).join(', ')} – no hellos sent)` : '');
    } },
  { p: 'show ip ospf', modes: EXEC, kinds: ['router'], run: (c) => (c.dev.ospf ? ` Routing Process "ospf ${c.dev.ospf.pid}" with ID ${ospfState(c.topo).rid[c.dev.id]}\n Areas: ${[...new Set((ospfState(c.topo).ifs[c.dev.id] ?? []).map((i) => i.area))].join(', ') || 'none active'}\n Summary ranges: ${c.dev.ospf.ranges.map((r) => `area ${r.area} ${r.network}/${r.prefix}`).join(', ') || 'none'}` : '% OSPF not enabled') },
  { p: 'show ip protocols', modes: EXEC, kinds: ['router'], run: (c) => (c.dev.ospf ? `Routing Protocol is "ospf ${c.dev.ospf.pid}"\n  Router ID ${ospfState(c.topo).rid[c.dev.id]}\n  Routing for Networks:\n${c.dev.ospf.networks.map((n) => `    ${n.ip} ${n.wildcard} area ${n.area}`).join('\n')}\n  Passive Interface(s):\n${c.dev.ospf.passive.map((p) => '    ' + p).join('\n')}\n  Distance: (default is 110)` : '*** IP Routing is NSF aware ***\n(no dynamic routing protocol configured)') },
  { p: 'debug ip ospf <word>', modes: ['priv'], kinds: ['router'], run: (c) => {
      const p = ospfState(c.topo).problems[c.dev.id] ?? [];
      return `OSPF adjacency events debugging is on\n${p.length ? p.map((x) => '*' + x).join('\n') : '(no adjacency problems detected on this router)'}\n(simulator: shows current hello mismatches once; real IOS streams them every hello interval)`;
    } },
  { p: 'undebug all', modes: ['priv'], run: () => 'All possible debugging has been turned off' },
  // ---- Part B: HSRP ----
  { p: 'standby <num> ip <ip>', modes: ['if'], kinds: ['router'], changes: true, run: (c, [g, ip]) => {
      if (!isValidIp(ip)) return '% Invalid address';
      const i = curIf(c);
      if (!i.ip || !inSubnet(ip, i.ip, i.prefix!)) return '% Virtual IP must be in the interface subnet (configure ip address first)';
      i.standby = { ...(i.standby ?? { priority: 100, preempt: false }), group: Number(g), ip };
      return `%HSRP-5-STATECHANGE: ${i.name} Grp ${g} state Speak -> ${'Standby'}\n(simulator: roles are recalculated immediately)`;
    } },
  { p: 'standby <num> priority <num>', modes: ['if'], kinds: ['router'], changes: true, run: (c, [g, p]) => {
      const i = curIf(c);
      i.standby = { ...(i.standby ?? { preempt: false }), group: Number(g), priority: Math.min(255, Math.max(0, Number(p))) };
      return '';
    } },
  { p: 'standby <num> preempt', modes: ['if'], kinds: ['router'], changes: true, run: (c, [g]) => {
      const i = curIf(c);
      i.standby = { ...(i.standby ?? { priority: 100 }), group: Number(g), preempt: true };
      return '';
    } },
  { p: 'no standby <num> preempt', modes: ['if'], kinds: ['router'], changes: true, run: (c) => (curIf(c).standby && (curIf(c).standby!.preempt = false), '') },
  { p: 'standby <num> track <word>', modes: ['if'], kinds: ['router'], changes: true, run: (c, [g, w]) => trackCmd(c, g, w, '10') },
  { p: 'standby <num> track <word> <num>', modes: ['if'], kinds: ['router'], changes: true, run: (c, [g, w, d]) => trackCmd(c, g, w, d) },
  { p: 'no standby <num>', modes: ['if'], kinds: ['router'], changes: true, run: (c) => (delete curIf(c).standby, '') },
  { p: 'show standby brief', modes: EXEC, kinds: ['router'], run: showStandby },
  { p: 'show standby', modes: EXEC, kinds: ['router'], run: showStandby },
  // ---- Part B: spanning tree / EtherChannel (switches) ----
  { p: 'spanning-tree vlan <word> priority <num>', modes: ['config'], kinds: ['switch'], changes: true, run: (c, [v, p]) => {
      const pr = Number(p);
      if (pr % 4096 !== 0 || pr < 0 || pr > 61440) return '% Bridge Priority must be in increments of 4096.\n% Allowed values are: 0 4096 8192 12288 16384 20480 24576 28672 32768 36864 40960 45056 49152 53248 57344 61440';
      for (const vid of vlanArg(v)) (c.dev.stp ??= { disabledVlans: [], priority: {} }).priority[String(vid)] = pr;
      return '';
    } },
  { p: 'spanning-tree vlan <word> root <word>', modes: ['config'], kinds: ['switch'], changes: true, run: (c, [v, w]) => {
      if (w !== 'primary' && w !== 'secondary') return "% Invalid input detected at '^' marker. (primary | secondary)";
      for (const vid of vlanArg(v)) (c.dev.stp ??= { disabledVlans: [], priority: {} }).priority[String(vid)] = w === 'primary' ? 24576 : 28672;
      return '';
    } },
  { p: 'no spanning-tree vlan <word>', modes: ['config'], kinds: ['switch'], changes: true, run: (c, [v]) => {
      const s = (c.dev.stp ??= { disabledVlans: [], priority: {} });
      s.disabledVlans = [...new Set([...s.disabledVlans, ...vlanArg(v)])];
      return '';
    } },
  { p: 'spanning-tree vlan <word>', modes: ['config'], kinds: ['switch'], changes: true, run: (c, [v]) => {
      const s = (c.dev.stp ??= { disabledVlans: [], priority: {} });
      s.disabledVlans = s.disabledVlans.filter((x) => !vlanArg(v).includes(x));
      return '';
    } },
  { p: 'spanning-tree mode <word>', modes: ['config'], kinds: ['switch'], run: () => '(simulator: per-VLAN rapid spanning tree is always used)' },
  { p: 'spanning-tree portfast', modes: ['if'], kinds: ['switch'], changes: true, run: (c) => ((curIf(c).portfast = true), '%Warning: portfast should only be enabled on ports connected to a single host.') },
  { p: 'no spanning-tree portfast', modes: ['if'], kinds: ['switch'], changes: true, run: (c) => (delete curIf(c).portfast, '') },
  { p: 'spanning-tree bpduguard enable', modes: ['if'], kinds: ['switch'], changes: true, run: (c) => ((curIf(c).bpduguard = true), '') },
  { p: 'no spanning-tree bpduguard', modes: ['if'], kinds: ['switch'], changes: true, run: (c) => (delete curIf(c).bpduguard, '') },
  { p: 'no spanning-tree bpduguard enable', modes: ['if'], kinds: ['switch'], changes: true, run: (c) => (delete curIf(c).bpduguard, '') },
  { p: 'channel-group <num> mode <word>', modes: ['if'], kinds: ['switch'], changes: true, run: (c, [g, m]) => {
      if (!['active', 'passive', 'on'].includes(m)) return "% Invalid input detected at '^' marker. (active | passive | on – PAgP desirable/auto is not simulated)";
      const i = curIf(c);
      if (i.virtual) return '% Configure channel-group on physical member ports';
      i.channelGroup = { id: Number(g), mode: m as 'active' | 'passive' | 'on' };
      let po = getIface(c.dev, `Port-channel${g}`);
      if (!po) {
        po = { name: `Port-channel${g}`, mac: c.dev.ifaces[0].mac, adminUp: true, virtual: true, mode: i.mode, accessVlan: i.accessVlan, allowedVlans: i.allowedVlans };
        c.dev.ifaces.push(po);
        return `Creating a port-channel interface Port-channel ${g}`;
      }
      Object.assign(i, { mode: po.mode, accessVlan: po.accessVlan, allowedVlans: po.allowedVlans });
      return '';
    } },
  { p: 'no channel-group', modes: ['if'], kinds: ['switch'], changes: true, run: (c) => (delete curIf(c).channelGroup, '') },
  { p: 'show spanning-tree', modes: EXEC, kinds: ['switch'], run: (c) => vlansInUse(c.topo).filter((v) => c.dev.vlans.some((x) => x.id === v)).map((v) => showStp(c, v)).join('\n\n') },
  { p: 'show spanning-tree vlan <num>', modes: EXEC, kinds: ['switch'], run: (c, [v]) => showStp(c, Number(v)) },
  { p: 'show etherchannel summary', modes: EXEC, kinds: ['switch'], run: showEtherchannel },
  { p: 'show interfaces status', modes: EXEC, kinds: ['switch'], run: (c) => ['Port      Name   Status       Vlan       Duplex  Speed Type', ...c.dev.ifaces.filter((i) => !i.virtual).map((i) => `${shortIfName(i.name).padEnd(10)}       ${ifaceStatus(c.topo, c.dev.id, i.name).status === 'up' ? 'connected   ' : ifaceStatus(c.topo, c.dev.id, i.name).status === 'err-disabled' ? 'err-disabled' : i.adminUp ? 'notconnect  ' : 'disabled    '} ${(i.mode === 'trunk' ? 'trunk' : String(i.accessVlan ?? 1)).padEnd(10)} a-full  a-${i.name.startsWith('Gig') ? '1000' : '100'}`)].join('\n') },
  // ---- IPv6 ----
  { p: 'ipv6 unicast-routing', modes: ['config'], kinds: ['router'], changes: true, run: (c) => ((c.dev.v6routing = true), '') },
  { p: 'no ipv6 unicast-routing', modes: ['config'], kinds: ['router'], changes: true, run: (c) => ((c.dev.v6routing = false), '') },
  { p: 'ipv6 address <word>', modes: ['if'], kinds: ['router'], changes: true, run: (c, [a]) => v6Addr(c, a, false) },
  { p: 'ipv6 address <word> eui-64', modes: ['if'], kinds: ['router'], changes: true, run: (c, [a]) => v6Addr(c, a, true) },
  { p: 'ipv6 address <word> link-local', modes: ['if'], kinds: ['router'], changes: true, run: (c, [a]) => {
      if (!isV6(a) || !isLinkLocal(a)) return '% Link-local addresses must be in FE80::/10';
      curIf(c).v6ll = norm6(a);
      return '';
    } },
  { p: 'no ipv6 address', modes: ['if'], kinds: ['router'], changes: true, run: (c) => (delete curIf(c).v6, delete curIf(c).v6ll, '') },
  { p: 'no ipv6 address <rest>', modes: ['if'], kinds: ['router'], changes: true, run: (c, [r]) => {
      const i = curIf(c);
      const w = r.split(/\s+/);
      if (w[1] === 'link-local') return (delete i.v6ll, '');
      const pp = parsePrefix6(w[0]);
      if (!pp) return '% Invalid IPv6 prefix';
      const want = w[1] === 'eui-64' ? withEui(pp.addr, i.mac) : pp.addr;
      const n = (i.v6 ?? []).length;
      i.v6 = (i.v6 ?? []).filter((x) => !(x.addr === want && x.prefix === pp.prefix));
      return n === i.v6.length ? '% Address not found on this interface' : '';
    } },
  { p: 'ipv6 enable', modes: ['if'], kinds: ['router'], changes: true, run: (c) => ((curIf(c).v6enable = true), '') },
  { p: 'no ipv6 enable', modes: ['if'], kinds: ['router'], changes: true, run: (c) => (delete curIf(c).v6enable, '') },
  { p: 'ipv6 ospf <num> area <num>', modes: ['if'], kinds: ['router'], changes: true, run: (c, [pid, a]) => {
      if (!c.dev.v6routing) return '% IPv6 routing not enabled';
      c.dev.ospf6 ??= { pid: Number(pid) };
      curIf(c).ospf6 = { pid: Number(pid), area: Number(a) };
      return ospf6Rid(c.topo, c.dev) ? '' : '%OSPFv3-4-NORTRID: OSPFv3 process ' + pid + ' could not pick a router-id,\nplease configure manually';
    } },
  { p: 'no ipv6 ospf <num> area <num>', modes: ['if'], kinds: ['router'], changes: true, run: (c) => (delete curIf(c).ospf6, '') },
  { p: 'ipv6 router ospf <num>', modes: ['config', 'ospf6'], kinds: ['router'], changes: true, run: (c, [pid]) => {
      if (!c.dev.v6routing) return '% IPv6 routing not enabled';
      c.dev.ospf6 ??= { pid: Number(pid) };
      c.session.mode = 'ospf6';
      return '';
    } },
  { p: 'no ipv6 router ospf <num>', modes: ['config'], kinds: ['router'], changes: true, run: (c) => {
      delete c.dev.ospf6;
      for (const i of c.dev.ifaces) delete i.ospf6;
      return '';
    } },
  { p: 'default-information originate', modes: ['ospf6'], kinds: ['router'], changes: true, run: (c) => ((c.dev.ospf6!.defaultOriginate = true), (c.dev.v6routes ?? []).some((r) => r.prefix === 0) ? '' : '(note: nothing is advertised until this router has its own ::/0 route – add "always" is not simulated)') },
  { p: 'no default-information originate', modes: ['ospf6'], kinds: ['router'], changes: true, run: (c) => (delete c.dev.ospf6!.defaultOriginate, '') },
  { p: 'router-id <ip>', modes: ['ospf6'], kinds: ['router'], changes: true, run: (c, [ip]) => (isValidIp(ip) ? ((c.dev.ospf6!.routerId = ip), '') : '% Invalid router-id (an IPv4-format 32-bit number, e.g. 1.1.1.1)') },
  { p: 'ipv6 route <rest>', modes: ['config'], kinds: ['router'], changes: true, run: (c, [r]) => v6Route(c, r.split(/\s+/), false) },
  { p: 'no ipv6 route <rest>', modes: ['config'], kinds: ['router'], changes: true, run: (c, [r]) => v6Route(c, r.split(/\s+/), true) },
  { p: 'show ipv6 interface brief', modes: EXEC, kinds: ['router'], run: (c) => c.dev.ifaces.filter((i) => !i.virtual).map((i) => {
      const st = ifaceStatus(c.topo, c.dev.id, i.name);
      const as = addrs6(c.topo, c.dev, i);
      return `${i.name.padEnd(23)}[${st.status === 'up' ? 'up' : st.status}/${st.protocol}]\n${as.length ? as.map((a) => `    ${a.addr.toUpperCase()}`).join('\n') : '    unassigned'}`;
    }).join('\n') },
  { p: 'show ipv6 interface <rest>', modes: EXEC, kinds: ['router'], run: (c, [r]) => {
      const n = resolveIfaceName(c.dev, r);
      if (!n) return `% Invalid interface "${r}"`;
      const i = getIface(c.dev, n)!;
      const st = ifaceStatus(c.topo, c.dev.id, n);
      const ll = linkLocal(c.dev, i);
      if (!ll) return `${n} is ${st.status}, line protocol is ${st.protocol}\n  IPv6 is not enabled on this interface (no ipv6 address / ipv6 enable)`;
      const g = addrs6(c.topo, c.dev, i).filter((a) => a.scope === 'global');
      return [`${n} is ${st.status}, line protocol is ${st.protocol}`, `  IPv6 is enabled, link-local address is ${ll.toUpperCase()}`, '  Global unicast address(es):', ...g.map((a) => `    ${a.addr.toUpperCase()}, subnet is ${net6(a.addr, a.prefix).toUpperCase()}/${a.prefix}${a.origin === 'eui-64' ? ' [EUI]' : ''}`), '  Joined group address(es):', '    FF02::1', ...(c.dev.v6routing ? ['    FF02::2'] : []), ...(i.ospf6 ? ['    FF02::5', '    FF02::6'] : []), `    FF02::1:FF${ll.slice(-7).replace(':', '').toUpperCase().slice(-6)}`, c.dev.v6routing && g.some((a) => a.prefix === 64) ? `  ND advertised reachable time is 0 (unspecified)\n  ND RA flags: M=${i.ndManaged ? 1 : 0} (managed-config) O=${i.ndOther ? 1 : 0} (other-config)${i.ndNoAuto?.length ? ', A=0 for ' + i.ndNoAuto.join(', ') : ''}\n  ${i.ndManaged ? 'Hosts use DHCP to obtain routable addresses.' : 'Hosts use stateless autoconfig for addresses.'}${i.ndOther && !i.ndManaged ? '\n  Hosts use DHCP to obtain other configuration.' : ''}` : '  (no router advertisements sent – ipv6 unicast-routing is off or there is no /64 prefix)', ...(i.acl6In ? [`  Inbound access list ${i.acl6In}`] : []), ...(i.acl6Out ? [`  Outgoing access list ${i.acl6Out}`] : []), ...(i.dhcp6Server ? [`  DHCPv6 server: pool ${i.dhcp6Server}`] : []), ...(i.dhcp6Relay?.length ? [`  DHCPv6 relay destination(s): ${i.dhcp6Relay.join(', ').toUpperCase()}`] : [])].join('\n');
    } },
  { p: 'show ipv6 route', modes: EXEC, kinds: ['router'], run: (c) => {
      const rs = routes6(c.topo, c.dev);
      const rows = rs.sort((a, b) => (a.prefix === 0 ? -1 : b.prefix === 0 ? 1 : a.net.localeCompare(b.net))).map((r) => `${r.code.padEnd(3)} ${r.net.toUpperCase()}/${r.prefix} [${r.ad}/${r.metric}]\n     via ${r.nextHop ? r.nextHop.toUpperCase() + ', ' : ''}${r.iface}${!r.nextHop ? (r.code === 'C' ? ', directly connected' : r.code === 'L' ? ', receive' : '') : ''}`);
      return [`IPv6 Routing Table - default - ${rs.length} entries`, 'Codes: C - Connected, L - Local, S - Static, O - OSPF Intra, OE2 - OSPF ext 2', '', ...(c.dev.v6routing ? [] : ['(ipv6 unicast-routing is NOT enabled – this router will not forward IPv6 packets)', '']), ...rows].join('\n');
    } },
  { p: 'show ipv6 ospf neighbor', modes: EXEC, kinds: ['router'], run: (c) => {
      const st = ospf6State(c.topo);
      const ns = st.neighbors[c.dev.id] ?? [];
      return ['            OSPFv3 Router with ID (' + (st.rid[c.dev.id] ?? 'none') + ') (Process ID ' + (c.dev.ospf6?.pid ?? '-') + ')', '', 'Neighbor ID     Pri   State           Dead Time   Interface ID    Interface', ...ns.map((n) => `${n.rid.padEnd(16)}1     FULL/  -        00:00:35    ${String(3).padEnd(16)}${shortIfName(n.iface)}`), ...(st.problems[c.dev.id] ?? []).map((p) => '! ' + p)].join('\n');
    } },
  { p: 'show ipv6 ospf', modes: EXEC, kinds: ['router'], run: (c) => {
      const st = ospf6State(c.topo);
      if (!c.dev.ospf6) return '% OSPFv3 is not configured';
      return [` Routing Process "ospfv3 ${c.dev.ospf6.pid}" with ID ${st.rid[c.dev.id] ?? '(none)'}`, ` Interfaces: ${c.dev.ifaces.filter((i) => i.ospf6).map((i) => `${shortIfName(i.name)} (area ${i.ospf6!.area})`).join(', ') || '(none)'}`, ...(st.problems[c.dev.id] ?? []).map((p) => ' ! ' + p)].join('\n');
    } },
  { p: 'show ipv6 neighbors', modes: EXEC, kinds: ['router'], run: (c) => {
      const rows: string[] = [];
      for (const i of c.dev.ifaces) {
        if (!linkLocal(c.dev, i) || !operUp(c.topo, c.dev.id, i.name)) continue;
        for (const e of broadcastDomain(c.topo, c.dev.id, i.name)) {
          const od = c.topo.devices.find((d) => d.id === e.dev)!;
          const oi = getIface(od, e.iface)!;
          for (const a of addrs6(c.topo, od, oi)) rows.push(`${a.addr.toUpperCase().padEnd(40)}0 ${macDots(oi.mac)}  REACH ${shortIfName(i.name)}`);
        }
      }
      return ['IPv6 Address                              Age Link-layer Addr State Interface', ...rows].join('\n');
    } },
  { p: 'ping ipv6 <word>', modes: EXEC, run: (c, [a]) => iosPing6(c, a) },
  // ---- IPsec site-to-site VPN ----
  { p: 'crypto isakmp policy <num>', modes: ['config', 'isakmp'], kinds: ['router'], changes: true, run: (c, [n]) => {
      const cc = ensureCrypto(c.dev);
      const seq = Number(n);
      if (!cc.isakmp.some((p) => p.seq === seq)) cc.isakmp.push({ seq, enc: 'des', hash: 'sha', auth: 'pre-share', group: 1 });
      cc.isakmp.sort((a, b) => a.seq - b.seq);
      c.session.mode = 'isakmp';
      c.session.isakmp = seq;
      return '';
    } },
  { p: 'no crypto isakmp policy <num>', modes: ['config'], kinds: ['router'], changes: true, run: (c, [n]) => ((ensureCrypto(c.dev).isakmp = ensureCrypto(c.dev).isakmp.filter((p) => p.seq !== Number(n))), '') },
  { p: 'encryption <rest>', modes: ['isakmp'], kinds: ['router'], changes: true, run: (c, [r]) => {
      if (!['aes', 'aes 128', 'aes 192', 'aes 256', '3des', 'des'].includes(r)) return '% Invalid encryption (aes [128|192|256] | 3des | des)';
      pol(c).enc = r === 'aes 128' ? 'aes' : r;
      return '';
    } },
  { p: 'hash <word>', modes: ['isakmp'], kinds: ['router'], changes: true, run: (c, [h]) => (['sha', 'sha256', 'sha384', 'md5'].includes(h) ? ((pol(c).hash = h), '') : '% Invalid hash (sha | sha256 | sha384 | md5)') },
  { p: 'authentication <word>', modes: ['isakmp'], kinds: ['router'], changes: true, run: (c, [a]) => (a === 'pre-share' ? ((pol(c).auth = 'pre-share'), '') : '% Only pre-share is simulated') },
  { p: 'group <num>', modes: ['isakmp'], kinds: ['router'], changes: true, run: (c, [g]) => ([1, 2, 5, 14, 15, 16, 19, 20, 21, 24].includes(Number(g)) ? ((pol(c).group = Number(g)), '') : '% Invalid DH group') },
  { p: 'lifetime <num>', modes: ['isakmp'], kinds: ['router'], run: () => '' },
  { p: 'crypto isakmp key <word> address <ip>', modes: ['config'], kinds: ['router'], changes: true, run: (c, [k, ip]) => {
      if (!isValidIp(ip)) return '% Invalid address';
      const cc = ensureCrypto(c.dev);
      cc.keys = [...cc.keys.filter((x) => x.peer !== ip), { peer: ip, key: k }];
      return '';
    } },
  { p: 'no crypto isakmp key <word> address <ip>', modes: ['config'], kinds: ['router'], changes: true, run: (c, [, ip]) => ((ensureCrypto(c.dev).keys = ensureCrypto(c.dev).keys.filter((x) => x.peer !== ip)), '') },
  { p: 'crypto ipsec transform-set <word> <rest>', modes: ['config', 'tset'], kinds: ['router'], changes: true, run: (c, [name, r]) => {
      const t = r.split(/\s+/);
      const encTok = t[0] === 'esp-aes' && /^\d+$/.test(t[1] ?? '') ? `esp-aes ${t[1]}` : t[0];
      const hashTok = t[t[0] === 'esp-aes' && /^\d+$/.test(t[1] ?? '') ? 2 : 1];
      if (!/^esp-(aes( (128|192|256))?|3des|des)$/.test(encTok) || !/^esp-(sha|sha256|sha384|md5)-hmac$/.test(hashTok ?? '')) return '% Invalid transform set (e.g. esp-aes 256 esp-sha256-hmac)';
      const cc = ensureCrypto(c.dev);
      cc.tsets = [...cc.tsets.filter((x) => x.name !== name), { name, enc: encTok === 'esp-aes 128' ? 'esp-aes' : encTok, hash: hashTok }];
      c.session.mode = 'tset';
      c.session.tset = name;
      return '';
    } },
  { p: 'mode <word>', modes: ['tset'], kinds: ['router'], run: () => '(simulator: tunnel mode is always used)' },
  { p: 'crypto map <word> <num> ipsec-isakmp', modes: ['config', 'cmap'], kinds: ['router'], changes: true, run: (c, [name, n]) => {
      const cc = ensureCrypto(c.dev);
      const seq = Number(n);
      if (!cc.maps.some((m) => m.name === name && m.seq === seq)) {
        cc.maps.push({ name, seq });
        c.session.mode = 'cmap';
        c.session.cmap = { name, seq };
        return '% NOTE: This new crypto map will remain disabled until a peer\n        and a valid access list have been configured.';
      }
      c.session.mode = 'cmap';
      c.session.cmap = { name, seq };
      return '';
    } },
  { p: 'no crypto map <word> <num>', modes: ['config'], kinds: ['router'], changes: true, run: (c, [name, n]) => ((ensureCrypto(c.dev).maps = ensureCrypto(c.dev).maps.filter((m) => !(m.name === name && m.seq === Number(n)))), '') },
  { p: 'set peer <ip>', modes: ['cmap'], kinds: ['router'], changes: true, run: (c, [ip]) => (isValidIp(ip) ? ((cmapEntry(c).peer = ip), '') : '% Invalid address') },
  { p: 'set transform-set <word>', modes: ['cmap'], kinds: ['router'], changes: true, run: (c, [n]) => ((cmapEntry(c).tset = n), ensureCrypto(c.dev).tsets.some((x) => x.name === n) ? '' : `(note: transform set ${n} does not exist yet)`) },
  { p: 'match address <word>', modes: ['cmap'], kinds: ['router'], changes: true, run: (c, [n]) => ((cmapEntry(c).acl = n), c.dev.acls?.some((a) => a.name === n) ? '' : `(note: access list ${n} does not exist yet)`) },
  { p: 'crypto map <word>', modes: ['if'], kinds: ['router'], changes: true, run: (c, [n]) => {
      if (!ensureCrypto(c.dev).maps.some((m) => m.name === n)) return `% Crypto map ${n} does not exist`;
      curIf(c).cryptoMap = n;
      return '%CRYPTO-6-ISAKMP_ON_OFF: ISAKMP is ON';
    } },
  { p: 'no crypto map <word>', modes: ['if'], kinds: ['router'], changes: true, run: (c) => (delete curIf(c).cryptoMap, '') },
  { p: 'show crypto isakmp sa', modes: EXEC, kinds: ['router'], run: (c) => ['IPv4 Crypto ISAKMP SA', 'dst             src             state          conn-id status', ...tunnels(c.topo, c.dev).map((x) => `${(x.entry.peer ?? '?').padEnd(16)}${(x.iface.ip ?? '?').padEnd(16)}${(x.up ? 'QM_IDLE' : x.phase1 ? 'QM_IDLE' : 'MM_NO_STATE').padEnd(15)}${1001 + x.entry.seq} ${x.up || x.phase1 ? 'ACTIVE' : '(deleted)'}`)].join('\n') },
  { p: 'show crypto ipsec sa', modes: EXEC, kinds: ['router'], run: (c) => tunnels(c.topo, c.dev).map((x) => {
      const acl = c.dev.acls?.find((a) => a.name === x.entry.acl);
      const r = acl?.rules.find((q) => q.action === 'permit' && !q.remark);
      return `interface: ${x.iface.name}\n    Crypto map tag: ${x.entry.name}, local addr ${x.iface.ip}\n   protected vrf: (none)\n   local  ident (addr/mask/prot/port): (${r?.src.ip ?? '0.0.0.0'}/${r?.src.wildcard ?? '0.0.0.0'}/0/0)\n   remote ident (addr/mask/prot/port): (${r?.dst?.ip ?? '0.0.0.0'}/${r?.dst?.wildcard ?? '0.0.0.0'}/0/0)\n   current_peer ${x.entry.peer} port 500\n    #pkts encaps: ${x.entry.encaps ?? 0}, #pkts encrypt: ${x.entry.encaps ?? 0}\n    #pkts decaps: ${x.entry.decaps ?? 0}, #pkts decrypt: ${x.entry.decaps ?? 0}\n     inbound esp sas: ${x.up ? '1 (ACTIVE)' : '(none)'}\n     outbound esp sas: ${x.up ? '1 (ACTIVE)' : '(none)'}`;
    }).join('\n\n') || '(no crypto maps applied to interfaces)' },
  { p: 'show crypto map', modes: EXEC, kinds: ['router'], run: (c) => (c.dev.crypto?.maps ?? []).map((m) => `Crypto Map "${m.name}" ${m.seq} ipsec-isakmp\n        Peer = ${m.peer ?? '(none)'}\n        Extended IP access list ${m.acl ?? '(none)'}\n        Transform sets={ ${m.tset ?? ''} }\n        Interfaces using crypto map ${m.name}: ${c.dev.ifaces.filter((i) => i.cryptoMap === m.name).map((i) => i.name).join(', ') || '(none)'}`).join('\n\n') || '(no crypto maps)' },
  { p: 'debug crypto isakmp', modes: ['priv'], kinds: ['router'], run: (c) => {
      const ts = tunnels(c.topo, c.dev);
      return `Crypto ISAKMP debugging is on\n${ts.map((x) => (x.up ? `ISAKMP:(${1001 + x.entry.seq}):Old State = IKE_QM_I_QM1  New State = IKE_QM_PHASE2_COMPLETE (peer ${x.entry.peer})` : `ISAKMP: (peer ${x.entry.peer ?? '?'}) ${x.reason}`)).join('\n') || '(no crypto maps applied)'}\n(simulator: shows the current negotiation result once)`;
    } },
  { p: 'duplex <word>', modes: ['if'], kinds: ['router', 'switch'], changes: true, run: (c, [d]) => {
      if (!['auto', 'full', 'half'].includes(d)) return "% Invalid input detected at '^' marker. (auto | full | half)";
      curIf(c).duplex = d as 'auto' | 'full' | 'half';
      return '';
    } },
  { p: 'speed <word>', modes: ['if'], kinds: ['router', 'switch'], changes: true, run: (c, [v]) => {
      if (!['auto', '10', '100', '1000'].includes(v)) return "% Invalid input detected at '^' marker. (auto | 10 | 100 | 1000)";
      if (v === '1000' && curIf(c).name.startsWith('Fast')) return '% Speed 1000 not supported on this interface';
      curIf(c).speed = v as 'auto' | '10' | '100' | '1000';
      return '';
    } },
  { p: 'show interfaces <rest>', modes: EXEC, run: (c, [r]) => {
      if (r === 'trunk' || r === 'status') return "% Invalid input detected at '^' marker.";
      const n = resolveIfaceName(c.dev, r);
      if (!n) return `% Invalid interface "${r}"`;
      const i = getIface(c.dev, n)!;
      const st = ifaceStatus(c.topo, c.dev.id, n);
      const k = ifaceCounters(c.topo, c.dev.id, n);
      return [`${n} is ${st.status}, line protocol is ${st.protocol}`, `  Hardware is ${n.startsWith('Gig') ? 'iGbE' : 'Fast Ethernet'}, address is ${i.mac.replace(/:/g, '').replace(/(.{4})(.{4})(.{4})/, '$1.$2.$3')}`, i.ip ? `  Internet address is ${i.ip}/${i.prefix}` : '', `  ${k.duplex === 'full' ? 'Full' : 'Half'}-duplex, ${k.speed}Mb/s${(i.duplex ?? 'auto') === 'auto' ? ' (auto)' : ''}, media type is RJ45`, '  5 minute input rate 2000 bits/sec, 3 packets/sec', `     ${k.runts} runts, 0 giants, 0 throttles`, `     ${k.inErrors} input errors, ${k.crc} CRC, 0 frame, 0 overrun, 0 ignored`, `     0 output errors, ${k.collisions} collisions, 0 interface resets`, `     ${k.lateColl} late collision, 0 deferred`].filter(Boolean).join('\n');
    } },
  { p: 'clear access-list counters', modes: ['priv'], kinds: ['router'], changes: true, run: (c) => {
      for (const a of c.dev.acls ?? []) for (const r of a.rules) delete r.hits;
      return '';
    } },
  { p: 'ip address <rest>', modes: ['if'], kinds: ['switch'], run: () => '% IP addresses on switch ports require routed ports/SVIs, which are planned for a later phase. These are Layer 2 switchports.' },
];

function setAddr(c: CliCtx, ps: string[]) {
  const a = parseAddr(ps);
  if (typeof a === 'string') return a;
  const i = curIf(c);
  if (!isHostAddress(a.ip, a.prefix)) return '% Bad mask /' + a.prefix + ' for address ' + a.ip;
  const overlap = c.dev.ifaces.find((o) => o.name !== i.name && o.ip && o.prefix !== undefined && (inSubnet(a.ip, o.ip, o.prefix) || inSubnet(o.ip, a.ip, a.prefix)));
  if (overlap) return `% ${networkAddr(a.ip, a.prefix)} overlaps with ${shortIfName(overlap.name)}`;
  i.ip = a.ip;
  i.prefix = a.prefix;
  return '';
}

function matchPattern(pat: string, tokens: string[]): { ok: boolean; params: string[]; depth: number; exact: number } {
  const words = pat.split(' ');
  const params: string[] = [];
  let ti = 0;
  let exact = 0;
  for (let wi = 0; wi < words.length; wi++) {
    const w = words[wi];
    if (w === '<rest>') {
      if (ti >= tokens.length) return { ok: false, params, depth: ti, exact };
      params.push(tokens.slice(ti).join(' '));
      ti = tokens.length;
      continue;
    }
    if (ti >= tokens.length) return { ok: false, params, depth: ti, exact };
    const t = tokens[ti];
    if (w.startsWith('<')) params.push(t);
    else if (w.startsWith(t.toLowerCase())) {
      if (w === t.toLowerCase()) exact++;
    } else return { ok: false, params, depth: ti, exact };
    ti++;
  }
  return { ok: ti === tokens.length, params, depth: ti, exact };
}

function dispatch(ctx: CliCtx, line: string): string {
  const tokens = line.trim().split(/\s+/).filter(Boolean);
  if (!tokens.length) return '';
  const kind = ctx.dev.kind as Kind;
  const avail = PATTERNS.filter((p) => p.modes.includes(ctx.session.mode) && (!p.kinds || p.kinds.includes(kind)));
  const results = avail.map((p) => ({ p, m: matchPattern(p.p, tokens) }));
  let ok = results.filter((r) => r.m.ok);
  if (ok.length > 1) {
    const best = Math.max(...ok.map((r) => r.m.exact));
    let top = ok.filter((r) => r.m.exact === best);
    if (top.length > 1 && top.some((r) => !r.p.p.includes('<rest>'))) top = top.filter((r) => !r.p.p.includes('<rest>'));
    if (top.length > 1 && new Set(top.map((r) => r.p.p)).size > 1) return `% Ambiguous command:  "${line.trim()}"`;
    ok = top;
  }
  if (!ok.length && ['if', 'vlan', 'acl', 'dhcp', 'router', 'isakmp', 'tset', 'cmap', 'ospf6', 'acl6', 'dhcp6'].includes(ctx.session.mode)) {
    // IOS accepts global configuration commands from sub-modes and drops back to (config)
    const glob = PATTERNS.filter((p) => p.modes.includes('config') && (!p.kinds || p.kinds.includes(kind)) && p.p !== 'exit' && matchPattern(p.p, tokens).ok);
    if (glob.length) {
      const saved = { ...ctx.session };
      ctx.session.mode = 'config';
      ctx.session.iface = undefined;
      const out = dispatch(ctx, line);
      if (out.includes('% Invalid input')) Object.assign(ctx.session, saved);
      return out;
    }
  }
  if (!ok.length) {
    const deepest = Math.max(0, ...results.map((r) => r.m.depth));
    const incomplete = results.some((r) => r.m.depth === tokens.length && !r.m.ok);
    if (incomplete) return '% Incomplete command.';
    const offset = iosPrompt(ctx.dev.hostname, ctx.session.mode).length + tokens.slice(0, deepest).join(' ').length + (deepest ? 1 : 0);
    let hint = '';
    const needPriv = PATTERNS.some((p) => p.modes.includes('priv') && !p.modes.includes('exec') && matchPattern(p.p, tokens).ok);
    if (ctx.session.mode === 'exec' && needPriv) hint = '\n(this command requires privileged EXEC mode – type "enable")';
    const needDo = ['config', 'if', 'vlan'].includes(ctx.session.mode) && PATTERNS.some((p) => p.modes.includes('priv') && matchPattern(p.p, tokens).ok);
    if (needDo) hint = '\n(you are in configuration mode – prefix show/ping commands with "do", e.g. "do show ip route")';
    const needConf = ['exec', 'priv'].includes(ctx.session.mode) && PATTERNS.some((p) => p.modes.some((m) => CONF.includes(m)) && p.p !== 'exit' && p.p !== 'end' && matchPattern(p.p, tokens).ok);
    if (needConf) hint = '\n(this is a configuration command – enter "configure terminal" first)';
    return `${' '.repeat(offset)}^\n% Invalid input detected at '^' marker.${hint}`;
  }
  const chosen = ok[0];
  const out = chosen.p.run(ctx, chosen.m.params);
  if (ctx.session.mode === 'if' && ctx.session.iface?.startsWith('Port-channel')) {
    const po = getIface(ctx.dev, ctx.session.iface)!;
    const g = Number(po.name.replace('Port-channel', ''));
    for (const m of ctx.dev.ifaces) if (m.channelGroup?.id === g) Object.assign(m, { mode: po.mode, accessVlan: po.accessVlan, allowedVlans: po.allowedVlans });
  }
  if (chosen.p.changes && (!out.startsWith('%') || /^%[A-Z0-9_]+-\d-/.test(out))) ctx.changed = true;
  if (chosen.p.changes && out.startsWith('% Access VLAN')) ctx.changed = true;
  return out;
}

export function runIos(ctx: CliCtx, line: string): string {
  const t = line.trim();
  if (t === '?' || t === 'help') return iosHelp(ctx.session.mode, ctx.dev.kind as Kind);
  if (/^(vtysh)$/.test(t)) return '(simulator) This device already uses an IOS/FRR vtysh-style shell.';
  return dispatch(ctx, line);
}

function iosHelp(mode: IosMode, kind: Kind) {
  const list = PATTERNS.filter((p) => p.modes.includes(mode) && (!p.kinds || p.kinds.includes(kind))).map((p) => '  ' + p.p.replace('<rest>', '<...>'));
  return `Commands available in this mode (abbreviations such as "sh ip int br" and "conf t" are accepted):\n${[...new Set(list)].join('\n')}`;
}


function ensureAcl(c: CliCtx, name: string, kind: 'standard' | 'extended') {
  c.dev.acls ??= [];
  let a = c.dev.acls.find((x) => x.name === name);
  if (!a) {
    a = { name, kind, rules: [] };
    c.dev.acls.push(a);
  }
  return a;
}
function aclMode(c: CliCtx, action: 'permit' | 'deny', r: string, seq?: number) {
  const acl = c.dev.acls!.find((a) => a.name === c.session.acl)!;
  const rule = parseAce(action, acl.kind, r.split(/\s+/));
  if (typeof rule === 'string') return rule;
  if (seq === undefined) {
    acl.rules.push(rule);
    return '';
  }
  // sequence numbers are shown as 10, 20, 30… – a new entry is inserted before the first entry with a higher number
  if (seq % 10 === 0) return `% Duplicate sequence number (use a number between existing entries, e.g. ${seq - 5})`;
  const real = acl.rules.filter((x) => !x.remark);
  const before = real[Math.floor(seq / 10)];
  if (before) acl.rules.splice(acl.rules.indexOf(before), 0, rule);
  else acl.rules.push(rule);
  return '(entries renumbered: show access-lists)';
}
function ensureNat(c: CliCtx) {
  return (c.dev.nat ??= { statics: [], translations: [] });
}
function ensureDhcp(c: CliCtx) {
  return (c.dev.dhcp ??= { pools: [], excluded: [], leases: [] });
}
function pool(c: CliCtx) {
  return ensureDhcp(c).pools.find((p) => p.name === c.session.pool)!;
}
function poolNet(c: CliCtx, ps: string[]) {
  const a = parseAddr(ps);
  if (typeof a === 'string') return a;
  if (networkAddr(a.ip, a.prefix) !== a.ip) return '% Invalid network – use the network address (host bits 0)';
  Object.assign(pool(c), { network: a.ip, prefix: a.prefix });
  return '';
}
function excl(c: CliCtx, a: string, b: string) {
  if (!isValidIp(a) || !isValidIp(b)) return '% Invalid address';
  ensureDhcp(c).excluded.push([a, b]);
  return '';
}
function showAcls(c: CliCtx) {
  const out: string[] = [];
  for (const a of c.dev.acls ?? []) {
    out.push(`${a.kind === 'standard' ? 'Standard' : 'Extended'} IP access list ${a.name}`);
    let n = 10;
    for (const r of a.rules) {
      if (r.remark) continue;
      out.push(`    ${n} ${fmtRule(r, a.kind)}${r.hits ? ` (${r.hits} match${r.hits === 1 ? '' : 'es'})` : ''}`);
      n += 10;
    }
  }
  return out.join('\n') || '(no access lists configured)';
}


function trackCmd(c: CliCtx, g: string, w: string, d: string) {
  const n = resolveIfaceName(c.dev, w);
  if (!n) return '% Invalid interface';
  const i = curIf(c);
  if (!i.standby) return '% Configure standby ip first';
  i.standby.track = { iface: n, dec: Math.max(1, Number(d)) };
  return '';
}

function vlanArg(v: string): number[] {
  return v.split(',').flatMap((p) => {
    const m = p.match(/^(\d+)(?:-(\d+))?$/);
    if (!m) return [];
    const a = Number(m[1]);
    const b = m[2] ? Number(m[2]) : a;
    return Array.from({ length: Math.max(0, b - a + 1) }, (_, k) => a + k);
  });
}

function showStandby(c: CliCtx) {
  const rows = c.dev.ifaces.filter((i) => i.standby?.ip).map((i) => {
    const act = hsrpActive(c.topo, c.dev.id, i.name);
    const members = hsrpGroup(c.topo, c.dev.id, i.name);
    const me = act && act.dev === c.dev.id && act.iface === i.name;
    const stby = members.filter((m) => !(act && m.dev === act.dev && m.iface === act.iface)).sort((a, b) => b.pri - a.pri || (a.ip < b.ip ? 1 : -1))[0];
    const state = !operUp(c.topo, c.dev.id, i.name) ? 'Init' : me ? 'Active' : stby && stby.dev === c.dev.id ? 'Standby' : 'Listen';
    const pri = members.find((m) => m.dev === c.dev.id)?.pri ?? i.standby!.priority;
    return `${shortIfName(i.name).padEnd(12)}${String(i.standby!.group).padEnd(5)}${String(pri).padEnd(4)}${i.standby!.preempt ? 'P' : ' '} ${state.padEnd(8)}${(me ? 'local' : act?.ip ?? 'unknown').padEnd(16)}${(stby ? (stby.dev === c.dev.id ? 'local' : stby.ip) : 'unknown').padEnd(16)}${i.standby!.ip}`;
  });
  return ['                     P indicates configured to preempt.', '                     |', 'Interface   Grp  Pri P State   Active          Standby         Virtual IP', ...rows].join('\n') || '(no HSRP groups)';
}

function showStp(c: CliCtx, v: number) {
  if (!c.dev.vlans.some((x) => x.id === v)) return `% VLAN ${v} does not exist`;
  if (!stpEnabled(c.dev, v)) return `Spanning tree instance for VLAN ${v} does not exist (disabled with "no spanning-tree vlan ${v}").`;
  const st = stp(c.topo, v);
  const rootId = st.rootOf[c.dev.id] ?? c.dev.id;
  const root = c.topo.devices.find((d) => d.id === rootId)!;
  const me = rootId === c.dev.id;
  const lines = [`VLAN${String(v).padStart(4, '0')}`, '  Spanning tree enabled protocol rstp', `  Root ID    Priority    ${bridgePriority(root, v)}`, `             Address     ${macDots(root.ifaces[0].mac)}`, me ? '             This bridge is the root' : `             Cost        ${st.rootCost[c.dev.id] ?? '?'}`, '', `  Bridge ID  Priority    ${bridgePriority(c.dev, v)}  (priority ${bridgePriority(c.dev, v) - v} sys-id-ext ${v})`, `             Address     ${macDots(c.dev.ifaces[0].mac)}`, '', 'Interface           Role Sts Cost      Prio.Nbr Type', '------------------- ---- --- --------- -------- --------------------------------'];
  for (const i of c.dev.ifaces) {
    if (i.virtual || !operUp(c.topo, c.dev.id, i.name) || !portCarries(i, v)) continue;
    const role = st.roles[`${c.dev.id}|${i.name}`] ?? 'Desg';
    const cs = channels(c.topo).status[`${c.dev.id}|${i.name}`];
    lines.push(`${(shortIfName(i.name) + (cs === 'P' ? ` (Po${i.channelGroup!.id})` : '')).padEnd(20)}${role.padEnd(5)}${role === 'Altn' ? 'BLK' : 'FWD'} ${String(i.name.startsWith('Gig') ? 4 : 19).padEnd(10)}128.${(c.dev.ifaces.indexOf(i) + 1).toString().padEnd(5)}${i.portfast ? 'P2p Edge' : 'P2p'}`);
  }
  return lines.join('\n');
}

function macDots(m: string) {
  return m.replace(/:/g, '').replace(/(.{4})(.{4})(.{4})/, '$1.$2.$3');
}

function showEtherchannel(c: CliCtx) {
  const ch = channels(c.topo);
  const groups = [...new Set(c.dev.ifaces.filter((i) => i.channelGroup).map((i) => i.channelGroup!.id))];
  const rows = groups.map((g) => {
    const members = c.dev.ifaces.filter((i) => i.channelGroup?.id === g);
    const flags = members.map((m) => ch.status[`${c.dev.id}|${m.name}`] ?? 'D');
    const inUse = flags.includes('P');
    const proto = members[0].channelGroup!.mode === 'on' ? '-' : 'LACP';
    return `${String(g).padEnd(7)}Po${g}(S${inUse ? 'U' : 'D'})${' '.repeat(Math.max(1, 9 - String(g).length))}${proto.padEnd(12)}${members.map((m, k) => `${shortIfName(m.name)}(${flags[k]})`).join('  ')}`;
  });
  return ['Flags:  D - down        P - bundled in port-channel', '        I - stand-alone s - suspended', '        S - Layer2      U - in use', '', `Number of channel-groups in use: ${groups.length}`, '', 'Group  Port-channel  Protocol    Ports', '------+-------------+-----------+-----------------------------------------------', ...rows].join('\n');
}


function pol(c: CliCtx) {
  return ensureCrypto(c.dev).isakmp.find((p) => p.seq === c.session.isakmp)!;
}
function cmapEntry(c: CliCtx) {
  return ensureCrypto(c.dev).maps.find((m) => m.name === c.session.cmap!.name && m.seq === c.session.cmap!.seq)!;
}


function v6Addr(c: CliCtx, raw: string, eui: boolean) {
  const pp = parsePrefix6(raw);
  if (!pp) return '% Invalid IPv6 address/prefix (e.g. 2001:DB8:1::1/64)';
  const i = curIf(c);
  if (eui && pp.prefix > 64) return '% EUI-64 requires a prefix length of 64 or less';
  if (isLinkLocal(pp.addr)) return '% Use "ipv6 address FE80::x link-local" for link-local addresses';
  const addr = eui ? withEui(pp.addr, i.mac) : pp.addr;
  if (!eui && (parse6(addr)! & ((1n << BigInt(128 - pp.prefix)) - 1n)) === 0n && pp.prefix < 127) return '% This is the subnet-router anycast address (host bits 0) – use a host address or eui-64';
  const clash = c.dev.ifaces.find((o) => o !== i && (o.v6 ?? []).some((x) => in6(addr, x.addr, Math.min(x.prefix, pp.prefix))));
  if (clash) return `% ${net6(addr, pp.prefix).toUpperCase()}/${pp.prefix} overlaps with ${shortIfName(clash.name)}`;
  i.v6 = [...(i.v6 ?? []).filter((x) => x.addr !== addr), { addr, prefix: pp.prefix, eui64: eui || undefined }];
  return '';
}

function v6Route(c: CliCtx, w: string[], remove: boolean) {
  const pp = parsePrefix6(w[0] ?? '');
  if (!pp) return '% Invalid IPv6 prefix (e.g. 2001:DB8:2::/64 or ::/0)';
  const net = net6(pp.addr, pp.prefix);
  if (net !== pp.addr) return `% Use the network address ${net.toUpperCase()}/${pp.prefix}`;
  let iface: string | undefined;
  let nh: string | undefined;
  for (const x of w.slice(1)) {
    if (isV6(x)) nh = norm6(x);
    else {
      const n = resolveIfaceName(c.dev, x);
      if (!n) return `% Invalid next hop or interface "${x}"`;
      iface = n;
    }
  }
  c.dev.v6routes ??= [];
  if (remove) {
    const n = c.dev.v6routes.length;
    c.dev.v6routes = c.dev.v6routes.filter((r) => !(r.net === net && r.prefix === pp.prefix && (!nh || r.nextHop === nh)));
    return n === c.dev.v6routes.length ? '%No matching route to delete' : '';
  }
  if (!nh && !iface) return '% Incomplete command.';
  if (nh && isLinkLocal(nh) && !iface) return '% Interface has to be specified for a link-local nexthop';
  c.dev.v6routes = [...c.dev.v6routes.filter((r) => !(r.net === net && r.prefix === pp.prefix && r.nextHop === nh && r.iface === iface)), { net, prefix: pp.prefix, nextHop: nh, iface }];
  return '';
}

function iosPing6(ctx: CliCtx, raw: string) {
  const [a, zone] = raw.split('%');
  if (!isV6(a)) return '% Invalid IPv6 address';
  const dst = norm6(a);
  const out = zone ? resolveIfaceName(ctx.dev, zone) : undefined;
  if (isLinkLocal(dst) && !out) return `Output Interface: (simulator: specify it as ping ${dst}%g0/0)`;
  const r = ping6(ctx.topo, ctx.dev.id, dst, out, true);
  ctx.event = { kind: 'ping', dst, ok: r.ok, reason: r.reason, forward: r.forward, reply: r.reply };
  const q = r.ok ? pathQuality(ctx.topo, [...(r.forward.links ?? []), ...(r.reply?.links ?? [])]) : { loss: 1 };
  const lost = lostProbes(5, q.loss);
  const marks = [1, 2, 3, 4, 5].map((k) => (r.ok && !lost.has(k) ? '!' : r.forward.ok || r.forward.lastDeviceId === ctx.dev.id ? '.' : 'U')).join('');
  const succ = (marks.match(/!/g) ?? []).length;
  return ['Type escape sequence to abort.', `Sending 5, 100-byte ICMP Echos to ${dst.toUpperCase()}, timeout is 2 seconds:`, marks, `Success rate is ${succ * 20} percent (${succ}/5)${succ ? ', round-trip min/avg/max = 1/1/2 ms' : ''}`].join('\n');
}
export { fmt6, deliver6 };
