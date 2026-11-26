// State-based network simulation engine.
// Connectivity is computed from configuration: cabling, interface admin/oper state, IP/mask,
// VLAN membership, connected + static routes, default gateways and ARP resolution.
// Nothing here returns a canned "success" – every result is derived from the topology.

import { inSubnet, ipToInt, networkAddr } from './ip';
import type { ArpEntry, DeliveryResult, Device, DeviceKind, Frame, Iface, Link, LinkEnd, PingResult, Topology, TraceStep } from './types';
import { ECHO, evalAcl, hostFirewallAllows, type Pkt } from './acl';
import { profileOf, winFirewallAllows } from '../os/windows/model';
import { iptActive, iptEvaluate, ipForward, kernLog } from '../os/linux/iptables';
import { icsfwDecide, parseIcsfw, FC_NAMES } from '../os/ics/model';
import { errDisabled, portCarries, stp, stpBlocked } from './l2';
import { arpBlockedAt, effMode, l2secActive, pathVlan } from './l2sec';
import { speedMismatch } from './linkq';
import { wirelessAssociated } from './wireless';
import { hsrpOwner, hsrpVipOf, ospfRoutes } from './l3proto';
import { evalTunnel } from './vpn';
import type { Rng } from './rng';

export const MAX_HOPS = 40;

// ---------- construction helpers ----------

export function makeMac(rng: Rng): string {
  const oui = ['00:1a:2b', '00:50:56', '00:0c:29', '52:54:00', '00:1b:54', '3c:52:82'][rng.int(0, 5)];
  const b = () => rng.int(0, 255).toString(16).padStart(2, '0');
  return `${oui}:${b()}:${b()}:${b()}`;
}

export function defaultIfaceNames(kind: DeviceKind, os?: 'linux' | 'windows'): string[] {
  switch (kind) {
    case 'pc':
    case 'server':
      return [os === 'windows' ? 'Ethernet0' : 'eth0'];
    case 'router':
      return ['GigabitEthernet0/0', 'GigabitEthernet0/1', 'GigabitEthernet0/2'];
    case 'switch':
      return [...Array.from({ length: 8 }, (_, i) => `FastEthernet0/${i + 1}`), 'GigabitEthernet0/1'];
  }
}

export function createDevice(kind: DeviceKind, hostname: string, x: number, y: number, rng: Rng, id?: string, os?: 'linux' | 'windows'): Device {
  const hostOs = kind === 'pc' || kind === 'server' ? os ?? 'linux' : undefined;
  const ifaces: Iface[] = defaultIfaceNames(kind, hostOs).map((name) => {
    const base: Iface = { name, mac: makeMac(rng), adminUp: kind !== 'router' };
    if (kind === 'switch') Object.assign(base, { mode: 'access', accessVlan: 1, allowedVlans: 'all' });
    return base;
  });
  return {
    id: id ?? `${kind}-${hostname}-${rng.int(1000, 9999)}`,
    kind,
    hostname,
    x,
    y,
    ifaces,
    routes: [],
    vlans: kind === 'switch' ? [{ id: 1, name: 'default' }] : [],
    arp: [],
    os: hostOs,
  };
}

export function connect(topo: Topology, a: LinkEnd, b: LinkEnd, id?: string): Link {
  if (a.dev === b.dev) throw new Error('Cannot cable a device to itself');
  for (const end of [a, b]) {
    const d = getDevice(topo, end.dev);
    if (!d.ifaces.some((i) => i.name === end.iface)) throw new Error(`${d.hostname} has no interface ${end.iface}`);
    if (linkFor(topo, end.dev, end.iface)) throw new Error(`${d.hostname} ${end.iface} is already cabled`);
  }
  const link: Link = { id: id ?? `L-${a.dev}-${a.iface}-${b.dev}-${b.iface}`, a, b };
  topo.links.push(link);
  return link;
}

export function disconnect(topo: Topology, linkId: string) {
  topo.links = topo.links.filter((l) => l.id !== linkId);
}

export function cloneTopo(t: Topology): Topology {
  return JSON.parse(JSON.stringify(t));
}

// ---------- lookups ----------

export function getDevice(topo: Topology, id: string): Device {
  const d = topo.devices.find((x) => x.id === id);
  if (!d) throw new Error(`Unknown device ${id}`);
  return d;
}

export function findByHostname(topo: Topology, name: string): Device | undefined {
  return topo.devices.find((d) => d.hostname.toLowerCase() === name.toLowerCase());
}

export function getIface(dev: Device, name: string): Iface | undefined {
  return dev.ifaces.find((i) => i.name === name);
}

export function linkFor(topo: Topology, dev: string, iface: string): Link | undefined {
  return topo.links.find((l) => (l.a.dev === dev && l.a.iface === iface) || (l.b.dev === dev && l.b.iface === iface));
}

export function peerOf(topo: Topology, dev: string, iface: string): LinkEnd | undefined {
  const l = linkFor(topo, dev, iface);
  if (!l || (l.wireless && !wirelessAssociated(topo, l))) return undefined;
  return l.a.dev === dev && l.a.iface === iface ? l.b : l.a;
}

/** Operational status: admin up, cabled, and the far end is admin up. */
export function operUp(topo: Topology, devId: string, ifaceName: string): boolean {
  const d = getDevice(topo, devId);
  const i = getIface(d, ifaceName);
  if (!i || !i.adminUp) return false;
  if (i.parent) return operUp(topo, devId, i.parent); // sub-interface follows its physical parent
  const p = peerOf(topo, devId, ifaceName);
  if (!p) return false;
  const pd = getDevice(topo, p.dev);
  const pi = getIface(pd, p.iface);
  if (!pi || !pi.adminUp) return false;
  if (speedMismatch(i, pi)) return false;
  return !errDisabled(topo, d, i) && !errDisabled(topo, pd, pi);
}

export function ifaceStatus(topo: Topology, devId: string, ifaceName: string): { status: string; protocol: string } {
  const i = getIface(getDevice(topo, devId), ifaceName);
  if (!i) return { status: 'unknown', protocol: 'down' };
  if (!i.adminUp) return { status: 'administratively down', protocol: 'down' };
  if (errDisabled(topo, getDevice(topo, devId), i)) return { status: 'err-disabled', protocol: 'down' };
  if (i.parent && !getIface(getDevice(topo, devId), i.parent)?.adminUp) return { status: 'administratively down', protocol: 'down' };
  return operUp(topo, devId, ifaceName) ? { status: 'up', protocol: 'up' } : { status: 'down', protocol: 'down' };
}

export function isL3(dev: Device) {
  return dev.kind !== 'switch';
}

export function ownsIp(dev: Device, ip: string, topo?: Topology): Iface | undefined {
  const own = dev.ifaces.find((i) => i.ip === ip && i.adminUp);
  if (own || !topo || dev.kind !== 'router') return own;
  // the active HSRP router answers for the virtual IP
  return dev.ifaces.find((i) => i.standby?.ip === ip && hsrpOwner(topo, dev.id, i.name));
}

export function shortIfName(name: string): string {
  return name.replace(/^GigabitEthernet/, 'Gi').replace(/^FastEthernet/, 'Fa');
}

/** Accepts abbreviations like g0/0, gi0/0, fa0/1, f0/1, eth0. */
export function resolveIfaceName(dev: Device, input: string): string | undefined {
  const s = input.replace(/\s+/g, '').toLowerCase();
  const exact = dev.ifaces.find((i) => i.name.toLowerCase() === s || shortIfName(i.name).toLowerCase() === s);
  if (exact) return exact.name;
  const m = s.match(/^([a-z]+)([\d/.]+)$/);
  if (!m) return undefined;
  const [, letters, nums] = m;
  const cands = dev.ifaces.filter((i) => {
    const im = i.name.toLowerCase().match(/^([a-z]+)([\d/.]+)$/);
    return !!im && im[1].startsWith(letters) && im[2] === nums;
  });
  return cands.length === 1 ? cands[0].name : undefined;
}

// ---------- layer 2 ----------


const NATIVE_VLAN = 1;

/**
 * Compute the set of layer-3 interfaces in the same broadcast domain as (devId, ifaceName).
 * Walks through switches honouring access VLANs, trunk allowed lists, native VLAN and port state.
 */
export type Domain = LinkEnd[] & { storm?: number; paths?: Map<string, string[]> };

export function broadcastDomain(topo: Topology, devId: string, ifaceName: string): Domain {
  const out: Domain = [];
  out.paths = new Map();
  if (!operUp(topo, devId, ifaceName)) return out;
  const seenSw = new Set<string>();
  // queue of frames arriving at a switch port: (switchId, port, tagged vlan | null for untagged, links crossed)
  const queue: { sw: string; port: string; tag: number | null; via: string[] }[] = [];

  const sendOut = (from: LinkEnd, tag: number | null, via: string[] = []) => {
    const p = peerOf(topo, from.dev, from.iface);
    if (!p || !operUp(topo, from.dev, from.iface)) return;
    const pd = getDevice(topo, p.dev);
    const path = [...via, linkFor(topo, from.dev, from.iface)!.id];
    if (pd.kind === 'switch') queue.push({ sw: pd.id, port: p.iface, tag, via: path });
    else {
      // L3 device: untagged frames go to the physical interface, 802.1Q-tagged frames to the matching sub-interface
      const targets = pd.ifaces.filter((i) => (tag === null ? i.name === p.iface && !i.vlan : i.parent === p.iface && i.vlan === tag) && i.adminUp);
      for (const t of targets) {
        if (!out.some((e) => e.dev === p.dev && e.iface === t.name) && !(p.dev === devId && t.name === ifaceName)) {
          out.push({ dev: p.dev, iface: t.name });
          out.paths!.set(`${p.dev}|${t.name}`, path);
        }
      }
    }
  };

  const origin = getIface(getDevice(topo, devId), ifaceName)!;
  if (origin.parent) sendOut({ dev: devId, iface: origin.parent }, origin.vlan === NATIVE_VLAN ? null : origin.vlan ?? null);
  else sendOut({ dev: devId, iface: ifaceName }, null);
  while (queue.length) {
    const { sw, port, tag, via } = queue.shift()!;
    const swd = getDevice(topo, sw);
    const inPort = getIface(swd, port)!;
    let vlan: number;
    const inMode = inPort.dtp ? effMode(topo, swd, inPort) : inPort.mode;
    if (inMode === 'trunk') {
      vlan = tag === null ? inPort.nativeVlan ?? NATIVE_VLAN : tag;
      if (!portCarries(inPort, vlan, 'trunk')) continue;
    } else {
      if (tag !== null && tag !== NATIVE_VLAN) continue; // tagged frame on access port is dropped
      vlan = inPort.accessVlan ?? 1;
    }
    if (stpBlocked(topo, sw, port, vlan)) continue; // STP alternate port discards
    if (stp(topo, vlan).storm.has(sw)) out.storm = vlan;
    const key = `${sw}|${vlan}`;
    if (seenSw.has(key)) continue;
    seenSw.add(key);
    for (const p of swd.ifaces) {
      const pm = p.dtp ? effMode(topo, swd, p) : p.mode;
      if (!operUp(topo, sw, p.name) || !portCarries(p, vlan, pm) || stpBlocked(topo, sw, p.name, vlan)) continue;
      // the native VLAN leaves a trunk untagged – unless "vlan dot1q tag native" is on
      const outTag = pm === 'trunk' ? (vlan === (p.nativeVlan ?? NATIVE_VLAN) && !swd.l2sec?.tagNative ? null : vlan) : null;
      sendOut({ dev: sw, iface: p.name }, outTag, via);
    }
  }
  return out;
}

// ---------- layer 3 ----------

export interface RouteEntry {
  code: 'C' | 'L' | 'S' | 'S*' | 'O' | 'O IA' | 'O*E2';
  cost?: number;
  network: string;
  prefix: number;
  iface?: string;
  nextHop?: string;
}

export function connectedRoutes(topo: Topology, dev: Device): RouteEntry[] {
  return dev.ifaces
    .filter((i) => i.ip && i.prefix !== undefined && operUp(topo, dev.id, i.name))
    .map((i) => ({ code: 'C' as const, network: networkAddr(i.ip!, i.prefix!), prefix: i.prefix!, iface: i.name }));
}

/** Full routing table as the device would install it (static routes only if their next hop resolves). */
export function routingTable(topo: Topology, dev: Device): RouteEntry[] {
  const conn = connectedRoutes(topo, dev);
  const table: RouteEntry[] = [...conn];
  const resolves = (nh: string) => conn.some((c) => inSubnet(nh, c.network, c.prefix));
  for (const r of dev.routes) {
    if (r.exitIface) {
      if (operUp(topo, dev.id, r.exitIface)) table.push({ code: r.prefix === 0 ? 'S*' : 'S', network: r.network, prefix: r.prefix, iface: r.exitIface, nextHop: r.nextHop });
    } else if (r.nextHop && resolves(r.nextHop)) {
      table.push({ code: r.prefix === 0 ? 'S*' : 'S', network: r.network, prefix: r.prefix, nextHop: r.nextHop });
    }
  }
  if (dev.kind !== 'router' && dev.gateway && resolves(dev.gateway)) {
    table.push({ code: 'S*', network: '0.0.0.0', prefix: 0, nextHop: dev.gateway });
  }
  if (dev.kind === 'router' && dev.ospf) {
    for (const r of ospfRoutes(topo, dev.id)) {
      // administrative distance: connected 0 / static 1 beat OSPF 110 for the same prefix
      if (!table.some((x) => x.network === r.network && x.prefix === r.prefix)) table.push(r);
    }
  }
  return table;
}

export interface Lookup {
  egress: string;
  nextHop: string;
  route: RouteEntry;
}

export function lookupRoute(topo: Topology, dev: Device, dst: string): { ok: true; hop: Lookup } | { ok: false; reason: string } {
  const table = routingTable(topo, dev);
  const matches = table.filter((r) => inSubnet(dst, r.network, r.prefix)).sort((a, b) => b.prefix - a.prefix || (a.code === 'C' ? -1 : 1));
  if (!matches.length) {
    let reason = `${dev.hostname} has no route to ${dst}.`;
    if (dev.kind !== 'router') {
      if (!dev.ifaces.some((i) => i.ip)) reason += ' It has no IP address configured.';
      else if (!dev.ifaces.some((i) => i.ip && operUp(topo, dev.id, i.name))) reason += ' Its addressed interface is not up (check cabling and interface state).';
      else if (!dev.gateway) reason += ` ${dst} is outside its local subnet and no default gateway is configured.`;
      else reason += ` Its default gateway ${dev.gateway} is not inside any local subnet, so the default route is unusable.`;
    } else reason += ' No connected, static or default route matches.';
    return { ok: false, reason };
  }
  const route = matches[0];
  if (route.iface && !route.nextHop) return { ok: true, hop: { egress: route.iface, nextHop: dst, route } };
  // recursive resolution of next hop
  const nh = route.nextHop!;
  const viaConn = connectedRoutes(topo, dev).filter((c) => inSubnet(nh, c.network, c.prefix)).sort((a, b) => b.prefix - a.prefix)[0];
  const egress = route.iface ?? viaConn?.iface;
  if (!egress) return { ok: false, reason: `${dev.hostname}: next hop ${nh} is not reachable on any connected network.` };
  return { ok: true, hop: { egress, nextHop: nh, route } };
}

function upsertArp(dev: Device, e: ArpEntry) {
  dev.arp = dev.arp.filter((a) => a.ip !== e.ip);
  dev.arp.push(e);
}

export interface DeliverOpts {
  ttl?: number;
  srcIp?: string;
  learnArp?: boolean;
  pkt?: Pkt;
}

const CAPTURE_MAX = 80;
let frameClock = 0;
function capture(dev: Device, f: Omit<Frame, 't'>) {
  dev.capture = [...(dev.capture ?? []), { ...f, t: Date.now() * 1000 + (frameClock++ % 1000) }].slice(-CAPTURE_MAX);
}

function pktInfo(p: Pkt, src: string, dst: string) {
  if (p.proto === 'icmp') return `ICMP echo ${p.icmpType === 'echo-reply' ? 'reply' : 'request'}`;
  return `${p.proto.toUpperCase()} ${src}:${p.sport ?? 49152} > ${dst}:${p.dport ?? '?'}${p.reply ? ' (reply)' : ''}`;
}

/** The NAT router (if any) that answers ARP for a static global address on its outside interface. */
function natProxyOwner(topo: Topology, domain: LinkEnd[], ip: string): LinkEnd | undefined {
  return domain.find((e) => {
    const d = getDevice(topo, e.dev);
    const i = getIface(d, e.iface);
    return i?.nat === 'outside' && d.nat?.statics.some((s) => s.outside === ip);
  });
}

/**
 * Simulate an IP packet from a device toward dst. Applies routing, ARP, ACLs (in/out), NAT and
 * host firewalls. Mutates ARP caches, NAT translations and packet captures when learnArp (default
 * true), so callers that must not change state should pass a cloned topology.
 */
export function deliver(topo: Topology, srcId: string, dst: string, opts: DeliverOpts = {}): DeliveryResult {
  const learn = opts.learnArp ?? true;
  const pkt = opts.pkt ?? ECHO;
  const steps: TraceStep[] = [];
  const path: string[] = [];
  const links: string[] = [];
  let cur = getDevice(topo, srcId);
  let ttl = opts.ttl ?? (cur.kind === 'router' ? 255 : cur.os === 'windows' ? 128 : 64);
  let srcIp = opts.srcIp;
  let origSrc: string | undefined = opts.srcIp;
  let dstCur = dst;
  let first = true;
  let ingress: string | undefined;

  const fail = (reason: string, extra: Partial<DeliveryResult> = {}): DeliveryResult => {
    steps.push({ device: cur.hostname, deviceId: cur.id, action: 'drop', detail: reason, ok: false, srcIp, dstIp: dstCur, ttl });
    return { ok: false, steps, path, reason, lastDeviceId: cur.id, srcIp: origSrc, finalSrcIp: srcIp, finalDst: dstCur, ...extra };
  };

  for (let hops = 0; hops < MAX_HOPS; hops++) {
    path.push(cur.id);
    const inIf = ingress ? getIface(cur, ingress) : undefined;
    // ---- ingress processing on routers: inbound ACL, then NAT outside→inside
    if (!first && cur.kind === 'router' && inIf && srcIp) {
      if (inIf.aclIn) {
        const r = evalAcl(cur, inIf.aclIn, srcIp, dstCur, pkt, learn);
        if (!r.permit) return fail(`Denied by ACL ${inIf.aclIn} inbound on ${cur.hostname} ${shortIfName(inIf.name)} (${r.implicit ? 'implicit deny at the end of the list' : 'line ' + r.line}). ${pktInfo(pkt, srcIp, dstCur)}.`);
      }
      if (inIf.nat === 'outside' && cur.nat) {
        const st = cur.nat.statics.find((x) => x.outside === dstCur);
        const tr = st ? undefined : [...cur.nat.translations].reverse().find((x) => x.outside === dstCur && x.peer === srcIp && x.proto === pkt.proto);
        const inside = st?.inside ?? tr?.inside;
        if (inside) {
          steps.push({ device: cur.hostname, deviceId: cur.id, action: 'nat', detail: `NAT ${st ? 'static' : 'translation'}: destination ${dstCur} → inside local ${inside}.`, ok: true, srcIp, dstIp: inside, ttl });
          dstCur = inside;
        }
      }
    }
    if (first && cur.edr?.isolated && !(cur.edr.allow ?? []).includes(dstCur)) return fail(`${cur.hostname} is network-isolated by EDR – it may only talk to the EDR console.`);
    const local = ownsIp(cur, dstCur, topo);
    if (local) {
      if (!first && cur.edr?.isolated && !(cur.edr.allow ?? []).includes(srcIp ?? '')) return fail(`${cur.hostname} is network-isolated by EDR – the packet from ${srcIp} was dropped.`);
      if (first && !srcIp) srcIp = origSrc = dstCur;
      if (!first && cur.kind !== 'router' && cur.os === 'linux') {
        const fw = hostFirewallAllows(cur.firewall, srcIp!, pkt);
        if (!fw.allow) return fail(`${cur.hostname}'s host firewall dropped the packet (${fw.why}). ${pktInfo(pkt, srcIp!, dstCur)}.`);
      }
      if (!first && cur.kind !== 'router' && iptActive(cur.sys)) {
        const fw = iptEvaluate(cur.sys!, 'INPUT', { pkt, src: srcIp!, dst: dstCur, in: ingress });
        if (!fw.allow) return fail(`${cur.hostname} dropped the packet (${fw.why}). ${pktInfo(pkt, srcIp!, dstCur)}.`);
      }
      if (!first && cur.os === 'windows' && cur.win?.fw.managed) {
        const fw = winFirewallAllows(cur.win, srcIp!, pkt, profileOf(cur.win));
        if (!fw.allow) return fail(`${cur.hostname}'s Windows Firewall dropped the packet (${fw.why}). ${pktInfo(pkt, srcIp!, dstCur)}.`);
      }
      steps.push({ device: cur.hostname, deviceId: cur.id, action: 'deliver', detail: `${dstCur} is a local address on ${cur.hostname} (${local.name}). Packet delivered.`, ok: true, srcIp, dstIp: dstCur, ttl });
      return { ok: true, steps, path, links, lastDeviceId: cur.id, srcIp: origSrc, finalSrcIp: srcIp, finalDst: dstCur };
    }
    if (!first) {
      if (cur.kind !== 'router' && !ipForward(cur.sys)) return fail(`${cur.hostname} received a packet for ${dstCur} but is an end host, not a router, so it does not forward it.${cur.sys && cur.ifaces.filter((i) => i.ip).length > 1 ? ' (Linux: IP forwarding is off – net.ipv4.ip_forward = 0.)' : ''}`);
      ttl -= 1;
      if (ttl <= 0) {
        steps.push({ device: cur.hostname, deviceId: cur.id, action: 'time-exceeded', detail: `TTL expired at ${cur.hostname}; it returns ICMP Time Exceeded.`, ok: false, srcIp, dstIp: dstCur, ttl });
        return { ok: false, steps, path, reason: 'TTL expired', lastDeviceId: cur.id, ttlExpiredAt: { deviceId: cur.id, ip: inIf?.ip ?? cur.ifaces.find((i) => i.ip && i.adminUp)?.ip ?? '' }, srcIp: origSrc, finalSrcIp: srcIp, finalDst: dstCur };
      }
    }
    const lk = lookupRoute(topo, cur, dstCur);
    if (!lk.ok) return fail(lk.reason);
    const { egress, nextHop, route } = lk.hop;
    const egIf = getIface(cur, egress)!;
    if (first && !srcIp) srcIp = origSrc = egIf.ip;
    if (!egIf.ip) return fail(`${cur.hostname} ${egress} has no IP address, so it cannot send IP traffic.`);
    if (!first && cur.kind !== 'router' && iptActive(cur.sys) && srcIp) {
      const fw = iptEvaluate(cur.sys!, 'FORWARD', { pkt, src: srcIp, dst: dstCur, in: ingress, out: egress });
      if (!fw.allow) return fail(`${cur.hostname} did not forward the packet (${fw.why}). ${pktInfo(pkt, srcIp, dstCur)}.`);
    }
    if (!first && cur.kind !== 'router' && pkt.app?.proto === 'modbus' && !pkt.reply && cur.sys?.icsfwLive !== undefined && srcIp) {
      const d = icsfwDecide(parseIcsfw(cur.sys.icsfwLive).rules, srcIp, dstCur, pkt.app.unit, pkt.app.fc);
      if (!d.allow) {
        kernLog(cur.sys, `icsfw: DENY modbus SRC=${srcIp} DST=${dstCur} UNIT=${pkt.app.unit} FC=${pkt.app.fc} (${FC_NAMES[pkt.app.fc] ?? '?'}) ${d.rule ? `rule line ${d.rule.line}` : 'implicit deny'}`);
        return fail(`${cur.hostname}'s industrial DPI firewall blocked Modbus function ${pkt.app.fc} (${FC_NAMES[pkt.app.fc] ?? 'unknown'}) from ${srcIp} to ${dstCur} (${d.rule ? `rule on line ${d.rule.line}` : 'no rule allows it – implicit deny'}).`);
      }
    }

    // ---- egress processing on routers: NAT inside→outside, then outbound ACL
    if (!first && cur.kind === 'router' && cur.nat && inIf?.nat === 'inside' && egIf.nat === 'outside' && srcIp) {
      const st = cur.nat.statics.find((x) => x.inside === srcIp);
      let outside: string | undefined = st?.outside;
      if (!outside && cur.nat.overload && evalAcl(cur, cur.nat.overload.acl, srcIp, dstCur, pkt).permit && cur.acls?.some((a) => a.name === cur.nat!.overload!.acl)) {
        outside = getIface(cur, cur.nat.overload.iface)?.ip;
      }
      if (outside) {
        if (learn && !st) {
          cur.nat.translations = [...cur.nat.translations.filter((x) => !(x.inside === srcIp && x.peer === dstCur && x.proto === pkt.proto)), { inside: srcIp, outside, peer: dstCur, proto: pkt.proto, t: Date.now() }].slice(-50);
        }
        steps.push({ device: cur.hostname, deviceId: cur.id, action: 'nat', detail: `NAT ${st ? 'static' : 'overload (PAT)'}: source ${srcIp} → ${outside}.`, ok: true, srcIp: outside, dstIp: dstCur, ttl });
        if (!st && !learn) {
          // validators work on clones; still need the translation for the reply
          cur.nat.translations = [...cur.nat.translations, { inside: srcIp, outside, peer: dstCur, proto: pkt.proto, t: Date.now() }];
        }
        srcIp = outside;
      }
    }
    if (!first && cur.kind === 'router' && egIf.aclOut && srcIp) {
      const r = evalAcl(cur, egIf.aclOut, srcIp, dstCur, pkt, learn);
      if (!r.permit) return fail(`Denied by ACL ${egIf.aclOut} outbound on ${cur.hostname} ${shortIfName(egIf.name)} (${r.implicit ? 'implicit deny at the end of the list' : 'line ' + r.line}). ${pktInfo(pkt, srcIp, dstCur)}.`);
    }
    // ---- IPsec: interesting traffic leaving an interface with a crypto map is encrypted to the peer
    if (cur.kind === 'router' && egIf.cryptoMap && srcIp) {
      const tun = evalTunnel(topo, cur, egIf, srcIp, dstCur);
      if (tun.match) {
        if (!tun.up) return fail(`Traffic ${srcIp} → ${dstCur} matches crypto map ${tun.entry!.name} ${tun.entry!.seq} on ${cur.hostname}, but the IPsec tunnel to ${tun.entry!.peer ?? '?'} cannot be established: ${tun.reason}`);
        if (learn) {
          tun.entry!.encaps = (tun.entry!.encaps ?? 0) + 1;
          const back = tun.peerDev!.crypto?.maps.find((m) => m.name === tun.peerIface!.cryptoMap && m.peer === egIf.ip);
          if (back) back.decaps = (back.decaps ?? 0) + 1;
        }
        steps.push({ device: cur.hostname, deviceId: cur.id, action: 'tunnel', detail: `Encrypted with ESP and sent through the IPsec tunnel ${egIf.ip} → ${tun.entry!.peer} (crypto map ${tun.entry!.name} ${tun.entry!.seq}). The ISP only sees the outer, public addresses.`, ok: true, srcIp, dstIp: dstCur, ttl, egress });
        // the decapsulated packet continues its journey on the peer router
        ingress = tun.peerIface!.name;
        cur = tun.peerDev!;
        first = false;
        continue;
      }
    }

    // ARP resolution inside the broadcast domain of the egress interface
    const domain = broadcastDomain(topo, cur.id, egress);
    if (domain.storm !== undefined) return fail(`Broadcast storm in VLAN ${domain.storm}: a switching loop exists and spanning tree is disabled, so broadcasts (including this ARP) circulate forever and saturate the segment. Re-enable STP or break the loop.`);
    let owners = domain.filter((e) => {
      const d = getDevice(topo, e.dev);
      const i = getIface(d, e.iface);
      return i?.ip === nextHop && i.adminUp;
    });
    if (!owners.length) {
      const proxy = natProxyOwner(topo, domain, nextHop);
      if (proxy) owners = [proxy];
    }
    let vmac: string | undefined;
    if (!owners.length) {
      const vip = domain.find((e) => {
        const d = getDevice(topo, e.dev);
        const i = getIface(d, e.iface);
        return i?.standby?.ip === nextHop && hsrpOwner(topo, d.id, i.name);
      });
      if (vip) {
        owners = [vip];
        vmac = hsrpVipOf(getIface(getDevice(topo, vip.dev), vip.iface)!).mac;
      }
    }
    if (!owners.length) {
      const elsewhere = topo.devices.find((d) => d.id !== cur.id && d.ifaces.some((i) => i.ip === nextHop));
      let why = `ARP request from ${cur.hostname} (${egIf.ip}) for ${nextHop} received no reply.`;
      if (elsewhere) {
        const oi = elsewhere.ifaces.find((i) => i.ip === nextHop)!;
        if (!oi.adminUp) why += ` ${elsewhere.hostname} owns ${nextHop} but ${oi.name} is shut down.`;
        else why += ` ${elsewhere.hostname} owns ${nextHop} but is not in the same broadcast domain – check cabling, interface status, VLAN membership and trunks.`;
      } else why += ` No device on the network is configured with ${nextHop}.`;
      if (nextHop !== dstCur) why += ` (${nextHop} is the next hop chosen by route ${route.network}/${route.prefix}.)`;
      if (learn) capture(cur, { iface: egress, dir: 'out', srcMac: egIf.mac, dstMac: 'ff:ff:ff:ff:ff:ff', kind: 'arp-request', srcIp: egIf.ip, dstIp: nextHop, info: `ARP, Request who-has ${nextHop} tell ${egIf.ip}` });
      return fail(why);
    }
    if (l2secActive(topo)) {
      // ARP spoofing: a host in this broadcast domain answers for nextHop with gratuitous ARP replies.
      // Unless Dynamic ARP Inspection drops them on the way, they win the race and poison the cache.
      for (const e of domain) {
        const sd = getDevice(topo, e.dev);
        if (sd.id === cur.id || !sd.attack?.arpSpoof?.includes(nextHop)) continue;
        const sIf = getIface(sd, e.iface)!;
        const back = [...(domain.paths?.get(`${e.dev}|${e.iface}`) ?? [])].reverse();
        const vlan = pathVlan(topo, sd.id, e.iface, back);
        if (arpBlockedAt(topo, sd.id, back, vlan, sIf.mac, nextHop)) continue;
        if (learn) {
          capture(cur, { iface: egress, dir: 'in', srcMac: sIf.mac, dstMac: egIf.mac, kind: 'arp-reply', srcIp: nextHop, dstIp: egIf.ip, info: `ARP, Reply ${nextHop} is-at ${sIf.mac} (unsolicited)` });
          upsertArp(cur, { ip: nextHop, mac: sIf.mac, iface: egress });
        }
        return fail(`ARP cache poisoned: ${cur.hostname} resolved ${nextHop} to ${sIf.mac}, which belongs to ${sd.hostname} (${sIf.ip ?? 'no IP'}), not the real owner of ${nextHop}. ${sd.hostname} keeps sending unsolicited ARP replies (ARP spoofing), intercepts the traffic and does not forward it.`);
      }
    }
    const target = owners[0];
    if (l2secActive(topo)) {
      // Dynamic ARP Inspection also checks legitimate ARP: the request and the reply must each match a binding
      // (or enter through a trusted port) on every DAI-enabled switch they cross.
      const fwd = domain.paths?.get(`${target.dev}|${target.iface}`) ?? [];
      const vlan = pathVlan(topo, cur.id, egress, fwd);
      const tI = getIface(getDevice(topo, target.dev), target.iface)!;
      const q = egIf.ip ? arpBlockedAt(topo, cur.id, fwd, vlan, egIf.mac, egIf.ip) : undefined;
      const r = q ? undefined : arpBlockedAt(topo, target.dev, [...fwd].reverse(), vlan, vmac ?? tI.mac, nextHop);
      const hit = q ?? r;
      if (hit) {
        const who = q ? `${cur.hostname}'s ARP request (${egIf.ip} / ${egIf.mac})` : `${getDevice(topo, target.dev).hostname}'s ARP reply (${nextHop} / ${vmac ?? tI.mac})`;
        return fail(`Dynamic ARP Inspection on ${hit.sw.hostname} dropped ${who} arriving on untrusted port ${shortIfName(hit.port.name)} in VLAN ${vlan}: no DHCP snooping binding matches it. Trust ports that face switches and routers, and add a static binding (ip source binding) for hosts with static addresses.`);
      }
    }
    links.push(...(domain.paths?.get(`${target.dev}|${target.iface}`) ?? []));
    const tDev = getDevice(topo, target.dev);
    const tIf0 = getIface(tDev, target.iface)!;
    const tIf = vmac ? { ...tIf0, mac: vmac } : tIf0;
    if (owners.length > 1) {
      const names = owners.map((o) => getDevice(topo, o.dev).hostname).join(', ');
      steps.push({ device: cur.hostname, deviceId: cur.id, action: 'arp', detail: `IP CONFLICT: ${owners.length} devices answered ARP for ${nextHop} (${names}). Traffic may reach the wrong host.`, ok: false, dstIp: nextHop });
    }
    if (learn) {
      const cached = cur.arp.some((a) => a.ip === nextHop && a.mac === tIf.mac);
      if (!cached) {
        const req = { srcMac: egIf.mac, dstMac: 'ff:ff:ff:ff:ff:ff', kind: 'arp-request' as const, srcIp: egIf.ip, dstIp: nextHop, info: `ARP, Request who-has ${nextHop} tell ${egIf.ip}` };
        const rep = { srcMac: tIf.mac, dstMac: egIf.mac, kind: 'arp-reply' as const, srcIp: nextHop, dstIp: egIf.ip, info: `ARP, Reply ${nextHop} is-at ${tIf.mac}` };
        capture(cur, { ...req, iface: egress, dir: 'out' });
        capture(tDev, { ...req, iface: tIf.name, dir: 'in' });
        capture(tDev, { ...rep, iface: tIf.name, dir: 'out' });
        capture(cur, { ...rep, iface: egress, dir: 'in' });
      }
      upsertArp(cur, { ip: nextHop, mac: tIf.mac, iface: egress });
      upsertArp(tDev, { ip: egIf.ip, mac: egIf.mac, iface: tIf.name });
      const f = { srcMac: egIf.mac, dstMac: tIf.mac, kind: 'ip' as const, srcIp, dstIp: dstCur, proto: pkt.proto, sport: pkt.sport, dport: pkt.dport, ttl, info: pktInfo(pkt, srcIp!, dstCur) };
      capture(cur, { ...f, iface: egress, dir: 'out' });
      capture(tDev, { ...f, iface: tIf.name, dir: 'in' });
    }
    steps.push({
      device: cur.hostname,
      deviceId: cur.id,
      action: first ? 'originate' : 'forward',
      detail: `${first ? 'Sends' : 'Routes'} packet out ${egress} toward ${nextHop === dstCur ? dstCur + ' (directly connected)' : 'next hop ' + nextHop} using route ${route.code} ${route.network}/${route.prefix}. ARP resolved ${nextHop} → ${tIf.mac}.`,
      ok: true,
      srcIp,
      dstIp: dstCur,
      srcMac: egIf.mac,
      dstMac: tIf.mac,
      ttl,
      egress,
    });
    ingress = tIf.name;
    cur = tDev;
    first = false;
  }
  return fail('Routing loop detected (hop limit reached).');
}

export function ping(topo: Topology, srcId: string, dst: string, opts: { learnArp?: boolean } = {}): PingResult {
  const forward = deliver(topo, srcId, dst, { learnArp: opts.learnArp, pkt: ECHO });
  if (!forward.ok) return { ok: false, forward, reason: forward.reason, srcIp: forward.srcIp };
  const replier = forward.lastDeviceId!;
  if (!forward.finalSrcIp) return { ok: false, forward, reason: 'No source address available.' };
  const reply = deliver(topo, replier, forward.finalSrcIp, { learnArp: opts.learnArp, srcIp: forward.finalDst, pkt: { proto: 'icmp', icmpType: 'echo-reply', reply: true } });
  if (!reply.ok) {
    return { ok: false, forward, reply, srcIp: forward.srcIp, reason: `Echo request reached ${getDevice(topo, replier).hostname}, but the reply failed: ${reply.reason}` };
  }
  return { ok: true, forward, reply, srcIp: forward.srcIp };
}

/** Non-mutating reachability test used by validators. */
export function canReach(topo: Topology, srcId: string, dst: string): PingResult {
  const t = cloneTopo(topo);
  return ping(t, srcId, dst);
}

export interface ConnResult {
  ok: boolean;
  refused?: boolean;
  forward: DeliveryResult;
  reply?: DeliveryResult;
  reason?: string;
  server?: Device;
}

/** TCP connect / UDP request to a service: path + filtering + a listening, running service + the return path. */
export function connectService(topo: Topology, srcId: string, dst: string, proto: 'tcp' | 'udp', port: number, opts: { learnArp?: boolean } = {}): ConnResult {
  const sport = 40000 + ((port * 7919) % 20000);
  const forward = deliver(topo, srcId, dst, { learnArp: opts.learnArp, pkt: { proto, sport, dport: port } });
  if (!forward.ok) return { ok: false, forward, reason: forward.reason };
  const server = getDevice(topo, forward.lastDeviceId!);
  const svc = serviceOn(server, proto, port);
  const reply = deliver(topo, server.id, forward.finalSrcIp!, { learnArp: opts.learnArp, srcIp: forward.finalDst, pkt: { proto, sport: port, dport: sport, reply: true } });
  if (!reply.ok) return { ok: false, forward, reply, server, reason: `Request reached ${server.hostname}, but the response failed: ${reply.reason}` };
  if (!svc) return { ok: false, refused: true, forward, reply, server, reason: `${server.hostname} is reachable but nothing is listening on ${proto}/${port}${proto === 'tcp' ? ' – it answers with a TCP RST (connection refused)' : ''}.` };
  return { ok: true, forward, reply, server };
}

export function serviceOn(dev: Device, proto: 'tcp' | 'udp', port: number) {
  if (dev.kind === 'router' && proto === 'udp' && port === 53 && dev.dnsServer) return { name: 'IOS DNS server', proto, port, running: true };
  return dev.services?.find((s) => s.proto === proto && s.port === port && s.running);
}

export interface TraceHop {
  ttl: number;
  ip?: string;
  host?: string;
  reached: boolean;
}

export function traceroute(topo: Topology, srcId: string, dst: string, maxHops = 30): { hops: TraceHop[]; reason?: string } {
  const hops: TraceHop[] = [];
  let stars = 0;
  let reason: string | undefined;
  for (let ttl = 1; ttl <= maxHops; ttl++) {
    const r = deliver(topo, srcId, dst, { ttl });
    if (r.ok) {
      const back = deliver(topo, r.lastDeviceId!, r.finalSrcIp!, { srcIp: r.finalDst, pkt: { proto: 'icmp', icmpType: 'echo-reply', reply: true } });
      hops.push(back.ok ? { ttl, ip: dst, host: getDevice(topo, r.lastDeviceId!).hostname, reached: true } : { ttl, reached: false });
      if (!back.ok) reason = back.reason;
      return { hops, reason };
    }
    if (r.ttlExpiredAt) {
      const rd = getDevice(topo, r.ttlExpiredAt.deviceId);
      const back = deliver(topo, rd.id, r.finalSrcIp!, {});
      hops.push(back.ok ? { ttl, ip: r.ttlExpiredAt.ip, host: rd.hostname, reached: false } : { ttl, reached: false });
      stars = back.ok ? 0 : stars + 1;
    } else {
      hops.push({ ttl, reached: false });
      reason = r.reason;
      stars++;
    }
    if (stars >= 3) break;
  }
  return { hops, reason };
}

/** Pairs of devices that share an IP address (on admin-up interfaces). */
export function duplicateIps(topo: Topology): { ip: string; devices: string[] }[] {
  const map = new Map<string, string[]>();
  for (const d of topo.devices) for (const i of d.ifaces) if (i.ip && i.adminUp) map.set(i.ip, [...(map.get(i.ip) ?? []), d.hostname]);
  return [...map.entries()].filter(([, v]) => v.length > 1).map(([ip, devices]) => ({ ip, devices }));
}

export function primaryIp(dev: Device): string | undefined {
  return dev.ifaces.find((i) => i.ip)?.ip;
}

export function sortIp(a: string, b: string) {
  return ipToInt(a) - ipToInt(b);
}
