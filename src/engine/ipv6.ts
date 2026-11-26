// IPv6: addressing (global, EUI-64, link-local, SLAAC), neighbour discovery over the layer-2 domain,
// static routes, OSPFv3 and packet delivery.
// Simplifications: no DHCPv6, no privacy/temporary addresses, no DAD timers (duplicates are reported
// by validators instead), no IPv6 ACLs/NAT, no extension headers; every router advertising a /64 with
// ipv6 unicast-routing enabled sends RAs (no "ipv6 nd ra suppress").

import { memo } from './l2';
import { broadcastDomain, getDevice, getIface, operUp } from './network';
import { ipToInt } from './ip';
import type { DeliveryResult, Device, Iface, Topology, TraceStep } from './types';

const FULL = (1n << 128n) - 1n;

export function parse6(s: string): bigint | null {
  s = s.trim().toLowerCase();
  if (!s || /[^0-9a-f:]/.test(s) || (s.match(/::/g) ?? []).length > 1) return null;
  const [l, r] = s.includes('::') ? s.split('::') : [s, undefined];
  const left = l ? l.split(':') : [];
  const right = r !== undefined ? (r ? r.split(':') : []) : [];
  if (r === undefined && left.length !== 8) return null;
  if (r !== undefined && left.length + right.length > 7) return null;
  const parts = [...left, ...Array(8 - left.length - right.length).fill('0'), ...right];
  let v = 0n;
  for (const p of parts) {
    if (!/^[0-9a-f]{1,4}$/.test(p)) return null;
    v = (v << 16n) | BigInt(parseInt(p, 16));
  }
  return v;
}
export const isV6 = (s: string) => parse6(s) !== null;

/** RFC 5952 compressed form. */
export function fmt6(v: bigint): string {
  const h = Array.from({ length: 8 }, (_, i) => Number((v >> BigInt(112 - i * 16)) & 0xffffn));
  let best = -1;
  let bestLen = 1;
  for (let i = 0; i < 8; ) {
    if (h[i] !== 0) {
      i++;
      continue;
    }
    let j = i;
    while (j < 8 && h[j] === 0) j++;
    if (j - i > bestLen) {
      best = i;
      bestLen = j - i;
    }
    i = j;
  }
  const hex = h.map((x) => x.toString(16));
  if (best < 0) return hex.join(':');
  return `${hex.slice(0, best).join(':')}::${hex.slice(best + bestLen).join(':')}`;
}
export const norm6 = (s: string) => {
  const v = parse6(s);
  return v === null ? s : fmt6(v);
};
export const mask6 = (p: number) => (p === 0 ? 0n : (FULL << BigInt(128 - p)) & FULL);
export const net6 = (addr: string, p: number) => fmt6(parse6(addr)! & mask6(p));
export function in6(addr: string, net: string, p: number) {
  const a = parse6(addr);
  const n = parse6(net);
  return a !== null && n !== null && (a & mask6(p)) === (n & mask6(p));
}
export const isLinkLocal = (a: string) => in6(a, 'fe80::', 10);

/** Modified EUI-64 interface identifier from a MAC (flip the U/L bit, insert ff:fe). */
export function eui64(mac: string): bigint {
  const b = mac.split(/[:.-]/).join('').match(/../g)!.map((x) => parseInt(x, 16));
  b[0] ^= 0x02;
  const id = [...b.slice(0, 3), 0xff, 0xfe, ...b.slice(3)];
  return id.reduce((acc, x) => (acc << 8n) | BigInt(x), 0n);
}
export const withEui = (prefixAddr: string, mac: string) => fmt6((parse6(prefixAddr)! & mask6(64)) | eui64(mac));

const isHost = (d: Device) => d.kind === 'pc' || d.kind === 'server';

/** Link-local address of an interface (hosts always have one; routers once IPv6 is enabled on it). */
export function linkLocal(d: Device, i: Iface): string | undefined {
  if (i.v6ll) return i.v6ll;
  if (d.kind === 'switch' || i.virtual) return undefined;
  if (isHost(d) || i.v6enable || i.v6?.length) return fmt6(parse6('fe80::')! | eui64(i.mac));
  return undefined;
}

export interface Addr6 {
  addr: string;
  prefix: number;
  scope: 'global' | 'link';
  origin: 'manual' | 'eui-64' | 'slaac' | 'link-local';
}

/** Routers sending router advertisements on the segment of (d, i). */
export function raSources(t: Topology, d: Device, i: Iface) {
  const out: { dev: Device; iface: Iface; ll: string; prefixes: { net: string; prefix: number }[] }[] = [];
  for (const e of broadcastDomain(t, d.id, i.name)) {
    const rd = getDevice(t, e.dev);
    if (rd.kind !== 'router' || !rd.v6routing) continue;
    const ri = getIface(rd, e.iface)!;
    const ll = linkLocal(rd, ri);
    if (!ll || !ri.adminUp) continue;
    out.push({ dev: rd, iface: ri, ll, prefixes: (ri.v6 ?? []).filter((a) => a.prefix === 64).map((a) => ({ net: net6(a.addr, 64), prefix: 64 })) });
  }
  return out;
}

export function addrs6(t: Topology, d: Device, i: Iface): Addr6[] {
  const out: Addr6[] = [];
  const ll = linkLocal(d, i);
  if (!ll) return out;
  out.push({ addr: ll, prefix: 64, scope: 'link', origin: 'link-local' });
  for (const a of i.v6 ?? []) out.push({ addr: a.addr, prefix: a.prefix, scope: 'global', origin: a.eui64 ? 'eui-64' : 'manual' });
  if (isHost(d) && i.slaac !== false && operUp(t, d.id, i.name)) {
    for (const ra of raSources(t, d, i))
      for (const p of ra.prefixes) {
        const a = withEui(p.net, i.mac);
        if (!out.some((x) => x.addr === a)) out.push({ addr: a, prefix: 64, scope: 'global', origin: 'slaac' });
      }
  }
  return out;
}

export function owns6(t: Topology, d: Device, a: string) {
  const n = norm6(a);
  if (n === '::1') return true;
  return d.ifaces.some((i) => addrs6(t, d, i).some((x) => x.addr === n));
}

export interface Route6 {
  code: 'C' | 'L' | 'S' | 'O' | 'OE2' | 'ND';
  net: string;
  prefix: number;
  nextHop?: string;
  iface: string;
  ad: number;
  metric: number;
}

/** IPv6 routing table (routers) / host table (connected, RA default, static). */
export function routes6(t: Topology, d: Device): Route6[] {
  const out: Route6[] = [];
  for (const i of d.ifaces) {
    if (!operUp(t, d.id, i.name)) continue;
    for (const a of addrs6(t, d, i)) {
      if (a.scope === 'link') continue;
      const n = net6(a.addr, a.prefix);
      if (!out.some((r) => r.code === 'C' && r.net === n && r.prefix === a.prefix)) out.push({ code: 'C', net: n, prefix: a.prefix, iface: i.name, ad: 0, metric: 0 });
      if (d.kind === 'router') out.push({ code: 'L', net: a.addr, prefix: 128, iface: i.name, ad: 0, metric: 0 });
    }
  }
  const conn = out.filter((r) => r.code === 'C');
  for (const r of d.v6routes ?? []) {
    if (r.iface && !operUp(t, d.id, r.iface)) continue;
    if (r.nextHop && isLinkLocal(r.nextHop)) {
      if (!r.iface) continue; // IOS rejects a link-local next hop without an interface
      out.push({ code: 'S', net: r.net, prefix: r.prefix, nextHop: r.nextHop, iface: r.iface, ad: 1, metric: 0 });
      continue;
    }
    if (r.nextHop) {
      const c = conn.find((x) => in6(r.nextHop!, x.net, x.prefix));
      if (c) out.push({ code: 'S', net: r.net, prefix: r.prefix, nextHop: r.nextHop, iface: r.iface ?? c.iface, ad: 1, metric: 0 });
      continue;
    }
    if (r.iface) out.push({ code: 'S', net: r.net, prefix: r.prefix, iface: r.iface, ad: 1, metric: 0 });
  }
  if (d.kind === 'router') {
    for (const r of ospf6State(t).routes[d.id] ?? []) if (!out.some((x) => x.net === r.net && x.prefix === r.prefix && x.ad <= 110)) out.push(r);
  } else {
    if (d.gw6) {
      const i = d.gw6.iface ?? d.ifaces[0]?.name;
      if (i && operUp(t, d.id, i) && !out.some((r) => r.prefix === 0)) out.push({ code: 'S', net: '::', prefix: 0, nextHop: norm6(d.gw6.ip), iface: i, ad: 1, metric: 1024 });
    }
    for (const i of d.ifaces) {
      if (i.slaac === false || !operUp(t, d.id, i.name) || out.some((r) => r.prefix === 0)) continue;
      const ra = raSources(t, d, i)[0];
      if (ra) out.push({ code: 'ND', net: '::', prefix: 0, nextHop: ra.ll, iface: i.name, ad: 1, metric: 1024 });
    }
  }
  return out;
}

export function lookup6(t: Topology, d: Device, dst: string) {
  const cand = routes6(t, d).filter((r) => r.code !== 'L' && in6(dst, r.net, r.prefix));
  if (isLinkLocal(dst)) return null; // link-local needs an explicit interface; handled by caller
  cand.sort((a, b) => b.prefix - a.prefix || a.ad - b.ad);
  return cand[0] ?? null;
}

/** Neighbour discovery: who owns address `a` on the segment of (d, ifn)? */
export function ndResolve(t: Topology, d: Device, ifn: string, a: string) {
  const dom = broadcastDomain(t, d.id, ifn);
  if (dom.storm !== undefined) return { storm: dom.storm };
  for (const e of dom) {
    const od = getDevice(t, e.dev);
    const oi = getIface(od, e.iface)!;
    if (oi.adminUp && addrs6(t, od, oi).some((x) => x.addr === norm6(a))) return { dev: od, iface: oi, links: dom.paths?.get(`${e.dev}|${e.iface}`) ?? [] };
  }
  return {};
}

/** Pick a source address for traffic from d toward dst leaving `ifn`. */
export function source6(t: Topology, d: Device, ifn: string, dst: string): string | undefined {
  const i = getIface(d, ifn);
  if (!i) return undefined;
  const as = addrs6(t, d, i);
  if (isLinkLocal(dst)) return as.find((x) => x.scope === 'link')?.addr;
  return (as.find((x) => x.scope === 'global' && in6(dst, x.addr, x.prefix)) ?? as.find((x) => x.scope === 'global') ?? as[0])?.addr;
}

export function deliver6(t: Topology, srcId: string, dstRaw: string, opts: { srcIp?: string; outIface?: string } = {}): DeliveryResult {
  const dst = norm6(dstRaw);
  const steps: TraceStep[] = [];
  const path: string[] = [];
  const links: string[] = [];
  let cur = getDevice(t, srcId);
  let src = opts.srcIp ? norm6(opts.srcIp) : undefined;
  let hl = 64;
  let first = true;
  const fail = (reason: string): DeliveryResult => {
    steps.push({ device: cur.hostname, deviceId: cur.id, action: 'drop', detail: reason, ok: false, srcIp: src, dstIp: dst, ttl: hl });
    return { ok: false, steps, path, reason, lastDeviceId: cur.id, srcIp: src, finalSrcIp: src, finalDst: dst, links };
  };
  for (let guard = 0; guard < 40; guard++) {
    path.push(cur.id);
    if (owns6(t, cur, dst)) {
      steps.push({ device: cur.hostname, deviceId: cur.id, action: 'deliver', detail: `${cur.hostname} owns ${dst} and accepts the packet.`, ok: true, srcIp: src, dstIp: dst, ttl: hl });
      return { ok: true, steps, path, links, lastDeviceId: cur.id, srcIp: src, finalSrcIp: src, finalDst: dst };
    }
    if (!first) {
      if (cur.kind !== 'router') return fail(`${cur.hostname} received a packet for ${dst} but is an end host, so it does not forward it.`);
      if (!cur.v6routing) return fail(`${cur.hostname} does not forward IPv6: "ipv6 unicast-routing" is not enabled (an IOS router without it behaves like an IPv6 host).`);
      hl -= 1;
      if (hl <= 0) return fail('Hop limit exceeded');
    }
    let egress: string;
    let nh: string;
    if (isLinkLocal(dst)) {
      if (!first || !opts.outIface) return fail(`${dst} is a link-local address – it is only valid on one link; specify the outgoing interface (e.g. ping ${dst}%eth0).`);
      egress = opts.outIface;
      nh = dst;
    } else {
      const r = lookup6(t, cur, dst);
      if (!r) return fail(`${cur.hostname} has no IPv6 route to ${dst}${cur.kind !== 'router' ? ' (no global address/default router – is a router sending RAs on this link, or a static default configured?)' : ''}.`);
      egress = r.iface;
      nh = r.nextHop ?? dst;
    }
    if (!operUp(t, cur.id, egress)) return fail(`${cur.hostname} ${egress} is down.`);
    if (first && !src) src = source6(t, cur, egress, dst);
    if (!src) return fail(`${cur.hostname} has no IPv6 address on ${egress}.`);
    const nd = ndResolve(t, cur, egress, nh);
    if ('storm' in nd && nd.storm !== undefined) return fail(`Broadcast storm in VLAN ${nd.storm}: neighbour discovery cannot complete.`);
    if (!nd.dev) return fail(`Neighbour discovery for ${nh} on ${cur.hostname} ${egress} got no Neighbor Advertisement – nothing on that link owns the address.`);
    steps.push({ device: cur.hostname, deviceId: cur.id, action: 'forward', detail: `${first ? 'Sends' : 'Routes'} to ${nh === dst ? dst + ' (on-link)' : 'next hop ' + nh} out ${egress} (NDP resolved ${nh} → ${nd.iface!.mac}).`, ok: true, srcIp: src, dstIp: dst, ttl: hl, egress });
    links.push(...(nd.links ?? []));
    cur = nd.dev;
    first = false;
  }
  return fail('Routing loop.');
}

export function ping6(t: Topology, srcId: string, dst: string, outIface?: string) {
  const forward = deliver6(t, srcId, dst, { outIface });
  if (!forward.ok) return { ok: false, forward, reason: forward.reason, srcIp: forward.srcIp };
  const back = deliver6(t, forward.lastDeviceId!, forward.finalSrcIp!, { srcIp: forward.finalDst, outIface: isLinkLocal(forward.finalSrcIp!) ? ndBackIface(t, forward) : undefined });
  if (!back.ok) return { ok: false, forward, reply: back, srcIp: forward.srcIp, reason: `Echo request reached ${getDevice(t, forward.lastDeviceId!).hostname}, but the reply failed: ${back.reason}` };
  return { ok: true, forward, reply: back, srcIp: forward.srcIp };
}
function ndBackIface(t: Topology, f: DeliveryResult) {
  const d = getDevice(t, f.lastDeviceId!);
  return d.ifaces.find((i) => addrs6(t, d, i).some((a) => a.addr === f.finalDst))?.name;
}
export const canReach6 = (t: Topology, a: string, b: string) => ping6(JSON.parse(JSON.stringify(t)), a, b);

// ---------------- OSPFv3 ----------------
export interface Ospf6State {
  rid: Record<string, string | undefined>;
  neighbors: Record<string, { id: string; rid: string; iface: string; ll: string }[]>;
  problems: Record<string, string[]>;
  routes: Record<string, Route6[]>;
}

export function ospf6Rid(t: Topology, d: Device) {
  if (d.ospf6?.routerId) return d.ospf6.routerId;
  const ips = d.ifaces.filter((i) => i.ip && operUp(t, d.id, i.name)).map((i) => i.ip!);
  return ips.sort((a, b) => ipToInt(b) - ipToInt(a))[0];
}

export function ospf6State(t: Topology): Ospf6State {
  return memo(t, 'ospf6', () => {
    const st: Ospf6State = { rid: {}, neighbors: {}, problems: {}, routes: {} };
    const rs = t.devices.filter((d) => d.kind === 'router' && d.v6routing && d.ifaces.some((i) => i.ospf6));
    const live = new Set<string>();
    for (const r of rs) {
      st.neighbors[r.id] = [];
      st.problems[r.id] = [];
      st.rid[r.id] = ospf6Rid(t, r);
      if (!st.rid[r.id]) st.problems[r.id].push('%OSPFv3-4-NORTRID: OSPFv3 process could not pick a router-id – configure "router-id" under "ipv6 router ospf" (this router has no IPv4 address).');
      else live.add(r.id);
    }
    const adj = new Map<string, { to: string; iface: string; ll: string; cost: number }[]>();
    for (const r of rs) {
      adj.set(r.id, []);
      if (!live.has(r.id)) continue;
      for (const i of r.ifaces) {
        if (!i.ospf6 || !operUp(t, r.id, i.name) || !linkLocal(r, i)) continue;
        for (const e of broadcastDomain(t, r.id, i.name)) {
          const od = getDevice(t, e.dev);
          if (od.id === r.id || !live.has(od.id)) continue;
          const oi = getIface(od, e.iface)!;
          if (!oi.ospf6 || !oi.adminUp) continue;
          if (oi.ospf6.area !== i.ospf6.area) {
            st.problems[r.id].push(`${i.name}: hello from ${st.rid[od.id]} rejected – area mismatch (${i.ospf6.area} vs ${oi.ospf6.area}).`);
            continue;
          }
          if (st.rid[od.id] === st.rid[r.id]) {
            st.problems[r.id].push(`%OSPFv3-4-DUP_RTRID: duplicate router-id ${st.rid[r.id]} with ${od.hostname}.`);
            continue;
          }
          const ll = linkLocal(od, oi)!;
          st.neighbors[r.id].push({ id: od.id, rid: st.rid[od.id]!, iface: i.name, ll });
          adj.get(r.id)!.push({ to: od.id, iface: i.name, ll, cost: i.ospfCost ?? 1 });
        }
      }
    }
    // advertised prefixes per router
    const pfx = new Map<string, { net: string; prefix: number; cost: number }[]>();
    for (const r of rs) pfx.set(r.id, live.has(r.id) ? r.ifaces.filter((i) => i.ospf6 && operUp(t, r.id, i.name)).flatMap((i) => (i.v6 ?? []).map((a) => ({ net: net6(a.addr, a.prefix), prefix: a.prefix, cost: i.ospfCost ?? 1 }))) : []);
    for (const r of rs) {
      st.routes[r.id] = [];
      if (!live.has(r.id)) continue;
      const dist = new Map<string, { d: number; first?: { iface: string; ll: string } }>([[r.id, { d: 0 }]]);
      const q = [r.id];
      const done = new Set<string>();
      while (q.length) {
        q.sort((a, b) => dist.get(a)!.d - dist.get(b)!.d);
        const u = q.shift()!;
        if (done.has(u)) continue;
        done.add(u);
        for (const e of adj.get(u) ?? []) {
          // only use two-way adjacencies
          if (!(adj.get(e.to) ?? []).some((x) => x.to === u)) continue;
          const nd = dist.get(u)!.d + e.cost;
          if (!dist.has(e.to) || nd < dist.get(e.to)!.d) {
            dist.set(e.to, { d: nd, first: u === r.id ? { iface: e.iface, ll: e.ll } : dist.get(u)!.first });
            q.push(e.to);
          }
        }
      }
      const own = new Set(r.ifaces.flatMap((i) => (i.v6 ?? []).map((a) => `${net6(a.addr, a.prefix)}/${a.prefix}`)));
      for (const [id, v] of dist) {
        if (id === r.id || !v.first) continue;
        const od = getDevice(t, id);
        if (od.ospf6?.defaultOriginate && (od.v6routes ?? []).some((x) => x.prefix === 0) && !(r.v6routes ?? []).some((x) => x.prefix === 0)) {
          const ex = st.routes[r.id].find((x) => x.prefix === 0);
          if (!ex || ex.metric > v.d) {
            if (ex) st.routes[r.id] = st.routes[r.id].filter((x) => x !== ex);
            st.routes[r.id].push({ code: 'OE2', net: '::', prefix: 0, nextHop: v.first.ll, iface: v.first.iface, ad: 110, metric: 1 });
          }
        }
        for (const p of pfx.get(id) ?? []) {
          const k = `${p.net}/${p.prefix}`;
          if (own.has(k)) continue;
          const m = v.d + p.cost;
          const ex = st.routes[r.id].find((x) => x.net === p.net && x.prefix === p.prefix);
          if (ex && ex.metric <= m) continue;
          if (ex) st.routes[r.id] = st.routes[r.id].filter((x) => x !== ex);
          st.routes[r.id].push({ code: 'O', net: p.net, prefix: p.prefix, nextHop: v.first.ll, iface: v.first.iface, ad: 110, metric: m });
        }
      }
    }
    return st;
  });
}

/** Parse "2001:db8:1::1/64" → {addr, prefix}. */
export function parsePrefix6(s: string): { addr: string; prefix: number } | null {
  const m = s.match(/^([0-9a-fA-F:]+)\/(\d{1,3})$/);
  if (!m || !isV6(m[1]) || Number(m[2]) > 128) return null;
  return { addr: norm6(m[1]), prefix: Number(m[2]) };
}
