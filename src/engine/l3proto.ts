// Layer-3 control plane: OSPFv2 (multi-area, summarisation, default origination) and HSRP.
//
// Simplifications (documented for learners): adjacencies form instantly when parameters match (no
// timers/states other than FULL); one best path per prefix (no ECMP); inter-area routes are computed on
// the whole adjacency graph rather than per-area SPF; cost uses a 100 Mbps reference (every interface 1
// unless "ip ospf cost" is set).

import { matchAddr } from './acl';
import { inSubnet, ipToInt, networkAddr, parseCidr, prefixToMask } from './ip';
import { memo } from './l2';
import { broadcastDomain, operUp, type RouteEntry } from './network';
import type { Device, Iface, Topology } from './types';

const dev = (t: Topology, id: string) => t.devices.find((d) => d.id === id)!;

export interface OspfIf {
  iface: string;
  ip: string;
  prefix: number;
  area: number;
  cost: number;
  passive: boolean;
  hello: number;
  dead: number;
}

export interface OspfNeighbor {
  rid: string;
  ip: string;
  iface: string; // local interface
  peerDev: string;
  role: 'DR' | 'BDR' | 'DROTHER';
}

export interface OspfState {
  rid: Record<string, string>;
  ifs: Record<string, OspfIf[]>;
  neighbors: Record<string, OspfNeighbor[]>;
  problems: Record<string, string[]>; // per router: IOS-style debug lines explaining failed adjacencies
  routes: Record<string, RouteEntry[]>;
}

export function ospfIfs(t: Topology, d: Device): OspfIf[] {
  if (!d.ospf) return [];
  const out: OspfIf[] = [];
  for (const i of d.ifaces) {
    if (!i.ip || i.prefix === undefined || !operUp(t, d.id, i.name)) continue;
    const n = d.ospf.networks.find((x) => matchAddr(i.ip!, { ip: x.ip, wildcard: x.wildcard }));
    if (!n) continue;
    out.push({ iface: i.name, ip: i.ip, prefix: i.prefix, area: n.area, cost: i.ospfCost ?? 1, passive: d.ospf.passive.includes(i.name), hello: i.ospfHello ?? 10, dead: i.ospfDead ?? (i.ospfHello ? i.ospfHello * 4 : 40) });
  }
  return out;
}

export function routerId(t: Topology, d: Device): string | undefined {
  if (d.ospf?.routerId) return d.ospf.routerId;
  const ips = d.ifaces.filter((i) => i.ip && operUp(t, d.id, i.name)).map((i) => i.ip!);
  return ips.sort((a, b) => ipToInt(b) - ipToInt(a))[0];
}

export function ospfState(t: Topology): OspfState {
  return memo(t, 'ospf', () => {
    const routers = t.devices.filter((d) => d.kind === 'router' && d.ospf);
    const st: OspfState = { rid: {}, ifs: {}, neighbors: {}, problems: {}, routes: {} };
    for (const r of routers) {
      st.rid[r.id] = routerId(t, r) ?? '0.0.0.0';
      st.ifs[r.id] = ospfIfs(t, r);
      st.neighbors[r.id] = [];
      st.problems[r.id] = [];
    }
    // adjacency formation per segment
    const adj = new Map<string, { to: string; cost: number; nh: string; iface: string }[]>();
    for (const r of routers) adj.set(r.id, []);
    for (const r of routers) {
      for (const oi of st.ifs[r.id]) {
        if (oi.passive) continue;
        const dom = broadcastDomain(t, r.id, oi.iface);
        const segment: { d: Device; oi: OspfIf }[] = [{ d: r, oi }];
        for (const e of dom) {
          const pd = dev(t, e.dev);
          if (pd.kind !== 'router') continue;
          const pi = pd.ifaces.find((x) => x.name === e.iface)!;
          const poi = st.ifs[pd.id]?.find((x) => x.iface === e.iface);
          const p = st.problems[r.id];
          const tag = `from ${oi.iface} ${pi.ip ?? ''}`;
          if (!pd.ospf || !poi) continue; // no hellos from the far side: OSPF not enabled there (or no network statement)
          if (poi.passive) continue; // passive: sends no hellos
          if (poi.area !== oi.area) {
            p.push(`OSPF-4-ERRRCV: Received invalid packet: mismatched area ID from backbone area ${tag} (local area ${oi.area}, neighbour area ${poi.area})`);
            continue;
          }
          if (poi.hello !== oi.hello || poi.dead !== oi.dead) {
            p.push(`OSPF: Rcv hello ${tag}: Mismatched hello parameters – Dead R ${poi.dead} C ${oi.dead}, Hello R ${poi.hello} C ${oi.hello}`);
            continue;
          }
          if (poi.prefix !== oi.prefix || networkAddr(poi.ip, poi.prefix) !== networkAddr(oi.ip, oi.prefix)) {
            p.push(`OSPF: Rcv hello ${tag}: Mismatched hello parameters – mask/network ${poi.ip}/${poi.prefix} vs local ${oi.ip}/${oi.prefix}`);
            continue;
          }
          if (st.rid[pd.id] === st.rid[r.id]) {
            p.push(`%OSPF-4-DUP_RTRID_NBR: OSPF detected duplicate router-id ${st.rid[r.id]} from ${pi.ip} on interface ${oi.iface}`);
            continue;
          }
          segment.push({ d: pd, oi: poi });
          adj.get(r.id)!.push({ to: pd.id, cost: oi.cost, nh: poi.ip, iface: oi.iface });
          st.neighbors[r.id].push({ rid: st.rid[pd.id], ip: poi.ip, iface: oi.iface, peerDev: pd.id, role: 'DROTHER' });
        }
        // DR/BDR election by highest router-id (priority 1 everywhere)
        const order = segment.map((s) => ({ id: s.d.id, rid: st.rid[s.d.id] })).sort((a, b) => ipToInt(b.rid) - ipToInt(a.rid));
        for (const n of st.neighbors[r.id].filter((x) => x.iface === oi.iface)) {
          n.role = order[0]?.id === n.peerDev ? 'DR' : order[1]?.id === n.peerDev ? 'BDR' : 'DROTHER';
        }
      }
    }
    // prefixes advertised by each router
    interface Adv { network: string; prefix: number; area: number; cost: number; origin: string; ext?: boolean }
    const advs: Adv[] = [];
    for (const r of routers) {
      for (const oi of st.ifs[r.id]) advs.push({ network: networkAddr(oi.ip, oi.prefix), prefix: oi.prefix, area: oi.area, cost: oi.cost, origin: r.id });
      if (r.ospf!.defaultOriginate && r.routes.some((x) => x.prefix === 0)) advs.push({ network: '0.0.0.0', prefix: 0, area: -1, cost: 1, origin: r.id, ext: true });
    }
    const areasOf = (id: string) => new Set(st.ifs[id].map((x) => x.area));
    for (const r of routers) {
      // Dijkstra over adjacencies (an adjacency needs both directions)
      const dist = new Map<string, number>([[r.id, 0]]);
      const first = new Map<string, { nh: string; iface: string }>();
      const done = new Set<string>();
      for (;;) {
        let u: string | undefined;
        for (const [id, d] of dist) if (!done.has(id) && (u === undefined || d < dist.get(u)!)) u = id;
        if (u === undefined) break;
        done.add(u);
        for (const e of adj.get(u) ?? []) {
          if (!(adj.get(e.to) ?? []).some((x) => x.to === u)) continue;
          const nd = dist.get(u)! + e.cost;
          const hop = u === r.id ? { nh: e.nh, iface: e.iface } : first.get(u)!;
          const cur = dist.get(e.to);
          if (cur === undefined || nd < cur || (nd === cur && ipToInt(hop.nh) < ipToInt(first.get(e.to)!.nh))) {
            dist.set(e.to, nd);
            first.set(e.to, hop);
          }
        }
      }
      const myAreas = areasOf(r.id);
      const own = new Set(st.ifs[r.id].map((x) => `${networkAddr(x.ip, x.prefix)}/${x.prefix}`));
      const best = new Map<string, RouteEntry>();
      const offer = (e: RouteEntry) => {
        const k = `${e.network}/${e.prefix}`;
        if (own.has(k)) return;
        const cur = best.get(k);
        if (!cur || (e.cost ?? 0) < (cur.cost ?? 0)) best.set(k, e);
      };
      // ABR summary ranges hide their components from routers outside that area
      const ranges = routers.flatMap((x) => (x.ospf!.ranges ?? []).filter((rg) => areasOf(x.id).has(rg.area) && areasOf(x.id).has(0)).map((rg) => ({ ...rg, abr: x.id })));
      for (const a of advs) {
        if (a.origin === r.id || !first.has(a.origin)) continue;
        const hop = first.get(a.origin)!;
        const cost = dist.get(a.origin)! + a.cost;
        if (a.ext) {
          offer({ code: 'O*E2', network: '0.0.0.0', prefix: 0, nextHop: hop.nh, iface: hop.iface, cost: 1 });
          continue;
        }
        const inter = !myAreas.has(a.area);
        if (inter && ranges.some((rg) => rg.area === a.area && a.prefix >= rg.prefix && inSubnet(a.network, rg.network, rg.prefix))) continue;
        offer({ code: inter ? 'O IA' : 'O', network: a.network, prefix: a.prefix, nextHop: hop.nh, iface: hop.iface, cost });
      }
      for (const rg of ranges) {
        if (myAreas.has(rg.area) || !first.has(rg.abr)) continue;
        const covered = advs.some((a) => a.area === rg.area && a.prefix >= rg.prefix && inSubnet(a.network, rg.network, rg.prefix));
        if (!covered) continue;
        const hop = first.get(rg.abr)!;
        offer({ code: 'O IA', network: rg.network, prefix: rg.prefix, nextHop: hop.nh, iface: hop.iface, cost: dist.get(rg.abr)! + 1 });
      }
      st.routes[r.id] = [...best.values()];
    }
    return st;
  });
}

export function ospfRoutes(t: Topology, id: string): RouteEntry[] {
  return ospfState(t).routes[id] ?? [];
}

/** Parse "A W" or "A/len" network statements (IOS and FRR styles). */
export function parseOspfNetwork(toks: string[]): { ip: string; wildcard: string; area: number } | string {
  let ip: string, wildcard: string, rest: string[];
  const c = parseCidr(toks[0] ?? '');
  if (c) {
    ip = c.ip;
    const m = c.prefix === 0 ? 0xffffffff : (~((0xffffffff << (32 - c.prefix)) >>> 0)) >>> 0;
    wildcard = [m >>> 24, (m >>> 16) & 255, (m >>> 8) & 255, m & 255].join('.');
    rest = toks.slice(1);
  } else {
    ip = toks[0];
    wildcard = toks[1];
    rest = toks.slice(2);
  }
  if (!/^\d+\.\d+\.\d+\.\d+$/.test(ip ?? '') || !/^\d+\.\d+\.\d+\.\d+$/.test(wildcard ?? '')) return "% Invalid input detected at '^' marker.";
  if (rest[0] !== 'area' || rest[1] === undefined) return '% Incomplete command. (network <address> <wildcard> area <id>)';
  const area = Number(rest[1].includes('.') ? ipToInt(rest[1]) : rest[1]);
  if (!Number.isInteger(area) || area < 0) return '% Invalid area';
  return { ip, wildcard, area };
}

// ---------------------------------------------------------------- HSRP

export function hsrpVipOf(i: Iface) {
  const g = i.standby!.group;
  return { ip: i.standby!.ip, mac: `00:00:0c:07:ac:${g.toString(16).padStart(2, '0')}` };
}

interface HsrpMember {
  dev: string;
  iface: string;
  ip: string;
  pri: number;
  preempt: boolean;
  state?: string;
}

function effPriority(t: Topology, d: Device, i: Iface) {
  const tr = i.standby!.track;
  return i.standby!.priority - (tr && !operUp(t, d.id, tr.iface) ? tr.dec : 0);
}

/** Members of the HSRP group that this interface belongs to (same VIP and group, reachable at L2, up). */
export function hsrpGroup(t: Topology, devId: string, ifaceName: string): HsrpMember[] {
  const d = dev(t, devId);
  const i = d.ifaces.find((x) => x.name === ifaceName)!;
  if (!i.standby?.ip) return [];
  const members: HsrpMember[] = [];
  const add = (dd: Device, ii: Iface) => {
    if (!ii.standby || ii.standby.group !== i.standby!.group || ii.standby.ip !== i.standby!.ip || !operUp(t, dd.id, ii.name) || !ii.ip) return;
    members.push({ dev: dd.id, iface: ii.name, ip: ii.ip, pri: effPriority(t, dd, ii), preempt: ii.standby.preempt, state: ii.standby.state });
  };
  add(d, i);
  if (operUp(t, devId, ifaceName)) for (const e of broadcastDomain(t, devId, ifaceName)) {
    const pd = dev(t, e.dev);
    if (pd.kind === 'router') add(pd, pd.ifaces.find((x) => x.name === e.iface)!);
  }
  return members.sort((a, b) => a.dev.localeCompare(b.dev));
}

function better(a: HsrpMember, b: HsrpMember) {
  return a.pri > b.pri || (a.pri === b.pri && ipToInt(a.ip) > ipToInt(b.ip));
}

/** Which member is active: the stored active keeps the role unless a higher-priority member has preempt. */
export function hsrpActive(t: Topology, devId: string, ifaceName: string): HsrpMember | undefined {
  const m = hsrpGroup(t, devId, ifaceName);
  if (!m.length) return undefined;
  const cur = m.find((x) => x.state === 'active');
  const top = m.reduce((x, y) => (better(y, x) ? y : x));
  if (!cur) return top;
  const challenger = m.filter((x) => x !== cur && x.preempt && better(x, cur)).reduce<HsrpMember | undefined>((x, y) => (!x || better(y, x) ? y : x), undefined);
  return challenger ?? cur;
}

export function hsrpOwner(t: Topology, devId: string, ifaceName: string): boolean {
  const a = hsrpActive(t, devId, ifaceName);
  return !!a && a.dev === devId && a.iface === ifaceName;
}

/** Persist HSRP states after a change so preemption behaves like real routers (call after each command). */
export function hsrpSync(t: Topology) {
  const seen = new Set<string>();
  const updates: [Iface, 'active' | 'standby' | 'listen'][] = [];
  for (const d of t.devices) {
    if (d.kind !== 'router') continue;
    for (const i of d.ifaces) {
      if (!i.standby?.ip) continue;
      const key = `${i.standby.group}|${i.standby.ip}`;
      if (!operUp(t, d.id, i.name)) {
        updates.push([i, 'listen']);
        continue;
      }
      if (seen.has(key + '|' + d.id + i.name)) continue;
      const act = hsrpActive(t, d.id, i.name);
      const members = hsrpGroup(t, d.id, i.name);
      const isAct = (x: HsrpMember) => !!act && x.dev === act.dev && x.iface === act.iface;
      const others = members.filter((x) => !isAct(x)).sort((a, b) => (better(a, b) ? -1 : 1));
      for (const m of members) {
        seen.add(key + '|' + m.dev + m.iface);
        const mi = dev(t, m.dev).ifaces.find((x) => x.name === m.iface)!;
        updates.push([mi, isAct(m) ? 'active' : others[0] && others[0].dev === m.dev && others[0].iface === m.iface ? 'standby' : 'listen']);
      }
    }
  }
  for (const [i, s] of updates) i.standby!.state = s;
}

export { prefixToMask };
