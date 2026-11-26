// Layer-2 control plane: EtherChannel (LACP/static), Rapid-PVST-style spanning tree per VLAN,
// BPDU guard and broadcast-storm detection. Results are memoised per topology/config.
//
// Simplifications (documented for learners): one STP instance per VLAN computed in one pass (no timers
// or convergence states); a connected switch group where any switch has STP disabled for that VLAN runs
// no blocking at all, so a loop there becomes a broadcast storm.

import type { Device, Iface, Link, Topology } from './types';
import { dhcpRateErrDisabled, effMode, psecureErrDisabled } from './l2sec';

// ---------- memo helper (shared with ospf/hsrp) ----------
const memoStore = new WeakMap<Topology, Map<string, { key: string; val: unknown }>>();

export function configKey(t: Topology): string {
  return JSON.stringify([
    t.links.map((l) => l.id),
    t.devices.map((d) => [d.id, d.kind, d.vlans, d.stp, d.ospf, d.routes, d.v6routing, d.v6routes, d.ospf6, d.gw6, d.ifaces.map((i) => [i.name, i.ip, i.prefix, i.adminUp, i.mode, i.accessVlan, i.allowedVlans, i.parent, i.vlan, i.ospfCost, i.ospfHello, i.ospfDead, i.channelGroup, i.bpduguard, i.standby, i.speed, i.v6, i.v6ll, i.v6enable, i.ospf6, i.slaac, i.portSec, i.nativeVlan, i.rootGuard, i.snoopRate])]),
  ]);
}

export function memo<T>(t: Topology, name: string, compute: () => T): T {
  const key = configKey(t);
  let m = memoStore.get(t);
  if (!m) memoStore.set(t, (m = new Map()));
  const hit = m.get(name);
  if (hit && hit.key === key) return hit.val as T;
  const val = compute();
  m.set(name, { key, val });
  return val;
}

const dev = (t: Topology, id: string) => t.devices.find((d) => d.id === id)!;
const ifc = (d: Device, n: string) => d.ifaces.find((i) => i.name === n)!;

/** Physical layer + BPDU guard: is this link end able to pass frames at all? */
export function physUp(t: Topology, l: Link): boolean {
  const a = dev(t, l.a.dev);
  const b = dev(t, l.b.dev);
  const ia = ifc(a, l.a.iface);
  const ib = ifc(b, l.b.iface);
  if (!ia?.adminUp || !ib?.adminUp) return false;
  return !errDisabled(t, a, ia) && !errDisabled(t, b, ib);
}

/** BPDU guard: an access port configured with bpduguard that hears BPDUs from another switch goes err-disabled. */
export function errDisabled(t: Topology, d: Device, i: Iface): boolean {
  if (d.kind !== 'switch') return false;
  if (i.portSec && psecureErrDisabled(t, d, i)) return true;
  if (i.snoopRate && dhcpRateErrDisabled(t, d, i)) return true;
  if (!i.bpduguard) return false;
  const l = t.links.find((x) => (x.a.dev === d.id && x.a.iface === i.name) || (x.b.dev === d.id && x.b.iface === i.name));
  if (!l) return false;
  const peer = dev(t, l.a.dev === d.id ? l.b.dev : l.a.dev);
  return peer.kind === 'switch';
}

// ---------- EtherChannel ----------
export interface Bundle {
  a: string; // switch id
  b: string;
  groupA: number;
  groupB: number;
  links: Link[]; // bundled member links
  protocol: 'LACP' | 'on';
}

export interface ChannelState {
  bundles: Bundle[];
  status: Record<string, 'P' | 'I' | 's' | 'D'>; // `${dev}|${iface}` -> bundled / stand-alone / suspended / down
}

function compatible(m1: string, m2: string) {
  if (m1 === 'on' || m2 === 'on') return m1 === 'on' && m2 === 'on';
  return !(m1 === 'passive' && m2 === 'passive');
}

const l2sig = (i: Iface) => JSON.stringify([i.mode ?? 'access', i.mode === 'trunk' ? i.allowedVlans ?? 'all' : i.accessVlan ?? 1]);

export function channels(t: Topology): ChannelState {
  return memo(t, 'channels', () => {
    const status: ChannelState['status'] = {};
    const groups = new Map<string, Link[]>();
    for (const l of t.links) {
      const a = dev(t, l.a.dev);
      const b = dev(t, l.b.dev);
      const ia = ifc(a, l.a.iface);
      const ib = ifc(b, l.b.iface);
      for (const [d, i] of [[a, ia], [b, ib]] as const) if (i.channelGroup) status[`${d.id}|${i.name}`] = 'I';
      if (a.kind !== 'switch' || b.kind !== 'switch' || !ia.channelGroup || !ib.channelGroup) continue;
      if (!physUp(t, l)) {
        status[`${a.id}|${ia.name}`] = status[`${b.id}|${ib.name}`] = 'D';
        continue;
      }
      if (!compatible(ia.channelGroup.mode, ib.channelGroup.mode)) continue;
      const k = `${a.id}#${ia.channelGroup.id}|${b.id}#${ib.channelGroup.id}`;
      groups.set(k, [...(groups.get(k) ?? []), l]);
    }
    const bundles: Bundle[] = [];
    for (const [k, links] of groups) {
      const [left, right] = k.split('|');
      const [aId, ga] = left.split('#');
      const [bId, gb] = right.split('#');
      // members must share L2 settings with the first member on each side, otherwise they are suspended
      const firstA = l2sig(ifc(dev(t, aId), links[0].a.dev === aId ? links[0].a.iface : links[0].b.iface));
      const firstB = l2sig(ifc(dev(t, bId), links[0].a.dev === bId ? links[0].a.iface : links[0].b.iface));
      const ok: Link[] = [];
      for (const l of links) {
        const ea = l.a.dev === aId ? l.a : l.b;
        const eb = l.a.dev === aId ? l.b : l.a;
        if (l2sig(ifc(dev(t, aId), ea.iface)) === firstA && l2sig(ifc(dev(t, bId), eb.iface)) === firstB) {
          ok.push(l);
          status[`${aId}|${ea.iface}`] = status[`${bId}|${eb.iface}`] = 'P';
        } else status[`${aId}|${ea.iface}`] = status[`${bId}|${eb.iface}`] = 's';
      }
      if (ok.length) {
        const mode = ifc(dev(t, aId), ok[0].a.dev === aId ? ok[0].a.iface : ok[0].b.iface).channelGroup!.mode;
        bundles.push({ a: aId, b: bId, groupA: Number(ga), groupB: Number(gb), links: ok, protocol: mode === 'on' ? 'on' : 'LACP' });
      }
    }
    return { bundles, status };
  });
}

// ---------- spanning tree ----------
export type PortRole = 'Root' | 'Desg' | 'Altn';

export interface StpVlan {
  vlan: number;
  root?: string; // root of the first component
  rootOf: Record<string, string>; // switch id -> root bridge of its component
  roles: Record<string, PortRole>; // `${sw}|${port}` -> role (forwarding unless Altn)
  rootCost: Record<string, number>;
  storm: Set<string>; // switch ids in a looping, STP-less component
  inconsistent: Set<string>; // `${sw}|${port}` blocked by root guard (root-inconsistent)
}

export function portCarries(p: Iface, vlan: number, mode: 'access' | 'trunk' | undefined = p.mode): boolean {
  if (mode === 'trunk') return p.allowedVlans === 'all' || !p.allowedVlans || p.allowedVlans.includes(vlan);
  return (p.accessVlan ?? 1) === vlan;
}

export function stpEnabled(d: Device, vlan: number) {
  return !(d.stp?.disabledVlans ?? []).includes(vlan);
}

export function bridgePriority(d: Device, vlan: number) {
  return (d.stp?.priority?.[String(vlan)] ?? 32768) + vlan;
}

function bridgeId(d: Device, vlan: number) {
  return `${String(bridgePriority(d, vlan)).padStart(6, '0')}.${d.ifaces[0].mac}`;
}

const portCost = (name: string) => (name.startsWith('Gigabit') ? 4 : 19);

interface Edge {
  a: string;
  b: string;
  aPorts: string[];
  bPorts: string[];
  cost: number;
}

function edgesFor(t: Topology, vlan: number): Edge[] {
  const ch = channels(t);
  const bundled = new Set(ch.bundles.flatMap((b) => b.links.map((l) => l.id)));
  const edges: Edge[] = [];
  const carries = (d: Device, n: string) => portCarries(ifc(d, n), vlan, effMode(t, d, ifc(d, n)));
  for (const b of ch.bundles) {
    const A = dev(t, b.a);
    const B = dev(t, b.b);
    const aPorts = b.links.map((l) => (l.a.dev === b.a ? l.a.iface : l.b.iface));
    const bPorts = b.links.map((l) => (l.a.dev === b.a ? l.b.iface : l.a.iface));
    if (!carries(A, aPorts[0]) || !carries(B, bPorts[0])) continue;
    edges.push({ a: b.a, b: b.b, aPorts, bPorts, cost: aPorts[0].startsWith('Gigabit') ? 3 : 12 });
  }
  for (const l of t.links) {
    if (bundled.has(l.id)) continue;
    const A = dev(t, l.a.dev);
    const B = dev(t, l.b.dev);
    if (A.kind !== 'switch' || B.kind !== 'switch' || !physUp(t, l)) continue;
    if (!carries(A, l.a.iface) || !carries(B, l.b.iface)) continue;
    edges.push({ a: A.id, b: B.id, aPorts: [l.a.iface], bPorts: [l.b.iface], cost: portCost(l.a.iface) });
  }
  return edges;
}

export function stp(t: Topology, vlan: number): StpVlan {
  return memo(t, `stp${vlan}`, () => {
    let edges = edgesFor(t, vlan);
    const res: StpVlan = { vlan, roles: {}, rootCost: {}, rootOf: {}, storm: new Set(), inconsistent: new Set() };
    // Root guard: a guarded port must stay DESIGNATED. If it would become a root or alternate port (it hears a
    // superior BPDU), it goes root-inconsistent and stops forwarding; spanning tree is then recomputed without it.
    const guardedOn = (id: string, ports: string[]) => ports.some((p) => ifc(dev(t, id), p)?.rootGuard);
    if (edges.some((e) => guardedOn(e.a, e.aPorts) || guardedOn(e.b, e.bPorts))) {
      for (let round = 0; round < 6; round++) {
        const trial = solveStp(t, vlan, edges);
        const bad = edges.filter((e) => (guardedOn(e.a, e.aPorts) && trial.roles[`${e.a}|${e.aPorts[0]}`] !== 'Desg') || (guardedOn(e.b, e.bPorts) && trial.roles[`${e.b}|${e.bPorts[0]}`] !== 'Desg'));
        if (!bad.length) break;
        for (const e of bad) {
          if (guardedOn(e.a, e.aPorts) && trial.roles[`${e.a}|${e.aPorts[0]}`] !== 'Desg') e.aPorts.forEach((p) => res.inconsistent.add(`${e.a}|${p}`));
          if (guardedOn(e.b, e.bPorts) && trial.roles[`${e.b}|${e.bPorts[0]}`] !== 'Desg') e.bPorts.forEach((p) => res.inconsistent.add(`${e.b}|${p}`));
        }
        edges = edges.filter((e) => !bad.includes(e));
      }
    }
    return { ...solveStp(t, vlan, edges), inconsistent: res.inconsistent };
  });
}

function solveStp(t: Topology, vlan: number, edges: Edge[]): StpVlan {
  {
    const sw = t.devices.filter((d) => d.kind === 'switch');
    const res: StpVlan = { vlan, roles: {}, rootCost: {}, rootOf: {}, storm: new Set(), inconsistent: new Set() };
    // connected components
    const comp = new Map<string, number>();
    let c = 0;
    for (const s of sw) {
      if (comp.has(s.id)) continue;
      const stack = [s.id];
      comp.set(s.id, c);
      while (stack.length) {
        const x = stack.pop()!;
        for (const e of edges) {
          const y = e.a === x ? e.b : e.b === x ? e.a : null;
          if (y && !comp.has(y)) {
            comp.set(y, c);
            stack.push(y);
          }
        }
      }
      c++;
    }
    for (let k = 0; k < c; k++) {
      const members = sw.filter((s) => comp.get(s.id) === k);
      const es = edges.filter((e) => comp.get(e.a) === k);
      const allStp = members.every((m) => stpEnabled(m, vlan));
      if (!allStp) {
        // no loop prevention: a cycle (incl. parallel links) floods forever
        if (es.length >= members.length && es.length > 0) members.forEach((m) => res.storm.add(m.id));
        for (const e of es) {
          e.aPorts.forEach((p) => (res.roles[`${e.a}|${p}`] = 'Desg'));
          e.bPorts.forEach((p) => (res.roles[`${e.b}|${p}`] = 'Desg'));
        }
        continue;
      }
      const root = members.reduce((best, m) => (bridgeId(m, vlan) < bridgeId(best, vlan) ? m : best));
      res.root ??= root.id;
      members.forEach((m) => (res.rootOf[m.id] = root.id));
      // Dijkstra root path cost
      const dist = new Map<string, number>(members.map((m) => [m.id, Infinity]));
      dist.set(root.id, 0);
      const done = new Set<string>();
      while (done.size < members.length) {
        let u: string | undefined;
        for (const [id, d] of dist) if (!done.has(id) && (u === undefined || d < dist.get(u)!)) u = id;
        if (u === undefined || dist.get(u) === Infinity) break;
        done.add(u);
        for (const e of es) {
          const v = e.a === u ? e.b : e.b === u ? e.a : null;
          if (v && dist.get(u)! + e.cost < dist.get(v)!) dist.set(v, dist.get(u)! + e.cost);
        }
      }
      for (const m of members) res.rootCost[m.id] = dist.get(m.id)!;
      const bid = (id: string) => bridgeId(dev(t, id), vlan);
      // root port per non-root switch
      const rootPortEdge = new Map<string, Edge>();
      for (const m of members) {
        if (m.id === root.id) continue;
        let best: { e: Edge; key: string } | undefined;
        for (const e of es) {
          const isA = e.a === m.id;
          if (!isA && e.b !== m.id) continue;
          const nb = isA ? e.b : e.a;
          const nbPort = (isA ? e.bPorts : e.aPorts)[0];
          const myPort = (isA ? e.aPorts : e.bPorts)[0];
          const key = `${String(dist.get(nb)! + e.cost).padStart(6, '0')}|${bid(nb)}|${nbPort}|${myPort}`;
          if (!best || key < best.key) best = { e, key };
        }
        if (best) rootPortEdge.set(m.id, best.e);
      }
      for (const e of es) {
        // designated side = lower root cost, then lower bridge id
        const aKey = `${String(dist.get(e.a)).padStart(6, '0')}|${bid(e.a)}`;
        const bKey = `${String(dist.get(e.b)).padStart(6, '0')}|${bid(e.b)}`;
        const [dSide, oSide, dPorts, oPorts] = aKey < bKey ? [e.a, e.b, e.aPorts, e.bPorts] : [e.b, e.a, e.bPorts, e.aPorts];
        dPorts.forEach((p) => (res.roles[`${dSide}|${p}`] = 'Desg'));
        const role: PortRole = rootPortEdge.get(oSide) === e ? 'Root' : 'Altn';
        oPorts.forEach((p) => (res.roles[`${oSide}|${p}`] = role));
      }
    }
    return res;
  }
}

/** Is this switch port discarding frames for the VLAN (STP alternate/blocked)? */
export function stpBlocked(t: Topology, swId: string, port: string, vlan: number): boolean {
  const s = stp(t, vlan);
  return s.roles[`${swId}|${port}`] === 'Altn' || s.inconsistent.has(`${swId}|${port}`);
}

export function vlansInUse(t: Topology): number[] {
  const s = new Set<number>([1]);
  for (const d of t.devices) if (d.kind === 'switch') d.vlans.forEach((v) => s.add(v.id));
  return [...s].sort((a, b) => a - b);
}
