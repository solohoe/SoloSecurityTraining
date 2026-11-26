// Sandbox fault injection: record a reachability baseline of the learner's own working network,
// inject hidden faults that each break part of that baseline, and check repair against it.
import { networkAddr } from './ip';
import { canReach } from './network';
import { pathQuality } from './linkq';
import type { Rng } from './rng';
import type { Topology } from './types';

export interface BaselinePair {
  a: string; // device id
  b: string;
  ip: string;
}
export interface InjectedFault {
  kind: string;
  desc: string; // revealed on request
  hint: string; // shown progressively
}

const clone = (t: Topology) => JSON.parse(JSON.stringify(t)) as Topology;
const endpoints = (t: Topology) => t.devices.filter((d) => (d.kind === 'pc' || d.kind === 'server') && d.ifaces[0]?.ip);

export function pairOk(t: Topology, p: BaselinePair) {
  const r = canReach(t, p.a, p.ip);
  if (!r.ok) return { ok: false, reason: r.reason ?? 'unreachable' };
  const q = pathQuality(t, [...(r.forward.links ?? []), ...(r.reply?.links ?? [])]);
  return q.loss > 0 ? { ok: false, reason: `about ${Math.round(q.loss * 100)}% packet loss` } : { ok: true, reason: '' };
}

/** Every working host-to-host path in the network right now (max 30). */
export function baseline(t: Topology): BaselinePair[] {
  const eps = endpoints(t);
  const out: BaselinePair[] = [];
  for (const a of eps)
    for (const b of eps) {
      if (a.id >= b.id || out.length >= 30) continue;
      const p = { a: a.id, b: b.id, ip: b.ifaces[0].ip! };
      if (pairOk(t, p).ok) out.push(p);
    }
  return out;
}

interface Candidate extends InjectedFault {
  apply: (t: Topology) => void;
}
const dev = (t: Topology, id: string) => t.devices.find((d) => d.id === id)!;
const otherHost = (ip: string, prefix: number, avoid: string[]) => {
  const net = networkAddr(ip, prefix).split('.').map(Number);
  for (const last of [254, 253, 250, 200, 99]) {
    const c = [...net.slice(0, 3), last].join('.');
    if (!avoid.includes(c) && c !== ip) return c;
  }
  return ip;
};

function candidates(t: Topology): Candidate[] {
  const out: Candidate[] = [];
  const allIps = t.devices.flatMap((d) => d.ifaces.map((i) => i.ip).filter(Boolean) as string[]);
  for (const d of t.devices) {
    const isHost = d.kind === 'pc' || d.kind === 'server';
    if (isHost && d.ifaces[0]?.ip) {
      const i0 = d.ifaces[0];
      if (d.gateway) {
        const g = otherHost(d.gateway, i0.prefix!, allIps);
        out.push({ kind: 'gateway', desc: `${d.hostname}: default gateway changed from ${d.gateway} to ${g} (an unused address).`, hint: `Check the default gateway on the end hosts.`, apply: (x) => (dev(x, d.id).gateway = g) });
      }
      if (i0.prefix! <= 28) out.push({ kind: 'mask', desc: `${d.hostname}: prefix changed from /${i0.prefix} to /${i0.prefix! + 4} (wrong subnet mask).`, hint: 'Compare subnet masks of hosts on the same segment.', apply: (x) => (dev(x, d.id).ifaces[0].prefix = i0.prefix! + 4) });
      out.push({ kind: 'nic-down', desc: `${d.hostname}: network interface administratively disabled.`, hint: 'Is every host interface up?', apply: (x) => (dev(x, d.id).ifaces[0].adminUp = false) });
    }
    if (d.kind === 'router') {
      for (const i of d.ifaces.filter((x) => x.ip && x.adminUp)) {
        out.push({ kind: 'shutdown', desc: `${d.hostname} ${i.name} was shut down.`, hint: 'show ip interface brief on the routers.', apply: (x) => (dev(x, d.id).ifaces.find((y) => y.name === i.name)!.adminUp = false) });
        const wrong = otherHost(i.ip!, i.prefix!, allIps);
        out.push({ kind: 'router-ip', desc: `${d.hostname} ${i.name}: address changed from ${i.ip} to ${wrong}.`, hint: 'Do router interface addresses match the hosts\' gateways and the neighbours?', apply: (x) => (dev(x, d.id).ifaces.find((y) => y.name === i.name)!.ip = wrong) });
        out.push({ kind: 'acl', desc: `${d.hostname} ${i.name}: an inbound ACL "FAULT-${i.name.slice(-3).replace('/', '')}" denies ICMP and TCP from ${networkAddr(i.ip!, i.prefix!)}/${i.prefix}.`, hint: 'show access-lists / show ip interface on the routers.', apply: (x) => {
          const r = dev(x, d.id);
          const name = `FAULT-${i.name.slice(-3).replace('/', '')}`;
          r.acls = [...(r.acls ?? []).filter((a) => a.name !== name), { name, kind: 'extended', rules: [{ action: 'deny', proto: 'icmp', src: { ip: networkAddr(i.ip!, i.prefix!), wildcard: wc(i.prefix!) }, dst: { any: true } }, { action: 'deny', proto: 'tcp', src: { ip: networkAddr(i.ip!, i.prefix!), wildcard: wc(i.prefix!) }, dst: { any: true } }, { action: 'permit', proto: 'ip', src: { any: true }, dst: { any: true } }] }];
          r.ifaces.find((y) => y.name === i.name)!.aclIn = name;
        } });
      }
      d.routes.forEach((r, k) => out.push({ kind: 'route', desc: `${d.hostname}: static route ${r.network}/${r.prefix} removed.`, hint: 'Compare show ip route with the networks that must be reachable.', apply: (x) => dev(x, d.id).routes.splice(k, 1) }));
      if (d.ospf) for (const i of d.ifaces.filter((x) => x.ip && !d.ospf!.passive.includes(x.name))) out.push({ kind: 'ospf', desc: `${d.hostname}: ${i.name} made passive in OSPF.`, hint: 'show ip ospf neighbor – is an adjacency missing?', apply: (x) => dev(x, d.id).ospf!.passive.push(i.name) });
    }
    if (d.kind === 'switch') {
      for (const i of d.ifaces.filter((x) => (x.mode ?? 'access') === 'access' && !x.virtual)) {
        const l = t.links.find((k) => (k.a.dev === d.id && k.a.iface === i.name) || (k.b.dev === d.id && k.b.iface === i.name));
        if (!l) continue;
        const v = (i.accessVlan ?? 1) === 99 ? 98 : 99;
        out.push({ kind: 'vlan', desc: `${d.hostname} ${i.name}: moved to access VLAN ${v}.`, hint: 'show vlan brief – is every port in the right VLAN?', apply: (x) => {
          const s = dev(x, d.id);
          if (!s.vlans.some((q) => q.id === v)) s.vlans.push({ id: v, name: `VLAN${v}` });
          s.ifaces.find((y) => y.name === i.name)!.accessVlan = v;
        } });
      }
      for (const i of d.ifaces.filter((x) => x.mode === 'trunk')) {
        const vl = d.vlans.map((v) => v.id).filter((v) => v !== 1);
        if (vl.length) out.push({ kind: 'trunk', desc: `${d.hostname} ${i.name}: VLAN ${vl[0]} removed from the trunk allowed list.`, hint: 'show interfaces trunk on both ends.', apply: (x) => {
          const y = dev(x, d.id).ifaces.find((q) => q.name === i.name)!;
          const cur = y.allowedVlans === 'all' || !y.allowedVlans ? [1, ...dev(x, d.id).vlans.map((v) => v.id)] : y.allowedVlans;
          y.allowedVlans = cur.filter((v) => v !== vl[0]);
        } });
      }
    }
  }
  for (const l of t.links) {
    const a = dev(t, l.a.dev);
    if (a.kind === 'router' || a.kind === 'switch') out.push({ kind: 'duplex', desc: `${a.hostname} ${l.a.iface}: hard-coded to full duplex while the other end auto-negotiates (duplex mismatch → loss).`, hint: 'Look for packet loss, then compare duplex and late collisions on both ends (show interfaces).', apply: (x) => Object.assign(dev(x, a.id).ifaces.find((y) => y.name === l.a.iface)!, { duplex: 'full', speed: l.a.iface.startsWith('Fast') ? '100' : '1000' }) });
    out.push({ kind: 'cable', desc: `The cable ${a.hostname} ${l.a.iface} ↔ ${dev(t, l.b.dev).hostname} ${l.b.iface} is damaged (CRC errors, loss) – replace it.`, hint: 'Packet loss with CRC errors but no late collisions points at a cable.', apply: (x) => (x.links.find((k) => k.id === l.id)!.damaged = true) });
  }
  return out;
}
const wc = (p: number) => {
  const m = p === 0 ? 0 : (0xffffffff << (32 - p)) >>> 0;
  const w = ~m >>> 0;
  return [24, 16, 8, 0].map((s) => (w >>> s) & 255).join('.');
};

/** Inject `count` faults that each (on their own) break at least one baseline path. */
export function injectFaults(t: Topology, count: number, rng: Rng, kinds?: string[]): { topo: Topology; faults: InjectedFault[]; baseline: BaselinePair[] } | { error: string } {
  const base = baseline(t);
  if (!base.length) return { error: 'No working host-to-host path exists yet. Build a working network first (at least two hosts that can ping each other) – faults are measured against what works now.' };
  const cands = rng.shuffle(candidates(t).filter((c) => !kinds || kinds.includes(c.kind)));
  const topo = clone(t);
  const chosen: InjectedFault[] = [];
  const usedKinds = new Set<string>();
  for (const c of cands) {
    if (chosen.length >= count) break;
    if (usedKinds.has(c.kind) && cands.some((o) => !usedKinds.has(o.kind))) continue;
    const test = clone(topo);
    c.apply(test);
    const before = base.filter((p) => !pairOk(clone(topo), p).ok).length;
    if (base.filter((p) => !pairOk(test, p).ok).length <= before) continue;
    c.apply(topo);
    usedKinds.add(c.kind);
    chosen.push({ kind: c.kind, desc: c.desc, hint: c.hint });
  }
  if (!chosen.length) return { error: 'No fault could be injected that breaks this network – try a larger topology.' };
  return { topo, faults: chosen, baseline: base };
}

export function checkRepair(t: Topology, base: BaselinePair[]) {
  const res = base.map((p) => ({ ...p, ...pairOk(t, p) }));
  return { results: res, fixed: res.every((r) => r.ok) };
}

