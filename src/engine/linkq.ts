// Physical-layer quality: speed/duplex negotiation, duplex mismatch and damaged cables.
// Produces deterministic packet loss and extra latency for ping, plus interface error counters.
import type { Iface, Link, Topology } from './types';

const maxSpeed = (i: Iface): string => (i.name.startsWith('Gigabit') ? '1000' : i.name.startsWith('Fast') ? '100' : '1000');

/** Both ends hard-coded to different speeds → no link. */
export function speedMismatch(a: Iface, b: Iface) {
  const sa = a.speed ?? 'auto';
  const sb = b.speed ?? 'auto';
  return sa !== 'auto' && sb !== 'auto' && sa !== sb;
}

/** Negotiated duplex for both ends. A hard-coded end disables autonegotiation, so an "auto" peer falls back to half duplex. */
export function negotiate(a: Iface, b: Iface): { a: 'full' | 'half'; b: 'full' | 'half'; speed: string } {
  const da = a.duplex ?? 'auto';
  const db = b.duplex ?? 'auto';
  const speed = a.speed && a.speed !== 'auto' ? a.speed : b.speed && b.speed !== 'auto' ? b.speed : String(Math.min(Number(maxSpeed(a)), Number(maxSpeed(b))));
  if (da === 'auto' && db === 'auto') return { a: 'full', b: 'full', speed };
  const fa = da === 'auto' ? 'half' : da;
  const fb = db === 'auto' ? 'half' : db;
  return { a: fa, b: fb, speed };
}

export interface LinkQuality {
  loss: number; // 0..1
  latency: number; // extra ms
  mismatch: boolean;
  damaged: boolean;
}

export function linkQuality(t: Topology, l: Link): LinkQuality {
  const ia = t.devices.find((d) => d.id === l.a.dev)!.ifaces.find((i) => i.name === l.a.iface)!;
  const ib = t.devices.find((d) => d.id === l.b.dev)!.ifaces.find((i) => i.name === l.b.iface)!;
  const n = negotiate(ia, ib);
  const mismatch = n.a !== n.b;
  let loss = 0;
  let latency = 0;
  if (mismatch) {
    loss += 0.25;
    latency += 30;
  }
  if (l.damaged) {
    loss += 0.2;
    latency += 4;
  }
  return { loss: Math.min(0.9, loss), latency, mismatch, damaged: !!l.damaged };
}

export function pathQuality(t: Topology, linkIds: string[]): { loss: number; latency: number } {
  let keep = 1;
  let latency = 0;
  for (const id of new Set(linkIds)) {
    const l = t.links.find((x) => x.id === id);
    if (!l) continue;
    const q = linkQuality(t, l);
    keep *= 1 - q.loss;
    latency += q.latency;
  }
  return { loss: 1 - keep, latency };
}

/** Which probe numbers (1-based) are lost for a given loss rate – deterministic so output is stable. */
export function lostProbes(count: number, loss: number): Set<number> {
  const lost = new Set<number>();
  if (loss <= 0) return lost;
  const n = Math.max(1, Math.round(count * loss));
  for (let k = 0; k < n; k++) lost.add(((k * 7 + 2) % count) + 1);
  while (lost.size < Math.min(n, count)) for (let i = 1; i <= count && lost.size < n; i++) lost.add(i);
  return lost;
}

function hash(s: string) {
  let h = 2166136261;
  for (const c of s) h = Math.imul(h ^ c.charCodeAt(0), 16777619);
  return h >>> 0;
}

/** Interface error counters as "show interfaces" would display them. */
export function ifaceCounters(t: Topology, devId: string, ifn: string) {
  const l = t.links.find((x) => (x.a.dev === devId && x.a.iface === ifn) || (x.b.dev === devId && x.b.iface === ifn));
  const me = t.devices.find((d) => d.id === devId)!.ifaces.find((i) => i.name === ifn)!;
  const out = { duplex: (me.duplex === 'half' ? 'half' : 'full') as string, speed: (me.speed && me.speed !== 'auto' ? me.speed : maxSpeed(me)) as string, crc: 0, inErrors: 0, runts: 0, lateColl: 0, collisions: 0 };
  if (!l) return out;
  const peerEnd = l.a.dev === devId && l.a.iface === ifn ? l.b : l.a;
  const peer = t.devices.find((d) => d.id === peerEnd.dev)!.ifaces.find((i) => i.name === peerEnd.iface)!;
  const n = negotiate(me, peer);
  const mine = n.a;
  const theirs = n.b;
  out.duplex = mine;
  out.speed = n.speed;
  const h = hash(l.id + ifn);
  if (mine !== theirs) {
    if (mine === 'full') {
      out.crc += 800 + (h % 900);
      out.runts += 200 + (h % 300);
    } else {
      out.lateColl += 300 + (h % 400);
      out.collisions += 2000 + (h % 1500);
    }
  }
  if (l.damaged) out.crc += 1500 + (h % 2000);
  out.inErrors = out.crc + out.runts;
  return out;
}
