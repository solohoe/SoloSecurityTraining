import { execute, newSession } from '../../cli';
import { canReach, findByHostname } from '../../engine/network';
import { inSubnet } from '../../engine/ip';
import type { Rng } from '../../engine/rng';
import type { Device, Topology } from '../../engine/types';
import type { CheckResult, SessionEvent } from '../types';
import { canReach as _cr } from '../../engine/network';

export function pickPrivate24(rng: Rng): string {
  const k = rng.int(0, 2);
  if (k === 0) return `192.168.${rng.int(1, 254)}.0`;
  if (k === 1) return `10.${rng.int(0, 254)}.${rng.int(0, 254)}.0`;
  return `172.${rng.int(16, 31)}.${rng.int(0, 254)}.0`;
}

export function base3(net: string) {
  return net.split('.').slice(0, 3).join('.');
}

export function dev(topo: Topology, hostname: string): Device {
  const d = findByHostname(topo, hostname);
  if (!d) throw new Error(`missing ${hostname}`);
  return d;
}

/** Hostnames may be renamed by the learner; labs track devices by id. */
export function byId(topo: Topology, id: string): Device | undefined {
  return topo.devices.find((d) => d.id === id);
}

export function hostAddr(d: Device | undefined) {
  const i = d?.ifaces[0];
  return i?.ip ? { ip: i.ip, prefix: i.prefix! } : undefined;
}

export function reachCheck(topo: Topology, fromId: string, toId: string): CheckResult {
  const a = byId(topo, fromId);
  const b = byId(topo, toId);
  const bip = hostAddr(b)?.ip;
  if (!a || !b) return { pass: false, detail: 'A required device was removed.' };
  if (!bip) return { pass: false, detail: `${b.hostname} has no IP address.` };
  const r = canReach(topo, fromId, bip);
  return r.ok ? { pass: true, detail: `${a.hostname} → ${b.hostname} (${bip}) succeeds in both directions.` } : { pass: false, detail: `${a.hostname} → ${b.hostname} (${bip}) fails: ${r.reason}` };
}

export function inNet(ip: string | undefined, net: string, prefix: number) {
  return !!ip && inSubnet(ip, net, prefix);
}

/** Run CLI commands on a device (by id) and collect ping events – used by reference solvers. */
export function runOn(topo: Topology, deviceId: string, cmds: string[], events: SessionEvent[] = []): Topology {
  let s = newSession(topo, deviceId);
  let t = topo;
  for (const c of cmds) {
    const r = execute(t, s, c);
    t = r.topo;
    s = r.session;
    if (r.event) events.push({ t: Date.now(), device: deviceId, kind: r.event.kind, dst: r.event.dst, ok: r.event.ok });
  }
  return t;
}

export function setAddrCmds(d: Device, ip: string, prefix: number, mask: string, gw?: string): string[] {
  if (d.os === 'windows') return [`netsh interface ip set address name="${d.ifaces[0].name}" static ${ip} ${mask}${gw ? ' ' + gw : ''}`];
  const out = [`sudo ip addr flush dev ${d.ifaces[0].name}`, `sudo ip addr add ${ip}/${prefix} dev ${d.ifaces[0].name}`, `sudo ip link set ${d.ifaces[0].name} up`];
  if (gw) out.push('sudo ip route del default', `sudo ip route add default via ${gw}`);
  return out;
}

export function normMac(s: string) {
  return s.trim().toLowerCase().replace(/[^0-9a-f]/g, '');
}

// ---------- Phase 2 builders ----------
import { connect as _connect, createDevice as _createDevice, connectService as _connectService } from '../../engine/network';
import type { DeviceKind } from '../../engine/types';
import type { LearningMode } from '../types';

export function mk(t: Topology, kind: DeviceKind, name: string, x: number, y: number, rng: Rng, id: string, os?: 'linux' | 'windows') {
  const d = _createDevice(kind, name, x, y, rng, id, os);
  t.devices.push(d);
  return d;
}
export function link(t: Topology, a: string, ai: string, b: string, bi: string) {
  _connect(t, { dev: a, iface: ai }, { dev: b, iface: bi });
}
export function setIp(d: Device, ip: string, prefix: number, gw?: string) {
  Object.assign(d.ifaces[0], { ip, prefix });
  if (gw) d.gateway = gw;
}
export function rIf(d: Device, name: string, ip: string, prefix: number, up = true) {
  Object.assign(d.ifaces.find((i) => i.name === name)!, { ip, prefix, adminUp: up });
}
export function ios(t: Topology, id: string, lines: string[], events?: SessionEvent[]) {
  return runOn(t, id, ['enable', 'configure terminal', ...lines, 'end'], events);
}
export const G0 = 'GigabitEthernet0/0';
export const G1 = 'GigabitEthernet0/1';
export const G2 = 'GigabitEthernet0/2';
export const fa = (n: number) => `FastEthernet0/${n}`;
export const hard = (m: LearningMode) => m === 'challenge' || m === 'exam';

/** n distinct private /24 prefixes as "a.b.c" strings. */
export function nets(rng: Rng, n: number): string[] {
  const out = new Set<string>();
  while (out.size < n) out.add(base3(pickPrivate24(rng)));
  return [...out];
}

export function allReach(topo: Topology, pairs: [string, string][]): CheckResult {
  for (const [a, b] of pairs) {
    const r = reachCheck(topo, a, b);
    if (!r.pass) return r;
  }
  return { pass: true, detail: `All ${pairs.length} required paths work in both directions.` };
}

export function notReach(topo: Topology, a: string, b: string, why: string): CheckResult {
  const ip = hostAddr(byId(topo, b))?.ip;
  if (!ip) return { pass: false, detail: `${byId(topo, b)?.hostname} has no address.` };
  const r = canReach(topo, a, ip);
  return r.ok ? { pass: false, detail: `${byId(topo, a)!.hostname} can still reach ${byId(topo, b)!.hostname} (${ip}) – ${why}` } : { pass: true, detail: `${byId(topo, a)!.hostname} cannot reach ${byId(topo, b)!.hostname}, as required.` };
}

export function svc(topo: Topology, from: string, ip: string, proto: 'tcp' | 'udp', port: number, want: boolean, label: string): CheckResult {
  const r = _connectService(JSON.parse(JSON.stringify(topo)), from, ip, proto, port);
  const who = byId(topo, from)?.hostname;
  if (want) return r.ok ? { pass: true, detail: `${who} → ${label} works.` } : { pass: false, detail: `${who} → ${label} fails: ${r.reason}` };
  return r.ok ? { pass: false, detail: `${who} can still reach ${label} – it must be blocked.` } : { pass: true, detail: `${who} → ${label} is blocked.` };
}

export function pickAnswer(answers: Record<string, string>, id: string, want: string, label = 'Answer'): CheckResult {
  const v = (answers[id] ?? '').trim();
  return v.toLowerCase() === want.toLowerCase() ? { pass: true, detail: `${label} correct.` } : { pass: false, detail: v ? `${label} is not correct.` : `${label} not provided.` };
}

/** Multiset comparison for "root cause" answers (order-insensitive). */
export function causesCheck(answers: Record<string, string>, n: number, actual: string[]): CheckResult {
  const given = Array.from({ length: n }, (_, i) => answers[`cause${i}`] ?? '').filter(Boolean).sort();
  const want = [...actual].sort();
  return given.length === want.length && given.every((g, i) => g === want[i]) ? { pass: true, detail: 'Root causes correctly identified.' } : { pass: false, detail: 'The recorded root causes do not match the evidence.' };
}
