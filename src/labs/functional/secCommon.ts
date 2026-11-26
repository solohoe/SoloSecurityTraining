// Helpers for Phase 4 security labs.
import type { Rng } from '../../engine/rng';
import type { Device, LinuxSys, Topology } from '../../engine/types';
import { connectService } from '../../engine/network';
import { hex, sha256 } from '../../os/linux/hash';
import { newKey, pem, issue, pubOf, type CertObj, type KeyObj } from '../../os/linux/pki';
import { newIpt } from '../../os/linux/iptables';
import { byId, link, mk } from './common';
import { dirAt, fileAt, linuxHost } from './linuxCommon';
import type { CheckResult } from '../types';

/** A Linux firewall/router with several interfaces (eth0 …). */
export function fwHost(t: Topology, name: string, rng: Rng, id: string, addrs: { ip: string; prefix?: number }[], o: { x?: number; y?: number; forward?: boolean } = {}): Device {
  const d = linuxHost(t, name, rng, id, { ip: addrs[0].ip, prefix: addrs[0].prefix ?? 24, x: o.x, y: o.y });
  addrs.slice(1).forEach((a, i) => d.ifaces.push({ name: `eth${i + 1}`, mac: `52:54:00:${rng.int(16, 255).toString(16)}:${rng.int(16, 255).toString(16)}:${(i + 2).toString(16).padStart(2, '0')}`, adminUp: true, ip: a.ip, prefix: a.prefix ?? 24 }));
  d.sys!.sysctl = { 'net.ipv4.ip_forward': o.forward === false ? '0' : '1' };
  d.sys!.ipt = newIpt();
  d.sys!.installed.push('iptables-persistent');
  return d;
}
/** Host on a segment: switch-less point-to-point cable to a firewall interface or a switch port. */
export function hostOn(t: Topology, name: string, rng: Rng, id: string, ip: string, gw: string, kind: 'pc' | 'server', x: number, y: number) {
  return linuxHost(t, name, rng, id, { ip, gw, kind, x, y });
}
export function cable(t: Topology, a: string, ai: string, b: string, bi: string) {
  link(t, a, ai, b, bi);
}
export function sw(t: Topology, name: string, rng: Rng, id: string, x: number, y: number) {
  return mk(t, 'switch', name, x, y, rng, id);
}
/** TCP reachability on a clone (no side effects). */
export function tcpOk(t: Topology, from: string, ip: string, port: number) {
  return connectService(JSON.parse(JSON.stringify(t)), from, ip, 'tcp', port);
}
export function flows(t: Topology, list: { from: string; ip: string; port: number; want: boolean; label: string }[]): CheckResult {
  for (const f of list) {
    const r = tcpOk(t, f.from, f.ip, f.port);
    if (r.ok !== f.want) return { pass: false, detail: `${f.label}: ${f.want ? 'should be allowed but fails' : 'should be blocked but works'}${!r.ok && r.reason ? ` (${r.reason.slice(0, 160)})` : ''}.` };
  }
  return { pass: true, detail: `All ${list.length} required flows behave as specified.` };
}
export const ipOf = (t: Topology, id: string) => byId(t, id)!.ifaces.find((i) => i.ip)!.ip!;

export function addService(d: Device, name: string, port: number, proto: 'tcp' | 'udp' = 'tcp', exec?: string, pkg?: string, ver?: string) {
  d.services = [...(d.services ?? []).filter((s) => s.name !== name), { name, proto, port, running: true }];
  const s = d.sys!;
  s.units = [...s.units.filter((u) => u.name !== name), { name, description: name, exec: exec ?? `/usr/sbin/${name}`, port, proto, enabled: true, active: 'active' }];
  if (pkg) {
    if (!s.installed.includes(pkg)) s.installed.push(pkg);
    if (ver) (s.pkgVer ??= {})[pkg] = ver;
  }
}
export function pkg(s: LinuxSys, name: string, ver: string, fixed: string[] = []) {
  if (!s.installed.includes(name)) s.installed.push(name);
  (s.pkgVer ??= {})[name] = ver;
  if (fixed.length) (s.pkgFixed ??= {})[name] = fixed;
}

// ---------------- PKI fixtures ----------------
export interface Ca { key: KeyObj; cert: CertObj }
export function mkRoot(cn: string, seed: string, nb: number, days = 3650): Ca {
  const key = newKey(`${seed}:root`);
  return { key, cert: issue({ subj: `/O=${cn.split(' ')[0]}/CN=${cn}`, pub: key.id, issuer: 'self', issuerKey: key, nb, days, ca: true, serial: hex(sha256(seed + 'r')).slice(0, 16) }) };
}
export function mkSub(parent: Ca, cn: string, seed: string, nb: number, days = 1825): Ca {
  const key = newKey(`${seed}:int`);
  return { key, cert: issue({ subj: `/O=${cn.split(' ')[0]}/CN=${cn}`, pub: key.id, issuer: parent.cert, issuerKey: parent.key, nb, days, ca: true, serial: hex(sha256(seed + 'i')).slice(0, 16) }) };
}
export function mkLeaf(ca: Ca, cn: string, san: string[], seed: string, nb: number, days: number, key?: KeyObj): { key: KeyObj; cert: CertObj } {
  const k = key ?? newKey(`${seed}:leaf`);
  return { key: k, cert: issue({ subj: `/CN=${cn}`, san, pub: k.id, issuer: ca.cert, issuerKey: ca.key, nb, days, serial: hex(sha256(seed + 'l' + nb)).slice(0, 16) }) };
}
export { pem, pubOf };

// ---------------- restic fixture ----------------
export function seedRepo(s: LinuxSys, path: string, pw: string, snaps: { time: number; host: string; paths: string[]; files: Record<string, string> }[], owner = 0) {
  dirAt(s, path, 0o700);
  for (const d of ['keys', 'snapshots', 'data', 'index', 'locks']) dirAt(s, `${path}/${d}`, 0o700);
  const id = hex(sha256(`repo:${path}:${pw}`)).slice(0, 10);
  s.fs[`${path}/config`] = { t: 'f', mode: 0o400, uid: owner, gid: owner, c: JSON.stringify({ version: 2, id }), m: s.clock };
  s.fs[`${path}/keys/${id}`] = { t: 'f', mode: 0o400, uid: owner, gid: owner, c: JSON.stringify({ pw: hex(sha256(`restic:${pw}`)) }), m: s.clock };
  for (const sn of snaps) {
    const sid = hex(sha256(`${id}:${sn.time}:${sn.paths.join(',')}`));
    const files = Object.fromEntries(Object.entries(sn.files).map(([k, c]) => [k, { c, mode: 0o644, uid: 0, gid: 0 }]));
    s.fs[`${path}/data/${sid}`] = { t: 'f', mode: 0o600, uid: owner, gid: owner, c: JSON.stringify(files), m: sn.time };
    s.fs[`${path}/snapshots/${sid}`] = { t: 'f', mode: 0o600, uid: owner, gid: owner, c: JSON.stringify({ id: sid, time: sn.time, host: sn.host, paths: sn.paths, tags: [], user: 'root' }), m: sn.time };
  }
}
export { fileAt, dirAt };
export const fmtUtc = (t: number) => new Date(t).toISOString().replace('T', ' ').slice(0, 16) + ' UTC';
