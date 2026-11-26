// Helpers for Linux system-administration labs.
import type { Rng } from '../../engine/rng';
import type { Device, FsNode, LinuxSys, Topology } from '../../engine/types';
import { createSys, groupByName, userByName, type SysOptions } from '../../os/linux/sys';
import { syncAccountFiles } from '../../os/linux/cmdSystem';
import type { CheckResult } from '../types';
import { byId, mk, runOn, setIp } from './common';

export function linuxHost(t: Topology, name: string, rng: Rng, id: string, o: Partial<SysOptions> & { kind?: 'pc' | 'server'; ip?: string; prefix?: number; gw?: string; x?: number; y?: number } = {}): Device {
  const d = mk(t, o.kind ?? 'server', name, o.x ?? 300, o.y ?? 200, rng, id, 'linux');
  d.sys = createSys({ hostname: name, users: o.users, extraGroups: o.extraGroups, services: o.services, noSsh: o.noSsh });
  if (o.ip) setIp(d, o.ip, o.prefix ?? 24, o.gw);
  d.ifaces[0].adminUp = true;
  if (!o.noSsh) d.services = [...(d.services ?? []), { name: 'ssh', proto: 'tcp', port: 22, running: true }];
  syncAccountFiles(d.sys);
  return d;
}

const own = (s: LinuxSys, user?: string, group?: string) => {
  const u = user ? userByName(s, user) : undefined;
  const g = group ? groupByName(s, group) : undefined;
  return { uid: u?.uid ?? 0, gid: g?.gid ?? u?.gid ?? 0 };
};
export function dirAt(s: LinuxSys, path: string, mode = 0o755, user?: string, group?: string) {
  const parts = path.split('/').filter(Boolean);
  let cur = '';
  for (let i = 0; i < parts.length; i++) {
    cur += '/' + parts[i];
    if (!s.fs[cur]) s.fs[cur] = { t: 'd', mode: i === parts.length - 1 ? mode : 0o755, ...own(s, i === parts.length - 1 ? user : undefined, i === parts.length - 1 ? group : undefined), m: s.clock - 86400000 * 3 };
    else if (i === parts.length - 1) Object.assign(s.fs[cur], { mode, ...own(s, user, group) });
  }
}
export function fileAt(s: LinuxSys, path: string, c: string, mode = 0o644, user?: string, group?: string, ageDays = 1) {
  const dir = path.slice(0, path.lastIndexOf('/')) || '/';
  if (!s.fs[dir]) dirAt(s, dir);
  s.fs[path] = { t: 'f', mode, ...own(s, user, group), c, m: s.clock - ageDays * 86400000 };
}
export const nodeOf = (t: Topology, id: string, p: string): FsNode | undefined => byId(t, id)?.sys?.fs[p];
export const sysIn = (t: Topology, id: string) => byId(t, id)!.sys!;
export const modeOf = (n?: FsNode) => (n ? n.mode & 0o7777 : -1);
export const ownerOf = (t: Topology, id: string, n?: FsNode) => {
  const s = sysIn(t, id);
  return n ? { user: s.users.find((u) => u.uid === n.uid)?.name, group: s.groups.find((g) => g.gid === n.gid)?.name } : {};
};
export const pass = (detail: string): CheckResult => ({ pass: true, detail });
export const failR = (detail: string): CheckResult => ({ pass: false, detail });
export const sh = (t: Topology, id: string, cmds: string[]) => runOn(t, id, cmds);
/** Quote text for a single-quoted shell argument. */
export const q = (s: string) => `'${s.replace(/'/g, "'\\''")}'`;
/** Shell lines that write a file with sudo (used by reference solvers instead of the interactive editor). */
export const writeAsRoot = (path: string, content: string, mode?: string) => [`printf '%s' ${q(content)} | sudo tee ${path} > /dev/null`, ...(mode ? [`sudo chmod ${mode} ${path}`] : [])];
export function answerEq(answers: Record<string, string>, id: string, want: string | number, label = 'Answer', norm = (s: string) => s.trim().toLowerCase()): CheckResult {
  const v = answers[id] ?? '';
  return norm(v) === norm(String(want)) ? pass(`${label} correct.`) : failR(v.trim() ? `${label} is not correct.` : `${label} not provided.`);
}
