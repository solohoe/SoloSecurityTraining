// Simulated Linux system state: a flat virtual filesystem with Unix permissions, users/groups,
// systemd units, processes and a journal. Pure functions over Device.sys – no UI, no real OS.
import type { Device, FsNode, LinuxGroup, LinuxSys, LinuxUser, SysUnit } from '../../engine/types';

export const ROOT_UID = 0;
const T0 = Date.UTC(2026, 10, 2, 8, 0, 0);

// ---------------- paths ----------------
export function normPath(p: string, cwd = '/', home = '/root'): string {
  if (p === '~' || p.startsWith('~/')) p = home + p.slice(1);
  const abs = p.startsWith('/') ? p : `${cwd}/${p}`;
  const out: string[] = [];
  for (const seg of abs.split('/')) {
    if (!seg || seg === '.') continue;
    if (seg === '..') out.pop();
    else out.push(seg);
  }
  return '/' + out.join('/');
}
export const dirname = (p: string) => (p === '/' ? '/' : p.slice(0, p.lastIndexOf('/')) || '/');
export const basename = (p: string) => (p === '/' ? '/' : p.slice(p.lastIndexOf('/') + 1));

// ---------------- users ----------------
export const userByName = (s: LinuxSys, n: string) => s.users.find((u) => u.name === n);
export const userByUid = (s: LinuxSys, uid: number) => s.users.find((u) => u.uid === uid);
export const groupByName = (s: LinuxSys, n: string) => s.groups.find((g) => g.name === n);
export const groupByGid = (s: LinuxSys, gid: number) => s.groups.find((g) => g.gid === gid);
export const uname = (s: LinuxSys, uid: number) => userByUid(s, uid)?.name ?? String(uid);
export const gname = (s: LinuxSys, gid: number) => groupByGid(s, gid)?.name ?? String(gid);
export function gidsOf(s: LinuxSys, user: string): number[] {
  const u = userByName(s, user);
  if (!u) return [];
  return [u.gid, ...s.groups.filter((g) => g.members.includes(user)).map((g) => g.gid)];
}

// ---------------- permissions ----------------
export type Access = 'r' | 'w' | 'x';
export function can(s: LinuxSys, user: string, n: FsNode, a: Access): boolean {
  const u = userByName(s, user);
  if (!u) return false;
  if (u.uid === ROOT_UID) return a !== 'x' || n.t === 'd' || (n.mode & 0o111) !== 0;
  const bit = a === 'r' ? 4 : a === 'w' ? 2 : 1;
  if (n.uid === u.uid) return ((n.mode >> 6) & bit) !== 0;
  if (gidsOf(s, user).includes(n.gid)) return ((n.mode >> 3) & bit) !== 0;
  return (n.mode & bit) !== 0;
}

export interface Lookup {
  path: string;
  node?: FsNode;
  err?: string; // ENOENT / EACCES / ENOTDIR text
}

/** Resolve a path following symlinks, checking search (x) permission on every directory. */
export function lookup(s: LinuxSys, user: string, raw: string, cwd: string, follow = true, depth = 0): Lookup {
  const home = userByName(s, user)?.home ?? '/';
  const p = normPath(raw, cwd, home);
  if (depth > 8) return { path: p, err: 'Too many levels of symbolic links' };
  const parts = p.split('/').filter(Boolean);
  let cur = '/';
  for (let i = 0; i < parts.length; i++) {
    const dir = s.fs[cur];
    if (!dir) return { path: p, err: 'No such file or directory' };
    if (dir.t !== 'd') return { path: p, err: 'Not a directory' };
    if (!can(s, user, dir, 'x')) return { path: p, err: 'Permission denied' };
    const next = cur === '/' ? `/${parts[i]}` : `${cur}/${parts[i]}`;
    const n = s.fs[next];
    if (n?.t === 'l' && (follow || i < parts.length - 1)) {
      const target = normPath(n.to!, cur);
      const rest = parts.slice(i + 1).join('/');
      return lookup(s, user, rest ? `${target}/${rest}` : target, '/', follow, depth + 1);
    }
    cur = next;
  }
  const node = s.fs[cur];
  return node ? { path: cur, node } : { path: cur, err: 'No such file or directory' };
}

export function children(s: LinuxSys, dir: string): string[] {
  const pre = dir === '/' ? '/' : dir + '/';
  return Object.keys(s.fs)
    .filter((k) => k !== dir && k.startsWith(pre) && !k.slice(pre.length).includes('/'))
    .map((k) => k.slice(pre.length))
    .sort();
}

/** Can `user` create or delete an entry in directory `dir`? (w+x, plus sticky-bit ownership rule) */
export function canModifyEntry(s: LinuxSys, user: string, dir: FsNode, entry?: FsNode): boolean {
  if (!can(s, user, dir, 'w') || !can(s, user, dir, 'x')) return false;
  const u = userByName(s, user)!;
  if (entry && dir.mode & 0o1000 && u.uid !== ROOT_UID && entry.uid !== u.uid && dir.uid !== u.uid) return false;
  return true;
}

export function modeString(n: FsNode): string {
  const t = n.t === 'd' ? 'd' : n.t === 'l' ? 'l' : '-';
  const m = n.mode;
  const tri = (sh: number, special: boolean, ch: string) => {
    const r = (m >> sh) & 4 ? 'r' : '-';
    const w = (m >> sh) & 2 ? 'w' : '-';
    const x = (m >> sh) & 1;
    return r + w + (special ? (x ? ch : ch.toUpperCase()) : x ? 'x' : '-');
  };
  return t + tri(6, !!(m & 0o4000), 's') + tri(3, !!(m & 0o2000), 's') + tri(0, !!(m & 0o1000), 't');
}
export const octal = (m: number) => (m & 0o7777).toString(8).padStart(4, '0');

// ---------------- builders ----------------
const D = (mode: number, uid = 0, gid = 0): FsNode => ({ t: 'd', mode, uid, gid, m: T0 });
const F = (c: string, mode = 0o644, uid = 0, gid = 0): FsNode => ({ t: 'f', mode, uid, gid, c, m: T0 });

export const DEFAULT_SSHD = `# OpenSSH server configuration (simulated)
Port 22
#ListenAddress 0.0.0.0
PermitRootLogin yes
PubkeyAuthentication yes
PasswordAuthentication yes
PermitEmptyPasswords no
#MaxAuthTries 6
X11Forwarding yes
#AllowUsers
UsePAM yes
`;
export const DEFAULT_SUDOERS = `# /etc/sudoers – edit with visudo
Defaults\tenv_reset
Defaults\tsecure_path="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

# User privilege specification
root\tALL=(ALL:ALL) ALL

# Members of the admin group may gain root privileges
%sudo\tALL=(ALL:ALL) ALL

@includedir /etc/sudoers.d
`;

export interface SysOptions {
  hostname: string;
  users?: { name: string; uid?: number; groups?: string[]; shell?: string; gecos?: string; pw?: LinuxUser['pw'] }[];
  extraGroups?: string[];
  services?: Partial<SysUnit>[];
  noSsh?: boolean;
}

export function createSys(o: SysOptions): LinuxSys {
  const fs: Record<string, FsNode> = {};
  for (const d of ['/', '/bin', '/boot', '/dev', '/etc', '/home', '/lib', '/media', '/mnt', '/opt', '/proc', '/run', '/sbin', '/srv', '/usr', '/usr/bin', '/usr/sbin', '/usr/local', '/usr/local/bin', '/usr/local/sbin', '/usr/share', '/var', '/var/lib', '/var/log', '/var/www', '/var/www/html', '/var/spool', '/var/spool/cron', '/etc/ssh', '/etc/sudoers.d', '/etc/cron.d', '/etc/cron.daily', '/etc/systemd', '/etc/systemd/system', '/etc/skel', '/etc/ufw', '/etc/netplan', '/etc/ssl', '/etc/ssl/certs', '/etc/sysctl.d', '/usr/local/share/ca-certificates', '/tmp'])
    fs[d] = D(0o755);
  fs['/root'] = D(0o700);
  fs['/tmp'] = D(0o1777);
  fs['/var/tmp'] = D(0o1777);
  fs['/var/spool/cron/crontabs'] = D(0o1730, 0, 0);
  fs['/etc/sudoers.d'] = D(0o750);
  fs['/etc/hostname'] = F(o.hostname + '\n');
  fs['/etc/hosts'] = F(`127.0.0.1\tlocalhost\n127.0.1.1\t${o.hostname}\n`);
  fs['/etc/os-release'] = F('PRETTY_NAME="Ubuntu 24.04 LTS (simulated)"\nNAME="Ubuntu"\nVERSION_ID="24.04"\nID=ubuntu\n');
  fs['/etc/ssh/sshd_config'] = F(DEFAULT_SSHD);
  fs['/etc/sudoers'] = F(DEFAULT_SUDOERS, 0o440);
  fs['/etc/crontab'] = F('# /etc/crontab: system-wide crontab\n# m h dom mon dow user\tcommand\n17 *\t* * *\troot\tcd / && run-parts --report /etc/cron.hourly\n25 6\t* * *\troot\ttest -x /usr/sbin/anacron || run-parts --report /etc/cron.daily\n');
  fs['/etc/login.defs'] = F('PASS_MAX_DAYS\t99999\nPASS_MIN_DAYS\t0\nPASS_WARN_AGE\t7\nUMASK\t\t022\n');
  fs['/etc/fstab'] = F('UUID=3f1c-root / ext4 defaults 0 1\n');
  fs['/etc/skel/.bashrc'] = F('# ~/.bashrc\nalias ll=\'ls -alF\'\n');
  fs['/etc/skel/.profile'] = F('# ~/.profile\n');
  fs['/var/log/auth.log'] = F('', 0o640, 0, 4);
  fs['/var/log/syslog'] = F('', 0o640, 0, 4);
  fs['/var/log/kern.log'] = F('', 0o640, 0, 4);
  fs['/etc/ssl/private'] = D(0o700);
  fs['/etc/sysctl.conf'] = F('# /etc/sysctl.conf – kernel parameters (see sysctl.d)\n#net.ipv4.ip_forward=1\n');
  fs['/var/www/html/index.html'] = F('<h1>It works</h1>\n');
  for (const b of ['bash', 'ls', 'cat', 'cp', 'mv', 'rm', 'mkdir', 'chmod', 'chown', 'ps', 'kill', 'grep', 'sed', 'awk', 'sort', 'find', 'passwd', 'su', 'sudo', 'crontab', 'ping'])
    fs[`/usr/bin/${b}`] = F(`(simulated binary ${b})`, b === 'passwd' || b === 'su' || b === 'sudo' ? 0o4755 : b === 'crontab' ? 0o2755 : 0o755);
  fs['/root/.bashrc'] = F('# root bashrc\n', 0o644);

  const groups: LinuxGroup[] = [
    { name: 'root', gid: 0, members: [] },
    { name: 'adm', gid: 4, members: ['syslog'] },
    { name: 'sudo', gid: 27, members: [] },
    { name: 'www-data', gid: 33, members: [] },
    { name: 'crontab', gid: 101, members: [] },
    { name: 'ssh', gid: 110, members: [] },
    { name: 'syslog', gid: 106, members: [] },
  ];
  const users: LinuxUser[] = [
    { name: 'root', uid: 0, gid: 0, home: '/root', shell: '/bin/bash', pw: 'locked' },
    { name: 'daemon', uid: 1, gid: 1, home: '/usr/sbin', shell: '/usr/sbin/nologin', pw: 'locked' },
    { name: 'www-data', uid: 33, gid: 33, home: '/var/www', shell: '/usr/sbin/nologin', pw: 'locked' },
    { name: 'syslog', uid: 104, gid: 106, home: '/home/syslog', shell: '/usr/sbin/nologin', pw: 'locked' },
    { name: 'sshd', uid: 105, gid: 65534, home: '/run/sshd', shell: '/usr/sbin/nologin', pw: 'locked' },
  ];
  groups.push({ name: 'nogroup', gid: 65534, members: [] });
  const sys: LinuxSys = { fs, users, groups, units: [], procs: [], journal: [], nextPid: 1400, clock: T0, installed: ['openssh-server', 'cron', 'rsyslog', 'ufw'] };
  for (const g of o.extraGroups ?? []) addGroup(sys, g);
  const list = o.users ?? [{ name: 'student', groups: ['sudo', 'adm'] }];
  for (const u of list) addUser(sys, u.name, { uid: u.uid, groups: u.groups, shell: u.shell, gecos: u.gecos, pw: u.pw ?? 'set' });
  for (const u of [
    ...(o.noSsh ? [] : [{ name: 'ssh', description: 'OpenBSD Secure Shell server', exec: '/usr/sbin/sshd -D', port: 22, proto: 'tcp' as const, needs: '/etc/ssh/sshd_config' }]),
    { name: 'cron', description: 'Regular background program processing daemon', exec: '/usr/sbin/cron -f' },
    { name: 'rsyslog', description: 'System Logging Service', exec: '/usr/sbin/rsyslogd -n' },
    { name: 'systemd-journald', description: 'Journal Service', exec: '/lib/systemd/systemd-journald' },
    ...(o.services ?? []),
  ])
    addUnit(sys, { enabled: true, active: 'active', ...u } as SysUnit);
  sys.procs.unshift({ pid: 1, user: 'root', cmd: '/sbin/init', cpu: 0, mem: 0.3 });
  return sys;
}

export function addGroup(s: LinuxSys, name: string, gid?: number): LinuxGroup {
  const g = { name, gid: gid ?? Math.max(1000, ...s.groups.filter((x) => x.gid < 60000).map((x) => x.gid + 1)), members: [] };
  s.groups.push(g);
  return g;
}

export function addUser(s: LinuxSys, name: string, o: { uid?: number; groups?: string[]; shell?: string; gecos?: string; pw?: LinuxUser['pw']; home?: boolean; system?: boolean; primary?: string } = {}): LinuxUser {
  const uid = o.uid ?? Math.max(o.system ? 100 : 1000, ...s.users.filter((u) => u.uid < 60000 && (o.system ? u.uid < 1000 : u.uid >= 1000)).map((u) => u.uid + 1));
  let g = o.primary ? groupByName(s, o.primary) : groupByName(s, name);
  if (!g) g = addGroup(s, name, s.groups.some((x) => x.gid === uid) ? undefined : uid);
  const u: LinuxUser = { name, uid, gid: g.gid, home: `/home/${name}`, shell: o.shell ?? '/bin/bash', gecos: o.gecos, pw: o.pw ?? 'none' };
  s.users.push(u);
  for (const gn of o.groups ?? []) {
    const gg = groupByName(s, gn) ?? addGroup(s, gn);
    if (!gg.members.includes(name)) gg.members.push(name);
  }
  if (o.home !== false && !o.system) {
    s.fs[u.home] = { t: 'd', mode: 0o750, uid, gid: g.gid, m: s.clock };
    for (const k of Object.keys(s.fs).filter((k) => k.startsWith('/etc/skel/'))) s.fs[u.home + k.slice(9)] = { ...s.fs[k], uid, gid: g.gid };
  }
  return u;
}

export function addUnit(s: LinuxSys, u: SysUnit) {
  s.units = [...s.units.filter((x) => x.name !== u.name), u];
  syncProcs(s);
}

/** Keep one process per active unit (plus manual processes). */
export function syncProcs(s: LinuxSys) {
  const manual = s.procs.filter((p) => !p.unit);
  const units = s.units.filter((u) => u.active === 'active').map((u) => s.procs.find((p) => p.unit === u.name) ?? { pid: s.nextPid++, user: u.user ?? 'root', cmd: u.exec, cpu: 0.1, mem: 0.6, unit: u.name });
  s.procs = [...manual, ...units].sort((a, b) => a.pid - b.pid);
}

export function log(s: LinuxSys, unit: string, msg: string, prio = 6, file: 'auth' | 'syslog' = 'syslog') {
  s.clock += 1000 + (s.journal.length % 7) * 1000;
  s.journal.push({ t: s.clock, unit, prio, msg });
  const line = `${syslogDate(s.clock)} ${hostOf(s)} ${unit}: ${msg}\n`;
  const f = s.fs[`/var/log/${file === 'auth' ? 'auth.log' : 'syslog'}`];
  if (f) f.c = (f.c ?? '') + line;
}
export function hostOf(s: LinuxSys) {
  return (s.fs['/etc/hostname']?.c ?? 'host').trim();
}
const MON = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
export function syslogDate(t: number) {
  const d = new Date(t);
  return `${MON[d.getUTCMonth()]} ${String(d.getUTCDate()).padStart(2, ' ')} ${String(d.getUTCHours()).padStart(2, '0')}:${String(d.getUTCMinutes()).padStart(2, '0')}:${String(d.getUTCSeconds()).padStart(2, '0')}`;
}

/** Ensure a Linux host has a simulated OS (created lazily for older topologies). */
export function sysOf(d: Device): LinuxSys {
  if (d.sys) return d.sys;
  // older (Phase 1/2) hosts: mirror the network services the scenario defined
  const svc = (d.services ?? []).map((x) => ({ name: x.name, description: `${x.name} service`, exec: `/usr/sbin/${x.name}`, port: x.port, proto: x.proto, active: (x.running ? 'active' : 'inactive') as SysUnit['active'], enabled: true }));
  d.sys = createSys({ hostname: d.hostname, noSsh: true, services: svc });
  return d.sys;
}

// ---------------- config parsing helpers used by validators ----------------
export function sshdConfig(s: LinuxSys): Record<string, string> {
  const out: Record<string, string> = { port: '22', permitrootlogin: 'prohibit-password', passwordauthentication: 'yes', pubkeyauthentication: 'yes', permitemptypasswords: 'no' };
  for (const l of (s.fs['/etc/ssh/sshd_config']?.c ?? '').split('\n')) {
    const m = l.trim().match(/^([A-Za-z]+)\s+(.+)$/);
    if (m && !l.trim().startsWith('#')) out[m[1].toLowerCase()] = m[2].trim();
  }
  return out;
}

export interface SudoRule {
  who: string; // user or %group
  hosts: string;
  runas: string;
  nopasswd: boolean;
  cmds: string[]; // 'ALL' or absolute paths
  file: string;
}
export function sudoersFiles(s: LinuxSys): string[] {
  return ['/etc/sudoers', ...children(s, '/etc/sudoers.d').filter((n) => !n.includes('.') && !n.endsWith('~')).map((n) => `/etc/sudoers.d/${n}`)];
}
export function parseSudoers(text: string, file: string): { rules: SudoRule[]; errors: string[] } {
  const rules: SudoRule[] = [];
  const errors: string[] = [];
  text.split('\n').forEach((raw, i) => {
    const l = raw.trim();
    if (!l || l.startsWith('#') || l.startsWith('Defaults') || l.startsWith('@include') || l.startsWith('#include')) return;
    if (/^(User|Cmnd|Host|Runas)_Alias\s/.test(l)) return;
    const m = l.match(/^(%?[A-Za-z0-9_.-]+)\s+([A-Za-z0-9_,.-]+|ALL)\s*=\s*(?:\(([^)]*)\)\s*)?(NOPASSWD:\s*)?(.+)$/);
    if (!m) {
      errors.push(`${file}:${i + 1}: syntax error near line ${i + 1}`);
      return;
    }
    const cmds = m[5].split(',').map((c) => c.trim()).filter(Boolean);
    if (cmds.some((c) => c !== 'ALL' && !c.startsWith('/') && !c.startsWith('!'))) {
      errors.push(`${file}:${i + 1}: commands must be fully-qualified paths (got "${cmds.find((c) => c !== 'ALL' && !c.startsWith('/'))}")`);
      return;
    }
    rules.push({ who: m[1], hosts: m[2], runas: m[3] ?? 'root', nopasswd: !!m[4], cmds, file });
  });
  return { rules, errors };
}
export function sudoRules(s: LinuxSys) {
  const all = sudoersFiles(s).map((f) => parseSudoers(s.fs[f]?.c ?? '', f));
  return { rules: all.flatMap((x) => x.rules), errors: all.flatMap((x) => x.errors) };
}
/** Which commands may `user` run as root? 'ALL', a list of paths, or none. */
export function sudoRights(s: LinuxSys, user: string): { all: boolean; cmds: string[]; nopasswd: boolean } {
  const { rules } = sudoRules(s);
  const groups = s.groups.filter((g) => gidsOf(s, user).includes(g.gid)).map((g) => g.name);
  const mine = rules.filter((r) => r.who === user || (r.who.startsWith('%') && groups.includes(r.who.slice(1))));
  return { all: mine.some((r) => r.cmds.includes('ALL')), cmds: mine.flatMap((r) => r.cmds.filter((c) => c !== 'ALL')), nopasswd: mine.some((r) => r.nopasswd) };
}

export function crontabOf(s: LinuxSys, user: string) {
  return s.fs[`/var/spool/cron/crontabs/${user}`]?.c ?? '';
}
export function cronLines(text: string) {
  return text.split('\n').map((l) => l.trim()).filter((l) => l && !l.startsWith('#') && !/^[A-Z_]+=/.test(l));
}
const CRON_FIELD = /^(\*|\d+(-\d+)?)(\/\d+)?(,(\*|\d+(-\d+)?)(\/\d+)?)*$/;
export function validCronLine(l: string, system = false): boolean {
  if (/^@(reboot|hourly|daily|weekly|monthly|yearly|annually)\s+\S/.test(l)) return true;
  const p = l.split(/\s+/);
  if (p.length < (system ? 7 : 6)) return false;
  const max = [59, 23, 31, 12, 7];
  const min = [0, 0, 1, 1, 0];
  return p.slice(0, 5).every((f, i) => CRON_FIELD.test(f) && (f.match(/\d+/g) ?? []).every((n, k, arr) => (f.includes('/') && k === arr.length - 1) || (Number(n) >= min[i] && Number(n) <= max[i])));
}
