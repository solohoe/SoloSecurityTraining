// Accounts, privilege, processes, services, logs, scheduling, packages and SSH.
import { connectService } from '../../engine/network';
import type { LinuxSys, SysUnit } from '../../engine/types';
import { COMMANDS, fail, isRoot, ok, readFile, writeFile, type Out, type Sh } from './shell';
import { addGroup, addUser, can, children, cronLines, crontabOf, gidsOf, groupByName, gname, log, lookup, sshdConfig, sudoRules, syncProcs, syslogDate, userByName, validCronLine } from './sys';

const C = COMMANDS;
const needRoot = (cmd: string) => fail(`${cmd}: Permission denied.\n${cmd}: cannot lock /etc/passwd; try again later.\n(run it with sudo)`);

/** Regenerate /etc/passwd, /etc/group and /etc/shadow from the account database. */
export function syncAccountFiles(s: LinuxSys) {
  if (!s.groups.some((g) => g.name === 'shadow')) s.groups.push({ name: 'shadow', gid: 42, members: [] });
  const f = (path: string, c: string, mode: number, gid = 0) => {
    const n = s.fs[path];
    s.fs[path] = { t: 'f', mode: n?.mode ?? mode, uid: n?.uid ?? 0, gid: n?.gid ?? gid, c, m: n?.c === c ? n.m : s.clock };
  };
  f('/etc/passwd', s.users.map((u) => `${u.name}:x:${u.uid}:${u.gid}:${u.gecos ?? ''}:${u.home}:${u.shell}`).join('\n') + '\n', 0o644);
  f('/etc/group', s.groups.map((g) => `${g.name}:x:${g.gid}:${g.members.join(',')}`).join('\n') + '\n', 0o644);
  f('/etc/shadow', s.users.map((u) => `${u.name}:${u.pw === 'set' ? '$y$j9T$simulated$hash' : u.pw === 'locked' ? (u.uid === 0 || u.uid < 1000 ? '*' : '!$y$j9T$simulated$hash') : ''}:20000:0:${u.maxDays ?? 99999}:7::${u.expires ? Math.floor(Date.parse(u.expires + 'T00:00:00Z') / 86400000) : ''}:`).join('\n') + '\n', 0o640, 42);
}

/** Parse an account expiry argument (YYYY-MM-DD, days since 1970, or ''/-1 for never). */
export function parseExpiry(v: string): string | null | undefined {
  if (v === '' || v === '-1') return null; // never
  if (/^\d{4}-\d{2}-\d{2}$/.test(v) && !Number.isNaN(Date.parse(v + 'T00:00:00Z'))) return v;
  if (/^\d+$/.test(v)) return new Date(Number(v) * 86400000).toISOString().slice(0, 10);
  return undefined; // invalid
}
/** Has the account expired at the system's current date? (expiry date itself is the first day it no longer works) */
export function accountExpired(s: LinuxSys, u: { expires?: string }): boolean {
  return !!u.expires && Date.parse(u.expires + 'T00:00:00Z') <= s.clock;
}
const fmtDay = (d: string) => new Date(d + 'T00:00:00Z').toLocaleDateString('en-US', { month: 'short', day: '2-digit', year: 'numeric', timeZone: 'UTC' });

// ---------------- identity ----------------
C.whoami = (sh) => ok(sh.user + '\n');
C.id = (sh, a) => {
  const name = a.find((x) => !x.startsWith('-')) ?? sh.user;
  const u = userByName(sh.sys, name);
  if (!u) return fail(`id: '${name}': no such user`);
  const gs = gidsOf(sh.sys, name);
  if (a.includes('-Gn') || (a.includes('-G') && a.includes('-n'))) return ok(gs.map((g) => gname(sh.sys, g)).join(' ') + '\n');
  if (a.includes('-u')) return ok(u.uid + '\n');
  return ok(`uid=${u.uid}(${u.name}) gid=${u.gid}(${gname(sh.sys, u.gid)}) groups=${[...new Set(gs)].map((g) => `${g}(${gname(sh.sys, g)})`).join(',')}\n`);
};
C.groups = (sh, a) => {
  const name = a[0] ?? sh.user;
  if (!userByName(sh.sys, name)) return fail(`groups: '${name}': no such user`);
  return ok(`${a[0] ? name + ' : ' : ''}${[...new Set(gidsOf(sh.sys, name))].map((g) => gname(sh.sys, g)).join(' ')}\n`);
};
C.getent = (sh, a) => {
  syncAccountFiles(sh.sys);
  const db = a[0];
  const file = db === 'passwd' ? '/etc/passwd' : db === 'group' ? '/etc/group' : db === 'shadow' ? '/etc/shadow' : '';
  if (!file) return fail(`Unknown database: ${db ?? ''}`, 1);
  if (db === 'shadow' && !isRoot(sh)) return fail('', 2);
  const l = (sh.sys.fs[file].c ?? '').split('\n').filter(Boolean).filter((x) => !a[1] || x.startsWith(a[1] + ':'));
  return l.length ? ok(l.join('\n') + '\n') : fail('', 2);
};
C.who = (sh) => ok(`${sh.cli.session.user ?? sh.user}    pts/0        ${syslogDate(sh.sys.clock)} (10.0.0.5)\n`);
C.w = (sh) => ok(` ${syslogDate(sh.sys.clock).slice(-8)} up 3 days,  1 user,  load average: 0.08, 0.03, 0.01\nUSER     TTY      FROM             LOGIN@   IDLE   WHAT\n${sh.cli.session.user ?? sh.user}  pts/0    10.0.0.5         08:00    0.00s  w\n`);
C.last = (sh) => {
  const lines = (sh.sys.fs['/var/log/auth.log']?.c ?? '').split('\n').filter((l) => /Accepted (password|publickey) for/.test(l));
  return ok(lines.map((l) => {
    const m = l.match(/for (\S+) from (\S+)/)!;
    return `${m[1].padEnd(9)}pts/0        ${m[2].padEnd(17)}${l.slice(0, 15)}   still logged in`;
  }).reverse().join('\n') + `\n\nwtmp begins ${syslogDate(sh.sys.clock - 86400000 * 3)}\n`);
};
C.lastb = (sh) => {
  if (!isRoot(sh)) return fail('lastb: cannot open /var/log/btmp: Permission denied');
  const lines = (sh.sys.fs['/var/log/auth.log']?.c ?? '').split('\n').filter((l) => /Failed password for/.test(l));
  return ok(lines.map((l) => {
    const m = l.match(/for (?:invalid user )?(\S+) from (\S+)/)!;
    return `${m[1].padEnd(9)}ssh:notty    ${m[2].padEnd(17)}${l.slice(0, 15)}`;
  }).reverse().join('\n') + '\n');
};

// ---------------- accounts ----------------
function parseOpts(a: string[], withArg: string[]) {
  const o: Record<string, string | true> = {};
  const rest: string[] = [];
  for (let i = 0; i < a.length; i++) {
    const x = a[i];
    if (x.startsWith('-') && x.length > 1) {
      const key = x.replace(/^--?/, '');
      if (withArg.includes(x)) o[x] = a[++i] ?? '';
      else if (/^-[a-zA-Z]{2,}$/.test(x) && !withArg.includes(x)) {
        for (const ch of x.slice(1)) o['-' + ch] = true;
        const lastF = '-' + x[x.length - 1];
        if (withArg.includes(lastF)) o[lastF] = a[++i] ?? '';
      }
      else o[x] = true;
      void key;
    } else rest.push(x);
  }
  return { o, rest };
}
C.useradd = (sh, a) => {
  if (!isRoot(sh)) return needRoot('useradd');
  const { o, rest } = parseOpts(a, ['-s', '-G', '-g', '-c', '-u', '-d', '-e']);
  const name = rest[0];
  if (!name) return fail('Usage: useradd [options] LOGIN');
  if (!/^[a-z_][a-z0-9_-]*\$?$/.test(name)) return fail(`useradd: invalid user name '${name}'`, 3);
  if (userByName(sh.sys, name)) return fail(`useradd: user '${name}' already exists`, 9);
  const groups = typeof o['-G'] === 'string' ? (o['-G'] as string).split(',') : [];
  for (const g of groups) if (!groupByName(sh.sys, g)) return fail(`useradd: group '${g}' does not exist`, 6);
  if (typeof o['-g'] === 'string' && !groupByName(sh.sys, o['-g'] as string)) return fail(`useradd: group '${o['-g']}' does not exist`, 6);
  const u = addUser(sh.sys, name, { groups, shell: (o['-s'] as string) || '/bin/sh', gecos: o['-c'] as string, uid: o['-u'] ? Number(o['-u']) : undefined, home: !!o['-m'] || !!o['--create-home'], system: !!o['-r'], primary: o['-g'] as string });
  if (!o['-m'] && !o['--create-home']) delete sh.sys.fs[u.home];
  if (typeof o['-e'] === 'string') {
    const e = parseExpiry(o['-e'] as string);
    if (e === undefined) return fail(`useradd: invalid date '${o['-e']}'`, 3);
    if (e) u.expires = e;
  }
  log(sh.sys, 'useradd', `new user: name=${name}, UID=${u.uid}, GID=${u.gid}, home=${u.home}, shell=${u.shell}`, 6, 'auth');
  sh.cli.changed = true;
  return ok();
};
C.adduser = (sh, a) => {
  if (!isRoot(sh)) return fail('adduser: Only root may add a user or group to the system.');
  const rest = a.filter((x) => !x.startsWith('-'));
  if (rest.length === 2) return C.gpasswd(sh, ['-a', rest[0], rest[1]], '');
  const r = C.useradd(sh, ['-m', '-s', '/bin/bash', ...rest], '') as Out;
  if (r.code) return r;
  userByName(sh.sys, rest[0])!.pw = 'set';
  return ok(`Adding user \`${rest[0]}' ...\nAdding new group \`${rest[0]}' ...\nCreating home directory \`/home/${rest[0]}' ...\nCopying files from \`/etc/skel' ...\n(simulator: the password was set non-interactively)\n`);
};
C.usermod = (sh, a) => {
  if (!isRoot(sh)) return needRoot('usermod');
  const { o, rest } = parseOpts(a, ['-s', '-G', '-g', '-c', '-l', '-d', '-e']);
  const u = userByName(sh.sys, rest[0] ?? '');
  if (!u) return fail(`usermod: user '${rest[0] ?? ''}' does not exist`, 6);
  if (typeof o['-G'] === 'string') {
    const list = (o['-G'] as string).split(',').filter(Boolean);
    for (const g of list) if (!groupByName(sh.sys, g)) return fail(`usermod: group '${g}' does not exist`, 6);
    if (!o['-a']) for (const g of sh.sys.groups) g.members = g.members.filter((m) => m !== u.name);
    for (const g of list) {
      const gg = groupByName(sh.sys, g)!;
      if (!gg.members.includes(u.name)) gg.members.push(u.name);
    }
  } else if (o['-a']) return fail('usermod: -a flag is only allowed with the -G flag', 2);
  if (typeof o['-g'] === 'string') {
    const g = groupByName(sh.sys, o['-g'] as string);
    if (!g) return fail(`usermod: group '${o['-g']}' does not exist`, 6);
    u.gid = g.gid;
  }
  if (typeof o['-e'] === 'string') {
    const e = parseExpiry(o['-e'] as string);
    if (e === undefined) return fail(`usermod: invalid date '${o['-e']}'`, 3);
    if (e) u.expires = e;
    else delete u.expires;
  }
  if (typeof o['-s'] === 'string') u.shell = o['-s'] as string;
  if (typeof o['-c'] === 'string') u.gecos = o['-c'] as string;
  if (o['-L']) u.pw = u.pw === 'none' ? 'locked' : 'locked';
  if (o['-U']) {
    if (u.pw === 'locked') u.pw = 'set';
  }
  if (typeof o['-l'] === 'string') {
    for (const g of sh.sys.groups) g.members = g.members.map((m) => (m === u.name ? (o['-l'] as string) : m));
    u.name = o['-l'] as string;
  }
  log(sh.sys, 'usermod', `change user '${u.name}'`, 6, 'auth');
  sh.cli.changed = true;
  return ok();
};
C.userdel = (sh, a) => {
  if (!isRoot(sh)) return needRoot('userdel');
  const name = a.find((x) => !x.startsWith('-'));
  const u = userByName(sh.sys, name ?? '');
  if (!u) return fail(`userdel: user '${name ?? ''}' does not exist`, 6);
  if (sh.cli.session.user === u.name || sh.cli.session.userStack?.some((x) => x.user === u.name)) return fail(`userdel: user ${u.name} is currently used by process 1501`, 8);
  sh.sys.users = sh.sys.users.filter((x) => x !== u);
  for (const g of sh.sys.groups) g.members = g.members.filter((m) => m !== u.name);
  const own = groupByName(sh.sys, u.name);
  if (own && own.gid === u.gid && !sh.sys.users.some((x) => x.gid === own.gid)) sh.sys.groups = sh.sys.groups.filter((g) => g !== own);
  if (a.includes('-r') || a.includes('--remove')) for (const k of Object.keys(sh.sys.fs)) if (k === u.home || k.startsWith(u.home + '/') || k === `/var/spool/cron/crontabs/${u.name}`) delete sh.sys.fs[k];
  sh.sys.procs = sh.sys.procs.filter((p) => p.user !== u.name);
  log(sh.sys, 'userdel', `delete user '${u.name}'`, 6, 'auth');
  sh.cli.changed = true;
  return ok();
};
C.groupadd = (sh, a) => {
  if (!isRoot(sh)) return needRoot('groupadd');
  const name = a.find((x) => !x.startsWith('-'));
  if (!name) return fail('Usage: groupadd [options] GROUP');
  if (groupByName(sh.sys, name)) return fail(`groupadd: group '${name}' already exists`, 9);
  addGroup(sh.sys, name, a.includes('-g') ? Number(a[a.indexOf('-g') + 1]) : undefined);
  sh.cli.changed = true;
  return ok();
};
C.groupdel = (sh, a) => {
  if (!isRoot(sh)) return needRoot('groupdel');
  const g = groupByName(sh.sys, a[0] ?? '');
  if (!g) return fail(`groupdel: group '${a[0] ?? ''}' does not exist`, 6);
  if (sh.sys.users.some((u) => u.gid === g.gid)) return fail(`groupdel: cannot remove the primary group of user '${sh.sys.users.find((u) => u.gid === g.gid)!.name}'`, 8);
  sh.sys.groups = sh.sys.groups.filter((x) => x !== g);
  sh.cli.changed = true;
  return ok();
};
C.gpasswd = (sh, a) => {
  if (!isRoot(sh)) return fail('gpasswd: Permission denied.');
  const [op, user, group] = a;
  const g = groupByName(sh.sys, group ?? '');
  if (!g) return fail(`gpasswd: group '${group ?? ''}' does not exist in /etc/group`, 3);
  if (!userByName(sh.sys, user ?? '')) return fail(`gpasswd: user '${user ?? ''}' does not exist`, 3);
  if (op === '-a') {
    if (!g.members.includes(user)) g.members.push(user);
    sh.cli.changed = true;
    return ok(`Adding user ${user} to group ${group}\n`);
  }
  if (op === '-d') {
    if (!g.members.includes(user)) return fail(`gpasswd: user '${user}' is not a member of '${group}'`, 3);
    g.members = g.members.filter((m) => m !== user);
    sh.cli.changed = true;
    return ok(`Removing user ${user} from group ${group}\n`);
  }
  return fail('Usage: gpasswd -a USER GROUP | -d USER GROUP');
};
C.deluser = (sh, a) => (a.length === 2 ? C.gpasswd(sh, ['-d', a[0], a[1]], '') : C.userdel(sh, a, ''));
C.passwd = (sh, a) => {
  const { o, rest } = parseOpts(a, ['-x', '-n']);
  const name = rest[0] ?? sh.user;
  const u = userByName(sh.sys, name);
  if (!u) return fail(`passwd: user '${name}' does not exist`);
  if (name !== sh.user && !isRoot(sh)) return fail(`passwd: You may not view or modify password information for ${name}.`);
  if (o['-S']) return ok(`${u.name} ${u.pw === 'set' ? 'P' : u.pw === 'locked' ? 'L' : 'NP'} 11/02/2026 0 ${u.maxDays ?? 99999} 7 -1\n`);
  if (!isRoot(sh) && (o['-l'] || o['-u'] || o['-d'])) return fail('passwd: Permission denied.');
  if (o['-l']) u.pw = 'locked';
  else if (o['-u']) {
    if (u.pw !== 'locked') return fail('passwd: unlocking the password would result in a passwordless account.');
    u.pw = 'set';
  } else if (o['-d']) u.pw = 'none';
  else if (typeof o['-x'] === 'string') u.maxDays = Number(o['-x']);
  else u.pw = 'set';
  log(sh.sys, 'passwd', `pam_unix(passwd:chauthtok): password changed for ${name}`, 5, 'auth');
  sh.cli.changed = true;
  return ok(o['-l'] || o['-u'] || o['-d'] || o['-x'] ? `passwd: password expiry information changed.\n` : 'New password: \nRetype new password: \npasswd: password updated successfully\n(simulator: passwords are not typed – the account now has a password set)\n');
};
C.chpasswd = (sh, _a, stdin) => {
  if (!isRoot(sh)) return fail('chpasswd: Permission denied.');
  for (const l of stdin.split('\n').filter(Boolean)) {
    const u = userByName(sh.sys, l.split(':')[0]);
    if (u) u.pw = 'set';
  }
  sh.cli.changed = true;
  return ok();
};
C.chage = (sh, a) => {
  const { o, rest } = parseOpts(a, ['-M', '-m', '-W', '-E']);
  const u = userByName(sh.sys, rest[0] ?? '');
  if (!u) return fail(`chage: user '${rest[0] ?? ''}' does not exist in /etc/passwd`);
  if (o['-l']) {
    if (!isRoot(sh) && u.name !== sh.user) return fail('chage: Permission denied.');
    return ok(`Last password change\t\t\t\t\t: Nov 02, 2026\nPassword expires\t\t\t\t\t: ${u.maxDays && u.maxDays < 99999 ? `${u.maxDays} days after last change` : 'never'}\nAccount expires\t\t\t\t\t\t: ${u.expires ? fmtDay(u.expires) : 'never'}\nMinimum number of days between password change\t\t: 0\nMaximum number of days between password change\t\t: ${u.maxDays ?? 99999}\nNumber of days of warning before password expires\t: 7\n`);
  }
  if (!isRoot(sh)) return fail('chage: Permission denied.');
  if (typeof o['-M'] === 'string') u.maxDays = Number(o['-M']);
  if (typeof o['-E'] === 'string') {
    const e = parseExpiry(o['-E'] as string);
    if (e === undefined) return fail(`chage: invalid date '${o['-E']}'`);
    if (e) u.expires = e;
    else delete u.expires;
  }
  sh.cli.changed = true;
  return ok();
};
C.visudo = (sh, a) => {
  if (!isRoot(sh)) return fail('visudo: /etc/sudoers: Permission denied');
  if (a.includes('-c')) {
    const { errors } = sudoRules(sh.sys);
    return errors.length ? fail(errors.join('\n')) : ok('/etc/sudoers: parsed OK\n' + children(sh.sys, '/etc/sudoers.d').map((f) => `/etc/sudoers.d/${f}: parsed OK\n`).join(''));
  }
  const fi = a.indexOf('-f');
  const path = fi >= 0 ? a[fi + 1] : '/etc/sudoers';
  const n = sh.sys.fs[path];
  sh.cli.edit = { path, content: n?.c ?? '', kind: 'sudoers', asRoot: true, user: 'root' };
  return ok(`(visudo: editing ${path} – the file is syntax-checked before it is saved)\n`);
};

// ---------------- processes ----------------
C.ps = (sh, a) => {
  const all = a.some((x) => /a|e|A/.test(x));
  const procs = sh.sys.procs.filter((p) => all || p.user === sh.user);
  if (a.some((x) => x.includes('u') || x === 'aux')) return ok(['USER         PID %CPU %MEM COMMAND', ...procs.map((p) => `${p.user.padEnd(10)}${String(p.pid).padStart(6)} ${p.cpu.toFixed(1).padStart(4)} ${p.mem.toFixed(1).padStart(4)} ${p.cmd}`)].join('\n') + '\n');
  if (a.includes('-ef')) return ok(['UID          PID    PPID  CMD', ...procs.map((p) => `${p.user.padEnd(10)}${String(p.pid).padStart(6)} ${String(p.pid === 1 ? 0 : 1).padStart(7)}  ${p.cmd}`)].join('\n') + '\n');
  return ok(['    PID TTY          TIME CMD', ...procs.map((p) => `${String(p.pid).padStart(7)} pts/0    00:00:00 ${p.cmd.split(' ')[0].split('/').pop()}`)].join('\n') + '\n');
};
C.top = (sh) => {
  const ps = [...sh.sys.procs].sort((a, b) => b.cpu - a.cpu).slice(0, 15);
  return ok(`top - ${syslogDate(sh.sys.clock).slice(-8)} up 3 days,  1 user,  load average: ${(ps[0]?.cpu ?? 0) > 50 ? '1.98, 1.75, 1.20' : '0.08, 0.03, 0.01'}\nTasks: ${sh.sys.procs.length} total\n\n    PID USER      %CPU %MEM COMMAND\n${ps.map((p) => `${String(p.pid).padStart(7)} ${p.user.padEnd(9)} ${p.cpu.toFixed(1).padStart(5)} ${p.mem.toFixed(1).padStart(4)} ${p.cmd.split(' ')[0].split('/').pop()}`).join('\n')}\n(simulator: one snapshot – top does not refresh)\n`);
};
C.htop = C.top;
C.pgrep = (sh, a) => {
  const pat = a.filter((x) => !x.startsWith('-'))[0] ?? '';
  const hits = sh.sys.procs.filter((p) => p.cmd.includes(pat));
  return hits.length ? ok(hits.map((p) => (a.includes('-a') || a.includes('-l') ? `${p.pid} ${p.cmd}` : String(p.pid))).join('\n') + '\n') : fail('', 1);
};
function killProc(sh: Sh, pid: number, sig: string): string | null {
  const p = sh.sys.procs.find((x) => x.pid === pid);
  if (!p) return `kill: (${pid}) - No such process`;
  if (p.user !== sh.user && !isRoot(sh)) return `kill: (${pid}) - Operation not permitted`;
  if (pid === 1) return null;
  sh.sys.procs = sh.sys.procs.filter((x) => x !== p);
  if (p.unit) {
    const u = sh.sys.units.find((x) => x.name === p.unit);
    if (u) {
      u.active = sig === '9' || sig === 'KILL' ? 'failed' : 'inactive';
      u.failReason = sig === '9' || sig === 'KILL' ? 'Main process exited, code=killed, status=9/KILL' : undefined;
      unitSideEffects(sh, u);
      log(sh.sys, 'systemd', `${u.name}.service: ${u.active === 'failed' ? 'Main process exited, code=killed, status=9/KILL' : 'Deactivated successfully.'}`, u.active === 'failed' ? 3 : 6);
    }
  }
  sh.cli.changed = true;
  return null;
}
C.kill = (sh, a) => {
  let sig = '15';
  const ids: number[] = [];
  for (const x of a) {
    if (x === '-l') return ok(' 1) SIGHUP\t 2) SIGINT\t 9) SIGKILL\t15) SIGTERM\t19) SIGSTOP\n');
    if (/^-(\d+|[A-Z]+)$/.test(x)) sig = x.slice(1).replace('SIG', '');
    else if (/^\d+$/.test(x)) ids.push(Number(x));
    else return fail(`kill: ${x}: arguments must be process or job IDs`);
  }
  if (!ids.length) return fail('kill: usage: kill [-s sigspec | -signum] pid');
  const e = ids.map((i) => killProc(sh, i, sig)).filter(Boolean) as string[];
  return e.length ? fail(e.join('\n')) : ok();
};
C.pkill = (sh, a) => {
  const sig = a.find((x) => /^-\d+$/.test(x))?.slice(1) ?? '15';
  const pat = a.filter((x) => !x.startsWith('-'))[0] ?? '';
  const hits = sh.sys.procs.filter((p) => p.cmd.includes(pat) && p.pid !== 1);
  if (!hits.length) return fail('', 1);
  const e = hits.map((p) => killProc(sh, p.pid, sig)).filter(Boolean) as string[];
  return e.length ? fail(e.map((x) => x.replace('kill:', 'pkill: killing pid')).join('\n')) : ok();
};
C.killall = C.pkill;
C.nice = (sh, a, i) => (a[0] === '-n' ? C[a[2]]?.(sh, a.slice(3), i) ?? ok() : ok());
C.renice = (_sh, a) => ok(`${a[a.length - 1]} (process ID) old priority 0, new priority ${a[a.indexOf('-n') + 1] ?? a[0]}\n`);

// ---------------- services ----------------
function unitSideEffects(sh: Sh, u: SysUnit) {
  if (u.port) {
    const dev = sh.cli.dev;
    dev.services = (dev.services ?? []).filter((s) => s.name !== u.name);
    dev.services.push({ name: u.name, proto: u.proto ?? 'tcp', port: u.port, running: u.active === 'active' });
  }
  syncProcs(sh.sys);
}
function unitCanStart(sh: Sh, u: SysUnit): string | null {
  if (u.name === 'ssh') {
    const c = sh.sys.fs['/etc/ssh/sshd_config']?.c;
    if (c === undefined) return '/etc/ssh/sshd_config: No such file or directory';
    const bad = sshdErrors(c);
    if (bad) return bad;
  }
  if (u.needs && !sh.sys.fs[u.needs]) return `${u.needs}: No such file or directory`;
  const ex = u.exec.split(' ')[0];
  const n = sh.sys.fs[ex];
  if (ex.startsWith('/opt') || ex.startsWith('/usr/local')) {
    if (!n) return `Failed to locate executable ${ex}: No such file or directory`;
    if (!(n.mode & 0o111)) return `Failed to execute ${ex}: Permission denied`;
  }
  return null;
}
export function sshdErrors(c: string): string | null {
  const known = ['port', 'listenaddress', 'permitrootlogin', 'pubkeyauthentication', 'passwordauthentication', 'permitemptypasswords', 'maxauthtries', 'x11forwarding', 'allowusers', 'allowgroups', 'denyusers', 'usepam', 'kbdinteractiveauthentication', 'challengeresponseauthentication', 'logingracetime', 'clientaliveinterval', 'clientalivecountmax', 'protocol', 'authenticationmethods', 'maxstartups', 'usedns', 'gssapiauthentication', 'permituserenvironment', 'allowagentforwarding', 'authorizedkeysfile', 'banner', 'subsystem', 'acceptenv', 'printmotd', 'hostkey', 'loglevel', 'strictmodes', 'maxsessions', 'allowtcpforwarding', 'include'];
  const lines = c.split('\n');
  for (let i = 0; i < lines.length; i++) {
    const l = lines[i].trim();
    if (!l || l.startsWith('#')) continue;
    const m = l.match(/^(\S+)\s+(.+)$/);
    if (!m) return `/etc/ssh/sshd_config line ${i + 1}: missing argument.`;
    const k = m[1].toLowerCase();
    if (!known.includes(k)) return `/etc/ssh/sshd_config: line ${i + 1}: Bad configuration option: ${m[1]}`;
    const v = m[2].trim().toLowerCase();
    if (['passwordauthentication', 'pubkeyauthentication', 'permitemptypasswords', 'x11forwarding', 'usepam', 'strictmodes'].includes(k) && !['yes', 'no'].includes(v)) return `/etc/ssh/sshd_config line ${i + 1}: unsupported option "${m[2].trim()}".`;
    if (k === 'permitrootlogin' && !['yes', 'no', 'prohibit-password', 'without-password', 'forced-commands-only'].includes(v)) return `/etc/ssh/sshd_config line ${i + 1}: unsupported option "${m[2].trim()}".`;
    if (k === 'port' && !(Number(v) > 0 && Number(v) < 65536)) return `/etc/ssh/sshd_config line ${i + 1}: Badly formatted port number.`;
  }
  return null;
}
const findUnit = (sh: Sh, n: string) => sh.sys.units.find((u) => u.name === n.replace(/\.service$/, '').replace(/^sshd$/, 'ssh'));
C.systemctl = (sh, a) => {
  const args = a.filter((x) => !x.startsWith('--') || x === '--failed' || x === '--now');
  const [op, ...units] = args.filter((x) => x !== '--now' && x !== '--failed');
  const now = a.includes('--now');
  if (!op || op === 'list-units' || a.includes('--failed')) {
    const list = sh.sys.units.filter((u) => !a.includes('--failed') || u.active === 'failed');
    return ok(['  UNIT                         LOAD   ACTIVE   SUB     DESCRIPTION', ...list.map((u) => `${u.active === 'failed' ? '●' : ' '} ${(u.name + '.service').padEnd(28)} loaded ${u.active.padEnd(8)} ${(u.active === 'active' ? 'running' : u.active === 'failed' ? 'failed' : 'dead').padEnd(7)} ${u.description}`), '', `${list.length} loaded units listed.`].join('\n') + '\n');
  }
  if (op === 'list-unit-files') return ok(['UNIT FILE                      STATE', ...sh.sys.units.map((u) => `${(u.name + '.service').padEnd(31)}${u.enabled ? 'enabled' : 'disabled'}`)].join('\n') + '\n');
  if (op === 'list-timers') {
    const timers = children(sh.sys, '/etc/systemd/system').filter((f) => f.endsWith('.timer'));
    return ok(['NEXT                        LEFT     UNIT                     ACTIVATES', ...timers.map((t) => `Tue 2026-11-03 00:00:00 UTC 15h left ${t.padEnd(24)} ${t.replace('.timer', '.service')}`), '', `${timers.length} timers listed.`].join('\n') + '\n');
  }
  if (op === 'daemon-reload') {
    if (!isRoot(sh)) return fail('Failed to reload daemon: Access denied');
    loadUnitFiles(sh);
    return ok();
  }
  if (!units.length) return fail(`Too few arguments.`);
  const out: string[] = [];
  for (const raw of units) {
    const u = findUnit(sh, raw);
    if (op === 'status') {
      if (!u) {
        out.push(`Unit ${raw.replace(/\.service$/, '')}.service could not be found.`);
        continue;
      }
      const recent = sh.sys.journal.filter((j) => j.unit === u.name || j.msg.startsWith(u.name + '.service')).slice(-5);
      out.push(`${u.active === 'active' ? '●' : u.active === 'failed' ? '×' : '○'} ${u.name}.service - ${u.description}`, `     Loaded: loaded (/lib/systemd/system/${u.name}.service; ${u.enabled ? 'enabled' : 'disabled'}; preset: enabled)`, `     Active: ${u.active === 'active' ? 'active (running)' : u.active === 'failed' ? `failed (Result: exit-code)` : 'inactive (dead)'}`, ...(u.active === 'active' ? [`   Main PID: ${sh.sys.procs.find((p) => p.unit === u.name)?.pid ?? '?'} (${u.exec.split(' ')[0].split('/').pop()})`] : []), ...(u.failReason ? [`    Process: ${u.exec} (code=exited, status=1/FAILURE)`] : []), '', ...recent.map((j) => `${syslogDate(j.t)} ${hostName(sh)} ${j.unit}: ${j.msg}`));
      continue;
    }
    if (['is-active', 'is-enabled', 'is-failed'].includes(op)) {
      if (!u) return fail(op === 'is-enabled' ? `Failed to get unit file state for ${raw}: No such file or directory` : 'inactive', op === 'is-active' ? 3 : 1);
      const v = op === 'is-enabled' ? (u.enabled ? 'enabled' : 'disabled') : u.active;
      const good = op === 'is-enabled' ? u.enabled : op === 'is-failed' ? u.active === 'failed' : u.active === 'active';
      if (!good) return { out: v + '\n', err: '', code: op === 'is-active' ? 3 : 1 };
      out.push(v);
      continue;
    }
    if (op === 'cat') {
      if (!u) return fail(`No files found for ${raw}.`);
      out.push(`# /lib/systemd/system/${u.name}.service`, '[Unit]', `Description=${u.description}`, '', '[Service]', `ExecStart=${u.exec}`, ...(u.user ? [`User=${u.user}`] : []), 'Restart=on-failure', '', '[Install]', 'WantedBy=multi-user.target');
      continue;
    }
    if (!['start', 'stop', 'restart', 'reload', 'enable', 'disable', 'mask', 'unmask'].includes(op)) return fail(`Unknown command verb '${op}'.`);
    if (!isRoot(sh)) return fail(`Failed to ${op} ${raw}: Access denied\nSee system logs and 'systemctl status ${raw}' for details.`);
    if (!u) return fail(`Failed to ${op} ${raw.replace(/\.service$/, '')}.service: Unit ${raw.replace(/\.service$/, '')}.service not found.`);
    const doStart = () => {
      const why = unitCanStart(sh, u);
      if (why) {
        u.active = 'failed';
        u.failReason = why;
        log(sh.sys, u.name, why, 3);
        log(sh.sys, 'systemd', `${u.name}.service: Failed with result 'exit-code'.`, 3);
        out.push(`Job for ${u.name}.service failed because the control process exited with error code.\nSee "systemctl status ${u.name}.service" and "journalctl -xeu ${u.name}.service" for details.`);
        return false;
      }
      u.active = 'active';
      u.failReason = undefined;
      log(sh.sys, 'systemd', `Started ${u.name}.service - ${u.description}.`);
      return true;
    };
    if (op === 'start' || op === 'restart' || op === 'reload') doStart();
    if (op === 'stop') {
      u.active = 'inactive';
      log(sh.sys, 'systemd', `Stopped ${u.name}.service - ${u.description}.`);
    }
    if (op === 'enable' || op === 'unmask') {
      u.enabled = true;
      out.push(`Created symlink /etc/systemd/system/multi-user.target.wants/${u.name}.service → /lib/systemd/system/${u.name}.service.`);
      if (now) doStart();
    }
    if (op === 'disable' || op === 'mask') {
      u.enabled = false;
      out.push(`Removed "/etc/systemd/system/multi-user.target.wants/${u.name}.service".`);
      if (now) {
        u.active = 'inactive';
        log(sh.sys, 'systemd', `Stopped ${u.name}.service - ${u.description}.`);
      }
    }
    unitSideEffects(sh, u);
    sh.cli.changed = true;
  }
  const failed = out.some((x) => x.startsWith('Job for'));
  return { out: failed ? '' : out.length ? out.join('\n') + '\n' : '', err: failed ? out.join('\n') + '\n' : '', code: failed ? 1 : out.some((x) => x.includes('could not be found')) ? 4 : 0 };
};
const hostName = (sh: Sh) => sh.cli.dev.hostname;
C.service = (sh, a) => C.systemctl(sh, [a[1] ?? 'status', a[0] ?? ''], '');

/** Custom units written to /etc/systemd/system/*.service become real units after daemon-reload. */
function loadUnitFiles(sh: Sh) {
  for (const f of children(sh.sys, '/etc/systemd/system').filter((x) => x.endsWith('.service'))) {
    const c = sh.sys.fs[`/etc/systemd/system/${f}`].c ?? '';
    const get = (k: string) => c.match(new RegExp(`^${k}=(.*)$`, 'm'))?.[1]?.trim();
    const name = f.replace('.service', '');
    const ex = sh.sys.units.find((u) => u.name === name);
    const exec = get('ExecStart');
    if (!exec) continue;
    if (ex) Object.assign(ex, { exec, user: get('User'), description: get('Description') ?? ex.description });
    else sh.sys.units.push({ name, description: get('Description') ?? name, exec, user: get('User'), enabled: false, active: 'inactive' });
  }
}

// ---------------- logs ----------------
const PRIO: Record<string, number> = { emerg: 0, alert: 1, crit: 2, err: 3, error: 3, warning: 4, warn: 4, notice: 5, info: 6, debug: 7 };
C.journalctl = (sh, a) => {
  const readable = isRoot(sh) || gidsOf(sh.sys, sh.user).some((g) => ['adm', 'systemd-journal'].includes(sh.sys.groups.find((x) => x.gid === g)?.name ?? ''));
  if (!readable) return ok('No journal files were opened due to insufficient permissions.\nHint: You are currently not seeing messages from other users and the system.\n      Users in groups \'adm\', \'systemd-journal\' can see all messages.\n');
  let list = [...sh.sys.journal];
  for (let i = 0; i < a.length; i++) {
    const x = a[i];
    if (x === '-u' || x.startsWith('--unit=')) {
      const u = (x === '-u' ? a[++i] : x.slice(7)).replace(/\.service$/, '').replace(/^sshd$/, 'ssh');
      list = list.filter((j) => j.unit === u || j.unit === `${u}d` || j.msg.startsWith(u + '.service') || (u === 'ssh' && j.unit === 'sshd'));
    } else if (x === '-p' || x.startsWith('--priority=')) {
      const p = x === '-p' ? a[++i] : x.slice(11);
      const max = PRIO[p] ?? Number(p);
      list = list.filter((j) => j.prio <= max);
    } else if (x === '-n') list = list.slice(-Number(a[++i]));
    else if (/^-n\d+$/.test(x)) list = list.slice(-Number(x.slice(2)));
    else if (x === '-r') list.reverse();
    else if (x === '-g' || x === '--grep') {
      const re = new RegExp(a[++i], 'i');
      list = list.filter((j) => re.test(j.msg));
    } else if (x === '--since') i++;
  }
  if (!list.length) return ok('-- No entries --\n');
  return ok(list.map((j) => `${syslogDate(j.t)} ${hostName(sh)} ${j.unit}[${1000 + (j.t / 1000) % 900 | 0}]: ${j.msg}`).join('\n') + '\n');
};
C.logger = (sh, a) => {
  const ti = a.indexOf('-t');
  const tag = ti >= 0 ? a[ti + 1] : sh.user;
  log(sh.sys, tag, a.filter((_, i) => i !== ti && i !== ti + 1).join(' '), 5);
  sh.cli.changed = true;
  return ok();
};
C.dmesg = (sh) => (isRoot(sh) ? ok('[    0.000000] Linux version 6.8.0-simulated\n[    1.234567] EXT4-fs (sda2): mounted filesystem\n') : fail('dmesg: read kernel buffer failed: Operation not permitted'));

// ---------------- scheduling ----------------
C.crontab = (sh, a) => {
  const ui = a.indexOf('-u');
  const target = ui >= 0 ? a[ui + 1] : sh.user;
  if (target !== sh.user && !isRoot(sh)) return fail('must be privileged to use -u');
  if (!userByName(sh.sys, target)) return fail(`crontab: user \`${target}' unknown`);
  const allow = sh.sys.fs['/etc/cron.allow'];
  const deny = sh.sys.fs['/etc/cron.deny'];
  if (!isRoot(sh) && ((allow && !(allow.c ?? '').split('\n').includes(target)) || (!allow && deny && (deny.c ?? '').split('\n').includes(target))))
    return fail(`You (${target}) are not allowed to use this program (crontab)\nSee crontab(1) for more information`);
  const path = `/var/spool/cron/crontabs/${target}`;
  if (a.includes('-l')) {
    const c = crontabOf(sh.sys, target);
    return c ? ok(c.endsWith('\n') ? c : c + '\n') : fail(`no crontab for ${target}`);
  }
  if (a.includes('-r')) {
    if (!sh.sys.fs[path]) return fail(`no crontab for ${target}`);
    delete sh.sys.fs[path];
    sh.cli.changed = true;
    return ok();
  }
  if (a.includes('-e')) {
    sh.cli.edit = { path, content: crontabOf(sh.sys, target) || '# m h  dom mon dow   command\n', kind: 'crontab', owner: target, asRoot: true, user: 'root' };
    return ok(`(crontab -e: editing ${target}'s crontab – it is checked and installed when you save)\n`);
  }
  const file = a.filter((x, i) => !x.startsWith('-') && a[i - 1] !== '-u')[0];
  if (file) {
    const r = readFile(sh, file);
    if ('e' in r) return fail(`crontab: ${r.e}`);
    const err = installCrontab(sh.sys, target, r.c);
    if (err) return fail(err);
    sh.cli.changed = true;
    return ok();
  }
  return fail('usage: crontab [-u user] { -e | -l | -r | file }');
};
export function installCrontab(s: LinuxSys, user: string, text: string): string | null {
  const bad = cronLines(text).find((l) => !validCronLine(l));
  if (bad) return `"-":1: bad minute\nerrors in crontab file, can't install.\n(simulator: invalid line "${bad}")`;
  const u = userByName(s, user)!;
  s.fs[`/var/spool/cron/crontabs/${user}`] = { t: 'f', mode: 0o600, uid: u.uid, gid: 101, c: text.endsWith('\n') ? text : text + '\n', m: s.clock };
  log(s, 'crontab', `(${user}) REPLACE (${user})`, 6);
  return null;
}

// ---------------- packages ----------------
export const PKGS: Record<string, Partial<SysUnit> & { bin?: string }> = {
  nginx: { name: 'nginx', description: 'A high performance web server and a reverse proxy server', exec: '/usr/sbin/nginx -g daemon off;', port: 80, proto: 'tcp' },
  apache2: { name: 'apache2', description: 'The Apache HTTP Server', exec: '/usr/sbin/apache2 -k start', port: 80, proto: 'tcp' },
  'openssh-server': { name: 'ssh', description: 'OpenBSD Secure Shell server', exec: '/usr/sbin/sshd -D', port: 22, proto: 'tcp' },
  bind9: { name: 'bind9', description: 'BIND Domain Name Server', exec: '/usr/sbin/named -f', port: 53, proto: 'udp' },
  vsftpd: { name: 'vsftpd', description: 'vsftpd FTP server', exec: '/usr/sbin/vsftpd', port: 21, proto: 'tcp' },
  telnetd: { name: 'inetd', description: 'Internet superserver (telnet)', exec: '/usr/sbin/inetd', port: 23, proto: 'tcp' },
  lynis: { bin: 'lynis' },
  fail2ban: { name: 'fail2ban', description: 'Fail2Ban Service', exec: '/usr/bin/fail2ban-server -xf start' },
  auditd: { name: 'auditd', description: 'Security Auditing Service', exec: '/sbin/auditd' },
  tree: { bin: 'tree' },
  htop: { bin: 'htop' },
};
C.apt = (sh, a) => {
  const [op, ...pk] = a.filter((x) => !x.startsWith('-'));
  if (!op) return fail('apt: missing command (install | remove | purge | update | upgrade | list --installed)');
  if (op === 'list') return ok(sh.sys.installed.map((p) => `${p}/noble,now 1.0 amd64 [installed]`).join('\n') + '\n');
  if (!isRoot(sh)) return fail('E: Could not open lock file /var/lib/dpkg/lock-frontend - open (13: Permission denied)\nE: Unable to acquire the dpkg frontend lock, are you root?');
  if (op === 'update') return ok('Hit:1 http://archive.ubuntu.com/ubuntu noble InRelease (simulated)\nReading package lists... Done\n');
  if (op === 'upgrade' || op === 'full-upgrade') return ok('Calculating upgrade... Done\n0 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.\n(simulated: the system is current)\n');
  const out: string[] = [];
  for (const p of pk) {
    const def = PKGS[p];
    if (!def) return fail(`E: Unable to locate package ${p}\n(simulator packages: ${Object.keys(PKGS).join(', ')})`, 100);
    if (op === 'install') {
      if (!sh.sys.installed.includes(p)) sh.sys.installed.push(p);
      if (def.name) {
        const u: SysUnit = { name: def.name, description: def.description!, exec: def.exec!, port: def.port, proto: def.proto, enabled: true, active: 'active' };
        sh.sys.units = [...sh.sys.units.filter((x) => x.name !== u.name), u];
        unitSideEffects(sh, u);
      }
      out.push(`Setting up ${p} ...`);
      log(sh.sys, 'dpkg', `status installed ${p}`, 6);
    } else if (op === 'remove' || op === 'purge' || op === 'autoremove') {
      if (!sh.sys.installed.includes(p)) {
        out.push(`Package '${p}' is not installed, so not removed`);
        continue;
      }
      sh.sys.installed = sh.sys.installed.filter((x) => x !== p);
      if (def.name) {
        const u = sh.sys.units.find((x) => x.name === def.name);
        if (u) {
          u.active = 'inactive';
          unitSideEffects(sh, u);
          sh.sys.units = sh.sys.units.filter((x) => x !== u);
          sh.cli.dev.services = (sh.cli.dev.services ?? []).filter((s) => s.name !== def.name);
          syncProcs(sh.sys);
        }
      }
      out.push(`Removing ${p} ...`);
    } else return fail(`E: Invalid operation ${op}`);
  }
  sh.cli.changed = true;
  return ok(`Reading package lists... Done\n${out.join('\n')}\n`);
};
C['apt-get'] = C.apt;
C.dpkg = (sh, a) => (a[0] === '-l' ? ok(sh.sys.installed.map((p) => `ii  ${p.padEnd(20)} 1.0  amd64  (simulated)`).join('\n') + '\n') : fail('dpkg: only "dpkg -l" is simulated'));

// ---------------- SSH ----------------
C['ssh-keygen'] = (sh, a) => {
  const ti = a.indexOf('-t');
  const type = ti >= 0 ? a[ti + 1] : 'ed25519';
  const fi = a.indexOf('-f');
  const home = userByName(sh.sys, sh.user)!.home;
  const path = fi >= 0 ? a[fi + 1] : `${home}/.ssh/id_${type}`;
  if (!sh.sys.fs[`${home}/.ssh`]) {
    const u = userByName(sh.sys, sh.user)!;
    sh.sys.fs[`${home}/.ssh`] = { t: 'd', mode: 0o700, uid: u.uid, gid: u.gid, m: sh.sys.clock };
  }
  const fp = `SHA256:${btoa(sh.user + type + sh.cli.dev.hostname).replace(/=/g, '').slice(0, 32)}`;
  const pub = `ssh-${type} AAAAC3NzaC1lZDI1NTE5AAAAI${btoa(`${sh.user}@${sh.cli.dev.hostname}`).replace(/=/g, '')} ${sh.user}@${sh.cli.dev.hostname}`;
  const e1 = writeFile(sh, path, `-----BEGIN OPENSSH PRIVATE KEY-----\n(simulated ${type} key for ${sh.user}@${sh.cli.dev.hostname})\n-----END OPENSSH PRIVATE KEY-----\n`, false, 0o600);
  if (e1) return fail(`Saving key "${path}" failed: ${e1.replace(/^.*: /, '')}`);
  writeFile(sh, path + '.pub', pub + '\n', false, 0o644);
  return ok(`Generating public/private ${type} key pair.\nYour identification has been saved in ${path}\nYour public key has been saved in ${path}.pub\nThe key fingerprint is:\n${fp} ${sh.user}@${sh.cli.dev.hostname}\n`);
};
C.sshd = (sh, a) => {
  if (a.includes('-t') || a.includes('-T')) {
    if (!isRoot(sh)) return fail('sshd: no hostkeys available -- exiting.\n(run sshd -t with sudo)');
    const e = sshdErrors(sh.sys.fs['/etc/ssh/sshd_config']?.c ?? '');
    if (e) return fail(e, 255);
    return a.includes('-T') ? ok(Object.entries(sshdConfig(sh.sys)).map(([k, v]) => `${k} ${v}`).join('\n') + '\n') : ok();
  }
  return fail('(simulator: sshd runs as the "ssh" service – use systemctl; sshd -t tests the configuration)');
};

/** Evaluate an SSH login from this host (as sh.user) to user@target. */
C.ssh = (sh, a) => {
  const pi = a.indexOf('-p');
  const port = pi >= 0 ? Number(a[pi + 1]) : 22;
  const ii = a.indexOf('-i');
  const dest = a.filter((x, i) => !x.startsWith('-') && a[i - 1] !== '-p' && a[i - 1] !== '-i' && a[i - 1] !== '-o')[0];
  if (!dest) return fail('usage: ssh [-p port] [-i identity_file] [user@]hostname');
  const [ruser, host] = dest.includes('@') ? dest.split('@') : [sh.user, dest];
  const res = sshLogin(sh, ruser, host, port, ii >= 0 ? a[ii + 1] : undefined);
  sh.cli.changed = true;
  return res;
};
export function sshLogin(sh: Sh, ruser: string, host: string, port: number, identity?: string): Out {
  const topo = sh.cli.topo;
  const target = topo.devices.find((d) => d.hostname.toLowerCase() === host.toLowerCase() || d.ifaces.some((i) => i.ip === host));
  const ip = target?.ifaces.find((i) => i.ip)?.ip ?? (/^\d+\.\d+\.\d+\.\d+$/.test(host) ? host : undefined);
  if (!target || !ip) return fail(`ssh: Could not resolve hostname ${host}: Name or service not known`, 255);
  const conn = connectService(JSON.parse(JSON.stringify(topo)), sh.cli.dev.id, ip, 'tcp', port);
  if (!conn.ok) return fail(conn.refused ? `ssh: connect to host ${host} port ${port}: Connection refused` : `ssh: connect to host ${host} port ${port}: Connection timed out\n(simulator: ${conn.reason})`, 255);
  const ts = target.sys;
  if (!ts) return ok(`(simulator: ${host} accepted the TCP connection but has no simulated OS to log in to)\n`);
  const cfg = sshdConfig(ts);
  if (Number(cfg.port) !== port) return fail(`ssh: connect to host ${host} port ${port}: Connection refused`, 255);
  const u = userByName(ts, ruser);
  const from = sh.cli.dev.ifaces.find((i) => i.ip)?.ip ?? '0.0.0.0';
  const authlog = (msg: string, prio = 6) => log(ts, 'sshd', msg, prio, 'auth');
  const deny = (why: string) => {
    authlog(`Failed password for ${u ? '' : 'invalid user '}${ruser} from ${from} port 51234 ssh2`, 4);
    return fail(`${ruser}@${host}: Permission denied (${cfg.passwordauthentication === 'no' ? 'publickey' : 'publickey,password'}).\n(simulator: ${why})`, 255);
  };
  if (!u || u.shell.endsWith('nologin')) return deny(u ? `${ruser} has a nologin shell` : `no user ${ruser} on ${host}`);
  if (cfg.allowusers && !allowUsersPermits(cfg.allowusers, ruser, from)) return deny(`${ruser}${cfg.allowusers.includes('@') ? ' from ' + from : ''} is not permitted by AllowUsers`);
  if (accountExpired(ts, u)) {
    authlog(`pam_unix(sshd:account): account ${ruser} has expired (account expired)`, 4);
    return fail(`Your account has expired; please contact your system administrator.\nConnection closed by ${ip} port 22\n(simulator: ${ruser}'s account expired on ${u.expires} – an expired account cannot log in even with a valid SSH key)`, 255);
  }
  if (ruser === 'root' && cfg.permitrootlogin === 'no') return deny('PermitRootLogin no');
  // public key?
  const myHome = userByName(sh.sys, sh.user)!.home;
  const pubs = identity ? [identity + '.pub'] : children(sh.sys, `${myHome}/.ssh`).filter((f) => f.endsWith('.pub')).map((f) => `${myHome}/.ssh/${f}`);
  const myKeys = pubs.map((p) => sh.sys.fs[normalize(p, sh.cwd)]?.c?.trim()).filter(Boolean) as string[];
  const ak = ts.fs[`${u.home}/.ssh/authorized_keys`];
  const sshDir = ts.fs[`${u.home}/.ssh`];
  const homeDir = ts.fs[u.home];
  const strict = (cfg.strictmodes ?? 'yes') === 'yes';
  const badPerms = strict && (!sshDir || !ak || sshDir.uid !== u.uid || ak.uid !== u.uid || (sshDir.mode & 0o022) !== 0 || (ak.mode & 0o022) !== 0 || (homeDir && (homeDir.mode & 0o022) !== 0));
  const keyOk = cfg.pubkeyauthentication !== 'no' && !!ak && myKeys.some((k) => (ak.c ?? '').split('\n').map((x) => x.trim()).includes(k));
  // MFA: AuthenticationMethods publickey,keyboard-interactive + pam_google_authenticator → the user must be enrolled
  const methods = (cfg.authenticationmethods ?? '').split(/[\s,]+/).filter(Boolean);
  const pamTotp = /^\s*auth\s+(required|requisite)\s+pam_google_authenticator\.so/m.test(ts.fs['/etc/pam.d/sshd']?.c ?? '');
  const needTotp = methods.includes('keyboard-interactive') && pamTotp && (cfg.usepam ?? 'yes') === 'yes';
  const enrolled = (ts.fs[`${u.home}/.google_authenticator`]?.c ?? '').includes('TOTP_AUTH');
  if (keyOk && !badPerms && !(ruser === 'root' && cfg.permitrootlogin === 'no') && needTotp && !enrolled) {
    authlog(`sshd(pam_google_authenticator)[1]: Failed to read "${u.home}/.google_authenticator" for "${ruser}"`, 4);
    return deny(`the key was accepted, but MFA (TOTP) is required and ${ruser} is not enrolled (no ~/.google_authenticator)`);
  }
  if (keyOk && !badPerms && !(ruser === 'root' && cfg.permitrootlogin === 'no')) {
    authlog(`Accepted publickey for ${ruser} from ${from} port 51234 ssh2: ED25519 SHA256:simulated${needTotp ? ' + keyboard-interactive/pam (TOTP)' : ''}`);
    if (needTotp) return ok(`Verification code: (simulated – the user entered the current TOTP code from their authenticator)\nWelcome to Ubuntu 24.04 LTS (simulated) on ${target.hostname}\n${ruser}@${target.hostname}: logged in with a public key + TOTP.\n(simulator: the remote session is not opened here – open ${target.hostname}'s console to work on it)\n`);
    return ok(`Welcome to Ubuntu 24.04 LTS (simulated) on ${target.hostname}\n${ruser}@${target.hostname}: logged in with a public key.\n(simulator: the remote session is not opened here – open ${target.hostname}'s console to work on it)\n`);
  }
  if (keyOk && badPerms) authlog(`Authentication refused: bad ownership or modes for ${sshDir && (sshDir.mode & 0o022) ? 'directory ' + u.home + '/.ssh' : 'file ' + u.home + '/.ssh/authorized_keys'}`, 4);
  if (methods.length && methods.every((m) => m.startsWith('publickey'))) return deny('AuthenticationMethods requires a public key – password logins are not accepted');
  if (methods.includes('publickey')) return deny('AuthenticationMethods requires a public key (plus a second factor) – a password alone is not enough');
  if (cfg.passwordauthentication === 'no') return deny(keyOk ? 'StrictModes rejected the key: ~/.ssh must be 700 and authorized_keys 600, owned by the user' : 'password logins are disabled and no matching public key is in ~/.ssh/authorized_keys');
  if (ruser === 'root' && cfg.permitrootlogin !== 'yes') return deny(`PermitRootLogin ${cfg.permitrootlogin} does not allow password logins for root`);
  if (u.pw !== 'set') return deny(u.pw === 'locked' ? 'the account password is locked' : 'the account has no password (PermitEmptyPasswords no)');
  authlog(`Accepted password for ${ruser} from ${from} port 51234 ssh2`);
  return ok(`${ruser}@${host}'s password: (simulated – the account password was accepted)\n${ruser}@${target.hostname}: logged in with a password.\n(simulator: open ${target.hostname}'s console to work on it)\n`);
}
/** sshd AllowUsers: entries are USER or USER@HOST (HOST may use * and ? wildcards). */
export function allowUsersPermits(list: string, ruser: string, from: string): boolean {
  const glob = (pat: string, v: string) => new RegExp('^' + pat.replace(/[.+^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*').replace(/\?/g, '.') + '$').test(v);
  return list.split(/\s+/).filter(Boolean).some((e) => {
    const [u, h] = e.split('@');
    return glob(u, ruser) && (h === undefined || glob(h, from));
  });
}
const normalize = (p: string, cwd: string) => (p.startsWith('/') ? p : `${cwd}/${p}`).replace(/\/+/g, '/');
C['ssh-copy-id'] = (sh, a) => {
  const dest = a.filter((x) => !x.startsWith('-'))[a.includes('-i') ? 1 : 0];
  if (!dest) return fail('Usage: ssh-copy-id [-i identity_file] [user@]hostname');
  const [ruser, host] = dest.includes('@') ? dest.split('@') : [sh.user, dest];
  const home = userByName(sh.sys, sh.user)!.home;
  const pub = children(sh.sys, `${home}/.ssh`).find((f) => f.endsWith('.pub'));
  if (!pub) return fail(`/usr/bin/ssh-copy-id: ERROR: No identities found\n(run ssh-keygen first)`);
  const target = sh.cli.topo.devices.find((d) => d.hostname.toLowerCase() === host.toLowerCase() || d.ifaces.some((i) => i.ip === host));
  const ts = target?.sys;
  if (!target || !ts) return fail(`ssh: Could not resolve hostname ${host}`, 255);
  const u = userByName(ts, ruser);
  const cfg = sshdConfig(ts);
  if (!u) return fail(`${ruser}@${host}: Permission denied (publickey,password).`, 1);
  if (cfg.passwordauthentication === 'no') return fail(`${ruser}@${host}: Permission denied (publickey).\n(simulator: ssh-copy-id needs password login once; copy the key before disabling PasswordAuthentication)`, 1);
  if (u.pw !== 'set') return fail(`${ruser}@${host}: Permission denied (publickey,password).\n(simulator: ${ruser} has no usable password)`, 1);
  const ip = target.ifaces.find((i) => i.ip)?.ip;
  if (!ip || !connectService(JSON.parse(JSON.stringify(sh.cli.topo)), sh.cli.dev.id, ip, 'tcp', Number(cfg.port)).ok) return fail(`ssh: connect to host ${host} port ${cfg.port}: Connection refused`, 1);
  const key = sh.sys.fs[`${home}/.ssh/${pub}`].c!.trim();
  if (!ts.fs[`${u.home}/.ssh`]) ts.fs[`${u.home}/.ssh`] = { t: 'd', mode: 0o700, uid: u.uid, gid: u.gid, m: ts.clock };
  const ak = ts.fs[`${u.home}/.ssh/authorized_keys`];
  if (ak && (ak.c ?? '').includes(key)) return ok('/usr/bin/ssh-copy-id: WARNING: All keys were skipped because they already exist on the remote system.\n');
  ts.fs[`${u.home}/.ssh/authorized_keys`] = { t: 'f', mode: ak?.mode ?? 0o600, uid: ak?.uid ?? u.uid, gid: ak?.gid ?? u.gid, c: (ak?.c ?? '') + key + '\n', m: ts.clock };
  log(ts, 'sshd', `Accepted password for ${ruser} from ${sh.cli.dev.ifaces.find((i) => i.ip)?.ip} port 51240 ssh2`, 6, 'auth');
  sh.cli.changed = true;
  return ok(`Number of key(s) added: 1\n\nNow try logging into the machine, with:   "ssh '${ruser}@${host}'"\n`);
};
C.scp = () => fail('(simulator: scp is not simulated – use ssh-copy-id for keys, or edit files on the target console)');

// ---------------- misc system ----------------
C.uname = (sh, a) => ok(a.includes('-a') ? `Linux ${sh.cli.dev.hostname} 6.8.0-simulated #1 SMP x86_64 GNU/Linux\n` : a.includes('-r') ? '6.8.0-simulated\n' : 'Linux\n');
C.hostnamectl = (sh) => ok(` Static hostname: ${sh.cli.dev.hostname}\nOperating System: Ubuntu 24.04 LTS (simulated)\n          Kernel: Linux 6.8.0-simulated\n    Architecture: x86-64\n`);
C.date = (sh, a) => ok((a[0]?.startsWith('+') ? new Date(sh.sys.clock).toISOString().slice(0, 10) : new Date(sh.sys.clock).toUTCString().replace('GMT', 'UTC')) + '\n');
C.uptime = () => ok(' 08:32:11 up 3 days,  2:14,  1 user,  load average: 0.08, 0.03, 0.01\n');
C.free = (_sh, a) => ok(a.includes('-h') ? '               total        used        free      shared  buff/cache   available\nMem:           3.8Gi       812Mi       2.1Gi        12Mi       1.1Gi       2.8Gi\nSwap:          2.0Gi          0B       2.0Gi\n' : '               total        used        free\nMem:         3995096      831488     2201344\n');
C.env = (sh) => ok(`USER=${sh.user}\nHOME=${userByName(sh.sys, sh.user)?.home}\nSHELL=/bin/bash\nPWD=${sh.cwd}\nPATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\n${Object.entries(sh.vars).filter(([k]) => /^[A-Z_][A-Z0-9_]*$/.test(k)).map(([k, v]) => `${k}=${v}`).join('\n')}\n`.replace(/\n\n$/, '\n'));
C.printenv = C.env;
C.sleep = () => ok();
C.wait = () => ok();
C.lsof = (sh) => (isRoot(sh) ? ok('COMMAND   PID USER   FD   TYPE NODE NAME\n' + sh.sys.units.filter((u) => u.port && u.active === 'active').map((u) => `${u.name.padEnd(9)}${sh.sys.procs.find((p) => p.unit === u.name)?.pid ?? 0} root  3u  IPv4  TCP *:${u.port} (LISTEN)`).join('\n') + '\n') : fail('lsof: run with sudo to see other users\' files'));
C.lynis = (sh, a) => {
  if (a[0] !== 'audit' || a[1] !== 'system') return fail('Usage: lynis audit system');
  if (!sh.sys.installed.includes('lynis')) return fail('lynis: command not found (install it with sudo apt install lynis)', 127);
  if (!isRoot(sh)) return fail('Lynis: run with sudo for a complete scan');
  const f = auditFindings(sh.sys, sh.cli.dev);
  const score = Math.max(30, 100 - f.length * 6);
  return ok(`[ Lynis 3.0 (simulated) ]\n\n${f.map((x) => `  - ${x.padEnd(60)} [ WARNING ]`).join('\n') || '  No warnings'}\n\n  Hardening index : ${score} [${'#'.repeat(score / 5)}${' '.repeat(20 - score / 5)}]\n  Tests performed : 214\n(simulated audit: checks the settings this simulator models)\n`);
};

/** Shared hardening checks (used by lynis and LNX-014/015 validators). */
export function auditFindings(s: LinuxSys, dev: { services?: { name: string; running: boolean }[]; firewall?: { enabled: boolean; defaultIn: string } }): string[] {
  const f: string[] = [];
  const cfg = sshdConfig(s);
  if (cfg.permitrootlogin === 'yes') f.push('SSH: PermitRootLogin should be no');
  if (cfg.passwordauthentication !== 'no') f.push('SSH: PasswordAuthentication should be no');
  if (cfg.permitemptypasswords === 'yes') f.push('SSH: PermitEmptyPasswords must be no');
  if (!dev.firewall?.enabled) f.push('Firewall: ufw is not enabled');
  else if (dev.firewall.defaultIn !== 'deny') f.push('Firewall: default incoming policy should be deny');
  for (const svc of ['inetd', 'vsftpd']) if (s.units.some((u) => u.name === svc && (u.active === 'active' || u.enabled))) f.push(`Services: insecure service ${svc} is running/enabled`);
  for (const u of s.users) if (u.uid === 0 && u.name !== 'root') f.push(`Accounts: ${u.name} has UID 0`);
  for (const u of s.users) if (u.uid >= 1000 && u.uid < 60000 && u.pw === 'none' && !u.shell.endsWith('nologin')) f.push(`Accounts: ${u.name} has an empty password`);
  const shadow = s.fs['/etc/shadow'];
  if (shadow && shadow.mode & 0o004) f.push('Files: /etc/shadow is world-readable');
  for (const [p, n] of Object.entries(s.fs)) if (n.t === 'f' && n.mode & 0o002 && !p.startsWith('/tmp') && !p.startsWith('/proc')) f.push(`Files: ${p} is world-writable`);
  for (const [p, n] of Object.entries(s.fs)) if (n.t === 'f' && n.mode & 0o4000 && !['/usr/bin/passwd', '/usr/bin/su', '/usr/bin/sudo'].includes(p)) f.push(`Files: unexpected SUID binary ${p}`);
  const login = s.fs['/etc/login.defs']?.c ?? '';
  const max = Number(login.match(/^PASS_MAX_DAYS\s+(\d+)/m)?.[1] ?? 99999);
  if (max > 365) f.push('Accounts: PASS_MAX_DAYS should be 365 or less');
  return f;
}

export { can, lookup };
