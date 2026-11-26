// Simulated restic backup tool. Repositories are real directory trees in the simulated filesystem
// (config, keys/, snapshots/, data/) – local paths or rest:http://HOST:PORT/NAME served by rest-server
// on another host (with --append-only enforced). Passwords are required, wrong ones fail.
import type { Device, FsNode, LinuxSys } from '../../engine/types';
import { connectService } from '../../engine/network';
import { hex, sha256 } from './hash';
import { can, children, userByName } from './sys';
import { fail, isRoot, ok, type Out, type Sh } from './shell';

interface Snap { id: string; time: number; host: string; paths: string[]; tags: string[]; user: string }
interface Repo { sys: LinuxSys; path: string; label: string; appendOnly: boolean; remote: boolean }

const fmtTime = (t: number) => new Date(t).toISOString().replace('T', ' ').slice(0, 19);
function mk(s: LinuxSys, p: string, n: Partial<FsNode> & { t: 'd' | 'f' }) {
  s.fs[p] = { mode: n.t === 'd' ? 0o700 : 0o600, uid: 0, gid: 0, m: s.clock, ...n } as FsNode;
}
function mkdirp(s: LinuxSys, p: string, uid = 0, gid = 0) {
  let cur = '';
  for (const seg of p.split('/').filter(Boolean)) {
    cur += '/' + seg;
    if (!s.fs[cur]) mk(s, cur, { t: 'd', uid, gid, mode: 0o700 });
  }
}

function resolveRepo(sh: Sh, spec: string): Repo | Out {
  const rm = spec.match(/^rest:https?:\/\/([^/:]+)(?::(\d+))?\/(.+?)\/?$/);
  if (rm) {
    const [, host, port = '8000', name] = rm;
    const topo = sh.cli.topo;
    const dev = topo.devices.find((d) => d.hostname.toLowerCase() === host.toLowerCase() || d.ifaces.some((i) => i.ip === host));
    if (!dev) return fail(`Fatal: unable to open repository at ${spec}: Get "http://${host}:${port}/${name}/config": dial tcp: lookup ${host}: no such host`);
    const ip = dev.ifaces.find((i) => i.ip)!.ip!;
    const c = connectService(JSON.parse(JSON.stringify(topo)), sh.cli.dev.id, ip, 'tcp', Number(port));
    if (!c.ok) return fail(`Fatal: unable to open repository at ${spec}: Get "http://${host}:${port}/${name}/config": dial tcp ${ip}:${port}: ${c.refused ? 'connect: connection refused' : 'i/o timeout'}\n(simulator: ${c.reason})`);
    const unit = dev.sys?.units.find((u) => u.name === 'rest-server');
    if (!dev.sys || !unit || unit.active !== 'active') return fail(`Fatal: unable to open repository at ${spec}: server response unexpected: 404 Not Found`);
    const base = unit.exec.match(/--path\s+(\S+)/)?.[1] ?? '/var/lib/rest-server';
    return { sys: dev.sys, path: `${base.replace(/\/$/, '')}/${name}`, label: spec, appendOnly: /--append-only/.test(unit.exec), remote: true };
  }
  if (/^(sftp|s3|b2|azure|gs|rclone):/.test(spec)) return fail(`Fatal: the ${spec.split(':')[0]} backend is not simulated – use a local path or rest:http://HOST:8000/NAME`);
  const p = spec.startsWith('/') ? spec : `${sh.cwd}/${spec}`.replace(/\/+/g, '/');
  return { sys: sh.sys, path: p.replace(/\/$/, ''), label: p, appendOnly: false, remote: false };
}
function password(sh: Sh, a: string[]): string | Out {
  const fi = a.findIndex((x) => x === '--password-file' || x === '-p');
  const file = fi >= 0 ? a[fi + 1] : sh.vars.RESTIC_PASSWORD_FILE;
  if (file) {
    const path = file.startsWith('/') ? file : `${sh.cwd}/${file}`;
    const n = sh.sys.fs[path.replace(/\/+/g, '/')];
    if (!n) return fail(`Fatal: Resolving password failed: open ${file}: no such file or directory`);
    if (!can(sh.sys, sh.user, n, 'r')) return fail(`Fatal: Resolving password failed: open ${file}: permission denied`);
    return (n.c ?? '').split('\n')[0];
  }
  if (sh.vars.RESTIC_PASSWORD) return sh.vars.RESTIC_PASSWORD;
  return fail('Fatal: Please specify repository password (RESTIC_PASSWORD, RESTIC_PASSWORD_FILE or --password-file)\n(simulator: interactive password prompts are not available)');
}
const isOut = (x: unknown): x is Out => typeof x === 'object' && x !== null && 'code' in x;

function snaps(r: Repo): Snap[] {
  return children(r.sys, `${r.path}/snapshots`)
    .map((id) => JSON.parse(r.sys.fs[`${r.path}/snapshots/${id}`].c ?? '{}') as Snap)
    .sort((a, b) => a.time - b.time);
}
export function repoSnapshots(s: LinuxSys, path: string): (Snap & { files: Record<string, { c: string; mode: number; uid: number; gid: number }> })[] {
  const r: Repo = { sys: s, path, label: path, appendOnly: false, remote: false };
  if (!s.fs[`${path}/config`]) return [];
  return snaps(r).map((x) => ({ ...x, files: JSON.parse(s.fs[`${path}/data/${x.id}`]?.c ?? '{}') }));
}

export function restic(sh: Sh, argv: string[]): Out {
  const a = [...argv];
  const ri = a.findIndex((x) => x === '-r' || x === '--repo');
  const spec = ri >= 0 ? a[ri + 1] : sh.vars.RESTIC_REPOSITORY;
  const cmd = a.find((x, i) => !x.startsWith('-') && a[i - 1] !== '-r' && a[i - 1] !== '--repo' && a[i - 1] !== '--password-file' && a[i - 1] !== '-p');
  if (!cmd || cmd === 'help') return ok('restic (simulated) – commands: init, backup, snapshots, ls, restore, forget, check, unlock\nGlobal: -r REPO | RESTIC_REPOSITORY, --password-file FILE | RESTIC_PASSWORD_FILE | RESTIC_PASSWORD\n');
  if (cmd === 'version') return ok('restic 0.16.4 compiled with go1.22 on linux/amd64 (simulated)\n');
  if (!spec) return fail('Fatal: Please specify repository location (-r or --repository-file)');
  const repo = resolveRepo(sh, spec);
  if (isOut(repo)) return repo;
  const pw = password(sh, a);
  if (isOut(pw)) return pw;
  const R = repo;
  const cfgNode = R.sys.fs[`${R.path}/config`];
  const words = a.filter((x, i) => !x.startsWith('-') && !['-r', '--repo', '--password-file', '-p', '--target', '-t', '--tag', '--keep-last', '--keep-daily', '--keep-weekly', '--keep-monthly', '--include', '--exclude', '--host'].includes(a[i - 1]));
  const rest = words.slice(words.indexOf(cmd) + 1);
  const opt = (k: string) => {
    const i = a.indexOf(k);
    return i >= 0 ? a[i + 1] : undefined;
  };
  // local repositories respect filesystem permissions
  if (!R.remote) {
    const parent = R.path.slice(0, R.path.lastIndexOf('/')) || '/';
    const pn = sh.sys.fs[cmd === 'init' ? parent : R.path];
    if (pn && !can(sh.sys, sh.user, pn, cmd === 'init' ? 'w' : 'r')) return fail(`Fatal: unable to open repository at ${R.label}: open ${R.path}: permission denied`);
  }
  if (cmd === 'init') {
    if (cfgNode) return fail(`Fatal: create repository at ${R.label} failed: config file already exists`);
    if (!R.remote && !R.sys.fs[R.path.slice(0, R.path.lastIndexOf('/')) || '/']) return fail(`Fatal: create repository at ${R.label} failed: mkdir ${R.path}: no such file or directory`);
    const u = R.remote ? { uid: 0, gid: 0 } : userByName(sh.sys, sh.user)!;
    mkdirp(R.sys, R.path, u.uid, u.gid);
    for (const d of ['keys', 'snapshots', 'data', 'index', 'locks']) mk(R.sys, `${R.path}/${d}`, { t: 'd', uid: u.uid, gid: u.gid });
    const id = hex(sha256(`${R.label}:${R.sys.clock}`)).slice(0, 10);
    mk(R.sys, `${R.path}/config`, { t: 'f', c: JSON.stringify({ version: 2, id }), uid: u.uid, gid: u.gid, mode: 0o400 });
    mk(R.sys, `${R.path}/keys/${id}`, { t: 'f', c: JSON.stringify({ pw: hex(sha256(`restic:${pw}`)) }), uid: u.uid, gid: u.gid, mode: 0o400 });
    sh.cli.changed = true;
    return ok(`created restic repository ${id} at ${R.label}\n\nPlease note that knowledge of your password is required to access\nthe repository. Losing your password means that your data is\nirrecoverably lost.\n`);
  }
  if (!cfgNode) return fail(`Fatal: unable to open config file: stat ${R.path}/config: no such file or directory\nIs there a repository at the following location?\n${R.label}`);
  const keys = children(R.sys, `${R.path}/keys`).map((k) => JSON.parse(R.sys.fs[`${R.path}/keys/${k}`].c ?? '{}').pw);
  if (!keys.includes(hex(sha256(`restic:${pw}`)))) return fail('Fatal: wrong password or no key found');
  const rid = JSON.parse(cfgNode.c ?? '{}').id as string;
  const head = `repository ${rid.slice(0, 8)} opened (version 2, compression level auto)\n`;
  const all = snaps(R);
  const pick = (id: string) => (id === 'latest' ? all.filter((s) => !opt('--host') || s.host === opt('--host')).at(-1) : all.find((s) => s.id.startsWith(id)));
  switch (cmd) {
    case 'snapshots': {
      const rows = all.map((s) => `${s.id.slice(0, 8)}  ${fmtTime(s.time)}  ${s.host.padEnd(10)}  ${s.tags.join(',').padEnd(10)}  ${s.paths.join(' ')}`);
      return ok(`${head}ID        Time                 Host        Tags        Paths\n${'-'.repeat(70)}\n${rows.join('\n')}${rows.length ? '\n' : ''}${'-'.repeat(70)}\n${all.length} snapshots\n`);
    }
    case 'backup': {
      if (!rest.length) return fail('Fatal: nothing to backup, please specify source files/dirs');
      const files: Record<string, { c: string; mode: number; uid: number; gid: number }> = {};
      const errs: string[] = [];
      const paths: string[] = [];
      for (const raw of rest) {
        const p = (raw.startsWith('/') ? raw : `${sh.cwd}/${raw}`).replace(/\/+/g, '/').replace(/(.)\/$/, '$1');
        if (!sh.sys.fs[p]) {
          errs.push(`error: lstat ${p}: no such file or directory`);
          continue;
        }
        paths.push(p);
        for (const [k, n] of Object.entries(sh.sys.fs)) {
          if (k !== p && !k.startsWith(p === '/' ? '/' : p + '/')) continue;
          if (n.t !== 'f') continue;
          if (!can(sh.sys, sh.user, n, 'r')) {
            errs.push(`error: open ${k}: permission denied`);
            continue;
          }
          files[k] = { c: n.c ?? '', mode: n.mode, uid: n.uid, gid: n.gid };
        }
      }
      if (!paths.length) return fail(`${errs.join('\n')}\nFatal: all source directories/files do not exist`);
      const id = hex(sha256(`${rid}:${sh.sys.clock}:${JSON.stringify(paths)}:${all.length}`));
      const prev = all.at(-1) ? JSON.parse(R.sys.fs[`${R.path}/data/${all.at(-1)!.id}`]?.c ?? '{}') : {};
      const nNew = Object.keys(files).filter((k) => !(k in prev)).length;
      const nChg = Object.keys(files).filter((k) => k in prev && prev[k].c !== files[k].c).length;
      const snap: Snap = { id, time: sh.sys.clock, host: sh.cli.dev.hostname.toLowerCase(), paths, tags: (opt('--tag') ?? '').split(',').filter(Boolean), user: sh.user };
      mk(R.sys, `${R.path}/data/${id}`, { t: 'f', c: JSON.stringify(files) });
      mk(R.sys, `${R.path}/snapshots/${id}`, { t: 'f', c: JSON.stringify(snap) });
      sh.sys.clock += 60000;
      sh.cli.changed = true;
      const total = Object.keys(files).length;
      return { out: `${head}${all.length ? `using parent snapshot ${all.at(-1)!.id.slice(0, 8)}\n` : 'no parent snapshot found, will read all files\n'}\nFiles:         ${nNew} new, ${nChg} changed, ${total - nNew - nChg} unmodified\nAdded to the repository: ${(total * 1.7).toFixed(1)} KiB\n\nprocessed ${total} files\nsnapshot ${id.slice(0, 8)} saved\n`, err: errs.length ? errs.join('\n') + '\n' : '', code: errs.length ? 3 : 0 };
    }
    case 'ls': {
      const s = pick(rest[0] ?? 'latest');
      if (!s) return fail(`Fatal: no matching ID found for prefix "${rest[0]}"`);
      const files = JSON.parse(R.sys.fs[`${R.path}/data/${s.id}`]?.c ?? '{}');
      return ok(`${head}snapshot ${s.id.slice(0, 8)} of [${s.paths.join(' ')}] filtered by [] at ${fmtTime(s.time)}):\n${Object.keys(files).sort().join('\n')}\n`);
    }
    case 'restore': {
      const s = pick(rest[0] ?? '');
      if (!rest[0]) return fail('Fatal: no snapshot ID specified, specify snapshot ID or use special ID \'latest\'');
      if (!s) return fail(`Fatal: no matching ID found for prefix "${rest[0]}"`);
      const target = opt('--target') ?? opt('-t');
      if (!target) return fail('Fatal: please specify a directory to restore to (--target)');
      const inc = opt('--include');
      const files = JSON.parse(R.sys.fs[`${R.path}/data/${s.id}`]?.c ?? '{}') as Record<string, { c: string; mode: number; uid: number; gid: number }>;
      const root = isRoot(sh);
      const u = userByName(sh.sys, sh.user)!;
      let n = 0;
      const tgt = (target.startsWith('/') ? target : `${sh.cwd}/${target}`).replace(/\/+/g, '/').replace(/(.)\/$/, '$1');
      for (const [k, f] of Object.entries(files)) {
        if (inc && !k.startsWith(inc.replace(/\/$/, ''))) continue;
        const dst = (tgt === '/' ? k : tgt + k).replace(/\/+/g, '/');
        const dir = dst.slice(0, dst.lastIndexOf('/')) || '/';
        if (!root) {
          const dn = sh.sys.fs[tgt];
          if (!dn || !can(sh.sys, sh.user, dn, 'w')) return fail(`Fatal: restore to ${tgt}: permission denied`);
        }
        mkdirp(sh.sys, dir, root ? 0 : u.uid, root ? 0 : u.gid);
        for (let d = dir; d.length > tgt.length; d = d.slice(0, d.lastIndexOf('/')) || '/') sh.sys.fs[d].mode = 0o755;
        sh.sys.fs[dst] = { t: 'f', c: f.c, mode: f.mode, uid: root ? f.uid : u.uid, gid: root ? f.gid : u.gid, m: sh.sys.clock };
        n++;
      }
      sh.cli.changed = true;
      return ok(`${head}restoring <Snapshot ${s.id.slice(0, 8)} of [${s.paths.join(' ')}] at ${fmtTime(s.time)} by ${s.user}@${s.host}> to ${tgt}\nSummary: Restored ${n} files\n`);
    }
    case 'forget': {
      const keepLast = Number(opt('--keep-last') ?? 0);
      const keepDaily = Number(opt('--keep-daily') ?? 0);
      const ids = rest.filter((x) => /^[0-9a-f]{4,}$/.test(x));
      if (!keepLast && !keepDaily && !ids.length) return fail('Fatal: no policy was specified, no snapshots will be removed');
      let remove: Snap[];
      if (ids.length) remove = all.filter((s) => ids.some((i) => s.id.startsWith(i)));
      else {
        const keep = new Set<string>();
        all.slice(-keepLast || all.length + 1).forEach((s) => keepLast && keep.add(s.id));
        if (keepDaily) {
          const days = new Map<string, Snap>();
          for (const s of all) days.set(new Date(s.time).toISOString().slice(0, 10), s);
          [...days.values()].slice(-keepDaily).forEach((s) => keep.add(s.id));
        }
        remove = all.filter((s) => !keep.has(s.id));
      }
      if (R.appendOnly && remove.length) return fail(`${head}Applying Policy: ${keepLast ? `keep ${keepLast} latest snapshots` : `keep ${keepDaily} daily snapshots`}\nremove ${remove.length} snapshots:\nerror: unable to remove <snapshot/${remove[0].id.slice(0, 8)}> from the repository\nFatal: server response unexpected: 403 Forbidden (rest-server is running with --append-only)`);
      for (const s of remove) {
        delete R.sys.fs[`${R.path}/snapshots/${s.id}`];
        delete R.sys.fs[`${R.path}/data/${s.id}`];
      }
      sh.cli.changed = true;
      return ok(`${head}keep ${all.length - remove.length} snapshots, remove ${remove.length} snapshots\n${remove.map((s) => `removed <snapshot/${s.id.slice(0, 8)}>`).join('\n')}${remove.length ? '\n' : ''}${a.includes('--prune') ? 'done pruning\n' : ''}`);
    }
    case 'check':
      return ok(`${head}created new cache in /root/.cache/restic\nload indexes\ncheck all packs\ncheck snapshots, trees and blobs\n[0:00] 100.00%  ${all.length} / ${all.length} snapshots\nno errors were found\n`);
    case 'unlock':
      return ok(`${head}successfully removed 0 locks\n`);
    default:
      return fail(`Fatal: unknown command "${cmd}" (simulated: init, backup, snapshots, ls, restore, forget, check, unlock)`);
  }
}
export type { Device };
