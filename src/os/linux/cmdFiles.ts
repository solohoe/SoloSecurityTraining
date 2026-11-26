// File, directory, permission and text-processing commands.
import type { FsNode } from '../../engine/types';
import { abs, COMMANDS, fail, globToRe, isRoot, ok, readFile, uidOf, umaskOf, writeFile, type Out, type Sh } from './shell';
import { basename, can, canModifyEntry, children, dirname, gname, groupByName, lookup, modeString, octal, uname, userByName } from './sys';

const C = COMMANDS;
const flags = (a: string[]) => {
  const f = new Set<string>();
  const rest: string[] = [];
  let end = false;
  for (const x of a) {
    if (!end && x === '--') end = true;
    else if (!end && /^-[A-Za-z]+$/.test(x)) for (const ch of x.slice(1)) f.add(ch);
    else if (!end && x.startsWith('--')) f.add(x);
    else rest.push(x);
  }
  return { f, rest };
};
const MON = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
const lsDate = (t: number) => {
  const d = new Date(t);
  return `${MON[d.getUTCMonth()]} ${String(d.getUTCDate()).padStart(2)} ${String(d.getUTCHours()).padStart(2, '0')}:${String(d.getUTCMinutes()).padStart(2, '0')}`;
};
const human = (n: number) => (n < 1024 ? String(n) : n < 1048576 ? (n / 1024).toFixed(1) + 'K' : (n / 1048576).toFixed(1) + 'M');
const size = (n: FsNode) => (n.t === 'd' ? 4096 : n.t === 'l' ? (n.to ?? '').length : (n.c ?? '').length);
const errs = (out: string, e: string[], code = e.length ? 1 : 0): Out => ({ out, err: e.map((x) => x + '\n').join(''), code });

// ---------- navigation / listing ----------
C.ls = (sh, a) => {
  const { f, rest } = flags(a);
  const targets = rest.length ? rest : ['.'];
  const out: string[] = [];
  const e: string[] = [];
  const longLine = (name: string, n: FsNode, path: string) => `${modeString(n)} 1 ${uname(sh.sys, n.uid).padEnd(8)} ${gname(sh.sys, n.gid).padEnd(8)} ${(f.has('h') ? human(size(n)) : String(size(n))).padStart(6)} ${lsDate(n.m)} ${name}${n.t === 'l' ? ` -> ${n.to}` : ''}${f.has('F') && n.t === 'd' ? '/' : ''}${path ? '' : ''}`;
  const listDir = (path: string, label: boolean) => {
    const r = lookup(sh.sys, sh.user, path, sh.cwd);
    if (r.err) return e.push(`ls: cannot access '${path}': ${r.err}`);
    const n = r.node!;
    if (n.t !== 'd' || f.has('d')) return out.push(f.has('l') ? longLine(path, lookup(sh.sys, sh.user, path, sh.cwd, false).node ?? n, r.path) : path);
    if (!can(sh.sys, sh.user, n, 'r')) return e.push(`ls: cannot open directory '${path}': Permission denied`);
    let names = children(sh.sys, r.path);
    if (!f.has('a') && !f.has('A')) names = names.filter((x) => !x.startsWith('.'));
    if (f.has('t')) names.sort((x, y) => sh.sys.fs[`${r.path === '/' ? '' : r.path}/${y}`].m - sh.sys.fs[`${r.path === '/' ? '' : r.path}/${x}`].m);
    if (f.has('r')) names.reverse();
    if (label) out.push(`${path}:`);
    if (f.has('l')) {
      out.push(`total ${names.length * 4}`);
      if (f.has('a')) {
        out.push(longLine('.', n, r.path));
        out.push(longLine('..', sh.sys.fs[dirname(r.path)] ?? n, dirname(r.path)));
      }
      for (const nm of names) out.push(longLine(nm, sh.sys.fs[`${r.path === '/' ? '' : r.path}/${nm}`], ''));
    } else if (names.length) out.push(names.map((x) => x + (f.has('F') && sh.sys.fs[`${r.path === '/' ? '' : r.path}/${x}`].t === 'd' ? '/' : '')).join('  '));
    if (f.has('R'))
      for (const nm of names) {
        const p = `${r.path === '/' ? '' : r.path}/${nm}`;
        if (sh.sys.fs[p]?.t === 'd') {
          out.push('');
          listDir(path === '.' ? `./${nm}` : `${path.replace(/\/$/, '')}/${nm}`, true);
        }
      }
  };
  targets.forEach((t, i) => {
    if (targets.length > 1 && i > 0) out.push('');
    listDir(t, targets.length > 1 || f.has('R'));
  });
  return errs(out.length ? out.join('\n') + '\n' : '', e, e.length ? 2 : 0);
};
C.dir = C.ls;
C.ll = (sh, a, i) => C.ls(sh, ['-alF', ...a], i);

C.tree = (sh, a) => {
  const root = a.find((x) => !x.startsWith('-')) ?? '.';
  const r = lookup(sh.sys, sh.user, root, sh.cwd);
  if (r.err) return fail(`${root} [error opening dir]`);
  const out = [root];
  let dirs = 0;
  let files = 0;
  const walk = (p: string, pre: string) => {
    const kids = children(sh.sys, p).filter((x) => !x.startsWith('.'));
    kids.forEach((k, i) => {
      const last = i === kids.length - 1;
      const full = `${p === '/' ? '' : p}/${k}`;
      const n = sh.sys.fs[full];
      out.push(`${pre}${last ? '└── ' : '├── '}${k}`);
      if (n.t === 'd') {
        dirs++;
        if (can(sh.sys, sh.user, n, 'r') && can(sh.sys, sh.user, n, 'x')) walk(full, pre + (last ? '    ' : '│   '));
      } else files++;
    });
  };
  walk(r.path, '');
  return ok(`${out.join('\n')}\n\n${dirs} directories, ${files} files\n`);
};

// ---------- create / copy / move / delete ----------
function mkdirOne(sh: Sh, p: string, parents: boolean, mode?: number): string | null {
  const full = abs(sh, p);
  if (sh.sys.fs[full]) return parents && sh.sys.fs[full].t === 'd' ? null : `mkdir: cannot create directory '${p}': File exists`;
  const parent = dirname(full);
  if (!sh.sys.fs[parent]) {
    if (!parents) return `mkdir: cannot create directory '${p}': No such file or directory`;
    const e = mkdirOne(sh, parent, true);
    if (e) return e;
  }
  const d = lookup(sh.sys, sh.user, parent, '/');
  if (d.err) return `mkdir: cannot create directory '${p}': ${d.err}`;
  if (!canModifyEntry(sh.sys, sh.user, d.node!)) return `mkdir: cannot create directory '${p}': Permission denied`;
  const u = userByName(sh.sys, sh.user)!;
  sh.sys.fs[full] = { t: 'd', mode: mode ?? 0o777 & ~umaskOf(sh), uid: u.uid, gid: d.node!.mode & 0o2000 ? d.node!.gid : u.gid, m: sh.sys.clock };
  if (d.node!.mode & 0o2000) sh.sys.fs[full].mode |= 0o2000;
  sh.cli.changed = true;
  return null;
}
C.mkdir = (sh, a) => {
  const { f, rest } = flags(a.filter((x, i) => x !== '-m' && a[i - 1] !== '-m'));
  const mi = a.indexOf('-m');
  const mode = mi >= 0 ? parseInt(a[mi + 1], 8) : undefined;
  if (!rest.length) return fail('mkdir: missing operand');
  return errs('', rest.map((p) => mkdirOne(sh, p, f.has('p'), mode)).filter(Boolean) as string[]);
};
C.rmdir = (sh, a) => {
  const e: string[] = [];
  for (const p of a.filter((x) => !x.startsWith('-'))) {
    const r = lookup(sh.sys, sh.user, p, sh.cwd, false);
    if (r.err) e.push(`rmdir: failed to remove '${p}': ${r.err}`);
    else if (r.node!.t !== 'd') e.push(`rmdir: failed to remove '${p}': Not a directory`);
    else if (children(sh.sys, r.path).length) e.push(`rmdir: failed to remove '${p}': Directory not empty`);
    else if (!canModifyEntry(sh.sys, sh.user, sh.sys.fs[dirname(r.path)], r.node)) e.push(`rmdir: failed to remove '${p}': Permission denied`);
    else {
      delete sh.sys.fs[r.path];
      sh.cli.changed = true;
    }
  }
  return errs('', e);
};
C.touch = (sh, a) => {
  const e: string[] = [];
  for (const p of a.filter((x) => !x.startsWith('-'))) {
    const r = lookup(sh.sys, sh.user, p, sh.cwd);
    if (r.node) {
      if (!can(sh.sys, sh.user, r.node, 'w') && r.node.uid !== uidOf(sh) && !isRoot(sh)) e.push(`touch: cannot touch '${p}': Permission denied`);
      else {
        r.node.m = sh.sys.clock;
        sh.cli.changed = true;
      }
    } else {
      const x = writeFile(sh, p, '');
      if (x) e.push(`touch: cannot touch '${x.replace(/: .*/, '')}': ${x.replace(/^.*?: /, '')}`);
    }
  }
  return errs('', e);
};

function removePath(sh: Sh, p: string, recursive: boolean, force: boolean, e: string[]) {
  const r = lookup(sh.sys, sh.user, p, sh.cwd, false);
  if (r.err) {
    if (!force) e.push(`rm: cannot remove '${p}': ${r.err}`);
    return;
  }
  if (r.path === '/') return e.push("rm: it is dangerous to operate recursively on '/'\nrm: use --no-preserve-root to override this failsafe");
  const parent = sh.sys.fs[dirname(r.path)];
  if (r.node!.t === 'd' && !recursive) return e.push(`rm: cannot remove '${p}': Is a directory`);
  if (!canModifyEntry(sh.sys, sh.user, parent, r.node)) return e.push(`rm: cannot remove '${p}': Permission denied`);
  if (r.node!.t === 'd') {
    for (const k of children(sh.sys, r.path)) removePath(sh, `${r.path}/${k}`, true, force, e);
    if (children(sh.sys, r.path).length) return;
  }
  delete sh.sys.fs[r.path];
  sh.cli.changed = true;
}
C.rm = (sh, a) => {
  const { f, rest } = flags(a);
  if (!rest.length) return fail('rm: missing operand');
  const e: string[] = [];
  for (const p of rest) removePath(sh, p, f.has('r') || f.has('R'), f.has('f'), e);
  return errs('', e);
};

function copyNode(sh: Sh, src: string, dst: string, recursive: boolean, preserve: boolean, e: string[], move = false) {
  const s = lookup(sh.sys, sh.user, src, sh.cwd, !move);
  if (s.err) return e.push(`${move ? 'mv' : 'cp'}: cannot stat '${src}': ${s.err}`);
  let target = abs(sh, dst);
  if (sh.sys.fs[target]?.t === 'd') target = `${target === '/' ? '' : target}/${basename(s.path)}`;
  if (target === s.path || target.startsWith(s.path + '/')) return e.push(`${move ? 'mv' : 'cp'}: cannot ${move ? 'move' : 'copy'} '${src}' into itself`);
  const pd = sh.sys.fs[dirname(target)];
  if (!pd) return e.push(`${move ? 'mv' : 'cp'}: cannot create '${dst}': No such file or directory`);
  // cp onto an existing regular file only needs write permission on that file (it is truncated, not replaced)
  const overwrite = !move && sh.sys.fs[target]?.t === 'f' && s.node?.t === 'f';
  if (!overwrite && !canModifyEntry(sh.sys, sh.user, pd, sh.sys.fs[target])) return e.push(`${move ? 'mv' : 'cp'}: cannot create ${s.node!.t === 'd' ? 'directory' : 'regular file'} '${dst}': Permission denied`);
  if (move) {
    if (!canModifyEntry(sh.sys, sh.user, sh.sys.fs[dirname(s.path)], s.node)) return e.push(`mv: cannot move '${src}': Permission denied`);
    const pre = s.path + '/';
    for (const k of Object.keys(sh.sys.fs).filter((k) => k === s.path || k.startsWith(pre))) {
      sh.sys.fs[target + k.slice(s.path.length)] = sh.sys.fs[k];
      delete sh.sys.fs[k];
    }
    sh.cli.changed = true;
    return;
  }
  if (s.node!.t === 'd' && !recursive) return e.push(`cp: -r not specified; omitting directory '${src}'`);
  if (!can(sh.sys, sh.user, s.node!, 'r')) return e.push(`cp: cannot open '${src}' for reading: Permission denied`);
  const u = userByName(sh.sys, sh.user)!;
  const cp = (n: FsNode): FsNode => (preserve || isRoot(sh) && preserve ? { ...n } : { ...n, uid: u.uid, gid: u.gid, m: sh.sys.clock, mode: n.mode & ~0o6000 & (n.t === 'd' ? 0o7777 : 0o7777) });
  if (sh.sys.fs[target]?.t === 'f' && s.node!.t === 'f') {
    if (!can(sh.sys, sh.user, sh.sys.fs[target], 'w')) return e.push(`cp: cannot create regular file '${dst}': Permission denied`);
    sh.sys.fs[target].c = s.node!.c;
  } else sh.sys.fs[target] = cp(s.node!);
  if (s.node!.t === 'd') for (const k of children(sh.sys, s.path)) copyNode(sh, `${s.path}/${k}`, target, true, preserve, e);
  sh.cli.changed = true;
}
C.cp = (sh, a) => {
  const { f, rest } = flags(a);
  if (rest.length < 2) return fail(`cp: missing destination file operand after '${rest[0] ?? ''}'`);
  const dst = rest.pop()!;
  if (rest.length > 1 && sh.sys.fs[abs(sh, dst)]?.t !== 'd') return fail(`cp: target '${dst}' is not a directory`);
  const e: string[] = [];
  for (const s of rest) copyNode(sh, s, dst, f.has('r') || f.has('R') || f.has('a'), f.has('p') || f.has('a'), e);
  return errs('', e);
};
C.mv = (sh, a) => {
  const { rest } = flags(a);
  if (rest.length < 2) return fail(`mv: missing destination file operand after '${rest[0] ?? ''}'`);
  const dst = rest.pop()!;
  if (rest.length > 1 && sh.sys.fs[abs(sh, dst)]?.t !== 'd') return fail(`mv: target '${dst}' is not a directory`);
  const e: string[] = [];
  for (const s of rest) copyNode(sh, s, dst, true, true, e, true);
  return errs('', e);
};
C.ln = (sh, a) => {
  const { f, rest } = flags(a);
  if (!f.has('s')) return fail('ln: hard links are not simulated – use ln -s TARGET LINK');
  const [target, link] = rest;
  if (!target || !link) return fail('ln: missing file operand');
  const full = sh.sys.fs[abs(sh, link)]?.t === 'd' ? `${abs(sh, link)}/${basename(target)}` : abs(sh, link);
  if (sh.sys.fs[full] && !f.has('f')) return fail(`ln: failed to create symbolic link '${link}': File exists`);
  const pd = sh.sys.fs[dirname(full)];
  if (!pd || !canModifyEntry(sh.sys, sh.user, pd)) return fail(`ln: failed to create symbolic link '${link}': ${pd ? 'Permission denied' : 'No such file or directory'}`);
  const u = userByName(sh.sys, sh.user)!;
  sh.sys.fs[full] = { t: 'l', mode: 0o777, uid: u.uid, gid: u.gid, to: target, m: sh.sys.clock };
  sh.cli.changed = true;
  return ok();
};

// ---------- reading ----------
C.cat = (sh, a, stdin) => {
  const { f, rest } = flags(a);
  if (!rest.length || rest[0] === '-') return ok(stdin);
  let out = '';
  const e: string[] = [];
  for (const p of rest) {
    const r = readFile(sh, p);
    if ('e' in r) e.push(`cat: ${r.e}`);
    else out += r.c;
  }
  if (f.has('n')) out = out.split('\n').map((l, i, arr) => (i === arr.length - 1 && l === '' ? '' : `${String(i + 1).padStart(6)}\t${l}`)).join('\n');
  return errs(out, e);
};
C.less = C.cat;
C.more = C.cat;
C.view = C.cat;
const inputOf = (sh: Sh, rest: string[], stdin: string, cmd: string): { text: string } | Out => {
  if (!rest.length || rest[0] === '-') return { text: stdin };
  let t = '';
  for (const p of rest) {
    const r = readFile(sh, p);
    if ('e' in r) return fail(`${cmd}: ${r.e.replace(/: Permission denied$/, ': Permission denied')}`);
    t += r.c;
  }
  return { text: t };
};
const lines = (t: string) => {
  const l = t.split('\n');
  if (l[l.length - 1] === '') l.pop();
  return l;
};
const numArg = (a: string[], flag: string, def: number) => {
  const i = a.indexOf(flag);
  if (i >= 0) {
    const v = a[i + 1];
    a.splice(i, 2);
    return v;
  }
  const j = a.findIndex((x) => new RegExp(`^${flag}\\d+$`).test(x) || /^-\d+$/.test(x));
  if (j >= 0) {
    const v = a[j].replace(flag, '').replace('-', '');
    a.splice(j, 1);
    return v;
  }
  return String(def);
};
C.head = (sh, a, stdin) => {
  a = [...a];
  const n = numArg(a, '-n', 10);
  const r = inputOf(sh, a, stdin, 'head');
  if (!('text' in r)) return r;
  const l = lines(r.text);
  const k = Number(n);
  return ok((k < 0 ? l.slice(0, k) : l.slice(0, k)).map((x) => x + '\n').join(''));
};
C.tail = (sh, a, stdin) => {
  a = [...a].filter((x) => x !== '-f' && x !== '-F');
  const n = numArg(a, '-n', 10);
  const r = inputOf(sh, a, stdin, 'tail');
  if (!('text' in r)) return r;
  const l = lines(r.text);
  const out = n.startsWith('+') ? l.slice(Number(n.slice(1)) - 1) : l.slice(-Number(n) || l.length);
  return ok(out.map((x) => x + '\n').join(''));
};
C.wc = (sh, a, stdin) => {
  const { f, rest } = flags(a);
  const count = (text: string) => [(text.match(/\n/g) ?? []).length, text.split(/\s+/).filter(Boolean).length, text.length];
  const fmt = ([l, w, c]: number[], name?: string) => (f.size ? [...(f.has('l') ? [l] : []), ...(f.has('w') ? [w] : []), ...(f.has('c') || f.has('m') ? [c] : [])] : [l, w, c]).join(' ') + (name ? ` ${name}` : '') + '\n';
  if (rest.length > 1) {
    const tot = [0, 0, 0];
    let out = '';
    for (const p of rest) {
      const r = inputOf(sh, [p], stdin, 'wc');
      if (!('text' in r)) return r;
      const n = count(r.text);
      n.forEach((v, i) => (tot[i] += v));
      out += fmt(n, p);
    }
    return ok(out + fmt(tot, 'total'));
  }
  const r = inputOf(sh, rest, stdin, 'wc');
  if (!('text' in r)) return r;
  return ok(fmt(count(r.text), rest[0]));
};

// ---------- text processing ----------
C.grep = (sh, a, stdin) => {
  const opts = new Set<string>();
  const pats: string[] = [];
  const files: string[] = [];
  const patFiles: string[] = [];
  for (let i = 0; i < a.length; i++) {
    const x = a[i];
    if (x === '-e') pats.push(a[++i]);
    else if (/^-[A-Za-z]+$/.test(x)) {
      for (const ch of x.slice(1)) opts.add(ch);
      if (x.slice(1).includes('f')) patFiles.push(a[++i] ?? ''); // -f FILE: one pattern per line
    } else if (x === '--color=auto' || x === '--color') continue;
    else if (!pats.length && !patFiles.length) pats.push(x);
    else files.push(x);
  }
  for (const pf of patFiles) {
    const r = lookup(sh.sys, sh.user, pf, sh.cwd);
    if (r.err || r.node!.t !== 'f') return fail(`grep: ${pf}: ${r.err ?? 'Is a directory'}`, 2);
    if (!can(sh.sys, sh.user, r.node!, 'r')) return fail(`grep: ${pf}: Permission denied`, 2);
    const t = r.node!.c ?? '';
    pats.push(...(t.endsWith('\n') ? t.slice(0, -1) : t).split('\n').filter((_, k, arr) => arr.length > 1 || arr[0] !== ''));
  }
  if (!pats.length && !patFiles.length) return fail('Usage: grep [OPTION]... PATTERNS [FILE]...', 2);
  let re: RegExp;
  try {
    let src = pats.map((p) => (opts.has('F') ? p.replace(/[.*+?^${}()|[\]\\]/g, '\\$&') : opts.has('E') ? p : p.replace(/\\\|/g, '|').replace(/\\\(/g, '(').replace(/\\\)/g, ')').replace(/(?<!\\)\+/g, '\\+').replace(/(?<!\\)\?/g, '\\?'))).join('|');
    if (!pats.length) src = '(?!)'; // an empty pattern file matches nothing
    if (opts.has('x')) src = `^(?:${src})$`;
    re = new RegExp(opts.has('w') ? `\\b(?:${src})\\b` : src, opts.has('i') ? 'gi' : 'g');
  } catch {
    return fail('grep: Invalid regular expression', 2);
  }
  const out: string[] = [];
  const e: string[] = [];
  let count = 0;
  const scan = (text: string, label?: string) => {
    let c = 0;
    lines(text).forEach((l, i) => {
      re.lastIndex = 0;
      const hit = re.test(l);
      if (hit === opts.has('v')) return;
      c++;
      if (opts.has('c') || opts.has('l') || opts.has('q')) return;
      if (opts.has('o') && !opts.has('v')) {
        re.lastIndex = 0;
        for (const m of l.matchAll(re)) out.push(`${label ? label + ':' : ''}${m[0]}`);
        return;
      }
      out.push(`${label ? label + ':' : ''}${opts.has('n') ? i + 1 + ':' : ''}${l}`);
    });
    if (opts.has('c')) out.push(`${label ? label + ':' : ''}${c}`);
    if (opts.has('l') && c) out.push(label ?? '(standard input)');
    count += c;
  };
  if (!files.length) {
    if (opts.has('r') || opts.has('R')) files.push('.');
    else scan(stdin);
  }
  const multi = files.length > 1 || opts.has('r') || opts.has('R');
  const walk = (p: string) => {
    const r = lookup(sh.sys, sh.user, p, sh.cwd);
    if (r.err) return e.push(`grep: ${p}: ${r.err}`);
    if (r.node!.t === 'd') {
      if (!(opts.has('r') || opts.has('R'))) return e.push(`grep: ${p}: Is a directory`);
      if (!can(sh.sys, sh.user, r.node!, 'r')) return e.push(`grep: ${p}: Permission denied`);
      for (const k of children(sh.sys, r.path)) walk(p === '.' ? k : `${p.replace(/\/$/, '')}/${k}`);
      return;
    }
    if (!can(sh.sys, sh.user, r.node!, 'r')) return e.push(`grep: ${p}: Permission denied`);
    scan(r.node!.c ?? '', multi && !opts.has('h') ? p : undefined);
  };
  files.forEach(walk);
  if (opts.has('q')) return { out: '', err: '', code: count ? 0 : 1 };
  return { out: out.map((x) => x + '\n').join(''), err: opts.has('s') ? '' : e.map((x) => x + '\n').join(''), code: e.length && !count ? 2 : count ? 0 : 1 };
};
C.egrep = (sh, a, i) => C.grep(sh, ['-E', ...a], i);
C.zgrep = C.grep;

C.sort = (sh, a, stdin) => {
  const { f, rest } = flags(a.filter((x, i) => !['-k', '-t'].includes(x) && !['-k', '-t'].includes(a[i - 1])));
  const ki = a.indexOf('-k');
  const ti = a.indexOf('-t');
  const key = ki >= 0 ? parseInt(a[ki + 1]) : 0;
  const sep = ti >= 0 ? a[ti + 1] : undefined;
  const r = inputOf(sh, rest, stdin, 'sort');
  if (!('text' in r)) return r;
  const keyOf = (l: string) => (key ? (sep ? l.split(sep) : l.trim().split(/\s+/))[key - 1] ?? '' : l);
  let l = lines(r.text);
  l.sort((x, y) => {
    const kx = keyOf(x);
    const ky = keyOf(y);
    if (f.has('n') || f.has('h')) return (parseFloat(kx) || 0) - (parseFloat(ky) || 0) || x.localeCompare(y);
    return kx < ky ? -1 : kx > ky ? 1 : 0;
  });
  if (f.has('r')) l.reverse();
  if (f.has('u')) l = l.filter((x, i) => i === 0 || keyOf(x) !== keyOf(l[i - 1]));
  return ok(l.map((x) => x + '\n').join(''));
};
C.uniq = (sh, a, stdin) => {
  const { f, rest } = flags(a);
  const r = inputOf(sh, rest, stdin, 'uniq');
  if (!('text' in r)) return r;
  const groups: [string, number][] = [];
  for (const l of lines(r.text)) {
    const last = groups[groups.length - 1];
    if (last && last[0] === l) last[1]++;
    else groups.push([l, 1]);
  }
  const sel = groups.filter(([, n]) => (f.has('d') ? n > 1 : f.has('u') ? n === 1 : true));
  return ok(sel.map(([l, n]) => (f.has('c') ? `${String(n).padStart(7)} ${l}` : l) + '\n').join(''));
};
C.cut = (sh, a, stdin) => {
  let d = '\t';
  let fields = '';
  let chars = '';
  const files: string[] = [];
  for (let i = 0; i < a.length; i++) {
    const x = a[i];
    if (x === '-d') d = a[++i];
    else if (x.startsWith('-d')) d = x.slice(2);
    else if (x === '-f') fields = a[++i];
    else if (x.startsWith('-f')) fields = x.slice(2);
    else if (x === '-c') chars = a[++i];
    else if (x.startsWith('-c')) chars = x.slice(2);
    else files.push(x);
  }
  if (!fields && !chars) return fail('cut: you must specify a list of bytes, characters, or fields');
  const r = inputOf(sh, files, stdin, 'cut');
  if (!('text' in r)) return r;
  const sel = (spec: string, n: number) => {
    const out: number[] = [];
    for (const part of spec.split(',')) {
      const m = part.match(/^(\d*)-?(\d*)$/)!;
      const isRange = part.includes('-');
      const lo = m[1] ? Number(m[1]) : 1;
      const hi = isRange ? (m[2] ? Number(m[2]) : n) : lo;
      for (let k = lo; k <= hi; k++) out.push(k);
    }
    return out;
  };
  return ok(lines(r.text).map((l) => {
    if (chars) return sel(chars, l.length).map((k) => l[k - 1] ?? '').join('');
    const p = l.split(d);
    if (p.length === 1) return l;
    return sel(fields, p.length).filter((k) => k <= p.length).map((k) => p[k - 1]).join(d);
  }).map((x) => x + '\n').join(''));
};
C.tr = (_sh, a, stdin) => {
  const { f, rest } = flags(a);
  const exp = (s: string) => s.replace(/\[:lower:\]/g, 'a-z').replace(/\[:upper:\]/g, 'A-Z').replace(/\[:digit:\]/g, '0-9').replace(/\[:space:\]/g, ' \t\n').replace(/\\n/g, '\n').replace(/\\t/g, '\t').replace(/(\w)-(\w)/g, (_m, x: string, y: string) => Array.from({ length: y.charCodeAt(0) - x.charCodeAt(0) + 1 }, (_, i) => String.fromCharCode(x.charCodeAt(0) + i)).join(''));
  const s1 = exp(rest[0] ?? '');
  if (f.has('d')) return ok([...stdin].filter((c) => !s1.includes(c)).join(''));
  const s2 = exp(rest[1] ?? '');
  let out = [...stdin].map((c) => (s1.includes(c) ? s2[Math.min(s1.indexOf(c), s2.length - 1)] ?? c : c)).join('');
  if (f.has('s')) out = out.replace(new RegExp(`([${s2.replace(/[\]\\^-]/g, '\\$&')}])\\1+`, 'g'), '$1');
  return ok(out);
};
C.rev = (_sh, _a, stdin) => ok(lines(stdin).map((l) => [...l].reverse().join('') + '\n').join(''));
C.nl = (sh, a, stdin) => {
  const r = inputOf(sh, a, stdin, 'nl');
  if (!('text' in r)) return r;
  return ok(lines(r.text).map((l, i) => `${String(i + 1).padStart(6)}\t${l}\n`).join(''));
};
C.tee = (sh, a, stdin) => {
  const { f, rest } = flags(a);
  const e: string[] = [];
  for (const p of rest) {
    const x = writeFile(sh, p, stdin, f.has('a'));
    if (x) e.push(`tee: ${x}`);
  }
  return errs(stdin, e);
};

// awk: '{print $1, $3}', -F, simple /regex/ patterns, NR/NF, $NF, condition $3 > 10, END { print n } counts
C.awk = (sh, a, stdin) => {
  let fs: string | undefined;
  const rest: string[] = [];
  const preset: Record<string, string> = {};
  for (let i = 0; i < a.length; i++) {
    if (a[i] === '-v' && /^\w+=/.test(a[i + 1] ?? '')) {
      const [k, ...v] = a[++i].split('=');
      preset[k] = v.join('=');
    } else if (a[i] === '-F') fs = a[++i];
    else if (a[i].startsWith('-F')) fs = a[i].slice(2);
    else rest.push(a[i]);
  }
  const prog = rest.shift();
  if (!prog) return fail('usage: awk [-F fs] \'program\' [file ...]', 2);
  const r = inputOf(sh, rest, stdin, 'awk');
  if (!('text' in r)) return r;
  const blocks: { cond: string; act: string }[] = [];
  const re = /\s*(BEGIN|END|\/(?:[^/\\]|\\.)*\/|[^{]*?)\s*\{([^}]*)\}|\s*(\/(?:[^/\\]|\\.)*\/|[^{]+)\s*$/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(prog)) && m[0].trim()) blocks.push(m[2] !== undefined ? { cond: m[1].trim(), act: m[2] } : { cond: m[3].trim(), act: 'print $0' });
  if (!blocks.length) return fail(`awk: syntax error in program "${prog}"`, 2);
  const vars: Record<string, number | string> = { ...preset };
  const out: string[] = [];
  const evalExpr = (ex: string, f: string[], nr: number): string | number => {
    ex = ex.trim();
    if (/^".*"$/.test(ex)) return ex.slice(1, -1).replace(/\\t/g, '\t').replace(/\\n/g, '\n');
    if (ex === 'NR') return nr;
    if (ex === 'NF') return f.length - 1;
    if (ex === '$NF') return f[f.length - 1] ?? '';
    const fm = ex.match(/^\$(\d+)$/);
    if (fm) return f[Number(fm[1])] ?? '';
    if (/^-?\d+(\.\d+)?$/.test(ex)) return Number(ex);
    if (/^\w+$/.test(ex)) return vars[ex] ?? '';
    const ar = ex.match(/^(.+?)\s*([+\-*/])\s*(.+)$/);
    if (ar) {
      const x = Number(evalExpr(ar[1], f, nr)) || 0;
      const y = Number(evalExpr(ar[3], f, nr)) || 0;
      return ar[2] === '+' ? x + y : ar[2] === '-' ? x - y : ar[2] === '*' ? x * y : y ? x / y : 0;
    }
    return ex;
  };
  const cond = (c: string, line: string, f: string[], nr: number): boolean => {
    if (!c) return true;
    const rm = c.match(/^(!?)\/(.*)\/$/);
    if (rm) return new RegExp(rm[2]).test(line) !== !!rm[1];
    const tm = c.match(/^(.+?)\s*(==|!=|>=|<=|>|<|~|!~)\s*(.+)$/);
    if (tm) {
      const x = evalExpr(tm[1], f, nr);
      const yRaw = tm[3].trim();
      if (tm[2] === '~' || tm[2] === '!~') return new RegExp(yRaw.replace(/^\/|\/$/g, '')).test(String(x)) === (tm[2] === '~');
      const y = evalExpr(yRaw, f, nr);
      const num = typeof x === 'number' || (!isNaN(Number(x)) && String(x) !== '' && !isNaN(Number(y)));
      const [p, q] = num ? [Number(x), Number(y)] : [String(x), String(y)];
      return tm[2] === '==' ? p === q : tm[2] === '!=' ? p !== q : tm[2] === '>' ? p > q : tm[2] === '<' ? p < q : tm[2] === '>=' ? p >= q : p <= q;
    }
    return !!evalExpr(c, f, nr);
  };
  const act = (code: string, line: string, f: string[], nr: number): boolean | void => {
    for (const stmt of code.split(';').map((x) => x.trim()).filter(Boolean)) {
      if (stmt === 'next') return true;
      const pm = stmt.match(/^print(?:\s+(.*))?$/);
      if (pm) {
        const args = pm[1] ? pm[1].split(/,(?=(?:[^"]*"[^"]*")*[^"]*$)/) : ['$0'];
        out.push(args.map((x) => String(evalExpr(x, f, nr))).join(String(vars.OFS ?? ' ')));
        continue;
      }
      const fa = stmt.match(/^\$(\d+)\s*=\s*(.+)$/);
      if (fa) {
        const n = Number(fa[1]);
        const v = String(evalExpr(fa[2], f, nr));
        if (n === 0) f.splice(0, f.length, v, ...v.split(fs ?? /\s+/));
        else {
          while (f.length <= n) f.push('');
          f[n] = v;
          f[0] = f.slice(1).join(String(vars.OFS ?? ' '));
        }
        continue;
      }
      const pf = stmt.match(/^printf\s+"([^"]*)"\s*(?:,\s*(.*))?$/);
      if (pf) {
        const vals = (pf[2] ?? '').split(',').map((x) => evalExpr(x, f, nr));
        let k = 0;
        out.push(pf[1].replace(/%-?\d*[sd]/g, () => String(vals[k++] ?? '')).replace(/\\n$/, ''));
        continue;
      }
      const inc = stmt.match(/^(\w+)(\+\+|\+=\s*(.+))$/);
      if (inc) {
        vars[inc[1]] = (Number(vars[inc[1]]) || 0) + (inc[2] === '++' ? 1 : Number(evalExpr(inc[3], f, nr)) || 0);
        continue;
      }
      const asg = stmt.match(/^(\w+)\s*=\s*(.+)$/);
      if (asg) vars[asg[1]] = evalExpr(asg[2], f, nr);
    }
  };
  for (const b of blocks.filter((x) => x.cond === 'BEGIN')) act(b.act, '', [''], 0);
  lines(r.text).forEach((line, i) => {
    const parts = fs ? line.split(fs === ' ' ? /\s+/ : fs) : line.trim().split(/\s+/);
    const f = [line, ...parts];
    for (const b of blocks.filter((x) => x.cond !== 'BEGIN' && x.cond !== 'END')) if (cond(b.cond, line, f, i + 1) && act(b.act, line, f, i + 1)) break;
  });
  for (const b of blocks.filter((x) => x.cond === 'END')) act(b.act, '', [''], lines(r.text).length);
  return ok(out.map((x) => x + '\n').join(''));
};

// sed: s/a/b/[g][I], -n with p, Nd, /re/d, -i
C.sed = (sh, a, stdin) => {
  let inPlace = false;
  let quiet = false;
  const scripts: string[] = [];
  const files: string[] = [];
  for (let i = 0; i < a.length; i++) {
    const x = a[i];
    if (x === '-i' || x.startsWith('-i')) inPlace = true;
    else if (x === '-n') quiet = true;
    else if (x === '-e') scripts.push(a[++i]);
    else if (x === '-E' || x === '-r') continue;
    else if (!scripts.length) scripts.push(x);
    else files.push(x);
  }
  if (!scripts.length) return fail('Usage: sed [OPTION]... {script} [input-file]...');
  type Op = (l: string, n: number) => { line: string | null; print?: boolean };
  const ops: Op[] = [];
  for (const sc of scripts.flatMap((s) => s.split(';').map((x) => x.trim()).filter(Boolean))) {
    const sm = parseSubst(sc);
    if (sm) {
      const flagsS = sm[5];
      const addr = sm[1];
      let re: RegExp;
      try {
        re = new RegExp(sm[3].replace(/\\\(/g, '(').replace(/\\\)/g, ')'), (flagsS.includes('g') ? 'g' : '') + (/[Ii]/.test(flagsS) ? 'i' : ''));
      } catch {
        return fail(`sed: -e expression #1: unterminated or invalid regex`);
      }
      const rep = sm[4].replace(/\\(\d)/g, '$$$1').replace(/&/g, '$$&').replace(/\\t/g, '\t').replace(/\\n/g, '\n');
      ops.push((l, n) => {
        if (addr && (/^\d+$/.test(addr) ? Number(addr) !== n : !new RegExp(addr.slice(1, -1)).test(l))) return { line: l };
        const nl = l.replace(re, rep);
        return { line: nl, print: flagsS.includes('p') && nl !== l };
      });
      continue;
    }
    const dm = sc.match(/^(\d+)(?:,(\d+|\$))?d$/);
    if (dm) {
      ops.push((l, n) => ({ line: n >= Number(dm[1]) && n <= (dm[2] === '$' ? Infinity : Number(dm[2] ?? dm[1])) ? null : l }));
      continue;
    }
    const rd = sc.match(/^\/(.*)\/d$/);
    if (rd) {
      ops.push((l) => ({ line: new RegExp(rd[1]).test(l) ? null : l }));
      continue;
    }
    const pm = sc.match(/^(?:(\d+)(?:,(\d+|\$))?|\/(.*)\/)p$/);
    if (pm) {
      ops.push((l, n) => ({ line: l, print: pm[3] !== undefined ? new RegExp(pm[3]).test(l) : n >= Number(pm[1]) && n <= (pm[2] === '$' ? Infinity : Number(pm[2] ?? pm[1])) }));
      continue;
    }
    const am = sc.match(/^\$a\\?\s?(.*)$/);
    if (am) {
      ops.push((l) => ({ line: l })); // handled after loop
      (ops as any).append = am[1];
      continue;
    }
    return fail(`sed: -e expression #1, char ${sc.length}: unknown command: \`${sc[sc.length - 1]}'`);
  }
  const run = (text: string) => {
    const out: string[] = [];
    lines(text).forEach((l, i) => {
      let cur: string | null = l;
      let printed = false;
      for (const op of ops) {
        if (cur === null) break;
        const r = op(cur, i + 1);
        cur = r.line;
        if (r.print && cur !== null) {
          out.push(cur);
          printed = true;
        }
      }
      if (cur !== null && !quiet) out.push(cur);
      void printed;
    });
    if ((ops as any).append !== undefined) out.push((ops as any).append);
    return out.map((x) => x + '\n').join('');
  };
  if (inPlace) {
    const e: string[] = [];
    for (const p of files) {
      const r = readFile(sh, p);
      if ('e' in r) {
        e.push(`sed: can't read ${r.e}`);
        continue;
      }
      const x = writeFile(sh, p, run(r.c));
      if (x) e.push(`sed: couldn't open temporary file for ${x}`);
    }
    return errs('', e);
  }
  const r = inputOf(sh, files, stdin, 'sed');
  if (!('text' in r)) return r;
  return ok(run(r.text));
};

// ---------- permissions ----------
function applyMode(cur: number, spec: string, isDir: boolean, umask: number): number | null {
  if (/^[0-7]{1,4}$/.test(spec)) return parseInt(spec, 8);
  let m = cur;
  for (const clause of spec.split(',')) {
    const cm = clause.match(/^([ugoa]*)([+\-=])([rwxXst]*)$/);
    if (!cm) return null;
    const who = cm[1] || 'a';
    let bits = 0;
    for (const p of cm[3]) {
      const x = p === 'X' ? (isDir || cur & 0o111 ? 1 : 0) : 0;
      for (const w of who === 'a' ? 'ugo' : who) {
        const sh = w === 'u' ? 6 : w === 'g' ? 3 : 0;
        if (p === 'r') bits |= 4 << sh;
        if (p === 'w') bits |= 2 << sh;
        if (p === 'x' || (p === 'X' && x)) bits |= 1 << sh;
        if (p === 's' && w === 'u') bits |= 0o4000;
        if (p === 's' && w === 'g') bits |= 0o2000;
      }
      if (p === 't') bits |= 0o1000;
    }
    if (!cm[1] && cm[2] !== '-') bits &= ~umask | 0o7000;
    const mask = (who.includes('u') || who === 'a' ? 0o4700 : 0) | (who.includes('g') || who === 'a' ? 0o2070 : 0) | (who.includes('o') || who === 'a' ? 0o1007 : 0);
    if (cm[2] === '+') m |= bits;
    else if (cm[2] === '-') m &= ~bits;
    else m = (m & ~mask) | bits;
  }
  return m;
}
function walkPaths(sh: Sh, p: string, recursive: boolean, fn: (path: string, n: FsNode) => string | null, e: string[], cmd: string) {
  const r = lookup(sh.sys, sh.user, p, sh.cwd);
  if (r.err) return e.push(`${cmd}: cannot access '${p}': ${r.err}`);
  const x = fn(r.path, r.node!);
  if (x) e.push(x);
  if (recursive && r.node!.t === 'd') for (const k of children(sh.sys, r.path)) walkPaths(sh, `${r.path}/${k}`, true, fn, e, cmd);
}
C.chmod = (sh, a) => {
  const { f, rest } = flags(a.filter((x) => !/^[-+=][rwxXst]+$/.test(x) || false));
  const modeArg = a.find((x) => /^[ugoa]*[+\-=][rwxXst]*(,[ugoa]*[+\-=][rwxXst]*)*$/.test(x) || /^[0-7]{1,4}$/.test(x)) ?? rest[0];
  const targets = rest.filter((x) => x !== modeArg);
  if (!modeArg || !targets.length) return fail('chmod: missing operand');
  const e: string[] = [];
  for (const t of targets)
    walkPaths(sh, t, f.has('R'), (path, n) => {
      if (n.uid !== uidOf(sh) && !isRoot(sh)) return `chmod: changing permissions of '${t}': Operation not permitted`;
      const m = applyMode(n.mode, modeArg, n.t === 'd', umaskOf(sh));
      if (m === null) return `chmod: invalid mode: '${modeArg}'`;
      n.mode = m;
      sh.cli.changed = true;
      void path;
      return null;
    }, e, 'chmod');
  return errs('', e);
};
C.chown = (sh, a) => {
  const { f, rest } = flags(a);
  const [spec, ...targets] = rest;
  if (!spec || !targets.length) return fail('chown: missing operand');
  const [un, gn] = spec.split(/[:.]/);
  const u = un ? userByName(sh.sys, un) : undefined;
  if (un && !u) return fail(`chown: invalid user: '${spec}'`);
  const g = gn ? groupByName(sh.sys, gn) : spec.endsWith(':') && u ? sh.sys.groups.find((x) => x.gid === u.gid) : undefined;
  if (gn && !g) return fail(`chown: invalid group: '${spec}'`);
  const e: string[] = [];
  for (const t of targets)
    walkPaths(sh, t, f.has('R'), (_p, n) => {
      if (!isRoot(sh)) return `chown: changing ownership of '${t}': Operation not permitted`;
      if (u) n.uid = u.uid;
      if (g) n.gid = g.gid;
      if (n.t !== 'd') n.mode &= ~0o6000;
      sh.cli.changed = true;
      return null;
    }, e, 'chown');
  return errs('', e);
};
C.chgrp = (sh, a) => {
  const { f, rest } = flags(a);
  const [gn, ...targets] = rest;
  const g = groupByName(sh.sys, gn ?? '');
  if (!g) return fail(`chgrp: invalid group: '${gn ?? ''}'`);
  const e: string[] = [];
  for (const t of targets)
    walkPaths(sh, t, f.has('R'), (_p, n) => {
      const mine = n.uid === uidOf(sh) && sh.sys.groups.some((x) => x.gid === g.gid && (x.members.includes(sh.user) || userByName(sh.sys, sh.user)?.gid === g.gid));
      if (!isRoot(sh) && !mine) return `chgrp: changing group of '${t}': Operation not permitted`;
      n.gid = g.gid;
      sh.cli.changed = true;
      return null;
    }, e, 'chgrp');
  return errs('', e);
};
C.stat = (sh, a) => {
  const out: string[] = [];
  const e: string[] = [];
  const fmt = a.indexOf('-c') >= 0 ? a[a.indexOf('-c') + 1] : undefined;
  for (const p of a.filter((x, i) => !x.startsWith('-') && a[i - 1] !== '-c')) {
    const r = lookup(sh.sys, sh.user, p, sh.cwd, false);
    if (r.err) {
      e.push(`stat: cannot statx '${p}': ${r.err}`);
      continue;
    }
    const n = r.node!;
    if (fmt) {
      out.push(fmt.replace(/%a/g, (n.mode & 0o7777).toString(8)).replace(/%A/g, modeString(n)).replace(/%U/g, uname(sh.sys, n.uid)).replace(/%G/g, gname(sh.sys, n.gid)).replace(/%n/g, p).replace(/%s/g, String(size(n))));
      continue;
    }
    out.push(`  File: ${p}${n.t === 'l' ? ` -> ${n.to}` : ''}`, `  Size: ${size(n)}\t\tBlocks: 8\t IO Block: 4096   ${n.t === 'd' ? 'directory' : n.t === 'l' ? 'symbolic link' : 'regular file'}`, `Access: (${octal(n.mode)}/${modeString(n)})  Uid: (${String(n.uid).padStart(5)}/${uname(sh.sys, n.uid).padStart(8)})   Gid: (${String(n.gid).padStart(5)}/${gname(sh.sys, n.gid).padStart(8)})`, `Modify: ${new Date(n.m).toISOString().replace('T', ' ').slice(0, 19)}`);
  }
  return errs(out.length ? out.join('\n') + '\n' : '', e);
};
C.file = (sh, a) => ok(a.map((p) => {
  const n = lookup(sh.sys, sh.user, p, sh.cwd, false).node;
  if (!n) return `${p}: cannot open \`${p}' (No such file or directory)`;
  if (n.t === 'd') return `${p}: directory`;
  if (n.t === 'l') return `${p}: symbolic link to ${n.to}`;
  const c = n.c ?? '';
  return `${p}: ${c.startsWith('#!') ? `${c.slice(2).split('\n')[0].trim()} script, ASCII text executable` : c.startsWith('(simulated binary') ? 'ELF 64-bit LSB pie executable, x86-64 (simulated)' : c.includes('PRIVATE KEY') ? 'OpenSSH private key' : c ? 'ASCII text' : 'empty'}`;
}).join('\n') + '\n');

C.find = (sh, a) => {
  const starts: string[] = [];
  let i = 0;
  while (i < a.length && !a[i].startsWith('-') && a[i] !== '!' && a[i] !== '(') starts.push(a[i++]);
  if (!starts.length) starts.push('.');
  type Pred = (p: string, n: FsNode) => boolean;
  const preds: Pred[] = [];
  let neg = false;
  let maxdepth = Infinity;
  let exec: string[] | null = null;
  let del = false;
  let printLong = false;
  for (; i < a.length; i++) {
    const x = a[i];
    const v = a[i + 1];
    const add = (p: Pred) => {
      const n = neg;
      preds.push(n ? (q, m) => !p(q, m) : p);
      neg = false;
    };
    if (x === '!' || x === '-not') {
      neg = true;
      continue;
    }
    if (x === '-name' || x === '-iname') {
      const re = globToRe(x === '-iname' ? v.toLowerCase() : v);
      add((p) => re.test(x === '-iname' ? basename(p).toLowerCase() : basename(p)));
      i++;
    } else if (x === '-type') {
      add((_p, n) => (v === 'd' ? n.t === 'd' : v === 'f' ? n.t === 'f' : v === 'l' ? n.t === 'l' : false));
      i++;
    } else if (x === '-user') {
      add((_p, n) => uname(sh.sys, n.uid) === v);
      i++;
    } else if (x === '-group') {
      add((_p, n) => gname(sh.sys, n.gid) === v);
      i++;
    } else if (x === '-nouser') add((_p, n) => !sh.sys.users.some((u) => u.uid === n.uid));
    else if (x === '-perm') {
      const exact = !/^[-/]/.test(v);
      const m = parseInt(v.replace(/^[-/]/, ''), 8);
      add((_p, n) => (exact ? (n.mode & 0o7777) === m : v.startsWith('/') ? (n.mode & m) !== 0 : (n.mode & m) === m));
      i++;
    } else if (x === '-size') {
      const m = v.match(/^([+-]?)(\d+)([ckM]?)$/);
      const mult = m?.[3] === 'k' ? 1024 : m?.[3] === 'M' ? 1048576 : m?.[3] === 'c' ? 1 : 512;
      add((_p, n) => {
        const s = size(n);
        const t = Number(m?.[2] ?? 0) * mult;
        return m?.[1] === '+' ? s > t : m?.[1] === '-' ? s < t : s === t;
      });
      i++;
    } else if (x === '-mtime' || x === '-mmin') {
      const unit = x === '-mtime' ? 86400000 : 60000;
      const m = v.match(/^([+-]?)(\d+)$/);
      add((_p, n) => {
        const age = (sh.sys.clock - n.m) / unit;
        const t = Number(m?.[2] ?? 0);
        return m?.[1] === '+' ? age > t : m?.[1] === '-' ? age < t : Math.floor(age) === t;
      });
      i++;
    } else if (x === '-empty') add((p, n) => (n.t === 'd' ? children(sh.sys, p).length === 0 : !(n.c ?? '').length));
    else if (x === '-maxdepth') {
      maxdepth = Number(v);
      i++;
    } else if (x === '-exec') {
      const end = a.indexOf(';', i) >= 0 ? a.indexOf(';', i) : a.indexOf('\\;', i) >= 0 ? a.indexOf('\\;', i) : a.indexOf('+', i);
      exec = a.slice(i + 1, end);
      i = end;
    } else if (x === '-delete') del = true;
    else if (x === '-ls') printLong = true;
    else if (x === '-print' || x === '-o' || x === '-a') continue;
    else return fail(`find: unknown predicate \`${x}'`);
  }
  const out: string[] = [];
  const e: string[] = [];
  const hits: string[] = [];
  const walk = (shown: string, full: string, depth: number) => {
    const n = sh.sys.fs[full];
    if (!n) return;
    if (preds.every((p) => p(full, n))) hits.push(shown);
    if (n.t === 'd' && depth < maxdepth) {
      if (!can(sh.sys, sh.user, n, 'r') || !can(sh.sys, sh.user, n, 'x')) return e.push(`find: '${shown}': Permission denied`);
      for (const k of children(sh.sys, full)) walk(shown === '/' ? `/${k}` : `${shown}/${k}`, full === '/' ? `/${k}` : `${full}/${k}`, depth + 1);
    }
  };
  for (const s of starts) {
    const r = lookup(sh.sys, sh.user, s, sh.cwd);
    if (r.err) {
      e.push(`find: '${s}': ${r.err}`);
      continue;
    }
    walk(s, r.path, 0);
  }
  let extra = '';
  if (exec) {
    for (const h of hits) {
      const argv = exec.map((x) => (x === '{}' ? h : x));
      const r = (COMMANDS[argv[0]] ?? (() => fail(`find: '${argv[0]}': No such file or directory`)))(sh, argv.slice(1), '');
      extra += typeof r === 'string' ? r : r.out + r.err;
    }
  } else if (del) for (const h of [...hits].reverse()) removePath(sh, h, true, true, e);
  else if (printLong) for (const h of hits) {
    const n = sh.sys.fs[abs(sh, h)];
    out.push(`${modeString(n)} 1 ${uname(sh.sys, n.uid)} ${gname(sh.sys, n.gid)} ${size(n)} ${h}`);
  }
  else out.push(...hits);
  return errs(out.map((x) => x + '\n').join('') + extra, e);
};

C.du = (sh, a) => {
  const t = a.filter((x) => !x.startsWith('-'))[0] ?? '.';
  const r = lookup(sh.sys, sh.user, t, sh.cwd);
  if (r.err) return fail(`du: cannot access '${t}': ${r.err}`);
  const total = Object.entries(sh.sys.fs).filter(([k]) => k === r.path || k.startsWith(r.path + '/')).reduce((s, [, n]) => s + size(n), 0);
  return ok(`${a.includes('-h') || a.includes('-sh') ? human(total) : Math.ceil(total / 1024)}\t${t}\n`);
};
C.df = () => ok('Filesystem     1K-blocks    Used Available Use% Mounted on\n/dev/sda2       30787492 8123456  21074644  28% /\ntmpfs             201280    1220    200060   1% /run\n');
C.basename = (_sh, a) => ok(basename(a[0] ?? '').replace(a[1] ?? '\0', '') + '\n');
C.dirname = (_sh, a) => ok(dirname(a[0] ?? '.') + '\n');
C.realpath = (sh, a) => ok(a.map((p) => lookup(sh.sys, sh.user, p, sh.cwd).path).join('\n') + '\n');
C.readlink = (sh, a) => {
  const p = a.filter((x) => !x.startsWith('-'))[0];
  if (a.includes('-f')) return ok(lookup(sh.sys, sh.user, p, sh.cwd).path + '\n');
  const n = lookup(sh.sys, sh.user, p, sh.cwd, false).node;
  return n?.t === 'l' ? ok(n.to + '\n') : fail('', 1);
};
C.which = (sh, a) => {
  const out = a.filter((x) => COMMANDS[x] || sh.sys.fs[`/usr/bin/${x}`] || sh.sys.fs[`/usr/local/bin/${x}`]).map((x) => (sh.sys.fs[`/usr/local/bin/${x}`] ? `/usr/local/bin/${x}` : ['useradd', 'usermod', 'groupadd', 'visudo', 'sshd', 'ufw'].includes(x) ? `/usr/sbin/${x}` : `/usr/bin/${x}`));
  return out.length ? ok(out.join('\n') + '\n') : fail('', 1);
};

// ---------- editors ----------
const editor = (sh: Sh, a: string[]) => {
  const p = a.filter((x) => !x.startsWith('-') && !x.startsWith('+'))[0];
  if (!p) return fail('(simulator: give a file name, e.g. nano notes.txt)');
  const r = lookup(sh.sys, sh.user, p, sh.cwd);
  if (r.node) {
    if (r.node.t === 'd') return fail(`"${p}" is a directory`);
    if (!can(sh.sys, sh.user, r.node, 'r')) return fail(`[ Error reading ${p}: Permission denied ]`);
  } else if (r.err !== 'No such file or directory') return fail(`[ Error reading ${p}: ${r.err} ]`);
  else {
    const d = sh.sys.fs[dirname(r.path)];
    if (!d) return fail(`[ Directory '${dirname(r.path)}' does not exist ]`);
  }
  sh.cli.edit = { path: r.path, content: r.node?.c ?? '', kind: 'file', asRoot: isRoot(sh) };
  return ok(`(editing ${r.path} – the editor opens in a window; save writes the file${r.node && !can(sh.sys, sh.user, r.node, 'w') ? ' – note: you only have read access, saving will fail' : ''})\n`);
};
C.nano = editor;
C.vi = editor;
C.vim = editor;
C.edit = editor;

/** Parse [addr]s<d>pattern<d>replacement<d>flags, honouring escaped delimiters. */
function parseSubst(sc: string): string[] | null {
  const m = sc.match(/^(\d+|\/[^/]*\/)?s(.)/);
  if (!m) return null;
  const d = m[2];
  let i = m[0].length;
  const parts: string[] = [];
  for (let k = 0; k < 2; k++) {
    let cur = '';
    while (i < sc.length && sc[i] !== d) {
      if (sc[i] === '\\' && sc[i + 1] === d) {
        cur += d;
        i += 2;
        continue;
      }
      if (sc[i] === '\\') {
        cur += sc[i] + (sc[i + 1] ?? '');
        i += 2;
        continue;
      }
      cur += sc[i++];
    }
    if (sc[i] !== d) return null;
    i++;
    parts.push(cur);
  }
  const flags = sc.slice(i);
  if (!/^[gIip]*$/.test(flags)) return null;
  return [sc, m[1], d, parts[0], parts[1], flags];
}
