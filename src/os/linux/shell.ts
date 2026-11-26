// Bash-subset interpreter running against the simulated Linux system.
// Expansion ($VAR, ${VAR}, $?, $1, $#, $@, $(cmd), ~, globs), pipelines, redirections, && / ||,
// if / for / while, test / [ ], sudo / su user switching, and dispatch to command implementations.
import type { CliCtx } from '../../cli/types';
import type { LinuxSys } from '../../engine/types';
import { parse, ParseError, type Cmd, type List, type Redir } from './parse';
import { basename, can, canModifyEntry, children, dirname, gidsOf, log, lookup, normPath, ROOT_UID, sudoRights, sudoRules, sysOf, userByName } from './sys';

export interface Out {
  out: string;
  err: string;
  code: number;
}
export interface Sh {
  cli: CliCtx;
  sys: LinuxSys;
  user: string; // effective user for this command
  cwd: string;
  vars: Record<string, string>;
  args: string[]; // $1..
  depth: number;
  steps: number;
  exited?: number;
}
export type CmdFn = (sh: Sh, argv: string[], stdin: string) => Out | string;

export const COMMANDS: Record<string, CmdFn> = {};
export const ok = (out = ''): Out => ({ out, err: '', code: 0 });
export const fail = (err: string, code = 1): Out => ({ out: '', err: err.endsWith('\n') || !err ? err : err + '\n', code });

export const uidOf = (sh: Sh) => userByName(sh.sys, sh.user)?.uid ?? 65534;
export const isRoot = (sh: Sh) => uidOf(sh) === ROOT_UID;
export const homeOf = (sh: Sh, u = sh.user) => userByName(sh.sys, u)?.home ?? '/';
export const abs = (sh: Sh, p: string) => normPath(p, sh.cwd, homeOf(sh));

// ---------------- file helpers with permission checks ----------------
export function readFile(sh: Sh, p: string): { c: string } | { e: string } {
  const r = lookup(sh.sys, sh.user, p, sh.cwd);
  if (r.err) return { e: `${p}: ${r.err}` };
  if (r.node!.t === 'd') return { e: `${p}: Is a directory` };
  if (!can(sh.sys, sh.user, r.node!, 'r')) return { e: `${p}: Permission denied` };
  return { c: r.node!.c ?? '' };
}
export function writeFile(sh: Sh, p: string, content: string, append = false, mode?: number): string | null {
  const r = lookup(sh.sys, sh.user, p, sh.cwd);
  if (r.node) {
    if (r.node.t === 'd') return `${p}: Is a directory`;
    if (!can(sh.sys, sh.user, r.node, 'w')) return `${p}: Permission denied`;
    r.node.c = append ? (r.node.c ?? '') + content : content;
    r.node.m = sh.sys.clock;
    sh.cli.changed = true;
    return null;
  }
  if (r.err !== 'No such file or directory') return `${p}: ${r.err}`;
  const d = lookup(sh.sys, sh.user, dirname(r.path), '/');
  if (!d.node) return `${p}: No such file or directory`;
  if (d.node.t !== 'd') return `${p}: Not a directory`;
  if (!canModifyEntry(sh.sys, sh.user, d.node)) return `${p}: Permission denied`;
  const u = userByName(sh.sys, sh.user)!;
  const um = umaskOf(sh);
  sh.sys.fs[r.path] = { t: 'f', mode: mode ?? 0o666 & ~um, uid: u.uid, gid: d.node.mode & 0o2000 ? d.node.gid : u.gid, c: content, m: sh.sys.clock };
  sh.cli.changed = true;
  return null;
}
export const umaskOf = (sh: Sh) => parseInt(sh.vars.__umask ?? (isRoot(sh) ? '022' : '002'), 8);

// ---------------- expansion ----------------
function subst(sh: Sh, cmd: string): string {
  const r = runScript(sh, cmd, '');
  return r.out.replace(/\n+$/, '');
}
function varValue(sh: Sh, name: string): string {
  if (name === '?') return String(sh.vars['?'] ?? '0');
  if (name === '#') return String(sh.args.length);
  if (name === '@' || name === '*') return sh.args.join(' ');
  if (/^\d$/.test(name)) return name === '0' ? sh.vars['0'] ?? 'bash' : sh.args[Number(name) - 1] ?? '';
  if (name === 'USER' || name === 'LOGNAME') return sh.vars[name] ?? sh.user;
  if (name === 'HOME') return sh.vars.HOME ?? homeOf(sh);
  if (name === 'PWD') return sh.cwd;
  if (name === 'HOSTNAME') return sh.cli.dev.hostname;
  if (name === 'UID') return String(uidOf(sh));
  if (name === 'SHELL') return '/bin/bash';
  if (name === 'PATH') return sh.vars.PATH ?? '/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin';
  if (name === 'RANDOM') return String((sh.sys.clock / 1000) % 32768 | 0);
  return sh.vars[name] ?? '';
}

type Seg = { s: string; q: boolean };
function expandSegs(sh: Sh, raw: string): Seg[] {
  const segs: Seg[] = [];
  const push = (s: string, q: boolean) => s && segs.push({ s, q });
  let i = 0;
  let buf = '';
  const flush = () => {
    push(buf, false);
    buf = '';
  };
  if (raw === '~' || raw.startsWith('~/')) {
    buf = homeOf(sh);
    i = 1;
  }
  const dollar = (inQ: boolean): string | null => {
    // at raw[i] === '$'
    const nx = raw[i + 1];
    if (nx === '(') {
      if (raw[i + 2] === '(') {
        const end = raw.indexOf('))', i);
        const expr = raw.slice(i + 3, end);
        i = end + 2;
        return String(arith(sh, expr));
      }
      let depth = 0;
      let j = i + 1;
      for (; j < raw.length; j++) {
        if (raw[j] === '(') depth++;
        else if (raw[j] === ')' && --depth === 0) break;
      }
      const inner = raw.slice(i + 2, j);
      i = j + 1;
      return subst(sh, inner);
    }
    if (nx === '{') {
      const j = raw.indexOf('}', i);
      const body = raw.slice(i + 2, j);
      i = j + 1;
      const m = body.match(/^#(\w+)$/);
      if (m) return String(varValue(sh, m[1]).length);
      const d = body.match(/^(\w+):-(.*)$/);
      if (d) return varValue(sh, d[1]) || d[2];
      return varValue(sh, body);
    }
    const m = raw.slice(i + 1).match(/^([A-Za-z_]\w*|[0-9?#@*$])/);
    if (!m) {
      i++;
      return '$';
    }
    i += 1 + m[1].length;
    void inQ;
    return varValue(sh, m[1]);
  };
  while (i < raw.length) {
    const c = raw[i];
    if (c === "'") {
      flush();
      const j = raw.indexOf("'", i + 1);
      push(raw.slice(i + 1, j), true);
      if (j === i + 1) segs.push({ s: '', q: true });
      i = j + 1;
      continue;
    }
    if (c === '"') {
      flush();
      let s = '';
      i++;
      while (i < raw.length && raw[i] !== '"') {
        if (raw[i] === '\\' && '"\\$`'.includes(raw[i + 1])) {
          s += raw[i + 1];
          i += 2;
        } else if (raw[i] === '$') s += dollar(true);
        else s += raw[i++];
      }
      i++;
      segs.push({ s, q: true });
      continue;
    }
    if (c === '\\') {
      flush();
      push(raw[i + 1] ?? '', true);
      i += 2;
      continue;
    }
    if (c === '$') {
      flush();
      push(dollar(false) ?? '', false);
      continue;
    }
    buf += c;
    i++;
  }
  flush();
  return segs;
}

export function globToRe(g: string) {
  return new RegExp('^' + g.replace(/[.+^${}()|\\]/g, '\\$&').replace(/\*/g, '[^/]*').replace(/\?/g, '[^/]').replace(/\[!/g, '[^') + '$');
}
function globExpand(sh: Sh, pat: string): string[] {
  const absPat = pat.startsWith('/');
  const parts = pat.split('/').filter((x, i) => x || i === 0);
  let bases = [absPat ? '/' : sh.cwd];
  let rel = [''];
  const segs = absPat ? parts.slice(1) : parts;
  for (let k = 0; k < segs.length; k++) {
    const seg = segs[k];
    const nb: string[] = [];
    const nr: string[] = [];
    bases.forEach((b, idx) => {
      if (!/[*?[]/.test(seg)) {
        nb.push(normPath(seg, b));
        nr.push(rel[idx] ? `${rel[idx]}/${seg}` : seg);
        return;
      }
      const d = lookup(sh.sys, sh.user, b, '/');
      if (!d.node || d.node.t !== 'd' || !can(sh.sys, sh.user, d.node, 'r')) return;
      const re = globToRe(seg);
      for (const ch of children(sh.sys, d.path)) if (re.test(ch) && (!ch.startsWith('.') || seg.startsWith('.'))) {
        nb.push(normPath(ch, d.path));
        nr.push(rel[idx] ? `${rel[idx]}/${ch}` : ch);
      }
    });
    bases = nb;
    rel = nr;
  }
  const found = bases.filter((b) => sh.sys.fs[b]);
  if (!found.length) return [pat];
  return (absPat ? found : rel.filter((_, i) => sh.sys.fs[bases[i]])).sort();
}

export function expandWords(sh: Sh, raws: string[]): string[] {
  const out: string[] = [];
  for (const raw of raws) {
    const segs = expandSegs(sh, raw);
    // field splitting on unquoted expansion results
    let fields: { s: string; q: boolean }[][] = [[]];
    for (const sg of segs) {
      if (!sg.q && /\s/.test(sg.s) && raw.includes('$')) {
        const parts = sg.s.split(/\s+/);
        parts.forEach((pt, k) => {
          if (k > 0) fields.push([]);
          if (pt) fields[fields.length - 1].push({ s: pt, q: false });
        });
      } else fields[fields.length - 1].push(sg);
    }
    fields = fields.filter((f) => f.length);
    for (const f of fields) {
      const s = f.map((x) => x.s).join('');
      const globby = f.some((x) => !x.q && (/[*?]/.test(x.s) || /\[[^\]]+\]/.test(x.s)));
      if (globby) out.push(...globExpand(sh, s));
      else if (s || f.some((x) => x.q)) out.push(s);
    }
  }
  return out;
}

function arith(sh: Sh, expr: string): number {
  const e = expr.replace(/\$?([A-Za-z_]\w*)/g, (_, v) => String(Number(varValue(sh, v)) || 0));
  if (!/^[\d\s+\-*/%()<>=!&|]+$/.test(e)) return 0;
  try {
    return Math.trunc(Number(Function(`"use strict";return (${e})`)())) || 0;
  } catch {
    return 0;
  }
}

// ---------------- execution ----------------
const MAX_STEPS = 5000;

export function runScript(sh: Sh, src: string, stdin: string): Out {
  let ast: List;
  try {
    ast = parse(src);
  } catch (e) {
    if (e instanceof ParseError) return fail(`bash: ${e.message}`, 2);
    throw e;
  }
  return runList(sh, ast, stdin);
}

function runList(sh: Sh, l: List, stdin: string): Out {
  let out = '';
  let err = '';
  let code = 0;
  for (const ao of l) {
    if (sh.exited !== undefined) break;
    let r = runPipeline(sh, ao.first, stdin);
    out += r.out;
    err += r.err;
    code = r.code;
    for (const x of ao.rest) {
      if (sh.exited !== undefined) break;
      if ((x.op === '&&' && code !== 0) || (x.op === '||' && code === 0)) continue;
      r = runPipeline(sh, x.p, stdin);
      out += r.out;
      err += r.err;
      code = r.code;
    }
    sh.vars['?'] = String(code);
  }
  return { out, err, code };
}

function runPipeline(sh: Sh, p: { neg: boolean; cmds: Cmd[] }, stdin: string): Out {
  let input = stdin;
  let err = '';
  let last: Out = ok();
  p.cmds.forEach((c, i) => {
    last = runCmd(sh, c, input, i < p.cmds.length - 1);
    err += last.err;
    input = last.out;
  });
  const code = p.neg ? (last.code === 0 ? 1 : 0) : last.code;
  return { out: last.out, err, code };
}

function applyRedirs(sh: Sh, rd: Redir[], r: Out): Out {
  // bash semantics: redirections are processed left to right as fd assignments ("> f 2>&1" sends both to f,
  // "2>&1 > f" sends only stdout to f).
  type Dest = { kind: 'out' | 'err'; path?: undefined } | { kind: 'file'; path: string; append: boolean };
  const dest: Record<1 | 2, Dest> = { 1: { kind: 'out' }, 2: { kind: 'err' } };
  const opened: { path: string; append: boolean }[] = [];
  let err0 = '';
  for (const x of rd) {
    if (x.op === '<' || x.fd === 0) continue;
    if (x.op === '>&') {
      dest[x.fd] = dest[x.target === '1' ? 1 : 2];
      continue;
    }
    const path = expandWords(sh, [x.target])[0] ?? '';
    let ok2 = true;
    if (path !== '/dev/null' && !opened.some((o) => o.path === path)) {
      opened.push({ path, append: x.op === '>>' });
      const e = writeFile(sh, path, '', x.op === '>>');
      if (e) {
        err0 += `bash: ${e}\n`;
        ok2 = false;
      }
    }
    dest[x.fd] = { kind: 'file', path: ok2 ? path : '/dev/null', append: x.op === '>>' };
  }
  let out = '';
  let err = err0;
  for (const fd of [1, 2] as const) {
    const data = fd === 1 ? r.out : r.err;
    if (!data) continue;
    const d = dest[fd];
    if (d.kind === 'out') out += data;
    else if (d.kind === 'err') err += data;
    else if (d.path !== '/dev/null') {
      const e = writeFile(sh, d.path!, data, true);
      if (e) err += `bash: ${e}\n`;
    }
  }
  return { out, err, code: r.code };
}

function inputFrom(sh: Sh, rd: Redir[], stdin: string): string | Out {
  const inp = rd.filter((x) => x.op === '<').pop();
  if (!inp) return stdin;
  const f = readFile(sh, expandWords(sh, [inp.target])[0] ?? '');
  return 'e' in f ? fail(`bash: ${f.e}`) : f.c;
}

function runCmd(sh: Sh, c: Cmd, stdin: string, piped: boolean): Out {
  if (++sh.steps > MAX_STEPS) return fail('bash: simulator limit reached (possible infinite loop)', 1);
  const inp = inputFrom(sh, c.redirs, stdin);
  if (typeof inp !== 'string') return inp;
  let r: Out;
  if (c.k === 'if') {
    r = ok();
    let done = false;
    for (const b of c.branches) {
      const cr = runList(sh, b.cond, inp);
      r = { out: r.out + cr.out, err: r.err + cr.err, code: 0 };
      if (cr.code === 0) {
        const br = runList(sh, b.body, inp);
        r = { out: r.out + br.out, err: r.err + br.err, code: br.code };
        done = true;
        break;
      }
    }
    if (!done && c.else) {
      const er = runList(sh, c.else, inp);
      r = { out: r.out + er.out, err: r.err + er.err, code: er.code };
    }
  } else if (c.k === 'for') {
    const items = c.items ? expandWords(sh, c.items) : sh.args;
    r = ok();
    for (const it of items) {
      sh.vars[c.name] = it;
      const br = runList(sh, c.body, inp);
      r = { out: r.out + br.out, err: r.err + br.err, code: br.code };
      if (sh.exited !== undefined || sh.steps > MAX_STEPS) break;
    }
  } else if (c.k === 'while') {
    r = ok();
    const lines = inp.split('\n');
    if (inp.endsWith('\n')) lines.pop();
    sh.vars.__stdin = JSON.stringify(lines);
    for (let n = 0; n < 2000; n++) {
      const cr = runList(sh, c.cond, '');
      r = { out: r.out + cr.out, err: r.err + cr.err, code: 0 };
      if ((cr.code === 0) === c.until) break;
      const br = runList(sh, c.body, '');
      r = { out: r.out + br.out, err: r.err + br.err, code: br.code };
      if (sh.exited !== undefined || sh.steps > MAX_STEPS) break;
    }
    delete sh.vars.__stdin;
  } else {
    // assignments only?
    const words = c.words;
    let k = 0;
    const assigns: [string, string][] = [];
    while (k < words.length && /^[A-Za-z_]\w*=/.test(words[k])) {
      const eq = words[k].indexOf('=');
      assigns.push([words[k].slice(0, eq), expandWords(sh, [words[k].slice(eq + 1) || "''"])[0] ?? '']);
      k++;
    }
    if (k === words.length) {
      for (const [n, v] of assigns) sh.vars[n] = v;
      r = ok();
    } else {
      const argv = expandWords(sh, words.slice(k));
      const saved = assigns.map(([n]) => [n, sh.vars[n]] as const);
      for (const [n, v] of assigns) sh.vars[n] = v;
      r = argv.length ? dispatch(sh, argv, inp, piped) : ok();
      for (const [n, v] of saved) if (v === undefined) delete sh.vars[n];
      else sh.vars[n] = v;
    }
  }
  return applyRedirs(sh, c.redirs, r);
}

// ---------------- builtins ----------------
function testExpr(sh: Sh, a: string[]): boolean {
  if (!a.length) return false;
  if (a[0] === '!') return !testExpr(sh, a.slice(1));
  const ai = a.indexOf('-a');
  if (ai > 0) return testExpr(sh, a.slice(0, ai)) && testExpr(sh, a.slice(ai + 1));
  const oi = a.indexOf('-o');
  if (oi > 0) return testExpr(sh, a.slice(0, oi)) || testExpr(sh, a.slice(oi + 1));
  if (a.length === 1) return a[0] !== '';
  if (a.length === 2) {
    const [op, x] = a;
    const n = lookup(sh.sys, sh.user, x, sh.cwd).node;
    switch (op) {
      case '-z': return x === '';
      case '-n': return x !== '';
      case '-e': return !!n;
      case '-f': return n?.t === 'f';
      case '-d': return n?.t === 'd';
      case '-L': case '-h': return lookup(sh.sys, sh.user, x, sh.cwd, false).node?.t === 'l';
      case '-s': return !!n && (n.c ?? '').length > 0;
      case '-r': return !!n && can(sh.sys, sh.user, n, 'r');
      case '-w': return !!n && can(sh.sys, sh.user, n, 'w');
      case '-x': return !!n && can(sh.sys, sh.user, n, 'x');
    }
    return false;
  }
  const [x, op, y] = a;
  switch (op) {
    case '=': case '==': return x === y;
    case '!=': return x !== y;
    case '-eq': return Number(x) === Number(y);
    case '-ne': return Number(x) !== Number(y);
    case '-lt': return Number(x) < Number(y);
    case '-le': return Number(x) <= Number(y);
    case '-gt': return Number(x) > Number(y);
    case '-ge': return Number(x) >= Number(y);
  }
  return false;
}

const BUILTINS: Record<string, (sh: Sh, a: string[], stdin: string) => Out> = {
  ':': () => ok(),
  true: () => ok(),
  false: () => fail('', 1),
  echo: (_sh, a) => {
    let nl = true;
    let esc = false;
    while (a[0] && /^-[neE]+$/.test(a[0])) {
      if (a[0].includes('n')) nl = false;
      if (a[0].includes('e')) esc = true;
      a = a.slice(1);
    }
    let s = a.join(' ');
    if (esc) s = s.replace(/\\n/g, '\n').replace(/\\t/g, '\t');
    return ok(s + (nl ? '\n' : ''));
  },
  printf: (_sh, a) => {
    if (!a.length) return fail('printf: usage: printf format [arguments]', 2);
    let k = 1;
    const fmt = a[0].replace(/\\n/g, '\n').replace(/\\t/g, '\t');
    let out = '';
    do {
      out += fmt.replace(/%(-?\d*)([sd%])/g, (_m, w, t) => {
        if (t === '%') return '%';
        const v = a[k++] ?? '';
        const s = t === 'd' ? String(parseInt(v) || 0) : v;
        const n = Number(w);
        return n ? (n < 0 ? s.padEnd(-n) : s.padStart(n)) : s;
      });
    } while (k < a.length && /%[sd]/.test(fmt));
    return ok(out);
  },
  test: (sh, a) => (testExpr(sh, a) ? ok() : fail('', 1)),
  '[': (sh, a) => (a[a.length - 1] !== ']' ? fail("bash: [: missing `]'", 2) : testExpr(sh, a.slice(0, -1)) ? ok() : fail('', 1)),
  '[[': (sh, a) => (testExpr(sh, a.filter((x) => x !== ']]')) ? ok() : fail('', 1)),
  cd: (sh, a) => {
    const target = a[0] === '-' ? sh.vars.OLDPWD ?? sh.cwd : a[0] ?? homeOf(sh);
    const r = lookup(sh.sys, sh.user, target, sh.cwd);
    if (r.err) return fail(`bash: cd: ${target}: ${r.err}`);
    if (r.node!.t !== 'd') return fail(`bash: cd: ${target}: Not a directory`);
    if (!can(sh.sys, sh.user, r.node!, 'x')) return fail(`bash: cd: ${target}: Permission denied`);
    sh.vars.OLDPWD = sh.cwd;
    sh.cwd = r.path;
    return ok(a[0] === '-' ? r.path + '\n' : '');
  },
  pwd: (sh) => ok(sh.cwd + '\n'),
  export: (sh, a) => {
    for (const x of a) {
      const eq = x.indexOf('=');
      if (eq > 0) sh.vars[x.slice(0, eq)] = x.slice(eq + 1);
    }
    return ok();
  },
  unset: (sh, a) => {
    for (const x of a) delete sh.vars[x];
    return ok();
  },
  read: (sh, a) => {
    const names = a.filter((x) => !x.startsWith('-'));
    const lines: string[] = JSON.parse(sh.vars.__stdin ?? '[]');
    if (!lines.length) return fail('', 1);
    const line = lines.shift()!;
    sh.vars.__stdin = JSON.stringify(lines);
    const parts = line.trim().split(/\s+/);
    names.forEach((n, i) => (sh.vars[n] = i === names.length - 1 ? parts.slice(i).join(' ') : parts[i] ?? ''));
    if (!names.length) sh.vars.REPLY = line;
    return ok();
  },
  exit: (sh, a) => {
    sh.exited = Number(a[0] ?? sh.vars['?'] ?? 0) || 0;
    return { out: '', err: '', code: sh.exited };
  },
  return: (sh, a) => {
    sh.exited = Number(a[0] ?? 0) || 0;
    return { out: '', err: '', code: sh.exited };
  },
  shift: (sh) => {
    sh.args = sh.args.slice(1);
    return ok();
  },
  umask: (sh, a) => {
    if (!a[0]) return ok(umaskOf(sh).toString(8).padStart(4, '0') + '\n');
    if (!/^[0-7]{3,4}$/.test(a[0])) return fail(`bash: umask: ${a[0]}: octal number out of range`);
    sh.vars.__umask = a[0].slice(-3);
    return ok();
  },
  source: (sh, a) => runFile(sh, a[0], a.slice(1), '', true),
  '.': (sh, a) => runFile(sh, a[0], a.slice(1), '', true),
  bash: (sh, a, stdin) => {
    if (a[0] === '-c') return runScript(sh, a[1] ?? '', stdin);
    if (a[0] === '-n') {
      const f = readFile(sh, a[1] ?? '');
      if ('e' in f) return fail(`bash: ${f.e}`);
      try {
        parse(f.c);
        return ok();
      } catch (e) {
        return fail(`${a[1]}: ${(e as Error).message}`, 2);
      }
    }
    if (!a[0]) return ok('(simulator: interactive sub-shells are not simulated – run a script with bash FILE)\n');
    return runFile(sh, a[0], a.slice(1), stdin, false, true);
  },
  sh: (sh, a, stdin) => BUILTINS.bash(sh, a, stdin),
  type: (_sh, a) => ok(a.map((x) => (BUILTINS[x] ? `${x} is a shell builtin` : COMMANDS[x] ? `${x} is /usr/bin/${x}` : `bash: type: ${x}: not found`)).join('\n') + '\n'),
  history: (sh) => ok((JSON.parse(sh.vars.__hist ?? '[]') as string[]).map((h, i) => `${String(i + 1).padStart(5)}  ${h}`).join('\n') + '\n'),
  alias: () => ok("alias ll='ls -alF'\n"),
};

/** Run a script file (path relative to cwd). viaInterpreter: "bash file" only needs read permission. */
export function runFile(sh: Sh, path: string, args: string[], stdin: string, sameShell: boolean, viaInterpreter = false): Out {
  if (!path) return fail('bash: filename argument required', 2);
  const r = lookup(sh.sys, sh.user, path, sh.cwd);
  if (r.err) return fail(`bash: ${path}: ${r.err}`, 127);
  if (r.node!.t === 'd') return fail(`bash: ${path}: Is a directory`, 126);
  if (!viaInterpreter && !sameShell && !can(sh.sys, sh.user, r.node!, 'x')) return fail(`bash: ${path}: Permission denied`, 126);
  if (!can(sh.sys, sh.user, r.node!, 'r')) return fail(`bash: ${path}: Permission denied`, 126);
  if (sh.depth > 8) return fail('bash: maximum script nesting reached', 1);
  const child: Sh = sameShell ? sh : { ...sh, vars: { ...sh.vars, '0': path }, args, depth: sh.depth + 1, exited: undefined };
  const out = runScript(child, r.node!.c ?? '', stdin);
  if (!sameShell) {
    sh.steps = child.steps;
    return { ...out, code: child.exited ?? out.code };
  }
  return out;
}

// ---------------- sudo / su ----------------
function sudo(sh: Sh, a: string[], stdin: string): Out {
  let runAs = 'root';
  while (a[0]?.startsWith('-')) {
    const f = a.shift()!;
    if (f === '-u') runAs = a.shift() ?? 'root';
    else if (f === '-l') {
      // sudo -l [-U user]: listing another user's rights requires root (or sudo ALL)
      const ui = a.indexOf('-U');
      const who = ui >= 0 ? a[ui + 1] ?? '' : sh.user;
      if (ui >= 0) {
        if (!userByName(sh.sys, who)) return fail(`sudo: unknown user ${who}`);
        const me = sudoRights(sh.sys, sh.user);
        if (sh.user !== 'root' && !me.all) return fail(`Sorry, user ${sh.user} may not run sudo -l -U on ${sh.cli.dev.hostname}.`);
      }
      const r = sudoRights(sh.sys, who);
      if (!r.all && !r.cmds.length) return ui >= 0 ? ok(`User ${who} is not allowed to run sudo on ${sh.cli.dev.hostname}.\n`) : fail(`Sorry, user ${sh.user} may not run sudo on ${sh.cli.dev.hostname}.`);
      return ok(`User ${who} may run the following commands on ${sh.cli.dev.hostname}:\n${r.all ? `    (ALL : ALL) ${r.nopasswd ? 'NOPASSWD: ' : ''}ALL\n` : ''}${r.cmds.map((c) => `    (root) ${r.nopasswd ? 'NOPASSWD: ' : ''}${c}\n`).join('')}`);
    } else if (f === '-i' || f === '-s') a.unshift(f === '-i' ? '__login' : '__shell');
    else if (f === '-k' || f === '-v') return ok();
  }
  if (!a.length) return fail('usage: sudo [-u user] [-l] [-i] command');
  const me = sh.user;
  const parsed = sudoRules(sh.sys);
  if (parsed.errors.length && !isRoot(sh)) return fail(`sudo: >>> ${parsed.errors[0]} <<<\nsudo: no valid sudoers sources found, quitting\nsudo: error initializing audit plugin sudoers_audit`);
  if (isRoot(sh)) return dispatch({ ...sh, user: runAs }, a, stdin, false, true);
  const rights = sudoRights(sh.sys, me);
  const cmdPath = a[0].startsWith('/') ? a[0] : `/usr/bin/${a[0] === '__login' || a[0] === '__shell' ? 'bash' : a[0]}`;
  const full = [cmdPath, ...a.slice(1)].join(' ');
  const allowed = rights.all || rights.cmds.some((c) => c === cmdPath || c === full || (c.endsWith('*') && full.startsWith(c.slice(0, -1))) || c === cmdPath.replace('/usr/bin/', '/bin/') || c.replace('/usr/bin/', '/bin/') === cmdPath);
  const u = userByName(sh.sys, me);
  if (!u) return fail('sudo: unknown user');
  if (!allowed) {
    log(sh.sys, 'sudo', `${me} : command not allowed ; TTY=pts/0 ; PWD=${sh.cwd} ; USER=${runAs} ; COMMAND=${full}`, 3, 'auth');
    sh.cli.changed = true;
    if (!rights.all && !rights.cmds.length) return fail(`${me} is not in the sudoers file.  This incident has been reported to the administrator.`);
    return fail(`Sorry, user ${me} is not allowed to execute '${full}' as ${runAs} on ${sh.cli.dev.hostname}.`);
  }
  if (u.pw === 'locked' && !rights.nopasswd) return fail('sudo: a password is required (account password is locked)');
  log(sh.sys, 'sudo', `${me} : TTY=pts/0 ; PWD=${sh.cwd} ; USER=${runAs} ; COMMAND=${full}`, 5, 'auth');
  sh.cli.changed = true;
  if (a[0] === '__login' || a[0] === '__shell') return switchUser(sh, runAs, a[0] === '__login');
  if (a[0] === 'su') return switchUser(sh, a[1] && a[1] !== '-' ? a[1] : a[2] ?? 'root', a.includes('-'));
  const r = dispatch({ ...sh, user: runAs }, a, stdin, false, true);
  return r;
}

export function switchUser(sh: Sh, target: string, login: boolean): Out {
  const t = userByName(sh.sys, target);
  if (!t) return fail(`su: user ${target} does not exist or the user entry does not contain all the required fields`);
  if (t.shell.endsWith('nologin') || t.shell.endsWith('false')) return fail('This account is currently not available.');
  const s = sh.cli.session;
  s.userStack = [...(s.userStack ?? []), { user: s.user ?? 'student', cwd: s.cwd ?? '/' }];
  s.user = target;
  if (login) s.cwd = t.home;
  sh.user = target;
  sh.cwd = s.cwd!;
  return ok();
}

function su(sh: Sh, a: string[]): Out {
  const login = a.includes('-') || a.includes('-l');
  const target = a.filter((x) => !x.startsWith('-'))[0] ?? 'root';
  const t = userByName(sh.sys, target);
  if (!t) return fail(`su: user ${target} does not exist`);
  if (!isRoot(sh)) {
    if (t.pw !== 'set') {
      log(sh.sys, 'su', `FAILED SU (to ${target}) ${sh.user} on pts/0`, 4, 'auth');
      sh.cli.changed = true;
      return fail('Password: \nsu: Authentication failure');
    }
  }
  log(sh.sys, 'su', `(to ${target}) ${sh.user} on pts/0`, 5, 'auth');
  sh.cli.changed = true;
  return switchUser(sh, target, login);
}

// ---------------- dispatch ----------------
export type Fallback = (sh: Sh, argv: string[], stdin: string) => Out | undefined;
let fallback: Fallback = () => undefined;
export function setFallback(f: Fallback) {
  fallback = f;
}

function dispatch(sh: Sh, argv: string[], stdin: string, piped: boolean, viaSudo = false): Out {
  const [cmd, ...a] = argv;
  void piped;
  if (cmd === 'sudo') return sudo(sh, a, stdin);
  if (cmd === 'su') return su(sh, a);
  if (cmd === 'exit' && sh.depth === 0 && (sh.cli.session.userStack?.length ?? 0) > 0) {
    const s = sh.cli.session;
    const prev = s.userStack!.pop()!;
    s.user = prev.user;
    s.cwd = prev.cwd;
    sh.user = prev.user;
    sh.cwd = prev.cwd;
    return ok('logout\n');
  }
  if (BUILTINS[cmd]) return BUILTINS[cmd](sh, a, stdin);
  if (cmd.includes('/')) return runFile(sh, cmd, a, stdin, false);
  const fn = COMMANDS[cmd];
  if (fn) {
    const r = fn(sh, a, stdin);
    return typeof r === 'string' ? ok(r) : r;
  }
  const fb = fallback(viaSudo || isRoot(sh) ? { ...sh, user: 'root' } : sh, argv, stdin);
  if (fb) return fb;
  // user scripts in /usr/local/bin
  const local = `/usr/local/bin/${cmd}`;
  if (sh.sys.fs[local]) return runFile(sh, local, a, stdin, false);
  return fail(`${cmd}: command not found`, 127);
}

/** Entry point from the terminal. Returns the text to print. */
export function runLinuxShell(cli: CliCtx, line: string): string {
  const sys = sysOf(cli.dev);
  const s = cli.session;
  s.user ??= sys.users.find((u) => u.uid >= 1000 && u.uid < 60000)?.name ?? 'root';
  s.cwd ??= userByName(sys, s.user)?.home ?? '/';
  if (!sys.fs[s.cwd]) s.cwd = '/';
  const hist: string[] = [...((s.env?.__hist && JSON.parse(s.env.__hist)) || []), line].slice(-200);
  const sh: Sh = { cli, sys, user: s.user, cwd: s.cwd, vars: { ...(s.env ?? {}), __hist: JSON.stringify(hist), '?': String(s.lastStatus ?? 0) }, args: [], depth: 0, steps: 0 };
  const r = runScript(sh, line, '');
  // persist shell state
  s.cwd = sh.user === s.user ? sh.cwd : s.cwd;
  s.lastStatus = r.code;
  const keep: Record<string, string> = {};
  for (const [k, v] of Object.entries(sh.vars)) if (!['?', '0', '__stdin'].includes(k) && !/^\d$/.test(k)) keep[k] = v;
  s.env = keep;
  const text = r.out + r.err;
  return text.replace(/\n$/, '');
}

export function promptLinux(cli: { session: { user?: string; cwd?: string } }, hostname: string, sys?: LinuxSys) {
  const user = cli.session.user ?? 'student';
  const home = sys ? userByName(sys, user)?.home : `/home/${user}`;
  const cwd = cli.session.cwd ?? home ?? '/';
  const disp = home && (cwd === home || cwd.startsWith(home + '/')) ? '~' + cwd.slice(home.length) : cwd;
  return `${user}@${hostname}:${disp}${user === 'root' ? '#' : '$'}`;
}

export { basename, gidsOf };
