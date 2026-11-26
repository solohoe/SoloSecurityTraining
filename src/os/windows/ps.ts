// PowerShell-subset interpreter: statements, pipelines of objects, parameters, variables,
// strings with interpolation, hashtables/arrays, script blocks for Where-Object / ForEach-Object,
// foreach / if, comparison operators, and default table/list formatting.
import type { CliCtx } from '../../cli/types';
import type { AdDomain, WinSys } from './model';

export type Val = unknown;
export interface PsObj {
  __t?: string;
  [k: string]: unknown;
}
export interface Ps {
  cli: CliCtx;
  win: WinSys;
  dom?: AdDomain; // domain this host belongs to (if reachable)
  user: string;
  cwd: string;
  vars: Record<string, Val>;
  errors: string[];
  steps: number;
}
export type Cmdlet = (ps: Ps, named: Record<string, Val>, pos: Val[], input: Val[]) => Val[];
export const CMDLETS: Record<string, Cmdlet> = {};
export const ALIASES: Record<string, string> = {
  ls: 'get-childitem', dir: 'get-childitem', gci: 'get-childitem', cd: 'set-location', sl: 'set-location', chdir: 'set-location', pwd: 'get-location', gl: 'get-location',
  cat: 'get-content', type: 'get-content', gc: 'get-content', echo: 'write-output', write: 'write-output', mkdir: 'new-item-dir', md: 'new-item-dir', ni: 'new-item', rm: 'remove-item', del: 'remove-item', erase: 'remove-item', rmdir: 'remove-item', ri: 'remove-item',
  copy: 'copy-item', cp: 'copy-item', move: 'move-item', mv: 'move-item', where: 'where-object', '?': 'where-object', foreach: 'foreach-object', '%': 'foreach-object', select: 'select-object', sort: 'sort-object', group: 'group-object', measure: 'measure-object',
  ft: 'format-table', fl: 'format-list', cls: 'clear-host', clear: 'clear-host', gsv: 'get-service', gps: 'get-process', ps: 'get-process', sls: 'select-string', ipcsv: 'import-csv', epcsv: 'export-csv', gm: 'get-member', h: 'get-history', history: 'get-history', man: 'get-help', help: 'get-help', ac: 'add-content', sc: 'set-content',
};

export class PsError extends Error {}
export const err = (cmd: string, msg: string) => new PsError(`${cmd} : ${msg}`);

// ---------------- tokenizer ----------------
type Tok = { k: 'str'; v: string; dq: boolean } | { k: 'num'; v: number } | { k: 'var'; v: string } | { k: 'param'; v: string; colonVal?: string } | { k: 'op'; v: string } | { k: 'word'; v: string } | { k: 'block'; v: string };

const OPS = ['-eq', '-ne', '-gt', '-ge', '-lt', '-le', '-like', '-notlike', '-match', '-notmatch', '-contains', '-notcontains', '-in', '-notin', '-and', '-or', '-not', '-is', '-replace', '-join', '-split', '-ieq', '-ceq', '-ilike'];
function tokenize(src: string): Tok[] {
  const out: Tok[] = [];
  let i = 0;
  const n = src.length;
  while (i < n) {
    const c = src[i];
    if (c === ' ' || c === '\t' || c === '\r') {
      i++;
      continue;
    }
    if (c === '#') {
      while (i < n && src[i] !== '\n') i++;
      continue;
    }
    if (c === '`' && src[i + 1] === '\n') {
      i += 2;
      continue;
    }
    if (c === '\n' || c === ';') {
      out.push({ k: 'op', v: ';' });
      i++;
      continue;
    }
    if (c === "'") {
      let s = '';
      i++;
      while (i < n) {
        if (src[i] === "'" && src[i + 1] === "'") {
          s += "'";
          i += 2;
          continue;
        }
        if (src[i] === "'") break;
        s += src[i++];
      }
      if (i >= n) throw new PsError('The string is missing the terminator: \'.');
      i++;
      out.push({ k: 'str', v: s, dq: false });
      continue;
    }
    if (c === '"') {
      let s = '';
      i++;
      let depth = 0;
      while (i < n && (src[i] !== '"' || depth > 0)) {
        if (src[i] === '`' && i + 1 < n) {
          const e = src[i + 1];
          s += e === 'n' ? '\n' : e === 't' ? '\t' : '`' + e;
          i += 2;
          continue;
        }
        if (src[i] === '$' && src[i + 1] === '(') depth++;
        else if (src[i] === ')' && depth > 0) depth--;
        s += src[i++];
      }
      if (i >= n) throw new PsError('The string is missing the terminator: ".');
      i++;
      out.push({ k: 'str', v: s, dq: true });
      continue;
    }
    if (c === '{') {
      let depth = 0;
      let j = i;
      for (; j < n; j++) {
        if (src[j] === "'" || src[j] === '"') {
          const q = src[j];
          j++;
          while (j < n && src[j] !== q) j++;
          continue;
        }
        if (src[j] === '{') depth++;
        else if (src[j] === '}' && --depth === 0) break;
      }
      if (j >= n) throw new PsError('Missing closing \'}\' in statement block or type definition.');
      out.push({ k: 'block', v: src.slice(i + 1, j) });
      i = j + 1;
      continue;
    }
    if (c === '@' && (src[i + 1] === '(' || src[i + 1] === '{')) {
      out.push({ k: 'op', v: '@' + src[i + 1] });
      i += 2;
      continue;
    }
    if (c === '$') {
      if (src[i + 1] === '(') {
        out.push({ k: 'op', v: '(' });
        i += 2;
        continue;
      }
      const m = src.slice(i + 1).match(/^(\{[^}]+\}|[A-Za-z_][\w:]*|_|\?|\^)/);
      if (!m) throw new PsError(`Unexpected token '$' in expression or statement.`);
      out.push({ k: 'var', v: m[1].replace(/^\{|\}$/g, '') });
      i += 1 + m[1].length;
      continue;
    }
    if ('|,()=!+.[]}'.includes(c)) {
      if (c === '=' && src[i + 1] === '=') throw new PsError("The '==' operator is not supported in PowerShell – use -eq.");
      if (c === '[') {
        const j = src.indexOf(']', i);
        const inner = src.slice(i + 1, j);
        if (/^[A-Za-z.]+$/.test(inner) && out.length && out[out.length - 1].k !== 'var') {
          i = j + 1; // type cast like [int] – ignored
          continue;
        }
      }
      out.push({ k: 'op', v: c });
      i++;
      continue;
    }
    if (c === '-' && /[A-Za-z]/.test(src[i + 1] ?? '')) {
      const m = src.slice(i).match(/^-[A-Za-z][\w]*(:\S+)?/)!;
      const raw = m[0];
      const name = raw.split(':')[0];
      if (OPS.includes(name.toLowerCase())) out.push({ k: 'op', v: name.toLowerCase() });
      else out.push({ k: 'param', v: name.slice(1), colonVal: raw.includes(':') ? raw.slice(raw.indexOf(':') + 1) : undefined });
      i += raw.length;
      continue;
    }
    if (/[0-9]/.test(c) || (c === '-' && /[0-9]/.test(src[i + 1] ?? '') && (!out.length || out[out.length - 1].k === 'op' || out[out.length - 1].k === 'param'))) {
      const m = src.slice(i).match(/^-?\d+(\.\d+)?(KB|MB|GB)?/i)!;
      const after = src[i + m[0].length];
      if (!after || /[\s|,);}\]]/.test(after)) {
        let v = Number(m[0].replace(/(KB|MB|GB)$/i, ''));
        if (/KB$/i.test(m[0])) v *= 1024;
        if (/MB$/i.test(m[0])) v *= 1048576;
        out.push({ k: 'num', v });
        i += m[0].length;
        continue;
      }
    }
    // bare word (command names, paths, unquoted args)
    let w = '';
    const afterDot = out.length > 0 && out[out.length - 1].k === 'op' && (out[out.length - 1] as any).v === '.';
    while (i < n && !/[\s|;(),{}"']/.test(src[i]) && !(src[i] === '=' && w && !w.includes('=')) && !(afterDot && src[i] === '.')) w += src[i++];
    if (!w) throw new PsError(`Unexpected token '${c}' in expression or statement.`);
    out.push({ k: 'word', v: w });
  }
  return out;
}

// ---------------- parser (to closures) ----------------
type Node =
  | { t: 'pipe'; els: El[] }
  | { t: 'assign'; name: string; rhs: Node }
  | { t: 'foreach'; v: string; src: Expr; body: string }
  | { t: 'if'; cond: Expr; body: string; elifs: { cond: Expr; body: string }[]; els?: string };
type El = { t: 'cmd'; name: string; args: Arg[] } | { t: 'expr'; e: Expr };
type Arg = { param?: string; value?: Expr; switchOnly?: boolean };
type Expr = (ps: Ps) => Val;

export function parse(src: string): Node[] {
  const toks = tokenize(src);
  let p = 0;
  const peek = () => toks[p];
  const isOp = (v: string) => peek()?.k === 'op' && (peek() as any).v === v;
  const stmts: Node[] = [];

  function primary(argMode: boolean): Expr {
    const t = toks[p++];
    if (!t) throw new PsError('Missing expression.');
    let e: Expr;
    if (t.k === 'str') e = t.dq ? (ps) => interpolate(ps, t.v) : () => t.v;
    else if (t.k === 'num') e = () => t.v;
    else if (t.k === 'block') e = () => ({ __block: t.v });
    else if (t.k === 'var') {
      const name = t.v.toLowerCase();
      e = (ps) => (name === 'true' ? true : name === 'false' ? false : name === 'null' ? null : name in ps.vars ? ps.vars[name] : name.startsWith('env:') ? envVar(ps, name.slice(4)) : undefined);
    } else if (t.k === 'op' && t.v === '(') {
      const startP = p;
      let depth = 1;
      while (p < toks.length && depth) {
        const x = toks[p];
        if (x.k === 'op' && x.v === '(') depth++;
        else if (x.k === 'op' && x.v === ')') depth--;
        p++;
      }
      const inner = toks.slice(startP, p - 1);
      const sub = parseToks(inner);
      e = (ps) => {
        const r = runNodes(ps, sub);
        return r.length === 1 ? r[0] : r;
      };
    } else if (t.k === 'op' && t.v === '@(') {
      const startP = p;
      let depth = 1;
      while (p < toks.length && depth) {
        const x = toks[p];
        if (x.k === 'op' && (x.v === '(' || x.v === '@(')) depth++;
        else if (x.k === 'op' && x.v === ')') depth--;
        p++;
      }
      const sub = parseToks(toks.slice(startP, p - 1));
      e = (ps) => runNodes(ps, sub).flatMap((v) => (Array.isArray(v) ? v : [v]));
    } else if (t.k === 'op' && t.v === '@{') {
      // hashtable: key = value ; ...  (we receive tokens until matching block end; @{ … } was tokenized as '@{' then a block? no – '{' after @ consumed)
      const entries: [string, Expr][] = [];
      while (p < toks.length && !(toks[p].k === 'op' && (toks[p] as any).v === '}')) {
        const k = toks[p++];
        if (k.k === 'op' && (k as any).v === ';') continue;
        if (!(k.k === 'word' || k.k === 'str')) throw new PsError('Missing key before \'=\' in hash literal.');
        let key = (k as any).v as string;
        if (key.endsWith('=')) key = key.slice(0, -1);
        else if (toks[p]?.k === 'op' && (toks[p] as any).v === '=') p++;
        entries.push([key, expr(false)]);
      }
      p++;
      e = (ps) => Object.fromEntries(entries.map(([k, v]) => [k, v(ps)]));
    } else if (t.k === 'word') {
      const w = t.v;
      e = () => w;
    } else if (t.k === 'param' && argMode) {
      const w = '-' + t.v;
      e = () => w;
    } else if (t.k === 'op' && (t.v === '!' || t.v === '-not')) {
      const x = primary(argMode);
      e = (ps) => !truthy(x(ps));
    } else if (t.k === 'op' && t.v === '-' ) {
      const x = primary(argMode);
      e = (ps) => -Number(x(ps));
    } else throw new PsError(`Unexpected token '${(t as any).v}' in expression or statement.`);
    // member access / method calls / indexing
    for (;;) {
      if (isOp('.') && toks[p + 1]?.k === 'word') {
        p++;
        const member = (toks[p++] as any).v as string;
        const mm = member.match(/^(\w+)$/);
        if (!mm && member.includes('.')) {
          // tokenizer may glue "Name.Length"
          const parts = member.split('.');
          const base = e;
          e = (ps) => parts.reduce<Val>((acc, m) => getMember(acc, m), base(ps));
          continue;
        }
        if (isOp('(')) {
          p++;
          const args: Expr[] = [];
          while (!isOp(')')) {
            args.push(expr(false));
            if (isOp(',')) p++;
          }
          p++;
          const base = e;
          e = (ps) => callMethod(base(ps), member, args.map((a) => a(ps)));
        } else {
          const base = e;
          e = (ps) => getMember(base(ps), member);
        }
        continue;
      }
      if (isOp('[') ) {
        p++;
        const idx = expr(false);
        if (isOp(']')) p++;
        const base = e;
        e = (ps) => {
          const b = base(ps);
          const i = Number(idx(ps));
          return Array.isArray(b) ? b[i < 0 ? b.length + i : i] : b;
        };
        continue;
      }
      break;
    }
    return e;
  }
  function list(argMode: boolean): Expr {
    const first = primary(argMode);
    if (!isOp(',')) return first;
    const items = [first];
    while (isOp(',')) {
      p++;
      items.push(primary(argMode));
    }
    return (ps) => items.map((x) => x(ps));
  }
  function expr(argMode: boolean): Expr {
    let left = list(argMode);
    while (peek()?.k === 'op' && (OPS.includes((peek() as any).v) || (peek() as any).v === '+')) {
      const op = (toks[p++] as any).v as string;
      if (op === '-not') {
        const r = list(argMode);
        left = (ps) => !truthy(r(ps));
        continue;
      }
      const right = op === '-and' || op === '-or' ? cmpChain(argMode) : list(argMode);
      const l = left;
      left = (ps) => binop(op, l(ps), right(ps));
    }
    return left;
  }
  function cmpChain(argMode: boolean): Expr {
    let left = list(argMode);
    while (peek()?.k === 'op' && OPS.includes((peek() as any).v) && !['-and', '-or'].includes((peek() as any).v)) {
      const op = (toks[p++] as any).v as string;
      const right = list(argMode);
      const l = left;
      left = (ps) => binop(op, l(ps), right(ps));
    }
    return left;
  }
  function element(): El {
    const t = peek();
    if (t?.k === 'word' && !/^[0-9]/.test(t.v) && !t.v.startsWith('.\\') || (t?.k === 'word' && t.v.startsWith('.\\'))) {
      p++;
      const args: Arg[] = [];
      while (p < toks.length && !isOp('|') && !isOp(';')) {
        const a = peek()!;
        if (a.k === 'param') {
          p++;
          if (a.colonVal !== undefined) {
            const cv = a.colonVal;
            args.push({ param: a.v, value: () => (/^\$true$/i.test(cv) ? true : /^\$false$/i.test(cv) ? false : cv) });
            continue;
          }
          const nx = peek();
          if (!nx || (nx.k === 'op' && ['|', ';', ')'].includes(nx.v)) || nx.k === 'param') args.push({ param: a.v, switchOnly: true });
          else args.push({ param: a.v, value: expr(true) });
        } else if (a.k === 'op' && (a.v === ')' || a.v === '}')) break;
        else args.push({ value: expr(true) });
      }
      return { t: 'cmd', name: t.v, args };
    }
    return { t: 'expr', e: expr(false) };
  }
  function pipeline(): Node {
    const els = [element()];
    while (isOp('|')) {
      p++;
      els.push(element());
    }
    return { t: 'pipe', els };
  }
  function statement(): Node {
    const t = peek()!;
    if (t.k === 'var' && toks[p + 1]?.k === 'op' && (toks[p + 1] as any).v === '=') {
      p += 2;
      return { t: 'assign', name: t.v.toLowerCase(), rhs: pipeline() };
    }
    if (t.k === 'word' && t.v.toLowerCase() === 'foreach' && toks[p + 1]?.k === 'op' && (toks[p + 1] as any).v === '(') {
      p += 2;
      const v = toks[p++];
      if (v?.k !== 'var' || toks[p]?.k !== 'word' || (toks[p] as any).v.toLowerCase() !== 'in') throw new PsError("Missing 'in' after variable in foreach loop.");
      p++;
      const start = p;
      let depth = 1;
      while (p < toks.length && depth) {
        const x = toks[p];
        if (x.k === 'op' && x.v === '(') depth++;
        else if (x.k === 'op' && x.v === ')') depth--;
        p++;
      }
      const sub = parseToks(toks.slice(start, p - 1));
      const b = toks[p++];
      if (b?.k !== 'block') throw new PsError('Missing statement body in foreach loop.');
      return { t: 'foreach', v: v.v.toLowerCase(), src: (ps) => runNodes(ps, sub), body: b.v };
    }
    if (t.k === 'word' && t.v.toLowerCase() === 'if' && toks[p + 1]?.k === 'op' && (toks[p + 1] as any).v === '(') {
      const readCond = () => {
        p += 2;
        const start = p;
        let depth = 1;
        while (p < toks.length && depth) {
          const x = toks[p];
          if (x.k === 'op' && x.v === '(') depth++;
          else if (x.k === 'op' && x.v === ')') depth--;
          p++;
        }
        const sub = parseToks(toks.slice(start, p - 1));
        return (ps: Ps) => {
          const r = runNodes(ps, sub);
          return r.length === 1 ? r[0] : r.length ? r : false;
        };
      };
      const cond = readCond();
      const b = toks[p++];
      if (b?.k !== 'block') throw new PsError('Missing statement block after if ( condition ).');
      const node: Node = { t: 'if', cond, body: b.v, elifs: [] };
      for (;;) {
        while (isOp(';')) p++;
        const w = peek();
        if (w?.k === 'word' && w.v.toLowerCase() === 'elseif') {
          p--;
          const c = readCond();
          const bb = toks[p++];
          (node as any).elifs.push({ cond: c, body: (bb as any).v });
          continue;
        }
        if (w?.k === 'word' && w.v.toLowerCase() === 'else') {
          p++;
          (node as any).els = (toks[p++] as any).v;
        }
        break;
      }
      return node;
    }
    return pipeline();
  }
  function parseToks(ts: Tok[]): Node[] {
    const saved = { toks: toks.slice(), p };
    toks.length = 0;
    toks.push(...ts);
    p = 0;
    const out: Node[] = [];
    while (p < toks.length) {
      if (isOp(';')) {
        p++;
        continue;
      }
      out.push(statement());
    }
    toks.length = 0;
    toks.push(...saved.toks);
    p = saved.p;
    return out;
  }
  while (p < toks.length) {
    if (isOp(';')) {
      p++;
      continue;
    }
    stmts.push(statement());
    if (p < toks.length && !isOp(';')) {
      const x = peek()!;
      throw new PsError(`Unexpected token '${(x as any).v}' in expression or statement.`);
    }
  }
  return stmts;
}

// ---------------- evaluation ----------------
export const truthy = (v: Val) => (Array.isArray(v) ? v.length > 0 : v !== null && v !== undefined && v !== false && v !== '' && v !== 0);
function envVar(ps: Ps, n: string) {
  const k = n.toLowerCase();
  if (k === 'computername') return ps.win.hostname;
  if (k === 'username') return ps.user.replace(/^.*\\/, '');
  if (k === 'userdomain') return ps.user.includes('\\') ? ps.user.split('\\')[0] : ps.win.hostname;
  if (k === 'userprofile') return `C:\\Users\\${ps.user.replace(/^.*\\/, '')}`;
  return undefined;
}
export function getMember(o: Val, m: string): Val {
  if (Array.isArray(o)) {
    if (/^(count|length)$/i.test(m)) return o.length;
    return o.map((x) => getMember(x, m));
  }
  if (typeof o === 'string' && /^length$/i.test(m)) return o.length;
  if (o && typeof o === 'object') {
    const k = Object.keys(o).find((x) => x.toLowerCase() === m.toLowerCase());
    return k ? (o as any)[k] : /^(count|length)$/i.test(m) ? 1 : undefined;
  }
  if (o !== undefined && o !== null && /^count$/i.test(m)) return 1;
  return undefined;
}
function callMethod(o: Val, m: string, a: Val[]): Val {
  const k = m.toLowerCase();
  if (typeof o === 'string') {
    if (k === 'toupper') return o.toUpperCase();
    if (k === 'tolower') return o.toLowerCase();
    if (k === 'trim') return o.trim();
    if (k === 'split') return o.split(String(a[0] ?? ' '));
    if (k === 'replace') return o.split(String(a[0])).join(String(a[1] ?? ''));
    if (k === 'contains') return o.toLowerCase().includes(String(a[0]).toLowerCase());
    if (k === 'startswith') return o.toLowerCase().startsWith(String(a[0]).toLowerCase());
    if (k === 'substring') return o.substring(Number(a[0]), a[1] !== undefined ? Number(a[0]) + Number(a[1]) : undefined);
  }
  if (o && typeof o === 'object' && (o as PsObj).__t === 'DateTime' && k === 'adddays') return { __t: 'DateTime', days: Number((o as any).days) + Number(a[0]) };
  throw new PsError(`Method invocation failed because [${typeof o === 'object' ? (o as PsObj)?.__t ?? 'Object' : typeof o}] does not contain a method named '${m}'.`);
}
const wild = (p: string) => new RegExp('^' + p.replace(/[.+^${}()|\\]/g, '\\$&').replace(/\*/g, '.*').replace(/\?/g, '.') + '$', 'i');
const num = (v: Val) => (typeof v === 'number' ? v : typeof v === 'boolean' ? Number(v) : v && typeof v === 'object' && (v as PsObj).__t === 'DateTime' ? -Number((v as any).days) : Number(v));
function cmp(a: Val, b: Val): number {
  if (a && typeof a === 'object' && (a as PsObj).__t === 'DateTime') return num(a) - num(b);
  if (typeof a === 'number' || (typeof b === 'number' && !isNaN(Number(a)))) return Number(a) - Number(b);
  return String(a ?? '').toLowerCase().localeCompare(String(b ?? '').toLowerCase());
}
const eq = (a: Val, b: Val) => (typeof a === 'boolean' || typeof b === 'boolean' ? truthy(a) === truthy(b) && (typeof b !== 'string' || String(a).toLowerCase() === b.toLowerCase()) : a === null || b === null ? a === b || (a === undefined && b === null) : cmp(a, b) === 0);
export function binop(op: string, a: Val, b: Val): Val {
  if (Array.isArray(a) && !['-contains', '-notcontains', '-and', '-or', '-join', '+'].includes(op)) return a.filter((x) => truthy(binop(op, x, b)));
  switch (op) {
    case '-eq': case '-ieq': case '-ceq': return eq(a, b);
    case '-ne': return !eq(a, b);
    case '-gt': return cmp(a, b) > 0;
    case '-ge': return cmp(a, b) >= 0;
    case '-lt': return cmp(a, b) < 0;
    case '-le': return cmp(a, b) <= 0;
    case '-like': case '-ilike': return wild(String(b)).test(String(a ?? ''));
    case '-notlike': return !wild(String(b)).test(String(a ?? ''));
    case '-match': return new RegExp(String(b), 'i').test(String(a ?? ''));
    case '-notmatch': return !new RegExp(String(b), 'i').test(String(a ?? ''));
    case '-contains': return (Array.isArray(a) ? a : [a]).some((x) => eq(x, b));
    case '-notcontains': return !(Array.isArray(a) ? a : [a]).some((x) => eq(x, b));
    case '-in': return (Array.isArray(b) ? b : [b]).some((x) => eq(a, x));
    case '-notin': return !(Array.isArray(b) ? b : [b]).some((x) => eq(a, x));
    case '-and': return truthy(a) && truthy(b);
    case '-or': return truthy(a) || truthy(b);
    case '-replace': return String(a).replace(new RegExp(String(Array.isArray(b) ? b[0] : b), 'gi'), Array.isArray(b) ? String(b[1] ?? '') : '');
    case '-join': return (Array.isArray(a) ? a : [a]).join(String(b));
    case '-split': return String(a).split(new RegExp(String(b)));
    case '+': return Array.isArray(a) ? [...a, ...(Array.isArray(b) ? b : [b])] : typeof a === 'number' && typeof b === 'number' ? a + b : String(a ?? '') + String(b ?? '');
  }
  return false;
}
export function interpolate(ps: Ps, s: string): string {
  let out = '';
  let i = 0;
  while (i < s.length) {
    if (s[i] === '`' && s[i + 1]) {
      out += s[i + 1];
      i += 2;
      continue;
    }
    if (s[i] === '$' && s[i + 1] === '(') {
      let depth = 0;
      let j = i + 1;
      for (; j < s.length; j++) {
        if (s[j] === '(') depth++;
        else if (s[j] === ')' && --depth === 0) break;
      }
      const r = runNodes(ps, parse(s.slice(i + 2, j)));
      out += r.map(str).join(' ');
      i = j + 1;
      continue;
    }
    const m = s[i] === '$' ? s.slice(i + 1).match(/^([A-Za-z_][\w:]*|_)/) : null;
    if (m) {
      const name = m[1].toLowerCase();
      const v = name.startsWith('env:') ? envVar(ps, name.slice(4)) : ps.vars[name];
      out += str(v);
      i += 1 + m[1].length;
      continue;
    }
    out += s[i++];
  }
  return out;
}
export const str = (v: Val): string => (v === null || v === undefined ? '' : typeof v === 'boolean' ? (v ? 'True' : 'False') : Array.isArray(v) ? v.map(str).join(' ') : typeof v === 'object' ? ((v as PsObj).__t === 'DateTime' ? dateStr(v as PsObj) : String((v as any).Name ?? (v as any).SamAccountName ?? `@{${Object.entries(v).filter(([k]) => !k.startsWith('__')).map(([k, x]) => `${k}=${str(x)}`).join('; ')}}`)) : String(v));
export const dateStr = (d: PsObj) => {
  const t = new Date(Date.UTC(2026, 10, 2, 8, 0, 0) + Number(d.days ?? 0) * 86400000 + Number(d.ms ?? 0));
  return `${t.getUTCMonth() + 1}/${t.getUTCDate()}/${t.getUTCFullYear()} ${((t.getUTCHours() + 11) % 12) + 1}:${String(t.getUTCMinutes()).padStart(2, '0')}:${String(t.getUTCSeconds()).padStart(2, '0')} ${t.getUTCHours() < 12 ? 'AM' : 'PM'}`;
};

export function runNodes(ps: Ps, nodes: Node[]): Val[] {
  const out: Val[] = [];
  for (const n of nodes) {
    if (++ps.steps > 4000) throw new PsError('Simulator limit reached (possible infinite loop).');
    if (n.t === 'assign') {
      const r = runPipeline(ps, (n.rhs as any).els);
      ps.vars[n.name] = r.length === 1 ? r[0] : r;
      continue;
    }
    if (n.t === 'foreach') {
      const src = n.src(ps);
      for (const it of (Array.isArray(src) ? src : [src]).flat()) {
        ps.vars[n.v] = it;
        out.push(...runNodes(ps, parse(n.body)));
      }
      continue;
    }
    if (n.t === 'if') {
      if (truthy(n.cond(ps))) out.push(...runNodes(ps, parse(n.body)));
      else {
        const e = n.elifs.find((x) => truthy(x.cond(ps)));
        if (e) out.push(...runNodes(ps, parse(e.body)));
        else if (n.els !== undefined) out.push(...runNodes(ps, parse(n.els)));
      }
      continue;
    }
    out.push(...runPipeline(ps, n.els));
  }
  return out;
}

export type External = (ps: Ps, name: string, args: string[], rawLine: string) => Val[] | undefined;
let external: External = () => undefined;
export function setExternal(f: External) {
  external = f;
}

function runPipeline(ps: Ps, els: El[]): Val[] {
  let input: Val[] = [];
  els.forEach((el, idx) => {
    if (el.t === 'expr') {
      const v = el.e(ps);
      input = Array.isArray(v) ? v : v === undefined ? [] : [v];
      return;
    }
    const lname = el.name.toLowerCase();
    const name = ALIASES[lname] ?? lname;
    const fn = CMDLETS[name];
    if (!fn) {
      const rawArgs = el.args.map((a) => (a.param ? `-${a.param}${a.switchOnly ? '' : ' ' + str(a.value?.(ps))}` : str(a.value?.(ps))));
      const ext = external(ps, el.name, rawArgs.flatMap((x) => x.split(' ').filter(Boolean)), [el.name, ...rawArgs].join(' '));
      if (ext === undefined) throw new PsError(`${el.name} : The term '${el.name}' is not recognized as the name of a cmdlet, function, script file, or operable program. Check the spelling of the name, or if a path was included, verify that the path is correct and try again.`);
      input = ext;
      return;
    }
    const named: Record<string, Val> = {};
    const pos: Val[] = [];
    for (const a of el.args) {
      if (a.param) named[a.param.toLowerCase()] = a.switchOnly ? true : a.value!(ps);
      else pos.push(a.value!(ps));
    }
    void idx;
    input = fn(ps, named, pos, input);
  });
  return input;
}

/** Evaluate a script block with $_ bound. */
export function runBlock(ps: Ps, block: Val, item: Val): Val[] {
  const src = (block as any)?.__block;
  if (typeof src !== 'string') throw new PsError('A script block { … } is required.');
  const saved = ps.vars['_'];
  ps.vars['_'] = item;
  ps.vars['psitem'] = item;
  try {
    return runNodes(ps, parse(src));
  } finally {
    ps.vars['_'] = saved;
  }
}

// ---------------- formatting ----------------
export const VIEWS: Record<string, { cols: string[]; list?: boolean }> = {};
export function formatOut(vals: Val[], forceList = false, cols?: string[]): string {
  const lines: string[] = [];
  const objs: PsObj[] = [];
  const flushObjs = () => {
    if (!objs.length) return;
    const t = objs[0].__t ?? '';
    const view = VIEWS[t];
    const keys = cols ?? view?.cols ?? Object.keys(objs[0]).filter((k) => !k.startsWith('__')).slice(0, 6);
    if (forceList || (!cols && (view?.list || keys.length > 6))) {
      for (const o of objs) {
        lines.push('');
        const ks = cols ?? view?.cols ?? Object.keys(o).filter((k) => !k.startsWith('__'));
        const w = Math.max(...ks.map((k) => k.length));
        for (const k of ks) if (getMember(o, k) !== undefined || !view) lines.push(`${k.padEnd(w)} : ${str(getMember(o, k))}`);
      }
      lines.push('');
    } else {
      const widths = keys.map((k) => Math.min(40, Math.max(k.length, ...objs.map((o) => str(getMember(o, k)).length))));
      lines.push('', keys.map((k, i) => k.padEnd(widths[i])).join(' '), keys.map((k, i) => '-'.repeat(k.length).padEnd(widths[i])).join(' '));
      for (const o of objs) lines.push(keys.map((k, i) => str(getMember(o, k)).slice(0, 40).padEnd(widths[i])).join(' ').trimEnd());
      lines.push('');
    }
    objs.length = 0;
  };
  for (const v of vals) {
    if (v && typeof v === 'object' && !Array.isArray(v) && (v as PsObj).__t !== 'DateTime' && !(v as any).__block) objs.push(v as PsObj);
    else {
      flushObjs();
      if (v !== undefined && v !== null) lines.push(str(v));
    }
  }
  flushObjs();
  return lines.join('\n').replace(/^\n+/, '').replace(/\n+$/, '');
}
