// Simulated SIEM: an event store (JSON-lines files per index under /var/siem) and an SPL-like query
// language. Search part: field=value (wildcards *), field!=value, field>N / < / >= / <=, field IN (a,b),
// NOT <term>, earliest=/latest= (ISO time or -24h/-7d relative to the newest event), and bare words that
// match the raw event text. Pipes: stats, top, rare, sort, head, tail, table/fields, dedup, where, eval,
// delta, rename. Everything runs locally in the browser on simulated data.

export type SiemValue = string | number;
export type SiemEvent = Record<string, SiemValue> & { _time: number; index: string };
export interface SiemAlert {
  id: string;
  time: number;
  rule: string;
  severity: 'low' | 'medium' | 'high' | 'critical';
  host?: string;
  user?: string;
  src?: string;
  summary: string;
  status: 'new' | 'in-progress' | 'closed' | 'escalated';
  disposition?: 'true-positive' | 'false-positive' | 'benign' | '';
  owner?: string;
  notes?: string[];
}

export const iso = (t: number) => new Date(t).toISOString().replace('.000Z', 'Z');
export const rawOf = (e: SiemEvent) => (e._raw !== undefined ? String(e._raw) : Object.entries(e).filter(([k]) => !k.startsWith('_') && k !== 'index').map(([k, v]) => `${k}=${typeof v === 'string' && /\s/.test(v) ? `"${v}"` : v}`).join(' '));
export const encodeEvents = (ev: SiemEvent[]) => ev.map((e) => JSON.stringify(e)).join('\n') + '\n';
export function decodeEvents(text: string | undefined): SiemEvent[] {
  if (!text) return [];
  return text.split('\n').filter((l) => l.trim().startsWith('{')).map((l) => JSON.parse(l) as SiemEvent);
}

// ---------------------------------------------------------------- tokenizer
type Tok = { v: string; q: boolean };
function tokens(s: string): Tok[] {
  const out: Tok[] = [];
  let i = 0;
  while (i < s.length) {
    const c = s[i];
    if (/\s/.test(c)) {
      i++;
      continue;
    }
    if (c === '(' || c === ')' || c === ',') {
      out.push({ v: c, q: false });
      i++;
      continue;
    }
    let v = '';
    let q = false;
    while (i < s.length && !/\s/.test(s[i]) && !'(),'.includes(s[i])) {
      if (s[i] === '"' || s[i] === "'") {
        const qc = s[i++];
        q = true;
        while (i < s.length && s[i] !== qc) v += s[i++];
        i++;
      } else v += s[i++];
    }
    out.push({ v, q });
  }
  return out;
}
function splitPipes(q: string): string[] {
  const parts: string[] = [];
  let cur = '';
  let qc = '';
  for (const ch of q) {
    if (qc) {
      if (ch === qc) qc = '';
      cur += ch;
    } else if (ch === '"' || ch === "'") {
      qc = ch;
      cur += ch;
    } else if (ch === '|') {
      parts.push(cur.trim());
      cur = '';
    } else cur += ch;
  }
  parts.push(cur.trim());
  return parts;
}

// ---------------------------------------------------------------- matching
const isNum = (v: unknown) => typeof v === 'number' || (typeof v === 'string' && v.trim() !== '' && !isNaN(Number(v)));
const globRe = (p: string) => new RegExp('^' + p.replace(/[.+?^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*') + '$', 'i');
const REL = /^-(\d+)([smhdw])$/;
function timeVal(v: string, now: number): number {
  const m = v.match(REL);
  if (m) return now - Number(m[1]) * { s: 1e3, m: 6e4, h: 36e5, d: 864e5, w: 6048e5 }[m[2] as 's']!;
  const t = Date.parse(v);
  return isNaN(t) ? NaN : t;
}
type Op = '=' | '!=' | '>' | '<' | '>=' | '<=';
function cmp(a: SiemValue | undefined, op: Op, b: string, field: string, now: number): boolean {
  if (a === undefined) return op === '!=';
  if (field === '_time') {
    const bt = timeVal(b, now);
    const at = Number(a);
    return op === '=' ? at === bt : op === '!=' ? at !== bt : op === '>' ? at > bt : op === '<' ? at < bt : op === '>=' ? at >= bt : at <= bt;
  }
  if (op === '=' || op === '!=') {
    const m = b.includes('*') ? globRe(b).test(String(a)) : isNum(a) && isNum(b) ? Number(a) === Number(b) : String(a).toLowerCase() === b.toLowerCase();
    return op === '=' ? m : !m;
  }
  const [x, y] = isNum(a) && isNum(b) ? [Number(a), Number(b)] : [String(a), b];
  return op === '>' ? x > y : op === '<' ? x < y : op === '>=' ? x >= y : x <= y;
}

type Filter = { k: 'cmp'; f: string; op: Op; v: string; neg: boolean } | { k: 'in'; f: string; vals: string[]; neg: boolean } | { k: 'text'; v: string; neg: boolean } | { k: 'or'; parts: Filter[]; neg: boolean };
function parseFilters(s: string): { filters: Filter[]; err?: string } {
  const toks = tokens(s);
  const filters: Filter[] = [];
  let i = 0;
  const one = (neg: boolean): Filter | string => {
    const t = toks[i++];
    if (!t) return 'expected a search term';
    if (!t.q && t.v.toUpperCase() === 'NOT') return one(!neg);
    if (!t.q && t.v === '(') {
      const parts: Filter[] = [];
      while (i < toks.length && toks[i].v !== ')') {
        if (!toks[i].q && toks[i].v.toUpperCase() === 'OR') {
          i++;
          continue;
        }
        const f = one(false);
        if (typeof f === 'string') return f;
        parts.push(f);
      }
      i++;
      return { k: 'or', parts, neg };
    }
    const m = !t.q && t.v.match(/^([\w.]+)(!=|>=|<=|=|>|<)(.*)$/);
    if (m) {
      let v = m[3];
      if (v === '' && toks[i] && toks[i].q) v = toks[i++].v;
      if (m[2] === '=' && /^(earliest|latest)$/i.test(m[1])) return { k: 'cmp', f: '_time', op: m[1].toLowerCase() === 'earliest' ? '>=' : '<=', v, neg };
      return { k: 'cmp', f: m[1], op: m[2] as Op, v, neg };
    }
    if (!t.q && /^[\w.]+$/.test(t.v) && toks[i]?.v.toUpperCase() === 'IN' && toks[i + 1]?.v === '(') {
      i += 2;
      const vals: string[] = [];
      while (i < toks.length && toks[i].v !== ')') {
        if (toks[i].v !== ',') vals.push(toks[i].v);
        i++;
      }
      i++;
      return { k: 'in', f: t.v, vals, neg };
    }
    return { k: 'text', v: t.v, neg };
  };
  while (i < toks.length) {
    if (!toks[i].q && toks[i].v.toUpperCase() === 'AND') {
      i++;
      continue;
    }
    const f = one(false);
    if (typeof f === 'string') return { filters, err: f };
    filters.push(f);
  }
  return { filters };
}
function match(e: SiemEvent, f: Filter, now: number): boolean {
  let r: boolean;
  if (f.k === 'cmp') r = cmp(e[f.f], f.op, f.v, f.f, now);
  else if (f.k === 'in') r = e[f.f] !== undefined && f.vals.some((v) => cmp(e[f.f], '=', v, f.f, now));
  else if (f.k === 'or') r = f.parts.some((p) => match(e, p, now));
  else {
    const raw = rawOf(e).toLowerCase();
    r = f.v.includes('*') ? new RegExp(f.v.toLowerCase().replace(/[.+?^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*')).test(raw) : raw.includes(f.v.toLowerCase());
  }
  return f.neg ? !r : r;
}

// ---------------------------------------------------------------- pipeline
export type Row = Record<string, SiemValue>;
export interface Result { rows: Row[]; columns?: string[]; events: boolean; scanned: number }
const fieldsList = (s: string) => s.split(/[\s,]+/).filter(Boolean);

function stats(rows: Row[], spec: string): { rows: Row[]; cols: string[] } | string {
  const m = spec.match(/^(.*?)(?:\s+by\s+(.+))?$/i)!;
  const by = m[2] ? fieldsList(m[2]) : [];
  const aggs: { fn: string; f?: string; as: string }[] = [];
  for (const a of m[1].matchAll(/(\w+)(?:\(([\w.]+)\))?(?:\s+as\s+(\w+))?/gi)) {
    const fn = a[1].toLowerCase();
    if (!['count', 'dc', 'sum', 'avg', 'min', 'max', 'values', 'earliest', 'latest', 'distinct_count'].includes(fn)) return `stats: unknown function "${a[1]}"`;
    aggs.push({ fn: fn === 'distinct_count' ? 'dc' : fn, f: a[2], as: a[3] ?? (a[2] ? `${fn}(${a[2]})` : fn) });
  }
  if (!aggs.length) return 'stats: expected e.g. "stats count by src"';
  const groups = new Map<string, Row[]>();
  for (const r of rows) {
    if (by.some((b) => r[b] === undefined)) continue;
    const k = JSON.stringify(by.map((b) => r[b]));
    (groups.get(k) ?? groups.set(k, []).get(k)!).push(r);
  }
  if (!by.length && !groups.size) groups.set('[]', []);
  const out: Row[] = [];
  for (const [k, rs] of groups) {
    const row: Row = {};
    JSON.parse(k).forEach((v: SiemValue, i: number) => (row[by[i]] = v));
    for (const a of aggs) {
      const vals = a.f ? rs.map((r) => r[a.f!]).filter((v) => v !== undefined) : [];
      const nums = vals.filter(isNum).map(Number);
      switch (a.fn) {
        case 'count':
          row[a.as] = a.f ? vals.length : rs.length;
          break;
        case 'dc':
          row[a.as] = new Set(vals.map(String)).size;
          break;
        case 'sum':
          row[a.as] = nums.reduce((x, y) => x + y, 0);
          break;
        case 'avg':
          row[a.as] = nums.length ? Math.round((nums.reduce((x, y) => x + y, 0) / nums.length) * 100) / 100 : 0;
          break;
        case 'min':
        case 'earliest':
          row[a.as] = nums.length ? Math.min(...nums) : '';
          break;
        case 'max':
        case 'latest':
          row[a.as] = nums.length ? Math.max(...nums) : '';
          break;
        case 'values':
          row[a.as] = [...new Set(vals.map(String))].sort().join(' ');
          break;
      }
    }
    out.push(row);
  }
  return { rows: out, cols: [...by, ...aggs.map((a) => a.as)] };
}
function sortRows(rows: Row[], spec: string): Row[] {
  const keys = fieldsList(spec.replace(/^\d+\s+/, '')).map((k) => ({ desc: k.startsWith('-'), f: k.replace(/^[-+]/, '') }));
  return [...rows].sort((a, b) => {
    for (const k of keys) {
      const x = a[k.f];
      const y = b[k.f];
      if (x === y) continue;
      if (x === undefined) return 1;
      if (y === undefined) return -1;
      const c = isNum(x) && isNum(y) ? Number(x) - Number(y) : String(x).localeCompare(String(y));
      if (c) return k.desc ? -c : c;
    }
    return 0;
  });
}
function evalExpr(r: Row, expr: string): SiemValue | undefined {
  const e = expr.trim();
  let m = e.match(/^len\(([\w.]+)\)$/i);
  if (m) return String(r[m[1]] ?? '').length;
  m = e.match(/^lower\(([\w.]+)\)$/i);
  if (m) return String(r[m[1]] ?? '').toLowerCase();
  m = e.match(/^upper\(([\w.]+)\)$/i);
  if (m) return String(r[m[1]] ?? '').toUpperCase();
  m = e.match(/^strftime\(_time\)$/i);
  if (m) return iso(Number(r._time));
  m = e.match(/^([\w.]+|\d+(?:\.\d+)?)\s*([-+*/])\s*([\w.]+|\d+(?:\.\d+)?)$/);
  if (m) {
    const v = (x: string) => (isNum(x) ? Number(x) : Number(r[x]));
    const [a, b] = [v(m[1]), v(m[3])];
    const res = m[2] === '+' ? a + b : m[2] === '-' ? a - b : m[2] === '*' ? a * b : b ? a / b : NaN;
    return Math.round(res * 100) / 100;
  }
  if (/^"[^"]*"$/.test(e)) return e.slice(1, -1);
  return r[e];
}

export function runQuery(all: SiemEvent[], q: string): Result | string {
  const [search, ...pipes] = splitPipes(q);
  const pf = parseFilters(search.replace(/^search\s+/i, ''));
  if (pf.err) return `Error in search: ${pf.err}`;
  const now = all.reduce((m, e) => Math.max(m, e._time), 0);
  let rows: Row[] = all.filter((e) => pf.filters.every((f) => match(e, f, now))).sort((a, b) => b._time - a._time);
  let columns: string[] | undefined;
  let events = true;
  for (const p of pipes) {
    const [cmd0, ...rest] = p.split(/\s+/);
    const cmd = cmd0.toLowerCase();
    const arg = rest.join(' ');
    if (cmd === 'stats') {
      const s = stats(rows, arg);
      if (typeof s === 'string') return s;
      rows = s.rows;
      columns = s.cols;
      events = false;
    } else if (cmd === 'top' || cmd === 'rare') {
      const lm = arg.match(/limit=(\d+)/);
      const n = lm ? Number(lm[1]) : /^\d+\s/.test(arg) ? Number(arg.split(/\s+/)[0]) : 10;
      const fl = fieldsList(arg.replace(/limit=\d+/, '').replace(/^\d+\s+/, ''));
      const s = stats(rows, `count by ${fl.join(',')}`);
      if (typeof s === 'string') return s;
      const total = rows.length || 1;
      rows = sortRows(s.rows, cmd === 'top' ? '-count' : 'count').slice(0, n).map((r) => ({ ...r, percent: Math.round((Number(r.count) / total) * 10000) / 100 }));
      columns = [...fl, 'count', 'percent'];
      events = false;
    } else if (cmd === 'sort') rows = sortRows(rows, arg);
    else if (cmd === 'head') rows = rows.slice(0, Number(arg || 10));
    else if (cmd === 'tail') rows = rows.slice(-Number(arg || 10));
    else if (cmd === 'reverse') rows = [...rows].reverse();
    else if (cmd === 'table' || cmd === 'fields') {
      columns = fieldsList(arg).filter((f) => f !== '-');
      events = false;
    } else if (cmd === 'dedup') {
      const fl = fieldsList(arg);
      const seen = new Set<string>();
      rows = rows.filter((r) => {
        const k = JSON.stringify(fl.map((f) => r[f]));
        if (seen.has(k)) return false;
        seen.add(k);
        return true;
      });
    } else if (cmd === 'where' || cmd === 'search') {
      const w = parseFilters(cmd === 'where' ? arg.replace(/\s*(!=|>=|<=|==|=|>|<)\s*/g, (_, o) => (o === '==' ? '=' : o)) : arg);
      if (w.err) return `Error in ${cmd}: ${w.err}`;
      rows = rows.filter((r) => w.filters.every((f) => match(r as SiemEvent, f, now)));
    } else if (cmd === 'eval') {
      const m = arg.match(/^(\w+)\s*=\s*(.+)$/);
      if (!m) return 'eval: expected name=expression (len(f), lower(f), upper(f), f/N, f*N, f+f, f-f)';
      rows = rows.map((r) => ({ ...r, [m[1]]: evalExpr(r, m[2]) ?? '' }));
      if (columns && !columns.includes(m[1])) columns = [...columns, m[1]];
    } else if (cmd === 'delta') {
      const m = arg.match(/^([\w.]+)(?:\s+as\s+(\w+))?$/i);
      if (!m) return 'delta: expected "delta FIELD as NAME"';
      const name = m[2] ?? `delta(${m[1]})`;
      let prev: number | undefined;
      rows = rows.map((r) => {
        const v = Number(r[m[1]]);
        const d = prev === undefined ? '' : m[1] === '_time' ? Math.round((v - prev) / 1000) : v - prev;
        prev = v;
        return { ...r, [name]: d };
      });
      if (columns && !columns.includes(name)) columns = [...columns, name];
    } else if (cmd === 'rename') {
      const m = arg.match(/^([\w.()]+)\s+as\s+(\w+)$/i);
      if (!m) return 'rename: expected "rename OLD as NEW"';
      rows = rows.map((r) => {
        const { [m[1]]: v, ...o } = r;
        return v === undefined ? r : { ...o, [m[2]]: v };
      });
      if (columns) columns = columns.map((c) => (c === m[1] ? m[2] : c));
    } else return `Unknown search command "${cmd0}". Supported: stats, top, rare, sort, head, tail, reverse, table, fields, dedup, where, search, eval, delta, rename.`;
  }
  return { rows, columns, events, scanned: all.length };
}

const show = (k: string, v: SiemValue | undefined) => (v === undefined ? '' : (k === '_time' || k === 'earliest(_time)' || k === 'latest(_time)' || k === 'min(_time)' || k === 'max(_time)') && isNum(v) && Number(v) > 1e11 ? iso(Number(v)) : String(v));
export function formatResult(r: Result, o: { csv?: boolean; limit?: number } = {}): string {
  const limit = o.limit ?? 100;
  if (r.events && !o.csv) {
    const shown = r.rows.slice(0, limit);
    return `${r.rows.length} event(s)${r.rows.length > limit ? ` (showing ${limit})` : ''}\n${shown.map((e) => `${iso(Number(e._time))}  [${e.index}] ${e.host ? `${e.host}  ` : ''}${rawOf(e as SiemEvent)}`).join('\n')}\n`;
  }
  const cols = r.columns ?? ['_time', ...[...new Set(r.rows.flatMap((x) => Object.keys(x)))].filter((k) => !k.startsWith('_') && k !== 'index')];
  const rows = r.rows.slice(0, o.csv ? Infinity : limit);
  if (o.csv) {
    const q = (s: string) => (/[",\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s);
    return [cols.join(','), ...rows.map((x) => cols.map((c) => q(show(c, x[c]))).join(','))].join('\n') + '\n';
  }
  const w = cols.map((c) => Math.min(60, Math.max(c.length, ...rows.map((x) => show(c, x[c]).length))));
  const line = (vals: string[]) => vals.map((v, i) => (v.length > w[i] ? v.slice(0, w[i] - 1) + '…' : v.padEnd(w[i]))).join('  ').trimEnd();
  return `${line(cols)}\n${line(w.map((n) => '-'.repeat(n)))}\n${rows.map((x) => line(cols.map((c) => show(c, x[c])))).join('\n')}\n${r.rows.length} result(s)${r.rows.length > limit ? ` (showing ${limit})` : ''}\n`;
}
