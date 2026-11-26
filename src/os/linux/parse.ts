// Bash-subset parser: lists, && / ||, pipelines, redirections, if/elif/else, for, while, ! negation.
// Words keep their raw text (quotes included) – expansion happens at run time in shell.ts.

export type Redir = { fd: 1 | 2 | 0; op: '>' | '>>' | '<' | '>&'; target: string };
export interface Simple {
  k: 'simple';
  words: string[];
  redirs: Redir[];
}
export interface IfNode {
  k: 'if';
  branches: { cond: List; body: List }[];
  else?: List;
  redirs: Redir[];
}
export interface ForNode {
  k: 'for';
  name: string;
  items: string[] | null; // null = "$@"
  body: List;
  redirs: Redir[];
}
export interface WhileNode {
  k: 'while';
  until: boolean;
  cond: List;
  body: List;
  redirs: Redir[];
}
export type Cmd = Simple | IfNode | ForNode | WhileNode;
export interface Pipeline {
  neg: boolean;
  cmds: Cmd[];
}
export interface AndOr {
  first: Pipeline;
  rest: { op: '&&' | '||'; p: Pipeline }[];
}
export type List = AndOr[];

type Tok = { t: 'w'; v: string } | { t: 'op'; v: string };

export class ParseError extends Error {}

export function tokenize(src: string): Tok[] {
  const out: Tok[] = [];
  let i = 0;
  const n = src.length;
  while (i < n) {
    const c = src[i];
    if (c === ' ' || c === '\t') {
      i++;
      continue;
    }
    if (c === '\\' && src[i + 1] === '\n') {
      i += 2;
      continue;
    }
    if (c === '#' ) {
      while (i < n && src[i] !== '\n') i++;
      continue;
    }
    if (c === '\n') {
      out.push({ t: 'op', v: '\n' });
      i++;
      continue;
    }
    const ops = ['&&', '||', '2>&1', '>&2', '2>>', '&>', '2>', '>>', ';;', '|', ';', '>', '<', '&', '(', ')'];
    const op = ops.find((o) => src.startsWith(o, i));
    if (op && !(op === '2>' || op === '2>>' || op === '2>&1') ) {
      out.push({ t: 'op', v: op });
      i += op.length;
      continue;
    }
    if (op && (op === '2>' || op === '2>>' || op === '2>&1')) {
      // only an operator at the start of a word
      out.push({ t: 'op', v: op });
      i += op.length;
      continue;
    }
    // word
    let w = '';
    while (i < n) {
      const ch = src[i];
      if (ch === ' ' || ch === '\t' || ch === '\n' || ch === ';' || ch === '|' || ch === '&' || ch === '<' || ch === '>' || ch === '(' || ch === ')') {
        if ((ch === '(' || ch === ')') && w.endsWith('$')) {
          // $( ... ) command substitution
          let depth = 0;
          while (i < n) {
            const x = src[i];
            w += x;
            i++;
            if (x === '(') depth++;
            else if (x === ')' && --depth === 0) break;
          }
          continue;
        }
        break;
      }
      if (ch === '\\') {
        w += ch + (src[i + 1] ?? '');
        i += 2;
        continue;
      }
      if (ch === "'") {
        const j = src.indexOf("'", i + 1);
        if (j < 0) throw new ParseError('unexpected EOF while looking for matching `\'\'');
        w += src.slice(i, j + 1);
        i = j + 1;
        continue;
      }
      if (ch === '"') {
        let j = i + 1;
        while (j < n && src[j] !== '"') j += src[j] === '\\' ? 2 : 1;
        if (j >= n) throw new ParseError('unexpected EOF while looking for matching `"\'');
        w += src.slice(i, j + 1);
        i = j + 1;
        continue;
      }
      if (ch === '`') {
        const j = src.indexOf('`', i + 1);
        if (j < 0) throw new ParseError('unexpected EOF while looking for matching ``\'');
        w += '$(' + src.slice(i + 1, j) + ')';
        i = j + 1;
        continue;
      }
      w += ch;
      i++;
    }
    if (w) out.push({ t: 'w', v: w });
  }
  return out;
}

const RESERVED = new Set(['then', 'elif', 'else', 'fi', 'do', 'done']);

export function parse(src: string): List {
  const toks = tokenize(src);
  let p = 0;
  const peek = () => toks[p];
  const isOp = (v: string) => peek()?.t === 'op' && peek()!.v === v;
  const isWord = (v: string) => peek()?.t === 'w' && peek()!.v === v;
  const skipNl = () => {
    while (isOp('\n') || isOp(';')) p++;
  };
  const expectWord = (v: string) => {
    skipNl();
    if (!isWord(v)) throw new ParseError(`syntax error: expected "${v}"${peek() ? ` near "${peek()!.v === '\n' ? 'newline' : peek()!.v}"` : ' (unexpected end of input)'}`);
    p++;
  };

  function list(stop: string[]): List {
    const out: List = [];
    for (;;) {
      skipNl();
      if (!peek() || (peek()!.t === 'w' && stop.includes(peek()!.v))) return out;
      if (peek()!.t === 'op' && peek()!.v === ')') return out;
      out.push(andOr(stop));
      if (isOp('&')) p++; // background – run in foreground in the simulator
    }
  }
  function andOr(stop: string[]): AndOr {
    const first = pipeline(stop);
    const rest: AndOr['rest'] = [];
    while (isOp('&&') || isOp('||')) {
      const op = peek()!.v as '&&' | '||';
      p++;
      while (isOp('\n')) p++;
      rest.push({ op, p: pipeline(stop) });
    }
    return { first, rest };
  }
  function pipeline(stop: string[]): Pipeline {
    let neg = false;
    if (isWord('!')) {
      neg = true;
      p++;
    }
    const cmds = [command(stop)];
    while (isOp('|')) {
      p++;
      while (isOp('\n')) p++;
      cmds.push(command(stop));
    }
    return { neg, cmds };
  }
  function redirs(): Redir[] {
    const r: Redir[] = [];
    for (;;) {
      const t = peek();
      if (t?.t !== 'op') return r;
      if (t.v === '2>&1' || t.v === '>&2') {
        p++;
        r.push({ fd: t.v === '2>&1' ? 2 : 1, op: '>&', target: t.v === '2>&1' ? '1' : '2' });
        continue;
      }
      if (!['>', '>>', '<', '2>', '2>>', '&>'].includes(t.v)) return r;
      p++;
      const w = peek();
      if (w?.t !== 'w') throw new ParseError(`syntax error near unexpected token \`${w ? (w.v === '\n' ? 'newline' : w.v) : 'newline'}'`);
      p++;
      if (t.v === '&>') r.push({ fd: 1, op: '>', target: w.v }, { fd: 2, op: '>&', target: '1' });
      else r.push({ fd: t.v.startsWith('2') ? 2 : t.v === '<' ? 0 : 1, op: t.v.replace('2', '') as Redir['op'], target: w.v });
    }
  }
  function command(stop: string[]): Cmd {
    const t = peek();
    if (!t) throw new ParseError('syntax error: unexpected end of input');
    if (t.t === 'w' && t.v === 'if') {
      p++;
      const branches: IfNode['branches'] = [];
      const cond = list(['then']);
      expectWord('then');
      const body = list(['elif', 'else', 'fi']);
      branches.push({ cond, body });
      let els: List | undefined;
      for (;;) {
        skipNl();
        if (isWord('elif')) {
          p++;
          const c = list(['then']);
          expectWord('then');
          branches.push({ cond: c, body: list(['elif', 'else', 'fi']) });
          continue;
        }
        if (isWord('else')) {
          p++;
          els = list(['fi']);
        }
        break;
      }
      expectWord('fi');
      return { k: 'if', branches, else: els, redirs: redirs() };
    }
    if (t.t === 'w' && t.v === 'for') {
      p++;
      const name = peek();
      if (name?.t !== 'w') throw new ParseError('syntax error: for needs a variable name');
      p++;
      let items: string[] | null = null;
      if (isWord('in')) {
        p++;
        items = [];
        while (peek()?.t === 'w' && peek()!.v !== 'do') items.push(toks[p++].v as string);
      }
      skipNl();
      expectWord('do');
      const body = list(['done']);
      expectWord('done');
      return { k: 'for', name: name.v, items, body, redirs: redirs() };
    }
    if (t.t === 'w' && (t.v === 'while' || t.v === 'until')) {
      p++;
      const cond = list(['do']);
      expectWord('do');
      const body = list(['done']);
      expectWord('done');
      return { k: 'while', until: t.v === 'until', cond, body, redirs: redirs() };
    }
    if (t.t === 'w' && RESERVED.has(t.v) && !stop.includes(t.v)) throw new ParseError(`syntax error near unexpected token \`${t.v}'`);
    const words: string[] = [];
    const rd: Redir[] = [];
    for (;;) {
      const x = peek();
      if (!x) break;
      if (x.t === 'w') {
        if (words.length === 0 && stop.includes(x.v)) break;
        words.push(x.v);
        p++;
        continue;
      }
      if (['>', '>>', '<', '2>', '2>>', '&>', '2>&1', '>&2'].includes(x.v)) {
        rd.push(...redirs());
        continue;
      }
      break;
    }
    if (!words.length && !rd.length) throw new ParseError(`syntax error near unexpected token \`${peek()?.v === '\n' ? 'newline' : peek()?.v ?? 'newline'}'`);
    return { k: 'simple', words, redirs: rd };
  }

  const l = list([]);
  if (p < toks.length) throw new ParseError(`syntax error near unexpected token \`${toks[p].v}'`);
  return l;
}
