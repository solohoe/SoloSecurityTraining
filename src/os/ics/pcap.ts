// Simulated packet captures of industrial traffic ("simpcap": a text-encoded capture file that this
// lab's tshark/capinfos read) and a tshark display-filter engine for Modbus/TCP, DNP3 and OPC UA fields.
import { FC_NAMES, EXC } from './model';

export interface CapPkt {
  t: number; // seconds since capture start
  src: string;
  dst: string;
  srcMac?: string;
  sport: number;
  dport: number;
  proto: 'modbus' | 'dnp3' | 'opcua' | 'tcp' | 'arp' | 's7' | 'iec104';
  len: number;
  tid?: number; // Modbus transaction id
  unit?: number;
  fc?: number;
  addr?: number;
  qty?: number;
  values?: number[];
  exception?: number;
  resp?: boolean;
  ident?: Record<string, string>; // FC 43 response
  info?: string; // free text for non-Modbus
  dnp3fc?: number;
  dnp3src?: number; // DNP3 link-layer source address
  dnp3dst?: number; // DNP3 link-layer destination address
  opcuaSec?: string;
  // IEC 60870-5-104
  apci?: 'I' | 'S' | 'U';
  iecType?: number; // ASDU type identification
  iecCot?: number; // cause of transmission
  iecCa?: number; // common address of ASDU
  iecIoa?: number; // information object address
  iecVal?: string;
}

export const DNP3_FC: Record<number, string> = { 0: 'Confirm', 1: 'Read', 2: 'Write', 3: 'Select', 4: 'Operate', 5: 'Direct Operate', 6: 'Direct Operate No Ack', 13: 'Cold Restart', 14: 'Warm Restart', 18: 'Stop Application', 20: 'Enable Spontaneous Messages', 21: 'Disable Spontaneous Messages', 129: 'Response', 130: 'Unsolicited Response' };
export const IEC_TYPE: Record<number, string> = { 1: 'M_SP_NA_1 (single-point information)', 3: 'M_DP_NA_1 (double-point information)', 9: 'M_ME_NA_1 (measured value, normalised)', 13: 'M_ME_NC_1 (measured value, short float)', 31: 'M_DP_TB_1 (double-point with time tag)', 45: 'C_SC_NA_1 (single command)', 46: 'C_DC_NA_1 (double command)', 50: 'C_SE_NC_1 (set point, short float)', 100: 'C_IC_NA_1 (interrogation command)', 103: 'C_CS_NA_1 (clock synchronisation)' };
export const IEC_COT: Record<number, string> = { 1: 'periodic', 3: 'spontaneous', 5: 'request', 6: 'activation', 7: 'activation confirmation', 10: 'activation termination', 20: 'interrogated by station', 44: 'unknown type identification', 47: 'unknown information object address' };
export const CAP_HEADER = '# SIMPCAP v1 – simulated capture (text-encoded). Open with tshark/capinfos in this lab.';
export const encodeCap = (p: CapPkt[]) => `${CAP_HEADER}\n${p.map((x) => JSON.stringify(x)).join('\n')}\n`;
export function decodeCap(text: string | undefined): CapPkt[] | null {
  if (!text || !text.startsWith('# SIMPCAP')) return null;
  return text.split('\n').slice(1).filter((l) => l.trim()).map((l) => JSON.parse(l) as CapPkt);
}

// ---------------- field access ----------------
function field(p: CapPkt, f: string): (string | number)[] | undefined {
  switch (f) {
    case 'ip.src':
      return [p.src];
    case 'ip.dst':
      return [p.dst];
    case 'ip.addr':
      return [p.src, p.dst];
    case 'eth.src':
      return p.srcMac ? [p.srcMac] : undefined;
    case 'tcp.srcport':
      return [p.sport];
    case 'tcp.dstport':
      return [p.dport];
    case 'tcp.port':
      return [p.sport, p.dport];
    case 'frame.time_relative':
      return [p.t.toFixed(6)];
    case 'frame.len':
      return [p.len];
    case 'mbtcp':
    case 'modbus':
      return p.proto === 'modbus' ? [1] : undefined;
    case 'dnp3':
      return p.proto === 'dnp3' ? [1] : undefined;
    case 'opcua':
      return p.proto === 'opcua' ? [1] : undefined;
    case 's7comm':
      return p.proto === 's7' ? [1] : undefined;
    case 'arp':
      return p.proto === 'arp' ? [1] : undefined;
    case 'mbtcp.trans_id':
      return p.tid !== undefined ? [p.tid] : undefined;
    case 'mbtcp.unit_id':
      return p.unit !== undefined ? [p.unit] : undefined;
    case 'modbus.func_code':
      return p.fc !== undefined ? [p.fc] : undefined;
    case 'modbus.reference_num':
      return p.addr !== undefined ? [p.addr] : undefined;
    case 'modbus.word_cnt':
    case 'modbus.bit_cnt':
      return p.qty !== undefined ? [p.qty] : undefined;
    case 'modbus.regval_uint16':
      return p.values?.length ? p.values : undefined;
    case 'modbus.exception_code':
      return p.exception !== undefined ? [p.exception] : undefined;
    case 'modbus.request_frame':
      return p.resp ? [1] : undefined;
    case 'modbus.mei':
      return p.fc === 43 ? [14] : undefined;
    case 'modbus.object_str_value':
      return p.ident ? Object.values(p.ident) : undefined;
    case 'dnp3.al.func':
      return p.dnp3fc !== undefined ? [p.dnp3fc] : undefined;
    case 'dnp3.src':
      return p.dnp3src !== undefined ? [p.dnp3src] : undefined;
    case 'dnp3.dst':
      return p.dnp3dst !== undefined ? [p.dnp3dst] : undefined;
    case 'iec60870_104':
      return p.proto === 'iec104' ? [1] : undefined;
    case 'iec60870_asdu':
      return p.proto === 'iec104' && p.iecType !== undefined ? [1] : undefined;
    case 'iec60870_104.type':
      return p.apci ? [p.apci === 'I' ? 0 : p.apci === 'S' ? 1 : 3] : undefined;
    case 'iec60870_asdu.typeid':
      return p.iecType !== undefined ? [p.iecType] : undefined;
    case 'iec60870_asdu.causetx':
      return p.iecCot !== undefined ? [p.iecCot] : undefined;
    case 'iec60870_asdu.addr':
      return p.iecCa !== undefined ? [p.iecCa] : undefined;
    case 'iec60870_asdu.ioa':
      return p.iecIoa !== undefined ? [p.iecIoa] : undefined;
    case 'opcua.security_mode':
      return p.opcuaSec ? [p.opcuaSec] : undefined;
    default:
      return undefined;
  }
}
const KNOWN = ['ip.src', 'ip.dst', 'ip.addr', 'eth.src', 'tcp.srcport', 'tcp.dstport', 'tcp.port', 'frame.time_relative', 'frame.len', 'mbtcp', 'modbus', 'dnp3', 'opcua', 's7comm', 'arp', 'mbtcp.trans_id', 'mbtcp.unit_id', 'modbus.func_code', 'modbus.reference_num', 'modbus.word_cnt', 'modbus.bit_cnt', 'modbus.regval_uint16', 'modbus.exception_code', 'modbus.request_frame', 'modbus.mei', 'modbus.object_str_value', 'dnp3.al.func', 'dnp3.src', 'dnp3.dst', 'iec60870_104', 'iec60870_asdu', 'iec60870_104.type', 'iec60870_asdu.typeid', 'iec60870_asdu.causetx', 'iec60870_asdu.addr', 'iec60870_asdu.ioa', 'opcua.security_mode', 'tcp'];

// ---------------- display filter parser ----------------
type Tok = { k: 'id' | 'op' | 'lit' | 'lp' | 'rp' | 'and' | 'or' | 'not' | 'set'; v: string; set?: string[] };
function tokenize(s: string): Tok[] | string {
  const out: Tok[] = [];
  let i = 0;
  while (i < s.length) {
    const c = s[i];
    if (/\s/.test(c)) {
      i++;
      continue;
    }
    if (c === '(') {
      out.push({ k: 'lp', v: c });
      i++;
      continue;
    }
    if (c === ')') {
      out.push({ k: 'rp', v: c });
      i++;
      continue;
    }
    if (c === '{') {
      const j = s.indexOf('}', i);
      if (j < 0) return 'unterminated set { … }';
      out.push({ k: 'set', v: '', set: s.slice(i + 1, j).split(/[\s,]+/).filter(Boolean) });
      i = j + 1;
      continue;
    }
    const two = s.slice(i, i + 2);
    if (['==', '!=', '>=', '<=', '&&', '||'].includes(two)) {
      out.push(two === '&&' ? { k: 'and', v: two } : two === '||' ? { k: 'or', v: two } : { k: 'op', v: two });
      i += 2;
      continue;
    }
    if (c === '>' || c === '<') {
      out.push({ k: 'op', v: c });
      i++;
      continue;
    }
    if (c === '!') {
      out.push({ k: 'not', v: c });
      i++;
      continue;
    }
    if (c === '"') {
      const j = s.indexOf('"', i + 1);
      out.push({ k: 'lit', v: s.slice(i + 1, j < 0 ? undefined : j) });
      i = j < 0 ? s.length : j + 1;
      continue;
    }
    const m = s.slice(i).match(/^[\w.:/-]+/);
    if (!m) return `unexpected "${c}"`;
    const w = m[0];
    i += w.length;
    if (w === 'and') out.push({ k: 'and', v: w });
    else if (w === 'or') out.push({ k: 'or', v: w });
    else if (w === 'not') out.push({ k: 'not', v: w });
    else if (['eq', 'ne', 'gt', 'lt', 'ge', 'le', 'in', 'contains'].includes(w)) out.push({ k: 'op', v: { eq: '==', ne: '!=', gt: '>', lt: '<', ge: '>=', le: '<=', in: 'in', contains: 'contains' }[w]! });
    else if (KNOWN.includes(w)) out.push({ k: 'id', v: w });
    else if (/^[a-z]+\.[a-z_.]+$/.test(w)) return `"${w}" is neither a field nor a protocol name.`;
    else out.push({ k: 'lit', v: w });
  }
  return out;
}
type Pred = (p: CapPkt) => boolean;
export function compileFilter(expr: string): Pred | string {
  if (!expr.trim()) return () => true;
  const tk = tokenize(expr);
  if (typeof tk === 'string') return tk;
  const toks: Tok[] = tk;
  let i = 0;
  const peek = () => toks[i];
  const cmp = (a: string | number, op: string, b: string): boolean => {
    const na = Number(a);
    const nb = Number(b);
    const num = !Number.isNaN(na) && !Number.isNaN(nb) && b !== '';
    const x = num ? na : String(a);
    const y = num ? nb : b;
    switch (op) {
      case '==':
        return x === y;
      case '!=':
        return x !== y;
      case '>':
        return x > y;
      case '<':
        return x < y;
      case '>=':
        return x >= y;
      case '<=':
        return x <= y;
      case 'contains':
        return String(a).toLowerCase().includes(String(b).toLowerCase());
    }
    return false;
  };
  function primary(): Pred {
    const t = toks[i++];
    if (!t) throw new Error('unexpected end of filter');
    if (t.k === 'not') {
      const p = primary();
      return (x) => !p(x);
    }
    if (t.k === 'lp') {
      const p = orExpr();
      if (toks[i++]?.k !== 'rp') throw new Error('missing ")"');
      return p;
    }
    if (t.k !== 'id') throw new Error(`expected a field name, got "${t.v}"`);
    const name = t.v;
    const nx = peek();
    if (nx?.k === 'op') {
      i++;
      if (nx.v === 'in') {
        const set = toks[i++];
        if (set?.k !== 'set') throw new Error('"in" needs a set: { 5 6 15 16 }');
        const vals = set.set!.flatMap((v) => {
          const m = v.match(/^(\d+)\.\.(\d+)$/);
          return m ? Array.from({ length: Number(m[2]) - Number(m[1]) + 1 }, (_, k) => String(Number(m[1]) + k)) : [v];
        });
        return (x) => (field(x, name) ?? []).some((v) => vals.includes(String(v)));
      }
      const lit = toks[i++];
      if (!lit || (lit.k !== 'lit' && lit.k !== 'id')) throw new Error(`expected a value after ${nx.v}`);
      return (x) => (field(x, name) ?? []).some((v) => cmp(v, nx.v, lit.v));
    }
    if (name === 'tcp') return () => true;
    return (x) => field(x, name) !== undefined;
  }
  function andExpr(): Pred {
    let l = primary();
    while (peek()?.k === 'and') {
      i++;
      const r = primary();
      const a = l;
      l = (x) => a(x) && r(x);
    }
    return l;
  }
  function orExpr(): Pred {
    let l = andExpr();
    while (peek()?.k === 'or') {
      i++;
      const r = andExpr();
      const a = l;
      l = (x) => a(x) || r(x);
    }
    return l;
  }
  try {
    const p = orExpr();
    if (i < toks.length) return `unexpected "${toks[i].v}"`;
    return p;
  } catch (e) {
    return (e as Error).message;
  }
}

// ---------------- formatting ----------------
export function infoOf(p: CapPkt): string {
  if (p.proto === 'modbus') {
    const fn = FC_NAMES[p.fc ?? 0] ?? `Unknown function (${p.fc})`;
    if (p.exception !== undefined) return `Response: Trans: ${String(p.tid).padStart(5)}; Unit: ${String(p.unit).padStart(3)}, Func: ${String(p.fc).padStart(3)}: ${fn}. Exception returned: ${EXC[p.exception] ?? p.exception}`;
    const dir = p.resp ? 'Response' : 'Query';
    return `${dir}: Trans: ${String(p.tid).padStart(5)}; Unit: ${String(p.unit).padStart(3)}, Func: ${String(p.fc).padStart(3)}: ${fn}`;
  }
  if (p.proto === 'dnp3' && p.dnp3fc !== undefined) return `from ${p.dnp3src ?? '?'} to ${p.dnp3dst ?? '?'}, ${DNP3_FC[p.dnp3fc] ?? `Function ${p.dnp3fc}`}${p.info ? ' – ' + p.info : ''}`;
  if (p.proto === 'iec104') {
    if (p.apci !== 'I') return p.info ?? `${p.apci ?? 'U'}-format`;
    return `<- I ASDU=${p.iecCa ?? '?'} ${(IEC_TYPE[p.iecType ?? 0] ?? `type ${p.iecType}`).split(' ')[0]} ${(IEC_COT[p.iecCot ?? 0] ?? `cot ${p.iecCot}`).replace(/ /g, '_').toUpperCase().slice(0, 7)} IOA=${p.iecIoa ?? '?'}${p.iecVal !== undefined ? ` ${p.iecVal}` : ''}`;
  }
  return p.info ?? '';
}
const protoLabel = (p: CapPkt) => ({ modbus: 'Modbus/TCP', dnp3: 'DNP 3.0', opcua: 'OpcUa', tcp: 'TCP', arp: 'ARP', s7: 'S7COMM', iec104: '104apci' })[p.proto];
export function summaryLine(p: CapPkt, n: number): string {
  return `${String(n).padStart(5)} ${p.t.toFixed(6).padStart(11)} ${p.src.padEnd(15)} → ${p.dst.padEnd(15)} ${protoLabel(p).padEnd(10)} ${String(p.len).padStart(4)} ${infoOf(p)}`;
}
export function verbose(p: CapPkt, n: number): string {
  const l = [`Frame ${n}: ${p.len} bytes on wire`, `Internet Protocol Version 4, Src: ${p.src}, Dst: ${p.dst}`, `Transmission Control Protocol, Src Port: ${p.sport}, Dst Port: ${p.dport}`];
  if (p.proto === 'modbus') {
    l.push(`Modbus/TCP`, `    Transaction Identifier: ${p.tid}`, `    Protocol Identifier: 0`, `    Unit Identifier: ${p.unit}`, `Modbus`, `    .${p.exception !== undefined ? '1' : '0'}.. .... = Function Code: ${FC_NAMES[p.fc ?? 0] ?? '?'} (${p.fc})`);
    if (p.addr !== undefined && !p.resp) l.push(`    Reference Number: ${p.addr}`);
    if (p.qty !== undefined && !p.resp) l.push(`    ${p.fc === 1 || p.fc === 2 || p.fc === 15 ? 'Bit' : 'Word'} Count: ${p.qty}`);
    if (p.values) p.values.forEach((v, k) => l.push(`    Register ${(p.addr ?? 0) + k} (UINT16): ${v}`));
    if (p.exception !== undefined) l.push(`    Exception Code: ${EXC[p.exception] ?? p.exception} (${p.exception})`);
    if (p.ident) Object.entries(p.ident).forEach(([k, v]) => l.push(`    Object: ${k}: ${v}`));
  } else if (p.proto === 'dnp3' && p.dnp3fc !== undefined) {
    l.push('Distributed Network Protocol 3.0', `    Data Link Layer, Dst: ${p.dnp3dst ?? '?'}, Src: ${p.dnp3src ?? '?'}`, `    Application Layer: Function Code: ${DNP3_FC[p.dnp3fc] ?? '?'} (${p.dnp3fc})`, ...(p.info ? [`    ${p.info}`] : []));
  } else if (p.proto === 'iec104') {
    l.push(`IEC 60870-5-104-Apci: ${p.apci ?? 'U'}-format`);
    if (p.apci === 'I') l.push('IEC 60870-5-104-Asdu', `    TypeId: ${IEC_TYPE[p.iecType ?? 0] ?? '?'} (${p.iecType})`, `    CauseTx: ${IEC_COT[p.iecCot ?? 0] ?? '?'} (${p.iecCot})`, `    Addr (common address): ${p.iecCa}`, `    IOA: ${p.iecIoa}${p.iecVal !== undefined ? `, value ${p.iecVal}` : ''}`);
    else if (p.info) l.push(`    ${p.info}`);
  } else if (p.info) l.push(`${protoLabel(p)}`, `    ${p.info}`);
  return l.join('\n');
}

/** Generate a realistic polling capture: HMI and historian poll the PLC on a fixed period. */
export function pollCapture(o: {
  seconds: number;
  pollers: { ip: string; fc: number; addr: number; qty: number; period: number; mac?: string }[];
  plc: { ip: string; unit: number; values: (fc: number, addr: number, qty: number) => number[] };
  extra?: CapPkt[];
  startTid?: number;
}): CapPkt[] {
  const out: CapPkt[] = [];
  let tid = o.startTid ?? 1;
  for (const p of o.pollers) {
    for (let t = 0.12 * (o.pollers.indexOf(p) + 1); t < o.seconds; t += p.period) {
      const id = tid++;
      out.push({ t: +t.toFixed(6), src: p.ip, dst: o.plc.ip, srcMac: p.mac, sport: 40000 + (id % 2000), dport: 502, proto: 'modbus', len: 78, tid: id, unit: o.plc.unit, fc: p.fc, addr: p.addr, qty: p.qty });
      out.push({ t: +(t + 0.004).toFixed(6), src: o.plc.ip, dst: p.ip, sport: 502, dport: 40000 + (id % 2000), proto: 'modbus', len: 75 + p.qty * 2, tid: id, unit: o.plc.unit, fc: p.fc, resp: true, values: o.plc.values(p.fc, p.addr, p.qty) });
    }
  }
  out.push(...(o.extra ?? []));
  return out.sort((a, b) => a.t - b.t);
}
