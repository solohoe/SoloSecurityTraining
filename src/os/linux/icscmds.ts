// Phase 5 industrial commands for Linux hosts (engineering workstations, HMIs, historians, sensors,
// industrial firewalls): mbpoll (Modbus master), tshark/capinfos for captured industrial traffic, an HMI
// and historian runtime, the icsfw industrial DPI firewall, and OPC UA / DNP3 client tools.
import type { Device, LinuxSys } from '../../engine/types';
import { COMMANDS, fail, isRoot, ok, readFile, writeFile, type Out, type Sh } from './shell';
import { PKGS } from './cmdSystem';
import { log } from './sys';
import { modbusRequest } from '../ics/net';
import { EXC, FC_NAMES, parseIcsfw, icsfwDecide } from '../ics/model';
import { compileFilter, decodeCap, encodeCap, infoOf, summaryLine, verbose, type CapPkt } from '../ics/pcap';
import { kernLog } from './iptables';
import { connectService } from '../../engine/network';

const C = COMMANDS;
Object.assign(PKGS, { mbpoll: { bin: 'mbpoll' }, tshark: { bin: 'tshark' }, 'opcua-client': { bin: 'uaclient' } });

function resolve(sh: Sh, host: string): string | undefined {
  if (/^\d+\.\d+\.\d+\.\d+$/.test(host)) return host;
  const hl = (sh.sys.fs['/etc/hosts']?.c ?? '').split('\n').map((l) => l.replace(/#.*/, '').trim().split(/\s+/)).find((p) => p.slice(1).some((n) => n.toLowerCase() === host.toLowerCase()));
  if (hl) return hl[0];
  return sh.cli.topo.devices.find((d) => d.hostname.toLowerCase() === host.toLowerCase())?.ifaces.find((i) => i.ip)?.ip;
}

// ---------------- mbpoll ----------------
const TYPE_NAME: Record<string, string> = { '0': 'discrete output (coil)', '1': 'discrete input', '3': '16-bit register, input register table', '4': '16-bit register, output (holding) register table' };
C.mbpoll = (sh, a) => {
  if (!sh.sys.installed.includes('mbpoll')) return fail("Command 'mbpoll' not found, but can be installed with:\nsudo apt install mbpoll", 127);
  const o: Record<string, string> = {};
  const pos: string[] = [];
  const flags = new Set<string>();
  for (let i = 0; i < a.length; i++) {
    const x = a[i];
    if (['-m', '-a', '-r', '-c', '-t', '-p', '-o', '-l'].includes(x)) o[x] = a[++i] ?? '';
    else if (/^-[a-z][^\s]+$/.test(x) && ['-m', '-a', '-r', '-c', '-t', '-p'].includes(x.slice(0, 2))) o[x.slice(0, 2)] = x.slice(2);
    else if (x.startsWith('-')) flags.add(x);
    else pos.push(x);
  }
  if (flags.has('-h') || !pos.length) return ok('usage: mbpoll [-m tcp] [-a unit] [-r ref] [-c count] [-t 0|1|3|4] [-0] [-1] [-u] [-p port] host [value …]\n  -t 0 coils, 1 discrete inputs, 3 input registers, 4 holding registers (default)\n  values after the host = WRITE (coils/holding only)\n  -u report slave ID (FC 17)\n');
  if ((o['-m'] ?? 'tcp') !== 'tcp') return fail('mbpoll: only Modbus TCP (-m tcp) is simulated – RTU serial lines are not.');
  const host = pos[0];
  const ip = resolve(sh, host);
  if (!ip) return fail(`Connection failed: Name or service not known (${host})`);
  const unit = Number(o['-a'] ?? 1);
  const zero = flags.has('-0');
  const ref = Number(o['-r'] ?? (zero ? 0 : 1));
  const addr = zero ? ref : ref - 1;
  const count = Number(o['-c'] ?? 1);
  const type = (o['-t'] ?? '4').split(':')[0];
  const port = Number(o['-p'] ?? 502);
  const values = pos.slice(1).map(Number);
  if (values.some((v) => Number.isNaN(v))) return fail('mbpoll: write values must be numbers');
  const head = `mbpoll 1.4-25 - FieldTalk(tm) Modbus(R) Master Simulator\nCopyright © 2015-2019 Pascal JEAN, https://github.com/epsilonrt/mbpoll\n(simulated)\n\nProtocol configuration: Modbus TCP\nSlave configuration...: address = [${unit}]\n                        start reference = ${ref}, count = ${values.length || count}\nCommunication.........: ${ip}, port ${port}, t/o 1.00 s, poll rate 1000 ms\nData type.............: ${TYPE_NAME[type] ?? '?'}\n`;
  if (flags.has('-u')) {
    const r = modbusRequest(sh.cli.topo, sh.cli.dev.id, ip, { fc: 17, unit, addr: 0, qty: 1 }, { port });
    sh.cli.changed = true;
    if (!r.ok) return fail(`${head}\nReport slave ID failed: ${r.err === 'timeout' ? 'Connection timed out' : r.err === 'refused' ? 'Connection refused' : EXC[r.resp?.exception ?? 4]}\n${r.reason ? `(simulator: ${r.reason})` : ''}`);
    return ok(`${head}\nLength: ${Object.values(r.resp!.ident!).join(' ').length}\nId    : ${r.resp!.ident!.ServerId}\nStatus: ${r.resp!.ident!.RunIndicator === 'ON' ? 'On' : 'Off'}\nData  : ${r.resp!.ident!.ServerId}\n`);
  }
  let fc: number;
  if (values.length) {
    if (type === '0') fc = values.length > 1 ? 15 : 5;
    else if (type === '4') fc = values.length > 1 ? 16 : 6;
    else return fail('mbpoll: only coils (-t 0) and holding registers (-t 4) can be written');
  } else fc = { '0': 1, '1': 2, '3': 4, '4': 3 }[type] ?? 3;
  const r = modbusRequest(sh.cli.topo, sh.cli.dev.id, ip, { fc, unit, addr, qty: values.length || count, values: values.length ? values : undefined }, { port });
  sh.cli.changed = true;
  log(sh.sys, 'mbpoll', `${values.length ? 'WRITE' : 'READ'} fc=${fc} unit=${unit} ref=${ref} count=${values.length || count} -> ${ip}:${port} ${r.ok ? 'OK' : r.err}`, 6);
  if (!r.ok) {
    if (r.err === 'exception') return fail(`${head}\n${values.length ? 'Write' : 'Read'} ${fc === 1 || fc === 5 || fc === 15 ? 'output (coil)' : fc === 2 ? 'discrete input' : fc === 4 ? 'input register' : 'output (holding) register'}${values.length ? '' : 's'} failed: ${EXC[r.resp!.exception!] ?? 'exception ' + r.resp!.exception}${r.resp!.note ? `\n(simulator: ${r.resp!.note})` : ''}`);
    return fail(`${head}\n-- Polling slave ${unit}...\nConnection failed: ${r.err === 'refused' ? 'Connection refused' : 'Connection timed out'}.\n(simulator: ${r.reason})`);
  }
  if (values.length) return ok(`${head}\nWritten ${values.length} references.${r.resp!.note ? `\n!! ${r.resp!.note} – the PLC accepted a value outside the safe operating range.` : ''}\n`);
  const lines = r.resp!.values!.map((v, i) => `[${ref + i}]: \t${v}`);
  return ok(`${head}\n-- Polling slave ${unit}...${flags.has('-1') ? '' : ' (simulator: polled once; real mbpoll repeats until Ctrl+C – use -1)'}\n${lines.join('\n')}\n`);
};

// ---------------- tshark / capinfos ----------------
function capOf(sh: Sh, path: string): CapPkt[] | Out {
  const r = readFile(sh, path);
  if ('e' in r) return fail(`tshark: The file "${path}" doesn't exist.`, 2);
  const p = decodeCap(r.c);
  if (!p) return fail(`tshark: The file "${path}" isn't a capture file in a format TShark understands.`, 2);
  return p;
}
const isOut = (x: unknown): x is Out => typeof x === 'object' && x !== null && 'code' in x && !Array.isArray(x);
C.tshark = (sh, a) => {
  if (!sh.sys.installed.includes('tshark')) return fail("Command 'tshark' not found, but can be installed with:\nsudo apt install tshark", 127);
  let file: string | undefined;
  let filter = '';
  let fields: string[] = [];
  let mode: 'summary' | 'fields' | 'verbose' = 'summary';
  let count: number | undefined;
  let iface: string | undefined;
  let write: string | undefined;
  const stats: string[] = [];
  let quiet = false;
  for (let i = 0; i < a.length; i++) {
    const x = a[i];
    if (x === '-r') file = a[++i];
    else if (x === '-Y' || x === '-R') filter = a[++i] ?? '';
    else if (x === '-T') mode = a[++i] === 'fields' ? 'fields' : 'summary';
    else if (x === '-e') fields.push(a[++i]);
    else if (x === '-V') mode = 'verbose';
    else if (x === '-c') count = Number(a[++i]);
    else if (x === '-i') iface = a[++i];
    else if (x === '-w') write = a[++i];
    else if (x === '-z') stats.push(a[++i]);
    else if (x === '-q') quiet = true;
    else if (x === '-n' || x === '-a') {
      if (x === '-a') i++;
    } else if (x === '-E') i++;
  }
  let pkts: CapPkt[];
  if (iface) {
    if (!isRoot(sh)) return fail('tshark: You don\'t have permission to capture on that device (socket: Operation not permitted)');
    if (!sh.sys.spanTap) return fail(`Capturing on '${iface}'\n0 packets captured\n(simulator: this host is not on a SPAN/TAP port, so it sees no industrial traffic – capture on the sensor)`);
    pkts = sh.sys.spanLog ?? [];
    if (write) {
      const e = writeFile(sh, write, encodeCap(pkts));
      if (e) return fail(e);
      return { out: '', err: `Capturing on '${iface}'\n${pkts.length} packets captured\n`, code: 0 };
    }
  } else {
    if (!file) return fail('tshark: specify a capture file with -r FILE (or -i IFACE on a sensor)');
    const c = capOf(sh, file);
    if (isOut(c)) return c;
    pkts = c;
  }
  const pred = compileFilter(filter);
  if (typeof pred === 'string') return fail(`tshark: ${pred}\n    ${filter}`, 4);
  let sel = pkts.map((p, i) => ({ p, n: i + 1 })).filter((x) => pred(x.p));
  if (count) sel = sel.slice(0, count);
  const out: string[] = [];
  if (!quiet) {
    if (mode === 'fields') {
      if (!fields.length) return fail('tshark: "-T fields" was specified, but no fields were specified with "-e".');
      for (const { p } of sel) out.push(fields.map((f) => fieldText(p, f)).join('\t'));
    } else if (mode === 'verbose') out.push(...sel.map(({ p, n }) => verbose(p, n) + '\n'));
    else out.push(...sel.map(({ p, n }) => summaryLine(p, n)));
  }
  for (const z of stats) {
    if (z === 'conv,ip' || z === 'conv,tcp') {
      const m = new Map<string, { a: string; b: string; n: number }>();
      for (const { p } of sel) {
        const [x, y] = [p.src, p.dst].sort();
        const k = `${x}|${y}`;
        m.set(k, { a: x, b: y, n: (m.get(k)?.n ?? 0) + 1 });
      }
      out.push('================================================================================', `${z === 'conv,ip' ? 'IPv4' : 'TCP'} Conversations`, 'Filter:' + (filter || '<No Filter>'), `${'Address A'.padEnd(18)}${'Address B'.padEnd(18)}Frames`, ...[...m.values()].sort((u, v) => v.n - u.n).map((c) => `${c.a.padEnd(18)}${c.b.padEnd(18)}${c.n}`), '================================================================================');
    } else if (z === 'endpoints,ip') {
      const m = new Map<string, number>();
      for (const { p } of sel) for (const ip of [p.src, p.dst]) m.set(ip, (m.get(ip) ?? 0) + 1);
      out.push('================================================================================', 'IPv4 Endpoints', `${'Address'.padEnd(18)}Packets`, ...[...m.entries()].sort((u, v) => v[1] - u[1]).map(([ip, n]) => `${ip.padEnd(18)}${n}`), '================================================================================');
    } else return fail(`tshark: Invalid -z argument "${z}" (simulated: conv,ip conv,tcp endpoints,ip)`);
  }
  return ok(out.join('\n') + (out.length ? '\n' : ''));
};
function fieldText(p: CapPkt, f: string): string {
  switch (f) {
    case 'ip.src':
      return p.src;
    case 'ip.dst':
      return p.dst;
    case 'eth.src':
      return p.srcMac ?? '';
    case 'tcp.srcport':
      return String(p.sport);
    case 'tcp.dstport':
      return String(p.dport);
    case 'frame.time_relative':
      return p.t.toFixed(6);
    case 'frame.len':
      return String(p.len);
    case 'mbtcp.trans_id':
      return p.tid?.toString() ?? '';
    case 'mbtcp.unit_id':
      return p.unit?.toString() ?? '';
    case 'modbus.func_code':
      return p.fc?.toString() ?? '';
    case 'modbus.reference_num':
      return p.resp ? '' : (p.addr?.toString() ?? '');
    case 'modbus.word_cnt':
    case 'modbus.bit_cnt':
      return p.resp ? '' : (p.qty?.toString() ?? '');
    case 'modbus.regval_uint16':
      return (p.values ?? []).join(',');
    case 'modbus.exception_code':
      return p.exception?.toString() ?? '';
    case 'modbus.object_str_value':
      return p.ident ? Object.values(p.ident).join(',') : '';
    case '_ws.col.Info':
    case '_ws.col.info':
      return infoOf(p);
    case 'dnp3.al.func':
      return p.dnp3fc?.toString() ?? '';
    case 'dnp3.src':
      return p.dnp3src?.toString() ?? '';
    case 'dnp3.dst':
      return p.dnp3dst?.toString() ?? '';
    case 'iec60870_asdu.typeid':
      return p.iecType?.toString() ?? '';
    case 'iec60870_asdu.causetx':
      return p.iecCot?.toString() ?? '';
    case 'iec60870_asdu.addr':
      return p.iecCa?.toString() ?? '';
    case 'iec60870_asdu.ioa':
      return p.iecIoa?.toString() ?? '';
    case 'opcua.security_mode':
      return p.opcuaSec ?? '';
    default:
      return '';
  }
}
C.capinfos = (sh, a) => {
  const f = a.find((x) => !x.startsWith('-'));
  if (!f) return fail('usage: capinfos FILE');
  const c = capOf(sh, f);
  if (isOut(c)) return c;
  const dur = c.length ? c[c.length - 1].t - c[0].t : 0;
  const protos = [...new Set(c.map((p) => p.proto))].join(', ');
  return ok(`File name:           ${f}\nFile type:           SIMPCAP (simulated, text-encoded)\nNumber of packets:   ${c.length}\nCapture duration:    ${dur.toFixed(6)} seconds\nProtocols:           ${protos}\nData size:           ${c.reduce((n, p) => n + p.len, 0)} bytes\n`);
};

// ---------------- HMI & historian runtimes ----------------
function cfg(text: string | undefined): Record<string, string> {
  const o: Record<string, string> = {};
  for (const l of (text ?? '').split('\n')) {
    const m = l.replace(/#.*$/, '').match(/^\s*([\w.]+)\s*=\s*(.*?)\s*$/);
    if (m) o[m[1].toLowerCase()] = m[2];
  }
  return o;
}
function runtime(sh: Sh, kind: 'hmi' | 'historian', a: string[]): Out {
  const path = kind === 'hmi' ? '/opt/hmi/hmi.conf' : '/opt/historian/historian.conf';
  const c = cfg(sh.sys.fs[path]?.c);
  if (!sh.sys.fs[path]) return fail(`${kind}: not installed on this host`, 127);
  const unit = sh.sys.units.find((u) => u.name === kind);
  if (!unit || unit.active !== 'active') return fail(`${kind}: runtime is not running (systemctl status ${kind})`);
  const plc = c.plc;
  if (!plc) return fail(`${kind}: ${path} has no "plc =" entry`);
  const tags = (c.tags ?? 'TANK_LEVEL:input:0,SP_HIGH:holding:0,SP_LOW:holding:1,PUMP_CMD:coil:0').split(',').map((t) => {
    const [name, table, addr] = t.split(':');
    return { name, table, addr: Number(addr) };
  });
  const op = a[0] ?? 'status';
  const fcFor: Record<string, number> = { coil: 1, discrete: 2, input: 4, holding: 3 };
  if (op === 'status' || op === 'tags') {
    const rows: string[] = [];
    let bad = 0;
    for (const t of tags) {
      const r = modbusRequest(sh.cli.topo, sh.cli.dev.id, plc, { fc: fcFor[t.table] ?? 3, unit: Number(c.unit ?? 1), addr: t.addr, qty: 1 });
      if (!r.ok) bad++;
      rows.push(`  ${t.name.padEnd(14)} ${t.table.padEnd(8)} ${String(t.addr).padStart(3)}  ${r.ok ? String(r.resp!.values![0]).padStart(6) : '  ####'}  ${r.ok ? 'GOOD' : r.err === 'exception' ? `BAD (${EXC[r.resp!.exception!]})` : 'COMM FAIL'}`);
    }
    sh.cli.changed = true;
    log(sh.sys, kind, `poll ${plc}: ${tags.length - bad}/${tags.length} tags good`, bad ? 4 : 6);
    return ok(`${kind === 'hmi' ? 'HMI runtime' : 'Historian collector'} (simulated) – PLC ${plc} unit ${c.unit ?? 1}\n  TAG            TABLE    ADDR   VALUE  QUALITY\n${rows.join('\n')}\nCommunication: ${bad ? `${bad} tag(s) failing` : 'OK'}\n`);
  }
  if (op === 'write' && kind === 'hmi') {
    const [, name, val] = a;
    const t = tags.find((x) => x.name === name);
    if (!t || !['coil', 'holding'].includes(t.table)) return fail(`hmi: "${name}" is not a writable tag (coils and holding registers only)`);
    const r = modbusRequest(sh.cli.topo, sh.cli.dev.id, plc, { fc: t.table === 'coil' ? 5 : 6, unit: Number(c.unit ?? 1), addr: t.addr, qty: 1, values: [Number(val)] });
    sh.cli.changed = true;
    return r.ok ? ok(`Wrote ${name} = ${val}${r.resp!.note ? `\n!! ${r.resp!.note}` : ''}\n`) : fail(`Write ${name} failed: ${r.err === 'exception' ? EXC[r.resp!.exception!] : r.reason}`);
  }
  return fail(`usage: ${kind} status${kind === 'hmi' ? ' | hmi write TAG VALUE' : ''}`);
}
C.hmi = (sh, a) => runtime(sh, 'hmi', a);
C.historian = (sh, a) => runtime(sh, 'historian', a);

// ---------------- icsfw: industrial DPI firewall ----------------
const RULES = '/etc/icsfw/modbus.rules';
C.icsfw = (sh, a) => {
  if (!sh.sys.fs['/etc/icsfw']) return fail('icsfw: not installed on this host', 127);
  const op = a[0] ?? 'status';
  if (op === 'status') {
    if (sh.sys.icsfwLive === undefined) return ok('icsfw (simulated Modbus DPI engine): inactive – Modbus passes subject only to iptables.\n');
    const { rules } = parseIcsfw(sh.sys.icsfwLive);
    return ok(`icsfw (simulated Modbus DPI engine): active – ${rules.length} rule(s), implicit deny for Modbus\n${rules.map((r) => `  line ${String(r.line).padStart(2)}: ${r.action.padEnd(5)} ${r.src.padEnd(16)} ${r.dst.padEnd(16)} unit ${r.unit.padEnd(3)} funcs ${r.funcs === 'any' ? 'any' : r.funcs.join(',')}`).join('\n')}\n`);
  }
  if (!isRoot(sh)) return fail('icsfw: permission denied (sudo)');
  if (op === 'reload' || op === 'start') {
    const t = sh.sys.fs[RULES]?.c;
    if (t === undefined) return fail(`icsfw: ${RULES} not found`);
    const { rules, errors } = parseIcsfw(t);
    if (errors.length) return fail(`icsfw: ${RULES} has errors – keeping the previous policy\n${errors.join('\n')}`);
    sh.sys.icsfwLive = t;
    sh.cli.changed = true;
    kernLog(sh.sys, `icsfw: policy loaded (${rules.length} rules)`);
    return ok(`icsfw: loaded ${rules.length} rule(s) from ${RULES}\n`);
  }
  if (op === 'stop') {
    delete sh.sys.icsfwLive;
    sh.cli.changed = true;
    return ok('icsfw: stopped (Modbus no longer inspected)\n');
  }
  if (op === 'test') {
    const [, src, dst, fc, unit = '1'] = a;
    if (!src || !dst || !fc) return fail('usage: icsfw test SRC DST FUNC [UNIT]');
    const text = sh.sys.fs[RULES]?.c ?? '';
    const d = icsfwDecide(parseIcsfw(text).rules, src, dst, Number(unit), Number(fc));
    return ok(`${d.allow ? 'ALLOW' : 'DENY'} modbus ${src} -> ${dst} unit ${unit} FC ${fc} (${FC_NAMES[Number(fc)] ?? '?'}) – ${d.rule ? `rule line ${d.rule.line}` : 'implicit deny'} [tested against the file on disk]\n`);
  }
  return fail('usage: icsfw status | reload | stop | test SRC DST FUNC [UNIT]');
};

// ---------------- OPC UA and DNP3 ----------------
export interface OpcEndpoint { mode: 'None' | 'Sign' | 'SignAndEncrypt'; policy: string }
export function opcEndpoints(text: string | undefined): { endpoints: OpcEndpoint[]; anonymous: boolean; users: boolean; certTrust: string } {
  const c = cfg(text);
  const modes = (c.security_modes ?? 'None').split(',').map((x) => x.trim()).filter(Boolean) as OpcEndpoint['mode'][];
  const policies = (c.security_policies ?? 'None').split(',').map((x) => x.trim()).filter(Boolean);
  const endpoints: OpcEndpoint[] = [];
  for (const m of modes) {
    if (m === 'None') endpoints.push({ mode: 'None', policy: 'None' });
    else for (const p of policies.filter((x) => x !== 'None')) endpoints.push({ mode: m, policy: p });
  }
  return { endpoints, anonymous: /^(true|yes|1)$/i.test(c.allow_anonymous ?? 'true'), users: /^(true|yes|1)$/i.test(c.username_password ?? 'false'), certTrust: c.trust_all_client_certs === 'true' ? 'trust-all' : 'trust-list' };
}
const DEPRECATED = ['Basic128Rsa15', 'Basic256'];
C.uaclient = (sh, a) => {
  if (!sh.sys.installed.includes('opcua-client')) return fail("Command 'uaclient' not found (apt install opcua-client)", 127);
  const [op, url] = a;
  if (op !== 'endpoints' || !url) return fail('usage: uaclient endpoints opc.tcp://HOST:4840   (simulated OPC UA GetEndpoints)');
  const m = url.match(/^opc\.tcp:\/\/([^:/]+)(?::(\d+))?/);
  if (!m) return fail('uaclient: bad endpoint URL (opc.tcp://host:4840)');
  const ip = resolve(sh, m[1]);
  const port = Number(m[2] ?? 4840);
  const dev: Device | undefined = ip ? sh.cli.topo.devices.find((d) => d.ifaces.some((i) => i.ip === ip)) : undefined;
  if (!ip || !dev) return fail(`uaclient: BadHostUnknown (${m[1]})`);
  const c = connectService(sh.cli.topo, sh.cli.dev.id, ip, 'tcp', port, { learnArp: false });
  if (!c.ok) return fail(`uaclient: ${c.refused ? 'BadConnectionRejected' : 'BadTimeout'} – ${c.reason}`);
  const live = dev.sys?.icsLive?.opcua;
  if (live === undefined) return fail('uaclient: BadServerHalted (the OPC UA server has no loaded configuration)');
  const e = opcEndpoints(live);
  const rows = e.endpoints.map((x, i) => `  [${i}] SecurityMode: ${x.mode.padEnd(15)} SecurityPolicy: ${x.policy}${DEPRECATED.includes(x.policy) ? '   (DEPRECATED)' : ''}`);
  const tok = [...(e.anonymous ? ['Anonymous'] : []), ...(e.users ? ['UserName'] : []), 'X509Certificate'];
  return ok(`GetEndpoints ${url} (simulated)\n${rows.join('\n')}\n  UserIdentityTokens: ${tok.join(', ')}\n  Client certificate trust: ${e.certTrust}\n`);
};
export function dnp3Conf(text: string | undefined) {
  const c = cfg(text);
  return { sa: (c.secure_authentication ?? 'none').toLowerCase(), masters: (c.allowed_masters ?? 'any').split(',').map((x) => x.trim()).filter(Boolean), unsolicited: c.unsolicited ?? 'enabled', address: Number(c.outstation_address ?? 10) };
}
C['dnp3-master'] = (sh, a) => {
  const [op, host] = a;
  if (op !== 'poll' || !host) return fail('usage: dnp3-master poll HOST   (simulated DNP3 class 0 integrity poll, TCP 20000)');
  const ip = resolve(sh, host);
  const dev = ip ? sh.cli.topo.devices.find((d) => d.ifaces.some((i) => i.ip === ip)) : undefined;
  if (!ip || !dev) return fail(`dnp3-master: cannot resolve ${host}`);
  const c = connectService(sh.cli.topo, sh.cli.dev.id, ip, 'tcp', 20000, { learnArp: false });
  if (!c.ok) return fail(`dnp3-master: link failure – ${c.refused ? 'connection refused' : 'timeout'} (${c.reason})`);
  const conf = dnp3Conf(dev.sys?.icsLive?.dnp3);
  const me = sh.cli.dev.ifaces.find((i) => i.ip)?.ip ?? '';
  if (!conf.masters.includes('any') && !conf.masters.includes(me)) return fail(`dnp3-master: outstation ${conf.address} rejected the request – master ${me} is not in allowed_masters`);
  return ok(`DNP3 integrity poll (simulated) -> outstation ${conf.address} @ ${ip}:20000\n  Secure Authentication: ${conf.sa === 'none' ? 'DISABLED (requests are not authenticated)' : conf.sa.toUpperCase() + ' (challenge/response on critical requests)'}\n  Unsolicited responses: ${conf.unsolicited}\n  Binary inputs: [1 0 1 1]   Analog inputs: [13.2kV 412A 59.98Hz]\n`);
};

// ---------------- service restart hooks ----------------
const baseSystemctl = C.systemctl;
C.systemctl = (sh, a, stdin) => {
  const r = baseSystemctl(sh, a, stdin);
  const code = typeof r === 'string' ? 0 : r.code;
  const op = a.find((x) => !x.startsWith('-'));
  if (isRoot(sh) && code === 0 && ['restart', 'start', 'reload'].includes(op ?? '')) {
    const s: LinuxSys = sh.sys;
    if (a.includes('opcua-server')) s.icsLive = { ...(s.icsLive ?? {}), opcua: s.fs['/etc/opcua/server.conf']?.c ?? '' };
    if (a.includes('dnp3-outstation')) s.icsLive = { ...(s.icsLive ?? {}), dnp3: s.fs['/etc/dnp3/outstation.conf']?.c ?? '' };
    if (a.includes('icsfw')) {
      const t = s.fs[RULES]?.c;
      if (t !== undefined && !parseIcsfw(t).errors.length) s.icsfwLive = t;
    }
    sh.cli.changed = true;
  }
  return r;
};

// ---------------- physical walk-down (field tablet) ----------------
// Simulates what a technician does AT the cabinet during a walk-down: it is not a network action. Only hosts
// with the "field-kit" package (a field tablet) can use it, and every step is logged in the tablet's journal.
PKGS['field-kit'] = { bin: 'cabinet' };
C.cabinet = (sh, a) => {
  if (!sh.sys.installed.includes('field-kit')) return fail("Command 'cabinet' not found (it runs on the field tablet you carry to the cabinets)", 127);
  const cabs = sh.cli.topo.devices.filter((d) => d.ics?.cabinet);
  const find = (n?: string) => cabs.find((d) => d.hostname.toLowerCase() === (n ?? '').toLowerCase() || d.ics!.cabinet!.name.toLowerCase() === (n ?? '').toLowerCase());
  const [op, name, arg] = a;
  const show = (d: Device) => {
    const c = d.ics!.cabinet!;
    return `${c.name} (${d.hostname} – ${d.ics!.vendor} ${d.ics!.model})\n  Door:        ${c.locked ? 'LOCKED' : 'UNLOCKED'}\n  Keyswitch:   ${d.ics!.mode}${d.ics!.role === 'sis' ? (d.ics!.mode === 'RUN' ? '  (safety configuration read-only)' : '  (safety configuration can be changed)') : ''}\n  USB / maintenance ports: ${c.usbSealed ? 'sealed (tamper-evident seal intact)' : 'OPEN – no seal'}`;
  };
  if (!op || op === 'list') return ok(cabs.length ? cabs.map((d) => `${d.ics!.cabinet!.name.padEnd(14)} ${d.hostname}`).join('\n') + '\n' : '(no cabinets on this site)\n');
  const d = find(name);
  if (!d) return fail(`cabinet: no cabinet "${name ?? ''}" – try: cabinet list`);
  const c = d.ics!.cabinet!;
  const logIt = (msg: string) => log(sh.sys, 'walkdown', `${c.name}: ${msg} (by ${sh.user})`, 5);
  if (op === 'status') return ok(show(d) + '\n');
  if (op === 'key') {
    const m = (arg ?? '').toUpperCase();
    if (!['RUN', 'PROGRAM', 'REMOTE'].includes(m)) return fail('usage: cabinet key NAME RUN|PROGRAM|REMOTE');
    if (c.locked) return fail(`cabinet: ${c.name} is locked – unlock it with your key first (cabinet unlock ${c.name})`);
    d.ics!.mode = m as 'RUN';
    logIt(`keyswitch turned to ${m}`);
    sh.cli.changed = true;
    return ok(`You turn the key on ${c.name} to ${m}.\n`);
  }
  if (op === 'lock' || op === 'unlock') {
    c.locked = op === 'lock';
    logIt(`door ${op}ed`);
    sh.cli.changed = true;
    return ok(`${c.name} door ${op}ed.\n`);
  }
  if (op === 'seal-usb') {
    if (c.locked) return fail(`cabinet: ${c.name} is locked – unlock it first`);
    c.usbSealed = true;
    logIt('USB/maintenance ports sealed');
    sh.cli.changed = true;
    return ok(`Port blockers and a numbered tamper-evident seal fitted on ${c.name}.\n`);
  }
  return fail('usage: cabinet list | status NAME | unlock NAME | key NAME RUN|PROGRAM|REMOTE | seal-usb NAME | lock NAME');
};
