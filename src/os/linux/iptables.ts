// Simulated netfilter (iptables, filter table) for Linux hosts and Linux firewalls/routers.
// Rules are evaluated in order by the network engine (INPUT for packets to the host, FORWARD for routed
// packets) with connection tracking reduced to NEW vs ESTABLISHED (return traffic of a permitted flow).
import type { LinuxSys } from '../../engine/types';
import { inSubnet, parseCidr } from '../../engine/ip';
import type { Pkt } from '../../engine/acl';
import { syslogDate, hostOf } from './sys';

export type Chain = 'INPUT' | 'FORWARD' | 'OUTPUT';
export type Target = 'ACCEPT' | 'DROP' | 'REJECT' | 'LOG';
export interface IptRule {
  proto?: 'tcp' | 'udp' | 'icmp' | 'all';
  src?: string;
  dst?: string;
  in?: string;
  out?: string;
  sport?: string; // "22" or "1024:65535"
  dport?: string; // "443", "8000:8080" or multiport "80,443"
  state?: string[]; // NEW ESTABLISHED RELATED INVALID
  neg?: { src?: boolean; dst?: boolean; in?: boolean; out?: boolean };
  target: Target;
  logPrefix?: string;
  comment?: string;
  pkts: number;
}
export interface Ipt {
  policy: Record<Chain, 'ACCEPT' | 'DROP'>;
  rules: Record<Chain, IptRule[]>;
}
export const newIpt = (): Ipt => ({ policy: { INPUT: 'ACCEPT', FORWARD: 'ACCEPT', OUTPUT: 'ACCEPT' }, rules: { INPUT: [], FORWARD: [], OUTPUT: [] } });
export const iptActive = (s?: LinuxSys) => !!s?.ipt && (Object.values(s.ipt.rules).some((r) => r.length) || Object.values(s.ipt.policy).some((p) => p === 'DROP'));
export const ipForward = (s?: LinuxSys) => s?.sysctl?.['net.ipv4.ip_forward'] === '1';

function portMatch(spec: string | undefined, p: number | undefined) {
  if (!spec) return true;
  if (p === undefined) return false;
  return spec.split(',').some((x) => {
    const [a, b] = x.split(':');
    return b !== undefined ? p >= Number(a || 0) && p <= Number(b || 65535) : p === Number(a);
  });
}
function addrMatch(spec: string | undefined, ip: string) {
  if (!spec) return true;
  if (spec.includes('/')) {
    const c = parseCidr(spec);
    return !!c && inSubnet(ip, c.ip, c.prefix);
  }
  return spec === ip;
}
export interface IptPacket {
  pkt: Pkt;
  src: string;
  dst: string;
  in?: string;
  out?: string;
}
export function ruleMatches(r: IptRule, p: IptPacket): boolean {
  const neg = r.neg ?? {};
  if (r.proto && r.proto !== 'all' && r.proto !== p.pkt.proto) return false;
  if (r.src && addrMatch(r.src, p.src) === !!neg.src) return false;
  if (r.dst && addrMatch(r.dst, p.dst) === !!neg.dst) return false;
  if (r.in && (r.in === p.in) === !!neg.in) return false;
  if (r.out && (r.out === p.out) === !!neg.out) return false;
  if (!portMatch(r.sport, p.pkt.sport)) return false;
  if (!portMatch(r.dport, p.pkt.dport)) return false;
  if (r.state?.length) {
    const st = p.pkt.reply ? 'ESTABLISHED' : 'NEW';
    if (!r.state.includes(st)) return false;
  }
  return true;
}
/** Walk a chain. Counters and LOG lines are recorded on the system. */
export function iptEvaluate(s: LinuxSys, chain: Chain, p: IptPacket): { allow: boolean; why: string } {
  const ipt = s.ipt!;
  const list = ipt.rules[chain];
  for (let i = 0; i < list.length; i++) {
    const r = list[i];
    if (!ruleMatches(r, p)) continue;
    r.pkts++;
    if (r.target === 'LOG') {
      kernLog(s, `${r.logPrefix ?? ''}IN=${p.in ?? ''} OUT=${p.out ?? ''} SRC=${p.src} DST=${p.dst} PROTO=${p.pkt.proto.toUpperCase()}${p.pkt.sport !== undefined ? ` SPT=${p.pkt.sport}` : ''}${p.pkt.dport !== undefined ? ` DPT=${p.pkt.dport}` : ''}`);
      continue;
    }
    if (r.target === 'ACCEPT') return { allow: true, why: `${chain} rule ${i + 1} ACCEPT` };
    return { allow: false, why: `iptables ${chain} rule ${i + 1}: ${ruleSpec(r)} → ${r.target}` };
  }
  return ipt.policy[chain] === 'ACCEPT' ? { allow: true, why: `${chain} policy ACCEPT` } : { allow: false, why: `iptables ${chain} chain policy DROP – no rule matched${p.pkt.reply ? ' (this is return traffic: is there an ESTABLISHED,RELATED rule?)' : ''}` };
}
export function kernLog(s: LinuxSys, msg: string) {
  s.clock += 1000;
  s.journal.push({ t: s.clock, unit: 'kernel', prio: 4, msg });
  const line = `${syslogDate(s.clock)} ${hostOf(s)} kernel: [${((s.clock - Date.UTC(2026, 10, 2, 7, 0, 0)) / 1000).toFixed(6).padStart(12)}] ${msg}\n`;
  for (const f of ['/var/log/kern.log', '/var/log/syslog']) {
    const n = s.fs[f];
    if (n) n.c = ((n.c ?? '') + line).split('\n').slice(-400).join('\n');
  }
}

// ---------------- formatting ----------------
export function ruleSpec(r: IptRule): string {
  const o: string[] = [];
  const n = r.neg ?? {};
  if (r.src) o.push(`${n.src ? '! ' : ''}-s ${r.src.includes('/') ? r.src : r.src + '/32'}`);
  if (r.dst) o.push(`${n.dst ? '! ' : ''}-d ${r.dst.includes('/') ? r.dst : r.dst + '/32'}`);
  if (r.in) o.push(`${n.in ? '! ' : ''}-i ${r.in}`);
  if (r.out) o.push(`${n.out ? '! ' : ''}-o ${r.out}`);
  if (r.proto && r.proto !== 'all') o.push(`-p ${r.proto}`);
  if (r.dport?.includes(',') || r.sport?.includes(',')) o.push(`-m multiport${r.sport ? ` --sports ${r.sport}` : ''}${r.dport ? ` --dports ${r.dport}` : ''}`);
  else {
    if (r.proto && (r.sport || r.dport)) o.push(`-m ${r.proto}`);
    if (r.sport) o.push(`--sport ${r.sport}`);
    if (r.dport) o.push(`--dport ${r.dport}`);
  }
  if (r.state?.length) o.push(`-m conntrack --ctstate ${r.state.join(',')}`);
  if (r.comment) o.push(`-m comment --comment "${r.comment}"`);
  o.push(`-j ${r.target}`);
  if (r.logPrefix) o.push(`--log-prefix "${r.logPrefix}"`);
  return o.join(' ');
}
export function iptSave(s: LinuxSys): string {
  const ipt = s.ipt ?? newIpt();
  const out = ['# Generated by iptables-save (simulated)', '*filter'];
  for (const c of ['INPUT', 'FORWARD', 'OUTPUT'] as Chain[]) out.push(`:${c} ${ipt.policy[c]} [0:0]`);
  for (const c of ['INPUT', 'FORWARD', 'OUTPUT'] as Chain[]) for (const r of ipt.rules[c]) out.push(`-A ${c} ${ruleSpec(r)}`);
  out.push('COMMIT', '# Completed');
  return out.join('\n') + '\n';
}
function listChain(s: LinuxSys, c: Chain, verbose: boolean, numbers: boolean): string {
  const ipt = s.ipt!;
  const head = `Chain ${c} (policy ${ipt.policy[c]}${verbose ? ` ${ipt.rules[c].reduce((n, r) => n + r.pkts, 0)} packets` : ''})`;
  const cols = `${numbers ? 'num  ' : ''}${verbose ? ' pkts ' : ''}target     prot opt ${verbose ? 'in     out    ' : ''}source               destination`;
  const rows = ipt.rules[c].map((r, i) => {
    const extra: string[] = [];
    if (r.sport) extra.push(r.sport.includes(',') ? `multiport sports ${r.sport}` : `${r.proto} spt${r.sport.includes(':') ? 's' : ''}:${r.sport}`);
    if (r.dport) extra.push(r.dport.includes(',') ? `multiport dports ${r.dport}` : `${r.proto} dpt${r.dport.includes(':') ? 's' : ''}:${r.dport}`);
    if (r.state) extra.push(`ctstate ${r.state.join(',')}`);
    if (r.comment) extra.push(`/* ${r.comment} */`);
    if (r.logPrefix) extra.push(`LOG flags 0 level 4 prefix "${r.logPrefix}"`);
    const n = r.neg ?? {};
    const src = (n.src ? '!' : '') + (r.src ?? '0.0.0.0/0');
    const dst = (n.dst ? '!' : '') + (r.dst ?? '0.0.0.0/0');
    return `${numbers ? String(i + 1).padEnd(5) : ''}${verbose ? String(r.pkts).padStart(5) + ' ' : ''}${r.target.padEnd(10)} ${(r.proto ?? 'all').padEnd(4)} --  ${verbose ? `${((n.in ? '!' : '') + (r.in ?? '*')).padEnd(6)} ${((n.out ? '!' : '') + (r.out ?? '*')).padEnd(6)} ` : ''}${src.padEnd(20)} ${dst.padEnd(20)} ${extra.join(' ')}`.trimEnd();
  });
  return [head, cols, ...rows].join('\n');
}

// ---------------- command ----------------
export interface IptResult {
  out?: string;
  err?: string;
}
const CHAINS = ['INPUT', 'FORWARD', 'OUTPUT'];
function parseSpec(a: string[]): { rule?: IptRule; err?: string } {
  const r: IptRule = { target: 'ACCEPT', pkts: 0 };
  let target: string | undefined;
  let neg = false;
  const setNeg = (k: 'src' | 'dst' | 'in' | 'out') => {
    if (neg) (r.neg ??= {})[k] = true;
    neg = false;
  };
  for (let i = 0; i < a.length; i++) {
    const x = a[i];
    const v = a[i + 1];
    const need = () => {
      if (v === undefined) throw new Error(`option "${x}" requires an argument`);
      i++;
      return v;
    };
    try {
      switch (x) {
        case '!':
          neg = true;
          break;
        case '-p':
        case '--protocol': {
          const p = need().toLowerCase();
          if (!['tcp', 'udp', 'icmp', 'all'].includes(p)) return { err: `iptables v1.8.10 (nf_tables): unknown protocol "${p}" specified` };
          r.proto = p as IptRule['proto'];
          break;
        }
        case '-s':
        case '--source':
          r.src = need().replace(/\/32$/, '');
          if (!/^\d+\.\d+\.\d+\.\d+(\/\d+)?$/.test(r.src)) return { err: `iptables v1.8.10 (nf_tables): host/network \`${r.src}' not found` };
          setNeg('src');
          break;
        case '-d':
        case '--destination':
          r.dst = need().replace(/\/32$/, '');
          if (!/^\d+\.\d+\.\d+\.\d+(\/\d+)?$/.test(r.dst)) return { err: `iptables v1.8.10 (nf_tables): host/network \`${r.dst}' not found` };
          setNeg('dst');
          break;
        case '-i':
        case '--in-interface':
          r.in = need();
          setNeg('in');
          break;
        case '-o':
        case '--out-interface':
          r.out = need();
          setNeg('out');
          break;
        case '--dport':
        case '--destination-port':
        case '--dports':
          r.dport = need();
          break;
        case '--sport':
        case '--source-port':
        case '--sports':
          r.sport = need();
          break;
        case '-m':
        case '--match':
          need();
          break;
        case '--state':
        case '--ctstate':
          r.state = need().toUpperCase().split(',');
          if (r.state.some((s) => !['NEW', 'ESTABLISHED', 'RELATED', 'INVALID'].includes(s))) return { err: `iptables v1.8.10 (nf_tables): Bad ctstate "${r.state.join(',')}"` };
          break;
        case '--comment':
          r.comment = need();
          break;
        case '-j':
        case '--jump':
          target = need().toUpperCase();
          break;
        case '--log-prefix':
          r.logPrefix = need();
          break;
        case '--reject-with':
        case '--log-level':
          need();
          break;
        default:
          return { err: `iptables v1.8.10 (nf_tables): unknown option "${x}"\nTry \`iptables -h' or 'iptables --help' for more information.` };
      }
    } catch (e) {
      return { err: `iptables v1.8.10 (nf_tables): ${(e as Error).message}` };
    }
  }
  if ((r.dport || r.sport) && (!r.proto || r.proto === 'all' || r.proto === 'icmp')) return { err: 'iptables v1.8.10 (nf_tables): unknown option "--dport"\n(simulator: ports need -p tcp or -p udp first)' };
  if (!target) return { err: 'iptables: a rule needs a target: -j ACCEPT | DROP | REJECT | LOG' };
  if (!['ACCEPT', 'DROP', 'REJECT', 'LOG'].includes(target)) return { err: `iptables v1.8.10 (nf_tables): Couldn't load target \`${target}':No such file or directory\n(simulator: custom chains are not simulated – use ACCEPT, DROP, REJECT or LOG)` };
  r.target = target as Target;
  return { rule: r };
}
const same = (a: IptRule, b: IptRule) => ruleSpec(a) === ruleSpec(b);

/** iptables [-t filter] COMMAND … ; returns output or an error string. Caller checks root. */
export function iptCommand(s: LinuxSys, argv: string[]): IptResult {
  let a = [...argv];
  const ti = a.indexOf('-t');
  if (ti >= 0) {
    if (a[ti + 1] !== 'filter') return { err: `iptables v1.8.10 (nf_tables): table '${a[ti + 1]}' is not simulated (only the filter table)` };
    a.splice(ti, 2);
  }
  const verbose = a.some((x) => x === '-v' || /^-[nvL]*v[nvL]*$/.test(x));
  const numbers = a.includes('--line-numbers');
  a = a.filter((x) => x !== '-n' && x !== '-v' && x !== '--line-numbers' && x !== '-nv' && x !== '-vn');
  s.ipt ??= newIpt();
  const ipt = s.ipt;
  const cmd = a[0];
  const chainArg = (i = 1): Chain | undefined => (CHAINS.includes(a[i]) ? (a[i] as Chain) : undefined);
  if (!cmd) return { err: "iptables v1.8.10 (nf_tables): no command specified\nTry `iptables -h' or 'iptables --help' for more information." };
  if (/^-[nv]*L[nv]*$/.test(cmd) || cmd === '--list') {
    const c = chainArg();
    if (a[1] && !c) return { err: `iptables: No chain/target/match by that name.` };
    return { out: (c ? [c] : (CHAINS as Chain[])).map((x) => listChain(s, x, verbose || cmd.includes('v'), numbers)).join('\n\n') + '\n' };
  }
  if (cmd === '-S' || cmd === '--list-rules') {
    const c = chainArg();
    const lines: string[] = [];
    for (const x of c ? [c] : (CHAINS as Chain[])) {
      lines.push(`-P ${x} ${ipt.policy[x]}`);
      for (const r of ipt.rules[x]) lines.push(`-A ${x} ${ruleSpec(r)}`);
    }
    return { out: lines.join('\n') + '\n' };
  }
  if (cmd === '-N' || cmd === '-X' || cmd === '-E') return { err: 'iptables: custom chains are not simulated (use INPUT, FORWARD and OUTPUT)' };
  if (cmd === '-F' || cmd === '--flush') {
    const c = chainArg();
    for (const x of c ? [c] : (CHAINS as Chain[])) ipt.rules[x] = [];
    return {};
  }
  if (cmd === '-Z' || cmd === '--zero') {
    for (const x of CHAINS as Chain[]) ipt.rules[x].forEach((r) => (r.pkts = 0));
    return {};
  }
  const c = chainArg();
  if (!c) return { err: `iptables v1.8.10 (nf_tables): ${a[1] ? `Chain '${a[1]}' does not exist` : 'option requires a chain'}\n(simulated chains: INPUT, FORWARD, OUTPUT)` };
  if (cmd === '-P' || cmd === '--policy') {
    const p = (a[2] ?? '').toUpperCase();
    if (p !== 'ACCEPT' && p !== 'DROP') return { err: `iptables v1.8.10 (nf_tables): Bad policy name. Run \`dmesg' for more information.` };
    ipt.policy[c] = p;
    return {};
  }
  if (cmd === '-A' || cmd === '--append') {
    const r = parseSpec(a.slice(2));
    if (r.err) return { err: r.err };
    ipt.rules[c].push(r.rule!);
    return {};
  }
  if (cmd === '-I' || cmd === '--insert') {
    const hasNum = /^\d+$/.test(a[2] ?? '');
    const pos = hasNum ? Number(a[2]) : 1;
    if (pos < 1 || pos > ipt.rules[c].length + 1) return { err: 'iptables: Index of insertion too big.' };
    const r = parseSpec(a.slice(hasNum ? 3 : 2));
    if (r.err) return { err: r.err };
    ipt.rules[c].splice(pos - 1, 0, r.rule!);
    return {};
  }
  if (cmd === '-R' || cmd === '--replace') {
    const pos = Number(a[2]);
    if (!pos || pos > ipt.rules[c].length) return { err: 'iptables: Index of replacement too big.' };
    const r = parseSpec(a.slice(3));
    if (r.err) return { err: r.err };
    ipt.rules[c][pos - 1] = r.rule!;
    return {};
  }
  if (cmd === '-D' || cmd === '--delete') {
    if (/^\d+$/.test(a[2] ?? '')) {
      const pos = Number(a[2]);
      if (pos < 1 || pos > ipt.rules[c].length) return { err: 'iptables: Index of deletion too big.' };
      ipt.rules[c].splice(pos - 1, 1);
      return {};
    }
    const r = parseSpec(a.slice(2));
    if (r.err) return { err: r.err };
    const i = ipt.rules[c].findIndex((x) => same(x, r.rule!));
    if (i < 0) return { err: 'iptables: Bad rule (does a matching rule exist in that chain?).' };
    ipt.rules[c].splice(i, 1);
    return {};
  }
  if (cmd === '-C' || cmd === '--check') {
    const r = parseSpec(a.slice(2));
    if (r.err) return { err: r.err };
    return ipt.rules[c].some((x) => same(x, r.rule!)) ? {} : { err: 'iptables: Bad rule (does a matching rule exist in that chain?).' };
  }
  return { err: `iptables v1.8.10 (nf_tables): unknown option "${cmd}"` };
}

/** iptables-restore: parse iptables-save format. */
export function iptRestore(s: LinuxSys, text: string): IptResult {
  const fresh = newIpt();
  let inFilter = false;
  const tmp: LinuxSys = { ...s, ipt: fresh };
  for (const [n, raw] of text.split('\n').entries()) {
    const line = raw.trim();
    if (!line || line.startsWith('#')) continue;
    if (line.startsWith('*')) {
      inFilter = line === '*filter';
      continue;
    }
    if (!inFilter) continue;
    if (line === 'COMMIT') continue;
    const pm = line.match(/^:(\w+)\s+(ACCEPT|DROP|-)/);
    if (pm) {
      if (CHAINS.includes(pm[1]) && pm[2] !== '-') fresh.policy[pm[1] as Chain] = pm[2] as 'ACCEPT' | 'DROP';
      continue;
    }
    const argv = line.match(/"[^"]*"|\S+/g)!.map((x) => x.replace(/^"|"$/g, ''));
    const r = iptCommand(tmp, argv);
    if (r.err) return { err: `iptables-restore v1.8.10 (nf_tables): line ${n + 1} failed\n${r.err}` };
  }
  s.ipt = fresh;
  return {};
}
