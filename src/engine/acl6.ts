// IPv6 access lists (Cisco IOS "ipv6 access-list NAME" + "ipv6 traffic-filter NAME in|out").
// IOS behaviour modelled: named lists only, sequence numbers (10, 20 …), first match wins, and the implicit
// entries at the end of every IPv6 ACL:
//    permit icmp any any nd-na
//    permit icmp any any nd-ns
//    deny ipv6 any any
// An explicit "deny ipv6 any any" (or "deny icmp any any") written by the learner therefore matches Neighbor
// Discovery BEFORE the implicit ND permits – the classic IPv6 ACL mistake that breaks neighbour resolution.
// A referenced but undefined ACL permits everything (IOS behaviour).
import { in6, isV6, norm6, parsePrefix6 } from './ipv6';
import type { Device } from './types';

export type Icmp6Type = 'echo-request' | 'echo-reply' | 'nd-ns' | 'nd-na' | 'router-solicitation' | 'router-advertisement' | 'time-exceeded' | 'unreachable' | 'packet-too-big';
export const ICMP6_TYPES: Icmp6Type[] = ['echo-request', 'echo-reply', 'nd-ns', 'nd-na', 'router-solicitation', 'router-advertisement', 'time-exceeded', 'unreachable', 'packet-too-big'];

export interface Pkt6 {
  proto: 'icmp' | 'tcp' | 'udp';
  sport?: number;
  dport?: number;
  icmpType?: Icmp6Type;
  reply?: boolean;
}
export type Match6 = { any: true } | { host: string } | { net: string; prefix: number };
export interface Ace6 {
  seq: number;
  action: 'permit' | 'deny';
  proto: 'ipv6' | 'icmp' | 'tcp' | 'udp';
  src: Match6;
  dst: Match6;
  sport?: number;
  dport?: number;
  dportHi?: number; // range dport dportHi
  icmpType?: Icmp6Type;
  log?: boolean;
  remark?: string;
  hits?: number;
}
export interface Acl6 {
  name: string;
  rules: Ace6[];
}

export const ECHO6: Pkt6 = { proto: 'icmp', icmpType: 'echo-request' };

const PORTS: Record<string, number> = { www: 80, http: 80, https: 443, ssh: 22, telnet: 23, domain: 53, ftp: 21, smtp: 25, snmp: 161, ntp: 123, tftp: 69, bgp: 179 };

export function matchAddr6(a: string, m: Match6): boolean {
  if ('any' in m) return true;
  if ('host' in m) return norm6(a) === norm6(m.host);
  return in6(a, m.net, m.prefix);
}

export function aceMatches(r: Ace6, src: string, dst: string, p: Pkt6): boolean {
  if (r.remark) return false;
  if (!matchAddr6(src, r.src) || !matchAddr6(dst, r.dst)) return false;
  if (r.proto !== 'ipv6' && r.proto !== p.proto) return false;
  if (r.icmpType && r.icmpType !== p.icmpType) return false;
  if (r.dport !== undefined && (r.dportHi !== undefined ? !(p.dport !== undefined && p.dport >= r.dport && p.dport <= r.dportHi) : r.dport !== p.dport)) return false;
  if (r.sport !== undefined && r.sport !== p.sport) return false;
  return true;
}

export interface Acl6Result {
  permit: boolean;
  seq?: number;
  implicit?: 'nd' | 'deny';
}

export function evalAcl6(dev: Device, name: string, src: string, dst: string, p: Pkt6, count = false): Acl6Result {
  const acl = dev.acls6?.find((a) => a.name === name);
  if (!acl) return { permit: true };
  for (const r of [...acl.rules].sort((a, b) => a.seq - b.seq)) {
    if (!aceMatches(r, src, dst, p)) continue;
    if (count) r.hits = (r.hits ?? 0) + 1;
    return { permit: r.action === 'permit', seq: r.seq };
  }
  if (p.proto === 'icmp' && (p.icmpType === 'nd-ns' || p.icmpType === 'nd-na')) return { permit: true, implicit: 'nd' };
  return { permit: false, implicit: 'deny' };
}

const fmtMatch = (m: Match6) => ('any' in m ? 'any' : 'host' in m ? `host ${m.host.toUpperCase()}` : `${m.net.toUpperCase()}/${m.prefix}`);
const PORT_NAME: Record<number, string> = { 80: 'www', 23: 'telnet', 53: 'domain', 21: 'ftp', 25: 'smtp', 161: 'snmp', 123: 'ntp', 69: 'tftp', 179: 'bgp' };
export function fmtAce6(r: Ace6): string {
  if (r.remark) return `remark ${r.remark}`;
  let s = `${r.action} ${r.proto} ${fmtMatch(r.src)}${r.sport !== undefined ? ` eq ${PORT_NAME[r.sport] ?? r.sport}` : ''} ${fmtMatch(r.dst)}`;
  if (r.dport !== undefined) s += r.dportHi !== undefined ? ` range ${r.dport} ${r.dportHi}` : ` eq ${PORT_NAME[r.dport] ?? r.dport}`;
  if (r.icmpType) s += ` ${r.icmpType}`;
  if (r.log) s += ' log';
  return s;
}

/** Parse "permit|deny PROTO SRC [eq P] DST [eq P] [icmp-type] [log]" (tokens after the action). */
export function parseAce6(action: 'permit' | 'deny', toks: string[], seq: number): Ace6 | string {
  let i = 0;
  const addr = (): Match6 | string => {
    const t = toks[i];
    if (t === undefined) return '% Incomplete command.';
    if (t.toLowerCase() === 'any') {
      i++;
      return { any: true };
    }
    if (t.toLowerCase() === 'host') {
      const a = toks[i + 1];
      if (!a || !isV6(a)) return '% Invalid IPv6 host address';
      i += 2;
      return { host: norm6(a) };
    }
    const pp = parsePrefix6(t);
    if (pp) {
      i++;
      return { net: pp.addr, prefix: pp.prefix };
    }
    if (isV6(t)) return `% Invalid input: an IPv6 ACL needs "host ${t}" or a prefix such as ${t}/64 (no wildcard masks in IPv6)`;
    return "% Invalid input detected at '^' marker.";
  };
  let hi: number | undefined;
  const port = (): number | string | undefined => {
    if (toks[i] === 'range') {
      const a = Number(toks[i + 1]);
      const b = Number(toks[i + 2]);
      i += 3;
      if (!(Number.isInteger(a) && Number.isInteger(b) && a > 0 && b >= a && b < 65536)) return '% Invalid port range';
      hi = b;
      return a;
    }
    if (toks[i] !== 'eq') return undefined;
    const v = toks[i + 1];
    i += 2;
    const n = v !== undefined ? (PORTS[v.toLowerCase()] ?? Number(v)) : NaN;
    return Number.isInteger(n) && n > 0 && n < 65536 ? n : '% Invalid port';
  };
  const proto = (toks[i++] ?? '').toLowerCase();
  if (!['ipv6', 'icmp', 'tcp', 'udp'].includes(proto)) return proto === 'ip' ? '% Invalid protocol: IPv6 ACLs use "ipv6", not "ip"' : '% Invalid protocol (ipv6 | icmp | tcp | udp)';
  const src = addr();
  if (typeof src === 'string') return src;
  const sport = proto === 'tcp' || proto === 'udp' ? port() : undefined;
  if (typeof sport === 'string') return sport;
  const dst = addr();
  if (typeof dst === 'string') return dst;
  hi = undefined; // a source range is not supported; only the destination range is kept
  const dport = proto === 'tcp' || proto === 'udp' ? port() : undefined;
  if (typeof dport === 'string') return dport;
  const r: Ace6 = { seq, action, proto: proto as Ace6['proto'], src, dst, ...(sport !== undefined ? { sport } : {}), ...(dport !== undefined ? { dport } : {}), ...(hi !== undefined ? { dportHi: hi } : {}) };
  while (i < toks.length) {
    const t = toks[i++].toLowerCase();
    if (proto === 'icmp' && (ICMP6_TYPES as string[]).includes(t)) r.icmpType = t as Icmp6Type;
    else if (proto === 'icmp' && t === 'echo') r.icmpType = 'echo-request';
    else if (t === 'log' || t === 'log-input') r.log = true;
    else return `% Invalid input detected at '^' marker. ("${t}" is not supported here)`;
  }
  return r;
}
