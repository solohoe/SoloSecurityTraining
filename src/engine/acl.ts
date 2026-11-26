// Packet filtering: Cisco-style standard/extended ACLs and a Linux ufw-style host firewall.
import { inSubnet, ipToInt, isValidIp } from './ip';
import type { Acl, AclRule, AddrMatch, Device, HostFirewall, Proto } from './types';

export interface Pkt {
  proto: Proto;
  sport?: number;
  dport?: number;
  icmpType?: 'echo' | 'echo-reply';
  reply?: boolean; // part of an established flow (return traffic)
  app?: { proto: 'modbus'; fc: number; unit: number }; // application layer (industrial DPI)
}

export const ECHO: Pkt = { proto: 'icmp', icmpType: 'echo' };

export function matchAddr(ip: string, m: AddrMatch | undefined): boolean {
  if (!m || m.any) return true;
  const w = ipToInt(m.wildcard ?? '0.0.0.0');
  return ((ipToInt(ip) & ~w) >>> 0) === ((ipToInt(m.ip!) & ~w) >>> 0);
}

export function ruleMatches(r: AclRule, kind: Acl['kind'], src: string, dst: string, p: Pkt): boolean {
  if (!matchAddr(src, r.src)) return false;
  if (kind === 'standard') return true;
  if (!matchAddr(dst, r.dst)) return false;
  if (r.proto !== 'ip' && r.proto !== p.proto) return false;
  if (r.proto === 'icmp' && r.icmpType && r.icmpType !== p.icmpType) return false;
  if (r.dport !== undefined && r.dport !== p.dport) return false;
  if (r.sport !== undefined && r.sport !== p.sport) return false;
  if (r.established && !(p.proto === 'tcp' && p.reply)) return false;
  return true;
}

/** Returns null if permitted, or a description of the deny. A referenced but undefined ACL permits all (IOS behaviour). */
export function evalAcl(dev: Device, name: string, src: string, dst: string, p: Pkt, count = false): { permit: boolean; line?: number; implicit?: boolean } {
  const acl = dev.acls?.find((a) => a.name === name);
  if (!acl) return { permit: true };
  const rules = acl.rules.filter((r) => !r.remark);
  for (let i = 0; i < rules.length; i++) {
    if (ruleMatches(rules[i], acl.kind, src, dst, p)) {
      if (count) rules[i].hits = (rules[i].hits ?? 0) + 1;
      return { permit: rules[i].action === 'permit', line: (i + 1) * 10 };
    }
  }
  return { permit: false, implicit: true };
}

export function fmtAddr(m: AddrMatch | undefined) {
  if (!m || m.any) return 'any';
  if (!m.wildcard || m.wildcard === '0.0.0.0') return `host ${m.ip}`;
  return `${m.ip} ${m.wildcard}`;
}

export function fmtRule(r: AclRule, kind: Acl['kind']) {
  if (r.remark) return `remark ${r.remark}`;
  if (kind === 'standard') return `${r.action} ${fmtAddr(r.src)}`;
  let s = `${r.action} ${r.proto} ${fmtAddr(r.src)}${r.sport !== undefined ? ' eq ' + r.sport : ''} ${fmtAddr(r.dst)}`;
  if (r.dport !== undefined) s += ` eq ${r.dport}`;
  if (r.icmpType) s += ` ${r.icmpType}`;
  if (r.established) s += ' established';
  return s;
}

const PORT_NAMES: Record<string, number> = { www: 80, http: 80, https: 443, ssh: 22, telnet: 23, domain: 53, dns: 53, ftp: 21, smtp: 25, snmp: 161, ntp: 123, bootps: 67, bootpc: 68, tftp: 69, rdp: 3389 };

/** Parse an extended/standard ACE from tokens (after permit|deny). Returns rule or error string. */
export function parseAce(action: 'permit' | 'deny', kind: Acl['kind'], toks: string[]): AclRule | string {
  let i = 0;
  const addr = (): AddrMatch | string => {
    const t = toks[i];
    if (t === undefined) return '% Incomplete command.';
    if (t === 'any') {
      i++;
      return { any: true };
    }
    if (t === 'host') {
      const ip = toks[i + 1];
      if (!ip || !isValidIp(ip)) return '% Invalid host address';
      i += 2;
      return { ip, wildcard: '0.0.0.0' };
    }
    if (isValidIp(t)) {
      const w = toks[i + 1];
      if (w && isValidIp(w)) {
        i += 2;
        return { ip: t, wildcard: w };
      }
      i++;
      return { ip: t, wildcard: '0.0.0.0' };
    }
    return "% Invalid input detected at '^' marker.";
  };
  const port = (): number | string | undefined => {
    if (toks[i] !== 'eq') return undefined;
    const v = toks[i + 1];
    i += 2;
    const n = v !== undefined ? (PORT_NAMES[v] ?? Number(v)) : NaN;
    return Number.isInteger(n) && n > 0 && n < 65536 ? n : '% Invalid port';
  };
  if (kind === 'standard') {
    const src = addr();
    if (typeof src === 'string') return src;
    if (i < toks.length) return "% Invalid input detected at '^' marker. (standard ACLs match source only – use an extended ACL)";
    return { action, proto: 'ip', src };
  }
  const proto = toks[i++] as AclRule['proto'];
  if (!['ip', 'icmp', 'tcp', 'udp'].includes(proto)) return "% Invalid protocol (ip | icmp | tcp | udp)";
  const src = addr();
  if (typeof src === 'string') return src;
  const sport = proto === 'tcp' || proto === 'udp' ? port() : undefined;
  if (typeof sport === 'string') return sport;
  const dst = addr();
  if (typeof dst === 'string') return dst;
  const dport = proto === 'tcp' || proto === 'udp' ? port() : undefined;
  if (typeof dport === 'string') return dport;
  const rule: AclRule = { action, proto, src, dst, ...(sport !== undefined ? { sport } : {}), ...(dport !== undefined ? { dport } : {}) };
  while (i < toks.length) {
    const t = toks[i++];
    if (proto === 'icmp' && (t === 'echo' || t === 'echo-reply')) rule.icmpType = t;
    else if (proto === 'tcp' && t === 'established') rule.established = true;
    else if (t === 'log') continue;
    else return `% Invalid input detected at '^' marker. ("${t}" is not supported here)`;
  }
  return rule;
}

// ---------- host firewall (ufw) ----------

export function hostFirewallAllows(fw: HostFirewall | undefined, src: string, p: Pkt): { allow: boolean; why?: string } {
  if (!fw || !fw.enabled) return { allow: true };
  if (p.reply) return { allow: true }; // stateful: return traffic of established flows
  if (p.proto === 'icmp') return { allow: true }; // ufw's before.rules accept ICMP echo by default
  for (let i = 0; i < fw.rules.length; i++) {
    const r = fw.rules[i];
    if (r.port !== undefined && r.port !== p.dport) continue;
    if (r.proto && r.proto !== p.proto) continue;
    if (r.from && !inSubnet(src, r.from, r.fromPrefix ?? 32)) continue;
    return { allow: r.action === 'allow', why: `ufw rule [${i + 1}] ${r.action.toUpperCase()}` };
  }
  return { allow: fw.defaultIn === 'allow', why: `ufw default ${fw.defaultIn} (incoming)` };
}
