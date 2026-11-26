// IOS switch commands for Layer-2 security (Phase 9): port security, DHCP snooping, Dynamic ARP Inspection,
// MAC address table and err-disabled status.
import { bindingsOf, camOverflow, ciscoMac, hostOnPort, macsHeard, normMac, operTrunk, portSecState, type SwitchL2Sec } from '../engine/l2sec';
import { stp } from '../engine/l2';
import { getIface, ifaceStatus, operUp, resolveIfaceName, shortIfName } from '../engine/network';
import { isValidIp } from '../engine/ip';
import type { Device, Iface } from '../engine/types';
import type { CliCtx, IosMode } from './types';

interface Pat {
  p: string;
  modes: IosMode[];
  kinds?: ('router' | 'switch')[];
  changes?: boolean;
  run: (ctx: CliCtx, params: string[]) => string;
}

const EXEC: IosMode[] = ['exec', 'priv'];
const SW: ('switch')[] = ['switch'];
const cur = (c: CliCtx) => getIface(c.dev, c.session.iface!)!;
const sec = (d: Device): SwitchL2Sec => (d.l2sec ??= {});

function vlanList(s: string): number[] | null {
  const out: number[] = [];
  for (const part of s.split(',')) {
    const m = part.match(/^(\d+)(?:-(\d+))?$/);
    if (!m) return null;
    const a = Number(m[1]);
    const b = m[2] ? Number(m[2]) : a;
    if (a < 1 || b > 4094 || b < a) return null;
    for (let v = a; v <= b; v++) out.push(v);
  }
  return out;
}
const fmtVlans = (v: number[]) => (v.length ? [...v].sort((a, b) => a - b).join(',') : 'none');

function psec(c: CliCtx, f: (i: Iface) => string | void): string {
  const i = cur(c);
  if (i.mode === 'trunk') return `(simulator) Port security is only simulated on access ports – ${shortIfName(i.name)} is a trunk.`;
  if (!i.portSec) return `Port security is not enabled on ${shortIfName(i.name)}: enter "switchport port-security" first.`;
  return f(i) || '';
}

function setVlans(c: CliCtx, key: 'snoopVlans' | 'daiVlans', list: string, add: boolean) {
  const v = vlanList(list);
  if (!v) return '% Invalid VLAN list';
  const s = sec(c.dev);
  const curV = new Set(s[key] ?? []);
  for (const x of v) add ? curV.add(x) : curV.delete(x);
  s[key] = [...curV].sort((a, b) => a - b);
  return '';
}

const upFn = (c: CliCtx) => (p: string) => operUp(c.topo, c.dev.id, p) || ifaceStatus(c.topo, c.dev.id, p).status === 'err-disabled';

export const L2SEC_PATTERNS: Pat[] = [
  // ---- port security (interface)
  { p: 'switchport port-security', modes: ['if'], kinds: SW, changes: true, run: (c) => {
    const i = cur(c);
    if (i.mode === 'trunk') return `(simulator) Port security is only simulated on access ports – ${shortIfName(i.name)} is a trunk.`;
    i.portSec ??= { max: 1, violation: 'shutdown', macs: [] };
    return '';
  } },
  { p: 'no switchport port-security', modes: ['if'], kinds: SW, changes: true, run: (c) => (delete cur(c).portSec, '') },
  { p: 'switchport port-security maximum <n>', modes: ['if'], kinds: SW, changes: true, run: (c, [n]) => psec(c, (i) => {
    const v = Number(n);
    if (!Number.isInteger(v) || v < 1 || v > 132) return '% Invalid input: maximum must be 1-132';
    if (v < i.portSec!.macs.length) return `% Cannot set maximum below the ${i.portSec!.macs.length} configured secure MAC address(es)`;
    i.portSec!.max = v;
  }) },
  { p: 'switchport port-security violation <mode>', modes: ['if'], kinds: SW, changes: true, run: (c, [m]) => psec(c, (i) => {
    const mode = ['shutdown', 'restrict', 'protect'].find((x) => x.startsWith(m.toLowerCase()));
    if (!mode) return '% Invalid input: violation must be shutdown, restrict or protect';
    i.portSec!.violation = mode as 'shutdown';
  }) },
  { p: 'switchport port-security mac-address sticky', modes: ['if'], kinds: SW, changes: true, run: (c) => psec(c, (i) => {
    i.portSec!.sticky = true;
    // sticky learning converts the MAC currently on the port into a secure address (if there is room)
    const h = hostOnPort(c.topo, c.dev, i.name);
    if (h && !h.dev.attack?.macFlood && i.portSec!.macs.length < i.portSec!.max && !i.portSec!.macs.includes(h.iface.mac)) i.portSec!.macs.push(h.iface.mac);
  }) },
  { p: 'switchport port-security mac-address <mac>', modes: ['if'], kinds: SW, changes: true, run: (c, [m]) => psec(c, (i) => {
    const mac = normMac(m);
    if (!mac) return '% Invalid MAC address (use HHHH.HHHH.HHHH)';
    if (i.portSec!.macs.includes(mac)) return '';
    if (i.portSec!.macs.length >= i.portSec!.max) return `% Total secure mac-addresses on interface ${shortIfName(i.name)} has reached maximum limit.`;
    i.portSec!.macs.push(mac);
  }) },
  { p: 'no switchport port-security mac-address sticky', modes: ['if'], kinds: SW, changes: true, run: (c) => psec(c, (i) => {
    i.portSec!.sticky = false;
    i.portSec!.macs = [];
  }) },
  // ---- DHCP snooping
  { p: 'ip dhcp snooping', modes: ['config'], kinds: SW, changes: true, run: (c) => ((sec(c.dev).snooping = true), '') },
  { p: 'no ip dhcp snooping', modes: ['config'], kinds: SW, changes: true, run: (c) => ((sec(c.dev).snooping = false), '') },
  { p: 'ip dhcp snooping vlan <list>', modes: ['config'], kinds: SW, changes: true, run: (c, [l]) => setVlans(c, 'snoopVlans', l, true) },
  { p: 'no ip dhcp snooping vlan <list>', modes: ['config'], kinds: SW, changes: true, run: (c, [l]) => setVlans(c, 'snoopVlans', l, false) },
  { p: 'ip dhcp snooping trust', modes: ['if'], kinds: SW, changes: true, run: (c) => ((cur(c).snoopTrust = true), '') },
  { p: 'no ip dhcp snooping trust', modes: ['if'], kinds: SW, changes: true, run: (c) => (delete cur(c).snoopTrust, '') },
  { p: 'ip dhcp snooping limit rate <n>', modes: ['if'], kinds: SW, changes: true, run: (c, [n]) => {
    const v = Number(n);
    if (!Number.isInteger(v) || v < 1 || v > 2048) return '% Invalid input: rate must be 1-2048 packets per second';
    cur(c).snoopRate = v;
    return '';
  } },
  { p: 'no ip dhcp snooping limit rate', modes: ['if'], kinds: SW, changes: true, run: (c) => (delete cur(c).snoopRate, '') },
  // ---- Phase 11: DTP, native VLAN, root guard
  { p: 'switchport mode dynamic <word>', modes: ['if'], kinds: SW, changes: true, run: (c, [w]) => {
    const m = ['auto', 'desirable'].find((x) => x.startsWith(w.toLowerCase()));
    if (!m) return '% Invalid input: dynamic auto | dynamic desirable';
    const i = cur(c);
    i.mode = 'access';
    i.dtp = m as 'auto';
    return '';
  } },
  { p: 'switchport nonegotiate', modes: ['if'], kinds: SW, changes: true, run: (c) => {
    const i = cur(c);
    if (i.dtp) return '% Conflict between nonegotiate and dynamic status on this interface: ' + i.name + '\n(use switchport mode access or switchport mode trunk first)';
    i.nonegotiate = true;
    return '';
  } },
  { p: 'no switchport nonegotiate', modes: ['if'], kinds: SW, changes: true, run: (c) => (delete cur(c).nonegotiate, '') },
  { p: 'switchport trunk native vlan <n>', modes: ['if'], kinds: SW, changes: true, run: (c, [n]) => {
    const v = Number(n);
    if (!Number.isInteger(v) || v < 1 || v > 4094) return '% Invalid VLAN';
    cur(c).nativeVlan = v;
    return '';
  } },
  { p: 'no switchport trunk native vlan', modes: ['if'], kinds: SW, changes: true, run: (c) => (delete cur(c).nativeVlan, '') },
  { p: 'vlan dot1q tag native', modes: ['config'], kinds: SW, changes: true, run: (c) => ((sec(c.dev).tagNative = true), '') },
  { p: 'no vlan dot1q tag native', modes: ['config'], kinds: SW, changes: true, run: (c) => ((sec(c.dev).tagNative = false), '') },
  { p: 'spanning-tree guard root', modes: ['if'], kinds: SW, changes: true, run: (c) => ((cur(c).rootGuard = true), '') },
  { p: 'no spanning-tree guard root', modes: ['if'], kinds: SW, changes: true, run: (c) => (delete cur(c).rootGuard, '') },
  { p: 'spanning-tree guard none', modes: ['if'], kinds: SW, changes: true, run: (c) => (delete cur(c).rootGuard, '') },
  { p: 'show dtp interface <if>', modes: EXEC, kinds: SW, run: (c, [ifn]) => {
    const n = resolveIfaceName(c.dev, ifn);
    const i = n && getIface(c.dev, n);
    if (!i) return `% Invalid interface ${ifn}`;
    const tr = operTrunk(c.topo, c.dev, i);
    const state = i.nonegotiate ? 'OFF (nonegotiate – no DTP frames)' : i.mode === 'trunk' && !i.dtp ? 'ON/TRUNK' : i.dtp ? `${i.dtp.toUpperCase()}/${tr ? 'TRUNK' : 'ACCESS'}` : 'OFF/ACCESS';
    return [`DTP information for ${n}:`, `  TOS/TAS/TNS:                              ${state}`, `  Neighbor address:                         ${hostOnPort(c.topo, c.dev, n)?.dev.attack?.dtpSpoof ? hostOnPort(c.topo, c.dev, n)!.iface.mac : '000000000000'}`, `  Trunking:                                 ${tr ? 'yes – negotiated' : 'no'}`].join('\n');
  } },
  { p: 'show interfaces <if> switchport', modes: EXEC, kinds: SW, run: (c, [ifn]) => {
    const n = resolveIfaceName(c.dev, ifn);
    const i = n && getIface(c.dev, n);
    if (!i) return `% Invalid interface ${ifn}`;
    const tr = operTrunk(c.topo, c.dev, i);
    return [`Name: ${shortIfName(n)}`, 'Switchport: Enabled', `Administrative Mode: ${i.mode === 'trunk' ? 'trunk' : i.dtp ? `dynamic ${i.dtp}` : 'static access'}`, `Operational Mode: ${tr ? 'trunk' : 'static access'}`, 'Administrative Trunking Encapsulation: dot1q', `Negotiation of Trunking: ${i.nonegotiate || (!i.dtp && i.mode !== 'trunk') ? 'Off' : 'On'}`, `Access Mode VLAN: ${i.accessVlan ?? 1}`, `Trunking Native Mode VLAN: ${i.nativeVlan ?? 1}${c.dev.l2sec?.tagNative ? ' (tagged)' : ''}`, `Trunking VLANs Enabled: ${i.allowedVlans === 'all' || !i.allowedVlans ? 'ALL' : i.allowedVlans.join(',')}`].join('\n');
  } },
  { p: 'show spanning-tree inconsistentports', modes: EXEC, kinds: SW, run: (c) => {
    const rows: string[] = [];
    for (const v of c.dev.vlans) for (const k of stp(c.topo, v.id).inconsistent) if (k.startsWith(c.dev.id + '|')) rows.push(`VLAN${String(v.id).padStart(4, '0')}         ${shortIfName(k.split('|')[1]).padEnd(22)}Root Inconsistent`);
    return ['Name                 Interface              Inconsistency', '-------------------- ---------------------- ------------------', ...rows, '', `Number of inconsistent ports (segments) in the system : ${rows.length}`].join('\n');
  } },
  // ---- Dynamic ARP Inspection
  { p: 'ip arp inspection vlan <list>', modes: ['config'], kinds: SW, changes: true, run: (c, [l]) => setVlans(c, 'daiVlans', l, true) },
  { p: 'no ip arp inspection vlan <list>', modes: ['config'], kinds: SW, changes: true, run: (c, [l]) => setVlans(c, 'daiVlans', l, false) },
  { p: 'ip arp inspection trust', modes: ['if'], kinds: SW, changes: true, run: (c) => ((cur(c).daiTrust = true), '') },
  { p: 'no ip arp inspection trust', modes: ['if'], kinds: SW, changes: true, run: (c) => (delete cur(c).daiTrust, '') },
  { p: 'ip source binding <mac> vlan <v> <ip> interface <if>', modes: ['config'], kinds: SW, changes: true, run: (c, [m, v, ip, ifn]) => {
    const mac = normMac(m);
    if (!mac) return '% Invalid MAC address (use HHHH.HHHH.HHHH)';
    if (!isValidIp(ip)) return `% Invalid IP address ${ip}`;
    const port = resolveIfaceName(c.dev, ifn);
    if (!port) return `% Invalid interface ${ifn}`;
    const s = sec(c.dev);
    s.statics = [...(s.statics ?? []).filter((b) => normMac(b.mac) !== mac), { mac, ip, vlan: Number(v), port, static: true }];
    return '';
  } },
  { p: 'no ip source binding <mac> vlan <v> <ip> interface <if>', modes: ['config'], kinds: SW, changes: true, run: (c, [m]) => {
    const s = sec(c.dev);
    s.statics = (s.statics ?? []).filter((b) => normMac(b.mac) !== normMac(m));
    return '';
  } },
  { p: 'errdisable recovery cause psecure-violation', modes: ['config'], kinds: SW, run: () => '(simulator) Accepted. In this simulator a port recovers once the offending device is gone and the port is shut / no shut.' },
  // ---- show
  { p: 'show port-security', modes: EXEC, kinds: SW, run: (c) => {
    const rows = c.dev.ifaces.filter((i) => i.portSec).map((i) => {
      const st = portSecState(c.topo, c.dev, i);
      return `${shortIfName(i.name).padEnd(15)}${String(st.max).padStart(8)}${String(st.secure.length).padStart(12)}${String(st.violation && st.mode !== 'protect' ? 1 + Math.min(st.dropped, 9999) : 0).padStart(14)}         ${st.mode[0].toUpperCase() + st.mode.slice(1)}`;
    });
    return ['Secure Port  MaxSecureAddr  CurrentAddr  SecurityViolation  Security Action', '                (Count)       (Count)          (Count)', '---------------------------------------------------------------------------', ...(rows.length ? rows : ['(no ports have port security enabled)'])].join('\n');
  } },
  { p: 'show port-security interface <if>', modes: EXEC, kinds: SW, run: (c, [ifn]) => {
    const n = resolveIfaceName(c.dev, ifn);
    const i = n && getIface(c.dev, n);
    if (!i) return `% Invalid interface ${ifn}`;
    if (!i.portSec) return `Port Security              : Disabled\nPort Status                : ${ifaceStatus(c.topo, c.dev.id, i.name).status === 'up' ? 'Secure-down' : 'Secure-down'}`;
    const st = portSecState(c.topo, c.dev, i);
    const status = ifaceStatus(c.topo, c.dev.id, i.name).status;
    const last = macsHeard(c.topo, c.dev, i.name);
    return [
      'Port Security              : Enabled',
      `Port Status                : ${status === 'err-disabled' ? 'Secure-shutdown' : status === 'up' ? 'Secure-up' : 'Secure-down'}`,
      `Violation Mode             : ${st.mode[0].toUpperCase() + st.mode.slice(1)}`,
      `Maximum MAC Addresses      : ${st.max}`,
      `Total MAC Addresses        : ${st.secure.length}`,
      `Configured MAC Addresses   : ${i.portSec.sticky ? 0 : i.portSec.macs.length}`,
      `Sticky MAC Addresses       : ${i.portSec.sticky ? i.portSec.macs.length : 0}`,
      `Last Source Address:Vlan   : ${last.flood ? 'xxxx.xxxx.xxxx (random)' : last.macs[0] ? ciscoMac(last.macs[0]) : '0000.0000.0000'}:${i.accessVlan ?? 1}`,
      `Security Violation Count   : ${st.violation && st.mode !== 'protect' ? Math.min(st.dropped, 65535) : 0}`,
    ].join('\n');
  } },
  { p: 'show interfaces status err-disabled', modes: EXEC, kinds: SW, run: (c) => {
    const rows = c.dev.ifaces.filter((i) => !i.virtual && ifaceStatus(c.topo, c.dev.id, i.name).status === 'err-disabled').map((i) => `${shortIfName(i.name).padEnd(10)}       err-disabled ${i.portSec && portSecState(c.topo, c.dev, i).violation ? 'psecure-violation' : i.snoopRate && hostOnPort(c.topo, c.dev, i.name)?.dev.attack?.dhcpStarve ? 'dhcp-rate-limit' : 'bpduguard'}`);
    return ['Port      Name       Status       Reason', ...(rows.length ? rows : ['(no err-disabled ports)'])].join('\n');
  } },
  { p: 'show mac address-table', modes: EXEC, kinds: SW, run: (c) => macTable(c) },
  { p: 'show mac address-table interface <if>', modes: EXEC, kinds: SW, run: (c, [ifn]) => {
    const n = resolveIfaceName(c.dev, ifn);
    return n ? macTable(c, n) : `% Invalid interface ${ifn}`;
  } },
  { p: 'show mac address-table count', modes: EXEC, kinds: SW, run: (c) => {
    const cam = camOverflow(c.topo, c.dev, (p) => operUp(c.topo, c.dev.id, p));
    return [`Mac Entries for all VLANs:`, `Dynamic Address Count  : ${cam.entries}`, `Total Mac Addresses    : ${cam.entries}`, `Total Mac Address Space Available: ${8192 - cam.entries}`, ...(cam.overflow ? [`%SW_MATM: MAC address table is FULL – unknown unicast is now flooded out every port in the VLAN (learned on ${cam.floodPorts.map(shortIfName).join(', ')})`] : [])].join('\n');
  } },
  { p: 'show ip dhcp snooping', modes: EXEC, kinds: SW, run: (c) => {
    const s = c.dev.l2sec ?? {};
    const trusted = c.dev.ifaces.filter((i) => i.snoopTrust);
    return [`Switch DHCP snooping is ${s.snooping ? 'enabled' : 'disabled'}`, `DHCP snooping is configured on following VLANs:`, fmtVlans(s.snoopVlans ?? []), `DHCP snooping is operational on following VLANs:`, s.snooping ? fmtVlans(s.snoopVlans ?? []) : 'none', '', 'Interface                  Trusted', '-----------------------    -------', ...(trusted.length ? trusted.map((i) => `${i.name.padEnd(27)}yes`) : ['(all ports untrusted)'])].join('\n');
  } },
  { p: 'show ip dhcp snooping binding', modes: EXEC, kinds: SW, run: (c) => {
    const b = bindingsOf(c.dev);
    return ['MacAddress          IpAddress        Lease(sec)  Type           VLAN  Interface', '------------------  ---------------  ----------  -------------  ----  --------------------', ...b.map((x) => `${x.mac.toUpperCase().padEnd(20)}${x.ip.padEnd(17)}${(x.static ? 'infinite' : '86400').padEnd(12)}${(x.static ? 'static' : 'dhcp-snooping').padEnd(15)}${String(x.vlan).padEnd(6)}${x.port}`), `Total number of bindings: ${b.length}`].join('\n');
  } },
  { p: 'show ip arp inspection', modes: EXEC, kinds: SW, run: (c) => daiShow(c) },
  { p: 'show ip arp inspection vlan <v>', modes: EXEC, kinds: SW, run: (c, [v]) => daiShow(c, Number(v)) },
  { p: 'show ip arp inspection interfaces', modes: EXEC, kinds: SW, run: (c) => ['Interface        Trust State     Rate (pps)', '---------------  -----------     ----------', ...c.dev.ifaces.filter((i) => !i.virtual).map((i) => `${shortIfName(i.name).padEnd(17)}${(i.daiTrust ? 'Trusted' : 'Untrusted').padEnd(16)}${i.daiTrust ? 'None' : '15'}`)].join('\n') },
];

function daiShow(c: CliCtx, only?: number) {
  const v = (c.dev.l2sec?.daiVlans ?? []).filter((x) => only === undefined || x === only);
  const lines = ['Vlan     Configuration    Operation   ACL Match          Static ACL', '----     -------------    ---------   ---------          ----------'];
  for (const x of only !== undefined && !v.length ? [only] : v) lines.push(`${String(x).padEnd(9)}${(v.includes(x) ? 'Enabled' : 'Disabled').padEnd(17)}${v.includes(x) ? 'Active' : 'Inactive'}`);
  if (lines.length === 2) lines.push('(Dynamic ARP Inspection is not enabled on any VLAN)');
  return lines.join('\n');
}

function macTable(c: CliCtx, only?: string) {
  const lines = ['          Mac Address Table', '-------------------------------------------', '', 'Vlan    Mac Address       Type        Ports', '----    -----------       --------    -----'];
  for (const i of c.dev.ifaces) {
    if (i.virtual || (only && i.name !== only) || !operUp(c.topo, c.dev.id, i.name)) continue;
    const vl = i.mode === 'trunk' ? 1 : i.accessVlan ?? 1;
    if (i.portSec) {
      for (const m of portSecState(c.topo, c.dev, i).secure) lines.push(`${String(vl).padEnd(8)}${ciscoMac(m).padEnd(18)}${(i.portSec.macs.includes(m) ? 'STATIC' : 'DYNAMIC').padEnd(12)}${shortIfName(i.name)}`);
      continue;
    }
    const h = macsHeard(c.topo, c.dev, i.name);
    for (const m of h.macs) lines.push(`${String(vl).padEnd(8)}${ciscoMac(m).padEnd(18)}DYNAMIC     ${shortIfName(i.name)}`);
    if (h.flood) {
      for (let k = 0; k < 4; k++) lines.push(`${String(vl).padEnd(8)}${ciscoMac(Array.from({ length: 6 }, (_, j) => ((k * 37 + j * 53 + 11) % 256).toString(16).padStart(2, '0')).join(':')).padEnd(18)}DYNAMIC     ${shortIfName(i.name)}`);
      lines.push(`  … ${h.flood - 4} more dynamic entries learned on ${shortIfName(i.name)} (random source MACs)`);
    }
  }
  const cam = camOverflow(c.topo, c.dev, upFn(c));
  lines.push(`Total Mac Addresses for this criterion: ${only ? lines.length - 5 : cam.entries}`);
  return lines.join('\n');
}

/** Running-config lines (global) for a switch. */
export function l2secRunGlobal(d: Device): string[] {
  const s = d.l2sec;
  if (!s) return [];
  const out: string[] = [];
  if (s.snooping) out.push('ip dhcp snooping');
  if (s.snoopVlans?.length) out.push(`ip dhcp snooping vlan ${s.snoopVlans.join(',')}`);
  if (s.daiVlans?.length) out.push(`ip arp inspection vlan ${s.daiVlans.join(',')}`);
  if (s.tagNative) out.push('vlan dot1q tag native');
  for (const b of s.statics ?? []) out.push(`ip source binding ${ciscoMac(b.mac)} vlan ${b.vlan} ${b.ip} interface ${b.port}`);
  return out;
}

/** Running-config lines (interface) for a switch port. */
export function l2secRunIface(i: Iface): string[] {
  const out: string[] = [];
  if (i.portSec) {
    out.push(' switchport port-security');
    if (i.portSec.max !== 1) out.push(` switchport port-security maximum ${i.portSec.max}`);
    if (i.portSec.violation !== 'shutdown') out.push(` switchport port-security violation ${i.portSec.violation}`);
    if (i.portSec.sticky) out.push(' switchport port-security mac-address sticky');
    for (const m of i.portSec.macs) out.push(` switchport port-security mac-address ${i.portSec.sticky ? 'sticky ' : ''}${ciscoMac(m)}`);
  }
  if (i.snoopTrust) out.push(' ip dhcp snooping trust');
  if (i.daiTrust) out.push(' ip arp inspection trust');
  if (i.snoopRate) out.push(` ip dhcp snooping limit rate ${i.snoopRate}`);
  return out;
}
