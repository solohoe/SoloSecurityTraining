// Layer-2 security (Phase 9): port security, DHCP snooping and Dynamic ARP Inspection, plus the simulated
// attacker conditions they defend against (rogue DHCP server, ARP spoofing / cache poisoning, MAC flooding).
//
// Everything is computed from the current configuration, so the outcome of an attack is always the result of
// the switch config – never of which commands were typed.
//
// Simplifications (documented for learners):
// - Attacks are continuous conditions of an attacker device (attack field). The attacker never forwards
//   intercepted traffic, so a successful MITM shows up as lost connectivity plus a poisoned ARP cache.
// - DHCP snooping does not insert option 82, so the IOS "option 82 / giaddr 0" interaction is not simulated.
// - Port security violations are evaluated continuously: an err-disabled port recovers once the offending
//   device is gone and the port is shut / no shut (or port security is reconfigured).
// - DAI validates the sender MAC/IP against the snooping binding table (DHCP leases learned through the
//   switch plus static "ip source binding" entries). ARP ACLs are not simulated.

import type { Device, Iface, Link, Topology } from './types';

export interface PortSec {
  max: number;
  violation: 'shutdown' | 'restrict' | 'protect';
  sticky?: boolean;
  macs: string[]; // static or sticky secure MACs
}

export interface Binding {
  mac: string;
  ip: string;
  vlan: number;
  port: string;
  static?: boolean;
}

export interface SwitchL2Sec {
  snooping?: boolean; // ip dhcp snooping (global)
  snoopVlans?: number[]; // ip dhcp snooping vlan X
  daiVlans?: number[]; // ip arp inspection vlan X
  tagNative?: boolean; // vlan dot1q tag native
  bindings?: Binding[]; // learned from DHCP through this switch
  statics?: Binding[]; // ip source binding …
}

export interface Attack {
  rogueDhcp?: { gateway: string; dns: string; prefix: number; network: string };
  arpSpoof?: string[]; // IP addresses this host claims with gratuitous ARP replies
  macFlood?: boolean; // sends frames from thousands of random source MACs
  dtpSpoof?: boolean; // sends DTP "desirable" frames to turn its access port into a trunk (switch spoofing)
  doubleTag?: number; // sends 802.1Q double-tagged frames aimed at this VLAN
  dhcpStarve?: boolean; // DHCP DISCOVER flood from random source MACs (pool exhaustion)
  dnsSpoof?: { name: string; ip: string }; // races forged DNS answers at resolvers that recurse for it
}

export const STARVE_MACS = 600; // random source MACs per minute from a DHCP starvation tool
export const STARVE_PPS = 300; // DHCP packets per second from the starvation tool

export const FLOOD_MACS = 12000; // more than the CAM table holds
export const CAM_SIZE = 8192;

const devOf = (t: Topology, id: string) => t.devices.find((d) => d.id === id)!;
const ifOf = (d: Device, n: string) => d.ifaces.find((i) => i.name === n);

export const normMac = (m: string) => {
  const h = m.toLowerCase().replace(/[^0-9a-f]/g, '');
  return h.length === 12 ? h.match(/../g)!.join(':') : '';
};
export const ciscoMac = (m: string) => normMac(m).replace(/:/g, '').replace(/(....)(....)(....)/, '$1.$2.$3');

/** Any L2 security feature or attacker present? (fast path so normal labs pay nothing) */
export function l2secActive(t: Topology): boolean {
  for (const d of t.devices) {
    if (d.attack || d.l2sec) return true;
    if (d.kind === 'switch' && d.ifaces.some((i) => i.portSec)) return true;
  }
  return false;
}

function linkAt(t: Topology, dev: string, iface: string): Link | undefined {
  return t.links.find((l) => (l.a.dev === dev && l.a.iface === iface) || (l.b.dev === dev && l.b.iface === iface));
}

/** The end host attached to a switch port (or undefined for switch/router peers or empty ports). */
export function hostOnPort(t: Topology, sw: Device, port: string): { dev: Device; iface: Iface } | undefined {
  const l = linkAt(t, sw.id, port);
  if (!l) return undefined;
  const far = l.a.dev === sw.id && l.a.iface === port ? l.b : l.a;
  const d = devOf(t, far.dev);
  if (d.kind === 'switch' || d.kind === 'router') return undefined;
  const i = ifOf(d, far.iface);
  if (!i || !i.adminUp) return undefined;
  return { dev: d, iface: i };
}

/** Source MACs a switch port hears: the attached host's MAC, plus thousands of random ones when it floods. */
export function macsHeard(t: Topology, sw: Device, port: string): { macs: string[]; flood: number } {
  const h = hostOnPort(t, sw, port);
  if (!h) return { macs: [], flood: 0 };
  return { macs: [h.iface.mac], flood: h.dev.attack?.macFlood ? FLOOD_MACS : h.dev.attack?.dhcpStarve ? STARVE_MACS : 0 };
}

export interface PortSecState {
  enabled: boolean;
  violation: boolean; // an unauthorised MAC is present
  secure: string[]; // secure (allowed) MACs currently on the port
  dropped: number; // unauthorised MACs dropped (restrict/protect)
  mode: PortSec['violation'];
  max: number;
}

export function portSecState(t: Topology, sw: Device, i: Iface): PortSecState {
  const ps = i.portSec;
  if (!ps) return { enabled: false, violation: false, secure: [], dropped: 0, mode: 'shutdown', max: 1 };
  const { macs, flood } = macsHeard(t, sw, i.name);
  const fixed = ps.macs.map(normMac);
  const room = Math.max(0, ps.max - fixed.length);
  const dynamic = macs.filter((m) => !fixed.includes(m));
  const unauth = Math.max(0, dynamic.length + flood - room);
  return { enabled: true, violation: unauth > 0, secure: [...fixed, ...dynamic.slice(0, room)], dropped: unauth, mode: ps.violation, max: ps.max };
}

/** Port security in shutdown mode puts the port in err-disabled state when a violation occurs. */
export function psecureErrDisabled(t: Topology, d: Device, i: Iface): boolean {
  if (d.kind !== 'switch' || !i.portSec || i.portSec.violation !== 'shutdown') return false;
  return portSecState(t, d, i).violation;
}

/** ip dhcp snooping limit rate: a port that receives more DHCP packets per second than the limit is err-disabled. */
export function dhcpRateErrDisabled(t: Topology, d: Device, i: Iface): boolean {
  if (d.kind !== 'switch' || !i.snoopRate || i.snoopTrust) return false;
  const h = hostOnPort(t, d, i.name);
  if (!h?.dev.attack?.dhcpStarve) return false;
  const vlan = i.mode === 'trunk' ? 1 : i.accessVlan ?? 1;
  return snoopOn(d, vlan) && STARVE_PPS > i.snoopRate;
}

/** MAC flooding without port security fills the CAM table; the switch then floods unicast like a hub. */
export function camOverflow(t: Topology, sw: Device, isUp: (port: string) => boolean): { overflow: boolean; floodPorts: string[]; entries: number } {
  let entries = 0;
  const floodPorts: string[] = [];
  for (const p of sw.ifaces) {
    if (p.virtual || !isUp(p.name)) continue;
    const { macs, flood } = macsHeard(t, sw, p.name);
    if (p.portSec) entries += portSecState(t, sw, p).secure.length;
    else {
      entries += macs.length + flood;
      if (flood) floodPorts.push(p.name);
    }
  }
  return { overflow: entries >= CAM_SIZE, floodPorts, entries: Math.min(entries, CAM_SIZE) };
}

export const snoopOn = (sw: Device, vlan: number) => !!sw.l2sec?.snooping && (sw.l2sec.snoopVlans ?? []).includes(vlan);
export const daiOn = (sw: Device, vlan: number) => (sw.l2sec?.daiVlans ?? []).includes(vlan);

/** The VLAN a frame from startDev/startIface travels in (first access port it hits, or the sub-interface tag). */
export function pathVlan(t: Topology, startDev: string, startIface: string, links: string[]): number {
  const si = ifOf(devOf(t, startDev), startIface);
  if (si?.vlan) return si.vlan;
  let cur = startDev;
  for (const id of links) {
    const l = t.links.find((x) => x.id === id);
    if (!l) break;
    const [, to] = l.a.dev === cur ? [l.a, l.b] : [l.b, l.a];
    const d = devOf(t, to.dev);
    if (d.kind === 'switch') {
      const p = ifOf(d, to.iface);
      if (p && p.mode !== 'trunk') return p.accessVlan ?? 1;
    }
    cur = to.dev;
  }
  return 1;
}

/** Walk a frame from startDev along links; return the first switch ingress port where check() rejects it. */
function walk(t: Topology, startDev: string, links: string[], check: (sw: Device, port: Iface) => boolean): { sw: Device; port: Iface } | undefined {
  let cur = startDev;
  for (const id of links) {
    const l = t.links.find((x) => x.id === id);
    if (!l) return undefined;
    const to = l.a.dev === cur ? l.b : l.a;
    const d = devOf(t, to.dev);
    if (d.kind === 'switch') {
      const p = ifOf(d, to.iface);
      if (p && !check(d, p)) return { sw: d, port: p };
    }
    cur = to.dev;
  }
  return undefined;
}

/** DHCP snooping: a server message (OFFER/ACK) entering an untrusted port of a snooping switch is dropped. */
export function offerBlockedAt(t: Topology, serverDev: string, linksFromServer: string[], vlan: number) {
  return walk(t, serverDev, linksFromServer, (sw, p) => !snoopOn(sw, vlan) || !!p.snoopTrust);
}

export function bindingsOf(sw: Device): Binding[] {
  return [...(sw.l2sec?.statics ?? []), ...(sw.l2sec?.bindings ?? [])];
}

/** DAI: an ARP from (mac, ip) entering an untrusted port on a DAI VLAN must match a binding for that port. */
export function arpBlockedAt(t: Topology, senderDev: string, linksFromSender: string[], vlan: number, mac: string, ip: string) {
  return walk(t, senderDev, linksFromSender, (sw, p) => {
    if (!daiOn(sw, vlan) || p.daiTrust) return true;
    const m = normMac(mac);
    return bindingsOf(sw).some((b) => normMac(b.mac) === m && b.ip === ip && b.vlan === vlan && b.port === p.name);
  });
}

/** Record a DHCP snooping binding on every snooping switch the client's DHCP exchange crossed. */
export function recordBinding(t: Topology, clientDev: string, linksFromClient: string[], vlan: number, mac: string, ip: string) {
  let cur = clientDev;
  for (const id of linksFromClient) {
    const l = t.links.find((x) => x.id === id);
    if (!l) return;
    const to = l.a.dev === cur ? l.b : l.a;
    const d = devOf(t, to.dev);
    if (d.kind === 'switch' && snoopOn(d, vlan)) {
      d.l2sec!.bindings = [...(d.l2sec!.bindings ?? []).filter((b) => normMac(b.mac) !== normMac(mac)), { mac: normMac(mac), ip, vlan, port: to.iface }];
    }
    cur = to.dev;
  }
}

/** Remove a client's learned bindings (DHCP release). */
export function dropBindings(t: Topology, mac: string) {
  for (const d of t.devices) if (d.l2sec?.bindings) d.l2sec.bindings = d.l2sec.bindings.filter((b) => normMac(b.mac) !== normMac(mac));
}

// ---------------------------------------------------------------- VLAN hopping (Phase 11)
// Exposure is computed from the live config. Simplification: DTP negotiation is modelled between an access
// port and a DTP-spoofing host; links between switches use their configured mode.

/** Does this switch port trunk (statically, or because DTP negotiated it with the attached device)? */
export function operTrunk(t: Topology, sw: Device, p: Iface): boolean {
  if (p.mode === 'trunk') return true;
  if (!p.dtp || p.nonegotiate) return false;
  if (hostOnPort(t, sw, p.name)?.dev.attack?.dtpSpoof) return true;
  // DTP with another switch: trunk (sends DTP unless nonegotiate) or desirable on the far side makes an auto port trunk;
  // desirable on this side trunks with any far side that negotiates.
  const l = linkAt(t, sw.id, p.name);
  if (!l) return false;
  const far = l.a.dev === sw.id && l.a.iface === p.name ? l.b : l.a;
  const fd = devOf(t, far.dev);
  if (fd.kind !== 'switch') return false;
  const fp = ifOf(fd, far.iface);
  if (!fp || fp.nonegotiate) return false;
  return fp.mode === 'trunk' && !fp.dtp ? true : fp.dtp === 'desirable' || (p.dtp === 'desirable' && !!fp.dtp);
}
/** Effective (operational) switchport mode – the configured mode, or the result of DTP negotiation. */
export const effMode = (t: Topology, sw: Device, p: Iface): 'access' | 'trunk' => (p.dtp ? (operTrunk(t, sw, p) ? 'trunk' : 'access') : p.mode ?? 'access');

export interface HopExposure {
  kind: 'dtp' | 'double-tag';
  attacker: string; // device id
  sw: string;
  port: string;
  via?: string; // trunk used for double tagging
  vlans: number[];
}

/** Which VLANs can an attacker host reach that it should not (switch spoofing / double tagging)? */
export function vlanHopExposure(t: Topology, isUp: (sw: string, port: string) => boolean): HopExposure[] {
  const out: HopExposure[] = [];
  for (const sw of t.devices.filter((d) => d.kind === 'switch')) {
    for (const p of sw.ifaces) {
      const h = hostOnPort(t, sw, p.name);
      const a = h?.dev.attack;
      if (!a || !(a.dtpSpoof || a.doubleTag) || !isUp(sw.id, p.name)) continue;
      if (a.dtpSpoof && operTrunk(t, sw, p) && p.mode !== 'trunk') {
        const vlans = sw.vlans.map((v) => v.id).filter((v) => p.allowedVlans === 'all' || !p.allowedVlans || p.allowedVlans.includes(v));
        out.push({ kind: 'dtp', attacker: h!.dev.id, sw: sw.id, port: p.name, vlans });
      }
      if (a.doubleTag !== undefined && !operTrunk(t, sw, p)) {
        const own = p.accessVlan ?? 1;
        for (const tr of sw.ifaces) {
          if (tr.mode !== 'trunk' || tr.name === p.name || !isUp(sw.id, tr.name)) continue;
          if ((tr.nativeVlan ?? 1) !== own || sw.l2sec?.tagNative) continue;
          const target = a.doubleTag;
          const carries = tr.allowedVlans === 'all' || !tr.allowedVlans || tr.allowedVlans.includes(target);
          if (target !== own && carries) out.push({ kind: 'double-tag', attacker: h!.dev.id, sw: sw.id, port: p.name, via: tr.name, vlans: [target] });
        }
      }
    }
  }
  return out;
}
