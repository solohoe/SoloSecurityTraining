// Policy-based IPsec site-to-site VPN (IKEv1 crypto maps, Cisco IOS style).
// A tunnel is "up" when both peers have: a matching ISAKMP policy (encryption, hash, DH group,
// pre-share), matching pre-shared keys for each other's address, a matching transform set,
// mirrored interesting-traffic ACLs, crypto maps applied on their outside interfaces, and
// reachability between the peer addresses (UDP 500 not filtered).
// Simplifications: no IKE timers/rekeying, no NAT-T, no dead-peer detection, ESP is not modelled
// separately from IKE reachability.

import { evalAcl } from './acl';
import { deliver, getDevice } from './network';
import type { CryptoConfig, CryptoMapEntry, Device, Iface, Topology } from './types';
export type { CryptoConfig, CryptoMapEntry } from './types';

export function ensureCrypto(d: Device): CryptoConfig {
  return (d.crypto ??= { isakmp: [], keys: [], tsets: [], maps: [] });
}
export function cryptoOf(d: Device): CryptoConfig | undefined {
  return d.crypto;
}

export interface TunnelEval {
  match: boolean; // does the packet match an entry's interesting traffic?
  up: boolean;
  entry?: CryptoMapEntry;
  peerDev?: Device;
  peerIface?: Iface;
  reason?: string;
  phase1?: boolean;
}

/** Evaluate the crypto map on an egress interface for a packet (src,dst). */
export function evalTunnel(t: Topology, d: Device, egress: Iface, src: string, dst: string): TunnelEval {
  const map = egress.cryptoMap;
  const c = cryptoOf(d);
  if (!map || !c) return { match: false, up: false };
  const entries = c.maps.filter((m) => m.name === map).sort((a, b) => a.seq - b.seq);
  const entry = entries.find((e) => e.acl && d.acls?.some((a) => a.name === e.acl) && evalAcl(d, e.acl, src, dst, { proto: 'icmp' }).permit);
  if (!entry) return { match: false, up: false };
  return { match: true, entry, ...tunnelStatus(t, d, egress, entry) };
}

export function tunnelStatus(t: Topology, d: Device, egress: Iface, entry: CryptoMapEntry): Omit<TunnelEval, 'match' | 'entry'> {
  const c = cryptoOf(d)!;
  if (!entry.peer) return { up: false, reason: `crypto map ${entry.name} ${entry.seq} has no "set peer".` };
  if (!entry.tset || !c.tsets.some((x) => x.name === entry.tset)) return { up: false, reason: `crypto map ${entry.name} ${entry.seq} has no valid transform set.` };
  if (!egress.ip) return { up: false, reason: 'The interface with the crypto map has no IP address.' };
  // reach the peer (IKE runs over UDP 500)
  const clone = JSON.parse(JSON.stringify(t)) as Topology;
  const r = deliver(clone, d.id, entry.peer, { srcIp: egress.ip, learnArp: false, pkt: { proto: 'udp', sport: 500, dport: 500 } });
  if (!r.ok) return { up: false, reason: `Peer ${entry.peer} is not reachable for IKE (UDP 500): ${r.reason}` };
  const peerDev = getDevice(t, r.lastDeviceId!);
  const peerIface = peerDev.ifaces.find((i) => i.ip === entry.peer);
  const pc = cryptoOf(peerDev);
  if (!peerIface || !pc) return { up: false, peerDev, reason: `${entry.peer} does not run IKE (no crypto configuration).` };
  // phase 1
  const myKey = c.keys.find((k) => k.peer === entry.peer)?.key;
  const theirKey = pc.keys.find((k) => k.peer === egress.ip)?.key;
  const pol = c.isakmp.find((p) => pc.isakmp.some((q) => q.enc === p.enc && q.hash === p.hash && q.group === p.group && q.auth === p.auth));
  if (!c.isakmp.length || !pc.isakmp.length) return { up: false, peerDev, peerIface, phase1: false, reason: 'ISAKMP (phase 1): a peer has no isakmp policy.' };
  if (!pol) return { up: false, peerDev, peerIface, phase1: false, reason: `ISAKMP (phase 1): atts are not acceptable – no matching policy (encryption/hash/DH group/authentication differ). Local: ${c.isakmp.map((p) => `${p.enc}/${p.hash}/group ${p.group}`).join('; ')} – peer: ${pc.isakmp.map((p) => `${p.enc}/${p.hash}/group ${p.group}`).join('; ')}` };
  if (!myKey || !theirKey) return { up: false, peerDev, peerIface, phase1: false, reason: `ISAKMP (phase 1): no pre-shared key for ${!myKey ? entry.peer + ' locally' : egress.ip + ' on the peer'}.` };
  if (myKey !== theirKey) return { up: false, peerDev, peerIface, phase1: false, reason: 'ISAKMP (phase 1): pre-shared keys do not match (MM_KEY_EXCH failed, "possible pre-shared key mismatch").' };
  // phase 2: peer must have a map entry pointing back, applied on the interface, with mirrored ACL and matching transform set
  const peerMapName = peerIface.cryptoMap;
  if (!peerMapName) return { up: false, peerDev, peerIface, phase1: true, reason: `IPsec (phase 2): the peer's outside interface has no crypto map applied.` };
  const back = pc.maps.find((m) => m.name === peerMapName && m.peer === egress.ip);
  if (!back) return { up: false, peerDev, peerIface, phase1: true, reason: `IPsec (phase 2): the peer's crypto map has no entry with "set peer ${egress.ip}".` };
  const myT = c.tsets.find((x) => x.name === entry.tset)!;
  const theirT = pc.tsets.find((x) => x.name === back.tset);
  if (!theirT || theirT.enc !== myT.enc || theirT.hash !== myT.hash) return { up: false, peerDev, peerIface, phase1: true, reason: 'IPsec (phase 2): transform sets do not match (proposal not chosen).' };
  const myAcl = d.acls?.find((a) => a.name === entry.acl);
  const theirAcl = peerDev.acls?.find((a) => a.name === back.acl);
  if (!myAcl || !theirAcl) return { up: false, peerDev, peerIface, phase1: true, reason: 'IPsec (phase 2): a crypto ACL is missing.' };
  const mirrored = myAcl.rules.filter((r) => r.action === 'permit' && !r.remark).every((r) => theirAcl.rules.some((q) => q.action === 'permit' && JSON.stringify(q.src) === JSON.stringify(r.dst) && JSON.stringify(q.dst) === JSON.stringify(r.src)));
  if (!mirrored) return { up: false, peerDev, peerIface, phase1: true, reason: 'IPsec (phase 2): proxy identities not supported – the crypto ACLs are not mirror images of each other.' };
  return { up: true, peerDev, peerIface, phase1: true };
}

/** All crypto map entries on this router with their status (for show commands and validators). */
export function tunnels(t: Topology, d: Device) {
  const c = cryptoOf(d);
  if (!c) return [];
  return d.ifaces
    .filter((i) => i.cryptoMap)
    .flatMap((i) => c.maps.filter((m) => m.name === i.cryptoMap).map((m) => ({ iface: i, entry: m, ...tunnelStatus(t, d, i, m) })));
}
