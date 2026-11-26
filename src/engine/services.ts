// Network services built on the packet engine: DHCP (incl. relay via ip helper-address) and DNS.
import { broadcastAddr, inSubnet, intToIp, ipToInt, networkAddr } from './ip';
import { broadcastDomain, connectService, deliver, getDevice, getIface } from './network';
import type { Device, DhcpPool, Topology } from './types';
import { dropBindings, l2secActive, offerBlockedAt, pathVlan, recordBinding } from './l2sec';
import { shortIfName } from './network';

export interface DhcpResult {
  ok: boolean;
  ip?: string;
  prefix?: number;
  gateway?: string;
  dns?: string;
  server?: string; // hostname
  serverIp?: string;
  relay?: string;
  reason?: string;
}

function inExcluded(d: Device, ip: string) {
  const n = ipToInt(ip);
  return (d.dhcp?.excluded ?? []).some(([a, b]) => n >= ipToInt(a) && n <= ipToInt(b));
}

function allocate(topo: Topology, server: Device, pool: DhcpPool, mac: string, hostname: string): string | undefined {
  const existing = server.dhcp!.leases.find((l) => l.mac === mac && l.pool === pool.name);
  if (existing) return existing.ip;
  const used = new Set<string>();
  for (const dv of topo.devices) for (const i of dv.ifaces) if (i.ip && i.adminUp && !(i.mac === mac)) used.add(i.ip);
  for (const l of server.dhcp!.leases) used.add(l.ip);
  const start = ipToInt(pool.network!) + 1;
  const end = ipToInt(broadcastAddr(pool.network!, pool.prefix!)) - 1;
  for (let n = start; n <= end; n++) {
    const ip = intToIp(n);
    if (used.has(ip) || inExcluded(server, ip)) continue; // IOS also pings before offering – an in-use address is skipped
    server.dhcp!.leases.push({ ip, mac, host: hostname, pool: pool.name });
    return ip;
  }
  return undefined;
}

function poolFor(server: Device, giaddr: string) {
  return server.dhcp?.pools.find((p) => p.network && p.prefix !== undefined && inSubnet(giaddr, p.network, p.prefix));
}

/** Run DORA for a host interface. Mutates the server's lease table; the caller applies the result to the host. */
export function dhcpRequest(topo: Topology, hostId: string, ifaceName: string): DhcpResult {
  const host = getDevice(topo, hostId);
  const iface = getIface(host, ifaceName)!;
  // DHCPDISCOVER is a broadcast: only devices in the same broadcast domain hear it
  const domain = broadcastDomain(topo, hostId, ifaceName);
  if (!domain.length && !iface.adminUp) return { ok: false, reason: 'Interface is disabled.' };
  const sec = l2secActive(topo);
  const linksTo = (e: { dev: string; iface: string }) => domain.paths?.get(`${e.dev}|${e.iface}`) ?? [];
  const vlanTo = (e: { dev: string; iface: string }) => pathVlan(topo, hostId, ifaceName, linksTo(e));
  const drops: string[] = [];
  /** DHCP snooping: does the server's OFFER/ACK survive the trip back to the client? */
  const offerOk = (e: { dev: string; iface: string }) => {
    if (!sec) return true;
    const blk = offerBlockedAt(topo, e.dev, [...linksTo(e)].reverse(), vlanTo(e));
    if (blk) drops.push(`DHCP snooping on ${blk.sw.hostname} dropped the OFFER from ${getDevice(topo, e.dev).hostname} arriving on untrusted port ${shortIfName(blk.port.name)}`);
    return !blk;
  };
  const bind = (e: { dev: string; iface: string }, ip: string) => sec && recordBinding(topo, hostId, linksTo(e), vlanTo(e), iface.mac, ip);
  if (sec) {
    // a rogue DHCP server on the segment answers first (it is closer and replies immediately)
    for (const e of domain) {
      const d = getDevice(topo, e.dev);
      const rogue = d.attack?.rogueDhcp;
      if (!rogue || !offerOk(e)) continue;
      const used = new Set(topo.devices.flatMap((x) => x.ifaces.filter((i) => i.ip && i.mac !== iface.mac).map((i) => i.ip!)));
      const base = ipToInt(rogue.network);
      let ip: string | undefined;
      for (let k = 0; k < 50 && !ip; k++) {
        const cand = intToIp(base + 200 + ((parseInt(iface.mac.slice(-2), 16) + k) % 50));
        if (!used.has(cand)) ip = cand;
      }
      if (!ip) continue;
      return { ok: true, ip, prefix: rogue.prefix, gateway: rogue.gateway, dns: rogue.dns, server: d.hostname, serverIp: getIface(d, e.iface)?.ip };
    }
  }
  for (const e of domain) {
    const d = getDevice(topo, e.dev);
    if (d.kind !== 'router') continue;
    const rif = getIface(d, e.iface);
    if (!rif?.ip) continue;
    // 1) the router itself is the DHCP server for this subnet
    const pool = poolFor(d, rif.ip);
    if ((pool || rif.helper?.length) && !offerOk(e)) continue;
    if (pool) {
      const ip = allocate(topo, d, pool, iface.mac, host.hostname);
      if (!ip) return { ok: false, reason: `Pool ${pool.name} on ${d.hostname} is exhausted (check excluded ranges and pool size).` };
      bind(e, ip);
      return { ok: true, ip, prefix: pool.prefix, gateway: pool.gateway, dns: pool.dns, server: d.hostname, serverIp: rif.ip };
    }
    // 2) relay: ip helper-address forwards the broadcast as unicast from the router (giaddr = rif.ip)
    for (const helper of rif.helper ?? []) {
      const req = deliver(topo, d.id, helper, { srcIp: rif.ip, pkt: { proto: 'udp', sport: 67, dport: 67 } });
      if (!req.ok) continue;
      const srv = getDevice(topo, req.lastDeviceId!);
      const p = poolFor(srv, rif.ip);
      if (!p) continue;
      const back = deliver(topo, srv.id, rif.ip, { srcIp: req.finalDst, pkt: { proto: 'udp', sport: 67, dport: 67, reply: true } });
      if (!back.ok) continue;
      const ip = allocate(topo, srv, p, iface.mac, host.hostname);
      if (!ip) return { ok: false, reason: `Pool ${p.name} on ${srv.hostname} is exhausted.` };
      bind(e, ip);
      return { ok: true, ip, prefix: p.prefix, gateway: p.gateway, dns: p.dns, server: srv.hostname, serverIp: helper, relay: `${d.hostname} ${rif.name}` };
    }
  }
  if (drops.length) return { ok: false, reason: `No DHCP offer reached the client. ${drops.join('; ')}. Trust the port that leads toward the real DHCP server (ip dhcp snooping trust).` };
  return { ok: false, reason: 'No DHCP server answered: no router in this broadcast domain has a pool for this subnet, and no ip helper-address relays the request to one.' };
}

export function dhcpRelease(topo: Topology, hostId: string, ifaceName: string) {
  const mac = getIface(getDevice(topo, hostId), ifaceName)!.mac;
  dropBindings(topo, mac);
  for (const d of topo.devices) if (d.dhcp) d.dhcp.leases = d.dhcp.leases.filter((l) => l.mac !== mac);
}

export interface DnsResult {
  ok: boolean;
  ip?: string;
  server?: string;
  serverName?: string;
  nx?: boolean;
  reason?: string;
}

export function dnsLookup(topo: Topology, clientId: string, name: string, serverIp?: string): DnsResult {
  const client = getDevice(topo, clientId);
  const server = serverIp ?? client.dns;
  if (!server) return { ok: false, reason: 'No DNS server is configured on this host.' };
  const c = connectService(topo, clientId, server, 'udp', 53);
  if (!c.ok) return { ok: false, server, reason: c.refused ? `${server} is reachable but is not running a DNS service (nothing on udp/53).` : `DNS query to ${server} failed: ${c.reason}` };
  const q = name.toLowerCase().replace(/\.$/, '');
  const rec = c.server!.dnsRecords?.find((r) => r.name.toLowerCase().replace(/\.$/, '') === q);
  if (!rec) return { ok: false, nx: true, server, serverName: c.server!.hostname, reason: `${c.server!.hostname} has no record for ${name} (NXDOMAIN).` };
  return { ok: true, ip: rec.ip, server, serverName: c.server!.hostname };
}

export function apipa(mac: string) {
  const b = mac.split(':').map((x) => parseInt(x, 16));
  return `169.254.${(b[4] % 254) + 1}.${(b[5] % 254) + 1}`;
}

export { networkAddr };
