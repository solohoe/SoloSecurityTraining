// DHCPv6 (Phase 10): stateless (Information-Request → DNS/domain only, addresses from SLAAC) and stateful
// (Solicit/Advertise/Request/Reply → an address from the pool), served by an IOS router on the link
// ("ipv6 dhcp server POOL" on the interface) or through a relay agent ("ipv6 dhcp relay destination ADDR").
// Router Advertisement flags tell hosts what to do: M (managed-config-flag) → use stateful DHCPv6 for
// addresses; O (other-config-flag) → use DHCPv6 for other settings such as DNS; A (autonomous, cleared with
// "ipv6 nd prefix … no-autoconfig") → whether hosts may build SLAAC addresses.
// Simplifications: no lease timers or renewals, no prefix delegation, no rapid commit; a stateful address is
// /128 (as on Linux) and the on-link /64 comes from the RA prefix; the relay's server selects its pool from
// the relay's link-address (the pool whose prefix contains it), else from its "ipv6 dhcp server" interface.
import { deliver6, fmt6, in6, isV6, norm6, parse6, raSources } from './ipv6';
import { broadcastDomain, getDevice, getIface } from './network';
import type { Device, Topology } from './types';

export interface Dhcp6Result {
  ok: boolean;
  mode: 'stateful' | 'stateless';
  addr?: string;
  dns?: string;
  domain?: string;
  server?: string; // hostname
  serverAddr?: string;
  relay?: string;
  flags: { managed: boolean; other: boolean };
  reason?: string;
}

type Pool = NonNullable<Device['dhcp6Srv']>['pools'][number];

function allocate(t: Topology, srv: Device, pool: Pool, mac: string, host: string): string | undefined {
  const b = srv.dhcp6Srv!.bindings.find((x) => x.mac === mac && x.pool === pool.name);
  if (b) return b.addr;
  const used = new Set(srv.dhcp6Srv!.bindings.map((x) => x.addr));
  for (const d of t.devices) for (const i of d.ifaces) for (const a of i.v6 ?? []) used.add(norm6(a.addr));
  const base = parse6(pool.prefix!.net)!;
  // IOS hands out addresses from the prefix; start after a small reserved range
  for (let n = 0x100; n < 0x10000; n++) {
    const a = fmt6(base + BigInt(n));
    if (!used.has(a)) {
      srv.dhcp6Srv!.bindings.push({ mac, addr: a, pool: pool.name, host });
      return a;
    }
  }
  return undefined;
}

/** Run DHCPv6 for a host interface. stateful = Solicit (address + options), otherwise Information-Request. */
export function dhcp6Request(t: Topology, hostId: string, ifn: string, stateful: boolean): Dhcp6Result {
  const host = getDevice(t, hostId);
  const iface = getIface(host, ifn)!;
  const ras = raSources(t, host, iface);
  const flags = { managed: ras.some((r) => r.managed), other: ras.some((r) => r.other) };
  const mode = stateful ? 'stateful' : 'stateless';
  const fail = (reason: string): Dhcp6Result => ({ ok: false, mode, flags, reason });
  // the client multicasts to ff02::1:2 (All_DHCP_Relay_Agents_and_Servers): only routers on the link hear it
  for (const e of broadcastDomain(t, hostId, ifn)) {
    const d = getDevice(t, e.dev);
    if (d.kind !== 'router') continue;
    const ri = getIface(d, e.iface)!;
    if (!ri.adminUp) continue;
    let srv: Device | undefined;
    let poolName: string | undefined;
    let relay: string | undefined;
    let serverAddr: string | undefined;
    if (ri.dhcp6Server) {
      srv = d;
      poolName = ri.dhcp6Server;
      serverAddr = (ri.v6 ?? [])[0]?.addr;
    } else if (ri.dhcp6Relay?.length) {
      const linkAddr = (ri.v6 ?? [])[0]?.addr;
      for (const dest of ri.dhcp6Relay) {
        const fwd = deliver6(t, d.id, dest, { srcIp: linkAddr, pkt: { proto: 'udp', sport: 547, dport: 547 } });
        if (!fwd.ok) return fail(`Relay ${d.hostname} ${ri.name} could not reach the DHCPv6 server ${dest}: ${fwd.reason}`);
        const s = getDevice(t, fwd.lastDeviceId!);
        const back = deliver6(t, s.id, fwd.finalSrcIp!, { srcIp: dest, pkt: { proto: 'udp', sport: 547, dport: 547, reply: true } });
        if (!back.ok) return fail(`The DHCPv6 server ${s.hostname} answered, but the reply to the relay failed: ${back.reason}`);
        const sIf = s.ifaces.find((x) => x.dhcp6Server);
        if (!sIf) return fail(`${s.hostname} (${dest}) received the relayed request but has no "ipv6 dhcp server POOL" on any interface.`);
        srv = s;
        // relayed requests carry the relay's link-address: pick the pool that serves that link, else the interface pool
        poolName = s.dhcp6Srv?.pools.find((p) => p.prefix && linkAddr && in6(linkAddr, p.prefix.net, p.prefix.len))?.name ?? sIf.dhcp6Server;
        relay = `${d.hostname} ${ri.name}`;
        serverAddr = norm6(dest);
        break;
      }
    }
    if (!srv || !poolName) continue;
    const pool = srv.dhcp6Srv?.pools.find((p) => p.name === poolName);
    if (!pool) return fail(`${srv.hostname} references DHCPv6 pool ${poolName}, but the pool does not exist (ipv6 dhcp pool ${poolName}).`);
    const base = { mode, flags, dns: pool.dns, domain: pool.domain, server: srv.hostname, serverAddr, relay } as const;
    if (!stateful) return { ok: true, ...base };
    if (!pool.prefix) return fail(`${srv.hostname} answered with status NoAddrsAvail: pool ${pool.name} has no "address prefix" – it can only serve stateless (DNS/domain) requests.`);
    const linkPrefix = ras.flatMap((r) => r.prefixes)[0];
    if (linkPrefix && !in6(pool.prefix.net, linkPrefix.net, 64)) return fail(`Pool ${pool.name} hands out ${pool.prefix.net}/${pool.prefix.len}, which is not the prefix of this link (${linkPrefix.net}/64).`);
    const addr = allocate(t, srv, pool, iface.mac, host.hostname);
    if (!addr) return fail(`Pool ${pool.name} is exhausted.`);
    return { ok: true, ...base, addr };
  }
  return fail('No DHCPv6 server answered: no router on this link has "ipv6 dhcp server POOL" or "ipv6 dhcp relay destination ADDR" on its interface.');
}

export function dhcp6Release(t: Topology, hostId: string, ifn: string) {
  const mac = getIface(getDevice(t, hostId), ifn)!.mac;
  for (const d of t.devices) if (d.dhcp6Srv) d.dhcp6Srv.bindings = d.dhcp6Srv.bindings.filter((b) => b.mac !== mac);
}

export const validPrefix = (s: string) => {
  const [a, l] = s.split('/');
  return isV6(a ?? '') && Number(l) >= 1 && Number(l) <= 128 ? { net: norm6(a), len: Number(l) } : null;
};
