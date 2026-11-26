// ADV-016 DHCPv6 (stateless and stateful), ADV-017 IPv6 ACLs, ADV-018 IPv6 troubleshooting with traceroute.
// Phase 10 – IPv6 completion. Every check uses the live IPv6 engine (RA flags, DHCPv6 bindings, ping/connect/
// traceroute over IPv6 through the ACLs).
import { addrs6, canConnect6, canReach6, in6, norm6, raSources, traceroute6 } from '../../engine/ipv6';
import { getIface } from '../../engine/network';
import { createRng } from '../../engine/rng';
import type { Device, Topology } from '../../engine/types';
import { labById } from '../catalog';
import type { CheckResult, FunctionalLab, Task } from '../types';
import { byId, fa, G0, G1, G2, hard, ios, link, mk, pickAnswer, runOn } from './common';

const hex = (n: number) => n.toString(16);
const pass = (detail: string): CheckResult => ({ pass: true, detail });
const fail = (detail: string): CheckResult => ({ pass: false, detail });
const a6 = (d: Device, ifn: string, addr: string, prefix = 64) => Object.assign(getIface(d, ifn)!, { v6: [{ addr: norm6(addr), prefix }], adminUp: true });
const ping = (t: Topology, from: string, addr: string, label: string): CheckResult => {
  const r = canReach6(t, from, addr);
  return r.ok ? pass(`${label} works.`) : fail(`${label} fails: ${r.reason}`);
};
const tcp = (t: Topology, from: string, addr: string, port: number, want: boolean, label: string): CheckResult => {
  const r = canConnect6(t, from, addr, 'tcp', port);
  if (want) return r.ok ? pass(`${label} works.`) : fail(`${label} fails: ${r.reason}`);
  return r.ok ? fail(`${label} is still allowed – the policy says it must be blocked.`) : r.refused ? fail(`${label}: the packet reached the server (connection refused) – it must be filtered on R1.`) : pass(`${label} is blocked.`);
};
const slaacIn = (t: Topology, d: Device, pfx: string) => addrs6(t, d, d.ifaces[0]).some((a) => a.origin === 'slaac' && in6(a.addr, pfx, 64));

// ------------------------------------------------------------------ ADV-016
export const ADV016: FunctionalLab = {
  meta: labById('ADV-016')!,
  canonicalSeed: 116016,
  concept: `IPv6 hosts learn their settings from Router Advertisements (RAs) and, optionally, DHCPv6. Three RA flags decide what a host does:
• A (autonomous, per prefix) – build a SLAAC address from the prefix. Cleared with "ipv6 nd prefix X::/64 no-autoconfig" (or "default").
• M (managed) – get ADDRESSES from a stateful DHCPv6 server:   ipv6 nd managed-config-flag
• O (other)   – get OTHER settings (DNS, domain) from DHCPv6:  ipv6 nd other-config-flag
The default gateway ALWAYS comes from the RA (the router's link-local address) – DHCPv6 has no gateway option.

Two common designs:
• SLAAC + stateless DHCPv6: A=1, M=0, O=1. Addresses from SLAAC, DNS from a DHCPv6 pool with no address prefix.
• Stateful DHCPv6: M=1 and A=0 for the prefix, so hosts take only the DHCPv6 address.

IOS server:
  ipv6 dhcp pool STAFF
   dns-server 2001:db8:1:99::53
   domain-name corp.example
   address prefix 2001:db8:1:20::/64        ← only for stateful pools
  interface g0/0
   ipv6 dhcp server STAFF
A remote server is reached through a relay agent: interface g0/1 → ipv6 dhcp relay destination 2001:db8:1:99::2 (DHCPv6 messages go to the multicast ff02::1:2, which never leaves the link).

Clients: Linux "sudo dhclient -6 eth0" (stateful) or "sudo dhclient -6 -S eth0" (stateless); Windows "ipconfig /renew6" follows the RA flags. Verify: ip -6 addr, resolvectl status, ipconfig /all, show ipv6 dhcp binding, show ipv6 interface (RA flags).
Simulator: a SLAAC address disappears as soon as the A flag is cleared (real hosts keep it until its lifetime expires).`,
  takeaways: ['M = addresses from DHCPv6, O = other settings from DHCPv6, A = SLAAC allowed for the prefix.', 'The default gateway always comes from the RA, never from DHCPv6.', 'A stateful pool needs "address prefix"; without it the server can only answer stateless requests (NoAddrsAvail).', 'DHCPv6 uses link-local multicast – a remote server needs a relay (ipv6 dhcp relay destination).'],
  related: ['ADV-004', 'NET-015', 'ADV-011'],
  generate(seed, mode) {
    const rng = createRng(seed);
    const p48 = `2001:db8:${hex(rng.int(0x100, 0xfff))}`;
    const [na, nb] = rng.shuffle(['10', '20', '30', '40', '50']).slice(0, 2);
    const pA = `${p48}:${na}::`;
    const pB = `${p48}:${nb}::`;
    const pS = `${p48}:99::`;
    const dns = `${pS}53`;
    const domain = rng.pick(['corp.example', 'lab.example', 'plant.example', 'office.example']);
    const t: Topology = { devices: [], links: [] };
    const r1 = mk(t, 'router', 'R1', 420, 70, rng, 'r1');
    r1.v6routing = true;
    mk(t, 'switch', 'SW-STAFF', 180, 200, rng, 'swa');
    mk(t, 'switch', 'SW-SECURE', 420, 220, rng, 'swb');
    mk(t, 'switch', 'SW-SVC', 680, 200, rng, 'sws');
    link(t, 'r1', G0, 'swa', G1);
    link(t, 'r1', G1, 'swb', G1);
    link(t, 'r1', G2, 'sws', G1);
    a6(r1, G0, `${pA}1`);
    a6(r1, G1, `${pB}1`);
    a6(r1, G2, `${pS}1`);
    const dnsSrv = mk(t, 'server', 'DNS6', 760, 360, rng, 'dns', 'linux');
    dnsSrv.ifaces[0].v6 = [{ addr: norm6(dns), prefix: 64 }];
    dnsSrv.ifaces[0].slaac = false;
    dnsSrv.gw6 = { ip: norm6(`${pS}1`) };
    dnsSrv.services = [{ name: 'bind9', proto: 'udp', port: 53, running: true }];
    link(t, 'dns', 'eth0', 'sws', fa(1));
    const r2 = hard(mode) ? mk(t, 'router', 'DHCP-R2', 640, 360, rng, 'r2') : undefined;
    if (r2) {
      r2.v6routing = true;
      a6(r2, G0, `${pS}2`);
      r2.v6routes = [{ net: norm6(pA), prefix: 64, nextHop: norm6(`${pS}1`) }, { net: norm6(pB), prefix: 64, nextHop: norm6(`${pS}1`) }];
      link(t, 'r2', G0, 'sws', fa(2));
    }
    const cl: { id: string; lan: 'A' | 'B'; os: 'linux' | 'windows' }[] = [];
    (['A', 'B'] as const).forEach((lan, li) => {
      ['linux', 'windows'].forEach((os, k) => {
        const id = `${lan.toLowerCase()}${k}`;
        const d = mk(t, 'pc', `${lan === 'A' ? 'STAFF' : 'SECURE'}-${os === 'linux' ? 'LX' : 'WIN'}${k + 1}`, (li ? 360 : 80) + k * 140, 360, rng, id, os as 'linux' | 'windows');
        link(t, id, d.ifaces[0].name, lan === 'A' ? 'swa' : 'swb', fa(k + 1));
        cl.push({ id, lan, os: os as 'linux' | 'windows' });
      });
    });
    const ra = (topo: Topology, id: string) => {
      const d = byId(topo, id)!;
      return raSources(topo, d, d.ifaces[0])[0];
    };
    const server = r2 ? 'r2' : 'r1';
    const tasks: Task[] = [
      { id: 'ra-a', text: `STAFF LAN (${pA}/64): routers advertise SLAAC + stateless DHCPv6 (O flag on, M flag off).`, explain: 'ipv6 nd other-config-flag on R1 G0/0.', check: ({ topo }) => {
          const r = ra(topo, 'a0');
          if (!r) return fail('No router advertisements on the STAFF LAN.');
          if (r.managed) return fail('The M flag is set on the STAFF LAN – that LAN uses SLAAC for addresses.');
          if (!r.other) return fail('The O flag is not set – hosts will not ask DHCPv6 for the DNS server.');
          if (!r.prefixes.every((p) => p.auto)) return fail('SLAAC (A flag) is disabled on the STAFF LAN.');
          return pass('STAFF RA: A=1, M=0, O=1.');
        } },
      { id: 'ra-b', text: `SECURE LAN (${pB}/64): stateful DHCPv6 only – M flag on and SLAAC (A flag) off for the prefix.`, explain: 'ipv6 nd managed-config-flag + ipv6 nd prefix … no-autoconfig on R1 G0/1.', check: ({ topo }) => {
          const r = ra(topo, 'b0');
          if (!r) return fail('No router advertisements on the SECURE LAN.');
          if (!r.managed) return fail('The M flag is not set on the SECURE LAN.');
          if (r.prefixes.some((p) => p.auto)) return fail(`SLAAC is still allowed for ${pB}/64 (A flag) – hosts would also build their own address.`);
          return pass('SECURE RA: M=1, A=0.');
        } },
      ...cl.filter((c) => c.lan === 'A').map((c) => ({ id: `cl-${c.id}`, text: `${byId(t, c.id)!.hostname}: a SLAAC address in ${pA}/64 and DNS server ${dns} learned by DHCPv6.`, explain: c.os === 'windows' ? 'ipconfig /renew6' : 'sudo dhclient -6 -S eth0 (stateless)', check: ({ topo }: { topo: Topology }) => {
          const d = byId(topo, c.id)!;
          if (!slaacIn(topo, d, pA)) return fail(`${d.hostname} has no SLAAC address in ${pA}/64.`);
          if (d.ifaces[0].dhcp6?.dns !== norm6(dns)) return fail(`${d.hostname} did not get DNS ${dns} from DHCPv6.`);
          return pass(`${d.hostname}: SLAAC + DNS via DHCPv6.`);
        } })),
      ...cl.filter((c) => c.lan === 'B').map((c) => ({ id: `cl-${c.id}`, text: `${byId(t, c.id)!.hostname}: exactly one global address – leased by DHCPv6 from ${pB}/64 – and DNS ${dns}.`, explain: c.os === 'windows' ? 'ipconfig /renew6 (follows the M flag)' : 'sudo dhclient -6 eth0 (stateful)', check: ({ topo }: { topo: Topology }) => {
          const d = byId(topo, c.id)!;
          const g = addrs6(topo, d, d.ifaces[0]).filter((a) => a.scope === 'global');
          const lease = d.ifaces[0].dhcp6?.addr;
          if (!lease || !in6(lease, pB, 64)) return fail(`${d.hostname} has no DHCPv6 address in ${pB}/64.`);
          const binding = byId(topo, server)!.dhcp6Srv?.bindings.find((b) => b.mac === d.ifaces[0].mac && b.addr === lease);
          if (!binding) return fail(`${byId(topo, server)!.hostname} has no binding for ${d.hostname}'s address${r2 ? ' – the SECURE LAN must be served by the central DHCPv6 router DHCP-R2' : ''}.`);
          if (g.length !== 1) return fail(`${d.hostname} has ${g.length} global addresses (${g.map((a) => a.origin).join(', ')}) – SLAAC must be off on this LAN.`);
          if (d.ifaces[0].dhcp6?.dns !== norm6(dns)) return fail(`${d.hostname} did not get DNS ${dns}.`);
          return pass(`${d.hostname}: ${lease} from ${byId(topo, server)!.hostname}.`);
        } })),
      { id: 'reach', text: `Every client reaches DNS6 (${dns}) over IPv6.`, explain: 'The gateway comes from the RA; the address from SLAAC or DHCPv6.', check: ({ topo }) => {
          for (const c of cl) {
            const r = ping(topo, c.id, dns, `${byId(topo, c.id)!.hostname} → DNS6`);
            if (!r.pass) return r;
          }
          return pass('All clients reach DNS6.');
        } },
      { id: 'q-flag', text: 'Answer: which RA flag tells hosts to obtain their addresses from a stateful DHCPv6 server?', explain: 'M = managed address configuration.', check: ({ answers }) => pickAnswer(answers, 'flag', 'M (managed-config-flag)') },
    ];
    const poolA = ['ipv6 dhcp pool STAFF', `dns-server ${dns}`, `domain-name ${domain}`, 'exit'];
    const poolB = ['ipv6 dhcp pool SECURE', `address prefix ${pB}/64`, `dns-server ${dns}`, `domain-name ${domain}`, 'exit'];
    const r1Cfg = [
      ...poolA,
      ...(r2 ? [] : poolB),
      'interface g0/0', 'ipv6 nd other-config-flag', 'ipv6 dhcp server STAFF', 'exit',
      'interface g0/1', 'ipv6 nd managed-config-flag', `ipv6 nd prefix ${pB}/64 no-autoconfig`, ...(r2 ? [`ipv6 dhcp relay destination ${pS}2`] : ['ipv6 dhcp server SECURE']), 'exit',
    ];
    const r2Cfg = [...poolB, 'interface g0/0', 'ipv6 dhcp server SECURE', 'exit'];
    const clientCmd = (c: (typeof cl)[number]) => (c.os === 'windows' ? 'ipconfig /renew6' : c.lan === 'A' ? 'sudo dhclient -6 -S eth0' : 'sudo dhclient -6 eth0');
    return {
      seed,
      brief: `R1 already routes IPv6 and every LAN uses SLAAC. Change the address design: the STAFF LAN (${pA}/64) keeps SLAAC but must learn DNS ${dns} and domain ${domain} from stateless DHCPv6; the SECURE LAN (${pB}/64) must use stateful DHCPv6 only (addresses from a pool, no SLAAC) and the same DNS.${r2 ? ` Addresses for the SECURE LAN must come from the central DHCPv6 server DHCP-R2 (${pS}2) through a relay on R1 – it already has routes back to both LANs.` : ''} Then renew every client and prove they reach DNS6.`,
      summary: `STAFF ${pA}/64 stateless, SECURE ${pB}/64 stateful${r2 ? ' via relay' : ''}`,
      topology: t,
      tasks,
      answers: [{ id: 'flag', label: 'RA flag for stateful addressing', options: ['A (autonomous)', 'L (on-link)', 'M (managed-config-flag)', 'O (other-config-flag)'] }],
      examMinutes: hard(mode) ? 30 : 25,
      guided: [
        { title: 'See the current RA', device: 'R1', cmd: 'show ipv6 interface g0/1', body: 'Look at "ND RA flags" and "Hosts use stateless autoconfig for addresses".' },
        { title: 'Stateless pool for STAFF', device: 'R1', cmd: 'ipv6 dhcp pool STAFF', body: `(conf t first) Then: dns-server ${dns}, domain-name ${domain}, exit. No address prefix – this pool only hands out options.` },
        { title: 'O flag on STAFF', device: 'R1', cmd: 'interface g0/0', body: 'ipv6 nd other-config-flag, ipv6 dhcp server STAFF.' },
        { title: 'Stateful pool for SECURE', device: r2 ? 'DHCP-R2' : 'R1', cmd: 'ipv6 dhcp pool SECURE', body: `address prefix ${pB}/64, dns-server ${dns}, domain-name ${domain}.${r2 ? ' On DHCP-R2, also: interface g0/0 → ipv6 dhcp server SECURE.' : ''}` },
        { title: 'M flag, no SLAAC on SECURE', device: 'R1', cmd: 'interface g0/1', body: `ipv6 nd managed-config-flag, ipv6 nd prefix ${pB}/64 no-autoconfig, ${r2 ? `ipv6 dhcp relay destination ${pS}2` : 'ipv6 dhcp server SECURE'}.` },
        { title: 'Renew the clients', device: byId(t, 'a0')!.hostname, cmd: 'sudo dhclient -6 -S eth0', body: 'Stateless on STAFF; "sudo dhclient -6 eth0" on SECURE; Windows: ipconfig /renew6. Check with ip -6 addr and resolvectl status.' },
        { title: 'Verify', device: r2 ? 'DHCP-R2' : 'R1', cmd: 'show ipv6 dhcp binding', body: 'One binding per SECURE client.' },
      ],
      hints: [
        'Hosts read three RA flags: A (SLAAC per prefix), M (addresses via DHCPv6), O (other settings via DHCPv6).',
        'Check "show ipv6 interface" on R1 for each LAN, and what each client has (ip -6 addr, ipconfig /all, resolvectl status).',
        `STAFF needs O=1 and a pool with only dns-server/domain-name; SECURE needs M=1, A=0 for ${pB}/64 and a pool with address prefix.${r2 ? ' The SECURE pool lives on DHCP-R2; R1 relays.' : ''}`,
        'ipv6 dhcp pool NAME / address prefix X::/64 / dns-server X / ipv6 dhcp server NAME / ipv6 nd managed-config-flag / ipv6 nd other-config-flag / ipv6 nd prefix X::/64 no-autoconfig / ipv6 dhcp relay destination X',
        `R1:\n${r1Cfg.join('\n')}${r2 ? `\nDHCP-R2:\n${r2Cfg.join('\n')}` : ''}\nClients: ${cl.map((c) => `${byId(t, c.id)!.hostname}: ${clientCmd(c)}`).join('; ')}`,
      ],
      solution: `R1 (conf t):\n${r1Cfg.join('\n')}${r2 ? `\nDHCP-R2 (conf t):\n${r2Cfg.join('\n')}` : ''}\nThen renew: ${cl.map((c) => `${byId(t, c.id)!.hostname} → ${clientCmd(c)}`).join('; ')}.`,
      solve(topo) {
        let tt = ios(topo, 'r1', r1Cfg);
        if (r2) tt = ios(tt, 'r2', r2Cfg);
        for (const c of cl) tt = runOn(tt, c.id, [clientCmd(c)]);
        return { topo: tt, answers: { flag: 'M (managed-config-flag)' }, events: [] };
      },
    };
  },
};

// ------------------------------------------------------------------ ADV-017
export const ADV017: FunctionalLab = {
  meta: labById('ADV-017')!,
  canonicalSeed: 117017,
  concept: `IPv6 ACLs on IOS are always NAMED and use prefixes, not wildcard masks:
  ipv6 access-list USERS-IN
   permit tcp 2001:db8:1:10::/64 host 2001:db8:1:20::80 eq www
   permit icmp any any echo-request
   deny ipv6 any any log
  interface g0/0
   ipv6 traffic-filter USERS-IN in          ← "traffic-filter", not "access-group"
Entries get sequence numbers (10, 20 …); insert with "sequence 15 permit …", delete with "no sequence 15".

Every IPv6 ACL ends with three IMPLICIT entries:
   permit icmp any any nd-na
   permit icmp any any nd-ns
   deny ipv6 any any
Neighbor Discovery (the IPv6 replacement for ARP) runs over ICMPv6. If you add your own "deny ipv6 any any" (for example to log drops), it matches ND BEFORE the implicit permits – neighbours can no longer be resolved and everything on that interface breaks. Fix: put "permit icmp any any nd-na" and "permit icmp any any nd-ns" above your explicit deny, or leave the deny implicit.

Placement: filter inbound as close to the source as possible (users' interface), so dropped traffic never crosses the router. Return traffic of permitted flows comes back through other interfaces; IPv6 ACLs are not stateful.
Verify: show ipv6 access-list (match counters), show ipv6 interface (Inbound access list …), and real tests: nc -6 -zv ADDR PORT, curl -g http://[ADDR]/, ping ADDR.`,
  takeaways: ['IPv6 ACLs: named, prefixes, "ipv6 traffic-filter NAME in|out".', 'Implicit nd-na / nd-ns permits come before the implicit deny – an explicit "deny ipv6 any any" breaks Neighbor Discovery.', 'Test the policy with real connections, both allowed and blocked.'],
  related: ['ADV-009', 'ADV-005', 'SEC-005'],
  generate(seed, mode) {
    const rng = createRng(seed);
    const p48 = `2001:db8:${hex(rng.int(0x100, 0xfff))}`;
    const pU = `${p48}:10::`;
    const pS = `${p48}:20::`;
    const pM = `${p48}:30::`;
    const t: Topology = { devices: [], links: [] };
    const r1 = mk(t, 'router', 'R1', 420, 70, rng, 'r1');
    r1.v6routing = true;
    mk(t, 'switch', 'SW-USERS', 160, 200, rng, 'swu');
    mk(t, 'switch', 'SW-SRV', 660, 200, rng, 'sws');
    link(t, 'r1', G0, 'swu', G1);
    link(t, 'r1', G1, 'sws', G1);
    a6(r1, G0, `${pU}1`);
    a6(r1, G1, `${pS}1`);
    a6(r1, G2, `${pM}1`);
    const webIp = `${pS}${hex(rng.int(0x10, 0x8f))}`;
    const dbIp = `${pS}${hex(rng.int(0x90, 0xef))}`;
    const web = mk(t, 'server', 'WEB6', 600, 360, rng, 'web', 'linux');
    web.ifaces[0].v6 = [{ addr: norm6(webIp), prefix: 64 }];
    web.services = [{ name: 'nginx', proto: 'tcp', port: 80, running: true }, { name: 'nginx-tls', proto: 'tcp', port: 443, running: true }, { name: 'ssh', proto: 'tcp', port: 22, running: true }];
    link(t, 'web', 'eth0', 'sws', fa(1));
    const db = mk(t, 'server', 'DB6', 760, 360, rng, 'db', 'linux');
    db.ifaces[0].v6 = [{ addr: norm6(dbIp), prefix: 64 }];
    db.services = [{ name: 'postgresql', proto: 'tcp', port: 5432, running: true }, { name: 'ssh', proto: 'tcp', port: 22, running: true }];
    link(t, 'db', 'eth0', 'sws', fa(2));
    const users = [0, 1].map((k) => {
      const d = mk(t, 'pc', `USER${k + 1}`, 80 + k * 150, 360, rng, `u${k}`, 'linux');
      link(t, d.id, 'eth0', 'swu', fa(k + 1));
      return d.id;
    });
    const adm = mk(t, 'pc', 'ADMIN-PC', 420, 360, rng, 'adm', 'linux');
    link(t, 'adm', 'eth0', 'r1', G2);
    if (hard(mode)) {
      r1.acls6 = [{ name: 'USERS-IN', rules: [{ seq: 10, action: 'permit', proto: 'tcp', src: { any: true }, dst: { any: true }, dport: 80 }, { seq: 20, action: 'deny', proto: 'ipv6', src: { any: true }, dst: { any: true }, log: true }] }];
      getIface(r1, G0)!.acl6In = 'USERS-IN';
    }
    const ip6 = (topo: Topology, id: string) => addrs6(topo, byId(topo, id)!, byId(topo, id)!.ifaces[0]).find((a) => a.scope === 'global')?.addr;
    const tasks: Task[] = [
      { id: 'web', text: `Users reach WEB6 (${webIp}) on HTTP (80) and HTTPS (443).`, explain: 'permit tcp USERS host WEB eq www / eq 443', check: ({ topo }) => {
          for (const u of users) for (const p of [80, 443]) {
            const r = tcp(topo, u, webIp, p, true, `${byId(topo, u)!.hostname} → WEB6:${p}`);
            if (!r.pass) return r;
          }
          return pass('Users reach the web service.');
        } },
      { id: 'ping', text: 'Users can ping WEB6 and DB6 (ICMPv6 echo) for troubleshooting.', explain: 'permit icmp … echo-request (the echo-reply comes back through G0/1, which has no filter).', check: ({ topo }) => {
          for (const u of users) for (const [ip, n] of [[webIp, 'WEB6'], [dbIp, 'DB6']]) {
            const r = ping(topo, u, ip, `${byId(topo, u)!.hostname} → ${n} ping`);
            if (!r.pass) return r;
          }
          return pass('Echo works.');
        } },
      { id: 'block', text: 'Users can NOT reach SSH (22) on WEB6, nor DB6 on 5432 or 22 – they are filtered on R1.', explain: 'Anything not permitted hits the (implicit or explicit) deny.', check: ({ topo }) => {
          for (const u of users) for (const [ip, p, n] of [[webIp, 22, 'WEB6 SSH'], [dbIp, 5432, 'DB6 PostgreSQL'], [dbIp, 22, 'DB6 SSH']] as [string, number, string][]) {
            const r = tcp(topo, u, ip, p, false, `${byId(topo, u)!.hostname} → ${n}`);
            if (!r.pass) return r;
          }
          return pass('Blocked as required.');
        } },
      { id: 'admin', text: 'ADMIN-PC (management LAN) still reaches SSH on WEB6 and DB6, and PostgreSQL on DB6.', explain: 'Do not filter the management LAN.', check: ({ topo }) => {
          for (const [ip, p, n] of [[webIp, 22, 'WEB6 SSH'], [dbIp, 22, 'DB6 SSH'], [dbIp, 5432, 'DB6 PostgreSQL']] as [string, number, string][]) {
            const r = tcp(topo, 'adm', ip, p, true, `ADMIN-PC → ${n}`);
            if (!r.pass) return r;
          }
          return pass('Management access intact.');
        } },
      { id: 'mgmt', text: 'Users can NOT reach anything on the management LAN (ADMIN-PC).', explain: 'deny ipv6 USERS MGMT (or simply do not permit it).', check: ({ topo }) => {
          const a = ip6(topo, 'adm');
          if (!a) return fail('ADMIN-PC has no global IPv6 address.');
          for (const u of users) {
            const r = canReach6(topo, u, a);
            if (r.ok) return fail(`${byId(topo, u)!.hostname} can still ping ADMIN-PC.`);
            const s = canConnect6(topo, u, a, 'tcp', 22);
            if (s.ok || s.refused) return fail(`${byId(topo, u)!.hostname} still reaches ADMIN-PC on TCP.`);
          }
          return pass('Management LAN unreachable from users.');
        } },
      { id: 'q-nd', text: 'Answer: what does every IPv6 ACL implicitly permit before its implicit "deny ipv6 any any"?', explain: 'permit icmp any any nd-na / nd-ns', check: ({ answers }) => pickAnswer(answers, 'nd', 'Neighbor Discovery (nd-na and nd-ns)') },
    ];
    const acl = [
      'ipv6 access-list USERS-IN',
      `permit tcp ${pU}/64 host ${webIp} eq www`,
      `permit tcp ${pU}/64 host ${webIp} eq 443`,
      `permit icmp ${pU}/64 ${pS}/64 echo-request`,
      'permit icmp any any nd-na',
      'permit icmp any any nd-ns',
      'deny ipv6 any any log',
      'exit',
    ];
    const cfg = [...(hard(mode) ? ['no ipv6 access-list USERS-IN'] : []), ...acl, 'interface g0/0', 'ipv6 traffic-filter USERS-IN in', 'exit'];
    return {
      seed,
      brief: `R1 routes IPv6 between USERS (${pU}/64), SERVERS (${pS}/64: WEB6 ${webIp}, DB6 ${dbIp}) and the management LAN (${pM}/64, ADMIN-PC). Implement the policy on R1 with an IPv6 ACL: users may use WEB6 on 80 and 443 and may ping the servers; everything else from users to the servers and to the management LAN is blocked. ADMIN-PC keeps full access to the servers.${hard(mode) ? ' Someone already started an ACL on R1 – users have reported that "IPv6 is completely dead" since then.' : ''}`,
      summary: `WEB6 ${webIp}, DB6 ${dbIp}${hard(mode) ? ', broken USERS-IN' : ''}`,
      topology: t,
      tasks,
      answers: [{ id: 'nd', label: 'Implicitly permitted before the implicit deny', options: ['Nothing', 'All ICMPv6', 'Neighbor Discovery (nd-na and nd-ns)', 'Router advertisements only'] }],
      examMinutes: hard(mode) ? 30 : 25,
      guided: [
        { title: 'Baseline', device: 'USER1', cmd: `nc -6 -zv ${webIp} 22`, body: 'Before filtering, users reach everything. Also try curl -g http://[ADDR]/ and ping.' },
        ...(hard(mode) ? [{ title: 'Inspect the existing ACL', device: 'R1', cmd: 'show ipv6 access-list', body: 'An explicit "deny ipv6 any any" sits above the implicit ND permits – Neighbor Solicitations from the users are dropped. ping from USER1 to its gateway fails.' }] : []),
        { title: 'Write the ACL', device: 'R1', cmd: 'ipv6 access-list USERS-IN', body: `(conf t) permit tcp ${pU}/64 host ${webIp} eq www … – see the solution hint for the full list. Keep ND working above any explicit deny.` },
        { title: 'Apply it inbound on the users\' interface', device: 'R1', cmd: 'interface g0/0', body: 'ipv6 traffic-filter USERS-IN in' },
        { title: 'Test both directions of the policy', device: 'USER1', cmd: `curl -g http://[${webIp}]/`, body: `Then nc -6 -zv ${webIp} 22 must time out, and ADMIN-PC must still reach SSH.` },
        { title: 'Counters', device: 'R1', cmd: 'show ipv6 access-list', body: 'Match counters show which entries your tests hit.' },
      ],
      hints: [
        'Write down the policy as permit lines first; everything else is denied. Filter close to the source.',
        'Which interface do the users\' packets enter R1 on? Remember Neighbor Discovery is ICMPv6 and goes through inbound ACLs.',
        'One named IPv6 ACL, applied with "ipv6 traffic-filter NAME in" on G0/0. If you add an explicit deny, permit nd-na and nd-ns above it.',
        `ipv6 access-list USERS-IN / permit tcp ${pU}/64 host ${webIp} eq www / … / interface g0/0 / ipv6 traffic-filter USERS-IN in`,
        `R1 (conf t):\n${cfg.join('\n')}`,
      ],
      solution: `R1 (conf t):\n${cfg.join('\n')}\nNotes: echo replies from the servers return through G0/1 and leave through G0/0 outbound, so an inbound filter on G0/0 does not need to permit them.${hard(mode) ? ' The original USERS-IN had "deny ipv6 any any" right after the web permit, which blocked Neighbor Discovery: users could not even resolve their gateway.' : ''}`,
      solve(topo) {
        return { topo: ios(topo, 'r1', cfg), answers: { nd: 'Neighbor Discovery (nd-na and nd-ns)' }, events: [] };
      },
    };
  },
};

// ------------------------------------------------------------------ ADV-018
type Fault = 'r2-noroute' | 'r2-norouting' | 'r3-acl' | 'r1-badnh' | 'r3-down' | 'srv-gw';
export const ADV018: FunctionalLab = {
  meta: labById('ADV-018')!,
  canonicalSeed: 118018,
  concept: `traceroute finds WHERE an IPv6 path breaks. It sends probes with hop limit 1, 2, 3 …; each router where the hop limit reaches 0 returns ICMPv6 Time Exceeded from the interface the probe arrived on. The last hop that answers is the last working one – the fault is on that router or the link/device just after it.
  Linux: traceroute -6 ADDR (UDP probes)     Windows: tracert -6 ADDR (ICMP echo)     IOS: traceroute ipv6 ADDR
"* * *" means no answer: the probe was dropped (no route, ACL, interface down, IPv6 routing off) – or the answer could not get back (missing return route).

A methodical IPv6 check on the router where it stops:
1. show ipv6 interface brief – is the next interface up and addressed?
2. show ipv6 route ADDR / show ipv6 route – is there a route, with a reachable next hop?
3. show running-config | ipv6 unicast-routing – without it an IOS router does not forward IPv6.
4. show ipv6 interface – an IPv6 traffic filter? An explicit "deny ipv6 any any" also kills Neighbor Discovery.
5. Return path: the far end needs a route back (and a host needs its default gateway).
Fix one thing at a time and re-run traceroute after each change.`,
  takeaways: ['The last hop that answers marks where to look; "* * *" afterwards means dropped or no way back.', 'Check route, next hop, interface state, ipv6 unicast-routing and traffic filters on that router.', 'A failure can be on the return path – ping and traceroute need both directions.'],
  related: ['ADV-005', 'NET-010', 'ADV-017'],
  generate(seed, mode) {
    const rng = createRng(seed);
    const p48 = `2001:db8:${hex(rng.int(0x100, 0xfff))}`;
    const L = { a: `${p48}:1::`, r12: `${p48}:12::`, r23: `${p48}:23::`, s: `${p48}:3::` };
    const t: Topology = { devices: [], links: [] };
    const pa = mk(t, 'pc', 'PC-A', 60, 300, rng, 'pa', 'linux');
    const R = [mk(t, 'router', 'R1', 220, 160, rng, 'r1'), mk(t, 'router', 'R2', 420, 100, rng, 'r2'), mk(t, 'router', 'R3', 620, 160, rng, 'r3')];
    const srv = mk(t, 'server', 'SRV6', 780, 300, rng, 'srv', 'linux');
    link(t, 'pa', 'eth0', 'r1', G0);
    link(t, 'r1', G1, 'r2', G1);
    link(t, 'r2', G2, 'r3', G2);
    link(t, 'r3', G0, 'srv', 'eth0');
    for (const r of R) r.v6routing = true;
    a6(R[0], G0, `${L.a}1`);
    a6(R[0], G1, `${L.r12}1`);
    a6(R[1], G1, `${L.r12}2`);
    a6(R[1], G2, `${L.r23}2`);
    a6(R[2], G2, `${L.r23}3`);
    a6(R[2], G0, `${L.s}1`);
    const srvIp = `${L.s}${hex(rng.int(0x10, 0xff))}`;
    srv.ifaces[0].v6 = [{ addr: norm6(srvIp), prefix: 64 }];
    srv.ifaces[0].slaac = false;
    srv.gw6 = { ip: norm6(`${L.s}1`) };
    srv.services = [{ name: 'nginx', proto: 'tcp', port: 80, running: true }];
    const rt = (net: string, nh: string) => ({ net: norm6(net), prefix: 64, nextHop: norm6(nh) });
    R[0].v6routes = [rt(L.s, `${L.r12}2`), rt(L.r23, `${L.r12}2`)];
    R[1].v6routes = [rt(L.a, `${L.r12}1`), rt(L.s, `${L.r23}3`)];
    R[2].v6routes = [rt(L.a, `${L.r23}2`), rt(L.r12, `${L.r23}2`)];
    const all: Fault[] = ['r2-noroute', 'r2-norouting', 'r3-acl', 'r1-badnh', 'r3-down', 'srv-gw'];
    let faults = rng.shuffle(all).slice(0, hard(mode) ? 3 : 2) as Fault[];
    if (faults.includes('r2-noroute') && faults.includes('r2-norouting') && !hard(mode)) faults = ['r2-noroute', 'r3-acl'];
    const badNh = `${L.r12}${hex(rng.int(0x20, 0x90))}`;
    for (const f of faults) {
      if (f === 'r2-noroute') R[1].v6routes = R[1].v6routes!.filter((r) => r.net !== norm6(L.s));
      if (f === 'r2-norouting') R[1].v6routing = false;
      if (f === 'r3-acl') {
        R[2].acls6 = [{ name: 'CORE-IN', rules: [{ seq: 10, action: 'permit', proto: 'tcp', src: { any: true }, dst: { net: norm6(L.s), prefix: 64 }, dport: 80 }, { seq: 20, action: 'deny', proto: 'ipv6', src: { any: true }, dst: { any: true }, log: true }] }];
        getIface(R[2], G2)!.acl6In = 'CORE-IN';
      }
      if (f === 'r1-badnh') R[0].v6routes = R[0].v6routes!.map((r) => (r.net === norm6(L.s) ? rt(L.s, badNh) : r));
      if (f === 'r3-down') getIface(R[2], G0)!.adminUp = false;
      if (f === 'srv-gw') srv.gw6 = { ip: norm6(`${L.s}fe`) };
    }
    // what did the first traceroute show? (truth for the answer)
    const first = traceroute6(JSON.parse(JSON.stringify(t)), 'pa', srvIp, 'udp');
    const lastIp = [...first.hops].reverse().find((h) => h.ip)?.ip;
    const owner = lastIp ? t.devices.find((d) => d.ifaces.some((i) => (i.v6 ?? []).some((a) => norm6(a.addr) === lastIp)) || (d.id === 'srv' && norm6(srvIp) === lastIp)) : undefined;
    const lastHop = owner ? owner.hostname : 'No hop answered';
    const tasks: Task[] = [
      { id: 'ping', text: `PC-A pings SRV6 (${srvIp}).`, explain: 'Both directions must work.', check: ({ topo }) => ping(topo, 'pa', srvIp, 'PC-A → SRV6') },
      { id: 'web', text: 'PC-A reaches the web service on SRV6 (TCP 80) over IPv6.', explain: 'curl -g http://[ADDR]/ or nc -6 -zv ADDR 80', check: ({ topo }) => tcp(topo, 'pa', srvIp, 80, true, 'PC-A → SRV6:80') },
      { id: 'trace', text: 'traceroute -6 from PC-A to SRV6 completes through R1, R2 and R3 – every hop answers.', explain: 'Routers must forward and be allowed to return Time Exceeded.', check: ({ topo }) => {
          const r = traceroute6(JSON.parse(JSON.stringify(topo)), 'pa', srvIp, 'udp');
          if (!r.hops.at(-1)?.reached) return fail(`traceroute does not reach SRV6 (${r.hops.length} hops, last answer ${[...r.hops].reverse().find((h) => h.ip)?.ip ?? 'none'}).`);
          if (r.hops.length !== 4 || r.hops.some((h) => !h.ip)) return fail(`traceroute shows ${r.hops.map((h) => h.ip ?? '*').join(' → ')} – expected 4 answering hops (R1, R2, R3, SRV6).`);
          return pass('traceroute: R1 → R2 → R3 → SRV6.');
        } },
      ...(faults.includes('r3-acl') ? [{ id: 'policy', text: 'R3 still filters inbound traffic from the core: only traffic needed for the service, ICMPv6 for troubleshooting and Neighbor Discovery get through to SRV6\'s LAN (do not just delete the filter).', explain: 'Fix the ACL (permit ND and ICMPv6 above the explicit deny) instead of removing it.', check: ({ topo }: { topo: Topology }) => {
          const r3 = byId(topo, 'r3')!;
          const f = getIface(r3, G2)!.acl6In;
          if (!f || !r3.acls6?.some((a) => a.name === f)) return fail('R3 G0/2 no longer has an IPv6 traffic filter.');
          const ssh = canConnect6(topo, 'pa', srvIp, 'tcp', 22);
          if (ssh.ok || ssh.refused) return fail('The filter on R3 now lets everything through (TCP 22 to SRV6 reaches the server).');
          return pass(`R3 filters with ${f}.`);
        } }] : []),
      { id: 'q-last', text: 'Answer: in the FIRST traceroute (before any fix), which device was the last one to answer?', explain: 'The last hop with an address before the "* * *" lines.', check: ({ answers }) => pickAnswer(answers, 'last', lastHop) },
    ];
    if (faults.includes('r3-acl')) srv.services.push({ name: 'ssh', proto: 'tcp', port: 22, running: true });
    const fix: Record<string, string[]> = { r1: [], r2: [], r3: [], srv: [] };
    for (const f of faults) {
      if (f === 'r2-noroute') fix.r2.push(`ipv6 route ${L.s}/64 ${L.r23}3`);
      if (f === 'r2-norouting') fix.r2.push('ipv6 unicast-routing');
      if (f === 'r3-acl') fix.r3.push('ipv6 access-list CORE-IN', 'sequence 5 permit icmp any any', 'sequence 6 permit udp any any range 33434 33534', 'exit');
      if (f === 'r1-badnh') fix.r1.push(`no ipv6 route ${L.s}/64 ${badNh}`, `ipv6 route ${L.s}/64 ${L.r12}2`);
      if (f === 'r3-down') fix.r3.push('interface g0/0', 'no shutdown', 'exit');
      if (f === 'srv-gw') fix.srv.push('sudo ip -6 route del default', `sudo ip -6 route add default via ${L.s}1`);
    }
    const fixTxt = Object.entries(fix).filter(([, v]) => v.length).map(([k, v]) => `${k === 'srv' ? 'SRV6' : k.toUpperCase()}:\n${v.join('\n')}`).join('\n');
    const opts = ['R1', 'R2', 'R3', 'SRV6', 'No hop answered'];
    return {
      seed,
      brief: `PC-A (${L.a}/64, SLAAC) cannot reach the web server SRV6 (${srvIp}) over IPv6 since a maintenance window on R1–R3. IPv4 is not involved. Use traceroute to find where the path breaks, then fix every fault – one at a time, re-testing after each change. ${faults.length} independent faults were introduced.`,
      summary: faults.join(', '),
      topology: t,
      tasks,
      answers: [{ id: 'last', label: 'Last device that answered in the first traceroute', options: opts }],
      examMinutes: hard(mode) ? 35 : 25,
      guided: [
        { title: 'Where does it stop?', device: 'PC-A', cmd: `traceroute -6 ${srvIp}`, body: 'Note the last hop that answers (that is the answer to the question). The problem is on that router or just after it.' },
        { title: 'Check routing on that router', device: 'R2', cmd: 'show ipv6 route', body: 'Is there a route to the server prefix? Is "ipv6 unicast-routing" on (show running-config)? Is the next hop on a connected link?' },
        { title: 'Check interfaces and filters', device: 'R3', cmd: 'show ipv6 interface g0/2', body: 'Inbound access list? An explicit "deny ipv6 any any" breaks Neighbor Discovery. show ipv6 interface brief for down interfaces.' },
        { title: 'Check the return path', device: 'PC-A', cmd: `ping ${srvIp}`, body: 'If the probes reach SRV6 but no answer comes back, check SRV6\'s default gateway (ip -6 route on SRV6 is not available to you – ask: does SRV6 answer its gateway?).' },
        { title: 'Re-test after each fix', device: 'PC-A', cmd: `traceroute -6 ${srvIp}`, body: 'Repeat until all four hops answer, then curl -g http://[ADDR]/.' },
      ],
      consoleDevices: ['pa', 'r1', 'r2', 'r3', 'srv'],
      hints: [
        'Follow the path hop by hop: the last router that answers traceroute is where to start looking.',
        'On each router check: show ipv6 route, show ipv6 interface brief, show ipv6 interface (filters), show running-config (ipv6 unicast-routing).',
        `There are ${faults.length} faults, possibly on different devices – after fixing one, run traceroute again.`,
        'Typical fixes: ipv6 route PREFIX/64 NEXTHOP, ipv6 unicast-routing, no shutdown, in the filter "sequence 5 permit icmp any any" (ND, ping, errors) and "sequence 6 permit udp any any range 33434 33534" (Linux traceroute probes), a correct default route on the server.',
        `First traceroute ended at: ${lastHop}.\n${fixTxt}`,
      ],
      solution: `Faults: ${faults.join(', ')}.\n${fixTxt}\nThe first traceroute's last answering device was ${lastHop}.`,
      solve(topo) {
        let tt = topo;
        for (const id of ['r1', 'r2', 'r3']) if (fix[id].length) tt = ios(tt, id, fix[id]);
        if (fix.srv.length) tt = runOn(tt, 'srv', fix.srv);
        return { topo: tt, answers: { last: lastHop }, events: [] };
      },
    };
  },
};
