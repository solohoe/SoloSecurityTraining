// NET-015 – NET-018: DHCP, DNS, NAT/PAT and host firewall labs.
import { intToIp, ipToInt } from '../../engine/ip';
import { getIface, routingTable, lookupRoute } from '../../engine/network';
import { dnsLookup } from '../../engine/services';
import { createRng } from '../../engine/rng';
import type { Topology } from '../../engine/types';
import { labById } from '../catalog';
import type { FunctionalLab, Task } from '../types';
import { allReach, byId, fa, G0, G1, hard, ios, link, mk, nets, pickAnswer, rIf, runOn, setIp, svc } from './common';

// ------------------------------------------------------------------ NET-015 DHCP
export const NET015: FunctionalLab = {
  meta: labById('NET-015')!,
  canonicalSeed: 15015,
  concept: `DHCP hands out addressing automatically in four steps – DORA:
  Discover (client broadcast) → Offer (server) → Request (client broadcast) → Ack (server).
Because Discover is a broadcast, the server must be in the client's broadcast domain – or a router must relay it (ip helper-address, ADV-011).

On a Cisco router:
  ip dhcp excluded-address 10.1.1.1 10.1.1.20     ← addresses reserved for static devices
  ip dhcp pool USERS
   network 10.1.1.0 255.255.255.0
   default-router 10.1.1.1
   dns-server 10.1.1.10
Clients: Linux "sudo dhclient eth0", Windows "ipconfig /renew". A Windows client that gets no answer falls back to APIPA 169.254.x.x – a classic sign that DHCP failed.`,
  takeaways: ['Exclude static addresses before clients start leasing.', 'Pools hand out gateway and DNS too – wrong values there break every client.', '169.254.x.x = DHCP failed.'],
  related: ['NET-016', 'ADV-011', 'NET-004'],
  generate(seed, mode) {
    const rng = createRng(seed);
    const lans = hard(mode) ? nets(rng, 2) : nets(rng, 1);
    const excl = rng.pick([10, 20, 30]);
    const t: Topology = { devices: [], links: [] };
    const r1 = mk(t, 'router', 'R1', 450, 70, rng, 'r1');
    const dnsIp = `${lans[0]}.${excl - 2}`;
    const clients: { id: string; lan: string; os: 'linux' | 'windows'; name: string }[] = [];
    lans.forEach((n, li) => {
      const sw = mk(t, 'switch', li ? 'SW-B' : 'SW-A', li ? 680 : 220, 200, rng, `sw${li}`);
      link(t, 'r1', li ? G1 : G0, sw.id, G1);
      rIf(r1, li ? G1 : G0, `${n}.1`, 24);
      const k = li ? 2 : 3;
      for (let i = 0; i < k; i++) {
        const os = i === 1 ? 'windows' : 'linux';
        const id = `c${li}${i}`;
        const d = mk(t, 'pc', `${li ? 'B' : 'A'}-PC${i + 1}`, (li ? 560 : 80) + i * 120, 360, rng, id, os);
        d.ifaces[0].dhcp = true;
        link(t, id, d.ifaces[0].name, sw.id, fa(i + 1));
        clients.push({ id, lan: n, os, name: d.hostname });
      }
      if (li === 0) {
        const dns = mk(t, 'server', 'DNS1', 360, 360, rng, 'dns');
        setIp(dns, dnsIp, 24, `${n}.1`);
        link(t, 'dns', 'eth0', sw.id, fa(5));
        const prn = mk(t, 'pc', 'PRINTER', 470, 360, rng, 'prn');
        setIp(prn, `${n}.5`, 24, `${n}.1`);
        link(t, 'prn', 'eth0', sw.id, fa(6));
      }
    });
    if (hard(mode)) {
      // an existing pool with a wrong gateway and no exclusions
      r1.dhcp = { pools: [{ name: 'LAN-A', network: `${lans[0]}.0`, prefix: 24, gateway: `${lans[0]}.254`, dns: dnsIp }], excluded: [], leases: [] };
    }
    const poolOk = (n: string) => ({ topo }: { topo: Topology }) => {
      const p = byId(topo, 'r1')!.dhcp?.pools.find((x) => x.network === `${n}.0` && x.prefix === 24);
      if (!p) return { pass: false, detail: `No DHCP pool for ${n}.0/24.` };
      const issues = [p.gateway !== `${n}.1` && `default-router is ${p.gateway ?? 'unset'}`, p.dns !== dnsIp && `dns-server is ${p.dns ?? 'unset'}`].filter(Boolean);
      return issues.length ? { pass: false, detail: `Pool ${p.name}: ${issues.join(', ')}.` } : { pass: true, detail: `Pool ${p.name} correct.` };
    };
    const tasks: Task[] = [
      ...lans.map((n, i) => ({ id: `pool${i}`, text: `A pool serves ${n}.0/24 with gateway ${n}.1 and DNS ${dnsIp}.`, explain: 'Pool = network + default-router + dns-server.', check: poolOk(n) })),
      { id: 'excl', text: `Addresses .1–.${excl} in ${lans[0]}.0/24 are excluded from leasing.`, explain: 'The router, printer and DNS server use static addresses in that range.', check: ({ topo }) => {
          const ex = byId(topo, 'r1')!.dhcp?.excluded ?? [];
          for (let k = 1; k <= excl; k++) {
            const ip = ipToInt(`${lans[0]}.${k}`);
            if (!ex.some(([a, b]) => ip >= ipToInt(a) && ip <= ipToInt(b))) return { pass: false, detail: `${lans[0]}.${k} is not excluded.` };
          }
          return { pass: true, detail: 'Static range excluded.' };
        } },
      ...clients.map((c) => ({ id: `lease-${c.id}`, text: `${c.name} obtained its address, gateway and DNS server by DHCP.`, explain: c.os === 'windows' ? 'Windows: ipconfig /renew.' : 'Linux: sudo dhclient eth0.', check: ({ topo }: { topo: Topology }) => {
          const d = byId(topo, c.id)!;
          const i = d.ifaces[0];
          if (!i.dhcp || !i.ip) return { pass: false, detail: `${d.hostname} has no DHCP lease.` };
          if (i.ip.startsWith('169.254.')) return { pass: false, detail: `${d.hostname} has an APIPA address – DHCP failed.` };
          if (!i.ip.startsWith(c.lan + '.') || d.gateway !== `${c.lan}.1` || d.dns !== dnsIp) return { pass: false, detail: `${d.hostname}: ${i.ip}, gw ${d.gateway ?? '-'}, dns ${d.dns ?? '-'} – renew after fixing the pool.` };
          if (c.lan === lans[0] && Number(i.ip.split('.')[3]) <= excl) return { pass: false, detail: `${d.hostname} leased ${i.ip}, inside the excluded range.` };
          return { pass: true, detail: `${d.hostname}: ${i.ip}.` };
        } })),
      { id: 'reach', text: 'Every client can reach the DNS server and the printer.', explain: 'A lease is only useful if the values in it are right.', check: ({ topo }) => allReach(topo, clients.flatMap((c) => [[c.id, 'dns'], [c.id, 'prn']] as [string, string][])) },
    ];
    return {
      seed,
      brief: `Set up DHCP on R1 for ${lans.map((n) => n + '.0/24').join(' and ')}. Gateway is .1 on each LAN; DNS server DNS1 is ${dnsIp}. Static devices (R1, PRINTER ${lans[0]}.5, DNS1) use .1–.${excl} in ${lans[0]}.0/24 – exclude that range. Then get every client a lease.${hard(mode) ? ' A previous pool already exists – check it.' : ''}`,
      summary: `${lans.length} LAN(s), exclude .1-.${excl}`,
      topology: t,
      tasks,
      answers: [],
      examMinutes: hard(mode) ? 20 : 15,
      guided: [
        { title: 'See the failure', device: 'A-PC1', cmd: 'sudo dhclient eth0', body: 'No DHCPOFFERS received – nothing answers the broadcast yet.' },
        { title: 'Exclude static addresses', device: 'R1', cmd: `ip dhcp excluded-address ${lans[0]}.1 ${lans[0]}.${excl}`, body: 'In global configuration (enable, conf t). Do this before creating the pool.' },
        { title: 'Create the pool', device: 'R1', cmd: 'ip dhcp pool LAN-A', body: `Then: network ${lans[0]}.0 255.255.255.0 / default-router ${lans[0]}.1 / dns-server ${dnsIp}` },
        { title: 'Lease on Linux', device: 'A-PC1', cmd: 'sudo dhclient eth0', body: 'DORA completes; "ip addr" and "ip route" show the lease.' },
        { title: 'Lease on Windows', device: 'A-PC2', cmd: 'ipconfig /renew', body: 'Then ipconfig /all shows DHCP Enabled: Yes and the DNS server.' },
        { title: 'Check the bindings', device: 'R1', cmd: 'do show ip dhcp binding', body: 'One line per client.' },
      ],
      hints: ['Clients broadcast for a server; something on their LAN must answer with the right options.', 'Does R1 have a pool for each subnet? What gateway and DNS does it hand out?', 'Check R1 (show ip dhcp pool, show running-config) and then renew every client.', `ip dhcp pool LAN-A → network ${lans[0]}.0 255.255.255.0 → default-router ${lans[0]}.1 → dns-server ${dnsIp}`, `R1: ip dhcp excluded-address ${lans[0]}.1 ${lans[0]}.${excl}\n${lans.map((n, i) => `ip dhcp pool LAN-${'AB'[i]} / network ${n}.0 255.255.255.0 / default-router ${n}.1 / dns-server ${dnsIp}`).join('\n')}\nClients: sudo dhclient eth0 (Linux), ipconfig /renew (Windows).`],
      solution: `ip dhcp excluded-address ${lans[0]}.1 ${lans[0]}.${excl}\n${lans.map((n, i) => `ip dhcp pool LAN-${'AB'[i]}\n network ${n}.0 255.255.255.0\n default-router ${n}.1\n dns-server ${dnsIp}`).join('\n')}\nThen renew every client.`,
      solve(t) {
        t = ios(t, 'r1', [`ip dhcp excluded-address ${lans[0]}.1 ${lans[0]}.${excl}`, ...lans.flatMap((n, i) => [`ip dhcp pool LAN-${'AB'[i]}`, `network ${n}.0 255.255.255.0`, `default-router ${n}.1`, `dns-server ${dnsIp}`, 'exit'])]);
        for (const c of clients) t = runOn(t, c.id, [c.os === 'windows' ? 'ipconfig /renew' : 'sudo dhclient eth0']);
        return { topo: t, answers: {}, events: [] };
      },
    };
  },
};

// ------------------------------------------------------------------ NET-016 DNS
export const NET016: FunctionalLab = {
  meta: labById('NET-016')!,
  canonicalSeed: 16016,
  concept: `DNS turns names into addresses. A client sends a query (UDP 53) to the DNS server it is configured with; the server answers with the record or NXDOMAIN ("no such name").

Troubleshooting order:
1. Can the client reach the DNS server at all? (ping it)
2. Is the client using the right server? (Linux: resolvectl status; Windows: ipconfig /all)
3. Is the DNS service actually running there?
4. Does the record exist and point to the right address? (nslookup / dig)
Here R1 acts as a small DNS server (Cisco IOS "ip dns server" + "ip host" records).`,
  takeaways: ['Timeouts = can\'t reach a DNS server; NXDOMAIN = reached it, but the name doesn\'t exist.', 'A wrong record breaks everyone at once; a wrong client setting breaks one host.', 'Test with nslookup/dig before blaming the application.'],
  related: ['NET-015', 'NET-020', 'SOC-010'],
  generate(seed, mode) {
    const rng = createRng(seed);
    const [a, b] = nets(rng, 2);
    const dom = rng.pick(['corp.local', 'lab.internal', 'acme.test', 'plant.lan']);
    const t: Topology = { devices: [], links: [] };
    const r1 = mk(t, 'router', 'R1', 450, 80, rng, 'r1');
    mk(t, 'switch', 'SW-USERS', 220, 200, rng, 'swa');
    mk(t, 'switch', 'SW-SERVERS', 680, 200, rng, 'swb');
    link(t, 'r1', G0, 'swa', G1);
    link(t, 'r1', G1, 'swb', G1);
    rIf(r1, G0, `${a}.1`, 24);
    rIf(r1, G1, `${b}.1`, 24);
    const webIp = `${b}.${rng.int(20, 99)}`;
    const filesIp = `${b}.${rng.int(100, 199)}`;
    const web = mk(t, 'server', 'WEB01', 600, 360, rng, 'web');
    setIp(web, webIp, 24, `${b}.1`);
    web.services = [{ name: 'nginx', proto: 'tcp', port: 80, running: true }];
    link(t, 'web', 'eth0', 'swb', fa(1));
    const files = mk(t, 'server', 'FILES01', 780, 360, rng, 'files');
    setIp(files, filesIp, 24, `${b}.1`);
    files.services = [{ name: 'ssh', proto: 'tcp', port: 22, running: true }];
    link(t, 'files', 'eth0', 'swb', fa(2));
    const clients = [
      { id: 'c1', os: 'linux' as const, name: 'PC-LNX' },
      { id: 'c2', os: 'windows' as const, name: 'PC-WIN' },
    ];
    clients.forEach((c, i) => {
      const d = mk(t, 'pc', c.name, 120 + i * 200, 360, rng, c.id, c.os);
      setIp(d, `${a}.${30 + i}`, 24, `${a}.1`);
      link(t, c.id, d.ifaces[0].name, 'swa', fa(i + 1));
    });
    const recs = [{ name: `www.${dom}`, ip: webIp }, { name: `files.${dom}`, ip: filesIp }];
    if (hard(mode)) {
      r1.dnsServer = true;
      r1.dnsRecords = [{ name: `www.${dom}`, ip: `${b}.250` }];
      byId(t, 'c1')!.dns = `${b}.53`;
    }
    const tasks: Task[] = [
      { id: 'srv', text: 'R1 runs the DNS service.', explain: 'ip dns server enables answering queries.', check: ({ topo }) => (byId(topo, 'r1')!.dnsServer ? { pass: true, detail: 'DNS service on.' } : { pass: false, detail: 'R1 is not answering DNS (ip dns server).' }) },
      ...recs.map((r, i) => ({ id: `rec${i}`, text: `${r.name} resolves to ${r.ip}.`, challengeText: `${r.name} points to the right server.`, explain: 'Each record must map the name to the server\'s actual address.', check: ({ topo }: { topo: Topology }) => {
          const x = byId(topo, 'r1')!.dnsRecords?.find((y) => y.name.toLowerCase() === r.name);
          return x?.ip === r.ip ? { pass: true, detail: `${r.name} → ${r.ip}` } : { pass: false, detail: x ? `${r.name} → ${x.ip} (wrong address)` : `No record for ${r.name}.` };
        } })),
      ...clients.map((c) => ({ id: `cl-${c.id}`, text: `${c.name} uses ${a}.1 as its DNS server and can resolve both names.`, explain: c.os === 'windows' ? 'netsh interface ip set dns name="Ethernet0" static <server>' : 'sudo resolvectl dns eth0 <server>', check: ({ topo }: { topo: Topology }) => {
          const d = byId(topo, c.id)!;
          if (d.dns !== `${a}.1`) return { pass: false, detail: `${d.hostname} DNS server is ${d.dns ?? 'not set'}.` };
          for (const r of recs) {
            const q = dnsLookup(JSON.parse(JSON.stringify(topo)), c.id, r.name);
            if (!q.ok || q.ip !== r.ip) return { pass: false, detail: `${d.hostname} cannot resolve ${r.name}: ${q.reason ?? 'wrong answer'}` };
          }
          return { pass: true, detail: `${d.hostname} resolves both names.` };
        } })),
      { id: 'web', text: `Both clients can load http://www.${dom}.`, explain: 'Name resolution + TCP 80 + a running web server.', check: ({ topo }) => {
          for (const c of clients) {
            const r = svc(topo, c.id, webIp, 'tcp', 80, true, `www.${dom}`);
            if (!r.pass) return r;
          }
          return { pass: true, detail: 'Website reachable.' };
        } },
      { id: 'q', text: 'Answer: what does an NXDOMAIN response mean?', explain: 'Distinguishing "no answer" from "no such name" saves hours.', check: ({ answers }) => pickAnswer(answers, 'q', 'The server answered: that name does not exist') },
    ];
    return {
      seed,
      brief: `Users on ${a}.0/24 must reach servers by name in ${dom}. R1 (${a}.1) is the DNS server. Required records: ${recs.map((r) => `${r.name} → ${r.ip}`).join(', ')}. Point both clients at ${a}.1.${hard(mode) ? ' Users say "www is broken" – something is already half-configured.' : ''}`,
      summary: dom,
      topology: t,
      tasks,
      answers: [{ id: 'q', label: 'NXDOMAIN means…', options: ['The DNS server did not respond', 'The server answered: that name does not exist', 'The client has no DNS server configured', 'The record exists but the host is down'] }],
      examMinutes: 15,
      guided: [
        { title: 'Symptom', device: 'PC-LNX', cmd: `nslookup www.${dom}`, body: 'No server configured / no answer.' },
        { title: 'Turn on DNS on R1', device: 'R1', cmd: 'ip dns server', body: 'In configuration mode.' },
        { title: 'Add records', device: 'R1', cmd: `ip host www.${dom} ${webIp}`, body: `And: ip host files.${dom} ${filesIp}` },
        { title: 'Point the Linux client', device: 'PC-LNX', cmd: `sudo resolvectl dns eth0 ${a}.1`, body: 'resolvectl status shows the server.' },
        { title: 'Point the Windows client', device: 'PC-WIN', cmd: `netsh interface ip set dns name="Ethernet0" static ${a}.1`, body: 'ipconfig /all shows DNS Servers.' },
        { title: 'Test', device: 'PC-LNX', cmd: `curl http://www.${dom}`, body: 'Resolution, then HTTP.' },
      ],
      hints: ['Names need a server that knows the records, and clients that ask the right server.', 'Does nslookup time out or return NXDOMAIN? Which server is the client asking?', 'Check R1 (show hosts), then each client\'s DNS setting.', `R1: ip dns server ; ip host www.${dom} ${webIp}`, `R1: ip dns server / ${recs.map((r) => `ip host ${r.name} ${r.ip}`).join(' / ')}${hard(mode) ? ` (replaces the wrong www record)` : ''}\nPC-LNX: sudo resolvectl dns eth0 ${a}.1\nPC-WIN: netsh interface ip set dns name="Ethernet0" static ${a}.1`],
      solution: `R1(config)# ip dns server\n${recs.map((r) => `R1(config)# ip host ${r.name} ${r.ip}`).join('\n')}\nPC-LNX: sudo resolvectl dns eth0 ${a}.1\nPC-WIN: netsh interface ip set dns name="Ethernet0" static ${a}.1\nNXDOMAIN = the server answered that the name does not exist.`,
      solve(t) {
        t = ios(t, 'r1', ['ip dns server', ...recs.map((r) => `ip host ${r.name} ${r.ip}`)]);
        t = runOn(t, 'c1', [`sudo resolvectl dns eth0 ${a}.1`]);
        t = runOn(t, 'c2', [`netsh interface ip set dns name="Ethernet0" static ${a}.1`]);
        return { topo: t, answers: { q: 'The server answered: that name does not exist' }, events: [] };
      },
    };
  },
};

// ------------------------------------------------------------------ NET-017 NAT / PAT
export const NET017: FunctionalLab = {
  meta: labById('NET-017')!,
  canonicalSeed: 17017,
  concept: `Private addresses (RFC 1918) are not routed on the internet – the ISP has no route back to them. NAT on the edge router rewrites addresses:
• PAT / overload – many inside hosts share the router's outside address (ports keep the flows apart):
    access-list 1 permit 192.168.1.0 0.0.0.255
    ip nat inside source list 1 interface g0/1 overload
• Static NAT – one inside server is permanently published at a public address:
    ip nat inside source static 192.168.1.20 198.51.100.5
Interfaces must be marked "ip nat inside" / "ip nat outside". show ip nat translations shows the live table.`,
  takeaways: ['The ISP never routes to your private range – NAT, not extra routes, is the fix.', 'PAT for outbound clients, static NAT for published servers.', 'Mark inside and outside interfaces or nothing is translated.'],
  related: ['NET-018', 'ADV-013', 'SEC-005'],
  generate(seed, mode) {
    const rng = createRng(seed);
    const inside = `192.168.${rng.int(1, 250)}`;
    const blk = rng.int(1, 28) * 8;
    const pub = (k: number) => `198.51.100.${blk + k}`;
    const t: Topology = { devices: [], links: [] };
    const r1 = mk(t, 'router', 'R1-EDGE', 380, 120, rng, 'r1');
    const isp = mk(t, 'router', 'ISP', 680, 120, rng, 'isp');
    mk(t, 'switch', 'SW-IN', 160, 220, rng, 'sw');
    link(t, 'r1', G0, 'sw', G1);
    link(t, 'r1', G1, 'isp', G0);
    rIf(r1, G0, `${inside}.1`, 24);
    rIf(r1, G1, pub(2), 29);
    rIf(isp, G0, pub(1), 29);
    rIf(isp, G1, '203.0.113.1', 24);
    r1.routes.push({ network: '0.0.0.0', prefix: 0, nextHop: pub(1) });
    const pcs = ['PC1', 'PC2'].map((n, i) => {
      const d = mk(t, 'pc', n, 60 + i * 140, 380, rng, `pc${i}`, i ? 'windows' : 'linux');
      setIp(d, `${inside}.${50 + i}`, 24, `${inside}.1`);
      link(t, d.id, d.ifaces[0].name, 'sw', fa(i + 1));
      return d;
    });
    const intWebIp = `${inside}.${rng.int(10, 30)}`;
    const iw = mk(t, 'server', 'INT-WEB', 340, 380, rng, 'iw');
    setIp(iw, intWebIp, 24, `${inside}.1`);
    iw.services = [{ name: 'nginx', proto: 'tcp', port: 80, running: true }];
    link(t, 'iw', 'eth0', 'sw', fa(5));
    const sw2 = mk(t, 'switch', 'SW-INTERNET', 780, 230, rng, 'sw2');
    link(t, 'isp', G1, 'sw2', G1);
    const ext = mk(t, 'server', 'EXT-WEB', 720, 380, rng, 'ext');
    setIp(ext, '203.0.113.80', 24, '203.0.113.1');
    ext.services = [{ name: 'nginx', proto: 'tcp', port: 80, running: true }];
    link(t, 'ext', 'eth0', 'sw2', fa(1));
    const tester = mk(t, 'pc', 'EXT-USER', 850, 380, rng, 'tester');
    setIp(tester, '203.0.113.50', 24, '203.0.113.1');
    link(t, 'tester', 'eth0', 'sw2', fa(2));
    const staticPub = pub(5);
    if (hard(mode)) {
      r1.acls = [{ name: '1', kind: 'standard', rules: [{ action: 'permit', proto: 'ip', src: { ip: `192.168.${(Number(inside.split('.')[2]) + 1) % 255}.0`, wildcard: '0.0.0.255' } }] }];
      r1.nat = { overload: { acl: '1', iface: G1 }, statics: [{ inside: `${inside}.99`, outside: staticPub }], translations: [] };
      getIface(r1, G1)!.nat = 'outside';
    }
    const tasks: Task[] = [
      { id: 'marks', text: 'R1-EDGE Gi0/0 is NAT inside and Gi0/1 is NAT outside.', explain: 'Translation only happens between inside and outside interfaces.', check: ({ topo }) => {
          const r = byId(topo, 'r1')!;
          return getIface(r, G0)!.nat === 'inside' && getIface(r, G1)!.nat === 'outside' ? { pass: true, detail: 'Inside/outside marked.' } : { pass: false, detail: 'Inside/outside interfaces are not both marked.' };
        } },
      ...pcs.map((p) => ({ id: `pat-${p.id}`, text: `${p.hostname} can browse EXT-WEB (203.0.113.80) using PAT.`, explain: 'Without NAT, replies to a private source address have no route back from the ISP.', check: ({ topo }: { topo: Topology }) => svc(topo, p.id, '203.0.113.80', 'tcp', 80, true, 'EXT-WEB:80') })),
      { id: 'static', text: `EXT-USER can reach INT-WEB at its public address ${staticPub} (TCP 80).`, explain: 'Static NAT publishes one inside server.', check: ({ topo }) => svc(topo, 'tester', staticPub, 'tcp', 80, true, `INT-WEB via ${staticPub}`) },
      { id: 'noleak', text: 'The ISP router has no route to your private network (do not "fix" it there).', explain: 'You do not control the ISP; private ranges must never be routed on the internet.', check: ({ topo }) => (lookupRoute(topo, byId(topo, 'isp')!, `${inside}.50`).ok ? { pass: false, detail: 'ISP has a route to the private range – remove it and use NAT.' } : { pass: true, detail: 'Private range stays private.' }) },
      { id: 'q', text: 'Answer: which address do outside servers see as the source when PC1 browses?', explain: 'With overload, every inside client appears as the router\'s outside interface address.', check: ({ answers }) => pickAnswer(answers, 'q', pub(2)) },
    ];
    return {
      seed,
      brief: `The office uses ${inside}.0/24. R1-EDGE connects to the ISP on ${pub(2)}/29 (ISP gateway ${pub(1)}, default route already in place). The ISP will not route ${inside}.0/24. Requirements: (1) PCs browse the internet via PAT on Gi0/1's address; (2) INT-WEB (${intWebIp}) is published as ${staticPub}.${hard(mode) ? ' A contractor left a NAT config that "almost works".' : ''}`,
      summary: `${inside}.0/24 → ${pub(2)}`,
      topology: t,
      tasks,
      answers: [{ id: 'q', label: 'Source address seen on the internet', placeholder: 'a.b.c.d' }],
      examMinutes: 20,
      guided: [
        { title: 'Prove the problem', device: 'PC1', cmd: 'ping -c 1 203.0.113.80', body: 'The request reaches EXT-WEB, but the reply to a 192.168 address dies at the ISP – open the Packet Inspector.' },
        { title: 'Define who gets translated', device: 'R1-EDGE', cmd: `access-list 1 permit ${inside}.0 0.0.0.255`, body: 'In configuration mode (enable, conf t). A standard ACL selects inside sources.' },
        { title: 'Enable PAT', device: 'R1-EDGE', cmd: 'ip nat inside source list 1 interface g0/1 overload', body: 'Everyone shares Gi0/1\'s address.' },
        { title: 'Publish the server', device: 'R1-EDGE', cmd: `ip nat inside source static ${intWebIp} ${staticPub}`, body: 'One-to-one static mapping.' },
        { title: 'Mark the interfaces', device: 'R1-EDGE', cmd: 'interface g0/0', body: 'ip nat inside – then interface g0/1 → ip nat outside.' },
        { title: 'Verify', device: 'PC1', cmd: 'curl http://203.0.113.80', body: 'Then on R1-EDGE: do show ip nat translations.' },
      ],
      hints: ['Private addresses must be translated before leaving.', 'Follow a ping in the Packet Inspector: where does the reply die, and why?', 'R1-EDGE needs: an ACL for inside sources, an overload rule, a static mapping, and inside/outside interface marks.', 'ip nat inside source list 1 interface g0/1 overload', `access-list 1 permit ${inside}.0 0.0.0.255\nip nat inside source list 1 interface g0/1 overload\nip nat inside source static ${intWebIp} ${staticPub}\ninterface g0/0 → ip nat inside\ninterface g0/1 → ip nat outside${hard(mode) ? '\n(First: no access-list 1, and remove the wrong static mapping.)' : ''}\nAnswer: ${pub(2)}`],
      solution: `${hard(mode) ? 'no access-list 1\nno ip nat inside source static ' + inside + '.99 ' + staticPub + '\n' : ''}access-list 1 permit ${inside}.0 0.0.0.255\nip nat inside source list 1 interface g0/1 overload\nip nat inside source static ${intWebIp} ${staticPub}\ninterface g0/0\n ip nat inside\ninterface g0/1\n ip nat outside\nSource seen outside: ${pub(2)}`,
      solve(t) {
        t = ios(t, 'r1', [...(hard(mode) ? ['no access-list 1', `no ip nat inside source static ${inside}.99 ${staticPub}`] : []), `access-list 1 permit ${inside}.0 0.0.0.255`, 'ip nat inside source list 1 interface g0/1 overload', `ip nat inside source static ${intWebIp} ${staticPub}`, 'interface g0/0', 'ip nat inside', 'interface g0/1', 'ip nat outside']);
        return { topo: t, answers: { q: pub(2) }, events: [] };
      },
    };
  },
};

// ------------------------------------------------------------------ NET-018 host firewall
export const NET018: FunctionalLab = {
  meta: labById('NET-018')!,
  canonicalSeed: 18018,
  concept: `A host firewall decides which inbound connections a server accepts. ufw (Uncomplicated Firewall) on Ubuntu:
  sudo ufw default deny incoming        ← deny everything not explicitly allowed
  sudo ufw allow 80/tcp                  ← web for everyone
  sudo ufw allow from 10.0.0.5 to any port 22 proto tcp   ← SSH only from the admin PC
  sudo ufw enable
  sudo ufw status numbered / sudo ufw delete N

Rules are checked top-down and the FIRST match wins – a broad "allow 22/tcp" above a narrow rule makes the narrow rule pointless. ufw is stateful: replies to the server's own outbound connections are allowed automatically.
Least privilege: expose only what each audience needs.`,
  takeaways: ['Default deny, then allow only what is required.', 'Order matters: first match wins.', 'Test from every audience – the admin PC AND an ordinary user PC.'],
  related: ['SEC-005', 'SEC-006', 'LNX-013'],
  generate(seed, mode) {
    const rng = createRng(seed);
    const [n] = nets(rng, 1);
    const t: Topology = { devices: [], links: [] };
    mk(t, 'switch', 'SW1', 450, 140, rng, 'sw');
    const srvIp = `${n}.${rng.int(10, 40)}`;
    const adminIp = `${n}.${rng.int(100, 120)}`;
    const srv = mk(t, 'server', rng.pick(['SRV-WEB', 'APP01', 'PORTAL']), 450, 20 + 60, rng, 'srv');
    srv.y = 40;
    setIp(srv, srvIp, 24);
    srv.services = [{ name: 'nginx', proto: 'tcp', port: 80, running: true }, { name: 'ssh', proto: 'tcp', port: 22, running: true }, { name: 'mysql', proto: 'tcp', port: 3306, running: true }];
    link(t, 'srv', 'eth0', 'sw', G1);
    const users = [
      { id: 'admin', name: 'ADMIN-PC', ip: adminIp, os: 'linux' as const },
      { id: 'u1', name: 'USER-PC1', ip: `${n}.${rng.int(130, 160)}`, os: 'windows' as const },
      { id: 'u2', name: 'USER-PC2', ip: `${n}.${rng.int(170, 200)}`, os: 'linux' as const },
    ];
    users.forEach((u, i) => {
      const d = mk(t, 'pc', u.name, 200 + i * 250, 330, rng, u.id, u.os);
      setIp(d, u.ip, 24);
      link(t, u.id, d.ifaces[0].name, 'sw', fa(i + 1));
    });
    if (hard(mode)) srv.firewall = { enabled: true, defaultIn: 'deny', rules: [{ action: 'allow', port: 22, proto: 'tcp' }, { action: 'allow', port: 3306, proto: 'tcp' }, { action: 'allow', port: 80, proto: 'tcp' }] };
    const name = srv.hostname;
    const tasks: Task[] = [
      { id: 'on', text: `${name}: ufw is enabled with default deny for incoming traffic.`, explain: 'Default deny is the foundation of least privilege.', check: ({ topo }) => {
          const fw = byId(topo, 'srv')!.firewall;
          return fw?.enabled && fw.defaultIn === 'deny' ? { pass: true, detail: 'Enabled, default deny.' } : { pass: false, detail: !fw?.enabled ? 'ufw is not enabled.' : 'Default incoming policy is allow.' };
        } },
      { id: 'web', text: 'Every PC can reach the website (TCP 80).', explain: 'The web service is for all users.', check: ({ topo }) => {
          for (const u of users) {
            const r = svc(topo, u.id, srvIp, 'tcp', 80, true, 'HTTP');
            if (!r.pass) return r;
          }
          return { pass: true, detail: 'Web open to all.' };
        } },
      { id: 'ssh-admin', text: 'ADMIN-PC can SSH to the server (TCP 22).', explain: 'Administrators still need access.', check: ({ topo }) => svc(topo, 'admin', srvIp, 'tcp', 22, true, 'SSH') },
      { id: 'ssh-users', text: 'User PCs can NOT reach SSH.', explain: 'Management access only from the admin workstation.', check: ({ topo }) => {
          for (const u of users.slice(1)) {
            const r = svc(topo, u.id, srvIp, 'tcp', 22, false, 'SSH');
            if (!r.pass) return r;
          }
          return { pass: true, detail: 'SSH restricted to admin.' };
        } },
      { id: 'db', text: 'Nobody on the network can reach MySQL (TCP 3306).', explain: 'The database is used locally by the app only.', check: ({ topo }) => {
          for (const u of users) {
            const r = svc(topo, u.id, srvIp, 'tcp', 3306, false, 'MySQL');
            if (!r.pass) return r;
          }
          return { pass: true, detail: 'MySQL not exposed.' };
        } },
      { id: 'svc', text: 'The web, SSH and database services themselves are still running (fix the firewall, not the service).', explain: 'Stopping a service is not a firewall policy.', check: ({ topo }) => (byId(topo, 'srv')!.services!.every((s) => s.running) ? { pass: true, detail: 'All services running.' } : { pass: false, detail: 'A service was stopped – restart it and use the firewall instead.' }) },
    ];
    return {
      seed,
      brief: `${name} (${srvIp}) runs nginx (80), SSH (22) and MySQL (3306), all currently reachable from anywhere. Policy: web for everyone, SSH only from ADMIN-PC (${adminIp}), MySQL from nobody on the network. Implement it with ufw on the server.${hard(mode) ? ' ufw was set up before – audit the existing rules.' : ''}`,
      summary: `${srvIp}, admin ${adminIp}`,
      topology: t,
      tasks,
      answers: [],
      examMinutes: 15,
      guided: [
        { title: 'Baseline exposure', device: 'USER-PC2', cmd: `nc -zv ${srvIp} 3306`, body: 'Succeeds – the database is open to users. Also try ports 22 and 80.' },
        { title: 'Set the default', device: name, cmd: 'sudo ufw default deny incoming', body: 'Nothing is applied until ufw is enabled, so set rules first.' },
        { title: 'Allow SSH from the admin PC only', device: name, cmd: `sudo ufw allow from ${adminIp} to any port 22 proto tcp`, body: 'Source-restricted rule.' },
        { title: 'Allow web for everyone', device: name, cmd: 'sudo ufw allow 80/tcp', body: '' },
        { title: 'Enable and review', device: name, cmd: 'sudo ufw enable', body: 'Then: sudo ufw status numbered.' },
        { title: 'Test from each audience', device: 'USER-PC2', cmd: `nc -zv ${srvIp} 22`, body: 'Times out for users; ADMIN-PC still connects. 3306 times out for everyone.' },
      ],
      hints: ['Deny by default, then allow by need.', 'Which ports answer from a user PC today? (nc -zv / curl)', `Inspect sudo ufw status numbered on ${name}; remember first match wins.`, `sudo ufw allow from ${adminIp} to any port 22 proto tcp`, `${hard(mode) ? 'sudo ufw reset  (or delete the broad 22 and 3306 rules)\n' : ''}sudo ufw default deny incoming\nsudo ufw allow from ${adminIp} to any port 22 proto tcp\nsudo ufw allow 80/tcp\nsudo ufw enable`],
      solution: `${hard(mode) ? 'sudo ufw delete 2  (allow 3306)\nsudo ufw delete 1  (broad allow 22)\n' : ''}sudo ufw default deny incoming\nsudo ufw allow from ${adminIp} to any port 22 proto tcp\nsudo ufw allow 80/tcp\nsudo ufw enable`,
      solve(t) {
        t = runOn(t, 'srv', [...(hard(mode) ? ['sudo ufw reset'] : []), 'sudo ufw default deny incoming', `sudo ufw allow from ${adminIp} to any port 22 proto tcp`, 'sudo ufw allow 80/tcp', 'sudo ufw enable']);
        return { topo: t, answers: {}, events: [] };
      },
    };
  },
};

export { intToIp, routingTable };
