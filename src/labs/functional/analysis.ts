// NET-019 packet analysis and NET-020 comprehensive troubleshooting challenge.
import { getIface } from '../../engine/network';
import { dnsLookup } from '../../engine/services';
import { createRng } from '../../engine/rng';
import type { Topology } from '../../engine/types';
import { labById } from '../catalog';
import type { FunctionalLab, SessionEvent, Task } from '../types';
import { byId, causesCheck, fa, G0, G1, hard, ios, link, mk, nets, normMac, pickAnswer, rIf, runOn, setIp, svc } from './common';

// ------------------------------------------------------------------ NET-019
export const NET019: FunctionalLab = {
  meta: labById('NET-019')!,
  canonicalSeed: 19019,
  concept: `Reading packets is how you prove what the network is really doing.
Ethernet header: source and destination MAC – these change at every router hop.
IP header: source and destination IP – these stay the same end to end (unless NAT), and TTL – decremented by 1 at every router.
ARP: before sending to a next hop, a device broadcasts "who-has <IP>"; the owner replies "is-at <MAC>".

So a frame arriving at a server from another subnet carries the ROUTER's MAC as source, the original client's IP as source, and a TTL one lower per router than the client's starting value (Linux 64, Windows 128, Cisco 255).
Capture with tcpdump (Linux) – e.g. sudo tcpdump -i eth0 -n icmp – or read the Packet Inspector.`,
  takeaways: ['MACs are rewritten every hop; IPs are not (without NAT).', 'TTL tells you how many routers a packet crossed and hints at the sender\'s OS.', 'To reply, a host ARPs for its gateway, not for the remote client.'],
  related: ['NET-003', 'SOC-013', 'ICS-006'],
  generate(seed, mode) {
    const rng = createRng(seed);
    const [a, b] = nets(rng, 2);
    const t: Topology = { devices: [], links: [] };
    const r1 = mk(t, 'router', 'R1', 450, 110, rng, 'r1');
    mk(t, 'switch', 'SW1', 200, 220, rng, 'sw');
    const os = seed === 19019 ? 'linux' : rng.pick(['linux', 'windows'] as const);
    const pc = mk(t, 'pc', os === 'windows' ? 'WIN-CLIENT' : 'LNX-CLIENT', 120, 370, rng, 'pc', os);
    const srv = mk(t, 'server', 'SRV-CAP', 760, 260, rng, 'srv', 'linux');
    link(t, 'pc', pc.ifaces[0].name, 'sw', fa(1));
    link(t, 'r1', G0, 'sw', G1);
    link(t, 'r1', G1, 'srv', 'eth0');
    rIf(r1, G0, `${a}.1`, 24);
    rIf(r1, G1, `${b}.1`, 24);
    const pcIp = `${a}.${rng.int(10, 99)}`;
    const srvIp = `${b}.${rng.int(10, 99)}`;
    setIp(pc, pcIp, 24, `${a}.1`);
    setIp(srv, srvIp, 24, `${b}.1`);
    const startTtl = os === 'windows' ? 128 : 64;
    const tasks: Task[] = [
      { id: 'cap', text: `SRV-CAP has captured an ICMP echo request from ${pc.hostname}.`, explain: 'Generate traffic from the client, then capture/inspect it on the server.', check: ({ topo }) => {
          const ok = (byId(topo, 'srv')!.capture ?? []).some((f) => f.kind === 'ip' && f.proto === 'icmp' && f.srcIp === pcIp && f.dir === 'in');
          return ok ? { pass: true, detail: 'Echo request seen on SRV-CAP.' } : { pass: false, detail: `No echo request from ${pcIp} has arrived at SRV-CAP yet.` };
        } },
      { id: 'srcmac', text: 'Record the SOURCE MAC of that echo request as it arrived at SRV-CAP.', explain: 'At each hop the router rewrites the Ethernet source to its own outgoing interface MAC.', check: ({ topo, answers }) => (normMac(answers.srcmac ?? '') === normMac(getIface(byId(topo, 'r1')!, G1)!.mac) ? { pass: true, detail: 'Correct – it is R1 Gi0/1\'s MAC.' } : { pass: false, detail: 'Not the source MAC seen on the server\'s segment.' }) },
      { id: 'dstmac', text: `Record the DESTINATION MAC of the echo request as ${pc.hostname} sent it.`, explain: 'The client sends remote traffic to its gateway\'s MAC.', check: ({ topo, answers }) => (normMac(answers.dstmac ?? '') === normMac(getIface(byId(topo, 'r1')!, G0)!.mac) ? { pass: true, detail: 'Correct – R1 Gi0/0\'s MAC.' } : { pass: false, detail: 'Not the first-hop destination MAC.' }) },
      { id: 'ttl', text: 'Record the IP TTL of the echo request when it arrived at SRV-CAP.', explain: `Start value (${os}: ${startTtl}) minus one per router.`, check: ({ answers }) => pickAnswer(answers, 'ttl', String(startTtl - 1), 'TTL') },
      { id: 'arp', text: 'Which IP address did SRV-CAP ARP for so it could send its reply?', explain: 'The client is on another subnet, so the server ARPs for its default gateway.', check: ({ answers }) => pickAnswer(answers, 'arp', `${b}.1`, 'ARP target') },
      ...(hard(mode)
        ? [{ id: 'os', text: 'Based on the TTL alone, which OS family most likely sent the packet?', explain: 'Common defaults: Linux/macOS 64, Windows 128, network gear 255.', check: ({ answers }: { answers: Record<string, string> }) => pickAnswer(answers, 'os', os === 'windows' ? 'Windows' : 'Linux/Unix', 'OS guess') }]
        : []),
    ];
    return {
      seed,
      brief: `Capture and analyse a ping from ${pc.hostname} (${pcIp}) to SRV-CAP (${srvIp}) across R1. Use tcpdump on SRV-CAP (Linux) and the Packet Inspector, then record what you observed.`,
      summary: `${os} client`,
      topology: t,
      tasks,
      answers: [
        { id: 'srcmac', label: 'Source MAC at SRV-CAP', placeholder: 'aa:bb:cc:dd:ee:ff' },
        { id: 'dstmac', label: `Destination MAC leaving ${pc.hostname}`, placeholder: 'aa:bb:cc:dd:ee:ff' },
        { id: 'ttl', label: 'TTL at SRV-CAP', placeholder: 'number' },
        { id: 'arp', label: 'IP that SRV-CAP ARPed for', placeholder: 'a.b.c.d' },
        ...(hard(mode) ? [{ id: 'os', label: 'Sender OS family', options: ['Linux/Unix', 'Windows', 'Cisco IOS'] }] : []),
      ],
      examMinutes: 15,
      guided: [
        { title: 'Generate traffic', device: pc.hostname, cmd: os === 'windows' ? `ping -n 2 ${srvIp}` : `ping -c 2 ${srvIp}`, body: 'Each echo request is captured along the path.' },
        { title: 'Capture on the server', device: 'SRV-CAP', cmd: 'sudo tcpdump -i eth0 -n', body: 'ARP first (the server asking for its gateway when replying), then ICMP. Note "ttl" and the MAC addresses.' },
        { title: 'Filter', device: 'SRV-CAP', cmd: 'sudo tcpdump -i eth0 -n icmp', body: 'Only ICMP. The first field after the interface is source MAC > destination MAC.' },
        { title: 'First hop', body: `Open the Packet Inspector after the ping: the first step shows the frame ${pc.hostname} sent – its destination MAC is the gateway's.` },
        { title: 'Record and validate', body: 'Fill in the answers.' },
      ],
      hints: ['MACs change hop by hop; IPs and decreasing TTLs tell the end-to-end story.', 'Where in the path is each question asked – client side or server side?', 'tcpdump on SRV-CAP for the server side; the Packet Inspector\'s first step for the client side; "show ip interface brief" / "show arp" on R1 to match MACs to interfaces.', 'sudo tcpdump -i eth0 -n', `src MAC at server = R1 Gi0/1 ${getIface(r1, G1)!.mac}; dst MAC from client = R1 Gi0/0 ${getIface(r1, G0)!.mac}; TTL ${startTtl - 1}; server ARPed for ${b}.1`],
      solution: `Source MAC at SRV-CAP: R1 Gi0/1 (${getIface(r1, G1)!.mac})\nDestination MAC from ${pc.hostname}: R1 Gi0/0 (${getIface(r1, G0)!.mac})\nTTL: ${startTtl} − 1 router = ${startTtl - 1}\nSRV-CAP ARPed for its gateway ${b}.1${hard(mode) ? `\nOS: ${os === 'windows' ? 'Windows (128)' : 'Linux/Unix (64)'}` : ''}`,
      solve(t) {
        const ev: SessionEvent[] = [];
        t = runOn(t, 'pc', [os === 'windows' ? `ping -n 1 ${srvIp}` : `ping -c 1 ${srvIp}`], ev);
        const r = byId(t, 'r1')!;
        return { topo: t, answers: { srcmac: getIface(r, G1)!.mac, dstmac: getIface(r, G0)!.mac.toUpperCase().replace(/:/g, '-'), ttl: String(startTtl - 1), arp: `${b}.1`, os: os === 'windows' ? 'Windows' : 'Linux/Unix' }, events: ev };
      },
    };
  },
};

// ------------------------------------------------------------------ NET-020
const CH_FAULTS = ['Access port in wrong VLAN', 'Trunk not carrying a VLAN', 'Wrong 802.1Q tag on sub-interface', 'Missing return route', 'Wrong DNS record', 'Web service stopped', 'Wrong host default gateway'] as const;

export const NET020: FunctionalLab = {
  meta: labById('NET-020')!,
  canonicalSeed: 20020,
  concept: `This challenge combines everything in the module: access ports and trunks, router-on-a-stick, static routing across a transit link, DNS and a web service. Use a structured method:
1. Define the symptom precisely – which users, which service, which step fails (name resolution? ping? TCP 80?).
2. Split the problem: does the name resolve? Does ping to the IP work? Does the port answer?
3. Work layer by layer along the path, and check the return path.
4. Fix root causes one at a time, re-test after each change, and record what you found.`,
  takeaways: ['Split "the website is down" into DNS, IP reachability and service checks.', 'Multiple faults can mask each other – re-test after every fix.', 'Record root causes; they become your runbook.'],
  related: ['NET-004', 'NET-010', 'NET-016', 'ADV-015'],
  generate(seed, mode) {
    const rng = createRng(seed);
    const [a, b, c, d] = nets(rng, 4);
    const [v1, v2] = rng.shuffle([10, 20, 30, 40, 50]).slice(0, 2).sort((x, y) => x - y);
    const dom = rng.pick(['corp.local', 'site.internal', 'mill.lan']);
    const t: Topology = { devices: [], links: [] };
    const r1 = mk(t, 'router', 'R1', 330, 90, rng, 'r1');
    const r2 = mk(t, 'router', 'R2', 640, 90, rng, 'r2');
    const sw1 = mk(t, 'switch', 'SW1', 330, 220, rng, 'sw1');
    mk(t, 'switch', 'SW2', 760, 220, rng, 'sw2');
    sw1.vlans.push({ id: v1, name: 'STAFF' }, { id: v2, name: 'LAB' });
    link(t, 'r1', G0, 'sw1', G1);
    link(t, 'r1', G1, 'r2', G1);
    link(t, 'r2', G0, 'sw2', G1);
    Object.assign(getIface(sw1, G1)!, { mode: 'trunk', allowedVlans: [v1, v2] });
    getIface(r1, G0)!.adminUp = true;
    r1.ifaces.push({ name: `${G0}.${v1}`, mac: getIface(r1, G0)!.mac, adminUp: true, parent: G0, vlan: v1, ip: `${a}.1`, prefix: 24 });
    r1.ifaces.push({ name: `${G0}.${v2}`, mac: getIface(r1, G0)!.mac, adminUp: true, parent: G0, vlan: v2, ip: `${b}.1`, prefix: 24 });
    rIf(r1, G1, `${c}.1`, 30);
    rIf(r2, G1, `${c}.2`, 30);
    rIf(r2, G0, `${d}.1`, 24);
    r1.routes.push({ network: `${d}.0`, prefix: 24, nextHop: `${c}.2` });
    r2.routes.push({ network: `${a}.0`, prefix: 24, nextHop: `${c}.1` }, { network: `${b}.0`, prefix: 24, nextHop: `${c}.1` });
    const webIp = `${d}.80`;
    r1.dnsServer = true;
    r1.dnsRecords = [{ name: `www.${dom}`, ip: webIp }];
    const web = mk(t, 'server', 'WEB', 760, 370, rng, 'web');
    setIp(web, webIp, 24, `${d}.1`);
    web.services = [{ name: 'nginx', proto: 'tcp', port: 80, running: true }];
    link(t, 'web', 'eth0', 'sw2', fa(1));
    const hosts = [
      { id: 's1', name: 'STAFF-1', v: v1, n: a, os: 'linux' as const, port: 1 },
      { id: 's2', name: 'STAFF-2', v: v1, n: a, os: 'windows' as const, port: 2 },
      { id: 'l1', name: 'LAB-1', v: v2, n: b, os: 'linux' as const, port: 3 },
    ];
    hosts.forEach((h, i) => {
      const dv = mk(t, 'pc', h.name, 160 + i * 170, 370, rng, h.id, h.os);
      setIp(dv, `${h.n}.${20 + i}`, 24, `${h.n}.1`);
      dv.dns = `${h.n}.1`;
      link(t, h.id, dv.ifaces[0].name, 'sw1', fa(h.port));
      getIface(sw1, fa(h.port))!.accessVlan = h.v;
    });
    type F = { cat: (typeof CH_FAULTS)[number]; apply: (t: Topology) => void; where: string };
    const pool: F[] = [
      { cat: 'Access port in wrong VLAN', apply: (t) => (getIface(byId(t, 'sw1')!, fa(2))!.accessVlan = v2), where: 'SW1 Fa0/2' },
      { cat: 'Trunk not carrying a VLAN', apply: (t) => (getIface(byId(t, 'sw1')!, G1)!.allowedVlans = [v1]), where: 'SW1 Gi0/1' },
      { cat: 'Wrong 802.1Q tag on sub-interface', apply: (t) => (byId(t, 'r1')!.ifaces.find((i) => i.name === `${G0}.${v2}`)!.vlan = v2 + 1), where: `R1 Gi0/0.${v2}` },
      { cat: 'Missing return route', apply: (t) => (byId(t, 'r2')!.routes = byId(t, 'r2')!.routes.filter((r) => r.network !== `${a}.0`)), where: 'R2' },
      { cat: 'Wrong DNS record', apply: (t) => (byId(t, 'r1')!.dnsRecords = [{ name: `www.${dom}`, ip: `${d}.81` }]), where: 'R1 DNS' },
      { cat: 'Web service stopped', apply: (t) => (byId(t, 'web')!.services![0].running = false), where: 'WEB' },
      { cat: 'Wrong host default gateway', apply: (t) => (byId(t, 'l1')!.gateway = `${b}.254`), where: 'LAB-1' },
    ];
    // VLAN/trunk/tag faults overlap on LAB traffic – allow at most one of them so each fault stays diagnosable
    const l2 = new Set(['Trunk not carrying a VLAN', 'Wrong 802.1Q tag on sub-interface', 'Wrong host default gateway']);
    const n = hard(mode) ? 3 : 2;
    const faults: F[] = [];
    for (const f of rng.shuffle(pool)) {
      if (faults.length >= n) break;
      if (l2.has(f.cat) && faults.some((x) => l2.has(x.cat))) continue;
      faults.push(f);
    }
    faults.forEach((f) => f.apply(t));
    const tasks: Task[] = [
      ...hosts.map((h) => ({ id: `web-${h.id}`, text: `${h.name} can resolve www.${dom} to ${webIp} and load it over HTTP.`, challengeText: `${h.name} can open http://www.${dom}.`, explain: 'DNS → routing (both directions) → TCP 80 → running service.', check: ({ topo }: { topo: Topology }) => {
          const q = dnsLookup(JSON.parse(JSON.stringify(topo)), h.id, `www.${dom}`);
          if (!q.ok) return { pass: false, detail: `${h.name}: name resolution fails – ${q.reason}` };
          if (q.ip !== webIp) return { pass: false, detail: `${h.name}: www.${dom} resolves to ${q.ip}, not the web server.` };
          return svc(topo, h.id, webIp, 'tcp', 80, true, `http://www.${dom}`);
        } })),
      { id: 'design', text: `Design kept: ${hosts.map((h) => `${h.name} in VLAN ${h.v}`).join(', ')}; no default routes added on R2.`, explain: 'Restore the intended design rather than inventing a new one.', check: ({ topo }) => {
          for (const h of hosts) {
            const l = topo.links.find((x) => x.a.dev === h.id || x.b.dev === h.id)!;
            const end = l.a.dev === 'sw1' ? l.a : l.b;
            const p = getIface(byId(topo, 'sw1')!, end.iface)!;
            if (p.accessVlan !== h.v) return { pass: false, detail: `${h.name}'s port is in VLAN ${p.accessVlan}.` };
          }
          if (byId(topo, 'r2')!.routes.some((r) => r.prefix === 0)) return { pass: false, detail: 'R2 has a default route – fix the specific routes instead.' };
          return { pass: true, detail: 'Design intact.' };
        } },
      { id: 'diagnosis', text: `Record all ${n} root causes.`, explain: 'A good incident note lists every cause found.', check: ({ answers }) => causesCheck(answers, n, faults.map((f) => f.cat)) },
    ];
    return {
      seed,
      brief: `Monday morning: "The intranet (http://www.${dom}) is down for some of us." STAFF is VLAN ${v1} (${a}.0/24), LAB is VLAN ${v2} (${b}.0/24); R1 routes between them (router-on-a-stick) and to R2 over ${c}.0/30; WEB is ${webIp} behind R2. R1 is the DNS server (${a}.1 / ${b}.1). ${n} separate faults exist. Restore service for everyone without changing the design.`,
      summary: faults.map((f) => f.cat).join(' + '),
      topology: t,
      tasks,
      answers: Array.from({ length: n }, (_, i) => ({ id: `cause${i}`, label: `Root cause #${i + 1}`, options: [...CH_FAULTS] })),
      examMinutes: hard(mode) ? 40 : 30,
      guided: [
        { title: 'Scope the outage', body: 'Test from each user: nslookup www, ping the web IP, curl the name. Write down which step fails for whom.' },
        { title: 'Name resolution', device: 'STAFF-1', cmd: `nslookup www.${dom}`, body: 'Wrong address or no answer? Then look at R1: show hosts.' },
        { title: 'IP path', device: 'STAFF-1', cmd: `traceroute ${webIp}`, body: 'Where does it stop? Check VLANs (show vlan brief, show interfaces trunk on SW1), sub-interfaces (show running-config on R1) and routes on both routers.' },
        { title: 'Service', device: 'STAFF-1', cmd: `curl http://${webIp}`, body: '"Connection refused" means the host answered but nothing listens – check the service on WEB (systemctl status nginx).' },
        { title: 'Fix and record', body: faults.map((f) => `${f.where}: ${f.cat}`).join('\n') },
      ],
      hints: ['Split the problem into DNS, IP reachability and the service itself.', 'Which users are affected and which step fails for each?', `Places to inspect: ${[...new Set(faults.map((f) => f.where))].join(', ')}.`, 'show vlan brief · show interfaces trunk · show running-config · show ip route · show hosts · systemctl status nginx · ip route', faults.map((f) => `${f.where} – ${f.cat}`).join('\n')],
      solution: faults.map((f, i) => `Fault ${i + 1}: ${f.cat} (${f.where})`).join('\n') + `\nIntended design: SW1 Fa0/1-2 VLAN ${v1}, Fa0/3 VLAN ${v2}, Gi0/1 trunk ${v1},${v2}; R1 Gi0/0.${v1} dot1Q ${v1} ${a}.1, Gi0/0.${v2} dot1Q ${v2} ${b}.1; R2 routes to ${a}.0/24 and ${b}.0/24 via ${c}.1; www.${dom} → ${webIp}; nginx running; hosts use .1 as gateway.`,
      solve(t) {
        t = ios(t, 'sw1', ['interface fa0/1', `switchport access vlan ${v1}`, 'interface fa0/2', `switchport access vlan ${v1}`, 'interface fa0/3', `switchport access vlan ${v2}`, 'interface g0/1', `switchport trunk allowed vlan ${v1},${v2}`]);
        t = ios(t, 'r1', [`interface g0/0.${v2}`, `encapsulation dot1Q ${v2}`, 'exit', `ip host www.${dom} ${webIp}`]);
        t = ios(t, 'r2', [`ip route ${a}.0 255.255.255.0 ${c}.1`, `ip route ${b}.0 255.255.255.0 ${c}.1`]);
        t = runOn(t, 'web', ['sudo systemctl start nginx']);
        t = runOn(t, 'l1', ['sudo ip route del default', `sudo ip route add default via ${b}.1`]);
        return { topo: t, answers: Object.fromEntries(faults.map((f, i) => [`cause${i}`, f.cat])), events: [] };
      },
    };
  },
};
