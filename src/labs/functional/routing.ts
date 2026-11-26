// NET-006 – NET-010: inter-network routing labs.
import { maskToPrefix, prefixToMask } from '../../engine/ip';
import { getIface, lookupRoute, routingTable } from '../../engine/network';
import { createRng } from '../../engine/rng';
import type { Topology } from '../../engine/types';
import { labById } from '../catalog';
import type { FunctionalLab, LearningMode, Scenario, SessionEvent, Task } from '../types';
import { allReach, byId, causesCheck, fa, G0, G1, G2, hard, ios, link, mk, nets, pickAnswer, rIf, runOn, setAddrCmds, setIp } from './common';

const NAMES = [['HQ', 'LAB'], ['SALES', 'ENG'], ['NORTH', 'SOUTH'], ['OPS', 'DEV']];

/** Two LANs, each a switch with two hosts; optional router R1 between them. */
function twoLans(seed: number, opts: { routerReady: boolean; gateways: boolean; cableB?: boolean }) {
  const rng = createRng(seed);
  const [na, nb] = rng.pick(NAMES);
  const [a, b] = nets(rng, 2);
  const t: Topology = { devices: [], links: [] };
  const r1 = mk(t, 'router', 'R1', 450, 90, rng, 'r1');
  mk(t, 'switch', `SW-${na}`, 220, 210, rng, 'swa');
  mk(t, 'switch', `SW-${nb}`, 680, 210, rng, 'swb');
  const hosts = [
    { id: 'a1', name: `${na}-PC1`, sw: 'swa', port: 1, net: a, x: 120, os: 'linux' as const },
    { id: 'a2', name: `${na}-PC2`, sw: 'swa', port: 2, net: a, x: 320, os: 'windows' as const },
    { id: 'b1', name: `${nb}-PC1`, sw: 'swb', port: 1, net: b, x: 580, os: 'linux' as const },
    { id: 'b2', name: `${nb}-SRV`, sw: 'swb', port: 2, net: b, x: 780, os: 'linux' as const },
  ];
  const offs = rng.shuffle([10, 11, 20, 21, 30, 50, 77, 100]);
  hosts.forEach((h, i) => {
    const d = mk(t, h.id === 'b2' ? 'server' : 'pc', h.name, h.x, 360, rng, h.id, h.os);
    setIp(d, `${h.net}.${offs[i]}`, 24, opts.gateways ? `${h.net}.1` : undefined);
    link(t, h.id, d.ifaces[0].name, h.sw, fa(h.port));
  });
  link(t, 'r1', G0, 'swa', G1);
  if (opts.cableB !== false) link(t, 'r1', G1, 'swb', G1);
  if (opts.routerReady) {
    rIf(r1, G0, `${a}.1`, 24);
    rIf(r1, G1, `${b}.1`, 24);
  }
  return { t, rng, a, b, na, nb, hosts };
}

const crossPairs: [string, string][] = [['a1', 'b1'], ['a1', 'b2'], ['a2', 'b1'], ['a2', 'b2']];

// ------------------------------------------------------------------ NET-006
export const NET006: FunctionalLab = {
  meta: labById('NET-006')!,
  canonicalSeed: 6006,
  concept: `A router joins separate IP networks. Each router interface belongs to one network and becomes the default gateway for the hosts on it. Hosts send anything outside their own subnet to that gateway; the router looks up the destination in its routing table – directly connected networks appear automatically once an interface has an address and is up/up.

Cisco router interfaces start "administratively down": configure the address, then "no shutdown".`,
  takeaways: ['One router interface per network; its address is that LAN\'s gateway.', 'Connected routes appear only when the interface is up/up.', 'Hosts need a correct default gateway to reach other networks.'],
  related: ['NET-007', 'NET-008', 'NET-009'],
  generate(seed, mode) {
    const { t, a, b, na, nb } = twoLans(seed, { routerReady: false, gateways: true, cableB: !hard(mode) });
    const tasks: Task[] = [
      { id: 'cable', text: `R1 ${G1} is cabled to SW-${nb}.`, explain: 'The router needs a physical connection to every network it routes for.', check: ({ topo }) => (topo.links.some((l) => (l.a.dev === 'r1' && l.b.dev === 'swb') || (l.b.dev === 'r1' && l.a.dev === 'swb')) ? { pass: true, detail: 'Router reaches both LANs.' } : { pass: false, detail: `R1 is not cabled to SW-${nb}.` }) },
      { id: 'ifa', text: `R1 has the ${na} gateway address ${a}.1/24 on the interface facing SW-${na}, and it is up/up.`, challengeText: `R1 is the gateway for ${a}.0/24.`, explain: 'Hosts in this LAN already point to .1 as their gateway – the router must own that address.', check: ({ topo }) => gwCheck(topo, `${a}.1`, 'swa') },
      { id: 'ifb', text: `R1 has the ${nb} gateway address ${b}.1/24 on the interface facing SW-${nb}, and it is up/up.`, challengeText: `R1 is the gateway for ${b}.0/24.`, explain: 'Same for the second network.', check: ({ topo }) => gwCheck(topo, `${b}.1`, 'swb') },
      { id: 'reach', text: 'Every host in one LAN can reach every host in the other.', explain: 'Verify end to end – both directions.', check: ({ topo }) => allReach(topo, crossPairs) },
    ];
    if (!hard(mode)) tasks.shift();
    return {
      seed,
      brief: `Two offices, ${na} (${a}.0/24) and ${nb} (${b}.0/24), must talk to each other. Hosts already use .1 as their gateway. Bring R1 into service.${hard(mode) ? ' Physical work may be needed.' : ''}`,
      summary: `${a}.0/24 ↔ ${b}.0/24`,
      topology: t,
      tasks,
      answers: [],
      examMinutes: 12,
      guided: [
        { title: 'Check the hosts', device: `${na}-PC1`, cmd: 'ip route', body: 'Hosts already have a default route via .1 – but nothing owns .1 yet.', expect: `default via ${a}.1 dev eth0` },
        { title: 'Enter configuration mode', device: 'R1', cmd: 'enable', body: 'Then "configure terminal" (conf t). The prompt changes to R1(config)#.' },
        { title: `Address ${G0}`, device: 'R1', cmd: `interface g0/0`, body: `Then: ip address ${a}.1 255.255.255.0 and no shutdown.` },
        { title: `Address ${G1}`, device: 'R1', cmd: `interface g0/1`, body: `Then: ip address ${b}.1 255.255.255.0 and no shutdown.` },
        { title: 'Verify', device: 'R1', cmd: 'do show ip route', body: 'Two C (connected) routes should appear. Then ping across from a PC.', expect: `C ${a}.0/24 and C ${b}.0/24` },
      ],
      hints: [
        'A router needs an address in each network it connects, and its interfaces must be enabled.',
        'What does "show ip interface brief" say about R1\'s interfaces?',
        `R1 G0/0 faces ${na}; G0/1 faces ${nb}. Hosts expect .1.`,
        `interface g0/0 → ip address ${a}.1 255.255.255.0 → no shutdown`,
        `R1: int g0/0 / ip address ${a}.1 255.255.255.0 / no shut / int g0/1 / ip address ${b}.1 255.255.255.0 / no shut${hard(mode) ? `. First cable R1 Gi0/1 to SW-${nb} Gi0/1.` : ''}`,
      ],
      solution: `${hard(mode) ? `Cable R1 Gi0/1 ↔ SW-${nb} Gi0/1.\n` : ''}R1(config)# interface g0/0\n ip address ${a}.1 255.255.255.0\n no shutdown\ninterface g0/1\n ip address ${b}.1 255.255.255.0\n no shutdown`,
      solve(t) {
        if (!t.links.some((l) => l.a.dev === 'r1' && l.a.iface === G1)) link(t, 'r1', G1, 'swb', G1);
        t = ios(t, 'r1', ['int g0/0', `ip address ${a}.1 255.255.255.0`, 'no shut', 'int g0/1', `ip address ${b}.1/24`, 'no shutdown']);
        return { topo: t, answers: {}, events: [] };
      },
    };
  },
};

function gwCheck(topo: Topology, ip: string, sw: string) {
  const r = byId(topo, 'r1')!;
  const i = r.ifaces.find((x) => x.ip === ip);
  if (!i) return { pass: false, detail: `No R1 interface has ${ip}.` };
  if (i.prefix !== 24) return { pass: false, detail: `${ip} has mask /${i.prefix}; the LAN is /24.` };
  const l = topo.links.find((x) => (x.a.dev === 'r1' && x.a.iface === i.name) || (x.b.dev === 'r1' && x.b.iface === i.name));
  const peer = l ? (l.a.dev === 'r1' ? l.b.dev : l.a.dev) : undefined;
  if (peer !== sw) return { pass: false, detail: `${ip} is on ${i.name}, which does not connect to the right LAN.` };
  const up = routingTable(topo, r).some((x) => x.code === 'C' && x.iface === i.name);
  return up ? { pass: true, detail: `${i.name} ${ip}/24 is up/up.` } : { pass: false, detail: `${i.name} is not up/up (shutdown or no link).` };
}

// ------------------------------------------------------------------ NET-007
export const NET007: FunctionalLab = {
  meta: labById('NET-007')!,
  canonicalSeed: 7007,
  concept: `Local vs remote delivery: a host ANDs the destination with its own mask. Same network → ARP for the destination directly. Different network → ARP for the default gateway and hand it the packet.

So a host with no gateway can still talk to its own LAN but nothing beyond it; a host with a gateway outside its own subnet can't use it at all. Windows shows the gateway in ipconfig; Linux shows it as "default via …" in ip route.`,
  takeaways: ['Gateway = router address in the host\'s own subnet.', 'No gateway → local works, remote fails.', 'Check the reply direction too: the far host needs a gateway as well.'],
  related: ['NET-006', 'NET-004', 'NET-008'],
  generate(seed, mode) {
    const { t, rng, a, b, na, nb, hosts } = twoLans(seed, { routerReady: true, gateways: true });
    // break gateways: some missing, some wrong
    const broken = rng.shuffle(hosts).slice(0, hard(mode) ? 4 : 2);
    broken.forEach((h, i) => {
      const d = byId(t, h.id)!;
      if (i % 2 === 0) delete d.gateway;
      else d.gateway = `${h.net}.${rng.pick([254, 2, 99])}`;
    });
    const tasks: Task[] = hosts.map((h) => ({
      id: `gw-${h.id}`,
      text: `${h.name} uses ${h.net}.1 as its default gateway.`,
      challengeText: `${h.name} can reach the other office.`,
      explain: 'The gateway must be the router\'s address in the host\'s own subnet.',
      check: ({ topo }: { topo: Topology }) => {
        const d = byId(topo, h.id)!;
        return d.gateway === `${h.net}.1` ? { pass: true, detail: `${d.hostname} gateway correct.` } : { pass: false, detail: `${d.hostname} gateway is ${d.gateway ?? 'not set'}.` };
      },
    }));
    tasks.push({ id: 'reach', text: 'Every host can reach every host in the other office.', explain: 'Both directions must work.', check: ({ topo }) => allReach(topo, crossPairs) });
    tasks.push({ id: 'q', text: 'Answer: before your fix, could a host with no gateway still reach hosts in its own subnet?', explain: 'Local delivery uses ARP directly and never needs the gateway.', check: ({ answers }) => pickAnswer(answers, 'q', 'Yes') });
    return {
      seed,
      brief: `R1 is configured (${na}: ${a}.1, ${nb}: ${b}.1), but users report they can only reach machines in their own office. Fix the hosts.`,
      summary: `${broken.length} gateways broken`,
      topology: t,
      tasks,
      answers: [{ id: 'q', label: 'Could a host with no gateway reach its own subnet?', options: ['Yes', 'No'] }],
      examMinutes: 12,
      guided: [
        { title: 'Prove it is a gateway problem', device: `${na}-PC1`, cmd: `ping -c 2 ${a}.1`, body: 'If the gateway answers but remote hosts do not, look at the host\'s own gateway setting.' },
        { title: 'Linux: check the default route', device: `${na}-PC1`, cmd: 'ip route', body: 'Look for "default via". Fix with sudo ip route del default; sudo ip route add default via <router>.' },
        { title: 'Windows: check ipconfig', device: `${na}-PC2`, cmd: 'ipconfig', body: 'Default Gateway must be .1. Fix with netsh interface ip set address name="Ethernet0" static <ip> <mask> <gateway>.' },
        { title: 'Remember the far side', body: 'The server in the other office must also have a correct gateway, or replies never come back.' },
      ],
      hints: [
        'Remote traffic is handed to the default gateway.',
        'Which hosts can ping their own LAN but not the other office?',
        `Check every host's gateway: ${hosts.map((h) => h.name).join(', ')}.`,
        `sudo ip route add default via ${a}.1   |   netsh interface ip set address name="Ethernet0" static <ip> 255.255.255.0 ${a}.1`,
        broken.map((h) => `${h.name}: gateway ${h.net}.1`).join('\n'),
      ],
      solution: hosts.map((h) => `${h.name}: default gateway ${h.net}.1`).join('\n') + '\nAnswer: Yes – same-subnet delivery never uses the gateway.',
      solve(t) {
        for (const h of hosts) {
          const d = byId(t, h.id)!;
          t = runOn(t, h.id, setAddrCmds(d, d.ifaces[0].ip!, 24, '255.255.255.0', `${h.net}.1`));
        }
        return { topo: t, answers: { q: 'Yes' }, events: [] };
      },
    };
  },
};

// ------------------------------------------------------------------ NET-008
export const NET008: FunctionalLab = {
  meta: labById('NET-008')!,
  canonicalSeed: 8008,
  concept: `Router interface states in "show ip interface brief":
• up / up – enabled, cabled, far end enabled.
• down / down – enabled, but no link (cable missing or far end shut).
• administratively down / down – someone (or the factory default) configured "shutdown".

Interface descriptions ("description To-SW-Floor2") are free text but are how teams document which port goes where – auditors and future you will thank you.`,
  takeaways: ['Cisco router interfaces are shutdown by default.', 'Status/Protocol columns separate configuration problems from cabling problems.', 'Document ports with descriptions.'],
  related: ['NET-006', 'NET-009'],
  generate(seed, mode) {
    const rng = createRng(seed);
    const [a, b, c] = nets(rng, 3);
    const t: Topology = { devices: [], links: [] };
    mk(t, 'router', 'R1', 450, 80, rng, 'r1');
    const lans = [
      { n: a, sw: 'sw0', name: 'SW-ADMIN', ifn: G0, x: 150, desc: 'ADMIN-LAN' },
      { n: b, sw: 'sw1', name: 'SW-USERS', ifn: G1, x: 450, desc: 'USER-LAN' },
      { n: c, sw: 'sw2', name: 'SW-SERVERS', ifn: G2, x: 750, desc: 'SERVER-LAN' },
    ];
    lans.forEach((l, i) => {
      mk(t, 'switch', l.name, l.x, 220, rng, l.sw);
      link(t, 'r1', l.ifn, l.sw, G1);
      const h = mk(t, i === 2 ? 'server' : 'pc', `${l.desc.split('-')[0]}-${i === 2 ? 'SRV' : 'PC'}`, l.x, 370, rng, `h${i}`, i === 1 ? 'windows' : 'linux');
      setIp(h, `${l.n}.${rng.int(10, 200)}`, 24, `${l.n}.1`);
      link(t, h.id, h.ifaces[0].name, l.sw, fa(1));
    });
    if (hard(mode)) {
      // a previous admin left a wrong address and one cable unplugged at the switch end
      rIf(byId(t, 'r1')!, G0, `${a}.254`, 25, false);
      t.links = t.links.filter((l) => !(l.a.dev === 'h2' || l.b.dev === 'h2'));
    }
    const tasks: Task[] = lans.map((l) => ({
      id: `if-${l.sw}`,
      text: `${l.ifn}: ${l.n}.1/24, description ${l.desc}, up/up.`,
      challengeText: `R1 serves ${l.n}.0/24 (gateway .1) on the interface to ${l.name}, documented as ${l.desc}.`,
      explain: 'Address, mask, description and admin state are all part of a correct interface configuration.',
      check: ({ topo }: { topo: Topology }) => {
        const i = getIface(byId(topo, 'r1')!, l.ifn)!;
        const issues: string[] = [];
        if (i.ip !== `${l.n}.1` || i.prefix !== 24) issues.push(`address is ${i.ip ? i.ip + '/' + i.prefix : 'unset'}`);
        if ((i.description ?? '').trim().toUpperCase() !== l.desc) issues.push(`description is "${i.description ?? ''}"`);
        if (!routingTable(topo, byId(topo, 'r1')!).some((r) => r.iface === l.ifn && r.code === 'C')) issues.push('not up/up');
        return issues.length ? { pass: false, detail: `${l.ifn}: ${issues.join('; ')}.` } : { pass: true, detail: `${l.ifn} correct.` };
      },
    }));
    tasks.push({ id: 'reach', text: 'All three LAN hosts can reach each other through R1.', explain: 'Verify routing end to end.', check: ({ topo }) => allReach(topo, [['h0', 'h1'], ['h0', 'h2'], ['h1', 'h2']]) });
    tasks.push({ id: 'q', text: 'Answer: what Status does show ip interface brief display for an interface configured with "shutdown"?', explain: 'Recognising the three states tells you whether to look at config or cabling.', check: ({ answers }) => pickAnswer(answers, 'q', 'administratively down') });
    return {
      seed,
      brief: `R1 is a new three-legged router: G0/0 → ${a}.0/24 (admin), G0/1 → ${b}.0/24 (users), G0/2 → ${c}.0/24 (servers). Each LAN's gateway is .1. Configure and document every interface.${hard(mode) ? ' A previous technician started the job – verify everything.' : ''}`,
      summary: `${a}/${b}/${c}`,
      topology: t,
      tasks,
      answers: [{ id: 'q', label: 'Status of a shut-down interface', options: ['up', 'down', 'administratively down', 'err-disabled'] }],
      examMinutes: 15,
      guided: [
        { title: 'Baseline', device: 'R1', cmd: 'show ip interface brief', body: 'All interfaces are unassigned and administratively down – the factory default.' },
        { title: 'Configure G0/0', device: 'R1', cmd: 'interface g0/0', body: `After enable / conf t: description ADMIN-LAN, ip address ${a}.1 255.255.255.0, no shutdown.` },
        { title: 'Repeat for G0/1 and G0/2', body: `USER-LAN ${b}.1, SERVER-LAN ${c}.1.` },
        { title: 'Verify', device: 'R1', cmd: 'do show ip interface brief', body: 'All three: up / up.' },
      ],
      hints: ['Every routed interface needs an address, a mask and to be enabled.', 'Compare show ip interface brief and show running-config with the brief.', 'Look at both the Status and Protocol columns – and at the physical cabling.', 'interface g0/2 → description SERVER-LAN → ip address … → no shutdown', lans.map((l) => `${l.ifn}: description ${l.desc} / ip address ${l.n}.1 255.255.255.0 / no shutdown`).join('\n') + (hard(mode) ? '\nAlso re-cable the server to SW-SERVERS Fa0/1.' : '')],
      solution: lans.map((l) => `interface ${l.ifn}\n description ${l.desc}\n ip address ${l.n}.1 255.255.255.0\n no shutdown`).join('\n') + (hard(mode) ? '\nCable SERVER host ↔ SW-SERVERS Fa0/1.' : '') + '\nAnswer: administratively down.',
      solve(t) {
        if (!t.links.some((l) => l.a.dev === 'h2' || l.b.dev === 'h2')) link(t, 'h2', 'eth0', 'sw2', fa(1));
        t = ios(t, 'r1', lans.flatMap((l) => [`interface ${l.ifn}`, `description ${l.desc}`, `ip address ${l.n}.1 255.255.255.0`, 'no shutdown']));
        return { topo: t, answers: { q: 'administratively down' }, events: [] };
      },
    };
  },
};

// ------------------------------------------------------------------ NET-009 / NET-010 shared chain
function chain(seed: number, routers: number) {
  const rng = createRng(seed);
  const [la, lb, ta, tb] = nets(rng, 4);
  const t: Topology = { devices: [], links: [] };
  const xs = routers === 2 ? [300, 600] : [220, 450, 680];
  const rs = xs.map((x, i) => mk(t, 'router', `R${i + 1}`, x, 120, rng, `r${i + 1}`));
  const A = mk(t, 'pc', rng.pick(['PC-A', 'WS-01', 'CLIENT']), 90, 320, rng, 'ha');
  const B = mk(t, 'server', rng.pick(['SRV-B', 'FILES', 'APP-01']), 810, 320, rng, 'hb');
  link(t, 'ha', 'eth0', 'r1', G0);
  link(t, 'hb', 'eth0', `r${routers}`, G0);
  rIf(rs[0], G0, `${la}.1`, 24);
  rIf(rs[routers - 1], G0, `${lb}.1`, 24);
  setIp(A, `${la}.10`, 24, `${la}.1`);
  setIp(B, `${lb}.10`, 24, `${lb}.1`);
  const transits = [`${ta}.0`, `${tb}.0`];
  for (let i = 0; i < routers - 1; i++) {
    const tn = transits[i].split('.').slice(0, 3).join('.');
    link(t, `r${i + 1}`, i === 0 ? G1 : G2, `r${i + 2}`, G1);
    rIf(rs[i], i === 0 ? G1 : G2, `${tn}.1`, 30);
    rIf(rs[i + 1], G1, `${tn}.2`, 30);
  }
  return { t, rng, la, lb, transits: transits.slice(0, routers - 1).map((x) => x.split('.').slice(0, 3).join('.')), A, B };
}

function staticRoutes(routers: number, la: string, lb: string, tr: string[]): Record<string, string[]> {
  if (routers === 2) return { r1: [`ip route ${lb}.0 255.255.255.0 ${tr[0]}.2`], r2: [`ip route ${la}.0 255.255.255.0 ${tr[0]}.1`] };
  return {
    r1: [`ip route ${lb}.0 255.255.255.0 ${tr[0]}.2`, `ip route ${tr[1]}.0 255.255.255.252 ${tr[0]}.2`],
    r2: [`ip route ${la}.0 255.255.255.0 ${tr[0]}.1`, `ip route ${lb}.0 255.255.255.0 ${tr[1]}.2`],
    r3: [`ip route ${la}.0 255.255.255.0 ${tr[1]}.1`, `ip route ${tr[0]}.0 255.255.255.252 ${tr[1]}.1`],
  };
}

export const NET009: FunctionalLab = {
  meta: labById('NET-009')!,
  canonicalSeed: 9009,
  concept: `A router only knows networks that are directly connected or that it has learned. Without a dynamic protocol you add static routes:

  ip route <destination network> <mask> <next-hop address>

The next hop must be reachable on a connected network (here the /30 transit link). Every router on the path needs a route to the destination AND every router on the return path needs a route back – the most common static-routing mistake is forgetting the return route.
A default route (ip route 0.0.0.0 0.0.0.0 <next hop>) matches anything without a more specific route.`,
  takeaways: ['Routes are needed in both directions.', 'The next hop must be on a connected network.', 'Use traceroute to see where a path stops.'],
  related: ['NET-010', 'ADV-001', 'ADV-003'],
  generate(seed, mode) {
    const routers = hard(mode) ? 3 : 2;
    const { t, la, lb, transits, A, B } = chain(seed, routers);
    const sr = staticRoutes(routers, la, lb, transits);
    const tasks: Task[] = Array.from({ length: routers }, (_, i) => {
      const id = `r${i + 1}`;
      return {
        id: `rt-${id}`,
        text: `R${i + 1} has routes to every network in the topology (static or default).`,
        explain: 'Each router needs a route for each remote network it must forward to – including transit links if you want to ping them.',
        check: ({ topo }: { topo: Topology }) => {
          const r = byId(topo, id)!;
          const missing = [`${la}.10`, `${lb}.10`].filter((ip) => !lookupRoute(topo, r, ip).ok);
          return missing.length ? { pass: false, detail: `R${i + 1} has no route for ${missing.join(', ')}.` } : { pass: true, detail: `R${i + 1} can route to both LANs.` };
        },
      };
    });
    tasks.push({ id: 'reach', text: `${A.hostname} ↔ ${B.hostname} works in both directions.`, explain: 'Forward and return routes must both exist.', check: ({ topo }) => allReach(topo, [['ha', 'hb']]) });
    tasks.push({ id: 'trace', text: `Run a traceroute from ${A.hostname} to ${B.hostname} that completes.`, explain: 'traceroute proves the path hop by hop.', check: ({ events }) => (events.some((e) => e.kind === 'traceroute' && e.ok && e.dst === `${lb}.10`) ? { pass: true, detail: 'Successful traceroute recorded.' } : { pass: false, detail: 'No successful traceroute to the server yet.' }) });
    return {
      seed,
      brief: `${A.hostname} (${la}.0/24) must reach ${B.hostname} (${lb}.0/24) across ${routers} routers connected by /30 transit links (${transits.map((x) => x + '.0/30').join(', ')}). All interfaces are configured. Add static routing.`,
      summary: `${routers} routers`,
      topology: t,
      tasks,
      answers: [],
      examMinutes: routers === 3 ? 20 : 12,
      guided: [
        { title: 'See the problem', device: A.hostname, cmd: `traceroute ${lb}.10`, body: 'The trace stops at R1: it has no route to the far LAN.' },
        { title: 'Read R1\'s table', device: 'R1', cmd: 'show ip route', body: 'Only connected (C) networks. R1 must be told where the far LAN is.' },
        { title: 'Add the forward route', device: 'R1', cmd: sr.r1[0], body: 'In configuration mode. The next hop is the neighbour\'s transit address.' },
        { title: 'Add the return route', device: 'R2', cmd: sr.r2[0], body: 'Without this, requests arrive but replies cannot get back.' },
        ...(routers === 3 ? [{ title: 'Middle and far routers', body: 'R2 needs routes in both directions; R3 needs a route back to the first LAN.' }] : []),
        { title: 'Verify', device: A.hostname, cmd: `traceroute ${lb}.10`, body: 'Each router appears as a hop, ending at the server.' },
      ],
      hints: ['Routers only forward to networks they know.', 'Which router is the last hop in the failing traceroute? What is missing from its table?', 'Check every router on the path for the forward AND the return network.', sr.r1[0], Object.entries(sr).map(([r, l]) => `${r.toUpperCase()}: ${l.join(' ; ')}`).join('\n')],
      solution: Object.entries(sr).map(([r, l]) => `${r.toUpperCase()}(config)# ${l.join('\n' + r.toUpperCase() + '(config)# ')}`).join('\n') + '\n(Default routes pointing toward the other side also work on the edge routers.)',
      solve(t) {
        for (const [r, l] of Object.entries(sr)) t = ios(t, r, l);
        const ev: SessionEvent[] = [];
        t = runOn(t, 'ha', [`traceroute ${lb}.10`], ev);
        return { topo: t, answers: {}, events: ev };
      },
    };
  },
};

const ROUTE_FAULTS = ['Missing route', 'Wrong next hop', 'Wrong destination network or mask', 'Missing return route', 'Interface shut down'] as const;

export const NET010: FunctionalLab = {
  meta: labById('NET-010')!,
  canonicalSeed: 10010,
  concept: `Troubleshooting routing, hop by hop:
1. traceroute from the source – the last hop that answers is the last router that knew what to do.
2. On that router: show ip route – is there a matching route? Is the next hop on a connected network?
3. Check the return path the same way (from the far side, or with the Packet Inspector).
4. Typical faults: missing route, wrong next hop, typo in network/mask, missing return route, transit interface shut.
Static routes whose next hop is not reachable are not installed in the table at all – they silently disappear.`,
  takeaways: ['The failing hop is usually one after the last hop that answered.', 'A route you configured may not be in the table – check show ip route, not just show run.', 'Always check the return path.'],
  related: ['NET-009', 'ADV-002', 'ADV-012'],
  generate(seed, mode) {
    const { t, rng, la, lb, transits, A, B } = chain(seed, 3);
    const sr = staticRoutes(3, la, lb, transits);
    for (const [r, l] of Object.entries(sr)) for (const line of l) {
      const p = line.split(' ');
      byId(t, r)!.routes.push({ network: p[2], prefix: maskToPrefix(p[3])!, nextHop: p[4] });
    }
    const n = hard(mode) ? 2 : 1;
    type F = { cat: (typeof ROUTE_FAULTS)[number]; apply: (t: Topology) => void; fix: string };
    const pool: F[] = [
      { cat: 'Missing route', apply: (t) => (byId(t, 'r1')!.routes = byId(t, 'r1')!.routes.filter((x) => x.network !== `${lb}.0`)), fix: `R1: ${sr.r1[0]}` },
      { cat: 'Wrong next hop', apply: (t) => (byId(t, 'r2')!.routes.find((x) => x.network === `${lb}.0`)!.nextHop = `${transits[0]}.1`), fix: `R2: no ip route ${lb}.0 255.255.255.0 ${transits[0]}.1 ; ${sr.r2[1]}` },
      { cat: 'Wrong destination network or mask', apply: (t) => {
          const rt = byId(t, 'r3')!.routes.find((x) => x.network === `${la}.0`)!;
          rt.prefix = 28;
          rt.network = `${la}.16`;
        }, fix: `R3: no ip route ${la}.16 255.255.255.240 ${transits[1]}.1 ; ${sr.r3[0]}` },
      { cat: 'Missing return route', apply: (t) => (byId(t, 'r2')!.routes = byId(t, 'r2')!.routes.filter((x) => x.network !== `${la}.0`)), fix: `R2: ${sr.r2[0]}` },
      { cat: 'Interface shut down', apply: (t) => (getIface(byId(t, 'r2')!, G2)!.adminUp = false), fix: 'R2: interface g0/2 → no shutdown' },
    ];
    const faults = rng.shuffle(pool).slice(0, n);
    // avoid two faults on the same r2 route entry
    faults.forEach((f) => f.apply(t));
    return {
      seed,
      brief: `${A.hostname} (${la}.10) cannot reach ${B.hostname} (${lb}.10) across R1–R2–R3. Static routing is in place but something is wrong.${n > 1 ? ' More than one problem may exist.' : ''}`,
      summary: faults.map((f) => f.cat).join(' + '),
      topology: t,
      tasks: [
        { id: 'reach', text: `${A.hostname} ↔ ${B.hostname} works in both directions.`, explain: 'End-to-end connectivity is the goal.', check: ({ topo }) => allReach(topo, [['ha', 'hb']]) },
        { id: 'static', text: 'The design stays static: no default routes were added to R2.', explain: 'Fix the real fault instead of papering over it with a catch-all route on the core router.', check: ({ topo }) => (byId(topo, 'r2')!.routes.some((x) => x.prefix === 0) ? { pass: false, detail: 'R2 has a default route – remove it and fix the specific route.' } : { pass: true, detail: 'Design respected.' }) },
        { id: 'diagnosis', text: `Record the root cause${n > 1 ? 's' : ''}.`, explain: 'Naming the fault prevents repeats.', check: ({ answers }) => causesCheck(answers, n, faults.map((f) => f.cat)) },
      ],
      answers: faults.map((_, i) => ({ id: `cause${i}`, label: n > 1 ? `Root cause #${i + 1}` : 'Root cause', options: [...ROUTE_FAULTS] })),
      examMinutes: n > 1 ? 25 : 15,
      guided: [
        { title: 'Trace the path', device: A.hostname, cmd: `traceroute ${lb}.10`, body: 'Note the last hop that answers.' },
        { title: 'Inspect that router', device: 'R1', cmd: 'show ip route', body: 'Do this on each router in turn (enable first). Is there a route for the destination? Does its next hop make sense?' },
        { title: 'Check the return path', body: `Repeat from ${B.hostname} back toward ${la}.0/24, or read the reply section of the Packet Inspector.` },
        { title: 'Check interfaces', device: 'R2', cmd: 'show ip interface brief', body: 'A shut transit interface removes connected and static routes that depend on it.' },
        { title: 'Fix and record', body: faults.map((f) => f.fix).join('\n') },
      ],
      hints: ['Follow the packet: forward path first, then the reply.', 'Where does traceroute stop? Which router is next?', `Look closely at: ${[...new Set(faults.map((f) => f.fix.split(':')[0]))].join(', ')}.`, 'show ip route ; show running-config | (look for ip route lines) ; show ip interface brief', faults.map((f) => `${f.cat}: ${f.fix}`).join('\n')],
      solution: faults.map((f, i) => `Fault ${i + 1}: ${f.cat}. Fix – ${f.fix}`).join('\n'),
      solve(t) {
        // apply fixes by rebuilding the intended routes through the CLI
        for (const r of ['r1', 'r2', 'r3']) {
          const d = byId(t, r)!;
          const removes = d.routes.map((x) => `no ip route ${x.network} ${prefixToMask(x.prefix)} ${x.nextHop}`);
          t = ios(t, r, [...removes, ...sr[r], ...(r === 'r2' ? ['interface g0/2', 'no shutdown'] : [])]);
        }
        return { topo: t, answers: Object.fromEntries(faults.map((f, i) => [`cause${i}`, f.cat])), events: [] };
      },
    };
  },
};

export type { LearningMode, Scenario };
