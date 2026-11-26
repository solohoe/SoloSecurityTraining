// ADV-001, ADV-002, ADV-003 (OSPF), ADV-009 (ACLs), ADV-011 (DHCP relay)
import { networkAddr, prefixToMask } from '../../engine/ip';
import { canReach, getIface, lookupRoute, routingTable } from '../../engine/network';
import { ospfState } from '../../engine/l3proto';
import { createRng } from '../../engine/rng';
import type { Device, Topology } from '../../engine/types';
import { labById } from '../catalog';
import type { FunctionalLab, SessionEvent, Task } from '../types';
import { allReach, byId, causesCheck, fa, G0, G1, G2, hard, ios, link, mk, nets, pickAnswer, rIf, runOn, setIp, svc } from './common';

const wild = (p: number) => prefixToMask(p).split('.').map((o) => 255 - Number(o)).join('.');

/** OSPF config lines covering every addressed interface of a router (optionally passive LAN). */
function ospfLines(d: Device, area: (ifn: string) => number, passive: string[] = [], rid?: string) {
  const lines = ['router ospf 1'];
  if (rid) lines.push(`router-id ${rid}`);
  for (const i of d.ifaces) if (i.ip && i.prefix !== undefined) lines.push(`network ${networkAddr(i.ip, i.prefix)} ${wild(i.prefix)} area ${area(i.name)}`);
  for (const p of passive) lines.push(`passive-interface ${p}`);
  lines.push('exit');
  return lines;
}

/** Triangle R1-R2-R3 with a LAN on each router. */
function triangle(seed: number) {
  const rng = createRng(seed);
  const [l1, l2, l3, t12, t23, t13] = nets(rng, 6);
  const t: Topology = { devices: [], links: [] };
  const R = [mk(t, 'router', 'R1', 220, 110, rng, 'r1'), mk(t, 'router', 'R2', 680, 110, rng, 'r2'), mk(t, 'router', 'R3', 450, 270, rng, 'r3')];
  link(t, 'r1', G1, 'r2', G1);
  link(t, 'r2', G2, 'r3', G2);
  link(t, 'r1', G2, 'r3', G1);
  rIf(R[0], G1, `${t12}.1`, 30);
  rIf(R[1], G1, `${t12}.2`, 30);
  rIf(R[1], G2, `${t23}.1`, 30);
  rIf(R[2], G2, `${t23}.2`, 30);
  rIf(R[0], G2, `${t13}.1`, 30);
  rIf(R[2], G1, `${t13}.2`, 30);
  const lans = [l1, l2, l3];
  const pcs = R.map((r, i) => {
    rIf(r, G0, `${lans[i]}.1`, 24);
    const pc = mk(t, i === 1 ? 'server' : 'pc', ['PC-A', 'SRV-B', 'PC-C'][i], [90, 820, 450][i], [300, 300, 420][i], rng, `h${i + 1}`, i === 2 ? 'windows' : 'linux');
    setIp(pc, `${lans[i]}.10`, 24, `${lans[i]}.1`);
    link(t, pc.id, pc.ifaces[0].name, r.id, G0);
    return pc;
  });
  return { t, rng, R, lans, pcs, transit: [t12, t23, t13] };
}

const PAIRS: [string, string][] = [['h1', 'h2'], ['h1', 'h3'], ['h2', 'h3']];

function adjCount(topo: Topology, id: string) {
  return ospfState(topo).neighbors[id]?.length ?? 0;
}

// ------------------------------------------------------------------ ADV-001
export const ADV001: FunctionalLab = {
  meta: labById('ADV-001')!,
  canonicalSeed: 101001,
  concept: `OSPF is a link-state routing protocol: routers discover neighbours with hellos, flood link-state advertisements, and each runs Dijkstra's SPF algorithm to pick the lowest-cost path. Unlike static routes, OSPF re-converges automatically when a link fails.

  router ospf 1
   router-id 1.1.1.1
   network 10.0.12.0 0.0.0.3 area 0      ← wildcard mask: which interfaces join OSPF
   passive-interface g0/0                 ← advertise the LAN but send no hellos there

FRRouting accepts the same with CIDR: network 10.0.12.0/30 area 0.
Verify with show ip ospf neighbor (FULL) and show ip route (O routes, AD 110).`,
  takeaways: ['A network statement enables OSPF on matching interfaces – it does not define what is advertised by itself.', 'Passive interfaces are advertised but form no neighbours (safer on user LANs).', 'OSPF reroutes automatically – static routes don\'t.'],
  related: ['ADV-002', 'ADV-003', 'NET-009'],
  generate(seed, mode) {
    const { t, R, lans } = triangle(seed);
    const rids = ['1.1.1.1', '2.2.2.2', '3.3.3.3'];
    if (hard(mode)) byId(t, 'r1')!.routes.push({ network: `${lans[1]}.0`, prefix: 24, nextHop: `${R[0].ifaces[2].ip!.split('.').slice(0, 3).join('.')}.2` });
    const tasks: Task[] = [
      ...R.map((r, i) => ({ id: `adj-${r.id}`, text: `${r.hostname} has OSPF adjacencies with both other routers.`, explain: 'Each router shares a /30 with the other two.', check: ({ topo }: { topo: Topology }) => (adjCount(topo, r.id) === 2 ? { pass: true, detail: `${r.hostname}: 2 neighbours FULL.` } : { pass: false, detail: `${r.hostname} has ${adjCount(topo, r.id)} OSPF neighbour(s).` }) })),
      { id: 'routes', text: 'Every router learns all three LANs (via OSPF or connected) – no static routes anywhere.', explain: 'The point is dynamic routing.', check: ({ topo }) => {
          for (const r of R) {
            const d = byId(topo, r.id)!;
            if (d.routes.length) return { pass: false, detail: `${d.hostname} still has static route(s) – remove them.` };
            for (const l of lans) if (!routingTable(topo, d).some((x) => x.network === `${l}.0` && (x.code === 'O' || x.code === 'C'))) return { pass: false, detail: `${d.hostname} has no OSPF route to ${l}.0/24.` };
          }
          return { pass: true, detail: 'All LANs known everywhere.' };
        } },
      { id: 'passive', text: 'Every LAN interface (G0/0) is passive.', explain: 'No routers live on user LANs – don\'t send hellos there.', check: ({ topo }) => {
          const bad = R.filter((r) => !byId(topo, r.id)!.ospf?.passive.includes(G0));
          return bad.length ? { pass: false, detail: `${bad.map((r) => r.hostname).join(', ')}: G0/0 not passive.` } : { pass: true, detail: 'LANs passive.' };
        } },
      { id: 'reach', text: 'All hosts reach each other.', explain: 'End-to-end verification.', check: ({ topo }) => allReach(topo, PAIRS) },
      { id: 'reroute', text: 'If the R1–R3 link fails, PC-A still reaches PC-C (tested automatically).', explain: 'Convergence: the alternate path via R2 must be learned.', check: ({ topo }) => {
          const c = JSON.parse(JSON.stringify(topo)) as Topology;
          getIface(byId(c, 'r1')!, G2)!.adminUp = false;
          return allReach(c, [['h1', 'h3']]);
        } },
      { id: 'q', text: 'Answer: what is OSPF\'s default administrative distance on Cisco IOS?', explain: 'Connected 0, static 1, OSPF 110 – lower is trusted more.', check: ({ answers }) => pickAnswer(answers, 'q', '110') },
    ];
    if (hard(mode)) tasks.splice(4, 0, { id: 'rid', text: `Router IDs are ${R.map((r, i) => `${r.hostname}=${rids[i]}`).join(', ')}.`, explain: 'Predictable router IDs make show output and troubleshooting easier.', check: ({ topo }) => {
        const st = ospfState(topo);
        const bad = R.filter((r, i) => st.rid[r.id] !== rids[i]);
        return bad.length ? { pass: false, detail: `${bad.map((r) => `${r.hostname}=${st.rid[r.id] ?? '-'}`).join(', ')}` } : { pass: true, detail: 'Router IDs set.' };
      } });
    return {
      seed,
      brief: `Three routers in a triangle; LANs ${lans.map((l) => l + '.0/24').join(', ')} hang off G0/0 of R1, R2 and R3. All interfaces are addressed. Replace static routing with OSPF process 1, area 0.${hard(mode) ? ' A leftover static route exists. Set router IDs too.' : ''}`,
      summary: lans.join(' / '),
      topology: t,
      tasks,
      answers: [{ id: 'q', label: 'OSPF administrative distance', options: ['1', '90', '110', '120'] }],
      examMinutes: 20,
      guided: [
        { title: 'Start the process', device: 'R1', cmd: 'router ospf 1', body: 'In configuration mode. The prompt becomes (config-router)#.' },
        { title: 'Enable OSPF on interfaces', device: 'R1', cmd: `network ${lans[0]}.0 0.0.0.255 area 0`, body: 'Add one network statement per connected subnet (the /30 transits use wildcard 0.0.0.3). A broad statement like network 10.0.0.0 0.255.255.255 area 0 also works if it matches every interface.' },
        { title: 'Make the LAN passive', device: 'R1', cmd: 'passive-interface g0/0', body: 'Still advertised, but no hellos to users.' },
        { title: 'Repeat on R2 and R3', body: 'Then check neighbours.' },
        { title: 'Verify', device: 'R1', cmd: 'do show ip ospf neighbor', body: 'Two FULL neighbours. Then do show ip route – O routes for the other LANs.' },
        { title: 'Test failover', device: 'PC-A', cmd: `traceroute ${lans[2]}.10`, body: 'Shut R1 G0/2 and trace again: traffic now goes via R2. (Remember to no shut it.)' },
      ],
      hints: ['OSPF needs to be enabled on every interface that should form neighbours or be advertised.', 'show ip ospf neighbor: how many neighbours does each router have? show ip route: which LANs are missing?', 'Check network statements (show ip protocols) on all three routers; remember passive-interface for LANs.', 'router ospf 1 → network <subnet> <wildcard> area 0 → passive-interface g0/0', R.map((r) => `${r.hostname}: ${ospfLines(r, () => 0, [G0]).join(' / ')}`).join('\n') + (hard(mode) ? `\nR1: no ip route ${lans[1]}.0 255.255.255.0 … ; set router-id per router` : '')],
      solution: R.map((r, i) => `${r.hostname}:\n ${ospfLines(r, () => 0, [G0], hard(mode) ? rids[i] : undefined).join('\n ')}`).join('\n') + (hard(mode) ? '\nR1: remove the static route.' : '') + '\nOSPF AD = 110.',
      solve(t) {
        if (hard(mode)) {
          const r1 = byId(t, 'r1')!;
          t = ios(t, 'r1', r1.routes.map((x) => `no ip route ${x.network} ${prefixToMask(x.prefix)} ${x.nextHop}`));
        }
        R.forEach((r, i) => (t = ios(t, r.id, ospfLines(byId(t, r.id)!, () => 0, [G0], hard(mode) ? rids[i] : undefined))));
        return { topo: t, answers: { q: '110' }, events: [] };
      },
    };
  },
};

// ------------------------------------------------------------------ ADV-002
const OSPF_FAULTS = ['Area mismatch', 'Hello/dead timer mismatch', 'Passive interface on a transit link', 'Missing network statement', 'Subnet mask mismatch', 'Duplicate router ID'] as const;

export const ADV002: FunctionalLab = {
  meta: labById('ADV-002')!,
  canonicalSeed: 102002,
  concept: `Two OSPF routers become neighbours only if their hellos agree on:
• area ID  • hello and dead intervals  • subnet and mask of the link  • authentication (not simulated)  • network type
…and they must have different router IDs, and both interfaces must actually be OSPF-enabled and not passive.

Tools: show ip ospf neighbor (who is FULL), show ip ospf interface brief (which interfaces run OSPF, which area), show ip protocols (network statements, passive interfaces), and debug ip ospf adj – it prints the exact mismatch.`,
  takeaways: ['No neighbour? Compare area, timers, subnet/mask, router ID, passive state and network statements on BOTH ends.', 'debug ip ospf adj names the mismatch directly.', 'Fix the misconfigured side – don\'t "match the mistake" on the good side.'],
  related: ['ADV-001', 'ADV-015', 'NET-010'],
  generate(seed, mode) {
    const { t, rng, R, lans, transit } = triangle(seed);
    const rids = ['1.1.1.1', '2.2.2.2', '3.3.3.3'];
    R.forEach((r, i) => {
      r.ospf = { pid: 1, routerId: rids[i], networks: [], passive: [G0], ranges: [] };
      for (const ifc of r.ifaces) if (ifc.ip) r.ospf.networks.push({ ip: networkAddr(ifc.ip, ifc.prefix!), wildcard: wild(ifc.prefix!), area: 0 });
    });
    const n = hard(mode) ? 2 : 1;
    type F = { cat: (typeof OSPF_FAULTS)[number]; apply: (t: Topology) => void; where: string; link: number };
    const pool: F[] = [
      { cat: 'Area mismatch', where: 'R2 (link to R1)', link: 0, apply: (t) => (byId(t, 'r2')!.ospf!.networks.find((x) => x.ip === `${transit[0]}.0`)!.area = 1) },
      { cat: 'Hello/dead timer mismatch', where: 'R3 G0/2 (link to R2)', link: 1, apply: (t) => (getIface(byId(t, 'r3')!, G2)!.ospfHello = 5) },
      { cat: 'Passive interface on a transit link', where: 'R1 G0/2 (link to R3)', link: 2, apply: (t) => byId(t, 'r1')!.ospf!.passive.push(G2) },
      { cat: 'Missing network statement', where: 'R2 (link to R3)', link: 1, apply: (t) => (byId(t, 'r2')!.ospf!.networks = byId(t, 'r2')!.ospf!.networks.filter((x) => x.ip !== `${transit[1]}.0`)) },
      { cat: 'Subnet mask mismatch', where: 'R3 G0/1 (link to R1)', link: 2, apply: (t) => (getIface(byId(t, 'r3')!, G1)!.prefix = 29) },
      { cat: 'Duplicate router ID', where: 'R3 router-id', link: -1, apply: (t) => (byId(t, 'r3')!.ospf!.routerId = '1.1.1.1') },
    ];
    const faults: F[] = [];
    for (const f of rng.shuffle(pool)) {
      if (faults.length >= n) break;
      if (f.link >= 0 && faults.some((x) => x.link === f.link)) continue;
      if (f.cat === 'Duplicate router ID' && faults.length) continue;
      faults.push(f);
    }
    faults.forEach((f) => f.apply(t));
    return {
      seed,
      brief: `OSPF (process 1, area 0, router IDs ${rids.join('/')}) runs on R1, R2 and R3 but some adjacencies are missing${n > 1 ? ' – more than one problem exists' : ''}. Every router should have two FULL neighbours. Restore the intended design.`,
      summary: faults.map((f) => f.cat).join(' + '),
      topology: t,
      tasks: [
        ...R.map((r) => ({ id: `adj-${r.id}`, text: `${r.hostname} has 2 FULL neighbours.`, explain: 'All three point-to-point links should form adjacencies.', check: ({ topo }: { topo: Topology }) => (adjCount(topo, r.id) === 2 ? { pass: true, detail: `${r.hostname}: 2 neighbours.` } : { pass: false, detail: `${r.hostname}: ${adjCount(topo, r.id)} neighbour(s).` }) })),
        { id: 'design', text: 'Design kept: everything in area 0, default hello timers, /30 transit links, router IDs 1.1.1.1/2.2.2.2/3.3.3.3, LANs passive.', explain: 'Fix the faulty side rather than reshaping the network.', check: ({ topo }) => {
            const st = ospfState(topo);
            for (const [i, r] of R.entries()) {
              const d = byId(topo, r.id)!;
              if (st.rid[r.id] !== rids[i]) return { pass: false, detail: `${d.hostname} router ID is ${st.rid[r.id]}.` };
              if (d.ospf?.networks.some((x) => x.area !== 0)) return { pass: false, detail: `${d.hostname} has a non-zero area.` };
              if (d.ifaces.some((x) => x.ospfHello || x.ospfDead)) return { pass: false, detail: `${d.hostname} has non-default timers.` };
              if (d.ifaces.some((x) => x.name !== G0 && x.ip && x.prefix !== 30)) return { pass: false, detail: `${d.hostname} has a transit link that is not /30.` };
              if (!d.ospf?.passive.includes(G0)) return { pass: false, detail: `${d.hostname} LAN not passive.` };
            }
            return { pass: true, detail: 'Design intact.' };
          } },
        { id: 'reach', text: 'All hosts reach each other.', explain: 'Verify end to end.', check: ({ topo }) => allReach(topo, PAIRS) },
        { id: 'diagnosis', text: `Record the root cause${n > 1 ? 's' : ''}.`, explain: 'Name the mismatch.', check: ({ answers }) => causesCheck(answers, n, faults.map((f) => f.cat)) },
      ],
      answers: faults.map((_, i) => ({ id: `cause${i}`, label: n > 1 ? `Root cause #${i + 1}` : 'Root cause', options: [...OSPF_FAULTS] })),
      examMinutes: n > 1 ? 25 : 15,
      guided: [
        { title: 'Who is missing?', device: 'R1', cmd: 'show ip ospf neighbor', body: 'Do this on every router (after enable). Note which link has no FULL neighbour.' },
        { title: 'Is OSPF running on that interface?', device: 'R1', cmd: 'show ip ospf interface brief', body: 'Missing interface = network statement problem. Check the area column on both ends.' },
        { title: 'Ask the router', device: 'R1', cmd: 'debug ip ospf adj', body: 'Prints mismatched area / hello / mask / duplicate router-id messages.' },
        { title: 'Check passive and statements', device: 'R2', cmd: 'show ip protocols', body: 'Lists network statements and passive interfaces.' },
        { title: 'Fix the faulty side', body: faults.map((f) => `${f.where}: ${f.cat}`).join('\n') },
      ],
      hints: ['Neighbours must agree on area, timers, subnet/mask and have unique router IDs; interfaces must be OSPF-enabled and not passive.', 'Which link (which pair of routers) is missing a neighbour?', `Look at: ${faults.map((f) => f.where).join('; ')}.`, 'debug ip ospf adj · show ip ospf interface brief · show ip protocols · show running-config', faults.map((f) => `${f.cat} – ${f.where}`).join('\n')],
      solution: faults.map((f, i) => `Fault ${i + 1}: ${f.cat} at ${f.where}.`).join('\n') + '\nFixes: put the network back in area 0 / restore default timers (no ip ospf hello-interval) / no passive-interface on the transit link / add the missing network statement / restore the /30 mask / set a unique router-id.',
      solve(t) {
        R.forEach((r, i) => {
          const d = byId(t, r.id)!;
          const ifFix = d.ifaces.filter((x) => x.ip).flatMap((x) => [`interface ${x.name}`, 'no ip ospf hello-interval', 'no ip ospf dead-interval', ...(x.name !== G0 && x.prefix !== 30 ? [`ip address ${x.ip} 255.255.255.252`] : [])]);
          t = ios(t, r.id, [...ifFix, 'exit', 'no router ospf 1', ...ospfLines(byId(t, r.id)!, () => 0, [G0], rids[i])]);
        });
        return { topo: t, answers: Object.fromEntries(faults.map((f, i) => [`cause${i}`, f.cat])), events: [] };
      },
    };
  },
};

// ------------------------------------------------------------------ ADV-003
export const ADV003: FunctionalLab = {
  meta: labById('ADV-003')!,
  canonicalSeed: 103003,
  concept: `Summarisation advertises one route that covers many: 172.16.4.0/24 … 172.16.7.0/24 become 172.16.4.0/22. Smaller routing tables, less churn – a flapping /24 inside the summary doesn't ripple through the backbone.

How to calculate: write the networks in binary and keep the bits they share. Four contiguous /24s that start on a multiple of 4 share 22 bits → /22; eight starting on a multiple of 8 → /21.

In OSPF you summarise on the Area Border Router (a router with interfaces in area 0 and another area):
  router ospf 1
   area 1 range 172.16.4.0 255.255.252.0`,
  takeaways: ['Summaries only work cleanly when the block is contiguous and aligned.', 'Inter-area summaries are configured on the ABR with area <id> range.', 'Routers outside the area see one O IA route instead of many.'],
  related: ['ADV-001', 'NET-005', 'ADV-014'],
  generate(seed, mode) {
    const rng = createRng(seed);
    const count = hard(mode) ? 8 : 4;
    const pre = 24 - Math.log2(count);
    const second = rng.int(16, 31);
    const base = rng.int(1, Math.floor(250 / count) - 1) * count;
    const [t12, t23, la] = nets(rng, 8).filter((x) => !x.startsWith(`172.${second}.`));
    const t: Topology = { devices: [], links: [] };
    const r1 = mk(t, 'router', 'R1-CORE', 200, 120, rng, 'r1');
    const r2 = mk(t, 'router', 'R2-ABR', 450, 120, rng, 'r2');
    const r3 = mk(t, 'router', 'R3-BRANCH', 700, 120, rng, 'r3');
    const sw = mk(t, 'switch', 'SW-BRANCH', 700, 260, rng, 'sw');
    link(t, 'r1', G1, 'r2', G1);
    link(t, 'r2', G2, 'r3', G2);
    link(t, 'r3', G0, 'sw', G1);
    rIf(r1, G1, `${t12}.1`, 30);
    rIf(r2, G1, `${t12}.2`, 30);
    rIf(r2, G2, `${t23}.1`, 30);
    rIf(r3, G2, `${t23}.2`, 30);
    getIface(r3, G0)!.adminUp = true;
    Object.assign(getIface(sw, G1)!, { mode: 'trunk' });
    const vlans = Array.from({ length: count }, (_, i) => 10 * (i + 1));
    vlans.forEach((v, i) => {
      sw.vlans.push({ id: v, name: `BR-LAN${i + 1}` });
      r3.ifaces.push({ name: `${G0}.${v}`, mac: getIface(r3, G0)!.mac, adminUp: true, parent: G0, vlan: v, ip: `172.${second}.${base + i}.1`, prefix: 24 });
    });
    const pc = mk(t, 'pc', 'BR-PC', 760, 400, rng, 'bpc');
    const pcNet = base + rng.int(0, count - 1);
    setIp(pc, `172.${second}.${pcNet}.10`, 24, `172.${second}.${pcNet}.1`);
    link(t, 'bpc', 'eth0', 'sw', fa(1));
    getIface(sw, fa(1))!.accessVlan = vlans[pcNet - base];
    const hq = mk(t, 'pc', 'HQ-PC', 80, 300, rng, 'hq');
    link(t, 'hq', 'eth0', 'r1', G0);
    rIf(r1, G0, `${la}.1`, 24);
    setIp(hq, `${la}.10`, 24, `${la}.1`);
    // OSPF already running: area 0 = R1–R2, area 1 = R2–R3 + branch LANs
    r1.ospf = { pid: 1, routerId: '1.1.1.1', networks: [{ ip: `${t12}.0`, wildcard: '0.0.0.3', area: 0 }, { ip: `${la}.0`, wildcard: '0.0.0.255', area: 0 }], passive: [G0], ranges: [] };
    r2.ospf = { pid: 1, routerId: '2.2.2.2', networks: [{ ip: `${t12}.0`, wildcard: '0.0.0.3', area: 0 }, { ip: `${t23}.0`, wildcard: '0.0.0.3', area: 1 }], passive: [], ranges: [] };
    r3.ospf = { pid: 1, routerId: '3.3.3.3', networks: [{ ip: `${t23}.0`, wildcard: '0.0.0.3', area: 1 }, { ip: `172.${second}.0.0`, wildcard: '0.0.255.255', area: 1 }], passive: vlans.map((v) => `${G0}.${v}`), ranges: [] };
    if (hard(mode)) r3.ospf.ranges.push({ area: 1, network: `172.${second}.${base}.0`, prefix: pre });
    const sumNet = `172.${second}.${base}.0`;
    return {
      seed,
      brief: `The branch (area 1) has ${count} contiguous LANs 172.${second}.${base}.0/24 – 172.${second}.${base + count - 1}.0/24. R1-CORE currently learns each one separately. Summarise them into a single route at the ABR.${hard(mode) ? ' Someone already tried – on the wrong router.' : ''}`,
      summary: `${sumNet}/${pre}`,
      topology: t,
      tasks: [
        { id: 'sum', text: `R1-CORE learns the branch as exactly one O IA route ${sumNet}/${pre}.`, challengeText: 'R1-CORE learns the branch LANs as a single summary route.', explain: 'The summary replaces the components outside area 1.', check: ({ topo }) => {
            const rt = routingTable(topo, byId(topo, 'r1')!).filter((x) => x.network.startsWith(`172.${second}.`));
            if (rt.length === 1 && rt[0].network === sumNet && rt[0].prefix === pre && rt[0].code === 'O IA') return { pass: true, detail: `${sumNet}/${pre} only.` };
            return { pass: false, detail: `R1 sees: ${rt.map((x) => `${x.code} ${x.network}/${x.prefix}`).join(', ') || 'nothing'}.` };
          } },
        { id: 'where', text: 'The summary is configured on the ABR (R2-ABR), not on R3.', explain: 'area range only works on a router attached to both areas.', check: ({ topo }) => {
            const r2r = byId(topo, 'r2')!.ospf?.ranges ?? [];
            const r3r = byId(topo, 'r3')!.ospf?.ranges ?? [];
            if (r3r.length) return { pass: false, detail: 'R3 still has an area range – it is not an ABR, remove it.' };
            return r2r.some((x) => x.area === 1 && x.network === sumNet && x.prefix === pre) ? { pass: true, detail: 'Configured on R2.' } : { pass: false, detail: 'R2 has no matching area 1 range.' };
          } },
        { id: 'reach', text: 'HQ-PC can still reach BR-PC.', explain: 'Summaries must not break reachability.', check: ({ topo }) => allReach(topo, [['hq', 'bpc']]) },
        { id: 'qnet', text: 'Record the summary network address.', explain: 'Common leading bits.', check: ({ answers }) => pickAnswer(answers, 'qnet', sumNet) },
        { id: 'qpre', text: 'Record the summary prefix length.', explain: `${count} /24s = 2^${Math.log2(count)} → ${Math.log2(count)} bits fewer.`, check: ({ answers }) => pickAnswer(answers, 'qpre', String(pre)) },
      ],
      answers: [{ id: 'qnet', label: 'Summary network', placeholder: 'a.b.c.d' }, { id: 'qpre', label: 'Prefix length', placeholder: 'e.g. 22' }],
      examMinutes: 15,
      guided: [
        { title: 'Before', device: 'R1-CORE', cmd: 'show ip route', body: `${count} separate O IA /24 routes from area 1.` },
        { title: 'Calculate', body: `Third octets ${base}–${base + count - 1}: ${base} is a multiple of ${count}, so the first ${pre} bits are shared → ${sumNet}/${pre} (mask ${prefixToMask(pre)}).` },
        { title: 'Summarise on the ABR', device: 'R2-ABR', cmd: `area 1 range ${sumNet} ${prefixToMask(pre)}`, body: 'Under router ospf 1.' },
        { title: 'Verify', device: 'R1-CORE', cmd: 'show ip route', body: 'One O IA route. Then ping BR-PC from HQ-PC.' },
      ],
      hints: ['Summaries are configured where areas meet.', 'Which router has interfaces in both area 0 and area 1? (show ip ospf interface brief)', `Find the shared bits of ${base} … ${base + count - 1} in the third octet.`, `router ospf 1 → area 1 range ${sumNet} ${prefixToMask(pre)}`, `R2-ABR: router ospf 1 / area 1 range ${sumNet} ${prefixToMask(pre)}${hard(mode) ? '\nR3: router ospf 1 / no area 1 range …' : ''}\nAnswer: ${sumNet} /${pre}`],
      solution: `${hard(mode) ? `R3: router ospf 1 → no area 1 range ${sumNet} ${prefixToMask(pre)}\n` : ''}R2-ABR: router ospf 1 → area 1 range ${sumNet} ${prefixToMask(pre)}\nSummary ${sumNet}/${pre}.`,
      solve(t) {
        if (hard(mode)) t = ios(t, 'r3', ['router ospf 1', `no area 1 range ${sumNet} ${prefixToMask(pre)}`]);
        t = ios(t, 'r2', ['router ospf 1', `area 1 range ${sumNet} ${prefixToMask(pre)}`]);
        return { topo: t, answers: { qnet: sumNet, qpre: String(pre) }, events: [] };
      },
    };
  },
};

// ------------------------------------------------------------------ ADV-009 ACLs
export const ADV009: FunctionalLab = {
  meta: labById('ADV-009')!,
  canonicalSeed: 109009,
  concept: `Extended ACLs match protocol, source, destination and ports:
  ip access-list extended USERS-IN
   permit tcp 10.1.1.0 0.0.0.255 host 10.9.9.80 eq www
   permit icmp 10.1.1.0 0.0.0.255 host 10.9.9.80 echo
  ! everything else: implicit deny
  interface g0/0
   ip access-group USERS-IN in

Placement: extended ACLs go close to the SOURCE so unwanted traffic is dropped early; standard ACLs (source only) go close to the destination.
Order matters – first match wins. "show access-lists" shows hit counters so you can prove which line matched.`,
  takeaways: ['Every ACL ends with an implicit deny.', 'Extended ACL near the source, inbound.', 'Prove the policy with test traffic and hit counters.'],
  related: ['NET-018', 'SEC-005', 'SEC-006'],
  generate(seed, mode) {
    const rng = createRng(seed);
    const [u, s, m] = nets(rng, 3);
    const t: Topology = { devices: [], links: [] };
    const r = mk(t, 'router', 'R1', 450, 90, rng, 'r1');
    const segs = [
      { id: 'swu', name: 'SW-USERS', ifn: G0, n: u, x: 160 },
      { id: 'sws', name: 'SW-SERVERS', ifn: G1, n: s, x: 450 },
      { id: 'swm', name: 'SW-MGMT', ifn: G2, n: m, x: 740 },
    ];
    for (const sg of segs) {
      mk(t, 'switch', sg.name, sg.x, 220, rng, sg.id);
      link(t, 'r1', sg.ifn, sg.id, G1);
      rIf(r, sg.ifn, `${sg.n}.1`, 24);
    }
    const users = ['USER-1', 'USER-2'].map((n, i) => {
      const d = mk(t, 'pc', n, 90 + i * 140, 380, rng, `u${i}`, i ? 'windows' : 'linux');
      setIp(d, `${u}.${20 + i}`, 24, `${u}.1`);
      link(t, d.id, d.ifaces[0].name, 'swu', fa(i + 1));
      return d;
    });
    const webIp = `${s}.80`;
    const dbIp = `${s}.33`;
    const web = mk(t, 'server', 'WEB', 380, 380, rng, 'web');
    setIp(web, webIp, 24, `${s}.1`);
    web.services = [{ name: 'nginx', proto: 'tcp', port: 80, running: true }, { name: 'ssh', proto: 'tcp', port: 22, running: true }];
    link(t, 'web', 'eth0', 'sws', fa(1));
    const db = mk(t, 'server', 'DB', 520, 380, rng, 'db');
    setIp(db, dbIp, 24, `${s}.1`);
    db.services = [{ name: 'mysql', proto: 'tcp', port: 3306, running: true }, { name: 'ssh', proto: 'tcp', port: 22, running: true }];
    link(t, 'db', 'eth0', 'sws', fa(2));
    const adm = mk(t, 'pc', 'ADMIN', 740, 380, rng, 'adm');
    setIp(adm, `${m}.50`, 24, `${m}.1`);
    link(t, 'adm', 'eth0', 'swm', fa(1));
    if (hard(mode)) {
      r.acls = [{ name: 'SRV-OUT', kind: 'extended', rules: [{ action: 'deny', proto: 'ip', src: { any: true }, dst: { any: true } }, { action: 'permit', proto: 'tcp', src: { ip: `${u}.0`, wildcard: '0.0.0.255' }, dst: { ip: webIp, wildcard: '0.0.0.0' }, dport: 80 }] }];
      getIface(r, G1)!.aclOut = 'SRV-OUT';
    }
    const usersAll = (fn: (id: string) => ReturnType<typeof svc>) => {
      for (const x of users) {
        const res = fn(x.id);
        if (!res.pass) return res;
      }
      return { pass: true, detail: 'Holds for both user PCs.' };
    };
    return {
      seed,
      brief: `Security policy for ${u}.0/24 (users): they may browse WEB (${webIp}, TCP 80) and ping it – nothing else in the server network (no SSH, no DB ${dbIp}). ADMIN (${m}.50) keeps full access to everything. Enforce it on R1 with an extended ACL in the right place.${hard(mode) ? ' A previous ACL is causing complaints from the admin team.' : ''}`,
      summary: `users ${u}.0/24`,
      topology: t,
      tasks: [
        { id: 'web', text: 'Users can browse WEB on TCP 80.', explain: 'Permitted business traffic.', check: ({ topo }) => usersAll((id) => svc(topo, id, webIp, 'tcp', 80, true, 'WEB:80')) },
        { id: 'ssh', text: 'Users can NOT reach SSH on WEB.', explain: 'Management protocols are for admins only.', check: ({ topo }) => usersAll((id) => svc(topo, id, webIp, 'tcp', 22, false, 'WEB:22')) },
        { id: 'db', text: 'Users can NOT reach the database (TCP 3306).', explain: 'Only the application tier talks to the DB.', check: ({ topo }) => usersAll((id) => svc(topo, id, dbIp, 'tcp', 3306, false, 'DB:3306')) },
        { id: 'icmp', text: 'Users can ping WEB but not DB.', explain: 'Troubleshooting access to the public-facing server only.', check: ({ topo }) => {
            const a = allReach(topo, users.map((x) => [x.id, 'web'] as [string, string]));
            if (!a.pass) return a;
            for (const x of users) {
              const c = JSON.parse(JSON.stringify(topo));
              if (canReach(c, x.id, dbIp).ok) return { pass: false, detail: `${x.hostname} can still ping DB.` };
            }
            return { pass: true, detail: 'ICMP policy correct.' };
          } },
        { id: 'admin', text: 'ADMIN still reaches WEB (80, 22) and DB (3306, 22).', explain: 'Don\'t lock out the admins.', check: ({ topo }) => {
            for (const [ip, p] of [[webIp, 80], [webIp, 22], [dbIp, 3306], [dbIp, 22]] as const) {
              const res = svc(topo, 'adm', ip, 'tcp', p, true, `${ip}:${p}`);
              if (!res.pass) return res;
            }
            return { pass: true, detail: 'Admin access intact.' };
          } },
        { id: 'place', text: 'The user ACL is applied inbound on the users interface (G0/0), and nothing filters on G0/1.', explain: 'Extended ACLs belong close to the source; a filter on the server side also hits admin traffic.', check: ({ topo }) => {
            const d = byId(topo, 'r1')!;
            const g0 = getIface(d, G0)!;
            const g1 = getIface(d, G1)!;
            if (!g0.aclIn || !d.acls?.some((a) => a.name === g0.aclIn)) return { pass: false, detail: 'No existing ACL applied inbound on G0/0.' };
            if (g1.aclIn || g1.aclOut) return { pass: false, detail: 'An ACL is still applied on G0/1.' };
            return { pass: true, detail: `${g0.aclIn} inbound on G0/0.` };
          } },
        { id: 'hits', text: 'Prove it: the ACL shows matches on its permit line for web traffic (generate traffic with curl from a user PC).', explain: 'Hit counters prove which rule matched.', check: ({ topo }) => {
            const d = byId(topo, 'r1')!;
            const acl = d.acls?.find((a) => a.name === getIface(d, G0)!.aclIn);
            const hit = acl?.rules.some((r) => r.action === 'permit' && r.proto === 'tcp' && r.dport === 80 && (r.hits ?? 0) > 0);
            return hit ? { pass: true, detail: 'Permit line has matches.' } : { pass: false, detail: 'No matches recorded on a "permit tcp … eq 80" line yet.' };
          } },
      ],
      answers: [],
      examMinutes: 20,
      guided: [
        { title: 'Baseline', device: 'USER-1', cmd: `nc -zv ${dbIp} 3306`, body: 'Succeeds today – the database is open to users.' },
        { title: 'Write the ACL', device: 'R1', cmd: 'ip access-list extended USERS-IN', body: `permit tcp ${u}.0 0.0.0.255 host ${webIp} eq www\npermit icmp ${u}.0 0.0.0.255 host ${webIp} echo\n(implicit deny covers the rest)` },
        { title: 'Apply near the source', device: 'R1', cmd: 'interface g0/0', body: 'ip access-group USERS-IN in' },
        { title: 'Test both ways', device: 'USER-1', cmd: `curl http://${webIp}`, body: `Works. nc -zv ${dbIp} 3306 now times out.` },
        { title: 'Read the counters', device: 'R1', cmd: 'do show access-lists', body: 'Matches appear on the permit line.' },
      ],
      hints: ['Write down exactly what users may do; deny is implicit.', 'Where should an extended ACL go – near the source or the destination? Inbound or outbound?', 'Check show access-lists and show running-config | interfaces on R1.', `ip access-list extended USERS-IN → permit tcp ${u}.0 0.0.0.255 host ${webIp} eq www`, `ip access-list extended USERS-IN\n permit tcp ${u}.0 0.0.0.255 host ${webIp} eq www\n permit icmp ${u}.0 0.0.0.255 host ${webIp} echo\ninterface g0/0\n ip access-group USERS-IN in${hard(mode) ? '\ninterface g0/1\n no ip access-group SRV-OUT out' : ''}\nThen curl from a user PC.`],
      solution: `ip access-list extended USERS-IN\n permit tcp ${u}.0 0.0.0.255 host ${webIp} eq www\n permit icmp ${u}.0 0.0.0.255 host ${webIp} echo\ninterface g0/0\n ip access-group USERS-IN in${hard(mode) ? '\ninterface g0/1\n no ip access-group SRV-OUT out   (it denied everything first, including admin traffic)' : ''}`,
      solve(t) {
        const ev: SessionEvent[] = [];
        t = ios(t, 'r1', ['ip access-list extended USERS-IN', `permit tcp ${u}.0 0.0.0.255 host ${webIp} eq www`, `permit icmp ${u}.0 0.0.0.255 host ${webIp} echo`, 'exit', 'interface g0/0', 'ip access-group USERS-IN in', ...(hard(mode) ? ['interface g0/1', 'no ip access-group SRV-OUT out'] : [])]);
        t = runOn(t, 'u0', [`curl http://${webIp}`], ev);
        return { topo: t, answers: {}, events: ev };
      },
    };
  },
};

// ------------------------------------------------------------------ ADV-011 DHCP relay
export const ADV011: FunctionalLab = {
  meta: labById('ADV-011')!,
  canonicalSeed: 111011,
  concept: `DHCP Discover is a broadcast, and routers don't forward broadcasts. To serve many VLANs from one central DHCP server, each gateway interface relays:
  interface g0/0
   ip helper-address 10.99.0.1
The router turns the broadcast into a unicast to the server, filling in the "giaddr" field with the receiving interface's address. The server uses giaddr to pick the right pool – so the server needs a pool per subnet AND a route back to each giaddr.`,
  takeaways: ['ip helper-address goes on the interface facing the clients.', 'The server picks the pool from giaddr (the relay interface address).', 'The server must be able to route back to every relay address.'],
  related: ['NET-015', 'NET-014', 'ADV-014'],
  generate(seed, mode) {
    const rng = createRng(seed);
    const [a, b, tr] = nets(rng, 3);
    const t: Topology = { devices: [], links: [] };
    const r1 = mk(t, 'router', 'R1-ACCESS', 300, 110, rng, 'r1');
    const srv = mk(t, 'router', 'DHCP-SRV', 650, 110, rng, 'srv');
    link(t, 'r1', G2, 'srv', G0);
    rIf(r1, G2, `${tr}.1`, 30);
    rIf(srv, G0, `${tr}.2`, 30);
    const lans = [{ n: a, ifn: G0, sw: 'swa', x: 160 }, { n: b, ifn: G1, sw: 'swb', x: 440 }];
    const clients: { id: string; os: 'linux' | 'windows'; n: string; name: string }[] = [];
    lans.forEach((l, li) => {
      mk(t, 'switch', li ? 'SW-B' : 'SW-A', l.x, 230, rng, l.sw);
      link(t, 'r1', l.ifn, l.sw, G1);
      rIf(r1, l.ifn, `${l.n}.1`, 24);
      for (let i = 0; i < 2; i++) {
        const os = i ? 'windows' : 'linux';
        const id = `c${li}${i}`;
        const d = mk(t, 'pc', `${li ? 'B' : 'A'}-PC${i + 1}`, l.x - 60 + i * 120, 380, rng, id, os);
        d.ifaces[0].dhcp = true;
        link(t, id, d.ifaces[0].name, l.sw, fa(i + 1));
        clients.push({ id, os, n: l.n, name: d.hostname });
      }
    });
    srv.dhcp = { pools: [{ name: 'LAN-A', network: `${a}.0`, prefix: 24, gateway: `${a}.1`, dns: `${tr}.2` }, { name: 'LAN-B', network: `${b}.0`, prefix: 24, gateway: hard(mode) ? `${b}.254` : `${b}.1`, dns: `${tr}.2` }], excluded: [[`${a}.1`, `${a}.10`], [`${b}.1`, `${b}.10`]], leases: [] };
    srv.routes.push({ network: `${a}.0`, prefix: 24, nextHop: `${tr}.1` });
    if (!hard(mode)) srv.routes.push({ network: `${b}.0`, prefix: 24, nextHop: `${tr}.1` });
    return {
      seed,
      brief: `DHCP-SRV (${tr}.2) holds pools for LAN A (${a}.0/24) and LAN B (${b}.0/24), but clients behind R1-ACCESS get no addresses. Make R1-ACCESS relay DHCP for both LANs and get every client a valid lease.${hard(mode) ? ' Something on the server side is also wrong.' : ''}`,
      summary: `${a}/${b} via ${tr}.2`,
      topology: t,
      tasks: [
        ...lans.map((l, i) => ({ id: `helper${i}`, text: `R1-ACCESS ${l.ifn} relays DHCP to ${tr}.2.`, explain: 'ip helper-address on the client-facing interface.', check: ({ topo }: { topo: Topology }) => ((getIface(byId(topo, 'r1')!, l.ifn)!.helper ?? []).includes(`${tr}.2`) ? { pass: true, detail: 'Relay configured.' } : { pass: false, detail: `No ip helper-address ${tr}.2 on ${l.ifn}.` }) })),
        ...clients.map((c) => ({ id: `lease-${c.id}`, text: `${c.name} has a DHCP lease in ${c.n}.0/24 with gateway ${c.n}.1.`, explain: c.os === 'windows' ? 'ipconfig /renew' : 'sudo dhclient eth0', check: ({ topo }: { topo: Topology }) => {
            const d = byId(topo, c.id)!;
            const i = d.ifaces[0];
            if (!i.dhcp || !i.ip || i.ip.startsWith('169.254')) return { pass: false, detail: `${d.hostname} has no lease.` };
            if (!i.ip.startsWith(c.n + '.') || d.gateway !== `${c.n}.1`) return { pass: false, detail: `${d.hostname}: ${i.ip} gw ${d.gateway ?? '-'} – renew after fixing.` };
            return { pass: true, detail: `${d.hostname}: ${i.ip}` };
          } })),
        { id: 'reach', text: 'Every client can reach DHCP-SRV.', explain: 'The lease values must actually work.', check: ({ topo }) => {
            for (const c of clients) if (!canReach(JSON.parse(JSON.stringify(topo)), c.id, `${tr}.2`).ok) return { pass: false, detail: `${byId(topo, c.id)!.hostname} cannot reach ${tr}.2.` };
            return { pass: true, detail: 'All clients reach the server.' };
          } },
        { id: 'q', text: `Answer: which address does R1-ACCESS put in giaddr when relaying for LAN B?`, explain: 'giaddr = the relay interface address – it tells the server which pool to use.', check: ({ answers }) => pickAnswer(answers, 'q', `${b}.1`) },
      ],
      answers: [{ id: 'q', label: 'giaddr for LAN B', placeholder: 'a.b.c.d' }],
      examMinutes: 15,
      guided: [
        { title: 'Symptom', device: 'A-PC1', cmd: 'sudo dhclient eth0', body: 'No DHCPOFFERS: the broadcast stops at R1.' },
        { title: 'Relay LAN A', device: 'R1-ACCESS', cmd: 'interface g0/0', body: `ip helper-address ${tr}.2` },
        { title: 'Relay LAN B', device: 'R1-ACCESS', cmd: 'interface g0/1', body: `ip helper-address ${tr}.2` },
        { title: 'Check the server', device: 'DHCP-SRV', cmd: 'show ip dhcp pool', body: 'A pool per subnet with the right default-router; show ip route – routes back to both LANs?' },
        { title: 'Renew', device: 'A-PC1', cmd: 'sudo dhclient eth0', body: 'Then ipconfig /renew on the Windows clients.' },
      ],
      hints: ['Broadcasts stop at routers unless relayed.', 'Which interfaces receive the client broadcasts? Does the server have pools and routes for them?', 'R1-ACCESS LAN interfaces; DHCP-SRV pools (show ip dhcp pool) and routing table.', `interface g0/0 → ip helper-address ${tr}.2`, `R1-ACCESS: int g0/0 / ip helper-address ${tr}.2 / int g0/1 / ip helper-address ${tr}.2${hard(mode) ? `\nDHCP-SRV: ip route ${b}.0 255.255.255.0 ${tr}.1 ; ip dhcp pool LAN-B / default-router ${b}.1` : ''}\nThen renew clients. giaddr for LAN B = ${b}.1.`],
      solution: `R1-ACCESS:\n interface g0/0 → ip helper-address ${tr}.2\n interface g0/1 → ip helper-address ${tr}.2${hard(mode) ? `\nDHCP-SRV:\n ip route ${b}.0 255.255.255.0 ${tr}.1\n ip dhcp pool LAN-B → default-router ${b}.1` : ''}\nRenew every client. giaddr (LAN B) = ${b}.1`,
      solve(t) {
        t = ios(t, 'r1', ['interface g0/0', `ip helper-address ${tr}.2`, 'interface g0/1', `ip helper-address ${tr}.2`]);
        if (hard(mode)) t = ios(t, 'srv', [`ip route ${b}.0 255.255.255.0 ${tr}.1`, 'ip dhcp pool LAN-B', `default-router ${b}.1`]);
        for (const c of clients) t = runOn(t, c.id, [c.os === 'windows' ? 'ipconfig /renew' : 'sudo dhclient eth0']);
        return { topo: t, answers: { q: `${b}.1` }, events: [] };
      },
    };
  },
};

export { lookupRoute };
