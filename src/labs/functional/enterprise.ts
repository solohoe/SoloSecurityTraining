// ADV-014 (segmented enterprise design: VLANs, router-on-a-stick, ACL flow matrix) and
// ADV-015 (enterprise capstone: EtherChannel trunk, HSRP, OSPF, DHCP relay, ACL – multi-fault)
import { inSubnet, prefixToMask, networkAddr } from '../../engine/ip';
import { getIface } from '../../engine/network';
import { hsrpActive, hsrpSync, ospfState } from '../../engine/l3proto';
import { createRng } from '../../engine/rng';
import type { Topology } from '../../engine/types';
import { labById } from '../catalog';
import type { CheckResult, FunctionalLab, Task } from '../types';
import { byId, causesCheck, fa, G0, G1, G2, hard, ios, link, mk, nets, notReach, pickAnswer, rIf, runOn, setIp, svc } from './common';

const clone = (t: Topology) => JSON.parse(JSON.stringify(t)) as Topology;
const wild = (p: number) => prefixToMask(p).split('.').map((o) => 255 - Number(o)).join('.');

// ------------------------------------------------------------------ ADV-014
const SEG = [
  { vlan: 10, name: 'STAFF', need: 100 },
  { vlan: 20, name: 'GUEST', need: 200 },
  { vlan: 30, name: 'SERVERS', need: 20 },
] as const;

export const ADV014: FunctionalLab = {
  meta: labById('ADV-014')!,
  canonicalSeed: 114014,
  concept: `Segmentation means putting groups with different trust levels into different VLANs/subnets and only allowing the flows the business needs between them.

Design steps:
1. Groups and sizes → VLANs and subnets. A subnet with prefix /p has 2^(32-p) − 2 usable hosts: /25 = 126, /24 = 254, /27 = 30.
2. Addressing plan inside the site block, one subnet per VLAN, gateway = first usable address.
3. Build it: VLANs on the switch, access ports, an 802.1Q trunk to the router, one sub-interface per VLAN (router-on-a-stick).
4. Policy: write the allowed-flow matrix first, then extended ACLs. Place extended ACLs close to the source (inbound on the source VLAN's sub-interface) so unwanted traffic is dropped as early as possible, and end with what should still be permitted (e.g. internet access).

  ip access-list extended GUEST-IN
   deny ip any 10.20.10.0 0.0.0.255     ← no guest → staff
   deny ip any 10.20.30.0 0.0.0.31      ← no guest → servers
   permit ip any any                     ← internet still allowed
  interface g0/0.20
   ip access-group GUEST-IN in

The validator checks the result against the flow matrix with real packets – any working design passes.`,
  takeaways: ['Size subnets from the host requirement, then allocate from the site block without overlap.', 'Write the flow matrix before the ACLs.', 'Extended ACLs: close to the source, specific denies/permits first, the general permit last.'],
  related: ['NET-014', 'ADV-009', 'ADV-015'],
  generate(seed, mode) {
    const rng = createRng(seed);
    const X = rng.int(16, 250);
    const block = `10.${X}.0.0`;
    const t: Topology = { devices: [], links: [] };
    mk(t, 'switch', 'SW1', 330, 230, rng, 'sw1');
    const r1 = mk(t, 'router', 'R1', 330, 80, rng, 'r1');
    const hosts = [
      { id: 's1', name: 'STAFF-1', kind: 'pc' as const, os: 'linux' as const, vlan: 10, port: fa(rng.int(1, 2)), x: 120, y: 360 },
      { id: 's2', name: 'STAFF-2', kind: 'pc' as const, os: 'windows' as const, vlan: 10, port: fa(rng.int(3, 4)), x: 260, y: 400 },
      { id: 'g1', name: 'GUEST-1', kind: 'pc' as const, os: 'linux' as const, vlan: 20, port: fa(rng.int(5, 6)), x: 420, y: 400 },
      { id: 'fs', name: 'FILE-SRV', kind: 'server' as const, os: 'linux' as const, vlan: 30, port: fa(rng.int(7, 8)), x: 560, y: 340 },
    ];
    for (const h of hosts) {
      const d = mk(t, h.kind, h.name, h.x, h.y, rng, h.id, h.os);
      link(t, h.id, d.ifaces[0].name, 'sw1', h.port);
    }
    byId(t, 'fs')!.services = [{ name: 'nginx', proto: 'tcp', port: 80, running: true }, { name: 'ssh', proto: 'tcp', port: 22, running: true }];
    const web = mk(t, 'server', 'INET-WEB', 640, 80, rng, 'web', 'linux');
    setIp(web, '198.51.100.10', 24, '198.51.100.1');
    web.services = [{ name: 'nginx', proto: 'tcp', port: 80, running: true }];
    link(t, 'sw1', G1, 'r1', G0);
    link(t, 'r1', G1, 'web', 'eth0');
    getIface(r1, G0)!.adminUp = true;
    rIf(r1, G1, '198.51.100.1', 24);
    let topo = t;
    if (hard(mode)) {
      // a half-finished build from the previous engineer
      topo = ios(topo, 'sw1', ['vlan 10', 'name STAFF', 'vlan 20', 'name GUEST', 'exit', 'interface g0/1', 'switchport mode trunk', 'switchport trunk allowed vlan 10,20', `interface ${hosts[3].port}`, 'switchport mode access', 'switchport access vlan 20']);
    }

    const subOf = (tp: Topology, vlan: number) => byId(tp, 'r1')!.ifaces.find((i) => i.parent === G0 && i.vlan === vlan && i.ip);
    const segOf = (vlan: number) => SEG.find((s) => s.vlan === vlan)!;
    const tasks: Task[] = [
      { id: 'vlans', text: 'SW1 has VLAN 10 STAFF, VLAN 20 GUEST and VLAN 30 SERVERS.', explain: 'Named VLANs make the design self-documenting.', check: ({ topo }) => {
          const s = byId(topo, 'sw1')!;
          const miss = SEG.filter((g) => !s.vlans.some((v) => v.id === g.vlan && v.name.toUpperCase() === g.name));
          return miss.length ? { pass: false, detail: `Missing or misnamed: ${miss.map((m) => `VLAN ${m.vlan} ${m.name}`).join(', ')}.` } : { pass: true, detail: 'VLANs created and named.' };
        } },
      { id: 'ports', text: 'Each host is on an access port in its VLAN, and G0/1 to R1 is a trunk carrying all three VLANs.', explain: 'Access ports for end devices; the trunk carries tagged frames to the router.', check: ({ topo }) => {
          const s = byId(topo, 'sw1')!;
          for (const h of hosts) {
            const p = getIface(s, h.port)!;
            if ((p.mode ?? 'access') !== 'access' || (p.accessVlan ?? 1) !== h.vlan) return { pass: false, detail: `${h.name} (${h.port}) is not an access port in VLAN ${h.vlan}.` };
          }
          const tr = getIface(s, G1)!;
          if (tr.mode !== 'trunk') return { pass: false, detail: 'G0/1 is not a trunk.' };
          const al = tr.allowedVlans ?? 'all';
          if (al !== 'all' && !SEG.every((g) => al.includes(g.vlan))) return { pass: false, detail: `The trunk does not carry all of VLANs 10, 20, 30 (allowed: ${al.join(',')}).` };
          return { pass: true, detail: 'Ports and trunk correct.' };
        } },
      { id: 'plan', text: `R1 has a sub-interface per VLAN on G0/0, each subnet inside ${block}/16 and big enough: STAFF ≥ 100 hosts, GUEST ≥ 200 hosts, SERVERS ≥ 20 hosts.`, challengeText: `Addressing plan inside ${block}/16 sized for STAFF 100, GUEST 200, SERVERS 20 hosts, one routed sub-interface per VLAN.`, explain: 'Usable hosts = 2^(32 − prefix) − 2.', check: ({ topo }) => {
          for (const g of SEG) {
            const i = subOf(topo, g.vlan);
            if (!i) return { pass: false, detail: `No addressed sub-interface with encapsulation dot1Q ${g.vlan} on G0/0.` };
            if (!inSubnet(i.ip!, block, 16) || i.prefix! < 16) return { pass: false, detail: `${i.name} (${i.ip}/${i.prefix}) is outside ${block}/16.` };
            const usable = 2 ** (32 - i.prefix!) - 2;
            if (usable < g.need) return { pass: false, detail: `${g.name}: /${i.prefix} gives ${usable} usable addresses – ${g.need} are needed.` };
          }
          return { pass: true, detail: 'Subnets sized and allocated correctly.' };
        } },
      { id: 'hosts', text: 'Every host has an address in its VLAN\'s subnet and uses that sub-interface as its gateway.', explain: 'Gateway = the router\'s address in the same subnet.', check: ({ topo }) => {
          for (const h of hosts) {
            const d = byId(topo, h.id)!;
            const i = subOf(topo, h.vlan);
            const a = d.ifaces[0];
            if (!i) return { pass: false, detail: `No gateway exists yet for VLAN ${h.vlan}.` };
            if (!a.ip || !inSubnet(a.ip, networkAddr(i.ip!, i.prefix!), i.prefix!) || a.prefix !== i.prefix) return { pass: false, detail: `${h.name} is not addressed in ${networkAddr(i.ip!, i.prefix!)}/${i.prefix}.` };
            if (d.gateway !== i.ip) return { pass: false, detail: `${h.name} gateway is ${d.gateway ?? '(none)'} – should be ${i.ip}.` };
          }
          return { pass: true, detail: 'All hosts addressed.' };
        } },
      { id: 'f-web', text: 'Flow: STAFF → FILE-SRV web (TCP 80) is allowed.', explain: 'Business need.', check: ({ topo }) => {
          const fs = byId(topo, 'fs')!.ifaces[0].ip;
          if (!fs) return { pass: false, detail: 'FILE-SRV has no address.' };
          const a = svc(topo, 's1', fs, 'tcp', 80, true, 'FILE-SRV:80');
          return a.pass ? svc(topo, 's2', fs, 'tcp', 80, true, 'FILE-SRV:80') : a;
        } },
      { id: 'f-ssh', text: 'Flow: STAFF → FILE-SRV SSH (TCP 22) is blocked – only web is allowed to servers.', explain: 'Least privilege: allow only the ports needed.', check: ({ topo }) => {
          const fs = byId(topo, 'fs')!.ifaces[0].ip;
          if (!fs || !svc(topo, 's1', fs, 'tcp', 80, true, '').pass) return { pass: false, detail: 'Build the allowed web flow first.' };
          return svc(topo, 's1', fs, 'tcp', 22, false, 'FILE-SRV:22');
        } },
      { id: 'f-guest', text: 'Flow: GUEST → STAFF and GUEST → SERVERS are blocked; STAFF → GUEST is blocked too.', explain: 'Guests are untrusted; staff have no business with guest devices.', check: ({ topo }) => {
          const fs = byId(topo, 'fs')!.ifaces[0].ip;
          if (!fs || !byId(topo, 'g1')!.ifaces[0].ip) return { pass: false, detail: 'Hosts are not addressed yet.' };
          for (const r of [svc(topo, 'g1', fs, 'tcp', 80, false, 'FILE-SRV:80 from GUEST-1'), notReach(topo, 'g1', 's1', 'guests must not reach staff'), notReach(topo, 's2', 'g1', 'staff must not reach guests')]) if (!r.pass) return r;
          return { pass: true, detail: 'Guest isolation enforced.' };
        } },
      { id: 'f-inet', text: 'Flow: STAFF and GUEST both reach INET-WEB (198.51.100.10, TCP 80).', explain: 'Isolation must not break internet access – the general permit comes last.', check: ({ topo }) => {
          for (const h of ['s1', 'g1']) {
            const r = svc(topo, h, '198.51.100.10', 'tcp', 80, true, 'INET-WEB:80');
            if (!r.pass) return r;
          }
          return { pass: true, detail: 'Internet access works for both.' };
        } },
      { id: 'q1', text: 'Answer: where should an extended ACL usually be placed?', explain: 'Close to the source – unwanted traffic never crosses the network.', check: ({ answers }) => pickAnswer(answers, 'q1', 'As close to the source as possible') },
      { id: 'q2', text: 'Answer: the smallest prefix that fits 200 hosts.', explain: '/25 = 126 usable, /24 = 254 usable.', check: ({ answers }) => pickAnswer(answers, 'q2', '/24') },
    ];
    const plan = { 10: { net: `10.${X}.10.0`, p: 24 }, 20: { net: `10.${X}.20.0`, p: 24 }, 30: { net: `10.${X}.30.0`, p: 27 } } as Record<number, { net: string; p: number }>;
    const gw = (v: number) => plan[v].net.replace(/\.0$/, '.1');
    const hostIp = (v: number, k: number) => plan[v].net.replace(/\.0$/, `.${10 + k}`);
    const swLines = ['vlan 10', 'name STAFF', 'vlan 20', 'name GUEST', 'vlan 30', 'name SERVERS', 'exit', ...hosts.flatMap((h) => [`interface ${h.port}`, 'switchport mode access', `switchport access vlan ${h.vlan}`]), 'interface g0/1', 'switchport mode trunk', 'switchport trunk allowed vlan 10,20,30'];
    const rLines = [
      ...SEG.flatMap((g) => [`interface g0/0.${g.vlan}`, `encapsulation dot1Q ${g.vlan}`, `ip address ${gw(g.vlan)} ${prefixToMask(plan[g.vlan].p)}`]),
      'interface g0/0', 'no shutdown', 'exit',
      'ip access-list extended STAFF-IN', `permit tcp ${plan[10].net} 0.0.0.255 ${plan[30].net} ${wild(27)} eq 80`, `deny ip any ${plan[30].net} ${wild(27)}`, `deny ip any ${plan[20].net} 0.0.0.255`, 'permit ip any any', 'exit',
      'ip access-list extended GUEST-IN', `deny ip any ${plan[10].net} 0.0.0.255`, `deny ip any ${plan[30].net} ${wild(27)}`, 'permit ip any any', 'exit',
      'interface g0/0.10', 'ip access-group STAFF-IN in', 'interface g0/0.20', 'ip access-group GUEST-IN in',
    ];
    const hostLines = (h: (typeof hosts)[number], k: number) => {
      const ip = hostIp(h.vlan, k);
      const p = plan[h.vlan].p;
      return h.os === 'windows' ? [`netsh interface ip set address name="Ethernet0" static ${ip} ${prefixToMask(p)} ${gw(h.vlan)}`] : [`sudo ip addr add ${ip}/${p} dev eth0`, `sudo ip route add default via ${gw(h.vlan)}`];
    };
    return {
      seed,
      brief: `Design and build a segmented network for a small office using the site block ${block}/16. Groups: STAFF (VLAN 10, up to 100 hosts), GUEST Wi-Fi (VLAN 20, up to 200 hosts), SERVERS (VLAN 30, up to 20 hosts). R1 routes between VLANs on a trunk (G0/0) and connects to the internet on G0/1. Required flows: STAFF → FILE-SRV web only; GUEST isolated from STAFF and SERVERS; STAFF and GUEST may use the internet. You choose the subnets.${hard(mode) ? ' The previous engineer left a half-finished switch configuration.' : ''}`,
      summary: block,
      topology: topo,
      tasks,
      answers: [
        { id: 'q1', label: 'Extended ACL placement', options: ['As close to the source as possible', 'As close to the destination as possible', 'Always on the internet interface', 'Outbound on every interface'] },
        { id: 'q2', label: 'Smallest prefix for 200 hosts', options: ['/23', '/24', '/25', '/26'] },
      ],
      examMinutes: 45,
      guided: [
        { title: 'Plan', body: `Write the plan first: STAFF ${plan[10].net}/24 (254 usable), GUEST ${plan[20].net}/24, SERVERS ${plan[30].net}/27 (30 usable). Gateways .1.` },
        { title: 'VLANs and ports', device: 'SW1', cmd: 'vlan 10', body: 'name STAFF; repeat for 20 GUEST and 30 SERVERS. Then each host port: switchport mode access / switchport access vlan N.' },
        { title: 'Trunk', device: 'SW1', cmd: 'interface g0/1', body: 'switchport mode trunk / switchport trunk allowed vlan 10,20,30.' },
        { title: 'Router-on-a-stick', device: 'R1', cmd: 'interface g0/0.10', body: `encapsulation dot1Q 10 / ip address ${gw(10)} 255.255.255.0 – then .20 and .30 (/27 = 255.255.255.224). no shutdown on g0/0.` },
        { title: 'Address hosts', device: 'STAFF-1', cmd: `sudo ip addr add ${hostIp(10, 0)}/24 dev eth0`, body: `and sudo ip route add default via ${gw(10)}. Same idea for every host.` },
        { title: 'Flow matrix as ACLs', device: 'R1', cmd: 'ip access-list extended GUEST-IN', body: 'Deny guest → staff and guest → servers, then permit ip any any. STAFF-IN: permit web to the server subnet, deny other server traffic and staff → guest, then permit ip any any. Apply both inbound on their sub-interfaces.' },
        { title: 'Test the matrix', device: 'STAFF-1', cmd: `curl http://${hostIp(30, 3)}`, body: 'Then nc -zv <server> 22 (blocked), ping GUEST-1 (blocked), curl http://198.51.100.10 (allowed).' },
      ],
      hints: [
        'Size the subnets, build layer 2 (VLANs, access ports, trunk), then layer 3 (sub-interfaces, host addresses), then policy (ACLs).',
        'show vlan brief / show interfaces trunk on SW1, show ip interface brief on R1, then test each flow with curl / nc / ping.',
        `${hard(mode) ? 'Check the existing VLANs, trunk allowed list and server port first. ' : ''}ACLs go inbound on the STAFF and GUEST sub-interfaces.`,
        'vlan N / name X / switchport access vlan N / switchport trunk allowed vlan 10,20,30 / interface g0/0.N / encapsulation dot1Q N / ip access-list extended … / ip access-group NAME in',
        `SW1: ${swLines.join(' / ')}\nR1: ${rLines.join(' / ')}\nHosts: STAFF ${hostIp(10, 0)}, ${hostIp(10, 1)}; GUEST ${hostIp(20, 2)}; FILE-SRV ${hostIp(30, 3)} – gateways .1\nAnswers: close to the source; /24.`,
      ],
      solution: `Example design (any equivalent design passes):\nSTAFF VLAN 10 ${plan[10].net}/24, GUEST VLAN 20 ${plan[20].net}/24, SERVERS VLAN 30 ${plan[30].net}/27.\nSW1:\n ${swLines.join('\n ')}\nR1:\n ${rLines.join('\n ')}\nHosts get .10–.13 in their subnet with gateway .1.\nExtended ACLs go close to the source; 200 hosts need a /24.`,
      solve(tp) {
        tp = ios(tp, 'sw1', swLines);
        tp = ios(tp, 'r1', rLines);
        hosts.forEach((h, k) => (tp = runOn(tp, h.id, hostLines(h, k))));
        return { topo: tp, answers: { q1: 'As close to the source as possible', q2: '/24' }, events: [] };
      },
    };
  },
};

// ------------------------------------------------------------------ ADV-015
type CapFault = 'trunk' | 'ospf' | 'hsrp' | 'relay' | 'acl' | 'pool';
const CAP_LABEL: Record<CapFault, string> = {
  trunk: 'Trunk/EtherChannel does not carry the user VLAN',
  ospf: 'OSPF adjacency missing (passive transit interface)',
  hsrp: 'HSRP group mismatch',
  relay: 'Wrong DHCP relay (helper) address',
  acl: 'ACL blocks the required web traffic',
  pool: 'DHCP pool hands out the wrong default gateway',
};

export const ADV015: FunctionalLab = {
  meta: labById('ADV-015')!,
  canonicalSeed: 115015,
  concept: `Capstone: a small redundant enterprise.
  PCs (DHCP) → SW2 ═(LACP EtherChannel trunk)═ SW1 → R1 / R2 (HSRP group 10, virtual gateway .1) → OSPF area 0 → R3 → APP-SRV
  R3 is also the DHCP server for the user VLAN; R1 and R2 relay with ip helper-address. R3 filters traffic to the server subnet with an outbound ACL.

Troubleshoot it like an engineer:
1. Start at the user: does the PC have a lease? (ip addr / ipconfig) – if not, think layer 2 path, relay, pool.
2. Layer 2: show etherchannel summary, show interfaces trunk, show vlan brief.
3. Gateway: show standby brief on both routers – one active, one standby, same group and VIP.
4. Routing: show ip ospf neighbor / show ip route on every router.
5. Policy: show access-lists (hit counters!) on R3.
6. After a DHCP fix, renew the lease (sudo dhclient eth0 / ipconfig /renew).
7. Prove redundancy: the validator fails R1's user-side link and re-tests.
Several independent faults are present – fixing one may reveal the next.`,
  takeaways: ['Work bottom-up and verify each layer before moving on.', 'A DHCP fix only helps after the client renews its lease.', 'Redundancy must be tested, not assumed.'],
  related: ['ADV-002', 'ADV-010', 'ADV-014'],
  generate(seed, mode) {
    const rng = createRng(seed);
    const [u, s, t13, t23] = nets(rng, 4);
    let t: Topology = { devices: [], links: [] };
    mk(t, 'switch', 'SW2', 200, 340, rng, 'sw2');
    mk(t, 'switch', 'SW1', 200, 200, rng, 'sw1');
    const R = [mk(t, 'router', 'R1', 380, 120, rng, 'r1'), mk(t, 'router', 'R2', 380, 290, rng, 'r2'), mk(t, 'router', 'R3', 600, 200, rng, 'r3')];
    const p1 = mk(t, 'pc', 'PC-1', 80, 440, rng, 'p1', 'linux');
    const p2 = mk(t, 'pc', 'PC-2', 320, 440, rng, 'p2', 'windows');
    const srv = mk(t, 'server', 'APP-SRV', 800, 200, rng, 'srv', 'linux');
    srv.services = [{ name: 'nginx', proto: 'tcp', port: 80, running: true }];
    link(t, 'p1', 'eth0', 'sw2', fa(1));
    link(t, 'p2', p2.ifaces[0].name, 'sw2', fa(2));
    link(t, 'sw2', fa(7), 'sw1', fa(7));
    link(t, 'sw2', fa(8), 'sw1', fa(8));
    link(t, 'r1', G0, 'sw1', fa(1));
    link(t, 'r2', G0, 'sw1', fa(2));
    link(t, 'r1', G1, 'r3', G1);
    link(t, 'r2', G1, 'r3', G2);
    link(t, 'r3', G0, 'srv', 'eth0');
    rIf(R[0], G0, `${u}.2`, 24);
    rIf(R[1], G0, `${u}.3`, 24);
    rIf(R[0], G1, `${t13}.1`, 30);
    rIf(R[2], G1, `${t13}.2`, 30);
    rIf(R[1], G1, `${t23}.1`, 30);
    rIf(R[2], G2, `${t23}.2`, 30);
    rIf(R[2], G0, `${s}.1`, 24);
    setIp(srv, `${s}.80`, 24, `${s}.1`);
    for (const p of [p1, p2]) p.ifaces[0].dhcp = true;

    const all: CapFault[] = ['trunk', 'ospf', 'hsrp', 'relay', 'acl', 'pool'];
    const n = { guided: 2, practice: 3, challenge: 4, exam: 5 }[mode];
    const faults = rng.shuffle(all).slice(0, n).sort((a, b) => all.indexOf(a) - all.indexOf(b));
    const f = (x: CapFault) => faults.includes(x);
    const L = {
      sw: (id: string, bad: boolean) => [
        'vlan 10', 'name USERS', 'exit',
        ...[fa(1), fa(2)].flatMap((p) => [`interface ${p}`, 'switchport mode access', 'switchport access vlan 10']),
        `interface ${fa(7)}`, 'channel-group 1 mode active', `interface ${fa(8)}`, 'channel-group 1 mode active',
        'interface port-channel 1', 'switchport mode trunk', `switchport trunk allowed vlan ${bad ? '1,20' : '1,10'}`,
      ],
      hsrp: (r: number, bad: boolean) => ['interface g0/0', `standby ${bad && r === 1 ? 11 : 10} ip ${u}.1`, ...(r === 0 ? ['standby 10 priority 110', 'standby 10 track g0/1 20'] : []), `standby ${bad && r === 1 ? 11 : 10} preempt`],
      relay: (bad: boolean) => ['interface g0/0', `ip helper-address ${bad ? `${s}.99` : `${s}.1`}`],
      ospf: (r: number, bad: boolean) => ['router ospf 1', `network ${u}.0 0.0.0.255 area 0`, `network ${r === 0 ? t13 : t23}.0 0.0.0.3 area 0`, 'passive-interface g0/0', ...(bad && r === 0 ? ['passive-interface g0/1'] : []), 'exit'],
      r3: (badAcl: boolean, badPool: boolean) => [
        'router ospf 1', `network ${t13}.0 0.0.0.3 area 0`, `network ${t23}.0 0.0.0.3 area 0`, `network ${s}.0 0.0.0.255 area 0`, 'passive-interface g0/0', 'exit',
        `ip dhcp excluded-address ${u}.1 ${u}.9`, 'ip dhcp pool USERS', `network ${u}.0 255.255.255.0`, `default-router ${badPool ? `${u}.2` : `${u}.1`}`, 'exit',
        'ip access-list extended TO-SERVERS', `permit tcp ${u}.0 0.0.0.255 host ${s}.80 eq ${badAcl ? 8080 : 80}`, `permit icmp ${u}.0 0.0.0.255 ${s}.0 0.0.0.255`, 'exit',
        'interface g0/0', 'ip access-group TO-SERVERS out',
      ],
    };
    t = ios(t, 'sw1', L.sw('sw1', f('trunk')));
    t = ios(t, 'sw2', L.sw('sw2', false));
    t = ios(t, 'r3', L.r3(f('acl'), f('pool')));
    for (const k of [0, 1]) t = ios(t, R[k].id, [...L.hsrp(k, f('hsrp')), ...L.relay(f('relay')), 'exit', ...L.ospf(k, f('ospf'))]);
    // the users tried to get an address this morning
    t = runOn(t, 'p1', ['sudo dhclient eth0']);
    t = runOn(t, 'p2', ['ipconfig /renew']);

    const pcs = ['p1', 'p2'];
    const leaseOk = (topo: Topology, id: string): CheckResult => {
      const d = byId(topo, id)!;
      const i = d.ifaces[0];
      if (!i.dhcp || !i.ip || !inSubnet(i.ip, `${u}.0`, 24) || !byId(topo, 'r3')!.dhcp?.leases.some((l) => l.mac === i.mac && l.ip === i.ip)) return { pass: false, detail: `${d.hostname} has no valid DHCP lease in ${u}.0/24 (${i.ip ?? 'no address'}).` };
      return { pass: true, detail: '' };
    };
    const webOk = (topo: Topology): CheckResult => {
      for (const p of pcs) {
        const l = leaseOk(topo, p);
        if (!l.pass) return l;
        const r = svc(topo, p, `${s}.80`, 'tcp', 80, true, 'APP-SRV:80');
        if (!r.pass) return r;
      }
      return { pass: true, detail: 'Both PCs browse APP-SRV.' };
    };
    const tasks: Task[] = [
      { id: 'lease', text: 'PC-1 and PC-2 hold DHCP leases from R3 in the user subnet.', explain: 'The DHCP path needs layer 2 to the gateways, a correct relay address and a route back from R3.', check: ({ topo }) => {
          for (const p of pcs) {
            const r = leaseOk(topo, p);
            if (!r.pass) return r;
          }
          return { pass: true, detail: 'Both PCs have leases.' };
        } },
      { id: 'gw', text: `The PCs' default gateway is the HSRP virtual IP ${u}.1.`, explain: 'The pool must hand out the VIP, not a physical router address.', check: ({ topo }) => {
          const bad = pcs.filter((p) => byId(topo, p)!.gateway !== `${u}.1`);
          return bad.length ? { pass: false, detail: `${bad.map((p) => `${byId(topo, p)!.hostname} → ${byId(topo, p)!.gateway ?? 'none'}`).join(', ')}.` } : { pass: true, detail: 'Gateways use the VIP.' };
        } },
      { id: 'hsrp', text: 'R1 is HSRP active and R2 standby for group 10 on the user VLAN.', explain: 'Both routers must be in the same group with the same VIP.', check: ({ topo }) => {
          const g = (r: string) => getIface(byId(topo, r)!, G0)!.standby;
          if (g('r1')?.group !== 10 || g('r2')?.group !== 10 || g('r1')?.ip !== `${u}.1` || g('r2')?.ip !== `${u}.1`) return { pass: false, detail: `Group/VIP differ: R1 ${g('r1')?.group}/${g('r1')?.ip}, R2 ${g('r2')?.group}/${g('r2')?.ip}.` };
          return hsrpActive(topo, 'r1', G0)?.dev === 'r1' ? { pass: true, detail: 'R1 active, R2 standby.' } : { pass: false, detail: 'R1 is not the active router.' };
        } },
      { id: 'ospf', text: 'R3 has OSPF adjacencies with both R1 and R2.', explain: 'Both paths must be in OSPF for redundancy.', check: ({ topo }) => {
          const nb = ospfState(topo).neighbors.r3 ?? [];
          return nb.length === 2 ? { pass: true, detail: 'R3: 2 neighbours FULL.' } : { pass: false, detail: `R3 has ${nb.length} OSPF neighbour(s).` };
        } },
      { id: 'web', text: 'Both PCs can open http://APP-SRV (TCP 80).', explain: 'The business service.', check: ({ topo }) => webOk(topo) },
      { id: 'fail', text: 'If R1 G0/0 fails, both PCs still reach APP-SRV through R2 (tested automatically).', explain: 'HSRP failover plus an OSPF path via R2.', check: ({ topo }) => {
          const c = clone(topo);
          getIface(byId(c, 'r1')!, G0)!.adminUp = false;
          hsrpSync(c);
          const r = webOk(c);
          return r.pass ? { pass: true, detail: 'Failover works.' } : { pass: false, detail: `With R1 G0/0 down: ${r.detail}` };
        } },
      { id: 'causes', text: `Record the ${faults.length} root causes you fixed.`, explain: 'Documenting what was wrong is part of the job.', check: ({ answers }) => causesCheck(answers, faults.length, faults.map((x) => CAP_LABEL[x])) },
      { id: 'q', text: 'Answer: after fixing a DHCP problem, what must the client do before the fix is visible?', explain: 'The old (or missing) lease stays until the client asks again.', check: ({ answers }) => pickAnswer(answers, 'q', 'Renew its lease (dhclient / ipconfig /renew)') },
    ];
    return {
      seed,
      brief: `Monday morning: users on the user VLAN (${u}.0/24, VLAN 10) report no network, or no access to the web application on APP-SRV (${s}.80). Design: PCs get addresses from the DHCP pool on R3 via relay on R1/R2, gateway is the HSRP VIP ${u}.1 (R1 active), SW1–SW2 is a two-port LACP EtherChannel trunk, OSPF area 0 joins R1, R2 and R3, and R3 only allows users to reach APP-SRV on TCP 80 (and ping). Several independent faults exist. Restore service and redundancy, then document the causes.`,
      summary: faults.join('+'),
      topology: t,
      tasks,
      answers: [
        ...faults.map((_, i) => ({ id: `cause${i}`, label: `Root cause ${i + 1}`, options: all.map((x) => CAP_LABEL[x]) })),
        { id: 'q', label: 'After a DHCP fix', options: ['Nothing – it is automatic', 'Renew its lease (dhclient / ipconfig /renew)', 'Reboot the DHCP server', 'Clear the ARP cache'] },
      ],
      examMinutes: 60,
      guided: [
        { title: 'Start at the user', device: 'PC-1', cmd: 'ip addr', body: 'No address or 169.254.x.x means DHCP failed – look at layer 2 and the relay first.' },
        { title: 'Layer 2', device: 'SW1', cmd: 'show etherchannel summary', body: 'Then show interfaces trunk: is VLAN 10 allowed and forwarding on Po1?' },
        { title: 'Gateways', device: 'R1', cmd: 'show standby brief', body: 'Compare with R2: same group, same VIP, one Active, one Standby.' },
        { title: 'Routing', device: 'R3', cmd: 'show ip ospf neighbor', body: 'Two neighbours expected. If one is missing: show ip protocols on R1/R2 (passive interfaces?).' },
        { title: 'DHCP', device: 'R1', cmd: 'show running-config', body: `ip helper-address must point at R3 (${s}.1). On R3: show running-config – check the pool's default-router.` },
        { title: 'Policy', device: 'R3', cmd: 'show access-lists', body: 'Do the permit lines match TCP 80 to the server? Watch the hit counters while you test.' },
        { title: 'Renew and prove', device: 'PC-1', cmd: 'sudo dhclient eth0', body: `PC-2: ipconfig /renew. Then curl http://${s}.80 from both, and shut R1 g0/0 to test failover (no shut afterwards).` },
      ],
      hints: [
        'Several independent faults: trace the user\'s path layer by layer – layer 2, DHCP, gateway, routing, policy.',
        'show etherchannel summary / show interfaces trunk / show standby brief / show ip ospf neighbor / show access-lists / show running-config',
        `Faults are in: ${[...new Set(faults.map((x) => ({ trunk: 'SW1', ospf: 'R1', hsrp: 'R2', relay: 'R1 and R2', acl: 'R3', pool: 'R3' })[x]))].join(', ')}.`,
        faults.map((x) => ({ trunk: 'SW1 Po1: switchport trunk allowed vlan 1,10', ospf: 'R1: router ospf 1 → no passive-interface g0/1', hsrp: 'R2 g0/0: no standby 11 → standby 10 ip … / standby 10 preempt', relay: 'R1/R2 g0/0: no ip helper-address <wrong> → ip helper-address R3', acl: 'R3: rebuild TO-SERVERS with eq 80', pool: 'R3: ip dhcp pool USERS → default-router VIP' })[x]).join('\n') + '\nThen renew both leases.',
        faults.map((x) => ({ trunk: `SW1: interface port-channel 1 → switchport trunk allowed vlan 1,10`, ospf: 'R1: router ospf 1 → no passive-interface g0/1', hsrp: `R2: interface g0/0 → no standby 11 → standby 10 ip ${u}.1 → standby 10 preempt`, relay: `R1 and R2: interface g0/0 → no ip helper-address ${s}.99 → ip helper-address ${s}.1`, acl: `R3: no ip access-list extended TO-SERVERS → ip access-list extended TO-SERVERS → permit tcp ${u}.0 0.0.0.255 host ${s}.80 eq 80 → permit icmp ${u}.0 0.0.0.255 ${s}.0 0.0.0.255`, pool: `R3: ip dhcp pool USERS → default-router ${u}.1` })[x]).join('\n') + '\nPC-1: sudo dhclient eth0 · PC-2: ipconfig /renew\nCauses: ' + faults.map((x) => CAP_LABEL[x]).join('; '),
      ],
      solution: `Injected faults: ${faults.map((x) => CAP_LABEL[x]).join('; ')}.\nCorrect design:\nSW1/SW2: ${L.sw('sw1', false).join(' / ')}\nR1: ${[...L.hsrp(0, false), ...L.relay(false), 'exit', ...L.ospf(0, false)].join(' / ')}\nR2: ${[...L.hsrp(1, false), ...L.relay(false), 'exit', ...L.ospf(1, false)].join(' / ')}\nR3: ${L.r3(false, false).join(' / ')}\nThen renew both DHCP leases.`,
      solve(tp) {
        if (f('trunk')) tp = ios(tp, 'sw1', ['interface port-channel 1', 'switchport trunk allowed vlan 1,10']);
        if (f('ospf')) tp = ios(tp, 'r1', ['router ospf 1', 'no passive-interface g0/1']);
        if (f('hsrp')) tp = ios(tp, 'r2', ['interface g0/0', 'no standby 11', `standby 10 ip ${u}.1`, 'standby 10 preempt']);
        if (f('relay')) for (const r of ['r1', 'r2']) tp = ios(tp, r, ['interface g0/0', `no ip helper-address ${s}.99`, `ip helper-address ${s}.1`]);
        if (f('acl')) tp = ios(tp, 'r3', ['no ip access-list extended TO-SERVERS', 'ip access-list extended TO-SERVERS', `permit tcp ${u}.0 0.0.0.255 host ${s}.80 eq 80`, `permit icmp ${u}.0 0.0.0.255 ${s}.0 0.0.0.255`]);
        if (f('pool')) tp = ios(tp, 'r3', ['ip dhcp pool USERS', `default-router ${u}.1`]);
        tp = runOn(tp, 'p1', ['sudo dhclient eth0']);
        tp = runOn(tp, 'p2', ['ipconfig /renew']);
        return { topo: tp, answers: { ...Object.fromEntries(faults.map((x, i) => [`cause${i}`, CAP_LABEL[x]])), q: 'Renew its lease (dhclient / ipconfig /renew)' }, events: [] };
      },
    };
  },
};

