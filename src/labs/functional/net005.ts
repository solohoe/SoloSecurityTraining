import { broadcastAddr, intToIp, ipToInt, isHostAddress, prefixToMask, usableHosts, maskToPrefix, isValidIp, parseCidr } from '../../engine/ip';
import { connect, createDevice } from '../../engine/network';
import { createRng } from '../../engine/rng';
import type { Topology } from '../../engine/types';
import { labById } from '../catalog';
import type { FunctionalLab, LearningMode, Scenario, Task } from '../types';
import { byId, hostAddr, inNet, pickPrivate24, reachCheck, runOn, setAddrCmds } from './common';

const ORD = ['1st', '2nd', '3rd', '4th', '5th', '6th', '7th', '8th', '9th', '10th', '11th', '12th', '13th', '14th', '15th', '16th'];

export const NET005: FunctionalLab = {
  meta: labById('NET-005')!,
  canonicalSeed: 5005,
  concept: `CIDR (/n) says how many leading bits are the network portion. Borrowing bits from the host portion splits a block into equal subnets:

  /24 → 2 × /25 → 4 × /26 → 8 × /27 → 16 × /28

Block size (the "magic number") = 2^(32 − prefix): /26 = 64, /27 = 32, /28 = 16. Subnets start at multiples of the block size in the interesting octet.
For each subnet:
• Network address – first address (all host bits 0)
• Broadcast – last address (all host bits 1)
• Usable hosts – 2^(host bits) − 2
Example: 192.168.10.0/24 split into /26 → 3rd subnet is 192.168.10.128/26, broadcast .191, hosts .129–.190 (62 usable).`,
  takeaways: [
    'Block size = 256 − (mask value in the interesting octet).',
    'Network and broadcast addresses are never assigned to hosts.',
    'Hosts in different subnets cannot talk directly even on the same switch – they need a router.',
  ],
  related: ['NET-002', 'NET-006', 'ADV-003'],
  generate(seed: number, mode: LearningMode): Scenario {
    const rng = createRng(seed);
    const block = pickPrivate24(rng);
    const newPrefix = seed === 5005 ? 26 : mode === 'challenge' || mode === 'exam' ? rng.pick([27, 28]) : rng.pick([26, 27]);
    const count = 2 ** (newPrefix - 24);
    const size = 2 ** (32 - newPrefix);
    const [ia, ib, ik] = (() => {
      const idx = rng.shuffle(Array.from({ length: count }, (_, i) => i));
      return [idx[0], idx[1], rng.int(0, count - 1)];
    })();
    const subnet = (i: number) => intToIp(ipToInt(block) + i * size);
    const netA = subnet(ia);
    const netB = subnet(ib);
    const netK = subnet(ik);
    const mask = prefixToMask(newPrefix);
    const topo: Topology = { devices: [], links: [] };
    const swA = createDevice('switch', 'SW-LAB', 220, 110, rng, 'swA');
    const swB = createDevice('switch', 'SW-OFFICE', 580, 110, rng, 'swB');
    topo.devices.push(swA, swB);
    const hosts = [
      { id: 'a1', name: 'LAB-1', sw: 'swA', port: 1, os: 'linux' as const, grp: 'A' },
      { id: 'a2', name: 'LAB-2', sw: 'swA', port: 2, os: 'windows' as const, grp: 'A' },
      { id: 'b1', name: 'OFF-1', sw: 'swB', port: 1, os: 'linux' as const, grp: 'B' },
      { id: 'b2', name: 'OFF-2', sw: 'swB', port: 2, os: 'linux' as const, grp: 'B' },
    ];
    hosts.forEach((h, i) => {
      const d = createDevice('pc', h.name, 120 + i * 180, 330, rng, h.id, h.os);
      topo.devices.push(d);
      connect(topo, { dev: h.id, iface: d.ifaces[0].name }, { dev: h.sw, iface: `FastEthernet0/${h.port}` });
    });

    const groupCheck = (ids: string[], net: string, label: string) => ({ topo }: { topo: Topology }) => {
      for (const id of ids) {
        const d = byId(topo, id)!;
        const a = hostAddr(d);
        if (!a) return { pass: false, detail: `${d.hostname} has no address.` };
        if (a.prefix !== newPrefix) return { pass: false, detail: `${d.hostname} uses /${a.prefix}; the design uses /${newPrefix} (${mask}).` };
        if (!inNet(a.ip, net, newPrefix)) return { pass: false, detail: `${d.hostname} (${a.ip}) is not inside ${label}.` };
        if (!isHostAddress(a.ip, newPrefix)) return { pass: false, detail: `${a.ip} is the ${a.ip === net ? 'network' : 'broadcast'} address of ${label} and cannot be assigned.` };
      }
      return { pass: true, detail: `Hosts correctly addressed inside ${label}.` };
    };

    const norm = (s: string) => s.trim().replace(/^\//, '');
    const tasks: Task[] = [
      {
        id: 'grpA',
        text: `LAB-1 and LAB-2 use valid host addresses from the ${ORD[ia]} /${newPrefix} subnet of ${block}/24, with mask /${newPrefix}.`,
        explain: 'Find the subnet by multiplying the block size by (subnet number − 1); hosts are between network+1 and broadcast−1.',
        check: groupCheck(['a1', 'a2'], netA, `the ${ORD[ia]} subnet`),
      },
      {
        id: 'grpB',
        text: `OFF-1 and OFF-2 use valid host addresses from the ${ORD[ib]} /${newPrefix} subnet, with mask /${newPrefix}.`,
        explain: 'Same method – a different multiple of the block size.',
        check: groupCheck(['b1', 'b2'], netB, `the ${ORD[ib]} subnet`),
      },
      {
        id: 'reach',
        text: 'Hosts on each switch can reach their neighbour.',
        explain: 'Correct subnetting gives working local connectivity; mistakes in mask or range show up as failures.',
        check: ({ topo }) => {
          const r1 = reachCheck(topo, 'a1', 'a2');
          if (!r1.pass) return r1;
          return reachCheck(topo, 'b1', 'b2');
        },
      },
      {
        id: 'q-net',
        text: `Calculate the network address of the ${ORD[ik]} /${newPrefix} subnet.`,
        explain: `Network = block start + (n−1) × ${size}.`,
        check: ({ answers }) => (answers.net?.trim() === netK ? { pass: true, detail: 'Correct.' } : { pass: false, detail: 'Network address incorrect.' }),
      },
      {
        id: 'q-bc',
        text: `Calculate the broadcast address of that subnet.`,
        explain: 'Broadcast = next subnet\'s network address − 1.',
        check: ({ answers }) => (answers.bc?.trim() === broadcastAddr(netK, newPrefix) ? { pass: true, detail: 'Correct.' } : { pass: false, detail: 'Broadcast address incorrect.' }),
      },
      {
        id: 'q-mask',
        text: `Write the dotted-decimal mask for /${newPrefix}.`,
        explain: 'Each /n sets n leading bits to 1.',
        check: ({ answers }) => {
          const v = (answers.mask ?? '').trim();
          return v === mask ? { pass: true, detail: 'Correct.' } : { pass: false, detail: 'Mask incorrect.' };
        },
      },
      {
        id: 'q-hosts',
        text: `How many usable host addresses does each /${newPrefix} subnet provide?`,
        explain: 'Usable = 2^(host bits) − 2.',
        check: ({ answers }) => (Number(norm(answers.hosts ?? '')) === usableHosts(newPrefix) ? { pass: true, detail: 'Correct.' } : { pass: false, detail: 'Host count incorrect.' }),
      },
    ];

    const hostIp = (net: string, k: number) => intToIp(ipToInt(net) + k);
    return {
      seed,
      brief: `You've been given ${block}/24 for a new floor. Policy: divide it into ${count} equal /${newPrefix} subnets. The lab bench (SW-LAB) uses the ${ORD[ia]} subnet and the office (SW-OFFICE) uses the ${ORD[ib]} subnet. Address all four hosts (no gateways yet), and answer the planning questions.`,
      summary: `${block}/24 → /${newPrefix}, A=#${ia + 1}, B=#${ib + 1}`,
      topology: topo,
      examMinutes: 20,
      answers: [
        { id: 'net', label: `Network address of the ${ORD[ik]} subnet`, placeholder: 'a.b.c.d' },
        { id: 'bc', label: `Broadcast address of the ${ORD[ik]} subnet`, placeholder: 'a.b.c.d' },
        { id: 'mask', label: `Mask for /${newPrefix}`, placeholder: '255.255.255.x' },
        { id: 'hosts', label: 'Usable hosts per subnet', placeholder: 'number' },
      ],
      tasks,
      guided: [
        { title: 'Find the block size', body: `/${newPrefix} leaves ${32 - newPrefix} host bits → block size 2^${32 - newPrefix} = ${size}. Mask = ${mask}.` },
        { title: 'List the subnets', body: Array.from({ length: Math.min(count, 8) }, (_, i) => `${ORD[i]}: ${subnet(i)}/${newPrefix} (hosts ${hostIp(subnet(i), 1)}–${intToIp(ipToInt(subnet(i)) + size - 2)}, bc ${broadcastAddr(subnet(i), newPrefix)})`).join('\n') + (count > 8 ? '\n…' : '') },
        { title: 'Address LAB-1', device: 'LAB-1', cmd: `sudo ip addr add ${hostIp(netA, 1)}/${newPrefix} dev eth0`, body: `The ${ORD[ia]} subnet is ${netA}/${newPrefix}; the first usable host is ${hostIp(netA, 1)}.` },
        { title: 'Address LAB-2 (Windows)', device: 'LAB-2', cmd: `netsh interface ip set address name="Ethernet0" static ${hostIp(netA, 2)} ${mask}`, body: 'Same subnet, next host. No gateway is needed yet.' },
        { title: 'Address the office hosts', device: 'OFF-1', cmd: `sudo ip addr add ${hostIp(netB, 1)}/${newPrefix} dev eth0`, body: `Office subnet ${netB}/${newPrefix}. Do OFF-2 too, then ping between neighbours.` },
        { title: 'Answer the questions and validate', body: `${ORD[ik]} subnet = ${ik} × ${size} past the block start.` },
      ],
      hints: [
        'Borrowed bits create subnets; remaining host bits set the block size.',
        `How many host bits does /${newPrefix} leave? What does that make the block size?`,
        `Count in steps of the block size from ${block}. The ${ORD[ia]} subnet starts at block-start + ${ia} × block size.`,
        `Block size ${size}. ${ORD[ia]} subnet: ${netA}/${newPrefix}. sudo ip addr add <host>/${newPrefix} dev eth0`,
        `A: ${netA}/${newPrefix} (use ${hostIp(netA, 1)}, ${hostIp(netA, 2)}); B: ${netB}/${newPrefix} (use ${hostIp(netB, 1)}, ${hostIp(netB, 2)}). ${ORD[ik]}: net ${netK}, bc ${broadcastAddr(netK, newPrefix)}, mask ${mask}, ${usableHosts(newPrefix)} hosts.`,
      ],
      solution: `Block size ${size}, mask ${mask}, ${usableHosts(newPrefix)} usable hosts.\nLab subnet ${netA}/${newPrefix} → any hosts ${hostIp(netA, 1)}–${intToIp(ipToInt(netA) + size - 2)}.\nOffice subnet ${netB}/${newPrefix} → hosts ${hostIp(netB, 1)}–${intToIp(ipToInt(netB) + size - 2)}.\n${ORD[ik]} subnet: ${netK}, broadcast ${broadcastAddr(netK, newPrefix)}.`,
      solve(t) {
        const plan: [string, string][] = [['a1', hostIp(netA, 1)], ['a2', hostIp(netA, size - 2)], ['b1', hostIp(netB, 2)], ['b2', hostIp(netB, 3)]];
        for (const [id, ip] of plan) t = runOn(t, id, setAddrCmds(byId(t, id)!, ip, newPrefix, mask));
        return { topo: t, answers: { net: netK, bc: broadcastAddr(netK, newPrefix), mask, hosts: String(usableHosts(newPrefix)) }, events: [] };
      },
    };
  },
};

export { maskToPrefix, isValidIp, parseCidr };
