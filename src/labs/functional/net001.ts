import { prefixToMask, isHostAddress, networkAddr } from '../../engine/ip';
import { connect, createDevice, linkFor } from '../../engine/network';
import { createRng } from '../../engine/rng';
import type { Topology } from '../../engine/types';
import { labById } from '../catalog';
import type { FunctionalLab, LearningMode, Scenario, SessionEvent } from '../types';
import { base3, byId, hostAddr, inNet, pickPrivate24, reachCheck, runOn, setAddrCmds } from './common';

const NAMES = [['PC1', 'PC2'], ['WS-A', 'WS-B'], ['LAB-PC1', 'LAB-PC2'], ['ALPHA', 'BRAVO'], ['DESK-01', 'DESK-02']];

export const NET001: FunctionalLab = {
  meta: labById('NET-001')!,
  canonicalSeed: 1001,
  concept: `Two computers can exchange IP traffic directly when (1) there is a working physical link, (2) both interfaces are up, and (3) both have IPv4 addresses in the same subnet. A host decides whether a destination is "local" by comparing the destination with its own address using its subnet mask. If both hosts are in the same subnet they ARP for each other directly – no router is involved.

Modern NICs support Auto-MDIX, so a normal patch cable works host-to-host; in this simulator any cable works.`,
  takeaways: [
    'A cable alone is not enough – both hosts need addresses in the same subnet.',
    'Each host needs a unique address; the network and broadcast addresses cannot be assigned.',
    'ping tests both directions: the echo request and the echo reply must each be deliverable.',
  ],
  related: ['NET-002', 'NET-003', 'NET-005'],
  generate(seed: number, mode: LearningMode): Scenario {
    const rng = createRng(seed);
    const [na, nb] = rng.pick(NAMES);
    const net = pickPrivate24(rng);
    const b3 = base3(net);
    const osB = seed === 1001 ? 'linux' : rng.pick(['linux', 'windows'] as const);
    const topo: Topology = { devices: [], links: [] };
    const A = createDevice('pc', na, 180, 200, rng, 'hostA', 'linux');
    const B = createDevice('pc', nb, 520, 200, rng, 'hostB', osB);
    topo.devices.push(A, B);
    const ipA = `${b3}.${rng.int(2, 60)}`;
    const ipB = `${b3}.${rng.int(61, 200)}`;
    const ifA = A.ifaces[0].name;
    const ifB = B.ifaces[0].name;

    const tasks: Scenario['tasks'] = [
      {
        id: 'cable',
        text: `Cable ${na} ${ifA} to ${nb} ${ifB}.`,
        challengeText: `Physically connect the two workstations.`,
        explain: 'Layer 1 must exist before anything else works. Use the Connect tool in the topology toolbar.',
        check: ({ topo }) => {
          const l = linkFor(topo, 'hostA', ifA);
          const ok = !!l && (l.a.dev === 'hostB' || l.b.dev === 'hostB');
          return ok ? { pass: true, detail: 'The hosts are cabled together.' } : { pass: false, detail: `${na} ${ifA} is not cabled to ${nb}.` };
        },
      },
      {
        id: 'addr',
        text: `Give both hosts unique, valid IPv4 host addresses in the same subnet, inside ${net}/24.`,
        challengeText: `Address both hosts from ${net}/24 so they can communicate.`,
        explain: 'Hosts compare the destination with their own network (address AND mask). Different networks, or using the network/broadcast address, prevents direct delivery.',
        check: ({ topo }) => {
          const a = hostAddr(byId(topo, 'hostA'));
          const b = hostAddr(byId(topo, 'hostB'));
          if (!a || !b) return { pass: false, detail: `${!a ? na : nb} has no IPv4 address.` };
          if (!inNet(a.ip, net, 24) || !inNet(b.ip, net, 24)) return { pass: false, detail: `Both addresses must be inside ${net}/24 (found ${a.ip}, ${b.ip}).` };
          if (a.ip === b.ip) return { pass: false, detail: 'Both hosts have the same IP address – addresses must be unique.' };
          if (!isHostAddress(a.ip, a.prefix) || !isHostAddress(b.ip, b.prefix)) return { pass: false, detail: 'One address is a network or broadcast address for its mask.' };
          if (a.prefix < 24) return { pass: false, detail: `Use a mask of /24 or longer so the hosts stay inside the assigned ${net}/24 block (found /${a.prefix}).` };
          if (networkAddr(a.ip, a.prefix) !== networkAddr(b.ip, a.prefix) || networkAddr(a.ip, b.prefix) !== networkAddr(b.ip, b.prefix))
            return { pass: false, detail: `The hosts are not in the same subnet (${a.ip}/${a.prefix} vs ${b.ip}/${b.prefix}).` };
          return { pass: true, detail: `${a.ip}/${a.prefix} and ${b.ip}/${b.prefix} share a subnet.` };
        },
      },
      {
        id: 'reach',
        text: `${na} and ${nb} can reach each other (validated by the engine in both directions).`,
        explain: 'Connectivity requires a working path for the request and the reply.',
        check: ({ topo }) => reachCheck(topo, 'hostA', 'hostB'),
      },
      {
        id: 'verify',
        text: `Verify connectivity yourself: run a successful ping between the hosts from a terminal.`,
        explain: 'Always verify a change with a test rather than assuming it worked.',
        check: ({ topo, events }) => {
          const a = hostAddr(byId(topo, 'hostA'))?.ip;
          const b = hostAddr(byId(topo, 'hostB'))?.ip;
          const ok = events.some((e) => e.kind === 'ping' && e.ok && ((e.device === 'hostA' && e.dst === b) || (e.device === 'hostB' && e.dst === a)));
          return ok ? { pass: true, detail: 'A successful ping between the hosts was recorded.' } : { pass: false, detail: 'No successful ping between the two hosts has been run in this attempt.' };
        },
      },
    ];

    const cmdB = osB === 'windows' ? `netsh interface ip set address name="${ifB}" static ${ipB} 255.255.255.0` : `sudo ip addr add ${ipB}/24 dev ${ifB}`;
    return {
      seed,
      brief: `Two new workstations, ${na} (Linux) and ${nb} (${osB === 'windows' ? 'Windows' : 'Linux'}), need to share files directly. Connect them and give them addresses from ${net}/24.`,
      summary: `${net}/24, ${nb} ${osB}`,
      topology: topo,
      tasks,
      answers: [],
      examMinutes: 10,
      guided: [
        { title: 'Inspect the starting state', device: na, cmd: 'ip addr', body: 'Open the terminal for the first host. "ip addr" lists interfaces, MAC addresses and IPv4 addresses.', expect: `${ifA} shows NO-CARRIER/state DOWN and no "inet" line – no cable, no address.` },
        { title: 'Cable the hosts', body: `In the topology toolbar choose Connect, pick ${na} ${ifA} and ${nb} ${ifB}, then Create link. The link turns green when both ends are up.` },
        { title: `Address ${na}`, device: na, cmd: `sudo ip addr add ${ipA}/24 dev ${ifA}`, body: 'Assigns the address and prefix length (/24 = 255.255.255.0). sudo is needed because network changes require root.', expect: 'No output means success. Run "ip addr" to confirm the inet line.' },
        { title: `Address ${nb}`, device: nb, cmd: cmdB, body: osB === 'windows' ? 'On Windows, netsh sets a static address and mask. Use ipconfig to confirm.' : 'Same as the first host, using a different host address in the same /24.', expect: 'The second host now shows its address.' },
        { title: 'Test connectivity', device: na, cmd: `ping -c 4 ${ipB}`, body: 'ping sends ICMP echo requests. The first packet triggers an ARP broadcast to learn the MAC address of the peer.', expect: '4 received, 0% packet loss.' },
        { title: 'Validate', body: 'Press Validate. The engine checks the real state – cabling, addressing and reachability – not the commands you typed.' },
      ],
      hints: [
        'Think in layers: physical link first, then IP addressing, then testing.',
        'Is there a link between the hosts? Do both hosts show an inet address? Are they in the same network?',
        `Check each host with "ip addr" (Linux) or "ipconfig" (Windows) and look at the topology for the cable.`,
        `sudo ip addr add ${b3}.10/24 dev ${ifA}   then   ping ${b3}.<peer>`,
        `Cable ${na} ${ifA} ↔ ${nb} ${ifB}. Set ${na} = ${ipA}/24 and ${nb} = ${ipB}/24 (any unique host addresses in ${net}/24 work), then ping between them.`,
      ],
      solution: `1) Connect ${na} ${ifA} to ${nb} ${ifB}.\n2) ${na}: sudo ip addr add ${ipA}/24 dev ${ifA}\n3) ${nb}: ${cmdB}\n4) ${na}: ping ${ipB}\nAny two unique host addresses in the same subnet inside ${net}/24 are accepted.`,
      solve(t) {
        const events: SessionEvent[] = [];
        connect(t, { dev: 'hostA', iface: ifA }, { dev: 'hostB', iface: ifB });
        t = runOn(t, 'hostA', setAddrCmds(byId(t, 'hostA')!, ipA, 24, prefixToMask(24)));
        t = runOn(t, 'hostB', setAddrCmds(byId(t, 'hostB')!, ipB, 24, prefixToMask(24)));
        t = runOn(t, 'hostA', [`ping -c 2 ${ipB}`], events);
        return { topo: t, answers: {}, events };
      },
    };
  },
};
