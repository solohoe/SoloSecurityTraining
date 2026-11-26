import { connect, createDevice } from '../../engine/network';
import { createRng } from '../../engine/rng';
import type { Topology } from '../../engine/types';
import { labById } from '../catalog';
import type { FunctionalLab, LearningMode, Scenario, SessionEvent } from '../types';
import { base3, byId, normMac, pickPrivate24, runOn } from './common';

const POOL = ['PRINTER-2F', 'KIOSK-01', 'CAM-LOBBY', 'NAS-01', 'VOIP-114', 'BADGE-RDR', 'TV-CONF', 'LAPTOP-77'];

export const NET003: FunctionalLab = {
  meta: labById('NET-003')!,
  canonicalSeed: 3003,
  concept: `IP addresses are logical; Ethernet delivers frames using 48-bit MAC addresses. Before a host can send an IP packet to a neighbour on the same subnet it must learn that neighbour's MAC address with ARP:

1. "Who has 10.0.0.7? Tell 10.0.0.2" – broadcast to ff:ff:ff:ff:ff:ff.
2. The owner replies (unicast) with its MAC address.
3. Both sides cache the mapping in their ARP table.

The first 3 bytes of a MAC are the OUI, assigned to a vendor. Because ARP only works inside a broadcast domain, an ARP table only ever contains neighbours on directly connected subnets – for remote hosts you will see the gateway's MAC instead.`,
  takeaways: [
    'ARP maps IPv4 → MAC inside one broadcast domain only.',
    'An ARP entry appears after communication (e.g. ping) – an empty cache is normal on a quiet host.',
    'You can identify an unknown device by resolving its MAC and checking the OUI.',
  ],
  related: ['NET-001', 'NET-019', 'NET-004'],
  generate(seed: number, mode: LearningMode): Scenario {
    const rng = createRng(seed);
    const net = pickPrivate24(rng);
    const b3 = base3(net);
    const names = rng.shuffle(POOL).slice(0, 3);
    const topo: Topology = { devices: [], links: [] };
    const sw = createDevice('switch', 'SW-FLOOR2', 380, 110, rng, 'sw1');
    const admin = createDevice('pc', 'ADMIN-PC', 120, 330, rng, 'admin', 'linux');
    topo.devices.push(sw, admin);
    connect(topo, { dev: 'admin', iface: 'eth0' }, { dev: 'sw1', iface: 'FastEthernet0/1' });
    admin.ifaces[0].ip = `${b3}.10`;
    admin.ifaces[0].prefix = 24;
    const offs = rng.shuffle([21, 34, 47, 58, 63, 77, 88, 99, 120, 140]).slice(0, 3);
    names.forEach((n, i) => {
      const d = createDevice(i === 1 ? 'server' : 'pc', n, 300 + i * 170, 330, rng, `n${i}`, 'linux');
      d.ifaces[0].ip = `${b3}.${offs[i]}`;
      d.ifaces[0].prefix = 24;
      topo.devices.push(d);
      connect(topo, { dev: d.id, iface: 'eth0' }, { dev: 'sw1', iface: `FastEthernet0/${i + 2}` });
    });
    const mysteryIdx = rng.int(0, 2);
    const mystery = topo.devices.find((d) => d.id === `n${mysteryIdx}`)!;
    const mysteryIp = mystery.ifaces[0].ip!;
    const others = names.map((_, i) => `n${i}`);

    return {
      seed,
      brief: `An unknown device at ${mysteryIp} is generating traffic on the second-floor LAN (${net}/24). You only have console access to ADMIN-PC. Use ARP to identify the device and record its hardware address. Inventory: ${names.join(', ')} – IP assignments are not documented, but each NIC's MAC label is visible in the topology.`,
      summary: `mystery ${mysteryIp}`,
      topology: topo,
      consoleDevices: ['admin'],
      hideDetails: true,
      examMinutes: 12,
      answers: [
        { id: 'owner', label: `Which device owns ${mysteryIp}?`, options: names },
        { id: 'mac', label: `MAC address of ${mysteryIp}`, placeholder: 'aa:bb:cc:dd:ee:ff' },
        { id: 'oui', label: 'OUI (first 3 bytes) of that MAC', placeholder: 'aa:bb:cc' },
      ],
      tasks: [
        {
          id: 'arp-mystery',
          text: `ADMIN-PC's ARP cache contains a valid entry for ${mysteryIp}.`,
          challengeText: 'Resolve the unknown device at Layer 2 from ADMIN-PC.',
          explain: 'ARP entries are created by traffic. A ping to the address makes ADMIN-PC broadcast an ARP request and cache the reply.',
          check: ({ topo }) => {
            const a = byId(topo, 'admin');
            const e = a?.arp.find((x) => x.ip === mysteryIp);
            return e ? { pass: true, detail: `ARP entry ${mysteryIp} → ${e.mac}.` } : { pass: false, detail: `ADMIN-PC has no ARP entry for ${mysteryIp}.` };
          },
        },
        {
          id: 'owner',
          text: `Identify which inventory device owns ${mysteryIp}.`,
          explain: 'Match evidence: the MAC address in ARP is unique to one NIC. Compare against the inventory (here: the topology view shows device names; the ARP table shows MACs).',
          check: ({ topo, answers }) => {
            const ok = (answers.owner ?? '') === mystery.hostname;
            return ok ? { pass: true, detail: 'Correct device identified.' } : { pass: false, detail: answers.owner ? `${answers.owner} does not own ${mysteryIp}.` : 'No device selected.' };
          },
        },
        {
          id: 'mac',
          text: `Record the MAC address of ${mysteryIp}.`,
          explain: 'arp -n / ip neigh on Linux or arp -a on Windows show the learned hardware address.',
          check: ({ topo, answers }) => {
            const m = byId(topo, mystery.id)?.ifaces[0].mac ?? '';
            return normMac(answers.mac ?? '') === normMac(m) ? { pass: true, detail: 'MAC address correct.' } : { pass: false, detail: 'MAC address does not match the device at that IP.' };
          },
        },
        {
          id: 'oui',
          text: 'Record the OUI (vendor prefix) of that MAC.',
          explain: 'The OUI is the first 24 bits (3 bytes). It identifies the NIC vendor – useful when hunting unknown devices.',
          check: ({ topo, answers }) => {
            const m = normMac(byId(topo, mystery.id)?.ifaces[0].mac ?? '').slice(0, 6);
            return normMac(answers.oui ?? '') === m ? { pass: true, detail: 'OUI correct.' } : { pass: false, detail: 'OUI does not match the first 3 bytes of the MAC.' };
          },
        },
      ],
      guided: [
        { title: 'Look at your own interface', device: 'ADMIN-PC', cmd: 'ip addr', body: 'Note the link/ether (MAC) and inet (IP) lines. The MAC is burned into the NIC; the IP was configured.', expect: `eth0 has inet ${b3}.10/24 and a link/ether address.` },
        { title: 'Check the ARP cache', device: 'ADMIN-PC', cmd: 'ip neigh', body: 'Empty – ADMIN-PC has not talked to anyone yet.' },
        { title: 'Generate traffic', device: 'ADMIN-PC', cmd: `ping -c 2 ${mysteryIp}`, body: 'Before the echo request can be sent, ADMIN-PC broadcasts an ARP request for the address.', expect: 'Replies from the device.' },
        { title: 'Read the cache', device: 'ADMIN-PC', cmd: 'arp -n', body: `The entry for ${mysteryIp} shows its MAC (HWaddress). Use the Packet Inspector to see the ARP step.` },
        { title: 'Match the hardware address', body: `Click each device in the topology. Remote devices only show their name and the MAC printed on the NIC label (no IP – that is undocumented). Find the label that matches the MAC in ADMIN-PC's ARP cache.` },
        { title: 'Record answers and validate', body: 'Enter the device, MAC and OUI in the answer fields, then Validate.' },
      ],
      hints: [
        'IP → MAC mapping is ARP\'s job. ARP entries appear only after traffic.',
        'Is ADMIN-PC\'s ARP table empty? What would make it send an ARP request?',
        'Focus on ADMIN-PC: generate traffic to the unknown IP, then read its neighbour table. Device labels in the topology show each NIC\'s hardware address.',
        `ping -c 1 ${mysteryIp} ; arp -n`,
        `${mysteryIp} belongs to ${mystery.hostname}, MAC ${mystery.ifaces[0].mac}, OUI ${mystery.ifaces[0].mac.slice(0, 8)}.`,
      ],
      solution: `ping ${mysteryIp} from ADMIN-PC, then "arp -n" shows ${mystery.ifaces[0].mac}. The MAC matches ${mystery.hostname}'s NIC label in the topology. OUI = ${mystery.ifaces[0].mac.slice(0, 8)}.`,
      solve(t) {
        const events: SessionEvent[] = [];
        t = runOn(t, 'admin', [`ping -c 1 ${mysteryIp}`], events);
        return { topo: t, answers: { owner: mystery.hostname, mac: mystery.ifaces[0].mac.toUpperCase().replace(/:/g, '-'), oui: mystery.ifaces[0].mac.slice(0, 8) }, events };
      },
    };
  },
};
