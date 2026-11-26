import { isHostAddress, prefixToMask } from '../../engine/ip';
import { connect, createDevice, duplicateIps, getIface } from '../../engine/network';
import { createRng } from '../../engine/rng';
import type { Topology } from '../../engine/types';
import { labById } from '../catalog';
import type { FunctionalLab, LearningMode, Scenario, SessionEvent, Task } from '../types';
import { base3, byId, hostAddr, inNet, pickPrivate24, reachCheck, runOn } from './common';

export const FAULT_CATEGORIES = ['Incorrect subnet mask', 'IP address in wrong subnet', 'Duplicate IP address', 'Incorrect default gateway', 'Interface administratively down'] as const;
type Cat = (typeof FAULT_CATEGORIES)[number];

interface Fault {
  cat: Cat;
  target: string; // device id
  describe: string;
  fix: string;
  apply: (t: Topology) => void;
  solve: (t: Topology) => Topology;
}

export const NET004: FunctionalLab = {
  meta: labById('NET-004')!,
  canonicalSeed: 4004,
  concept: `A repeatable troubleshooting method beats guessing:

1. Define the problem – who can't reach what? (ping from several hosts)
2. Work bottom-up: link/interface state → IP address → mask → gateway → path.
3. Compare the host with a working neighbour – differences are clues.
4. Change one thing at a time and re-test.

Classic host misconfigurations and their symptoms:
• Wrong mask – the host thinks local hosts are remote (or vice versa); the gateway may fall outside its subnet.
• Wrong subnet – the host can't ARP anyone on the LAN.
• Duplicate IP – intermittent or "wrong host answers" behaviour; ARP shows conflicting MACs.
• Wrong gateway – local traffic works, remote traffic fails.
• Interface down – nothing works from that host.
Remember that the reply path matters: a server with a bad gateway receives requests but can't answer.`,
  takeaways: [
    'Local-works/remote-fails points at the gateway or mask; nothing-works points at layer 1/2 or addressing.',
    'Always test the return path – one-way problems look like timeouts.',
    'Fix the root cause, then verify from every affected host.',
  ],
  related: ['NET-002', 'NET-007', 'NET-010'],
  generate(seed: number, mode: LearningMode): Scenario {
    const rng = createRng(seed);
    const lan = pickPrivate24(rng);
    const b3 = base3(lan);
    let srvNet = pickPrivate24(rng);
    while (srvNet === lan) srvNet = pickPrivate24(rng);
    const s3 = base3(srvNet);
    const gw = `${b3}.1`;
    const topo: Topology = { devices: [], links: [] };
    const sw = createDevice('switch', 'SW1', 300, 120, rng, 'sw1');
    const r1 = createDevice('router', 'R1', 560, 120, rng, 'r1');
    const srv = createDevice('server', rng.pick(['SRV-FILES', 'SRV-APP', 'SRV-ERP']), 780, 120, rng, 'srv', 'linux');
    topo.devices.push(sw, r1, srv);
    const pcNames = rng.pick([['PC-101', 'PC-102', 'PC-103'], ['ACC-1', 'ACC-2', 'ACC-3'], ['WS-11', 'WS-12', 'WS-13']]);
    const pcs = pcNames.map((n, i) => {
      const d = createDevice('pc', n, 130 + i * 180, 340, rng, `pc${i}`, i === 1 ? 'windows' : 'linux');
      d.ifaces[0].ip = `${b3}.${[11, rng.int(13, 16), rng.int(17, 29)][i]}`;
      d.ifaces[0].prefix = 24;
      d.gateway = gw;
      topo.devices.push(d);
      connect(topo, { dev: d.id, iface: d.ifaces[0].name }, { dev: 'sw1', iface: `FastEthernet0/${i + 1}` });
      return d;
    });
    connect(topo, { dev: 'r1', iface: 'GigabitEthernet0/0' }, { dev: 'sw1', iface: 'GigabitEthernet0/1' });
    connect(topo, { dev: 'r1', iface: 'GigabitEthernet0/1' }, { dev: 'srv', iface: 'eth0' });
    Object.assign(r1.ifaces[0], { ip: gw, prefix: 24, adminUp: true });
    Object.assign(r1.ifaces[1], { ip: `${s3}.1`, prefix: 24, adminUp: true });
    srv.ifaces[0].ip = `${s3}.${rng.int(10, 50)}`;
    srv.ifaces[0].prefix = 24;
    srv.gateway = `${s3}.1`;
    const srvIp = srv.ifaces[0].ip!;
    const goodIps = Object.fromEntries(pcs.map((p) => [p.id, p.ifaces[0].ip!]));

    const hostFix = (id: string, ip: string, prefix: number, gwy: string) => (t: Topology) => {
      const d = byId(t, id)!;
      const cmds = d.os === 'windows'
        ? [`netsh interface ip set address name="${d.ifaces[0].name}" static ${ip} ${prefixToMask(prefix)} ${gwy}`]
        : ['sudo ip addr flush dev eth0', `sudo ip addr add ${ip}/${prefix} dev eth0`, 'sudo ip route del default', `sudo ip route add default via ${gwy}`];
      return runOn(t, id, cmds);
    };

    const makeFaults = (): Fault[] => {
      const victim = rng.pick(pcs);
      const other = pcs.find((p) => p !== victim)!;
      const goodIp = goodIps[victim.id];
      const pool: Fault[] = [
        {
          // pcs[2]'s last octet is always 17-29, so /28 keeps it a valid host address but excludes the .1 gateway
          cat: 'Incorrect subnet mask',
          target: pcs[2].id,
          describe: `${pcs[2].hostname} mask set to /28`,
          fix: `Set ${pcs[2].hostname} back to /24 (${prefixToMask(24)}).`,
          apply: (t) => (byId(t, pcs[2].id)!.ifaces[0].prefix = 28),
          solve: hostFix(pcs[2].id, goodIps[pcs[2].id], 24, gw),
        },
        {
          cat: 'IP address in wrong subnet',
          target: victim.id,
          describe: `${victim.hostname} address typo`,
          fix: `Re-address ${victim.hostname} inside ${lan}/24 (e.g. ${goodIp}).`,
          apply: (t) => {
            const parts = goodIp.split('.');
            parts[2] = String((Number(parts[2]) + 10) % 255);
            byId(t, victim.id)!.ifaces[0].ip = parts.join('.');
          },
          solve: hostFix(victim.id, goodIp, 24, gw),
        },
        {
          cat: 'Duplicate IP address',
          target: victim.id,
          describe: `${victim.hostname} duplicates ${other.hostname}`,
          fix: `Give ${victim.hostname} a unique address (e.g. ${goodIp}).`,
          apply: (t) => (byId(t, victim.id)!.ifaces[0].ip = goodIps[other.id]),
          solve: hostFix(victim.id, goodIp, 24, gw),
        },
        {
          cat: 'Incorrect default gateway',
          target: rng.next() < 0.5 ? victim.id : 'srv',
          describe: '',
          fix: '',
          apply: () => {},
          solve: (t) => t,
        },
        {
          cat: 'Interface administratively down',
          target: rng.next() < 0.5 ? victim.id : 'r1',
          describe: '',
          fix: '',
          apply: () => {},
          solve: (t) => t,
        },
      ];
      // fill in the target-dependent faults
      const gwF = pool[3];
      if (gwF.target === 'srv') {
        Object.assign(gwF, {
          describe: 'Server default gateway wrong',
          fix: `Set ${srv.hostname}'s default gateway to ${s3}.1.`,
          apply: (t: Topology) => (byId(t, 'srv')!.gateway = `${s3}.254`),
          solve: (t: Topology) => runOn(t, 'srv', ['sudo ip route del default', `sudo ip route add default via ${s3}.1`]),
        });
      } else {
        Object.assign(gwF, {
          describe: `${victim.hostname} gateway wrong`,
          fix: `Set ${victim.hostname}'s default gateway to ${gw}.`,
          apply: (t: Topology) => (byId(t, victim.id)!.gateway = `${b3}.254`),
          solve: hostFix(victim.id, goodIp, 24, gw),
        });
      }
      const ifF = pool[4];
      if (ifF.target === 'r1') {
        Object.assign(ifF, {
          describe: 'R1 Gi0/1 shut down',
          fix: 'R1: interface GigabitEthernet0/1 → no shutdown.',
          apply: (t: Topology) => (getIface(byId(t, 'r1')!, 'GigabitEthernet0/1')!.adminUp = false),
          solve: (t: Topology) => runOn(t, 'r1', ['enable', 'configure terminal', 'interface g0/1', 'no shutdown', 'end']),
        });
      } else {
        Object.assign(ifF, {
          describe: `${victim.hostname} NIC disabled`,
          fix: `Enable ${victim.hostname}'s interface.`,
          apply: (t: Topology) => (byId(t, victim.id)!.ifaces[0].adminUp = false),
          solve: (t: Topology) => {
            const d = byId(t, victim.id)!;
            return runOn(t, victim.id, [d.os === 'windows' ? `netsh interface set interface name="${d.ifaces[0].name}" admin=enabled` : 'sudo ip link set eth0 up']);
          },
        });
      }
      const nFaults = mode === 'challenge' || mode === 'exam' ? 2 : 1;
      const chosen: Fault[] = [];
      for (const f of rng.shuffle(pool)) {
        if (chosen.length >= nFaults) break;
        // keep faults on different devices so each is independently diagnosable and solvable
        if (chosen.some((c) => c.target === f.target)) continue;
        chosen.push(f);
      }
      return chosen;
    };
    const faults = makeFaults();
    for (const f of faults) f.apply(topo);

    const tasks: Task[] = [
      ...pcs.map((p) => ({
        id: `srv-${p.id}`,
        text: `${p.hostname} can reach ${srv.hostname} (${srvIp}).`,
        challengeText: `${p.hostname} can reach ${srv.hostname}.`,
        explain: 'Remote reachability needs correct address, mask, gateway, interface state, router interfaces and a working return path.',
        check: ({ topo }: { topo: Topology }) => reachCheck(topo, p.id, 'srv'),
      })),
      {
        id: 'lan',
        text: 'All workstations can reach each other on the LAN.',
        explain: 'Local reachability depends on addresses being in the same subnet, unique, and interfaces being up.',
        check: ({ topo }) => {
          for (const a of pcs) for (const b of pcs) if (a !== b) {
            const r = reachCheck(topo, a.id, b.id);
            if (!r.pass) return r;
          }
          return { pass: true, detail: 'All LAN pairs reachable.' };
        },
      },
      {
        id: 'plan',
        text: `Workstations still follow the plan: unique host addresses in ${lan}/24, mask /24, gateway ${gw}.`,
        explain: 'Fixes must respect the documented design – readdressing everything to "make it work" creates new problems.',
        check: ({ topo }) => {
          const dups = duplicateIps(topo);
          if (dups.length) return { pass: false, detail: `Duplicate IP ${dups[0].ip} on ${dups[0].devices.join(' and ')}.` };
          for (const p of pcs) {
            const d = byId(topo, p.id)!;
            const a = hostAddr(d);
            if (!a || !inNet(a.ip, lan, 24) || a.prefix !== 24 || !isHostAddress(a.ip, 24) || a.ip === gw) return { pass: false, detail: `${d.hostname} is not addressed per plan (${a ? a.ip + '/' + a.prefix : 'no address'}).` };
            if (d.gateway !== gw) return { pass: false, detail: `${d.hostname} gateway is ${d.gateway ?? 'unset'}, expected ${gw}.` };
          }
          return { pass: true, detail: 'Addressing matches the plan.' };
        },
      },
      {
        id: 'diagnosis',
        text: `Record the root-cause categor${faults.length > 1 ? 'ies of both faults' : 'y of the fault'}.`,
        explain: 'Naming the root cause is how you prevent recurrence and write a useful ticket note.',
        check: ({ answers }) => {
          const given = faults.map((_, i) => answers[`cause${i}`] ?? '').filter(Boolean).sort();
          const actual = faults.map((f) => f.cat).sort();
          const ok = given.length === actual.length && given.every((g, i) => g === actual[i]);
          return ok ? { pass: true, detail: 'Root cause correctly identified.' } : { pass: false, detail: 'The recorded root cause does not match the evidence.' };
        },
      },
    ];

    return {
      seed,
      brief: `Ticket #${rng.int(4000, 9999)}: "Users on the ${lan}/24 LAN report they can't open ${srv.hostname} (${srvIp})." ${faults.length > 1 ? 'Multiple issues may be present.' : ''} Restore service without changing the documented design (gateway ${gw}). You have console access to every device.`,
      summary: faults.map((f) => f.cat).join(' + '),
      topology: topo,
      examMinutes: faults.length > 1 ? 25 : 15,
      answers: faults.map((_, i) => ({ id: `cause${i}`, label: faults.length > 1 ? `Root cause #${i + 1}` : 'Root cause', options: [...FAULT_CATEGORIES] })),
      tasks,
      guided: [
        { title: 'Define the problem', device: pcs[0].hostname, cmd: `ping -c 2 ${srvIp}`, body: 'Test from every workstation. Note which hosts fail and how (unreachable vs timeout).', expect: 'Some hosts fail.' },
        { title: 'Test locally', body: `From a failing host, ping the gateway ${gw} and a working neighbour. Local OK + remote fail → gateway/router/server. Nothing works → interface, address or mask.` },
        { title: 'Inspect the host', body: 'Use ip addr + ip route (Linux) or ipconfig (Windows). Compare every value with a working neighbour and the plan.' },
        { title: 'Inspect the path', device: 'R1', cmd: 'show ip interface brief', body: 'On R1 (type "enable" first), check both interfaces are up/up. Then check the server\'s own configuration – its reply has to come back.' },
        { title: 'Use the Packet Inspector', body: 'After a failed ping, the inspector shows the hop where the packet died and why.' },
        { title: 'Fix, re-test, record', body: `Fix the root cause: ${faults.map((f) => f.fix).join(' ')} Then ping again from every host, record the root cause and Validate.` },
      ],
      hints: [
        'Work bottom-up: interface state → address → mask → gateway → path → return path.',
        'Which hosts fail, and do they fail locally too, or only toward the server?',
        `Look closely at: ${[...new Set(faults.map((f) => byId(topo, f.target)!.hostname))].join(', ')}.`,
        faults.map((f) => (byId(topo, f.target)!.kind === 'router' ? 'R1: enable → show ip interface brief' : byId(topo, f.target)!.os === 'windows' ? `${byId(topo, f.target)!.hostname}: ipconfig /all` : `${byId(topo, f.target)!.hostname}: ip addr ; ip route`)).join('   |   '),
        faults.map((f) => `${f.cat}: ${f.fix}`).join('\n'),
      ],
      solution: faults.map((f, i) => `Fault ${i + 1} – ${f.cat} (${f.describe}). Fix: ${f.fix}`).join('\n'),
      solve(t) {
        const events: SessionEvent[] = [];
        for (const f of faults) t = f.solve(t);
        return { topo: t, answers: Object.fromEntries(faults.map((f, i) => [`cause${i}`, f.cat])), events };
      },
    };
  },
};
