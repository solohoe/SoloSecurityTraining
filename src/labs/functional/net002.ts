import { intToIp, ipToInt, prefixToMask, networkAddr } from '../../engine/ip';
import { connect, createDevice } from '../../engine/network';
import { createRng } from '../../engine/rng';
import type { Topology } from '../../engine/types';
import { labById } from '../catalog';
import type { FunctionalLab, LearningMode, Scenario, Task } from '../types';
import { byId, hostAddr, pickPrivate24, reachCheck, runOn, setAddrCmds } from './common';

const SETS = [
  ['FIN-PC1', 'FIN-PC2', 'FIN-LNX', 'FIN-SRV'],
  ['HR-PC1', 'HR-PC2', 'HR-LNX', 'HR-FILES'],
  ['ENG-WS1', 'ENG-WS2', 'ENG-DEV', 'ENG-BUILD'],
  ['OPS-PC1', 'OPS-PC2', 'OPS-TOOLS', 'OPS-SRV'],
];

export const NET002: FunctionalLab = {
  meta: labById('NET-002')!,
  canonicalSeed: 2002,
  concept: `A static IP configuration has three parts every host needs:
• IPv4 address – unique identifier on the subnet.
• Subnet mask / prefix length – tells the host which destinations are local (ARP directly) and which are remote (send to the gateway).
• Default gateway – the router address used for every non-local destination. It must be inside the host's own subnet.

Windows hosts are typically configured with netsh / PowerShell (or the GUI); Linux with ip (iproute2) or a network manager. The resulting state is the same – and that state is what this lab validates.`,
  takeaways: [
    'Address, mask and gateway must all match the plan – a wrong mask can break traffic even when the address looks right.',
    'The default gateway must be inside the host\'s subnet.',
    'Different tools (netsh, ip, GUI) are just different ways to reach the same configuration state.',
  ],
  related: ['NET-001', 'NET-004', 'NET-007'],
  generate(seed: number, mode: LearningMode): Scenario {
    const rng = createRng(seed);
    const names = rng.pick(SETS);
    const prefix = seed === 2002 ? 24 : rng.pick([24, 25, 26, 27]);
    const block = pickPrivate24(rng);
    const sizes = 2 ** (32 - prefix);
    const idx = rng.int(0, 256 / sizes - 1);
    const net = intToIp(ipToInt(block) + idx * sizes);
    const netInt = ipToInt(net);
    const gw = intToIp(netInt + 1);
    const used = new Set<number>([1]);
    const plan = names.map((n, i) => {
      let off: number;
      do off = rng.int(2, sizes - 2);
      while (used.has(off));
      used.add(off);
      return { name: n, id: `h${i}`, ip: intToIp(netInt + off), os: i < 2 ? ('windows' as const) : ('linux' as const), kind: i === 3 ? ('server' as const) : ('pc' as const) };
    });
    const mask = prefixToMask(prefix);
    const topo: Topology = { devices: [], links: [] };
    const sw = createDevice('switch', 'SW1', 350, 120, rng, 'sw1');
    topo.devices.push(sw);
    plan.forEach((p, i) => {
      const d = createDevice(p.kind, p.name, 110 + i * 160, 330, rng, p.id, p.os);
      topo.devices.push(d);
      connect(topo, { dev: p.id, iface: d.ifaces[0].name }, { dev: 'sw1', iface: `FastEthernet0/${i + 1}` });
    });

    const tasks: Task[] = plan.map((p) => ({
      id: `cfg-${p.id}`,
      text: `${p.name}: ${p.ip} ${mask} (/${prefix}), gateway ${gw}`,
      explain: 'Each value in the plan matters: the address identifies the host, the mask defines what is local, and the gateway handles everything else.',
      check: ({ topo }) => {
        const d = byId(topo, p.id);
        const a = hostAddr(d);
        const issues: string[] = [];
        if (!d) return { pass: false, detail: 'Device removed.' };
        if (!a) issues.push('no IPv4 address');
        else {
          if (a.ip !== p.ip) issues.push(`address is ${a.ip}, plan says ${p.ip}`);
          if (a.prefix !== prefix) issues.push(`mask is ${prefixToMask(a.prefix)} (/${a.prefix}), plan says ${mask}`);
        }
        if (d.gateway !== gw) issues.push(d.gateway ? `gateway is ${d.gateway}, plan says ${gw}` : 'no default gateway');
        if (!d.ifaces[0].adminUp) issues.push('interface is disabled');
        return issues.length ? { pass: false, detail: `${d.hostname}: ${issues.join('; ')}.` } : { pass: true, detail: `${d.hostname} matches the plan.` };
      },
    }));
    tasks.push({
      id: 'mesh',
      text: 'All four hosts can reach each other.',
      explain: 'Matching configuration should produce working connectivity – verify it.',
      check: ({ topo }) => {
        for (const a of plan) for (const b of plan) if (a !== b) {
          const r = reachCheck(topo, a.id, b.id);
          if (!r.pass) return r;
        }
        return { pass: true, detail: 'Every host can reach every other host.' };
      },
    });

    const planText = plan.map((p) => `${p.name.padEnd(10)} ${p.os.padEnd(8)} ${p.ip}`).join('\n');
    return {
      seed,
      brief: `The ${names[0].split('-')[0]} team moved to a new switch. Apply the addressing plan below. Network ${net}/${prefix} (mask ${mask}), default gateway ${gw} (the router will be installed later).\n\n${planText}`,
      summary: `${net}/${prefix}`,
      topology: topo,
      tasks,
      answers: [],
      examMinutes: 15,
      guided: [
        { title: 'Read the plan', body: `Network ${net}/${prefix}. /${prefix} = ${mask}. Gateway ${gw}. Two hosts are Windows, two are Linux.` },
        { title: 'Windows host', device: plan[0].name, cmd: `netsh interface ip set address name="Ethernet0" static ${plan[0].ip} ${mask} ${gw}`, body: 'netsh sets address, mask and gateway in one command. "Ethernet0" is the adapter name shown by ipconfig.', expect: 'No output on success.' },
        { title: 'Check it', device: plan[0].name, cmd: 'ipconfig', body: 'Confirm IPv4 Address, Subnet Mask and Default Gateway.', expect: `IPv4 Address ${plan[0].ip}, Subnet Mask ${mask}, Default Gateway ${gw}` },
        { title: 'Linux host address', device: plan[2].name, cmd: `sudo ip addr add ${plan[2].ip}/${prefix} dev eth0`, body: 'iproute2 uses CIDR notation for the mask.' },
        { title: 'Linux default route', device: plan[2].name, cmd: `sudo ip route add default via ${gw}`, body: 'On Linux, the default gateway is a default route. "ip route" shows it as "default via …".', expect: `ip route shows: default via ${gw} dev eth0` },
        { title: 'Repeat for the others and test', device: plan[3].name, cmd: `ping -c 2 ${plan[0].ip}`, body: 'Configure the remaining hosts, then ping across the switch to prove it.' },
      ],
      hints: [
        'Every host needs three values: address, mask, gateway.',
        'Compare each host\'s current settings (ipconfig / ip addr / ip route) against the plan line by line.',
        'Windows uses netsh; Linux needs both "ip addr add" and "ip route add default via".',
        `netsh interface ip set address name="Ethernet0" static ${plan[0].ip} ${mask} ${gw}   |   sudo ip addr add ${plan[2].ip}/${prefix} dev eth0 && sudo ip route add default via ${gw}`,
        plan.map((p) => `${p.name}: ${setAddrCmds(byId(topo, p.id)!, p.ip, prefix, mask, gw).filter((c) => !c.includes('flush') && !c.includes('route del') && !c.includes('link set')).join(' ; ')}`).join('\n'),
      ],
      solution: plan.map((p) => `${p.name}: ${p.ip}/${prefix} gw ${gw}`).join('\n') + `\nNetwork ${networkAddr(net, prefix)}/${prefix}. Configuration method does not matter – state is validated.`,
      solve(t) {
        for (const p of plan) t = runOn(t, p.id, setAddrCmds(byId(t, p.id)!, p.ip, prefix, mask, gw));
        return { topo: t, answers: {}, events: [] };
      },
    };
  },
};
