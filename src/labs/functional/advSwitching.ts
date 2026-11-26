// ADV-006 (STP), ADV-007 (switching loops), ADV-008 (EtherChannel), ADV-010 (HSRP)
import { getIface, canReach } from '../../engine/network';
import { channels, errDisabled, stp, stpEnabled } from '../../engine/l2';
import { hsrpActive, hsrpSync } from '../../engine/l3proto';
import { createRng } from '../../engine/rng';
import type { Topology } from '../../engine/types';
import { labById } from '../catalog';
import type { FunctionalLab, Task } from '../types';
import { allReach, byId, fa, G0, G1, hard, ios, link, mk, nets, pickAnswer, rIf, runOn, setIp } from './common';

const sw3 = (seed: number, vlans: number[]) => {
  const rng = createRng(seed);
  const t: Topology = { devices: [], links: [] };
  const S = [mk(t, 'switch', 'SW1', 450, 80, rng, 's1'), mk(t, 'switch', 'SW2', 220, 250, rng, 's2'), mk(t, 'switch', 'SW3', 680, 250, rng, 's3')];
  for (const s of S) for (const v of vlans) if (v !== 1) s.vlans.push({ id: v, name: `VLAN${v}` });
  const trunk = (a: string, ap: string, b: string, bp: string) => {
    link(t, a, ap, b, bp);
    for (const [d, p] of [[a, ap], [b, bp]]) Object.assign(getIface(byId(t, d)!, p)!, { mode: 'trunk' });
  };
  trunk('s1', fa(7), 's2', fa(7));
  trunk('s1', fa(8), 's3', fa(7));
  trunk('s2', fa(8), 's3', fa(8));
  return { t, rng, S };
};

// ------------------------------------------------------------------ ADV-006
export const ADV006: FunctionalLab = {
  meta: labById('ADV-006')!,
  canonicalSeed: 106006,
  concept: `Spanning Tree Protocol stops Layer-2 loops by blocking redundant links:
1. Elect a root bridge – lowest bridge ID (priority, then MAC). Default priority 32768 (+ VLAN number with PVST).
2. Every other switch picks one root port – lowest path cost to the root (Fast Ethernet 19, Gigabit 4).
3. On each segment one designated port forwards; any remaining port becomes alternate (blocking).
Leaving the root election to the lowest MAC is a gamble – choose it:  spanning-tree vlan 10 priority 4096  (or root primary).
With per-VLAN STP you can make different switches root for different VLANs to use all links.
PortFast on host ports skips the listening/learning delay; never use it toward switches.`,
  takeaways: ['Pick your root bridge deliberately; a rogue low priority can hijack it.', 'Lower priority wins; ties broken by MAC.', 'Per-VLAN roots let you load-share across redundant links.'],
  related: ['ADV-007', 'ADV-008', 'NET-013'],
  generate(seed, mode) {
    const v = [10, 20];
    const { t, rng, S } = sw3(seed, v);
    const [na, nb] = nets(rng, 2);
    const hosts = [
      { id: 'a2', sw: 's2', vlan: 10, ip: `${na}.12`, port: 1 },
      { id: 'a3', sw: 's3', vlan: 10, ip: `${na}.13`, port: 1 },
      { id: 'b2', sw: 's2', vlan: 20, ip: `${nb}.12`, port: 2 },
      { id: 'b3', sw: 's3', vlan: 20, ip: `${nb}.13`, port: 2 },
    ];
    hosts.forEach((h, i) => {
      const d = mk(t, 'pc', `V${h.vlan}-${h.sw.toUpperCase()}`, [110, 610, 290, 800][i], 400, rng, h.id, i % 2 ? 'windows' : 'linux');
      setIp(d, h.ip, 24);
      link(t, h.id, d.ifaces[0].name, h.sw, fa(h.port));
      getIface(byId(t, h.sw)!, fa(h.port))!.accessVlan = h.vlan;
    });
    if (hard(mode)) S[2].stp = { disabledVlans: [], priority: { '10': 0 } };
    const rootFor = { 10: 's1', 20: 's2' } as const;
    const tasks: Task[] = [
      { id: 'root10', text: 'SW1 is the root bridge for VLAN 10.', explain: 'Core switch as root keeps paths short.', check: ({ topo }) => (stp(topo, 10).rootOf['s1'] === 's1' ? { pass: true, detail: 'SW1 is root for VLAN 10.' } : { pass: false, detail: `Root for VLAN 10 is ${byId(topo, stp(topo, 10).rootOf['s1'])?.hostname}.` }) },
      { id: 'root20', text: 'SW2 is the root bridge for VLAN 20.', explain: 'A different root per VLAN spreads traffic over different links.', check: ({ topo }) => (stp(topo, 20).rootOf['s2'] === 's2' ? { pass: true, detail: 'SW2 is root for VLAN 20.' } : { pass: false, detail: `Root for VLAN 20 is ${byId(topo, stp(topo, 20).rootOf['s2'])?.hostname}.` }) },
      { id: 'portfast', text: 'All host-facing ports (Fa0/1, Fa0/2 on SW2 and SW3) use PortFast.', explain: 'Edge ports come up immediately.', check: ({ topo }) => {
          for (const h of hosts) if (!getIface(byId(topo, h.sw)!, fa(h.port))!.portfast) return { pass: false, detail: `${byId(topo, h.sw)!.hostname} Fa0/${h.port} has no PortFast.` };
          return { pass: true, detail: 'PortFast on edge ports.' };
        } },
      { id: 'reach', text: 'Same-VLAN hosts on SW2 and SW3 reach each other.', explain: 'STP must still leave a working tree.', check: ({ topo }) => allReach(topo, [['a2', 'a3'], ['b2', 'b3']]) },
      { id: 'qblk', text: 'Answer: after your changes, which port is blocking (Altn) in VLAN 10?', explain: 'The blocked port is on the switch furthest from the root, on the link not used toward the root.', check: ({ topo, answers }) => {
          const roles = stp(topo, 10).roles;
          const blk = Object.entries(roles).filter(([, r]) => r === 'Altn').map(([k]) => {
            const [sw, p] = k.split('|');
            return `${byId(topo, sw)!.hostname} ${p.replace('FastEthernet', 'Fa')}`;
          });
          return blk.includes(answers.qblk ?? '') ? { pass: true, detail: 'Correct.' } : { pass: false, detail: answers.qblk ? 'That port is not the blocking one.' : 'No answer.' };
        } },
    ];
    const opts = ['SW1 Fa0/7', 'SW1 Fa0/8', 'SW2 Fa0/7', 'SW2 Fa0/8', 'SW3 Fa0/7', 'SW3 Fa0/8'];
    return {
      seed,
      brief: `Three switches in a triangle trunk VLAN 10 (${na}.0/24) and VLAN 20 (${nb}.0/24). The root bridge is currently chosen by lowest MAC – by luck. Design: SW1 root for VLAN 10, SW2 root for VLAN 20, PortFast on host ports.${hard(mode) ? ' A switch someone plugged in last week may have changed things.' : ''}`,
      summary: 'roots V10=SW1, V20=SW2',
      topology: t,
      tasks,
      answers: [{ id: 'qblk', label: 'Blocking port in VLAN 10', options: opts }],
      examMinutes: 15,
      guided: [
        { title: 'Who is root now?', device: 'SW1', cmd: 'show spanning-tree vlan 10', body: 'After enable. Look at Root ID vs Bridge ID; "This bridge is the root" appears on the root.' },
        { title: 'Make SW1 root for VLAN 10', device: 'SW1', cmd: 'spanning-tree vlan 10 priority 4096', body: 'Or spanning-tree vlan 10 root primary. Lower priority wins.' },
        { title: 'Make SW2 root for VLAN 20', device: 'SW2', cmd: 'spanning-tree vlan 20 priority 4096', body: '' },
        { title: 'PortFast on host ports', device: 'SW2', cmd: 'interface fa0/1', body: 'spanning-tree portfast – repeat on Fa0/2 and on SW3.' },
        { title: 'Find the blocked port', device: 'SW3', cmd: 'show spanning-tree vlan 10', body: 'Role Altn / Sts BLK. Check SW2 too.' },
      ],
      hints: ['Root bridge = lowest bridge ID (priority first).', 'What does show spanning-tree vlan 10 say on each switch? Is any switch configured with an unusually low priority?', 'Compare spanning-tree priorities in show running-config on all three switches.', 'spanning-tree vlan 10 priority 4096', `SW1: spanning-tree vlan 10 priority 4096\nSW2: spanning-tree vlan 20 priority 4096${hard(mode) ? '\nSW3: no rogue priority 0 – set spanning-tree vlan 10 priority 32768 (or 61440)' : ''}\nSW2/SW3: interface fa0/1 & fa0/2 → spanning-tree portfast`],
      solution: `SW1: spanning-tree vlan 10 priority 4096\nSW2: spanning-tree vlan 20 priority 4096${hard(mode) ? '\nSW3: spanning-tree vlan 10 priority 32768 (remove the rogue priority 0)' : ''}\nSW2, SW3: interface range fa0/1-2 → spanning-tree portfast\nThe Altn port in VLAN 10 is on the non-root switch with the higher bridge ID, on the SW2–SW3 link.`,
      solve(t) {
        t = ios(t, 's1', ['spanning-tree vlan 10 priority 4096']);
        t = ios(t, 's2', ['spanning-tree vlan 20 priority 4096', 'interface fa0/1', 'spanning-tree portfast', 'interface fa0/2', 'spanning-tree portfast']);
        t = ios(t, 's3', [...(hard(mode) ? ['spanning-tree vlan 10 priority 32768'] : []), 'interface fa0/1', 'spanning-tree portfast', 'interface fa0/2', 'spanning-tree portfast']);
        const roles = stp(t, 10).roles;
        const [k] = Object.entries(roles).find(([, r]) => r === 'Altn')!;
        const [sw, p] = k.split('|');
        return { topo: t, answers: { qblk: `${byId(t, sw)!.hostname} ${p.replace('FastEthernet', 'Fa')}` }, events: [] };
      },
    };
  },
};

// ------------------------------------------------------------------ ADV-007
export const ADV007: FunctionalLab = {
  meta: labById('ADV-007')!,
  canonicalSeed: 107007,
  concept: `A switching loop without spanning tree is catastrophic: a single broadcast (like an ARP request) is copied around the loop forever, multiplying each time. Symptoms: every device in the VLAN loses connectivity at once, switch CPUs spike, MAC tables flap.

Typical causes: STP disabled on a VLAN, or an unmanaged desk switch (no STP) cabled back into the network twice.
Fixes and defences:
• re-enable STP:  spanning-tree vlan 1
• BPDU guard on access ports – a port that hears a BPDU (i.e. another switch) shuts itself down (err-disabled):
    interface fa0/3
     spanning-tree bpduguard enable
• show interfaces status shows err-disabled ports.`,
  takeaways: ['Everyone-down-at-once on a VLAN points to a loop/storm.', 'Never disable STP to "fix" something.', 'BPDU guard on access ports contains rogue switches.'],
  related: ['ADV-006', 'SEC-014', 'NET-020'],
  generate(seed, mode) {
    const rng = createRng(seed);
    const [n] = nets(rng, 1);
    const t: Topology = { devices: [], links: [] };
    mk(t, 'switch', 'SW1', 300, 90, rng, 's1');
    mk(t, 'switch', 'SW2', 620, 90, rng, 's2');
    link(t, 's1', G1, 's2', G1);
    link(t, 's1', fa(8), 's2', fa(8));
    const hosts = [
      { id: 'h1', sw: 's1', port: 1, x: 160 },
      { id: 'h2', sw: 's1', port: 2, x: 300 },
      { id: 'h3', sw: 's2', port: 1, x: 620 },
      { id: 'h4', sw: 's2', port: 2, x: 760 },
    ];
    hosts.forEach((h, i) => {
      const d = mk(t, 'pc', `PC-${i + 1}`, h.x, 330, rng, h.id, i === 2 ? 'windows' : 'linux');
      setIp(d, `${n}.${11 + i}`, 24);
      link(t, h.id, d.ifaces[0].name, h.sw, fa(h.port));
    });
    // the outage: STP disabled on SW2 ("to speed up port start-up")
    byId(t, 's2')!.stp = { disabledVlans: [1], priority: {} };
    const access = hosts.map((h) => ({ sw: h.sw, port: fa(h.port) }));
    if (hard(mode)) {
      // an unmanaged desk switch (no STP) cabled into two wall ports
      const desk = mk(t, 'switch', 'DESK-SW', 460, 250, rng, 'desk');
      desk.stp = { disabledVlans: [1], priority: {} };
      link(t, 'desk', fa(1), 's1', fa(5));
      link(t, 'desk', fa(2), 's2', fa(5));
      access.push({ sw: 's1', port: fa(5) }, { sw: 's2', port: fa(5) });
    }
    const tasks: Task[] = [
      { id: 'reach', text: 'All four PCs reach each other again.', explain: 'Restore service first.', check: ({ topo }) => allReach(topo, [['h1', 'h3'], ['h2', 'h4'], ['h1', 'h4'], ['h1', 'h2']]) },
      { id: 'stp', text: 'Spanning tree is enabled for VLAN 1 on SW1 and SW2.', explain: 'STP is the safety net for redundant links.', check: ({ topo }) => (['s1', 's2'].every((s) => stpEnabled(byId(topo, s)!, 1)) ? { pass: true, detail: 'STP on.' } : { pass: false, detail: 'STP is disabled on a managed switch.' }) },
      { id: 'redund', text: 'Both inter-switch links are still cabled (keep the redundancy).', explain: 'Removing the redundant link "fixes" the loop by giving up resilience.', check: ({ topo }) => (topo.links.filter((l) => (l.a.dev === 's1' && l.b.dev === 's2') || (l.a.dev === 's2' && l.b.dev === 's1')).length === 2 ? { pass: true, detail: 'Two uplinks present.' } : { pass: false, detail: 'An inter-switch link was removed.' }) },
      { id: 'guard', text: `BPDU guard is enabled on every access port (${access.map((a) => `${byId(t, a.sw)!.hostname} ${a.port.replace('FastEthernet', 'Fa')}`).join(', ')}).`, explain: 'Prevents the next rogue switch from causing a loop.', check: ({ topo }) => {
          for (const a of access) if (!getIface(byId(topo, a.sw)!, a.port)!.bpduguard) return { pass: false, detail: `${byId(topo, a.sw)!.hostname} ${a.port} has no BPDU guard.` };
          return { pass: true, detail: 'BPDU guard everywhere.' };
        } },
      { id: 'q', text: 'Answer: what caused every device to lose connectivity at once?', explain: 'Recognise the symptom pattern.', check: ({ answers }) => pickAnswer(answers, 'q', 'A broadcast storm from a switching loop') },
    ];
    if (hard(mode)) tasks.splice(3, 0, { id: 'desk', text: 'The ports facing DESK-SW are err-disabled (contained).', explain: 'BPDU guard shut down the rogue switch ports.', check: ({ topo }) => {
        const p1 = getIface(byId(topo, 's1')!, fa(5))!;
        const p2 = getIface(byId(topo, 's2')!, fa(5))!;
        return errDisabled(topo, byId(topo, 's1')!, p1) && errDisabled(topo, byId(topo, 's2')!, p2) ? { pass: true, detail: 'Rogue switch contained.' } : { pass: false, detail: 'DESK-SW is still connected through a forwarding port.' };
      } });
    return {
      seed,
      brief: `09:02 – "Nothing works!" Every PC on ${n}.0/24 lost connectivity at the same time. SW1 and SW2 are joined by two uplinks for redundancy (Gi0/1 and Fa0/8).${hard(mode) ? ' Facilities also mentioned someone installed a "little switch" under a desk.' : ''} Restore service, keep the redundancy, and harden the access ports.`,
      summary: hard(mode) ? 'STP off + rogue switch' : 'STP off',
      topology: t,
      tasks,
      answers: [{ id: 'q', label: 'Root cause of the outage', options: ['A broadcast storm from a switching loop', 'A duplicate IP address', 'A failed default gateway', 'A DHCP server outage'] }],
      examMinutes: 15,
      guided: [
        { title: 'Observe the symptom', device: 'PC-1', cmd: `ping -c 1 ${n}.13`, body: 'Fails – the Packet Inspector reports a broadcast storm. Even same-switch pings fail.' },
        { title: 'Check STP', device: 'SW2', cmd: 'show spanning-tree vlan 1', body: 'After enable: "Spanning tree instance … does not exist" – it was disabled.' },
        { title: 'Re-enable STP', device: 'SW2', cmd: 'spanning-tree vlan 1', body: 'In global configuration mode. STP now blocks one uplink.' },
        { title: 'Harden access ports', device: 'SW1', cmd: 'interface fa0/1', body: 'spanning-tree bpduguard enable (and portfast). Repeat on every access port of both switches.' },
        { title: 'Verify', device: 'SW1', cmd: 'show interfaces status', body: hard(mode) ? 'The ports toward DESK-SW show err-disabled.' : 'All host ports connected.' },
      ],
      hints: ['When everything fails at once in one VLAN, think loops.', 'Is spanning tree running for VLAN 1 on both switches?', 'Look at show spanning-tree and show running-config on SW1 and SW2' + (hard(mode) ? ', and at what is plugged into Fa0/5.' : '.'), 'spanning-tree vlan 1  ·  interface fa0/1 → spanning-tree bpduguard enable', `SW2: spanning-tree vlan 1\nBoth switches: on ${access.map((a) => a.port.replace('FastEthernet', 'Fa')).join(', ')} → spanning-tree bpduguard enable`],
      solution: `SW2(config)# spanning-tree vlan 1\nOn every access port of SW1 and SW2${hard(mode) ? ' (including Fa0/5 toward DESK-SW)' : ''}:\n spanning-tree bpduguard enable\n${hard(mode) ? 'BPDU guard err-disables Fa0/5 on both switches, containing the unmanaged switch loop.\n' : ''}Cause: broadcast storm from a switching loop.`,
      solve(t) {
        t = ios(t, 's2', ['spanning-tree vlan 1']);
        for (const s of ['s1', 's2']) t = ios(t, s, access.filter((a) => a.sw === s).flatMap((a) => [`interface ${a.port}`, 'spanning-tree bpduguard enable']));
        return { topo: t, answers: { q: 'A broadcast storm from a switching loop' }, events: [] };
      },
    };
  },
};

// ------------------------------------------------------------------ ADV-008
export const ADV008: FunctionalLab = {
  meta: labById('ADV-008')!,
  canonicalSeed: 108008,
  concept: `Two parallel links between switches give redundancy – but STP blocks one, wasting its bandwidth. EtherChannel bundles them into one logical port-channel, so STP sees a single link and all members forward.

LACP (802.3ad) negotiates the bundle:
  interface range fa0/7 - 8          (here: configure each port)
   channel-group 1 mode active       ← active/passive = LACP; on = static, no negotiation
  interface port-channel 1
   switchport mode trunk

Forms a bundle: active+active, active+passive, on+on. Never: passive+passive, on+active.
Members must match (mode, VLANs) – a mismatched member is suspended. Verify with show etherchannel summary: (P) = bundled, (s) = suspended, (I) = stand-alone.`,
  takeaways: ['EtherChannel = more bandwidth AND redundancy without STP blocking.', 'Use LACP (active) rather than "on" – it detects misconfiguration.', 'Configure the port-channel interface, and keep members identical.'],
  related: ['ADV-006', 'ADV-010', 'NET-013'],
  generate(seed, mode) {
    const rng = createRng(seed);
    const [na, nb] = nets(rng, 2);
    const t: Topology = { devices: [], links: [] };
    const s1 = mk(t, 'switch', 'SW-DIST', 300, 100, rng, 's1');
    const s2 = mk(t, 'switch', 'SW-ACCESS', 620, 100, rng, 's2');
    for (const s of [s1, s2]) s.vlans.push({ id: 10, name: 'DATA' }, { id: 20, name: 'VOICE' });
    link(t, 's1', fa(7), 's2', fa(7));
    link(t, 's1', fa(8), 's2', fa(8));
    for (const s of ['s1', 's2']) for (const p of [7, 8]) Object.assign(getIface(byId(t, s)!, fa(p))!, { mode: 'trunk', allowedVlans: [10, 20] });
    const hosts = [
      { id: 'd1', sw: 's1', v: 10, ip: `${na}.11`, port: 1, x: 180 },
      { id: 'v1', sw: 's1', v: 20, ip: `${nb}.11`, port: 2, x: 330 },
      { id: 'd2', sw: 's2', v: 10, ip: `${na}.12`, port: 1, x: 580 },
      { id: 'v2', sw: 's2', v: 20, ip: `${nb}.12`, port: 2, x: 740 },
    ];
    hosts.forEach((h, i) => {
      const d = mk(t, 'pc', `${h.v === 10 ? 'DATA' : 'VOICE'}-${h.sw === 's1' ? 'A' : 'B'}`, h.x, 320, rng, h.id, i === 2 ? 'windows' : 'linux');
      setIp(d, h.ip, 24);
      link(t, h.id, d.ifaces[0].name, h.sw, fa(h.port));
      getIface(byId(t, h.sw)!, fa(h.port))!.accessVlan = h.v;
    });
    if (hard(mode)) {
      for (const p of [7, 8]) getIface(s2, fa(p))!.channelGroup = { id: 1, mode: 'on' };
      Object.assign(getIface(s2, fa(8))!, { allowedVlans: [10] });
    }
    const bundle = (topo: Topology) => channels(topo).bundles.find((b) => (b.a === 's1' && b.b === 's2') || (b.a === 's2' && b.b === 's1'));
    return {
      seed,
      brief: `SW-DIST and SW-ACCESS are joined by Fa0/7 and Fa0/8 (both trunks for VLANs 10 and 20). Spanning tree blocks one of them. Bundle them with LACP into Port-channel 1 so both links carry traffic.${hard(mode) ? ' SW-ACCESS was partly configured by someone else.' : ''}`,
      summary: hard(mode) ? 'on/LACP mismatch' : 'LACP',
      topology: t,
      tasks: [
        { id: 'bundle', text: 'An LACP port-channel between the switches has both Fa0/7 and Fa0/8 bundled (P).', explain: 'Both members bundled = double bandwidth + redundancy.', check: ({ topo }) => {
            const b = bundle(topo);
            if (!b) return { pass: false, detail: 'No port-channel has formed.' };
            if (b.protocol !== 'LACP') return { pass: false, detail: 'The channel uses mode on – use LACP (active/passive).' };
            return b.links.length === 2 ? { pass: true, detail: 'Po bundled with 2 members.' } : { pass: false, detail: `Only ${b.links.length} member bundled – check for a suspended member.` };
          } },
        { id: 'stp', text: 'No inter-switch port is blocked by STP in VLAN 10 or 20.', explain: 'STP should see one logical link.', check: ({ topo }) => {
            for (const v of [10, 20]) if (Object.entries(stp(topo, v).roles).some(([k, r]) => r === 'Altn' && /FastEthernet0\/[78]$/.test(k))) return { pass: false, detail: `A member is blocking in VLAN ${v}.` };
            return { pass: true, detail: 'All members forwarding.' };
          } },
        { id: 'reach', text: 'DATA and VOICE devices reach their counterparts across the bundle.', explain: 'The bundle must carry both VLANs.', check: ({ topo }) => allReach(topo, [['d1', 'd2'], ['v1', 'v2']]) },
        { id: 'resil', text: 'If Fa0/7 fails, traffic keeps flowing (tested automatically).', explain: 'Redundancy inside the bundle.', check: ({ topo }) => {
            const c = JSON.parse(JSON.stringify(topo)) as Topology;
            getIface(byId(c, 's1')!, fa(7))!.adminUp = false;
            return allReach(c, [['d1', 'd2'], ['v1', 'v2']]);
          } },
        { id: 'q', text: 'Answer: which LACP mode combination will NOT form a channel?', explain: 'Someone has to start the negotiation.', check: ({ answers }) => pickAnswer(answers, 'q', 'passive + passive') },
      ],
      answers: [{ id: 'q', label: 'Mode pair that never bundles', options: ['active + active', 'active + passive', 'passive + passive'] }],
      examMinutes: 15,
      guided: [
        { title: 'See STP blocking', device: 'SW-ACCESS', cmd: 'show spanning-tree vlan 10', body: 'After enable: one of Fa0/7/Fa0/8 is Altn BLK.' },
        { title: 'Bundle on SW-DIST', device: 'SW-DIST', cmd: 'interface fa0/7', body: 'channel-group 1 mode active – then the same on fa0/8.' },
        { title: 'Bundle on SW-ACCESS', device: 'SW-ACCESS', cmd: 'interface fa0/7', body: 'channel-group 1 mode active (or passive) – same on fa0/8.' },
        { title: 'Configure the port-channel', device: 'SW-DIST', cmd: 'interface port-channel 1', body: 'switchport mode trunk → switchport trunk allowed vlan 10,20 (on both switches). Settings are pushed to the members.' },
        { title: 'Verify', device: 'SW-DIST', cmd: 'do show etherchannel summary', body: 'Po1(SU) LACP Fa0/7(P) Fa0/8(P).' },
      ],
      hints: ['Make the switches treat both links as one.', 'What does show etherchannel summary say on each side? Are members (P), (I) or (s)?', 'Check channel-group mode on both ends and that the members\' trunk settings match.', 'interface fa0/7 → channel-group 1 mode active', `Both switches, Fa0/7 and Fa0/8: channel-group 1 mode active\nBoth: interface port-channel 1 → switchport mode trunk → switchport trunk allowed vlan 10,20${hard(mode) ? '\n(SW-ACCESS used mode on and Fa0/8 only allowed VLAN 10.)' : ''}\nAnswer: passive + passive.`],
      solution: `SW-DIST and SW-ACCESS:\n interface fa0/7 → channel-group 1 mode active\n interface fa0/8 → channel-group 1 mode active\n interface port-channel 1 → switchport mode trunk → switchport trunk allowed vlan 10,20${hard(mode) ? '\nSW-ACCESS: replace mode on with active; fix Fa0/8 allowed VLANs via the port-channel.' : ''}\npassive + passive never forms.`,
      solve(t) {
        for (const s of ['s1', 's2']) t = ios(t, s, ['interface fa0/7', 'channel-group 1 mode active', 'interface fa0/8', 'channel-group 1 mode active', 'interface port-channel 1', 'switchport mode trunk', 'switchport trunk allowed vlan 10,20']);
        return { topo: t, answers: { q: 'passive + passive' }, events: [] };
      },
    };
  },
};

// ------------------------------------------------------------------ ADV-010 HSRP
export const ADV010: FunctionalLab = {
  meta: labById('ADV-010')!,
  canonicalSeed: 110010,
  concept: `A single default gateway is a single point of failure. HSRP lets two routers share a virtual IP (and virtual MAC 0000.0c07.acXX). Hosts use the virtual IP as their gateway; the active router answers for it, the standby takes over if the active fails.

  interface g0/0
   ip address 10.1.1.2 255.255.255.0
   standby 1 ip 10.1.1.1
   standby 1 priority 110      ← higher wins (default 100)
   standby 1 preempt           ← take the role back after recovering
   standby 1 track g0/1 20     ← lower my priority if my uplink fails

Without preempt the recovered router stays standby. Without tracking a router whose uplink died stays active and black-holes traffic.`,
  takeaways: ['Hosts point at the virtual IP, never a real router address.', 'Priority + preempt decide who is active; tracking reacts to uplink failure.', 'Make the server side redundant too – replies need a path back.'],
  related: ['ADV-008', 'ADV-014', 'NET-007'],
  generate(seed, mode) {
    const rng = createRng(seed);
    const [u, s] = nets(rng, 2);
    const t: Topology = { devices: [], links: [] };
    const r1 = mk(t, 'router', 'R1', 300, 200, rng, 'r1');
    const r2 = mk(t, 'router', 'R2', 600, 200, rng, 'r2');
    mk(t, 'switch', 'SW-USERS', 450, 330, rng, 'swu');
    mk(t, 'switch', 'SW-SERVERS', 450, 70, rng, 'sws');
    link(t, 'r1', G0, 'swu', fa(7));
    link(t, 'r2', G0, 'swu', fa(8));
    link(t, 'r1', G1, 'sws', fa(7));
    link(t, 'r2', G1, 'sws', fa(8));
    rIf(r1, G0, `${u}.2`, 24);
    rIf(r2, G0, `${u}.3`, 24);
    rIf(r1, G1, `${s}.2`, 24);
    rIf(r2, G1, `${s}.3`, 24);
    const pcs = ['PC-1', 'PC-2'].map((n, i) => {
      const d = mk(t, 'pc', n, 380 + i * 150, 440, rng, `p${i}`, i ? 'windows' : 'linux');
      setIp(d, `${u}.${20 + i}`, 24, `${u}.2`);
      link(t, d.id, d.ifaces[0].name, 'swu', fa(i + 1));
      return d;
    });
    const srv = mk(t, 'server', 'APP-SRV', 760, 70, rng, 'srv');
    setIp(srv, `${s}.80`, 24, `${s}.2`);
    srv.services = [{ name: 'nginx', proto: 'tcp', port: 80, running: true }];
    link(t, 'srv', 'eth0', 'sws', fa(1));
    if (hard(mode)) {
      r1.ifaces[0].standby = { group: 1, ip: `${u}.1`, priority: 90, preempt: false };
      r2.ifaces[0].standby = { group: 1, ip: `${u}.1`, priority: 100, preempt: false };
      hsrpSync(t);
    }
    const failTest = (topo: Topology, dev: string, ifn: string) => {
      const c = JSON.parse(JSON.stringify(topo)) as Topology;
      getIface(byId(c, dev)!, ifn)!.adminUp = false;
      hsrpSync(c);
      for (const p of pcs) if (!canReach(c, p.id, `${s}.80`).ok) return { pass: false, detail: `With ${byId(c, dev)!.hostname} ${ifn} down, ${p.hostname} cannot reach APP-SRV.` };
      return { pass: true, detail: 'Survives the failure.' };
    };
    const activeIs = (topo: Topology, ifn: string, want: string) => hsrpActive(topo, 'r1', ifn)?.dev === want || hsrpActive(topo, 'r2', ifn)?.dev === want;
    return {
      seed,
      brief: `Users (${u}.0/24) and APP-SRV (${s}.0/24) are each attached to both R1 and R2, but everyone points at R1's real addresses – if R1 fails, everything stops. Design: HSRP group 1 on the user LAN (virtual ${u}.1) and group 2 on the server LAN (virtual ${s}.1); R1 active for both (priority 110, preempt); R2 must take over group 2 if R1's user-side link fails (tracking), and both routers preempt.${hard(mode) ? ' Group 1 was started already – check it.' : ''}`,
      summary: `VIP ${u}.1 / ${s}.1`,
      topology: t,
      tasks: [
        { id: 'vips', text: `Both routers run HSRP group 1 (VIP ${u}.1) on G0/0 and group 2 (VIP ${s}.1) on G0/1.`, explain: 'Every member of the group needs the same group number and VIP.', check: ({ topo }) => {
            for (const r of ['r1', 'r2']) {
              const d = byId(topo, r)!;
              const g0 = getIface(d, G0)!.standby;
              const g1 = getIface(d, G1)!.standby;
              if (g0?.group !== 1 || g0.ip !== `${u}.1`) return { pass: false, detail: `${d.hostname} G0/0: group 1 / ${u}.1 missing.` };
              if (g1?.group !== 2 || g1.ip !== `${s}.1`) return { pass: false, detail: `${d.hostname} G0/1: group 2 / ${s}.1 missing.` };
            }
            return { pass: true, detail: 'HSRP groups configured.' };
          } },
        { id: 'active', text: 'R1 is the active router for both groups.', explain: 'Higher priority + preempt.', check: ({ topo }) => (activeIs(topo, G0, 'r1') && activeIs(topo, G1, 'r1') ? { pass: true, detail: 'R1 active for both.' } : { pass: false, detail: 'R1 is not active for both groups (check priority and preempt).' }) },
        { id: 'hosts', text: 'PCs and APP-SRV use the virtual IPs as their default gateway.', explain: 'Hosts must point at the VIP, not a real router address.', check: ({ topo }) => {
            for (const p of pcs) if (byId(topo, p.id)!.gateway !== `${u}.1`) return { pass: false, detail: `${p.hostname} gateway is ${byId(topo, p.id)!.gateway}.` };
            return byId(topo, 'srv')!.gateway === `${s}.1` ? { pass: true, detail: 'Gateways use VIPs.' } : { pass: false, detail: `APP-SRV gateway is ${byId(topo, 'srv')!.gateway}.` };
          } },
        { id: 'fail1', text: 'If R1 G0/0 (user side) fails, PCs still reach APP-SRV (tested automatically).', explain: 'Needs group 1 failover AND group 2 to move (tracking), or replies have no way back.', check: ({ topo }) => failTest(topo, 'r1', G0) },
        { id: 'fail2', text: 'If R1 G0/1 (server side) fails, PCs still reach APP-SRV.', explain: 'The other direction – group 1 must move too.', check: ({ topo }) => failTest(topo, 'r1', G1) },
        { id: 'reach', text: 'Normal operation: PCs can browse APP-SRV.', explain: 'Baseline.', check: ({ topo }) => allReach(topo, pcs.map((p) => [p.id, 'srv'] as [string, string])) },
      ],
      answers: [],
      examMinutes: 25,
      guided: [
        { title: 'Group 1 on R1', device: 'R1', cmd: 'interface g0/0', body: `standby 1 ip ${u}.1 → standby 1 priority 110 → standby 1 preempt → standby 1 track g0/1 20` },
        { title: 'Group 2 on R1', device: 'R1', cmd: 'interface g0/1', body: `standby 2 ip ${s}.1 → standby 2 priority 110 → standby 2 preempt → standby 2 track g0/0 20` },
        { title: 'R2', device: 'R2', cmd: 'interface g0/0', body: `standby 1 ip ${u}.1 → standby 1 preempt; interface g0/1 → standby 2 ip ${s}.1 → standby 2 preempt` },
        { title: 'Point hosts at the VIP', device: 'PC-1', cmd: 'sudo ip route del default', body: `then sudo ip route add default via ${u}.1. PC-2: netsh … static <ip> 255.255.255.0 ${u}.1. APP-SRV: gateway ${s}.1.` },
        { title: 'Verify', device: 'R1', cmd: 'do show standby brief', body: 'R1 Active for both groups, R2 Standby. Then shut R1 G0/1 and watch R2 take over both (tracking + preempt).' },
      ],
      hints: ['Hosts need a gateway address that can move between routers.', 'show standby brief on both routers: who is active for each group, and why?', 'Check priority, preempt and track on both routers, and every host\'s gateway.', `interface g0/0 → standby 1 ip ${u}.1 → standby 1 priority 110 → standby 1 preempt → standby 1 track g0/1 20`, `R1 g0/0: standby 1 ip ${u}.1 / priority 110 / preempt / track g0/1 20\nR1 g0/1: standby 2 ip ${s}.1 / priority 110 / preempt / track g0/0 20\nR2 g0/0: standby 1 ip ${u}.1 / preempt\nR2 g0/1: standby 2 ip ${s}.1 / preempt\nHosts: gateway ${u}.1, APP-SRV gateway ${s}.1`],
      solution: `R1:\n interface g0/0 → standby 1 ip ${u}.1 / standby 1 priority 110 / standby 1 preempt / standby 1 track g0/1 20\n interface g0/1 → standby 2 ip ${s}.1 / standby 2 priority 110 / standby 2 preempt / standby 2 track g0/0 20\nR2:\n interface g0/0 → standby 1 ip ${u}.1 / standby 1 preempt${hard(mode) ? ' / standby 1 priority 100' : ''}\n interface g0/1 → standby 2 ip ${s}.1 / standby 2 preempt\nHosts → gateway ${u}.1; APP-SRV → gateway ${s}.1.${hard(mode) ? '\n(The pre-existing group had R1 at priority 90 and no preempt.)' : ''}`,
      solve(t) {
        t = ios(t, 'r2', ['interface g0/0', `standby 1 ip ${u}.1`, 'standby 1 priority 100', 'standby 1 preempt', 'interface g0/1', `standby 2 ip ${s}.1`, 'standby 2 preempt']);
        t = ios(t, 'r1', ['interface g0/0', `standby 1 ip ${u}.1`, 'standby 1 priority 110', 'standby 1 preempt', 'standby 1 track g0/1 20', 'interface g0/1', `standby 2 ip ${s}.1`, 'standby 2 priority 110', 'standby 2 preempt', 'standby 2 track g0/0 20']);
        t = runOn(t, 'p0', ['sudo ip route del default', `sudo ip route add default via ${u}.1`]);
        t = runOn(t, 'p1', [`netsh interface ip set address name="Ethernet0" static ${u}.21 255.255.255.0 ${u}.1`]);
        t = runOn(t, 'srv', ['sudo ip route del default', `sudo ip route add default via ${s}.1`]);
        return { topo: t, answers: {}, events: [] };
      },
    };
  },
};

export { G0 };
