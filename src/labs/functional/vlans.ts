// NET-011 – NET-014: VLANs, access ports, trunks, inter-VLAN routing.
import { getIface } from '../../engine/network';
import { createRng } from '../../engine/rng';
import type { Topology } from '../../engine/types';
import { labById } from '../catalog';
import type { FunctionalLab, Task } from '../types';
import { allReach, byId, fa, G0, G1, hard, ios, link, mk, nets, notReach, pickAnswer, setIp } from './common';

const VLAN_NAMES = ['SALES', 'ENGINEERING', 'FINANCE', 'HR', 'VOICE', 'GUEST', 'PRINTERS', 'CAMERAS', 'OT-CELL', 'MGMT'];

function vlanPlan(seed: number, n: number) {
  const rng = createRng(seed);
  const ids = rng.shuffle([10, 20, 30, 40, 50, 60, 70, 99, 110, 120]).slice(0, n).sort((a, b) => a - b);
  const names = rng.shuffle(VLAN_NAMES).slice(0, n);
  return { rng, plan: ids.map((id, i) => ({ id, name: names[i] })) };
}

// ------------------------------------------------------------------ NET-011
export const NET011: FunctionalLab = {
  meta: labById('NET-011')!,
  canonicalSeed: 11011,
  concept: `A VLAN is a separate broadcast domain inside one physical switch. Frames in VLAN 10 are never flooded to ports in VLAN 20, so hosts in different VLANs cannot talk without a router – even if they are cabled to the same switch.

On Cisco switches:  vlan 10  →  name SALES  creates and names a VLAN (stored in the VLAN database). VLAN 1 is the default and cannot be deleted. "show vlan brief" lists VLANs and their access ports.`,
  takeaways: ['A VLAN = a broadcast domain.', 'VLAN 1 always exists; create the others explicitly and name them.', 'Assigning a port to a VLAN that does not exist creates it automatically (with a generic name).'],
  related: ['NET-012', 'NET-013'],
  generate(seed, mode) {
    const { rng, plan } = vlanPlan(seed, hard(mode) ? 4 : 3);
    const t: Topology = { devices: [], links: [] };
    const sw = mk(t, 'switch', rng.pick(['SW-ACCESS1', 'SW-FLOOR3', 'SW-IDF2']), 450, 200, rng, 'sw');
    if (hard(mode)) {
      // leftovers from the old design: one stale VLAN to remove and one misnamed VLAN
      sw.vlans.push({ id: 999, name: 'OLD-TEST' }, { id: plan[0].id, name: 'VLAN' + String(plan[0].id).padStart(4, '0') });
    }
    const tasks: Task[] = plan.map((v) => ({
      id: `v${v.id}`,
      text: `VLAN ${v.id} exists and is named ${v.name}.`,
      explain: 'VLAN IDs and names are part of the documented design; names make show output readable.',
      check: ({ topo }) => {
        const x = byId(topo, 'sw')!.vlans.find((y) => y.id === v.id);
        return !x ? { pass: false, detail: `VLAN ${v.id} does not exist.` } : x.name !== v.name ? { pass: false, detail: `VLAN ${v.id} is named ${x.name}.` } : { pass: true, detail: `VLAN ${v.id} ${v.name} ✓` };
      },
    }));
    tasks.push({ id: 'clean', text: 'No VLANs exist other than VLAN 1 and the planned VLANs.', explain: 'Stale VLANs are clutter and an audit finding.', check: ({ topo }) => {
      const extra = byId(topo, 'sw')!.vlans.filter((v) => v.id !== 1 && !plan.some((p) => p.id === v.id));
      return extra.length ? { pass: false, detail: `Unexpected VLAN(s): ${extra.map((v) => v.id).join(', ')}` } : { pass: true, detail: 'VLAN database matches the plan.' };
    } });
    tasks.push({ id: 'q', text: `Answer: how many broadcast domains does this switch provide once the plan is applied (count VLAN 1)?`, explain: 'Each VLAN is its own broadcast domain.', check: ({ answers }) => pickAnswer(answers, 'q', String(plan.length + 1)) });
    return {
      seed,
      brief: `Create the VLAN database on ${sw.hostname} for the new floor:\n${plan.map((v) => `  VLAN ${v.id} – ${v.name}`).join('\n')}${hard(mode) ? '\nThe switch was used in a test lab before – make the database match the plan exactly.' : ''}`,
      summary: plan.map((v) => v.id).join(','),
      topology: t,
      tasks,
      answers: [{ id: 'q', label: 'Broadcast domains', placeholder: 'number' }],
      examMinutes: 8,
      guided: [
        { title: 'Look at the default database', device: sw.hostname, cmd: 'show vlan brief', body: 'After "enable". Only VLAN 1 (default) exists and holds every port.' },
        { title: 'Create a VLAN', device: sw.hostname, cmd: `vlan ${plan[0].id}`, body: `In configuration mode. The prompt becomes (config-vlan)#. Then: name ${plan[0].name}` },
        { title: 'Repeat for the others', body: plan.slice(1).map((v) => `vlan ${v.id} → name ${v.name}`).join('\n') },
        { title: 'Verify', device: sw.hostname, cmd: 'do show vlan brief', body: 'Each VLAN listed, active, with its name (no ports yet – that is the next lab).' },
      ],
      hints: ['VLANs are created in global configuration mode.', 'What does show vlan brief list today?', 'Compare every VLAN ID and name with the plan; remove anything extra with "no vlan".', `vlan ${plan[0].id} → name ${plan[0].name}`, plan.map((v) => `vlan ${v.id} / name ${v.name}`).join('\n') + (hard(mode) ? '\nno vlan 999' : '') + `\nAnswer: ${plan.length + 1}`],
      solution: plan.map((v) => `vlan ${v.id}\n name ${v.name}`).join('\n') + (hard(mode) ? '\nno vlan 999' : '') + `\nBroadcast domains: ${plan.length + 1} (each VLAN incl. VLAN 1).`,
      solve(t) {
        t = ios(t, 'sw', [...(hard(mode) ? ['no vlan 999'] : []), ...plan.flatMap((v) => [`vlan ${v.id}`, `name ${v.name}`, 'exit'])]);
        return { topo: t, answers: { q: String(plan.length + 1) }, events: [] };
      },
    };
  },
};

// ------------------------------------------------------------------ NET-012
export const NET012: FunctionalLab = {
  meta: labById('NET-012')!,
  canonicalSeed: 12012,
  concept: `An access port carries exactly one VLAN, untagged. Hosts don't know VLANs exist – the switch decides.

  interface fa0/3
   switchport mode access
   switchport access vlan 30

VLANs isolate even hosts that share an IP subnet: two machines with 10.0.0.5/24 and 10.0.0.6/24 in different VLANs cannot ARP for each other. That is how guest or IoT devices are kept away from staff machines on the same switch.`,
  takeaways: ['Access port = one untagged VLAN.', 'VLAN isolation works at Layer 2, regardless of IP addressing.', 'Unused ports should not sit in an active production VLAN.'],
  related: ['NET-011', 'NET-013', 'SEC-007'],
  generate(seed, mode) {
    const rng = createRng(seed);
    const [n] = nets(rng, 1);
    const staffV = rng.pick([10, 20, 110]);
    const guestV = rng.pick([30, 40, 90]);
    const t: Topology = { devices: [], links: [] };
    const sw = mk(t, 'switch', 'SW-LOBBY', 450, 120, rng, 'sw');
    sw.vlans.push({ id: staffV, name: 'STAFF' }, { id: guestV, name: 'GUEST' });
    const ports = rng.shuffle([1, 2, 3, 4, 5, 6, 7, 8]).slice(0, 4);
    const hosts = [
      { id: 's1', name: 'STAFF-PC1', v: staffV },
      { id: 's2', name: 'STAFF-PC2', v: staffV },
      { id: 'g1', name: 'GUEST-KIOSK', v: guestV },
      { id: 'g2', name: 'GUEST-LAPTOP', v: guestV },
    ].map((h, i) => ({ ...h, port: ports[i] }));
    hosts.forEach((h, i) => {
      const d = mk(t, 'pc', h.name, 150 + i * 200, 330, rng, h.id, i === 1 ? 'windows' : 'linux');
      setIp(d, `${n}.${20 + i * 7}`, 24);
      link(t, h.id, d.ifaces[0].name, 'sw', fa(h.port));
    });
    if (hard(mode)) {
      // previous admin put one staff PC in the guest VLAN
      getIface(sw, fa(hosts[1].port))!.accessVlan = guestV;
    }
    const tasks: Task[] = [
      ...hosts.map((h) => ({ id: `p-${h.id}`, text: `${h.name} (Fa0/${h.port}) is an access port in VLAN ${h.v}.`, challengeText: `${h.name} is in the ${h.v === staffV ? 'STAFF' : 'GUEST'} VLAN.`, explain: 'Each port must be placed in the VLAN of the device plugged into it.', check: ({ topo }: { topo: Topology }) => {
          const l = topo.links.find((x) => x.a.dev === h.id || x.b.dev === h.id)!;
          const end = l.a.dev === 'sw' ? l.a : l.b;
          const p = getIface(byId(topo, 'sw')!, end.iface)!;
          return p.mode !== 'trunk' && p.accessVlan === h.v ? { pass: true, detail: `${end.iface} in VLAN ${h.v}.` } : { pass: false, detail: `${end.iface} is ${p.mode === 'trunk' ? 'a trunk' : 'in VLAN ' + (p.accessVlan ?? 1)}.` };
        } })),
      { id: 'same', text: 'Staff PCs reach each other; guest devices reach each other.', explain: 'Same VLAN, same subnet → direct communication.', check: ({ topo }) => allReach(topo, [['s1', 's2'], ['g1', 'g2']]) },
      { id: 'iso', text: 'No guest device can reach any staff PC.', explain: 'This is the security requirement behind the VLANs.', check: ({ topo }) => {
          for (const g of ['g1', 'g2']) for (const s of ['s1', 's2']) {
            const r = notReach(topo, g, s, 'guests must be isolated from staff');
            if (!r.pass) return r;
          }
          return { pass: true, detail: 'Guests are isolated from staff.' };
        } },
    ];
    return {
      seed,
      brief: `All four lobby devices share ${n}.0/24 and currently sit in VLAN 1, so guests can reach staff machines. Security policy: STAFF devices in VLAN ${staffV}, GUEST devices in VLAN ${guestV}. The VLANs exist already. Ports: ${hosts.map((h) => `${h.name}=Fa0/${h.port}`).join(', ')}.`,
      summary: `staff ${staffV} / guest ${guestV}`,
      topology: t,
      tasks,
      answers: [],
      examMinutes: 12,
      guided: [
        { title: 'Prove the problem', device: 'GUEST-KIOSK', cmd: `ping -c 1 ${n}.20`, body: 'The kiosk can reach a staff PC – everything is in VLAN 1.' },
        { title: 'Assign a staff port', device: 'SW-LOBBY', cmd: `interface fa0/${hosts[0].port}`, body: `enable → conf t → interface fa0/${hosts[0].port} → switchport mode access → switchport access vlan ${staffV}` },
        { title: 'Assign the rest', body: hosts.slice(1).map((h) => `Fa0/${h.port} → VLAN ${h.v}`).join('\n') },
        { title: 'Verify isolation', device: 'GUEST-KIOSK', cmd: `ping -c 1 ${n}.20`, body: 'Now fails: different broadcast domain. Guest-to-guest still works.' },
        { title: 'Check the table', device: 'SW-LOBBY', cmd: 'do show vlan brief', body: 'Ports listed under the right VLANs.' },
      ],
      hints: ['Ports – not IP addresses – decide VLAN membership.', 'show vlan brief: which VLAN is each port in?', 'Find each device\'s switch port in the topology, then compare with the policy.', `interface fa0/${hosts[0].port} → switchport mode access → switchport access vlan ${staffV}`, hosts.map((h) => `Fa0/${h.port}: switchport access vlan ${h.v}`).join('\n')],
      solution: hosts.map((h) => `interface fa0/${h.port}\n switchport mode access\n switchport access vlan ${h.v}`).join('\n'),
      solve(t) {
        t = ios(t, 'sw', hosts.flatMap((h) => [`interface fa0/${h.port}`, 'switchport mode access', `switchport access vlan ${h.v}`]));
        return { topo: t, answers: {}, events: [] };
      },
    };
  },
};

// ------------------------------------------------------------------ NET-013
export const NET013: FunctionalLab = {
  meta: labById('NET-013')!,
  canonicalSeed: 13013,
  concept: `A trunk carries many VLANs over one link by adding an 802.1Q tag (VLAN ID) to each frame. Frames in the native VLAN (VLAN 1 by default) travel untagged.

  interface g0/1
   switchport mode trunk
   switchport trunk allowed vlan 10,20

Both ends must be trunks. If one end is an access port, only one VLAN's traffic gets through. Restricting the allowed list is good practice: only VLANs that need to cross the link should be carried.`,
  takeaways: ['Trunks connect switches (and routers) and carry multiple VLANs.', 'Both ends must agree.', 'Prune the allowed list to what is needed.'],
  related: ['NET-012', 'NET-014', 'ADV-006'],
  generate(seed, mode) {
    const rng = createRng(seed);
    const [na, nb] = nets(rng, 2);
    const v = rng.shuffle([10, 20, 30, 40, 50]).slice(0, 2).sort((a, b) => a - b);
    const unused = rng.pick([60, 70, 99]);
    const t: Topology = { devices: [], links: [] };
    for (const [id, x] of [['sw1', 250], ['sw2', 650]] as const) {
      const s = mk(t, 'switch', id === 'sw1' ? 'SW-CORE' : 'SW-EDGE', x, 120, rng, id);
      s.vlans.push({ id: v[0], name: 'USERS' }, { id: v[1], name: 'VOICE' }, { id: unused, name: 'LEGACY' });
    }
    link(t, 'sw1', G1, 'sw2', G1);
    const hosts = [
      { id: 'u1', sw: 'sw1', vlan: v[0], ip: `${na}.11`, x: 120 },
      { id: 'p1', sw: 'sw1', vlan: v[1], ip: `${nb}.11`, x: 340 },
      { id: 'u2', sw: 'sw2', vlan: v[0], ip: `${na}.12`, x: 560 },
      { id: 'p2', sw: 'sw2', vlan: v[1], ip: `${nb}.12`, x: 780 },
    ];
    hosts.forEach((h, i) => {
      const d = mk(t, 'pc', `${h.vlan === v[0] ? 'USER' : 'PHONE'}-${h.sw === 'sw1' ? 'A' : 'B'}`, h.x, 330, rng, h.id, i === 2 ? 'windows' : 'linux');
      setIp(d, h.ip, 24);
      link(t, h.id, d.ifaces[0].name, h.sw, fa(i % 2 === 0 ? 1 : 2));
      getIface(byId(t, h.sw)!, fa(i % 2 === 0 ? 1 : 2))!.accessVlan = h.vlan;
    });
    if (hard(mode)) {
      // one end already trunking but missing the voice VLAN
      Object.assign(getIface(byId(t, 'sw1')!, G1)!, { mode: 'trunk', allowedVlans: [v[0], unused] });
    }
    const trunkOk = (sw: string) => ({ topo }: { topo: Topology }) => {
      const p = getIface(byId(topo, sw)!, G1)!;
      if (p.mode !== 'trunk') return { pass: false, detail: `${byId(topo, sw)!.hostname} Gi0/1 is not a trunk.` };
      const al = p.allowedVlans === 'all' || !p.allowedVlans ? 'all' : p.allowedVlans;
      if (al === 'all') return { pass: false, detail: `${byId(topo, sw)!.hostname} Gi0/1 allows all VLANs – restrict it to ${v.join(',')}.` };
      const ok = v.every((x) => al.includes(x)) && al.every((x) => v.includes(x) || x === 1);
      return ok ? { pass: true, detail: `${byId(topo, sw)!.hostname} trunk allows ${al.join(',')}.` } : { pass: false, detail: `${byId(topo, sw)!.hostname} Gi0/1 allows ${al.join(',')} – required: ${v.join(',')} only.` };
    };
    return {
      seed,
      brief: `Users (VLAN ${v[0]}, ${na}.0/24) and phones (VLAN ${v[1]}, ${nb}.0/24) are spread over SW-CORE and SW-EDGE, joined by Gi0/1 ↔ Gi0/1. Make the uplink carry exactly VLANs ${v.join(' and ')} (VLAN ${unused} must not cross).`,
      summary: `trunk ${v.join(',')}`,
      topology: t,
      tasks: [
        { id: 't1', text: `SW-CORE Gi0/1 is a trunk allowing only VLANs ${v.join(',')}.`, explain: 'Trunk mode + pruned allowed list.', check: trunkOk('sw1') },
        { id: 't2', text: `SW-EDGE Gi0/1 is a trunk allowing only VLANs ${v.join(',')}.`, explain: 'Both ends must trunk.', check: trunkOk('sw2') },
        { id: 'reach', text: 'Same-VLAN devices on different switches reach each other.', explain: 'Proves both VLANs cross the trunk.', check: ({ topo }) => allReach(topo, [['u1', 'u2'], ['p1', 'p2']]) },
        { id: 'q', text: 'Answer: in which VLAN do untagged frames on this trunk travel by default?', explain: 'The native VLAN – VLAN 1 unless changed.', check: ({ answers }) => pickAnswer(answers, 'q', '1') },
      ],
      answers: [{ id: 'q', label: 'Default native VLAN', options: ['1', String(v[0]), String(v[1]), '4094'] }],
      examMinutes: 12,
      guided: [
        { title: 'Prove the problem', device: 'USER-A', cmd: `ping -c 1 ${na}.12`, body: 'Fails: the uplink is an access port in VLAN 1, so VLAN ' + v[0] + ' frames never cross.' },
        { title: 'Trunk one end', device: 'SW-CORE', cmd: 'interface g0/1', body: `switchport mode trunk → switchport trunk allowed vlan ${v.join(',')}` },
        { title: 'Trunk the other end', device: 'SW-EDGE', cmd: 'interface g0/1', body: 'Same commands.' },
        { title: 'Verify', device: 'SW-CORE', cmd: 'do show interfaces trunk', body: `Gi0/1 trunking, vlans allowed ${v.join(',')}.` },
      ],
      hints: ['One link must carry several VLANs.', 'What mode is Gi0/1 in on each switch? (show interfaces trunk / show running-config)', 'Check both ends and the allowed VLAN list on each.', `interface g0/1 → switchport mode trunk → switchport trunk allowed vlan ${v.join(',')}`, `Both switches: interface g0/1 / switchport mode trunk / switchport trunk allowed vlan ${v.join(',')}. Native VLAN: 1.`],
      solution: `SW-CORE and SW-EDGE:\ninterface g0/1\n switchport mode trunk\n switchport trunk allowed vlan ${v.join(',')}\nNative VLAN by default: 1`,
      solve(t) {
        for (const s of ['sw1', 'sw2']) t = ios(t, s, ['interface g0/1', 'switchport mode trunk', `switchport trunk allowed vlan ${v.join(',')}`]);
        return { topo: t, answers: { q: '1' }, events: [] };
      },
    };
  },
};

// ------------------------------------------------------------------ NET-014
export const NET014: FunctionalLab = {
  meta: labById('NET-014')!,
  canonicalSeed: 14014,
  concept: `Hosts in different VLANs need a router. "Router-on-a-stick" uses ONE physical router port, configured as several sub-interfaces – one per VLAN:

  interface g0/0
   no shutdown
  interface g0/0.10
   encapsulation dot1Q 10
   ip address 10.10.0.1 255.255.255.0

The switch port facing the router must be a trunk so tagged frames reach it. Each sub-interface address is the default gateway for its VLAN.`,
  takeaways: ['One sub-interface per VLAN, each with encapsulation dot1Q <vlan>.', 'The physical parent must be no shutdown.', 'The switch side must trunk the VLANs.'],
  related: ['NET-013', 'NET-015', 'ADV-014'],
  generate(seed, mode) {
    const rng = createRng(seed);
    const [na, nb] = nets(rng, 2);
    const v = rng.shuffle([10, 20, 30, 40, 50, 100]).slice(0, 2).sort((a, b) => a - b);
    const t: Topology = { devices: [], links: [] };
    mk(t, 'router', 'R1', 450, 70, rng, 'r1');
    const sw = mk(t, 'switch', 'SW1', 450, 200, rng, 'sw');
    sw.vlans.push({ id: v[0], name: 'STAFF' }, { id: v[1], name: 'LAB' });
    link(t, 'r1', G0, 'sw', G1);
    const hosts = [
      { id: 'a1', vlan: v[0], ip: `${na}.21`, gw: `${na}.1`, name: 'STAFF-1' },
      { id: 'a2', vlan: v[0], ip: `${na}.22`, gw: `${na}.1`, name: 'STAFF-2' },
      { id: 'b1', vlan: v[1], ip: `${nb}.21`, gw: `${nb}.1`, name: 'LAB-1' },
      { id: 'b2', vlan: v[1], ip: `${nb}.22`, gw: `${nb}.1`, name: 'LAB-SRV' },
    ];
    hosts.forEach((h, i) => {
      const d = mk(t, i === 3 ? 'server' : 'pc', h.name, 150 + i * 200, 340, rng, h.id, i === 1 ? 'windows' : 'linux');
      setIp(d, h.ip, 24, h.gw);
      link(t, h.id, d.ifaces[0].name, 'sw', fa(i + 1));
      getIface(sw, fa(i + 1))!.accessVlan = h.vlan;
    });
    if (hard(mode)) {
      // switch side done but with a wrong allowed list; one router sub-interface half-configured with the wrong VID
      Object.assign(getIface(sw, G1)!, { mode: 'trunk', allowedVlans: [v[0]] });
      byId(t, 'r1')!.ifaces.push({ name: `${G0}.${v[1]}`, mac: getIface(byId(t, 'r1')!, G0)!.mac, adminUp: true, parent: G0, vlan: v[1] + 1, ip: `${nb}.1`, prefix: 24 });
    }
    const subCheck = (vid: number, gw: string) => ({ topo }: { topo: Topology }) => {
      const r = byId(topo, 'r1')!;
      const s = r.ifaces.find((i) => i.parent && i.vlan === vid);
      if (!s) return { pass: false, detail: `No R1 sub-interface with encapsulation dot1Q ${vid}.` };
      if (s.ip !== gw || s.prefix !== 24) return { pass: false, detail: `${s.name} has ${s.ip ?? 'no address'}${s.prefix ? '/' + s.prefix : ''}; expected ${gw}/24.` };
      if (!getIface(r, s.parent!)!.adminUp) return { pass: false, detail: `${s.parent} is shut down.` };
      return { pass: true, detail: `${s.name}: VLAN ${vid}, ${gw}/24.` };
    };
    return {
      seed,
      brief: `SW1 has STAFF (VLAN ${v[0]}, ${na}.0/24) and LAB (VLAN ${v[1]}, ${nb}.0/24). Hosts use .1 as their gateway. R1 Gi0/0 is cabled to SW1 Gi0/1. Configure router-on-a-stick so the VLANs can reach each other.${hard(mode) ? ' Someone started this – check their work.' : ''}`,
      summary: `VLAN ${v.join('/')}`,
      topology: t,
      tasks: [
        { id: 'trunk', text: `SW1 Gi0/1 is a trunk carrying VLANs ${v.join(' and ')}.`, explain: 'Tagged frames must reach the router.', check: ({ topo }) => {
            const p = getIface(byId(topo, 'sw')!, G1)!;
            const al = p.allowedVlans;
            return p.mode === 'trunk' && (al === 'all' || !al || v.every((x) => al.includes(x))) ? { pass: true, detail: 'Trunk carries both VLANs.' } : { pass: false, detail: `Gi0/1 is ${p.mode === 'trunk' ? 'a trunk missing VLAN(s)' : 'not a trunk'}.` };
          } },
        { id: 's1', text: `R1 sub-interface for VLAN ${v[0]} with gateway ${na}.1/24.`, explain: 'encapsulation dot1Q must match the VLAN ID.', check: subCheck(v[0], `${na}.1`) },
        { id: 's2', text: `R1 sub-interface for VLAN ${v[1]} with gateway ${nb}.1/24.`, explain: 'One sub-interface per VLAN.', check: subCheck(v[1], `${nb}.1`) },
        { id: 'reach', text: 'Hosts in each VLAN reach hosts in the other.', explain: 'Inter-VLAN routing works end to end.', check: ({ topo }) => allReach(topo, [['a1', 'b1'], ['a2', 'b2'], ['a1', 'b2']]) },
      ],
      answers: [],
      examMinutes: 15,
      guided: [
        { title: 'Trunk to the router', device: 'SW1', cmd: 'interface g0/1', body: `switchport mode trunk (optionally: switchport trunk allowed vlan ${v.join(',')})` },
        { title: 'Enable the parent', device: 'R1', cmd: 'interface g0/0', body: 'no shutdown – the sub-interfaces depend on it.' },
        { title: `Sub-interface for VLAN ${v[0]}`, device: 'R1', cmd: `interface g0/0.${v[0]}`, body: `encapsulation dot1Q ${v[0]} → ip address ${na}.1 255.255.255.0` },
        { title: `Sub-interface for VLAN ${v[1]}`, device: 'R1', cmd: `interface g0/0.${v[1]}`, body: `encapsulation dot1Q ${v[1]} → ip address ${nb}.1 255.255.255.0` },
        { title: 'Verify', device: 'R1', cmd: 'do show ip route', body: 'Two connected routes via the sub-interfaces. Ping across VLANs.' },
      ],
      hints: ['One physical link, several VLANs: think tags and sub-interfaces.', 'Is the switch port to the router a trunk? Does R1 have a sub-interface per VLAN with the right dot1Q tag?', 'Check SW1 Gi0/1, R1 Gi0/0 state, and every R1 sub-interface\'s encapsulation and address.', `interface g0/0.${v[0]} → encapsulation dot1Q ${v[0]} → ip address ${na}.1 255.255.255.0`, `SW1: int g0/1 / switchport mode trunk / switchport trunk allowed vlan ${v.join(',')}\nR1: int g0/0 / no shut / int g0/0.${v[0]} / encapsulation dot1Q ${v[0]} / ip address ${na}.1 255.255.255.0 / int g0/0.${v[1]} / encapsulation dot1Q ${v[1]} / ip address ${nb}.1 255.255.255.0`],
      solution: `SW1: interface g0/1 → switchport mode trunk → switchport trunk allowed vlan ${v.join(',')}\nR1: interface g0/0 → no shutdown\ninterface g0/0.${v[0]} → encapsulation dot1Q ${v[0]} → ip address ${na}.1 255.255.255.0\ninterface g0/0.${v[1]} → encapsulation dot1Q ${v[1]} → ip address ${nb}.1 255.255.255.0`,
      solve(t) {
        t = ios(t, 'sw', ['interface g0/1', 'switchport mode trunk', `switchport trunk allowed vlan ${v.join(',')}`]);
        t = ios(t, 'r1', ['interface g0/0', 'no shutdown', ...(hard(mode) ? [`no interface g0/0.${v[1]}`] : []), `interface g0/0.${v[0]}`, `encapsulation dot1Q ${v[0]}`, `ip address ${na}.1 255.255.255.0`, `interface g0/0.${v[1]}`, `encapsulation dot1Q ${v[1]}`, `ip address ${nb}.1 255.255.255.0`]);
        return { topo: t, answers: {}, events: [] };
      },
    };
  },
};

export { G0 };
