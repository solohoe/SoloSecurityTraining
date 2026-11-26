// NET-022 – Stop VLAN hopping and rogue STP root bridges (Network+ 4.2 / 4.3 / 2.2, Security+ 2.4).
// Three simulated conditions on lab devices: a host that sends DTP "desirable" (switch spoofing), a host that
// sends double-tagged frames from the native VLAN, and a small switch with STP priority 0 plugged into two
// desk ports. The learner defends on the switches; every check reads the live engine state (DTP/trunking,
// native VLANs, spanning tree with root guard / BPDU guard, real pings).
import { portCarries, stp } from '../../engine/l2';
import { effMode, vlanHopExposure } from '../../engine/l2sec';
import { canReach, getIface, operUp, shortIfName } from '../../engine/network';
import { createRng } from '../../engine/rng';
import type { Device, Topology } from '../../engine/types';
import { labById } from '../catalog';
import type { CheckResult, FunctionalLab, Task } from '../types';
import { byId, fa, G0, G1, G2, hard, ios, link, mk, nets, pickAnswer, rIf, runOn, setIp } from './common';
import { dhcpRequest, dnsLookup, starvationActive } from '../../engine/services';
import { broadcastDomain, connectService } from '../../engine/network';
import { BIND_OPTS, parseBindOptions } from '../../os/linux/dnscmds';
import { fileAt, linuxHost, writeAsRoot } from './linuxCommon';

const pass = (detail: string): CheckResult => ({ pass: true, detail });
const fail = (detail: string): CheckResult => ({ pass: false, detail });

export const NET022: FunctionalLab = {
  meta: labById('NET-022')!,
  canonicalSeed: 22022,
  concept: `Three more Layer 2 attacks from Network+ 4.2, and the switch settings that stop them (4.3):

• VLAN hopping by switch spoofing – many switch ports default to "dynamic auto": they become a TRUNK if the other side asks with DTP (Dynamic Trunking Protocol). An attacker's laptop that sends DTP "desirable" gets a trunk – and with it every VLAN.
  Defence on every host port:  switchport mode access  +  switchport nonegotiate
  Check: show interfaces fa0/3 switchport (Administrative / Operational Mode), show dtp interface fa0/3, show interfaces trunk.

• VLAN hopping by double tagging – the attacker sits in the NATIVE VLAN of a trunk (VLAN 1 by default) and sends a frame with two 802.1Q tags: outer = native VLAN, inner = target VLAN. The first switch strips the outer tag (native VLANs travel untagged) and sends it over the trunk; the next switch reads the inner tag and delivers it into the target VLAN. One-way, but enough for an attack.
  Defences (any of them): set the trunks' native VLAN to an UNUSED VLAN on BOTH ends (switchport trunk native vlan 999), keep users out of the native VLAN (never use VLAN 1 for hosts), or tag the native VLAN (vlan dot1q tag native). A native VLAN mismatch between the two ends of a trunk leaks traffic between VLANs – CDP reports it.

• Rogue root bridge (STP manipulation) – a switch with a lower bridge ID (priority 0) becomes root, so traffic is redirected through it (on-path) or the topology flaps.
  Defences on ports where no switch should ever appear:
    spanning-tree bpduguard enable   – a BPDU puts the port in err-disabled state
    spanning-tree guard root         – superior BPDUs make the port "root-inconsistent" (blocked) until they stop
  Never put root guard on your uplinks toward the real root – it would block them. Also set the real root deliberately (spanning-tree vlan 10 priority 4096 on the core).
Verify: show spanning-tree vlan 10 (Root ID), show spanning-tree inconsistentports, show interfaces status err-disabled.
Simulator: DTP is modelled between a port and the device on it; links between switches use their configured mode.`,
  takeaways: [
    'Host ports: switchport mode access + switchport nonegotiate – never leave them dynamic.',
    'Native VLAN: unused, identical on both ends of every trunk, and never a user VLAN.',
    'BPDU guard / root guard on access ports; root guard never on uplinks to the real root.',
    'Pin the root bridge with a low priority on the core switch.',
  ],
  related: ['NET-021', 'ADV-006', 'ADV-007', 'NET-013'],
  generate(seed, mode) {
    const rng = createRng(seed);
    const [n10, n20] = nets(rng, 2);
    const [vU, vF] = rng.pick([[10, 20], [30, 40], [110, 120], [50, 60]]);
    const t: Topology = { devices: [], links: [] };
    const core = mk(t, 'switch', 'SW-CORE', 420, 60, rng, 'core');
    const sa = mk(t, 'switch', 'SW-A', 220, 200, rng, 'sa');
    const sb = mk(t, 'switch', 'SW-B', 620, 200, rng, 'sb');
    for (const s of [core, sa, sb]) s.vlans.push({ id: vU, name: 'USERS' }, { id: vF, name: 'FINANCE' });
    const trunk = (d: Device, p: string) => Object.assign(getIface(d, p)!, { mode: 'trunk', allowedVlans: 'all' });
    link(t, 'sa', G1, 'core', fa(1));
    link(t, 'sb', G1, 'core', fa(2));
    link(t, 'sa', fa(8), 'sb', fa(8));
    for (const [d, p] of [[sa, G1], [core, fa(1)], [sb, G1], [core, fa(2)], [sa, fa(8)], [sb, fa(8)]] as [Device, string][]) trunk(d, p);
    // every desk port on the access switches is still "dynamic auto" from the factory
    for (const s of [sa, sb]) for (let k = 1; k <= 7; k++) Object.assign(getIface(s, fa(k))!, { dtp: 'auto', accessVlan: 1 });
    const host = (name: string, id: string, x: number, y: number, ip: string, prefix = 24) => {
      const d = mk(t, 'pc', name, x, y, rng, id, 'linux');
      setIp(d, ip, prefix);
      return d;
    };
    const ports = { a: rng.shuffle([1, 2, 3, 4, 5, 6, 7]), b: rng.shuffle([1, 2, 3, 4, 5, 6, 7]) };
    const plug = (d: Device, sw: 'sa' | 'sb', vlan?: number) => {
      const p = fa(ports[sw === 'sa' ? 'a' : 'b'].shift()!);
      link(t, d.id, d.ifaces[0].name, sw, p);
      if (vlan) getIface(byId(t, sw)!, p)!.accessVlan = vlan;
      return p;
    };
    // legitimate users and servers
    const user = host('USER1', 'u1', 100, 380, `${n10}.${rng.int(20, 60)}`);
    plug(user, 'sa', vU);
    const fin = host('FIN1', 'f1', 560, 380, `${n20}.${rng.int(20, 60)}`);
    plug(fin, 'sb', vF);
    const srvU = host('APP-SRV', 'su', 330, 20, `${n10}.${rng.int(200, 250)}`);
    link(t, 'su', 'eth0', 'core', fa(3));
    Object.assign(getIface(core, fa(3))!, { accessVlan: vU });
    const srvF = host('FIN-SRV', 'sf', 520, 20, `${n20}.${rng.int(200, 250)}`);
    link(t, 'sf', 'eth0', 'core', fa(4));
    Object.assign(getIface(core, fa(4))!, { accessVlan: vF });
    // attackers
    const dtpName = rng.pick(['VISITOR-LT', 'KIOSK-12', 'TEMP-LAPTOP', 'CONTRACTOR-7']);
    const dblName = rng.pick(['MEETING-PC', 'LAB-BENCH-3', 'SPARE-DESK', 'PRINTER-OLD']);
    const atk1 = host(dtpName, 'atk1', 240, 380, `${n10}.${rng.int(100, 150)}`);
    atk1.attack = { dtpSpoof: true };
    const dtpPort = plug(atk1, 'sa', vU);
    const atk2 = host(dblName, 'atk2', 700, 380, `169.254.${rng.int(1, 254)}.${rng.int(1, 254)}`, 16);
    atk2.attack = { doubleTag: vF };
    const dblPort = plug(atk2, 'sb'); // left in VLAN 1 – the trunks' native VLAN
    const rogue = mk(t, 'switch', rng.pick(['DESK-SW', 'MINI-SW', 'HUB-8P']), 420, 300, rng, 'rogue');
    rogue.ifaces[0].mac = '00:00:0c:00:00:01'; // the lowest possible bridge MAC
    rogue.vlans.push({ id: vU, name: 'v' }, { id: vF, name: 'v2' });
    rogue.stp = { disabledVlans: [], priority: { '1': 0, [vU]: 0, [vF]: 0 } };
    for (const k of [1, 2]) Object.assign(getIface(rogue, fa(k))!, { mode: 'trunk', allowedVlans: 'all' });
    const rogueA = plug(rogue, 'sa'); // from the rogue's Fa0/1
    const rogueB = fa(ports.b.shift()!);
    link(t, 'rogue', fa(2), 'sb', rogueB);
    const hostPorts = () => ({ sa: t.links.filter((l) => l.b.dev === 'sa' && l.b.iface.startsWith('Fast') && l.b.iface !== fa(8)).map((l) => l.b.iface), sb: t.links.filter((l) => l.b.dev === 'sb' && l.b.iface.startsWith('Fast') && l.b.iface !== fa(8)).map((l) => l.b.iface) });
    const hp = hostPorts();
    const userVlans = [1, vU, vF];
    const up = (topo: Topology) => (sw: string, p: string) => operUp(topo, sw, p);

    const tasks: Task[] = [
      { id: 'dtp', text: 'No desk port on SW-A or SW-B can become a trunk: every host-facing port is a static access port with DTP off.', challengeText: 'Switch spoofing (DTP) is no longer possible on any desk port.', explain: 'switchport mode access + switchport nonegotiate', check: ({ topo }) => {
          const ex = vlanHopExposure(topo, up(topo)).filter((e) => e.kind === 'dtp');
          if (ex.length) return fail(`${byId(topo, ex[0].attacker)!.hostname} still negotiates a trunk on ${byId(topo, ex[0].sw)!.hostname} ${shortIfName(ex[0].port)} and reaches VLANs ${ex[0].vlans.join(', ')}.`);
          for (const [sw, list] of Object.entries(hp)) for (const p of list) {
            const i = getIface(byId(topo, sw)!, p)!;
            if (i.dtp) return fail(`${byId(topo, sw)!.hostname} ${shortIfName(p)} is still "dynamic ${i.dtp}".`);
          }
          return pass('All desk ports are static access ports.');
        } },
      { id: 'dbl', text: 'Double tagging is no longer possible, and the native VLAN is identical on both ends of every trunk.', explain: 'Unused native VLAN on all trunks (both ends), users never in the native VLAN – or vlan dot1q tag native.', check: ({ topo }) => {
          const ex = vlanHopExposure(topo, up(topo)).filter((e) => e.kind === 'double-tag');
          if (ex.length) return fail(`${byId(topo, ex[0].attacker)!.hostname} (VLAN ${getIface(byId(topo, ex[0].sw)!, ex[0].port)!.accessVlan ?? 1}) can still double-tag into VLAN ${ex[0].vlans[0]} over ${byId(topo, ex[0].sw)!.hostname} ${shortIfName(ex[0].via!)} (native VLAN ${getIface(byId(topo, ex[0].sw)!, ex[0].via!)!.nativeVlan ?? 1}).`);
          for (const l of topo.links) {
            const A = byId(topo, l.a.dev)!;
            const B = byId(topo, l.b.dev)!;
            if (A.kind !== 'switch' || B.kind !== 'switch' || l.a.dev === 'rogue' || l.b.dev === 'rogue') continue;
            const ia = getIface(A, l.a.iface)!;
            const ib = getIface(B, l.b.iface)!;
            if (ia.mode === 'trunk' && ib.mode === 'trunk' && (ia.nativeVlan ?? 1) !== (ib.nativeVlan ?? 1)) return fail(`Native VLAN mismatch on ${A.hostname} ${shortIfName(ia.name)} (${ia.nativeVlan ?? 1}) ↔ ${B.hostname} ${shortIfName(ib.name)} (${ib.nativeVlan ?? 1}).`);
          }
          return pass('No double-tagging path; native VLANs match.');
        } },
      { id: 'root', text: `SW-CORE is the root bridge for VLANs 1, ${vU} and ${vF} in the legitimate network.`, explain: 'spanning-tree vlan N priority 4096 (or root primary) on SW-CORE – and keep the rogue out.', check: ({ topo }) => {
          for (const v of userVlans) {
            const r = stp(topo, v).rootOf['sa'];
            if (r !== 'core') return fail(`VLAN ${v}: the root bridge seen by SW-A is ${byId(topo, r ?? '')?.hostname ?? 'none'}, not SW-CORE.`);
          }
          return pass('SW-CORE is root.');
        } },
      { id: 'rogue', text: 'The rogue switch is contained: none of its links forwards traffic (err-disabled or root-inconsistent).', explain: 'BPDU guard or root guard on the desk ports.', check: ({ topo }) => {
          for (const [sw, p] of [['sa', rogueA], ['sb', rogueB]] as [string, string][]) {
            if (!operUp(topo, sw, p)) continue;
            const S = byId(topo, sw)!;
            const i = getIface(S, p)!;
            const carried = userVlans.filter((v) => portCarries(i, v, effMode(topo, S, i)));
            const open = carried.filter((v) => !stp(topo, v).inconsistent.has(`${sw}|${p}`));
            if (open.length) return fail(`${S.hostname} ${shortIfName(p)} (toward ${byId(topo, 'rogue')!.hostname}) still forwards in VLAN ${open.join(', ')}.`);
          }
          return pass('Rogue switch isolated.');
        } },
      { id: 'reach', text: `Users still work: USER1 ↔ APP-SRV (VLAN ${vU}) and FIN1 ↔ FIN-SRV (VLAN ${vF}).`, explain: 'Trunks must still carry the user VLANs; guards must not block the uplinks.', check: ({ topo }) => {
          for (const [a, b] of [['u1', 'su'], ['f1', 'sf']]) {
            const ip = byId(topo, b)!.ifaces[0].ip!;
            const r = canReach(topo, a, ip);
            if (!r.ok) return fail(`${byId(topo, a)!.hostname} → ${byId(topo, b)!.hostname} fails: ${r.reason}`);
          }
          return pass('User traffic flows.');
        } },
      { id: 'q-dtp', text: 'Answer: the hostname of the device that turned its port into a trunk.', explain: 'show interfaces trunk / show dtp interface on SW-A.', check: ({ answers }) => ((answers.dtp ?? '').trim().toUpperCase() === dtpName ? pass('Correct.') : fail((answers.dtp ?? '').trim() ? 'Wrong host.' : 'Not answered.')) },
      { id: 'q-native', text: 'Answer: which VLAN must an attacker be in for a double-tagging attack to work?', explain: 'The native VLAN of the trunk.', check: ({ answers }) => pickAnswer(answers, 'native', 'The native VLAN of the trunk') },
    ];
    if (hard(mode))
      tasks.splice(5, 0, { id: 'unused', text: 'Every unused desk port on SW-A and SW-B is shut down.', explain: 'interface range of unused ports → shutdown.', check: ({ topo }) => {
          for (const sw of ['sa', 'sb']) for (let k = 1; k <= 7; k++) {
            const p = fa(k);
            const used = topo.links.some((l) => (l.a.dev === sw && l.a.iface === p) || (l.b.dev === sw && l.b.iface === p));
            if (!used && getIface(byId(topo, sw)!, p)!.adminUp) return fail(`${byId(topo, sw)!.hostname} ${shortIfName(p)} is unused but enabled.`);
          }
          return pass('Unused ports are shut down.');
        } });

    const trunkCmds = (ps: string[]) => ps.flatMap((p) => [`interface ${p}`, 'switchport trunk native vlan 999', 'exit']);
    const deskCmds = (sw: 'sa' | 'sb') => hp[sw].flatMap((p) => [`interface ${p}`, 'switchport mode access', 'switchport nonegotiate', 'spanning-tree bpduguard enable', 'exit']);
    const unusedCmds = (sw: 'sa' | 'sb') => (hard(mode) ? [1, 2, 3, 4, 5, 6, 7].map(fa).filter((p) => !hp[sw].includes(p)).flatMap((p) => [`interface ${p}`, 'shutdown', 'exit']) : []);
    const cfg = {
      core: [...userVlans.map((v) => `spanning-tree vlan ${v} priority 4096`), 'vlan 999', 'name NATIVE-UNUSED', 'exit', ...trunkCmds([fa(1), fa(2)])],
      sa: ['vlan 999', 'exit', ...deskCmds('sa'), ...unusedCmds('sa'), ...trunkCmds([G1, fa(8)])],
      sb: ['vlan 999', 'exit', ...deskCmds('sb'), ...unusedCmds('sb'), ...trunkCmds([G1, fa(8)])],
    };
    const fmt = (k: keyof typeof cfg, name: string) => `${name}:\n${cfg[k].join('\n')}`;
    return {
      seed,
      brief: `The security team saw traffic from the USERS VLAN (${vU}, ${n10}.0/24) reach the FINANCE VLAN (${vF}, ${n20}.0/24), and spanning tree recalculated twice this morning. Someone is attacking the access layer (SW-A, SW-B) – check the trunks, the desk ports and the spanning-tree root. Harden all three switches: no desk port may ever trunk, no double tagging across the trunks, SW-CORE must be the root, and anything that is not a host on a desk port must be shut out. USER1 and FIN1 must keep reaching their servers.`,
      summary: `DTP ${dtpName} on SW-A ${shortIfName(dtpPort)}, double-tag ${dblName} on SW-B ${shortIfName(dblPort)}, rogue on ${shortIfName(rogueA)}/${shortIfName(rogueB)}`,
      topology: t,
      tasks,
      answers: [
        { id: 'dtp', label: 'Device that negotiated a trunk' },
        { id: 'native', label: 'Double tagging requires the attacker to be in…', options: ['The VLAN it wants to reach', 'The native VLAN of the trunk', 'The management VLAN', 'Any VLAN with DHCP'] },
      ],
      consoleDevices: ['core', 'sa', 'sb', 'u1', 'f1'],
      examMinutes: hard(mode) ? 40 : 35,
      guided: [
        { title: 'Who is trunking?', device: 'SW-A', cmd: 'show interfaces trunk', body: `Besides the uplinks there is a desk port trunking – DTP negotiated it. show dtp interface ${shortIfName(dtpPort)} and show interfaces ${shortIfName(dtpPort)} switchport confirm "dynamic auto".` },
        { title: 'Who is root?', device: 'SW-CORE', cmd: `show spanning-tree vlan ${vU}`, body: 'The root bridge is not SW-CORE – a switch with priority 0 sits on two desk ports.' },
        { title: 'Native VLAN exposure', device: 'SW-B', cmd: 'show interfaces trunk', body: `The trunks use native VLAN 1 – and an unused desk port (${shortIfName(dblPort)}) with a device on it is still in VLAN 1.` },
        { title: 'Lock the desk ports', device: 'SW-A', cmd: `interface ${shortIfName(dtpPort)}`, body: 'switchport mode access, switchport nonegotiate, spanning-tree bpduguard enable – on every desk port of SW-A and SW-B.' },
        { title: 'Move the native VLAN', device: 'SW-CORE', cmd: 'interface fa0/1', body: 'switchport trunk native vlan 999 – on BOTH ends of every trunk (SW-CORE Fa0/1-2, SW-A/SW-B Gi0/1 and Fa0/8). show interfaces trunk reports mismatches.' },
        { title: 'Pin the root', device: 'SW-CORE', cmd: `spanning-tree vlan ${vU} priority 4096`, body: `Also for VLAN 1 and ${vF}. With BPDU guard on the desk ports the rogue's ports are err-disabled.` },
        { title: 'Verify', device: 'SW-A', cmd: 'show interfaces status err-disabled', body: 'Also: show spanning-tree vlan N on SW-CORE (This bridge is the root), ping from USER1 and FIN1.' },
      ],
      hints: [
        'Three separate problems: a desk port that became a trunk, a device sitting in the trunks\' native VLAN, and a foreign switch with a very low bridge priority.',
        'show interfaces trunk, show interfaces X switchport, show spanning-tree vlan N and show interfaces status on all three switches.',
        'Desk ports: static access + nonegotiate + BPDU guard (or root guard). Trunks: an unused native VLAN on both ends. Core: low STP priority. Do not put root guard on the uplinks.',
        'switchport mode access / switchport nonegotiate / spanning-tree bpduguard enable / spanning-tree guard root / switchport trunk native vlan 999 / spanning-tree vlan N priority 4096',
        `${fmt('core', 'SW-CORE')}\n${fmt('sa', 'SW-A')}\n${fmt('sb', 'SW-B')}`,
      ],
      solution: `DTP switch spoofing: ${dtpName} on SW-A ${shortIfName(dtpPort)}. Double tagging: ${dblName} on SW-B ${shortIfName(dblPort)} (VLAN 1 = native). Rogue root: ${rogue.hostname} on SW-A ${shortIfName(rogueA)} and SW-B ${shortIfName(rogueB)}.\n${fmt('core', 'SW-CORE')}\n${fmt('sa', 'SW-A')}\n${fmt('sb', 'SW-B')}\n(Root guard instead of BPDU guard on the desk ports is also accepted; so is "vlan dot1q tag native" instead of moving the native VLAN.)`,
      solve(topo) {
        let tt = ios(topo, 'core', cfg.core);
        tt = ios(tt, 'sa', cfg.sa);
        tt = ios(tt, 'sb', cfg.sb);
        return { topo: tt, answers: { dtp: dtpName, native: 'The native VLAN of the trunk' }, events: [] };
      },
    };
  },
};

// ------------------------------------------------------------------ NET-023
// DHCP starvation (pool exhaustion by a random-MAC DISCOVER flood) and DNS cache poisoning of an internal
// BIND resolver that recurses for the internet and does not validate DNSSEC. Both incidents are produced by
// the real engine at generate time (the laptops' first DHCP request fails, a user's first lookup caches the
// forged answer), and both fixes need the cause removed AND the damage cleaned up.

export const NET023: FunctionalLab = {
  meta: labById('NET-023')!,
  canonicalSeed: 23023,
  concept: `Two service-level attacks from Network+ 4.2:

• DHCP starvation – a tool floods DHCP DISCOVERs from thousands of random MAC addresses until every address in the pool is leased to clients that do not exist. Real clients then get no lease (APIPA 169.254.x.x on Windows, no address on Linux) – a denial of service, often the first step before a rogue DHCP server.
  Symptoms: show ip dhcp binding full of unknown MACs, show ip dhcp pool shows no free addresses, new clients fail.
  Defences on the access port: port security (the random source MACs violate it), or DHCP snooping with a rate limit (ip dhcp snooping limit rate 10 – the port goes err-disabled "dhcp-rate-limit"). Snooping also checks that the client hardware address matches the source MAC (verify mac-address) for tools that only randomise the payload.
  Clean-up: stopping the attack does not free the fake leases – clear ip dhcp binding * and let real clients renew.

• DNS cache poisoning – a caching resolver stores whatever answer arrives first. An attacker who can make it ask a question (open recursion) races forged replies; once one is accepted, every user gets the attacker's address until the record expires.
  Defences on the resolver (BIND, /etc/bind/named.conf.options):
    allow-recursion { 10.1.0.0/16; localhost; };   ← never an open resolver (also prevents DNS amplification DDoS)
    dnssec-validation auto;                          ← signed zones can no longer be forged
  then sudo systemctl restart bind9 (a restart empties the cache) or sudo rndc flush. Check: named-checkconf, rndc status, dig @RESOLVER NAME (the "ad" flag = DNSSEC-validated), rndc dumpdb -cache.
Simulator: the starvation tool is a continuous condition; DHCP leases do not expire on their own; DNSSEC is modelled as "signed zone + validating resolver = forged answers rejected".`,
  takeaways: [
    'Starvation: random-MAC DISCOVER flood → pool exhausted. Port security or a DHCP snooping rate limit stops it; clear the fake bindings afterwards.',
    'Never run an open resolver: restrict allow-recursion to internal networks.',
    'DNSSEC validation rejects forged answers for signed zones; flush the cache to remove what is already poisoned.',
    'Verify from the client side: renewed leases, nslookup/dig answers, the ad flag.',
  ],
  related: ['NET-021', 'NET-015', 'NET-016', 'SOC-014'],
  generate(seed, mode) {
    const rng = createRng(seed);
    const [nu, ns] = nets(rng, 2);
    const inet = '203.0.113';
    const zone = rng.pick(['nwcu.example', 'harborbank.example', 'medfirst.example', 'cityutil.example']);
    const portalName = `portal.${zone}`;
    const loginName = `login.${zone}`;
    const t: Topology = { devices: [], links: [] };
    const r1 = mk(t, 'router', 'R1', 420, 60, rng, 'r1');
    mk(t, 'switch', 'SW-USERS', 200, 200, rng, 'swu');
    mk(t, 'switch', 'SW-SRV', 440, 220, rng, 'sws');
    mk(t, 'switch', 'SW-INET', 700, 200, rng, 'swi');
    link(t, 'r1', G0, 'swu', G1);
    link(t, 'r1', G1, 'sws', G1);
    link(t, 'r1', G2, 'swi', G1);
    rIf(r1, G0, `${nu}.1`, 24);
    rIf(r1, G1, `${ns}.1`, 24);
    rIf(r1, G2, `${inet}.1`, 24);
    const dnsIp = `${ns}.53`;
    r1.dhcp = { pools: [{ name: 'USERS', network: `${nu}.0`, prefix: 24, gateway: `${nu}.1`, dns: dnsIp }], excluded: [[`${nu}.1`, `${nu}.20`]], leases: [] };
    // internet side
    const isp = mk(t, 'server', 'ISP-DNS', 820, 80, rng, 'isp');
    setIp(isp, `${inet}.53`, 24, `${inet}.1`);
    const portalIp = `${inet}.${rng.int(60, 90)}`;
    const atkIp = `${inet}.${rng.int(150, 200)}`;
    isp.services = [{ name: 'bind9', proto: 'udp', port: 53, running: true }];
    isp.dnsRecords = [{ name: portalName, ip: portalIp }, { name: loginName, ip: portalIp }, { name: `www.${zone}`, ip: portalIp }];
    isp.dnssecZones = [zone];
    link(t, 'isp', 'eth0', 'swi', fa(1));
    const portal = mk(t, 'server', 'PORTAL', 820, 220, rng, 'portal');
    setIp(portal, portalIp, 24, `${inet}.1`);
    portal.services = [{ name: 'nginx', proto: 'tcp', port: 443, running: true }];
    link(t, 'portal', 'eth0', 'swi', fa(2));
    const atkName = rng.pick(['VPS-7731', 'HOST-FRA-22', 'NODE-AMS-4', 'CLOUD-SEA-9']);
    const atk = mk(t, 'server', atkName, 820, 360, rng, 'atk');
    setIp(atk, atkIp, 24, `${inet}.1`);
    atk.services = [{ name: 'nginx', proto: 'tcp', port: 443, running: true }];
    atk.attack = { dnsSpoof: { name: portalName, ip: atkIp } };
    link(t, 'atk', 'eth0', 'swi', fa(3));
    // the internal resolver
    const dns = linuxHost(t, 'DNS1', rng, 'dns', { ip: dnsIp, gw: `${ns}.1`, x: 440, y: 360, services: [{ name: 'bind9', description: 'BIND Domain Name Server', exec: '/usr/sbin/named -f -u bind', port: 53, proto: 'udp' }] });
    link(t, 'dns', 'eth0', 'sws', fa(1));
    dns.services = [...(dns.services ?? []), { name: 'bind9', proto: 'udp', port: 53, running: true }];
    const opts = `// BIND options – caching resolver for the office\noptions {\n\tdirectory "/var/cache/bind";\n\trecursion yes;\n\tallow-recursion { any; };\n\tdnssec-validation no;\n\tforwarders { ${inet}.53; };\n\tlisten-on { any; };\n};\n`;
    fileAt(dns.sys!, BIND_OPTS, opts, 0o644);
    fileAt(dns.sys!, '/etc/bind/named.conf', 'include "/etc/bind/named.conf.options";\n', 0o644);
    const p = parseBindOptions(opts);
    if (typeof p !== 'string') dns.sys!.bindLive = p;
    dns.sys!.installed.push('bind9');
    if (hard(mode)) {
      const extra = mk(t, 'server', `${atkName}-B`, 700, 380, rng, 'atk2');
      setIp(extra, `${inet}.${rng.int(201, 240)}`, 24, `${inet}.1`);
      extra.attack = { dnsSpoof: { name: loginName, ip: atkIp } };
      link(t, 'atk2', 'eth0', 'swi', fa(4));
    }
    // users
    const users = [0, 1].map((k) => {
      const d = mk(t, 'pc', `USER-PC${k + 1}`, 60 + k * 120, 360, rng, `u${k}`, k ? 'windows' : 'linux');
      link(t, d.id, d.ifaces[0].name, 'swu', fa(k + 1));
      d.ifaces[0].dhcp = true;
      return d;
    });
    for (const u of users) {
      const r = dhcpRequest(t, u.id, u.ifaces[0].name);
      if (r.ok) Object.assign(u.ifaces[0], { ip: r.ip, prefix: r.prefix }), (u.gateway = r.gateway), (u.dns = r.dns);
    }
    const starverName = rng.pick(['PRINTER-3F', 'OLD-NAS', 'GUEST-TAB', 'CONF-SCREEN']);
    const starver = mk(t, 'pc', starverName, 320, 380, rng, 'stv', 'linux');
    starver.attack = { dhcpStarve: true };
    const stvPort = fa(rng.pick([4, 5, 6, 7]));
    link(t, 'stv', 'eth0', 'swu', stvPort);
    const laptops = ['NEW-LT1', 'NEW-LT2'].map((n, k) => {
      const d = mk(t, 'pc', n, 60 + k * 120, 470, rng, `n${k}`, k ? 'windows' : 'linux');
      link(t, d.id, d.ifaces[0].name, 'swu', fa(k === 0 ? 3 : 8));
      d.ifaces[0].dhcp = true;
      return d;
    });
    // the incidents happen: new laptops ask for a lease (the pool gets starved), a user looks up the portal (gets poisoned)
    for (const l of laptops) dhcpRequest(t, l.id, l.ifaces[0].name);
    dnsLookup(t, 'u0', portalName);
    if (hard(mode)) dnsLookup(t, 'u0', loginName);
    for (const d of t.devices) delete d.capture; // the generate-time traffic must not make the scenario time-dependent
    const spoofNames = hard(mode) ? [portalName, loginName] : [portalName];
    const realMacs = (topo: Topology) => new Set(topo.devices.flatMap((d) => d.ifaces.map((i) => i.mac)));
    const userDomain = (topo: Topology) => broadcastDomain(topo, 'u0', byId(topo, 'u0')!.ifaces[0].name);

    const tasks: Task[] = [
      { id: 'starve', text: `The DHCP starvation flood from ${starverName} no longer reaches R1's pool.`, challengeText: 'The DHCP starvation attack is contained at the access switch.', explain: 'Port security on the attacker\'s port, or DHCP snooping with a trusted uplink and "ip dhcp snooping limit rate".', check: ({ topo }) => (starvationActive(topo, userDomain(topo)) ? fail(`${starverName}'s random-MAC DISCOVER flood still reaches R1.`) : pass('Starvation flood contained.')) },
      { id: 'pool', text: 'R1\'s DHCP pool is cleaned up: no lease belongs to a MAC address that does not exist on the network.', explain: 'clear ip dhcp binding * (or each fake binding) after stopping the flood.', check: ({ topo }) => {
          const macs = realMacs(topo);
          const fake = (byId(topo, 'r1')!.dhcp?.leases ?? []).filter((l) => !macs.has(l.mac));
          return fake.length ? fail(`R1 still holds ${fake.length} lease(s) for MAC addresses that do not exist (e.g. ${fake[0].ip} → ${fake[0].mac}).`) : pass('Only real clients hold leases.');
        } },
      ...laptops.map((l) => ({ id: `lease-${l.id}`, text: `${l.hostname} gets a lease from R1 (gateway ${nu}.1, DNS ${dnsIp}).`, explain: l.os === 'windows' ? 'ipconfig /renew' : 'sudo dhclient eth0', check: ({ topo }: { topo: Topology }) => {
          const d = byId(topo, l.id)!;
          const ip = d.ifaces[0].ip;
          const lease = byId(topo, 'r1')!.dhcp?.leases.find((x) => x.mac === d.ifaces[0].mac);
          if (!ip || ip.startsWith('169.254.') || !lease || lease.ip !== ip) return fail(`${d.hostname} has no lease from R1 (${ip ?? 'no address'}).`);
          if (d.gateway !== `${nu}.1` || d.dns !== dnsIp) return fail(`${d.hostname}: gateway ${d.gateway ?? '-'}, DNS ${d.dns ?? '-'}.`);
          return pass(`${d.hostname}: ${ip}.`);
        } })),
      { id: 'recursion', text: 'DNS1 is no longer an open resolver: it recurses for the internal networks only (the internet cannot use it), and the users can still resolve names.', explain: 'allow-recursion { internal nets; localhost; }; (or block udp/53 from the internet on R1) – then restart bind9.', check: ({ topo }) => {
          const live = byId(topo, 'dns')!.sys!.bindLive;
          if (!live) return fail('BIND is not running on DNS1.');
          const atkCanAsk = connectService(JSON.parse(JSON.stringify(topo)), 'atk', dnsIp, 'udp', 53).ok && live.recursion.some((x) => x === 'any' || (x.includes('/') && inNet(atkIp, x)));
          if (atkCanAsk) return fail(`Hosts on the internet (${inet}.0/24) can still make DNS1 recurse.`);
          const r = dnsLookup(JSON.parse(JSON.stringify(topo)), 'u0', `www.${zone}`);
          if (!r.ok) return fail(`USER-PC1 cannot resolve names through DNS1: ${r.reason ?? (r.refused ? 'REFUSED' : 'failed')}`);
          return pass('Recursion limited to internal clients.');
        } },
      { id: 'dnssec', text: 'DNS1 validates DNSSEC, so forged answers for signed zones are rejected.', explain: 'dnssec-validation auto; in named.conf.options, then restart bind9.', check: ({ topo }) => (byId(topo, 'dns')!.sys!.bindLive?.validation ? pass('DNSSEC validation is on.') : fail('The running BIND configuration does not validate DNSSEC.')) },
      { id: 'resolve', text: `Users get the real, validated answer for ${spoofNames.join(' and ')} (${portalIp}).`, explain: 'The forged record is still cached – flush the cache (rndc flush) or restart bind9 after fixing the configuration.', check: ({ topo }) => {
          for (const n of spoofNames) {
            const r = dnsLookup(JSON.parse(JSON.stringify(topo)), 'u0', n);
            if (!r.ok || r.ip !== portalIp) return fail(`${n} resolves to ${r.ip ?? '(nothing)'} for USER-PC1 – not ${portalIp}.`);
            if (!r.ad) return fail(`${n} resolves correctly but the answer is not DNSSEC-validated (no ad flag).`);
          }
          return pass('Correct, validated answers.');
        } },
      { id: 'q-starver', text: 'Answer: the hostname of the device starving the DHCP pool.', explain: 'Which access port shows the MAC flood / err-disables first?', check: ({ answers }) => ((answers.starver ?? '').trim().toUpperCase() === starverName ? pass('Correct.') : fail((answers.starver ?? '').trim() ? 'Wrong host.' : 'Not answered.')) },
      { id: 'q-forged', text: `Answer: the IP address ${portalName} pointed to in the poisoned cache.`, explain: 'nslookup/dig from a user before the fix, or rndc dumpdb -cache on DNS1.', check: ({ answers }) => ((answers.forged ?? '').trim() === atkIp ? pass('Correct.') : fail((answers.forged ?? '').trim() ? 'Wrong address.' : 'Not answered.')) },
    ];
    if (hard(mode))
      tasks.splice(6, 0, { id: 'web', text: `USER-PC1 reaches the real PORTAL on HTTPS by name (${portalName}).`, explain: 'Name → validated address → TCP 443 on PORTAL, not on the attacker.', check: ({ topo }) => {
          const r = dnsLookup(JSON.parse(JSON.stringify(topo)), 'u0', portalName);
          if (!r.ok) return fail(`Name resolution fails: ${r.reason}`);
          const c = connectService(JSON.parse(JSON.stringify(topo)), 'u0', r.ip!, 'tcp', 443);
          return c.ok && c.server?.id === 'portal' ? pass('HTTPS reaches PORTAL.') : fail(`HTTPS to ${portalName} lands on ${c.server?.hostname ?? 'nothing'}.`);
        } });

    const newOpts = `// BIND options – caching resolver for the office\noptions {\n\tdirectory "/var/cache/bind";\n\trecursion yes;\n\tallow-recursion { ${nu}.0/24; ${ns}.0/24; localhost; };\n\tdnssec-validation auto;\n\tforwarders { ${inet}.53; };\n\tlisten-on { any; };\n};\n`;
    const swCmds = [`interface ${stvPort}`, 'switchport mode access', 'switchport port-security', 'switchport port-security maximum 2', 'exit'];
    const dnsCmds = [...writeAsRoot(BIND_OPTS, newOpts), 'sudo named-checkconf', 'sudo systemctl restart bind9'];
    const renew = (d: (typeof users)[number]) => (d.os === 'windows' ? 'ipconfig /renew' : 'sudo dhclient eth0');
    return {
      seed,
      brief: `Monday morning at the office: the two new laptops (NEW-LT1, NEW-LT2) get no IP address, and users report that ${portalName} "looks different" and asks for their password again. R1 is the DHCP server for the user LAN (${nu}.0/24, DNS ${dnsIp}); DNS1 is the office's caching resolver (BIND). Find both attacks, stop them at the source, clean up the damage and prove the laptops and users work again.${hard(mode) ? ` ${loginName} is affected too.` : ''}`,
      summary: `starver ${starverName} on ${shortIfName(stvPort)}, forged ${portalName} → ${atkIp}`,
      topology: t,
      tasks,
      answers: [
        { id: 'starver', label: 'Device starving the DHCP pool (hostname)' },
        { id: 'forged', label: `Forged address for ${portalName}` },
      ],
      consoleDevices: ['r1', 'swu', 'dns', 'u0', 'u1', 'n0', 'n1'],
      examMinutes: hard(mode) ? 40 : 35,
      guided: [
        { title: 'A laptop gets no lease', device: 'NEW-LT1', cmd: 'sudo dhclient eth0', body: 'No DHCPOFFERS – the pool is exhausted.' },
        { title: 'Look at the pool', device: 'R1', cmd: 'show ip dhcp binding', body: `Hundreds of bindings with MAC addresses (02:de:ad:…) that belong to no real device. show ip dhcp pool shows the pool is full.` },
        { title: 'Find the source', device: 'SW-USERS', cmd: 'show mac address-table count', body: `One access port has hundreds of MAC addresses – show mac address-table shows which (${shortIfName(stvPort)} in this scenario).` },
        { title: 'Stop the flood', device: 'SW-USERS', cmd: `interface ${shortIfName(stvPort)}`, body: 'switchport mode access, switchport port-security, switchport port-security maximum 2 (or: DHCP snooping with a trusted uplink and ip dhcp snooping limit rate 10).' },
        { title: 'Free the pool', device: 'R1', cmd: 'clear ip dhcp binding *', body: 'Then renew every client (sudo dhclient eth0 / ipconfig /renew).' },
        { title: 'The poisoned name', device: 'USER-PC1', cmd: `nslookup ${portalName}`, body: `The answer is not ${portalIp}. On DNS1: sudo rndc dumpdb -cache, then cat /var/cache/bind/named_dump.db.` },
        { title: 'Harden the resolver', device: 'DNS1', cmd: `sudo nano ${BIND_OPTS}`, body: `allow-recursion { ${nu}.0/24; ${ns}.0/24; localhost; }; dnssec-validation auto; – then sudo named-checkconf and sudo systemctl restart bind9 (which also empties the cache).` },
        { title: 'Verify', device: 'USER-PC1', cmd: `dig ${portalName}`, body: 'The answer is the real address and the flags include "ad".' },
      ],
      hints: [
        'Two independent problems: one at Layer 2 on the user switch (DHCP), one on the DNS resolver. Each needs the cause stopped AND the damage cleaned up.',
        'R1: show ip dhcp binding / show ip dhcp pool. SW-USERS: show mac address-table count. DNS1: rndc status, rndc dumpdb -cache, the options file.',
        'Port security (or a DHCP snooping rate limit) on the flooding port, then clear ip dhcp binding *. On DNS1: no open recursion, DNSSEC validation on, then flush/restart.',
        `switchport port-security / clear ip dhcp binding * / allow-recursion { … }; / dnssec-validation auto; / sudo systemctl restart bind9 / sudo rndc flush`,
        `SW-USERS:\n${swCmds.join('\n')}\nR1: clear ip dhcp binding *\nDNS1 ${BIND_OPTS}:\n${newOpts}sudo named-checkconf ; sudo systemctl restart bind9\nRenew: ${[...users, ...laptops].map((d) => `${d.hostname}: ${renew(d)}`).join('; ')}\nAnswers: ${starverName}, ${atkIp}`,
      ],
      solution: `DHCP starvation from ${starverName} on SW-USERS ${shortIfName(stvPort)}; ${portalName} poisoned to ${atkIp} on DNS1.\nSW-USERS:\n${swCmds.join('\n')}\nR1: clear ip dhcp binding *\nDNS1: set allow-recursion to the internal networks and dnssec-validation auto in ${BIND_OPTS}; sudo named-checkconf; sudo systemctl restart bind9 (empties the cache; sudo rndc flush also works).\nThen renew all clients and check with nslookup/dig (ad flag).`,
      solve(topo) {
        let tt = ios(topo, 'swu', swCmds);
        tt = runOn(tt, 'r1', ['enable', 'clear ip dhcp binding *']);
        tt = runOn(tt, 'dns', dnsCmds);
        for (const d of [...users, ...laptops]) tt = runOn(tt, d.id, [renew(d)]);
        return { topo: tt, answers: { starver: starverName, forged: atkIp }, events: [] };
      },
    };
  },
};
const inNet = (ip: string, cidr: string) => {
  const [n, p] = cidr.split('/');
  const toInt = (x: string) => x.split('.').reduce((a, o) => (a << 8) + Number(o), 0) >>> 0;
  const m = Number(p) === 0 ? 0 : (~0 << (32 - Number(p))) >>> 0;
  return (toInt(ip) & m) === (toInt(n) & m);
};
