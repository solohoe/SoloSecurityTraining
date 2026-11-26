// NET-021 – Detect and stop Layer 2 attacks: rogue DHCP, ARP spoofing and MAC flooding, contained with
// DHCP snooping, Dynamic ARP Inspection and port security (Network+ 4.2 / 4.3, Security+ 2.4 / 4.5).
// The attackers are simulated conditions on lab devices; the learner is the defender and only configures
// the access switch and renews clients. Every check evaluates the live engine state.
import { broadcastDomain, canReach, getIface, shortIfName } from '../../engine/network';
import { camOverflow, daiOn, offerBlockedAt, pathVlan, snoopOn } from '../../engine/l2sec';
import { dhcpRequest } from '../../engine/services';
import { operUp } from '../../engine/network';
import { createRng } from '../../engine/rng';
import type { Device, Topology } from '../../engine/types';
import { labById } from '../catalog';
import type { CheckResult, FunctionalLab, Task } from '../types';
import { byId, fa, G0, G1, hard, ios, link, mk, nets, rIf, runOn, setIp } from './common';

const pass = (detail: string): CheckResult => ({ pass: true, detail });
const fail = (detail: string): CheckResult => ({ pass: false, detail });
const portName = (s: string) => {
  const m = s.trim().toLowerCase().replace(/\s+/g, '').match(/^(?:f|fa|fastethernet)(\d+\/\d+)$/);
  return m ? `FastEthernet${m[1]}` : s.trim();
};

export const NET021: FunctionalLab = {
  meta: labById('NET-021')!,
  canonicalSeed: 21021,
  concept: `Layer 2 has almost no built-in trust: any device on an access port can answer DHCP, claim any IP address in ARP, or send frames from any MAC address. Three classic attacks (Network+ 4.2) and the switch features that stop them (4.3):

• Rogue DHCP server – a device that answers DHCP faster than the real server and hands out itself as gateway/DNS (on-path / MITM, or simply an outage from a consumer router plugged in by mistake).
  Defence: DHCP snooping. Enable it globally and per VLAN; server messages (OFFER/ACK) are only accepted on TRUSTED ports – the uplink toward the real server. Every other port is untrusted. The switch records a binding table (MAC, IP, VLAN, port) from the leases it sees.
    ip dhcp snooping
    ip dhcp snooping vlan 10
    interface gi0/1
     ip dhcp snooping trust
  Classic mistake: forgetting to trust the uplink, so the REAL server's offers are dropped too.

• ARP spoofing / ARP cache poisoning – a host sends unsolicited ARP replies "the gateway IP is at MY MAC". Victims send their traffic to the attacker.
  Defence: Dynamic ARP Inspection (DAI). On untrusted ports every ARP must match the DHCP snooping binding table.
    ip arp inspection vlan 10
    interface gi0/1
     ip arp inspection trust          ← routers and switches have no binding
  Hosts with STATIC addresses have no DHCP binding either: add "ip source binding MAC vlan V IP interface X" (or trust their port).

• MAC flooding – thousands of random source MACs fill the switch's CAM table; the switch then floods unknown unicast out of every port, like a hub, so the attacker can capture other people's traffic.
  Defence: port security on access ports.
    interface fa0/3
     switchport port-security
     switchport port-security maximum 2
     switchport port-security violation shutdown   (default; restrict / protect drop the extra MACs instead)
  A violation in shutdown mode puts the port in err-disabled state (show interfaces status err-disabled).

Order matters: snooping (with the trusted uplink) → clients renew so bindings exist → then DAI. Verify with show ip dhcp snooping binding, show ip arp inspection, show port-security, show mac address-table count – and from the clients (ip route, arp -n, ping).`,
  takeaways: [
    'DHCP snooping trusts only the port toward the real DHCP server – forget the uplink and nobody gets a lease.',
    'DAI checks ARP against the snooping binding table: renew clients after enabling snooping, trust router/switch uplinks, add static bindings for static hosts.',
    'Port security limits MACs per port; violation shutdown → err-disabled, restrict/protect → drop extra MACs.',
    'Symptoms: wrong default gateway after DHCP (rogue server), the gateway IP showing an unexpected MAC in arp -n (spoofing), a full MAC table with thousands of entries on one port (flooding).',
  ],
  related: ['NET-015', 'NET-012', 'ADV-007', 'SEC-008'],
  generate(seed, mode) {
    const rng = createRng(seed);
    const [n, s] = nets(rng, 2);
    const vlan = rng.pick([10, 20, 30, 40, 50]);
    const t: Topology = { devices: [], links: [] };
    const r1 = mk(t, 'router', 'R1', 450, 60, rng, 'r1');
    const sw = mk(t, 'switch', 'SW-ACCESS', 450, 200, rng, 'sw');
    const sw2 = mk(t, 'switch', 'SW-SRV', 760, 200, rng, 'sw2');
    sw.vlans.push({ id: vlan, name: 'USERS' });
    for (const p of sw.ifaces) p.accessVlan = vlan;
    link(t, 'r1', G0, 'sw', G1);
    link(t, 'r1', G1, 'sw2', G1);
    rIf(r1, G0, `${n}.1`, 24);
    rIf(r1, G1, `${s}.1`, 24);
    const web = mk(t, 'server', 'WEB1', 760, 360, rng, 'web');
    setIp(web, `${s}.${rng.int(10, 60)}`, 24, `${s}.1`);
    link(t, 'web', 'eth0', 'sw2', fa(1));
    web.services = [{ name: 'nginx', proto: 'tcp', port: 80, running: true }];
    r1.dhcp = { pools: [{ name: 'USERS', network: `${n}.0`, prefix: 24, gateway: `${n}.1`, dns: web.ifaces[0].ip }], excluded: [[`${n}.1`, `${n}.20`]], leases: [] };

    // random port assignment for everything on the access switch
    const ports = rng.shuffle([1, 2, 3, 4, 5, 6, 7, 8]);
    let k = 0;
    const place = (d: Device) => {
      const p = fa(ports[k++]);
      link(t, d.id, d.ifaces[0].name, 'sw', p);
      return p;
    };
    const pcs: { id: string; os: 'linux' | 'windows' }[] = [];
    for (let i = 0; i < 3; i++) {
      const os = i === 1 ? 'windows' : 'linux';
      const id = `pc${i}`;
      const d = mk(t, 'pc', `USER-PC${i + 1}`, 80 + i * 130, 360, rng, id, os);
      d.ifaces[0].dhcp = true;
      place(d);
      pcs.push({ id, os });
    }
    const rogueName = rng.pick(['TPLINK-DESK4', 'HOME-ROUTER', 'NETGEAR-LAB', 'ASUS-RT-3F']);
    const spoofName = rng.pick(['KIOSK-07', 'VISITOR-LT', 'CONTRACTOR-2', 'LOBBY-PC']);
    const floodName = rng.pick(['CONF-ROOM-PC', 'TRAINING-12', 'SPARE-PC', 'OLD-SCANNER']);
    const rogueIp = `${n}.${rng.int(240, 253)}`;
    const rogue = mk(t, 'pc', rogueName, 470, 360, rng, 'rogue');
    setIp(rogue, rogueIp, 24);
    rogue.attack = { rogueDhcp: { network: `${n}.0`, prefix: 24, gateway: rogueIp, dns: rogueIp } };
    const roguePort = place(rogue);
    const spoof = mk(t, 'pc', spoofName, 590, 360, rng, 'spoof');
    setIp(spoof, `${n}.${rng.int(150, 199)}`, 24, `${n}.1`);
    spoof.attack = { arpSpoof: [`${n}.1`] };
    const spoofPort = place(spoof);
    const flood = mk(t, 'pc', floodName, 330, 470, rng, 'flood');
    setIp(flood, `${n}.${rng.int(100, 149)}`, 24, `${n}.1`);
    flood.attack = { macFlood: true };
    const floodPort = place(flood);
    let printerIp: string | undefined;
    let printerPort: string | undefined;
    if (hard(mode)) {
      const prn = mk(t, 'pc', 'PRINTER', 200, 470, rng, 'prn');
      printerIp = `${n}.${rng.int(5, 19)}`;
      setIp(prn, printerIp, 24, `${n}.1`);
      printerPort = place(prn);
    }
    // the incident: users booted this morning and took the rogue server's offer
    for (const p of pcs) {
      const r = dhcpRequest(t, p.id, byId(t, p.id)!.ifaces[0].name);
      const d = byId(t, p.id)!;
      if (r.ok) {
        Object.assign(d.ifaces[0], { ip: r.ip, prefix: r.prefix });
        d.gateway = r.gateway;
        d.dns = r.dns;
      }
    }
    const hostPorts = () => [...pcs.map((p) => p.id), 'rogue', 'spoof', 'flood', ...(printerIp ? ['prn'] : [])];
    const portOf = (topo: Topology, id: string) => topo.links.find((l) => (l.a.dev === id && l.b.dev === 'sw') || (l.b.dev === id && l.a.dev === 'sw'));
    const swPort = (topo: Topology, id: string) => {
      const l = portOf(topo, id);
      return l ? (l.a.dev === 'sw' ? l.a.iface : l.b.iface) : undefined;
    };

    const tasks: Task[] = [
      { id: 'snoop', text: `DHCP snooping protects VLAN ${vlan} on SW-ACCESS: the uplink toward R1 is the only trusted port, so ${rogueName}'s offers are dropped.`, challengeText: `A rogue DHCP server can no longer hand out leases in VLAN ${vlan}, and the switch builds a DHCP binding table.`, explain: 'ip dhcp snooping + ip dhcp snooping vlan V globally; ip dhcp snooping trust only on the uplink to the real server.', check: ({ topo }) => {
          const S = byId(topo, 'sw')!;
          if (!snoopOn(S, vlan)) return fail(`DHCP snooping is not active for VLAN ${vlan} on SW-ACCESS (it needs both "ip dhcp snooping" and "ip dhcp snooping vlan ${vlan}").`);
          const up = getIface(S, G1)!;
          if (!up.snoopTrust) return fail('The uplink Gi0/1 toward R1 is not trusted, so the real server\'s offers are dropped too.');
          const extra = S.ifaces.filter((i) => i.snoopTrust && i.name !== G1);
          if (extra.length) return fail(`Only the uplink should be trusted; ${extra.map((i) => shortIfName(i.name)).join(', ')} is trusted too.`);
          // live: does the rogue's OFFER still reach a user?
          const pc = byId(topo, pcs[0].id)!;
          const dom = broadcastDomain(topo, pc.id, pc.ifaces[0].name);
          const path = dom.paths?.get(`rogue|${byId(topo, 'rogue')!.ifaces[0].name}`);
          if (path && !offerBlockedAt(topo, 'rogue', [...path].reverse(), pathVlan(topo, pc.id, pc.ifaces[0].name, path))) return fail(`${rogueName}'s DHCP offers still reach the users.`);
          return pass(`Snooping is active on VLAN ${vlan}; only Gi0/1 is trusted.`);
        } },
      ...pcs.map((p) => ({ id: `lease-${p.id}`, text: `${byId(t, p.id)!.hostname} holds a lease from the real server R1 (gateway ${n}.1).`, explain: p.os === 'windows' ? 'Renew with ipconfig /renew after snooping is in place.' : 'Renew with sudo dhclient eth0 after snooping is in place.', check: ({ topo }: { topo: Topology }) => {
          const d = byId(topo, p.id)!;
          const i = d.ifaces[0];
          const lease = byId(topo, 'r1')!.dhcp?.leases.find((l) => l.mac === i.mac);
          if (!i.ip || !lease || lease.ip !== i.ip) return fail(`${d.hostname} (${i.ip ?? 'no address'}, gw ${d.gateway ?? '-'}) does not hold a lease from R1.`);
          if (d.gateway !== `${n}.1`) return fail(`${d.hostname}'s default gateway is ${d.gateway ?? 'unset'}.`);
          return pass(`${d.hostname}: ${i.ip} from R1.`);
        } })),
      { id: 'dai', text: `Dynamic ARP Inspection is enforced on VLAN ${vlan} and the router uplink is trusted, so ${spoofName}'s forged ARP replies are dropped.`, challengeText: `ARP spoofing in VLAN ${vlan} is blocked at the switch.`, explain: 'ip arp inspection vlan V; ip arp inspection trust on the uplink (R1 has no DHCP binding).', check: ({ topo }) => {
          const S = byId(topo, 'sw')!;
          if (!daiOn(S, vlan)) return fail(`Dynamic ARP Inspection is not enabled for VLAN ${vlan}.`);
          if (!getIface(S, G1)!.daiTrust) return fail('The uplink to R1 is not trusted for ARP inspection – R1\'s own ARP traffic has no binding and will be dropped.');
          const sp = swPort(topo, 'spoof');
          if (sp && getIface(S, sp)!.daiTrust) return fail(`${spoofName}'s port is trusted for ARP – its forged replies pass.`);
          return pass(`DAI active on VLAN ${vlan}.`);
        } },
      { id: 'psec', text: 'Port security is enabled on every access port that has a device connected (at most 2 MAC addresses per port).', challengeText: 'Every host-facing access port limits the number of MAC addresses it accepts (≤ 2).', explain: 'switchport port-security, switchport port-security maximum N on each host port.', check: ({ topo }) => {
          const S = byId(topo, 'sw')!;
          for (const id of hostPorts()) {
            const p = swPort(topo, id);
            if (!p) continue; // device unplugged
            const ps = getIface(S, p)!.portSec;
            if (!ps) return fail(`${shortIfName(p)} (${byId(topo, id)!.hostname}) has no port security.`);
            if (ps.max > 2) return fail(`${shortIfName(p)} allows ${ps.max} MAC addresses – more than 2.`);
          }
          return pass('All host-facing ports have port security.');
        } },
      { id: 'flood', text: `MAC flooding is contained: SW-ACCESS's MAC address table is no longer full and ${floodName}'s port drops or shuts down the flood.`, challengeText: 'The CAM table overflow is contained.', explain: 'With port security, extra source MACs violate the limit: shutdown → err-disabled, restrict/protect → dropped.', check: ({ topo }) => {
          const S = byId(topo, 'sw')!;
          const cam = camOverflow(topo, S, (p) => operUp(topo, 'sw', p));
          return cam.overflow ? fail(`The MAC address table is full (${cam.entries} entries) – unknown unicast is flooded out of every port.`) : pass(`MAC table: ${cam.entries} entries – no overflow.`);
        } },
      { id: 'reach', text: `Every user PC reaches WEB1 (${web.ifaces[0].ip}) through the real gateway.`, explain: 'Correct lease + genuine gateway MAC + bindings that DAI accepts.', check: ({ topo }) => {
          for (const p of pcs) {
            const r = canReach(topo, p.id, web.ifaces[0].ip!);
            if (!r.ok) return fail(`${byId(topo, p.id)!.hostname} → WEB1 fails: ${r.reason}`);
          }
          return pass('All users reach WEB1.');
        } },
    ];
    if (printerIp) {
      tasks.push({ id: 'printer', text: `Every user PC still reaches PRINTER (${printerIp}, a static address) with DAI on.`, explain: 'Static hosts have no DHCP binding: add ip source binding MAC vlan V IP interface PORT (or trust that one port).', check: ({ topo }) => {
          for (const p of pcs) {
            const r = canReach(topo, p.id, printerIp!);
            if (!r.ok) return fail(`${byId(topo, p.id)!.hostname} → PRINTER fails: ${r.reason}`);
          }
          return pass('PRINTER reachable from every PC.');
        } });
    }
    tasks.push(
      { id: 'a-rogue', text: 'Answer: the hostname of the rogue DHCP server.', explain: 'A client\'s lease shows the offering server and the gateway it handed out; map that IP → MAC (arp) → port (show mac address-table).', check: ({ answers }) => ((answers.rogue ?? '').trim().toUpperCase() === rogueName ? pass('Rogue DHCP server identified.') : fail((answers.rogue ?? '').trim() ? 'Wrong host.' : 'Not answered.')) },
      { id: 'a-spoof', text: `Answer: the hostname of the host poisoning ARP caches for ${n}.1.`, explain: 'After a real lease, arp -n shows the gateway IP mapped to the attacker\'s MAC; show mac address-table maps the MAC to a port.', check: ({ answers }) => ((answers.spoof ?? '').trim().toUpperCase() === spoofName ? pass('ARP spoofer identified.') : fail((answers.spoof ?? '').trim() ? 'Wrong host.' : 'Not answered.')) },
      { id: 'a-flood', text: 'Answer: the switch port the MAC flood came from (e.g. Fa0/3).', explain: 'show mac address-table shows thousands of entries on one port; show mac address-table count shows the table is full.', check: ({ answers }) => (portName(answers.floodPort ?? '') === floodPort ? pass('Flooding port identified.') : fail((answers.floodPort ?? '').trim() ? 'Wrong port.' : 'Not answered.')) },
    );
    const pcNames = pcs.map((p) => byId(t, p.id)!.hostname);
    const accessCmds = hostPorts().map((id) => swPort(t, id)!);
    const solCfg = [
      'ip dhcp snooping',
      `ip dhcp snooping vlan ${vlan}`,
      'interface gi0/1',
      'ip dhcp snooping trust',
      'ip arp inspection trust',
      'exit',
      ...accessCmds.flatMap((p) => [`interface ${p}`, 'switchport port-security', 'switchport port-security maximum 2', 'exit']),
    ];
    const prnBind = () => (printerIp ? [`ip source binding ${byId(t, 'prn')!.ifaces[0].mac.replace(/:/g, '').replace(/(....)(....)(....)/, '$1.$2.$3')} vlan ${vlan} ${printerIp} interface ${shortIfName(printerPort!)}`] : []);
    return {
      seed,
      brief: `Users in VLAN ${vlan} (${n}.0/24) report that "the internet is broken" and the security team suspects someone on the access switch. Since this morning they get odd addresses and gateways, and some traffic is being intercepted. The real DHCP server is R1 (${n}.1) – it hands out ${n}.21 and up with gateway ${n}.1 and DNS ${web.ifaces[0].ip}. Find the attackers on SW-ACCESS, then harden the switch: DHCP snooping, Dynamic ARP Inspection and port security (max 2 MACs per host port). Renew the users' leases and prove they reach WEB1 through the real gateway.${printerIp ? ` PRINTER (${printerIp}) has a static address and must keep working.` : ''} Configure only SW-ACCESS and the user PCs.`,
      summary: `VLAN ${vlan}, rogue on ${shortIfName(roguePort)}, spoofer on ${shortIfName(spoofPort)}, flood on ${shortIfName(floodPort)}`,
      topology: t,
      tasks,
      answers: [
        { id: 'rogue', label: 'Rogue DHCP server (hostname)' },
        { id: 'spoof', label: 'ARP spoofer (hostname)' },
        { id: 'floodPort', label: 'Port the MAC flood came from', placeholder: 'Fa0/…' },
      ],
      consoleDevices: ['sw', ...pcs.map((p) => p.id)],
      examMinutes: hard(mode) ? 45 : 35,
      guided: [
        { title: 'See the symptom', device: pcNames[0], cmd: 'ip route', body: `The default gateway is ${rogueIp}, not ${n}.1 – the lease came from somewhere else. "sudo dhclient eth0" shows which server offered it.`, expect: `default via ${rogueIp}` },
        { title: 'Find who owns that IP', device: pcNames[0], cmd: `ping -c 1 ${rogueIp}`, body: 'Then "arp -n" shows its MAC address.' },
        { title: 'Map MAC → port', device: 'SW-ACCESS', cmd: 'show mac address-table', body: `Look up the MAC. You will also notice thousands of entries on one port – that is the MAC flood. "show mac address-table count" confirms the table is full.` },
        { title: 'Enable DHCP snooping', device: 'SW-ACCESS', cmd: 'ip dhcp snooping', body: `In global config: ip dhcp snooping, ip dhcp snooping vlan ${vlan}. Then interface gi0/1 → ip dhcp snooping trust (the uplink to the real server).` },
        { title: 'Renew the clients', device: pcNames[0], cmd: 'sudo dhclient eth0', body: `Now the offer comes from ${n}.1. Windows: ipconfig /renew. Check the bindings with "show ip dhcp snooping binding".` },
        { title: 'Spot the ARP spoofing', device: pcNames[0], cmd: `ping -c 2 ${web.ifaces[0].ip}`, body: `It still fails. "arp -n" shows ${n}.1 at a MAC that is not R1's – look it up in the MAC table.` },
        { title: 'Enable DAI', device: 'SW-ACCESS', cmd: `ip arp inspection vlan ${vlan}`, body: `Then interface gi0/1 → ip arp inspection trust. ${printerIp ? 'PRINTER has a static IP – add "ip source binding <mac> vlan ' + vlan + ' ' + printerIp + ' interface <port>". ' : ''}Clear the poisoned entry (sudo arp -d ${n}.1) and ping again.` },
        { title: 'Port security', device: 'SW-ACCESS', cmd: `interface ${shortIfName(floodPort)}`, body: 'On every host port: switchport port-security, switchport port-security maximum 2. The flooding port goes err-disabled (show interfaces status err-disabled).' },
        { title: 'Verify', device: 'SW-ACCESS', cmd: 'show port-security', body: 'Also: show ip arp inspection, show mac address-table count.' },
      ],
      hints: [
        'Three different Layer 2 attacks are running. Each one leaves a different trace: on the clients (lease, gateway, ARP cache) and on the switch (MAC table).',
        `Compare a user's gateway with the real one (${n}.1). After a real lease, compare the MAC for ${n}.1 in "arp -n" with R1's MAC. Look at "show mac address-table count".`,
        'Everything is fixed on SW-ACCESS: DHCP snooping (trust only the uplink), DAI (trust the uplink), port security on host ports. Clients must renew after snooping is on so bindings exist.',
        `ip dhcp snooping / ip dhcp snooping vlan ${vlan} / ip arp inspection vlan ${vlan} / interface gi0/1 → ip dhcp snooping trust, ip arp inspection trust / host ports → switchport port-security, switchport port-security maximum 2`,
        `Rogue DHCP: ${rogueName} on ${shortIfName(roguePort)}. ARP spoofer: ${spoofName} on ${shortIfName(spoofPort)}. MAC flood: ${floodName} on ${shortIfName(floodPort)}.\nSW-ACCESS:\n${solCfg.join('\n')}${printerIp ? '\n' + prnBind().join('\n') : ''}\nip arp inspection vlan ${vlan}\nThen renew every PC (sudo dhclient eth0 / ipconfig /renew) and ping WEB1.`,
      ],
      solution: `Rogue DHCP server: ${rogueName} (${rogueIp}) on ${shortIfName(roguePort)}. ARP spoofer: ${spoofName} on ${shortIfName(spoofPort)}. MAC flood: ${floodName} on ${shortIfName(floodPort)}.\nSW-ACCESS (conf t):\n${solCfg.join('\n')}\n${prnBind().join('\n')}${printerIp ? '\n' : ''}ip arp inspection vlan ${vlan}\nRenew every user PC, then verify: show ip dhcp snooping binding, show ip arp inspection, show port-security, show mac address-table count, ping WEB1.`,
      solve(topo) {
        let tt = ios(topo, 'sw', [...solCfg, ...prnBind()]);
        for (const p of pcs) tt = runOn(tt, p.id, [p.os === 'windows' ? 'ipconfig /renew' : 'sudo dhclient eth0']);
        tt = ios(tt, 'sw', [`ip arp inspection vlan ${vlan}`]);
        return { topo: tt, answers: { rogue: rogueName, spoof: spoofName, floodPort: shortIfName(floodPort) }, events: [] };
      },
    };
  },
};
