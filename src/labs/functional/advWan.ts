// ADV-012 (packet loss / latency – duplex and cabling faults), ADV-013 (site-to-site IPsec VPN)
import { connect, deliver, disconnect } from '../../engine/network';
import { linkQuality, pathQuality } from '../../engine/linkq';
import { tunnels } from '../../engine/vpn';
import { createRng } from '../../engine/rng';
import type { Topology } from '../../engine/types';
import { labById } from '../catalog';
import type { CheckResult, FunctionalLab, Task } from '../types';
import { byId, causesCheck, fa, G0, G1, G2, hard, hostAddr, ios, link, mk, nets, pickAnswer, rIf, runOn, setIp, svc } from './common';

const clone = (t: Topology) => JSON.parse(JSON.stringify(t)) as Topology;

/** Loss and latency of a round trip between two hosts (by id), or a failure reason. */
export function roundTrip(topo: Topology, a: string, b: string): { ok: boolean; loss: number; latency: number; reason?: string } {
  const ip = hostAddr(byId(topo, b))?.ip;
  if (!ip) return { ok: false, loss: 1, latency: 0, reason: 'destination has no address' };
  const c = clone(topo);
  const f = deliver(c, a, ip, { learnArp: false });
  if (!f.ok) return { ok: false, loss: 1, latency: 0, reason: f.reason };
  const r = deliver(c, f.lastDeviceId!, f.finalSrcIp!, { learnArp: false, srcIp: f.finalDst });
  if (!r.ok) return { ok: false, loss: 1, latency: 0, reason: r.reason };
  const q = pathQuality(c, [...(f.links ?? []), ...(r.links ?? [])]);
  return { ok: true, ...q };
}

// ------------------------------------------------------------------ ADV-012
type LossFault = 'duplex-router' | 'duplex-server' | 'cable-pc' | 'cable-uplink';
const LOSS_CAUSES = ['Duplex mismatch', 'Damaged cable', 'Congestion', 'Speed mismatch'];

export const ADV012: FunctionalLab = {
  meta: labById('ADV-012')!,
  canonicalSeed: 112012,
  concept: `"The network is slow" usually means packet loss or added latency – and the most common physical causes are a duplex mismatch and a bad cable.

Duplex mismatch: one end hard-coded (duplex full / speed 1000) disables autonegotiation, so the auto end can only detect the speed and falls back to HALF duplex.
  • the FULL side logs CRC errors and runts (the half side's collisions tear frames)
  • the HALF side logs late collisions
  • symptoms: ping mostly works but drops some packets, slow TCP transfers
  Fix: set both ends the same – ideally both auto (or both hard-coded identically).

Damaged cable: CRC / input errors on the receiving end with NO late collisions. Fix: replace the cable (Connect → remove the link → cable it again, or move to a spare port).

Tools: ping -c 20 (loss %, rtt), show interfaces <if> (duplex, CRC, late collisions), ethtool eth0 / ethtool -s eth0 autoneg on (Linux).`,
  takeaways: ['Hard-coding one side of a link breaks autonegotiation – the other side drops to half duplex.', 'CRC on one side + late collisions on the other = duplex mismatch. CRC alone = cabling/physical.', 'Measure before and after: loss %, rtt and interface counters.'],
  related: ['NET-010', 'NET-019', 'ADV-008'],
  generate(seed, mode) {
    const rng = createRng(seed);
    const [la, lb] = nets(rng, 2);
    const t: Topology = { devices: [], links: [] };
    const pc = mk(t, 'pc', 'PC-A', 90, 300, rng, 'pc', 'linux');
    mk(t, 'switch', 'SW1', 260, 200, rng, 'sw1');
    const r1 = mk(t, 'router', 'R1', 450, 110, rng, 'r1');
    mk(t, 'switch', 'SW2', 640, 200, rng, 'sw2');
    const srv = mk(t, 'server', 'SRV', 810, 300, rng, 'srv', 'linux');
    const pcPort = fa(rng.int(1, 8));
    const srvPort = fa(rng.int(1, 8));
    link(t, 'pc', 'eth0', 'sw1', pcPort);
    link(t, 'sw1', G1, 'r1', G0);
    link(t, 'r1', G1, 'sw2', G1);
    link(t, 'srv', 'eth0', 'sw2', srvPort);
    rIf(r1, G0, `${la}.1`, 24);
    rIf(r1, G1, `${lb}.1`, 24);
    setIp(pc, `${la}.20`, 24, `${la}.1`);
    setIp(srv, `${lb}.80`, 24, `${lb}.1`);
    (srv.services ??= []).push({ name: 'nginx', proto: 'tcp', port: 80, running: true });

    const duplexPool: LossFault[] = ['duplex-router', 'duplex-server'];
    const cablePool: LossFault[] = ['cable-pc', 'cable-uplink'];
    const faults: LossFault[] = hard(mode) ? [rng.pick(duplexPool), rng.pick(cablePool)] : [rng.pick([...duplexPool, ...cablePool])];
    for (const f of faults) {
      if (f === 'duplex-router') Object.assign(r1.ifaces.find((i) => i.name === G0)!, { duplex: 'full', speed: '1000' });
      if (f === 'duplex-server') Object.assign(srv.ifaces[0], { duplex: 'full', speed: '100' });
      if (f === 'cable-pc') t.links.find((l) => l.a.dev === 'pc')!.damaged = true;
      if (f === 'cable-uplink') t.links.find((l) => l.a.dev === 'r1' && l.a.iface === G1)!.damaged = true;
    }
    const causes = faults.map((f) => (f.startsWith('duplex') ? 'Duplex mismatch' : 'Damaged cable'));

    const tasks: Task[] = [
      { id: 'loss', text: 'PC-A → SRV round trips have 0% packet loss.', explain: 'The symptom must be gone, not just explained.', check: ({ topo }) => {
          const r = roundTrip(topo, 'pc', 'srv');
          if (!r.ok) return { pass: false, detail: `PC-A cannot reach SRV at all: ${r.reason}` };
          return r.loss === 0 ? { pass: true, detail: 'No loss end to end.' } : { pass: false, detail: `About ${Math.round(r.loss * 100)}% of packets are still lost end to end.` };
        } },
      { id: 'duplex', text: 'No link has a duplex mismatch.', explain: 'Both ends of every link must agree on duplex (best: both auto).', check: ({ topo }) => {
          const bad = topo.links.filter((l) => linkQuality(topo, l).mismatch);
          return bad.length ? { pass: false, detail: `${bad.length} link(s) still run full duplex on one end and half on the other.` } : { pass: true, detail: 'Every link agrees on duplex.' };
        } },
      { id: 'cable', text: 'No damaged cables remain.', explain: 'CRC errors without late collisions mean a physical problem – replace the cable.', check: ({ topo }) => (topo.links.some((l) => l.damaged) ? { pass: false, detail: 'A cable with physical damage is still in use (CRC errors keep climbing).' } : { pass: true, detail: 'All cables healthy.' }) },
      { id: 'web', text: 'PC-A can still open the web service on SRV (TCP 80).', explain: 'Don\'t break the service while fixing the path.', check: ({ topo }) => svc(topo, 'pc', `${lb}.80`, 'tcp', 80, true, 'SRV:80') },
      { id: 'causes', text: `Record the root cause${causes.length > 1 ? 's' : ''}.`, explain: 'Name the fault the evidence proves, not the symptom.', check: ({ answers }) => causesCheck(answers, causes.length, causes) },
      { id: 'q', text: 'Answer: which counter, seen WITHOUT late collisions on the other end, points to a bad cable?', explain: 'CRC = frame failed its checksum on arrival, i.e. it was damaged in transit.', check: ({ answers }) => pickAnswer(answers, 'q', 'CRC errors') },
    ];
    const answers = [
      ...causes.map((_, i) => ({ id: `cause${i}`, label: `Root cause ${i + 1}`, options: LOSS_CAUSES })),
      { id: 'q', label: 'Bad-cable counter', options: ['CRC errors', 'Late collisions', 'Giants', 'Output drops'] },
    ];
    return {
      seed,
      brief: `Users on ${la}.0/24 report that the web server SRV (${lb}.80) is "slow and keeps timing out". Pings mostly work. Measure the problem, find every physical-layer cause, fix it, and prove the fix.${hard(mode) ? ' More than one fault may be involved.' : ''}`,
      summary: faults.join(' + '),
      topology: t,
      tasks,
      answers,
      examMinutes: 25,
      guided: [
        { title: 'Measure', device: 'PC-A', cmd: `ping -c 20 ${lb}.80`, body: 'Note the packet loss % and rtt. Loss on a path with no congestion points to layer 1/2.' },
        { title: 'Check the router ports', device: 'R1', cmd: 'show interfaces g0/0', body: 'Look at the duplex line, CRC, runts and late collisions. Repeat for g0/1.' },
        { title: 'Check the switch ports', device: 'SW1', cmd: `show interfaces ${pcPort.replace('FastEthernet', 'fa')}`, body: 'Do the same on SW1 G0/1 and on SW2. Compare both ends of each link.' },
        { title: 'Check the server NIC', device: 'SRV', cmd: 'ethtool eth0', body: 'Auto-negotiation off + a forced setting is a classic cause.' },
        { title: 'Fix', body: 'Duplex mismatch: make both ends auto (no duplex / duplex auto + speed auto, or ethtool -s eth0 autoneg on). Damaged cable: Connect → remove the link → create it again.' },
        { title: 'Prove it', device: 'PC-A', cmd: `ping -c 20 ${lb}.80`, body: '0% loss and normal rtt.' },
      ],
      hints: [
        'Loss without a routing problem is usually physical: duplex or cabling.',
        'Compare both ends of every link with show interfaces / ethtool: duplex, CRC, late collisions.',
        `Suspect ${faults.map((f) => (f === 'duplex-router' ? 'the R1 G0/0 ↔ SW1 link' : f === 'duplex-server' ? 'the SRV ↔ SW2 link' : f === 'cable-pc' ? 'the PC-A ↔ SW1 cable' : 'the R1 G0/1 ↔ SW2 cable')).join(' and ')}.`,
        'Duplex: interface … → duplex auto, speed auto (IOS) or sudo ethtool -s eth0 autoneg on (Linux). Cable: Connect → Remove → re-create the link.',
        faults.map((f) => (f === 'duplex-router' ? 'R1: interface g0/0 → duplex auto → speed auto' : f === 'duplex-server' ? 'SRV: sudo ethtool -s eth0 autoneg on' : f === 'cable-pc' ? 'Replace the PC-A ↔ SW1 cable' : 'Replace the R1 G0/1 ↔ SW2 cable')).join('\n') + '\nCounter: CRC errors.',
      ],
      solution: `Faults: ${faults.join(', ')}.\n` + faults.map((f) => (f === 'duplex-router' ? 'R1 G0/0 was hard-coded full/1000 so SW1 G0/1 fell back to half duplex → duplex auto, speed auto on R1 G0/0.' : f === 'duplex-server' ? 'SRV eth0 was forced to 100/full with autoneg off, SW2 fell back to half → ethtool -s eth0 autoneg on.' : f === 'cable-pc' ? 'The PC-A cable produced CRC errors with no late collisions → replaced.' : 'The R1 G0/1 ↔ SW2 cable produced CRC errors → replaced.')).join('\n') + '\nA bad cable shows CRC errors.',
      solve(t) {
        for (const f of faults) {
          if (f === 'duplex-router') t = ios(t, 'r1', ['interface g0/0', 'duplex auto', 'speed auto']);
          if (f === 'duplex-server') t = runOn(t, 'srv', ['sudo ethtool -s eth0 autoneg on']);
          if (f.startsWith('cable')) {
            t = clone(t);
            const l = t.links.find((x) => x.damaged)!;
            disconnect(t, l.id);
            connect(t, l.a, l.b);
          }
        }
        return { topo: t, answers: { ...Object.fromEntries(causes.map((c, i) => [`cause${i}`, c])), q: 'CRC errors' }, events: [] };
      },
    };
  },
};

// ------------------------------------------------------------------ ADV-013
type VpnFault = 'key' | 'policy' | 'tset' | 'acl';
export const ADV013: FunctionalLab = {
  meta: labById('ADV-013')!,
  canonicalSeed: 113013,
  concept: `A policy-based site-to-site IPsec VPN (IKEv1 crypto map) joins two private LANs across the internet.

Phase 1 (ISAKMP/IKE, UDP 500) – both peers must agree on:
  crypto isakmp policy 10
   encryption aes 256 / hash sha256 / authentication pre-share / group 14
  crypto isakmp key <secret> address <peer public IP>
Phase 2 (IPsec SAs, ESP):
  crypto ipsec transform-set TS esp-aes 256 esp-sha256-hmac
  ip access-list extended VPN-TRAFFIC        ← "interesting traffic", mirrored on the peer
   permit ip <local LAN> <wild> <remote LAN> <wild>
  crypto map CMAP 10 ipsec-isakmp
   set peer <peer IP> / set transform-set TS / match address VPN-TRAFFIC
  interface <outside> → crypto map CMAP

NAT exemption: NAT runs before the crypto map. If the PAT ACL still matches LAN→LAN traffic, the source is translated to the public address, no longer matches the crypto ACL, and leaks to the ISP unencrypted. Deny LAN→LAN at the top of the NAT ACL (e.g. 5 deny ip … in the ACL editor).

Verify: show crypto isakmp sa (QM_IDLE), show crypto ipsec sa (#pkts encaps/decaps rising), debug crypto isakmp.
Simulated: IKEv1 main mode outcome, mirrored ACLs and parameter matching. Not simulated: rekey timers, NAT-T, DPD, IKEv2.`,
  takeaways: ['Phase 1 parameters (encryption, hash, DH group, auth, key) must match; phase 2 transform sets and mirrored ACLs must match.', 'NAT exemption is required when the same router does PAT and the VPN.', 'The ISP only routes the public peer addresses – the tunnel carries the private ones.'],
  related: ['NET-017', 'ADV-009', 'SEC-004'],
  generate(seed, mode) {
    const rng = createRng(seed);
    const [hq, br] = nets(rng, 2);
    const k = rng.int(0, 15) * 4;
    const hqPub = `203.0.113.${k + 1}`;
    const ispHq = `203.0.113.${k + 2}`;
    const brPub = `198.51.100.${k + 2}`;
    const ispBr = `198.51.100.${k + 1}`;
    const key = rng.pick(['Vpn-Shared-71', 'S1te2S1te!', 'Tunn3lKey', 'HQ-BR-psk-9']);
    let t: Topology = { devices: [], links: [] };
    const pa = mk(t, 'pc', 'PC-HQ', 90, 300, rng, 'pa', 'linux');
    mk(t, 'router', 'HQ-R1', 250, 160, rng, 'hq');
    mk(t, 'router', 'ISP', 450, 90, rng, 'isp');
    mk(t, 'router', 'BR-R1', 650, 160, rng, 'br');
    const pb = mk(t, 'pc', 'PC-BR', 810, 300, rng, 'pb', 'windows');
    const web = mk(t, 'server', 'WEB', 450, 300, rng, 'web', 'linux');
    link(t, 'pa', 'eth0', 'hq', G0);
    link(t, 'hq', G1, 'isp', G1);
    link(t, 'isp', G2, 'br', G1);
    link(t, 'pb', pb.ifaces[0].name, 'br', G0);
    link(t, 'web', 'eth0', 'isp', G0);
    setIp(pa, `${hq}.10`, 24, `${hq}.1`);
    setIp(pb, `${br}.10`, 24, `${br}.1`);
    setIp(web, '192.0.2.80', 24, '192.0.2.1');
    (web.services ??= []).push({ name: 'nginx', proto: 'tcp', port: 80, running: true });
    t = ios(t, 'isp', ['int g0/0', 'ip address 192.0.2.1 255.255.255.0', 'no shutdown', 'int g0/1', `ip address ${ispHq} 255.255.255.252`, 'no shutdown', 'int g0/2', `ip address ${ispBr} 255.255.255.252`, 'no shutdown']);
    const edge = (id: string, lan: string, pub: string, gw: string) => ['int g0/0', `ip address ${lan}.1 255.255.255.0`, 'ip nat inside', 'no shutdown', 'int g0/1', `ip address ${pub} 255.255.255.252`, 'ip nat outside', 'no shutdown', 'exit', `ip route 0.0.0.0 0.0.0.0 ${gw}`, 'ip access-list extended NAT', `permit ip ${lan}.0 0.0.0.255 any`, 'exit', 'ip nat inside source list NAT interface g0/1 overload'];
    t = ios(t, 'hq', edge('hq', hq, hqPub, ispHq));
    t = ios(t, 'br', edge('br', br, brPub, ispBr));

    // BR side is pre-built by "the branch team" – in hard modes it contains mistakes
    const faults: VpnFault[] = hard(mode) ? rng.shuffle(['key', 'policy', 'tset', 'acl'] as VpnFault[]).slice(0, 2) : [];
    const vpnLines = (lan: string, remote: string, peer: string, f: VpnFault[] = []) => [
      'crypto isakmp policy 10', `encryption ${f.includes('policy') ? '3des' : 'aes 256'}`, 'hash sha256', 'authentication pre-share', 'group 14', 'exit',
      `crypto isakmp key ${f.includes('key') ? key.toLowerCase() + 'x' : key} address ${peer}`,
      `crypto ipsec transform-set TS esp-aes 256 ${f.includes('tset') ? 'esp-sha-hmac' : 'esp-sha256-hmac'}`, 'exit',
      'ip access-list extended VPN-TRAFFIC', `permit ip ${lan}.0 0.0.0.255 ${f.includes('acl') ? remote.split('.').slice(0, 2).join('.') + '.' + ((Number(remote.split('.')[2]) + 1) % 255) : remote}.0 0.0.0.255`, 'exit',
      'crypto map CMAP 10 ipsec-isakmp', `set peer ${peer}`, 'set transform-set TS', 'match address VPN-TRAFFIC', 'exit',
      'int g0/1', 'crypto map CMAP', 'exit',
    ];
    const exempt = (lan: string, remote: string) => ['ip access-list extended NAT', `5 deny ip ${lan}.0 0.0.0.255 ${remote}.0 0.0.0.255`, 'exit'];
    if (hard(mode)) t = ios(t, 'br', [...vpnLines(br, hq, hqPub, faults), ...exempt(br, hq)]);

    const tunUp = (topo: Topology, id: string): CheckResult => {
      const d = byId(topo, id)!;
      const ts = tunnels(topo, d);
      if (!ts.length) return { pass: false, detail: `${d.hostname} has no crypto map applied to an interface.` };
      const up = ts.find((x) => x.up);
      return up ? { pass: true, detail: `${d.hostname}: IPsec SA to ${up.entry.peer} established.` } : { pass: false, detail: `${d.hostname}: ${ts[0].reason}` };
    };
    const tasks: Task[] = [
      { id: 'hq', text: 'HQ-R1 has a crypto map on G0/1 with an established tunnel to BR-R1.', challengeText: 'HQ-R1 has an established IPsec tunnel to the branch.', explain: 'Phase 1 and phase 2 must both succeed.', check: ({ topo }) => tunUp(topo, 'hq') },
      ...(hard(mode) ? [{ id: 'br', text: 'The branch configuration is corrected so BR-R1 also reports the tunnel as up.', explain: 'Compare every parameter side by side: policy, key, transform set, mirrored ACL.', check: ({ topo }: { topo: Topology }) => tunUp(topo, 'br') }] : [{ id: 'br', text: 'BR-R1 has the mirror-image configuration and reports the tunnel as up.', explain: 'Each side\'s crypto ACL is the reverse of the other.', check: ({ topo }: { topo: Topology }) => tunUp(topo, 'br') }]),
      { id: 'lan', text: 'PC-HQ and PC-BR reach each other – through the tunnel (encrypted), not in clear text.', explain: 'Requires the NAT exemption on both edges.', check: ({ topo }) => {
          const c = clone(topo);
          const f = deliver(c, 'pa', `${br}.10`, { learnArp: false });
          if (!f.ok) return { pass: false, detail: `PC-HQ → PC-BR fails: ${f.reason}` };
          if (!f.steps.some((s) => s.action === 'tunnel')) return { pass: false, detail: 'Traffic is not using the tunnel.' };
          const r = deliver(c, f.lastDeviceId!, f.finalSrcIp!, { learnArp: false, srcIp: f.finalDst });
          if (!r.ok) return { pass: false, detail: `The reply from PC-BR fails: ${r.reason}` };
          if (!r.steps.some((s) => s.action === 'tunnel')) return { pass: false, detail: 'The reply is not using the tunnel.' };
          if (f.finalSrcIp !== `${hq}.10`) return { pass: false, detail: `PC-BR sees the source as ${f.finalSrcIp} – HQ traffic is still being NATed (missing NAT exemption).` };
          return { pass: true, detail: 'LAN-to-LAN traffic is encrypted both ways with original private addresses.' };
        } },
      { id: 'inet', text: 'Both LANs can still browse WEB (192.0.2.80) on the internet via PAT.', explain: 'Only LAN→LAN is exempt from NAT; everything else must still be translated.', check: ({ topo }) => {
          const a = svc(topo, 'pa', '192.0.2.80', 'tcp', 80, true, 'WEB:80 from HQ');
          if (!a.pass) return a;
          return svc(topo, 'pb', '192.0.2.80', 'tcp', 80, true, 'WEB:80 from the branch');
        } },
      { id: 'key', text: 'The pre-shared key is the one issued for this tunnel.', explain: 'Weak or wrong keys break phase 1.', check: ({ topo }) => (byId(topo, 'hq')!.crypto?.keys.some((x) => x.key === key && x.peer === brPub) ? { pass: true, detail: 'HQ uses the issued key for the branch peer.' } : { pass: false, detail: `HQ-R1 has no "crypto isakmp key ${key} address ${brPub}".` }) },
      { id: 'q', text: 'Answer: which protocol/port must the ISP allow between the peers for IKE?', explain: 'IKE uses UDP 500 (UDP 4500 with NAT-T); the data itself is ESP (IP protocol 50).', check: ({ answers }) => pickAnswer(answers, 'q', 'UDP 500') },
    ];
    return {
      seed,
      brief: `Build an IPsec site-to-site VPN between HQ (${hq}.0/24, public ${hqPub}) and the branch (${br}.0/24, public ${brPub}). Both edges already provide internet access with PAT. Use IKE phase 1: AES-256, SHA-256, pre-shared key "${key}", DH group 14; phase 2: transform set esp-aes 256 esp-sha256-hmac; protect only HQ LAN ↔ branch LAN.${hard(mode) ? ' The branch team already configured BR-R1 – it does not come up. Configure HQ and fix the branch.' : ''}`,
      summary: faults.length ? faults.join('+') : 'build',
      topology: t,
      tasks,
      answers: [{ id: 'q', label: 'IKE protocol/port', options: ['TCP 443', 'UDP 500', 'IP protocol 47 (GRE)', 'TCP 22'] }],
      examMinutes: 30,
      guided: [
        { title: 'Phase 1 policy', device: 'HQ-R1', cmd: 'crypto isakmp policy 10', body: 'Then: encryption aes 256 / hash sha256 / authentication pre-share / group 14 / exit.' },
        { title: 'Pre-shared key', device: 'HQ-R1', cmd: `crypto isakmp key ${key} address ${brPub}`, body: 'The key is bound to the peer\'s public address.' },
        { title: 'Phase 2 transform set', device: 'HQ-R1', cmd: 'crypto ipsec transform-set TS esp-aes 256 esp-sha256-hmac', body: 'Type exit to leave (cfg-crypto-trans).' },
        { title: 'Interesting traffic', device: 'HQ-R1', cmd: 'ip access-list extended VPN-TRAFFIC', body: `permit ip ${hq}.0 0.0.0.255 ${br}.0 0.0.0.255 – the branch uses the mirror image.` },
        { title: 'Crypto map', device: 'HQ-R1', cmd: 'crypto map CMAP 10 ipsec-isakmp', body: `set peer ${brPub} / set transform-set TS / match address VPN-TRAFFIC, then interface g0/1 → crypto map CMAP.` },
        { title: 'NAT exemption', device: 'HQ-R1', cmd: 'ip access-list extended NAT', body: `5 deny ip ${hq}.0 0.0.0.255 ${br}.0 0.0.0.255 – inserts above the existing permit.` },
        { title: 'Repeat on BR-R1 and verify', device: 'PC-HQ', cmd: `ping ${br}.10`, body: 'Then show crypto isakmp sa and show crypto ipsec sa on HQ-R1 (#pkts encaps rising).' },
      ],
      hints: [
        'A crypto map tunnel needs matching phase 1 + phase 2 on both peers, and the LAN traffic must reach the crypto map untranslated.',
        'debug crypto isakmp and show crypto isakmp sa tell you which phase fails; a ping that leaves with the public source means NAT took it first.',
        hard(mode) ? `Compare BR-R1's show run with the required parameters – ${faults.length} item(s) differ.` : 'Check both routers, and the NAT ACL on both routers.',
        'crypto isakmp policy / crypto isakmp key / crypto ipsec transform-set / ip access-list extended VPN-TRAFFIC / crypto map … / interface g0/1 → crypto map CMAP / NAT ACL: 5 deny ip <local> <remote>.',
        `HQ-R1:\n ${[...vpnLines(hq, br, brPub), ...exempt(hq, br)].join('\n ')}\nBR-R1: the mirror image (peer ${hqPub}).${faults.length ? ` Fix on BR: ${faults.join(', ')}.` : ''}\nIKE = UDP 500.`,
      ],
      solution: `HQ-R1:\n ${[...vpnLines(hq, br, brPub), ...exempt(hq, br)].join('\n ')}\nBR-R1:\n ${[...vpnLines(br, hq, hqPub), ...exempt(br, hq)].join('\n ')}${faults.length ? `\nBranch faults were: ${faults.map((f) => ({ key: 'wrong pre-shared key', policy: 'phase 1 encryption 3des instead of aes 256', tset: 'transform set used esp-sha-hmac instead of esp-sha256-hmac', acl: 'crypto ACL was not the mirror of HQ\'s' })[f]).join('; ')}.` : ''}\nIKE uses UDP 500.`,
      solve(t) {
        t = ios(t, 'hq', [...vpnLines(hq, br, brPub), ...exempt(hq, br)]);
        if (hard(mode)) {
          t = ios(t, 'br', ['no ip access-list extended VPN-TRAFFIC', ...vpnLines(br, hq, hqPub)]);
        } else t = ios(t, 'br', [...vpnLines(br, hq, hqPub), ...exempt(br, hq)]);
        return { topo: t, answers: { q: 'UDP 500' }, events: [] };
      },
    };
  },
};
