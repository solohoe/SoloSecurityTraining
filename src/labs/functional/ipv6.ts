// ADV-004 (IPv6 addressing: global, EUI-64, link-local, SLAAC) and ADV-005 (IPv6 static routes + OSPFv3, dual stack)
import { addrs6, canReach6, isV6, linkLocal, norm6, ospf6State, routes6, withEui } from '../../engine/ipv6';
import { getIface } from '../../engine/network';
import { createRng } from '../../engine/rng';
import type { Device, Topology } from '../../engine/types';
import { labById } from '../catalog';
import type { CheckResult, FunctionalLab, Task } from '../types';
import { allReach, byId, fa, G0, G1, G2, hard, ios, link, mk, nets, pickAnswer, rIf, runOn, setIp } from './common';

const hex = (n: number) => n.toString(16);

function globals6(t: Topology, id: string) {
  const d = byId(t, id)!;
  return d.ifaces.flatMap((i) => addrs6(t, d, i).filter((a) => a.scope === 'global'));
}
function reach6(t: Topology, a: string, b: string, addr: string | undefined, label: string): CheckResult {
  if (!addr) return { pass: false, detail: `${label}: the destination has no global IPv6 address yet.` };
  const r = canReach6(t, a, addr);
  return r.ok ? { pass: true, detail: `${label} works over IPv6.` } : { pass: false, detail: `${label} fails: ${r.reason}` };
}
const firstGlobal = (t: Topology, id: string, pfx?: string) => globals6(t, id).find((a) => !pfx || a.addr.startsWith(pfx))?.addr;

// ------------------------------------------------------------------ ADV-004
export const ADV004: FunctionalLab = {
  meta: labById('ADV-004')!,
  canonicalSeed: 104004,
  concept: `IPv6 addresses are 128 bits, written as 8 groups of 4 hex digits. Compress with :: once (longest run of zero groups) and drop leading zeros: 2001:0db8:0000:0010:0000:0000:0000:0001 → 2001:db8:0:10::1.

Address types on every interface:
• Link-local FE80::/10 – always present, only valid on that link, used for neighbour discovery and as the next hop / default gateway.
• Global unicast 2000::/3 – routable. A site typically gets a /48 and uses /64 per subnet.

Ways to build the interface ID (last 64 bits):
• manual:  ipv6 address 2001:db8:1:10::1/64
• EUI-64:  ipv6 address 2001:db8:1:20::/64 eui-64  – MAC 00:1a:2b:3c:4d:5e → flip the 7th bit (02) and insert FFFE → 021a:2bff:fe3c:4d5e
• SLAAC:   hosts build their own address from the router advertisement prefix (needs "ipv6 unicast-routing" on the router).
Neighbour Discovery (NDP, ICMPv6) replaces ARP. There is no broadcast in IPv6.

Linux: ip -6 addr, ip -6 route, ping -6 / ping ADDR%eth0 for link-local. Windows: ipconfig, ping -6.
Simulated: SLAAC uses EUI-64 on every OS (real Windows uses random IDs by default); no DAD. DHCPv6 is covered in ADV-016.`,
  takeaways: ['Every IPv6 interface has a link-local address; routers use it as the next hop.', 'SLAAC needs a /64 and a router that sends RAs (ipv6 unicast-routing).', 'EUI-64 = flip bit 7 of the MAC and insert FFFE in the middle.'],
  related: ['NET-005', 'ADV-005', 'NET-003'],
  generate(seed, mode) {
    const rng = createRng(seed);
    const site = hex(rng.int(0x100, 0xfff));
    const p48 = `2001:db8:${site}`;
    const lanA = `${p48}:10::`;
    const lanS = `${p48}:20::`;
    const [v4a, v4s] = nets(rng, 2);
    const t: Topology = { devices: [], links: [] };
    const pa = mk(t, 'pc', 'PC-A', 90, 300, rng, 'pa', 'linux');
    const pb = mk(t, 'pc', 'PC-B', 260, 380, rng, 'pb', 'windows');
    mk(t, 'switch', 'SW1', 250, 220, rng, 'sw1');
    const r1 = mk(t, 'router', 'R1', 450, 120, rng, 'r1');
    const srv = mk(t, 'server', 'SRV', 720, 280, rng, 'srv', 'linux');
    link(t, 'pa', 'eth0', 'sw1', fa(1));
    link(t, 'pb', pb.ifaces[0].name, 'sw1', fa(2));
    link(t, 'sw1', G1, 'r1', G0);
    link(t, 'r1', G1, 'srv', 'eth0');
    rIf(r1, G0, `${v4a}.1`, 24);
    rIf(r1, G1, `${v4s}.1`, 24);
    setIp(pa, `${v4a}.10`, 24, `${v4a}.1`);
    setIp(pb, `${v4a}.11`, 24, `${v4a}.1`);
    setIp(srv, `${v4s}.80`, 24, `${v4s}.1`);
    const srvAddr = `${lanS}80`;
    if (hard(mode)) {
      // leftovers from a previous attempt by someone else
      getIface(r1, G0)!.v6 = [{ addr: norm6(`${p48}:11::1`), prefix: 64 }];
      srv.ifaces[0].v6 = [{ addr: norm6(`${lanA}80`), prefix: 64 }];
      srv.gw6 = { ip: 'fe80::2', iface: 'eth0' };
    }
    const r1g1 = (topo: Topology) => getIface(byId(topo, 'r1')!, G1)!;
    const eui = withEui(lanA, pa.ifaces[0].mac);
    const tasks: Task[] = [
      { id: 'g0', text: `R1 G0/0 has ${lanA}1/64 as its only global address.`, explain: 'The first usable address of a /64 is a common gateway convention; leftover addresses in other prefixes cause confusion.', check: ({ topo }) => {
          const v = getIface(byId(topo, 'r1')!, G0)!.v6 ?? [];
          return v.length === 1 && v[0].addr === norm6(`${lanA}1`) && v[0].prefix === 64 ? { pass: true, detail: 'G0/0 addressed correctly.' } : { pass: false, detail: `G0/0 has ${v.map((a) => `${a.addr}/${a.prefix}`).join(', ') || 'no global IPv6 address'}.` };
        } },
      { id: 'g1', text: `R1 G0/1 uses EUI-64 in ${lanS}/64.`, explain: 'EUI-64 derives the interface ID from the MAC address.', check: ({ topo }) => {
          const i = r1g1(topo);
          const ok = (i.v6 ?? []).some((a) => a.eui64 && a.prefix === 64 && a.addr === withEui(lanS, i.mac));
          return ok ? { pass: true, detail: `G0/1 = ${withEui(lanS, i.mac)} (EUI-64).` } : { pass: false, detail: 'G0/1 has no EUI-64 address in the server prefix.' };
        } },
      { id: 'll', text: 'R1 G0/1 has the manual link-local address FE80::1.', explain: 'Short, predictable link-local addresses make static gateways easy to configure and read.', check: ({ topo }) => (r1g1(topo).v6ll === 'fe80::1' ? { pass: true, detail: 'Link-local FE80::1 set.' } : { pass: false, detail: `G0/1 link-local is ${linkLocal(byId(topo, 'r1')!, r1g1(topo)) ?? '(none)'}.` }) },
      { id: 'slaac', text: 'PC-A and PC-B autoconfigure global addresses in the LAN prefix (SLAAC).', explain: 'Hosts need router advertisements – the router must have ipv6 unicast-routing and a /64 on the LAN.', check: ({ topo }) => {
          for (const id of ['pa', 'pb']) if (!firstGlobal(topo, id, lanA.slice(0, -1))) return { pass: false, detail: `${byId(topo, id)!.hostname} has no global address in ${lanA}/64 (no router advertisements?).` };
          return { pass: true, detail: 'Both hosts autoconfigured.' };
        } },
      { id: 'srv', text: `SRV is statically addressed ${srvAddr}/64 with default gateway FE80::1.`, explain: 'Servers usually get static addresses; the gateway is the router\'s link-local address.', check: ({ topo }) => {
          const s = byId(topo, 'srv')!;
          const v = s.ifaces[0].v6 ?? [];
          if (v.length !== 1 || v[0].addr !== norm6(srvAddr) || v[0].prefix !== 64) return { pass: false, detail: `SRV has ${v.map((a) => a.addr + '/' + a.prefix).join(', ') || 'no static IPv6 address'}.` };
          const def = routes6(topo, s).find((r) => r.prefix === 0);
          return def?.nextHop === 'fe80::1' ? { pass: true, detail: 'SRV addressing and gateway correct.' } : { pass: false, detail: `SRV default gateway is ${def?.nextHop ?? '(none)'}.` };
        } },
      { id: 'reach', text: 'PC-A and PC-B reach SRV over IPv6.', explain: 'End-to-end proof.', check: ({ topo }) => {
          const a = reach6(topo, 'pa', 'srv', norm6(srvAddr), 'PC-A → SRV');
          return a.pass ? reach6(topo, 'pb', 'srv', norm6(srvAddr), 'PC-B → SRV') : a;
        } },
      { id: 'eui', text: `Answer: PC-A's SLAAC address (prefix ${lanA}/64, EUI-64).`, explain: 'Work it out from the MAC (ip link) and check with ip -6 addr.', check: ({ answers }) => {
          const v = (answers.eui ?? '').trim();
          return isV6(v) && norm6(v) === eui ? { pass: true, detail: 'Correct EUI-64 address.' } : { pass: false, detail: v ? 'That is not PC-A\'s EUI-64 address.' : 'Not answered.' };
        } },
      { id: 'q', text: 'Answer: which prefix contains all link-local addresses?', explain: 'FE80::/10 (in practice FE80::/64 on every link).', check: ({ answers }) => pickAnswer(answers, 'q', 'FE80::/10') },
    ];
    return {
      seed,
      brief: `Add IPv6 to a working IPv4 network (dual stack). Site prefix ${p48}::/48. Users (PC-A, PC-B) are on ${lanA}/64 behind R1 G0/0 and must autoconfigure; the server link is ${lanS}/64 on R1 G0/1, where R1 uses EUI-64 and link-local FE80::1; SRV gets ${srvAddr}.${hard(mode) ? ' Someone already started – check for wrong leftovers.' : ''}`,
      summary: p48,
      topology: t,
      tasks,
      answers: [
        { id: 'eui', label: 'PC-A SLAAC address', placeholder: `${lanA}…` },
        { id: 'q', label: 'Link-local prefix', options: ['FE80::/10', 'FC00::/7', '2000::/3', 'FF00::/8'] },
      ],
      examMinutes: 20,
      guided: [
        { title: 'Enable IPv6 routing', device: 'R1', cmd: 'ipv6 unicast-routing', body: 'Without it, R1 neither forwards IPv6 nor sends router advertisements – hosts cannot use SLAAC.' },
        { title: 'Address the LAN', device: 'R1', cmd: `ipv6 address ${lanA}1/64`, body: 'In interface g0/0. Check with do show ipv6 interface brief.' },
        { title: 'EUI-64 and link-local', device: 'R1', cmd: `ipv6 address ${lanS}/64 eui-64`, body: 'In interface g0/1, then ipv6 address FE80::1 link-local.' },
        { title: 'Watch SLAAC', device: 'PC-A', cmd: 'ip -6 addr', body: 'A "scope global dynamic" address appears. Compare its last 64 bits with the MAC (ip link).' },
        { title: 'Configure the server', device: 'SRV', cmd: `sudo ip -6 addr add ${srvAddr}/64 dev eth0`, body: 'Then sudo ip -6 route add default via fe80::1 dev eth0.' },
        { title: 'Test', device: 'PC-B', cmd: `ping -6 ${srvAddr}`, body: 'Also try ping fe80::1%eth0 from SRV.' },
      ],
      hints: [
        'IPv6 hosts learn their prefix and default router from router advertisements.',
        'show ipv6 interface g0/0 on R1 shows whether RAs are sent; ip -6 addr on the PCs shows whether SLAAC worked.',
        `R1 (both interfaces, plus ipv6 unicast-routing) and SRV (static address + default route).${hard(mode) ? ' Remove wrong addresses first.' : ''}`,
        'ipv6 unicast-routing / ipv6 address X/64 [eui-64] / ipv6 address FE80::1 link-local / ip -6 addr add / ip -6 route add default via fe80::1 dev eth0',
        `R1: ipv6 unicast-routing; int g0/0: ${hard(mode) ? `no ipv6 address ${p48}:11::1/64, ` : ''}ipv6 address ${lanA}1/64; int g0/1: ipv6 address ${lanS}/64 eui-64, ipv6 address FE80::1 link-local\nSRV: ${hard(mode) ? `sudo ip -6 addr del ${lanA}80/64 dev eth0, sudo ip -6 route del default, ` : ''}sudo ip -6 addr add ${srvAddr}/64 dev eth0, sudo ip -6 route add default via fe80::1 dev eth0\nPC-A SLAAC: ${eui}`,
      ],
      solution: `R1:\n ipv6 unicast-routing\n interface g0/0\n  ipv6 address ${lanA}1/64\n interface g0/1\n  ipv6 address ${lanS}/64 eui-64\n  ipv6 address FE80::1 link-local\nSRV:\n sudo ip -6 addr add ${srvAddr}/64 dev eth0\n sudo ip -6 route add default via fe80::1 dev eth0\nPC-A SLAAC address: ${eui} (MAC ${pa.ifaces[0].mac}).\nLink-local prefix: FE80::/10.`,
      solve(t) {
        t = ios(t, 'r1', ['ipv6 unicast-routing', 'interface g0/0', ...(hard(mode) ? [`no ipv6 address ${p48}:11::1/64`] : []), `ipv6 address ${lanA}1/64`, 'interface g0/1', `ipv6 address ${lanS}/64 eui-64`, 'ipv6 address FE80::1 link-local']);
        t = runOn(t, 'srv', [...(hard(mode) ? [`sudo ip -6 addr del ${lanA}80/64 dev eth0`, 'sudo ip -6 route del default'] : []), `sudo ip -6 addr add ${srvAddr}/64 dev eth0`, 'sudo ip -6 route add default via fe80::1 dev eth0']);
        return { topo: t, answers: { eui, q: 'FE80::/10' }, events: [] };
      },
    };
  },
};

// ------------------------------------------------------------------ ADV-005
type V6Fault = 'area' | 'rid' | 'norouting';
export const ADV005: FunctionalLab = {
  meta: labById('ADV-005')!,
  canonicalSeed: 105005,
  concept: `IPv6 routing works like IPv4 routing, with a few differences:
• Routing must be switched on: ipv6 unicast-routing.
• Static: ipv6 route 2001:db8:2::/64 2001:db8:12::2   or   ipv6 route ::/0 g0/1 FE80::2 (a link-local next hop needs the interface).
• OSPFv3 is enabled per interface (no network statements):
    interface g0/1
     ipv6 ospf 1 area 0
  It needs a 32-bit router-id. With no IPv4 address on the router you must set one:
    ipv6 router ospf 1
     router-id 1.1.1.1
• OSPFv3 next hops are the neighbours' link-local addresses.
• default-information originate under ipv6 router ospf advertises the router's own ::/0.
Dual stack: IPv4 and IPv6 run side by side, independently – breaking one does not affect the other.

Verify: show ipv6 ospf neighbor, show ipv6 route, ping ipv6 / ping -6.`,
  takeaways: ['OSPFv3 is enabled on interfaces, not with network statements.', 'An IPv6-only router needs a manual OSPFv3 router-id.', 'Link-local addresses are the next hops in IPv6 routing tables.'],
  related: ['ADV-004', 'ADV-001', 'NET-008'],
  generate(seed, mode) {
    const rng = createRng(seed);
    const site = hex(rng.int(0x100, 0xfff));
    const p48 = `2001:db8:${site}`;
    const ext = `2001:db8:ffff:${hex(rng.int(1, 0xfff))}::`;
    const [v4a, v4c, v412, v423] = nets(rng, 4);
    const t: Topology = { devices: [], links: [] };
    const pa = mk(t, 'pc', 'PC-A', 80, 300, rng, 'pa', 'linux');
    const R = [mk(t, 'router', 'R1', 220, 160, rng, 'r1'), mk(t, 'router', 'R2', 420, 90, rng, 'r2'), mk(t, 'router', 'R3', 620, 160, rng, 'r3')];
    const isp = mk(t, 'router', 'ISP', 800, 90, rng, 'isp');
    const pc = mk(t, 'pc', 'PC-C', 620, 330, rng, 'pc', 'windows');
    const web = mk(t, 'server', 'WEB6', 860, 260, rng, 'web', 'linux');
    link(t, 'pa', 'eth0', 'r1', G0);
    link(t, 'r1', G1, 'r2', G1);
    link(t, 'r2', G2, 'r3', G2);
    link(t, 'pc', pc.ifaces[0].name, 'r3', G0);
    link(t, 'r3', G1, 'isp', G1);
    link(t, 'isp', G0, 'web', 'eth0');
    // IPv4 (already working, static)
    rIf(R[0], G0, `${v4a}.1`, 24);
    rIf(R[0], G1, `${v412}.1`, 30);
    rIf(R[1], G1, `${v412}.2`, 30);
    rIf(R[1], G2, `${v423}.1`, 30);
    rIf(R[2], G2, `${v423}.2`, 30);
    rIf(R[2], G0, `${v4c}.1`, 24);
    setIp(pa, `${v4a}.10`, 24, `${v4a}.1`);
    setIp(pc, `${v4c}.10`, 24, `${v4c}.1`);
    R[0].routes.push({ network: `${v4c}.0`, prefix: 24, nextHop: `${v412}.2` });
    R[1].routes.push({ network: `${v4a}.0`, prefix: 24, nextHop: `${v412}.1` }, { network: `${v4c}.0`, prefix: 24, nextHop: `${v423}.2` });
    R[2].routes.push({ network: `${v4a}.0`, prefix: 24, nextHop: `${v423}.1` });
    // IPv6 addressing (given)
    const a6 = (d: Device, ifn: string, addr: string) => Object.assign(getIface(d, ifn)!, { v6: [{ addr: norm6(addr), prefix: 64 }], adminUp: true });
    a6(R[0], G0, `${p48}:1::1`);
    a6(R[0], G1, `${p48}:12::1`);
    a6(R[1], G1, `${p48}:12::2`);
    a6(R[1], G2, `${p48}:23::2`);
    a6(R[2], G2, `${p48}:23::3`);
    a6(R[2], G0, `${p48}:3::1`);
    a6(R[2], G1, `${p48}:fe::1`);
    a6(isp, G1, `${p48}:fe::2`);
    a6(isp, G0, `${ext}1`);
    isp.v6routing = true;
    web.ifaces[0].v6 = [{ addr: norm6(`${ext}80`), prefix: 64 }];
    web.gw6 = { ip: norm6(`${ext}1`), iface: 'eth0' };
    const faults: V6Fault[] = hard(mode) ? rng.shuffle(['area', 'rid', 'norouting'] as V6Fault[]).slice(0, 2) : [];
    // ISP is pre-configured except the customer route; core partially configured in hard modes
    if (hard(mode)) {
      for (const r of R) {
        r.v6routing = !(faults.includes('norouting') && r.id === 'r2');
        r.ospf6 = { pid: 1, routerId: faults.includes('rid') && r.id !== 'r3' ? '1.1.1.1' : `${R.indexOf(r) + 1}.${R.indexOf(r) + 1}.${R.indexOf(r) + 1}.${R.indexOf(r) + 1}` };
        for (const ifn of r.id === 'r3' ? [G0, G2] : [G0, G1, G2]) {
          const i = getIface(r, ifn)!;
          if (i.v6) i.ospf6 = { pid: 1, area: faults.includes('area') && r.id === 'r3' && ifn === G2 ? 1 : 0 };
        }
      }
    }
    const webIp = norm6(`${ext}80`);
    const tasks: Task[] = [
      { id: 'routing', text: 'IPv6 unicast routing is enabled on R1, R2 and R3.', explain: 'Without it a Cisco router does not forward IPv6.', check: ({ topo }) => {
          const off = R.filter((r) => !byId(topo, r.id)!.v6routing);
          return off.length ? { pass: false, detail: `Not enabled on ${off.map((r) => r.hostname).join(', ')}.` } : { pass: true, detail: 'Enabled on all routers.' };
        } },
      { id: 'adj', text: 'OSPFv3 (process 1, area 0) adjacencies: R1–R2 and R2–R3 are FULL.', explain: 'Enable ipv6 ospf 1 area 0 on the transit and LAN interfaces.', check: ({ topo }) => {
          const st = ospf6State(topo);
          const has = (a: string, b: string) => (st.neighbors[a] ?? []).some((n) => n.id === b);
          if (!has('r1', 'r2') || !has('r2', 'r1')) return { pass: false, detail: `R1–R2 not adjacent.${(st.problems.r1 ?? []).concat(st.problems.r2 ?? []).slice(0, 1).map((p) => ' ' + p).join('')}` };
          if (!has('r2', 'r3') || !has('r3', 'r2')) return { pass: false, detail: `R2–R3 not adjacent.${(st.problems.r2 ?? []).concat(st.problems.r3 ?? []).slice(0, 1).map((p) => ' ' + p).join('')}` };
          const bad = R.flatMap((r) => byId(topo, r.id)!.ifaces.filter((i) => i.ospf6 && i.ospf6.area !== 0).map((i) => `${r.hostname} ${i.name}`));
          return bad.length ? { pass: false, detail: `Not in area 0: ${bad.join(', ')}.` } : { pass: true, detail: 'Both adjacencies FULL in area 0.' };
        } },
      { id: 'lans', text: 'PC-A and PC-C reach each other over IPv6.', explain: 'The LAN interfaces must be in OSPFv3 so their prefixes are advertised.', check: ({ topo }) => {
          const a = reach6(topo, 'pa', 'pc', firstGlobal(topo, 'pc'), 'PC-A → PC-C');
          return a;
        } },
      { id: 'static', text: `R3 has a static IPv6 default route to the ISP, and the ISP routes the whole site ${p48}::/48 back to R3.`, explain: 'The edge points ::/0 upstream; the provider routes the customer\'s /48 to the customer edge (a summary route).', check: ({ topo }) => {
          const r3 = byId(topo, 'r3')!;
          if (!(r3.v6routes ?? []).some((r) => r.prefix === 0)) return { pass: false, detail: 'R3 has no ipv6 route ::/0.' };
          const ok = (byId(topo, 'isp')!.v6routes ?? []).some((r) => r.prefix === 48 && r.net === norm6(`${p48}::`));
          return ok ? { pass: true, detail: 'Edge static routes in place.' } : { pass: false, detail: `ISP has no route for ${p48}::/48.` };
        } },
      { id: 'default', text: 'R3 advertises its default route into OSPFv3, so PC-A and PC-C reach WEB6 on the internet.', explain: 'default-information originate under ipv6 router ospf 1.', check: ({ topo }) => {
          if (!routes6(topo, byId(topo, 'r1')!).some((r) => r.prefix === 0 && r.code === 'OE2')) return { pass: false, detail: 'R1 has not learned ::/0 via OSPFv3.' };
          const a = reach6(topo, 'pa', 'web', webIp, 'PC-A → WEB6');
          return a.pass ? reach6(topo, 'pc', 'web', webIp, 'PC-C → WEB6') : a;
        } },
      { id: 'v4', text: 'IPv4 still works between PC-A and PC-C (dual stack).', explain: 'IPv4 and IPv6 are independent – changes to one should not break the other.', check: ({ topo }) => allReach(topo, [['pa', 'pc']]) },
      { id: 'q', text: 'Answer: which addresses appear as next hops in OSPFv3 routes?', explain: 'OSPFv3 runs over link-local addresses.', check: ({ answers }) => pickAnswer(answers, 'q', 'Link-local addresses of the neighbours') },
    ];
    const rid = (i: number) => `${i + 1}.${i + 1}.${i + 1}.${i + 1}`;
    const coreLines = (r: Device, i: number) => ['ipv6 unicast-routing', 'ipv6 router ospf 1', `router-id ${rid(i)}`, ...(r.id === 'r3' ? ['default-information originate'] : []), 'exit', ...(r.id === 'r3' ? [`ipv6 route ::/0 ${p48}:fe::2`] : []), ...(r.id === 'r3' ? [G0, G2] : [G0, G1, G2]).filter((n) => getIface(r, n)!.v6).flatMap((n) => [`interface ${n}`, 'ipv6 ospf 1 area 0'])];
    return {
      seed,
      brief: `The IPv4 network already works with static routes. IPv6 addresses are configured on every router interface (site ${p48}::/48; LANs ${p48}:1::/64 and ${p48}:3::/64 use SLAAC). Route IPv6 with OSPFv3 process 1 in area 0 between R1, R2 and R3, give R3 a static default to the ISP (${p48}:fe::2), have the ISP route ${p48}::/48 to R3 (${p48}:fe::1), and advertise the default into OSPFv3.${hard(mode) ? ' A colleague started the OSPFv3 work – it is not working.' : ''} Use router IDs 1.1.1.1, 2.2.2.2, 3.3.3.3.`,
      summary: faults.join('+') || 'build',
      topology: t,
      tasks,
      answers: [{ id: 'q', label: 'OSPFv3 next hops', options: ['Global unicast addresses of the neighbours', 'Link-local addresses of the neighbours', 'The neighbours\' router IDs', 'Multicast FF02::5'] }],
      examMinutes: 30,
      guided: [
        { title: 'Turn on IPv6 routing', device: 'R1', cmd: 'ipv6 unicast-routing', body: 'Do this on R1, R2 and R3. PC-A then gets a SLAAC address.' },
        { title: 'OSPFv3 process and router-id', device: 'R1', cmd: 'ipv6 router ospf 1', body: 'router-id 1.1.1.1 (R2: 2.2.2.2, R3: 3.3.3.3).' },
        { title: 'Enable OSPFv3 on interfaces', device: 'R1', cmd: 'interface g0/1', body: 'ipv6 ospf 1 area 0 on every interface that should be advertised (LAN and transit links). Not on R3 G0/1 towards the ISP.' },
        { title: 'Check neighbours', device: 'R2', cmd: 'show ipv6 ospf neighbor', body: 'Two FULL neighbours on R2. show ipv6 route: O routes via FE80:: addresses.' },
        { title: 'Edge routing', device: 'R3', cmd: `ipv6 route ::/0 ${p48}:fe::2`, body: 'Then under ipv6 router ospf 1: default-information originate.' },
        { title: 'Provider side', device: 'ISP', cmd: `ipv6 route ${p48}::/48 ${p48}:fe::1`, body: 'One summary route for the whole customer site.' },
        { title: 'Test', device: 'PC-A', cmd: `ping -6 ${webIp}`, body: 'Also ping PC-C\'s SLAAC address (ipconfig on PC-C), and check IPv4 still works.' },
      ],
      hints: [
        'IPv6 routing needs to be enabled, OSPFv3 enabled per interface, and every router needs a unique router-id.',
        'show ipv6 ospf (process and router-id problems), show ipv6 ospf neighbor, show ipv6 route on each router.',
        hard(mode) ? `Look for: ${faults.map((f) => ({ area: 'an interface in the wrong area', rid: 'duplicate router IDs', norouting: 'a router that does not forward IPv6' })[f]).join(' and ')}.` : 'All three routers need configuration; the ISP needs one route.',
        'ipv6 unicast-routing / ipv6 router ospf 1 → router-id X / interface … → ipv6 ospf 1 area 0 / ipv6 route ::/0 … / default-information originate',
        R.map((r, i) => `${r.hostname}: ${coreLines(r, i).join(' / ')}`).join('\n') + `\nISP: ipv6 route ${p48}::/48 ${p48}:fe::1\nNext hops are link-local addresses.`,
      ],
      solution: R.map((r, i) => `${r.hostname}:\n ${coreLines(r, i).join('\n ')}`).join('\n') + `\nISP:\n ipv6 route ${p48}::/48 ${p48}:fe::1${faults.length ? `\nFaults in the colleague's work: ${faults.map((f) => ({ area: 'R3 G0/2 was in area 1', rid: 'R1 and R2 both used router-id 1.1.1.1', norouting: 'ipv6 unicast-routing was off on R2' })[f]).join('; ')}.` : ''}\nOSPFv3 uses link-local next hops.`,
      solve(t) {
        R.forEach((r, i) => (t = ios(t, r.id, coreLines(r, i))));
        t = ios(t, 'isp', [`ipv6 route ${p48}::/48 ${p48}:fe::1`]);
        return { topo: t, answers: { q: 'Link-local addresses of the neighbours' }, events: [] };
      },
    };
  },
};
