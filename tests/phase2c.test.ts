import { describe, expect, it } from 'vitest';
import { createRng } from '../src/engine/rng';
import { canReach, connect, createDevice, deliver } from '../src/engine/network';
import { pathQuality } from '../src/engine/linkq';
import { tunnels } from '../src/engine/vpn';
import type { Topology } from '../src/engine/types';
import { execute, newSession } from '../src/cli';

function run(topo: Topology, dev: string, lines: string[]) {
  let s = newSession(topo, dev);
  let t = topo;
  const outs: string[] = [];
  for (const l of lines) {
    const r = execute(t, s, l);
    t = r.topo;
    s = r.session;
    outs.push(r.output);
  }
  return { topo: t, out: outs[outs.length - 1], outs };
}
const ios = (t: Topology, d: string, l: string[]) => run(t, d, ['enable', 'conf t', ...l, 'end']).topo;

function sites(): Topology {
  const rng = createRng(9);
  let t: Topology = { devices: [], links: [] };
  for (const n of ['r1', 'isp', 'r2']) t.devices.push(createDevice('router', n.toUpperCase(), 0, 0, rng, n));
  t.devices.push(createDevice('pc', 'A', 0, 0, rng, 'a'), createDevice('pc', 'B', 0, 0, rng, 'b'));
  connect(t, { dev: 'a', iface: 'eth0' }, { dev: 'r1', iface: 'GigabitEthernet0/0' });
  connect(t, { dev: 'r1', iface: 'GigabitEthernet0/1' }, { dev: 'isp', iface: 'GigabitEthernet0/1' });
  connect(t, { dev: 'isp', iface: 'GigabitEthernet0/2' }, { dev: 'r2', iface: 'GigabitEthernet0/1' });
  connect(t, { dev: 'b', iface: 'eth0' }, { dev: 'r2', iface: 'GigabitEthernet0/0' });
  t = ios(t, 'r1', ['int g0/0', 'ip add 10.1.0.1/24', 'no sh', 'int g0/1', 'ip add 203.0.113.1/30', 'no sh', 'ip route 0.0.0.0 0.0.0.0 203.0.113.2']);
  t = ios(t, 'isp', ['int g0/1', 'ip add 203.0.113.2/30', 'no sh', 'int g0/2', 'ip add 198.51.100.1/30', 'no sh']);
  t = ios(t, 'r2', ['int g0/0', 'ip add 10.2.0.1/24', 'no sh', 'int g0/1', 'ip add 198.51.100.2/30', 'no sh', 'ip route 0.0.0.0 0.0.0.0 198.51.100.1']);
  t = run(t, 'a', ['sudo ip addr add 10.1.0.10/24 dev eth0', 'sudo ip route add default via 10.1.0.1']).topo;
  t = run(t, 'b', ['sudo ip addr add 10.2.0.10/24 dev eth0', 'sudo ip route add default via 10.2.0.1']).topo;
  return t;
}
const vpn = (local: string, remote: string, peer: string, key = 'S3cret!', enc = 'aes 256') => [
  'crypto isakmp policy 10', `encryption ${enc}`, 'hash sha256', 'authentication pre-share', 'group 14', 'exit',
  `crypto isakmp key ${key} address ${peer}`,
  'crypto ipsec transform-set TS esp-aes 256 esp-sha256-hmac', 'exit',
  'ip access-list extended VPN', `permit ip ${local} 0.0.0.255 ${remote} 0.0.0.255`, 'exit',
  'crypto map CMAP 10 ipsec-isakmp', `set peer ${peer}`, 'set transform-set TS', 'match address VPN', 'exit',
  'int g0/1', 'crypto map CMAP',
];

describe('IPsec site-to-site VPN', () => {
  it('private LANs are unreachable across the ISP until the tunnel is built', () => {
    expect(canReach(sites(), 'a', '10.2.0.10').ok).toBe(false);
  });
  it('a correct tunnel carries LAN-to-LAN traffic and counts encaps/decaps', () => {
    let t = sites();
    t = ios(t, 'r1', vpn('10.1.0.0', '10.2.0.0', '198.51.100.2'));
    t = ios(t, 'r2', vpn('10.2.0.0', '10.1.0.0', '203.0.113.1'));
    const r = deliver(t, 'a', '10.2.0.10', {});
    expect(r.ok).toBe(true);
    expect(r.steps.some((s) => s.action === 'tunnel')).toBe(true);
    expect(canReach(t, 'a', '10.2.0.10').ok).toBe(true);
    const p = run(t, 'a', ['ping -c 4 10.2.0.10']);
    expect(tunnels(p.topo, p.topo.devices.find((d) => d.id === 'r1')!)[0].up).toBe(true);
    const sa = run(p.topo, 'r1', ['en', 'show crypto ipsec sa']).out;
    expect(sa).toMatch(/#pkts encaps: [1-9]/);
    expect(run(p.topo, 'r1', ['en', 'show crypto isakmp sa']).out).toMatch(/QM_IDLE/);
    expect(run(p.topo, 'r1', ['en', 'show run']).out).toMatch(/crypto map CMAP 10 ipsec-isakmp/);
  });
  it('detects key, policy and ACL mismatches with specific reasons', () => {
    let t = sites();
    t = ios(t, 'r1', vpn('10.1.0.0', '10.2.0.0', '198.51.100.2'));
    let bad = ios(t, 'r2', vpn('10.2.0.0', '10.1.0.0', '203.0.113.1', 'Wrong'));
    expect(canReach(bad, 'a', '10.2.0.10').ok).toBe(false);
    expect(run(bad, 'r1', ['en', 'debug crypto isakmp']).out).toMatch(/pre-shared key/);
    bad = ios(t, 'r2', vpn('10.2.0.0', '10.1.0.0', '203.0.113.1', 'S3cret!', '3des'));
    expect(run(bad, 'r1', ['en', 'debug crypto isakmp']).out).toMatch(/no matching policy/);
    bad = ios(t, 'r2', vpn('10.2.0.0', '10.9.0.0', '203.0.113.1'));
    expect(run(bad, 'r1', ['en', 'debug crypto isakmp']).out).toMatch(/mirror/);
    // UDP 500 filtered at the ISP
    let ok = ios(t, 'r2', vpn('10.2.0.0', '10.1.0.0', '203.0.113.1'));
    ok = ios(ok, 'isp', ['ip access-list extended NOIKE', 'deny udp any any eq 500', 'permit ip any any', 'exit', 'int g0/1', 'ip access-group NOIKE in']);
    expect(canReach(ok, 'a', '10.2.0.10').ok).toBe(false);
  });
});

describe('Link quality', () => {
  it('duplex mismatch causes loss and late collisions; fixing it clears loss', () => {
    let t = sites();
    t = ios(t, 'r1', ['int g0/1', 'duplex full', 'speed 1000']);
    const l = t.links.find((x) => [x.a.dev, x.b.dev].includes('r1') && [x.a.dev, x.b.dev].includes('isp'))!;
    expect(pathQuality(t, [l.id]).loss).toBeGreaterThan(0);
    expect(run(t, 'isp', ['en', 'show interfaces g0/1']).out).toMatch(/Half-duplex/i);
    const p = run(t, 'r1', ['en', 'ping 203.0.113.2']).out;
    expect(p).toMatch(/\./);
    t = ios(t, 'isp', ['int g0/1', 'duplex full', 'speed 1000']);
    expect(pathQuality(t, [l.id]).loss).toBe(0);
    expect(run(t, 'r1', ['en', 'ping 203.0.113.2']).out).toMatch(/[.!]!!!!/);
  });
  it('a damaged cable shows CRC errors and loss', () => {
    const t = sites();
    const l = t.links.find((x) => [x.a.dev, x.b.dev].includes('a'))!;
    l.damaged = true;
    expect(pathQuality(t, [l.id]).loss).toBeGreaterThan(0);
    expect(run(t, 'r1', ['en', 'show interfaces g0/0']).out).toMatch(/[1-9]\d* CRC/);
    expect(run(t, 'a', ['ping -c 10 10.1.0.1']).out).toMatch(/[1-9]\d*% packet loss/);
  });
});

import { canReach6, eui64, fmt6, norm6, parse6, withEui } from '../src/engine/ipv6';

function v6net(): Topology {
  const rng = createRng(21);
  const t: Topology = { devices: [], links: [] };
  t.devices.push(createDevice('router', 'R1', 0, 0, rng, 'r1'), createDevice('router', 'R2', 0, 0, rng, 'r2'));
  t.devices.push(createDevice('pc', 'A', 0, 0, rng, 'a', 'linux'), createDevice('pc', 'B', 0, 0, rng, 'b', 'windows'));
  connect(t, { dev: 'a', iface: 'eth0' }, { dev: 'r1', iface: 'GigabitEthernet0/0' });
  connect(t, { dev: 'r1', iface: 'GigabitEthernet0/1' }, { dev: 'r2', iface: 'GigabitEthernet0/1' });
  connect(t, { dev: 'b', iface: t.devices[3].ifaces[0].name }, { dev: 'r2', iface: 'GigabitEthernet0/0' });
  return t;
}

describe('IPv6', () => {
  it('parses and compresses addresses (RFC 5952) and builds EUI-64 IDs', () => {
    expect(fmt6(parse6('2001:0db8:0000:0000:0000:ff00:0042:8329')!)).toBe('2001:db8::ff00:42:8329');
    expect(norm6('2001:DB8:0:0:1:0:0:1')).toBe('2001:db8::1:0:0:1');
    expect(parse6('1::2::3')).toBeNull();
    expect(fmt6(eui64('00:1a:2b:3c:4d:5e'))).toBe('::21a:2bff:fe3c:4d5e');
    expect(withEui('2001:db8:1::', '00:1a:2b:3c:4d:5e')).toBe('2001:db8:1:0:21a:2bff:fe3c:4d5e');
  });
  it('SLAAC + static routes give dual-stack-style reachability; OSPFv3 needs a router-id', () => {
    let t = v6net();
    t = ios(t, 'r1', ['int g0/0', 'ipv6 address 2001:db8:1::1/64', 'no sh', 'int g0/1', 'ipv6 address 2001:db8:12::/64 eui-64', 'no sh']);
    t = ios(t, 'r2', ['int g0/0', 'ipv6 address 2001:db8:2::1/64', 'no sh', 'int g0/1', 'ipv6 address 2001:db8:12::2/64', 'no sh']);
    // without unicast-routing: no RA, so hosts only have link-local
    expect(run(t, 'a', ['ip -6 addr']).out).not.toMatch(/2001:db8:1:/);
    t = ios(t, 'r1', ['ipv6 unicast-routing']);
    t = ios(t, 'r2', ['ipv6 unicast-routing']);
    expect(run(t, 'a', ['ip -6 addr']).out).toMatch(/inet6 2001:db8:1:.* scope global dynamic/);
    expect(run(t, 'b', ['ipconfig']).out).toMatch(/IPv6 Address.*2001:db8:2:/);
    const bAddr = run(t, 'b', ['ipconfig']).out.match(/IPv6 Address[ .]*: (\S+)/)![1];
    expect(canReach6(t, 'a', '2001:db8:1::1').ok).toBe(true);
    expect(canReach6(t, 'a', bAddr).ok).toBe(false);
    const r1g1 = t.devices[0].ifaces.find((i) => i.name === 'GigabitEthernet0/1')!.v6![0].addr;
    let s = ios(t, 'r1', ['ipv6 route 2001:db8:2::/64 2001:db8:12::2']);
    s = ios(s, 'r2', [`ipv6 route ::/0 ${r1g1}`]);
    expect(canReach6(s, 'a', bAddr).ok).toBe(true);
    expect(run(s, 'a', [`ping -6 -c 3 ${bAddr}`]).out).toMatch(/0% packet loss/);
    expect(run(s, 'r1', ['en', 'show ipv6 route']).out).toMatch(/S\s+2001:DB8:2::\/64/);
    // OSPFv3: routers have no IPv4 → no router-id
    let o = ios(t, 'r1', ['int g0/0', 'ipv6 ospf 1 area 0', 'int g0/1', 'ipv6 ospf 1 area 0']);
    o = ios(o, 'r2', ['int g0/0', 'ipv6 ospf 1 area 0', 'int g0/1', 'ipv6 ospf 1 area 0']);
    expect(canReach6(o, 'a', bAddr).ok).toBe(false);
    expect(run(o, 'r1', ['en', 'show ipv6 ospf']).out).toMatch(/NORTRID/);
    o = ios(o, 'r1', ['ipv6 router ospf 1', 'router-id 1.1.1.1']);
    o = ios(o, 'r2', ['ipv6 router ospf 1', 'router-id 2.2.2.2']);
    expect(run(o, 'r1', ['en', 'show ipv6 ospf neighbor']).out).toMatch(/2\.2\.2\.2\s+1\s+FULL/);
    expect(run(o, 'r1', ['en', 'show ipv6 route']).out).toMatch(/O\s+2001:DB8:2::\/64 \[110\/2\]\n\s+via FE80::/);
    expect(canReach6(o, 'a', bAddr).ok).toBe(true);
    expect(run(o, 'b', [`ping 2001:db8:1::1`]).out).toMatch(/Received = 4/);
    expect(run(o, 'r1', ['en', 'show run']).out).toMatch(/ipv6 address 2001:DB8:12::\/64 eui-64/);
  });
});

import { baseline, checkRepair, injectFaults } from '../src/engine/faults';
import { FUNCTIONAL } from '../src/labs';
import { EXAMS } from '../src/labs/exams';
import { planExam } from '../src/store/exams';

describe('Sandbox fault injection', () => {
  it('injects faults that break the recorded baseline, and restoring the original fixes it', () => {
    for (const id of ['ADV-014', 'ADV-010', 'NET-014']) {
      const lab = FUNCTIONAL[id];
      const sc = lab.generate(7, 'practice');
      const solved = sc.solve(JSON.parse(JSON.stringify(sc.topology))).topo;
      const base = baseline(solved);
      expect(base.length).toBeGreaterThan(0);
      for (let k = 1; k <= 8; k++) {
        const r = injectFaults(solved, 1 + (k % 3), createRng(k * 97));
        if ('error' in r) throw new Error(r.error);
        expect(r.faults.length).toBeGreaterThan(0);
        expect(checkRepair(r.topo, r.baseline).fixed).toBe(false);
        expect(checkRepair(solved, r.baseline).fixed).toBe(true);
      }
    }
  }, 60_000);
  it('refuses to inject into a network with no working paths', () => {
    expect('error' in injectFaults({ devices: [], links: [] }, 1, createRng(1))).toBe(true);
  });
});

describe('Practical exams', () => {
  it('functional exam sections are implemented labs and plans are randomized', () => {
    for (const ex of EXAMS.filter((e) => e.status === 'functional')) for (const s of ex.sections) for (const id of s.pool) expect(FUNCTIONAL[id]).toBeTruthy();
    const def = EXAMS.find((e) => e.id === 'PXN-001')!;
    for (const s of def.sections) for (const id of s.pool) expect(FUNCTIONAL[id]).toBeTruthy();
    let n = 0;
    const p = planExam('PXN-001', (m) => n++ % m);
    expect(p.sections).toHaveLength(def.sections.length);
    expect(p.minutes).toBeGreaterThan(60);
  });
});
