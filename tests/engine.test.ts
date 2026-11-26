import { describe, expect, it } from 'vitest';
import { createRng } from '../src/engine/rng';
import { canReach, connect, createDevice, broadcastDomain } from '../src/engine/network';
import type { Topology } from '../src/engine/types';
import { execute, newSession } from '../src/cli';
import { maskToPrefix, isHostAddress, broadcastAddr } from '../src/engine/ip';

function run(topo: Topology, dev: string, lines: string[]) {
  let s = newSession(topo, dev);
  let t = topo;
  let last = '';
  for (const l of lines) {
    const r = execute(t, s, l);
    t = r.topo;
    s = r.session;
    last = r.output;
  }
  return { topo: t, out: last, session: s };
}

function twoSubnets(): Topology {
  const rng = createRng(1);
  const t: Topology = { devices: [], links: [] };
  t.devices.push(createDevice('pc', 'PC1', 0, 0, rng, 'pc1'));
  t.devices.push(createDevice('switch', 'SW1', 0, 0, rng, 'sw1'));
  t.devices.push(createDevice('router', 'R1', 0, 0, rng, 'r1'));
  t.devices.push(createDevice('pc', 'SRV', 0, 0, rng, 'srv', 'windows'));
  connect(t, { dev: 'pc1', iface: 'eth0' }, { dev: 'sw1', iface: 'FastEthernet0/1' });
  connect(t, { dev: 'r1', iface: 'GigabitEthernet0/0' }, { dev: 'sw1', iface: 'FastEthernet0/2' });
  connect(t, { dev: 'r1', iface: 'GigabitEthernet0/1' }, { dev: 'srv', iface: 'Ethernet0' });
  return t;
}

describe('ip helpers', () => {
  it('handles masks and host addresses', () => {
    expect(maskToPrefix('255.255.255.192')).toBe(26);
    expect(maskToPrefix('255.0.255.0')).toBeNull();
    expect(isHostAddress('10.0.0.0', 24)).toBe(false);
    expect(broadcastAddr('192.168.1.70', 26)).toBe('192.168.1.127');
  });
});

describe('simulation engine', () => {
  it('routes between subnets only when everything is configured', () => {
    let t = twoSubnets();
    t = run(t, 'pc1', ['sudo ip addr add 10.1.1.10/24 dev eth0']).topo;
    t = run(t, 'srv', ['netsh interface ip set address name="Ethernet0" static 10.2.2.20 255.255.255.0 10.2.2.1']).topo;
    expect(canReach(t, 'pc1', '10.2.2.20').ok).toBe(false);
    t = run(t, 'r1', ['enable', 'conf t', 'int g0/0', 'ip address 10.1.1.1 255.255.255.0', 'no shut', 'int g0/1', 'ip add 10.2.2.1/24', 'no shutdown', 'end']).topo;
    // still fails: PC1 has no default gateway
    const noGw = canReach(t, 'pc1', '10.2.2.20');
    expect(noGw.ok).toBe(false);
    expect(noGw.reason).toMatch(/default gateway/);
    t = run(t, 'pc1', ['sudo ip route add default via 10.1.1.1']).topo;
    expect(canReach(t, 'pc1', '10.2.2.20').ok).toBe(true);
    // shutting the router interface breaks it again
    t = run(t, 'r1', ['en', 'conf t', 'interface GigabitEthernet0/1', 'shutdown']).topo;
    expect(canReach(t, 'pc1', '10.2.2.20').ok).toBe(false);
  });

  it('respects VLAN membership', () => {
    const rng = createRng(2);
    const t: Topology = { devices: [createDevice('pc', 'A', 0, 0, rng, 'a'), createDevice('pc', 'B', 0, 0, rng, 'b'), createDevice('switch', 'S', 0, 0, rng, 's')], links: [] };
    connect(t, { dev: 'a', iface: 'eth0' }, { dev: 's', iface: 'FastEthernet0/1' });
    connect(t, { dev: 'b', iface: 'eth0' }, { dev: 's', iface: 'FastEthernet0/2' });
    t.devices[0].ifaces[0].ip = '10.0.0.1';
    t.devices[0].ifaces[0].prefix = 24;
    t.devices[1].ifaces[0].ip = '10.0.0.2';
    t.devices[1].ifaces[0].prefix = 24;
    expect(canReach(t, 'a', '10.0.0.2').ok).toBe(true);
    const r = run(t, 's', ['en', 'conf t', 'int fa0/2', 'switchport access vlan 20']);
    expect(r.out).toMatch(/Creating vlan 20/);
    expect(broadcastDomain(r.topo, 'a', 'eth0')).toHaveLength(0);
    expect(canReach(r.topo, 'a', '10.0.0.2').ok).toBe(false);
  });

  it('reports wrong-subnet failure and unsupported commands clearly', () => {
    let t = twoSubnets();
    expect(run(t, 'pc1', ['nmap 10.0.0.1']).out).toMatch(/not found|apt install nmap/);
    expect(run(t, 'pc1', ['frobnicate']).out).toMatch(/command not found/);
    expect(run(t, 'srv', ['ifconfig']).out).toMatch(/not recognized/);
    expect(run(t, 'r1', ['show running-config']).out).toMatch(/Invalid input/);
    expect(run(t, 'r1', ['en', 'sh run']).out).toMatch(/hostname R1/);
    expect(run(t, 'r1', ['en', 'conf t', 'int g0/0', 'ip address 10.1.1.0 255.255.255.0']).out).toMatch(/Bad mask/);
    expect(run(t, 'pc1', ['ip addr add 10.0.0.5/24 dev eth0']).out).toMatch(/Operation not permitted/);
  });

  it('ping output reflects live state, not canned success', () => {
    let t = twoSubnets();
    t = run(t, 'pc1', ['sudo ip addr add 10.1.1.10/24 dev eth0']).topo;
    expect(run(t, 'pc1', ['ping -c 2 10.1.1.1']).out).toMatch(/Destination Host Unreachable/);
    t = run(t, 'r1', ['en', 'conf t', 'int g0/0', 'ip address 10.1.1.1 255.255.255.0', 'no shut']).topo;
    const ok = run(t, 'pc1', ['ping -c 2 10.1.1.1']);
    expect(ok.out).toMatch(/2 received, 0% packet loss/);
    expect(ok.topo.devices.find((d) => d.id === 'pc1')!.arp.some((a) => a.ip === '10.1.1.1')).toBe(true);
  });

  it('supports FRR-style CIDR static routes and multi-hop forwarding', () => {
    const rng = createRng(3);
    const t: Topology = { devices: [createDevice('pc', 'A', 0, 0, rng, 'a'), createDevice('router', 'R1', 0, 0, rng, 'r1'), createDevice('router', 'R2', 0, 0, rng, 'r2'), createDevice('pc', 'B', 0, 0, rng, 'b')], links: [] };
    connect(t, { dev: 'a', iface: 'eth0' }, { dev: 'r1', iface: 'GigabitEthernet0/0' });
    connect(t, { dev: 'r1', iface: 'GigabitEthernet0/1' }, { dev: 'r2', iface: 'GigabitEthernet0/1' });
    connect(t, { dev: 'r2', iface: 'GigabitEthernet0/0' }, { dev: 'b', iface: 'eth0' });
    let x = run(t, 'a', ['sudo ip addr add 192.168.1.10/24 dev eth0', 'sudo ip route add default via 192.168.1.1']).topo;
    x = run(x, 'b', ['sudo ifconfig eth0 192.168.2.10 netmask 255.255.255.0 up', 'sudo ip route add default via 192.168.2.1']).topo;
    x = run(x, 'r1', ['en', 'conf t', 'int g0/0', 'ip address 192.168.1.1/24', 'no sh', 'int g0/1', 'ip address 10.0.0.1 255.255.255.252', 'no sh', 'exit', 'ip route 192.168.2.0/24 10.0.0.2']).topo;
    x = run(x, 'r2', ['en', 'conf t', 'int g0/0', 'ip address 192.168.2.1 255.255.255.0', 'no sh', 'int g0/1', 'ip address 10.0.0.2 255.255.255.252', 'no sh']).topo;
    const oneWay = canReach(x, 'a', '192.168.2.10');
    expect(oneWay.ok).toBe(false);
    expect(oneWay.reason).toMatch(/reply failed/);
    x = run(x, 'r2', ['en', 'conf t', 'ip route 192.168.1.0 255.255.255.0 10.0.0.2'.replace('10.0.0.2', '10.0.0.1')]).topo;
    expect(canReach(x, 'a', '192.168.2.10').ok).toBe(true);
    const tr = run(x, 'a', ['traceroute 192.168.2.10']).out;
    expect(tr).toMatch(/1  192.168.1.1/);
    expect(tr).toMatch(/3  192.168.2.10/);
    expect(run(x, 'r1', ['en', 'show ip route']).out).toMatch(/S\s+192.168.2.0\/24 \[1\/0\] via 10.0.0.2/);
  });
});
