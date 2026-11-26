import { describe, expect, it } from 'vitest';
import { createRng } from '../src/engine/rng';
import { canReach, connect, createDevice, routingTable } from '../src/engine/network';
import { ospfState } from '../src/engine/l3proto';
import { channels, stp } from '../src/engine/l2';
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

/** Triangle R1-R2-R3, LAN A behind R1, LAN B behind R3. */
function triangle(): Topology {
  const rng = createRng(5);
  let t: Topology = { devices: [], links: [] };
  for (const n of ['r1', 'r2', 'r3']) t.devices.push(createDevice('router', n.toUpperCase(), 0, 0, rng, n));
  t.devices.push(createDevice('pc', 'A', 0, 0, rng, 'a'), createDevice('pc', 'B', 0, 0, rng, 'b'));
  connect(t, { dev: 'r1', iface: 'GigabitEthernet0/1' }, { dev: 'r2', iface: 'GigabitEthernet0/1' });
  connect(t, { dev: 'r2', iface: 'GigabitEthernet0/2' }, { dev: 'r3', iface: 'GigabitEthernet0/2' });
  connect(t, { dev: 'r1', iface: 'GigabitEthernet0/2' }, { dev: 'r3', iface: 'GigabitEthernet0/1' });
  connect(t, { dev: 'a', iface: 'eth0' }, { dev: 'r1', iface: 'GigabitEthernet0/0' });
  connect(t, { dev: 'b', iface: 'eth0' }, { dev: 'r3', iface: 'GigabitEthernet0/0' });
  t = ios(t, 'r1', ['int g0/0', 'ip add 10.1.0.1/24', 'no sh', 'int g0/1', 'ip add 10.0.12.1/30', 'no sh', 'int g0/2', 'ip add 10.0.13.1/30', 'no sh']);
  t = ios(t, 'r2', ['int g0/1', 'ip add 10.0.12.2/30', 'no sh', 'int g0/2', 'ip add 10.0.23.1/30', 'no sh']);
  t = ios(t, 'r3', ['int g0/0', 'ip add 10.3.0.1/24', 'no sh', 'int g0/2', 'ip add 10.0.23.2/30', 'no sh', 'int g0/1', 'ip add 10.0.13.2/30', 'no sh']);
  t = run(t, 'a', ['sudo ip addr add 10.1.0.10/24 dev eth0', 'sudo ip route add default via 10.1.0.1']).topo;
  t = run(t, 'b', ['sudo ip addr add 10.3.0.10/24 dev eth0', 'sudo ip route add default via 10.3.0.1']).topo;
  return t;
}
const allOspf = (t: Topology) => {
  t = ios(t, 'r1', ['router ospf 1', 'network 10.0.0.0 0.255.255.255 area 0', 'passive-interface g0/0']);
  t = ios(t, 'r2', ['router ospf 1', 'network 10.0.0.0/8 area 0']);
  t = ios(t, 'r3', ['router ospf 1', 'network 10.0.0.0 0.255.255.255 area 0', 'passive-interface g0/0']);
  return t;
};

describe('OSPF', () => {
  it('forms adjacencies, installs O routes, prefers the cheaper path and reroutes on failure', () => {
    let t = allOspf(triangle());
    expect(canReach(t, 'a', '10.3.0.10').ok).toBe(true);
    expect(ospfState(t).neighbors['r1']).toHaveLength(2);
    const r = run(t, 'r1', ['en', 'show ip route']).out;
    expect(r).toMatch(/O\s+10\.3\.0\.0\/24 \[110\/2\] via 10\.0\.13\.2/);
    expect(run(t, 'r1', ['en', 'show ip ospf neighbor']).out).toMatch(/FULL\//);
    // break the direct link: traffic goes via R2
    t = ios(t, 'r1', ['int g0/2', 'shutdown']);
    expect(canReach(t, 'a', '10.3.0.10').ok).toBe(true);
    expect(routingTable(t, t.devices.find((d) => d.id === 'r1')!).find((x) => x.network === '10.3.0.0')!.nextHop).toBe('10.0.12.2');
  });

  it('detects area and timer mismatches and explains them with debug', () => {
    let t = allOspf(triangle());
    t = ios(t, 'r2', ['no router ospf 1', 'router ospf 1', 'network 10.0.12.0 0.0.0.3 area 1', 'network 10.0.23.0 0.0.0.3 area 0']);
    expect(ospfState(t).neighbors['r1'].some((n) => n.peerDev === 'r2')).toBe(false);
    expect(run(t, 'r1', ['en', 'debug ip ospf adj']).out).toMatch(/mismatched area/);
    t = ios(t, 'r2', ['router ospf 1', 'no network 10.0.12.0 0.0.0.3 area 1', 'network 10.0.12.0 0.0.0.3 area 0', 'exit', 'int g0/1', 'ip ospf hello-interval 5']);
    expect(run(t, 'r1', ['en', 'debug ip ospf adj']).out).toMatch(/Hello R 5 C 10/);
  });

  it('summarises at an ABR and originates a default route', () => {
    let t = triangle();
    t = ios(t, 'r3', ['int g0/0', 'no ip address', 'ip add 172.16.1.1 255.255.255.0']);
    t = run(t, 'b', ['sudo ip addr flush dev eth0', 'sudo ip addr add 172.16.1.10/24 dev eth0', 'sudo ip route del default', 'sudo ip route add default via 172.16.1.1']).topo;
    t = ios(t, 'r1', ['router ospf 1', 'network 10.0.0.0 0.255.255.255 area 0', 'default-information originate', 'exit', 'ip route 0.0.0.0 0.0.0.0 g0/0']);
    t = ios(t, 'r2', ['router ospf 1', 'network 10.0.0.0 0.255.255.255 area 0']);
    t = ios(t, 'r3', ['router ospf 1', 'network 10.0.0.0 0.255.255.255 area 0', 'network 172.16.0.0 0.0.255.255 area 10', 'area 10 range 172.16.0.0 255.255.0.0']);
    const r1 = run(t, 'r1', ['en', 'show ip route']).out;
    expect(r1).toMatch(/O IA\s+172\.16\.0\.0\/16/);
    expect(r1).not.toMatch(/172\.16\.1\.0\/24/);
    expect(run(t, 'r2', ['en', 'show ip route']).out).toMatch(/O\*E2\s+0\.0\.0\.0\/0/);
    expect(canReach(t, 'a', '172.16.1.10').ok).toBe(true);
  });
});

function twoSwitches(): Topology {
  const rng = createRng(11);
  const t: Topology = { devices: [], links: [] };
  t.devices.push(createDevice('switch', 'SW1', 0, 0, rng, 's1'), createDevice('switch', 'SW2', 0, 0, rng, 's2'), createDevice('pc', 'A', 0, 0, rng, 'a'), createDevice('pc', 'B', 0, 0, rng, 'b'));
  connect(t, { dev: 's1', iface: 'FastEthernet0/7' }, { dev: 's2', iface: 'FastEthernet0/7' });
  connect(t, { dev: 's1', iface: 'FastEthernet0/8' }, { dev: 's2', iface: 'FastEthernet0/8' });
  connect(t, { dev: 'a', iface: 'eth0' }, { dev: 's1', iface: 'FastEthernet0/1' });
  connect(t, { dev: 'b', iface: 'eth0' }, { dev: 's2', iface: 'FastEthernet0/1' });
  t.devices[2].ifaces[0].ip = '10.0.0.1';
  t.devices[2].ifaces[0].prefix = 24;
  t.devices[3].ifaces[0].ip = '10.0.0.2';
  t.devices[3].ifaces[0].prefix = 24;
  return t;
}

describe('spanning tree and EtherChannel', () => {
  it('blocks one of two parallel links and still forwards', () => {
    const t = twoSwitches();
    const roles = Object.values(stp(t, 1).roles);
    expect(roles.filter((r) => r === 'Altn')).toHaveLength(1);
    expect(canReach(t, 'a', '10.0.0.2').ok).toBe(true);
    expect(run(t, 's1', ['en', 'show spanning-tree vlan 1']).out).toMatch(/Root ID/);
  });
  it('disabling STP on a loop causes a broadcast storm', () => {
    let t = twoSwitches();
    t = ios(t, 's1', ['no spanning-tree vlan 1']);
    const r = canReach(t, 'a', '10.0.0.2');
    expect(r.ok).toBe(false);
    expect(r.reason).toMatch(/Broadcast storm/);
  });
  it('LACP bundles the links so nothing is blocked; on vs active does not bundle', () => {
    let t = twoSwitches();
    t = ios(t, 's1', ['int fa0/7', 'channel-group 1 mode active', 'int fa0/8', 'channel-group 1 mode active']);
    t = ios(t, 's2', ['int fa0/7', 'channel-group 1 mode passive', 'int fa0/8', 'channel-group 1 mode passive']);
    expect(channels(t).bundles).toHaveLength(1);
    expect(Object.values(stp(t, 1).roles).includes('Altn')).toBe(false);
    expect(run(t, 's1', ['en', 'show etherchannel summary']).out).toMatch(/Po1\(SU\)\s+LACP\s+Fa0\/7\(P\)\s+Fa0\/8\(P\)/);
    const bad = ios(t, 's2', ['int fa0/7', 'channel-group 1 mode on', 'int fa0/8', 'channel-group 1 mode on']);
    expect(channels(bad).bundles).toHaveLength(0);
    // port-channel config propagates to members
    const tr = ios(t, 's1', ['int port-channel 1', 'switchport mode trunk']);
    expect(tr.devices[0].ifaces.find((i) => i.name === 'FastEthernet0/7')!.mode).toBe('trunk');
  });
  it('BPDU guard err-disables an access port that hears a switch', () => {
    let t = twoSwitches();
    t = ios(t, 's1', ['int fa0/8', 'spanning-tree bpduguard enable']);
    expect(run(t, 's1', ['en', 'show interfaces status']).out).toMatch(/Fa0\/8\s+err-disabled/);
  });
});

describe('HSRP', () => {
  function hsrpNet(preempt: boolean): Topology {
    const rng = createRng(21);
    let t: Topology = { devices: [], links: [] };
    t.devices.push(createDevice('router', 'R1', 0, 0, rng, 'r1'), createDevice('router', 'R2', 0, 0, rng, 'r2'), createDevice('switch', 'SW', 0, 0, rng, 'sw'), createDevice('pc', 'A', 0, 0, rng, 'a'), createDevice('switch', 'SW2', 0, 0, rng, 'sw2'), createDevice('server', 'S', 0, 0, rng, 's'));
    connect(t, { dev: 'r1', iface: 'GigabitEthernet0/0' }, { dev: 'sw', iface: 'FastEthernet0/1' });
    connect(t, { dev: 'r2', iface: 'GigabitEthernet0/0' }, { dev: 'sw', iface: 'FastEthernet0/2' });
    connect(t, { dev: 'a', iface: 'eth0' }, { dev: 'sw', iface: 'FastEthernet0/3' });
    connect(t, { dev: 'r1', iface: 'GigabitEthernet0/1' }, { dev: 'sw2', iface: 'FastEthernet0/1' });
    connect(t, { dev: 'r2', iface: 'GigabitEthernet0/1' }, { dev: 'sw2', iface: 'FastEthernet0/2' });
    connect(t, { dev: 's', iface: 'eth0' }, { dev: 'sw2', iface: 'FastEthernet0/3' });
    t = ios(t, 'r1', ['int g0/0', 'ip add 10.1.0.2/24', 'no sh', 'standby 1 ip 10.1.0.1', 'standby 1 priority 110', ...(preempt ? ['standby 1 preempt'] : []), 'int g0/1', 'ip add 10.2.0.2/24', 'no sh', 'standby 2 ip 10.2.0.1', 'standby 2 priority 110', 'standby 2 preempt', 'standby 2 track g0/0 20']);
    t = ios(t, 'r2', ['int g0/0', 'ip add 10.1.0.3/24', 'no sh', 'standby 1 ip 10.1.0.1', 'int g0/1', 'ip add 10.2.0.3/24', 'no sh', 'standby 2 ip 10.2.0.1', 'standby 2 preempt']);
    t = run(t, 'a', ['sudo ip addr add 10.1.0.10/24 dev eth0', 'sudo ip route add default via 10.1.0.1']).topo;
    t = run(t, 's', ['sudo ip addr add 10.2.0.10/24 dev eth0', 'sudo ip route add default via 10.2.0.1']).topo;
    return t;
  }
  it('fails over to the standby router and preempts back when configured', () => {
    let t = hsrpNet(true);
    expect(run(t, 'r1', ['en', 'show standby brief']).out).toMatch(/Gi0\/0\s+1\s+110 P Active/);
    expect(canReach(t, 'a', '10.2.0.10').ok).toBe(true);
    t = ios(t, 'r1', ['int g0/0', 'shutdown']);
    expect(run(t, 'r2', ['en', 'show standby brief']).out).toMatch(/Active\s+local/);
    expect(canReach(t, 'a', '10.2.0.10').ok).toBe(true);
    t = ios(t, 'r1', ['int g0/0', 'no shutdown']);
    expect(run(t, 'r1', ['en', 'show standby brief']).out).toMatch(/Active\s+local/);
  });
  it('without preempt the recovered higher-priority router stays standby', () => {
    let t = hsrpNet(false);
    t = ios(t, 'r1', ['int g0/0', 'shutdown']);
    t = ios(t, 'r1', ['int g0/0', 'no shutdown']);
    expect(run(t, 'r2', ['en', 'show standby brief']).out).toMatch(/Active\s+local/);
  });
});

describe('ACL hit counters', () => {
  it('counts matches per line', () => {
    let t = triangle();
    t = ios(t, 'r1', ['router ospf 1', 'network 10.0.0.0 0.255.255.255 area 0']);
    t = ios(t, 'r2', ['router ospf 1', 'network 10.0.0.0 0.255.255.255 area 0']);
    t = ios(t, 'r3', ['router ospf 1', 'network 10.0.0.0 0.255.255.255 area 0', 'access-list 110 deny icmp any any echo', 'access-list 110 permit ip any any', 'int g0/0', 'ip access-group 110 out']);
    t = run(t, 'a', ['ping -c 2 10.3.0.10']).topo;
    expect(run(t, 'r3', ['en', 'show access-lists']).out).toMatch(/10 deny icmp any any echo \(1 match\)/);
  });
});
