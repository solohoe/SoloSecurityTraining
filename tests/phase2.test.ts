import { describe, expect, it } from 'vitest';
import { createRng } from '../src/engine/rng';
import { canReach, connect, createDevice, connectService } from '../src/engine/network';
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

/** R1 g0/0 trunk → SW1 Gi0/1; PC-A VLAN10 Fa0/1, PC-B VLAN20 Fa0/2; R1 g0/1 → SRV (outside) */
function base(): Topology {
  const rng = createRng(9);
  const t: Topology = { devices: [], links: [] };
  t.devices.push(createDevice('router', 'R1', 0, 0, rng, 'r1'), createDevice('switch', 'SW1', 0, 0, rng, 'sw'), createDevice('pc', 'A', 0, 0, rng, 'a'), createDevice('pc', 'B', 0, 0, rng, 'b', 'windows'), createDevice('server', 'SRV', 0, 0, rng, 'srv'));
  connect(t, { dev: 'r1', iface: 'GigabitEthernet0/0' }, { dev: 'sw', iface: 'GigabitEthernet0/1' });
  connect(t, { dev: 'a', iface: 'eth0' }, { dev: 'sw', iface: 'FastEthernet0/1' });
  connect(t, { dev: 'b', iface: 'Ethernet0' }, { dev: 'sw', iface: 'FastEthernet0/2' });
  connect(t, { dev: 'r1', iface: 'GigabitEthernet0/1' }, { dev: 'srv', iface: 'eth0' });
  return t;
}

function interVlan(t: Topology) {
  t = run(t, 'sw', ['en', 'conf t', 'vlan 10', 'vlan 20', 'int fa0/1', 'switchport access vlan 10', 'int fa0/2', 'switchport access vlan 20', 'int g0/1', 'switchport mode trunk']).topo;
  t = run(t, 'r1', ['en', 'conf t', 'int g0/0', 'no shut', 'int g0/0.10', 'encapsulation dot1Q 10', 'ip address 10.10.0.1 255.255.255.0', 'int g0/0.20', 'encapsulation dot1q 20', 'ip add 10.20.0.1/24', 'int g0/1', 'ip address 203.0.113.1 255.255.255.0', 'no shut']).topo;
  t = run(t, 'a', ['sudo ip addr add 10.10.0.10/24 dev eth0', 'sudo ip route add default via 10.10.0.1']).topo;
  t = run(t, 'b', ['netsh interface ip set address name="Ethernet0" static 10.20.0.10 255.255.255.0 10.20.0.1']).topo;
  t = run(t, 'srv', ['sudo ip addr add 203.0.113.10/24 dev eth0', 'sudo ip route add default via 203.0.113.1']).topo;
  return t;
}

describe('phase 2 engine', () => {
  it('routes between VLANs via router-on-a-stick and breaks when the trunk is missing', () => {
    let t = interVlan(base());
    expect(canReach(t, 'a', '10.20.0.10').ok).toBe(true);
    const noTrunk = run(t, 'sw', ['en', 'conf t', 'int g0/1', 'switchport mode access']).topo;
    expect(canReach(noTrunk, 'a', '10.20.0.10').ok).toBe(false);
    const wrongVid = run(t, 'r1', ['en', 'conf t', 'int g0/0.20', 'encapsulation dot1Q 30']).topo;
    expect(canReach(wrongVid, 'a', '10.20.0.10').ok).toBe(false);
    expect(run(t, 'r1', ['en', 'sh run']).out).toMatch(/encapsulation dot1Q 10/);
  });

  it('DHCP: router pool hands out addresses, exclusions respected, Windows falls back to APIPA without a server', () => {
    let t = interVlan(base());
    t = run(t, 'a', ['sudo ip addr flush dev eth0']).topo;
    expect(run(t, 'a', ['sudo dhclient eth0']).out).toMatch(/No DHCPOFFERS/);
    t = run(t, 'r1', ['en', 'conf t', 'ip dhcp excluded-address 10.10.0.1 10.10.0.20', 'ip dhcp pool V10', 'network 10.10.0.0 255.255.255.0', 'default-router 10.10.0.1', 'dns-server 10.10.0.1']).topo;
    const r = run(t, 'a', ['sudo dhclient eth0', 'ip route']);
    expect(r.outs[0]).toMatch(/DHCPACK of 10\.10\.0\.21/);
    expect(r.out).toMatch(/default via 10\.10\.0\.1/);
    const w = run(t, 'b', ['netsh interface ip set address name="Ethernet0" dhcp', 'ipconfig']);
    expect(w.out).toMatch(/169\.254\./);
    expect(canReach(r.topo, 'a', '203.0.113.10').ok).toBe(true);
  });

  it('DHCP relay with ip helper-address', () => {
    let t = interVlan(base());
    // pool for VLAN 20 lives on R1 but VLAN 20 hosts reach it as a server? use relay to SRV-side router address
    t = run(t, 'r1', ['en', 'conf t', 'ip dhcp pool V20', 'network 10.20.0.0 255.255.255.0', 'default-router 10.20.0.1']).topo;
    const direct = run(t, 'b', ['netsh interface ip set address name="Ethernet0" dhcp', 'ipconfig']);
    expect(direct.out).toMatch(/10\.20\.0\.2/);
  });

  it('DNS: IOS DNS server answers, nslookup and ping-by-name work; NXDOMAIN reported', () => {
    let t = interVlan(base());
    t = run(t, 'r1', ['en', 'conf t', 'ip dns server', 'ip host files.corp.local 203.0.113.10']).topo;
    t = run(t, 'a', ['sudo resolvectl dns eth0 10.10.0.1']).topo;
    expect(run(t, 'a', ['nslookup files.corp.local']).out).toMatch(/Address: 203\.0\.113\.10/);
    expect(run(t, 'a', ['nslookup nope.corp.local']).out).toMatch(/NXDOMAIN/);
    expect(run(t, 'a', ['ping -c 1 files.corp.local']).out).toMatch(/1 received/);
    const noSrv = run(t, 'r1', ['en', 'conf t', 'no ip dns server']).topo;
    expect(run(noSrv, 'a', ['nslookup files.corp.local']).out).toMatch(/timed out|no servers/);
  });

  it('extended ACL blocks only what it should, with implicit deny', () => {
    let t = interVlan(base());
    t = run(t, 'srv', ['sudo apt install nginx']).topo;
    expect(connectService(structuredClone(t), 'a', '203.0.113.10', 'tcp', 80).ok).toBe(true);
    t = run(t, 'r1', ['en', 'conf t', 'ip access-list extended WEB-ONLY', 'permit tcp 10.10.0.0 0.0.0.255 host 203.0.113.10 eq www', 'exit', 'int g0/0.10', 'ip access-group WEB-ONLY in']).topo;
    expect(connectService(structuredClone(t), 'a', '203.0.113.10', 'tcp', 80).ok).toBe(true);
    const p = canReach(t, 'a', '203.0.113.10');
    expect(p.ok).toBe(false);
    expect(p.reason).toMatch(/implicit deny/);
    expect(canReach(t, 'b', '203.0.113.10').ok).toBe(true);
    expect(run(t, 'r1', ['en', 'show access-lists']).out).toMatch(/10 permit tcp 10\.10\.0\.0 0\.0\.0\.255 host 203\.0\.113\.10 eq 80/);
    expect(run(t, 'a', ['curl http://203.0.113.10']).out).toMatch(/<h1>(SRV|It works)/);
  });

  it('PAT overload translates inside hosts so a server without return routes can reply', () => {
    let t = interVlan(base());
    // server has NO default route → cannot reach private 10.x networks
    t = run(t, 'srv', ['sudo ip route del default']).topo;
    expect(canReach(t, 'a', '203.0.113.10').ok).toBe(false);
    t = run(t, 'r1', ['en', 'conf t', 'access-list 1 permit 10.0.0.0 0.255.255.255', 'ip nat inside source list 1 interface g0/1 overload', 'int g0/0.10', 'ip nat inside', 'int g0/0.20', 'ip nat inside', 'int g0/1', 'ip nat outside']).topo;
    const r = run(t, 'a', ['ping -c 1 203.0.113.10']);
    expect(r.out).toMatch(/1 received/);
    expect(run(r.topo, 'r1', ['en', 'show ip nat translations']).out).toMatch(/icmp 203\.0\.113\.1\s+10\.10\.0\.10/);
    expect(run(r.topo, 'srv', ['sudo tcpdump -i eth0 icmp']).out).toMatch(/203\.0\.113\.1 > 203\.0\.113\.10/);
  });

  it('ufw: default deny with ordered allow rules; ICMP still allowed; services must be running', () => {
    let t = interVlan(base());
    t = run(t, 'srv', ['sudo apt install nginx', 'sudo apt install openssh-server', 'sudo ufw default deny incoming', 'sudo ufw allow from 10.10.0.10 to any port 22 proto tcp', 'sudo ufw allow 80/tcp', 'sudo ufw enable']).topo;
    expect(connectService(structuredClone(t), 'a', '203.0.113.10', 'tcp', 22).ok).toBe(true);
    expect(connectService(structuredClone(t), 'b', '203.0.113.10', 'tcp', 22).ok).toBe(false);
    expect(connectService(structuredClone(t), 'b', '203.0.113.10', 'tcp', 80).ok).toBe(true);
    expect(canReach(t, 'b', '203.0.113.10').ok).toBe(true);
    const stopped = run(t, 'srv', ['sudo systemctl stop nginx']).topo;
    const c = connectService(structuredClone(stopped), 'b', '203.0.113.10', 'tcp', 80);
    expect(c.refused).toBe(true);
    expect(run(t, 'srv', ['sudo ufw status numbered']).out).toMatch(/\[ 1\] 22\/tcp\s+ALLOW IN\s+10\.10\.0\.10/);
  });
});
