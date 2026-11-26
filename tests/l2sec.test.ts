import { describe, expect, it } from 'vitest';
import { FUNCTIONAL } from '../src/labs';
import { validate } from '../src/core/validation';
import { canReach, cloneTopo, ifaceStatus } from '../src/engine/network';
import { camOverflow } from '../src/engine/l2sec';
import { operUp } from '../src/engine/network';
import { execute, newSession } from '../src/cli';
import { ios, runOn } from '../src/labs/functional/common';
import type { Topology } from '../src/engine/types';

const lab = FUNCTIONAL['NET-021'];
const dev = (t: Topology, id: string) => t.devices.find((d) => d.id === id)!;
const sh = (t: Topology, id: string, cmd: string) => {
  let s = newSession(t, id);
  for (const c of ['enable']) s = execute(t, s, c).session;
  return execute(t, s, cmd).output;
};
const failed = (sc: ReturnType<typeof lab.generate>, topo: Topology, answers = {}) => validate(sc, { topo, answers, events: [] }).results.filter((r) => !r.pass).map((r) => r.id);

describe('Layer 2 security engine (NET-021)', () => {
  const sc = lab.generate(lab.canonicalSeed, 'challenge');
  const t0 = sc.topology;
  const web = dev(t0, 'web').ifaces[0].ip!;
  const vlan = dev(t0, 'sw').vlans.find((v) => v.name === 'USERS')!.id;
  const gw = dev(t0, 'r1').ifaces[0].ip!;
  const portOf = (t: Topology, id: string) => {
    const l = t.links.find((x) => (x.a.dev === id && x.b.dev === 'sw') || (x.b.dev === id && x.a.dev === 'sw'))!;
    return l.a.dev === 'sw' ? l.a.iface : l.b.iface;
  };

  it('starts with the attacks in effect: rogue leases, a full MAC table', () => {
    expect(dev(t0, 'pc0').gateway).toBe(dev(t0, 'rogue').ifaces[0].ip);
    expect(camOverflow(t0, dev(t0, 'sw'), (p) => operUp(t0, 'sw', p)).overflow).toBe(true);
    expect(sh(t0, 'sw', 'show mac address-table count')).toMatch(/FULL/);
  });

  it('snooping without a trusted uplink drops the real server too', () => {
    let t = ios(cloneTopo(t0), 'sw', ['ip dhcp snooping', `ip dhcp snooping vlan ${vlan}`]);
    let s = newSession(t, 'pc0');
    const r = execute(t, s, 'sudo dhclient eth0');
    expect(r.output).toMatch(/DHCP snooping on SW-ACCESS dropped the OFFER from R1/);
    t = ios(t, 'sw', ['interface gi0/1', 'ip dhcp snooping trust']);
    t = runOn(t, 'pc0', ['sudo dhclient eth0']);
    expect(dev(t, 'pc0').gateway).toBe(gw);
    expect(sh(t, 'sw', 'show ip dhcp snooping binding')).toMatch(dev(t, 'pc0').ifaces[0].ip!);
    // ARP spoofing now intercepts the real lease's traffic
    const p = canReach(t, 'pc0', web);
    expect(p.ok).toBe(false);
    expect(p.reason).toMatch(/ARP cache poisoned/);
    s = newSession(t, 'pc0');
    const t2 = execute(t, s, `ping -c 1 ${web}`).topo;
    expect(dev(t2, 'pc0').arp.find((a) => a.ip === gw)?.mac).toBe(dev(t, 'spoof').ifaces[0].mac);
  });

  it('DAI without a trusted uplink breaks the router; enabling it before renewing breaks the users', () => {
    let t = ios(cloneTopo(t0), 'sw', ['ip dhcp snooping', `ip dhcp snooping vlan ${vlan}`, 'interface gi0/1', 'ip dhcp snooping trust', 'exit', `ip arp inspection vlan ${vlan}`]);
    let r = canReach(t, 'pc0', web);
    expect(r.ok).toBe(false);
    expect(r.reason).toMatch(/Dynamic ARP Inspection/); // pc0 has no binding yet (rogue lease)
    t = runOn(t, 'pc0', ['sudo dhclient eth0']);
    r = canReach(t, 'pc0', web);
    expect(r.reason).toMatch(/Dynamic ARP Inspection.*R1's ARP reply/);
    t = ios(t, 'sw', ['interface gi0/1', 'ip arp inspection trust']);
    expect(canReach(t, 'pc0', web).ok).toBe(true);
  });

  it('port security contains the flood (shutdown → err-disabled, restrict → dropped)', () => {
    const fp = portOf(t0, 'flood');
    const shut = ios(cloneTopo(t0), 'sw', [`interface ${fp}`, 'switchport port-security']);
    expect(ifaceStatus(shut, 'sw', fp).status).toBe('err-disabled');
    expect(camOverflow(shut, dev(shut, 'sw'), (p) => operUp(shut, 'sw', p)).overflow).toBe(false);
    expect(sh(shut, 'sw', 'show interfaces status err-disabled')).toMatch(/psecure-violation/);
    const rest = ios(cloneTopo(t0), 'sw', [`interface ${fp}`, 'switchport port-security', 'switchport port-security maximum 2', 'switchport port-security violation restrict']);
    expect(ifaceStatus(rest, 'sw', fp).status).toBe('up');
    expect(camOverflow(rest, dev(rest, 'sw'), (p) => operUp(rest, 'sw', p)).overflow).toBe(false);
    // a normal host with max 1 is fine; a wrong static MAC violates
    const pp = portOf(t0, 'pc1');
    const ok = ios(cloneTopo(t0), 'sw', [`interface ${pp}`, 'switchport port-security']);
    expect(ifaceStatus(ok, 'sw', pp).status).toBe('up');
    const bad = ios(cloneTopo(t0), 'sw', [`interface ${pp}`, 'switchport port-security', 'switchport port-security mac-address 0000.1111.2222']);
    expect(ifaceStatus(bad, 'sw', pp).status).toBe('err-disabled');
  });

  it('static hosts need a binding (or a trusted port) under DAI', () => {
    const sol = sc.solve(cloneTopo(t0)).topo;
    const prnIp = dev(sol, 'prn').ifaces[0].ip!;
    expect(canReach(sol, 'pc0', prnIp).ok).toBe(true);
    const noBind = ios(sol, 'sw', [`no ip source binding ${dev(sol, 'prn').ifaces[0].mac} vlan ${vlan} ${prnIp} interface ${portOf(sol, 'prn')}`]);
    const r = canReach(noBind, 'pc0', prnIp);
    expect(r.ok).toBe(false);
    expect(r.reason).toMatch(/PRINTER's ARP reply/);
    const trusted = ios(noBind, 'sw', [`interface ${portOf(sol, 'prn')}`, 'ip arp inspection trust']);
    expect(canReach(trusted, 'pc0', prnIp).ok).toBe(true); // valid alternative
    expect(sh(sol, 'sw', 'show running-config')).toMatch(/ip source binding .* interface FastEthernet/);
  });

  it('rejects wrong approaches', () => {
    const sol = sc.solve(cloneTopo(t0));
    expect(failed(sc, sol.topo, sol.answers)).toEqual([]);
    // trusting every port lets the rogue through
    const all = ios(sol.topo, 'sw', [`interface ${portOf(sol.topo, 'rogue')}`, 'ip dhcp snooping trust']);
    expect(failed(sc, all, sol.answers)).toContain('snoop');
    // raising the limit above 2 fails the policy
    const big = ios(sol.topo, 'sw', [`interface ${portOf(sol.topo, 'pc0')}`, 'switchport port-security maximum 50']);
    expect(failed(sc, big, sol.answers)).toContain('psec');
    // trusting the spoofer's port for ARP
    const sp = ios(sol.topo, 'sw', [`interface ${portOf(sol.topo, 'spoof')}`, 'ip arp inspection trust']);
    const f = failed(sc, sp, sol.answers);
    expect(f).toContain('dai');
    expect(f).toContain('reach');
  });
});
