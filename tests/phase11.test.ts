import { describe, expect, it } from 'vitest';
import { FUNCTIONAL } from '../src/labs';
import { validate } from '../src/core/validation';
import { cloneTopo, operUp } from '../src/engine/network';
import { stp } from '../src/engine/l2';
import { vlanHopExposure } from '../src/engine/l2sec';
import { execute, newSession } from '../src/cli';
import { fa, ios } from '../src/labs/functional/common';
import type { Topology } from '../src/engine/types';

const out = (t: Topology, id: string, cmds: string[]) => {
  let s = newSession(t, id);
  let o = '';
  for (const c of cmds) {
    const r = execute(t, s, c);
    t = r.topo;
    s = r.session;
    o = r.output;
  }
  return { t, o };
};
const failedOf = (sc: any, topo: Topology, answers: Record<string, string>) => validate(sc, { topo, answers, events: [] }).results.filter((r) => !r.pass).map((r) => r.id);
const up = (t: Topology) => (sw: string, p: string) => operUp(t, sw, p);

describe('NET-022 VLAN hopping and rogue root', () => {
  const lab = FUNCTIONAL['NET-022'];
  const sc = lab.generate(lab.canonicalSeed, 'practice');
  const t0 = sc.topology;
  const sol = sc.solve(cloneTopo(t0));
  const f = (t: Topology) => failedOf(sc, t, sol.answers);
  const vU = Number(sc.brief.match(/USERS VLAN \((\d+)/)![1]);
  const portOf = (t: Topology, id: string) => t.links.find((l) => l.a.dev === id)!.b.iface;

  it('start: DTP trunk, double-tag path and a rogue root are all real', () => {
    const ex = vlanHopExposure(t0, up(t0));
    expect([...new Set(ex.map((e) => e.kind))].sort()).toEqual(['double-tag', 'dtp']);
    expect(stp(t0, vU).rootOf['sa']).toBe('rogue');
    expect(out(t0, 'sa', ['enable', 'show interfaces trunk']).o).toContain(portOf(t0, 'atk1').replace('FastEthernet', 'Fa'));
    expect(out(t0, 'sa', ['enable', `show interfaces ${portOf(t0, 'atk1')} switchport`]).o).toMatch(/Administrative Mode: dynamic auto[\s\S]*Operational Mode: trunk/);
  });

  it('solution passes; root guard instead of BPDU guard is a valid alternative', () => {
    expect(f(sol.topo)).toEqual([]);
    const rg = ios(cloneTopo(sol.topo), 'sa', [`interface ${portOf(t0, 'rogue')}`, 'no spanning-tree bpduguard enable', 'spanning-tree guard root']);
    expect(f(rg)).toEqual([]);
    expect(out(rg, 'sa', ['enable', 'show spanning-tree inconsistentports']).o).toMatch(/Root Inconsistent/);
  });

  it('root guard on the uplink toward the real root breaks it', () => {
    const bad = ios(cloneTopo(sol.topo), 'sa', ['interface gi0/1', 'spanning-tree guard root']);
    expect(stp(bad, vU).inconsistent.has('sa|GigabitEthernet0/1')).toBe(true);
  });

  it('a native VLAN changed on one end only is a mismatch (and CDP says so)', () => {
    const one = ios(cloneTopo(t0), 'sb', ['interface gi0/1', 'switchport trunk native vlan 999']);
    const s2 = ios(cloneTopo(sol.topo), 'core', ['interface fa0/2', 'switchport trunk native vlan 1']);
    expect(f(s2)).toContain('dbl');
    expect(out(s2, 'core', ['enable', 'show interfaces trunk']).o).toMatch(/NATIVE_VLAN_MISMATCH/);
    expect(vlanHopExposure(one, up(one)).some((e) => e.kind === 'double-tag')).toBe(true); // B-Core trunk fixed, but B–A trunk still native 1
  });

  it('valid alternative for double tagging: vlan dot1q tag native', () => {
    const t = cloneTopo(sol.topo);
    const undo = (id: string, ports: string[]) => ios(t, id, ports.flatMap((p) => [`interface ${p}`, 'no switchport trunk native vlan', 'exit']));
    let t2 = undo('core', [fa(1), fa(2)]);
    for (const [id, ps] of [['sa', ['gi0/1', fa(8)]], ['sb', ['gi0/1', fa(8)]]] as [string, string[]][]) t2 = ios(t2, id, ps.flatMap((p) => [`interface ${p}`, 'no switchport trunk native vlan', 'exit']));
    expect(f(t2)).toContain('dbl');
    for (const id of ['core', 'sa', 'sb']) t2 = ios(t2, id, ['vlan dot1q tag native']);
    expect(f(t2)).not.toContain('dbl');
  });

  it('raising the core priority alone does not beat the rogue', () => {
    const t = ios(cloneTopo(t0), 'core', ['spanning-tree vlan 1 priority 0', `spanning-tree vlan ${vU} priority 0`]);
    expect(stp(t, vU).rootOf['sa']).toBe('rogue');
  });
});

describe('NET-023 DHCP starvation and DNS cache poisoning', () => {
  const lab = FUNCTIONAL['NET-023'];
  const sc = lab.generate(lab.canonicalSeed, 'practice');
  const t0 = sc.topology;
  const sol = sc.solve(cloneTopo(t0));
  const f = (t: Topology) => failedOf(sc, t, sol.answers);
  const portal = sc.brief.match(/that (portal\.[a-z.]+) "looks/)![1];
  const stvPort = t0.links.find((l) => l.a.dev === 'stv')!.b.iface;
  const dnsCmd = (t: Topology, cmds: string[]) => out(t, 'dns', cmds).t;
  const fixedOpts = (t: Topology, recursion: string, validation: string) => {
    const nu = t.devices.find((d) => d.id === 'r1')!.ifaces[0].ip!.replace(/\.1$/, '');
    const cur = t.devices.find((d) => d.id === 'dns')!.sys!.fs['/etc/bind/named.conf.options'].c!;
    return cur.replace(/allow-recursion \{[^}]*\};/, `allow-recursion { ${recursion.replace('USERS', nu + '.0/24')}; localhost; };`).replace(/dnssec-validation \w+;/, `dnssec-validation ${validation};`);
  };
  const writeOpts = (t: Topology, text: string) => dnsCmd(t, [`printf '%s' '${text.replace(/'/g, "'\\''")}' | sudo tee /etc/bind/named.conf.options > /dev/null`]);

  it('start: the laptop gets no lease, the pool is full of fake MACs, the portal resolves to the attacker', () => {
    expect(out(t0, 'n0', ['sudo dhclient eth0']).o).toMatch(/No DHCPOFFERS/);
    expect(out(t0, 'r1', ['enable', 'show ip dhcp binding']).o).toMatch(/0102\.dead/i);
    expect(out(t0, 'u0', [`nslookup ${portal}`]).o).toContain(sol.answers.forged);
    const d = out(t0, 'dns', ['sudo rndc dumpdb -cache', 'cat /var/cache/bind/named_dump.db']).o;
    expect(d).toContain(sol.answers.forged);
  });

  it('solution passes; stopping the flood without clearing the bindings is not enough', () => {
    expect(f(sol.topo)).toEqual([]);
    const half = ios(cloneTopo(t0), 'swu', [`interface ${stvPort}`, 'switchport mode access', 'switchport port-security']);
    const t = out(half, 'n0', ['sudo dhclient eth0']).t;
    const r = f(t);
    expect(r).toContain('pool');
    expect(r).toContain('lease-n0');
    expect(r).not.toContain('starve');
  });

  it('valid alternative: DHCP snooping rate limit err-disables the flooding port', () => {
    const t = ios(cloneTopo(t0), 'swu', ['ip dhcp snooping', 'ip dhcp snooping vlan 1', 'interface gi0/1', 'ip dhcp snooping trust', 'exit', `interface ${stvPort}`, 'ip dhcp snooping limit rate 10']);
    expect(f(t)).not.toContain('starve');
    expect(out(t, 'swu', ['enable', 'show interfaces status err-disabled']).o).toMatch(/dhcp-rate-limit/);
  });

  it('editing named.conf.options without restarting changes nothing; reload keeps the poisoned cache', () => {
    const edited = writeOpts(cloneTopo(sol.topo), fixedOpts(t0, 'USERS', 'no'));
    const noRestart = writeOpts(cloneTopo(t0), fixedOpts(t0, 'USERS', 'auto'));
    expect(f(noRestart)).toEqual(expect.arrayContaining(['dnssec', 'recursion', 'resolve']));
    const reloaded = dnsCmd(noRestart, ['sudo rndc reload']);
    const r = f(reloaded);
    expect(r).not.toContain('dnssec');
    expect(r).toContain('resolve'); // forged entry still cached
    const flushed = dnsCmd(reloaded, ['sudo rndc flush']);
    const det = validate(sc, { topo: flushed, answers: sol.answers, events: [] }).results.find((x) => x.id === 'resolve')!;
    expect(det.detail).toMatch(/Correct, validated/);
    void edited;
  });

  it('validation alone leaves an open resolver; closing recursion alone leaves validation off', () => {
    const valOnly = dnsCmd(writeOpts(cloneTopo(t0), fixedOpts(t0, 'any', 'auto')), ['sudo systemctl restart bind9']);
    expect(f(valOnly)).toContain('recursion');
    expect(f(valOnly)).not.toContain('resolve');
    const recOnly = dnsCmd(writeOpts(cloneTopo(t0), fixedOpts(t0, 'USERS', 'no')), ['sudo systemctl restart bind9']);
    expect(f(recOnly)).toContain('dnssec');
  });

  it('valid alternative: block DNS from the internet on R1 instead of allow-recursion', () => {
    const dnsIp = t0.devices.find((d) => d.id === 'dns')!.ifaces[0].ip!;
    let t = dnsCmd(writeOpts(cloneTopo(t0), fixedOpts(t0, 'any', 'auto')), ['sudo systemctl restart bind9']);
    t = ios(t, 'r1', ['ip access-list extended INET-IN', `deny udp any host ${dnsIp} eq 53`, 'permit ip any any', 'exit', 'interface g0/2', 'ip access-group INET-IN in']);
    expect(f(t)).not.toContain('recursion');
  });

  it('a syntax error in named.conf.options makes the restart fail', () => {
    const broken = writeOpts(cloneTopo(t0), 'options {\n recursion yes;\n dnssec-validation maybe;\n};\n');
    expect(out(broken, 'dns', ['sudo systemctl restart bind9']).o).toMatch(/Job for named.service failed[\s\S]*dnssec-validation/);
  });
});
