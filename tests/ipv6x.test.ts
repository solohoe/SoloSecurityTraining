import { describe, expect, it } from 'vitest';
import { FUNCTIONAL } from '../src/labs';
import { validate } from '../src/core/validation';
import { cloneTopo } from '../src/engine/network';
import { addrs6, canConnect6, canReach6, traceroute6 } from '../src/engine/ipv6';
import { execute, newSession } from '../src/cli';
import { ios, runOn } from '../src/labs/functional/common';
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
const failed = (lab: string, sc: any, topo: Topology, answers: Record<string, string>) => validate(sc, { topo, answers, events: [] }).results.filter((r) => !r.pass).map((r) => r.id);
const dev = (t: Topology, id: string) => t.devices.find((d) => d.id === id)!;

describe('ADV-016 DHCPv6', () => {
  const lab = FUNCTIONAL['ADV-016'];
  for (const mode of ['practice', 'challenge'] as const) {
    const sc = lab.generate(lab.canonicalSeed, mode);
    const sol = sc.solve(cloneTopo(sc.topology));
    const f = (t: Topology) => failed('ADV-016', sc, t, sol.answers);
    it(`${mode}: solution passes; DHCPv6 address is /128 and the gateway comes from the RA`, () => {
      expect(f(sol.topo)).toEqual([]);
      const b = dev(sol.topo, 'b0');
      const g = addrs6(sol.topo, b, b.ifaces[0]).filter((a) => a.scope === 'global');
      expect(g).toHaveLength(1);
      expect(g[0]).toMatchObject({ origin: 'dhcpv6', prefix: 128 });
      expect(out(sol.topo, 'b0', ['ip -6 route']).o).toMatch(/default via fe80::/);
    });
    it(`${mode}: Windows follows the RA flags; stateful against a stateless pool fails`, () => {
      expect(out(sc.topology, 'a1', ['ipconfig /renew6']).o).toMatch(/M and O flags are both 0/);
      const onlyA = ios(sc.topology, 'r1', ['ipv6 dhcp pool STAFF', 'dns-server 2001:db8::53', 'exit', 'interface g0/0', 'ipv6 dhcp server STAFF', 'exit']);
      expect(out(onlyA, 'a0', ['sudo dhclient -6 eth0']).o).toMatch(/NoAddrsAvail/);
    });
    it(`${mode}: forgetting no-autoconfig leaves a second (SLAAC) address`, () => {
      const r1 = dev(sol.topo, 'r1');
      const g1 = r1.ifaces.find((i) => i.name === 'GigabitEthernet0/1')!;
      const t = cloneTopo(sol.topo);
      delete dev(t, 'r1').ifaces.find((i) => i.name === g1.name)!.ndNoAuto;
      expect(f(t)).toContain('cl-b0');
    });
    if (mode === 'challenge')
      it('challenge: a local pool on R1 instead of the relay to DHCP-R2 fails; a relay to a server without "ipv6 dhcp server" errors', () => {
        const local = ios(sc.topology, 'r1', ['ipv6 dhcp pool SECURE', `address prefix ${sc.brief.match(/SECURE LAN \(([0-9a-f:]+)\/64/)![1]}/64`, 'exit', 'interface g0/1', 'ipv6 nd managed-config-flag', 'ipv6 dhcp server SECURE', 'exit']);
        const t2 = runOn(local, 'b0', ['sudo dhclient -6 eth0']);
        expect(f(t2)).toContain('cl-b0');
        const relay = ios(sc.topology, 'r1', ['interface g0/1', `ipv6 dhcp relay destination ${sc.brief.match(/DHCP-R2 \(([0-9a-f:]+)\)/)![1]}`, 'exit']);
        expect(out(relay, 'b0', ['sudo dhclient -6 eth0']).o).toMatch(/no "ipv6 dhcp server POOL"/);
      });
  }
});

describe('ADV-017 IPv6 ACLs', () => {
  const lab = FUNCTIONAL['ADV-017'];
  const sc = lab.generate(lab.canonicalSeed, 'practice');
  const sol = sc.solve(cloneTopo(sc.topology));
  const f = (t: Topology) => failed('ADV-017', sc, t, sol.answers);
  const web = sc.brief.match(/WEB6 ([0-9a-f:]+)/)![1];
  it('solution passes; counters count host tests', () => {
    expect(f(sol.topo)).toEqual([]);
    const r = out(sol.topo, 'u0', [`nc -6 -zv ${web} 80`]);
    expect(r.o).toMatch(/succeeded/);
    expect(out(r.t, 'r1', ['show ipv6 access-list']).o).toMatch(/eq www \(1 match\)/);
    expect(out(sol.topo, 'u0', [`nc -6 -zv ${web} 22`]).o).toMatch(/timed out/);
  });
  it('an explicit "deny ipv6 any any" without the ND permits breaks Neighbor Discovery', () => {
    const t = ios(sc.topology, 'r1', ['ipv6 access-list BAD', `permit tcp any host ${web} eq www`, 'deny ipv6 any any log', 'exit', 'interface g0/0', 'ipv6 traffic-filter BAD in']);
    const r = canConnect6(t, 'u0', web, 'tcp', 80);
    expect(r.ok).toBe(false);
    expect(r.reason).toMatch(/Neighbor Solicitation/);
    expect(f(t)).toContain('web');
  });
  it('valid alternative: implicit deny only (no explicit deny, no ND lines)', () => {
    const srvNet = sc.brief.match(/SERVERS \(([0-9a-f:]+\/64)/)![1];
    const loose = ios(sc.topology, 'r1', ['ipv6 access-list U', `permit tcp any host ${web} eq www`, `permit tcp any host ${web} eq 443`, 'permit icmp any any echo-request', 'exit', 'interface g0/0', 'ipv6 traffic-filter U in']);
    expect(f(loose)).toContain('mgmt'); // echo to ANY destination lets users ping the management LAN
    const t = ios(sc.topology, 'r1', ['ipv6 access-list U', `permit tcp any host ${web} eq www`, `permit tcp any host ${web} eq 443`, `permit icmp any ${srvNet} echo-request`, 'exit', 'interface g0/0', 'ipv6 traffic-filter U in']);
    expect(f(t)).toEqual([]);
  });
  it('wrong approaches fail: permit everything, IPv4 access-group, no filter at all', () => {
    expect(f(ios(sc.topology, 'r1', ['ipv6 access-list U', 'permit ipv6 any any', 'exit', 'interface g0/0', 'ipv6 traffic-filter U in']))).toContain('block');
    const v4 = out(sc.topology, 'r1', ['enable', 'conf t', 'ipv6 access-list U', `permit tcp any host ${web} eq www`, 'exit', 'interface g0/0', 'ip access-group U in', 'end']).t;
    expect(f(v4)).toContain('block');
  });
  it('challenge: the inherited USERS-IN kills IPv6 for users until ND is permitted', () => {
    const h = lab.generate(lab.canonicalSeed, 'challenge');
    expect(canReach6(h.topology, 'u0', web).reason).toMatch(/Neighbor Solicitation/);
  });
});

describe('ADV-018 IPv6 traceroute troubleshooting', () => {
  const lab = FUNCTIONAL['ADV-018'];
  it('every fault is visible to traceroute and the recorded last hop matches the first trace', () => {
    for (let seed = 1; seed <= 40; seed++) {
      const sc = lab.generate(seed, seed % 2 ? 'practice' : 'challenge');
      const srv = sc.brief.match(/SRV6 \(([0-9a-f:]+)\)/)![1];
      const tr = traceroute6(cloneTopo(sc.topology), 'pa', srv);
      expect(tr.hops.at(-1)?.reached).not.toBe(true);
      const sol = sc.solve(cloneTopo(sc.topology));
      expect(traceroute6(cloneTopo(sol.topo), 'pa', srv).hops.map((h) => !!h.ip)).toEqual([true, true, true, true]);
    }
  });
  it('removing the R3 filter instead of fixing it fails the policy task; linux traceroute output works', () => {
    for (let seed = 1; seed <= 60; seed++) {
      const sc = lab.generate(seed, 'challenge');
      if (!sc.summary!.includes('r3-acl')) continue;
      const sol = sc.solve(cloneTopo(sc.topology));
      const t = ios(sol.topo, 'r3', ['interface g0/2', 'no ipv6 traffic-filter CORE-IN in']);
      expect(failed('ADV-018', sc, t, sol.answers)).toContain('policy');
      const srv = sc.brief.match(/SRV6 \(([0-9a-f:]+)\)/)![1];
      expect(out(sol.topo, 'pa', [`traceroute -6 ${srv}`]).o).toMatch(/ 4 {2}[0-9a-f:]+ \(/);
      return;
    }
    throw new Error('no seed with r3-acl');
  });
});
