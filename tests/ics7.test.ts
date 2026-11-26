// Phase 7 (ICS-012 – ICS-015): wrong approaches must fail, valid alternatives must pass, and the new
// shell features used by the labs (grep -f/-x, wc with several files) behave like the real tools.
import { describe, expect, it } from 'vitest';
import { FUNCTIONAL } from '../src/labs';
import { validate } from '../src/core/validation';
import { cloneTopo } from '../src/engine/network';
import { execute, newSession } from '../src/cli';
import { ios, runOn } from '../src/labs/functional/common';
import type { Topology } from '../src/engine/types';
import type { Scenario } from '../src/labs/types';

/** Solve the lab, apply a mutation, and return each task's result. */
function after(id: string, seed: number, mut: (t: Topology, sc: Scenario) => Topology, mode: 'practice' | 'challenge' = 'practice') {
  const sc = FUNCTIONAL[id].generate(seed, mode);
  const sol = sc.solve(cloneTopo(sc.topology));
  const r = validate(sc, { topo: mut(sol.topo, sc), answers: sol.answers, events: [] });
  return Object.fromEntries(r.results.map((x) => [x.id, x.pass]));
}
const ipOf = (sc: Scenario, id: string) => sc.topology.devices.find((d) => d.id === id)!.ifaces[0].ip!;

describe('shell features used by Phase 7', () => {
  it('grep -vxFf prints the lines of a file that are not in a pattern file; wc totals several files', () => {
    const sc = FUNCTIONAL['ICS-012'].generate(3, 'practice');
    let t = cloneTopo(sc.topology);
    let s = newSession(t, 'ws');
    const run = (c: string) => {
      const r = execute(t, s, c);
      t = r.topo;
      s = r.session;
      return r.output + '\n'; // the CLI strips the final newline
    };
    run("printf 'a\\tb\\t1\\na\\tb\\t3\\n' > /tmp/allow");
    run("printf 'a\\tb\\t1\\na\\tb\\t3\\nx\\tb\\t43\\na\\tb\\t13\\n' > /tmp/today");
    expect(run('grep -vxFf /tmp/allow /tmp/today')).toBe('x\tb\t43\na\tb\t13\n');
    expect(run('grep -xF -f /tmp/allow /tmp/today')).toBe('a\tb\t1\na\tb\t3\n');
    run("printf '' > /tmp/empty");
    expect(run('grep -vxFf /tmp/empty /tmp/allow')).toBe('a\tb\t1\na\tb\t3\n');
    expect(run('wc -l /tmp/allow /tmp/today')).toBe('2 /tmp/allow\n4 /tmp/today\n6 total\n');
  });
});

describe('Phase 7 labs reject wrong approaches and accept valid alternatives', () => {
  it('ICS-012: a broad detection and an active sensor both fail', () => {
    expect(after('ICS-012', 5, (t) => runOn(t, 'ws', ["siem save ot-unknown-src 'index=ot'"])).detect).toBe(false);
    expect(after('ICS-012', 5, (t, sc) => runOn(t, 'ws', [`mbpoll -m tcp -a 1 -t 4 -r 1 -1 ${ipOf(sc, 'p0')}`])).passive).toBe(false);
  });
  it('ICS-013: restoring from the EWS fails; EDR isolation of the EWS is an accepted alternative; pulling the plug breaks operations', () => {
    expect(after('ICS-013', 7, (t, sc) => {
      const v = /SP_HIGH\s+holding 0\s+(\d+)/.exec(t.devices.find((d) => d.id === 'hmi')!.sys!.fs['/home/student/procedures/safe-values.txt'].c!)![1];
      return runOn(t, 'ews', [`mbpoll -m tcp -a 1 -t 4 -r 1 ${ipOf(sc, 'plc')} ${v}`]);
    }).safe).toBe(false);
    const alt = after('ICS-013', 7, (t, sc) => runOn(runOn(t, 'fw', [`sudo iptables -A FORWARD -i eth0 -o eth1 -d ${ipOf(sc, 'ews')} -p tcp --dport 22 -j ACCEPT`, 'sudo netfilter-persistent save']), 'ws', ['edr isolate EWS1']));
    expect(alt.otc && alt.ops).toBe(true);
    expect(after('ICS-013', 7, (t) => runOn(t, 'fw', ['sudo iptables -F FORWARD', 'sudo netfilter-persistent save'])).ops).toBe(false);
  });
  it('ICS-014: scripts are really executed; leaving the plant isolated or editing golden images fails', () => {
    expect(after('ICS-014', 3, (t) => runOn(t, 'fw', ['sudo /usr/local/sbin/ot-isolate.sh'])).prod).toBe(false);
    expect(after('ICS-014', 3, (t) => runOn(t, 'fw', ["printf '#!/bin/bash\\necho hi\\n' | sudo tee /usr/local/sbin/ot-isolate.sh > /dev/null"])).island).toBe(false);
    expect(after('ICS-014', 3, (t) => runOn(t, 'fw', ["printf '#!/bin/bash\\niptables -I FORWARD 1 -j DROP\\n' | sudo tee /usr/local/sbin/ot-isolate.sh > /dev/null"])).island).toBe(false);
    expect(after('ICS-014', 3, (t) => runOn(t, 'fw', ['sudo chmod 644 /usr/local/sbin/ot-reconnect.sh'])).reconnect).toBe(false);
    expect(after('ICS-014', 3, (t) => runOn(t, 'ews', ['for f in /srv/golden/*.ap; do echo "(* edited *)" | sudo tee -a $f > /dev/null; done'])).golden).toBe(false);
  });
  it('ICS-015: shutting a legitimate port, writing from the EWS and scanning the cell all fail; port-only containment is accepted', () => {
    expect(after('ICS-015', 9, (t) => ios(t, 'sot', ['interface FastEthernet0/1', 'shutdown'])).contain).toBe(false);
    expect(after('ICS-015', 9, (t, sc) => runOn(t, 'ews', [`mbpoll -m tcp -a 1 -t 4 -r 1 ${ipOf(sc, 'plc1')} 800`])).gentle).toBe(false);
    expect(after('ICS-015', 9, (t, sc) => runOn(t, 'ews', [`nmap -sT ${ipOf(sc, 'plc1')}`])).gentle).toBe(false);
    const portOnly = after('ICS-015', 9, (_t, sc) => {
      const l = sc.topology.links.find((x) => x.a.dev === 'rogue' || x.b.dev === 'rogue')!;
      return ios(cloneTopo(sc.topology), 'sot', [`interface ${l.a.dev === 'sot' ? l.a.iface : l.b.iface}`, 'shutdown']);
    }, 'challenge');
    expect(portOnly.contain).toBe(true);
    expect(portOnly.seg).toBe(false);
  });
  it('CAP-001: an over-broad jump conduit and a missing or wrong host firewall fail', () => {
    expect(after('CAP-001', 4, (t, sc) => {
      const it = ipOf(sc, 'itadm').split('.').slice(0, 3).join('.');
      return runOn(t, 'fw', [`sudo iptables -I FORWARD 2 -i eth1 -o eth2 -s ${it}.0/24 -d ${ipOf(sc, 'jump')} -p tcp --dport 22 -j ACCEPT`, 'sudo netfilter-persistent save']);
    }).zones).toBe(false);
    expect(after('CAP-001', 4, (t) => runOn(t, 'ews', ['sudo ufw disable'])).host).toBe(false);
    expect(after('CAP-001', 4, (t, sc) => runOn(t, 'ews', ['sudo ufw insert 1 deny from ' + ipOf(sc, 'jump') + ' to any port 22 proto tcp'])).host).toBe(false);
  });
  it('CAP-002: half-done identity containment, locking the engineers out or cutting remote engineering fail', () => {
    const sc = FUNCTIONAL['CAP-002'].generate(4, 'practice');
    const acct = /lock (\S+) on JUMP1/.exec(sc.guided.at(-1)!.body)![1];
    expect(after('CAP-002', 4, (t) => runOn(t, 'jump', [`sudo usermod -U ${acct}`])).path).toBe(false);
    expect(after('CAP-002', 4, (t) => runOn(t, 'ews', ['sudo usermod -L eng01'])).path).toBe(false);
    expect(after('CAP-002', 4, (t) => runOn(t, 'fw', ['sudo iptables -I FORWARD 1 -i eth2 -o eth3 -j DROP', 'sudo netfilter-persistent save'])).ops).toBe(false);
    expect(after('CAP-002', 4, (t, s2) => runOn(t, 'ews', [`mbpoll -m tcp -a 1 -t 0 -r 1 ${ipOf(s2, 'plc1')} 1`])).safe).toBe(false);
  });
});
