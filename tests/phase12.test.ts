import { describe, expect, it } from 'vitest';
import { FUNCTIONAL } from '../src/labs';
import { validate } from '../src/core/validation';
import { cloneTopo } from '../src/engine/network';
import { execute, newSession } from '../src/cli';
import { runOn } from '../src/labs/functional/common';
import { sshProbe } from '../src/labs/functional/sec3';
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
const setup = (id: string, mode: 'practice' | 'challenge' = 'practice') => {
  const lab = FUNCTIONAL[id];
  const sc = lab.generate(lab.canonicalSeed, mode);
  const sol = sc.solve(cloneTopo(sc.topology));
  return { sc, sol, f: (t: Topology) => failedOf(sc, t, sol.answers) };
};

describe('ICS-017 DNP3 / IEC 104', () => {
  const { sc, sol, f } = setup('ICS-017', 'challenge');
  it('solution passes; tshark decodes both protocols', () => {
    expect(f(sol.topo)).toEqual([]);
    const o = out(sc.topology, 'ws', ["tshark -r ~/captures/today.pcap -Y 'iec60870_asdu.typeid == 46' -V"]).o;
    expect(o).toMatch(/TypeId: C_DC_NA_1[\s\S]*CauseTx: activation \(6\)/);
    expect(out(sc.topology, 'ws', ["tshark -r ~/captures/today.pcap -Y 'dnp3.al.func == 13'"]).o).toMatch(/Cold Restart/);
  });
  it('wrong approaches fail', () => {
    // listing everything from today (not the diff)
    const all = runOn(sol.topo, 'ws', ["tshark -r ~/captures/today.pcap -Y 'dnp3' -T fields -e ip.src -e ip.dst -e dnp3.al.func | sed 's/$/ dnp3/' | sort -u > ~/analysis/anomalies.csv"]);
    expect(f(all)).toContain('anom');
    // detection that includes the SCADA front-end's approved command
    const det = runOn(sol.topo, 'ws', ["siem save ot-cmd-unauthorised 'index=ot (dnp3_fc IN (3,4,5,6,13,14,18) OR iec_type IN (45,46,50))'"]);
    expect(f(det)).toContain('detect');
    // escalating the approved change as an incident
    const alerts = JSON.parse(sol.topo.devices.find((d) => d.id === 'ws')!.sys!.fs['/var/siem/alerts.json'].c!);
    const approved = alerts.find((a: any) => /SCADA-FEP/.test(a.summary)).id;
    expect(f(runOn(sol.topo, 'ws', [`siem alert ${approved} --status escalated --disposition true-positive`]))).toContain('triage');
  });
});

describe('ICS-018 62443 zones and conduits', () => {
  const { sc, sol, f } = setup('ICS-018', 'challenge');
  const z = (t: Topology) => t.devices.find((d) => d.id === 'ews')!.sys!.fs['/home/student/design/zones.csv'].c!;
  it('solution passes; any zone names are accepted', () => {
    expect(f(sol.topo)).toEqual([]);
    const ren = (c: string) => c.replace(/SAFETY/g, 'Z5-SIS').replace(/CONTROL/g, 'Z4-BPCS');
    let t = runOn(sol.topo, 'ews', ['for f in zones.csv zones-sl.csv conduits.csv; do sed -i "s/SAFETY/Z5-SIS/g; s/CONTROL/Z4-BPCS/g" ~/design/$f; done']);
    expect(z(t)).toContain('Z5-SIS');
    expect(f(t)).toEqual([]);
    void ren;
  });
  it('zoning by cabling (SIS-EWS with the supervisory systems) fails', () => {
    const t = runOn(sol.topo, 'ews', ["sed -i 's/^SIS-EWS,SAFETY/SIS-EWS,SUPERVISORY/' ~/design/zones.csv"]);
    expect(f(t)).toContain('zones');
  });
  it('a wrong SL-T, an intra-zone conduit, a leftover violating rule all fail', () => {
    expect(f(runOn(sol.topo, 'ews', ["sed -i 's/^SAFETY,.*/SAFETY,1/' ~/design/zones-sl.csv"]))).toContain('sl');
    expect(f(runOn(sol.topo, 'ews', ["echo 'SAFETY,SAFETY,502' >> ~/design/conduits.csv"]))).toContain('conduits');
    const fw = sc.topology.devices.find((d) => d.id === 'fw')!.sys!;
    void fw;
    expect(f(sc.topology)).toContain('enforce');
  });
});

describe('ICS-019 SIS segmentation', () => {
  const { sc, sol, f } = setup('ICS-019', 'challenge');
  const sis = sc.brief.match(/SIS1 \(([\d.]+)\)/)![1];
  it('solution passes; the keyswitch really protects the SIS', () => {
    expect(f(sol.topo)).toEqual([]);
    // with the key in RUN even SIS-EWS cannot write
    const o = out(sol.topo, 'sews', [`mbpoll -1 -t 4 -r 1 -c 1 ${sis} 900`]).o;
    expect(o).toMatch(/[Ee]xception|read-only|keyswitch/);
  });
  it('one layer is not enough', () => {
    const fwOnly = runOn(sc.topology, 'fw', ['sudo iptables -P FORWARD DROP', 'sudo iptables -A FORWARD -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT', `sudo iptables -A FORWARD -i eth0 -o eth1 -d ${sis} -p tcp --dport 502 -j ACCEPT`]);
    const r = f(fwOnly);
    expect(r).toContain('hmi-write');
    expect(r).toContain('others');
  });
  it('a write to the live SIS during the attempt breaks the safety rule', () => {
    const t = runOn(sc.topology, 'sews', [`mbpoll -1 -t 4 -r 1 -c 1 ${sis} 900`]); // key is in REMOTE at the start
    expect(f(t)).toContain('safe');
  });
  it('the walk-down tool only works on the field tablet and needs the door unlocked', () => {
    expect(out(sc.topology, 'ews', ['cabinet status SIS-CAB-1']).o).toMatch(/not found/);
    expect(out(sc.topology, 'tab', ['cabinet lock SIS-CAB-1', 'cabinet key SIS-CAB-1 RUN']).o).toMatch(/locked/);
  });
});

describe('ICS-020 vendor remote access', () => {
  const { sc, sol, f } = setup('ICS-020', 'practice');
  const vacct = sc.summary!.split(',')[0];
  it('start: direct internet path and password logins work', () => {
    expect(sshProbe(sc.topology, 'scan', vacct, 'JUMP1').ok).toBe(true);
    expect(f(sol.topo)).toEqual([]);
  });
  it('MFA config without enrolment locks the vendor out; enrolment without PAM is no MFA', () => {
    const noEnrol = runOn(sol.topo, 'jump', [`sudo rm -f /home/${vacct}/.google_authenticator`]);
    const p = sshProbe(noEnrol, 'vpc', vacct, 'JUMP1');
    expect(p.ok).toBe(false);
    expect(p.out).toMatch(/not enrolled/);
    const noPam = runOn(sol.topo, 'jump', ["sudo sed -i '/pam_google_authenticator/d' /etc/pam.d/sshd"]);
    expect(f(noPam)).toContain('mfa');
  });
  it('AllowUsers without @host and an expiry after the window fail', () => {
    expect(f(runOn(sol.topo, 'ews', [`sudo sed -i 's/${vacct}@[0-9.]*/${vacct}/' /etc/ssh/sshd_config`]))).toContain('ews');
    expect(f(runOn(sol.topo, 'jump', [`sudo usermod -e 2027-12-31 ${vacct}`]))).toContain('expiry');
  });
});
