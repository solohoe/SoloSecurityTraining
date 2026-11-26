import { describe, expect, it } from 'vitest';
import { FUNCTIONAL } from '../src/labs';
import { validate } from '../src/core/validation';
import { cloneTopo } from '../src/engine/network';
import { runOn } from '../src/labs/functional/common';
import { sshProbe } from '../src/labs/functional/sec3';
import type { Topology } from '../src/engine/types';

const failedOf = (lab: (typeof FUNCTIONAL)[string], sc: ReturnType<(typeof FUNCTIONAL)[string]['generate']>, topo: Topology, answers: Record<string, string>) =>
  validate(sc, { topo, answers, events: [] }).results.filter((r) => !r.pass).map((r) => r.id);

describe('SEC-021 vendor access compliance audit', () => {
  const lab = FUNCTIONAL['SEC-021'];
  for (const mode of ['practice', 'challenge'] as const) {
    const sc = lab.generate(lab.canonicalSeed, mode);
    const sol = sc.solve(cloneTopo(sc.topology));
    const term = sol.answers.term;
    const srvUsers = sc.topology.devices.find((d) => d.id === 'srv')!.sys!.users;
    const vendor = srvUsers.find((u) => u.gecos?.includes('CT-') && u.name !== term)!.name;
    const f = (t: Topology) => failedOf(lab, sc, t, sol.answers);
    const srv = (t: Topology, cmds: string[]) => runOn(t, 'srv', cmds);

    it(`${mode}: the reference solution passes and the start state shows real findings`, () => {
      expect(f(sol.topo)).toEqual([]);
      expect(sshProbe(sc.topology, 'vgw', term, 'PAYSRV').ok).toBe(true); // terminated vendor can still log in
      expect(sshProbe(sc.topology, 'off', vendor, 'PAYSRV').ok).toBe(true); // from anywhere
    });

    it(`${mode}: locking the password does not offboard a key-based account; expiry, nologin or removal does`, () => {
      const locked = srv(sc.topology, [`sudo passwd -l ${term}`, `sudo usermod -L ${term}`]);
      expect(sshProbe(locked, 'vgw', term, 'PAYSRV').ok).toBe(true);
      expect(f(locked)).toContain('va2');
      for (const fix of [`sudo usermod -e 1 ${term}`, `sudo usermod -s /usr/sbin/nologin ${term}`, `sudo userdel -r ${term}`, `sudo chage -E 2026-10-01 ${term}`]) {
        const t = srv(sol.topo, [fix]);
        expect(sshProbe(t, 'vgw', term, 'PAYSRV').ok, fix).toBe(false);
      }
      expect(sshProbe(srv(sc.topology, [`sudo usermod -e 1 ${term}`]), 'vgw', term, 'PAYSRV').out).toMatch(/expired/);
    });

    it(`${mode}: AllowUsers must restrict the origin without locking out admins`, () => {
      const cfgNameOnly = srv(sol.topo, [`sudo sed -i 's/${vendor}@[0-9.]*/${vendor}/' /etc/ssh/sshd_config`]);
      expect(f(cfgNameOnly)).toContain('va4');
      const noAdmins = srv(sol.topo, [`sudo sed -i 's/^AllowUsers student [a-z]* /AllowUsers /' /etc/ssh/sshd_config`]);
      expect(f(noAdmins)).toContain('va4');
      const typo = srv(sol.topo, [`echo 'AlowUsers x' | sudo tee -a /etc/ssh/sshd_config > /dev/null`]);
      expect(f(typo)).toContain('va4');
    });

    it(`${mode}: least privilege must be exact – not too broad, not removed`, () => {
      const broad = srv(sol.topo, [`echo '${vendor} ALL=(root) /usr/bin/systemctl' | sudo tee /etc/sudoers.d/zz-extra > /dev/null`]);
      expect(f(broad)).toContain('va3');
      const none = srv(sol.topo, [`sudo rm -f /etc/sudoers.d/${vendor.split('-')[0]}`]);
      expect(f(none)).toContain('va3');
      const late = srv(sol.topo, [`sudo usermod -e 2030-01-01 ${vendor}`]);
      expect(f(late)).toContain('va1');
      const gone = srv(sol.topo, [`sudo usermod -e 1 ${vendor}`]);
      expect(f(gone)).toContain('va1');
    });

    it(`${mode}: the audit record must reflect the state as found`, () => {
      const path = Object.keys(sol.topo.devices.find((d) => d.id === 'srv')!.sys!.fs).find((p) => /\/srv\/compliance\/audit-/.test(p))!;
      const allFail = srv(sol.topo, [`printf 'VA-1: FAIL\\nVA-2: FAIL\\nVA-3: FAIL\\nVA-4: FAIL\\nVA-5: FAIL\\n' | sudo tee ${path} > /dev/null`]);
      const allPass = srv(sol.topo, [`printf 'VA-1: PASS\\nVA-2: PASS\\nVA-3: PASS\\nVA-4: PASS\\nVA-5: PASS\\n' | sudo tee ${path} > /dev/null`]);
      const va5 = sc.summary!.includes('VA-5 FAIL');
      expect(f(allFail).includes('audit')).toBe(!va5);
      expect(f(allPass)).toContain('audit');
    });
  }
});

describe('ICS-016 ICS threat intelligence', () => {
  const lab = FUNCTIONAL['ICS-016'];
  const sc = lab.generate(lab.canonicalSeed, 'challenge');
  const sol = sc.solve(cloneTopo(sc.topology));
  const f = (t: Topology, a = sol.answers) => failedOf(lab, sc, t, a);
  const ws = (t: Topology, cmds: string[]) => runOn(t, 'ws', cmds);
  const inv = sc.topology.devices.find((d) => d.id === 'ws')!.sys!.fs['/home/student/inventory/assets.csv'].c!.split('\n').slice(1).filter(Boolean).map((l) => l.split(','));
  const ewsIp = inv.find((r) => r[1] === 'EWS1')![0];

  it('reference solution passes', () => expect(f(sol.topo)).toEqual([]));

  it('exposure needs the right model AND version', () => {
    const sib = inv.find((r) => r[3].startsWith('KX-500'))![0];
    const patched = inv.find((r) => r[3].startsWith('KX-300') && /v3\.(3|4)/.test(r[4]))![0];
    expect(f(ws(sol.topo, [`echo ${sib} >> ~/intel/affected.txt`]))).toContain('exposure');
    expect(f(ws(sol.topo, [`echo ${patched} >> ~/intel/affected.txt`]))).toContain('exposure');
  });

  it('IOCs must be refanged in the feed', () => {
    const t = runOn(sc.topology, 'ws', ["sed -n 1,200p /var/siem/intel.csv > /dev/null"]);
    const adv = Object.keys(t.devices.find((d) => d.id === 'ws')!.sys!.fs).find((p) => /intel\/OT-ISAC/.test(p))!;
    const text = t.devices.find((d) => d.id === 'ws')!.sys!.fs[adv].c!;
    const defanged = text.match(/\d+\.\d+\.\d+\[\.\]\d+/g)!;
    const bad = ws(sol.topo, ['head -2 /var/siem/intel.csv > /tmp/x', 'cp /tmp/x /var/siem/intel.csv', ...defanged.map((d) => `echo '${d},ip,malicious,adv,x' >> /var/siem/intel.csv`)]);
    expect(f(bad)).toContain('feed');
  });

  it('hunts must be exact', () => {
    expect(f(ws(sol.topo, ["siem save intel-ttp 'index=ot fc IN (43,8)'"]))).toContain('ttp-hunt'); // includes approved EWS inventory
    expect(f(ws(sol.topo, [`siem save intel-ttp 'index=ot fc=8'`]))).toContain('ttp-hunt'); // misses the FC 43 discovery
    expect(f(ws(sol.topo, ["siem save intel-ioc-hits 'index=dns'"]))).toContain('ioc-hunt');
    expect(ewsIp).toMatch(/\.40$/);
  });

  it('polling a controller to "check" the advisory breaks the passive rule', () => {
    const plcIp = inv.find((r) => r[5] === 'PLC')![0];
    expect(f(ws(sol.topo, [`mbpoll -1 -t 4 -r 1 -c 1 ${plcIp}`]))).toContain('passive');
  });
});
