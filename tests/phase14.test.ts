import { describe, expect, it } from 'vitest';
import { validate } from '../src/core/validation';
import { cloneTopo, operUp } from '../src/engine/network';
import { WIFI_PROFILE, WLAN_CONFIG } from '../src/engine/wireless';
import { FUNCTIONAL } from '../src/labs';
import { byId, G1, ios } from '../src/labs/functional/common';
import { nodeOf, q, sh } from '../src/labs/functional/linuxCommon';
import type { LearningMode } from '../src/labs/types';

function solved(id: string, mode: LearningMode = 'practice') {
  const lab = FUNCTIONAL[id];
  const scenario = lab.generate(lab.canonicalSeed, mode);
  const result = scenario.solve(cloneTopo(scenario.topology));
  return { ...result, report: (topo = result.topo) => validate(scenario, { ...result, topo }) };
}

describe('NET-024 wireless', () => {
  it('keeps the staff link down for an unknown enterprise identity', () => {
    const { topo, report } = solved('NET-024', 'challenge');
    const profile = nodeOf(topo, 'staff-client', WIFI_PROFILE)!;
    const invalid = profile.c!.replace(/user-\d+/, 'unknown');
    const changed = sh(topo, 'staff-client', [`printf '%s' ${q(invalid)} > ~/wifi.conf`]);
    expect(operUp(changed, 'staff-client', 'eth0')).toBe(false);
    expect(report(changed).results.find((result) => result.id === 'association')?.pass).toBe(false);
  });

  it('accepts the clear 6 GHz channel as an alternative', () => {
    const { topo, report } = solved('NET-024');
    const survey = nodeOf(topo, 'controller', '/home/student/survey.txt')!.c!;
    const channel = survey.match(/6 GHz channel (\d+)/)![1];
    const config = nodeOf(topo, 'controller', WLAN_CONFIG)!.c!.replace(/ 5 \d+ 20 /, ` 6 ${channel} 20 `);
    const profile = nodeOf(topo, 'staff-client', WIFI_PROFILE)!.c!.replace(' 5 ', ' 6 ');
    const configured = sh(topo, 'controller', [`printf '%s' ${q(config)} > ~/wlan.conf`]);
    const changed = sh(configured, 'staff-client', [`printf '%s' ${q(profile)} > ~/wifi.conf`]);
    expect(report(changed).allPass).toBe(true);
  });

  it('rejects a guest radio mapped to the staff VLAN', () => {
    const { topo, report } = solved('NET-024');
    const ap = byId(topo, 'ap')!;
    const staffVlan = ap.ifaces[0].accessVlan;
    const guestVlan = ap.ifaces[1].accessVlan;
    const config = nodeOf(topo, 'controller', WLAN_CONFIG)!.c!.replace(` ${guestVlan} guest-`, ` ${staffVlan} guest-`);
    const changed = sh(topo, 'controller', [`printf '%s' ${q(config)} > ~/wlan.conf`]);
    expect(operUp(changed, 'guest-client', 'eth0')).toBe(false);
    expect(report(changed).allPass).toBe(false);
  });
});

describe('NET-025 cloud network', () => {
  it('requires translated egress for both private workloads', () => {
    const { topo, report } = solved('NET-025');
    const changed = ios(topo, 'edge', ['interface g0/0', 'no ip nat inside']);
    expect(report(changed).results.find((result) => result.id === 'egress')?.pass).toBe(false);
    const app = byId(topo, 'app')!.ifaces[0].ip!;
    const appOnly = ios(topo, 'edge', ['no access-list 1', `access-list 1 permit host ${app}`]);
    expect(report(appOnly).results.find((result) => result.id === 'egress')?.pass).toBe(false);
  });

  it('rejects an absent boundary ACL despite an unrouted private subnet', () => {
    const { topo, report } = solved('NET-025');
    byId(topo, 'edge')!.ifaces.find((iface) => iface.name === G1)!.aclIn = undefined;
    expect(report().results.find((result) => result.id === 'acl')?.pass).toBe(false);
  });

  it('rejects an overbroad security group and accepts an explicit final deny', () => {
    const { topo, report } = solved('NET-025', 'exam');
    const explicitDeny = ios(topo, 'edge', ['ip access-list extended INTERNET-IN', 'deny ip any any']);
    expect(report(explicitDeny).allPass).toBe(true);
    const changed = sh(explicitDeny, 'app', ['sudo ufw allow 443/tcp']);
    expect(report(changed).results.find((result) => result.id === 'group')?.pass).toBe(false);
  });
});

describe('NET-026 physical installation', () => {
  const plan = '/home/student/install/plan.txt';
  function update(topo: ReturnType<typeof cloneTopo>, from: string, to: string) {
    const content = nodeOf(topo, 'planner', plan)!.c!.replace(from, to);
    return sh(topo, 'planner', [`printf '%s' ${q(content)} > ~/install/plan.txt`]);
  }

  it('accepts a second compliant IDF and either feed ordering', () => {
    const { topo, report } = solved('NET-026', 'exam');
    const south = update(topo, 'NORTH', 'SOUTH');
    expect(report(update(south, 'A+B', 'B+A')).allPass).toBe(true);
  });

  it('rejects cat6 on a long channel and PVC in a plenum', () => {
    const { topo, report } = solved('NET-026', 'exam');
    for (const media of ['cat6-plenum', 'fibre-pvc']) {
      expect(report(update(topo, 'fibre-plenum', media)).results.find((result) => result.id === 'path')?.pass).toBe(false);
    }
  });

  it('rejects an undersized or environmentally unsuitable IDF', () => {
    const { topo, report } = solved('NET-026');
    const results = report(update(topo, 'NORTH', 'WEST')).results;
    expect(results.find((result) => result.id === 'power')?.pass).toBe(false);
    expect(results.find((result) => result.id === 'environment')?.pass).toBe(false);
  });
});
