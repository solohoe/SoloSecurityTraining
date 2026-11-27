import { createRng } from '../engine/rng';
import { DAY, H, M, iso, socEnv } from '../labs/functional/socCommon';
import type { AppData, SocProjectReport, SocProjectRun } from './model';

export const SOC_PROJECT_TITLE = 'Investigate a suspicious sign-in';
export const SOC_PROJECT_MINUTES = 60;
export const SOC_PROJECT_LABS = ['SOC-001', 'SOC-016', 'SOC-019'] as const;

export const SOC_PROJECT_SECTIONS = [
  { id: 'summary', title: 'Executive summary', prompt: 'What happened and what decision does the next analyst need to make?' },
  { id: 'timeline', title: 'Timeline and evidence', prompt: 'Put the key events in order using UTC times and event references.' },
  { id: 'impact', title: 'Impact and uncertainty', prompt: 'Separate confirmed outcomes from what remains unknown.' },
  { id: 'recommendation', title: 'Escalation and next steps', prompt: 'Recommend a proportionate response and give an owner a concrete follow-up.' },
] as const;

export const SOC_PROJECT_RUBRIC = [
  'My conclusions point to evidence from at least two sources.',
  'My report separates the blocked transfer from any unconfirmed data loss.',
  'My next step identifies who should act and what they should verify.',
] as const;

export function newSocProject(id: string, seed: number, startedAt: number): SocProjectRun {
  return {
    id, seed, startedAt,
    report: {
      summary: '', timeline: '', impact: '', recommendation: '',
      account: '', host: '', signInId: '', endpointId: '', firewallId: '', transfer: '', reviewed: [],
    },
  };
}

export function socProjectScenario(seed: number) {
  const rng = createRng(seed);
  const soc = socEnv(rng, { endpoints: ['OPS-01', 'OPS-02', 'OPS-03'] });
  const affected = rng.int(0, 2);
  const host = `OPS-0${affected + 1}`;
  const account = soc.users[affected];
  const start = DAY + rng.int(6, 16) * H + rng.int(0, 40) * M;
  const number = rng.int(1000, 8990);
  const signInId = `ID-${number}`;
  const endpointId = `EP-${number + 1}`;
  const firewallId = `FW-${number + 2}`;
  const alertId = `AL-${number + 3}`;
  const source = `192.0.2.${rng.int(30, 90)}`;
  const destination = `203.0.113.${rng.int(30, 90)}`;
  const timestamps = [start, start + 4 * M, start + 9 * M];

  for (const index of [0, 1, 2]) {
    const name = `OPS-0${index + 1}`;
    const user = soc.users[index];
    const at = start - (index + 2) * M;
    soc.add('signin', at, { event_id: `ID-${number + 10 + index}`, user, host: name, src: soc.ip(`e${index}`), action: 'success', context: 'managed office sign-in' });
    soc.add('edr', at + 2 * M, { event_id: `EP-${number + 20 + index}`, user, host: name, action: 'allowed', summary: 'scheduled inventory job' });
    soc.add('fw', at + 5 * M, { event_id: `FW-${number + 30 + index}`, host: name, src: soc.ip(`e${index}`), dest: '198.51.100.10', action: 'allow', bytes_out: 7200, summary: 'approved software mirror' });
  }
  soc.add('signin', timestamps[0], { event_id: signInId, user: account, host, src: source, action: 'success', context: 'unmanaged device after repeated denials' });
  soc.add('edr', timestamps[1], { event_id: endpointId, user: account, host, action: 'observed', summary: 'Unusual process staged a customer export archive' });
  soc.add('fw', timestamps[2], { event_id: firewallId, host, src: soc.ip(`e${affected}`), dest: destination, action: 'deny', bytes_out: 0, summary: 'Outbound transfer blocked by egress policy' });
  soc.alert({ id: alertId, time: timestamps[2] + M, rule: 'Unusual account activity and egress denial', severity: 'medium',
    summary: 'Correlate identity, endpoint and firewall evidence before choosing an escalation.' });
  soc.finalize();
  return { topology: soc.t, alertId, account, host, signInId, endpointId, firewallId, timestamps };
}

const same = (given: string, expected: string) => given.trim().toLowerCase() === expected.toLowerCase();

export function socProjectChecks(report: SocProjectReport, scenario: ReturnType<typeof socProjectScenario>) {
  return [
    { label: 'Affected account and workstation match the evidence', passed: same(report.account, scenario.account) && same(report.host, scenario.host) },
    { label: 'All three event references match the confirmed timeline', passed: same(report.signInId, scenario.signInId)
      && same(report.endpointId, scenario.endpointId) && same(report.firewallId, scenario.firewallId) },
    { label: 'Transfer conclusion matches the firewall decision', passed: report.transfer === 'blocked' },
    { label: 'All report sections have text', passed: SOC_PROJECT_SECTIONS.every(({ id }) => report[id].trim().length > 0) },
    { label: 'Self-review checklist complete', passed: SOC_PROJECT_RUBRIC.every((_, index) => report.reviewed.includes(index)) },
  ];
}

export function projectMarkdown(run: SocProjectRun) {
  const report = run.report;
  const lines = [`# ${SOC_PROJECT_TITLE}`, '', '**Simulated training project**', '', '## Evidence references',
    '', `- Account: ${report.account.trim()}`, `- Workstation: ${report.host.trim()}`,
    `- Sign-in event: ${report.signInId.trim()}`, `- Endpoint event: ${report.endpointId.trim()}`,
    `- Firewall event: ${report.firewallId.trim()}`, '- Observed transfer: blocked. Wider data loss unconfirmed.'];
  for (const { id, title } of SOC_PROJECT_SECTIONS) {
    lines.push('', `## ${title}`, '', ...report[id].trim().split(/\r?\n/).map((line) => `> ${line}`));
  }
  return lines.join('\n') + '\n';
}

export function completedSocProjects(data: AppData) {
  return data.projects.filter((run) => run.submittedAt !== undefined).sort((a, b) => b.submittedAt! - a.submittedAt!);
}

export function socProjectDebrief(scenario: ReturnType<typeof socProjectScenario>) {
  return [
    `${iso(scenario.timestamps[0])} · ${scenario.signInId} · unusual successful sign-in for ${scenario.account} on ${scenario.host}.`,
    `${iso(scenario.timestamps[1])} · ${scenario.endpointId} · an archive was staged on that workstation.`,
    `${iso(scenario.timestamps[2])} · ${scenario.firewallId} · the firewall denied the transfer with zero bytes sent.`,
  ];
}
