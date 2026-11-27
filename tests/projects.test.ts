import { IDBFactory } from 'fake-indexeddb';
import { expect, it, vi } from 'vitest';
import { execute, newSession } from '../src/cli';
import { emptyData } from '../src/core/model';
import { skillsReport } from '../src/core/portfolio';
import { newSocProject, projectMarkdown, socProjectChecks, socProjectScenario } from '../src/core/socProject';
import { exportJson, parseBackup } from '../src/store/db';

function solvedReport(seed: number) {
  const scenario = socProjectScenario(seed);
  const exercise = newSocProject('case-one', seed, 1000);
  const report = {
    ...exercise.report,
    summary: 'Escalate suspicious account activity.', timeline: 'Correlated login, endpoint and firewall records.',
    impact: 'The firewall blocked the observed transfer. Wider data loss remains unconfirmed.',
    recommendation: 'The next analyst should review earlier sign-ins and destination logs.',
    account: scenario.account, host: scenario.host, signInId: scenario.signInId,
    endpointId: scenario.endpointId, firewallId: scenario.firewallId,
    transfer: 'blocked' as const, reviewed: [0, 1, 2],
  };
  return { scenario, exercise, report };
}

it('serves all case evidence through the simulated SIEM and varies by seed', () => {
  const first = socProjectScenario(27);
  const other = socProjectScenario(28);
  expect(first.signInId).not.toBe(other.signInId);
  expect(socProjectScenario(27)).toEqual(first);
  for (const [source, expected] of [['signin', first.signInId], ['edr', first.endpointId], ['fw', first.firewallId]]) {
    const terminal = execute(first.topology, newSession(first.topology, 'ws'), `siem search 'index=${source} | table event_id host action'`);
    expect(terminal.output).toContain(expected);
  }
});

it('rejects incomplete findings and verifies evidence separately from the learner’s writing', () => {
  const { scenario, exercise, report } = solvedReport(38);
  expect(socProjectChecks(exercise.report, scenario).every((check) => !check.passed)).toBe(true);
  expect(socProjectChecks(report, scenario).every((check) => check.passed)).toBe(true);
  const wrong = socProjectChecks({ ...report, transfer: 'confirmed', firewallId: 'FW-0000' }, scenario);
  expect(wrong.filter((check) => !check.passed)).toHaveLength(2);
});

it('exports submitted reports independently of lab history and leaves drafts out of the portfolio', () => {
  const { exercise, report } = solvedReport(38);
  const data = emptyData();
  data.projects = [{ ...exercise, report }];
  expect(skillsReport(data)).not.toContain('Evidence references');
  data.projects[0] = { ...data.projects[0], submittedAt: 2000 };
  const markdown = projectMarkdown(data.projects[0]);
  expect(markdown).toContain('**Simulated training project**');
  expect(markdown).toContain(report.firewallId);
  expect(skillsReport(data)).toContain(report.impact);
  expect(data.attempts).toEqual([]);
});

it('imports older exports without projects and round-trips new reports', () => {
  const { exercise, report } = solvedReport(38);
  expect(parseBackup('{"app":"cyber-training-academy","schema":1,"data":{"attempts":[]}}').projects).toEqual([]);
  const data = emptyData();
  data.projects = [{ ...exercise, report, submittedAt: 2000 }];
  expect(parseBackup(exportJson(data))).toEqual(data);
  data.projects[0].report.reviewed = null as unknown as number[];
  expect(() => parseBackup(exportJson(data))).toThrow('invalid project progress');
});

it('persists projects through the existing IndexedDB store', async () => {
  vi.resetModules();
  vi.stubGlobal('indexedDB', new IDBFactory());
  try {
    const db = await import('../src/store/db');
    const store = await import('../src/store/store');
    await store.init();
    const run = newSocProject('draft', 1, 2);
    store.update((data) => ({ ...data, projects: [run] }));
    await store.flush();
    expect((await db.loadAll()).projects).toEqual([run]);
  } finally {
    vi.unstubAllGlobals();
  }
});
