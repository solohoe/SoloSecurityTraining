import { describe, expect, it } from 'vitest';
import { commandPractice } from '../src/core/commandPractice';
import { emptyData, type Attempt } from '../src/core/model';
import { portfolioProjects, skillsReport } from '../src/core/portfolio';
import { STUDY_ORDER, studyPlan, studyReadiness } from '../src/core/study';
import { BANK } from '../src/data/questions';
import { cloneTopo } from '../src/engine/network';
import { ios, runOn } from '../src/labs/functional/common';

function attempt(labId: string, status: Attempt['status'], score: number): Attempt {
  return { labId, status, score, startedAt: 100, endedAt: 200, mode: 'practice', reflection: 'Verified the configuration.' } as Attempt;
}

describe('Study guide', () => {
  it('uses the agreed certification order and maps actual study resources', () => {
    expect(STUDY_ORDER).toEqual(['NETP', 'SECP', 'GICSP', 'CYSA', 'GRID']);
    for (const cert of STUDY_ORDER) {
      const items = studyPlan(cert, emptyData()).weeks.flatMap((week) => week.items);
      expect(new Set(items.map((item) => item.kind)).size).toBe(3);
      expect(new Set(items.map((item) => item.key)).size).toBe(items.length);
    }
  });

  it('uses the weekly schedule, preserves order and handles a zero schedule', () => {
    const data = emptyData();
    const regular = studyPlan('NETP', data);
    data.settings.schedule = [1, 0, 0, 0, 0, 0, 0];
    const limited = studyPlan('NETP', data);
    expect(limited.budget).toBe(60);
    expect(limited.weeks.length).toBeGreaterThan(regular.weeks.length);
    expect(limited.weeks.every((week) => week.minutes <= 60 || week.items.length === 1)).toBe(true);
    expect(limited.weeks.flatMap((week) => week.items)).toEqual(regular.weeks.flatMap((week) => week.items));
    data.settings.schedule = Array(7).fill(0);
    expect(studyPlan('NETP', data)).toMatchObject({ budget: 0, weeks: [], total: regular.total });
  });

  it('uses distinct objective questions and successful simulated attempts for progress', () => {
    const data = emptyData();
    const questions = BANK.filter((q) => q.cert === 'NETP' && q.obj === '2.3');
    const itemDone = (key: string) => studyPlan('NETP', data).weeks.flatMap((week) => week.items).find((item) => item.key === key)?.done;
    data.quiz.answers = Array.from({ length: 3 }, (_, at) => ({ at, qid: questions[0].id, correct: true, mode: 'practice' }));
    expect(itemDone('obj-2.3')).toBe(false);
    data.quiz.answers = questions.slice(0, 3).map((question, at) => ({ at, qid: question.id, correct: false, mode: 'practice' }));
    data.attempts = [attempt('NET-024', 'failed', 50)];
    expect(itemDone('obj-2.3')).toBe(true);
    expect(itemDone('NET-024')).toBe(false);
    data.attempts.push(attempt('NET-024', 'success', 100));
    expect(itemDone('NET-024')).toBe(true);
  });

  it('reports recent graded mocks and the latest aligned practical independently', () => {
    const data = emptyData();
    data.quiz.mocks = [
      { id: 'one', cert: 'NETP', status: 'completed', score: 72, startedAt: 1 },
      { id: 'two', cert: 'NETP', status: 'expired', score: 81, startedAt: 2 },
      { id: 'ongoing', cert: 'NETP', status: 'in-progress', startedAt: 3 },
      { id: 'other', cert: 'GRID', status: 'completed', score: 96, startedAt: 4 },
    ].map((entry) => ({ ...entry, deadline: 1000, qids: [], answers: {}, order: {} })) as typeof data.quiz.mocks;
    data.exams = [
      { id: 'aligned', examId: 'PXC-NETP', status: 'completed', score: 84, passed: true, startedAt: 2, deadline: 1000, sections: [] },
      { id: 'generic', examId: 'PXN-001', status: 'completed', score: 99, passed: true, startedAt: 4, deadline: 1000, sections: [] },
    ];
    const report = studyReadiness('NETP', data, 100);
    expect(report.mocks.map((mock) => mock.id)).toEqual(['two', 'one']);
    expect(report.practical?.id).toBe('aligned');
    expect(report.labDone).toBe(0);
    expect(report.hasQuestionEvidence).toBe(false);
  });
});

describe('Command practice', () => {
  it('checks the exact address and prefix through the simulated terminal', () => {
    const task = commandPractice('IP address', 42);
    const subnet = task.prompt.match(/(10\.20\.\d+\.)(\d+)\/27/)!;
    const address = subnet[1] + (Number(subnet[2]) + 3);
    expect(task.check(task.topo)).toBe(false);
    expect(task.check(runOn(cloneTopo(task.topo), 'device', [`sudo ip addr add ${address}/24 dev eth0`]))).toBe(false);
    expect(task.check(runOn(cloneTopo(task.topo), 'device', [`sudo ip addr add ${address}/27 dev eth0`]))).toBe(true);
  });

  it('accepts equivalent file permission commands', () => {
    const task = commandPractice('File permissions', 42);
    const path = task.prompt.match(/\/home\/student\/report-\d+\.txt/)![0];
    expect(task.check(task.topo)).toBe(false);
    for (const mode of ['600', 'go-rwx']) {
      expect(task.check(runOn(cloneTopo(task.topo), 'device', [`chmod ${mode} ${path}`]))).toBe(true);
    }
  });

  it('validates the destination and next hop in the router configuration', () => {
    const task = commandPractice('Static route', 42);
    const destination = task.prompt.match(/(172\.18\.\d+\.0)\/24 via (192\.0\.2\.\d+)/)!;
    expect(task.check(task.topo)).toBe(false);
    expect(task.check(ios(cloneTopo(task.topo), 'device', [`ip route ${destination[1]} 255.255.255.0 192.0.2.250`]))).toBe(false);
    expect(task.check(ios(cloneTopo(task.topo), 'device', [`ip route ${destination[1]} 255.255.255.0 ${destination[2]}`]))).toBe(true);
  });
});

it('exports completed simulator evidence and labels external work as self-reported', () => {
  const data = emptyData();
  data.attempts = [attempt('NET-024', 'success', 100), attempt('NET-025', 'failed', 90)];
  data.labs['NET-024'] = { labId: 'NET-024', reviewStage: 0, notes: '', external: [{ at: 300, date: '2026-11-26', note: 'Home lab' }] };
  expect(portfolioProjects(data).map((item) => item.lab.id)).toEqual(['NET-024']);
  const report = skillsReport(data);
  expect(report).toContain('**Simulated training**');
  expect(report).toContain('**Self-reported external lab experience**');
  expect(report).toContain('> 2026-11-26 · Home lab');
  expect(report).not.toContain('NET-025');
});
