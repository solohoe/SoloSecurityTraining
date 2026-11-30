import { describe, expect, it } from 'vitest';
import { handoffAttempt, handoffData } from '../src/core/handoff';
import { emptyData, type Attempt } from '../src/core/model';
import { networkReview } from '../src/core/reviewCoach';
import { startTimer } from '../src/core/timer';
import { unseenTroubleshooting } from '../src/core/troubleshooting';
import { BANK } from '../src/data/questions';
import { checkRepair } from '../src/engine/faults';
import { createRng } from '../src/engine/rng';
import { FUNCTIONAL } from '../src/labs';
import { parseBackup, exportJson } from '../src/store/db';

const lab = FUNCTIONAL['NET-024'];

function attempt(id: string, at: number, mode: 'exam' | 'countdown' = 'countdown'): Attempt {
  return {
    id, labId: 'NET-024', status: 'in-progress', seed: lab.canonicalSeed, startedAt: at,
    timer: startTimer(mode, at, 60000), topo: lab.generate(lab.canonicalSeed, 'practice').topology,
    validations: [], commands: [], configChanges: [], events: [], objectivesPassed: [], answers: {},
  } as unknown as Attempt;
}

describe('Network+ review evidence', () => {
  it('prioritises repeat misses, suggests the mapped lab and compares recent answers', () => {
    const data = emptyData();
    const question = BANK.find((item) => item.cert === 'NETP' && item.obj === '2.3')!;
    data.quiz.answers = Array.from({ length: 10 }, (_, at) => ({ qid: question.id, at, correct: at >= 7, mode: 'practice' }));
    const result = networkReview(data)!;
    expect(result.objective.id).toBe('2.3');
    expect(result.lab?.id).toBe('NET-024');
    expect(result.deck).toBe('Wireless');
    expect([result.prior, result.current]).toEqual([0, 60]);
  });

  it('reads the latest real validation checks and can show a selected objective', () => {
    const data = emptyData();
    const first = attempt('a', 1);
    const latest = attempt('b', 2);
    first.validations.push({ at: 3, passed: 1, total: 4, failed: ['radio', 'association', 'isolation'] });
    latest.validations.push({ at: 4, passed: 3, total: 4, failed: ['association'] });
    data.attempts = [first, latest];
    expect(networkReview(data)?.lab).toMatchObject({ id: 'NET-024', latest: { passed: 3 }, previous: { passed: 1 } });
    expect(networkReview(data, '1.3')?.deck).toBe('Cloud Concepts');
  });

  it('expands the Network+ bank without moving existing objective IDs', () => {
    expect(BANK.filter((item) => item.cert === 'NETP')).toHaveLength(114);
    expect(BANK.find((item) => item.id === 'NETP-5.1-5')?.stem).toContain('NEXT step');
    expect(BANK.find((item) => item.id === 'NETP-2.3-4')?.stem).toContain('site survey');
    expect(BANK.find((item) => item.id === 'NETP-5.5-3')?.stem).toContain('TLS handshake');
  });
});

it('starts a broken drill with reproducible evidence and a restorable working baseline', () => {
  const built = FUNCTIONAL['NET-006'].generate(21, 'practice');
  const working = built.solve(built.topology).topo;
  const first = unseenTroubleshooting(working, createRng(42));
  expect(first).not.toHaveProperty('error');
  if ('error' in first) throw new Error(first.error);
  expect(first.evidence.length).toBeGreaterThan(0);
  expect(checkRepair(first.topo, first.baseline).fixed).toBe(false);
  expect(checkRepair(working, first.baseline).fixed).toBe(true);
  expect(unseenTroubleshooting(working, createRng(42))).toEqual(first);
});

describe('Device handoff', () => {
  it('round-trips the current lab and pauses its practice timer in the exported copy only', () => {
    const data = emptyData();
    data.attempts = [attempt('older', 500), attempt('active', 1000)];
    const snapshot = parseBackup(exportJson(handoffData(data, 1200)));
    const active = handoffAttempt(snapshot)!;
    expect(active.id).toBe('active');
    expect(active.topo).toEqual(data.attempts[1].topo);
    expect(active.timer).toMatchObject({ running: false, activeMs: 200 });
    expect(data.attempts[1].timer.running).toBe(true);
  });

  it('preserves the running exam clock', () => {
    const data = emptyData();
    data.attempts = [attempt('exam', 1000, 'exam')];
    expect(handoffData(data, 1200)).toBe(data);
  });
});
