import { beforeEach, describe, expect, it } from 'vitest';
import { BANK, QUESTION_BY_ID } from '../src/data/questions';
import { CERT_MAPS } from '../src/data/objectives';
import { buildMock, certReadiness, gradeMock, isCorrect, MOCK, mockPlan, parseQuestions, pickPractice, readiness } from '../src/core/quiz';
import { emptyData, type QuizAnswer } from '../src/core/model';
import { exportJson, parseBackup } from '../src/store/db';
import { getData, update } from '../src/store/store';
import { abandonMock, answerMock, answerPractice, finishMock, settleMocks, startMock } from '../src/store/quiz';
import type { CertId } from '../src/labs/types';

const seeded = (s: number) => () => ((s = (s * 1103515245 + 12345) % 2 ** 31) / 2 ** 31);
const CERTS = CERT_MAPS.map((m) => m.cert) as CertId[];

describe('question bank integrity', () => {
  it('has unique ids and well-formed questions', () => {
    expect(new Set(BANK.map((q) => q.id)).size).toBe(BANK.length);
    expect(BANK.length).toBeGreaterThanOrEqual(300);
    for (const q of BANK) {
      expect(q.stem.length, q.id).toBeGreaterThan(15);
      expect(q.options.length, q.id).toBeGreaterThanOrEqual(3);
      const right = q.options.filter((o) => o.correct).length;
      expect(right, q.id).toBeGreaterThanOrEqual(1);
      expect(q.multi, q.id).toBe(right > 1);
      if (q.multi) expect(q.stem, q.id).toMatch(/Choose (TWO|THREE)/);
      for (const o of q.options) expect(o.why.length, `${q.id} ${o.text}`).toBeGreaterThan(2);
      expect(new Set(q.options.map((o) => o.text)).size, q.id).toBe(q.options.length);
      expect(q.domain, q.id).not.toBe('?');
    }
  });

  it('covers every objective of every certification with at least 3 questions', () => {
    for (const m of CERT_MAPS) {
      for (const d of m.domains.filter((x) => !x.foundation)) {
        for (const o of d.objectives) expect(BANK.filter((q) => q.cert === m.cert && q.obj === o.id).length, `${m.cert} ${o.id}`).toBeGreaterThanOrEqual(3);
      }
    }
  });

  it('has enough questions per domain for a mock exam', () => {
    for (const c of CERTS) {
      const plan = mockPlan(c, MOCK[c].count);
      expect(Object.values(plan).reduce((a, b) => a + b, 0)).toBe(MOCK[c].count);
      for (const [dom, n] of Object.entries(plan)) expect(BANK.filter((q) => q.cert === c && q.domain === dom).length, `${c} ${dom}`).toBeGreaterThanOrEqual(n);
    }
  });

  it('follows the official domain weights for CompTIA mocks', () => {
    expect(mockPlan('NETP', 40)).toEqual({ '1.0': 9, '2.0': 8, '3.0': 8, '4.0': 6, '5.0': 9 });
    const s = mockPlan('SECP', 100);
    expect(s['4.0']).toBe(28);
    expect(s['1.0']).toBe(12);
  });
});

describe('question engine', () => {
  it('parses the DSL and rejects malformed blocks', () => {
    const qs = parseQuestions('@ NETP 1.1 1\n? Which layer?\n+ Network :: L3\n- Data link :: L2\n\n@ NETP 1.1 2\n? Pick two (Choose TWO.)\n+ a :: y\n+ b :: y\n- c :: n');
    expect(qs.map((q) => q.id)).toEqual(['NETP-1.1-1', 'NETP-1.1-2']);
    expect(qs[0].domain).toBe('1.0');
    expect(qs[1].multi).toBe(true);
    expect(() => parseQuestions('NETP 1.1\n? x')).toThrow();
    expect(() => parseQuestions('@ NETP 1.1 1\n? x\n+ a :: b\nstray')).toThrow();
  });

  it('grades single and multi answers exactly', () => {
    const multi = BANK.find((q) => q.multi)!;
    const right = multi.options.map((o, i) => (o.correct ? i : -1)).filter((i) => i >= 0);
    expect(isCorrect(multi, right)).toBe(true);
    expect(isCorrect(multi, right.slice(0, 1))).toBe(false);
    expect(isCorrect(multi, [...right, multi.options.findIndex((o) => !o.correct)])).toBe(false);
  });

  it('practice prefers unseen questions and can review missed ones only', () => {
    const net = BANK.filter((q) => q.cert === 'NETP');
    const answers: QuizAnswer[] = net.slice(0, 60).map((q, i) => ({ qid: q.id, at: i + 1, correct: i % 3 !== 0, mode: 'practice' }));
    const set = pickPractice(BANK, answers, { cert: 'NETP' }, 10, seeded(4));
    expect(set).toHaveLength(10);
    expect(new Set(set.map((q) => q.id)).size).toBe(10);
    expect(set.every((q) => !answers.some((a) => a.qid === q.id))).toBe(true);
    const missed = pickPractice(BANK, answers, { cert: 'NETP', missedOnly: true }, 50);
    expect(missed.length).toBe(20);
    expect(missed.every((q) => answers.find((a) => a.qid === q.id)!.correct === false)).toBe(true);
    // a later correct answer removes a question from the missed list
    const fixed = [...answers, { qid: missed[0].id, at: 999, correct: true, mode: 'practice' as const }];
    expect(pickPractice(BANK, fixed, { cert: 'NETP', missedOnly: true }, 50).some((q) => q.id === missed[0].id)).toBe(false);
    const d = pickPractice(BANK, [], { cert: 'GICSP', domain: 'G4', obj: 'G4.4' }, 10);
    expect(d.length).toBeGreaterThanOrEqual(3);
    expect(d.every((q) => q.obj === 'G4.4')).toBe(true);
  });

  it('mock grading maps shown option positions back through the shuffle', () => {
    for (const c of CERTS) {
      const { qids, order } = buildMock(BANK, [], c, seeded(7));
      expect(qids).toHaveLength(MOCK[c].count);
      expect(new Set(qids).size).toBe(qids.length);
      const answers: Record<string, number[]> = {};
      qids.forEach((id, i) => {
        const q = QUESTION_BY_ID[id];
        const shownRight = order[id].map((orig, shown) => (q.options[orig].correct ? shown : -1)).filter((x) => x >= 0);
        // answer the first half correctly (in shown positions), the rest with the first wrong option
        answers[id] = i < qids.length / 2 ? shownRight : [order[id].findIndex((orig) => !q.options[orig].correct)];
      });
      const r = gradeMock(BANK, { id: 'm', cert: c, startedAt: 0, deadline: 1, qids, order, answers, status: 'completed' });
      expect(r.correct).toBe(Math.ceil(qids.length / 2));
      expect(r.byDomain.reduce((a, d) => a + d.total, 0)).toBe(qids.length);
      expect(r.passedTarget).toBe(false);
    }
  });

  it('readiness combines questions and labs and needs evidence', () => {
    const d = emptyData();
    const none = readiness('NETP', BANK, d, () => 'not-started');
    expect(none.every((r) => r.readiness === null)).toBe(true);
    expect(certReadiness('NETP', none)).toBe(0);
    const qs = BANK.filter((q) => q.cert === 'NETP' && q.obj === '1.4');
    d.quiz.answers = qs.map((q, i) => ({ qid: q.id, at: i, correct: true, mode: 'practice' }));
    const obj = readiness('NETP', BANK, d, () => 'not-started').find((r) => r.obj === '1.4')!;
    expect(obj.labsTotal).toBeGreaterThan(0);
    expect(obj.readiness).toBe(60); // all questions right, no labs done
    const all = readiness('NETP', BANK, d, () => 'completed').find((r) => r.obj === '1.4')!;
    expect(all.readiness).toBe(100);
    const labsOnly = readiness('NETP', BANK, emptyData(), () => 'completed').find((r) => r.obj === '1.4')!;
    expect(labsOnly.readiness).toBe(50);
    const wireless = readiness('NETP', BANK, emptyData(), (lab) => lab === 'NET-024' ? 'completed' : 'not-started')
      .find((r) => r.obj === '2.3')!;
    expect(wireless.labsTotal).toBe(1);
    expect(wireless.readiness).toBe(50);
  });
});

describe('question bank store', () => {
  beforeEach(() => update(() => emptyData()));

  it('records practice answers', () => {
    const q = BANK[0];
    const right = q.options.map((o, i) => (o.correct ? i : -1)).filter((i) => i >= 0);
    expect(answerPractice(q.id, right, 10)).toBe(true);
    expect(answerPractice(q.id, [q.options.findIndex((o) => !o.correct)], 20)).toBe(false);
    expect(getData().quiz.answers.map((a) => a.correct)).toEqual([true, false]);
  });

  it('runs a timed mock: answers, finish, expiry, abandon, and survives a backup round trip', () => {
    const m = startMock('GRID', seeded(3), 1000);
    expect(m.deadline).toBe(1000 + MOCK.GRID.minutes * 60000);
    const qid = m.qids[0];
    const q = QUESTION_BY_ID[qid];
    const shown = m.order[qid].map((orig, i) => (q.options[orig].correct ? i : -1)).filter((x) => x >= 0);
    answerMock(m.id, qid, shown, 2000);
    finishMock(m.id, 3000);
    const done = getData().quiz.mocks.find((x) => x.id === m.id)!;
    expect(done.status).toBe('completed');
    expect(done.score).toBe(Math.round(100 / m.qids.length));
    expect(getData().quiz.answers).toEqual([{ qid, at: 3000, correct: true, mode: 'mock' }]);
    // answers after the deadline are refused and the sitting expires
    const m2 = startMock('GRID', seeded(5), 10_000);
    answerMock(m2.id, m2.qids[0], [0], m2.deadline + 1);
    const exp = getData().quiz.mocks.find((x) => x.id === m2.id)!;
    expect(exp.status).toBe('expired');
    expect(exp.answers).toEqual({});
    // starting a new sitting abandons an open one of the same cert
    const m3 = startMock('NETP', seeded(6), 20_000);
    const m4 = startMock('NETP', seeded(8), 21_000);
    expect(getData().quiz.mocks.find((x) => x.id === m3.id)!.status).toBe('abandoned');
    settleMocks(m4.deadline + 5);
    expect(getData().quiz.mocks.find((x) => x.id === m4.id)!.status).toBe('expired');
    const m5 = startMock('SECP', seeded(9), 30_000);
    abandonMock(m5.id, 30_500);
    expect(getData().quiz.mocks.find((x) => x.id === m5.id)!.status).toBe('abandoned');
    const restored = parseBackup(exportJson(getData()));
    expect(restored.quiz).toEqual(getData().quiz);
    // old backups without quiz data still load
    const old = JSON.parse(exportJson(getData()));
    delete old.data.quiz;
    expect(parseBackup(JSON.stringify(old)).quiz).toEqual({ answers: [], mocks: [] });
  });
});
