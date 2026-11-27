// Question bank store actions (Phase 13): record practice answers, run timed mock exams.
import type { CertId } from '../labs/types';
import { uid, type AppData, type MockSitting } from '../core/model';
import { BANK, QUESTION_BY_ID } from '../data/questions';
import { buildMock, gradeMock, isCorrect, MOCK } from '../core/quiz';
import { flush, getData, update } from './store';

const quizOf = (d: AppData) => d.quiz ?? { answers: [], mocks: [] };

/** Record one practice answer (option indexes into the question's own option list). Returns whether it was right. */
export function answerPractice(qid: string, chosen: number[], now = Date.now()): boolean {
  const q = QUESTION_BY_ID[qid];
  if (!q) throw new Error(`unknown question ${qid}`);
  const correct = isCorrect(q, chosen);
  update((d) => ({ ...d, quiz: { ...quizOf(d), answers: [...quizOf(d).answers, { qid, at: now, correct, mode: 'practice' }] } }));
  return correct;
}

export function startMock(cert: CertId, rnd: () => number = Math.random, now = Date.now()): MockSitting {
  const { qids, order } = buildMock(BANK, quizOf(getData()).answers, cert, rnd);
  const m: MockSitting = { id: uid('mock'), cert, startedAt: now, deadline: now + MOCK[cert].minutes * 60000, qids, answers: {}, order, status: 'in-progress' };
  update((d) => {
    const qz = quizOf(d);
    const mocks = qz.mocks.map((x) => (x.cert === cert && x.status === 'in-progress' ? { ...x, status: 'abandoned' as const, endedAt: now } : x));
    return { ...d, quiz: { ...qz, mocks: [...mocks, m] } };
  });
  return m;
}

const setMock = (id: string, fn: (m: MockSitting) => MockSitting) =>
  update((d) => ({ ...d, quiz: { ...quizOf(d), mocks: quizOf(d).mocks.map((m) => (m.id === id ? fn(m) : m)) } }));

/** Store the answer to one mock question (indexes in the SHOWN option order). Ignored after the deadline. */
export function answerMock(id: string, qid: string, shown: number[], now = Date.now()) {
  const m = quizOf(getData()).mocks.find((x) => x.id === id);
  if (!m || m.status !== 'in-progress') return;
  if (now > m.deadline) return void finishMock(id, now);
  setMock(id, (x) => ({ ...x, answers: { ...x.answers, [qid]: shown } }));
}

/** Grade and close a sitting; answered questions also count towards objective statistics (mode 'mock'). */
export function finishMock(id: string, now = Date.now()) {
  const m = quizOf(getData()).mocks.find((x) => x.id === id);
  if (!m || m.status !== 'in-progress') return;
  const status = now > m.deadline ? 'expired' : 'completed';
  const r = gradeMock(BANK, m);
  const recorded = m.qids
    .filter((q) => m.answers[q]?.length)
    .map((q) => ({ qid: q, at: Math.min(now, m.deadline), correct: isCorrect(QUESTION_BY_ID[q], m.answers[q].map((k) => m.order[q]?.[k] ?? k)), mode: 'mock' as const }));
  update((d) => {
    const qz = quizOf(d);
    return { ...d, quiz: { answers: [...qz.answers, ...recorded], mocks: qz.mocks.map((x) => (x.id === id ? { ...x, status, endedAt: Math.min(now, x.deadline), score: r.score } : x)) } };
  });
  return flush();
}

export function abandonMock(id: string, now = Date.now()) {
  setMock(id, (x) => (x.status === 'in-progress' ? { ...x, status: 'abandoned', endedAt: now } : x));
}

/** Close sittings whose deadline passed while the app was closed. */
export function settleMocks(now = Date.now()) {
  for (const m of quizOf(getData()).mocks) if (m.status === 'in-progress' && now > m.deadline) finishMock(m.id, now);
}
