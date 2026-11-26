// Question bank (Phase 13): exam-style scenario questions mapped to certification objectives, practice
// selection (weakest / unseen objectives first), timed mock exams weighted by the official domain weights, and a
// readiness estimate per objective that combines question accuracy with lab completion.
//
// Honesty rules: questions are original practice items written for this academy, not real exam questions.
// Scores and readiness describe performance in this app only; they do not predict an exam result.

import type { CertId } from '../labs/types';
import type { AppData, MockSitting, QuizAnswer } from './model';
import { CERT_MAPS, certMap } from '../data/objectives';

export interface QOption {
  text: string;
  correct: boolean;
  why: string;
}
export interface Question {
  id: string;
  cert: CertId;
  obj: string; // objective id from the objective map (e.g. "5.3", "G4.4")
  domain: string; // domain id (e.g. "5.0", "G4")
  diff: 1 | 2 | 3;
  stem: string;
  options: QOption[];
  multi: boolean; // more than one correct option ("choose TWO")
}

/**
 * Compact source format, one block per question, blocks separated by blank lines:
 *   @ CERT OBJ DIFF
 *   ? scenario text (may continue on following lines)
 *   + correct option :: why it is right
 *   - wrong option :: why it is wrong
 */
export function parseQuestions(src: string): Question[] {
  const out: Question[] = [];
  const counter: Record<string, number> = {};
  for (const block of src.split(/\n\s*\n/).map((b) => b.trim()).filter(Boolean)) {
    const lines = block.split('\n').map((l) => l.trim());
    const head = lines[0].match(/^@\s+(\w+)\s+([\w.]+)\s+([123])$/);
    if (!head) throw new Error(`question header expected: "${lines[0]}"`);
    const [, cert, obj, diff] = head;
    const stem: string[] = [];
    const options: QOption[] = [];
    for (const l of lines.slice(1)) {
      const m = l.match(/^([+-])\s+(.*?)\s+::\s+(.*)$/);
      if (m) options.push({ text: m[2], correct: m[1] === '+', why: m[3] });
      else if (l.startsWith('?')) stem.push(l.slice(1).trim());
      else if (!options.length) stem.push(l);
      else throw new Error(`bad option line in ${cert} ${obj}: "${l}"`);
    }
    const key = `${cert}-${obj}`;
    counter[key] = (counter[key] ?? 0) + 1;
    const map = CERT_MAPS.find((m) => m.cert === cert);
    const domain = map?.domains.find((d) => d.objectives.some((o) => o.id === obj))?.id ?? '?';
    out.push({ id: `${key}-${counter[key]}`, cert: cert as CertId, obj, domain, diff: Number(diff) as 1 | 2 | 3, stem: stem.join(' '), options, multi: options.filter((o) => o.correct).length > 1 });
  }
  return out;
}

/** Is a set of chosen option indexes (indexes into q.options) exactly right? */
export const isCorrect = (q: Question, chosen: number[]) => {
  const want = q.options.map((o, i) => (o.correct ? i : -1)).filter((i) => i >= 0);
  return chosen.length === want.length && want.every((i) => chosen.includes(i));
};

// ---------------------------------------------------------------- statistics
export interface ObjStat {
  answered: number;
  recentAcc: number | null; // accuracy over the last 5 answers in this objective
}
export function objectiveStats(bank: Question[], answers: QuizAnswer[]): Map<string, ObjStat> {
  const byQ = new Map(bank.map((q) => [q.id, q]));
  const per = new Map<string, boolean[]>();
  for (const a of [...answers].sort((x, y) => x.at - y.at)) {
    const q = byQ.get(a.qid);
    if (!q) continue;
    const k = `${q.cert}|${q.obj}`;
    (per.get(k) ?? per.set(k, []).get(k)!).push(a.correct);
  }
  const out = new Map<string, ObjStat>();
  for (const [k, list] of per) {
    const last = list.slice(-5);
    out.set(k, { answered: list.length, recentAcc: last.filter(Boolean).length / last.length });
  }
  return out;
}

/** Practice selection: unseen and weak objectives first, never the same question twice in a set. */
export function pickPractice(bank: Question[], answers: QuizAnswer[], filter: { cert: CertId; domain?: string; obj?: string; missedOnly?: boolean }, n: number, rnd: () => number = Math.random): Question[] {
  let pool = bank.filter((q) => q.cert === filter.cert && (!filter.domain || q.domain === filter.domain) && (!filter.obj || q.obj === filter.obj));
  const lastByQ = new Map<string, QuizAnswer>();
  for (const a of answers) if (!lastByQ.has(a.qid) || lastByQ.get(a.qid)!.at < a.at) lastByQ.set(a.qid, a);
  if (filter.missedOnly) pool = pool.filter((q) => lastByQ.get(q.id)?.correct === false);
  const stats = objectiveStats(bank, answers);
  const score = (q: Question) => {
    const st = stats.get(`${q.cert}|${q.obj}`);
    const seen = lastByQ.get(q.id);
    // lower = asked sooner: unseen questions, objectives never practised, then weak objectives
    return (seen ? 1 : 0) + (st ? st.recentAcc ?? 0 : -0.5) + (seen && !seen.correct ? -0.6 : 0) + rnd() * 0.35;
  };
  return pool.map((q) => ({ q, s: score(q) })).sort((a, b) => a.s - b.s).slice(0, n).map((x) => x.q);
}

// ---------------------------------------------------------------- mock exams
export const MOCK: Record<CertId, { count: number; minutes: number; target: number; real: string }> = {
  NETP: { count: 40, minutes: 45, target: 80, real: 'N10-009: max. 90 questions, 90 minutes, pass 720 on 100–900' },
  SECP: { count: 40, minutes: 40, target: 80, real: 'SY0-701: max. 90 questions, 90 minutes, pass 750 on 100–900' },
  CYSA: { count: 30, minutes: 40, target: 80, real: 'CS0-004: check comptia.org for the current length (CS0-003 was max. 85 questions, 165 minutes, pass 750 on 100–900)' },
  GICSP: { count: 30, minutes: 45, target: 80, real: 'GIAC GICSP: proctored, open book (printed), time-limited – check giac.org for current length and passing score' },
  GRID: { count: 25, minutes: 40, target: 80, real: 'GIAC GRID: proctored, open book (printed), time-limited – check giac.org for current length and passing score' },
};

/** Questions per domain for a mock: official domain weights (largest remainder), equal for academy topic areas. */
export function mockPlan(cert: CertId, count: number): Record<string, number> {
  const doms = certMap(cert).domains.filter((d) => !d.foundation);
  const w = doms.map((d) => d.weight ?? 100 / doms.length);
  const tot = w.reduce((a, b) => a + b, 0);
  const raw = w.map((x) => (x / tot) * count);
  const base = raw.map(Math.floor);
  let left = count - base.reduce((a, b) => a + b, 0);
  const order = raw.map((r, i) => ({ i, f: r - Math.floor(r) })).sort((a, b) => b.f - a.f);
  for (const { i } of order) if (left-- > 0) base[i]++;
  return Object.fromEntries(doms.map((d, i) => [d.id, base[i]]));
}

export function buildMock(bank: Question[], answers: QuizAnswer[], cert: CertId, rnd: () => number = Math.random): { qids: string[]; order: Record<string, number[]> } {
  const plan = mockPlan(cert, MOCK[cert].count);
  const qids: string[] = [];
  for (const [dom, n] of Object.entries(plan)) {
    const pool = bank.filter((q) => q.cert === cert && q.domain === dom);
    const seen = new Set(answers.filter((a) => a.mode === 'mock').map((a) => a.qid));
    const pick = [...pool].map((q) => ({ q, s: (seen.has(q.id) ? 1 : 0) + rnd() })).sort((a, b) => a.s - b.s).slice(0, n);
    qids.push(...pick.map((x) => x.q.id));
  }
  // shuffle questions and options
  const shuffled = qids.map((id) => ({ id, s: rnd() })).sort((a, b) => a.s - b.s).map((x) => x.id);
  const order: Record<string, number[]> = {};
  for (const id of shuffled) {
    const q = bank.find((x) => x.id === id)!;
    order[id] = q.options.map((_, i) => ({ i, s: rnd() })).sort((a, b) => a.s - b.s).map((x) => x.i);
  }
  return { qids: shuffled, order };
}

export interface MockResult {
  score: number;
  correct: number;
  total: number;
  byDomain: { domain: string; title: string; correct: number; total: number }[];
  weakObjectives: { obj: string; title: string }[];
  passedTarget: boolean;
}
/** Grade a sitting. `answers` hold indexes in the SHOWN order; they are mapped back through `order`. */
export function gradeMock(bank: Question[], m: MockSitting): MockResult {
  const map = certMap(m.cert as CertId);
  const res = new Map<string, { c: number; t: number }>();
  const objMiss = new Map<string, number>();
  let correct = 0;
  for (const id of m.qids) {
    const q = bank.find((x) => x.id === id);
    if (!q) continue;
    const shown = m.answers[id] ?? [];
    const ok = isCorrect(q, shown.map((k) => m.order[id]?.[k] ?? k));
    if (ok) correct++;
    else objMiss.set(q.obj, (objMiss.get(q.obj) ?? 0) + 1);
    const r = res.get(q.domain) ?? { c: 0, t: 0 };
    r.t++;
    if (ok) r.c++;
    res.set(q.domain, r);
  }
  const total = m.qids.length;
  const score = total ? Math.round((correct / total) * 100) : 0;
  return {
    score,
    correct,
    total,
    byDomain: map.domains.filter((d) => res.has(d.id)).map((d) => ({ domain: d.id, title: d.title, correct: res.get(d.id)!.c, total: res.get(d.id)!.t })),
    weakObjectives: [...objMiss.keys()].sort((a, b) => a.localeCompare(b, undefined, { numeric: true })).map((o) => ({ obj: o, title: map.domains.flatMap((d) => d.objectives).find((x) => x.id === o)?.title ?? o })),
    passedTarget: score >= MOCK[m.cert as CertId].target,
  };
}

// ---------------------------------------------------------------- readiness
export interface ObjReadiness {
  obj: string;
  title: string;
  domain: string;
  questions: ObjStat | undefined;
  labsDone: number;
  labsTotal: number;
  /** 0–100, or null when there is not enough evidence yet (fewer than 2 answers and no labs done) */
  readiness: number | null;
}
const DONE = ['completed', 'independent', 'mastered'];
export function readiness(cert: CertId, bank: Question[], data: AppData, labStatus: (id: string) => string): ObjReadiness[] {
  const stats = objectiveStats(bank, data.quiz?.answers ?? []);
  const out: ObjReadiness[] = [];
  for (const d of certMap(cert).domains.filter((x) => !x.foundation)) {
    for (const o of d.objectives) {
      const q = stats.get(`${cert}|${o.id}`);
      const labsDone = o.labs.filter((id) => DONE.includes(labStatus(id))).length;
      const qPart = q && q.answered >= 2 ? q.recentAcc! : null;
      const lPart = o.labs.length ? labsDone / o.labs.length : null;
      let r: number | null;
      if (qPart === null && (lPart === null || labsDone === 0)) r = null;
      else if (qPart === null) r = lPart! * 50; // labs alone show practical skill, not exam readiness
      else if (lPart === null) r = qPart * 100; // objective without labs: theory only
      else r = qPart * 60 + lPart * 40;
      out.push({ obj: o.id, title: o.title, domain: d.id, questions: q, labsDone, labsTotal: o.labs.length, readiness: r === null ? null : Math.round(r) });
    }
  }
  return out;
}
/** Domain-weighted readiness for a whole certification (objectives without evidence count as 0). */
export function certReadiness(cert: CertId, rows: ObjReadiness[]): number {
  const doms = certMap(cert).domains.filter((d) => !d.foundation);
  let sum = 0;
  let wsum = 0;
  for (const d of doms) {
    const r = rows.filter((x) => x.domain === d.id);
    if (!r.length) continue;
    const avg = r.reduce((a, x) => a + (x.readiness ?? 0), 0) / r.length;
    const w = d.weight ?? 1;
    sum += avg * w;
    wsum += w;
  }
  return wsum ? Math.round(sum / wsum) : 0;
}
