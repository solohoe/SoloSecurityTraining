import { FUNCTIONAL, labById } from '../labs';
import { examById } from '../labs/exams';
import { objectivesForLab } from '../data/objectives';
import { uid, type AppData, type ExamSession } from '../core/model';
import { abandonAttempt, getData, startAttempt, update } from './store';

const rnd = (n: number) => Math.floor(Math.random() * n);

/** Build a new exam sitting: one random lab and seed per area. Total time = sum of the sections' exam limits. */
export function planExam(examId: string, pick: (n: number) => number = rnd): Omit<ExamSession, 'id' | 'startedAt' | 'deadline' | 'status'> & { minutes: number } {
  const def = examById(examId)!;
  // Pools can overlap (a lab may practise objectives in two domains): avoid drawing the same lab twice
  // in one sitting whenever the section's pool has an alternative.
  const used = new Set<string>();
  const sections = def.sections.map((s) => {
    const fresh = s.pool.filter((id) => !used.has(id));
    const pool = fresh.length ? fresh : s.pool;
    const labId = pool[pick(pool.length)];
    used.add(labId);
    return { area: s.area, labId, seed: 1 + pick(2 ** 31 - 2) };
  });
  const minutes = sections.reduce((m, s) => m + FUNCTIONAL[s.labId].generate(s.seed, 'exam').examMinutes, 0);
  return { examId, sections, minutes };
}

export function startExam(examId: string): ExamSession {
  const p = planExam(examId);
  const now = Date.now();
  const s: ExamSession = { id: uid('exam'), examId, startedAt: now, deadline: now + p.minutes * 60000, status: 'in-progress', sections: p.sections };
  update((d) => ({ ...d, exams: [...d.exams.map((e) => (e.examId === examId && e.status === 'in-progress' ? { ...e, status: 'abandoned' as const, endedAt: now } : e)), s] }));
  return s;
}

/** Start (or resume) a section's lab attempt in exam mode with the section's fixed seed. */
export function openSection(sessionId: string, idx: number): string {
  const d = getData();
  const s = d.exams.find((e) => e.id === sessionId)!;
  const sec = s.sections[idx];
  const existing = sec.attemptId && d.attempts.find((a) => a.id === sec.attemptId);
  if (existing) return existing.labId;
  const a = startAttempt(sec.labId, { mode: 'exam', timerMode: 'exam', randomized: false, seed: sec.seed });
  update((dd) => ({ ...dd, exams: dd.exams.map((e) => (e.id === sessionId ? { ...e, sections: e.sections.map((x, i) => (i === idx ? { ...x, attemptId: a.id } : x)) } : e)) }));
  return sec.labId;
}

export interface SectionResult {
  area: string;
  labId: string;
  title: string;
  state: 'not started' | 'in progress' | 'done';
  score: number;
  failed: string[];
}

export function examResults(d: AppData, s: ExamSession, now = Date.now()) {
  const def = examById(s.examId)!;
  const sections: SectionResult[] = s.sections.map((sec) => {
    const a = sec.attemptId ? d.attempts.find((x) => x.id === sec.attemptId) : undefined;
    const done = !!a && a.status !== 'in-progress';
    const lastVal = a?.validations.at(-1);
    return { area: sec.area, labId: sec.labId, title: labById(sec.labId)?.title ?? sec.labId, state: !a ? 'not started' : done ? 'done' : 'in progress', score: done ? a!.score ?? 0 : 0, failed: done && lastVal ? lastVal.failed : [] };
  });
  const allDone = sections.every((x) => x.state === 'done');
  const expired = now > s.deadline;
  // Weighted by the exam definition's section weights (official domain %), matched by area name; default equal.
  const w = sections.map((x) => def.sections.find((d) => d.area === x.area)?.weight ?? 1);
  const score = Math.round(sections.reduce((m, x, i) => m + x.score * w[i], 0) / w.reduce((a, b) => a + b, 0));
  const passed = score >= def.passPct && sections.every((x) => x.score >= def.minSectionPct);
  const recommend = sections.filter((x) => x.score < def.passPct).flatMap((x) => [x.labId, ...(labById(x.labId)?.prereqs ?? [])]);
  // Objectives to review: those practised by sections that scored under the pass mark (cert exams: that cert only).
  const seen = new Set<string>();
  const reviewObjectives = sections
    .filter((x) => x.state === 'done' && x.score < def.passPct)
    .flatMap((x) => objectivesForLab(x.labId).filter((ob) => !def.cert || ob.cert === def.cert))
    .filter((ob) => { const k = ob.cert + ob.id; if (seen.has(k)) return false; seen.add(k); return true; });
  return { def, sections, allDone, expired, score, passed, recommend: [...new Set(recommend)], reviewObjectives };
}

/** Close the sitting when every section is finished or the overall time is up (unfinished sections score 0). */
export function settleExams(now = Date.now()) {
  const d = getData();
  const open = d.exams.filter((e) => e.status === 'in-progress');
  for (const s of open) {
    const r = examResults(d, s, now);
    if (!r.allDone && !r.expired) continue;
    if (r.expired) for (const sec of s.sections) if (sec.attemptId && d.attempts.find((a) => a.id === sec.attemptId)?.status === 'in-progress') abandonAttempt(sec.attemptId);
    const fin = examResults(getData(), s, now);
    update((dd) => ({ ...dd, exams: dd.exams.map((e) => (e.id === s.id ? { ...e, status: r.allDone ? 'completed' : 'expired', endedAt: now, score: fin.score, passed: fin.passed } : e)) }));
  }
}

export function abandonExam(id: string) {
  const d = getData();
  const s = d.exams.find((e) => e.id === id);
  if (!s) return;
  for (const sec of s.sections) if (sec.attemptId && d.attempts.find((a) => a.id === sec.attemptId)?.status === 'in-progress') abandonAttempt(sec.attemptId);
  const r = examResults(getData(), s);
  update((dd) => ({ ...dd, exams: dd.exams.map((e) => (e.id === id ? { ...e, status: 'abandoned', endedAt: Date.now(), score: r.score, passed: false } : e)) }));
}
