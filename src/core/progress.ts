// Progress tracking: completion status, mastery levels, review scheduling and personal records.
// Completion, mastery and review are tracked separately, as required.

import type { Attempt, LabProgress, MasteryConfig, Settings, AppData } from './model';
import { dayKey } from './model';
import { CATALOG } from '../labs/catalog';

const DAY = 86_400_000;

export const MASTERY_LABELS = ['Unfamiliar', 'Learning', 'Practicing', 'Independent', 'Proficient', 'Mastered'];

/** Independent = solved outside guided mode, no solution viewed, at most a conceptual/diagnostic hint. */
export function isIndependent(a: Attempt) {
  return a.status === 'success' && a.mode !== 'guided' && !a.solutionViewed && a.hintLevel <= 2;
}

export function labAttempts(data: AppData, labId: string) {
  return data.attempts.filter((a) => a.labId === labId).sort((a, b) => a.startedAt - b.startedAt);
}

export interface MasteryReport {
  level: number;
  requirements: { label: string; met: boolean; progress: string }[];
}

export function mastery(attempts: Attempt[], cfg: MasteryConfig): MasteryReport {
  const successes = attempts.filter((a) => a.status === 'success');
  const indep = successes.filter(isIndependent);
  const avgIndepScore = indep.length ? indep.reduce((s, a) => s + (a.score ?? 0), 0) / indep.length : 0;
  const randomized = indep.filter((a) => a.randomized);
  // A delayed review = an independent success started at least reviewMinDays after an earlier success ended.
  const delayed = indep.filter((a) => successes.some((p) => p !== a && p.endedAt !== undefined && a.startedAt - p.endedAt >= cfg.reviewMinDays * DAY));
  const reflection = attempts.some((a) => (a.reflection ?? '').trim().length >= 40);
  const reqs = [
    { label: 'At least one successful attempt', met: successes.length > 0, progress: `${successes.length}` },
    { label: 'Independent success (no guided mode, no solution, ≤ diagnostic hint)', met: indep.length > 0, progress: `${indep.length}` },
    { label: `${cfg.independentRequired} independent successes`, met: indep.length >= cfg.independentRequired, progress: `${indep.length}/${cfg.independentRequired}` },
    { label: `Average independent score ≥ ${cfg.minAccuracy}%`, met: indep.length > 0 && avgIndepScore >= cfg.minAccuracy, progress: `${Math.round(avgIndepScore)}%` },
    { label: `${cfg.randomizedRequired} randomized-scenario independent success`, met: randomized.length >= cfg.randomizedRequired, progress: `${randomized.length}/${cfg.randomizedRequired}` },
    { label: `${cfg.delayedReviewRequired} delayed review success (≥ ${cfg.reviewMinDays} day later)`, met: delayed.length >= cfg.delayedReviewRequired, progress: `${delayed.length}/${cfg.delayedReviewRequired}` },
  ];
  if (cfg.requireReflection) reqs.push({ label: 'Written explanation of your approach (reflection ≥ 40 chars)', met: reflection, progress: reflection ? 'done' : 'missing' });
  let level = 0;
  if (attempts.length) level = 1;
  if (reqs[0].met) level = 2;
  if (reqs[1].met) level = 3;
  if (reqs[2].met && reqs[3].met) level = 4;
  if (level === 4 && reqs.slice(4).every((r) => r.met)) level = 5;
  return { level, requirements: reqs };
}

export type CompletionStatus = 'not-started' | 'in-progress' | 'completed' | 'independent' | 'mastered';

export const STATUS_LABEL: Record<CompletionStatus, string> = {
  'not-started': 'Not started',
  'in-progress': 'In progress',
  completed: 'Completed',
  independent: 'Independently completed',
  mastered: 'Mastered',
};

export function completionStatus(attempts: Attempt[], level: number): CompletionStatus {
  if (!attempts.length) return 'not-started';
  if (level >= 5) return 'mastered';
  if (attempts.some(isIndependent)) return 'independent';
  if (attempts.some((a) => a.status === 'success')) return 'completed';
  return 'in-progress';
}

export function reviewDue(p: LabProgress | undefined, now: number) {
  return !!p?.dueAt && p.dueAt <= now;
}

/** Update the spaced-repetition schedule after an attempt ends. */
export function scheduleAfterAttempt(p: LabProgress, a: Attempt, intervals: number[], now: number): LabProgress {
  const next = { ...p };
  const last = intervals.length - 1;
  if (a.status === 'success') {
    if (next.dueAt === undefined) {
      next.reviewStage = 0;
      next.dueAt = now + intervals[0] * DAY;
    } else if (now >= next.dueAt - DAY / 2) {
      const strong = isIndependent(a) && a.hintLevel <= 1 && (a.score ?? 0) >= 80;
      if (strong) next.reviewStage = Math.min(next.reviewStage + 1, last);
      next.dueAt = now + intervals[next.reviewStage] * DAY;
    }
    // early extra practice doesn't move the schedule
  } else if ((a.status === 'failed' || a.status === 'expired') && next.dueAt !== undefined) {
    next.reviewStage = Math.max(0, next.reviewStage - 1);
    next.dueAt = now + intervals[0] * DAY;
  }
  return next;
}

export function blankProgress(labId: string): LabProgress {
  return { labId, reviewStage: 0, external: [], notes: '' };
}

// ---------- personal records ----------

export interface RecordGroup {
  key: string;
  label: string;
  independent: boolean;
  attempts: Attempt[]; // successes in chronological order
  first: Attempt;
  latest: Attempt;
  fastest: Attempt;
  avgMs: number;
  improvementPct: number; // first vs latest
}

/** Only equivalent attempts are compared: same lab version, mode, timer mode, and guided/independent class. */
export function personalRecords(attempts: Attempt[]): RecordGroup[] {
  const groups = new Map<string, Attempt[]>();
  for (const a of attempts.filter((x) => x.status === 'success').sort((x, y) => x.startedAt - y.startedAt)) {
    const ind = isIndependent(a);
    const key = `v${a.labVersion}|${a.mode}|${a.timerMode}|${ind ? 'independent' : 'assisted'}`;
    groups.set(key, [...(groups.get(key) ?? []), a]);
  }
  return [...groups.entries()].map(([key, list]) => {
    const [v, mode, tm, cls] = key.split('|');
    const fastest = list.reduce((b, a) => (a.activeMs < b.activeMs ? a : b));
    const first = list[0];
    const latest = list[list.length - 1];
    return {
      key,
      label: `${mode} · ${tm} · ${cls} · ${v}`,
      independent: cls === 'independent',
      attempts: list,
      first,
      latest,
      fastest,
      avgMs: list.reduce((s, a) => s + a.activeMs, 0) / list.length,
      improvementPct: first.activeMs > 0 ? Math.round(((first.activeMs - latest.activeMs) / first.activeMs) * 100) : 0,
    };
  });
}

// ---------- dashboard statistics ----------

export interface LabRow {
  id: string;
  attempts: Attempt[];
  level: number;
  status: CompletionStatus;
  reviewDue: boolean;
  selfReported: boolean;
  successful: number;
  best?: number;
  fastestMs?: number;
  avgMs?: number;
  last?: number;
  dueAt?: number;
}

export function labRows(data: AppData, now: number): LabRow[] {
  return CATALOG.map((l) => {
    const at = labAttempts(data, l.id);
    const m = mastery(at, data.settings.mastery);
    const succ = at.filter((a) => a.status === 'success');
    const p = data.labs[l.id];
    return {
      id: l.id,
      attempts: at,
      level: m.level,
      status: completionStatus(at, m.level),
      reviewDue: reviewDue(p, now),
      selfReported: !!p?.external.length,
      successful: succ.length,
      best: at.length ? Math.max(...at.map((a) => a.score ?? 0)) : undefined,
      fastestMs: succ.length ? Math.min(...succ.map((a) => a.activeMs)) : undefined,
      avgMs: succ.length ? succ.reduce((s, a) => s + a.activeMs, 0) / succ.length : undefined,
      last: at.length ? Math.max(...at.map((a) => a.endedAt ?? a.timer.lastSeenAt)) : undefined,
      dueAt: p?.dueAt,
    };
  });
}

export function activityByDay(data: AppData): Record<string, number> {
  const m: Record<string, number> = { ...data.activity };
  for (const a of data.attempts) {
    const k = dayKey(a.startedAt);
    m[k] = (m[k] ?? 0) + a.activeMs / 60000;
  }
  return m;
}

export function streaks(byDay: Record<string, number>, now: number) {
  const days = new Set(Object.entries(byDay).filter(([, v]) => v >= 1).map(([k]) => k));
  let current = 0;
  let t = now;
  if (!days.has(dayKey(t))) t -= DAY; // today not yet practiced doesn't break the streak
  while (days.has(dayKey(t))) {
    current++;
    t -= DAY;
  }
  const sorted = [...days].sort();
  let longest = 0;
  let run = 0;
  let prev: number | undefined;
  for (const k of sorted) {
    const d = new Date(k + 'T12:00:00').getTime();
    run = prev !== undefined && Math.round((d - prev) / DAY) === 1 ? run + 1 : 1;
    longest = Math.max(longest, run);
    prev = d;
  }
  return { current, longest };
}

export function minutesInRange(byDay: Record<string, number>, from: number, to: number) {
  let s = 0;
  for (const [k, v] of Object.entries(byDay)) {
    const d = new Date(k + 'T12:00:00').getTime();
    if (d >= from && d < to) s += v;
  }
  return s;
}

export function startOfWeek(now: number) {
  const d = new Date(now);
  d.setHours(0, 0, 0, 0);
  const dow = (d.getDay() + 6) % 7; // Monday = 0
  return d.getTime() - dow * DAY;
}

export function startOfMonth(now: number) {
  const d = new Date(now);
  return new Date(d.getFullYear(), d.getMonth(), 1).getTime();
}

export function nextRecommendedLab(data: AppData, rows: LabRow[]): string | undefined {
  const done = new Set(rows.filter((r) => r.status !== 'not-started' && r.status !== 'in-progress').map((r) => r.id));
  const inProg = rows.find((r) => r.attempts.some((a) => a.status === 'in-progress'));
  if (inProg) return inProg.id;
  const candidate = CATALOG.find((l) => l.status === 'functional' && !done.has(l.id) && l.prereqs.every((p) => done.has(p) || CATALOG.find((x) => x.id === p)?.status === 'planned'));
  return candidate?.id ?? CATALOG.find((l) => l.status === 'functional' && !done.has(l.id))?.id;
}

export { DAY };
export type { Settings };
