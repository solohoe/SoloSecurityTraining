// Tiny global store with automatic, diff-based persistence to IndexedDB.

import { useSyncExternalStore } from 'react';
import type { AppData, Attempt, LabProgress, Mistake } from '../core/model';
import { emptyData, uid } from '../core/model';
import { blankProgress, scheduleAfterAttempt } from '../core/progress';
import { scoreAttempt, validate, type ValidationReport } from '../core/validation';
import * as T from '../core/timer';
import { FUNCTIONAL } from '../labs';
import type { LearningMode } from '../labs/types';
import { randomSeed } from '../engine/rng';
import { loadAll, loadKvAt, replaceAll, saveAttempt, saveKv, saveKvAt, type KvKey } from './db';
import * as Cloud from './cloud';

let data: AppData = emptyData();
let loaded = false;
const listeners = new Set<() => void>();
const timers = new Map<string, ReturnType<typeof setTimeout>>();
const pending = new Map<string, () => Promise<void>>();
const inFlight = new Set<Promise<void>>();
let writesPaused = false;
let restoreQueue = Promise.resolve();
export let lastSaveError: string | null = null;

function runSave(key: string) {
  if (writesPaused) return Promise.resolve();
  const fn = pending.get(key);
  pending.delete(key);
  clearTimeout(timers.get(key));
  timers.delete(key);
  if (!fn) return Promise.resolve();
  const write = fn().then(() => void (lastSaveError = null)).catch((error) => void (lastSaveError = String(error)));
  inFlight.add(write);
  void write.then(() => inFlight.delete(write));
  return write;
}

function debounce(key: string, fn: () => Promise<void>, ms = 300) {
  clearTimeout(timers.get(key));
  pending.set(key, fn);
  timers.set(key, setTimeout(() => runSave(key), ms));
}

const KV: KvKey[] = ['labs', 'settings', 'notes', 'sandboxes', 'mistakes', 'customCards', 'flash', 'activity', 'exams', 'quiz', 'projects', 'tutor', 'cardNotes'];

let kvAt: Record<string, number> = {};

/** Latest moment an attempt changed – used to merge copies from different devices. */
export function freshness(a: Attempt): number {
  return Math.max(a.startedAt, a.endedAt ?? 0, a.timer.lastSeenAt ?? 0, a.validations.at(-1)?.at ?? 0, a.commands.at(-1)?.t ?? 0, a.configChanges.at(-1)?.t ?? 0, a.events.at(-1)?.t ?? 0);
}

function persistDiff(prev: AppData, next: AppData) {
  if (prev.attempts !== next.attempts) {
    const prevMap = new Map(prev.attempts.map((a) => [a.id, a]));
    for (const a of next.attempts)
      if (prevMap.get(a.id) !== a)
        debounce('a:' + a.id, async () => {
          const cur = data.attempts.find((x) => x.id === a.id) ?? a;
          await saveAttempt(cur);
          Cloud.push('att-' + cur.id, { v: cur as unknown as Record<string, unknown>, at: freshness(cur) });
        });
  }
  for (const k of KV)
    if ((prev as any)[k] !== (next as any)[k]) {
      kvAt = { ...kvAt, [k]: Date.now() };
      debounce('kv:' + k, async () => {
        await saveKv(k, (data as any)[k]);
        await saveKvAt(kvAt);
        Cloud.push('kv-' + k, { v: (data as any)[k], at: kvAt[k] });
      }, 250);
    }
}

let lastPull = 0;
/** Pull this person's cloud copy and merge it with local data (newest wins per attempt / per section). */
export async function cloudSync(force = false) {
  if (!Cloud.connected() || writesPaused) return;
  const beforeRestore = restoreQueue;
  if (!force && Date.now() - lastPull < 20000) return;
  lastPull = Date.now();
  await flush();
  const remote = await Cloud.pullAll();
  if (!remote || writesPaused || beforeRestore !== restoreQueue) return;
  let next = data;
  const local = new Map(data.attempts.map((a) => [a.id, a]));
  const merged = new Map(local);
  const toPushAtt: Attempt[] = [];
  const seen = new Set<string>();
  for (const [id, body] of Object.entries(remote)) {
    if (!id.startsWith('att-')) continue;
    const ra = body.v as Attempt;
    if (!ra?.id) continue;
    seen.add(ra.id);
    const la = local.get(ra.id);
    if (!la || freshness(ra) > freshness(la)) merged.set(ra.id, la && la.status !== 'in-progress' && ra.status === 'in-progress' ? la : ra);
    else if (freshness(la) > freshness(ra)) toPushAtt.push(la);
  }
  for (const a of data.attempts) if (!seen.has(a.id)) toPushAtt.push(a);
  const changedAtt = [...merged.values()].filter((a) => local.get(a.id) !== a);
  if (changedAtt.length) next = { ...next, attempts: [...merged.values()].sort((a, b) => a.startedAt - b.startedAt) };
  const pushKv: string[] = [];
  for (const k of KV) {
    const r = remote['kv-' + k];
    const lAt = kvAt[k] ?? 0;
    if (r && (r.at as number) > lAt) {
      next = { ...next, [k]: k === 'settings' ? { ...data.settings, ...(r.v as object) } : r.v };
      kvAt = { ...kvAt, [k]: r.at as number };
    } else if (lAt > ((r?.at as number) ?? 0)) pushKv.push(k);
  }
  if (next !== data) {
    data = next;
    for (const a of changedAtt) await saveAttempt(a);
    for (const k of KV) await saveKv(k, (data as any)[k]);
    await saveKvAt(kvAt);
    listeners.forEach((l) => l());
  }
  for (const a of toPushAtt) Cloud.push('att-' + a.id, { v: a as unknown as Record<string, unknown>, at: freshness(a) });
  for (const k of pushKv) Cloud.push('kv-' + k, { v: (data as any)[k], at: kvAt[k] });
}

export function getData() {
  return data;
}

export function update(fn: (d: AppData) => AppData) {
  const prev = data;
  data = fn(prev);
  if (loaded) persistDiff(prev, data);
  listeners.forEach((l) => l());
}

export function useData(): AppData {
  return useSyncExternalStore(
    (l) => {
      listeners.add(l);
      return () => listeners.delete(l);
    },
    () => data,
  );
}

export async function init() {
  data = await loadAll();
  kvAt = await loadKvAt();
  // recover timers of in-progress attempts (tab closed / device slept)
  const now = Date.now();
  data = { ...data, attempts: data.attempts.map((a) => (a.status === 'in-progress' ? { ...a, timer: T.recover(a.timer, now) } : a)) };
  loaded = true;
  listeners.forEach((l) => l());
}

export function replaceData(next: AppData) {
  const restore = restoreQueue.then(async () => {
    const draining = flush();
    writesPaused = true;
    try {
      await draining;
      const now = Date.now();
      const timestamps = Object.fromEntries(KV.map((key) => [key, now]));
      await replaceAll(next, timestamps);
      // A confirmed restore replaces edits made to the old copy while the transaction ran.
      for (const timer of timers.values()) clearTimeout(timer);
      timers.clear();
      pending.clear();
      data = next;
      kvAt = timestamps;
      listeners.forEach((listener) => listener());
      if (Cloud.connected()) {
        await Cloud.deleteAllRemote();
        for (const attempt of next.attempts) Cloud.push('att-' + attempt.id, { v: attempt as unknown as Record<string, unknown>, at: freshness(attempt) });
        for (const key of KV) Cloud.push('kv-' + key, { v: next[key], at: now });
      }
    } finally {
      writesPaused = false;
      // On failure the original copy and its queued edits are still intact.
      for (const [key, save] of pending) debounce(key, save);
    }
  });
  restoreQueue = restore.catch(() => undefined);
  return restore;
}

/** Start account sync in the background (no-op outside a Claude artifact). */
export async function startCloud() {
  if (await Cloud.connect()) await cloudSync(true);
}

/** Flush pending writes immediately (used before unload). */
export function flush(): Promise<unknown> {
  return Promise.all([...inFlight, ...[...pending.keys()].map(runSave)]);
}

// ---------- attempt actions ----------

export function progressFor(d: AppData, labId: string): LabProgress {
  return d.labs[labId] ?? blankProgress(labId);
}

export function setLabProgress(labId: string, fn: (p: LabProgress) => LabProgress) {
  update((d) => ({ ...d, labs: { ...d.labs, [labId]: fn(progressFor(d, labId)) } }));
}

export function inProgressAttempt(d: AppData, labId: string) {
  return d.attempts.filter((a) => a.labId === labId && a.status === 'in-progress').sort((a, b) => b.startedAt - a.startedAt)[0];
}

export interface StartOptions {
  mode: LearningMode;
  timerMode: T.TimerMode;
  countdownMin?: number;
  seed?: number; // omit for randomized
  randomized: boolean;
}

export function startAttempt(labId: string, opts: StartOptions): Attempt {
  const lab = FUNCTIONAL[labId];
  if (!lab) throw new Error(`${labId} is not implemented yet`);
  const now = Date.now();
  const seed = opts.randomized ? randomSeed() : opts.seed ?? lab.canonicalSeed;
  const sc = lab.generate(seed, opts.mode);
  const timerMode = opts.mode === 'exam' ? 'exam' : opts.timerMode === 'exam' ? 'stopwatch' : opts.timerMode;
  const limit = timerMode === 'exam' ? sc.examMinutes * 60000 : timerMode === 'countdown' ? (opts.countdownMin ?? lab.meta.durationMin) * 60000 : undefined;
  const prev = data.attempts.filter((a) => a.labId === labId);
  const attempt: Attempt = {
    id: uid('att'),
    labId,
    labVersion: lab.meta.version,
    attemptNo: prev.length + 1,
    seed,
    randomized: opts.randomized,
    mode: opts.mode,
    timerMode,
    difficulty: opts.mode === 'challenge' || opts.mode === 'exam' ? `${lab.meta.difficulty} (challenge)` : lab.meta.difficulty,
    startedAt: now,
    status: 'in-progress',
    timer: T.startTimer(timerMode, now, limit),
    activeMs: 0,
    elapsedMs: 0,
    objectivesPassed: [],
    validations: [],
    commands: [],
    configChanges: [],
    hintLevel: 0,
    solutionViewed: false,
    topo: sc.topology,
    answers: {},
    events: [],
    reflection: '',
    summary: sc.summary,
  };
  update((d) => ({
    ...d,
    // any earlier unfinished attempt of this lab is closed as abandoned (never deleted)
    attempts: [...d.attempts.map((a) => (a.labId === labId && a.status === 'in-progress' ? closeAttempt(a, 'abandoned', now) : a)), attempt],
  }));
  return attempt;
}

export function updateAttempt(id: string, fn: (a: Attempt) => Attempt) {
  update((d) => ({ ...d, attempts: d.attempts.map((a) => (a.id === id ? fn(a) : a)) }));
}

function closeAttempt(a: Attempt, status: Attempt['status'], now: number): Attempt {
  const timer = T.stop(a.timer, now);
  return { ...a, status, endedAt: now, timer, activeMs: T.activeMs(timer, now), elapsedMs: T.elapsedMs(timer, now) };
}

export function scenarioFor(a: Attempt) {
  return FUNCTIONAL[a.labId].generate(a.seed, a.mode);
}

/**
 * Validate the attempt against the live state. In non-exam modes success ends the attempt automatically.
 * `final` (exam submit / expiry) ends the attempt either way and records failed objectives as mistakes.
 */
export function validateAttempt(id: string, final = false, expired = false): ValidationReport {
  const a = data.attempts.find((x) => x.id === id)!;
  const sc = scenarioFor(a);
  const report = validate(sc, { topo: a.topo, answers: a.answers, events: a.events });
  const now = Date.now();
  const rec = { at: now, passed: report.passed, total: report.total, failed: report.results.filter((r) => !r.pass).map((r) => r.id) };
  let next: Attempt = { ...a, validations: [...a.validations, rec], objectivesPassed: [...new Set([...a.objectivesPassed, ...report.results.filter((r) => r.pass).map((r) => r.id)])] };
  const ends = report.allPass || final;
  let mistakes: Mistake[] = [];
  if (ends) {
    const status: Attempt['status'] = report.allPass ? 'success' : expired ? 'expired' : 'failed';
    next = closeAttempt(next, status, now);
    next.score = scoreAttempt(report, a.hintLevel, a.solutionViewed);
    if (!report.allPass) {
      mistakes = report.results.filter((r) => !r.pass).map((r) => ({ id: uid('mis'), at: now, labId: a.labId, attemptId: a.id, taskId: r.id, text: r.text, detail: r.detail, explain: r.explain, note: '' }));
    }
  }
  update((d) => {
    const labs = ends ? { ...d.labs, [a.labId]: scheduleAfterAttempt(progressFor(d, a.labId), next, d.settings.reviewIntervals, now) } : d.labs;
    return { ...d, attempts: d.attempts.map((x) => (x.id === id ? next : x)), labs, mistakes: mistakes.length ? [...d.mistakes, ...mistakes] : d.mistakes };
  });
  return report;
}

export function abandonAttempt(id: string) {
  const now = Date.now();
  updateAttempt(id, (a) => (a.status === 'in-progress' ? closeAttempt(a, 'abandoned', now) : a));
}

/** Countdown expiry: the attempt is recorded as expired (exam expiry auto-submits instead). */
export function expireAttempt(id: string) {
  const a = data.attempts.find((x) => x.id === id);
  if (!a || a.status !== 'in-progress') return;
  if (a.mode === 'exam') {
    validateAttempt(id, true, true);
    return;
  }
  const now = Date.now();
  update((d) => ({
    ...d,
    attempts: d.attempts.map((x) => (x.id === id ? { ...closeAttempt(x, 'expired', now), score: 0 } : x)),
    labs: { ...d.labs, [a.labId]: scheduleAfterAttempt(progressFor(d, a.labId), { ...a, status: 'expired' }, d.settings.reviewIntervals, now) },
  }));
}
