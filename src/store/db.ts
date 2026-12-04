// IndexedDB persistence. Attempts are stored individually (they grow over years);
// everything else lives in a small key-value store. Falls back to memory if IndexedDB is unavailable.

import type { AppData, Attempt } from '../core/model';
import { emptyData, SCHEMA_VERSION } from '../core/model';
import { QUESTION_BY_ID } from '../data/questions';

const DB_NAME = 'cyber-academy';
const DB_VERSION = 1;
const KV_KEYS = ['labs', 'settings', 'notes', 'sandboxes', 'mistakes', 'customCards', 'flash', 'activity', 'exams', 'quiz', 'projects', 'tutor', 'cardNotes'] as const;
export type KvKey = (typeof KV_KEYS)[number];

let dbPromise: Promise<IDBDatabase> | null = null;
export let storageMode: 'indexeddb' | 'memory' = 'indexeddb';

function open(): Promise<IDBDatabase> {
  if (dbPromise) return dbPromise;
  dbPromise = new Promise((resolve, reject) => {
    try {
      const req = indexedDB.open(DB_NAME, DB_VERSION);
      req.onupgradeneeded = () => {
        const db = req.result;
        if (!db.objectStoreNames.contains('attempts')) db.createObjectStore('attempts', { keyPath: 'id' });
        if (!db.objectStoreNames.contains('kv')) db.createObjectStore('kv');
      };
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => reject(req.error);
    } catch (e) {
      reject(e);
    }
  });
  return dbPromise;
}

function tx<T>(store: string, mode: IDBTransactionMode, fn: (s: IDBObjectStore) => IDBRequest<T> | void): Promise<T | undefined> {
  return open().then(
    (db) =>
      new Promise((resolve, reject) => {
        const t = db.transaction(store, mode);
        const s = t.objectStore(store);
        const r = fn(s);
        t.oncomplete = () => resolve(r ? (r as IDBRequest<T>).result : undefined);
        t.onerror = () => reject(t.error);
        t.onabort = () => reject(t.error);
      }),
  );
}

export async function loadAll(): Promise<AppData> {
  const data = emptyData();
  try {
    const attempts = (await tx<Attempt[]>('attempts', 'readonly', (s) => s.getAll())) ?? [];
    data.attempts = attempts;
    for (const k of KV_KEYS) {
      const v = await tx<unknown>('kv', 'readonly', (s) => s.get(k));
      if (v !== undefined) (data as any)[k] = k === 'settings' ? { ...data.settings, ...(v as object) } : v;
    }
    storageMode = 'indexeddb';
    try {
      await navigator.storage?.persist?.();
    } catch {
      /* best effort */
    }
  } catch {
    storageMode = 'memory';
  }
  return data;
}

export async function saveAttempt(a: Attempt) {
  if (storageMode === 'memory') return;
  await tx('attempts', 'readwrite', (s) => s.put(a));
}

export async function saveKv(key: KvKey, value: unknown) {
  if (storageMode === 'memory') return;
  await tx('kv', 'readwrite', (s) => s.put(value, key));
}

export async function loadKvAt(): Promise<Record<string, number>> {
  if (storageMode === 'memory') return {};
  try {
    return ((await tx<Record<string, number>>('kv', 'readonly', (s) => s.get('__kvAt'))) ?? {}) as Record<string, number>;
  } catch {
    return {};
  }
}

export async function saveKvAt(m: Record<string, number>) {
  if (storageMode === 'memory') return;
  await tx('kv', 'readwrite', (s) => s.put(m, '__kvAt'));
}

export async function replaceAll(data: AppData, timestamps: Record<string, number>) {
  if (storageMode === 'memory') return;
  const db = await open();
  await new Promise<void>((resolve, reject) => {
    const transaction = db.transaction(['attempts', 'kv'], 'readwrite');
    transaction.oncomplete = () => resolve();
    transaction.onabort = () => reject(transaction.error ?? new Error('Backup restore was rolled back.'));
    const attempts = transaction.objectStore('attempts');
    const kv = transaction.objectStore('kv');
    try {
      attempts.clear();
      kv.clear();
      for (const attempt of data.attempts) attempts.put(attempt);
      for (const key of KV_KEYS) kv.put(data[key], key);
      kv.put(timestamps, '__kvAt');
    } catch (error) {
      transaction.abort();
      reject(error);
    }
  });
}

// ---------- backup / export ----------

export function exportJson(data: AppData): string {
  return JSON.stringify({ app: 'cyber-training-academy', schema: SCHEMA_VERSION, exportedAt: new Date().toISOString(), data }, null, 1);
}

const isRecord = (value: unknown): value is Record<string, unknown> => !!value && typeof value === 'object' && !Array.isArray(value);
const isFiniteNumber = (value: unknown): value is number => typeof value === 'number' && Number.isFinite(value);
const listOfRecords = (value: unknown): value is Record<string, unknown>[] => Array.isArray(value) && value.every(isRecord);
const validTopology = (value: unknown) => isRecord(value) && listOfRecords(value.devices) && listOfRecords(value.links);

function validMock(mock: Record<string, unknown>) {
  const { qids, cert, answers, order } = mock;
  const validIds = Array.isArray(qids) && qids.length > 0 && qids.every((id) => typeof id === 'string'
    && Object.hasOwn(QUESTION_BY_ID, id) && QUESTION_BY_ID[id].cert === cert);
  return validIds
    && isRecord(answers) && Object.values(answers).every((indexes) => Array.isArray(indexes) && indexes.every(Number.isInteger))
    && isRecord(order) && Object.entries(order).every(([id, indexes]) => Object.hasOwn(QUESTION_BY_ID, id)
      && Array.isArray(indexes) && indexes.every((index) => Number.isInteger(index) && index >= 0 && index < QUESTION_BY_ID[id].options.length));
}

export function parseBackup(text: string): AppData {
  const obj: unknown = JSON.parse(text);
  if (!isRecord(obj) || obj.app !== 'cyber-training-academy' || !isRecord(obj.data)) {
    throw new Error('Not a Cyber Training Academy backup file.');
  }
  if (isFiniteNumber(obj.schema) && obj.schema > SCHEMA_VERSION) {
    throw new Error(`Backup schema ${obj.schema} is newer than this app (${SCHEMA_VERSION}).`);
  }
  const base = emptyData();
  const d = obj.data;
  const attempts = d.attempts;
  if (!listOfRecords(attempts)) throw new Error('Backup is missing valid attempt history.');
  const ids = new Set<string>();
  for (const attempt of attempts) {
    const { id, labId, startedAt, timer, topo, commands, configChanges, events, validations, objectivesPassed, answers } = attempt;
    if (typeof id !== 'string' || !id || ids.has(id) || typeof labId !== 'string' || !isFiniteNumber(startedAt)
      || !isRecord(timer) || !isFiniteNumber(timer.lastSeenAt) || !validTopology(topo)
      || !listOfRecords(commands) || !listOfRecords(configChanges) || !listOfRecords(events)
      || !listOfRecords(validations) || !validations.every((entry) => Array.isArray(entry.failed))
      || !Array.isArray(objectivesPassed) || !isRecord(answers)) {
      throw new Error('Backup contains an incomplete or duplicate lab attempt.');
    }
    ids.add(id);
  }
  for (const key of ['notes', 'sandboxes', 'mistakes', 'customCards', 'exams']) {
    if (d[key] !== undefined && !listOfRecords(d[key])) throw new Error(`Backup has invalid ${key}.`);
  }
  for (const key of ['labs', 'flash', 'activity']) {
    if (d[key] !== undefined && !isRecord(d[key])) throw new Error(`Backup has invalid ${key}.`);
  }
  if (d.sandboxes && (!listOfRecords(d.sandboxes) || !d.sandboxes.every((sandbox) =>
    validTopology(sandbox.topo) && listOfRecords(sandbox.snapshots)))) throw new Error('Backup has an incomplete sandbox.');
  if (d.labs && (!isRecord(d.labs) || !Object.values(d.labs).every((lab) =>
    isRecord(lab) && listOfRecords(lab.external)))) throw new Error('Backup has invalid lab progress.');
  if (d.cardNotes !== undefined && (!isRecord(d.cardNotes) || !Object.values(d.cardNotes).every((v) => typeof v === 'string'))) {
    throw new Error('Backup has invalid flashcard notes.');
  }
  if (d.tutor !== undefined && (!isRecord(d.tutor) || !listOfRecords(d.tutor.turns) || !d.tutor.turns.every((turn) =>
    typeof turn.q === 'string' && typeof turn.a === 'string' && isFiniteNumber(turn.t)))) throw new Error('Backup has an invalid tutor conversation.');
  if (d.projects !== undefined && (!listOfRecords(d.projects) || !d.projects.every((project) => {
    const report = project.report;
    return typeof project.id === 'string' && isFiniteNumber(project.seed) && isFiniteNumber(project.startedAt)
      && (project.submittedAt === undefined || isFiniteNumber(project.submittedAt)) && isRecord(report)
      && ['summary', 'timeline', 'impact', 'recommendation', 'account', 'host', 'signInId', 'endpointId', 'firewallId', 'transfer']
        .every((key) => typeof report[key] === 'string')
      && Array.isArray(report.reviewed) && report.reviewed.every(Number.isInteger);
  }))) throw new Error('Backup has invalid project progress.');
  const quiz = d.quiz ?? {};
  if (!isRecord(quiz) || (quiz.answers !== undefined && !listOfRecords(quiz.answers))
    || (quiz.mocks !== undefined && (!listOfRecords(quiz.mocks) || !quiz.mocks.every(validMock)))) {
    throw new Error('Backup has invalid question-bank progress.');
  }
  const settings = d.settings ?? {};
  if (!isRecord(settings) || (settings.schedule !== undefined && (!Array.isArray(settings.schedule)
    || settings.schedule.length !== 7 || !settings.schedule.every((hours) => isFiniteNumber(hours) && hours >= 0)))
    || (settings.mastery !== undefined && !isRecord(settings.mastery))
    || (settings.certVersions !== undefined && !isRecord(settings.certVersions))
    || (settings.reviewIntervals !== undefined && (!Array.isArray(settings.reviewIntervals)
      || !settings.reviewIntervals.every((days) => isFiniteNumber(days) && days > 0)))) {
    throw new Error('Backup has invalid study settings.');
  }
  return {
    ...base, ...d, schema: SCHEMA_VERSION,
    quiz: { ...base.quiz, ...quiz },
    settings: {
      ...base.settings, ...settings,
      mastery: { ...base.settings.mastery, ...(isRecord(settings.mastery) ? settings.mastery : {}) },
    },
  };
}

function csvCell(v: unknown) {
  const s = v === undefined || v === null ? '' : String(v);
  return /[",\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

export function attemptsCsv(attempts: Attempt[]): string {
  const head = ['attempt_id', 'lab_id', 'lab_version', 'attempt_no', 'started', 'ended', 'mode', 'timer_mode', 'seed', 'randomized', 'status', 'score', 'active_minutes', 'elapsed_minutes', 'objectives_passed', 'validations', 'hint_level', 'solution_viewed', 'commands', 'config_changes', 'tutor_questions'];
  const rows = attempts.map((a) => [a.id, a.labId, a.labVersion, a.attemptNo, new Date(a.startedAt).toISOString(), a.endedAt ? new Date(a.endedAt).toISOString() : '', a.mode, a.timerMode, a.seed, a.randomized, a.status, a.score ?? '', (a.activeMs / 60000).toFixed(2), (a.elapsedMs / 60000).toFixed(2), a.objectivesPassed.join(' '), a.validations.length, a.hintLevel, a.solutionViewed, a.commands.length, a.configChanges.length, a.tutor?.length ?? 0].map(csvCell).join(','));
  return [head.join(','), ...rows].join('\n');
}

/** Save a file: uses the Claude artifact `downloads` capability when present, else a normal browser download. */
export async function download(name: string, text: string, type = 'text/plain'): Promise<boolean> {
  const c = (globalThis as any).claude;
  if (c && typeof c.use === 'function') {
    try {
      const d = await Promise.race([c.use('downloads'), new Promise((r) => setTimeout(() => r(null), 3000))]);
      if (d) {
        await (d as any).save({ filename: name, data: text, mimeType: type });
        return true;
      }
    } catch {
      return false;
    }
  }
  const blob = new Blob([text], { type });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = name;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 2000);
  return true;
}
