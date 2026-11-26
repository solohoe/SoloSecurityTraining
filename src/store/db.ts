// IndexedDB persistence. Attempts are stored individually (they grow over years);
// everything else lives in a small key-value store. Falls back to memory if IndexedDB is unavailable.

import type { AppData, Attempt } from '../core/model';
import { emptyData, SCHEMA_VERSION } from '../core/model';

const DB_NAME = 'cyber-academy';
const DB_VERSION = 1;
const KV_KEYS = ['labs', 'settings', 'notes', 'sandboxes', 'mistakes', 'customCards', 'flash', 'activity', 'exams', 'quiz'] as const;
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

export async function replaceAll(data: AppData) {
  if (storageMode === 'memory') return;
  await tx('attempts', 'readwrite', (s) => s.clear());
  await tx('kv', 'readwrite', (s) => s.clear());
  for (const a of data.attempts) await saveAttempt(a);
  for (const k of KV_KEYS) await saveKv(k, (data as any)[k]);
}

// ---------- backup / export ----------

export function exportJson(data: AppData): string {
  return JSON.stringify({ app: 'cyber-training-academy', schema: SCHEMA_VERSION, exportedAt: new Date().toISOString(), data }, null, 1);
}

export function parseBackup(text: string): AppData {
  const obj = JSON.parse(text);
  if (obj?.app !== 'cyber-training-academy' || !obj.data) throw new Error('Not a Cyber Training Academy backup file.');
  if (obj.schema > SCHEMA_VERSION) throw new Error(`Backup schema ${obj.schema} is newer than this app (${SCHEMA_VERSION}).`);
  const base = emptyData();
  const d = obj.data;
  if (!Array.isArray(d.attempts)) throw new Error('Backup is missing attempt history.');
  return { ...base, ...d, settings: { ...base.settings, ...(d.settings ?? {}) }, schema: SCHEMA_VERSION };
}

function csvCell(v: unknown) {
  const s = v === undefined || v === null ? '' : String(v);
  return /[",\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

export function attemptsCsv(attempts: Attempt[]): string {
  const head = ['attempt_id', 'lab_id', 'lab_version', 'attempt_no', 'started', 'ended', 'mode', 'timer_mode', 'seed', 'randomized', 'status', 'score', 'active_minutes', 'elapsed_minutes', 'objectives_passed', 'validations', 'hint_level', 'solution_viewed', 'commands', 'config_changes'];
  const rows = attempts.map((a) => [a.id, a.labId, a.labVersion, a.attemptNo, new Date(a.startedAt).toISOString(), a.endedAt ? new Date(a.endedAt).toISOString() : '', a.mode, a.timerMode, a.seed, a.randomized, a.status, a.score ?? '', (a.activeMs / 60000).toFixed(2), (a.elapsedMs / 60000).toFixed(2), a.objectivesPassed.join(' '), a.validations.length, a.hintLevel, a.solutionViewed, a.commands.length, a.configChanges.length].map(csvCell).join(','));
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
