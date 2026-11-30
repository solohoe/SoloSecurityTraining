// Optional account sync. When the app runs as a published Claude artifact with the `db` and `user`
// capabilities, every attempt and settings document is mirrored to the viewer's PRIVATE per-person
// store (data/users/<id>/…), so the same progress appears on desktop and iPad.
// Outside that environment (standalone file, dev server, tests) this module does nothing and the
// app stays local-only (IndexedDB). Local storage is always written first; the cloud is a mirror.

type DbErr = { code?: string; message?: string };

export type SyncState = 'local' | 'connecting' | 'synced' | 'syncing' | 'error';
let state: SyncState = 'local';
let stateMsg = '';
const listeners = new Set<() => void>();
export function syncState() {
  return { state, msg: stateMsg };
}
export function onSync(l: () => void) {
  listeners.add(l);
  return () => void listeners.delete(l);
}
function setState(s: SyncState, msg = '') {
  state = s;
  stateMsg = msg;
  listeners.forEach((l) => l());
}

let col: any = null; // CollectionReference for data/users/<uid>
const chains = new Map<string, Promise<void>>();
const latest = new Map<string, Record<string, unknown> | null>();
let inflight = 0;

export function claudeUse(name: string): Promise<any> {
  const c = (globalThis as any).claude;
  if (!c || typeof c.use !== 'function') return Promise.resolve(null);
  return Promise.race([c.use(name), new Promise((r) => setTimeout(() => r(null), 12000))]).catch(() => null);
}

/** Connect to the per-person store. Resolves false when sync is unavailable in this view. */
export async function connect(): Promise<boolean> {
  if (!(globalThis as any).claude) return false;
  setState('connecting');
  const [db, user] = await Promise.all([claudeUse('db'), claudeUse('user')]);
  const uid = user ? await Promise.resolve(user.id()).catch(() => null) : null;
  if (!db || !uid) {
    setState('local', 'Cloud sync unavailable in this view (signed out or not permitted) – saving locally only.');
    return false;
  }
  try {
    col = db.collection(`data/users/${uid}`);
    return true;
  } catch (e) {
    setState('error', String(e));
    return false;
  }
}

/** Read every document of this person's store: { docId: body }. */
export async function pullAll(): Promise<Record<string, Record<string, unknown>> | null> {
  if (!col) return null;
  setState('syncing');
  try {
    const snap = await Promise.race([col.limit(1000).get(), new Promise((_, rej) => setTimeout(() => rej({ code: 'unavailable', message: 'Cloud store did not answer within 10 s' }), 10000))]);
    const out: Record<string, Record<string, unknown>> = {};
    for (const d of (snap as any).docs) if (d.exists) out[d.id] = d.data();
    setState('synced');
    return out;
  } catch (e) {
    setState('error', (e as DbErr).message ?? 'Could not reach cloud store');
    return null;
  }
}

/** Queue a write (or delete with body=null). One write at a time per document; bursts coalesce. */
export function push(docId: string, body: Record<string, unknown> | null) {
  if (!col) return;
  const pending = latest.has(docId);
  latest.set(docId, body);
  if (pending) return; // the running chain will pick up the newest body
  const run = async () => {
    while (latest.has(docId)) {
      const b = latest.get(docId)!;
      latest.delete(docId);
      inflight++;
      setState('syncing');
      try {
        if (b === null) await col.doc(docId).delete();
        else await col.doc(docId).set(b);
      } catch (e) {
        const err = e as DbErr;
        if (err.code === 'unavailable') {
          await new Promise((r) => setTimeout(r, 800 + Math.random() * 1200));
          if (!latest.has(docId)) latest.set(docId, b);
        } else setState('error', err.code === 'quota_exceeded' ? 'Cloud storage is full – export a backup and delete old sandboxes.' : err.message ?? 'Cloud write failed');
      } finally {
        inflight--;
      }
    }
    if (inflight === 0 && state === 'syncing') setState('synced');
  };
  const prev = chains.get(docId) ?? Promise.resolve();
  chains.set(docId, prev.then(run));
}

export function connected() {
  return !!col;
}

export async function deleteAllRemote() {
  if (!col) return;
  const all = await pullAll();
  if (!all) return;
  for (const id of Object.keys(all)) push(id, null);
}
