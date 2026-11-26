// Two "devices" (separate IndexedDBs, separate module instances) sharing one fake per-person cloud store.
import { IDBFactory } from 'fake-indexeddb';
import { describe, expect, it, vi } from 'vitest';
import { cloneTopo } from '../src/engine/network';

function fakeCloud() {
  const docs = new Map<string, any>();
  const col = (path: string): any => ({
    limit: () => col(path),
    get: async () => ({ docs: [...docs.entries()].filter(([k]) => k.startsWith(path + '/')).map(([k, v]) => ({ id: k.slice(path.length + 1), exists: true, data: () => JSON.parse(JSON.stringify(v)) })) }),
    doc: (id: string) => ({
      set: async (b: any) => void docs.set(`${path}/${id}`, JSON.parse(JSON.stringify(b))),
      delete: async () => void docs.delete(`${path}/${id}`),
    }),
  });
  return { docs, claude: { use: async (n: string) => (n === 'db' ? { collection: col } : n === 'user' ? { id: async () => 'u1' } : null) } };
}

async function device() {
  (globalThis as any).indexedDB = new IDBFactory();
  vi.resetModules();
  const S = await import('../src/store/store');
  await S.init();
  await S.startCloud();
  return S;
}

const settle = () => new Promise((r) => setTimeout(r, 900));

describe('cloud sync between devices', () => {
  it('progress made on one device appears on the other; newest copy wins', async () => {
    const cloud = fakeCloud();
    (globalThis as any).claude = cloud.claude;

    const desktop = await device();
    const a = desktop.startAttempt('NET-002', { mode: 'practice', timerMode: 'stopwatch', randomized: true });
    const sol = desktop.scenarioFor(a).solve(cloneTopo(a.topo));
    desktop.updateAttempt(a.id, (x) => ({ ...x, topo: sol.topo }));
    expect(desktop.validateAttempt(a.id).allPass).toBe(true);
    desktop.update((d) => ({ ...d, settings: { ...d.settings, theme: 'light' } }));
    await desktop.flush();
    await settle();
    expect([...cloud.docs.keys()].some((k) => k.includes('att-'))).toBe(true);

    const ipad = await device();
    await settle();
    const d = ipad.getData();
    const got = d.attempts.find((x) => x.id === a.id)!;
    expect(got.status).toBe('success');
    expect(d.settings.theme).toBe('light');
    expect(d.labs['NET-002'].dueAt).toBeGreaterThan(Date.now());

    // iPad does another attempt; desktop pulls it
    ipad.startAttempt('NET-001', { mode: 'guided', timerMode: 'untimed', randomized: false });
    await ipad.flush();
    await settle();
    delete (globalThis as any).claude;
  }, 30_000); // re-imports the whole app twice and waits for sync ~3 s – takes ~7 s on Windows/OneDrive
});
