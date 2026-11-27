import { IDBFactory } from 'fake-indexeddb';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { emptyData } from '../src/core/model';

async function setup() {
  const db = await import('../src/store/db');
  const store = await import('../src/store/store');
  await store.init();
  return { db, store };
}

beforeEach(() => {
  vi.resetModules();
  vi.stubGlobal('indexedDB', new IDBFactory());
});

describe('backup validation and restore safety', () => {
  it('accepts older exports with defaulted fields and rejects malformed persisted collections', async () => {
    const { db } = await setup();
    const old = { app: 'cyber-training-academy', schema: 1, data: { attempts: [], settings: { mastery: { minAccuracy: 90 } } } };
    expect(db.parseBackup(JSON.stringify(old))).toMatchObject({ quiz: { answers: [], mocks: [] }, settings: { mastery: { minAccuracy: 90, independentRequired: 3 } } });
    for (const data of [
      { attempts: [null] },
      { attempts: [], notes: {} },
      { attempts: [], quiz: { answers: [null] } },
      { attempts: [], quiz: { mocks: [{ cert: 'NETP', qids: ['unknown'], answers: {}, order: {} }] } },
      { attempts: [], settings: { schedule: 'weekdays' } },
    ]) {
      expect(() => db.parseBackup(JSON.stringify({ ...old, data }))).toThrow(/Backup/);
    }
  });

  it('rolls back partial writes and leaves the previous data visible after a restore failure', async () => {
    const { db, store } = await setup();
    const attempt = store.startAttempt('NET-001', { mode: 'practice', timerMode: 'stopwatch', randomized: false });
    store.update((data) => ({ ...data, settings: { ...data.settings, theme: 'light' } }));
    await store.flush();
    const replacement = emptyData();
    replacement.attempts = [{ ...attempt, id: 'replacement' }, { ...attempt, id: undefined as unknown as string }];
    await expect(store.replaceData(replacement)).rejects.toBeDefined();
    expect(store.getData().attempts.map((item) => item.id)).toEqual([attempt.id]);
    const reloaded = await db.loadAll();
    expect(reloaded.attempts.map((item) => item.id)).toEqual([attempt.id]);
    expect(reloaded.settings.theme).toBe('light');
  });

  it('saves a finished mock before it is reported to the learner', async () => {
    const { db } = await setup();
    const { startMock, finishMock } = await import('../src/store/quiz');
    const mock = startMock('NETP', () => 0, 1000);
    await finishMock(mock.id, 2000);
    const reloaded = await db.loadAll();
    expect(reloaded.quiz.mocks.find((sitting) => sitting.id === mock.id)).toMatchObject({ status: 'completed', score: 0 });
  });

  it('serialises restores and flushes pending old writes before replacing the data', async () => {
    const { db, store } = await setup();
    store.startAttempt('NET-001', { mode: 'practice', timerMode: 'stopwatch', randomized: false });
    const first = emptyData();
    first.settings.schedule[0] = 7;
    const second = emptyData();
    second.settings.schedule[0] = 9;
    await Promise.all([store.replaceData(first), store.replaceData(second)]);
    await store.flush();
    const reloaded = await db.loadAll();
    expect(reloaded.attempts).toHaveLength(0);
    expect(reloaded.settings.schedule[0]).toBe(9);
  });
});
