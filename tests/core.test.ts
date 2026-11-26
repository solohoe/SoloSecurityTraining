import 'fake-indexeddb/auto';
import { describe, expect, it } from 'vitest';
import * as T from '../src/core/timer';
import { mastery, personalRecords, scheduleAfterAttempt, blankProgress, isIndependent, streaks, completionStatus, DAY } from '../src/core/progress';
import { DEFAULT_SETTINGS, type Attempt } from '../src/core/model';
import { attemptsCsv, exportJson, loadAll, parseBackup } from '../src/store/db';
import * as S from '../src/store/store';
import { FUNCTIONAL } from '../src/labs';
import { cloneTopo } from '../src/engine/network';
import { validate } from '../src/core/validation';
import { runOn } from '../src/labs/functional/common';
import { connect } from '../src/engine/network';

const cfg = DEFAULT_SETTINGS.mastery;

function att(p: Partial<Attempt>): Attempt {
  return {
    id: Math.random().toString(36), labId: 'NET-001', labVersion: 1, attemptNo: 1, seed: 1, randomized: false, mode: 'practice', timerMode: 'stopwatch', difficulty: 'Beginner',
    startedAt: 0, endedAt: 1, status: 'success', timer: T.startTimer('stopwatch', 0), activeMs: 600000, elapsedMs: 600000, score: 100, objectivesPassed: [], validations: [],
    commands: [], configChanges: [], hintLevel: 0, solutionViewed: false, topo: { devices: [], links: [] }, answers: {}, events: [], reflection: '', ...p,
  };
}

describe('timer engine', () => {
  it('tracks active vs elapsed time across pause/resume', () => {
    let s = T.startTimer('stopwatch', 0);
    s = T.pause(s, 60_000);
    s = T.resume(s, 120_000);
    expect(T.activeMs(s, 150_000)).toBe(90_000);
    expect(T.elapsedMs(s, 150_000)).toBe(150_000);
    s = T.stop(s, 180_000);
    expect(T.activeMs(s, 999_999)).toBe(120_000);
  });
  it('exam mode cannot be paused and counts wall-clock time down', () => {
    let s = T.startTimer('exam', 0, 600_000);
    expect(T.pause(s, 1000)).toBe(s);
    expect(T.remainingMs(s, 100_000)).toBe(500_000);
    expect(T.isExpired(s, 600_001)).toBe(true);
  });
  it('recovers after a refresh without counting the time the page was closed', () => {
    let s = T.startTimer('stopwatch', 0);
    s = T.heartbeat(s, 300_000);
    // short refresh keeps running
    expect(T.recover(s, 320_000).running).toBe(true);
    // long gap: counted only up to last heartbeat
    const r = T.recover(s, 10_000_000);
    expect(r.running).toBe(false);
    expect(T.activeMs(r, 10_000_000)).toBe(300_000);
  });
});

describe('mastery', () => {
  it('does not award mastery for speed or volume of guided attempts', () => {
    const many = Array.from({ length: 10 }, (_, i) => att({ mode: 'guided', activeMs: 1000, startedAt: i * DAY * 3, endedAt: i * DAY * 3 + 1 }));
    expect(mastery(many, cfg).level).toBe(2);
  });
  it('requires independent, randomized, delayed review and reflection for level 5', () => {
    const a1 = att({ startedAt: 0, endedAt: 1000 });
    const a2 = att({ startedAt: 2000, endedAt: 3000 });
    const a3 = att({ startedAt: 4000, endedAt: 5000, randomized: true });
    expect(mastery([a1, a2, a3], cfg).level).toBe(4);
    const a4 = att({ startedAt: 5000 + 2 * DAY, endedAt: 6000 + 2 * DAY, reflection: 'I checked interface state, then the mask, then the gateway on both ends.' });
    expect(mastery([a1, a2, a3, a4], cfg).level).toBe(5);
  });
  it('solution viewing or heavy hints are not independent', () => {
    expect(isIndependent(att({ solutionViewed: true }))).toBe(false);
    expect(isIndependent(att({ hintLevel: 4 }))).toBe(false);
    expect(isIndependent(att({ hintLevel: 2 }))).toBe(true);
    expect(completionStatus([att({ mode: 'guided' })], 2)).toBe('completed');
  });
});

describe('review scheduling', () => {
  it('follows the interval ladder and steps back on failure', () => {
    const iv = DEFAULT_SETTINGS.reviewIntervals;
    let p = scheduleAfterAttempt(blankProgress('NET-001'), att({}), iv, 0);
    expect(p.dueAt).toBe(1 * DAY);
    p = scheduleAfterAttempt(p, att({}), iv, 1 * DAY);
    expect(p.reviewStage).toBe(1);
    expect(p.dueAt).toBe(1 * DAY + 3 * DAY);
    // early practice doesn't move the schedule
    expect(scheduleAfterAttempt(p, att({}), iv, 2 * DAY)).toEqual(p);
    p = scheduleAfterAttempt(p, att({ status: 'failed' }), iv, 5 * DAY);
    expect(p.reviewStage).toBe(0);
  });
});

describe('personal records', () => {
  it('compares only equivalent attempts and computes improvement', () => {
    const recs = personalRecords([
      att({ startedAt: 1, activeMs: 25 * 60000 }),
      att({ startedAt: 2, activeMs: 7 * 60000 }),
      att({ startedAt: 3, activeMs: 3 * 60000, mode: 'guided' }),
      att({ startedAt: 4, activeMs: 2 * 60000, timerMode: 'untimed' }),
    ]);
    const main = recs.find((r) => r.key === 'v1|practice|stopwatch|independent')!;
    expect(main.attempts).toHaveLength(2);
    expect(main.improvementPct).toBe(72);
    expect(recs).toHaveLength(3);
  });
  it('streaks count consecutive days', () => {
    const now = new Date('2026-03-10T15:00:00').getTime();
    expect(streaks({ '2026-03-08': 30, '2026-03-09': 10, '2026-03-10': 5, '2026-03-01': 20 }, now)).toEqual({ current: 3, longest: 3 });
  });
});

describe('store: replay, history and persistence', () => {
  it('repeating a lab never deletes history; success auto-validates and is persisted', async () => {
    await S.init();
    const a1 = S.startAttempt('NET-001', { mode: 'practice', timerMode: 'stopwatch', randomized: false });
    // starting again closes the first as abandoned but keeps it
    const a2 = S.startAttempt('NET-001', { mode: 'practice', timerMode: 'stopwatch', randomized: false });
    let d = S.getData();
    expect(d.attempts.find((a) => a.id === a1.id)!.status).toBe('abandoned');
    expect(a2.attemptNo).toBe(2);
    // a failing validation does not end a practice attempt
    expect(S.validateAttempt(a2.id).allPass).toBe(false);
    expect(S.getData().attempts.find((a) => a.id === a2.id)!.status).toBe('in-progress');
    // solve through the real CLI, then validate
    const sc = S.scenarioFor(a2);
    const sol = sc.solve(cloneTopo(a2.topo));
    S.updateAttempt(a2.id, (a) => ({ ...a, topo: sol.topo, events: sol.events }));
    expect(S.validateAttempt(a2.id).allPass).toBe(true);
    d = S.getData();
    const done = d.attempts.find((a) => a.id === a2.id)!;
    expect(done.status).toBe('success');
    expect(done.score).toBe(100);
    expect(d.labs['NET-001'].dueAt).toBeGreaterThan(Date.now());
    // a third attempt (replay) is allowed and history preserved
    S.startAttempt('NET-001', { mode: 'challenge', timerMode: 'untimed', randomized: true });
    expect(S.getData().attempts.filter((a) => a.labId === 'NET-001')).toHaveLength(3);
    await S.flush();
    const reloaded = await loadAll();
    expect(reloaded.attempts.filter((a) => a.labId === 'NET-001')).toHaveLength(3);
  });

  it('exam submission records failed objectives as mistakes', async () => {
    const a = S.startAttempt('NET-005', { mode: 'exam', timerMode: 'exam', randomized: true });
    expect(a.timerMode).toBe('exam');
    const r = S.validateAttempt(a.id, true);
    expect(r.allPass).toBe(false);
    const d = S.getData();
    expect(d.attempts.find((x) => x.id === a.id)!.status).toBe('failed');
    expect(d.mistakes.filter((m) => m.attemptId === a.id).length).toBe(r.total - r.passed);
  });

  it('JSON backup round-trips and CSV export has one row per attempt', () => {
    const d = S.getData();
    const back = parseBackup(exportJson(d));
    expect(back.attempts.length).toBe(d.attempts.length);
    expect(attemptsCsv(d.attempts).split('\n')).toHaveLength(d.attempts.length + 1);
    expect(() => parseBackup('{"foo":1}')).toThrow();
  });
});

describe('multiple valid solutions are accepted', () => {
  it('NET-001 accepts any same-subnet addressing and either host can ping', () => {
    const lab = FUNCTIONAL['NET-001'];
    const sc = lab.generate(lab.canonicalSeed, 'practice');
    const net = sc.brief.match(/(\d+\.\d+\.\d+)\.0\/24/)![1];
    let t = cloneTopo(sc.topology);
    connect(t, { dev: 'hostB', iface: t.devices[1].ifaces[0].name }, { dev: 'hostA', iface: 'eth0' });
    const ev: any[] = [];
    t = runOn(t, 'hostA', [`sudo ifconfig eth0 ${net}.130 netmask 255.255.255.128 up`]);
    t = runOn(t, 'hostB', [`sudo ip addr add ${net}.200/25 dev eth0`, `ping -c 1 ${net}.130`], ev);
    expect(validate(sc, { topo: t, answers: {}, events: ev }).allPass).toBe(true);
    // different subnets inside the /24 must fail
    let bad = runOn(t, 'hostA', ['sudo ip addr flush dev eth0', `sudo ip addr add ${net}.10/25 dev eth0`]);
    expect(validate(sc, { topo: bad, answers: {}, events: ev }).allPass).toBe(false);
  });
});
