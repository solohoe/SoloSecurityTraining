import 'fake-indexeddb/auto';
import { describe, expect, it } from 'vitest';
import { FUNCTIONAL } from '../src/labs';
import { validate, scoreAttempt } from '../src/core/validation';
import { isIndependent } from '../src/core/progress';
import { buildTutorContext, buildTutorInput, tutorBlocked, tutorErrorText, tutorPhase, tutorRules, TUTOR_HINT_LEVEL, TUTOR_HISTORY_TURNS } from '../src/core/tutor';
import { claudeUse } from '../src/store/cloud';
import { attemptsCsv } from '../src/store/db';
import * as S from '../src/store/store';
import { clearTutor, markTutorHelp, recordTutorTurn } from '../src/store/tutor';
import { cloneTopo } from '../src/engine/network';

function ctxFor(labId: string, mode: 'practice' | 'exam' = 'practice') {
  const a = S.startAttempt(labId, { mode, timerMode: mode === 'exam' ? 'exam' : 'stopwatch', randomized: false });
  const lab = FUNCTIONAL[labId];
  const sc = S.scenarioFor(a);
  const report = validate(sc, { topo: a.topo, answers: a.answers, events: a.events });
  return { a, lab, sc, report, text: buildTutorContext({ meta: lab.meta, concept: lab.concept, scenario: sc, attempt: a, report }) };
}

describe('AI tutor context', () => {
  it('carries the tasks with live check results, devices and commands, but no solution during an attempt', async () => {
    await S.init();
    const { a, sc, text } = ctxFor('NET-002');
    for (const t of sc.tasks) expect(text).toContain(t.text);
    expect(text).toContain('[NOT YET]');
    for (const d of a.topo.devices) expect(text).toContain(`- ${d.hostname} (`);
    expect(text).not.toContain('REFERENCE SOLUTION');
    expect(text).not.toContain(sc.solution);
    expect(tutorPhase(a)).toBe('during');
  });

  it('reflects the live state: tasks pass once the lab is really solved', async () => {
    await S.init();
    const { a, lab, sc } = ctxFor('NET-001');
    const sol = sc.solve(cloneTopo(a.topo));
    const solved = { ...a, topo: sol.topo, events: sol.events, answers: sol.answers };
    const report = validate(sc, { topo: solved.topo, answers: solved.answers, events: solved.events });
    const text = buildTutorContext({ meta: lab.meta, concept: lab.concept, scenario: sc, attempt: solved, report });
    expect(report.allPass).toBe(true);
    expect(text).not.toContain('[NOT YET]');
  });

  it('includes the reference solution only after the attempt has ended (debrief)', async () => {
    await S.init();
    const { a, lab, sc, report } = ctxFor('NET-002');
    const ended = { ...a, status: 'failed' as const };
    expect(tutorPhase(ended)).toBe('after');
    expect(buildTutorContext({ meta: lab.meta, concept: lab.concept, scenario: sc, attempt: ended, report })).toContain('REFERENCE SOLUTION');
  });

  it('leaves out simulated file systems and stays small for every lab', async () => {
    await S.init();
    const { text } = ctxFor('LNX-001');
    expect(text).toContain('runs a simulated Linux OS');
    expect(text).not.toMatch(/root:x:0:0/);
    for (const id of Object.keys(FUNCTIONAL)) {
      const lab = FUNCTIONAL[id];
      const sc = lab.generate(lab.canonicalSeed, 'practice');
      const fake = { status: 'in-progress', mode: 'practice', topo: sc.topology, answers: {}, events: [], commands: [], hintLevel: 0 } as any;
      const report = validate(sc, { topo: sc.topology, answers: {}, events: [] });
      const t = buildTutorContext({ meta: lab.meta, concept: lab.concept, scenario: sc, attempt: fake, report });
      expect(new TextEncoder().encode(t).length, id).toBeLessThan(200_000);
    }
  });
});

describe('AI tutor request and rules', () => {
  it('builds a memoryless turn list that starts and ends with the learner and keeps recent history only', () => {
    const history = Array.from({ length: 10 }, (_, i) => ({ t: i, q: `q${i}`, a: `a${i}` }));
    const msgs = buildTutorInput('CTX', 'during', history, '  Why does PC1 fail?  ');
    expect(msgs[0].role).toBe('user');
    expect(msgs[0].content).toContain('CTX');
    expect(msgs.at(-1)).toEqual({ role: 'user', content: 'Why does PC1 fail?' });
    expect(msgs.length).toBe(1 + TUTOR_HISTORY_TURNS * 2 + 1);
    expect(msgs[1].content).toBe(`q${10 - TUTOR_HISTORY_TURNS}`);
    expect(() => buildTutorInput('CTX', 'during', [], '   ')).toThrow();
  });

  it('coaches during an attempt and debriefs after it', () => {
    expect(tutorRules('during')).toMatch(/Never give the exact configuration commands/);
    expect(tutorRules('during')).toMatch(/Hint 5/);
    expect(tutorRules('after')).toMatch(/may explain the full solution/);
    for (const p of ['during', 'after'] as const) expect(tutorRules(p)).toMatch(/SIMULATED devices/);
  });

  it('is off during a running exam but available for the debrief', async () => {
    await S.init();
    const { a } = ctxFor('NET-001', 'exam');
    expect(tutorBlocked(a)).toMatch(/exam/);
    expect(tutorBlocked({ ...a, status: 'failed' })).toBeNull();
    expect(tutorBlocked({ ...a, mode: 'practice' })).toBeNull();
  });

  it('maps runtime errors to messages and hides the tutor only for permanent ones', () => {
    expect(tutorErrorText('not_granted').hide).toBe(true);
    expect(tutorErrorText('rate_limited').hide).toBe(false);
    expect(tutorErrorText('something_new').text).toMatch(/could not answer/);
  });

  it('reports the tutor as unavailable outside Claude', async () => {
    expect((globalThis as any).claude).toBeUndefined();
    expect(await claudeUse('sample')).toBeNull();
  });
});

describe('AI tutor store', () => {
  it('counts help during an attempt as hint level 3 and saves the conversation', async () => {
    await S.init();
    const { a } = ctxFor('NET-001');
    markTutorHelp(a.id);
    recordTutorTurn(a.id, 'Where do I look?', 'Check the IP settings on PC1.', 'during', 5);
    let cur = S.getData().attempts.find((x) => x.id === a.id)!;
    expect(cur.hintLevel).toBe(TUTOR_HINT_LEVEL);
    expect(cur.tutor).toEqual([{ t: 5, q: 'Where do I look?', a: 'Check the IP settings on PC1.', phase: 'during' }]);
    // the score and independence follow the hint level, exactly like the built-in hint 3
    const sc = S.scenarioFor(cur);
    const sol = sc.solve(cloneTopo(cur.topo));
    S.updateAttempt(a.id, (x) => ({ ...x, topo: sol.topo, events: sol.events, answers: sol.answers }));
    expect(S.validateAttempt(a.id).allPass).toBe(true);
    cur = S.getData().attempts.find((x) => x.id === a.id)!;
    expect(cur.score).toBe(scoreAttempt({ passed: 1, total: 1 } as any, TUTOR_HINT_LEVEL, false));
    expect(isIndependent(cur)).toBe(false);
    // a debrief after the attempt does not change the hint level
    markTutorHelp(a.id);
    recordTutorTurn(a.id, 'Why?', 'Because…', 'after', 9);
    cur = S.getData().attempts.find((x) => x.id === a.id)!;
    expect(cur.hintLevel).toBe(TUTOR_HINT_LEVEL);
    expect(cur.tutor).toHaveLength(2);
    expect(attemptsCsv([cur]).split('\n')[1].split(',').at(-1)).toBe('2');
    clearTutor(a.id);
    expect(S.getData().attempts.find((x) => x.id === a.id)!.tutor).toEqual([]);
  });

  it('never lowers a higher hint level and leaves attempts without tutor data untouched', async () => {
    await S.init();
    const { a } = ctxFor('NET-001');
    S.updateAttempt(a.id, (x) => ({ ...x, hintLevel: 5, solutionViewed: true }));
    markTutorHelp(a.id);
    const cur = S.getData().attempts.find((x) => x.id === a.id)!;
    expect(cur.hintLevel).toBe(5);
    expect(cur.tutor).toBeUndefined();
  });
});
