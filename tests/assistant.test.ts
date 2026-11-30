import 'fake-indexeddb/auto';
import { describe, expect, it } from 'vitest';
import { assistantBlocked, assistantRules, ASSISTANT_HISTORY_TURNS, ASSISTANT_MAX_TURNS_SAVED, buildAssistantInput, pageContext, PAGE_TEXT_LIMIT, progressSummary, suggestions } from '../src/core/assistant';
import { emptyData } from '../src/core/model';
import { exportJson, parseBackup } from '../src/store/db';
import * as S from '../src/store/store';
import { clearAssistant, recordAssistantTurn } from '../src/store/assistant';
import { startMock } from '../src/store/quiz';
import { BANK } from '../src/data/questions';

describe('academy-wide tutor context', () => {
  it('summarizes progress for every certification in study order, even with no data', () => {
    const s = progressSummary(emptyData(), Date.now());
    const order = ['CompTIA Network+', 'CompTIA Security+', 'GIAC GICSP', 'CompTIA CySA+', 'GIAC GRID'];
    const at = order.map((n) => s.indexOf(n));
    expect(at.every((i) => i >= 0)).toBe(true);
    expect([...at].sort((a, b) => a - b)).toEqual(at);
    expect(s).toContain('no evidence yet');
    expect(s).toContain('Successful lab attempts overall: 0');
  });

  it('reflects real question evidence and names the weakest objectives', () => {
    const d = emptyData();
    const qs = BANK.filter((q) => q.cert === 'NETP' && q.obj === '2.3');
    d.quiz.answers = qs.map((q, i) => ({ qid: q.id, at: i + 1, correct: false, mode: 'practice' as const }));
    const s = progressSummary(d, Date.now());
    expect(s).toMatch(/weakest: 2\.3 /);
  });

  it('trims page text and flags an unanswered practice question', () => {
    const p = pageContext('Question Bank', 'x'.repeat(PAGE_TEXT_LIMIT + 500), true);
    expect(p).toContain('NOT answered yet');
    expect(p).toContain('(page text truncated)');
    expect(p.length).toBeLessThan(PAGE_TEXT_LIMIT + 400);
    expect(pageContext('Flashcards', '  ', false)).toContain('(no readable text on this page)');
  });

  it('keeps the rules: no answers to unanswered questions, no Azure, no pass predictions', () => {
    const r = assistantRules();
    expect(r).toMatch(/do not say which option is correct/);
    expect(r).toMatch(/Azure/);
    expect(r).toMatch(/never claim they predict an exam result/);
    expect(r).toMatch(/Network\+, Security\+, GIAC GICSP, CompTIA CySA\+ and GIAC GRID/);
  });

  it('builds a memoryless request ending on the question, with recent history only', () => {
    const history = Array.from({ length: 12 }, (_, i) => ({ t: i, q: `q${i}`, a: `a${i}`, page: 'Dashboard' }));
    const msgs = buildAssistantInput('PAGE', 'SUMMARY', history, ' What next? ');
    expect(msgs[0].content).toContain('PAGE');
    expect(msgs[0].content).toContain('SUMMARY');
    expect(msgs.length).toBe(1 + ASSISTANT_HISTORY_TURNS * 2 + 1);
    expect(msgs.at(-1)).toEqual({ role: 'user', content: 'What next?' });
    expect(() => buildAssistantInput('P', 'S', [], ' ')).toThrow();
    expect(suggestions('questions/NETP').length).toBeGreaterThan(0);
  });
});

describe('academy-wide tutor fairness', () => {
  it('is off during a running timed mock or practical exam, and back on after the deadline', () => {
    const now = 1_000_000;
    const d = emptyData();
    expect(assistantBlocked(d, now)).toBeNull();
    d.quiz.mocks = [{ id: 'm', cert: 'NETP', startedAt: now - 10, deadline: now + 60_000, qids: [], answers: {}, order: {}, status: 'in-progress' }];
    expect(assistantBlocked(d, now)).toMatch(/mock/);
    expect(assistantBlocked(d, now + 120_000)).toBeNull();
    d.quiz.mocks = [];
    d.exams = [{ id: 'e', examId: 'PXN-001', startedAt: now - 10, deadline: now + 60_000, status: 'in-progress', sections: [] }];
    expect(assistantBlocked(d, now)).toMatch(/practical exam/);
    d.exams[0].status = 'completed';
    expect(assistantBlocked(d, now)).toBeNull();
  });

  it('blocks as soon as a mock is started through the store', async () => {
    await S.init();
    S.update(() => emptyData());
    startMock('NETP');
    expect(assistantBlocked(S.getData(), Date.now())).toMatch(/mock/);
  });
});

describe('academy-wide tutor store and backups', () => {
  it('saves turns, keeps the newest ones, clears, and survives a backup round trip', async () => {
    await S.init();
    clearAssistant();
    for (let i = 0; i < ASSISTANT_MAX_TURNS_SAVED + 5; i++) recordAssistantTurn(`q${i}`, `a${i}`, 'Dashboard', i);
    const turns = S.getData().tutor.turns;
    expect(turns).toHaveLength(ASSISTANT_MAX_TURNS_SAVED);
    expect(turns[0].q).toBe('q5');
    const restored = parseBackup(exportJson(S.getData()));
    expect(restored.tutor).toEqual(S.getData().tutor);
    const old = JSON.parse(exportJson(S.getData()));
    delete old.data.tutor;
    expect(parseBackup(JSON.stringify(old)).tutor).toEqual({ turns: [] });
    old.data.tutor = { turns: [{ q: 1 }] };
    expect(() => parseBackup(JSON.stringify(old))).toThrow(/tutor/);
    clearAssistant();
    expect(S.getData().tutor.turns).toEqual([]);
  });
});
