// Academy-wide AI tutor (0.25.0): what Claude reads when the learner asks a question from any page.
//
// Each request carries the tutor's rules, a short summary of the learner's progress, the text of the page they are
// looking at, and the recent conversation. Like the lab tutor (core/tutor.ts) it runs only through the `sample`
// capability of the published Claude artifact. This module is pure and testable.
//
// Fairness: the tutor is off while a timed mock or practical exam is running, and it does not reveal the answer to a
// Question Bank practice question that has not been answered yet. Inside a lab workspace the lab tutor (with its
// hint-level rule) is used instead.

import type { AppData, TutorChatTurn } from './model';
import type { CertId } from '../labs/types';
import { CERTS } from '../labs/catalog';
import { BANK } from '../data/questions';
import { labRows } from './progress';
import { readiness } from './quiz';
import { STUDY_ORDER, studyReadiness } from './study';
import type { TutorMessage } from './tutor';

export const ASSISTANT_HISTORY_TURNS = 8;
export const ASSISTANT_MAX_TURNS_SAVED = 60;
export const PAGE_TEXT_LIMIT = 12000;

/** Why the academy-wide tutor is off right now, or null. */
export function assistantBlocked(data: AppData, now: number): string | null {
  if ((data.quiz?.mocks ?? []).some((m) => m.status === 'in-progress' && now <= m.deadline)) {
    return 'The tutor is off while a timed mock exam is running. Finish or abandon the mock, then review it with the tutor.';
  }
  if ((data.exams ?? []).some((e) => e.status === 'in-progress' && now <= e.deadline)) {
    return 'The tutor is off while a practical exam is running. It is available again once the sitting ends.';
  }
  return null;
}

/** A short, factual summary of the learner's progress for every certification (in study order). */
export function progressSummary(data: AppData, now: number): string {
  const rows = labRows(data, now);
  const status = new Map(rows.map((r) => [r.id, r.status]));
  const lines: string[] = [];
  for (const cert of STUDY_ORDER as CertId[]) {
    const name = CERTS.find((c) => c.id === cert)?.name ?? cert;
    const s = studyReadiness(cert, data, now);
    const obj = readiness(cert, BANK, data, (id) => status.get(id) ?? 'not-started');
    const weak = obj
      .filter((o) => o.readiness !== null)
      .sort((a, b) => (a.readiness ?? 0) - (b.readiness ?? 0))
      .slice(0, 3)
      .map((o) => `${o.obj} ${o.title} (${o.readiness}%)`);
    const unseen = obj.filter((o) => o.readiness === null).length;
    const mock = s.mocks[0];
    lines.push(
      `- ${name}: question-bank readiness ${s.hasQuestionEvidence ? s.questionReadiness + '%' : 'no evidence yet'}; mapped labs ${s.labDone}/${s.labTotal}; ` +
        `last mock ${mock ? `${mock.score}% (target ${s.mockTarget}%)` : 'none'}; ${unseen}/${obj.length} objectives without evidence` +
        (weak.length ? `; weakest: ${weak.join('; ')}` : ''),
    );
  }
  const due = rows.filter((r) => r.reviewDue).map((r) => r.id);
  if (due.length) lines.push(`- Lab reviews due: ${due.slice(0, 8).join(', ')}${due.length > 8 ? ` and ${due.length - 8} more` : ''}`);
  const mistakes = [...(data.mistakes ?? [])].sort((a, b) => b.at - a.at).slice(0, 5);
  if (mistakes.length) lines.push(`- Recent lab mistakes: ${mistakes.map((m) => `${m.labId} "${m.text}"`).join('; ')}`);
  const done = data.attempts.filter((a) => a.status === 'success').length;
  lines.push(`- Successful lab attempts overall: ${done}`);
  return lines.join('\n');
}

/** Trim the visible page text to something small enough to send. */
export function pageContext(title: string, text: string, unanswered: boolean): string {
  let t = text.replace(/[ \t]+\n/g, '\n').replace(/\n{3,}/g, '\n\n').trim();
  if (t.length > PAGE_TEXT_LIMIT) t = t.slice(0, PAGE_TEXT_LIMIT) + '\n…(page text truncated)';
  return `Page: ${title || 'Cyber Training Academy'}${unanswered ? '\nNOTE: the page shows a Question Bank practice question the learner has NOT answered yet.' : ''}\n\n${t || '(no readable text on this page)'}`;
}

export function assistantRules(): string {
  return [
    'You are the AI tutor of Cyber Training Academy, a hands-on training app with simulated labs, a question bank, study guides, flashcards and projects.',
    'The learner is an IT support professional studying, in this order, for CompTIA Network+, Security+, GIAC GICSP, CompTIA CySA+ and GIAC GRID, aiming for an ICS/OT security career. Never bring in Microsoft Azure-specific material; keep cloud topics vendor-neutral.',
    'Use the page text and the progress summary below. When the learner says "this", they mean what is on the page. Do not invent progress numbers or page content.',
    'Teach: explain clearly in plain language, define jargon, use short examples (subnets, packets, logs, Modbus registers) and analogies when helpful. Keep answers short: a few short paragraphs or a short list. Use Markdown sparingly (short lists, **bold** for key terms, `code` for commands).',
    'You can quiz the learner (one question at a time, then wait for their answer), suggest what to study next based on the summary, and point to academy features: Study Guide, Question Bank, Flashcards, Lab Library, Review Coach, Practical Exams.',
    'If the page shows a practice question the learner has NOT answered yet, help them reason about it (concepts, how to eliminate options) but do not say which option is correct. Once they have answered, explain freely.',
    'Academy scores and readiness are study aids; never claim they predict an exam result. Exam questions in this app are original practice items.',
    'Ethics and safety: assessment content is for authorized, in-scope work only; never help attack real systems or build cracking/exploitation tooling. For ICS/OT, stay safety-first and prefer passive methods.',
    'If you are not sure about a fact (especially exam details that change, like question counts or passing scores), say so and suggest checking the official exam outline.',
  ].join('\n');
}

export function buildAssistantInput(page: string, summary: string, history: TutorChatTurn[], question: string): TutorMessage[] {
  const q = question.trim();
  if (!q) throw new Error('empty question');
  const msgs: TutorMessage[] = [
    { role: 'user', content: `${assistantRules()}\n\n=== LEARNER PROGRESS ===\n${summary}\n\n=== CURRENT PAGE ===\n${page}\n=== END ===\n\nThe learner's questions follow.` },
  ];
  for (const h of history.slice(-ASSISTANT_HISTORY_TURNS)) {
    if (!h.q.trim() || !h.a.trim()) continue;
    msgs.push({ role: 'user', content: h.q }, { role: 'assistant', content: h.a });
  }
  msgs.push({ role: 'user', content: q });
  return msgs;
}

/** Quick prompts offered as buttons, depending on the page. */
export function suggestions(route: string): string[] {
  const page = route.split('/')[0];
  if (page === 'questions') return ['Explain the idea behind this question', 'Quiz me on my weakest objective'];
  if (page === 'study') return ['Explain this topic more simply', 'Quiz me on this topic'];
  if (page === 'flashcards') return ['Give me a memory trick for this card', 'Quiz me on this deck'];
  if (page === 'projects') return ['What should I look at next in this investigation?', 'How do I write a good incident summary?'];
  if (page === 'certs' || page === 'dashboard' || page === '' || page === 'study-plan') return ['What should I study this week?', 'Which objectives are weakest?'];
  return ['What should I study next?', 'Explain what this page is for'];
}

