// AI tutor (0.24.0): builds what Claude reads when the learner asks for help in a lab.
//
// The tutor runs only when the academy is opened through Claude as a published artifact (the `sample` runtime
// capability, on the viewer's own Claude account). Each call is memoryless, so every request carries the tutor's
// rules, the lab context and the conversation so far. This module is pure (no React, no runtime calls) so it can
// be tested.
//
// Fairness rules:
// - Exam mode: no tutor while the attempt is running (exams allow no hints either).
// - During an attempt the tutor coaches (concepts, where to look, what to check) and never gives the exact fix.
//   Asking counts as hint level 3 ("Area to investigate"), so it is recorded and affects the score like that hint.
// - After an attempt has ended the tutor may explain the full solution (debrief), with no effect on the score.

import type { Attempt } from './model';
import type { Scenario } from '../labs/types';
import type { LabMeta } from '../labs/types';
import type { Device } from '../engine/types';
import type { ValidationReport } from './validation';

export interface TutorTurn {
  t: number;
  q: string;
  a: string;
  phase?: TutorPhase;
}

export interface TutorMessage {
  role: 'user' | 'assistant';
  content: string;
}

/** The hint level a tutor question counts as while an attempt is running. */
export const TUTOR_HINT_LEVEL = 3;
/** Conversation turns sent with each question (older turns are dropped to keep requests small). */
export const TUTOR_HISTORY_TURNS = 6;
const MAX_DEVICE_CHARS = 2500;
const MAX_CONTEXT_CHARS = 60000;

export type TutorPhase = 'during' | 'after';

export function tutorPhase(a: Attempt): TutorPhase {
  return a.status === 'in-progress' ? 'during' : 'after';
}

/** Why the tutor cannot be used for this attempt right now, or null when it can. */
export function tutorBlocked(a: Attempt): string | null {
  if (a.mode === 'exam' && a.status === 'in-progress') return 'The tutor is off during exam mode, like hints. It is available for a debrief once you submit.';
  return null;
}

/** Fields that are large or not useful to the tutor (file systems, captures, caches). */
const HEAVY = new Set(['sys', 'win', 'ad', 'ics', 'capture', 'x', 'y', 'id']);

function compact(v: unknown): unknown {
  if (Array.isArray(v)) return v.map(compact);
  if (v && typeof v === 'object') {
    const out: Record<string, unknown> = {};
    for (const [k, x] of Object.entries(v)) {
      if (x === undefined || x === null || x === false) continue;
      if (Array.isArray(x) && x.length === 0) continue;
      out[k] = compact(x);
    }
    return out;
  }
  return v;
}

/** A compact, readable summary of one device's network configuration (no file systems or captures). */
export function summarizeDevice(d: Device): string {
  const base: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(d)) if (!HEAVY.has(k)) base[k] = v;
  base.ifaces = d.ifaces.map((i) => {
    const { mac, ...rest } = i;
    void mac;
    return rest;
  });
  let s = JSON.stringify(compact(base));
  if (s.length > MAX_DEVICE_CHARS) s = s.slice(0, MAX_DEVICE_CHARS) + ' …(truncated)';
  const extra: string[] = [];
  if (d.sys) extra.push('runs a simulated Linux OS (files, users, services, logs)');
  if (d.win) extra.push('runs a simulated Windows OS');
  if (d.ad) extra.push('hosts an Active Directory domain');
  if (d.ics) extra.push('is an industrial controller (PLC/RTU)');
  return `- ${d.hostname} (${d.kind}${d.os ? ', ' + d.os : ''})${extra.length ? ' – ' + extra.join('; ') : ''}\n  ${s}`;
}

export interface TutorContextInput {
  meta: LabMeta;
  concept: string;
  scenario: Scenario;
  attempt: Attempt;
  report: ValidationReport;
}

/** Everything the tutor knows about the lab and the learner's current state, as plain text. */
export function buildTutorContext({ meta, concept, scenario, attempt, report }: TutorContextInput): string {
  const phase = tutorPhase(attempt);
  const lines: string[] = [];
  lines.push(`LAB ${meta.id}: ${meta.title} (${meta.difficulty}, mode: ${attempt.mode}, attempt status: ${attempt.status})`);
  lines.push(`Concept: ${concept}`);
  lines.push(`Brief: ${scenario.brief}`);
  lines.push('');
  lines.push('TASKS and their CURRENT automatic check results (checked against the live simulated state just now):');
  for (const r of report.results) lines.push(`- [${r.pass ? 'PASS' : 'NOT YET'}] ${r.text}\n  check detail: ${r.detail}\n  why it matters: ${r.explain}`);
  if (scenario.answers.length) {
    lines.push('');
    lines.push('ANSWER FIELDS (learner entries):');
    for (const f of scenario.answers) lines.push(`- ${f.label}: ${attempt.answers[f.id] ? JSON.stringify(attempt.answers[f.id]) : '(empty)'}`);
  }
  lines.push('');
  lines.push('DEVICES (current configuration):');
  for (const d of attempt.topo.devices) lines.push(summarizeDevice(d));
  const cmds = attempt.commands.slice(-25);
  if (cmds.length) {
    lines.push('');
    lines.push(`LAST ${cmds.length} COMMANDS the learner typed (oldest first):`);
    for (const c of cmds) lines.push(`- [${c.device}] ${c.cmd}`);
  }
  lines.push('');
  lines.push(`Built-in hints revealed so far: ${attempt.hintLevel} of 5.`);
  if (phase === 'after') {
    lines.push('');
    lines.push('REFERENCE SOLUTION (the attempt has ended, so you may explain it):');
    lines.push(scenario.solution);
  }
  let text = lines.join('\n');
  if (text.length > MAX_CONTEXT_CHARS) text = text.slice(0, MAX_CONTEXT_CHARS) + '\n…(context truncated)';
  return text;
}

/** Standing instructions for the tutor. */
export function tutorRules(phase: TutorPhase): string {
  const common = [
    'You are the AI tutor inside Cyber Training Academy, a hands-on training app where every lab runs on SIMULATED devices in the browser (no real hosts).',
    'The learner is an IT support professional studying for Network+, Security+, GICSP, CySA+ and GRID, moving into ICS/OT security.',
    'Use only the lab context below and general knowledge. The check results are the ground truth of what is still wrong; do not claim a task passes or fails unless the check result says so.',
    'Keep answers short and practical: a few short paragraphs or a short list, plain language, define jargon briefly. Use Markdown sparingly (short lists and `code` for command names).',
    'The simulator supports a documented subset of each tool. If you are unsure a command exists in it, say so and suggest the learner try it or check the Command Library.',
    'Safety and ethics: assessment labs are authorized and in-scope only; never help with attacks outside the lab or with cracking/exploitation tooling. In ICS/OT labs stay safety-first: prefer passive observation, never suggest writes to controllers unless a task requires it.',
    'Do not invent lab details that are not in the context.',
  ];
  const during = [
    'The attempt is IN PROGRESS. Coach, do not solve: explain the concept, point to the area or device to investigate, and suggest what to check or which kind of command shows it (for example "look at the routing table on R2").',
    'Never give the exact configuration commands, values or answers that complete a task. If the learner asks for the solution, explain that they can reveal Hint 5 (the full solution) in the Hints tab, which caps the score at 50, and offer a smaller nudge instead.',
    'If everything passes, say so and suggest validating.',
  ];
  const after = [
    'The attempt has ENDED. This is a debrief: you may explain the full solution, why each step works, and what the learner missed, using the reference solution and the check results.',
    'Finish with one short tip for next time.',
  ];
  return [...common, ...(phase === 'during' ? during : after)].join('\n');
}

/**
 * The memoryless request for one tutor question: a leading instructions turn (rules + lab context), then the
 * recent conversation, ending on the new question.
 */
export function buildTutorInput(context: string, phase: TutorPhase, history: TutorTurn[], question: string): TutorMessage[] {
  const q = question.trim();
  if (!q) throw new Error('empty question');
  const msgs: TutorMessage[] = [{ role: 'user', content: `${tutorRules(phase)}\n\n=== LAB CONTEXT ===\n${context}\n=== END OF LAB CONTEXT ===\n\nThe learner's questions follow.` }];
  for (const h of history.slice(-TUTOR_HISTORY_TURNS)) {
    if (!h.q.trim() || !h.a.trim()) continue;
    msgs.push({ role: 'user', content: h.q }, { role: 'assistant', content: h.a });
  }
  msgs.push({ role: 'user', content: q });
  return msgs;
}

/** Viewer-facing text for a sample error code. */
export function tutorErrorText(code: string | undefined): { text: string; hide: boolean } {
  switch (code) {
    case 'not_granted':
    case 'sampling_disabled':
    case 'not_declared':
    case 'capability_disabled':
    case 'capability_removed':
      return { text: 'The tutor is not allowed to use Claude in this view. You can change this in the artifact’s permissions. Built-in hints still work.', hide: true };
    case 'rate_limited':
      return { text: 'Claude usage limit reached for now. Try again later; built-in hints still work.', hide: false };
    case 'session_expired':
      return { text: 'Your Claude session expired. Sign in again, then ask again.', hide: false };
    case 'refused':
      return { text: 'Claude declined to answer that. Try rephrasing the question about the lab.', hide: false };
    case 'prompt_too_large':
      return { text: 'This lab’s context is too large to send. Clear the conversation and ask again.', hide: false };
    case 'cancelled':
      return { text: '', hide: false };
    default:
      return { text: 'The tutor could not answer just now. Try again in a moment.', hide: false };
  }
}
