// Validation engine: evaluates each objective against the live state (topology, answers, events).
// Order of commands is irrelevant – only the resulting state is checked.

import type { CheckCtx, Scenario } from '../labs/types';

export interface ObjectiveResult {
  id: string;
  text: string;
  pass: boolean;
  detail: string;
  explain: string;
}

export interface ValidationReport {
  at: number;
  results: ObjectiveResult[];
  passed: number;
  total: number;
  allPass: boolean;
}

export function validate(scenario: Scenario, ctx: CheckCtx): ValidationReport {
  const results = scenario.tasks.map((t) => {
    let r;
    try {
      r = t.check(ctx);
    } catch (e) {
      r = { pass: false, detail: `Validation error: ${(e as Error).message}` };
    }
    return { id: t.id, text: t.text, pass: r.pass, detail: r.detail, explain: t.explain };
  });
  const passed = results.filter((r) => r.pass).length;
  return { at: Date.now(), results, passed, total: results.length, allPass: passed === results.length };
}

/**
 * Score: correctness first. 100 × objectives passed, minus assistance penalties.
 * Time is never part of the score, so speed can't compensate for errors.
 */
export function scoreAttempt(report: ValidationReport, hintLevel: number, solutionViewed: boolean): number {
  const base = (report.passed / Math.max(1, report.total)) * 100;
  const hintPenalty = [0, 0, 5, 10, 20, 40][Math.min(5, hintLevel)] ?? 0;
  let s = base - hintPenalty;
  if (solutionViewed) s = Math.min(s, 50);
  return Math.max(0, Math.round(s));
}
