// AI tutor store actions (0.24.0): the conversation is saved on the attempt, and help during a running attempt
// counts as hint level 3, like the built-in "Area to investigate" hint.
import { TUTOR_HINT_LEVEL, type TutorPhase } from '../core/tutor';
import { getData, updateAttempt } from './store';

/** Record that the learner asked the tutor while the attempt is running (raises the hint level to 3). */
export function markTutorHelp(attemptId: string) {
  updateAttempt(attemptId, (x) => (x.status === 'in-progress' ? { ...x, hintLevel: Math.max(x.hintLevel, TUTOR_HINT_LEVEL) } : x));
}

/** Save one answered question on the attempt. */
export function recordTutorTurn(attemptId: string, q: string, a: string, phase: TutorPhase, now = Date.now()) {
  updateAttempt(attemptId, (x) => ({ ...x, tutor: [...(x.tutor ?? []), { t: now, q, a, phase }] }));
}

/** Remove the saved conversation (the hint level already recorded stays). */
export function clearTutor(attemptId: string) {
  updateAttempt(attemptId, (x) => ({ ...x, tutor: [] }));
}

export function tutorTurns(attemptId: string) {
  return getData().attempts.find((a) => a.id === attemptId)?.tutor ?? [];
}
