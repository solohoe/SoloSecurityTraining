// Academy-wide AI tutor store actions (0.25.0): one saved conversation, kept short.
import { ASSISTANT_MAX_TURNS_SAVED } from '../core/assistant';
import { update } from './store';

export function recordAssistantTurn(q: string, a: string, page: string, now = Date.now()) {
  update((d) => {
    const turns = [...(d.tutor?.turns ?? []), { t: now, q, a, page }].slice(-ASSISTANT_MAX_TURNS_SAVED);
    return { ...d, tutor: { turns } };
  });
}

export function clearAssistant() {
  update((d) => ({ ...d, tutor: { turns: [] } }));
}
