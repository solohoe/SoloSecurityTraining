// What the learner writes beside each flashcard (0.30.0). Stored per card id; an empty box removes the entry.
import { update } from './store';

export function setCardNote(cardId: string, text: string) {
  update((d) => {
    const next = { ...(d.cardNotes ?? {}) };
    if (text.trim()) next[cardId] = text;
    else delete next[cardId];
    return { ...d, cardNotes: next };
  });
}
