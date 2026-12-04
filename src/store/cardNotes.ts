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

/** Erase the answers for the given cards (the cards currently shown). Returns how many were erased. */
export function eraseCardNotes(cardIds: string[]): number {
  let n = 0;
  update((d) => {
    const next = { ...(d.cardNotes ?? {}) };
    for (const id of cardIds) if (id in next) { delete next[id]; n++; }
    return n ? { ...d, cardNotes: next } : d;
  });
  return n;
}
