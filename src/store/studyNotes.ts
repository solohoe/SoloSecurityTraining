import type { CertId } from '../labs/types';
import type { Note } from '../core/model';
import { makeStudyNote } from '../core/studyNotes';
import { update } from './store';

/** Save a new study note, or update an existing one (editing keeps its id and creation time). */
export function publishStudyNote(cert: CertId, title: string, body: string, topic: string | undefined, editingId?: string, now = Date.now()): Note {
  if (!body.trim()) throw new Error('empty note');
  let saved!: Note;
  update((d) => {
    const existing = editingId ? d.notes.find((n) => n.id === editingId) : undefined;
    if (existing) {
      saved = { ...existing, title: title.trim() || existing.title, body: body.trimEnd(), updatedAt: now };
      return { ...d, notes: d.notes.map((n) => (n.id === existing.id ? saved : n)) };
    }
    saved = makeStudyNote(cert, title, body, topic, now);
    return { ...d, notes: [...d.notes, saved] };
  });
  return saved;
}

export function deleteStudyNote(id: string) {
  update((d) => ({ ...d, notes: d.notes.filter((n) => n.id !== id) }));
}
