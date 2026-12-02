import type { CertId } from '../labs/types';
import type { Note } from '../core/model';
import { makeNote, STUDY_NOTE_TAG, type NoteSource } from '../core/studyNotes';
import { update } from './store';

/** Save a new note, or update an existing one (editing keeps its id, tags and creation time). */
export function publishNote(source: NoteSource, cert: CertId | undefined, title: string, body: string, topic: string | undefined, editingId?: string, now = Date.now()): Note {
  if (!body.trim()) throw new Error('empty note');
  let saved!: Note;
  update((d) => {
    const existing = editingId ? d.notes.find((n) => n.id === editingId) : undefined;
    if (existing) {
      saved = { ...existing, title: title.trim() || existing.title, body: body.trimEnd(), updatedAt: now };
      return { ...d, notes: d.notes.map((n) => (n.id === existing.id ? saved : n)) };
    }
    saved = makeNote(source, cert, title, body, topic, now);
    return { ...d, notes: [...d.notes, saved] };
  });
  return saved;
}

export const publishStudyNote = (cert: CertId, title: string, body: string, topic: string | undefined, editingId?: string, now = Date.now()) =>
  publishNote(STUDY_NOTE_TAG, cert, title, body, topic, editingId, now);

export function deleteStudyNote(id: string) {
  update((d) => ({ ...d, notes: d.notes.filter((n) => n.id !== id) }));
}
