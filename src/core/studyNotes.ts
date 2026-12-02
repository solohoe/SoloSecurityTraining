// Study notes (0.26.0 Study Guide, 0.28.0 Flashcards): notes written while studying are saved as Knowledge Base
// notes tagged with where they were written ("study-guide" or "flashcards"), the certification when one is
// selected, and the topic or deck. They also appear (searchable, exportable) in the Knowledge Base, in backups
// and in sync.
import { uid, type Note } from './model';
import type { CertId } from '../labs/types';

export const STUDY_NOTE_TAG = 'study-guide';
export const FLASH_NOTE_TAG = 'flashcards';
export type NoteSource = typeof STUDY_NOTE_TAG | typeof FLASH_NOTE_TAG;

export function studyNoteTitle(label: string, topic: string | undefined, now: number) {
  const day = new Date(now).toLocaleDateString(undefined, { day: 'numeric', month: 'short', year: 'numeric' });
  return `${label}${topic ? ` · ${topic}` : ''} · ${day}`;
}

export function makeNote(source: NoteSource, cert: CertId | undefined, title: string, body: string, topic: string | undefined, now: number): Note {
  return {
    id: uid('note'),
    title: title.trim() || (source === FLASH_NOTE_TAG ? 'Flashcard notes' : 'Study notes'),
    body: body.trimEnd(),
    tags: [source, ...(cert ? [cert] : []), ...(topic ? [topic] : [])],
    labIds: [],
    createdAt: now,
    updatedAt: now,
  };
}

export const makeStudyNote = (cert: CertId, title: string, body: string, topic: string | undefined, now: number) =>
  makeNote(STUDY_NOTE_TAG, cert, title, body, topic, now);

/** Notes written in one place, optionally for one certification, newest first. */
export function notesFor(notes: Note[], source: NoteSource, cert?: CertId): Note[] {
  return notes.filter((n) => n.tags.includes(source) && (!cert || n.tags.includes(cert))).sort((a, b) => b.updatedAt - a.updatedAt);
}

/** Study Guide notes for one certification, newest first. */
export const studyNotesFor = (notes: Note[], cert: CertId) => notesFor(notes, STUDY_NOTE_TAG, cert);

/** The topic or deck a note was written on (the tag after the source and certification), if any. */
export function noteTopic(n: Note, source: NoteSource, certs: readonly string[]): string | undefined {
  return n.tags.filter((t) => t !== source && !certs.includes(t))[0];
}

export function studyNoteTopic(n: Note, cert: CertId): string | undefined {
  return n.tags.filter((t) => t !== STUDY_NOTE_TAG && t !== cert)[0];
}
