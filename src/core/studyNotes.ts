// Study Guide notes (0.26.0): notes written while studying are saved as Knowledge Base notes tagged
// "study-guide" plus the certification, so they also appear (searchable, exportable) in the Knowledge Base,
// in backups and in sync.
import { uid, type Note } from './model';
import type { CertId } from '../labs/types';

export const STUDY_NOTE_TAG = 'study-guide';

export function studyNoteTitle(certName: string, topic: string | undefined, now: number) {
  const day = new Date(now).toLocaleDateString(undefined, { day: 'numeric', month: 'short', year: 'numeric' });
  return `${certName}${topic ? ` · ${topic}` : ''} · ${day}`;
}

export function makeStudyNote(cert: CertId, title: string, body: string, topic: string | undefined, now: number): Note {
  return {
    id: uid('note'),
    title: title.trim() || 'Study notes',
    body: body.trimEnd(),
    tags: [STUDY_NOTE_TAG, cert, ...(topic ? [topic] : [])],
    labIds: [],
    createdAt: now,
    updatedAt: now,
  };
}

/** Study Guide notes for one certification, newest first. */
export function studyNotesFor(notes: Note[], cert: CertId): Note[] {
  return notes.filter((n) => n.tags.includes(STUDY_NOTE_TAG) && n.tags.includes(cert)).sort((a, b) => b.updatedAt - a.updatedAt);
}

/** The topic a note was written on (the tag after the certification), if any. */
export function studyNoteTopic(n: Note, cert: CertId): string | undefined {
  return n.tags.filter((t) => t !== STUDY_NOTE_TAG && t !== cert)[0];
}
