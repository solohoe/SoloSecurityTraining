// Study notes (0.26.0 Study Guide, 0.28.0 Flashcards): a docked "Write notes" notepad with Publish (save to the
// My notes tab) and Erase, and the My notes list. The notepad is non-modal so the lesson or the cards stay visible.
import { useEffect, useRef, useState } from 'react';
import type { CertId } from '../../labs/types';
import type { Note } from '../../core/model';
import { STUDY_ORDER } from '../../core/study';
import { noteTopic, notesFor, STUDY_NOTE_TAG, FLASH_NOTE_TAG, studyNoteTitle, type NoteSource } from '../../core/studyNotes';
import { deleteStudyNote, publishNote } from '../../store/studyNotes';
import { useData } from '../../store/store';
import { ask } from '../components/dialogs';
import { fmtDateTime, toast } from '../components/common';

const draftKey = (source: NoteSource, scope: string) => (source === STUDY_NOTE_TAG ? `cta-study-draft-${scope}` : `cta-${source}-draft-${scope}`);
function loadDraft(key: string): { title: string; body: string } {
  try {
    const v = JSON.parse(localStorage.getItem(key) ?? 'null');
    if (v && typeof v.body === 'string') return { title: typeof v.title === 'string' ? v.title : '', body: v.body };
  } catch {
    /* storage unavailable */
  }
  return { title: '', body: '' };
}
function saveDraft(key: string, title: string, body: string) {
  try {
    if (title || body) localStorage.setItem(key, JSON.stringify({ title, body }));
    else localStorage.removeItem(key);
  } catch {
    /* storage unavailable: the draft lives only while the page is open */
  }
}

/** The topic heading currently shown in the Study Guide, if any. */
function currentStudyTopic(): string | undefined {
  const h = document.querySelector('.study-guide .net-course h1, .study-guide .net-course h2');
  const t = h?.textContent?.trim();
  return t && t.length <= 120 ? t : undefined;
}

export interface NotesDialogProps {
  source: NoteSource;
  cert: CertId | undefined; // tagged on new notes when set
  label: string; // shown in the header and default title, e.g. "CompTIA Network+" or "All certifications"
  topic?: string; // for flashcards: the selected deck; the Study Guide reads the lesson heading instead
  open: boolean;
  editing: Note | null;
  onClose: () => void;
  onPublished: (wasEditing: boolean) => void;
}

export function NotesDialog({ source, cert, label, topic: topicProp, open, editing, onClose, onPublished }: NotesDialogProps) {
  const dlg = useRef<HTMLDialogElement>(null);
  const [title, setTitle] = useState('');
  const [body, setBody] = useState('');
  const [topic, setTopic] = useState<string | undefined>();
  const [confirmErase, setConfirmErase] = useState(false);
  const [saved, setSaved] = useState(false);
  const key = draftKey(source, source === FLASH_NOTE_TAG ? 'all' : cert ?? 'all');
  const flash = source === FLASH_NOTE_TAG;

  useEffect(() => {
    const d = dlg.current;
    if (!d) return;
    if (open && !d.open) {
      setTopic(editing ? noteTopic(editing, source, STUDY_ORDER) : flash ? topicProp : currentStudyTopic());
      setConfirmErase(false);
      setSaved(false);
      if (editing) {
        setTitle(editing.title);
        setBody(editing.body);
      } else {
        const draft = loadDraft(key);
        setTitle(draft.title);
        setBody(draft.body);
      }
      // Non-modal: the page stays visible and scrollable beside / above the notepad.
      d.show();
      document.body.classList.add('notes-open');
    } else if (!open && d.open) d.close();
    if (!open) document.body.classList.remove('notes-open');
  }, [open]);
  useEffect(() => () => document.body.classList.remove('notes-open'), []);
  // Flashcards: follow the deck you switch to while the notepad is open.
  useEffect(() => {
    if (flash && open && !editing) setTopic(topicProp);
  }, [topicProp]);

  const change = (t: string, b: string) => {
    setTitle(t);
    setBody(b);
    setSaved(false);
    if (!editing) saveDraft(key, t, b);
  };

  const publish = () => {
    if (!body.trim()) return;
    publishNote(source, cert, title || studyNoteTitle(label, topic, Date.now()), body, topic, editing?.id);
    if (!editing) saveDraft(key, '', '');
    setTitle('');
    setBody('');
    toast(editing ? 'Note updated in My notes' : 'Published to My notes');
    setSaved(true);
    onPublished(!!editing);
  };

  // Confirmation is shown inside the notepad: a separate dialog would open underneath it.
  const erase = () => {
    change('', '');
    setConfirmErase(false);
  };

  return (
    <dialog ref={dlg} className="notes-dialog" aria-labelledby="notes-dialog-title" onClose={onClose}>
      <div className="notes-dialog-panel">
        <div className="row" style={{ gap: 8 }}>
          <div className="grow">
            <b id="notes-dialog-title">{editing ? 'Edit note' : flash ? 'Flashcard notes' : 'Study notes'}</b>
            <div className="tiny muted">{label}{topic ? ` · ${topic}` : ''}</div>
          </div>
          <button className="btn" onClick={() => dlg.current?.close()}>Close</button>
        </div>
        <label className="small" htmlFor="study-note-title">Title (optional)</label>
        <input id="study-note-title" value={title} placeholder={studyNoteTitle(label, topic, Date.now())} onChange={(e) => change(e.target.value, body)} />
        <label className="small" htmlFor="study-note-body">Your notes</label>
        <textarea id="study-note-body" className="notes-body" value={body} autoFocus
          placeholder={flash ? 'Write the cards you keep missing, memory tricks, or the definition in your own words…'
            : 'Write it in your own words: key terms, port numbers, a diagram in words, what confused you…'}
          onChange={(e) => change(title, e.target.value)} />
        {saved ? <div className="tiny" style={{ color: 'var(--accent)' }}>Saved to My notes. Keep writing for a new note.</div>
          : <div className="tiny muted">{editing ? 'Editing a published note.' : 'Your draft is kept on this device until you publish or erase it.'}</div>}
        {confirmErase ? (
          <div className="row notes-confirm" role="alert" style={{ gap: 8, flexWrap: 'wrap' }}>
            <span className="small grow">Erase everything you have written in this note? This cannot be undone.</span>
            <button className="btn danger" onClick={erase}>Yes, erase</button>
            <button className="btn" onClick={() => setConfirmErase(false)}>Cancel</button>
          </div>
        ) : (
          <div className="row" style={{ gap: 8 }}>
            <button className="btn primary" disabled={!body.trim()} onClick={publish}>{editing ? 'Save changes' : 'Publish'}</button>
            <button className="btn danger" disabled={!body && !title} onClick={() => setConfirmErase(true)}>Erase</button>
          </div>
        )}
      </div>
    </dialog>
  );
}

export function NotesList({ source, cert, label, onEdit, onWrite, empty }: {
  source: NoteSource; cert: CertId | undefined; label: string; onEdit: (n: Note) => void; onWrite: () => void; empty: string;
}) {
  const data = useData();
  const notes = notesFor(data.notes, source, cert);
  const remove = async (n: Note) => {
    if (!(await ask(`Delete “${n.title}”? This cannot be undone.`, { title: 'Delete note', ok: 'Delete', danger: true }))) return;
    deleteStudyNote(n.id);
  };
  return (
    <section className="col" style={{ gap: 12 }} aria-label="My notes">
      <div className="row" style={{ gap: 8, flexWrap: 'wrap' }}>
        <h2 className="grow" style={{ margin: 0 }}>My notes · {label}</h2>
        <button className="btn primary" onClick={onWrite}>✎ Write notes</button>
      </div>
      <div className="small muted">Published notes are saved with your progress and also appear in the <a href="#kb">Knowledge Base</a>, where you can search and export them.</div>
      {notes.length === 0 && <div className="card small muted">{empty}</div>}
      {notes.map((n) => {
        const topic = noteTopic(n, source, STUDY_ORDER);
        return (
          <article key={n.id} className="card col" style={{ gap: 6 }}>
            <div className="row" style={{ gap: 8, flexWrap: 'wrap' }}>
              <b className="grow">{n.title}</b>
              <button className="btn sm" onClick={() => onEdit(n)}>Edit</button>
              <button className="btn sm danger" onClick={() => remove(n)}>Delete</button>
            </div>
            <div className="tiny muted">{topic ? `${topic} · ` : ''}{fmtDateTime(n.updatedAt)}</div>
            <div className="small notes-text">{n.body}</div>
          </article>
        );
      })}
    </section>
  );
}

// ---------------------------------------------------------------- Study Guide wrappers (unchanged behaviour)
export function StudyNotesDialog({ cert, certName, ...rest }: { cert: CertId; certName: string } & Omit<NotesDialogProps, 'source' | 'cert' | 'label' | 'topic'>) {
  return <NotesDialog source={STUDY_NOTE_TAG} cert={cert} label={certName} {...rest} />;
}

export function MyStudyNotes({ cert, certName, onEdit, onWrite }: { cert: CertId; certName: string; onEdit: (n: Note) => void; onWrite: () => void }) {
  return <NotesList source={STUDY_NOTE_TAG} cert={cert} label={certName} onEdit={onEdit} onWrite={onWrite}
    empty={`No notes yet for ${certName}. Open a lesson, tap “Write notes”, then Publish.`} />;
}
