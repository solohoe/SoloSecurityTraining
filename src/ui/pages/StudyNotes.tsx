// Study Guide notes (0.26.0): a "Write notes" pop-up with Publish (save to the My notes tab) and Erase, and the
// My notes tab that lists what was published for the selected certification.
import { useEffect, useRef, useState } from 'react';
import type { CertId } from '../../labs/types';
import type { Note } from '../../core/model';
import { studyNotesFor, studyNoteTitle, studyNoteTopic } from '../../core/studyNotes';
import { deleteStudyNote, publishStudyNote } from '../../store/studyNotes';
import { useData } from '../../store/store';
import { ask } from '../components/dialogs';
import { fmtDateTime, toast } from '../components/common';

const draftKey = (cert: CertId) => `cta-study-draft-${cert}`;
function loadDraft(cert: CertId): { title: string; body: string } {
  try {
    const v = JSON.parse(localStorage.getItem(draftKey(cert)) ?? 'null');
    if (v && typeof v.body === 'string') return { title: typeof v.title === 'string' ? v.title : '', body: v.body };
  } catch {
    /* storage unavailable */
  }
  return { title: '', body: '' };
}
function saveDraft(cert: CertId, title: string, body: string) {
  try {
    if (title || body) localStorage.setItem(draftKey(cert), JSON.stringify({ title, body }));
    else localStorage.removeItem(draftKey(cert));
  } catch {
    /* storage unavailable: the draft lives only while the page is open */
  }
}

/** The topic heading currently shown in the Study Guide, if any. */
function currentTopic(): string | undefined {
  const h = document.querySelector('.study-guide .net-course h1, .study-guide .net-course h2');
  const t = h?.textContent?.trim();
  return t && t.length <= 120 ? t : undefined;
}

export function StudyNotesDialog({ cert, certName, open, editing, onClose, onPublished }: {
  cert: CertId; certName: string; open: boolean; editing: Note | null; onClose: () => void; onPublished: (wasEditing: boolean) => void;
}) {
  const dlg = useRef<HTMLDialogElement>(null);
  const [title, setTitle] = useState('');
  const [body, setBody] = useState('');
  const [topic, setTopic] = useState<string | undefined>();
  const [confirmErase, setConfirmErase] = useState(false);
  const [saved, setSaved] = useState(false);

  useEffect(() => {
    const d = dlg.current;
    if (!d) return;
    if (open && !d.open) {
      const t = currentTopic();
      setTopic(editing ? studyNoteTopic(editing, cert) : t);
      setConfirmErase(false);
      if (editing) {
        setTitle(editing.title);
        setBody(editing.body);
      } else {
        const draft = loadDraft(cert);
        setTitle(draft.title);
        setBody(draft.body);
      }
      // Non-modal: the Study Guide stays visible and scrollable beside / above the notepad.
      d.show();
      document.body.classList.add('notes-open');
    } else if (!open && d.open) d.close();
    if (!open) document.body.classList.remove('notes-open');
  }, [open]);
  useEffect(() => () => document.body.classList.remove('notes-open'), []);

  const change = (t: string, b: string) => {
    setTitle(t);
    setBody(b);
    setSaved(false);
    if (!editing) saveDraft(cert, t, b);
  };

  const publish = () => {
    if (!body.trim()) return;
    publishStudyNote(cert, title || studyNoteTitle(certName, topic, Date.now()), body, topic, editing?.id);
    if (!editing) saveDraft(cert, '', '');
    setTitle('');
    setBody('');
    toast(editing ? 'Note updated in My notes' : 'Published to My notes');
    setSaved(true);
    onPublished(!!editing);
  };

  // Confirmation is shown inside the pop-up: a separate dialog would open underneath this modal one.
  const erase = () => {
    change('', '');
    setConfirmErase(false);
  };

  return (
    <dialog ref={dlg} className="notes-dialog" aria-labelledby="notes-dialog-title" onClose={onClose}>
      <div className="notes-dialog-panel">
        <div className="row" style={{ gap: 8 }}>
          <div className="grow">
            <b id="notes-dialog-title">{editing ? 'Edit note' : 'Study notes'}</b>
            <div className="tiny muted">{certName}{topic ? ` · ${topic}` : ''}</div>
          </div>
          <button className="btn" onClick={() => dlg.current?.close()}>Close</button>
        </div>
        <label className="small" htmlFor="study-note-title">Title (optional)</label>
        <input id="study-note-title" value={title} placeholder={studyNoteTitle(certName, topic, Date.now())} onChange={(e) => change(e.target.value, body)} />
        <label className="small" htmlFor="study-note-body">Your notes</label>
        <textarea id="study-note-body" className="notes-body" value={body} autoFocus
          placeholder="Write it in your own words: key terms, port numbers, a diagram in words, what confused you…"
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

export function MyStudyNotes({ cert, certName, onEdit, onWrite }: { cert: CertId; certName: string; onEdit: (n: Note) => void; onWrite: () => void }) {
  const data = useData();
  const notes = studyNotesFor(data.notes, cert);
  const remove = async (n: Note) => {
    if (!(await ask(`Delete “${n.title}”? This cannot be undone.`, { title: 'Delete note', ok: 'Delete', danger: true }))) return;
    deleteStudyNote(n.id);
  };
  return (
    <section className="col" style={{ gap: 12 }} aria-label="My notes">
      <div className="row" style={{ gap: 8, flexWrap: 'wrap' }}>
        <h2 className="grow" style={{ margin: 0 }}>My notes · {certName}</h2>
        <button className="btn primary" onClick={onWrite}>✎ Write notes</button>
      </div>
      <div className="small muted">Published notes are saved with your progress and also appear in the <a href="#kb">Knowledge Base</a>, where you can search and export them.</div>
      {notes.length === 0 && <div className="card small muted">No notes yet for {certName}. Open a lesson, tap “Write notes”, then Publish.</div>}
      {notes.map((n) => {
        const topic = studyNoteTopic(n, cert);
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
