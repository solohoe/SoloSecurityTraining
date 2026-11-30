// Academy-wide AI tutor (0.25.0): an "Ask the tutor" button on every page that opens a chat panel. The tutor reads
// the visible page and a summary of the learner's progress. Works only through the published Claude artifact
// (`sample` capability); elsewhere the panel explains that and nothing else changes.
import { useEffect, useRef, useState } from 'react';
import { assistantBlocked, buildAssistantInput, pageContext, progressSummary, suggestions } from '../../core/assistant';
import { tutorErrorText } from '../../core/tutor';
import { claudeUse } from '../../store/cloud';
import { getData, useData } from '../../store/store';
import { clearAssistant, recordAssistantTurn } from '../../store/assistant';
import { renderMd } from './markdown';

type Avail = 'checking' | 'yes' | 'no' | 'denied';

export function TutorDock({ route, title }: { route: string; title: string }) {
  const data = useData();
  const dlg = useRef<HTMLDialogElement>(null);
  const [open, setOpen] = useState(false);
  const [avail, setAvail] = useState<Avail>('checking');
  const sampleRef = useRef<any>(null);
  const [q, setQ] = useState('');
  const [busy, setBusy] = useState(false);
  const [live, setLive] = useState<{ q: string; a: string } | null>(null);
  const [note, setNote] = useState('');
  const ctl = useRef<AbortController | null>(null);
  const endRef = useRef<HTMLDivElement>(null);
  const [confirmClear, setConfirmClear] = useState(false);

  useEffect(() => {
    let alive = true;
    claudeUse('sample').then((s) => {
      if (!alive) return;
      sampleRef.current = s;
      setAvail(s ? 'yes' : 'no');
    });
    return () => {
      alive = false;
      ctl.current?.abort();
    };
  }, []);
  useEffect(() => {
    endRef.current?.scrollIntoView({ block: 'end' });
  }, [live, data.tutor?.turns.length, open]);

  // Inside a lab workspace the lab's own tutor (Hints / Results tab) applies, with its hint-level rule.
  const inLab = /^lab\/[A-Z]{3}-\d{3}\/work$/.test(route);
  if (inLab) return null;

  const blocked = assistantBlocked(data, Date.now());
  const turns = data.tutor?.turns ?? [];

  const show = () => {
    dlg.current?.showModal();
    setOpen(true);
  };
  const close = () => dlg.current?.close();

  const send = async (text?: string) => {
    const question = (text ?? q).trim();
    if (!question || busy || !sampleRef.current || blocked) return;
    const content = document.querySelector('.content') as HTMLElement | null;
    const unanswered = !!document.querySelector('[data-tutor-unanswered="true"]');
    const page = pageContext(title, content?.innerText ?? '', unanswered);
    const d = getData();
    const input = buildAssistantInput(page, progressSummary(d, Date.now()), d.tutor?.turns ?? [], question);
    ctl.current = new AbortController();
    setBusy(true);
    setNote('');
    setQ('');
    setLive({ q: question, a: '' });
    try {
      const { text: answer, truncated } = await sampleRef.current(input, { cache: false, signal: ctl.current.signal, onText: ({ text: t }: { text: string }) => setLive({ q: question, a: t }) });
      recordAssistantTurn(question, answer, title);
      if (truncated) setNote('The answer was cut short. Ask a narrower question for the rest.');
    } catch (e: any) {
      const err = tutorErrorText(e?.code);
      if (e?.text && e.code !== 'refused') recordAssistantTurn(question, e.text + '\n\n(interrupted)', title);
      if (err.hide) setAvail('denied');
      setNote(err.text);
      if (!e?.text || e.code === 'refused') setQ((cur) => cur || question);
    } finally {
      setLive(null);
      setBusy(false);
      ctl.current = null;
    }
  };

  // Confirmation stays inside the panel: a separate dialog would open underneath this modal one.
  const clear = () => {
    clearAssistant();
    setConfirmClear(false);
  };

  return (
    <>
      <button className="btn tutor-fab" onClick={show} aria-haspopup="dialog" aria-controls="tutor-dock" aria-expanded={open}>
        <span aria-hidden="true">✦</span> Ask the tutor
      </button>
      <dialog id="tutor-dock" className="tutor-dock" ref={dlg} aria-labelledby="tutor-dock-title" onClose={() => setOpen(false)}
        onClick={(e) => { if (e.target === e.currentTarget) close(); }}>
        <div className="tutor-dock-panel">
          <div className="tutor-dock-head">
            <div className="grow">
              <b id="tutor-dock-title">AI tutor</b>
              <div className="tiny muted">Looking at: {title || 'Dashboard'}</div>
            </div>
            {turns.length > 0 && !busy && <button className="btn sm ghost" onClick={() => setConfirmClear(true)}>Clear</button>}
            <button className="btn sm" onClick={close} autoFocus>Close</button>
          </div>
          {confirmClear && (
            <div className="row notes-confirm" role="alert" style={{ gap: 8, flexWrap: 'wrap', padding: '8px 14px' }}>
              <span className="small grow">Clear the tutor conversation? Lab tutor conversations stay with their attempts.</span>
              <button className="btn sm danger" onClick={clear}>Clear</button>
              <button className="btn sm" onClick={() => setConfirmClear(false)}>Cancel</button>
            </div>
          )}
          <div className="tutor-dock-body">
            {avail === 'checking' && <div className="small muted">Checking whether the tutor is available…</div>}
            {avail === 'no' && (
              <div className="small muted">
                The AI tutor works when you open the academy through its Claude link (the published artifact), using your own Claude account. It is not available in the offline file or Home Screen app. Everything else in the academy works without it.
              </div>
            )}
            {avail === 'denied' && <div className="small muted">The tutor is not allowed to use Claude in this view. You can allow it in the artifact’s permissions.</div>}
            {avail === 'yes' && blocked && <div className="small muted">{blocked}</div>}
            {avail === 'yes' && !blocked && (
              <>
                {turns.length === 0 && !live && (
                  <div className="small muted">
                    Ask about anything in the academy: the page you are on, a topic you are studying, or what to work on next. The tutor sees this page and a summary of your progress. Answers use your Claude account and can be wrong – check them against the lessons and labs.
                  </div>
                )}
                {turns.slice(-20).map((t, i) => (
                  <div key={i} className="col tutor-turn">
                    <div className="small"><b>You</b> <span className="tiny muted">· {t.page}</span><div>{t.q}</div></div>
                    <div className="small tutor-answer">{renderMd(t.a)}</div>
                  </div>
                ))}
                {live && (
                  <div className="col tutor-turn" aria-live="polite">
                    <div className="small"><b>You</b><div>{live.q}</div></div>
                    <div className="small tutor-answer">{live.a ? renderMd(live.a) : <span className="muted">Thinking…</span>}</div>
                  </div>
                )}
              </>
            )}
            <div ref={endRef} />
          </div>
          {avail === 'yes' && !blocked && (
            <div className="tutor-dock-foot">
              {note && <div className="tiny" style={{ color: 'var(--warn)' }}>{note}</div>}
              {!busy && (
                <div className="row" style={{ gap: 6, flexWrap: 'wrap' }}>
                  {suggestions(route).map((s) => <button key={s} className="btn sm ghost" onClick={() => send(s)}>{s}</button>)}
                </div>
              )}
              <label htmlFor="tutor-dock-question" className="sr-only">Your question</label>
              <textarea id="tutor-dock-question" rows={3} value={q} disabled={busy} placeholder="Ask a question…" onChange={(e) => setQ(e.target.value)}
                onKeyDown={(e) => { if (e.key === 'Enter' && (e.metaKey || e.ctrlKey)) send(); }} />
              <div className="row" style={{ gap: 6 }}>
                <button className="btn primary" disabled={busy || !q.trim()} onClick={() => send()}>{busy ? 'Thinking…' : 'Ask'}</button>
                {busy && <button className="btn" onClick={() => ctl.current?.abort()}>Stop</button>}
              </div>
            </div>
          )}
        </div>
      </dialog>
    </>
  );
}
