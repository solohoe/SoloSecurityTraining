// AI tutor chat panel (0.24.0). Uses the `sample` runtime capability, which exists only when the academy is opened
// through Claude as a published artifact; everywhere else it explains how to get the tutor and leaves hints in place.
import { useEffect, useRef, useState } from 'react';
import type { Attempt } from '../../core/model';
import type { Scenario } from '../../labs/types';
import { FUNCTIONAL } from '../../labs';
import { validate } from '../../core/validation';
import { buildTutorContext, buildTutorInput, tutorBlocked, tutorErrorText, tutorPhase, TUTOR_HINT_LEVEL } from '../../core/tutor';
import { claudeUse } from '../../store/cloud';
import { clearTutor, markTutorHelp, recordTutorTurn } from '../../store/tutor';
import { ask } from './dialogs';
import { renderMd } from './markdown';

type Avail = 'checking' | 'yes' | 'no' | 'denied';

export function TutorPanel({ attempt: a, scenario }: { attempt: Attempt; scenario: Scenario }) {
  const [avail, setAvail] = useState<Avail>('checking');
  const sampleRef = useRef<any>(null);
  const [q, setQ] = useState('');
  const [busy, setBusy] = useState(false);
  const [live, setLive] = useState<{ q: string; a: string } | null>(null);
  const [note, setNote] = useState('');
  const ctl = useRef<AbortController | null>(null);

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

  const blocked = tutorBlocked(a);
  const phase = tutorPhase(a);
  const turns = a.tutor ?? [];

  const send = async () => {
    const question = q.trim();
    if (!question || busy || !sampleRef.current) return;
    if (phase === 'during' && a.mode !== 'guided' && a.hintLevel < TUTOR_HINT_LEVEL) {
      const ok = await ask(`Asking the tutor during an attempt counts as hint level ${TUTOR_HINT_LEVEL} ("Area to investigate"): the attempt no longer counts as independent and the score drops by 10. The tutor coaches but will not give the exact fix. Continue?`, { title: 'Ask the AI tutor', ok: 'Ask' });
      if (!ok) return;
    }
    if (phase === 'during') markTutorHelp(a.id);
    const lab = FUNCTIONAL[a.labId];
    const report = validate(scenario, { topo: a.topo, answers: a.answers, events: a.events });
    const context = buildTutorContext({ meta: lab.meta, concept: lab.concept, scenario, attempt: a, report });
    const input = buildTutorInput(context, phase, turns.filter((t) => (t.phase ?? 'during') === phase), question);
    ctl.current = new AbortController();
    setBusy(true);
    setNote('');
    setQ('');
    setLive({ q: question, a: '' });
    try {
      const { text, truncated } = await sampleRef.current(input, { cache: false, signal: ctl.current.signal, onText: ({ text }: { text: string }) => setLive({ q: question, a: text }) });
      recordTutorTurn(a.id, question, text, phase);
      if (truncated) setNote('The answer was cut short. Ask a narrower question for the rest.');
      setLive(null);
    } catch (e: any) {
      const err = tutorErrorText(e?.code);
      if (e?.text && e.code !== 'refused') recordTutorTurn(a.id, question, e.text + '\n\n(interrupted)', phase);
      setLive(null);
      if (err.hide) setAvail('denied');
      setNote(err.text);
      if (!e?.text || e.code === 'refused') setQ((cur) => cur || question);
    } finally {
      setBusy(false);
      ctl.current = null;
    }
  };

  const clear = async () => {
    if (!(await ask('Clear this attempt’s tutor conversation? The hint level already recorded stays.', { title: 'Clear conversation', ok: 'Clear' }))) return;
    clearTutor(a.id);
  };

  return (
    <div className="card col" style={{ padding: 10, gap: 8 }} aria-label="AI tutor">
      <div className="row"><b className="small grow">AI tutor</b>{turns.length > 0 && !busy && <button className="btn sm ghost" onClick={clear}>Clear</button>}</div>
      {avail === 'checking' && <div className="tiny muted">Checking whether the tutor is available…</div>}
      {avail === 'no' && (
        <div className="tiny muted">
          The AI tutor works when you open the academy through Claude (the published artifact link), using your own Claude account. It is not available in the offline file or Home Screen app. The built-in hints above work everywhere.
        </div>
      )}
      {avail === 'denied' && <div className="tiny muted">The tutor is not allowed to use Claude in this view. You can allow it in the artifact’s permissions. Built-in hints still work.</div>}
      {avail === 'yes' && blocked && <div className="tiny muted">{blocked}</div>}
      {avail === 'yes' && !blocked && (
        <>
          <div className="tiny muted">
            {phase === 'during'
              ? `Ask about this lab. The tutor sees the tasks, the live check results and your device configuration, and coaches you without giving the exact fix. ${a.mode === 'guided' ? '' : `Asking counts as hint level ${TUTOR_HINT_LEVEL}.`}`
              : 'Debrief: ask why something failed or how the solution works. This does not change your score.'}{' '}
            Answers use your Claude account and can be wrong – check them against the lab.
          </div>
          {turns.map((t, i) => (
            <div key={i} className="col" style={{ gap: 4 }}>
              <div className="small"><b>You:</b> {t.q}</div>
              <div className="small" style={{ borderLeft: '3px solid var(--accent2, var(--border))', paddingLeft: 8 }}>{renderMd(t.a)}</div>
            </div>
          ))}
          {live && (
            <div className="col" style={{ gap: 4 }} aria-live="polite">
              <div className="small"><b>You:</b> {live.q}</div>
              <div className="small" style={{ borderLeft: '3px solid var(--accent2, var(--border))', paddingLeft: 8 }}>{live.a ? renderMd(live.a) : <span className="muted">Thinking…</span>}</div>
            </div>
          )}
          {note && <div className="tiny" style={{ color: 'var(--warn)' }}>{note}</div>}
          <textarea rows={3} value={q} disabled={busy} placeholder={phase === 'during' ? 'e.g. Why can PC1 not reach the server?' : 'e.g. Why did task 2 fail?'} onChange={(e) => setQ(e.target.value)} onKeyDown={(e) => { if (e.key === 'Enter' && (e.metaKey || e.ctrlKey)) send(); }} />
          <div className="row" style={{ gap: 6 }}>
            <button className="btn sm primary" disabled={busy || !q.trim()} onClick={send}>{busy ? 'Thinking…' : 'Ask the tutor'}</button>
            {busy && <button className="btn sm" onClick={() => ctl.current?.abort()}>Stop</button>}
          </div>
        </>
      )}
    </div>
  );
}
