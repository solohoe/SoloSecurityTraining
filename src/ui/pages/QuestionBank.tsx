// Question Bank (Phase 13): practice by certification / domain / objective, review missed questions, timed mock
// exams weighted by domain, and readiness per objective (questions + labs).
import { useEffect, useMemo, useState } from 'react';
import { CERTS } from '../../labs';
import type { CertId } from '../../labs/types';
import { certMap } from '../../data/objectives';
import { BANK, QUESTION_BY_ID } from '../../data/questions';
import { certReadiness, gradeMock, isCorrect, MOCK, mockPlan, pickPractice, readiness, type Question } from '../../core/quiz';
import { labRows } from '../../core/progress';
import { differentQuestion, questionReviewHref, reviewQuestion } from '../../core/questionReview';
import { useData } from '../../store/store';
import { abandonMock, answerMock, answerPractice, finishMock, settleMocks, startMock } from '../../store/quiz';
import { ask } from '../components/dialogs';
import { Bar, fmtDate } from '../components/common';

const fmtLeft = (ms: number) => (ms <= 0 ? '0:00' : `${String(Math.floor(ms / 60000)).padStart(2, '0')}:${String(Math.floor((ms % 60000) / 1000)).padStart(2, '0')}`);

export function QuestionBank({ initialCert, initialDomain, initialObjective, retryQuestion }: {
  initialCert?: string; initialDomain?: string; initialObjective?: string; retryQuestion?: string;
}) {
  const data = useData();
  const requestedCert = CERTS.find((item) => item.id === initialCert)?.id ?? 'NETP';
  const [cert, setCert] = useState<CertId>(requestedCert);
  const [tab, setTab] = useState<'practice' | 'mock' | 'readiness'>(initialDomain === 'mock' ? 'mock' : 'practice');
  const quiz = data.quiz ?? { answers: [], mocks: [] };
  const count = BANK.filter((q) => q.cert === cert).length;
  const answered = new Set(quiz.answers.map((a) => a.qid).filter((id) => QUESTION_BY_ID[id]?.cert === cert)).size;
  const retry = cert === requestedCert && initialObjective && initialDomain
    ? reviewQuestion(retryQuestion, cert, { objective: initialObjective, domain: initialDomain }) : undefined;
  const studyHref = retry ? questionReviewHref(retry)
    : cert === 'NETP' && requestedCert === 'NETP' && initialObjective ? `#study/NETP/${initialObjective}` : undefined;
  return (
    <div className="col" style={{ gap: 12, maxWidth: 1000 }}>
      <h1>Question bank</h1>
      {studyHref && <a href={studyHref}>Back to the study lesson</a>}
      <div className="card small">
        Exam-style scenario questions mapped to each certification's objectives, with an explanation for every option. These are <b>original practice items written for this academy</b>, not real exam questions, and scores describe your performance here only – they do not predict an exam result. Labs stay the main training method; questions check the theory around them.
      </div>
      <div className="row" style={{ gap: 6, flexWrap: 'wrap' }}>
        {CERTS.map((c) => (
          <button key={c.id} className={`btn sm ${c.id === cert ? 'primary' : ''}`} onClick={() => setCert(c.id)}>{c.name}</button>
        ))}
      </div>
      <div className="small muted">{count} questions · {answered} answered at least once</div>
      <div className="row" style={{ gap: 6 }}>
        {(['practice', 'mock', 'readiness'] as const).map((t) => (
          <button key={t} className={`btn sm ${tab === t ? 'primary' : 'ghost'}`} onClick={() => setTab(t)}>{t === 'practice' ? 'Practice' : t === 'mock' ? 'Timed mock exam' : 'Readiness by objective'}</button>
        ))}
      </div>
      {tab === 'practice' && <Practice key={cert} cert={cert} initialDomain={cert === requestedCert ? initialDomain : undefined}
        initialObjective={cert === requestedCert ? initialObjective : undefined}
        retryQuestion={cert === requestedCert ? retryQuestion : undefined} />}
      {tab === 'mock' && <Mock key={cert} cert={cert} />}
      {tab === 'readiness' && <Readiness cert={cert} />}
    </div>
  );
}

// ---------------------------------------------------------------- practice
function practiceOrder(questions: Question[]) {
  return questions.map((q) => q.options.map((_, i) => ({ i, r: Math.random() })).sort((a, b) => a.r - b.r).map(({ i }) => i));
}

function Practice({ cert, initialDomain, initialObjective, retryQuestion }: {
  cert: CertId; initialDomain?: string; initialObjective?: string; retryQuestion?: string;
}) {
  const data = useData();
  const m = certMap(cert);
  const requestedDomain = m.domains.find((item) => !item.foundation && item.id === initialDomain);
  const [domain, setDomain] = useState(requestedDomain?.id ?? '');
  const [obj, setObj] = useState(requestedDomain?.objectives.find((item) => item.id === initialObjective)?.id ?? '');
  const [missed, setMissed] = useState(false);
  const [followUp, setFollowUp] = useState(() => initialObjective && initialDomain
    ? reviewQuestion(retryQuestion, cert, { objective: initialObjective, domain: initialDomain }) : undefined);
  const [set, setSet] = useState<Question[] | null>(() => followUp ? differentQuestion(followUp, data.quiz.answers) : null);
  const [order, setOrder] = useState<number[][]>(() => practiceOrder(set ?? []));
  const [idx, setIdx] = useState(0);
  const [chosen, setChosen] = useState<number[]>([]);
  const [result, setResult] = useState<boolean | null>(null);
  const [right, setRight] = useState(0);
  const doms = m.domains.filter((d) => !d.foundation);
  const objs = doms.find((d) => d.id === domain)?.objectives ?? [];
  const begin = () => {
    const s = pickPractice(BANK, data.quiz?.answers ?? [], { cert, domain: domain || undefined, obj: obj || undefined, missedOnly: missed }, 10);
    setSet(s);
    // shuffle option order per question (answers are recorded against the question's own option indexes)
    setOrder(practiceOrder(s));
    setFollowUp(undefined);
    setIdx(0);
    setChosen([]);
    setResult(null);
    setRight(0);
  };
  const q = set?.[idx];
  const studyHref = q && !result ? questionReviewHref(q) : undefined;
  return (
    <div className="card col" style={{ gap: 10 }}>
      <div className="row" style={{ gap: 8, flexWrap: 'wrap' }}>
        <label className="small">Domain{' '}
          <select value={domain} onChange={(e) => { setDomain(e.target.value); setObj(''); }}>
            <option value="">All domains</option>
            {doms.map((d) => <option key={d.id} value={d.id}>{d.id} {d.title}</option>)}
          </select>
        </label>
        {domain && (
          <label className="small">Objective{' '}
            <select value={obj} onChange={(e) => setObj(e.target.value)}>
              <option value="">All objectives</option>
              {objs.map((o) => <option key={o.id} value={o.id}>{o.id} {o.title}</option>)}
            </select>
          </label>
        )}
        <label className="small"><input type="checkbox" checked={missed} onChange={(e) => setMissed(e.target.checked)} /> Only questions I last got wrong</label>
        <button className="btn primary sm" onClick={begin}>Start a set of 10</button>
      </div>
      <div className="tiny muted">Sets pick unseen questions and your weakest objectives first.</div>
      {set && set.length === 0 && <div className="small muted">
        {followUp ? 'There is no other question for this objective yet.' : missed ? 'No missed questions match these filters.' : 'No questions match.'}
      </div>}
      {set && set.length > 0 && !q && (
        <div className="col" style={{ gap: 6 }}>
          <b>Set finished: {right}/{set.length} correct</b>
          <div><button className="btn sm primary" onClick={begin}>Another set</button></div>
        </div>
      )}
      {q && (
        <div className="col" style={{ gap: 8 }} data-testid="practice-question" data-tutor-unanswered={result === null ? 'true' : undefined}>
          <div className="tiny muted">{followUp ? 'Follow-up question' : `Question ${idx + 1}/${set!.length}`} · {q.cert} {q.obj} · difficulty {q.diff}</div>
          <div><b>{q.stem}</b></div>
          {q.multi && <div className="tiny muted">Select all that apply.</div>}
          {(order[idx] ?? q.options.map((_, k) => k)).map((i) => {
            const o = q.options[i];
            const on = chosen.includes(i);
            const shown = result !== null;
            const color = shown ? (o.correct ? 'var(--ok)' : on ? 'var(--bad)' : undefined) : undefined;
            return (
              <div key={i} className="col" style={{ gap: 2 }}>
                <label className="small row" style={{ gap: 6, alignItems: 'flex-start', color }}>
                  <input type={q.multi ? 'checkbox' : 'radio'} name={`p-${q.id}`} disabled={shown} checked={on} onChange={() => setChosen(q.multi ? (on ? chosen.filter((x) => x !== i) : [...chosen, i]) : [i])} />
                  <span>{o.text}</span>
                </label>
                {shown && <div className="tiny muted" style={{ marginLeft: 22 }}>{o.correct ? '✓ ' : '✗ '}{o.why}</div>}
              </div>
            );
          })}
          <div className="row" style={{ gap: 8 }}>
            {result === null ? (
              <button className="btn sm primary" disabled={!chosen.length} onClick={() => { const ok = answerPractice(q.id, chosen); setResult(ok); if (ok) setRight(right + 1); }}>Check answer</button>
            ) : (
              <>
                <b style={{ color: result ? 'var(--ok)' : 'var(--bad)' }}>{result ? 'Correct' : 'Not correct'}</b>
                {studyHref && <a className="btn sm" href={studyHref}>Review this topic</a>}
                <button className="btn sm primary" onClick={() => { setIdx(idx + 1); setChosen([]); setResult(null); }}>{followUp ? 'Finish' : 'Next →'}</button>
              </>
            )}
          </div>
        </div>
      )}
    </div>
  );
}

// ---------------------------------------------------------------- mock
function Mock({ cert }: { cert: CertId }) {
  const [saving, setSaving] = useState(false);
  const data = useData();
  const [now, setNow] = useState(Date.now());
  const [idx, setIdx] = useState(0);
  useEffect(() => {
    const t = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(t);
  }, []);
  useEffect(() => settleMocks(now), [now]);
  const cfg = MOCK[cert];
  const mocks = (data.quiz?.mocks ?? []).filter((m) => m.cert === cert).sort((a, b) => b.startedAt - a.startedAt);
  const cur = mocks.find((m) => m.status === 'in-progress');
  const past = mocks.filter((m) => m.status === 'completed' || m.status === 'expired');
  const plan = mockPlan(cert, cfg.count);
  const map = certMap(cert);
  if (saving) return <div className="card small" role="status">Saving mock result…</div>;
  if (!cur) {
    return (
      <div className="card col" style={{ gap: 10 }}>
        <div><b>{cfg.count} questions · {cfg.minutes} minutes · target {cfg.target}%</b></div>
        <div className="small muted">Questions per domain follow the {map.kind === 'academy' ? 'academy topic areas (equal weight)' : 'official domain weights'}: {Object.entries(plan).map(([d, n]) => `${d}: ${n}`).join(' · ')}</div>
        <div className="small muted">The real exam is longer and includes performance-based items – {cfg.real}. The labs are your performance-based practice.</div>
        <div><button className="btn primary" onClick={async () => { if (await ask(`Start a ${cfg.minutes}-minute ${cert} mock exam? The timer keeps running if you leave this page; answers are graded when you finish or time runs out.`)) { startMock(cert); setIdx(0); } }}>Start mock exam</button></div>
        {past.length > 0 && <MockHistory cert={cert} />}
      </div>
    );
  }
  const qid = cur.qids[Math.min(idx, cur.qids.length - 1)];
  const q = QUESTION_BY_ID[qid];
  const ord = cur.order[qid] ?? q.options.map((_, i) => i);
  const chosen = cur.answers[qid] ?? [];
  const done = cur.qids.filter((x) => cur.answers[x]?.length).length;
  const left = cur.deadline - now;
  return (
    <div className="card col" style={{ gap: 10 }}>
      <div className="row" style={{ justifyContent: 'space-between' }}>
        <b>{cert} mock exam – {done}/{cur.qids.length} answered</b>
        <span className="mono" style={{ color: left < 5 * 60000 ? 'var(--bad)' : undefined }}>Time left {fmtLeft(left)}</span>
      </div>
      <div className="row" style={{ gap: 3, flexWrap: 'wrap' }}>
        {cur.qids.map((x, i) => (
          <button key={x} className={`btn sm ${i === idx ? 'primary' : cur.answers[x]?.length ? '' : 'ghost'}`} style={{ minWidth: 30, padding: '2px 6px' }} onClick={() => setIdx(i)}>{i + 1}</button>
        ))}
      </div>
      <div className="tiny muted">Question {idx + 1}/{cur.qids.length}</div>
      <div><b>{q.stem}</b></div>
      {q.multi && <div className="tiny muted">Select all that apply.</div>}
      {ord.map((orig, shownIdx) => {
        const on = chosen.includes(shownIdx);
        return (
          <label key={shownIdx} className="small row" style={{ gap: 6, alignItems: 'flex-start' }}>
            <input type={q.multi ? 'checkbox' : 'radio'} name={`m-${qid}`} checked={on} onChange={() => answerMock(cur.id, qid, q.multi ? (on ? chosen.filter((x) => x !== shownIdx) : [...chosen, shownIdx]) : [shownIdx])} />
            <span>{q.options[orig].text}</span>
          </label>
        );
      })}
      <div className="row" style={{ gap: 8 }}>
        <button className="btn sm" disabled={idx === 0} onClick={() => setIdx(idx - 1)}>← Previous</button>
        <button className="btn sm" disabled={idx >= cur.qids.length - 1} onClick={() => setIdx(idx + 1)}>Next →</button>
        <span className="grow" />
        <button className="btn sm primary" onClick={async () => {
          if (!await ask(done < cur.qids.length ? `Finish now? ${cur.qids.length - done} question(s) unanswered count as wrong.` : 'Finish and grade the mock exam?')) return;
          setSaving(true);
          try { await finishMock(cur.id); } finally { setSaving(false); }
        }}>Finish and grade</button>
        <button className="btn sm danger" onClick={async () => { if (await ask('Abandon this mock? It will not be graded.')) abandonMock(cur.id); }}>Abandon</button>
      </div>
    </div>
  );
}

function MockHistory({ cert }: { cert: CertId }) {
  const data = useData();
  const past = (data.quiz?.mocks ?? []).filter((m) => m.cert === cert && (m.status === 'completed' || m.status === 'expired')).sort((a, b) => b.startedAt - a.startedAt);
  return (
    <div className="col" style={{ gap: 4 }}>
      <b className="small">Previous sittings</b>
      {past.slice(0, 8).map((m, i) => {
        const r = gradeMock(BANK, m);
        return (
          <details key={m.id} className="small" open={i === 0}>
            <summary>{fmtDate(m.startedAt)} – <b style={{ color: r.passedTarget ? 'var(--ok)' : 'var(--bad)' }}>{r.score}% ({r.correct}/{r.total})</b> {r.passedTarget ? 'target reached' : 'below target'}{m.status === 'expired' ? ' · time ran out' : ''}</summary>
            <div className="col" style={{ gap: 4, marginTop: 6 }}>
              {r.byDomain.map((d) => (
                <div key={d.domain} className="row" style={{ gap: 8 }}>
                  <span style={{ width: 260 }}>{d.domain} {d.title}</span>
                  <span className="grow"><Bar pct={(d.correct / d.total) * 100} color={d.correct / d.total >= 0.8 ? 'var(--ok)' : 'var(--warn)'} /></span>
                  <span className="mono">{d.correct}/{d.total}</span>
                </div>
              ))}
              {r.weakObjectives.length > 0 && <div>Objectives to review: {r.weakObjectives.map((o) => <span key={o.obj} className="badge" title={o.title} style={{ marginRight: 4 }}>{o.obj}</span>)}</div>}
              <MockReview id={m.id} />
            </div>
          </details>
        );
      })}
    </div>
  );
}

function MockReview({ id }: { id: string }) {
  const data = useData();
  const m = data.quiz.mocks.find((x) => x.id === id)!;
  const wrong = m.qids.filter((q) => !isCorrect(QUESTION_BY_ID[q], (m.answers[q] ?? []).map((k) => m.order[q]?.[k] ?? k)));
  if (!wrong.length) return null;
  return (
    <details>
      <summary>Review {wrong.length} missed question(s) with explanations</summary>
      <div className="col" style={{ gap: 8, marginTop: 6 }}>
        {wrong.map((qid) => {
          const q = QUESTION_BY_ID[qid];
          const studyHref = questionReviewHref(q);
          const picked = (m.answers[qid] ?? []).map((k) => m.order[qid]?.[k] ?? k);
          return (
            <div key={qid} className="col" style={{ gap: 2, borderBottom: '1px solid var(--border)', paddingBottom: 6 }}>
              <div><span className="badge">{q.obj}</span> {q.stem}</div>
              {q.options.map((o, i) => (
                <div key={i} className="tiny" style={{ color: o.correct ? 'var(--ok)' : picked.includes(i) ? 'var(--bad)' : undefined }}>
                  {o.correct ? '✓' : picked.includes(i) ? '✗' : '·'} {o.text} – <span className="muted">{o.why}</span>
                </div>
              ))}
              {studyHref && <div><a href={studyHref}>Review this topic</a></div>}
            </div>
          );
        })}
      </div>
    </details>
  );
}

// ---------------------------------------------------------------- readiness
function Readiness({ cert }: { cert: CertId }) {
  const data = useData();
  const rows = useMemo(() => labRows(data, Date.now()), [data]);
  const st = (id: string) => rows.find((r) => r.id === id)?.status ?? 'not-started';
  const ready = readiness(cert, BANK, data, st);
  const overall = certReadiness(cert, ready);
  const map = certMap(cert);
  const lastMock = (data.quiz?.mocks ?? []).filter((m) => m.cert === cert && m.status !== 'in-progress' && m.status !== 'abandoned').sort((a, b) => b.startedAt - a.startedAt)[0];
  return (
    <div className="card col" style={{ gap: 8 }}>
      <div className="row" style={{ gap: 12 }}>
        <div className="stat"><div className="k">Readiness estimate</div><div className="v">{overall}%</div><div className="tiny muted">domain-weighted</div></div>
        <div className="stat"><div className="k">Last mock</div><div className="v">{lastMock ? `${lastMock.score ?? 0}%` : '—'}</div><div className="tiny muted">target {MOCK[cert].target}%</div></div>
      </div>
      <div className="tiny muted">Per objective: 60% from your accuracy on the last 5 questions answered (practice and mocks), 40% from mapped labs completed. Labs alone count at most 50% (practical skill, no theory evidence yet); objectives without labs use questions only. "—" means not enough evidence yet. This is a study aid, not a pass prediction.</div>
      {map.domains.filter((d) => !d.foundation).map((d) => (
        <details key={d.id}>
          <summary className="small"><b>{d.id} {d.title}</b>{d.weight ? ` · ${d.weight}%` : ''}</summary>
          <div className="col" style={{ gap: 3, marginTop: 6 }}>
            {ready.filter((r) => r.domain === d.id).map((r) => (
              <div key={r.obj} className="row small" style={{ gap: 8, borderBottom: '1px solid var(--border)', padding: '3px 0' }}>
                <span className="mono" style={{ width: 44 }}>{r.obj}</span>
                <span className="grow">{r.title}</span>
                <span className="tiny muted" style={{ width: 150 }}>{r.questions ? `${r.questions.answered} answered, ${Math.round((r.questions.recentAcc ?? 0) * 100)}% recent` : 'no answers'} · {r.labsTotal ? `${r.labsDone}/${r.labsTotal} labs` : 'no labs'}</span>
                <span className="mono" style={{ width: 40, textAlign: 'right', color: r.readiness === null ? undefined : r.readiness >= 80 ? 'var(--ok)' : r.readiness >= 50 ? 'var(--warn)' : 'var(--bad)' }}>{r.readiness === null ? '—' : r.readiness + '%'}</span>
              </div>
            ))}
          </div>
        </details>
      ))}
    </div>
  );
}
