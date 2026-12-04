import { useEffect, useMemo, useRef, useState } from 'react';
import { CATALOG, CERTS, FUNCTIONAL, MODULES, labById } from '../../labs';
import { activityByDay, labRows, minutesInRange, nextRecommendedLab, startOfWeek, DAY, MASTERY_LABELS, isIndependent } from '../../core/progress';
import { dayKey, uid, DEFAULT_SETTINGS, emptyData, type FlashCard, type Note } from '../../core/model';
import { getData, replaceData, update, useData } from '../../store/store';
import { attemptsCsv, download, exportJson, parseBackup, storageMode } from '../../store/db';
import { syncState } from '../../store/cloud';
import { certificationDecks, STUDY_ORDER } from '../../core/study';
import { isLessonRecall } from '../../core/lessonRecall';
import type { CertId } from '../../labs/types';
import { BUILTIN_CARDS } from '../../data/flashcards';
import { COMMANDS } from '../../data/commands';
import { EXAMS } from '../../labs/exams';
import { certMap, domainLabs } from '../../data/objectives';
import { BANK } from '../../data/questions';
import { certReadiness, readiness } from '../../core/quiz';
import { abandonExam, examResults, openSection, settleExams, startExam } from '../../store/exams';
import { ask, tell } from '../components/dialogs';
import { renderMd } from '../components/markdown';
import { NotesDialog, NotesList } from './StudyNotes';
import { FLASH_NOTE_TAG, notesFor } from '../../core/studyNotes';
import { shuffleBy } from '../../core/flashQuiz';
import { FlashQuiz } from './FlashQuiz';
import { CardNote } from './CardNote';
import { eraseCardNotes } from '../../store/cardNotes';
import { Handoff } from './Handoff';
import { Bar, ConfirmDanger, fmtDate, MasteryBar, Modal, navigate, Planned, toast } from '../components/common';

const DOW = ['Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun'];
const dowIdx = (t: number) => (new Date(t).getDay() + 6) % 7;

// ---------------------------------------------------------------- Daily training
export function DailyTraining() {
  const data = useData();
  const now = Date.now();
  const rows = labRows(data, now);
  const s = data.settings;
  const todayH = s.schedule[dowIdx(now)];
  const theoryMin = Math.round(todayH * 60 * (s.theoryPct / 100));
  const practicalMin = todayH * 60 - theoryMin;
  const due = rows.filter((r) => r.reviewDue);
  const next = nextRecommendedLab(data, rows);
  const allCards = [...BUILTIN_CARDS, ...data.customCards];
  const cardsDue = allCards.filter((c) => (data.flash[c.id]?.due ?? 0) <= now).length;
  const byDay = activityByDay(data);
  const plan: { what: string; min: number; link?: string; note?: string }[] = [];
  let budget = practicalMin;
  for (const r of due) {
    if (budget <= 0) break;
    const m = Math.min(budget, labById(r.id)!.durationMin);
    plan.push({ what: `Review ${r.id} ${labById(r.id)!.title} (randomized, practice mode)`, min: m, link: `lab/${r.id}` });
    budget -= m;
  }
  if (next && budget > 0) {
    const l = labById(next)!;
    const unmet = l.prereqs.filter((p) => !['completed', 'independent', 'mastered'].includes(rows.find((x) => x.id === p)!.status) && labById(p)!.status === 'functional');
    plan.push({ what: `New lab: ${l.id} ${l.title}`, min: Math.min(budget, l.durationMin), link: `lab/${l.id}`, note: unmet.length ? `Do prerequisites first: ${unmet.join(', ')}` : undefined });
    budget -= Math.min(budget, l.durationMin);
  }
  const tsLab = ['NET-020', 'NET-010', 'NET-004'].find((id) => rows.find((r) => r.id === id)!.successful > 0);
  if (budget > 0 && tsLab) {
    plan.push({ what: `Troubleshooting challenge: ${tsLab} randomized, challenge mode`, min: Math.min(budget, 30), link: `lab/${tsLab}` });
    budget -= Math.min(budget, 30);
  }
  if (budget > 0) plan.push({ what: 'Free practice in the Network Sandbox (build and break something)', min: budget, link: 'sandbox' });
  const theory: typeof plan = [
    { what: `Flashcards (${cardsDue} due)`, min: Math.min(theoryMin, 15), link: 'flashcards' },
    { what: 'Read concept notes for the next lab / write a knowledge-base note', min: Math.max(0, theoryMin - 15), link: 'kb' },
  ].filter((x) => x.min > 0);

  // completion estimates
  const completed = rows.filter((r) => ['completed', 'independent', 'mastered'].includes(r.status)).length;
  const first = data.attempts.length ? Math.min(...data.attempts.map((a) => a.startedAt)) : undefined;
  const days = first ? Math.max(1, (now - first) / DAY) : undefined;
  const pace = first && completed ? completed / days! : undefined;
  const remainingMin = CATALOG.filter((l) => !['completed', 'independent', 'mastered'].includes(rows.find((r) => r.id === l.id)!.status)).reduce((x, l) => x + l.durationMin, 0);
  const weeklyMin = s.schedule.reduce((x, h) => x + h, 0) * 60 * (1 - s.theoryPct / 100);
  const actualWeekMin = first ? (Object.values(byDay).reduce((x, v) => x + v, 0) / days!) * 7 : 0;

  const ws = startOfWeek(now);
  const monthStart = new Date(new Date(now).getFullYear(), new Date(now).getMonth(), 1);
  const daysInMonth = new Date(monthStart.getFullYear(), monthStart.getMonth() + 1, 0).getDate();
  const lead = (monthStart.getDay() + 6) % 7;

  return (
    <div className="col" style={{ gap: 14, maxWidth: 1100 }}>
      <h1>Daily training – {new Date(now).toLocaleDateString(undefined, { weekday: 'long', month: 'long', day: 'numeric' })}</h1>
      <div className="small muted">Today's budget: {todayH}h · {s.theoryPct}% theory ({theoryMin} min) / {100 - s.theoryPct}% hands-on ({practicalMin} min). Edit in Settings.</div>
      <div className="grid g2">
        <div className="card col">
          <h2>Hands-on ({practicalMin} min)</h2>
          {plan.map((p, i) => (
            <div key={i} className="row small" style={{ borderBottom: '1px solid var(--border)', paddingBottom: 6 }}>
              <span className="mono" style={{ width: 48 }}>{p.min}m</span>
              <span className="grow">{p.what}{p.note && <div className="tiny" style={{ color: 'var(--warn)' }}>{p.note}</div>}</span>
              {p.link && <button className="btn sm" onClick={() => navigate(p.link!)}>Go</button>}
            </div>
          ))}
        </div>
        <div className="card col">
          <h2>Theory ({theoryMin} min)</h2>
          {theory.map((p, i) => (
            <div key={i} className="row small"><span className="mono" style={{ width: 48 }}>{p.min}m</span><span className="grow">{p.what}</span>{p.link && <button className="btn sm" onClick={() => navigate(p.link!)}>Go</button>}</div>
          ))}
          <div className="tiny muted">Command practice mode and knowledge assessments: planned (Phase 2).</div>
        </div>
      </div>
      <div className="card">
        <h2>This week</h2>
        <div className="grid" style={{ gridTemplateColumns: 'repeat(7, 1fr)', gap: 6 }}>
          {DOW.map((d, i) => {
            const t = ws + i * DAY;
            const actual = byDay[dayKey(t)] ?? 0;
            const planned = s.schedule[i] * 60;
            return (
              <div key={d} className="card" style={{ padding: 8, borderColor: dayKey(t) === dayKey(now) ? 'var(--accent2)' : undefined }}>
                <b className="small">{d}</b>
                <div className="tiny muted">plan {s.schedule[i]}h</div>
                <div className="tiny">done {(actual / 60).toFixed(1)}h</div>
                <Bar pct={(actual / Math.max(1, planned)) * 100} />
              </div>
            );
          })}
        </div>
      </div>
      <div className="grid g2">
        <div className="card">
          <h2>{monthStart.toLocaleDateString(undefined, { month: 'long', year: 'numeric' })}</h2>
          <div className="grid" style={{ gridTemplateColumns: 'repeat(7, 1fr)', gap: 3 }}>
            {DOW.map((d) => <div key={d} className="tiny muted" style={{ textAlign: 'center' }}>{d}</div>)}
            {Array.from({ length: lead }, (_, i) => <div key={'l' + i} />)}
            {Array.from({ length: daysInMonth }, (_, i) => {
              const t = new Date(monthStart.getFullYear(), monthStart.getMonth(), i + 1).getTime();
              const m = byDay[dayKey(t)] ?? 0;
              const op = m ? Math.min(1, 0.25 + m / (s.schedule[dowIdx(t)] * 60 || 60)) : 0;
              return <div key={i} title={`${(m / 60).toFixed(1)}h`} className="tiny" style={{ textAlign: 'center', padding: '6px 0', borderRadius: 4, border: '1px solid var(--border)', background: m ? `color-mix(in srgb, var(--accent) ${Math.round(op * 100)}%, transparent)` : undefined }}>{i + 1}</div>;
            })}
          </div>
        </div>
        <div className="card col">
          <h2>Curriculum completion estimate</h2>
          <div className="small">Remaining: {CATALOG.length - completed} labs (~{Math.round(remainingMin / 60)}h of lab time).</div>
          <div className="small">By your schedule ({(weeklyMin / 60).toFixed(1)}h hands-on/week): ~{Math.ceil(remainingMin / Math.max(1, weeklyMin))} weeks → {fmtDate(now + Math.ceil(remainingMin / Math.max(1, weeklyMin)) * 7 * DAY)}</div>
          <div className="small">By your actual pace: {pace ? `${(pace * 7).toFixed(1)} labs/week (${(actualWeekMin / 60).toFixed(1)}h/week) → ${fmtDate(now + ((CATALOG.length - completed) / pace) * DAY)}` : 'needs at least one completed lab'}</div>
          <div className="tiny muted">Estimates only. {CATALOG.filter((l) => l.status === 'planned').length} labs are not built yet, so the real date also depends on development phases.</div>
        </div>
      </div>
    </div>
  );
}

// ---------------------------------------------------------------- Review queue
export function ReviewQueue() {
  const data = useData();
  const now = Date.now();
  const rows = labRows(data, now);
  const today = rows.filter((r) => r.dueAt && r.dueAt <= now && r.dueAt > now - DAY);
  const overdue = rows.filter((r) => r.dueAt && r.dueAt <= now - DAY);
  const weakest = rows.filter((r) => r.attempts.length).sort((a, b) => a.level - b.level).slice(0, 5);
  const failed = rows.filter((r) => r.attempts.some((a) => a.status === 'failed' || a.status === 'expired'));
  const stale = rows.filter((r) => r.last && now - r.last > 14 * DAY);
  const upcoming = rows.filter((r) => r.dueAt && r.dueAt > now).sort((a, b) => a.dueAt! - b.dueAt!).slice(0, 8);
  const List = ({ title, items, extra }: { title: string; items: typeof rows; extra?: (r: (typeof rows)[0]) => string }) => (
    <div className="card">
      <h2>{title} ({items.length})</h2>
      {!items.length && <div className="small muted">Nothing here.</div>}
      {items.map((r) => (
        <div key={r.id} className="row small" style={{ padding: '4px 0', borderBottom: '1px solid var(--border)' }}>
          <b className="mono">{r.id}</b><span className="grow">{labById(r.id)!.title}</span>
          <MasteryBar level={r.level} />{extra && <span className="tiny muted">{extra(r)}</span>}
          <button className="btn sm" onClick={() => navigate(`lab/${r.id}`)}>Review</button>
        </div>
      ))}
    </div>
  );
  return (
    <div className="col" style={{ gap: 12, maxWidth: 1100 }}>
      <h1>Review queue</h1>
      <div className="small muted">Spaced repetition: {data.settings.reviewIntervals.join(' → ')} days. Strong independent reviews advance the interval; failures step it back. You can review any lab at any time from its page.</div>
      <div className="grid g2">
        <List title="Due today" items={today} />
        <List title="Overdue" items={overdue} extra={(r) => `due ${fmtDate(r.dueAt)}`} />
        <List title="Weakest skills" items={weakest} extra={(r) => MASTERY_LABELS[r.level]} />
        <List title="Previously failed / expired" items={failed} />
        <List title="Not practiced in 14+ days" items={stale} extra={(r) => `last ${fmtDate(r.last)}`} />
        <List title="Coming up" items={upcoming} extra={(r) => fmtDate(r.dueAt)} />
      </div>
      <div className="card small">Recommended refreshers: for each due lab, start a <b>randomized</b> scenario in <b>practice</b> or <b>challenge</b> mode – repeating the original scenario tests memory, not skill.</div>
    </div>
  );
}

// ---------------------------------------------------------------- Certification tracker
export function CertTracker() {
  const data = useData();
  const rows = labRows(data, Date.now());
  const [edit, setEdit] = useState<string | null>(null);
  return (
    <div className="col" style={{ gap: 12, maxWidth: 1100 }}>
      <h1>Certification tracker</h1>
      <div className="card small">
        Practical lab coverage and theoretical preparation are tracked separately. Percentages show <b>how much of the mapped lab work you have done</b> – they are not a prediction or guarantee of passing any exam.
        Each certification is broken down into its exam domains and objectives. An objective with no lab is shown as a <b>gap</b> (theory and flashcards only).
      </div>
      {CERTS.map((c) => {
        const labs = CATALOG.filter((l) => l.certs.includes(c.id));
        const lr = labs.map((l) => rows.find((r) => r.id === l.id)!);
        const done = lr.filter((r) => ['completed', 'independent', 'mastered'].includes(r.status));
        const mastered = lr.filter((r) => r.status === 'mastered');
        const exams = data.attempts.filter((a) => a.mode === 'exam' && labs.some((l) => l.id === a.labId) && a.status !== 'in-progress');
        const weakest = lr.filter((r) => r.attempts.length).sort((a, b) => a.level - b.level).slice(0, 3);
        const version = data.settings.certVersions[c.id] ?? c.exam;
        const flashTopicAcc = (() => {
          const seen = Object.entries(data.flash).filter(([key]) => !isLessonRecall(key)).map(([, progress]) => progress);
          const tot = seen.reduce((x, p) => x + p.correct + p.wrong, 0);
          return tot ? Math.round((seen.reduce((x, p) => x + p.correct, 0) / tot) * 100) : null;
        })();
        return (
          <div key={c.id} className="card col">
            <div className="row">
              <h2 className="grow" style={{ margin: 0 }}>{c.name}</h2>
              <span className="badge">{version}</span>
              <button className="btn sm" onClick={() => setEdit(c.id)}>Edit version</button>
            </div>
            <div className="tiny muted">Source: <a href={c.source} target="_blank" rel="noreferrer">{c.source}</a> · {c.note}</div>
            <div className="grid g4">
              <div className="stat"><div className="k">Mapped labs</div><div className="v">{labs.length}</div><div className="tiny muted">{labs.filter((l) => l.status === 'functional').length} functional</div></div>
              <div className="stat"><div className="k">Completed</div><div className="v">{done.length}</div></div>
              <div className="stat"><div className="k">Mastered</div><div className="v">{mastered.length}</div></div>
              <div className="stat"><div className="k">Remaining</div><div className="v">{labs.length - done.length}</div></div>
              <div className="stat"><div className="k">Practical exams</div><div className="v">{exams.length ? `${Math.round(exams.reduce((x, a) => x + (a.score ?? 0), 0) / exams.length)}%` : '—'}</div><div className="tiny muted">{exams.length} exam-mode attempts</div></div>
              <div className="stat"><div className="k">Question-bank readiness</div><div className="v">{certReadiness(c.id, readiness(c.id, BANK, data, (id) => rows.find((r) => r.id === id)?.status ?? 'not-started'))}%</div><div className="tiny muted"><a href="#questions">questions + labs per objective</a></div></div>
              <div className="stat"><div className="k">Knowledge (flashcards, all topics)</div><div className="v">{flashTopicAcc === null ? '—' : flashTopicAcc + '%'}</div><div className="tiny muted">theory – separate from practical</div></div>
            </div>
            <div className="small">Practical coverage</div>
            <Bar pct={(done.length / Math.max(1, labs.length)) * 100} color="var(--info)" />
            {weakest.length > 0 && <div className="small">Weakest mapped labs: {weakest.map((w) => <a key={w.id} href={`#lab-${w.id}`} style={{ marginRight: 8 }}>{w.id} (L{w.level})</a>)}</div>}
            <CertObjectives cert={c.id} rows={rows} />
            <details><summary className="small">Relevant labs ({labs.length})</summary><div className="row" style={{ marginTop: 6 }}>{labs.map((l) => <a key={l.id} href={`#lab-${l.id}`} className={`badge ${l.status === 'functional' ? 'b-functional' : 'b-planned'}`}>{l.id}</a>)}</div></details>
          </div>
        );
      })}
      {edit && <CertVersionModal id={edit} onClose={() => setEdit(null)} />}
    </div>
  );
}

const DONE = ['completed', 'independent', 'mastered'];

/** Domain → objective breakdown with per-objective lab coverage, gaps, and the next lab for the weakest domain. */
function CertObjectives({ cert, rows }: { cert: string; rows: ReturnType<typeof labRows> }) {
  const m = certMap(cert as any);
  const st = (id: string) => rows.find((r) => r.id === id)?.status ?? 'not-started';
  const doms = m.domains.map((d) => {
    const labs = domainLabs(d);
    const done = labs.filter((id) => DONE.includes(st(id)));
    return { d, labs, done, pct: labs.length ? Math.round((done.length / labs.length) * 100) : 0 };
  });
  const weakest = doms.filter((x) => !x.d.foundation && x.labs.length && x.done.length < x.labs.length).sort((a, b) => a.pct - b.pct || (b.d.weight ?? 0) - (a.d.weight ?? 0))[0];
  const next = weakest?.labs.find((id) => !DONE.includes(st(id)) && labById(id)?.status === 'functional');
  const exam = EXAMS.find((e) => e.cert === cert);
  const gaps = m.domains.flatMap((d) => d.objectives.filter((o) => !o.labs.length)).length;
  return (
    <div className="col" style={{ gap: 6 }}>
      <div className="tiny muted">Objective map: <b>{m.version}</b> · {m.basis}</div>
      <div className="row small" style={{ gap: 8 }}>
        {next && <button className="btn sm primary" onClick={() => navigate(`lab-${next}`)}>Next lab for weakest {m.kind === 'academy' ? 'area' : 'domain'} ({weakest!.d.id}): {next}</button>}
        {exam && <button className="btn sm" onClick={() => navigate('exams')}>{exam.id} practical exam</button>}
        <span className="muted">{gaps} objective(s) with no lab coverage</span>
      </div>
      {doms.map(({ d, labs, done, pct }) => (
        <details key={d.id}>
          <summary className="small"><b>{d.id} {d.title}</b>{d.weight ? ` · ${d.weight}% of exam` : ''} · {labs.length ? `${done.length}/${labs.length} labs done (${pct}%)` : 'no lab coverage'}</summary>
          <div className="col" style={{ gap: 4, marginTop: 6 }}>
            {d.objectives.map((ob) => {
              const n = ob.labs.filter((id) => DONE.includes(st(id))).length;
              return (
                <div key={ob.id} className="row small" style={{ borderBottom: '1px solid var(--border)', padding: '4px 0', alignItems: 'flex-start' }}>
                  <span className="mono" style={{ width: 44 }}>{ob.id}</span>
                  <span className="grow">{ob.title}</span>
                  <span className="row" style={{ gap: 4, flexWrap: 'wrap', justifyContent: 'flex-end', maxWidth: 420 }}>
                    {ob.labs.length === 0 && <span className="badge b-planned" title="Not covered by a simulator lab – study with theory and flashcards">gap · theory only</span>}
                    {ob.labs.map((id) => {
                      const s = st(id);
                      return <a key={id} href={`#lab-${id}`} className={`badge ${s === 'mastered' ? 'b-mastered' : DONE.includes(s) ? 'b-functional' : ''}`} title={s}>{id}</a>;
                    })}
                    {ob.labs.length > 0 && <span className="tiny muted">{n}/{ob.labs.length}</span>}
                  </span>
                </div>
              );
            })}
          </div>
        </details>
      ))}
    </div>
  );
}

function CertVersionModal({ id, onClose }: { id: string; onClose: () => void }) {
  const data = useData();
  const c = CERTS.find((x) => x.id === id)!;
  const [v, setV] = useState(data.settings.certVersions[id] ?? c.exam);
  return (
    <Modal title={`Exam version – ${c.name}`} onClose={onClose}>
      <div className="small muted">Record the exam version you are targeting. Changing it never deletes lab progress.</div>
      <input value={v} onChange={(e) => setV(e.target.value)} style={{ width: '100%', marginTop: 8 }} />
      <div className="row" style={{ justifyContent: 'flex-end', marginTop: 10 }}><button className="btn primary" onClick={() => { update((d) => ({ ...d, settings: { ...d.settings, certVersions: { ...d.settings.certVersions, [id]: v } } })); onClose(); }}>Save</button></div>
    </Modal>
  );
}

// ---------------------------------------------------------------- Command library
export function CommandLibrary() {
  const [q, setQ] = useState('');
  const [plat, setPlat] = useState('');
  const list = COMMANDS.filter((c) => (!plat || c.platform === plat) && (!q || `${c.cmd} ${c.purpose} ${c.syntax}`.toLowerCase().includes(q.toLowerCase())));
  return (
    <div className="col" style={{ gap: 12, maxWidth: 1100 }}>
      <div className="row"><h1 className="grow">Command library</h1><a className="btn" href="#command-practice">Timed command practice</a></div>
      <div className="row">
        <input className="grow" placeholder="Search commands…" value={q} onChange={(e) => setQ(e.target.value)} />
        <select value={plat} onChange={(e) => setPlat(e.target.value)}><option value="">All platforms</option>{[...new Set(COMMANDS.map((c) => c.platform))].map((p) => <option key={p}>{p}</option>)}</select>
      </div>
      {list.map((c) => (
        <details key={c.cmd} className="card">
          <summary className="row" style={{ cursor: 'pointer' }}>
            <b className="mono">{c.cmd}</b><span className="badge">{c.platform}</span>
            {c.simulated ? <span className="badge b-functional">in simulator</span> : <span className="badge b-planned">reference only</span>}
            <span className="grow small muted">{c.purpose}</span>
          </summary>
          <div className="col small" style={{ marginTop: 8 }}>
            <div><b>Syntax:</b> <code>{c.syntax}</code></div>
            <div><b>Parameters:</b> {c.params}</div>
            <div><b>Example:</b><pre className="cmd" style={{ marginTop: 4 }}>{c.example}</pre></div>
            <div><b>Example output:</b><pre className="card tiny" style={{ marginTop: 4 }}>{c.output}</pre></div>
            <div><b>Common mistakes:</b> {c.mistakes}</div>
            <div><b>Related:</b> {c.related.join(', ') || '—'} · <b>Labs:</b> {c.labs.map((l) => <a key={l} href={`#lab-${l}`} style={{ marginRight: 6 }}>{l}</a>)}</div>
          </div>
        </details>
      ))}
    </div>
  );
}

// ---------------------------------------------------------------- Flashcards
const BOX_DAYS = [0, 1, 3, 7, 14, 30];

// Keeps the flashcard notepad open across Flashcards routes (the page remounts on each route).
let flashNotesOpen = false;
// Shuffle preference, remembered on this device; the order itself is reshuffled per visit.
function loadShuffle() {
  try {
    return localStorage.getItem('cta-flash-shuffle') === '1';
  } catch {
    return false;
  }
}
function saveShuffle(on: boolean) {
  try {
    localStorage.setItem('cta-flash-shuffle', on ? '1' : '0');
  } catch {
    /* storage unavailable */
  }
}
const newSeed = () => Math.floor(Math.random() * 2 ** 31);
// "Write your answer" boxes beside each card: on by default, the choice is remembered on this device.
function loadAnswerBoxes() {
  try {
    return localStorage.getItem('cta-flash-answer-boxes') !== '0';
  } catch {
    return true;
  }
}
function saveAnswerBoxes(on: boolean) {
  try {
    localStorage.setItem('cta-flash-answer-boxes', on ? '1' : '0');
  } catch {
    /* storage unavailable */
  }
}

export function Flashcards({ initialTopic, initialCert }: { initialTopic?: string; initialCert?: string }) {
  const data = useData();
  const now = Date.now();
  const all = [...BUILTIN_CARDS, ...data.customCards];
  const [cert, setCert] = useState<CertId | ''>(() => STUDY_ORDER.find((id) => initialTopic === 'cert' && id === initialCert) ?? '');
  const decks = cert ? certificationDecks(cert) : undefined;
  const certCards = decks ? all.filter((card) => decks.has(card.topic)) : all;
  const topics = [...new Set(certCards.map((card) => card.topic))].sort((a, b) => a.localeCompare(b));
  const [topic, setTopic] = useState(() => initialTopic === 'cert' ? '' : topics.find((name) => encodeURIComponent(name) === initialTopic) ?? '');
  const [view, setView] = useState<'practice' | 'quiz' | 'terms' | 'notes'>(topic ? 'practice' : 'terms');
  const [shuffled, setShuffled] = useState(loadShuffle);
  const [answerBoxes, setAnswerBoxes] = useState(loadAnswerBoxes);
  const toggleAnswerBoxes = () => { const on = !answerBoxes; setAnswerBoxes(on); saveAnswerBoxes(on); };
  const [seed, setSeed] = useState(newSeed);
  const [notesOpen, setNotesOpenState] = useState(() => flashNotesOpen);
  const setNotesOpen = (v: boolean) => { flashNotesOpen = v; setNotesOpenState(v); };
  const [editingNote, setEditingNote] = useState<Note | null>(null);
  const [search, setSearch] = useState('');
  const [showDefinitions, setShowDefinitions] = useState(true);
  const [revealed, setRevealed] = useState(() => new Set<string>());
  const [mode, setMode] = useState<'due' | 'missed' | 'all'>('due');
  const [flip, setFlip] = useState(false);
  const [idx, setIdx] = useState(0);
  const [editing, setEditing] = useState<FlashCard | null>(null);
  const deck = certCards.filter((card) => !topic || card.topic === topic);
  const query = search.trim().toLowerCase();
  const ordered = shuffled ? shuffleBy(deck, seed, (c) => c.id) : deck;
  const terms = ordered.filter((card) => !query || `${card.front} ${card.back}`.toLowerCase().includes(query));
  const pool = ordered.filter((c) => mode === 'all' || (mode === 'due' ? (data.flash[c.id]?.due ?? 0) <= now : (data.flash[c.id]?.wrong ?? 0) > 0 && (data.flash[c.id]?.box ?? 0) <= 1));
  const position = idx % Math.max(1, pool.length);
  const card = pool[position];
  const grade = (ok: boolean) => {
    if (!card) return;
    const p = data.flash[card.id] ?? { box: 0, due: 0, correct: 0, wrong: 0 };
    const box = ok ? Math.min(5, p.box + 1) : 0;
    const k = dayKey(now);
    update((d) => ({ ...d, flash: { ...d.flash, [card.id]: { box, due: now + BOX_DAYS[box] * DAY, correct: p.correct + (ok ? 1 : 0), wrong: p.wrong + (ok ? 0 : 1), lastAt: now } }, activity: { ...d.activity, [k]: (d.activity[k] ?? 0) + 0.5 } }));
    setFlip(false);
    const staysInPool = mode === 'all' || !ok || (mode === 'missed' && box <= 1);
    setIdx(position + (staysInPool ? 1 : 0));
  };
  const toggleShuffle = () => { const on = !shuffled; setShuffled(on); saveShuffle(on); setSeed(newSeed()); setIdx(0); setFlip(false); };
  const reshuffle = () => { setSeed(newSeed()); setIdx(0); setFlip(false); };
  const shuffleControls = (
    <span className="row" style={{ gap: 6 }}>
      <button className="btn sm" aria-pressed={shuffled} onClick={toggleShuffle} title="Show cards in a random order">🔀 Shuffle {shuffled ? 'on' : 'off'}</button>
      {shuffled && <button className="btn sm ghost" onClick={reshuffle}>Reshuffle</button>}
    </span>
  );
  const certLabel = cert ? CERTS.find((entry) => entry.id === cert)?.name ?? cert : 'All certifications';
  const noteDeck = (view === 'practice' || view === 'quiz') && card ? card.topic : topic || undefined;
  const noteCount = notesFor(data.notes, FLASH_NOTE_TAG, cert || undefined).length;
  const writeNote = () => { setEditingNote(null); setNotesOpen(true); };
  const seen = Object.entries(data.flash).filter(([key]) => !isLessonRecall(key)).map(([, progress]) => progress);
  return (
    <div className="col flash-study">
      <div className="row" style={{ flexWrap: 'wrap' }}><h1 className="grow">Flashcards</h1><button className="btn primary" onClick={writeNote}>✎ Write notes</button><button className="btn" onClick={() => setEditing({ id: uid('card'), topic: topic || 'Custom', front: '', back: '', custom: true })}>+ Custom card</button></div>
      <div className="row flash-tabs" aria-label="Flashcard views">
        <button className="btn" aria-pressed={view === 'terms'} onClick={() => { setView('terms'); setFlip(false); }}>Study list</button>
        <button className="btn" aria-pressed={view === 'practice'} onClick={() => { setView('practice'); setFlip(false); }}>Flashcard practice</button>
        <button className="btn" aria-pressed={view === 'quiz'} onClick={() => { setView('quiz'); setFlip(false); }}>Quiz (type the answer)</button>
        <button className="btn" aria-pressed={view === 'notes'} onClick={() => { setView('notes'); setFlip(false); }}>My notes{noteCount ? ` (${noteCount})` : ''}</button>
      </div>
      <div className="row flash-filters">
        <label className="f">Certification<select value={cert} onChange={(event) => {
          setCert(event.target.value as CertId | ''); setTopic(''); setIdx(0); setFlip(false);
        }}><option value="">All certifications</option>{STUDY_ORDER.map((id) => <option key={id} value={id}>{CERTS.find((entry) => entry.id === id)?.name}</option>)}</select></label>
        <label className="f">Topic<select value={topic} onChange={(event) => { setTopic(event.target.value); setIdx(0); setFlip(false); }}><option value="">All topics</option>{topics.map((t) => <option key={t}>{t}</option>)}</select></label>
        {view === 'terms' && <label className="f flash-search">Search terms and definitions
          <input type="search" value={search} onChange={(event) => setSearch(event.target.value)} />
        </label>}
      </div>
      <NotesDialog source={FLASH_NOTE_TAG} cert={cert || undefined} label={certLabel} topic={noteDeck} open={notesOpen} editing={editingNote}
        onClose={() => { setNotesOpen(false); setEditingNote(null); }} onPublished={(wasEditing) => { if (wasEditing) { setNotesOpen(false); setEditingNote(null); } }} />
      {view === 'notes' ? <NotesList source={FLASH_NOTE_TAG} cert={cert || undefined} label={certLabel} onWrite={writeNote}
        onEdit={(n) => { setEditingNote(n); setNotesOpen(true); }}
        empty="No flashcard notes yet. Tap “Write notes” while you study cards, then Publish." />
      : view === 'terms' ? <>
        <div className="row flash-list-tools">
          <span className="small muted grow">{terms.length} {terms.length === 1 ? 'card' : 'cards'}</span>
          {shuffleControls}
          <button className="btn sm" aria-pressed={answerBoxes} onClick={toggleAnswerBoxes} title="Show or hide a box beside each card to write the answer">✎ Answer boxes {answerBoxes ? 'on' : 'off'}</button>
          {answerBoxes && (() => {
            const written = terms.filter((c) => data.cardNotes?.[c.id]).map((c) => c.id);
            return <button className="btn sm danger" disabled={!written.length} onClick={async () => {
              if (!(await ask(`Erase your answers on the ${written.length} card${written.length === 1 ? '' : 's'} shown${topic || query ? ' (current filter)' : ''}? This cannot be undone.`, { title: 'Erase answers', ok: 'Erase', danger: true }))) return;
              const n = eraseCardNotes(written);
              toast(`Erased ${n} answer${n === 1 ? '' : 's'}`);
            }}>Erase all answers{written.length ? ` (${written.length})` : ''}</button>;
          })()}
          <button className="btn" aria-pressed={showDefinitions} onClick={() => setShowDefinitions(true)}>Show all definitions</button>
          <button className="btn" aria-pressed={!showDefinitions} onClick={() => {
            setShowDefinitions(false); setRevealed(new Set());
          }}>Hide all definitions</button>
        </div>
        {terms.length ? <ul className={`flash-pairs${answerBoxes ? ' with-notes' : ''}`} aria-label="Terms and definitions">
          {terms.map((entry) => {
            const open = revealed.has(entry.id);
            return <li className="flash-pair" key={entry.id}>
              <div className="flash-term-panel">
                <span className="flash-panel-label">Term</span>
                <div className="flash-pair-text">{entry.front}</div>
                {entry.custom && <button className="btn sm" onClick={() => setEditing(entry)}>Edit card</button>}
              </div>
              {showDefinitions ? <div className="flash-definition-panel">
                <span className="flash-panel-label">Definition</span>
                <div className="flash-pair-text">{entry.back}</div>
              </div> : <button type="button" className="flash-definition-panel flash-reveal" aria-expanded={open}
                aria-label={open ? undefined : `Reveal definition for ${entry.front}`}
                onClick={() => setRevealed((previous) => {
                  const next = new Set(previous);
                  if (next.has(entry.id)) next.delete(entry.id);
                  else next.add(entry.id);
                  return next;
                })}>
                <span className="flash-panel-label">Definition</span>
                {open && <span className="flash-pair-text">{entry.back}</span>}
                <span className="flash-reveal-action">{open ? 'Hide definition' : 'Reveal definition'}</span>
              </button>}
              {answerBoxes && <CardNote cardId={entry.id} saved={data.cardNotes?.[entry.id] ?? ''} />}
            </li>;
          })}
        </ul> : <div className="card small muted" role="status">No terms match the current filters.</div>}
      </> : <>
      <div className="small muted">{seen.reduce((x, p) => x + p.correct, 0)} correct · {seen.reduce((x, p) => x + p.wrong, 0)} missed</div>
      <div className="row" style={{ flexWrap: 'wrap' }}>
        {(['due', 'missed', 'all'] as const).map((m) => <button key={m} className={`btn sm ${mode === m ? 'primary' : ''}`} aria-pressed={mode === m} onClick={() => { setMode(m); setIdx(0); setFlip(false); }}>{m === 'due' ? 'Due' : m === 'missed' ? 'Missed' : 'All cards'}</button>)}
        <span className="small muted grow">{pool.length} in this set</span>
        {shuffleControls}
        <button className="btn sm" aria-pressed={answerBoxes} onClick={toggleAnswerBoxes} title="Show or hide a box under the card to write the answer">✎ Answer box {answerBoxes ? 'on' : 'off'}</button>
      </div>
      {view === 'quiz' ? (card ? <FlashQuiz card={card} box={data.flash[card.id]?.box ?? 0} autoFocus={!notesOpen}
        onGrade={grade} onSkip={mode === 'all' ? () => { setIdx(position + 1); } : undefined} />
        : <div className="card small muted">No cards in this set. {mode === 'due' ? 'Try All cards or Missed.' : ''}</div>)
      : card ? (
        <div className="card">
          <div className="row tiny muted"><span className="grow">{card.topic}{card.custom ? ' · custom' : ''}</span><span>box {data.flash[card.id]?.box ?? 0}</span>{card.custom && <button className="btn sm" onClick={() => setEditing(card)}>Edit</button>}</div>
          <div className="flash" onClick={() => setFlip(!flip)}>{flip ? <div><div className="tiny muted">{card.front}</div><div style={{ marginTop: 8 }}>{card.back}</div></div> : card.front}</div>
          <div className="row" style={{ justifyContent: 'center' }}>
            {!flip ? <button className="btn" onClick={() => setFlip(true)}>Show answer</button> : <><button className="btn danger" onClick={() => grade(false)}>Missed it</button><button className="btn primary" onClick={() => grade(true)}>Got it</button></>}
            {mode === 'all' && <button className="btn ghost" onClick={() => { setIdx(position + 1); setFlip(false); }}>Skip →</button>}
          </div>
        </div>
      ) : <div className="card small muted">No cards in this set. {mode === 'due' ? 'Try All cards or open the Study list.' : ''}</div>}
      {view === 'practice' && card && answerBoxes && <CardNote key={card.id} cardId={card.id} saved={data.cardNotes?.[card.id] ?? ''} compact />}
      </>}
      {editing && <CardEditor card={editing} onClose={() => setEditing(null)} />}
      <div className="small muted">Scenario-style exam questions with explanations are in the <a href="#questions">Question Bank</a>.</div>
    </div>
  );
}

function CardEditor({ card, onClose }: { card: FlashCard; onClose: () => void }) {
  const [c, setC] = useState(card);
  const exists = getData().customCards.some((x) => x.id === card.id);
  const save = () => {
    if (!c.front.trim() || !c.back.trim()) return;
    update((d) => ({ ...d, customCards: exists ? d.customCards.map((x) => (x.id === c.id ? c : x)) : [...d.customCards, c] }));
    onClose();
  };
  return (
    <Modal title={exists ? 'Edit card' : 'New card'} onClose={onClose}>
      <div className="col">
        <label className="f">Topic<input value={c.topic} onChange={(e) => setC({ ...c, topic: e.target.value })} /></label>
        <label className="f">Front<textarea rows={2} value={c.front} onChange={(e) => setC({ ...c, front: e.target.value })} /></label>
        <label className="f">Back<textarea rows={3} value={c.back} onChange={(e) => setC({ ...c, back: e.target.value })} /></label>
        <div className="row" style={{ justifyContent: 'flex-end' }}>
          {exists && <button className="btn danger" onClick={async () => { if (await ask('Delete this card?', { ok: 'Delete', danger: true })) { update((d) => ({ ...d, customCards: d.customCards.filter((x) => x.id !== c.id) })); onClose(); } }}>Delete</button>}
          <button className="btn primary" onClick={save}>Save</button>
        </div>
      </div>
    </Modal>
  );
}

// ---------------------------------------------------------------- Mistake journal
export function MistakeJournal() {
  const data = useData();
  const [q, setQ] = useState('');
  const counts = new Map<string, number>();
  for (const m of data.mistakes) counts.set(`${m.labId}|${m.taskId}`, (counts.get(`${m.labId}|${m.taskId}`) ?? 0) + 1);
  const recurring = [...counts.entries()].filter(([, n]) => n > 1).sort((a, b) => b[1] - a[1]);
  const list = [...data.mistakes].reverse().filter((m) => !q || `${m.labId} ${m.text} ${m.detail}`.toLowerCase().includes(q.toLowerCase()));
  return (
    <div className="col" style={{ gap: 12, maxWidth: 1000 }}>
      <h1>Mistake journal</h1>
      <div className="small muted">Recorded automatically when an exam is submitted or a timed attempt expires with objectives failing. Validation checks during practice are treated as normal troubleshooting, not mistakes.</div>
      {recurring.length > 0 && (
        <div className="card"><h2>Recurring</h2>{recurring.map(([k, n]) => { const [lab, task] = k.split('|'); const m = data.mistakes.find((x) => x.labId === lab && x.taskId === task)!; return <div key={k} className="small">🔁 ×{n} <b className="mono">{lab}</b> {m.text}</div>; })}</div>
      )}
      <input placeholder="Search mistakes…" value={q} onChange={(e) => setQ(e.target.value)} />
      {!list.length && <div className="card small muted">No mistakes recorded.</div>}
      {list.map((m) => {
        const lab = FUNCTIONAL[m.labId];
        return (
          <div key={m.id} className="card col" style={{ gap: 4 }}>
            <div className="row"><b className="mono">{m.labId}</b><span className="small grow">{m.text}</span><span className="tiny muted">{fmtDate(m.at)}</span></div>
            <div className="small"><b>What went wrong:</b> {m.detail}</div>
            <div className="small"><b>Why it matters / concept:</b> {m.explain}</div>
            {lab && <div className="small"><b>How to diagnose:</b> {lab.generate(lab.canonicalSeed, 'practice').hints[1]}</div>}
            {lab && <div className="small"><b>Prevent it:</b> {lab.takeaways[0]}</div>}
            {lab && <div className="small"><b>Practice:</b> <a href={`#lab-${m.labId}`}>{m.labId} (randomized)</a>{lab.related.map((r) => <a key={r} href={`#lab-${r}`} style={{ marginLeft: 8 }}>{r}</a>)}</div>}
            <textarea rows={2} placeholder="Your reflection…" value={m.note} onChange={(e) => update((d) => ({ ...d, mistakes: d.mistakes.map((x) => (x.id === m.id ? { ...x, note: e.target.value } : x)) }))} />
          </div>
        );
      })}
    </div>
  );
}

// ---------------------------------------------------------------- Knowledge base
export function KnowledgeBase() {
  const data = useData();
  const [q, setQ] = useState('');
  const [sel, setSel] = useState<string | null>(null);
  const [preview, setPreview] = useState(false);
  const note = data.notes.find((n) => n.id === sel);
  const list = data.notes.filter((n) => !q || `${n.title} ${n.body} ${n.tags.join(' ')}`.toLowerCase().includes(q.toLowerCase())).sort((a, b) => b.updatedAt - a.updatedAt);
  const save = (patch: Partial<Note>) => update((d) => ({ ...d, notes: d.notes.map((n) => (n.id === sel ? { ...n, ...patch, updatedAt: Date.now() } : n)) }));
  const add = () => {
    const n: Note = { id: uid('note'), title: 'Untitled note', body: '', tags: [], labIds: [], createdAt: Date.now(), updatedAt: Date.now() };
    update((d) => ({ ...d, notes: [...d.notes, n] }));
    setSel(n.id);
    setPreview(false);
  };
  const exportMd = () => download('knowledge-base.md', data.notes.map((n) => `# ${n.title}\n\nTags: ${n.tags.join(', ')}\n\n${n.body}\n`).join('\n---\n\n'), 'text/markdown');
  return (
    <div className="col" style={{ gap: 12 }}>
      <div className="row"><h1 className="grow">Knowledge base</h1><button className="btn" onClick={exportMd} disabled={!data.notes.length}>Export Markdown</button><button className="btn primary" onClick={add}>+ New note</button></div>
      <div className="grid" style={{ gridTemplateColumns: 'minmax(220px, 300px) 1fr' }}>
        <div className="col">
          <input placeholder="Search notes, tags…" value={q} onChange={(e) => setQ(e.target.value)} />
          {list.map((n) => (
            <div key={n.id} className="card" style={{ padding: 8, cursor: 'pointer', borderColor: n.id === sel ? 'var(--accent2)' : undefined }} onClick={() => setSel(n.id)}>
              <b className="small">{n.title}</b>
              <div className="tiny muted">{n.tags.map((t) => '#' + t).join(' ')} · {fmtDate(n.updatedAt)}</div>
            </div>
          ))}
          {!list.length && <div className="small muted">No notes yet. Notes support Markdown headings, bullets, `code`, ``` blocks and lab links like NET-004.</div>}
        </div>
        {note ? (
          <div className="card col">
            <div className="row"><input className="grow" value={note.title} onChange={(e) => save({ title: e.target.value })} /><button className="btn sm" onClick={() => setPreview(!preview)}>{preview ? 'Edit' : 'Preview'}</button><button className="btn sm danger" onClick={async () => { if (await ask('Delete this note?', { ok: 'Delete', danger: true })) { update((d) => ({ ...d, notes: d.notes.filter((n) => n.id !== note.id) })); setSel(null); } }}>Delete</button></div>
            <input placeholder="tags, comma separated" value={note.tags.join(', ')} onChange={(e) => save({ tags: e.target.value.split(',').map((t) => t.trim()).filter(Boolean) })} />
            {preview ? <div className="small">{renderMd(note.body)}</div> : <textarea rows={22} value={note.body} onChange={(e) => save({ body: e.target.value })} placeholder="# Title&#10;- bullet&#10;```&#10;show ip route&#10;```" />}
          </div>
        ) : <div className="card small muted">Select or create a note.</div>}
      </div>
    </div>
  );
}

// ---------------------------------------------------------------- Settings
export function Settings() {
  const data = useData();
  const s = data.settings;
  const file = useRef<HTMLInputElement>(null);
  const [reset, setReset] = useState(false);
  const set = (patch: Partial<typeof s>) => update((d) => ({ ...d, settings: { ...d.settings, ...patch } }));
  const importFile = async (f: File) => {
    try {
      const next = parseBackup(await f.text());
      if (!(await ask(`Restore backup with ${next.attempts.length} attempts? This replaces ALL current training data (and the cloud copy, if sync is on).`, { title: 'Restore backup', ok: 'Replace my data', danger: true }))) return;
      await replaceData(next);
      toast('Backup restored');
    } catch (e) {
      await tell(`Import failed: ${(e as Error).message}`, 'Import failed');
    }
  };
  return (
    <div className="col" style={{ gap: 12, maxWidth: 900 }}>
      <h1>Settings</h1>
      <div className="card col">
        <h2>Appearance</h2>
        <div className="row"><button className={`btn ${s.theme === 'dark' ? 'primary' : ''}`} onClick={() => set({ theme: 'dark' })}>Dark</button><button className={`btn ${s.theme === 'light' ? 'primary' : ''}`} onClick={() => set({ theme: 'light' })}>Light</button></div>
      </div>
      <div className="card col">
        <h2>Study schedule (hours per day)</h2>
        <div className="row">{DOW.map((d, i) => <label key={d} className="f" style={{ width: 70 }}>{d}<input type="number" min={0} max={16} step={0.5} value={s.schedule[i]} onChange={(e) => set({ schedule: s.schedule.map((h, j) => (j === i ? Math.max(0, Number(e.target.value)) : h)) })} /></label>)}</div>
        <label className="f">Theory share: {s.theoryPct}% theory / {100 - s.theoryPct}% hands-on<input type="range" min={0} max={80} step={5} value={s.theoryPct} onChange={(e) => set({ theoryPct: Number(e.target.value) })} /></label>
      </div>
      <div className="card col">
        <h2>Mastery requirements</h2>
        <div className="grid g3">
          {([['independentRequired', 'Independent successes'], ['randomizedRequired', 'Randomized successes'], ['delayedReviewRequired', 'Delayed review successes'], ['reviewMinDays', 'Delay for review (days)'], ['minAccuracy', 'Min average score %']] as const).map(([k, l]) => (
            <label key={k} className="f">{l}<input type="number" min={0} value={s.mastery[k]} onChange={(e) => set({ mastery: { ...s.mastery, [k]: Math.max(0, Number(e.target.value)) } })} /></label>
          ))}
          <label className="f">Written explanation required<select value={String(s.mastery.requireReflection)} onChange={(e) => set({ mastery: { ...s.mastery, requireReflection: e.target.value === 'true' } })}><option value="true">Yes</option><option value="false">No</option></select></label>
        </div>
        <label className="f">Review intervals (days, comma separated)<input value={s.reviewIntervals.join(', ')} onChange={(e) => { const v = e.target.value.split(',').map((x) => Number(x.trim())).filter((x) => x > 0); if (v.length) set({ reviewIntervals: v }); }} /></label>
        <button className="btn sm" style={{ alignSelf: 'flex-start' }} onClick={() => set({ mastery: DEFAULT_SETTINGS.mastery, reviewIntervals: DEFAULT_SETTINGS.reviewIntervals })}>Restore defaults</button>
      </div>
      <Handoff />
      <div className="card col">
        <h2>Data, backup and export</h2>
        <div className="small">Local storage: <b>{storageMode === 'indexeddb' ? 'IndexedDB (this browser on this device)' : 'memory only – IndexedDB unavailable!'}</b>. Cloud sync: <b>{syncState().state === 'synced' || syncState().state === 'syncing' ? 'on – mirrored to your private per-person store on this Claude artifact, so it follows you to other devices where you open the same artifact signed in' : syncState().state === 'error' ? `problem – ${syncState().msg}` : 'off – only when opened as the published Claude artifact while signed in'}</b>. Keep exporting backups regardless.</div>
        <div className="small muted">{data.attempts.length} attempts · {data.notes.length} notes · {data.sandboxes.length} sandboxes · {data.mistakes.length} mistakes</div>
        <div className="row">
          <button className="btn primary" onClick={() => download(`cyber-academy-backup-${dayKey(Date.now())}.json`, exportJson(getData()), 'application/json')}>Export JSON backup</button>
          <button className="btn" onClick={() => navigator.clipboard?.writeText(exportJson(getData())).then(() => toast('Backup JSON copied to clipboard'), () => toast('Clipboard not available here'))}>Copy backup JSON</button>
          <button className="btn" onClick={() => file.current?.click()}>Restore from backup…</button>
          <input ref={file} type="file" accept="application/json,.json" style={{ display: 'none' }} onChange={(e) => { const f = e.target.files?.[0]; if (f) importFile(f); e.target.value = ''; }} />
          <button className="btn" onClick={() => download(`attempts-${dayKey(Date.now())}.csv`, attemptsCsv(data.attempts), 'text/csv')}>Export performance CSV</button>
          <button className="btn" onClick={() => download('notes.md', data.notes.map((n) => `# ${n.title}\n\n${n.body}`).join('\n\n---\n\n'), 'text/markdown')}>Export notes (.md)</button>
        </div>
        <button className="btn danger" style={{ alignSelf: 'flex-start' }} onClick={() => setReset(true)}>Delete all training data…</button>
      </div>
      {reset && <ConfirmDanger title="Delete all training data" message="This permanently deletes every attempt, note, sandbox, flashcard progress and setting stored in this browser. Export a backup first if you might want it." phrase="DELETE ALL" onConfirm={async () => { await replaceData(emptyData()); toast('All data deleted'); }} onClose={() => setReset(false)} />}
    </div>
  );
}

// ---------------------------------------------------------------- Practical exams
export function PracticalExams() {
  const data = useData();
  const [now, setNow] = useState(Date.now());
  useEffect(() => {
    const t = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(t);
  }, []);
  useEffect(() => settleExams(now), [now, data.attempts]);
  const fmtLeft = (ms: number) => (ms <= 0 ? '0:00' : `${Math.floor(ms / 3600000) ? Math.floor(ms / 3600000) + ':' : ''}${String(Math.floor((ms % 3600000) / 60000)).padStart(2, '0')}:${String(Math.floor((ms % 60000) / 1000)).padStart(2, '0')}`);
  return (
    <div className="col" style={{ gap: 12, maxWidth: 960 }}>
      <h1>Practical exams and capstones</h1>
      <div className="card small">Every functional lab also has its own <b>Exam mode</b>. A practical exam combines several randomized lab scenarios into one timed sitting. Each section is a normal exam-mode attempt (no pause, no hints, graded on submit), so it also counts towards that lab's history. Scores show practical performance in this simulator only – they do not predict a certification result.</div>
      {EXAMS.filter((e) => e.status === 'functional').map((def) => {
        const sessions = data.exams.filter((e) => e.examId === def.id).sort((a, b) => b.startedAt - a.startedAt);
        const cur = sessions.find((e) => e.status === 'in-progress');
        const past = sessions.filter((e) => e.status !== 'in-progress');
        const best = past.reduce((m, e) => Math.max(m, e.score ?? 0), 0);
        return (
          <div key={def.id} className="card col" style={{ gap: 10 }}>
            <div className="row" style={{ justifyContent: 'space-between' }}>
              <div><span className="badge b-ok">{def.id}</span> <b>{def.title}</b></div>
              <span className="small muted">Pass: {def.passPct}% overall and ≥ {def.minSectionPct}% in every section · {past.length} sitting(s){past.length ? ` · best ${best}%` : ''}</span>
            </div>
            <div className="small">{def.blurb}</div>
            <div className="small muted">Areas: {def.sections.map((x) => `${x.area}${x.weight ? ` [${x.weight}%]` : ''} (${x.pool.join(' / ')})`).join(' · ')}</div>
            {!cur && (
              <div><button className="btn primary" onClick={async () => { if (await ask(`Start ${def.id}? The overall timer starts now and keeps running even if you close the app. Each section also has its own exam timer once opened.`)) startExam(def.id); }}>Start a new sitting</button></div>
            )}
            {cur && (() => {
              const r = examResults(data, cur, now);
              return (
                <div className="col" style={{ gap: 6 }}>
                  <div className="row" style={{ justifyContent: 'space-between' }}><b>Sitting in progress</b><span className="mono">Time left {fmtLeft(cur.deadline - now)}</span></div>
                  {r.sections.map((sec, i) => (
                    <div key={i} className="row small" style={{ borderBottom: '1px solid var(--border)', padding: '6px 0', justifyContent: 'space-between' }}>
                      <span><b>{i + 1}. {sec.area}</b> – {sec.labId} {sec.title}</span>
                      <span className="row" style={{ gap: 8 }}>
                        <span className="muted">{sec.state === 'done' ? `${sec.score}%` : sec.state}</span>
                        {sec.state !== 'done' && <button className="btn sm primary" onClick={() => { const id = openSection(cur.id, i); navigate(`lab/${id}/work`); }}>{sec.state === 'in progress' ? 'Resume' : 'Open section'}</button>}
                      </span>
                    </div>
                  ))}
                  <div><button className="btn sm danger" onClick={async () => { if (await ask('Abandon this sitting? Unfinished sections score 0.')) abandonExam(cur.id); }}>Abandon sitting</button></div>
                </div>
              );
            })()}
            {past.slice(0, 5).map((e) => {
              const r = examResults(data, e, e.endedAt ?? now);
              return (
                <details key={e.id} className="small">
                  <summary>{fmtDate(e.startedAt)} – <b style={{ color: e.passed ? 'var(--ok)' : 'var(--bad)' }}>{e.score ?? 0}% {e.passed ? 'PASS' : 'NOT PASSED'}</b> ({e.status})</summary>
                  <div className="col" style={{ gap: 4, marginTop: 6 }}>
                    {r.sections.map((sec, i) => <div key={i} className="row"><span style={{ width: 170 }}>{sec.area}</span><span className="grow">{sec.labId} {sec.title}</span><span className="mono">{sec.score}%</span></div>)}
                    {r.reviewObjectives.length > 0 && <div>Objectives to review: {r.reviewObjectives.map((ob) => <span key={ob.cert + ob.id} className="badge" title={ob.title} style={{ marginRight: 4 }}>{def.cert ? '' : ob.cert + ' '}{ob.id}</span>)}</div>}
                    {r.recommend.length > 0 && <div>Recommended practice: {r.recommend.map((id) => <a key={id} href={`#lab-${id}`} style={{ marginRight: 8 }}>{id}</a>)}</div>}
                  </div>
                </details>
              );
            })}
          </div>
        );
      })}
      {EXAMS.filter((e) => e.status === 'planned').map((e) => <Planned key={e.id} phase={e.phase} title={`${e.id} ${e.title}`}>Multi-section practical exam with randomized scenarios, objective-based scoring and unlimited retakes, built from that phase's labs.</Planned>)}
    </div>
  );
}

export function CyberSandbox() {
  return (
    <div className="col" style={{ gap: 12, maxWidth: 900 }}>
      <h1>Cybersecurity labs</h1>
      <section className="card col">
        <h2>SOC investigations</h2>
        <div className="row" style={{ flexWrap: 'wrap' }}>
          {CATALOG.filter((lab) => lab.module === 'SOC' && lab.status === 'functional').map((lab) =>
            <a key={lab.id} href={`#lab-${lab.id}`} className="badge" title={lab.title}>{lab.id}</a>)}
        </div>
      </section>
      <section className="card col">
        <h2>Security fundamentals and hardening</h2>
        <div className="row" style={{ flexWrap: 'wrap' }}>
          {CATALOG.filter((lab) => lab.module === 'SEC' && lab.status === 'functional').map((lab) =>
            <a key={lab.id} href={`#lab-${lab.id}`} className="badge" title={lab.title}>{lab.id}</a>)}
        </div>
      </section>
      <a href="#sandbox">Open Network Sandbox</a>
    </div>
  );
}

export { isIndependent, minutesInRange };
