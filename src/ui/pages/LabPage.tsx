import { WorkspaceTabs, type WorkspacePanel } from '../components/WorkspaceTabs';
import { objectivesForLab } from '../../data/objectives';
import { useEffect, useMemo, useRef, useState } from 'react';
import { CATALOG, CERTS, ENV_LABEL, FUNCTIONAL, MODULES, labById } from '../../labs';
import type { LearningMode } from '../../labs/types';
import type { Attempt } from '../../core/model';
import * as T from '../../core/timer';
import { isIndependent, labAttempts, mastery, personalRecords, completionStatus, reviewDue, MASTERY_LABELS } from '../../core/progress';
import { abandonAttempt, expireAttempt, inProgressAttempt, progressFor, scenarioFor, setLabProgress, startAttempt, updateAttempt, useData, validateAttempt, getData } from '../../store/store';
import type { ValidationReport } from '../../core/validation';
import { Topology, type TopoChange } from '../components/Topology';
import { Terminal } from '../components/Terminal';
import { PacketInspector } from '../components/PacketInspector';
import { Bar, fmtDate, fmtDateTime, fmtMin, LineChart, MasteryBar, Modal, navigate, StatusBadge, toast } from '../components/common';
import type { CliEvent } from '../../cli/types';
import type { Topology as Topo } from '../../engine/types';
import { ask } from '../components/dialogs';
import { TutorPanel } from '../components/TutorPanel';

const MODE_INFO: Record<LearningMode, string> = {
  guided: 'Step-by-step walkthrough with explanations of every command.',
  practice: 'Objectives only; progressive hints on request.',
  challenge: 'Realistic scenario, outcome-level objectives, harder variations. Hints cost score.',
  exam: 'Fixed time limit, no pause, no hints or solutions until you submit.',
};

export function LabPage({ labId, work }: { labId: string; work: boolean }) {
  const data = useData();
  const meta = labById(labId);
  if (!meta) return <div className="card">Unknown lab {labId}.</div>;
  const lab = FUNCTIONAL[labId];
  if (lab && work) {
    // the in-progress attempt, or the most recent one (shows its results after it ends)
    const target = inProgressAttempt(data, labId) ?? labAttempts(data, labId).at(-1);
    if (target) return <Workspace key={target.id} attempt={target} />;
  }
  return <LabOverview labId={labId} />;
}

function LabOverview({ labId }: { labId: string }) {
  const data = useData();
  const meta = labById(labId)!;
  const lab = FUNCTIONAL[labId];
  const attempts = labAttempts(data, labId);
  const m = mastery(attempts, data.settings.mastery);
  const status = completionStatus(attempts, m.level);
  const prog = progressFor(data, labId);
  const active = inProgressAttempt(data, labId);
  const [mode, setMode] = useState<LearningMode>('guided');
  const [timerMode, setTimerMode] = useState<T.TimerMode>('stopwatch');
  const [countdown, setCountdown] = useState(meta.durationMin);
  const [detail, setDetail] = useState<Attempt | null>(null);
  const [ext, setExt] = useState({ date: new Date().toISOString().slice(0, 10), note: '' });
  const records = personalRecords(attempts);
  const mod = MODULES.find((x) => x.id === meta.module)!;

  const go = async (opts: { mode?: LearningMode; randomized: boolean; seed?: number; timer?: T.TimerMode }) => {
    if (active && !(await ask('An attempt is in progress. Starting a new one records the current attempt as abandoned (its history is kept). Continue?', { title: 'Attempt in progress' }))) return;
    startAttempt(labId, { mode: opts.mode ?? mode, timerMode: opts.timer ?? timerMode, countdownMin: countdown, randomized: opts.randomized, seed: opts.seed });
    navigate(`lab/${labId}/work`);
  };

  return (
    <div className="col" style={{ gap: 14, maxWidth: 1200 }}>
      <div className="row">
        <button className="btn sm ghost" onClick={() => navigate('library')}>← Lab library</button>
      </div>
      <div className="row" style={{ alignItems: 'flex-start' }}>
        <div className="grow">
          <div className="muted small mono">{meta.id} · {mod.name}</div>
          <h1>{meta.title}</h1>
          <div className="row small" style={{ marginTop: 6 }}>
            <span className={`badge ${lab ? 'b-functional' : 'b-planned'}`}>{lab ? 'Functional' : `Planned · Phase ${meta.phase}`}</span>
            <span className="badge">{meta.difficulty}</span>
            <span className="badge">~{meta.durationMin} min</span>
            <span className="badge">{ENV_LABEL[meta.env]}</span>
            {meta.certs.map((c) => <span key={c} className="badge">{CERTS.find((x) => x.id === c)?.name}</span>)}
          </div>
        </div>
        <div className="col" style={{ alignItems: 'flex-end' }}>
          <StatusBadge status={status} review={reviewDue(prog, Date.now())} self={prog.external.length > 0} />
          <MasteryBar level={m.level} />
          <span className="tiny muted">{MASTERY_LABELS[m.level]}</span>
        </div>
      </div>

      <div className="grid g2">
        <div className="card col">
          <h2>Learning objectives</h2>
          <ul style={{ margin: 0, paddingLeft: 18 }}>{meta.objectives.map((o) => <li key={o}>{o}</li>)}</ul>
          {objectivesForLab(meta.id).length > 0 && <div className="small"><b>Exam objectives:</b> {objectivesForLab(meta.id).map((ob) => <span key={ob.cert + ob.id} className="badge" title={ob.title} style={{ marginRight: 4 }}>{CERTS.find((x) => x.id === ob.cert)?.name.replace(/^(CompTIA|GIAC) /, '')} {ob.id}</span>)}</div>}
          <div className="small"><b>Completion requirement:</b> {meta.completion}</div>
          <div className="small"><b>Prerequisites:</b> {meta.prereqs.length ? meta.prereqs.map((p) => <a key={p} href={`#lab-${p}`} style={{ marginRight: 8 }}>{p}</a>) : 'none'}</div>
          {lab && <details><summary className="small">Concept explanation</summary><div className="md small" style={{ marginTop: 6 }}>{lab.concept}</div></details>}
        </div>

        {lab ? (
          <div className="card col">
            <h2>Start practicing</h2>
            {active && (
              <div className="row" style={{ background: 'var(--panel2)', padding: 8, borderRadius: 6 }}>
                <span className="grow small">Attempt #{active.attemptNo} in progress ({active.mode}, started {fmtDateTime(active.startedAt)})</span>
                <button className="btn primary" onClick={() => navigate(`lab/${labId}/work`)}>Resume</button>
                <button className="btn" onClick={() => go({ mode: active.mode, randomized: false, seed: active.seed, timer: active.timerMode })} title="Start the same scenario again from scratch">Restart</button>
              </div>
            )}
            <div className="grid g2" style={{ gap: 8 }}>
              <label className="f">Learning mode
                <select value={mode} onChange={(e) => setMode(e.target.value as LearningMode)}>
                  <option value="guided">Guided</option><option value="practice">Practice</option><option value="challenge">Challenge</option><option value="exam">Exam</option>
                </select>
              </label>
              <label className="f">Timer
                <select value={mode === 'exam' ? 'exam' : timerMode} disabled={mode === 'exam'} onChange={(e) => setTimerMode(e.target.value as T.TimerMode)}>
                  <option value="untimed">Untimed</option><option value="stopwatch">Stopwatch</option><option value="countdown">Countdown</option>
                  {mode === 'exam' && <option value="exam">Exam (fixed limit)</option>}
                </select>
              </label>
              {timerMode === 'countdown' && mode !== 'exam' && (
                <label className="f">Target minutes<input type="number" min={1} max={240} value={countdown} onChange={(e) => setCountdown(Math.max(1, Number(e.target.value)))} /></label>
              )}
            </div>
            <div className="small muted">{MODE_INFO[mode]}</div>
            <div className="row">
              <button className="btn primary" onClick={() => go({ randomized: false })}>Start (original scenario)</button>
              <button className="btn" onClick={() => go({ randomized: true })}>Generate randomized scenario</button>
            </div>
            <div className="row small">
              <span className="muted">Quick start:</span>
              <button className="btn sm" onClick={() => go({ mode: 'practice', timer: 'stopwatch', randomized: true })}>Timed practice</button>
              <button className="btn sm" onClick={() => go({ mode: 'practice', timer: 'untimed', randomized: true })}>Untimed practice</button>
              <button className="btn sm" onClick={() => go({ mode: 'challenge', timer: 'stopwatch', randomized: true })}>Challenge mode</button>
              <button className="btn sm" onClick={() => go({ mode: 'exam', timer: 'exam', randomized: true })}>Exam</button>
            </div>
            <div className="tiny muted">Labs never lock. Every attempt is kept; starting again never erases records.</div>
          </div>
        ) : (
          <div className="card col">
            <h2>Not implemented yet</h2>
            <div className="small">This lab is part of the curriculum but has no working environment yet (planned for Phase {meta.phase}). It cannot be started, so nothing here can be marked complete automatically.</div>
            {meta.env !== 'browser-sim' && <div className="small muted">Environment type: {ENV_LABEL[meta.env]}. Setup instructions and validation procedures will ship with the lab.</div>}
          </div>
        )}
      </div>

      {lab && (
        <div className="grid g2">
          <div className="card">
            <h2>Mastery requirements</h2>
            {m.requirements.map((r) => (
              <div key={r.label} className="row small" style={{ justifyContent: 'space-between', padding: '3px 0' }}>
                <span>{r.met ? '✅' : '⬜'} {r.label}</span>
                <span className="muted mono">{r.progress}</span>
              </div>
            ))}
            <div className="tiny muted" style={{ marginTop: 6 }}>Configurable in Settings. Speed and attempt count alone never award mastery.</div>
          </div>
          <div className="card">
            <h2>Personal records</h2>
            {!records.length && <div className="small muted">No successful attempts yet.</div>}
            {records.map((r) => (
              <div key={r.key} style={{ marginBottom: 10 }}>
                <div className="small"><b>{r.label}</b> <span className={`badge ${r.independent ? 'b-independent' : 'b-completed'}`}>{r.independent ? 'independent' : 'assisted'}</span></div>
                <div className="tiny mono">first {fmtMin(r.first.activeMs)} · latest {fmtMin(r.latest.activeMs)} · fastest {fmtMin(r.fastest.activeMs)} · avg {fmtMin(r.avgMs)} · {r.attempts.length > 1 ? `${r.improvementPct >= 0 ? '▼' : '▲'} ${Math.abs(r.improvementPct)}% vs first` : 'need 2+ to compare'}</div>
                {r.attempts.length > 1 && <LineChart height={90} series={[{ name: 'minutes', color: 'var(--accent2)', values: r.attempts.map((a) => +(a.activeMs / 60000).toFixed(2)) }]} />}
              </div>
            ))}
            <div className="tiny muted">Only attempts with the same lab version, learning mode, timer mode and assistance level are compared.</div>
          </div>
        </div>
      )}

      {lab && (
        <div className="card">
          <h2>Attempt history ({attempts.length})</h2>
          {attempts.length === 0 ? <div className="small muted">No attempts yet.</div> : (
            <div className="tablewrap" style={{ maxHeight: 360 }}>
              <table className="t">
                <thead><tr><th>#</th><th>Date</th><th>Mode</th><th>Timer</th><th>Scenario</th><th>Status</th><th>Score</th><th>Active</th><th>Hints</th><th>Indep.</th><th /></tr></thead>
                <tbody>
                  {[...attempts].reverse().map((a) => (
                    <tr key={a.id}>
                      <td>{a.attemptNo}</td><td>{fmtDateTime(a.startedAt)}</td><td>{a.mode}</td><td>{a.timerMode}</td>
                      <td className="mono tiny" title={a.summary}>{a.randomized ? 'random' : 'original'} #{a.seed}</td>
                      <td><span className={`badge ${a.status === 'success' ? 'b-independent' : a.status === 'in-progress' ? 'b-in-progress' : 'b-bad'}`}>{a.status}</span></td>
                      <td>{a.score ?? '—'}</td><td>{fmtMin(a.status === 'in-progress' ? T.activeMs(a.timer, Date.now()) : a.activeMs)}</td><td>{a.hintLevel}{a.solutionViewed ? ' +sol' : ''}</td><td>{isIndependent(a) ? '✓' : ''}</td>
                      <td className="row" style={{ flexWrap: 'nowrap' }}>
                        <button className="btn sm" onClick={() => setDetail(a)}>Details</button>
                        <button className="btn sm" title="Repeat this exact scenario" onClick={() => go({ mode: a.mode, timer: a.timerMode, randomized: false, seed: a.seed })}>Repeat</button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}

      <div className="grid g2">
        <div className="card col">
          <h2>Lab notes</h2>
          <textarea rows={5} value={prog.notes} placeholder="Personal notes for this lab (saved automatically)" onChange={(e) => setLabProgress(labId, (p) => ({ ...p, notes: e.target.value }))} />
        </div>
        <div className="card col">
          <h2>External completion (self-reported)</h2>
          <div className="small muted">Did this lab in GNS3, VMware or elsewhere? Record it here. It is shown as self-reported and never counts as automatically verified or toward mastery.</div>
          <div className="row">
            <input type="date" value={ext.date} onChange={(e) => setExt({ ...ext, date: e.target.value })} />
            <input className="grow" placeholder="Where / how (e.g. GNS3 + FRR)" value={ext.note} onChange={(e) => setExt({ ...ext, note: e.target.value })} />
            <button className="btn" onClick={() => { setLabProgress(labId, (p) => ({ ...p, external: [...p.external, { at: Date.now(), ...ext }] })); setExt({ ...ext, note: '' }); toast('Self-reported completion recorded'); }}>Record</button>
          </div>
          {prog.external.map((e) => <div key={e.at} className="small"><span className="badge b-self">self-reported</span> {e.date} – {e.note}</div>)}
        </div>
      </div>
      {detail && <AttemptDetail a={detail} onClose={() => setDetail(null)} />}
    </div>
  );
}

function AttemptDetail({ a, onClose }: { a: Attempt; onClose: () => void }) {
  const sc = useMemo(() => scenarioFor(a), [a]);
  const ended = a.status !== 'in-progress';
  return (
    <Modal title={`${a.labId} attempt #${a.attemptNo}`} onClose={onClose} wide>
      <div className="small mono">{a.status} · {a.mode} · {a.timerMode} · seed {a.seed} ({a.randomized ? 'randomized' : 'original'}) · v{a.labVersion} · score {a.score ?? '—'} · active {fmtMin(a.activeMs)} · elapsed {fmtMin(a.elapsedMs)}</div>
      {a.summary && <div className="small">Scenario: {a.summary}</div>}
      <h3 style={{ marginTop: 12 }}>Validations ({a.validations.length})</h3>
      {a.validations.map((v) => <div key={v.at} className="small mono">{fmtDateTime(v.at)} — {v.passed}/{v.total}{v.failed.length ? ` · failed: ${v.failed.join(', ')}` : ''}</div>)}
      <h3 style={{ marginTop: 12 }}>Commands entered ({a.commands.length})</h3>
      <pre className="card" style={{ maxHeight: 220, overflow: 'auto' }}>{a.commands.map((c) => `[${c.device}] ${c.cmd}`).join('\n') || '—'}</pre>
      <h3 style={{ marginTop: 12 }}>Configuration changes ({a.configChanges.length})</h3>
      <pre className="card" style={{ maxHeight: 160, overflow: 'auto' }}>{a.configChanges.map((c) => `[${c.device}] ${c.what}`).join('\n') || '—'}</pre>
      {a.reflection && <><h3 style={{ marginTop: 12 }}>Your reflection</h3><div className="md small">{a.reflection}</div></>}
      <h3 style={{ marginTop: 12 }}>Reference solution</h3>
      {ended ? <pre className="small">{sc.solution}</pre> : <div className="small muted">Available after the attempt ends.</div>}
    </Modal>
  );
}

// ------------------------------------------------------------------------------------------

function Workspace({ attempt }: { attempt: Attempt }) {
  const data = useData();
  const a = data.attempts.find((x) => x.id === attempt.id) ?? attempt;
  const lab = FUNCTIONAL[a.labId];
  const sc = useMemo(() => lab.generate(a.seed, a.mode), [a.labId, a.seed, a.mode]);
  const ended = a.status !== 'in-progress';
  const exam = a.mode === 'exam';
  const [tab, setTab] = useState<string>(a.mode === 'guided' ? 'guide' : 'tasks');
  const [termDev, setTermDev] = useState<string | null>(() => sc.consoleDevices?.[0] ?? sc.topology.devices.find((d) => d.kind !== 'switch')?.id ?? null);
  const [panel, setPanel] = useState<WorkspacePanel>('tasks');
  const [report, setReport] = useState<ValidationReport | null>(null);
  const [lastEvent, setLastEvent] = useState<(CliEvent & { from: string }) | null>(null);
  const [fs, setFs] = useState<'topo' | 'term' | null>(null);
  const [, tick] = useState(0);
  const [left, setLeft] = useState(380);
  const [top, setTop] = useState(55);
  const rightRef = useRef<HTMLDivElement>(null);

  // timer tick, heartbeat and expiry
  useEffect(() => {
    if (ended) return;
    const iv = setInterval(() => {
      const cur = getData().attempts.find((x) => x.id === a.id);
      if (!cur || cur.status !== 'in-progress') return;
      if (T.isExpired(cur.timer, Date.now())) {
        expireAttempt(a.id);
        toast(cur.mode === 'exam' ? 'Time is up – exam submitted automatically.' : 'Countdown expired – attempt recorded as expired.');
        return;
      }
      tick((x) => x + 1);
    }, 1000);
    const hb = setInterval(() => updateAttempt(a.id, (x) => (x.status === 'in-progress' ? { ...x, timer: T.heartbeat(x.timer, Date.now()) } : x)), 15000);
    return () => {
      clearInterval(iv);
      clearInterval(hb);
    };
  }, [a.id, ended]);

  const now = Date.now();
  const act = ended ? a.activeMs : T.activeMs(a.timer, now);
  const rem = T.remainingMs(a.timer, now);

  const onTopoChange = (t: Topo, change: TopoChange | null) => {
    if (ended) return;
    updateAttempt(a.id, (x) => ({ ...x, topo: t, configChanges: change ? [...x.configChanges, { t: Date.now(), ...change }] : x.configChanges }));
  };

  const onExec = (res: any, line: string, deviceId: string) => {
    const host = a.topo.devices.find((d) => d.id === deviceId)?.hostname ?? deviceId;
    updateAttempt(a.id, (x) => ({
      ...x,
      topo: res.topo,
      commands: line.trim() ? [...x.commands, { t: Date.now(), device: host, cmd: line }] : x.commands,
      configChanges: res.changed ? [...x.configChanges, { t: Date.now(), device: host, what: line }] : x.configChanges,
      events: res.event ? [...x.events, { t: Date.now(), device: deviceId, kind: res.event.kind, dst: res.event.dst, ok: res.event.ok }] : x.events,
    }));
    if (res.event) setLastEvent({ ...res.event, from: host });
  };

  const doValidate = () => {
    const r = validateAttempt(a.id);
    setReport(r);
    setTab('tasks');
    if (r.allPass) toast('All objectives passed – attempt complete!');
  };
  const doSubmit = async () => {
    if (!(await ask('Submit the exam now? Your answers and configuration will be graded and the attempt ends.', { title: 'Submit exam', ok: 'Submit' }))) return;
    setReport(validateAttempt(a.id, true));
    setTab('tasks');
  };
  const doEnd = async () => {
    if (!(await ask('End this attempt? It will be recorded as abandoned (history is kept).', { title: 'End attempt', ok: 'End attempt', danger: true }))) return;
    abandonAttempt(a.id);
  };
  const resetEnv = async () => {
    if (!(await ask('Reset the lab environment to its starting state? Your attempt, timer, hints and history continue.', { title: 'Reset environment', ok: 'Reset' }))) return;
    updateAttempt(a.id, (x) => ({ ...x, topo: lab.generate(x.seed, x.mode).topology, configChanges: [...x.configChanges, { t: Date.now(), device: '*', what: 'environment reset' }] }));
  };
  const revealHint = async (lvl: number) => {
    if (lvl === 5 && !(await ask('Reveal the detailed solution? This attempt will no longer count as independent, and the score is capped at 50.', { title: 'Reveal solution', ok: 'Reveal' }))) return;
    updateAttempt(a.id, (x) => ({ ...x, hintLevel: Math.max(x.hintLevel, lvl), solutionViewed: x.solutionViewed || lvl === 5 }));
  };
  const pauseResume = () => updateAttempt(a.id, (x) => ({ ...x, timer: x.timer.running ? T.pause(x.timer, Date.now()) : T.resume(x.timer, Date.now()) }));

  // resizable panels (pointer events → mouse, touch and Apple Pencil)
  const dragSplit = (kind: 'v' | 'h') => (e: React.PointerEvent) => {
    const el = e.currentTarget as HTMLElement;
    el.setPointerCapture(e.pointerId);
    const move = (ev: PointerEvent) => {
      if (kind === 'v') setLeft(Math.max(260, Math.min(window.innerWidth - 400, ev.clientX - (el.parentElement!.getBoundingClientRect().left))));
      else {
        const r = rightRef.current!.getBoundingClientRect();
        setTop(Math.max(15, Math.min(85, ((ev.clientY - r.top) / r.height) * 100)));
      }
    };
    const up = () => {
      el.removeEventListener('pointermove', move);
      el.removeEventListener('pointerup', up);
    };
    el.addEventListener('pointermove', move);
    el.addEventListener('pointerup', up);
  };

  const tasksView = sc.tasks.map((t) => ({ ...t, shown: (a.mode === 'challenge' || exam) && t.challengeText ? t.challengeText : t.text }));
  const resultFor = (id: string) => report?.results.find((r) => r.id === id) ?? (ended && a.objectivesPassed.includes(id) ? { pass: true, detail: '' } : undefined);
  const tabs: [string, string][] = [['overview', 'Overview'], ['tasks', 'Tasks'], ...(a.mode === 'guided' ? [['guide', 'Guide'] as [string, string]] : []), ...(!exam ? [['hints', 'Hints'] as [string, string]] : []), ['notes', 'Notes'], ...(ended ? [['results', 'Results'] as [string, string]] : [])];

  return (
    <div style={{ display: 'flex', flexDirection: 'column', height: '100%' }}>
      <div className="row" style={{ padding: '6px 12px', borderBottom: '1px solid var(--border)', background: 'var(--bg2)' }}>
        <button className="btn sm ghost" onClick={() => navigate(`lab/${a.labId}`)}>←</button>
        <b className="mono">{a.labId}</b><span className="small">{lab.meta.title}</span>
        <span className="badge">{a.mode}</span>
        <span className="badge" title={a.summary}>{a.randomized ? 'randomized' : 'original'} #{a.seed}</span>
        {getData().exams.some((e) => e.sections.some((x) => x.attemptId === a.id)) && <button className="btn sm" onClick={() => navigate('exams')} title="This attempt is a section of a practical exam">⏱ Exam sitting</button>}
        <span className="grow" />
        {a.timerMode !== 'untimed' || ended ? (
          <span className={`timer ${rem !== undefined && rem < 60000 ? 'bad' : rem !== undefined && rem < 300000 ? 'warn' : ''}`} title="Active practice time">
            {rem !== undefined && !ended ? `⏳ ${T.fmt(rem)}` : `⏱ ${T.fmt(act)}`}
          </span>
        ) : <span className="small muted" title="Time is still recorded for your statistics">Untimed</span>}
        {!ended && T.canPause(a.timer) && <button className="btn sm" onClick={pauseResume}>{a.timer.running ? 'Pause' : 'Resume'}</button>}
        {!ended && <button className="btn sm" onClick={resetEnv} title="Reset lab environment only">Reset env</button>}
        {!ended && (exam ? <button className="btn sm primary" onClick={doSubmit}>Submit exam</button> : <button className="btn sm primary" onClick={doValidate}>Validate</button>)}
        {!ended && <button className="btn sm danger" onClick={doEnd}>End</button>}
        {ended && <span className={`badge ${a.status === 'success' ? 'b-independent' : 'b-bad'}`}>{a.status} · {a.score ?? 0}</span>}
      </div>
      {!ended && !a.timer.running && T.canPause(a.timer) && (
        <div className="small" style={{ padding: '4px 12px', background: 'var(--panel2)', color: 'var(--warn)' }}>
          Timer paused{a.timer.autoPaused ? ' automatically while the app was in the background' : ''}. <button className="btn sm" onClick={pauseResume}>Resume</button>
        </div>
      )}
      <WorkspaceTabs active={panel} onChange={setPanel} />
      <div className="ws touch-workspace" data-panel={fs === 'topo' ? 'topology' : fs === 'term' ? 'terminal' : panel}
        style={{ ['--left' as any]: `${left}px`, flex: 1, minHeight: 0 }}>
        <div className="ws-left">
          <div className="tabs">{tabs.map(([k, l]) => <button key={k} className={tab === k ? 'on' : ''} onClick={() => setTab(k)}>{l}</button>)}</div>
          {tab === 'overview' && (
            <div className="pane">
              <h3>Scenario</h3>
              <div className="md small">{sc.brief}</div>
              {a.mode !== 'exam' && <><h3>Concept</h3><div className="md small">{lab.concept}</div></>}
              <h3>Learning objectives</h3>
              <ul className="small" style={{ margin: 0, paddingLeft: 18 }}>{lab.meta.objectives.map((o) => <li key={o}>{o}</li>)}</ul>
            </div>
          )}
          {tab === 'tasks' && (
            <div className="pane">
              <div className="md small">{sc.brief}</div>
              {tasksView.map((t) => {
                const r = resultFor(t.id);
                return (
                  <div key={t.id} className={`task ${r ? (r.pass ? 'pass' : 'fail') : ''}`}>
                    <div className="st">{r ? (r.pass ? '✓' : '✕') : ''}</div>
                    <div className="small">
                      {t.shown}
                      {r && r.detail && (!exam || ended) && <div className="tiny" style={{ color: r.pass ? 'var(--accent)' : 'var(--bad)' }}>{r.detail}</div>}
                    </div>
                  </div>
                );
              })}
              {sc.answers.length > 0 && (
                <div className="col">
                  <b className="small">Your answers</b>
                  {sc.answers.map((f) => (
                    <label key={f.id} className="f">{f.label}
                      {f.options ? (
                        <select disabled={ended} value={a.answers[f.id] ?? ''} onChange={(e) => updateAttempt(a.id, (x) => ({ ...x, answers: { ...x.answers, [f.id]: e.target.value } }))}>
                          <option value="">— select —</option>
                          {f.options.map((o) => <option key={o}>{o}</option>)}
                        </select>
                      ) : (
                        <input disabled={ended} placeholder={f.placeholder} value={a.answers[f.id] ?? ''} onChange={(e) => updateAttempt(a.id, (x) => ({ ...x, answers: { ...x.answers, [f.id]: e.target.value } }))} />
                      )}
                    </label>
                  ))}
                </div>
              )}
              {!ended && <div className="row">{exam ? <button className="btn primary" onClick={doSubmit}>Submit exam</button> : <button className="btn primary" onClick={doValidate}>Validate</button>}<span className="tiny muted">Validation checks the live state, not the commands you typed.</span></div>}
              {report && !report.allPass && !exam && <div className="small muted">{report.passed}/{report.total} objectives passing. Keep going – failed checks during practice are not mistakes.</div>}
            </div>
          )}
          {tab === 'guide' && (
            <div className="pane">
              {sc.guided.map((s, i) => (
                <div key={i} className="step">
                  <b className="small">{i + 1}. {s.title}</b>
                  <div className="small md">{s.body}</div>
                  {s.cmd && (
                    <div className="cmd">
                      {s.device && <span className="muted">[{s.device}]</span>} <span className="grow">{s.cmd}</span>
                      {!ended && s.device && <button className="btn sm" onClick={() => { const d = a.topo.devices.find((x) => x.hostname === s.device); if (d) setTermDev(d.id); navigator.clipboard?.writeText(s.cmd!).catch(() => {}); toast(`Copied – paste into ${s.device}'s console`); }}>Copy</button>}
                    </div>
                  )}
                  {s.expect && <div className="tiny muted">Expected: {s.expect}</div>}
                </div>
              ))}
            </div>
          )}
          {tab === 'hints' && (
            <div className="pane">
              <div className="small muted">Progressive hints. Each level is recorded. Levels 1–2 keep the attempt independent; 3–4 reduce the score; 5 shows the solution.</div>
              {['Conceptual hint', 'Diagnostic hint', 'Area to investigate', 'Suggested command', 'Detailed solution'].map((label, i) => {
                const lvl = i + 1;
                const shown = a.hintLevel >= lvl || ended;
                return (
                  <div key={lvl} className="card" style={{ padding: 10 }}>
                    <div className="row"><b className="small grow">{lvl}. {label}</b>{!shown && <button className="btn sm" disabled={a.hintLevel < lvl - 1} onClick={() => revealHint(lvl)}>Reveal</button>}</div>
                    {shown && <div className="small md" style={{ marginTop: 6 }}>{sc.hints[i]}</div>}
                  </div>
                );
              })}
              {ended ? <div className="tiny muted">Debrief with the AI tutor in the Results tab.</div> : <TutorPanel attempt={a} scenario={sc} />}
            </div>
          )}
          {tab === 'notes' && (
            <div className="pane">
              <b className="small">Reflection for this attempt</b>
              <div className="tiny muted">Explain what you checked and why. A written explanation is part of the mastery requirement.</div>
              <textarea rows={8} value={a.reflection} onChange={(e) => updateAttempt(a.id, (x) => ({ ...x, reflection: e.target.value }))} />
              <b className="small">Lab notes (shared across attempts)</b>
              <textarea rows={6} value={progressFor(data, a.labId).notes} onChange={(e) => setLabProgress(a.labId, (p) => ({ ...p, notes: e.target.value }))} />
            </div>
          )}
          {tab === 'results' && ended && (
            <div className="col" style={{ gap: 10 }}>
              <Results a={a} />
              <div className="pane"><TutorPanel attempt={a} scenario={sc} /></div>
            </div>
          )}
        </div>
        <div className="split-v" onPointerDown={dragSplit('v')} role="separator" aria-label="Resize panels" />
        <div className="ws-right" ref={rightRef} style={{ ['--top' as any]: `${top}%` }}>
          <div className="workspace-topology" style={{ position: 'relative', minHeight: 0 }}>
            <Topology
              topo={a.topo}
              onChange={onTopoChange}
              hideDetails={sc.hideDetails}
              consoleDevices={sc.consoleDevices}
              onOpenConsole={(id) => { setTermDev(id); setPanel('terminal'); if (window.matchMedia('(max-width: 1100px)').matches) setFs(null); }}
              highlight={lastEvent?.forward ? { path: [...lastEvent.forward.path, ...(lastEvent.reply?.path ?? [])], failAt: lastEvent.ok ? undefined : (lastEvent.reply && !lastEvent.reply.ok ? lastEvent.reply.lastDeviceId : lastEvent.forward.lastDeviceId), ok: lastEvent.ok } : null}
              fullscreen={fs === 'topo'}
              onToggleFullscreen={() => setFs(fs === 'topo' ? null : 'topo')}
            />
            <PacketInspector event={lastEvent} explain={a.mode === 'guided' || a.mode === 'practice' || ended} onClose={() => setLastEvent(null)} />
          </div>
          <div className="split-h" onPointerDown={dragSplit('h')} role="separator" aria-label="Resize terminal" />
          <Terminal
            topo={a.topo}
            workspace
            deviceId={termDev}
            onDeviceChange={setTermDev}
            consoleDevices={sc.consoleDevices}
            onExec={onExec}
            disabled={ended ? 'Attempt ended – environment is read-only. Start a new attempt to practice again.' : undefined}
            fullscreen={fs === 'term'}
            onToggleFullscreen={() => setFs(fs === 'term' ? null : 'term')}
          />
        </div>
      </div>
    </div>
  );
}

function Results({ a }: { a: Attempt }) {
  const data = useData();
  const lab = FUNCTIONAL[a.labId];
  const sc = useMemo(() => scenarioFor(a), [a.id]);
  const all = labAttempts(data, a.labId);
  const rec = personalRecords(all).find((r) => r.attempts.some((x) => x.id === a.id));
  const m = mastery(all, data.settings.mastery);
  const lastVal = a.validations.at(-1);
  const go = (randomized: boolean) => {
    startAttempt(a.labId, { mode: a.mode, timerMode: a.timerMode, randomized, seed: randomized ? undefined : a.seed });
  };
  return (
    <div className="pane">
      <div className="card">
        <div className="row"><h2 className="grow" style={{ margin: 0 }}>{a.status === 'success' ? 'Objectives complete' : a.status === 'expired' ? 'Time expired' : a.status === 'abandoned' ? 'Attempt ended' : 'Not all objectives passed'}</h2><span className="timer">{a.score ?? 0}/100</span></div>
        <div className="small mono" style={{ marginTop: 6 }}>active {fmtMin(a.activeMs)} · elapsed {fmtMin(a.elapsedMs)} · objectives {lastVal ? `${lastVal.passed}/${lastVal.total}` : '—'} · hints L{a.hintLevel}{a.solutionViewed ? ' (solution viewed)' : ''} · {isIndependent(a) ? 'independent' : 'assisted'}</div>
        {rec && rec.attempts.length > 1 && <div className="small" style={{ marginTop: 6 }}>Compared with your first equivalent success ({fmtMin(rec.first.activeMs)}): {rec.improvementPct >= 0 ? `${rec.improvementPct}% faster` : `${-rec.improvementPct}% slower`}. Fastest: {fmtMin(rec.fastest.activeMs)}.</div>}
        <div className="small" style={{ marginTop: 6 }}>Mastery now: <MasteryBar level={m.level} /> {MASTERY_LABELS[m.level]}</div>
        <div className="row" style={{ marginTop: 10 }}>
          <button className="btn primary" onClick={() => go(true)}>New randomized scenario</button>
          <button className="btn" onClick={() => go(false)}>Repeat this scenario</button>
        </div>
      </div>
      <h3>Solution explanation</h3>
      <pre className="small card">{sc.solution}</pre>
      <h3>Key takeaways</h3>
      <ul className="small" style={{ margin: 0, paddingLeft: 18 }}>{lab.takeaways.map((t) => <li key={t}>{t}</li>)}</ul>
      <h3>Related labs</h3>
      <div className="row">{lab.related.map((r) => <a key={r} className="badge" href={`#lab-${r}`}>{r} {CATALOG.find((x) => x.id === r)?.title}</a>)}</div>
      <div className="tiny muted">Write a reflection in the Notes tab – explaining your decisions counts toward mastery.</div>
    </div>
  );
}

export { Bar };
