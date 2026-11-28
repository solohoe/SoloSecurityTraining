import { useEffect, useState } from 'react';
import { CATALOG, CERTS, MODULES, FUNCTIONAL_IDS, labById } from '../../labs';
import { activityByDay, isIndependent, labRows, minutesInRange, nextRecommendedLab, personalRecords, startOfMonth, startOfWeek, streaks, DAY, type LabRow } from '../../core/progress';
import { useData } from '../../store/store';
import { Bar, BarChart, fmtDate, fmtMin, LineChart, MasteryBar, navigate } from '../components/common';
import type { AppData, Attempt } from '../../core/model';
import { studyResume } from '../../core/studyResume';

type Period = 'week' | 'month' | 'year' | 'all';

function periodStart(p: Period, now: number) {
  if (p === 'week') return startOfWeek(now);
  if (p === 'month') return startOfMonth(now);
  if (p === 'year') return new Date(new Date(now).getFullYear(), 0, 1).getTime();
  return 0;
}

export function summarize(data: AppData, now: number) {
  const rows = labRows(data, now);
  const ended = data.attempts.filter((a) => a.status !== 'in-progress' && a.status !== 'abandoned');
  const successes = data.attempts.filter((a) => a.status === 'success');
  const byDay = activityByDay(data);
  const completed = rows.filter((r) => ['completed', 'independent', 'mastered'].includes(r.status));
  const moduleMastery = MODULES.map((m) => {
    const mr = rows.filter((r) => CATALOG.find((l) => l.id === r.id)!.module === m.id);
    const pct = mr.reduce((s, r) => s + r.level, 0) / (mr.length * 5) * 100;
    const done = mr.filter((r) => ['completed', 'independent', 'mastered'].includes(r.status)).length;
    return { ...m, pct, done, total: mr.length, attempted: mr.some((r) => r.attempts.length) };
  });
  return {
    rows,
    ended,
    successes,
    byDay,
    completed,
    mastered: rows.filter((r) => r.status === 'mastered'),
    inProgress: rows.filter((r) => r.status === 'in-progress' || r.attempts.some((a) => a.status === 'in-progress')),
    review: rows.filter((r) => r.reviewDue),
    totalMin: Object.values(byDay).reduce((s, v) => s + v, 0),
    weekMin: minutesInRange(byDay, startOfWeek(now), now + DAY),
    monthMin: minutesInRange(byDay, startOfMonth(now), now + DAY),
    streak: streaks(byDay, now),
    accuracy: ended.length ? ended.reduce((s, a) => s + (a.score ?? 0), 0) / ended.length : null,
    indepRate: successes.length ? successes.filter(isIndependent).length / successes.length : null,
    avgHints: ended.length ? ended.reduce((s, a) => s + a.hintLevel, 0) / ended.length : null,
    moduleMastery,
  };
}

function ContinueStudying({ data }: { data: AppData }) {
  const [now, setNow] = useState(Date.now);
  useEffect(() => {
    const timer = window.setInterval(() => setNow(Date.now()), 15_000);
    return () => window.clearInterval(timer);
  }, []);
  const resume = studyResume(data, now);
  const name = CERTS.find(({ id }) => id === resume.cert)?.name;
  const reviewName = CERTS.find(({ id }) => id === resume.review?.cert)?.name;
  return (
    <section className="card col study-resume" aria-labelledby="continue-studying-title">
      <h2 id="continue-studying-title">Continue studying</h2>
      <div className="study-resume-items">
        <div>
          <h3>Pick up where you left off</h3>
          <p>{resume.topic ? `${name} · ${resume.topic.title}` : 'Choose a study sheet to save your place.'}</p>
          <a className="btn primary" href={resume.href}>{resume.topic ? 'Resume study sheet' : 'Open Study Guide'}</a>
        </div>
        <div>
          <h3>Review</h3>
          <p>{resume.review ? `${resume.dueCount} due across your certifications` : 'No study sheet reviews due.'}</p>
          {resume.review && <a className="btn" href={`#study/${resume.review.cert}/review`}>Review {reviewName} ({resume.review.count})</a>}
        </div>
        <div>
          <h3>Suggested next activity</h3>
          <p>{resume.topic ? 'Try questions related to your last study sheet.' : 'Start with how a packet moves through the network.'}</p>
          <a className="btn" href={resume.practice}>{resume.topic ? 'Try related questions' : 'Read the first Network+ sheet'}</a>
        </div>
      </div>
    </section>
  );
}

export function Dashboard() {
  const data = useData();
  const now = Date.now();
  const [period, setPeriod] = useState<Period>('week');
  const s = summarize(data, now);
  const next = nextRecommendedLab(data, s.rows);
  const pStart = periodStart(period, now);
  const periodMin = minutesInRange(s.byDay, pStart, now + DAY);
  const periodDone = s.successes.filter((a) => a.startedAt >= pStart).length;
  const recent = [...s.successes].sort((a, b) => (b.endedAt ?? 0) - (a.endedAt ?? 0)).slice(0, 5);
  const prs = s.rows.flatMap((r) => personalRecords(r.attempts).filter((g) => g.independent).map((g) => ({ lab: r.id, g }))).slice(0, 5);
  const attempted = s.moduleMastery.filter((m) => m.attempted).sort((a, b) => b.pct - a.pct);
  const certCov = CERTS.map((c) => {
    const mapped = CATALOG.filter((l) => l.certs.includes(c.id));
    const done = mapped.filter((l) => s.completed.some((r) => r.id === l.id)).length;
    return { c, mapped: mapped.length, done };
  });
  const stat = (k: string, v: string | number, sub?: string) => (
    <div className="card stat"><div className="k">{k}</div><div className="v">{v}</div>{sub && <div className="tiny muted">{sub}</div>}</div>
  );
  const fresh = data.attempts.length === 0;

  return (
    <div className="col" style={{ gap: 14 }}>
      <div className="row"><h1 className="grow">Dashboard</h1>
        <div className="row small">{(['week', 'month', 'year', 'all'] as Period[]).map((p) => <button key={p} className={`btn sm ${period === p ? 'primary' : ''}`} onClick={() => setPeriod(p)}>{p === 'all' ? 'All time' : `This ${p}`}</button>)}</div>
      </div>
      <ContinueStudying data={data} />
      {fresh && <div className="card small">Your progress starts at zero – nothing here is pre-filled. Start with <a href={`#lab-${next}`}>{next}</a>, or open the <a href="#checklist">Master Lab Checklist</a>.</div>}
      <div className="grid g4">
        {stat('Total labs', CATALOG.length, `${FUNCTIONAL_IDS.length} functional · ${CATALOG.length - FUNCTIONAL_IDS.length} planned`)}
        {stat('Completed', s.completed.length, `${((s.completed.length / CATALOG.length) * 100).toFixed(1)}% of curriculum`)}
        {stat('Mastered', s.mastered.length)}
        {stat('In progress', s.inProgress.length)}
        {stat('Awaiting review', s.review.length)}
        {stat('Training hours', (s.totalMin / 60).toFixed(1), `week ${(s.weekMin / 60).toFixed(1)}h · month ${(s.monthMin / 60).toFixed(1)}h`)}
        {stat('Streak', `${s.streak.current}d`, `longest ${s.streak.longest}d`)}
        {stat('Avg accuracy', s.accuracy === null ? '—' : `${Math.round(s.accuracy)}%`, 'finished attempts')}
        {stat('Independent rate', s.indepRate === null ? '—' : `${Math.round(s.indepRate * 100)}%`, 'of successes')}
        {stat('Avg hint level', s.avgHints === null ? '—' : s.avgHints.toFixed(1))}
        {stat(`Hours (${period === 'all' ? 'all time' : 'this ' + period})`, (periodMin / 60).toFixed(1))}
        {stat(`Labs passed (${period === 'all' ? 'all time' : 'this ' + period})`, periodDone)}
      </div>
      <div className="grid g2">
        <div className="card col">
          <h2>Recommended next</h2>
          {next ? (
            <div className="row"><div className="grow"><b className="mono">{next}</b> {labById(next)?.title}<div className="tiny muted">Prerequisites satisfied or planned.</div></div><button className="btn primary" onClick={() => navigate(`lab/${next}`)}>Open</button></div>
          ) : <div className="small muted">All functional labs completed – review queue and randomized challenges keep skills fresh.</div>}
          {s.review.length > 0 && <div className="small">📅 {s.review.length} lab(s) due for review – <a href="#review">open review queue</a></div>}
          <div className="small"><a href="#daily">Today's training plan →</a></div>
        </div>
        <div className="card">
          <h2>Module mastery</h2>
          {s.moduleMastery.map((m) => (
            <div key={m.id} style={{ marginBottom: 6 }}>
              <div className="row small"><span className="grow">{m.name}</span><span className="muted tiny">{m.done}/{m.total} done · {Math.round(m.pct)}%</span></div>
              <Bar pct={m.pct} />
            </div>
          ))}
        </div>
      </div>
      <div className="grid g2">
        <div className="card">
          <h2>Daily training minutes (last 30 days)</h2>
          <BarChart unit=" min" data={Array.from({ length: 30 }, (_, i) => { const t = now - (29 - i) * DAY; const k = new Date(t); const key = `${k.getFullYear()}-${String(k.getMonth() + 1).padStart(2, '0')}-${String(k.getDate()).padStart(2, '0')}`; return { label: String(k.getDate()), value: s.byDay[key] ?? 0 }; })} />
        </div>
        <div className="card">
          <h2>Score per finished attempt</h2>
          <LineChart yLabel="score" series={[{ name: 'score', color: 'var(--accent)', values: s.ended.sort((a, b) => a.startedAt - b.startedAt).map((a) => a.score ?? 0) }]} />
        </div>
      </div>
      <div className="grid g3">
        <div className="card">
          <h2>Strongest / weakest skills</h2>
          {!attempted.length ? <div className="small muted">Appears once you've attempted labs.</div> : (
            <>
              <div className="small">💪 {attempted[0].name} ({Math.round(attempted[0].pct)}%)</div>
              {attempted.length > 1 && <div className="small">🎯 {attempted[attempted.length - 1].name} ({Math.round(attempted[attempted.length - 1].pct)}%)</div>}
              <WeakLabs rows={s.rows} />
            </>
          )}
        </div>
        <div className="card">
          <h2>Personal records (independent)</h2>
          {!prs.length && <div className="small muted">No independent successes yet.</div>}
          {prs.map(({ lab, g }) => <div key={lab + g.key} className="small"><b className="mono">{lab}</b> fastest {fmtMin(g.fastest.activeMs)} <span className="muted tiny">({g.label})</span></div>)}
        </div>
        <div className="card">
          <h2>Recent achievements</h2>
          {!recent.length && <div className="small muted">None yet.</div>}
          {recent.map((a) => <div key={a.id} className="small">✅ <b className="mono">{a.labId}</b> {a.mode} · {a.score} · {fmtDate(a.endedAt)}</div>)}
        </div>
      </div>
      <div className="card">
        <h2>Certification objective coverage (lab mapping)</h2>
        <div className="grid g3">
          {certCov.map(({ c, mapped, done }) => (
            <div key={c.id}>
              <div className="row small"><span className="grow">{c.name}</span><span className="muted tiny">{done}/{mapped} labs</span></div>
              <Bar pct={(done / Math.max(1, mapped)) * 100} color="var(--info)" />
            </div>
          ))}
        </div>
        <div className="tiny muted" style={{ marginTop: 6 }}>Coverage counts completed mapped labs. It is not a prediction of passing any exam.</div>
      </div>
    </div>
  );
}

function WeakLabs({ rows }: { rows: LabRow[] }) {
  const weak = rows.filter((r) => r.attempts.some((a) => a.status === 'failed' || a.status === 'expired') || (r.attempts.length && r.level < 3)).slice(0, 4);
  if (!weak.length) return null;
  return <div className="tiny muted" style={{ marginTop: 6 }}>Needs work: {weak.map((w) => <a key={w.id} href={`#lab-${w.id}`} style={{ marginRight: 6 }}>{w.id}</a>)}</div>;
}

// ------------------------------------------------------------------------------------------

export function Analytics() {
  const data = useData();
  const now = Date.now();
  const s = summarize(data, now);
  const fin = [...s.ended].sort((a, b) => a.startedAt - b.startedAt);
  const weeks = Array.from({ length: 12 }, (_, i) => {
    const st = startOfWeek(now) - (11 - i) * 7 * DAY;
    return { label: new Date(st).toLocaleDateString(undefined, { month: 'numeric', day: 'numeric' }), value: minutesInRange(s.byDay, st, st + 7 * DAY) / 60 };
  });
  const months = Array.from({ length: 12 }, (_, i) => {
    const d = new Date(now);
    const st = new Date(d.getFullYear(), d.getMonth() - (11 - i), 1).getTime();
    const en = new Date(d.getFullYear(), d.getMonth() - (11 - i) + 1, 1).getTime();
    return { label: new Date(st).toLocaleDateString(undefined, { month: 'short' }), value: minutesInRange(s.byDay, st, en) / 60 };
  });
  const firstSuccess = new Map<string, number>();
  for (const a of s.successes.sort((x, y) => (x.endedAt ?? 0) - (y.endedAt ?? 0))) if (!firstSuccess.has(a.labId)) firstSuccess.set(a.labId, a.endedAt!);
  const cum = weeks.map((w, i) => ({ label: w.label, value: [...firstSuccess.values()].filter((t) => t < startOfWeek(now) - (11 - i) * 7 * DAY + 7 * DAY).length }));
  const successRateWeekly = weeks.map((w, i) => {
    const st = startOfWeek(now) - (11 - i) * 7 * DAY;
    const inW = fin.filter((a) => a.startedAt >= st && a.startedAt < st + 7 * DAY);
    return inW.length ? Math.round((inW.filter((a) => a.status === 'success').length / inW.length) * 100) : null;
  });
  const byModule = MODULES.map((m) => {
    const at = fin.filter((a) => a.labId.startsWith(m.id));
    return { label: m.id, value: at.length ? at.reduce((x, a) => x + (a.score ?? 0), 0) / at.length : 0 };
  });
  const byDiff = ['Beginner', 'Intermediate', 'Advanced', 'Expert'].flatMap((d) => [d, `${d} (challenge)`]).map((d) => {
    const at = fin.filter((a) => a.difficulty === d);
    return { label: d.replace(' (challenge)', '*').replace('Intermediate', 'Interm.'), value: at.length ? at.reduce((x, a) => x + (a.score ?? 0), 0) / at.length : 0 };
  });
  // knowledge retention: success rate of attempts made after a ≥1 day gap since the previous success on that lab
  const retention = fin.filter((a) => s.successes.some((p) => p.labId === a.labId && p.endedAt! < a.startedAt - DAY));
  const labsWithIndep = [...new Set(s.successes.map((a) => a.labId))];

  return (
    <div className="col" style={{ gap: 14 }}>
      <h1>Performance analytics</h1>
      <div className="small muted">All charts are computed from your recorded attempts. Equivalent-attempt comparisons (same lab version, mode, timer and assistance) are on each lab's page.</div>
      <div className="grid g2">
        <div className="card"><h2>Completion time per lab (independent successes, minutes)</h2>
          <LineChart yLabel="min" series={labsWithIndep.slice(0, 6).map((id, i) => ({ name: id, color: ['var(--accent)', 'var(--accent2)', 'var(--warn)', 'var(--info)', 'var(--bad)', 'var(--muted)'][i], values: s.successes.filter((a) => a.labId === id && isIndependent(a)).sort((x, y) => x.startedAt - y.startedAt).map((a) => +(a.activeMs / 60000).toFixed(1)) }))} />
          <div className="tiny muted">{labsWithIndep.slice(0, 6).join(' · ')}</div>
        </div>
        <div className="card"><h2>Accuracy (score) over attempts</h2><LineChart yLabel="score" series={[{ name: 'score', color: 'var(--accent)', values: fin.map((a) => a.score ?? 0) }]} /></div>
        <div className="card"><h2>Hint level over attempts</h2><LineChart yLabel="hint lvl" series={[{ name: 'hints', color: 'var(--warn)', values: fin.map((a) => a.hintLevel) }]} /></div>
        <div className="card"><h2>Weekly success rate (%)</h2><LineChart yLabel="%" xLabels={weeks.map((w) => w.label)} series={[{ name: 'success %', color: 'var(--accent2)', values: successRateWeekly }]} /></div>
        <div className="card"><h2>Weekly training hours</h2><BarChart unit="h" data={weeks} /></div>
        <div className="card"><h2>Monthly training hours</h2><BarChart unit="h" data={months} color="var(--info)" /></div>
        <div className="card"><h2>Labs completed over time (cumulative)</h2><BarChart data={cum} color="var(--accent)" /></div>
        <div className="card"><h2>Average score by module</h2><BarChart data={byModule} unit="%" /></div>
        <div className="card"><h2>Average score by difficulty (* = challenge/exam)</h2><BarChart data={byDiff} unit="%" color="var(--warn)" /></div>
        <div className="card"><h2>Knowledge retention</h2>
          <div className="stat"><div className="v">{retention.length ? `${Math.round((retention.filter((a) => a.status === 'success').length / retention.length) * 100)}%` : '—'}</div><div className="k">success rate on attempts made ≥ 1 day after a previous success ({retention.length} attempts)</div></div>
        </div>
      </div>
    </div>
  );
}

export type { Attempt };
