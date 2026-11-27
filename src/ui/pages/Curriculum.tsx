import { useMemo, useState } from 'react';
import { CATALOG, CERTS, ENV_LABEL, MODULES, ROADMAP } from '../../labs';
import { labRows, MASTERY_LABELS, STATUS_LABEL, type CompletionStatus } from '../../core/progress';
import { useData } from '../../store/store';
import { Bar, fmtDate, fmtMin, MasteryBar, navigate, StatusBadge } from '../components/common';

function useFilters() {
  const [q, setQ] = useState('');
  const [mod, setMod] = useState('');
  const [diff, setDiff] = useState('');
  const [cert, setCert] = useState('');
  const [status, setStatus] = useState('');
  const [mast, setMast] = useState('');
  const [impl, setImpl] = useState('');
  return { q, setQ, mod, setMod, diff, setDiff, cert, setCert, status, setStatus, mast, setMast, impl, setImpl };
}

function Filters({ f, extended }: { f: ReturnType<typeof useFilters>; extended?: boolean }) {
  return (
    <div className="row">
      <input placeholder="Search labs, IDs, objectives…" value={f.q} onChange={(e) => f.setQ(e.target.value)} style={{ minWidth: 220 }} className="grow" />
      <select value={f.mod} onChange={(e) => f.setMod(e.target.value)}><option value="">All modules</option>{MODULES.map((m) => <option key={m.id} value={m.id}>{m.id} – {m.name}</option>)}</select>
      <select value={f.diff} onChange={(e) => f.setDiff(e.target.value)}><option value="">All difficulties</option>{['Beginner', 'Intermediate', 'Advanced', 'Expert'].map((d) => <option key={d}>{d}</option>)}</select>
      <select value={f.cert} onChange={(e) => f.setCert(e.target.value)}><option value="">All certifications</option>{CERTS.map((c) => <option key={c.id} value={c.id}>{c.name}</option>)}</select>
      <select value={f.impl} onChange={(e) => f.setImpl(e.target.value)}><option value="">Functional + planned</option><option value="functional">Functional only</option><option value="planned">Planned only</option></select>
      {extended && (
        <>
          <select value={f.status} onChange={(e) => f.setStatus(e.target.value)}><option value="">Any completion</option>{Object.entries(STATUS_LABEL).map(([k, v]) => <option key={k} value={k}>{v}</option>)}<option value="review">Review recommended</option><option value="self">Self-reported</option></select>
          <select value={f.mast} onChange={(e) => f.setMast(e.target.value)}><option value="">Any mastery</option>{MASTERY_LABELS.map((m, i) => <option key={i} value={i}>L{i} {m}</option>)}</select>
        </>
      )}
    </div>
  );
}

export function Checklist() {
  const data = useData();
  const now = Date.now();
  const rows = useMemo(() => labRows(data, now), [data]);
  const f = useFilters();
  const list = rows.filter((r) => {
    const l = CATALOG.find((x) => x.id === r.id)!;
    if (f.q && !`${l.id} ${l.title} ${l.objectives.join(' ')}`.toLowerCase().includes(f.q.toLowerCase())) return false;
    if (f.mod && l.module !== f.mod) return false;
    if (f.diff && l.difficulty !== f.diff) return false;
    if (f.cert && !l.certs.includes(f.cert as any)) return false;
    if (f.impl && l.status !== f.impl) return false;
    if (f.status === 'review' && !r.reviewDue) return false;
    if (f.status === 'self' && !r.selfReported) return false;
    if (f.status && !['review', 'self'].includes(f.status) && r.status !== f.status) return false;
    if (f.mast !== '' && r.level !== Number(f.mast)) return false;
    return true;
  });
  const done = (ids: string[]) => rows.filter((r) => ids.includes(r.id) && ['completed', 'independent', 'mastered'].includes(r.status)).length;
  const allDone = done(CATALOG.map((l) => l.id));

  return (
    <div className="col" style={{ gap: 12 }}>
      <div className="row"><h1 className="grow">Master lab checklist</h1><span className="small muted">Labs are checked off only when automated validation passes – never for opening a lab.</span></div>
      <div className="card">
        <div className="row small"><b className="grow">Entire curriculum</b><span>{allDone}/{CATALOG.length} ({((allDone / CATALOG.length) * 100).toFixed(1)}%)</span></div>
        <Bar pct={(allDone / CATALOG.length) * 100} />
        <div className="grid g3" style={{ marginTop: 10 }}>
          {MODULES.map((m) => {
            const ids = CATALOG.filter((l) => l.module === m.id).map((l) => l.id);
            const d = done(ids);
            return (
              <div key={m.id} style={{ cursor: 'pointer' }} onClick={() => f.setMod(f.mod === m.id ? '' : m.id)}>
                <div className="row tiny"><span className="grow">{m.id} · {m.name}</span><span>{d}/{ids.length}</span></div>
                <Bar pct={(d / ids.length) * 100} />
              </div>
            );
          })}
        </div>
      </div>
      <Filters f={f} extended />
      <div className="row tiny muted">
        Legend: {(['not-started', 'in-progress', 'completed', 'independent', 'mastered'] as CompletionStatus[]).map((s) => <span key={s} className={`badge b-${s}`}>{STATUS_LABEL[s]}</span>)}<span className="badge b-review">Review recommended</span><span className="badge b-self">Self-reported</span><span className="badge b-planned">Planned</span>
      </div>
      <div className="tablewrap">
        <table className="t">
          <thead><tr><th>✓</th><th>ID</th><th>Lab</th><th>Difficulty</th><th>Status</th><th>Mastery</th><th>Est.</th><th>Attempts</th><th>Successful</th><th>Best</th><th>Fastest</th><th>Avg time</th><th>Last practiced</th><th>Next review</th></tr></thead>
          <tbody>
            {list.map((r) => {
              const l = CATALOG.find((x) => x.id === r.id)!;
              const checked = ['completed', 'independent', 'mastered'].includes(r.status);
              return (
                <tr key={r.id} style={{ cursor: 'pointer', opacity: l.status === 'planned' ? 0.72 : 1 }} onClick={() => navigate(`lab/${r.id}`)}>
                  <td>{checked ? '☑' : r.selfReported ? <span title="self-reported">◩</span> : '☐'}</td>
                  <td className="mono">{r.id}</td>
                  <td>{l.title} {l.status === 'planned' && <span className="badge b-planned">planned</span>}</td>
                  <td>{l.difficulty}</td>
                  <td><StatusBadge status={r.status} review={r.reviewDue} self={r.selfReported} /></td>
                  <td><MasteryBar level={r.level} /></td>
                  <td>{l.durationMin}m</td>
                  <td>{r.attempts.length}</td>
                  <td>{r.successful}</td>
                  <td>{r.best ?? '—'}</td>
                  <td>{fmtMin(r.fastestMs)}</td>
                  <td>{fmtMin(r.avgMs)}</td>
                  <td>{fmtDate(r.last)}</td>
                  <td>{fmtDate(r.dueAt)}</td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
      <div className="small muted">{list.length} labs shown.</div>
    </div>
  );
}

export function Library() {
  const data = useData();
  const rows = useMemo(() => labRows(data, Date.now()), [data]);
  const f = useFilters();
  const list = CATALOG.filter((l) => {
    if (f.q && !`${l.id} ${l.title} ${l.objectives.join(' ')}`.toLowerCase().includes(f.q.toLowerCase())) return false;
    if (f.mod && l.module !== f.mod) return false;
    if (f.diff && l.difficulty !== f.diff) return false;
    if (f.cert && !l.certs.includes(f.cert as any)) return false;
    if (f.impl && l.status !== f.impl) return false;
    return true;
  });
  return (
    <div className="col" style={{ gap: 12 }}>
      <h1>Lab library</h1>
      <Filters f={f} />
      <div className="grid g3">
        {list.map((l) => {
          const r = rows.find((x) => x.id === l.id)!;
          return (
            <div key={l.id} className="card col" style={{ cursor: 'pointer', gap: 6, opacity: l.status === 'planned' ? 0.75 : 1 }} onClick={() => navigate(`lab/${l.id}`)}>
              <div className="row"><b className="mono small">{l.id}</b><span className="grow" /><span className={`badge ${l.status === 'functional' ? 'b-functional' : 'b-planned'}`}>{l.status === 'functional' ? 'Functional' : `Planned · P${l.phase}`}</span></div>
              <b>{l.title}</b>
              <div className="tiny muted">{l.difficulty} · {l.durationMin} min · {ENV_LABEL[l.env]}</div>
              <div className="tiny">{l.objectives.join(' · ')}</div>
              <div className="row"><StatusBadge status={r.status} review={r.reviewDue} /><span className="grow" /><MasteryBar level={r.level} /></div>
            </div>
          );
        })}
      </div>
    </div>
  );
}

export function LearningPaths() {
  const data = useData();
  const rows = useMemo(() => labRows(data, Date.now()), [data]);
  return (
    <div className="col" style={{ gap: 12 }}>
      <h1>Learning paths</h1>
      <div className="small muted">Labs are ordered by prerequisites; planned labs are visible so you can see where each path goes.</div>
      <div className="card">
        <h2>Build and study roadmap</h2>
        {ROADMAP.map((r) => {
          const labs = CATALOG.filter((l) => l.phase === r.phase);
          const fn = labs.filter((l) => l.status === 'functional').length;
          return (
            <div key={r.phase} className="row small" style={{ padding: '4px 0', borderBottom: '1px solid var(--border)' }}>
              <b style={{ width: 70 }}>Phase {r.phase}</b>
              <span className="grow">{r.title}{r.links && <span className="row" style={{ flexWrap: 'wrap' }}>{r.links.map((link) => <a key={link.route} href={`#${link.route}`}>{link.label}</a>)}</span>}</span>
              {r.cert && <span className="badge">{r.cert}</span>}
              <span className="tiny muted" style={{ width: 110, textAlign: 'right' }}>{labs.length ? `${fn}/${labs.length} labs built` : 'Features available'}</span>
            </div>
          );
        })}
      </div>
      {MODULES.map((m) => {
        const labs = CATALOG.filter((l) => l.module === m.id);
        const done = labs.filter((l) => ['completed', 'independent', 'mastered'].includes(rows.find((r) => r.id === l.id)!.status)).length;
        return (
          <details key={m.id} className="card" open={m.id === 'NET'}>
            <summary className="row" style={{ cursor: 'pointer' }}>
              <b className="grow">{m.id} · {m.name}</b>
              <span className="small muted">{done}/{labs.length} · {labs.every((l) => l.status === 'functional') ? 'all labs functional' : labs.some((l) => l.status === 'functional') ? `${labs.filter((l) => l.status === 'functional').length} functional` : `planned · Phase ${m.phase}`}</span>
            </summary>
            <div style={{ marginTop: 10 }}>
              {labs.map((l) => {
                const r = rows.find((x) => x.id === l.id)!;
                const prereqDone = l.prereqs.every((p) => ['completed', 'independent', 'mastered'].includes(rows.find((x) => x.id === p)!.status));
                return (
                  <div key={l.id} className="row small" style={{ padding: '5px 0', borderBottom: '1px solid var(--border)', cursor: 'pointer' }} onClick={() => navigate(`lab/${l.id}`)}>
                    <span className="mono" style={{ width: 70 }}>{l.id}</span>
                    <span className="grow">{l.title}</span>
                    {!prereqDone && l.prereqs.length > 0 && <span className="tiny muted" title="Recommended prerequisites not completed yet">needs {l.prereqs.join(', ')}</span>}
                    {l.status === 'planned' ? <span className="badge b-planned">planned</span> : <StatusBadge status={r.status} review={r.reviewDue} />}
                  </div>
                );
              })}
            </div>
          </details>
        );
      })}
    </div>
  );
}
