import { useEffect, useState, type ReactNode } from 'react';
import { STATUS_LABEL, type CompletionStatus, MASTERY_LABELS } from '../../core/progress';

/** Routes use plain hyphenated hashes (#lab-NET-001-work) so they survive embedding. */
export function navigate(path: string) {
  location.hash = '#' + path.replace(/\//g, '-');
}

export function StatusBadge({ status, review, self }: { status: CompletionStatus; review?: boolean; self?: boolean }) {
  return (
    <span className="row" style={{ gap: 4, flexWrap: 'nowrap' }}>
      <span className={`badge b-${status}`}>{STATUS_LABEL[status]}</span>
      {review && <span className="badge b-review">Review recommended</span>}
      {self && <span className="badge b-self" title="Self-reported external completion – not automatically verified">Self-reported</span>}
    </span>
  );
}

export function MasteryBar({ level }: { level: number }) {
  return (
    <span className="row" style={{ gap: 6, flexWrap: 'nowrap' }} title={`Mastery level ${level}: ${MASTERY_LABELS[level]}`}>
      <span className="mbar">
        {[1, 2, 3, 4, 5].map((i) => (
          <span key={i} className={i <= level ? 'on' : ''} />
        ))}
      </span>
      <span className="tiny muted">L{level}</span>
    </span>
  );
}

export function Bar({ pct, color }: { pct: number; color?: string }) {
  return (
    <div className="bar">
      <div style={{ width: `${Math.max(0, Math.min(100, pct))}%`, background: color }} />
    </div>
  );
}

export function Modal({ title, children, onClose, wide }: { title: string; children: ReactNode; onClose: () => void; wide?: boolean }) {
  useEffect(() => {
    const k = (e: KeyboardEvent) => e.key === 'Escape' && onClose();
    window.addEventListener('keydown', k);
    return () => window.removeEventListener('keydown', k);
  }, [onClose]);
  return (
    <div className="modal-bg" onMouseDown={(e) => e.target === e.currentTarget && onClose()}>
      <div className="modal" style={wide ? { width: 'min(900px, 100%)' } : undefined} role="dialog" aria-label={title}>
        <div className="row" style={{ marginBottom: 10 }}>
          <h2 style={{ margin: 0 }} className="grow">{title}</h2>
          <button className="btn sm ghost" onClick={onClose} aria-label="Close">✕</button>
        </div>
        {children}
      </div>
    </div>
  );
}

/** Explicit confirmation with typed phrase for destructive actions. */
export function ConfirmDanger({ title, message, phrase, onConfirm, onClose }: { title: string; message: string; phrase: string; onConfirm: () => void; onClose: () => void }) {
  const [v, setV] = useState('');
  return (
    <Modal title={title} onClose={onClose}>
      <p>{message}</p>
      <p className="small muted">Type <b className="mono">{phrase}</b> to confirm.</p>
      <input value={v} onChange={(e) => setV(e.target.value)} style={{ width: '100%' }} autoFocus />
      <div className="row" style={{ marginTop: 12, justifyContent: 'flex-end' }}>
        <button className="btn" onClick={onClose}>Cancel</button>
        <button className="btn danger" disabled={v !== phrase} onClick={() => { onConfirm(); onClose(); }}>Delete</button>
      </div>
    </Modal>
  );
}

let toastSet: ((s: string | null) => void) | null = null;
export function toast(msg: string) {
  toastSet?.(msg);
}
export function ToastHost() {
  const [m, setM] = useState<string | null>(null);
  toastSet = setM;
  useEffect(() => {
    if (!m) return;
    const t = setTimeout(() => setM(null), 4000);
    return () => clearTimeout(t);
  }, [m]);
  return m ? <div className="toast" role="status">{m}</div> : null;
}

export function Planned({ phase, title, children }: { phase: number; title: string; children?: ReactNode }) {
  return (
    <div className="planned-banner">
      <div className="row" style={{ marginBottom: 6 }}>
        <span className="badge b-planned">Planned · Phase {phase}</span>
        <b style={{ color: 'var(--text)' }}>{title}</b>
      </div>
      <div className="small">{children ?? 'This section is not implemented yet. It is listed so the roadmap is visible; nothing here pretends to work.'}</div>
    </div>
  );
}

export function fmtDate(t?: number) {
  if (!t) return '—';
  return new Date(t).toLocaleDateString(undefined, { year: 'numeric', month: 'short', day: 'numeric' });
}
export function fmtDateTime(t?: number) {
  if (!t) return '—';
  return new Date(t).toLocaleString(undefined, { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' });
}
export function fmtMin(ms?: number) {
  if (ms === undefined) return '—';
  const m = ms / 60000;
  return m < 1 ? `${Math.round(ms / 1000)}s` : m < 60 ? `${m.toFixed(1)}m` : `${(m / 60).toFixed(1)}h`;
}

// ---------- minimal SVG charts (no external dependency) ----------

export function LineChart({ series, height = 160, yLabel, xLabels }: { series: { name: string; color: string; values: (number | null)[] }[]; height?: number; yLabel?: string; xLabels?: string[] }) {
  const w = 560;
  const pad = { l: 38, r: 10, t: 10, b: 22 };
  const n = Math.max(1, ...series.map((s) => s.values.length));
  const all = series.flatMap((s) => s.values.filter((v): v is number => v !== null));
  if (!all.length) return <div className="muted small" style={{ padding: 20, textAlign: 'center' }}>No data yet – complete attempts to see this chart.</div>;
  const max = Math.max(...all, 1) * 1.1;
  const x = (i: number) => pad.l + (n === 1 ? (w - pad.l - pad.r) / 2 : (i / (n - 1)) * (w - pad.l - pad.r));
  const y = (v: number) => pad.t + (1 - v / max) * (height - pad.t - pad.b);
  return (
    <svg className="chart" viewBox={`0 0 ${w} ${height}`} width="100%" role="img" aria-label={yLabel}>
      {[0, 0.5, 1].map((f) => (
        <g key={f}>
          <line x1={pad.l} x2={w - pad.r} y1={y(max * f)} y2={y(max * f)} stroke="var(--border)" />
          <text x={pad.l - 4} y={y(max * f) + 3} textAnchor="end">{(max * f).toFixed(max < 10 ? 1 : 0)}</text>
        </g>
      ))}
      {xLabels && xLabels.map((l, i) => (i % Math.ceil(n / 8) === 0 ? <text key={i} x={x(i)} y={height - 6} textAnchor="middle">{l}</text> : null))}
      {series.map((s) => {
        const pts = s.values.map((v, i) => (v === null ? null : [x(i), y(v)] as const)).filter(Boolean) as [number, number][];
        return (
          <g key={s.name}>
            <polyline points={pts.map((p) => p.join(',')).join(' ')} fill="none" stroke={s.color} strokeWidth={2} />
            {pts.map((p, i) => <circle key={i} cx={p[0]} cy={p[1]} r={3} fill={s.color}><title>{`${s.name}: ${s.values.filter((v) => v !== null)[i]}`}</title></circle>)}
          </g>
        );
      })}
      {yLabel && <text x={4} y={10}>{yLabel}</text>}
    </svg>
  );
}

export function BarChart({ data, height = 150, color = 'var(--accent2)', unit = '' }: { data: { label: string; value: number }[]; height?: number; color?: string; unit?: string }) {
  const w = 560;
  const pad = { l: 34, r: 6, t: 8, b: 22 };
  const max = Math.max(1, ...data.map((d) => d.value)) * 1.1;
  const bw = (w - pad.l - pad.r) / Math.max(1, data.length);
  if (!data.some((d) => d.value > 0)) return <div className="muted small" style={{ padding: 20, textAlign: 'center' }}>No data yet.</div>;
  return (
    <svg className="chart" viewBox={`0 0 ${w} ${height}`} width="100%">
      <line x1={pad.l} x2={w - pad.r} y1={height - pad.b} y2={height - pad.b} stroke="var(--border)" />
      <text x={pad.l - 4} y={pad.t + 8} textAnchor="end">{max.toFixed(max < 10 ? 1 : 0)}</text>
      {data.map((d, i) => {
        const h = (d.value / max) * (height - pad.t - pad.b);
        return (
          <g key={i}>
            <rect x={pad.l + i * bw + bw * 0.15} y={height - pad.b - h} width={bw * 0.7} height={h} fill={color} rx={2}><title>{`${d.label}: ${d.value.toFixed(1)}${unit}`}</title></rect>
            {(data.length <= 14 || i % Math.ceil(data.length / 12) === 0) && <text x={pad.l + i * bw + bw / 2} y={height - 6} textAnchor="middle">{d.label}</text>}
          </g>
        );
      })}
    </svg>
  );
}
