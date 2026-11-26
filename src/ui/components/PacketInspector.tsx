import type { CliEvent } from '../../cli/types';
import type { TraceStep } from '../../engine/types';

export function PacketInspector({ event, explain, onClose }: { event: (CliEvent & { from: string }) | null; explain: boolean; onClose: () => void }) {
  if (!event) return null;
  const render = (title: string, steps?: TraceStep[]) =>
    steps && (
      <div style={{ marginTop: 8 }}>
        <b className="small">{title}</b>
        <ol className="small" style={{ margin: '4px 0', paddingLeft: 18 }}>
          {steps.map((s, i) => (
            <li key={i} style={{ color: s.ok ? undefined : 'var(--bad)', marginBottom: 4 }}>
              <b>{s.device}</b> · {s.action}
              {s.srcIp && <span className="mono tiny"> {s.srcIp} → {s.dstIp}</span>}
              {s.srcMac && <div className="mono tiny muted">L2 {s.srcMac} → {s.dstMac} · TTL {s.ttl} · out {s.egress}</div>}
              {(explain || s.ok) && <div className="tiny">{s.detail}</div>}
              {!explain && !s.ok && <div className="tiny">Packet dropped here. (Explanations are hidden in challenge/exam mode.)</div>}
            </li>
          ))}
        </ol>
      </div>
    );
  return (
    <div className="card" style={{ position: 'absolute', left: 8, bottom: 8, width: 'min(460px, calc(100% - 16px))', maxHeight: '60%', overflow: 'auto', zIndex: 4 }}>
      <div className="row">
        <b className="grow">Packet inspector · {event.kind} {event.from} → {event.dst}</b>
        <span className={`badge ${event.ok ? 'b-independent' : 'b-bad'}`}>{event.ok ? 'success' : 'failed'}</span>
        <button className="btn sm ghost" onClick={onClose}>✕</button>
      </div>
      {render('Echo request', event.forward?.steps)}
      {render('Echo reply', event.reply?.steps)}
      {!event.forward && <div className="small" style={{ marginTop: 6 }}>{explain ? event.reason ?? 'See terminal output.' : 'See terminal output.'}</div>}
      {explain && !event.ok && event.reason && <div className="small" style={{ marginTop: 6, color: 'var(--warn)' }}>Why: {event.reason}</div>}
    </div>
  );
}
