// In-page replacements for window.confirm / prompt / alert, which sandboxed frames (and some
// embedded browsers) silently refuse. Promise-based so call sites stay simple.
import { useState } from 'react';
import { Modal } from './common';

type Req =
  | { kind: 'confirm'; title: string; message: string; ok: string; danger?: boolean; resolve: (v: boolean) => void }
  | { kind: 'prompt'; title: string; message: string; value: string; resolve: (v: string | null) => void }
  | { kind: 'alert'; title: string; message: string; resolve: (v: void) => void };

let push: ((r: Req) => void) | null = null;

export function ask(message: string, opts: { title?: string; ok?: string; danger?: boolean } = {}): Promise<boolean> {
  return new Promise((resolve) => (push ? push({ kind: 'confirm', title: opts.title ?? 'Confirm', message, ok: opts.ok ?? 'Continue', danger: opts.danger, resolve }) : resolve(false)));
}
export function askText(message: string, value = '', title = 'Enter a value'): Promise<string | null> {
  return new Promise((resolve) => (push ? push({ kind: 'prompt', title, message, value, resolve }) : resolve(null)));
}
export function tell(message: string, title = 'Notice'): Promise<void> {
  return new Promise((resolve) => (push ? push({ kind: 'alert', title, message, resolve }) : resolve()));
}

export function DialogHost() {
  const [q, setQ] = useState<Req[]>([]);
  const [text, setText] = useState('');
  push = (r) => {
    if (r.kind === 'prompt') setText(r.value);
    setQ((x) => [...x, r]);
  };
  const cur = q[0];
  if (!cur) return null;
  const done = (v: unknown) => {
    (cur.resolve as (x: unknown) => void)(v);
    setQ((x) => x.slice(1));
  };
  const cancel = () => done(cur.kind === 'confirm' ? false : cur.kind === 'prompt' ? null : undefined);
  return (
    <Modal title={cur.title} onClose={cancel}>
      <div className="small md">{cur.message}</div>
      {cur.kind === 'prompt' && <input autoFocus value={text} onChange={(e) => setText(e.target.value)} onKeyDown={(e) => e.key === 'Enter' && done(text)} style={{ width: '100%', marginTop: 10 }} />}
      <div className="row" style={{ justifyContent: 'flex-end', marginTop: 14 }}>
        {cur.kind !== 'alert' && <button className="btn" onClick={cancel}>Cancel</button>}
        <button autoFocus={cur.kind !== 'prompt'} className={`btn ${cur.kind === 'confirm' && cur.danger ? 'danger' : 'primary'}`} onClick={() => done(cur.kind === 'confirm' ? true : cur.kind === 'prompt' ? text : undefined)}>
          {cur.kind === 'confirm' ? cur.ok : 'OK'}
        </button>
      </div>
    </Modal>
  );
}
