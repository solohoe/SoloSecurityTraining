import { useEffect, useRef, useState } from 'react';
import { execute, newSession, promptFor, saveEditor, type CliResult, type CliSession, type EditRequest } from '../../cli';
import { Modal } from './common';
import type { Topology } from '../../engine/types';

interface Line {
  kind: 'in' | 'out' | 'err' | 'sys';
  text: string;
}

interface Props {
  topo: Topology;
  deviceId: string | null;
  onDeviceChange: (id: string) => void;
  consoleDevices?: string[];
  onExec: (res: CliResult, line: string, deviceId: string) => void;
  disabled?: string;
  fullscreen?: boolean;
  onToggleFullscreen?: () => void;
  initialHistory?: { device: string; cmd: string }[];
  workspace?: boolean;
}

const isErr = (s: string) => /^(%|.*command not found|.*not recognized|Error:|RTNETLINK|.*not available|.*Operation not permitted|.*Permission denied|.*No such file or directory|[A-Z][a-z]+-[A-Za-z]+ : |.*is not recognized|Access is denied)/m.test(s) || s.includes("Invalid input detected");

export function Terminal({ topo, deviceId, onDeviceChange, consoleDevices, onExec, disabled, fullscreen, onToggleFullscreen, initialHistory, workspace }: Props) {
  const [sessions, setSessions] = useState<Record<string, CliSession>>({});
  const [buffers, setBuffers] = useState<Record<string, Line[]>>({});
  const [input, setInput] = useState('');
  const [histIdx, setHistIdx] = useState<number | null>(null);
  const [history, setHistory] = useState<string[]>(() => (initialHistory ?? []).map((h) => h.cmd));
  const [editor, setEditor] = useState<{ edit: EditRequest; text: string; msg?: string; dev: string } | null>(null);
  const bodyRef = useRef<HTMLDivElement>(null);
  const inputRef = useRef<HTMLInputElement>(null);
  const allowed = topo.devices.filter((d) => !consoleDevices || consoleDevices.includes(d.id));
  const dev = deviceId ? topo.devices.find((d) => d.id === deviceId) : undefined;
  const session = dev ? sessions[dev.id] ?? newSession(topo, dev.id) : undefined;

  useEffect(() => {
    bodyRef.current?.scrollTo(0, bodyRef.current.scrollHeight);
  }, [buffers, deviceId]);

  const lines = dev ? buffers[dev.id] ?? [{ kind: 'sys' as const, text: `Connected to ${dev.hostname} (simulated ${dev.kind}${dev.os ? ', ' + dev.os : ''}). Type "help" for supported commands.` }] : [];

  const run = () => {
    if (!dev || !session || disabled) return;
    const line = input;
    setInput('');
    setHistIdx(null);
    const res = execute(topo, session, line);
    const prompt = promptFor(topo, session);
    setSessions((s) => ({ ...s, [dev.id]: res.session }));
    setBuffers((b) => {
      const prev = b[dev.id] ?? lines;
      if (res.clear) return { ...b, [dev.id]: [] };
      const next: Line[] = [...prev, { kind: 'in', text: `${prompt} ${line}` }];
      if (res.output) next.push({ kind: isErr(res.output) ? 'err' : 'out', text: res.output });
      return { ...b, [dev.id]: next.slice(-600) };
    });
    if (line.trim()) setHistory((h) => [...h, line].slice(-200));
    onExec(res, line, dev.id);
    if (res.edit) setEditor({ edit: res.edit, text: res.edit.content, dev: dev.id });
  };

  const saveEdit = () => {
    if (!editor) return;
    const sess = sessions[editor.dev] ?? newSession(topo, editor.dev);
    const r = saveEditor(topo, sess, editor.edit, editor.text);
    setBuffers((b) => ({ ...b, [editor.dev]: [...(b[editor.dev] ?? []), { kind: (r.keepOpen ? 'err' : 'out') as Line['kind'], text: r.output }].slice(-600) }));
    onExec(r, `(editor) save ${editor.edit.path}`, editor.dev);
    if (r.keepOpen) setEditor({ ...editor, msg: r.output });
    else setEditor(null);
  };

  const stepHistory = (previous: boolean) => {
    if (previous) {
      const i = histIdx === null ? history.length - 1 : Math.max(0, histIdx - 1);
      if (history[i] !== undefined) {
        setHistIdx(i);
        setInput(history[i]);
      }
    } else {
      if (histIdx === null) return;
      const i = histIdx + 1;
      if (i >= history.length) {
        setHistIdx(null);
        setInput('');
      } else {
        setHistIdx(i);
        setInput(history[i]);
      }
    }
  };
  const insert = (symbol: string) => {
    const field = inputRef.current;
    if (!field) return;
    const start = field.selectionStart ?? input.length;
    const end = field.selectionEnd ?? start;
    setInput(input.slice(0, start) + symbol + input.slice(end));
    requestAnimationFrame(() => field.setSelectionRange(start + symbol.length, start + symbol.length));
  };
  const onKey = (e: React.KeyboardEvent) => {
    if (e.nativeEvent.isComposing) return;
    if (e.key === 'Enter') run();
    else if (e.key === 'ArrowUp' || e.key === 'ArrowDown') {
      e.preventDefault();
      stepHistory(e.key === 'ArrowUp');
    } else if (e.key === 'l' && e.ctrlKey) {
      e.preventDefault();
      if (dev) setBuffers((b) => ({ ...b, [dev.id]: [] }));
    }
  };

  return (
    <div className={`term ${workspace ? 'workspace-terminal' : ''} ${fullscreen ? 'fullscreen' : ''}`} style={{ height: '100%' }} onClick={(event) => {
      if ((!workspace || window.matchMedia('(min-width: 1101px) and (pointer: fine)').matches)
        && !(event.target as HTMLElement).closest('button,select,input,textarea')) inputRef.current?.focus();
    }}>
      <div className="term-head">
        <b className="small" style={{ color: '#c9d4e1' }}>Terminal</b>
        <span className="sim-label" title="Commands run against the browser simulation, not a real system">Simulated – not a real system</span>
        <select value={deviceId ?? ''} onChange={(e) => onDeviceChange(e.target.value)} aria-label="Console device">
          {!deviceId && <option value="">Choose device…</option>}
          {allowed.map((d) => <option key={d.id} value={d.id}>{d.hostname} ({d.kind})</option>)}
        </select>
        <span className="grow" />
        {onToggleFullscreen && <button className="btn sm" onClick={(e) => { e.stopPropagation(); onToggleFullscreen(); }}>{fullscreen ? 'Exit full screen' : '⛶'}</button>}
      </div>
      <div className="term-body" ref={bodyRef}>
        {!dev && <div className="muted">Select a device to open its console.</div>}
        {lines.map((l, i) => (
          <div key={i} className={l.kind === 'in' ? 'p' : l.kind === 'err' ? 'err' : l.kind === 'sys' ? 'muted' : ''}>{l.text}</div>
        ))}
        {dev && !disabled && (
          <div className="term-in">
            <span className="p">{session && promptFor(topo, session)}</span>
            <input ref={inputRef} value={input} onChange={(e) => setInput(e.target.value)} onKeyDown={onKey} autoCapitalize="off" autoCorrect="off" spellCheck={false} autoComplete="off" aria-label="Command input" />
            {workspace && <button className="btn primary terminal-touch" onPointerDown={(e) => e.preventDefault()} onClick={run}>Run</button>}
          </div>
        )}
        {disabled && <div className="muted">{disabled}</div>}
      </div>
      {workspace && dev && !disabled && <div className="terminal-shortcuts terminal-touch" aria-label="Command shortcuts">
        <button className="btn" aria-label="Previous command" onPointerDown={(e) => e.preventDefault()} onClick={() => stepHistory(true)}>↑</button>
        <button className="btn" aria-label="Next command" onPointerDown={(e) => e.preventDefault()} onClick={() => stepHistory(false)}>↓</button>
        {['/', '-', '|'].map((symbol) => <button key={symbol} className="btn" onPointerDown={(e) => e.preventDefault()} onClick={() => insert(symbol)}>{symbol}</button>)}
      </div>}
      {editor && (
        <Modal title={`${editor.edit.kind === 'sudoers' ? 'visudo' : editor.edit.kind === 'crontab' ? 'crontab -e' : 'nano'} – ${editor.edit.path}`} wide onClose={() => setEditor(null)}>
          <div className="tiny muted" style={{ marginBottom: 6 }}>Simulated editor. {editor.edit.kind === 'sudoers' ? 'The file is syntax-checked before it is saved.' : editor.edit.kind === 'crontab' ? 'Each line: minute hour day-of-month month day-of-week command.' : `Saved as ${editor.edit.asRoot ? 'root' : 'your user'} – permissions apply.`}</div>
          <textarea className="mono" style={{ width: '100%', minHeight: 320, fontSize: 13 }} value={editor.text} spellCheck={false} autoCapitalize="off" autoCorrect="off" onChange={(e) => setEditor({ ...editor, text: e.target.value })} onKeyDown={(e) => { if ((e.ctrlKey || e.metaKey) && (e.key === 's' || e.key === 'o')) { e.preventDefault(); saveEdit(); } }} />
          {editor.msg && <div className="small" style={{ color: 'var(--bad)', whiteSpace: 'pre-wrap', marginTop: 6 }}>{editor.msg}</div>}
          <div className="row" style={{ justifyContent: 'flex-end', marginTop: 8, gap: 8 }}>
            <button className="btn" onClick={() => setEditor(null)}>Cancel (discard)</button>
            <button className="btn primary" onClick={saveEdit}>Save (Ctrl+S)</button>
          </div>
        </Modal>
      )}
    </div>
  );
}
