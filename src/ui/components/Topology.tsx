import { useRef, useState } from 'react';
import { cloneTopo, connect, createDevice, disconnect, getDevice, ifaceStatus, linkFor, operUp, shortIfName } from '../../engine/network';
import { isValidIp, maskToPrefix, prefixToMask } from '../../engine/ip';
import { createRng, randomSeed } from '../../engine/rng';
import type { Device, DeviceKind, Topology as Topo } from '../../engine/types';
import { channels, stpBlocked, vlansInUse } from '../../engine/l2';
import { addrs6 } from '../../engine/ipv6';
import { Modal } from './common';

export interface TopoChange {
  device: string;
  what: string;
}

interface Props {
  topo: Topo;
  onChange: (t: Topo, change: TopoChange | null) => void;
  sandbox?: boolean;
  hideDetails?: boolean;
  consoleDevices?: string[];
  onOpenConsole?: (deviceId: string) => void;
  highlight?: { path: string[]; failAt?: string; ok: boolean } | null;
  fullscreen?: boolean;
  onToggleFullscreen?: () => void;
}

const W = 900;
const H = 470;

function Icon({ kind, sel }: { kind: DeviceKind; sel: boolean }) {
  const stroke = sel ? 'var(--accent2)' : 'var(--muted)';
  const fill = 'var(--panel2)';
  switch (kind) {
    case 'router':
      return (
        <g>
          <circle r={22} fill={fill} stroke={stroke} strokeWidth={2} />
          <path d="M-10 -4 L10 -4 M5 -9 L10 -4 L5 1 M10 4 L-10 4 M-5 -1 L-10 4 L-5 9" stroke="var(--accent2)" strokeWidth={2} fill="none" />
        </g>
      );
    case 'switch':
      return (
        <g>
          <rect x={-30} y={-14} width={60} height={28} rx={5} fill={fill} stroke={stroke} strokeWidth={2} />
          <path d="M-18 -4 H18 M13 -8 L18 -4 L13 0 M18 5 H-18 M-13 1 L-18 5 L-13 9" stroke="var(--accent)" strokeWidth={1.8} fill="none" />
        </g>
      );
    case 'server':
      return (
        <g>
          <rect x={-15} y={-22} width={30} height={44} rx={4} fill={fill} stroke={stroke} strokeWidth={2} />
          {[-12, -2, 8].map((y) => <line key={y} x1={-9} x2={9} y1={y} y2={y} stroke="var(--muted)" strokeWidth={2} />)}
        </g>
      );
    default:
      return (
        <g>
          <rect x={-20} y={-17} width={40} height={27} rx={3} fill={fill} stroke={stroke} strokeWidth={2} />
          <rect x={-8} y={12} width={16} height={4} fill="var(--muted)" />
        </g>
      );
  }
}

export function Topology({ topo, onChange, sandbox, hideDetails, consoleDevices, onOpenConsole, highlight, fullscreen, onToggleFullscreen }: Props) {
  const svgRef = useRef<SVGSVGElement>(null);
  const drag = useRef<{ id: string; dx: number; dy: number; x: number; y: number; moved: boolean } | null>(null);
  const suppressClick = useRef(false);
  const [sel, setSel] = useState<string | null>(null);
  const [cabling, setCabling] = useState<{ a?: string; b?: string } | null>(null);
  const [connectFrom, setConnectFrom] = useState<string | null>(null);
  const [adding, setAdding] = useState(false);
  const [zoom, setZoom] = useState(1);
  const [zoomCenter, setZoomCenter] = useState({ x: W / 2, y: H / 2 });
  const [dragTopo, setDragTopo] = useState<Topo | null>(null);
  const view = dragTopo ?? topo;
  const selectDevice = (id: string) => {
    if (connectFrom !== null) {
      if (!connectFrom) setConnectFrom(id);
      else if (connectFrom !== id) {
        setCabling({ a: connectFrom, b: id });
        setConnectFrom(null);
      }
      return;
    }
    setSel((s) => s === id ? null : id);
  };

  const toSvg = (e: React.PointerEvent) => {
    const svg = svgRef.current!;
    const pt = svg.createSVGPoint();
    pt.x = e.clientX;
    pt.y = e.clientY;
    const p = pt.matrixTransform(svg.getScreenCTM()!.inverse());
    return { x: p.x, y: p.y };
  };

  const onDown = (e: React.PointerEvent, d: Device) => {
    e.stopPropagation();
    (e.target as Element).setPointerCapture?.(e.pointerId);
    const p = toSvg(e);
    suppressClick.current = false;
    drag.current = { id: d.id, dx: p.x - d.x, dy: p.y - d.y, x: e.clientX, y: e.clientY, moved: false };
  };
  const onMove = (e: React.PointerEvent) => {
    if (!drag.current) return;
    const start = drag.current;
    if (!start.moved && Math.hypot(e.clientX - start.x, e.clientY - start.y) < 4) return;
    start.moved = true;
    const p = toSvg(e);
    const t = cloneTopo(view);
    const d = t.devices.find((x) => x.id === drag.current!.id)!;
    const nx = Math.max(40, Math.min(W - 40, p.x - drag.current.dx));
    const ny = Math.max(40, Math.min(H - 40, p.y - drag.current.dy));
    d.x = nx;
    d.y = ny;
    setDragTopo(t);
  };
  const onUp = () => {
    if (!drag.current) return;
    const { moved } = drag.current;
    drag.current = null;
    suppressClick.current = moved;
    if (moved && dragTopo) onChange(dragTopo, null);
    setDragTopo(null);
  };

  const pathSet = new Set(highlight?.path ?? []);
  const selDev = sel ? view.devices.find((d) => d.id === sel) : undefined;
  const viewW = W / zoom;
  const viewH = H / zoom;
  const zoomBy = (amount: number) => {
    if (selDev) setZoomCenter({ x: selDev.x, y: selDev.y });
    else if (zoom === 1) setZoomCenter({ x: W / 2, y: H / 2 });
    setZoom(Math.max(1, Math.min(2.5, zoom + amount)));
  };

  const addDevice = (kind: DeviceKind) => {
    const t = cloneTopo(topo);
    const rng = createRng(randomSeed());
    const prefix = { pc: 'PC', server: 'SRV', router: 'R', switch: 'SW' }[kind];
    let n = 1;
    while (t.devices.some((d) => d.hostname === `${prefix}${n}`)) n++;
    const d = createDevice(kind, `${prefix}${n}`, 120 + ((t.devices.length * 97) % 660), 100 + ((t.devices.length * 151) % 280), rng, `${kind}-${Date.now().toString(36)}`, kind === 'pc' && n % 2 === 0 ? 'windows' : 'linux');
    t.devices.push(d);
    onChange(t, { device: d.hostname, what: `added ${kind}` });
    setAdding(false);
  };

  return (
    <div className={`topo-wrap ${fullscreen ? 'fullscreen' : ''}`} style={{ height: '100%' }}>
      <div className="topo-tools">
        <b className="small">Topology</b>
        <span className="sim-label">Simulated</span>
        <button className="btn sm topology-desktop" onClick={() => setCabling({})}>⎯ Connect</button>
        {sandbox && (
          <>
            <button className="btn sm topology-desktop" onClick={() => addDevice('pc')}>+ PC</button>
            <button className="btn sm topology-desktop" onClick={() => addDevice('server')}>+ Server</button>
            <button className="btn sm topology-desktop" onClick={() => addDevice('router')}>+ Router</button>
            <button className="btn sm topology-desktop" onClick={() => addDevice('switch')}>+ Switch</button>
            <span className="tiny muted topology-desktop" title="Firewalls, wireless APs, cloud devices, PLCs, HMIs and SCADA servers arrive with the phases that teach them.">More device types: planned</span>
          </>
        )}
        <span className="grow" />
        <span className="tiny muted topology-desktop">Drag to move · tap to inspect</span>
        {onToggleFullscreen && <button className="btn sm" onClick={onToggleFullscreen}>{fullscreen ? 'Exit full screen' : '⛶'}</button>}
      </div>
      <svg ref={svgRef} className="topo-svg" viewBox={zoom === 1 ? `0 0 ${W} ${H}` : `${zoomCenter.x - viewW / 2} ${zoomCenter.y - viewH / 2} ${viewW} ${viewH}`}
        preserveAspectRatio="xMidYMid meet" onPointerMove={onMove} onPointerUp={onUp} onPointerLeave={onUp}
        onPointerCancel={() => { drag.current = null; setDragTopo(null); }} onPointerDown={() => setSel(null)}>
        {view.links.map((l) => {
          const a = getDevice(view, l.a.dev);
          const b = getDevice(view, l.b.dev);
          const upA = ifaceStatus(view, a.id, l.a.iface);
          const upB = ifaceStatus(view, b.id, l.b.iface);
          const ok = operUp(view, a.id, l.a.iface);
          const adminDown = upA.status.startsWith('admin') || upB.status.startsWith('admin');
          const errDis = upA.status === 'err-disabled' || upB.status === 'err-disabled';
          // STP: a switch-to-switch link is drawn as blocking if either end is an alternate port in any VLAN
          const blk = ok && a.kind === 'switch' && b.kind === 'switch' && vlansInUse(view).some((v) => stpBlocked(view, a.id, l.a.iface, v) || stpBlocked(view, b.id, l.b.iface, v));
          const bundled = channels(view).status[`${a.id}|${l.a.iface}`] === 'P';
          const color = errDis ? 'var(--bad)' : blk ? 'var(--warn)' : ok ? 'var(--accent)' : adminDown ? 'var(--warn)' : 'var(--bad)';
          const hot = pathSet.has(a.id) && pathSet.has(b.id);
          // offset parallel links between the same pair of devices
          const same = view.links.filter((x) => (x.a.dev === l.a.dev && x.b.dev === l.b.dev) || (x.a.dev === l.b.dev && x.b.dev === l.a.dev));
          const k = same.indexOf(l) - (same.length - 1) / 2;
          const len = Math.hypot(b.x - a.x, b.y - a.y) || 1;
          const ox = (-(b.y - a.y) / len) * k * 10;
          const oy = ((b.x - a.x) / len) * k * 10;
          const lab = (from: Device, to: Device, name: string) => {
            const x = from.x + (to.x - from.x) * 0.24 + ox;
            const y = from.y + (to.y - from.y) * 0.24 - 6 + oy;
            return <text className="port-label" x={x} y={y} textAnchor="middle">{shortIfName(name)}</text>;
          };
          return (
            <g key={l.id}>
              <line x1={a.x + ox} y1={a.y + oy} x2={b.x + ox} y2={b.y + oy} stroke={hot ? 'var(--accent2)' : color} strokeWidth={hot ? 5 : bundled ? 4 : 2.5} strokeDasharray={ok && !blk ? undefined : '6 4'}>
                <title>{errDis ? 'err-disabled (BPDU guard)' : blk ? 'STP: one end is blocking (alternate port)' : bundled ? 'EtherChannel member (bundled)' : ok ? 'up' : 'down'}</title>
              </line>
              {blk && <text className="port-label" x={(a.x + b.x) / 2 + ox} y={(a.y + b.y) / 2 + oy - 4} textAnchor="middle" style={{ fill: 'var(--warn)' }}>STP BLK</text>}
              {lab(a, b, l.a.iface)}
              {lab(b, a, l.b.iface)}
            </g>
          );
        })}
        {view.devices.map((d) => {
          const ip = d.ifaces.find((i) => i.ip);
          const failed = highlight?.failAt === d.id;
          return (
            <g key={d.id} transform={`translate(${d.x},${d.y})`} onPointerDown={(e) => onDown(e, d)}
              role="button" tabIndex={0} aria-label={d.hostname} aria-pressed={sel === d.id || connectFrom === d.id}
              onClick={() => { if (!suppressClick.current) selectDevice(d.id); }}
              onKeyDown={(event) => { if (event.key === 'Enter' || event.key === ' ') { event.preventDefault(); selectDevice(d.id); } }}
              style={{ cursor: 'grab' }}>
              <rect className="topology-hit" x={-40} y={-34} width={80} height={84} fill="transparent" />
              {pathSet.has(d.id) && <circle r={32} fill="none" stroke={failed ? 'var(--bad)' : 'var(--accent2)'} strokeWidth={3} opacity={0.8} />}
              <Icon kind={d.kind} sel={sel === d.id || connectFrom === d.id} />
              <text className="node-label" y={d.kind === 'server' ? 38 : 34} textAnchor="middle">{d.hostname}</text>
              {!hideDetails && d.kind !== 'switch' && (
                <text className="node-sub" y={d.kind === 'server' ? 51 : 47} textAnchor="middle">{d.kind === 'router' ? `${d.ifaces.filter((i) => i.ip || i.v6?.length).length} L3 ifaces` : `${d.ics ? d.ics.role.toUpperCase() + ' · ' : ''}${ip ? `${ip.ip}/${ip.prefix}` : (() => { const g = d.ifaces.flatMap((i) => addrs6(topo, d, i)).find((a) => a.scope === 'global'); return g ? `${g.addr}/${g.prefix}` : 'no IP'; })()}`}</text>
              )}
            </g>
          );
        })}
      </svg>
      <div className="topo-touch">
        {adding && sandbox && <div className="row topology-add" aria-label="Add a device">
          {(['router', 'switch', 'pc', 'server'] as const).map((kind) => (
            <button key={kind} className="btn" onClick={() => addDevice(kind)}>
              {kind === 'pc' ? 'PC' : kind[0].toUpperCase() + kind.slice(1)}
            </button>
          ))}
        </div>}
        {connectFrom !== null && <div className="small muted" role="status">
          {connectFrom ? 'Tap the other device.' : 'Tap the first device.'}
        </div>}
        <div className="row">
          {sandbox && <button className="btn primary" aria-expanded={adding} onClick={() => setAdding(!adding)}>Add device</button>}
          {sandbox && topo.devices.length > 1 && <button className="btn" aria-pressed={connectFrom !== null}
            onClick={() => { setConnectFrom(connectFrom === null ? '' : null); setSel(null); }}>
            {connectFrom === null ? 'Connect' : 'Cancel connection'}
          </button>}
          <button className="btn" onClick={() => { setConnectFrom(null); setCabling({}); }}>Cabling</button>
          <button className="btn" aria-label="Zoom out" disabled={zoom <= 1} onClick={() => zoomBy(-.25)}>−</button>
          <button className="btn" aria-label="Zoom in" disabled={zoom >= 2.5} onClick={() => zoomBy(.25)}>+</button>
          <button className="btn" onClick={() => setZoom(1)}>Fit</button>
        </div>
      </div>
      {selDev && (
        <DevicePanel
          key={selDev.id}
          topo={topo}
          dev={topo.devices.find((d) => d.id === selDev.id)!}
          sandbox={sandbox}
          hideDetails={hideDetails}
          canConsole={!consoleDevices || consoleDevices.includes(selDev.id)}
          onOpenConsole={onOpenConsole}
          onChange={onChange}
          onClose={() => setSel(null)}
        />
      )}
      {cabling && <ConnectDialog topo={topo} initial={cabling} onClose={() => setCabling(null)} onChange={onChange} />}
    </div>
  );
}

function DevicePanel({ topo, dev, sandbox, hideDetails, canConsole, onOpenConsole, onChange, onClose }: { topo: Topo; dev: Device; sandbox?: boolean; hideDetails?: boolean; canConsole: boolean; onOpenConsole?: (id: string) => void; onChange: Props['onChange']; onClose: () => void }) {
  const isHost = dev.kind === 'pc' || dev.kind === 'server';
  const i0 = dev.ifaces[0];
  const [ip, setIp] = useState(i0.ip ?? '');
  const [mask, setMask] = useState(i0.prefix !== undefined ? prefixToMask(i0.prefix) : '');
  const [gw, setGw] = useState(dev.gateway ?? '');
  const [name, setName] = useState(dev.hostname);
  const [err, setErr] = useState('');

  const applyHost = () => {
    if (ip && !isValidIp(ip)) return setErr('Invalid IP address');
    const p = mask ? maskToPrefix(mask) : null;
    if (ip && p === null) return setErr('Invalid subnet mask (use dotted decimal, e.g. 255.255.255.0)');
    if (gw && !isValidIp(gw)) return setErr('Invalid gateway');
    const t = cloneTopo(topo);
    const d = t.devices.find((x) => x.id === dev.id)!;
    if (ip) Object.assign(d.ifaces[0], { ip, prefix: p! });
    else {
      delete d.ifaces[0].ip;
      delete d.ifaces[0].prefix;
    }
    if (gw) d.gateway = gw;
    else delete d.gateway;
    setErr('');
    onChange(t, { device: dev.hostname, what: `GUI: IP ${ip || 'none'} mask ${mask || '-'} gw ${gw || '-'}` });
  };
  const toggleIf = (n: string) => {
    const t = cloneTopo(topo);
    const i = t.devices.find((x) => x.id === dev.id)!.ifaces.find((x) => x.name === n)!;
    i.adminUp = !i.adminUp;
    onChange(t, { device: dev.hostname, what: `GUI: ${n} ${i.adminUp ? 'enabled' : 'disabled'}` });
  };
  const rename = () => {
    if (!/^[A-Za-z][\w-]{0,30}$/.test(name)) return setErr('Hostname: letters, digits, - and _ only');
    const t = cloneTopo(topo);
    t.devices.find((x) => x.id === dev.id)!.hostname = name;
    onChange(t, { device: name, what: 'renamed' });
  };
  const remove = () => {
    const t = cloneTopo(topo);
    t.links = t.links.filter((l) => l.a.dev !== dev.id && l.b.dev !== dev.id);
    t.devices = t.devices.filter((d) => d.id !== dev.id);
    onChange(t, { device: dev.hostname, what: 'removed device' });
    onClose();
  };

  return (
    <div className="card topo-side" onPointerDown={(e) => e.stopPropagation()}>
      <div className="row" style={{ marginBottom: 8 }}>
        <b className="grow">{dev.hostname}</b>
        <span className="badge">{dev.kind}{dev.os ? ` · ${dev.os}` : ''}</span>
        <button className="btn sm ghost" onClick={onClose}>✕</button>
      </div>
      {onOpenConsole && (canConsole ? <button className="btn sm primary" onClick={() => onOpenConsole(dev.id)}>Open console</button> : <div className="small muted">Remote device – no console access in this scenario.</div>)}
      {hideDetails ? (
        <div className="small" style={{ marginTop: 8 }}>
          <div className="muted">NIC label (hardware address):</div>
          {dev.ifaces.slice(0, 1).map((i) => <div key={i.name} className="mono">{i.mac}</div>)}
          <div className="muted tiny" style={{ marginTop: 6 }}>Addressing is undocumented – investigate from the console.</div>
        </div>
      ) : (
        <>
          <table className="t" style={{ marginTop: 8 }}>
            <thead><tr><th>Iface</th><th>Status</th><th>{dev.kind === 'switch' ? 'VLAN' : 'IP'}</th><th /></tr></thead>
            <tbody>
              {dev.ifaces.map((i) => {
                const st = ifaceStatus(topo, dev.id, i.name);
                const cabled = !!linkFor(topo, dev.id, i.name);
                if (dev.kind === 'switch' && !cabled) return null;
                return (
                  <tr key={i.name}>
                    <td className="mono">{shortIfName(i.name)}</td>
                    <td><span className="dot" style={{ background: st.protocol === 'up' ? 'var(--accent)' : st.status.startsWith('admin') ? 'var(--warn)' : 'var(--bad)' }} /> <span className="tiny">{st.status}</span></td>
                    <td className="mono tiny">{dev.kind === 'switch' ? (i.mode === 'trunk' ? 'trunk' : i.accessVlan) : i.ip ? `${i.ip}/${i.prefix}` : '—'}</td>
                    <td>{isHost && <button className="btn sm" onClick={() => toggleIf(i.name)}>{i.adminUp ? 'Disable' : 'Enable'}</button>}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
          {dev.kind === 'switch' && <div className="tiny muted">Uncabled ports hidden. Configure via the console.</div>}
          <div className="tiny muted" style={{ marginTop: 4 }}>MAC {i0.mac}{dev.gateway ? ` · GW ${dev.gateway}` : ''}</div>
          {isHost && (
            <div className="col" style={{ marginTop: 10 }}>
              <b className="small">IPv4 settings (GUI)</b>
              <input placeholder="IP address" value={ip} onChange={(e) => setIp(e.target.value)} />
              <input placeholder="Subnet mask" value={mask} onChange={(e) => setMask(e.target.value)} />
              <input placeholder="Default gateway" value={gw} onChange={(e) => setGw(e.target.value)} />
              <button className="btn sm" onClick={applyHost}>Apply</button>
            </div>
          )}
          {dev.kind === 'router' && <div className="tiny muted" style={{ marginTop: 6 }}>Routers are configured from the console (IOS / FRR-style CLI).</div>}
        </>
      )}
      {sandbox && (
        <div className="col" style={{ marginTop: 10 }}>
          <div className="row"><input value={name} onChange={(e) => setName(e.target.value)} className="grow" /><button className="btn sm" onClick={rename}>Rename</button></div>
          <button className="btn sm danger" onClick={remove}>Remove device</button>
        </div>
      )}
      {err && <div className="small" style={{ color: 'var(--bad)', marginTop: 6 }}>{err}</div>}
    </div>
  );
}

function ConnectDialog({ topo, initial, onClose, onChange }: { topo: Topo; initial: { a?: string; b?: string }; onClose: () => void; onChange: Props['onChange'] }) {
  const free = (d: Device) => d.ifaces.filter((i) => !linkFor(topo, d.id, i.name));
  const [a, setA] = useState(initial.a ?? topo.devices[0]?.id ?? '');
  const [b, setB] = useState(initial.b ?? topo.devices[1]?.id ?? '');
  const da = topo.devices.find((d) => d.id === a);
  const db = topo.devices.find((d) => d.id === b);
  const [ia, setIa] = useState('');
  const [ib, setIb] = useState('');
  const [err, setErr] = useState('');
  const ifA = ia || (da ? free(da)[0]?.name : '') || '';
  const ifB = ib || (db ? free(db)[0]?.name : '') || '';
  const create = () => {
    try {
      const t = cloneTopo(topo);
      connect(t, { dev: a, iface: ifA }, { dev: b, iface: ifB });
      onChange(t, { device: `${da!.hostname}/${db!.hostname}`, what: `cabled ${shortIfName(ifA)} ↔ ${shortIfName(ifB)}` });
      onClose();
    } catch (e) {
      setErr((e as Error).message);
    }
  };
  const remove = (id: string) => {
    const t = cloneTopo(topo);
    const l = t.links.find((x) => x.id === id)!;
    disconnect(t, id);
    onChange(t, { device: `${getDevice(t, l.a.dev).hostname}/${getDevice(t, l.b.dev).hostname}`, what: 'removed cable' });
  };
  const replace = (id: string) => {
    const t = cloneTopo(topo);
    const l = t.links.find((x) => x.id === id)!;
    disconnect(t, id);
    connect(t, l.a, l.b);
    onChange(t, { device: `${getDevice(t, l.a.dev).hostname}/${getDevice(t, l.b.dev).hostname}`, what: `replaced cable ${shortIfName(l.a.iface)} ↔ ${shortIfName(l.b.iface)}` });
  };
  return (
    <Modal title="Cabling" onClose={onClose}>
      <div className="cabling-ends">
        {[['End A', a, setA, da, ifA, setIa], ['End B', b, setB, db, ifB, setIb]].map(([label, val, set, dev, ifv, setIf]: any) => (
          <div key={label} className="col">
            <b className="small">{label}</b>
            <select aria-label={`${label} device`} value={val} onChange={(e) => { set(e.target.value); setIf(''); }}>
              {topo.devices.map((d) => <option key={d.id} value={d.id}>{d.hostname}</option>)}
            </select>
            <select aria-label={`${label} port`} value={ifv} onChange={(e) => setIf(e.target.value)}>
              {dev && free(dev).map((i: any) => <option key={i.name} value={i.name}>{i.name}</option>)}
            </select>
          </div>
        ))}
      </div>
      {err && <div className="small" style={{ color: 'var(--bad)', marginTop: 8 }}>{err}</div>}
      <div className="row" style={{ marginTop: 12, justifyContent: 'flex-end' }}>
        <button className="btn primary" disabled={!ifA || !ifB || a === b} onClick={create}>Create link</button>
      </div>
      <h3 style={{ marginTop: 16 }}>Existing links</h3>
      {topo.links.length === 0 && <div className="small muted">No cables yet.</div>}
      {topo.links.map((l) => (
        <div key={l.id} className="row small" style={{ justifyContent: 'space-between', borderBottom: '1px solid var(--border)', padding: '4px 0' }}>
          <span className="mono">{getDevice(topo, l.a.dev).hostname} {shortIfName(l.a.iface)} ↔ {getDevice(topo, l.b.dev).hostname} {shortIfName(l.b.iface)}</span>
          <span className="row" style={{ gap: 6 }}>
            <button className="btn sm" title="Swap in a brand-new cable between the same two ports" onClick={() => replace(l.id)}>Replace cable</button>
            <button className="btn sm danger" onClick={() => remove(l.id)}>Remove</button>
          </span>
        </div>
      ))}
    </Modal>
  );
}
