import { WorkspaceTabs, type WorkspacePanel } from '../components/WorkspaceTabs';
import { useState } from 'react';
import { connect, createDevice } from '../../engine/network';
import { createRng, randomSeed } from '../../engine/rng';
import { FUNCTIONAL } from '../../labs';
import type { Topology as Topo } from '../../engine/types';
import { unseenTroubleshooting } from '../../core/troubleshooting';
import { uid, type Sandbox, type SandboxChallenge } from '../../core/model';
import { checkRepair, injectFaults } from '../../engine/faults';
import { update, useData } from '../../store/store';
import { Topology } from '../components/Topology';
import { Terminal } from '../components/Terminal';
import { PacketInspector } from '../components/PacketInspector';
import { ConfirmDanger, fmtDateTime, toast } from '../components/common';
import type { CliEvent } from '../../cli/types';
import { download } from '../../store/db';
import { ask, askText, tell } from '../components/dialogs';

function blank(): Topo {
  return { devices: [], links: [] };
}

function smallOffice(): Topo {
  const rng = createRng(randomSeed());
  const t = blank();
  const r = createDevice('router', 'R1', 450, 90, rng, 'r1');
  const sw = createDevice('switch', 'SW1', 450, 220, rng, 'sw1');
  t.devices.push(r, sw);
  connect(t, { dev: 'r1', iface: 'GigabitEthernet0/0' }, { dev: 'sw1', iface: 'GigabitEthernet0/1' });
  Object.assign(r.ifaces[0], { ip: '192.168.10.1', prefix: 24, adminUp: true });
  ['PC1', 'PC2', 'PC3', 'SRV1'].forEach((n, i) => {
    const d = createDevice(n.startsWith('SRV') ? 'server' : 'pc', n, 150 + i * 200, 380, rng, n.toLowerCase(), i === 1 ? 'windows' : 'linux');
    Object.assign(d.ifaces[0], { ip: `192.168.10.${i === 3 ? 10 : 101 + i}`, prefix: 24 });
    d.gateway = '192.168.10.1';
    t.devices.push(d);
    connect(t, { dev: d.id, iface: d.ifaces[0].name }, { dev: 'sw1', iface: `FastEthernet0/${i + 1}` });
  });
  return t;
}

function twoSite(): Topo {
  const rng = createRng(randomSeed());
  const t = blank();
  const r1 = createDevice('router', 'R-HQ', 300, 80, rng, 'r1');
  const r2 = createDevice('router', 'R-BRANCH', 620, 80, rng, 'r2');
  t.devices.push(r1, r2);
  connect(t, { dev: 'r1', iface: 'GigabitEthernet0/1' }, { dev: 'r2', iface: 'GigabitEthernet0/1' });
  Object.assign(r1.ifaces[1], { ip: '10.255.0.1', prefix: 30, adminUp: true });
  Object.assign(r2.ifaces[1], { ip: '10.255.0.2', prefix: 30, adminUp: true });
  Object.assign(r1.ifaces[0], { ip: '10.1.0.1', prefix: 24, adminUp: true });
  Object.assign(r2.ifaces[0], { ip: '10.2.0.1', prefix: 24, adminUp: true });
  r1.routes.push({ network: '10.2.0.0', prefix: 24, nextHop: '10.255.0.2' });
  r2.routes.push({ network: '10.1.0.0', prefix: 24, nextHop: '10.255.0.1' });
  [['SW-HQ', 'r1', 300, 1], ['SW-BR', 'r2', 620, 2]].forEach(([n, rid, x, site]: any) => {
    const sw = createDevice('switch', n, x, 210, rng, `sw${site}`);
    t.devices.push(sw);
    connect(t, { dev: rid, iface: 'GigabitEthernet0/0' }, { dev: sw.id, iface: 'GigabitEthernet0/1' });
    [0, 1].forEach((k) => {
      const d = createDevice('pc', `${site === 1 ? 'HQ' : 'BR'}-PC${k + 1}`, x - 90 + k * 180, 380, rng, `s${site}pc${k}`, k ? 'windows' : 'linux');
      Object.assign(d.ifaces[0], { ip: `10.${site}.0.${10 + k}`, prefix: 24 });
      d.gateway = `10.${site}.0.1`;
      t.devices.push(d);
      connect(t, { dev: d.id, iface: d.ifaces[0].name }, { dev: sw.id, iface: `FastEthernet0/${k + 1}` });
    });
  });
  return t;
}

function enterprise(): Topo {
  const rng = createRng(randomSeed());
  const t = blank();
  const r = createDevice('router', 'R-CORE', 450, 70, rng, 'r1');
  const sw = createDevice('switch', 'SW-ACCESS', 300, 210, rng, 'sw1');
  const sws = createDevice('switch', 'SW-SERVERS', 700, 210, rng, 'sw2');
  t.devices.push(r, sw, sws);
  sw.vlans.push({ id: 10, name: 'STAFF' }, { id: 20, name: 'GUEST' });
  connect(t, { dev: 'r1', iface: 'GigabitEthernet0/0' }, { dev: 'sw1', iface: 'GigabitEthernet0/1' });
  connect(t, { dev: 'r1', iface: 'GigabitEthernet0/1' }, { dev: 'sw2', iface: 'GigabitEthernet0/1' });
  Object.assign(sw.ifaces.find((i) => i.name === 'GigabitEthernet0/1')!, { mode: 'trunk', allowedVlans: [10, 20] });
  r.ifaces[0].adminUp = true;
  r.ifaces.push({ name: 'GigabitEthernet0/0.10', mac: r.ifaces[0].mac, adminUp: true, parent: 'GigabitEthernet0/0', vlan: 10, ip: '10.10.0.1', prefix: 24 });
  r.ifaces.push({ name: 'GigabitEthernet0/0.20', mac: r.ifaces[0].mac, adminUp: true, parent: 'GigabitEthernet0/0', vlan: 20, ip: '10.20.0.1', prefix: 24 });
  Object.assign(r.ifaces[1], { ip: '10.99.0.1', prefix: 24, adminUp: true });
  r.dhcp = { pools: [{ name: 'STAFF', network: '10.10.0.0', prefix: 24, gateway: '10.10.0.1', dns: '10.10.0.1' }, { name: 'GUEST', network: '10.20.0.0', prefix: 24, gateway: '10.20.0.1', dns: '10.20.0.1' }], excluded: [['10.10.0.1', '10.10.0.10'], ['10.20.0.1', '10.20.0.10']], leases: [] };
  r.dnsServer = true;
  r.dnsRecords = [{ name: 'intranet.corp.local', ip: '10.99.0.80' }];
  [['STAFF-PC1', 10, 1, 'linux'], ['STAFF-PC2', 10, 2, 'windows'], ['GUEST-PC', 20, 3, 'linux']].forEach(([n, v, p, os]: any, i) => {
    const d = createDevice('pc', n, 160 + i * 140, 370, rng, `pc${i}`, os);
    d.ifaces[0].dhcp = true;
    t.devices.push(d);
    connect(t, { dev: d.id, iface: d.ifaces[0].name }, { dev: 'sw1', iface: `FastEthernet0/${p}` });
    sw.ifaces.find((x) => x.name === `FastEthernet0/${p}`)!.accessVlan = v;
  });
  const web = createDevice('server', 'INTRANET', 700, 370, rng, 'web');
  Object.assign(web.ifaces[0], { ip: '10.99.0.80', prefix: 24 });
  web.gateway = '10.99.0.1';
  web.services = [{ name: 'nginx', proto: 'tcp', port: 80, running: true }, { name: 'ssh', proto: 'tcp', port: 22, running: true }];
  t.devices.push(web);
  connect(t, { dev: 'web', iface: 'eth0' }, { dev: 'sw2', iface: 'FastEthernet0/1' });
  return t;
}

const labTemplate = (id: string) => () => FUNCTIONAL[id].generate(randomSeed(), 'practice').topology;

const TEMPLATES: { id: string; name: string; make: () => Topo }[] = [
  { id: 'blank', name: 'Blank network', make: blank },
  { id: 'office', name: 'Small office network', make: smallOffice },
  { id: 'multisite', name: 'Multi-site network (static routing)', make: twoSite },
  { id: 'enterprise', name: 'Enterprise network (VLANs, router-on-a-stick, DHCP, DNS, intranet server) – clients need: dhclient / ipconfig /renew', make: enterprise },
  { id: 'ad', name: 'Active Directory environment', make: labTemplate('WIN-009') },
  { id: 'soc', name: 'SOC environment', make: labTemplate('SOC-001') },
  { id: 'ics', name: 'Industrial network', make: labTemplate('ICS-003') },
];

export function NetworkSandbox() {
  const data = useData();
  const [openId, setOpenId] = useState<string | null>(null);
  const [name, setName] = useState('');
  const [tpl, setTpl] = useState('office');
  const [del, setDel] = useState<Sandbox | null>(null);
  const sb = data.sandboxes.find((s) => s.id === openId);

  const create = () => {
    const t = TEMPLATES.find((x) => x.id === tpl)!;
    const s: Sandbox = { id: uid('sb'), name: name || `${t.name} ${data.sandboxes.length + 1}`, topo: t.make(), updatedAt: Date.now(), snapshots: [] };
    update((d) => ({ ...d, sandboxes: [...d.sandboxes, s] }));
    setOpenId(s.id);
    setName('');
  };

  const startUnseen = async () => {
    const rng = createRng(randomSeed());
    const good = rng.pick([smallOffice, twoSite])();
    const result = unseenTroubleshooting(good, rng);
    if ('error' in result) return tell(result.error);
    const now = Date.now();
    const id = uid('sb');
    const snapshotId = uid('snap');
    const challenge: SandboxChallenge = {
      startedAt: now, faults: result.faults, baseline: result.baseline, hintsShown: 0, revealed: false,
      checks: 0, snapshotId, evidence: result.evidence,
    };
    const drill: Sandbox = {
      id, name: `Troubleshooting drill ${data.sandboxes.length + 1}`, topo: result.topo, updatedAt: now, challenge,
      snapshots: [{ id: snapshotId, name: 'Working baseline', at: now, topo: good }],
    };
    update((current) => ({ ...current, sandboxes: [...current.sandboxes, drill] }));
    setOpenId(id);
  };

  if (sb) return <SandboxEditor sb={sb} onBack={() => setOpenId(null)} />;
  return (
    <div className="col" style={{ gap: 12, maxWidth: 1100 }}>
      <div className="row"><h1 className="grow">Network sandbox</h1><button className="btn primary" onClick={startUnseen}>Start unseen troubleshooting drill</button></div>
      <div className="small muted">Free practice with the same simulation engine as the labs. Environments are saved automatically in this browser (unlimited, subject to storage).</div>
      <div className="card col">
        <h2>New environment</h2>
        <div className="row">
          <select value={tpl} onChange={(e) => setTpl(e.target.value)}>
            {TEMPLATES.map((t) => <option key={t.id} value={t.id}>{t.name}</option>)}
          </select>
          <input placeholder="Name (optional)" value={name} onChange={(e) => setName(e.target.value)} className="grow" />
          <button className="btn primary" onClick={create}>Create</button>
        </div>
      </div>
      <div className="card">
        <h2>Saved environments ({data.sandboxes.length})</h2>
        {!data.sandboxes.length && <div className="small muted">None yet.</div>}
        {data.sandboxes.map((s) => (
          <div key={s.id} className="row" style={{ padding: '6px 0', borderBottom: '1px solid var(--border)' }}>
            <b className="grow">{s.name}</b>
            <span className="tiny muted">{s.topo.devices.length} devices · {s.snapshots.length} snapshots · {fmtDateTime(s.updatedAt)}</span>
            <button className="btn sm primary" onClick={() => setOpenId(s.id)}>Open</button>
            <button className="btn sm" onClick={() => { const c = { ...structuredClone(s), id: uid('sb'), name: s.name + ' (copy)' }; update((d) => ({ ...d, sandboxes: [...d.sandboxes, c] })); }}>Duplicate</button>
            <button className="btn sm danger" onClick={() => setDel(s)}>Delete</button>
          </div>
        ))}
      </div>
      <div className="card small"><b>Fault injection:</b> open any working environment and use <b>⚠ Inject faults</b>. The app records which hosts can reach each other now, hides 1–3 faults that break some of those paths (wrong gateway or mask, shut interface, changed router address, blocking ACL, missing static route, passive OSPF interface, wrong access VLAN, VLAN missing from a trunk, duplex mismatch, damaged cable), and checks your repair against that baseline. A snapshot is taken first so you can always go back.</div>
      {del && <ConfirmDanger title="Delete environment" message={`Delete "${del.name}" and its ${del.snapshots.length} snapshots?`} phrase="delete" onConfirm={() => update((d) => ({ ...d, sandboxes: d.sandboxes.filter((x) => x.id !== del.id) }))} onClose={() => setDel(null)} />}
    </div>
  );
}

function SandboxEditor({ sb, onBack }: { sb: Sandbox; onBack: () => void }) {
  const [termDev, setTermDev] = useState<string | null>(sb.topo.devices.find((d) => d.kind !== 'switch')?.id ?? null);
  const [panel, setPanel] = useState<WorkspacePanel>('topology');
  const [ev, setEv] = useState<(CliEvent & { from: string }) | null>(null);
  const [fs, setFs] = useState<'topo' | 'term' | null>(null);
  const save = (topo: Topo) => update((d) => ({ ...d, sandboxes: d.sandboxes.map((s) => (s.id === sb.id ? { ...s, topo, updatedAt: Date.now() } : s)) }));
  const snap = async () => {
    const n = await askText('Snapshot name', `Snapshot ${sb.snapshots.length + 1}`, 'New snapshot');
    if (!n) return;
    update((d) => ({ ...d, sandboxes: d.sandboxes.map((s) => (s.id === sb.id ? { ...s, snapshots: [...s.snapshots, { id: uid('snap'), name: n, at: Date.now(), topo: structuredClone(s.topo) }] } : s)) }));
    toast('Snapshot saved');
  };
  const restore = async (id: string) => {
    if (!(await ask('Restore this snapshot? The current state will be replaced (take a snapshot first if you want to keep it).', { title: 'Restore snapshot', ok: 'Restore' }))) return;
    const s = sb.snapshots.find((x) => x.id === id)!;
    save(structuredClone(s.topo));
  };
  const ch = sb.challenge;
  const setCh = (fn: (c: SandboxChallenge) => SandboxChallenge | undefined) => update((d) => ({ ...d, sandboxes: d.sandboxes.map((s) => (s.id === sb.id && s.challenge ? { ...s, challenge: fn(s.challenge) } : s)) }));
  const [lastCheck, setLastCheck] = useState<ReturnType<typeof checkRepair> | null>(null);
  const inject = async (n: number) => {
    const r = injectFaults(sb.topo, n, createRng(Date.now() % 2147483647));
    if ('error' in r) return tell(r.error);
    if (!(await ask(`Hide ${r.faults.length} fault${r.faults.length > 1 ? 's' : ''} in "${sb.name}"? ${r.baseline.length} working host-to-host paths were recorded as the baseline. A snapshot of the current (working) state is saved first.`, { title: 'Inject faults', ok: 'Inject' }))) return;
    const snapId = uid('snap');
    update((d) => ({ ...d, sandboxes: d.sandboxes.map((s) => (s.id === sb.id ? { ...s, topo: r.topo, updatedAt: Date.now(), snapshots: [...s.snapshots, { id: snapId, name: 'Before fault injection', at: Date.now(), topo: structuredClone(s.topo) }], challenge: { startedAt: Date.now(), faults: r.faults, baseline: r.baseline, hintsShown: 0, revealed: false, checks: 0, snapshotId: snapId } } : s)) }));
    setLastCheck(null);
    toast('Faults injected – start troubleshooting');
  };
  const check = () => {
    if (!ch) return;
    const r = checkRepair(sb.topo, ch.baseline);
    setLastCheck(r);
    setCh((c) => ({ ...c, checks: c.checks + 1, solvedAt: r.fixed && !c.solvedAt ? Date.now() : c.solvedAt }));
    if (r.fixed) toast('All baseline paths work again – solved!');
  };
  const hostname = (id: string) => sb.topo.devices.find((d) => d.id === id)?.hostname ?? id;
  return (
    <div className="sandbox-workspace touch-workspace" data-panel={fs === 'topo' ? 'topology' : fs === 'term' ? 'terminal' : panel}>
      <WorkspaceTabs active={panel} onChange={setPanel} onBack={onBack} />
      <div className="sandbox-tools">
      <div className="row" style={{ padding: '6px 12px', borderBottom: '1px solid var(--border)', background: 'var(--bg2)' }}>
        <button className="btn sm ghost" onClick={onBack}>←</button>
        <b>{sb.name}</b><span className="tiny muted">auto-saved</span>
        <span className="grow" />
        {!sb.challenge || sb.challenge.solvedAt || sb.challenge.revealed ? (
          <select onChange={(e) => { if (e.target.value) inject(Number(e.target.value)); e.target.value = ''; }} defaultValue="" title="Hide faults in this network and troubleshoot them">
            <option value="">⚠ Inject faults…</option>
            <option value="1">1 hidden fault</option>
            <option value="2">2 hidden faults</option>
            <option value="3">3 hidden faults</option>
          </select>
        ) : null}
        <button className="btn sm" onClick={snap}>📸 Snapshot</button>
        <select onChange={(e) => { if (e.target.value) restore(e.target.value); e.target.value = ''; }} defaultValue="">
          <option value="">Restore snapshot…</option>
          {sb.snapshots.filter((s) => s.id !== ch?.snapshotId || !ch.evidence || ch.solvedAt || ch.revealed).map((s) => <option key={s.id} value={s.id}>{s.name} · {fmtDateTime(s.at)}</option>)}
        </select>
        <button className="btn sm" onClick={() => download(`${sb.name.replace(/\W+/g, '_')}.topology.json`, JSON.stringify(sb.topo, null, 1), 'application/json')}>Export</button>
      </div>
      {ch && (
        <div className="small col" style={{ padding: '6px 12px', background: 'var(--panel2)', borderBottom: '1px solid var(--border)', gap: 4 }}>
          <div className="row">
            <b style={{ color: ch.solvedAt ? 'var(--ok)' : 'var(--warn)' }}>{ch.solvedAt ? `Solved in ${Math.max(1, Math.round((ch.solvedAt - ch.startedAt) / 60000))} min` : `${ch.faults.length} hidden fault${ch.faults.length > 1 ? 's' : ''} – ${ch.baseline.length} paths must work again`}</b>
            <span className="grow" />
            <button className="btn sm primary" onClick={check}>Check repair</button>
            {!ch.revealed && ch.hintsShown < ch.faults.length && <button className="btn sm" onClick={() => setCh((c) => ({ ...c, hintsShown: c.hintsShown + 1 }))}>Hint</button>}
            {!ch.revealed && <button className="btn sm" onClick={async () => { if (await ask('Reveal all injected faults?')) setCh((c) => ({ ...c, revealed: true })); }}>Reveal</button>}
            <button className="btn sm" onClick={async () => { if (await ask('Restore the working state from before the faults were injected?', { ok: 'Restore' })) { const s = sb.snapshots.find((x) => x.id === ch.snapshotId); if (s) save(structuredClone(s.topo)); setCh(() => undefined); setLastCheck(null); } }}>Restore & stop</button>
            {(ch.solvedAt || ch.revealed) && <button className="btn sm ghost" onClick={() => { setCh(() => undefined); setLastCheck(null); }}>Dismiss</button>}
          </div>
          {!ch.revealed && ch.faults.slice(0, ch.hintsShown).map((f, i) => <div key={i}>💡 Hint {i + 1}: {f.hint}</div>)}
          {ch.evidence && <details open={!ch.solvedAt && !ch.revealed}>
            <summary>{ch.revealed || ch.solvedAt ? 'Troubleshooting debrief' : 'Reported symptoms'}</summary>
            <ul>{ch.evidence.map((item) => <li key={`${item.from}-${item.to}`}>
              {item.from} could not reach {item.to} reliably.
              {(ch.revealed || ch.solvedAt) && ` Initial finding: ${item.initialFinding}`}
            </li>)}</ul>
            {(ch.revealed || ch.solvedAt) && ch.faults.map((fault, index) => (
              <p key={index}><b>Cause:</b> {fault.desc} <b>Diagnostic:</b> {fault.hint}</p>
            ))}
          </details>}
          {!ch.evidence && (ch.revealed || ch.solvedAt) && ch.faults.map((f, i) => <div key={i}>• {f.desc}</div>)}
          {lastCheck && !lastCheck.fixed && <div>Still broken: {lastCheck.results.filter((r) => !r.ok).slice(0, 6).map((r) => `${hostname(r.a)} → ${hostname(r.b)} (${r.reason.split('. ')[0]})`).join(' · ')}{lastCheck.results.filter((r) => !r.ok).length > 6 ? ' …' : ''}</div>}
        </div>
      )}
      </div>
      <div className="sandbox-panels">
        <div className="workspace-topology" style={{ position: 'relative', minHeight: 0 }}>
          <Topology topo={sb.topo} onChange={(t) => save(t)} sandbox onOpenConsole={(id) => { setTermDev(id); setPanel('terminal'); if (window.matchMedia('(max-width: 1100px)').matches) setFs(null); }} highlight={ev?.forward ? { path: [...ev.forward.path, ...(ev.reply?.path ?? [])], failAt: ev.ok ? undefined : (ev.reply && !ev.reply.ok ? ev.reply.lastDeviceId : ev.forward.lastDeviceId), ok: ev.ok } : null} fullscreen={fs === 'topo'} onToggleFullscreen={() => setFs(fs === 'topo' ? null : 'topo')} />
          <PacketInspector event={ev} explain onClose={() => setEv(null)} />
        </div>
        <Terminal workspace topo={sb.topo} deviceId={termDev} onDeviceChange={setTermDev} onExec={(res, _l, id) => { save(res.topo); if (res.event) setEv({ ...res.event, from: sb.topo.devices.find((d) => d.id === id)?.hostname ?? id }); }} fullscreen={fs === 'term'} onToggleFullscreen={() => setFs(fs === 'term' ? null : 'term')} />
      </div>
    </div>
  );
}
