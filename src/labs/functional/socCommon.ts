// Helpers for Phase 6 SOC labs: a small enterprise (analyst workstation with SIEM/EDR consoles, an edge
// firewall, Windows endpoints with EDR agents, Linux/Windows servers and an "internet" segment) plus
// generators for realistic background events. Every event, alert and intel record is simulated.
import type { Rng } from '../../engine/rng';
import type { Device, Topology } from '../../engine/types';
import { encodeEvents, iso, runQuery, type Result, type SiemAlert, type SiemEvent, type SiemValue } from '../../os/soc/siem';
import { alertsOf, siemEvents } from '../../os/linux/soccmds';
import { byId, fa, link } from './common';
import { dirAt, failR, fileAt, linuxHost, pass, sysIn } from './linuxCommon';
import { winHost, PEOPLE, samOf } from './windowsCommon';
import { addService, fwHost, sw, tcpOk } from './secCommon';
import type { CheckResult } from '../types';

export { iso, PEOPLE, samOf, tcpOk, addService };
export const DAY = Date.UTC(2026, 10, 18, 0, 0, 0);
export const H = 3600_000;
export const M = 60_000;
export const WANS = ['198.51.100', '203.0.113', '192.0.2'];
export const BENIGN_DOMAINS = ['login.microsoftonline.example', 'outlook.office.example', 'github.example', 'cdn.jsdelivr.example', 'update.vendor.example', 'teams.example', 'slack.example', 'news.example', 'wiki.corp.example', 'docs.vendor.example'];
export const BAD_DOMAINS = ['cdn-telemetry-sync.test', 'office365-verify.test', 'update-checker-cdn.test', 'secure-docs-share.test', 'msft-auth-portal.test', 'cloud-backup-store.test', 'api-metrics-node.test', 'invoice-portal.test'];

export interface Soc {
  t: Topology;
  rng: Rng;
  lan: string;
  wan: string;
  ws: Device;
  users: string[];
  ev: SiemEvent[];
  alerts: SiemAlert[];
  ip: (id: string) => string;
  add: (index: string, time: number, f: Record<string, SiemValue>) => SiemEvent;
  alert: (a: Omit<SiemAlert, 'status'> & { status?: SiemAlert['status'] }) => void;
  finalize: (o?: { intel?: string[][] }) => void;
}

/** Build the SOC environment. Endpoints get EDR agents; `fw` adds EDGE-FW between LAN and internet. */
export function socEnv(rng: Rng, o: { endpoints?: string[]; servers?: { name: string; id: string; os?: 'linux' | 'windows'; services?: [string, number][] }[]; internet?: { name: string; id: string; services?: [string, number][] }[]; fw?: boolean } = {}): Soc {
  const lan = `10.${rng.int(10, 200)}.${rng.int(1, 250)}`;
  const wan = rng.pick(WANS);
  const t: Topology = { devices: [], links: [] };
  sw(t, 'SW-LAN', rng, 'slan', 300, 220);
  const gw = o.fw === false ? undefined : `${lan}.1`;
  const ws = linuxHost(t, 'SOC-WS', rng, 'ws', { kind: 'pc', ip: `${lan}.5`, gw, x: 120, y: 80, users: [{ name: 'student', groups: ['sudo', 'adm'] }] });
  let port = 1;
  link(t, 'ws', 'eth0', 'slan', fa(port++));
  (o.endpoints ?? []).forEach((n, i) => {
    const d = winHost(t, n, rng, `e${i}`, { ip: `${lan}.${21 + i}`, gw, x: 120 + (i % 4) * 110, y: 380 + Math.floor(i / 4) * 70 });
    d.edr = { isolated: false, allow: [] };
    link(t, `e${i}`, d.ifaces[0].name, 'slan', fa(port++));
  });
  (o.servers ?? []).forEach((s, i) => {
    const d = s.os === 'windows' ? winHost(t, s.name, rng, s.id, { kind: 'server', ip: `${lan}.${10 + i}`, gw, x: 480, y: 80 + i * 80 }) : linuxHost(t, s.name, rng, s.id, { ip: `${lan}.${10 + i}`, gw, x: 480, y: 80 + i * 80, users: [{ name: 'student', groups: ['sudo', 'adm'] }] });
    for (const [n, p] of s.services ?? []) {
      if (d.sys) addService(d, n, p);
      else d.services = [...(d.services ?? []), { name: n, proto: 'tcp', port: p, running: true }];
    }
    d.edr = { isolated: false, allow: [] };
    link(t, s.id, d.ifaces[0].name, 'slan', fa(port++));
  });
  if (o.fw !== false) {
    fwHost(t, 'EDGE-FW', rng, 'fw', [{ ip: `${lan}.1` }, { ip: `${wan}.1` }], { x: 640, y: 220 });
    link(t, 'slan', 'GigabitEthernet0/1', 'fw', 'eth0');
    sw(t, 'SW-INTERNET', rng, 'snet', 800, 220);
    link(t, 'snet', 'GigabitEthernet0/1', 'fw', 'eth1');
    (o.internet ?? []).forEach((h, i) => {
      const d = linuxHost(t, h.name, rng, h.id, { ip: `${wan}.${rng.int(20, 60) + i * 50}`, gw: `${wan}.1`, x: 900, y: 80 + i * 90 });
      for (const [n, p] of h.services ?? []) addService(d, n, p);
      link(t, h.id, 'eth0', 'snet', fa(i + 1));
    });
  }
  const users = rng.shuffle(PEOPLE).slice(0, 10).map(([f, l]) => samOf(f, l));
  const st = siemStore(ws);
  return { t, rng, lan, wan, ws, users, ...st, ip: (id) => byId(t, id)!.ifaces.find((i) => i.ip)!.ip! };
}

/** A SIEM (and EDR console) on any Linux analyst host: event store, alert queue and the /var/siem files.
 *  Checks (savedEvents, alertState, actions…) expect the analyst host to have the device id "ws". */
export function siemStore(ws: Device): Pick<Soc, 'ev' | 'alerts' | 'add' | 'alert' | 'finalize'> {
  ws.sys!.installed.push('siem-cli', 'edr-console');
  const s = ws.sys!;
  for (const d of ['/var/siem', '/var/siem/idx', '/var/siem/saved']) dirAt(s, d, 0o755);
  dirAt(s, '/home/student/cases', 0o755, 'student', 'student');
  const ev: SiemEvent[] = [];
  const alerts: SiemAlert[] = [];
  let eid = 1;
  return {
    ev,
    alerts,
    add: (index, time, f) => {
      const e = { _time: Math.round(time), index, eid: eid++, ...f } as SiemEvent;
      ev.push(e);
      return e;
    },
    alert: (a) => alerts.push({ status: 'new', disposition: '', notes: [], ...a }),
    finalize: (fo = {}) => {
      const by = new Map<string, SiemEvent[]>();
      for (const e of ev) (by.get(e.index) ?? by.set(e.index, []).get(e.index)!).push(e);
      for (const [i, list] of by) fileAt(s, `/var/siem/idx/${i}.json`, encodeEvents(list.sort((x, y) => x._time - y._time)), 0o644);
      fileAt(s, '/var/siem/alerts.json', JSON.stringify(alerts.sort((x, y) => x.time - y.time), null, 1), 0o666);
      fileAt(s, '/var/siem/actions.log', '', 0o666);
      fileAt(s, '/var/siem/intel.csv', ['value,type,verdict,source,notes', ...(fo.intel ?? []).map((r) => r.join(','))].join('\n') + '\n', 0o644);
      s.clock = Math.max(s.clock, ...ev.map((e) => e._time)) + 2 * H;
      for (const k of Object.keys(s.fs)) if (k.startsWith('/var/siem')) s.fs[k].uid = 0;
      // the SIEM files are world-writable only where the console writes (alerts, actions, saved)
      s.fs['/var/siem/saved'].mode = 0o777;
    },
  };
}

// ---------------------------------------------------------------- background noise
export function fwNoise(soc: Soc, hosts: string[], start: number, span: number, n: number) {
  const { rng } = soc;
  for (let i = 0; i < n; i++) {
    const port = rng.pick([443, 443, 443, 80, 53, 123]);
    soc.add('fw', start + rng.int(0, span), { host: 'EDGE-FW', action: 'allow', src: rng.pick(hosts), src_port: rng.int(49152, 65000), dest: `${rng.pick(['93.184.216', '151.101.1', '140.82.112', '104.16.85'])}.${rng.int(1, 250)}`, dest_port: port, proto: port === 53 || port === 123 ? 'udp' : 'tcp', bytes_out: rng.int(300, 9000), bytes_in: rng.int(800, 90000), rule: 'LAN-OUT' });
  }
  for (let i = 0; i < Math.ceil(n / 6); i++) soc.add('fw', start + rng.int(0, span), { host: 'EDGE-FW', action: 'deny', src: `${rng.pick(['45.155.205', '89.248.165', '162.142.125', '185.220.101'])}.${rng.int(1, 250)}`, src_port: rng.int(1024, 65000), dest: `${soc.wan}.1`, dest_port: rng.pick([23, 445, 3389, 22, 8080, 5900]), proto: 'tcp', bytes_out: 0, bytes_in: 60, rule: 'DEFAULT-DENY' });
}
export function logonNoise(soc: Soc, hosts: { name: string; ip: string }[], start: number, span: number, n: number) {
  const { rng } = soc;
  for (let i = 0; i < n; i++) {
    const h = rng.pick(hosts);
    const u = rng.pick(soc.users);
    const fail = rng.next() < 0.12;
    soc.add('wineventlog', start + rng.int(0, span), { host: h.name, EventCode: fail ? 4625 : 4624, LogonType: rng.pick([2, 3, 3, 10, 11]), user: u, src: h.ip, status: fail ? '0xC000006A' : '0x0', message: fail ? 'An account failed to log on' : 'An account was successfully logged on' });
  }
}
export function proxyNoise(soc: Soc, hosts: { ip: string; user: string }[], start: number, span: number, n: number) {
  const { rng } = soc;
  for (let i = 0; i < n; i++) {
    const h = rng.pick(hosts);
    const d = rng.pick(BENIGN_DOMAINS);
    soc.add('proxy', start + rng.int(0, span), { host: 'PROXY', src: h.ip, user: h.user, domain: d, url: `https://${d}/${rng.pick(['', 'index.html', 'api/v1/status', 'assets/app.js', 'mail/inbox'])}`, method: rng.pick(['GET', 'GET', 'POST']), status: rng.pick([200, 200, 200, 304, 302]), bytes_out: rng.int(200, 4000), bytes_in: rng.int(1000, 400000), category: rng.pick(['business', 'technology', 'news', 'collaboration']) });
  }
}
export function dnsNoise(soc: Soc, hosts: string[], start: number, span: number, n: number) {
  const { rng } = soc;
  for (let i = 0; i < n; i++) {
    const q = rng.pick(BENIGN_DOMAINS);
    soc.add('dns', start + rng.int(0, span), { host: 'DNS01', src: rng.pick(hosts), query: q, qtype: rng.pick(['A', 'A', 'AAAA']), rcode: 'NOERROR', answer: `104.16.${rng.int(1, 250)}.${rng.int(1, 250)}` });
  }
}

// ---------------------------------------------------------------- checks
export function savedRun(topo: Topology, name: string): Result | CheckResult {
  const s = sysIn(topo, 'ws');
  const q = s.fs[`/var/siem/saved/${name}.spl`]?.c;
  if (q === undefined) return failR(`Saved search "${name}" does not exist (siem save ${name} '…').`);
  const r = runQuery(siemEvents(s), q.trim());
  return typeof r === 'string' ? failR(`Saved search "${name}" fails: ${r}`) : r;
}
export const isCheck = (x: unknown): x is CheckResult => typeof x === 'object' && x !== null && 'pass' in x && 'detail' in x;
/** Saved search must return exactly (or at least) the events with these eids. */
export function savedEvents(topo: Topology, name: string, want: number[], exact = true): CheckResult {
  const r = savedRun(topo, name);
  if (isCheck(r)) return r;
  const got = new Set(r.rows.map((x) => Number(x.eid)).filter((x) => !isNaN(x)));
  const miss = want.filter((w) => !got.has(w));
  if (miss.length) return failR(`Saved search "${name}" misses ${miss.length} of the ${want.length} relevant events.`);
  if (exact && got.size !== want.length) return failR(`Saved search "${name}" returns ${got.size} events – ${got.size - want.length} are not relevant (tighten the filter).`);
  return pass(`Saved search "${name}" returns the right events.`);
}
/** Saved search must produce rows whose first row has field=value (e.g. top attacker). */
export function savedTop(topo: Topology, name: string, field: string, value: string, label: string): CheckResult {
  const r = savedRun(topo, name);
  if (isCheck(r)) return r;
  if (r.events) return failR(`Saved search "${name}" returns raw events – aggregate it (e.g. | stats … by ${field} | sort -…).`);
  const first = r.rows[0];
  if (!first || String(first[field] ?? '').toLowerCase() !== value.toLowerCase()) return failR(`Saved search "${name}": the first row should show the ${label} (${field}); it shows ${first ? String(first[field] ?? '(no ' + field + ' column)') : 'nothing'}.`);
  return pass(`Saved search "${name}" surfaces the ${label} first.`);
}
export function alertState(topo: Topology, id: string, status: SiemAlert['status'][], disp?: NonNullable<SiemAlert['disposition']>[]): CheckResult {
  const a = alertsOf(sysIn(topo, 'ws')).find((x) => x.id === id);
  if (!a) return failR(`Alert ${id} not found.`);
  if (!status.includes(a.status)) return failR(`Alert ${id} is "${a.status}" – expected ${status.join(' or ')}.`);
  if (disp && !disp.includes(a.disposition as never)) return failR(`Alert ${id} disposition is "${a.disposition || 'none'}" – expected ${disp.join(' or ')}.`);
  return pass(`Alert ${id}: ${a.status}${a.disposition ? ` / ${a.disposition}` : ''}.`);
}
export const actions = (topo: Topology) => (sysIn(topo, 'ws').fs['/var/siem/actions.log']?.c ?? '').split('\n').filter(Boolean).map((l) => ({ action: l.match(/action=(\S+)/)?.[1] ?? '', target: l.match(/target=(\S+)/)?.[1] ?? '', detail: l.match(/detail="([^"]*)"/)?.[1] ?? '' }));
export const fileText = (topo: Topology, id: string, p: string) => sysIn(topo, id).fs[p]?.c ?? '';
export const kv = (text: string) => Object.fromEntries(text.split('\n').map((l) => l.match(/^\s*([\w.-]+)\s*[=:]\s*(.*?)\s*$/)).filter(Boolean).map((m) => [m![1].toLowerCase(), m![2]]));
export const isolated = (topo: Topology, id: string) => !!byId(topo, id)?.edr?.isolated;
export const reach = (topo: Topology, from: string, ip: string, port: number) => tcpOk(topo, from, ip, port).ok;
export const sq = (s: string) => `'${s.replace(/'/g, `'"'"'`)}'`;
