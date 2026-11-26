// Phase 6 SOC tooling for the analyst workstation: a SIEM console (siem), an EDR console (edr), a local
// threat-intelligence lookup (ti) and IOC defang/refang helpers. All data is simulated and stored under
// /var/siem on the analyst host; EDR host isolation is enforced by the network engine.
import { COMMANDS, fail, ok, type Out, type Sh } from './shell';
import { PKGS } from './cmdSystem';
import { decodeEvents, formatResult, iso, runQuery, type SiemAlert, type SiemEvent } from '../soc/siem';

const C = COMMANDS;
Object.assign(PKGS, { 'siem-cli': { bin: 'siem' }, 'edr-console': { bin: 'edr' } });
const DIR = '/var/siem';
const has = (sh: Sh, p: string) => sh.sys.installed.includes(p);
const now = (sh: Sh) => iso(sh.sys.clock);

export function siemIndexes(sh: { sys: Sh['sys'] }): string[] {
  return Object.keys(sh.sys.fs).filter((p) => p.startsWith(`${DIR}/idx/`) && p.endsWith('.json')).map((p) => p.slice(DIR.length + 5, -5)).sort();
}
export function siemEvents(sys: Sh['sys']): SiemEvent[] {
  return siemIndexes({ sys }).flatMap((i) => decodeEvents(sys.fs[`${DIR}/idx/${i}.json`]?.c));
}
export function alertsOf(sys: Sh['sys']): SiemAlert[] {
  try {
    return JSON.parse(sys.fs[`${DIR}/alerts.json`]?.c ?? '[]');
  } catch {
    return [];
  }
}
function saveAlerts(sh: Sh, a: SiemAlert[]) {
  const f = sh.sys.fs[`${DIR}/alerts.json`];
  if (f) f.c = JSON.stringify(a, null, 1);
  sh.cli.changed = true;
}
export function action(sh: Sh, act: string, target: string, detail = '') {
  const f = sh.sys.fs[`${DIR}/actions.log`];
  if (f) f.c = (f.c ?? '') + `${now(sh)} user=${sh.user} action=${act} target=${target}${detail ? ` detail="${detail}"` : ''}\n`;
  sh.sys.clock += 1000;
  sh.cli.changed = true;
}
function opts(a: string[], valued: string[]) {
  const o: Record<string, string | true> = {};
  const rest: string[] = [];
  for (let i = 0; i < a.length; i++) {
    if (valued.includes(a[i])) o[a[i]] = a[++i] ?? '';
    else if (a[i].startsWith('--') && a[i].includes('=')) o[a[i].split('=')[0]] = a[i].slice(a[i].indexOf('=') + 1);
    else if (a[i].startsWith('--')) o[a[i]] = true;
    else rest.push(a[i]);
  }
  return { o, rest };
}
const SIEM_HELP = `siem – simulated SIEM console
  siem dashboard                      overview: indexes, alert queue, top sources
  siem indexes                        list indexes and event counts
  siem fields INDEX                   list fields seen in an index
  siem search [--csv] [--limit N] 'QUERY'
       QUERY: index=fw action=deny dest_port>1000 user IN (a,b) NOT src=10.* earliest=-24h "text"
              | stats count dc(f) sum(f) avg(f) values(f) min(f) max(f) [by f1,f2]
              | top [limit=N] f | rare f | sort -count | head N | tail N | table f1 f2 | dedup f
              | where count>5 | eval n=len(query) | delta _time as gap | rename a as b | reverse
  siem save NAME 'QUERY'  |  siem saved  |  siem run NAME
  siem alerts [--status new|in-progress|closed|escalated]
  siem alert ID                       show one alert
  siem alert ID --status S [--disposition true-positive|false-positive|benign] [--owner U] [--note TEXT]
`;
C.siem = (sh, a) => {
  if (!has(sh, 'siem-cli')) return fail("Command 'siem' not found (this host is not a SOC analyst workstation)", 127);
  const sub = a[0] ?? 'help';
  const all = () => siemEvents(sh.sys);
  if (sub === 'help' || sub === '-h' || sub === '--help') return ok(SIEM_HELP);
  if (sub === 'indexes') {
    const idx = siemIndexes(sh);
    return ok(`INDEX            EVENTS  EARLIEST               LATEST\n${idx.map((i) => {
      const ev = decodeEvents(sh.sys.fs[`${DIR}/idx/${i}.json`]?.c);
      const ts = ev.map((e) => e._time);
      return `${i.padEnd(16)} ${String(ev.length).padStart(6)}  ${ts.length ? iso(Math.min(...ts)) : '-'}   ${ts.length ? iso(Math.max(...ts)) : '-'}`;
    }).join('\n')}\n`);
  }
  if (sub === 'fields') {
    const ev = decodeEvents(sh.sys.fs[`${DIR}/idx/${a[1]}.json`]?.c);
    if (!a[1] || !ev.length) return fail(`siem: no such index "${a[1] ?? ''}" (siem indexes)`);
    const f = new Map<string, Set<string>>();
    for (const e of ev) for (const [k, v] of Object.entries(e)) if (!k.startsWith('_')) (f.get(k) ?? f.set(k, new Set()).get(k)!).add(String(v));
    return ok(`FIELD              DISTINCT  EXAMPLES\n${[...f].map(([k, v]) => `${k.padEnd(18)} ${String(v.size).padStart(8)}  ${[...v].slice(0, 3).join(', ').slice(0, 70)}`).join('\n')}\n`);
  }
  if (sub === 'search' || sub === 'run') {
    const { o, rest } = opts(a.slice(1), ['--limit']);
    let q = rest.join(' ');
    if (sub === 'run') {
      const s = sh.sys.fs[`${DIR}/saved/${rest[0]}.spl`]?.c;
      if (s === undefined) return fail(`siem: no saved search "${rest[0] ?? ''}" (siem saved)`);
      q = s.trim();
    }
    if (!q.trim()) return fail("usage: siem search 'index=… | stats count by …'");
    const r = runQuery(all(), q);
    if (typeof r === 'string') return fail(`siem: ${r}`);
    sh.sys.clock += 500;
    return ok(formatResult(r, { csv: !!o['--csv'], limit: o['--limit'] ? Number(o['--limit']) : undefined }));
  }
  if (sub === 'save') {
    const [name, ...q] = a.slice(1);
    if (!name || !/^[\w-]+$/.test(name) || !q.length) return fail("usage: siem save NAME 'QUERY'   (NAME: letters, digits, - _)");
    const r = runQuery(all(), q.join(' '));
    if (typeof r === 'string') return fail(`siem: not saved – ${r}`);
    sh.sys.fs[`${DIR}/saved/${name}.spl`] = { t: 'f', mode: 0o644, uid: 0, gid: 0, c: q.join(' ') + '\n', m: sh.sys.clock };
    sh.cli.changed = true;
    return ok(`Saved search "${name}" (${r.rows.length} result(s) right now).\n`);
  }
  if (sub === 'saved') {
    const s = Object.keys(sh.sys.fs).filter((p) => p.startsWith(`${DIR}/saved/`) && p.endsWith('.spl'));
    return ok(s.length ? s.map((p) => `${p.slice(DIR.length + 7, -4).padEnd(24)} ${sh.sys.fs[p].c!.trim()}`).join('\n') + '\n' : 'No saved searches.\n');
  }
  if (sub === 'alerts') {
    const { o } = opts(a.slice(1), ['--status']);
    const al = alertsOf(sh.sys).filter((x) => !o['--status'] || x.status === o['--status']);
    return ok(`ID        TIME                  SEV       STATUS       RULE\n${al.map((x) => `${x.id.padEnd(9)} ${iso(x.time)}  ${x.severity.padEnd(9)} ${x.status.padEnd(12)} ${x.rule}`).join('\n')}\n${al.length} alert(s)\n`);
  }
  if (sub === 'alert') {
    const id = a[1];
    const al = alertsOf(sh.sys);
    const x = al.find((y) => y.id.toLowerCase() === (id ?? '').toLowerCase());
    if (!x) return fail(`siem: no alert "${id ?? ''}" (siem alerts)`);
    const { o } = opts(a.slice(2), ['--status', '--disposition', '--owner', '--note']);
    if (!Object.keys(o).length) return ok(`Alert ${x.id}  [${x.severity.toUpperCase()}]  ${x.rule}\n  Time:        ${iso(x.time)}\n  Host:        ${x.host ?? '-'}\n  User:        ${x.user ?? '-'}\n  Source:      ${x.src ?? '-'}\n  Summary:     ${x.summary}\n  Status:      ${x.status}${x.disposition ? ` (${x.disposition})` : ''}\n  Owner:       ${x.owner ?? '-'}\n${(x.notes ?? []).map((n) => `  Note:        ${n}`).join('\n')}\n`);
    if (o['--status'] !== undefined) {
      if (!['new', 'in-progress', 'closed', 'escalated'].includes(String(o['--status']))) return fail('siem: --status must be new, in-progress, closed or escalated');
      x.status = o['--status'] as SiemAlert['status'];
    }
    if (o['--disposition'] !== undefined) {
      if (!['true-positive', 'false-positive', 'benign'].includes(String(o['--disposition']))) return fail('siem: --disposition must be true-positive, false-positive or benign');
      x.disposition = o['--disposition'] as SiemAlert['disposition'];
    }
    if (x.status === 'closed' && !x.disposition) return fail('siem: a closed alert needs a --disposition');
    if (o['--owner'] !== undefined) x.owner = String(o['--owner']);
    if (o['--note'] !== undefined) x.notes = [...(x.notes ?? []), `${now(sh)} ${sh.user}: ${o['--note']}`];
    saveAlerts(sh, al);
    action(sh, 'alert-update', x.id, `status=${x.status} disposition=${x.disposition ?? ''}`);
    return ok(`Alert ${x.id} updated: status=${x.status}${x.disposition ? ` disposition=${x.disposition}` : ''}\n`);
  }
  if (sub === 'dashboard') {
    const ev = all();
    const idx = siemIndexes(sh).map((i) => `${i}: ${ev.filter((e) => e.index === i).length}`).join('   ');
    const al = alertsOf(sh.sys);
    const sev = ['critical', 'high', 'medium', 'low'].map((s) => `${s} ${al.filter((x) => x.severity === s && x.status !== 'closed').length}`).join(' · ');
    const src = new Map<string, number>();
    ev.forEach((e) => e.src && src.set(String(e.src), (src.get(String(e.src)) ?? 0) + 1));
    const top = [...src].sort((x, y) => y[1] - x[1]).slice(0, 5);
    return ok(`SIEM dashboard (simulated)\n  Events by index:  ${idx}\n  Open alerts:      ${sev}\n  Alert queue:\n${al.filter((x) => x.status !== 'closed').slice(0, 8).map((x) => `    ${x.id}  ${x.severity.padEnd(8)} ${x.rule}`).join('\n') || '    (empty)'}\n  Top sources:\n${top.map(([s, n]) => `    ${s.padEnd(16)} ${n}`).join('\n')}\n`);
  }
  return fail(`siem: unknown subcommand "${sub}"\n${SIEM_HELP}`);
};

// ---------------------------------------------------------------- EDR
function procTree(ev: SiemEvent[], host: string, root?: string): string {
  const ps = ev.filter((e) => e.index === 'edr' && String(e.host).toLowerCase() === host.toLowerCase() && e.pid !== undefined).sort((x, y) => x._time - y._time);
  if (!ps.length) return `No process telemetry for ${host}.\n`;
  const kids = new Map<string, SiemEvent[]>();
  for (const p of ps) (kids.get(String(p.ppid)) ?? kids.set(String(p.ppid), []).get(String(p.ppid))!).push(p);
  const pids = new Set(ps.map((p) => String(p.pid)));
  const roots = root ? ps.filter((p) => String(p.pid) === root) : ps.filter((p) => !pids.has(String(p.ppid)));
  const out: string[] = [];
  const walk = (p: SiemEvent, d: number) => {
    out.push(`${'  '.repeat(d)}${d ? '└─ ' : ''}[${p.pid}] ${p.image}  (${p.user ?? '?'})  ${iso(p._time)}${p.alert ? `  !! ${p.alert}` : ''}\n${'  '.repeat(d)}${d ? '   ' : ''}     ${p.cmdline ?? ''}`);
    for (const k of kids.get(String(p.pid)) ?? []) walk(k, d + 1);
  };
  roots.forEach((r) => walk(r, 0));
  return out.join('\n') + '\n';
}
C.edr = (sh, a): Out => {
  if (!has(sh, 'edr-console')) return fail("Command 'edr' not found (this host is not a SOC analyst workstation)", 127);
  const sub = a[0] ?? 'help';
  const topo = sh.cli.topo;
  const find = (h: string) => topo.devices.find((d) => d.edr && d.hostname.toLowerCase() === (h ?? '').toLowerCase());
  const me = sh.cli.dev.ifaces.find((i) => i.ip)?.ip ?? '';
  if (sub === 'help') return ok('edr – simulated EDR console\n  edr hosts\n  edr alerts\n  edr tree HOST [PID]\n  edr isolate HOST       network-contain a host (only the EDR console can reach it)\n  edr release HOST\n  edr kill HOST PID\n  edr quarantine HOST PATH\n');
  if (sub === 'hosts') return ok(`HOST             IP               STATUS\n${topo.devices.filter((d) => d.edr).map((d) => `${d.hostname.padEnd(16)} ${(d.ifaces.find((i) => i.ip)?.ip ?? '').padEnd(16)} ${d.edr!.isolated ? 'ISOLATED' : 'online'}`).join('\n')}\n`);
  if (sub === 'alerts') {
    const ev = siemEvents(sh.sys).filter((e) => e.index === 'edr' && e.alert).sort((x, y) => x._time - y._time);
    return ok(ev.length ? ev.map((e) => `${iso(e._time)}  ${String(e.host).padEnd(12)} ${String(e.severity ?? 'medium').padEnd(8)} ${e.alert}  [pid ${e.pid} ${e.image}]`).join('\n') + '\n' : 'No EDR alerts.\n');
  }
  if (sub === 'tree') return a[1] ? ok(procTree(siemEvents(sh.sys), a[1], a[2])) : fail('usage: edr tree HOST [PID]');
  const d = find(a[1]);
  if (['isolate', 'release', 'kill', 'quarantine'].includes(sub) && !d) return fail(`edr: unknown endpoint "${a[1] ?? ''}" (edr hosts)`);
  if (sub === 'isolate') {
    if (d!.edr!.isolated) return ok(`${d!.hostname} is already isolated.\n`);
    d!.edr = { ...d!.edr!, isolated: true, allow: [me] };
    action(sh, 'isolate', d!.hostname);
    return ok(`${d!.hostname}: network isolation ENABLED – only the EDR console (${me}) can communicate with it.\n`);
  }
  if (sub === 'release') {
    d!.edr = { ...d!.edr!, isolated: false, allow: [] };
    action(sh, 'release', d!.hostname);
    return ok(`${d!.hostname}: network isolation removed.\n`);
  }
  if (sub === 'kill') {
    if (!a[2]) return fail('usage: edr kill HOST PID');
    const p = siemEvents(sh.sys).find((e) => e.index === 'edr' && String(e.host).toLowerCase() === d!.hostname.toLowerCase() && String(e.pid) === a[2]);
    if (!p) return fail(`edr: no process ${a[2]} on ${d!.hostname}`);
    action(sh, 'kill', d!.hostname, `pid=${a[2]} image=${p.image}`);
    return ok(`Terminated ${p.image} (pid ${a[2]}) on ${d!.hostname}.\n`);
  }
  if (sub === 'quarantine') {
    if (!a[2]) return fail('usage: edr quarantine HOST PATH');
    action(sh, 'quarantine', d!.hostname, `path=${a.slice(2).join(' ')}`);
    return ok(`Quarantined ${a.slice(2).join(' ')} on ${d!.hostname}.\n`);
  }
  return fail(`edr: unknown subcommand "${sub}" (edr help)`);
};

// ---------------------------------------------------------------- threat intel & IOC helpers
C.ti = (sh, a) => {
  if (!has(sh, 'siem-cli')) return fail("Command 'ti' not found", 127);
  if (a[0] !== 'lookup' || a.length < 2) return fail('usage: ti lookup VALUE…   (local threat-intelligence feed /var/siem/intel.csv)');
  const rows = (sh.sys.fs[`${DIR}/intel.csv`]?.c ?? '').split('\n').slice(1).filter(Boolean).map((l) => l.split(','));
  return ok(a.slice(1).map((v) => {
    const q = refang(v).toLowerCase();
    const r = rows.find((x) => x[0].toLowerCase() === q);
    return r ? `${v}: ${r[2].toUpperCase()}  type=${r[1]}  source=${r[3]}  ${r.slice(4).join(',')}` : `${v}: no match in the feed (unknown is not the same as benign)`;
  }).join('\n') + '\n');
};
export const defang = (s: string) => s.replace(/\bhttp(s?):\/\//gi, 'hxxp$1://').replace(/(\d+)\.(\d+)\.(\d+)\.(\d+)/g, '$1.$2.$3[.]$4').replace(/\b([a-z0-9-]+)\.([a-z]{2,})(?=[/\s:]|$)/gim, '$1[.]$2').replace(/@/g, '[@]');
export const refang = (s: string) => s.replace(/\[\.\]/g, '.').replace(/\[@\]/g, '@').replace(/hxxp/gi, 'http');
C.defang = (_sh, a, stdin) => ok(defang(a.length ? a.join(' ') + '\n' : stdin));
C.refang = (_sh, a, stdin) => ok(refang(a.length ? a.join(' ') + '\n' : stdin));

// ---------------------------------------------------------------- date (-u, -d STRING, +FORMAT)
const MON3 = ['jan', 'feb', 'mar', 'apr', 'may', 'jun', 'jul', 'aug', 'sep', 'oct', 'nov', 'dec'];
export function parseDateStr(s: string): number {
  const x = s.trim();
  let m = x.match(/^@(\d+)$/);
  if (m) return Number(m[1]) * 1000;
  m = x.match(/^(\d{4})-(\d{2})-(\d{2})[ T](\d{1,2}):(\d{2})(?::(\d{2}))?\s*(Z|UTC|[+-]\d{2}:?\d{2})?$/i);
  if (m) {
    const off = !m[7] || /^(z|utc)$/i.test(m[7]) ? 'Z' : `${m[7].slice(0, 3)}:${m[7].slice(-2)}`;
    return Date.parse(`${m[1]}-${m[2]}-${m[3]}T${m[4].padStart(2, '0')}:${m[5]}:${m[6] ?? '00'}${off}`);
  }
  m = x.match(/^(\d{1,2})\/(\w{3})\/(\d{4}):(\d{2}):(\d{2}):(\d{2})\s*([+-]\d{4})$/);
  if (m && MON3.includes(m[2].toLowerCase())) return Date.parse(`${m[3]}-${String(MON3.indexOf(m[2].toLowerCase()) + 1).padStart(2, '0')}-${m[1].padStart(2, '0')}T${m[4]}:${m[5]}:${m[6]}${m[7].slice(0, 3)}:${m[7].slice(3)}`);
  m = x.match(/^(\d{1,2})\/(\d{1,2})\/(\d{4})\s+(\d{1,2}):(\d{2}):(\d{2})\s*(AM|PM)?\s*([+-]\d{4}|Z|UTC)?$/i);
  if (m) {
    let h = Number(m[4]);
    if (m[7]) h = (h % 12) + (m[7].toUpperCase() === 'PM' ? 12 : 0);
    const off = !m[8] || /^(z|utc)$/i.test(m[8]) ? 'Z' : `${m[8].slice(0, 3)}:${m[8].slice(3)}`;
    return Date.parse(`${m[3]}-${m[1].padStart(2, '0')}-${m[2].padStart(2, '0')}T${String(h).padStart(2, '0')}:${m[5]}:${m[6]}${off}`);
  }
  const t = Date.parse(x);
  return t;
}
C.date = (sh, a) => {
  let t = sh.sys.clock;
  let fmt: string | undefined;
  for (let i = 0; i < a.length; i++) {
    if (a[i] === '-d' || a[i] === '--date') {
      const v = a[++i] ?? '';
      t = parseDateStr(v);
      if (isNaN(t)) return fail(`date: invalid date '${v}'  (simulated: ISO "YYYY-MM-DD HH:MM:SS ±HHMM", "@EPOCH", "DD/Mon/YYYY:HH:MM:SS ±HHMM", "M/D/YYYY h:mm:ss AM ±HHMM")`);
    } else if (a[i].startsWith('--date=')) t = parseDateStr(a[i].slice(7));
    else if (a[i].startsWith('+')) fmt = a[i].slice(1);
  }
  if (isNaN(t)) return fail('date: invalid date');
  const d = new Date(t);
  const p = (n: number) => String(n).padStart(2, '0');
  if (!fmt) return ok(d.toUTCString().replace('GMT', 'UTC') + '\n');
  const out = fmt.replace(/%([YmdHMSsFTZ%])/g, (_, c) => ({ Y: String(d.getUTCFullYear()), m: p(d.getUTCMonth() + 1), d: p(d.getUTCDate()), H: p(d.getUTCHours()), M: p(d.getUTCMinutes()), S: p(d.getUTCSeconds()), s: String(Math.floor(t / 1000)), F: d.toISOString().slice(0, 10), T: d.toISOString().slice(11, 19), Z: 'UTC', '%': '%' })[c as 'Y']!);
  return ok(out + '\n');
};
