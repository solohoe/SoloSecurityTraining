// Phase 4B commands: nmap, a full curl (methods, data, headers, cookies, -i/-I) routed into the
// ShopLab training web app, a password-policy auditor, and a CVSS v3.1 calculator. These support the
// ETH labs, whose objectives are assessment and remediation (scope, discovery, finding, scoring,
// fixing, retesting, reporting) rather than attacking real systems.
import { connectService } from '../../engine/network';
import type { Device } from '../../engine/types';
import { runLinux as legacyLinux } from '../../cli/hostCli';
import { hex, sha256 } from './hash';
import { nmap } from './nmap';
import { COMMANDS, fail, isRoot, ok, readFile, writeFile, type Out, type Sh } from './shell';
import { log } from './sys';
import { handle, statusText, webLoad, webRunning, type HttpReq } from './webapp';
import { PKGS } from './cmdSystem';

const C = COMMANDS;
Object.assign(PKGS, { nmap: { bin: 'nmap' }, 'mysql-server': { name: 'mysql', description: 'MySQL Community Server', exec: '/usr/sbin/mysqld', port: 3306, proto: 'tcp' } });

C.nmap = (sh, a) => {
  if (!sh.sys.installed.includes('nmap')) return fail("Command 'nmap' not found, but can be installed with:\nsudo apt install nmap", 127);
  return nmap(sh, a);
};

// ---------------- systemctl hook: the web app loads its config on (re)start ----------------
const baseSystemctl = C.systemctl;
C.systemctl = (sh, a, stdin) => {
  const r = baseSystemctl(sh, a, stdin);
  const code = typeof r === 'string' ? 0 : r.code;
  const op = a.find((x) => !x.startsWith('-'));
  if (a.some((x) => /^webapp(\.service)?$/.test(x)) && isRoot(sh) && code === 0) {
    if (['restart', 'start', 'reload', 'reload-or-restart'].includes(op ?? '')) webLoad(sh.sys);
    if (op === 'stop') delete sh.sys.webLive;
    sh.cli.changed = true;
  }
  return r;
};

// ---------------- curl (into the ShopLab training app) ----------------
const WITH_ARG = new Set(['-X', '--request', '-d', '--data', '--data-raw', '--data-urlencode', '-H', '--header', '-b', '--cookie', '-c', '--cookie-jar', '-u', '--user', '-o', '--output', '--cacert', '-A', '--user-agent', '-e', '--referer', '-m', '--max-time', '-w']);
function parseUrl(u: string) {
  const m = u.match(/^(?:(https?):\/\/)?([^/:?#]+)(?::(\d+))?([^?#]*)(?:\?([^#]*))?/);
  if (!m) return null;
  return { scheme: m[1] ?? 'http', host: m[2], port: m[3] ? Number(m[3]) : m[1] === 'https' ? 443 : 80, path: m[4] || '/', qs: m[5] ?? '' };
}
const dec = (x: string) => {
  try {
    return decodeURIComponent(x.replace(/\+/g, ' '));
  } catch {
    return x;
  }
};
const form = (s: string) => Object.fromEntries(s.split('&').filter(Boolean).map((kv) => [dec(kv.split('=')[0]), dec(kv.split('=').slice(1).join('='))]));
function resolveHost(sh: Sh, host: string): string | undefined {
  if (/^\d+\.\d+\.\d+\.\d+$/.test(host)) return host;
  const hl = (sh.sys.fs['/etc/hosts']?.c ?? '').split('\n').map((l) => l.replace(/#.*/, '').trim().split(/\s+/)).find((p) => p.slice(1).some((n) => n.toLowerCase() === host.toLowerCase()));
  if (hl) return hl[0];
  const dns = sh.cli.topo.devices.flatMap((d) => d.dnsRecords ?? []).find((r) => r.name.toLowerCase() === host.toLowerCase());
  if (dns) return dns.ip;
  return sh.cli.topo.devices.find((d) => d.hostname.toLowerCase() === host.toLowerCase())?.ifaces.find((i) => i.ip)?.ip;
}
C.curl = (sh, a, stdin) => {
  let url: string | undefined;
  const o: Record<string, string[]> = {};
  const flags = new Set<string>();
  for (let i = 0; i < a.length; i++) {
    const x = a[i];
    if (WITH_ARG.has(x)) (o[x] ??= []).push(a[++i] ?? '');
    else if (/^-[a-zA-Z]{2,}$/.test(x)) x.slice(1).split('').forEach((f) => flags.add('-' + f));
    else if (x.startsWith('-')) flags.add(x);
    else url ??= x;
  }
  const get = (...k: string[]) => k.flatMap((x) => o[x] ?? []);
  if (!url) return fail("curl: try 'curl --help' or 'curl --manual' for more information", 2);
  if (/\s/.test(url)) return fail('curl: (3) URL using bad/illegal format or missing URL\n(hint: URL-encode spaces as %20, or use -G --data-urlencode)', 3);
  const u = parseUrl(url);
  if (!u) return fail('curl: (3) URL using bad/illegal format or missing URL', 3);
  const ip = resolveHost(sh, u.host);
  const dev: Device | undefined = ip ? sh.cli.topo.devices.find((d) => d.ifaces.some((i) => i.ip === ip)) : undefined;
  const webPort = dev?.sys?.units.find((x) => x.name === 'webapp')?.port;
  if (!dev || !webRunning(dev.sys) || webPort !== u.port || u.scheme === 'https') {
    // everything else: the networking-layer curl (static pages, TLS verification, errors)
    const keep = a.filter((x, i) => ['-k', '--insecure', '--cacert'].includes(x) || a[i - 1] === '--cacert' || x === url);
    const q = keep.map((x) => (/[\s"']/.test(x) ? `"${x}"` : x)).join(' ');
    let out = legacyLinux(sh.cli, `curl ${q}`);
    const bad = /^curl: \(/.test(out);
    if ((flags.has('-I') || flags.has('-i')) && !bad) out = `HTTP/1.1 200 OK\nServer: ${dev?.services?.find((s) => s.port === u.port)?.name ?? 'httpd'}\nContent-Type: text/html\n\n${flags.has('-I') ? '' : out}`;
    if (get('-o', '--output')[0] && !bad) {
      const e = writeFile(sh, get('-o', '--output')[0], out + '\n');
      if (e) return fail(e);
      return ok('');
    }
    return { out: bad ? '' : out + '\n', err: bad ? out + '\n' : '', code: bad ? 7 : 0 };
  }
  const c = connectService(sh.cli.topo, sh.cli.dev.id, ip!, 'tcp', u.port, { learnArp: false });
  if (!c.ok) return fail(c.refused ? `curl: (7) Failed to connect to ${u.host} port ${u.port} after 0 ms: Connection refused` : `curl: (28) Failed to connect to ${u.host} port ${u.port} after 3001 ms: Timeout was reached`, 7);
  let data = [...get('-d', '--data', '--data-raw'), ...get('--data-urlencode').map((x) => (x.includes('=') ? `${x.split('=')[0]}=${encodeURIComponent(x.split('=').slice(1).join('='))}` : encodeURIComponent(x)))].join('&');
  if (data.startsWith('@')) {
    const r = readFile(sh, data.slice(1));
    if ('e' in r) return fail('curl: (26) Failed to open/read local data from file/application');
    data = r.c.trim();
  }
  let method = get('-X', '--request')[0]?.toUpperCase() ?? (data && !flags.has('-G') ? 'POST' : flags.has('-I') ? 'HEAD' : 'GET');
  let qs = u.qs;
  if (flags.has('-G') && data) {
    qs = [qs, data].filter(Boolean).join('&');
    data = '';
    if (method === 'POST') method = 'GET';
  }
  const headers: Record<string, string> = {};
  for (const h of get('-H', '--header')) {
    const [k, ...v] = h.split(':');
    headers[k.trim().toLowerCase()] = v.join(':').trim();
  }
  const cookies: Record<string, string> = {};
  for (const b of get('-b', '--cookie')) {
    if (!b.includes('=')) {
      const r = readFile(sh, b);
      if (!('e' in r)) for (const l of r.c.split('\n')) if (l.includes('=') && !l.startsWith('#')) cookies[l.split('=')[0].trim()] = l.split('=').slice(1).join('=').trim();
    } else for (const kv of b.split(';')) if (kv.includes('=')) cookies[kv.split('=')[0].trim()] = kv.split('=').slice(1).join('=').trim();
  }
  if (headers.cookie) for (const kv of headers.cookie.split(';')) if (kv.includes('=')) cookies[kv.split('=')[0].trim()] = kv.split('=').slice(1).join('=').trim();
  const req: HttpReq = { method, path: u.path, query: form(qs), headers, cookies, body: form(data) };
  let res = handle(dev.sys!, req);
  if (flags.has('-L') && res.status === 302) {
    const loc = res.headers.find((h) => h[0] === 'Location')?.[1] ?? '/';
    for (const kv of res.headers.filter((h) => h[0] === 'Set-Cookie').map((h) => h[1].split(';')[0])) cookies[kv.split('=')[0]] = kv.split('=').slice(1).join('=');
    res = handle(dev.sys!, { ...req, method: 'GET', path: loc, query: {}, body: {}, cookies });
  }
  log(dev.sys!, 'webapp', `${sh.cli.dev.ifaces.find((i) => i.ip)?.ip} "${method} ${u.path}${qs ? '?' + qs : ''} HTTP/1.1" ${res.status} ${res.body.length}`, 6);
  const jar = get('-c', '--cookie-jar')[0];
  if (jar) {
    const prev = (() => {
      const r = readFile(sh, jar);
      return 'e' in r ? '' : r.c;
    })();
    const all = Object.fromEntries(prev.split('\n').filter((l) => l.includes('=') && !l.startsWith('#')).map((l) => [l.split('=')[0], l.split('=').slice(1).join('=')]));
    for (const h of res.headers.filter((x) => x[0] === 'Set-Cookie')) {
      const kv = h[1].split(';')[0];
      all[kv.split('=')[0]] = kv.split('=').slice(1).join('=');
    }
    writeFile(sh, jar, `# Netscape HTTP Cookie File (simplified: name=value)\n${Object.entries(all).map(([k, v]) => `${k}=${v}`).join('\n')}\n`, false, 0o600);
  }
  const head = `HTTP/1.1 ${res.status} ${statusText(res.status)}\n${res.headers.map(([k, v]) => `${k}: ${v}`).join('\n')}\nContent-Length: ${res.body.length}\n`;
  const text = flags.has('-I') || method === 'HEAD' ? head : flags.has('-i') ? `${head}\n${res.body}` : res.body;
  const of = get('-o', '--output')[0];
  if (of) {
    const payload = flags.has('-I') || method === 'HEAD' ? head : flags.has('-i') ? `${head}\n${res.body}` : res.body;
    const e = writeFile(sh, of, payload.endsWith('\n') ? payload : payload + '\n');
    if (e) return fail(`curl: (23) Failure writing output to destination\n${e}`);
    return ok('');
  }
  void stdin;
  return ok(text.endsWith('\n') ? text : text + '\n');
};

// ---------------- pwaudit: password-policy auditor (defensive, ETH-011) ----------------
// Reports how many of an /etc/shadow-style file's accounts use a password on a common-weak list, so a
// defender can measure policy compliance and force resets. It checks only the lab's own planted hashes
// against a small fixed list of widely published weak passwords; it is not a general cracking tool.
export const simHash = (salt: string, pw: string) => `$sim256$${salt}$${hex(sha256(salt + pw))}`;
const WEAK = ['password', 'Password1', 'password1', 'P@ssw0rd', 'admin', 'admin123', 'letmein', 'welcome', 'Welcome1', 'changeme', 'qwerty', 'summer', 'Summer2026', 'Company123', 'spring2026', '123456', 'iloveyou', 'monkey', 'dragon', 'football'];
function matches(h: string, pw: string): boolean {
  const m = h.match(/^\$sim256\$([^$]+)\$([0-9a-f]{64})$/);
  return !!m && hex(sha256(m[1] + pw)) === m[2];
}
C.pwaudit = (sh, a) => {
  if (!sh.sys.installed.includes('pwaudit') && !sh.sys.fs['/usr/local/bin/pwaudit']) return fail('pwaudit: command not found', 127);
  const min = Number((a.find((x) => x.startsWith('--min-length='))?.split('=')[1]) ?? 12);
  const file = a.find((x) => !x.startsWith('-'));
  if (!file) return fail('usage: pwaudit [--min-length=N] FILE   (FILE: username:hash[:…] per line; defensive weak-password check)');
  const r = readFile(sh, file);
  if ('e' in r) return fail(`pwaudit: ${r.e}`);
  if (!isRoot(sh) && /\/etc\/shadow$/.test(file)) return fail(`pwaudit: cannot read ${file}: Permission denied`);
  const rows = r.c.split('\n').filter((l) => l.includes(':') && !l.startsWith('#'));
  const weakUsers: { user: string; pw: string }[] = [];
  const noHash: string[] = [];
  for (const l of rows) {
    const [user, hash] = l.split(':');
    if (!hash || hash === '*' || hash === '!') {
      if (hash === '') noHash.push(user);
      continue;
    }
    const hit = WEAK.find((pw) => matches(hash, pw));
    if (hit) weakUsers.push({ user, pw: hit });
  }
  log(sh.sys, 'pwaudit', `audited ${file}: ${rows.length} accounts, ${weakUsers.length} weak`, 6);
  const out = [
    `pwaudit – password policy audit of ${file}`,
    `Accounts checked: ${rows.length}   Minimum length policy: ${min}`,
    '',
    weakUsers.length ? `Accounts using a commonly-breached password (${weakUsers.length}):` : 'No accounts use a password from the common-weak list.',
    ...weakUsers.map((w) => `  [WEAK] ${w.user.padEnd(16)} matches common password "${w.pw}" (${w.pw.length} chars)${w.pw.length < min ? ' – below minimum length' : ''}`),
    ...(noHash.length ? ['', `Accounts with NO password set (${noHash.length}): ${noHash.join(', ')}`] : []),
    '',
    `Recommendation: force a reset for the ${weakUsers.length} weak account(s), enforce a ${min}-char minimum, screen new passwords against a breached-password list (NIST SP 800-63B), and enable MFA.`,
  ];
  return ok(out.join('\n') + '\n');
};

// ---------------- cvss: CVSS v3.1 base score calculator ----------------
const CVSS_W: Record<string, Record<string, number>> = {
  AV: { N: 0.85, A: 0.62, L: 0.55, P: 0.2 },
  AC: { L: 0.77, H: 0.44 },
  PR: { N: 0.85, L: 0.62, H: 0.27 },
  PRc: { N: 0.85, L: 0.68, H: 0.5 },
  UI: { N: 0.85, R: 0.62 },
  CIA: { H: 0.56, L: 0.22, N: 0 },
};
const rup = (x: number) => Math.ceil(x * 10) / 10;
export function cvssScore(vec: string): { score: number; severity: string } | null {
  const kv: Record<string, string> = {};
  for (const part of vec.replace(/^CVSS:3\.[01]\//, '').split('/')) {
    const [k, v] = part.split(':');
    if (k && v) kv[k] = v;
  }
  for (const k of ['AV', 'AC', 'PR', 'UI', 'S', 'C', 'I', 'A']) if (!kv[k]) return null;
  const scope = kv.S === 'C';
  const pr = (scope ? CVSS_W.PRc : CVSS_W.PR)[kv.PR];
  if (CVSS_W.AV[kv.AV] === undefined || CVSS_W.AC[kv.AC] === undefined || pr === undefined || CVSS_W.UI[kv.UI] === undefined) return null;
  const iscBase = 1 - (1 - CVSS_W.CIA[kv.C]) * (1 - CVSS_W.CIA[kv.I]) * (1 - CVSS_W.CIA[kv.A]);
  const impact = scope ? 7.52 * (iscBase - 0.029) - 3.25 * Math.pow(iscBase - 0.02, 15) : 6.42 * iscBase;
  const expl = 8.22 * CVSS_W.AV[kv.AV] * CVSS_W.AC[kv.AC] * pr * CVSS_W.UI[kv.UI];
  let score: number;
  if (impact <= 0) score = 0;
  else score = scope ? rup(Math.min(1.08 * (impact + expl), 10)) : rup(Math.min(impact + expl, 10));
  const sev = score === 0 ? 'None' : score < 4 ? 'Low' : score < 7 ? 'Medium' : score < 9 ? 'High' : 'Critical';
  return { score: Math.round(score * 10) / 10, severity: sev };
}
C.cvss = (sh, a) => {
  const vec = a.find((x) => x.includes(':'));
  if (!vec) return fail('usage: cvss CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H');
  const r = cvssScore(vec);
  if (!r) return fail(`cvss: could not parse "${vec}"\nExpected a full v3.1 base vector, e.g. CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`);
  return ok(`Vector: ${vec.startsWith('CVSS') ? vec : 'CVSS:3.1/' + vec}\nBase score: ${r.score.toFixed(1)} (${r.severity})\n`);
};
