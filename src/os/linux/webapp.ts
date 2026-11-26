// "ShopLab" – an intentionally vulnerable TRAINING web application running on simulated Linux hosts.
// Its security behaviour is controlled by /opt/webapp/app.conf (loaded when the webapp service starts),
// so testers can find and demonstrate flaws with curl and defenders can fix them and retest.
// The flaws are modelled on real OWASP Top 10 classes; the "code" is a simulation, not PHP/Python.
import type { LinuxSys } from '../../engine/types';
import { hex, sha256 } from './hash';

export interface WebUser { id: number; username: string; password: string; role: 'user' | 'admin'; email: string }
export interface WebOrder { id: number; userId: number; item: string; total: string }
export interface WebData { users: WebUser[]; orders: WebOrder[]; products: { id: number; name: string; price: string }[]; secrets: Record<string, string>; backupFiles: Record<string, string>; flag: string }
export interface WebConf {
  sql_parameterized: boolean;
  escape_output: boolean;
  check_object_owner: boolean;
  trust_role_cookie: boolean;
  debug: boolean;
  security_headers: boolean;
  directory_listing: boolean;
  server_tokens: boolean;
  secure_cookies: boolean;
  version: string;
}
export const CONF_PATH = '/opt/webapp/app.conf';
export const DATA_PATH = '/opt/webapp/data.json';
export function parseConf(text: string | undefined): WebConf {
  const kv: Record<string, string> = {};
  for (const l of (text ?? '').split('\n')) {
    const m = l.replace(/[#;].*$/, '').match(/^\s*([\w.]+)\s*=\s*(.*?)\s*$/);
    if (m) kv[m[1].toLowerCase()] = m[2].toLowerCase();
  }
  const b = (k: string, d: boolean) => (kv[k] === undefined ? d : ['true', 'yes', 'on', '1'].includes(kv[k]));
  return { sql_parameterized: b('sql_parameterized', true), escape_output: b('escape_output', true), check_object_owner: b('check_object_owner', true), trust_role_cookie: b('trust_role_cookie', false), debug: b('debug', false), security_headers: b('security_headers', true), directory_listing: b('directory_listing', false), server_tokens: b('server_tokens', false), secure_cookies: b('secure_cookies', true), version: kv.version ?? '2.3.1' };
}
export const webData = (s: LinuxSys): WebData | undefined => {
  try {
    return JSON.parse(s.fs[DATA_PATH]?.c ?? '');
  } catch {
    return undefined;
  }
};
/** systemctl (re)start webapp → load the configuration that will be in effect. */
export function webLoad(s: LinuxSys) {
  s.webLive = s.fs[CONF_PATH]?.c ?? '';
}
export const webRunning = (s?: LinuxSys) => !!s && s.units.some((u) => u.name === 'webapp' && u.active === 'active') && s.webLive !== undefined;

export interface HttpReq { method: string; path: string; query: Record<string, string>; headers: Record<string, string>; cookies: Record<string, string>; body: Record<string, string>; basic?: { user: string; pass: string } }
export interface HttpRes { status: number; headers: [string, string][]; body: string }
const STATUS: Record<number, string> = { 200: 'OK', 302: 'Found', 400: 'Bad Request', 401: 'Unauthorized', 403: 'Forbidden', 404: 'Not Found', 500: 'Internal Server Error' };
export const statusText = (n: number) => STATUS[n] ?? '';
export const sessionFor = (u: WebUser) => hex(sha256(`session:${u.id}:${u.username}`)).slice(0, 32);
const esc = (x: string) => x.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');

export function handle(s: LinuxSys, req: HttpReq): HttpRes {
  const c = parseConf(s.webLive);
  const d = webData(s)!;
  const H: [string, string][] = [['Content-Type', 'text/html; charset=utf-8']];
  H.unshift(['Server', c.server_tokens ? `ShopLab/${c.version} Werkzeug/2.0.1 Python/3.8.10` : 'ShopLab']);
  if (c.security_headers) H.push(['Content-Security-Policy', "default-src 'self'"], ['X-Frame-Options', 'DENY'], ['X-Content-Type-Options', 'nosniff'], ['Strict-Transport-Security', 'max-age=31536000'], ['Referrer-Policy', 'no-referrer']);
  const res = (status: number, body: string, extra: [string, string][] = []): HttpRes => ({ status, headers: [...H, ...extra], body });
  const json = (status: number, o: unknown) => ({ status, headers: [...H.filter((h) => h[0] !== 'Content-Type'), ['Content-Type', 'application/json'] as [string, string]], body: JSON.stringify(o, null, 2) });
  const session = d.users.find((u) => sessionFor(u) === req.cookies.session);
  const err = (msg: string, detail: string) =>
    c.debug
      ? res(500, `<h1>Internal Server Error</h1>\n<pre>Traceback (most recent call last):\n  File "/opt/webapp/shop/views.py", line 88, in handler\n    ${detail}\n${msg}\n\nDEBUG = True | DB_PASSWORD=${d.secrets.DB_PASSWORD} | SECRET_KEY=${d.secrets.SECRET_KEY}</pre>`)
      : res(500, '<h1>Internal Server Error</h1><p>Something went wrong. Reference: ERR-' + hex(sha256(msg)).slice(0, 6) + '</p>');
  const p = req.path.replace(/\/+$/, '') || '/';

  if (p === '/') return res(200, `<html><head><title>ShopLab</title></head><body><h1>ShopLab</h1><a href="/products?id=1">Products</a> <a href="/search?q=">Search</a> <a href="/login">Login</a></body></html>`);
  if (p === '/robots.txt') return { status: 200, headers: [...H, ['Content-Type', 'text/plain']], body: 'User-agent: *\nDisallow: /admin\nDisallow: /backup/\n' };
  if (p === '/login') {
    if (req.method !== 'POST') return res(200, '<form method="post" action="/login"><input name="username"><input name="password" type="password"><button>Login</button></form>');
    const u = d.users.find((x) => x.username === req.body.username && x.password === req.body.password);
    if (!u) return res(401, '<p>Invalid username or password</p>');
    const flags = c.secure_cookies ? '; HttpOnly; Secure; SameSite=Strict' : '';
    const extra: [string, string][] = [['Set-Cookie', `session=${sessionFor(u)}; Path=/${flags}`]];
    if (c.trust_role_cookie) extra.push(['Set-Cookie', `role=${u.role}; Path=/${flags}`]);
    return res(302, `<p>Welcome ${esc(u.username)}</p>`, [['Location', '/account'], ...extra]);
  }
  if (p === '/account') {
    if (!session) return res(302, '', [['Location', '/login']]);
    return res(200, `<h1>Account</h1><p>${esc(session.username)} (${session.email}) – role ${session.role}</p><p>Your orders: ${d.orders.filter((o) => o.userId === session.id).map((o) => `<a href="/api/orders/${o.id}">#${o.id}</a>`).join(' ')}</p>`);
  }
  if (p === '/products') {
    const id = req.query.id ?? '';
    if (c.sql_parameterized) {
      if (!/^\d+$/.test(id)) return res(400, '<p>Invalid product id</p>');
      const pr = d.products.find((x) => x.id === Number(id));
      return pr ? res(200, `<h2>${esc(pr.name)}</h2><p>${pr.price}</p>`) : res(404, '<p>No such product</p>');
    }
    const query = `SELECT name, price FROM products WHERE id = ${id}`;
    if ((id.match(/'/g) ?? []).length % 2 === 1) return err(`sqlite3.OperationalError: unrecognized token: "'"`, `cursor.execute("${query}")`);
    const um = id.match(/union\s+(?:all\s+)?select\s+(.+?)\s+from\s+(\w+)/i);
    let rows: string[][] = [];
    const base = id.match(/^\s*(\d+)/);
    if (base) {
      const pr = d.products.find((x) => x.id === Number(base[1]));
      if (pr && !/\b(and|or)\s+1\s*=\s*2/i.test(id)) rows.push([pr.name, pr.price]);
    }
    if (/\bor\s+1\s*=\s*1/i.test(id)) rows = d.products.map((x) => [x.name, x.price]);
    if (um) {
      const cols = um[1].split(',').map((x) => x.trim().toLowerCase());
      if (cols.length !== 2) return err('sqlite3.OperationalError: SELECTs to the left and right of UNION do not have the same number of result columns', `cursor.execute("${query}")`);
      const table = um[2].toLowerCase();
      if (table === 'users') rows.push(...d.users.map((u) => cols.map((k) => String((u as unknown as Record<string, unknown>)[k === 'name' ? 'username' : k] ?? 'NULL'))));
      else if (table === 'orders') rows.push(...d.orders.map((o) => cols.map((k) => String((o as unknown as Record<string, unknown>)[k] ?? 'NULL'))));
      else if (table === 'sqlite_master') rows.push(['products', 'table'], ['users', 'table'], ['orders', 'table']);
      else if (table !== 'products') return err(`sqlite3.OperationalError: no such table: ${table}`, `cursor.execute("${query}")`);
    }
    return rows.length ? res(200, rows.map((r) => `<h2>${r[0]}</h2><p>${r[1]}</p>`).join('\n')) : res(404, '<p>No such product</p>');
  }
  if (p === '/search') {
    const q = req.query.q ?? '';
    return res(200, `<h1>Search</h1><p>Results for: ${c.escape_output ? esc(q) : q}</p><p>0 products found.</p>`);
  }
  const om = p.match(/^\/api\/orders\/(\d+)$/);
  if (om) {
    if (!session) return json(401, { error: 'login required' });
    const o = d.orders.find((x) => x.id === Number(om[1]));
    if (!o) return json(404, { error: 'not found' });
    if (c.check_object_owner && o.userId !== session.id && session.role !== 'admin') return json(403, { error: 'forbidden' });
    const owner = d.users.find((u) => u.id === o.userId)!;
    return json(200, { id: o.id, customer: owner.username, email: owner.email, item: o.item, total: o.total });
  }
  if (p === '/admin') {
    const isAdmin = session?.role === 'admin' || (c.trust_role_cookie && !!session && req.cookies.role === 'admin');
    if (!session) return res(302, '', [['Location', '/login']]);
    if (!isAdmin) return res(403, '<h1>403 Forbidden</h1><p>Administrators only.</p>');
    return res(200, `<h1>Admin console</h1><p>Users: ${d.users.length}</p><p>Maintenance token: ${d.flag}</p>`);
  }
  if (p === '/debug') return c.debug ? res(200, `<h1>Debug</h1><pre>${Object.entries(d.secrets).map(([k, v]) => `${k}=${v}`).join('\n')}\nPYTHONPATH=/opt/webapp</pre>`) : res(404, '<h1>Not Found</h1>');
  if (p === '/backup') {
    if (!c.directory_listing) return res(403, '<h1>403 Forbidden</h1>');
    return res(200, `<html><head><title>Index of /backup/</title></head><body><h1>Index of /backup/</h1><pre>${Object.keys(d.backupFiles).map((f) => `<a href="${f}">${f}</a>`).join('\n')}</pre></body></html>`);
  }
  const bm = p.match(/^\/backup\/(.+)$/);
  if (bm && d.backupFiles[bm[1]] !== undefined) return { status: 200, headers: [...H, ['Content-Type', 'application/octet-stream']], body: d.backupFiles[bm[1]] };
  if (/['"<]/.test(decodeURIComponent(req.path))) return err(`werkzeug.routing.BuildError: Could not build url for endpoint '${req.path}'`, 'return url_for(endpoint)');
  return res(404, '<h1>Not Found</h1><p>The requested URL was not found on the server.</p>');
}
