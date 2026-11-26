// Helpers for Phase 4B ethical-hacking / assessment labs. Every lab runs in an isolated, clearly-labelled
// training lab: the student works from a dedicated assessment workstation against hosts that the scenario
// says are in scope and owned by the training environment.
import type { Rng } from '../../engine/rng';
import type { Device, LinuxSys, Topology } from '../../engine/types';
import { hex, sha256 } from '../../os/linux/hash';
import { simHash } from '../../os/linux/ethcmds';
import { parseConf, sessionFor, type WebConf, type WebData } from '../../os/linux/webapp';
import { addService, sw } from './secCommon';
import { dirAt, fileAt, linuxHost, sysIn } from './linuxCommon';
import { link, mk } from './common';

export { addService, sw };
export const sysOf = sysIn;

/** The student's assessment workstation (nmap, curl, scanner, auditor pre-installed). */
export function workstation(t: Topology, rng: Rng, id: string, ip: string, gw: string | undefined, x: number, y: number): Device {
  const d = linuxHost(t, 'ASSESS01', rng, id, { ip, gw, kind: 'pc', x, y, users: [{ name: 'student', groups: ['sudo', 'adm'] }] });
  d.sys!.installed.push('nmap', 'vulnscan', 'pwaudit');
  dirAt(d.sys!, '/home/student/engagement', 0o755, 'student', 'student');
  return d;
}

/** A host running the ShopLab training web app with a given configuration. */
export function shopHost(t: Topology, name: string, rng: Rng, id: string, ip: string, gw: string | undefined, conf: Partial<WebConf>, data: WebData, x: number, y: number, port = 80): Device {
  const d = linuxHost(t, name, rng, id, { ip, gw, x, y });
  addService(d, 'webapp', port, 'tcp', '/opt/webapp/run');
  const s = d.sys!;
  dirAt(s, '/opt/webapp', 0o755);
  fileAt(s, '/opt/webapp/run', '#!/usr/bin/env python3\n# ShopLab (intentionally vulnerable TRAINING app)\n', 0o755);
  fileAt(s, '/opt/webapp/app.conf', confText(conf));
  fileAt(s, '/opt/webapp/data.json', JSON.stringify(data, null, 2), 0o640);
  s.webLive = confText(conf);
  return d;
}
const B = (v: boolean) => (v ? 'true' : 'false');
export function confText(c: Partial<WebConf>): string {
  const d: WebConf = { sql_parameterized: true, escape_output: true, check_object_owner: true, trust_role_cookie: false, debug: false, security_headers: true, directory_listing: false, server_tokens: false, secure_cookies: true, version: '2.3.1', ...c };
  return `# ShopLab configuration (training)\nversion = ${d.version}\nsql_parameterized = ${B(d.sql_parameterized)}\nescape_output = ${B(d.escape_output)}\ncheck_object_owner = ${B(d.check_object_owner)}\ntrust_role_cookie = ${B(d.trust_role_cookie)}\ndebug = ${B(d.debug)}\nsecurity_headers = ${B(d.security_headers)}\ndirectory_listing = ${B(d.directory_listing)}\nserver_tokens = ${B(d.server_tokens)}\nsecure_cookies = ${B(d.secure_cookies)}\n`;
}
export const liveConf = (t: Topology, id: string): WebConf => parseConf(sysIn(t, id).webLive);
export const liveData = (t: Topology, id: string): WebData => JSON.parse(sysIn(t, id).fs['/opt/webapp/data.json']?.c ?? '{}');

const PEOPLE: [string, string][] = [['Amira', 'Khan'], ['Ben', 'Ortiz'], ['Chen', 'Li'], ['Dana', 'Reed'], ['Eli', 'Park'], ['Farah', 'Noor'], ['Gus', 'Hale'], ['Hana', 'Sato']];
export function shopData(rng: Rng): WebData {
  const [[af, al], [bf, bl]] = rng.shuffle(PEOPLE).slice(0, 2);
  const adminPw = rng.pick(['admin', 'Password1', 'changeme', 'Company123']);
  const flag = 'MAINT-' + hex(sha256(`flag:${rng.int(1, 1e9)}`)).slice(0, 8).toUpperCase();
  const users: WebData['users'] = [
    { id: 1, username: al.toLowerCase(), password: rng.pick(['Riverstone-71', 'Juniper-Lane-4', 'Teal-Harbor-88']), role: 'user', email: `${af.toLowerCase()}.${al.toLowerCase()}@shop.example` },
    { id: 2, username: 'admin', password: adminPw, role: 'admin', email: 'admin@shop.example' },
    { id: 3, username: bl.toLowerCase(), password: rng.pick(['Copper-Finch-5', 'Sage-Meadow-2', 'Quartz-Bay-63']), role: 'user', email: `${bf.toLowerCase()}.${bl.toLowerCase()}@shop.example` },
  ];
  const orders: WebData['orders'] = [
    { id: 1001, userId: 1, item: 'Blue widget (x2)', total: '$38.00' },
    { id: 1002, userId: 3, item: 'Server rack unit', total: '$912.00' },
    { id: 1003, userId: 2, item: 'Support contract', total: '$4,500.00' },
  ];
  return {
    users,
    orders,
    products: [{ id: 1, name: 'Widget', price: '$19.00' }, { id: 2, name: 'Gadget', price: '$29.00' }, { id: 3, name: 'Gizmo', price: '$49.00' }],
    secrets: { DB_PASSWORD: rng.pick(['sql-S3cr3t-91', 'pg-Vault-77', 'db-Lattice-3']), SECRET_KEY: hex(sha256(`sk:${rng.int(1, 1e9)}`)).slice(0, 24) },
    backupFiles: { 'shop.sql.bak': `-- ShopLab DB dump\nINSERT INTO users VALUES ${users.map((u) => `(${u.id},'${u.username}','${u.password}','${u.role}')`).join(', ')};\n`, '.env.bak': `DB_PASSWORD=db-dump-leak\nSECRET_KEY=leaked\n` },
    flag,
  };
}
export const sessionCookie = sessionFor;
export { simHash };

/** A simple routed assessment lab: workstation on a mgmt subnet, targets on a target subnet, a router between. */
export function assessLab(rng: Rng, mgmt: string, tnet: string): { t: Topology; wsId: string } {
  const t: Topology = { devices: [], links: [] };
  workstation(t, rng, 'ws', `${mgmt}.10`, `${mgmt}.1`, 80, 220);
  sw(t, 'SW-MGMT', rng, 'swm', 240, 220);
  const r = mk(t, 'router', 'R1', 420, 220, rng, 'r1');
  sw(t, 'SW-TGT', rng, 'swt', 600, 220);
  link(t, 'ws', 'eth0', 'swm', 'FastEthernet0/1');
  link(t, 'swm', 'GigabitEthernet0/1', 'r1', 'GigabitEthernet0/0');
  link(t, 'r1', 'GigabitEthernet0/1', 'swt', 'GigabitEthernet0/1');
  const ri = r.ifaces;
  Object.assign(ri.find((i) => i.name === 'GigabitEthernet0/0')!, { ip: `${mgmt}.1`, prefix: 24, adminUp: true });
  Object.assign(ri.find((i) => i.name === 'GigabitEthernet0/1')!, { ip: `${tnet}.1`, prefix: 24, adminUp: true });
  return { t, wsId: 'ws' };
}
export function pkgVuln(s: LinuxSys, name: string, ver: string, fixed: string[] = []) {
  if (!s.installed.includes(name)) s.installed.push(name);
  (s.pkgVer ??= {})[name] = ver;
  if (fixed.length) (s.pkgFixed ??= {})[name] = fixed;
}
