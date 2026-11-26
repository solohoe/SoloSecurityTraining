// Helpers for Windows / Active Directory labs.
import type { Rng } from '../../engine/rng';
import type { Device, Topology } from '../../engine/types';
import { newDomain, newWin, resultantPolicy, type AdDomain, type WinSys } from '../../os/windows/model';
import type { Ps } from '../../os/windows/ps';
import { domainFor } from '../../os/windows';
import type { CheckResult } from '../types';
import { byId, mk, runOn, setIp } from './common';

export function winHost(t: Topology, name: string, rng: Rng, id: string, o: { kind?: 'pc' | 'server'; ip?: string; prefix?: number; gw?: string; dns?: string; users?: string[]; admins?: string[]; logon?: string; managedFw?: boolean; x?: number; y?: number } = {}): Device {
  const d = mk(t, o.kind ?? 'pc', name, o.x ?? 300, o.y ?? 200, rng, id, 'windows');
  d.win = newWin(name, { users: o.users ?? ['student'], admins: o.admins ?? ['student'], managedFw: o.managedFw });
  d.win.logon = o.logon ?? 'student';
  if (o.ip) setIp(d, o.ip, o.prefix ?? 24, o.gw);
  if (o.dns) d.dns = o.dns;
  d.ifaces[0].adminUp = true;
  return d;
}
/** A server that is already the first DC of a forest. */
export function dcHost(t: Topology, name: string, rng: Rng, id: string, fqdn: string, ip: string, o: { gw?: string; x?: number; y?: number } = {}): Device {
  const d = winHost(t, name, rng, id, { kind: 'server', ip, gw: o.gw, users: [], admins: [], x: o.x, y: o.y });
  const w = d.win!;
  const ad = newDomain(fqdn, id, name);
  d.ad = ad;
  w.isDC = true;
  w.domain = fqdn;
  w.features.push('AD-Domain-Services', 'DNS', 'RSAT-AD-PowerShell', 'GPMC');
  w.logon = `${ad.netbios}\\Administrator`;
  d.dns = ip;
  ad.dnsRecords.push({ name: `${name}.${fqdn}`, type: 'A', value: ip }, { name: fqdn, type: 'A', value: ip }, { name: `_ldap._tcp.dc._msdcs.${fqdn}`, type: 'SRV', value: `${name}.${fqdn}` }, { name: `_kerberos._tcp.${fqdn}`, type: 'SRV', value: `${name}.${fqdn}` });
  return d;
}
export function joinDirect(ws: Device, dc: Device, ou: string) {
  const ad = dc.ad!;
  ad.computers.push({ name: ws.hostname, ou, enabled: true, os: ws.kind === 'server' ? 'Windows Server 2022 Standard' : 'Windows 11 Enterprise' });
  ws.win!.domain = ad.fqdn;
  ws.dns = dc.ifaces[0].ip;
  const r = resultantPolicy(ad, ou, 'computer', `${ws.hostname}$`);
  ws.win!.gp = { applied: r.applied, denied: r.denied, settings: r.settings, at: ws.win!.clock };
}
export const adIn = (t: Topology, id: string): AdDomain => byId(t, id)!.ad!;
export const winIn = (t: Topology, id: string): WinSys => byId(t, id)!.win!;
export function psFor(t: Topology, id: string, user?: string): Ps {
  const c = JSON.parse(JSON.stringify(t)) as Topology;
  const dev = byId(c, id)!;
  const cli = { topo: c, dev, session: { deviceId: id, mode: 'priv' as const, user: user ?? dev.win!.logon }, changed: false };
  return { cli, win: dev.win!, dom: domainFor(c, dev), user: user ?? dev.win!.logon ?? 'student', cwd: 'C:\\', vars: {}, errors: [], steps: 0 };
}
export const ps = (t: Topology, id: string, cmds: string[]) => runOn(t, id, cmds);
export const pass = (detail: string): CheckResult => ({ pass: true, detail });
export const failR = (detail: string): CheckResult => ({ pass: false, detail });
export const lcEq = (a?: string, b?: string) => (a ?? '').toLowerCase() === (b ?? '').toLowerCase();
export const ouDn = (fqdn: string, ...ous: string[]) => [...ous.map((o) => `OU=${o}`), ...fqdn.split('.').map((p) => `DC=${p}`)].join(',');
export const rootDn = (fqdn: string) => fqdn.split('.').map((p) => `DC=${p}`).join(',');
export function answerEq(answers: Record<string, string>, id: string, want: string | number, label = 'Answer', norm = (s: string) => s.trim().toLowerCase()): CheckResult {
  const v = answers[id] ?? '';
  return norm(v) === norm(String(want)) ? pass(`${label} correct.`) : failR(v.trim() ? `${label} is not correct.` : `${label} not provided.`);
}
export const DOMAINS = ['corp.local', 'contoso.local', 'acme.local', 'northwind.local', 'fabrikam.local'];
export const PEOPLE = [['Amira', 'Khan'], ['Ben', 'Ortiz'], ['Chen', 'Wei'], ['Dana', 'Brooks'], ['Eli', 'Navarro'], ['Farah', 'Haddad'], ['Gus', 'Moreno'], ['Hana', 'Sato'], ['Ivan', 'Petrov'], ['Jade', 'Turner'], ['Kofi', 'Mensah'], ['Lena', 'Fischer'], ['Milo', 'Reyes'], ['Nora', 'Quinn']];
export const samOf = (f: string, l: string) => `${f[0]}${l}`.toLowerCase();
export const sec = (pw: string) => `(ConvertTo-SecureString '${pw}' -AsPlainText -Force)`;
