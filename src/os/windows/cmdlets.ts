// Windows host cmdlets and cmd.exe tools: files, local accounts, NTFS/shares, networking, firewall,
// event logs, services, Defender/hardening, registry.
import { dnsLookup } from '../../engine/services';
import { connectService, ping } from '../../engine/network';
import { isValidIp, parseCidr } from '../../engine/ip';
import { CMDLETS, err, formatOut, getMember, PsError, runBlock, str, truthy, VIEWS, type Ps, type PsObj, type Val } from './ps';
import { addLocalMember, effectiveAcl, identityOf, isLocalAdmin, lc, logEvent, mkNode, parentKey, RIGHT_NAME, winKey, type Ace, type FwRule, type Right, type WinSys } from './model';

const C = CMDLETS;
const arr = (v: Val): Val[] => (v === undefined || v === null ? [] : Array.isArray(v) ? v.flat() : [v]);
const S = (v: Val) => str(v);
const pick = (n: Record<string, Val>, ...k: string[]) => {
  for (const x of k) if (n[x] !== undefined) return n[x];
  return undefined;
};
export const needAdmin = (ps: Ps, cmd: string) => {
  if (!isLocalAdmin(ps.win, ps.user, ps.dom)) throw err(cmd, 'Access is denied. (This command needs an administrator – run it as a member of Administrators.)');
};
export const changed = (ps: Ps) => (ps.cli.changed = true);

VIEWS.LocalUser = { cols: ['Name', 'Enabled', 'Description'] };
VIEWS.LocalGroup = { cols: ['Name', 'Description'] };
VIEWS.LocalPrincipal = { cols: ['ObjectClass', 'Name', 'PrincipalSource'] };
VIEWS.File = { cols: ['Mode', 'LastWriteTime', 'Length', 'Name'] };
VIEWS.Service = { cols: ['Status', 'Name', 'DisplayName'] };
VIEWS.FwRule = { cols: ['DisplayName', 'Direction', 'Action', 'Protocol', 'LocalPort', 'RemoteAddress', 'Enabled', 'Profile'] };
VIEWS.FwProfile = { cols: ['Name', 'Enabled', 'DefaultInboundAction'] };
VIEWS.EventLogRecord = { cols: ['TimeCreated', 'Id', 'LevelDisplayName', 'Message'] };
VIEWS.SmbShare = { cols: ['Name', 'ScopeName', 'Path', 'Description'] };
VIEWS.SmbShareAccess = { cols: ['Name', 'AccountName', 'AccessControlType', 'AccessRight'] };
VIEWS.GroupInfo = { cols: ['Count', 'Name'] };
VIEWS.Measure = { cols: ['Count', 'Sum', 'Average', 'Maximum', 'Minimum', 'Property'], list: true };

// ---------------- generic pipeline cmdlets ----------------
C['write-output'] = (_ps, _n, pos, input) => [...input, ...pos.flatMap(arr)];
C['write-host'] = (_ps, _n, pos) => [pos.map(S).join(' ')];
C['clear-host'] = (ps) => ((ps.cli.clear = true), []);
C['where-object'] = (ps, n, pos, input) => {
  const block = pick(n, 'filterscript') ?? pos.find((p) => (p as any)?.__block);
  if (block) return input.filter((x) => truthy(runBlock(ps, block, x).at(-1)));
  throw err('Where-Object', 'Use a script block: Where-Object { $_.Property -eq value }.');
};
C['foreach-object'] = (ps, n, pos, input) => {
  const block = pick(n, 'process') ?? pos.find((p) => (p as any)?.__block);
  if (!block) {
    const prop = S(pos[0] ?? pick(n, 'membername'));
    return input.map((x) => getMember(x, prop));
  }
  return input.flatMap((x) => runBlock(ps, block, x));
};
function propList(v: Val): string[] {
  return arr(v).map(S).filter(Boolean);
}
C['select-object'] = (_ps, n, pos, input) => {
  let out = [...input];
  if (n.unique) out = out.filter((x, i) => out.findIndex((y) => S(y) === S(x)) === i);
  const exp = pick(n, 'expandproperty');
  const props = propList(pick(n, 'property') ?? pos[0]);
  if (exp) out = out.flatMap((x) => arr(getMember(x, S(exp))));
  else if (props.length && !(props.length === 1 && props[0] === '*'))
    out = out.map((x) => {
      const o: PsObj = { __t: 'Selected' };
      for (const p of props) o[Object.keys(x as object).find((k) => lc(k) === lc(p)) ?? p] = getMember(x, p);
      return o;
    });
  if (n.first !== undefined) out = out.slice(0, Number(n.first));
  if (n.last !== undefined) out = out.slice(-Number(n.last));
  return out;
};
C['sort-object'] = (_ps, n, pos, input) => {
  const props = propList(pick(n, 'property') ?? pos[0]);
  const desc = !!n.descending;
  const out = [...input].sort((a, b) => {
    for (const p of props.length ? props : ['']) {
      const x = p ? getMember(a, p) : a;
      const y = p ? getMember(b, p) : b;
      const c = typeof x === 'number' && typeof y === 'number' ? x - y : S(x).localeCompare(S(y), undefined, { numeric: true, sensitivity: 'base' });
      if (c) return desc ? -c : c;
    }
    return 0;
  });
  return n.unique ? out.filter((x, i) => i === 0 || S(x) !== S(out[i - 1])) : out;
};
C['group-object'] = (_ps, n, pos, input) => {
  const prop = S(pick(n, 'property') ?? pos[0]);
  const m = new Map<string, Val[]>();
  for (const x of input) {
    const k = S(prop ? getMember(x, prop) : x);
    m.set(k, [...(m.get(k) ?? []), x]);
  }
  return [...m.entries()].map(([k, v]) => ({ __t: 'GroupInfo', Count: v.length, Name: k, Group: v }));
};
C['measure-object'] = (_ps, n, pos, input) => {
  const prop = pick(n, 'property') ?? pos[0];
  const vals = prop ? input.map((x) => Number(getMember(x, S(prop)))) : input.map(Number);
  const o: PsObj = { __t: 'Measure', Count: input.length };
  if (n.sum) o.Sum = vals.reduce((a, b) => a + b, 0);
  if (n.average) o.Average = vals.length ? vals.reduce((a, b) => a + b, 0) / vals.length : 0;
  if (n.maximum) o.Maximum = Math.max(...vals);
  if (n.minimum) o.Minimum = Math.min(...vals);
  if (prop) o.Property = S(prop);
  return [o];
};
C['format-table'] = (_ps, n, pos, input) => [formatOut(input, false, propList(pick(n, 'property') ?? pos[0]).length ? propList(pick(n, 'property') ?? pos[0]) : undefined)];
C['format-list'] = (_ps, n, pos, input) => {
  const props = propList(pick(n, 'property') ?? pos[0]);
  return [formatOut(input, true, props.length && props[0] !== '*' ? props : input[0] && typeof input[0] === 'object' ? Object.keys(input[0] as object).filter((k) => !k.startsWith('__') && k !== 'Group') : undefined)];
};
C['out-string'] = (_ps, _n, _p, input) => [formatOut(input)];
C['out-host'] = (_ps, _n, _p, input) => input;
C['select-string'] = (ps, n, pos, input) => {
  const pat = S(pick(n, 'pattern') ?? pos[0]);
  const re = n.simplematch ? new RegExp(pat.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'), 'i') : new RegExp(pat, 'i');
  const path = pick(n, 'path') ?? pos[1];
  const lines = path ? S(readText(ps, S(path))).split('\n') : input.flatMap((x) => (typeof x === 'string' ? x.split('\n') : [formatOut([x])]));
  return lines.filter((l) => re.test(l));
};
C.findstr = (ps, n, pos, input) => C['select-string'](ps, { pattern: S(pos.find((p) => !S(p).startsWith('/')) ?? '') , simplematch: true }, [], input);
C['get-date'] = () => [{ __t: 'DateTime', days: 0 }];
C['get-help'] = (_ps, _n, pos) => [`Get-Help: help is not simulated. Supported cmdlets for "${S(pos[0] ?? '')}" are listed by: Get-Command`];
C['get-command'] = (_ps, _n, pos) => Object.keys(CMDLETS).filter((k) => !k.startsWith('__') && (!pos[0] || new RegExp('^' + S(pos[0]).replace(/\*/g, '.*') + '$', 'i').test(k))).sort().map((k) => k.replace(/(^|-)\w/g, (m) => m.toUpperCase()));
C['convertto-securestring'] = (_ps, n, pos) => [{ __t: 'SecureString', len: S(pos[0] ?? pick(n, 'string')).length, value: S(pos[0] ?? pick(n, 'string')) }];
C['read-host'] = (_ps, n) => [n.assecurestring ? { __t: 'SecureString', len: 14, value: 'Simulated-Pa55word!' } : 'simulated input'];
C['get-credential'] = (_ps, n, pos) => [{ __t: 'PSCredential', UserName: S(pick(n, 'username', 'credential') ?? pos[0] ?? 'Administrator') }];
C.start = C['start-sleep'] = () => [];

// ---------------- files ----------------
export function resolvePath(ps: Ps, p: string): string {
  if (!p) return ps.cwd;
  let x = p.replace(/\//g, '\\');
  if (/^~/.test(x)) x = `C:\\Users\\${ps.user.replace(/^.*\\/, '')}` + x.slice(1);
  if (/^[a-z]:\\?$/i.test(x)) return x.slice(0, 2).toUpperCase() + '\\';
  if (!/^[a-z]:\\/i.test(x)) x = (x.startsWith('\\') ? ps.cwd.slice(0, 2) : ps.cwd.replace(/\\$/, '') + '\\') + x.replace(/^\\/, '');
  const parts: string[] = [];
  for (const seg of x.slice(3).split('\\')) {
    if (!seg || seg === '.') continue;
    if (seg === '..') parts.pop();
    else parts.push(seg);
  }
  return x.slice(0, 3).toUpperCase() + parts.join('\\');
}
function node(ps: Ps, p: string) {
  return ps.win.fs[winKey(resolvePath(ps, p))];
}
function checkAccess(ps: Ps, key: string, need: 'read' | 'write') {
  if (isLocalAdmin(ps.win, ps.user, ps.dom)) return true;
  const a = require_ntfs(ps, key);
  return need === 'read' ? a.read : a.write || a.modify;
}
import { ntfsAccess } from './model';
const require_ntfs = (ps: Ps, key: string) => ntfsAccess(ps.win, key, identityOf(ps.win, ps.user, ps.dom));
export function readText(ps: Ps, p: string): string {
  const full = resolvePath(ps, p);
  const n = ps.win.fs[winKey(full)];
  if (!n) throw err('Get-Content', `Cannot find path '${full}' because it does not exist.`);
  if (n.t === 'd') throw err('Get-Content', `Unable to get content because it is a directory: '${full}'.`);
  if (!checkAccess(ps, winKey(full), 'read')) throw err('Get-Content', `Access to the path '${full}' is denied.`);
  return n.c ?? '';
}
export function writeText(ps: Ps, p: string, c: string, append = false) {
  const full = resolvePath(ps, p);
  const k = winKey(full);
  const n = ps.win.fs[k];
  if (n?.t === 'd') throw err('Set-Content', `Access to the path '${full}' is denied.`);
  const target = n ? k : parentKey(k);
  if (!ps.win.fs[target]) throw err('Set-Content', `Could not find a part of the path '${full}'.`);
  if (!checkAccess(ps, target, 'write')) throw err('Set-Content', `Access to the path '${full}' is denied.`);
  if (n) n.c = append ? (n.c ?? '') + c : c;
  else mkNode(ps.win, full, 'f', ps.user, [], c);
  changed(ps);
}
C['get-location'] = (ps) => [ps.cwd];
C['set-location'] = (ps, n, pos) => {
  const p = resolvePath(ps, S(pick(n, 'path') ?? pos[0] ?? `C:\\Users\\${ps.user.replace(/^.*\\/, '')}`));
  const x = ps.win.fs[winKey(p)];
  if (!x || x.t !== 'd') throw err('Set-Location', `Cannot find path '${p}' because it does not exist.`);
  if (!checkAccess(ps, winKey(p), 'read')) throw err('Set-Location', `Access to the path '${p}' is denied.`);
  ps.cwd = p;
  return [];
};
C['get-childitem'] = (ps, n, pos) => {
  const p = resolvePath(ps, S(pick(n, 'path') ?? pos[0] ?? ps.cwd));
  const k = winKey(p);
  if (!ps.win.fs[k]) throw err('Get-ChildItem', `Cannot find path '${p}' because it does not exist.`);
  if (!checkAccess(ps, k, 'read')) throw err('Get-ChildItem', `Access to the path '${p}' is denied.`);
  const pre = k.endsWith('\\') ? k : k + '\\';
  const rec = !!n.recurse;
  return Object.entries(ps.win.fs)
    .filter(([kk]) => kk !== k && kk.startsWith(pre) && (rec || !kk.slice(pre.length).includes('\\')))
    .map(([, x]) => ({ __t: 'File', Mode: x.t === 'd' ? 'd-----' : '-a----', LastWriteTime: '11/2/2026 8:00 AM', Length: x.t === 'f' ? (x.c ?? '').length : '', Name: x.name.slice(x.name.lastIndexOf('\\') + 1), FullName: x.name }));
};
C['get-content'] = (ps, n, pos) => S(readText(ps, S(pick(n, 'path') ?? pos[0]))).split('\n').filter((l, i, a) => !(i === a.length - 1 && l === ''));
C['set-content'] = (ps, n, pos, input) => (writeText(ps, S(pick(n, 'path') ?? pos[0]), [...arr(pick(n, 'value') ?? pos[1]), ...input].map(S).join('\n') + '\n'), []);
C['add-content'] = (ps, n, pos, input) => (writeText(ps, S(pick(n, 'path') ?? pos[0]), [...arr(pick(n, 'value') ?? pos[1]), ...input].map(S).join('\n') + '\n', true), []);
C['out-file'] = (ps, n, pos, input) => (writeText(ps, S(pick(n, 'filepath', 'path') ?? pos[0]), formatOut(input) + '\n', !!n.append), []);
C['new-item'] = (ps, n, pos) => {
  const p = resolvePath(ps, S(pick(n, 'path') ?? pos[0]) + (pick(n, 'name') ? '\\' + S(pick(n, 'name')) : ''));
  const k = winKey(p);
  if (ps.win.fs[k] && !n.force) throw err('New-Item', `An item with the specified name ${p} already exists.`);
  const dir = /^dir/i.test(S(pick(n, 'itemtype') ?? 'file'));
  if (!ps.win.fs[parentKey(k)] && !n.force) throw err('New-Item', `Could not find a part of the path '${p}'.`);
  let anc = parentKey(k);
  while (anc && !ps.win.fs[anc]) anc = parentKey(anc);
  if (!checkAccess(ps, anc, 'write')) throw err('New-Item', `Access to the path '${p}' is denied.`);
  mkNode(ps.win, p, dir ? 'd' : 'f', ps.user, [], dir ? undefined : S(pick(n, 'value') ?? ''));
  changed(ps);
  return [{ __t: 'File', Mode: dir ? 'd-----' : '-a----', LastWriteTime: '11/2/2026 8:00 AM', Length: '', Name: p.slice(p.lastIndexOf('\\') + 1) }];
};
C['new-item-dir'] = (ps, n, pos) => C['new-item'](ps, { ...n, itemtype: 'Directory', force: true }, pos, []);
C['remove-item'] = (ps, n, pos) => {
  const p = resolvePath(ps, S(pick(n, 'path') ?? pos[0]));
  const k = winKey(p);
  if (!ps.win.fs[k]) throw err('Remove-Item', `Cannot find path '${p}' because it does not exist.`);
  if (!checkAccess(ps, k, 'write')) throw err('Remove-Item', `Access to the path '${p}' is denied.`);
  const kids = Object.keys(ps.win.fs).filter((x) => x.startsWith(k + '\\'));
  if (kids.length && !n.recurse) throw err('Remove-Item', `The item at ${p} has children and the Recurse parameter was not specified.`);
  for (const x of [k, ...kids]) delete ps.win.fs[x];
  changed(ps);
  return [];
};
C['test-path'] = (ps, n, pos) => [!!node(ps, S(pick(n, 'path') ?? pos[0]))];

// ---------------- CSV ----------------
C['import-csv'] = (ps, n, pos) => {
  const rows = parseCsv(S(readText(ps, S(pick(n, 'path') ?? pos[0]))));
  const head = rows[0] ?? [];
  return rows.slice(1).map((v) => {
    const o: PsObj = { __t: 'Csv' };
    head.forEach((h, i) => (o[h] = v[i] ?? ''));
    return o;
  });
};
function parseCsv(text: string): string[][] {
  const rows: string[][] = [];
  for (const line of text.split('\n')) {
    if (!line.trim()) continue;
    const cells: string[] = [];
    let cur = '';
    let q = false;
    for (let i = 0; i < line.length; i++) {
      const c = line[i];
      if (q) {
        if (c === '"' && line[i + 1] === '"') {
          cur += '"';
          i++;
        } else if (c === '"') q = false;
        else cur += c;
      } else if (c === '"') q = true;
      else if (c === ',') {
        cells.push(cur);
        cur = '';
      } else cur += c;
    }
    cells.push(cur.replace(/\r$/, ''));
    rows.push(cells);
  }
  return rows;
}
C['export-csv'] = (ps, n, pos, input) => {
  const path = S(pick(n, 'path') ?? pos[0]);
  if (!input.length) throw err('Export-Csv', 'No objects to export.');
  const keys = Object.keys(input[0] as object).filter((k) => !k.startsWith('__') && k !== 'Group');
  const q = (v: Val) => `"${S(v).replace(/"/g, '""')}"`;
  writeText(ps, path, [keys.map(q).join(','), ...input.map((o) => keys.map((k) => q(getMember(o, k))).join(','))].join('\n') + '\n', !!n.append);
  return [];
};

// ---------------- local accounts ----------------
const luObj = (w: WinSys, u: WinSys['users'][number]) => ({ __t: 'LocalUser', Name: u.name, Enabled: u.enabled, Description: u.description ?? '', PasswordNeverExpires: u.pwNeverExpires, PasswordRequired: true, SID: `S-1-5-21-1001-${w.users.indexOf(u) + 500}` });
const findLU = (w: WinSys, name: string) => w.users.find((u) => lc(u.name) === lc(name.replace(/^.*\\/, '')));
C['get-localuser'] = (ps, n, pos) => {
  const name = pick(n, 'name') ?? pos[0];
  if (name) {
    const u = findLU(ps.win, S(name));
    if (!u) throw err('Get-LocalUser', `User ${S(name)} was not found.`);
    return [luObj(ps.win, u)];
  }
  return ps.win.users.map((u) => luObj(ps.win, u));
};
function pwOk(ps: Ps, sec: Val, cmd: string) {
  const len = Number((sec as any)?.len ?? 0);
  const min = ps.dom && !ps.win.isDC ? ps.dom.passwordPolicy.minLen : ps.win.policy.minPwLen;
  if (sec && len < Math.max(min, 1)) throw err(cmd, `The password does not meet the password policy requirements. Check the minimum password length (${min}), password complexity and password history requirements.`);
}
C['new-localuser'] = (ps, n, pos) => {
  needAdmin(ps, 'New-LocalUser');
  const name = S(pick(n, 'name') ?? pos[0]);
  if (findLU(ps.win, name)) throw err('New-LocalUser', `User ${name} already exists.`);
  if (!n.password && !n.nopassword) throw err('New-LocalUser', 'Specify -Password (ConvertTo-SecureString …) or -NoPassword. (Read-Host -AsSecureString works too.)');
  pwOk(ps, n.password, 'New-LocalUser');
  ps.win.users.push({ name, enabled: !n.disabled, pwNeverExpires: !!n.passwordneverexpires, pwSet: !n.nopassword, description: n.description ? S(n.description) : undefined });
  addLocalMember(ps.win, 'Users', name);
  logEvent(ps.win, 'Security', 4720, { TargetUserName: name, SubjectUserName: ps.user }, `A user account was created. New Account: ${name}. Subject: ${ps.user}`);
  changed(ps);
  return [luObj(ps.win, findLU(ps.win, name)!)];
};
C['set-localuser'] = (ps, n, pos) => {
  needAdmin(ps, 'Set-LocalUser');
  const u = findLU(ps.win, S(pick(n, 'name') ?? pos[0]));
  if (!u) throw err('Set-LocalUser', `User ${S(pick(n, 'name') ?? pos[0])} was not found.`);
  if (n.passwordneverexpires !== undefined) u.pwNeverExpires = truthy(n.passwordneverexpires);
  if (n.description !== undefined) u.description = S(n.description);
  if (n.password) {
    pwOk(ps, n.password, 'Set-LocalUser');
    u.pwSet = true;
  }
  changed(ps);
  return [];
};
C['disable-localuser'] = (ps, n, pos) => {
  needAdmin(ps, 'Disable-LocalUser');
  const u = findLU(ps.win, S(pick(n, 'name') ?? pos[0]));
  if (!u) throw err('Disable-LocalUser', 'User was not found.');
  u.enabled = false;
  logEvent(ps.win, 'Security', 4725, { TargetUserName: u.name, SubjectUserName: ps.user }, `A user account was disabled: ${u.name}`);
  changed(ps);
  return [];
};
C['enable-localuser'] = (ps, n, pos) => {
  needAdmin(ps, 'Enable-LocalUser');
  const u = findLU(ps.win, S(pick(n, 'name') ?? pos[0]));
  if (!u) throw err('Enable-LocalUser', 'User was not found.');
  u.enabled = true;
  changed(ps);
  return [];
};
C['remove-localuser'] = (ps, n, pos) => {
  needAdmin(ps, 'Remove-LocalUser');
  const u = findLU(ps.win, S(pick(n, 'name') ?? pos[0]));
  if (!u) throw err('Remove-LocalUser', 'User was not found.');
  if (u.builtin) throw err('Remove-LocalUser', 'Cannot perform this operation on built-in accounts.');
  ps.win.users = ps.win.users.filter((x) => x !== u);
  for (const g of ps.win.groups) g.members = g.members.filter((m) => lc(m) !== lc(u.name));
  logEvent(ps.win, 'Security', 4726, { TargetUserName: u.name, SubjectUserName: ps.user }, `A user account was deleted: ${u.name}`);
  changed(ps);
  return [];
};
C['rename-localuser'] = (ps, n, pos) => {
  needAdmin(ps, 'Rename-LocalUser');
  const u = findLU(ps.win, S(pick(n, 'name') ?? pos[0]));
  if (!u) throw err('Rename-LocalUser', 'User was not found.');
  const nn = S(pick(n, 'newname') ?? pos[1]);
  for (const g of ps.win.groups) g.members = g.members.map((m) => (lc(m) === lc(u.name) ? nn : m));
  u.name = nn;
  changed(ps);
  return [];
};
const findLG = (w: WinSys, name: string) => w.groups.find((g) => lc(g.name) === lc(name));
C['get-localgroup'] = (ps, n, pos) => {
  const name = pick(n, 'name') ?? pos[0];
  const list = name ? [findLG(ps.win, S(name))].filter(Boolean) : ps.win.groups;
  if (name && !list.length) throw err('Get-LocalGroup', `Group ${S(name)} was not found.`);
  return list.map((g) => ({ __t: 'LocalGroup', Name: g!.name, Description: g!.description ?? '' }));
};
C['new-localgroup'] = (ps, n, pos) => {
  needAdmin(ps, 'New-LocalGroup');
  const name = S(pick(n, 'name') ?? pos[0]);
  if (findLG(ps.win, name)) throw err('New-LocalGroup', `Group ${name} already exists.`);
  ps.win.groups.push({ name, members: [], description: n.description ? S(n.description) : undefined });
  changed(ps);
  return [{ __t: 'LocalGroup', Name: name, Description: '' }];
};
C['get-localgroupmember'] = (ps, n, pos) => {
  const g = findLG(ps.win, S(pick(n, 'group', 'name') ?? pos[0]));
  if (!g) throw err('Get-LocalGroupMember', `Group ${S(pick(n, 'group', 'name') ?? pos[0])} was not found.`);
  return g.members.map((m) => ({ __t: 'LocalPrincipal', ObjectClass: m.includes('\\') && ps.dom && /admins|users|operators|helpdesk|desk|group/i.test(m) ? 'Group' : 'User', Name: m.includes('\\') ? m : `${ps.win.hostname}\\${m}`, PrincipalSource: m.includes('\\') && !m.startsWith('NT AUTHORITY') ? 'ActiveDirectory' : 'Local' }));
};
function memberRef(ps: Ps, m: string) {
  if (m.includes('\\')) {
    const [dom, name] = m.split('\\');
    if (ps.dom && lc(dom) === lc(ps.dom.netbios)) {
      if (!ps.dom.users.some((u) => lc(u.sam) === lc(name)) && !ps.dom.groups.some((g) => lc(g.name) === lc(name))) throw new PsError(`Principal ${m} was not found.`);
      return `${ps.dom.netbios}\\${ps.dom.users.find((u) => lc(u.sam) === lc(name))?.sam ?? ps.dom.groups.find((g) => lc(g.name) === lc(name))!.name}`;
    }
    if (lc(dom) === lc(ps.win.hostname)) m = name;
    else throw new PsError(`Principal ${m} was not found.`);
  }
  const u = findLU(ps.win, m);
  if (!u) throw new PsError(`Principal ${m} was not found.`);
  return u.name;
}
C['add-localgroupmember'] = (ps, n, pos) => {
  needAdmin(ps, 'Add-LocalGroupMember');
  const g = findLG(ps.win, S(pick(n, 'group', 'name') ?? pos[0]));
  if (!g) throw err('Add-LocalGroupMember', 'Group was not found.');
  for (const m of arr(pick(n, 'member') ?? pos[1])) {
    let ref: string;
    try {
      ref = memberRef(ps, S(m));
    } catch (e) {
      throw err('Add-LocalGroupMember', (e as Error).message);
    }
    if (g.members.some((x) => lc(x) === lc(ref))) throw err('Add-LocalGroupMember', `${ref} is already a member of group ${g.name}.`);
    g.members.push(ref);
    logEvent(ps.win, 'Security', 4732, { TargetUserName: g.name, MemberName: ref, SubjectUserName: ps.user }, `A member was added to a security-enabled local group. Member: ${ref}. Group: ${g.name}. Subject: ${ps.user}`);
  }
  changed(ps);
  return [];
};
C['remove-localgroupmember'] = (ps, n, pos) => {
  needAdmin(ps, 'Remove-LocalGroupMember');
  const g = findLG(ps.win, S(pick(n, 'group', 'name') ?? pos[0]));
  if (!g) throw err('Remove-LocalGroupMember', 'Group was not found.');
  for (const m of arr(pick(n, 'member') ?? pos[1])) {
    const before = g.members.length;
    g.members = g.members.filter((x) => lc(x) !== lc(S(m)) && lc(x) !== lc(`${ps.win.hostname}\\${S(m)}`) && lc(x.replace(/^.*\\/, '')) !== lc(S(m).replace(/^.*\\/, '')));
    if (before === g.members.length) throw err('Remove-LocalGroupMember', `${S(m)} is not a member of group ${g.name}.`);
  }
  changed(ps);
  return [];
};

// ---------------- NTFS (icacls, Get-Acl) and shares ----------------
const PRINC = (ps: Ps, who: string) => {
  const w = who.replace(/^"|"$/g, '');
  const known = ['everyone', 'authenticated users', 'users', 'administrators', 'system', 'creator owner'];
  if (known.includes(lc(w))) return { everyone: 'Everyone', 'authenticated users': 'NT AUTHORITY\\Authenticated Users', users: 'BUILTIN\\Users', administrators: 'BUILTIN\\Administrators', system: 'NT AUTHORITY\\SYSTEM', 'creator owner': 'CREATOR OWNER' }[lc(w)]!;
  if (w.includes('\\')) {
    const [d, nme] = w.split('\\');
    if (lc(d) === 'builtin' || lc(d) === 'nt authority') return w;
    if (ps.dom && lc(d) === lc(ps.dom.netbios)) {
      const g = ps.dom.groups.find((x) => lc(x.name) === lc(nme));
      const u = ps.dom.users.find((x) => lc(x.sam) === lc(nme));
      if (!g && !u) throw new PsError(`Invalid parameter "${w}" – No mapping between account names and security IDs was done.`);
      return `${ps.dom.netbios}\\${g?.name ?? u!.sam}`;
    }
    if (lc(d) === lc(ps.win.hostname)) {
      const u = findLU(ps.win, nme);
      const g = findLG(ps.win, nme);
      if (!u && !g) throw new PsError(`Invalid parameter "${w}" – No mapping between account names and security IDs was done.`);
      return u ? `${ps.win.hostname}\\${u.name}` : `BUILTIN\\${g!.name}`;
    }
    throw new PsError(`Invalid parameter "${w}" – No mapping between account names and security IDs was done.`);
  }
  const u = findLU(ps.win, w);
  if (u) return `${ps.win.hostname}\\${u.name}`;
  const g = findLG(ps.win, w);
  if (g) return `BUILTIN\\${g.name}`;
  if (ps.dom) {
    const dg = ps.dom.groups.find((x) => lc(x.name) === lc(w));
    if (dg) return `${ps.dom.netbios}\\${dg.name}`;
    const du = ps.dom.users.find((x) => lc(x.sam) === lc(w));
    if (du) return `${ps.dom.netbios}\\${du.sam}`;
  }
  throw new PsError(`Invalid parameter "${w}" – No mapping between account names and security IDs was done.`);
};
const RIGHT_CODE: Record<string, Right> = { F: 'F', M: 'M', RX: 'RX', R: 'R', W: 'W' };
const fmtAce = (a: Ace, dir: boolean) => `${a.who}:${a.inherited ? '(I)' : ''}${dir ? '(OI)(CI)' : ''}${a.allow ? '' : '(DENY)'}(${a.rights})`;
export function icacls(ps: Ps, args: string[]): string {
  const target = args[0];
  if (!target) return 'Usage: icacls name [/grant[:r] Sid:perm[...]] [/deny Sid:perm] [/remove[:g|:d] Sid] [/inheritance:e|d|r] [/setowner user]';
  const full = resolvePath(ps, target.replace(/"/g, ''));
  const k = winKey(full);
  const nd = ps.win.fs[k];
  if (!nd) return `${full}: The system cannot find the file specified.\nSuccessfully processed 0 files; Failed processing 1 files`;
  if (args.length === 1) return `${full} ${effectiveAcl(ps.win, k).map((a, i) => (i ? ' '.repeat(full.length + 1) : '') + fmtAce(a, nd.t === 'd')).join('\n')}\n\nSuccessfully processed 1 files; Failed processing 0 files`;
  if (!isLocalAdmin(ps.win, ps.user, ps.dom) && lc(nd.owner) !== lc(ps.user)) return `${full}: Access is denied.\nSuccessfully processed 0 files; Failed processing 1 files`;
  try {
    for (let i = 1; i < args.length; i++) {
      const a = lc(args[i]);
      if (a.startsWith('/inheritance:')) {
        const mode = a.slice(13);
        if (mode === 'e') nd.protected = false;
        else if (mode === 'd') {
          nd.aces = [...nd.aces, ...effectiveAcl(ps.win, k).filter((x) => x.inherited).map((x) => ({ who: x.who, allow: x.allow, rights: x.rights }))];
          nd.protected = true;
        } else if (mode === 'r') nd.protected = true;
        else return `Invalid parameter "${args[i]}"`;
        continue;
      }
      if (a.startsWith('/grant') || a === '/deny') {
        const replace = a === '/grant:r';
        const spec = args[++i];
        const m = spec?.match(/^(.+?):((?:\((?:OI|CI|IO|NP|I)\))*)\(?(F|M|RX|R|W)\)?$/i);
        if (!m) return `Invalid parameter "${spec ?? ''}" (expected NAME:(OI)(CI)(M))`;
        const who = PRINC(ps, m[1]);
        const rights = RIGHT_CODE[m[3].toUpperCase()];
        const allow = a !== '/deny';
        if (replace) nd.aces = nd.aces.filter((x) => !(lc(x.who) === lc(who) && x.allow));
        nd.aces = [...nd.aces.filter((x) => !(lc(x.who) === lc(who) && x.allow === allow && x.rights === rights)), { who, allow, rights }];
        continue;
      }
      if (a.startsWith('/remove')) {
        const who = PRINC(ps, args[++i] ?? '');
        const which = a.slice(8);
        nd.aces = nd.aces.filter((x) => !(lc(x.who) === lc(who) && (which === 'g' ? x.allow : which === 'd' ? !x.allow : true)));
        continue;
      }
      if (a === '/setowner') {
        nd.owner = PRINC(ps, args[++i] ?? '');
        continue;
      }
      if (a === '/t' || a === '/c' || a === '/q') continue;
      return `Invalid parameter "${args[i]}"`;
    }
  } catch (e) {
    return (e as Error).message;
  }
  changed(ps);
  return `processed file: ${full}\nSuccessfully processed 1 files; Failed processing 0 files`;
}
C['get-acl'] = (ps, n, pos) => {
  const full = resolvePath(ps, S(pick(n, 'path') ?? pos[0] ?? ps.cwd));
  const k = winKey(full);
  const nd = ps.win.fs[k];
  if (!nd) throw err('Get-Acl', `Cannot find path '${full}' because it does not exist.`);
  const acl = effectiveAcl(ps.win, k);
  return [{ __t: 'Acl', Path: full, Owner: nd.owner, AreAccessRulesProtected: !!nd.protected, Access: acl.map((a) => `${a.who} ${a.allow ? 'Allow' : 'Deny'}  ${RIGHT_NAME[a.rights]}${a.inherited ? ' (inherited)' : ''}`).join('\n         ') }];
};
VIEWS.Acl = { cols: ['Path', 'Owner', 'AreAccessRulesProtected', 'Access'], list: true };
const shareObj = (s: WinSys['shares'][number]) => ({ __t: 'SmbShare', Name: s.name, ScopeName: '*', Path: s.path, Description: '' });
const LEVEL = (v: string): 'Full' | 'Change' | 'Read' => (/^f/i.test(v) ? 'Full' : /^c/i.test(v) ? 'Change' : 'Read');
C['new-smbshare'] = (ps, n, pos) => {
  needAdmin(ps, 'New-SmbShare');
  const name = S(pick(n, 'name') ?? pos[0]);
  const path = resolvePath(ps, S(pick(n, 'path') ?? pos[1]));
  if (!ps.win.fs[winKey(path)]) throw err('New-SmbShare', `The system cannot find the file specified. (${path})`);
  if (ps.win.shares.some((s) => lc(s.name) === lc(name))) throw err('New-SmbShare', 'The name has already been shared.');
  const perms: WinSys['shares'][number]['perms'] = [];
  for (const [k, lvl] of [['fullaccess', 'Full'], ['changeaccess', 'Change'], ['readaccess', 'Read']] as const) for (const w of arr(n[k])) perms.push({ who: PRINC(ps, S(w)), level: lvl });
  if (!perms.length) perms.push({ who: 'Everyone', level: 'Read' });
  ps.win.shares.push({ name, path, perms });
  changed(ps);
  return [shareObj(ps.win.shares.at(-1)!)];
};
const findShare = (ps: Ps, n: Val) => {
  const s = ps.win.shares.find((x) => lc(x.name) === lc(S(n)));
  if (!s) throw err('SmbShare', `No MSFT_SMBShare objects found with property 'Name' equal to '${S(n)}'.`);
  return s;
};
C['get-smbshare'] = (ps, n, pos) => (pick(n, 'name') ?? pos[0] ? [shareObj(findShare(ps, pick(n, 'name') ?? pos[0]))] : ps.win.shares.map(shareObj));
C['get-smbshareaccess'] = (ps, n, pos) => {
  const s = findShare(ps, pick(n, 'name') ?? pos[0]);
  return s.perms.map((p) => ({ __t: 'SmbShareAccess', Name: s.name, AccountName: p.who, AccessControlType: 'Allow', AccessRight: p.level }));
};
C['grant-smbshareaccess'] = (ps, n, pos) => {
  needAdmin(ps, 'Grant-SmbShareAccess');
  const s = findShare(ps, pick(n, 'name') ?? pos[0]);
  for (const w of arr(pick(n, 'accountname'))) {
    const who = PRINC(ps, S(w));
    s.perms = [...s.perms.filter((p) => lc(p.who) !== lc(who)), { who, level: LEVEL(S(pick(n, 'accessright') ?? 'Read')) }];
  }
  changed(ps);
  return C['get-smbshareaccess'](ps, { name: s.name }, [], []);
};
C['revoke-smbshareaccess'] = (ps, n, pos) => {
  needAdmin(ps, 'Revoke-SmbShareAccess');
  const s = findShare(ps, pick(n, 'name') ?? pos[0]);
  for (const w of arr(pick(n, 'accountname'))) {
    const who = (() => {
      try {
        return PRINC(ps, S(w));
      } catch {
        return S(w);
      }
    })();
    s.perms = s.perms.filter((p) => lc(p.who) !== lc(who) && lc(p.who) !== lc(S(w)));
  }
  changed(ps);
  return C['get-smbshareaccess'](ps, { name: s.name }, [], []);
};
C['remove-smbshare'] = (ps, n, pos) => {
  needAdmin(ps, 'Remove-SmbShare');
  const s = findShare(ps, pick(n, 'name') ?? pos[0]);
  ps.win.shares = ps.win.shares.filter((x) => x !== s);
  changed(ps);
  return [];
};

// ---------------- networking ----------------
const nic = (ps: Ps) => ps.cli.dev.ifaces[0];
C['get-netipconfiguration'] = (ps) => [{ __t: 'NetIPConfig', InterfaceAlias: nic(ps).name, IPv4Address: nic(ps).ip ?? '', IPv4DefaultGateway: ps.cli.dev.gateway ?? '', DNSServer: ps.cli.dev.dns ?? '' }];
VIEWS.NetIPConfig = { cols: ['InterfaceAlias', 'IPv4Address', 'IPv4DefaultGateway', 'DNSServer'], list: true };
C['get-netipaddress'] = (ps) => [{ __t: 'NetIP', InterfaceAlias: nic(ps).name, IPAddress: nic(ps).ip ?? '', PrefixLength: nic(ps).prefix ?? '', PrefixOrigin: nic(ps).dhcp ? 'Dhcp' : 'Manual' }];
C['new-netipaddress'] = (ps, n) => {
  needAdmin(ps, 'New-NetIPAddress');
  const ip = S(pick(n, 'ipaddress'));
  const pl = Number(pick(n, 'prefixlength') ?? 24);
  if (!isValidIp(ip)) throw err('New-NetIPAddress', 'Invalid IPAddress.');
  if (nic(ps).ip && nic(ps).ip !== ip && !nic(ps).dhcp) throw err('New-NetIPAddress', `Instance ${nic(ps).ip} already exists – remove it first with Remove-NetIPAddress (or use Set-NetIPAddress).`);
  Object.assign(nic(ps), { ip, prefix: pl, dhcp: false, adminUp: true });
  const gw = pick(n, 'defaultgateway');
  if (gw) ps.cli.dev.gateway = S(gw);
  changed(ps);
  return C['get-netipaddress'](ps, {}, [], []);
};
C['set-netipaddress'] = (ps, n) => {
  needAdmin(ps, 'Set-NetIPAddress');
  if (pick(n, 'ipaddress')) nic(ps).ip = S(pick(n, 'ipaddress'));
  if (pick(n, 'prefixlength')) nic(ps).prefix = Number(pick(n, 'prefixlength'));
  changed(ps);
  return [];
};
C['remove-netipaddress'] = (ps) => {
  needAdmin(ps, 'Remove-NetIPAddress');
  delete nic(ps).ip;
  delete nic(ps).prefix;
  changed(ps);
  return [];
};
C['remove-netroute'] = (ps) => (needAdmin(ps, 'Remove-NetRoute'), delete ps.cli.dev.gateway, changed(ps), []);
C['new-netroute'] = (ps, n) => (needAdmin(ps, 'New-NetRoute'), (ps.cli.dev.gateway = S(pick(n, 'nexthop'))), changed(ps), []);
C['set-dnsclientserveraddress'] = (ps, n) => {
  needAdmin(ps, 'Set-DnsClientServerAddress');
  if (n.resetserveraddresses) delete ps.cli.dev.dns;
  else {
    const s = arr(pick(n, 'serveraddresses')).map(S);
    if (!s.length || !s.every(isValidIp)) throw err('Set-DnsClientServerAddress', 'Specify -ServerAddresses with valid IP addresses.');
    ps.cli.dev.dns = s[0];
  }
  changed(ps);
  return [];
};
C['get-dnsclientserveraddress'] = (ps) => [{ __t: 'Dns', InterfaceAlias: nic(ps).name, AddressFamily: 'IPv4', ServerAddresses: ps.cli.dev.dns ?? '' }];
C['clear-dnsclientcache'] = () => [];
function hostsFile(ps: Ps): Record<string, string> {
  const t = ps.win.fs[winKey('C:\\Windows\\System32\\drivers\\etc\\hosts')]?.c ?? '';
  const m: Record<string, string> = {};
  for (const l of t.split('\n')) {
    const x = l.trim().split(/\s+/);
    if (x.length >= 2 && !x[0].startsWith('#') && isValidIp(x[0])) for (const h of x.slice(1)) m[lc(h)] = x[0];
  }
  return m;
}
/** Name resolution on a Windows host: hosts file, then AD-integrated DNS on the configured server, then the network DNS engine. */
export function winResolve(ps: Ps, name: string, type = 'A'): { ok: boolean; answers?: { name: string; type: string; value: string }[]; reason?: string } {
  const hf = hostsFile(ps);
  if (type === 'A' && hf[lc(name)]) return { ok: true, answers: [{ name, type: 'A', value: hf[lc(name)] }] };
  const dnsIp = ps.cli.dev.dns;
  if (!dnsIp) return { ok: false, reason: 'No DNS server is configured.' };
  const srv = ps.cli.topo.devices.find((d) => d.ifaces.some((i) => i.ip === dnsIp));
  const ad = srv?.ad;
  if (ad && srv.win?.features.includes('DNS')) {
    if (!ping(JSON.parse(JSON.stringify(ps.cli.topo)), ps.cli.dev.id, dnsIp).ok) return { ok: false, reason: `DNS server ${dnsIp} is not reachable.` };
    const recs = ad.dnsRecords.filter((r) => lc(r.name) === lc(name) && r.type === type);
    const comp = type === 'A' && ps.cli.topo.devices.find((d) => d.win?.domain && lc(`${d.hostname}.${ad.fqdn}`) === lc(name) && !d.win.pendingDomain);
    if (comp && comp.ifaces[0].ip) recs.push({ name, type: 'A', value: comp.ifaces[0].ip });
    return recs.length ? { ok: true, answers: recs } : { ok: false, reason: `${name} : DNS name does not exist` };
  }
  const r = dnsLookup(ps.cli.topo, ps.cli.dev.id, name);
  return r.ok ? { ok: true, answers: [{ name, type: 'A', value: r.ip! }] } : { ok: false, reason: r.reason };
}
C['resolve-dnsname'] = (ps, n, pos) => {
  const name = S(pick(n, 'name') ?? pos[0]);
  const type = S(pick(n, 'type') ?? 'A').toUpperCase();
  const r = winResolve(ps, name, type);
  if (!r.ok) throw err('Resolve-DnsName', r.reason ?? `${name} : DNS name does not exist`);
  return r.answers!.map((a) => ({ __t: 'Dns', Name: a.name, Type: a.type, TTL: 600, Section: 'Answer', [a.type === 'SRV' ? 'NameTarget' : 'IPAddress']: a.value }));
};
C['test-netconnection'] = (ps, n, pos) => {
  const target = S(pick(n, 'computername') ?? pos[0]);
  let ip = target;
  if (!isValidIp(target)) {
    const r = winResolve(ps, target);
    if (!r.ok) return [`WARNING: Name resolution of ${target} failed`];
    ip = r.answers![0].value;
  }
  const port = pick(n, 'port') ?? (n.commontcpport ? ({ rdp: 3389, smb: 445, http: 80, winrm: 5985 } as Record<string, number>)[lc(S(n.commontcpport))] : undefined);
  const topo = JSON.parse(JSON.stringify(ps.cli.topo));
  if (port !== undefined) {
    const r = connectService(topo, ps.cli.dev.id, ip, 'tcp', Number(port));
    ps.cli.event = { kind: 'connect', dst: ip, ok: r.ok, reason: r.reason, forward: r.forward, reply: r.reply };
    return [{ __t: 'TNC', ComputerName: target, RemoteAddress: ip, RemotePort: Number(port), TcpTestSucceeded: r.ok, Detail: r.ok ? '' : r.reason }];
  }
  const r = ping(topo, ps.cli.dev.id, ip);
  ps.cli.event = { kind: 'ping', dst: ip, ok: r.ok, reason: r.reason, forward: r.forward, reply: r.reply };
  return [{ __t: 'TNC', ComputerName: target, RemoteAddress: ip, PingSucceeded: r.ok, Detail: r.ok ? '' : r.reason }];
};
VIEWS.TNC = { cols: ['ComputerName', 'RemoteAddress', 'RemotePort', 'PingSucceeded', 'TcpTestSucceeded', 'Detail'], list: true };

// ---------------- firewall ----------------
const PROFILES = ['domain', 'private', 'public'] as const;
const profList = (v: Val) => (v === undefined ? [...PROFILES] : arr(v).flatMap((x) => S(x).split(',')).map((x) => lc(x.trim())).flatMap((x) => (x === 'any' || x === 'all' ? [...PROFILES] : [x])).filter((x): x is (typeof PROFILES)[number] => (PROFILES as readonly string[]).includes(x)));
const ruleObj = (r: FwRule) => ({ __t: 'FwRule', DisplayName: r.name, Direction: r.dir === 'in' ? 'Inbound' : 'Outbound', Action: r.action === 'allow' ? 'Allow' : 'Block', Protocol: r.proto.toUpperCase(), LocalPort: r.port ?? 'Any', RemoteAddress: r.remote ?? 'Any', Enabled: r.enabled ? 'True' : 'False', Profile: r.profiles.length === 3 ? 'Any' : r.profiles.map((p) => p[0].toUpperCase() + p.slice(1)).join(', '), Group: r.group ?? '' });
C['get-netfirewallprofile'] = (ps, n) => profList(pick(n, 'profile', 'name')).map((p) => ({ __t: 'FwProfile', Name: p[0].toUpperCase() + p.slice(1), Enabled: ps.win.fw.profiles[p] ? 'True' : 'False', DefaultInboundAction: ps.win.fw.defaultIn === 'block' ? 'Block' : 'Allow' }));
C['set-netfirewallprofile'] = (ps, n) => {
  needAdmin(ps, 'Set-NetFirewallProfile');
  for (const p of profList(pick(n, 'profile', 'name', 'all') === true ? 'all' : pick(n, 'profile', 'name'))) if (n.enabled !== undefined) ps.win.fw.profiles[p] = truthy(n.enabled) && lc(S(n.enabled)) !== 'false';
  if (n.defaultinboundaction) ps.win.fw.defaultIn = lc(S(n.defaultinboundaction)) === 'allow' ? 'allow' : 'block';
  ps.win.fw.managed = true;
  changed(ps);
  return [];
};
C['new-netfirewallrule'] = (ps, n) => {
  needAdmin(ps, 'New-NetFirewallRule');
  const name = S(pick(n, 'displayname', 'name'));
  if (!name) throw err('New-NetFirewallRule', 'DisplayName is required.');
  const remote = pick(n, 'remoteaddress');
  if (remote && !arr(remote).every((r) => isValidIp(S(r)) || parseCidr(S(r)) || lc(S(r)) === 'any' || lc(S(r)) === 'localsubnet')) throw err('New-NetFirewallRule', 'The address is invalid. (Use an IP or CIDR like 10.20.0.0/24.)');
  const proto = lc(S(pick(n, 'protocol') ?? 'any'));
  const port = pick(n, 'localport');
  if (port !== undefined && !['tcp', 'udp'].includes(proto)) throw err('New-NetFirewallRule', 'A port can only be specified with -Protocol TCP or UDP.');
  const remotes = remote ? arr(remote).map(S).filter((r) => lc(r) !== 'any') : [undefined];
  for (const rem of remotes.length ? remotes : [undefined])
    ps.win.fw.rules.push({ name, dir: /^out/i.test(S(pick(n, 'direction') ?? 'Inbound')) ? 'out' : 'in', action: /^block/i.test(S(pick(n, 'action') ?? 'Allow')) ? 'block' : 'allow', proto: (proto === 'icmpv4' ? 'icmp' : proto) as FwRule['proto'], port: port !== undefined ? Number(port) : undefined, remote: rem, enabled: !(n.enabled !== undefined && lc(S(n.enabled)) === 'false'), profiles: profList(pick(n, 'profile')) });
  ps.win.fw.managed = true;
  changed(ps);
  return [ruleObj(ps.win.fw.rules.at(-1)!)];
};
const rulesBy = (ps: Ps, n: Record<string, Val>, pos: Val[]) => {
  const want = pick(n, 'displayname', 'name') ?? pos[0];
  const grp = pick(n, 'displaygroup', 'group');
  return ps.win.fw.rules.filter((r) => (want ? new RegExp('^' + S(want).replace(/[.+^${}()|\\]/g, '\\$&').replace(/\*/g, '.*') + '$', 'i').test(r.name) : true) && (grp ? lc(r.group ?? '') === lc(S(grp)) : true));
};
C['get-netfirewallrule'] = (ps, n, pos) => rulesBy(ps, n, pos).map(ruleObj);
C['remove-netfirewallrule'] = (ps, n, pos) => {
  needAdmin(ps, 'Remove-NetFirewallRule');
  const rs = rulesBy(ps, n, pos);
  if (!rs.length) throw err('Remove-NetFirewallRule', `No MSFT_NetFirewallRule objects found with property 'DisplayName' equal to '${S(pick(n, 'displayname', 'name') ?? pos[0])}'.`);
  ps.win.fw.rules = ps.win.fw.rules.filter((r) => !rs.includes(r));
  changed(ps);
  return [];
};
C['disable-netfirewallrule'] = (ps, n, pos) => (needAdmin(ps, 'Disable-NetFirewallRule'), rulesBy(ps, n, pos).forEach((r) => (r.enabled = false)), changed(ps), []);
C['enable-netfirewallrule'] = (ps, n, pos) => (needAdmin(ps, 'Enable-NetFirewallRule'), rulesBy(ps, n, pos).forEach((r) => (r.enabled = true)), changed(ps), []);
C['set-netfirewallrule'] = (ps, n, pos) => {
  needAdmin(ps, 'Set-NetFirewallRule');
  const rs = rulesBy(ps, n, pos);
  if (!rs.length) throw err('Set-NetFirewallRule', 'No matching firewall rule.');
  for (const r of rs) {
    if (n.enabled !== undefined) r.enabled = lc(S(n.enabled)) !== 'false';
    if (n.remoteaddress !== undefined) r.remote = lc(S(n.remoteaddress)) === 'any' ? undefined : S(arr(n.remoteaddress)[0]);
    if (n.action !== undefined) r.action = /^block/i.test(S(n.action)) ? 'block' : 'allow';
    if (n.profile !== undefined) r.profiles = profList(n.profile);
  }
  changed(ps);
  return [];
};

// ---------------- event logs ----------------
const evObj = (e: WinSys['events'][number]) => ({ __t: 'EventLogRecord', TimeCreated: { __t: 'DateTime', days: 0, ms: e.t - Date.UTC(2026, 10, 2, 8, 0, 0) }, Id: e.id, LevelDisplayName: e.level, LogName: e.log, RecordId: e.rec, Message: e.msg, ...e.data });
C['get-winevent'] = (ps, n, pos) => {
  let log = S(pick(n, 'logname') ?? pos[0] ?? '');
  let ids: number[] = [];
  const fh = pick(n, 'filterhashtable') as Record<string, Val> | undefined;
  if (fh) {
    for (const [k, v] of Object.entries(fh)) {
      if (lc(k) === 'logname') log = S(v);
      if (lc(k) === 'id') ids = arr(v).map(Number);
    }
  }
  if (!log) throw err('Get-WinEvent', 'Specify -LogName or -FilterHashtable @{LogName=…}.');
  const L = ['security', 'system', 'application'].find((x) => x === lc(log));
  if (!L) throw err('Get-WinEvent', `There is not an event log on the localhost computer that matches "${log}".`);
  if (L === 'security' && !isLocalAdmin(ps.win, ps.user, ps.dom) && !identityOf(ps.win, ps.user, ps.dom).some((i) => lc(i).endsWith('event log readers'))) throw err('Get-WinEvent', 'Attempted to perform an unauthorized operation. (The Security log needs administrator rights.)');
  let list = ps.win.events.filter((e) => lc(e.log) === L && (!ids.length || ids.includes(e.id))).sort((a, b) => b.t - a.t);
  if (!list.length) throw err('Get-WinEvent', 'No events were found that match the specified selection criteria.');
  if (pick(n, 'maxevents') !== undefined) list = list.slice(0, Number(pick(n, 'maxevents')));
  return list.map(evObj);
};
C['get-eventlog'] = (ps, n, pos) => {
  const ids = arr(pick(n, 'instanceid')).map(Number);
  const r = C['get-winevent'](ps, { filterhashtable: { LogName: S(pick(n, 'logname') ?? pos[0]), ...(ids.length ? { Id: ids } : {}) } }, [], []);
  return pick(n, 'newest') !== undefined ? r.slice(0, Number(pick(n, 'newest'))) : r;
};
C['clear-eventlog'] = (ps, n, pos) => {
  needAdmin(ps, 'Clear-EventLog');
  const log = S(pick(n, 'logname') ?? pos[0]);
  ps.win.events = ps.win.events.filter((e) => lc(e.log) !== lc(log));
  if (lc(log) === 'security') logEvent(ps.win, 'Security', 1102, { SubjectUserName: ps.user }, `The audit log was cleared. Subject: ${ps.user}`);
  changed(ps);
  return [];
};

// ---------------- services, Defender, registry, hardening ----------------
const svcObj = (s: WinSys['services'][number]) => ({ __t: 'Service', Status: s.status, Name: s.name, DisplayName: s.display, StartType: s.start });
const findSvc = (ps: Ps, name: Val) => {
  const s = ps.win.services.find((x) => lc(x.name) === lc(S(name)) || lc(x.display) === lc(S(name)));
  if (!s) throw err('Service', `Cannot find any service with service name '${S(name)}'.`);
  return s;
};
C['get-service'] = (ps, n, pos) => (pick(n, 'name') ?? pos[0] ? arr(pick(n, 'name') ?? pos[0]).map((x) => svcObj(findSvc(ps, x))) : ps.win.services.map(svcObj));
C['stop-service'] = (ps, n, pos) => (needAdmin(ps, 'Stop-Service'), (findSvc(ps, pick(n, 'name') ?? pos[0]).status = 'Stopped'), changed(ps), []);
C['start-service'] = (ps, n, pos) => {
  needAdmin(ps, 'Start-Service');
  const s = findSvc(ps, pick(n, 'name') ?? pos[0]);
  if (s.start === 'Disabled') throw err('Start-Service', `Service '${s.display} (${s.name})' cannot be started due to the following error: Cannot start service ${s.name} on computer '.'. (It is disabled.)`);
  s.status = 'Running';
  changed(ps);
  return [];
};
C['set-service'] = (ps, n, pos) => {
  needAdmin(ps, 'Set-Service');
  const s = findSvc(ps, pick(n, 'name') ?? pos[0]);
  if (n.startuptype) s.start = /^dis/i.test(S(n.startuptype)) ? 'Disabled' : /^auto/i.test(S(n.startuptype)) ? 'Automatic' : 'Manual';
  if (n.status) s.status = /^stop/i.test(S(n.status)) ? 'Stopped' : 'Running';
  changed(ps);
  return [];
};
C['get-process'] = () => [{ __t: 'Proc', ProcessName: 'explorer', Id: 4120 }, { __t: 'Proc', ProcessName: 'svchost', Id: 912 }, { __t: 'Proc', ProcessName: 'MsMpEng', Id: 3340 }];
C['get-mpcomputerstatus'] = (ps) => [{ __t: 'MpStatus', AMServiceEnabled: true, AntivirusEnabled: true, RealTimeProtectionEnabled: ps.win.defender.realtime, IsTamperProtected: ps.win.defender.tamper, AntivirusSignatureAge: 0 }];
VIEWS.MpStatus = { cols: ['AMServiceEnabled', 'AntivirusEnabled', 'RealTimeProtectionEnabled', 'IsTamperProtected', 'AntivirusSignatureAge'], list: true };
C['get-mppreference'] = (ps) => [{ __t: 'MpPref', DisableRealtimeMonitoring: !ps.win.defender.realtime, AttackSurfaceReductionRules_Ids: Object.keys(ps.win.defender.asr).join(', '), AttackSurfaceReductionRules_Actions: Object.values(ps.win.defender.asr).map((v) => ({ Enabled: 1, AuditMode: 2, Disabled: 0 })[v]).join(', ') }];
VIEWS.MpPref = { cols: ['DisableRealtimeMonitoring', 'AttackSurfaceReductionRules_Ids', 'AttackSurfaceReductionRules_Actions'], list: true };
const asrAct = (v: Val): 'Enabled' | 'AuditMode' | 'Disabled' => (/^(1|enabled)$/i.test(S(v)) ? 'Enabled' : /^(2|audit)/i.test(S(v)) ? 'AuditMode' : 'Disabled');
function mpPref(ps: Ps, n: Record<string, Val>, add: boolean) {
  needAdmin(ps, add ? 'Add-MpPreference' : 'Set-MpPreference');
  if (n.disablerealtimemonitoring !== undefined) ps.win.defender.realtime = !truthy(n.disablerealtimemonitoring);
  const ids = arr(n.attacksurfacereductionrules_ids).map((x) => lc(S(x)));
  const acts = arr(n.attacksurfacereductionrules_actions);
  ids.forEach((id, i) => (ps.win.defender.asr[id] = asrAct(acts[i] ?? acts[0] ?? 'Enabled')));
  changed(ps);
  return [];
}
C['set-mppreference'] = (ps, n) => mpPref(ps, n, false);
C['add-mppreference'] = (ps, n) => mpPref(ps, n, true);
C['get-smbserverconfiguration'] = (ps) => [{ __t: 'SmbCfg', EnableSMB1Protocol: ps.win.defender.smb1, EnableSMB2Protocol: true, RequireSecuritySignature: false }];
VIEWS.SmbCfg = { cols: ['EnableSMB1Protocol', 'EnableSMB2Protocol', 'RequireSecuritySignature'], list: true };
C['set-smbserverconfiguration'] = (ps, n) => (needAdmin(ps, 'Set-SmbServerConfiguration'), n.enablesmb1protocol !== undefined && (ps.win.defender.smb1 = truthy(n.enablesmb1protocol)), changed(ps), []);
C['disable-windowsoptionalfeature'] = (ps, n) => (needAdmin(ps, 'Disable-WindowsOptionalFeature'), /smb1/i.test(S(n.featurename)) && (ps.win.defender.smb1 = false), changed(ps), []);
const regKey = (path: Val, name: Val) => `${S(path).replace(/^HKLM:\\?/i, 'HKLM\\').replace(/^HKCU:\\?/i, 'HKCU\\').replace(/^HKEY_LOCAL_MACHINE\\/i, 'HKLM\\')}\\${S(name)}`;
C['set-itemproperty'] = (ps, n, pos) => {
  const path = S(pick(n, 'path') ?? pos[0]);
  if (!/^HK(LM|CU)/i.test(path)) throw err('Set-ItemProperty', 'Only registry paths (HKLM:\\…, HKCU:\\…) are simulated for Set-ItemProperty.');
  if (/^HKLM/i.test(path)) needAdmin(ps, 'Set-ItemProperty');
  ps.win.reg[lc(regKey(path, pick(n, 'name') ?? pos[1]))] = S(pick(n, 'value') ?? pos[2]);
  changed(ps);
  return [];
};
C['new-itemproperty'] = C['set-itemproperty'];
C['get-itemproperty'] = (ps, n, pos) => {
  const path = S(pick(n, 'path') ?? pos[0]);
  const pre = lc(regKey(path, '')).replace(/\\$/, '');
  const o: PsObj = { __t: 'Reg', PSPath: path };
  for (const [k, v] of Object.entries(ps.win.reg)) if (k.startsWith(pre + '\\')) o[k.slice(pre.length + 1)] = v;
  return [o];
};
export const regVal = (w: WinSys, key: string) => w.reg[lc(key)] ?? w.gp?.settings?.[Object.entries(REGMAP).find(([, r]) => lc(r) === lc(key))?.[0] ?? ''] ;
import { POLICY_SETTINGS } from './model';
const REGMAP = Object.fromEntries(Object.entries(POLICY_SETTINGS).map(([k, v]) => [k, v.reg]));

// ---------------- cmd.exe tools ----------------
export function whoami(ps: Ps, args: string[]): string {
  if (args.some((a) => lc(a) === '/groups')) return ['', 'GROUP INFORMATION', '-----------------', '', ...identityOf(ps.win, ps.user, ps.dom).filter((g) => g.includes('\\') || g === 'Everyone').map((g) => g)].join('\n');
  if (args.some((a) => lc(a) === '/priv')) return isLocalAdmin(ps.win, ps.user, ps.dom) ? 'SeBackupPrivilege, SeDebugPrivilege, SeTakeOwnershipPrivilege … (elevated)' : 'SeChangeNotifyPrivilege, SeShutdownPrivilege (standard user)';
  return lc(ps.user.includes('\\') ? ps.user : `${ps.win.hostname}\\${ps.user}`);
}
export function netCmd(ps: Ps, args: string[]): string {
  const [sub, ...rest] = args.map((a) => a.replace(/^"|"$/g, ''));
  const flag = (f: string) => rest.find((r) => lc(r).startsWith(f));
  const s = lc(sub ?? '');
  try {
    if (s === 'user') {
      const names = rest.filter((r) => !r.startsWith('/'));
      if (flag('/domain')) {
        if (!ps.dom) return 'The request will be processed at a domain controller for domain WORKGROUP.\nSystem error 1355 has occurred.\nThe specified domain either does not exist or could not be contacted.';
        if (!names[0]) return `User accounts for \\\\${ps.dom.netbios}\n\n${ps.dom.users.map((u) => u.sam).join('    ')}\nThe command completed successfully.`;
        const u = ps.dom.users.find((x) => lc(x.sam) === lc(names[0]));
        if (!u) return 'The user name could not be found.';
        return `User name                    ${u.sam}\nFull Name                    ${u.name}\nAccount active               ${u.enabled ? 'Yes' : 'No'}\nAccount locked               ${u.lockedOut ? 'Yes' : 'No'}\nPassword expires             ${u.pwNeverExpires ? 'Never' : 'In policy'}\nGlobal Group memberships     ${adGroups(ps, u.sam).map((g) => '*' + g).join(' ')}\nThe command completed successfully.`;
      }
      if (!names[0]) return `User accounts for \\\\${ps.win.hostname}\n\n${ps.win.users.map((u) => u.name.padEnd(20)).join('')}\nThe command completed successfully.`;
      const u = findLU(ps.win, names[0]);
      if (flag('/add')) {
        CMDLETS['new-localuser'](ps, { name: names[0], ...(names[1] ? { password: { __t: 'SecureString', len: names[1] === '*' ? 14 : names[1].length } } : { nopassword: true }) }, [], []);
        return 'The command completed successfully.';
      }
      if (!u) return 'The user name could not be found.\n\nMore help is available by typing NET HELPMSG 2221.';
      if (flag('/delete')) {
        CMDLETS['remove-localuser'](ps, { name: u.name }, [], []);
        return 'The command completed successfully.';
      }
      const act = flag('/active:');
      if (act) {
        needAdmin(ps, 'net user');
        u.enabled = /yes$/i.test(act);
        changed(ps);
        return 'The command completed successfully.';
      }
      if (names[1]) {
        needAdmin(ps, 'net user');
        pwOk(ps, { len: names[1] === '*' ? 14 : names[1].length }, 'net user');
        u.pwSet = true;
        changed(ps);
        return 'The command completed successfully.';
      }
      const groups = ps.win.groups.filter((g) => g.members.some((m) => lc(m) === lc(u.name))).map((g) => '*' + g.name);
      return `User name                    ${u.name}\nComment                      ${u.description ?? ''}\nAccount active               ${u.enabled ? 'Yes' : 'No'}\nPassword expires             ${u.pwNeverExpires ? 'Never' : '12/14/2026'}\nPassword required            Yes\nLocal Group Memberships      ${groups.join(' ')}\nThe command completed successfully.`;
    }
    if (s === 'localgroup') {
      const names = rest.filter((r) => !r.startsWith('/'));
      if (!names[0]) return `Aliases for \\\\${ps.win.hostname}\n\n${ps.win.groups.map((g) => '*' + g.name).join('\n')}\nThe command completed successfully.`;
      const g = findLG(ps.win, names[0]);
      if (!g) return 'The specified local group does not exist.';
      if (names[1] && flag('/add')) {
        CMDLETS['add-localgroupmember'](ps, { group: g.name, member: names[1] }, [], []);
        return 'The command completed successfully.';
      }
      if (names[1] && flag('/delete')) {
        CMDLETS['remove-localgroupmember'](ps, { group: g.name, member: names[1] }, [], []);
        return 'The command completed successfully.';
      }
      return `Alias name     ${g.name}\nMembers\n\n-------------------------------------------------------------------------------\n${g.members.join('\n')}\nThe command completed successfully.`;
    }
    if (s === 'accounts') {
      const set = rest.filter((r) => r.startsWith('/'));
      if (set.length) {
        needAdmin(ps, 'net accounts');
        for (const f of set) {
          const [k, v] = lc(f).slice(1).split(':');
          if (k === 'minpwlen') ps.win.policy.minPwLen = Number(v);
          else if (k === 'maxpwage') ps.win.policy.maxPwAge = v === 'unlimited' ? 0 : Number(v);
          else if (k === 'lockoutthreshold') ps.win.policy.lockoutThreshold = Number(v);
          else if (k === 'lockoutduration') ps.win.policy.lockoutMinutes = Number(v);
          else if (k !== 'domain') return `The option ${f} is unknown.`;
        }
        changed(ps);
        return 'The command completed successfully.';
      }
      const p = ps.win.policy;
      return `Minimum password length:                              ${p.minPwLen}\nMaximum password age (days):                          ${p.maxPwAge || 'Unlimited'}\nLockout threshold:                                    ${p.lockoutThreshold || 'Never'}\nLockout duration (minutes):                           ${p.lockoutMinutes}\nThe command completed successfully.`;
    }
    if (s === 'share') {
      const spec = rest.find((r) => r.includes('='));
      if (spec) {
        const [name, path] = spec.split('=');
        const grants = rest.filter((r) => lc(r).startsWith('/grant:')).map((g) => g.slice(7).split(','));
        CMDLETS['new-smbshare'](ps, { name, path, fullaccess: grants.filter((g) => /^full$/i.test(g[1])).map((g) => g[0]), changeaccess: grants.filter((g) => /^change$/i.test(g[1])).map((g) => g[0]), readaccess: grants.filter((g) => /^read$/i.test(g[1])).map((g) => g[0]) }, [], []);
        return `${name} was shared successfully.`;
      }
      if (rest[0] && flag('/delete')) {
        CMDLETS['remove-smbshare'](ps, { name: rest[0] }, [], []);
        return `${rest[0]} was deleted successfully.`;
      }
      return `Share name   Resource                        Remark\n-------------------------------------------------------------------------------\n${ps.win.shares.map((x) => `${x.name.padEnd(13)}${x.path}`).join('\n')}\nThe command completed successfully.`;
    }
  } catch (e) {
    return (e as Error).message.replace(/^[\w-]+ : /, 'System error: ');
  }
  return 'The syntax of this command is:\nNET [ACCOUNTS | LOCALGROUP | SHARE | USER] …';
}
function adGroups(ps: Ps, sam: string) {
  return ps.dom ? ps.dom.groups.filter((g) => g.members.some((m) => lc(m) === lc(sam))).map((g) => g.name).concat('Domain Users') : [];
}
export function netshAdvfirewall(ps: Ps, args: string[]): string | undefined {
  const a = args.map(lc);
  if (a[0] !== 'advfirewall') return undefined;
  try {
    if (a[1] === 'set' && a[3] === 'state') {
      const prof = a[2] === 'allprofiles' ? 'all' : a[2].replace('profile', '');
      CMDLETS['set-netfirewallprofile'](ps, { profile: prof, enabled: a[4] === 'on' ? 'True' : 'False' }, [], []);
      return 'Ok.';
    }
    if (a[1] === 'show') return PROFILES.map((p) => `${p[0].toUpperCase() + p.slice(1)} Profile Settings:\n----------------------------------------------------------------------\nState                                 ${ps.win.fw.profiles[p] ? 'ON' : 'OFF'}\nFirewall Policy                       ${ps.win.fw.defaultIn === 'block' ? 'BlockInbound' : 'AllowInbound'},AllowOutbound`).join('\n\n');
    if (a[1] === 'firewall' && a[2] === 'add' && a[3] === 'rule') {
      const kv: Record<string, string> = {};
      for (const x of args.slice(4)) {
        const i = x.indexOf('=');
        if (i > 0) kv[lc(x.slice(0, i))] = x.slice(i + 1).replace(/^"|"$/g, '');
      }
      CMDLETS['new-netfirewallrule'](ps, { displayname: kv.name, direction: kv.dir === 'out' ? 'Outbound' : 'Inbound', action: kv.action, protocol: kv.protocol ?? 'any', ...(kv.localport ? { localport: Number(kv.localport) } : {}), ...(kv.remoteip ? { remoteaddress: kv.remoteip } : {}), ...(kv.profile ? { profile: kv.profile } : {}) }, [], []);
      return 'Ok.';
    }
    if (a[1] === 'firewall' && a[2] === 'delete' && a[3] === 'rule') {
      const nm = args.slice(4).find((x) => lc(x).startsWith('name='))?.slice(5).replace(/^"|"$/g, '');
      CMDLETS['remove-netfirewallrule'](ps, { displayname: nm }, [], []);
      return `\nDeleted 1 rule(s).\nOk.`;
    }
  } catch (e) {
    return (e as Error).message;
  }
  return 'The following command was not found: netsh advfirewall ' + args.slice(1).join(' ');
}

export { ruleObj, svcObj, findLU, findLG, PRINC, mkNode };

/** Simulated HardeningKitty-style audit of the settings this simulator models. */
export function winAudit(w: WinSys): string[] {
  const f: string[] = [];
  if (!w.defender.realtime) f.push('Defender: real-time protection is off');
  for (const id of ['9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2', 'd4f940ab-401b-4efc-aadc-ad5f3c50688a']) if (w.defender.asr[id] !== 'Enabled') f.push(`Defender: ASR rule ${id} is not enabled (block mode)`);
  for (const p of ['domain', 'private', 'public'] as const) if (!w.fw.profiles[p]) f.push(`Firewall: ${p} profile is off`);
  if (w.defender.smb1) f.push('Network: SMBv1 server protocol is enabled');
  if (w.users.find((u) => u.name === 'Guest')?.enabled) f.push('Accounts: Guest account is enabled');
  if (w.users.find((u) => lc(u.name) === 'administrator')?.enabled) f.push('Accounts: built-in Administrator account is enabled');
  const reg = (k: string) => w.reg[lc(k)] ?? w.gp?.settings?.[Object.entries(POLICY_SETTINGS).find(([, x]) => lc(x.reg) === lc(k))?.[0] ?? '#'];
  if (reg(POLICY_SETTINGS.llmnr.reg) !== '0') f.push('Network: LLMNR (multicast name resolution) is enabled');
  if (reg(POLICY_SETTINGS.wdigest.reg) !== '0') f.push('Credentials: WDigest may store clear-text credentials (UseLogonCredential should be 0)');
  const sp = w.services.find((x) => x.name === 'Spooler');
  if (sp && (sp.status === 'Running' || sp.start !== 'Disabled') && !w.features.includes('Print-Server')) f.push('Services: Print Spooler is running on a non-print system (PrintNightmare exposure)');
  return f;
}
C['invoke-hardeningkitty'] = (ps) => {
  const f = winAudit(ps.win);
  const score = Math.max(1, Math.round(6 - f.length / 2));
  return [`[*] HardeningKitty (simulated) – audit mode`, ...f.map((x) => `[-] ${x}`), f.length ? '' : '[+] No findings for the checks this simulator models', `[*] HardeningKitty score: ${score} (6 = best)`];
};
