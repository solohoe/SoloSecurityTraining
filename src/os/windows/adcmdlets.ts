// Active Directory, Group Policy, domain join and DC promotion cmdlets.
import { CMDLETS, err, PsError, runBlock, str, truthy, VIEWS, type Ps, type PsObj, type Val } from './ps';
import { adGroupsOf, containerExists, domainDn, findComputer, findGroup, findOu, findUser, groupMembersRecursive, identityOf, lc, logEvent, newDomain, POLICY_SETTINGS, resultantPolicy, settingByReg, type AdDomain, type AdUser, type Gpo, type WinSys } from './model';
import { needAdmin, winResolve } from './cmdlets';

const C = CMDLETS;
const S = (v: Val) => str(v);
const arr = (v: Val): Val[] => (v === undefined || v === null ? [] : Array.isArray(v) ? v.flat() : [v]);
const pick = (n: Record<string, Val>, ...k: string[]) => {
  for (const x of k) if (n[x] !== undefined) return n[x];
  return undefined;
};
const yes = (v: Val) => /^(yes|true|1)$/i.test(S(v)) || v === true;
const changed = (ps: Ps) => (ps.cli.changed = true);
const dcWin = (ps: Ps): WinSys | undefined => ps.cli.topo.devices.find((d) => d.ad && ps.dom && d.ad === ps.dom)?.win;

VIEWS.ADUser = { cols: ['DistinguishedName', 'Enabled', 'GivenName', 'Name', 'SamAccountName', 'Surname', 'UserPrincipalName'], list: true };
VIEWS.ADGroup = { cols: ['DistinguishedName', 'GroupCategory', 'GroupScope', 'Name', 'SamAccountName'], list: true };
VIEWS.ADPrincipal = { cols: ['distinguishedName', 'name', 'objectClass', 'SamAccountName'], list: true };
VIEWS.ADOU = { cols: ['Name', 'DistinguishedName', 'ProtectedFromAccidentalDeletion'] };
VIEWS.ADComputer = { cols: ['DistinguishedName', 'DNSHostName', 'Enabled', 'Name'], list: true };
VIEWS.GPO = { cols: ['DisplayName', 'Id', 'GpoStatus', 'Owner'], list: true };
VIEWS.Search = { cols: ['Name', 'SamAccountName', 'Enabled', 'LockedOut', 'ObjectClass'] };

/** The domain for AD cmdlets, checking module availability and (for writes) permissions. */
export function adCtx(ps: Ps, cmd: string, write: boolean, ouForDelegation?: string, right?: string): AdDomain {
  if (!ps.win.isDC && !ps.win.features.includes('RSAT-AD-PowerShell')) throw new PsError(`${cmd} : The term '${cmd}' is not recognized as the name of a cmdlet. (Install the AD PowerShell module: Install-WindowsFeature RSAT-AD-PowerShell, or run it on a domain controller.)`);
  if (!ps.dom) throw err(cmd, 'Unable to find a default server with Active Directory Web Services running.');
  if (write && !isDomainAdmin(ps)) {
    const ids = identityOf(ps.win, ps.user, ps.dom).map(lc);
    const ok = ouForDelegation && right && ps.dom.delegations.some((d) => d.right === right && ids.includes(lc(d.who)) && lc(ouForDelegation).endsWith(lc(d.ou)));
    if (!ok) throw err(cmd, 'Insufficient access rights to perform the operation');
  }
  return ps.dom;
}
export const isDomainAdmin = (ps: Ps) => !!ps.dom && ps.user.includes('\\') && lc(ps.user.split('\\')[0]) === lc(ps.dom.netbios) && adGroupsOf(ps.dom, ps.user.split('\\')[1]).some((g) => ['domain admins', 'enterprise admins'].includes(lc(g)));

const userDn = (u: AdUser) => `CN=${u.name},${u.ou}`;
function userObj(d: AdDomain, u: AdUser, props: string[]): PsObj {
  const o: PsObj = { __t: 'ADUser', DistinguishedName: userDn(u), Enabled: u.enabled, GivenName: u.given ?? '', Name: u.name, ObjectClass: 'user', SamAccountName: u.sam, Surname: u.surname ?? '', UserPrincipalName: `${u.sam}@${d.fqdn}` };
  const all = props.includes('*');
  const ext: Record<string, Val> = { LockedOut: u.lockedOut, PasswordNeverExpires: u.pwNeverExpires, DoesNotRequirePreAuth: !!u.noPreauth, ServicePrincipalName: u.spn ?? [], Department: u.department ?? '', Title: u.title ?? '', Description: u.description ?? '', BadLogonCount: u.badPwd, LastLogonDays: u.lastLogonDays ?? 0, LastLogonDate: u.lastLogonDays === undefined ? null : { __t: 'DateTime', days: -u.lastLogonDays }, PasswordLastSet: { __t: 'DateTime', days: -(u.pwLastSetDays ?? 10) }, MemberOf: d.groups.filter((g) => g.members.some((m) => lc(m) === lc(u.sam))).map((g) => `CN=${g.name},${g.ou}`), adminCount: u.adminCount ?? 0 };
  for (const [k, v] of Object.entries(ext)) if (all || props.some((p) => lc(p) === lc(k))) o[k] = v;
  return o;
}
const groupObj = (g: AdDomain['groups'][number]) => ({ __t: 'ADGroup', DistinguishedName: `CN=${g.name},${g.ou}`, GroupCategory: g.category, GroupScope: g.scope, Name: g.name, ObjectClass: 'group', SamAccountName: g.name, Description: g.description ?? '' });
const compObj = (d: AdDomain, c: AdDomain['computers'][number], props: string[] = []) => {
  const o: PsObj = { __t: 'ADComputer', DistinguishedName: `CN=${c.name},${c.ou}`, DNSHostName: `${c.name}.${d.fqdn}`, Enabled: c.enabled, Name: c.name, ObjectClass: 'computer', SamAccountName: `${c.name}$` };
  if (props.includes('*') || props.some((p) => /trustedfordelegation/i.test(p))) o.TrustedForDelegation = !!c.unconstrained;
  if (props.includes('*') || props.some((p) => /operatingsystem/i.test(p))) o.OperatingSystem = c.os ?? 'Windows 11 Enterprise';
  return o;
};
/** Convert an AD -Filter into a script block (properties become $_.Prop). */
function filterBlock(f: Val): Val {
  if (f === '*' || S(f) === '*') return { __block: '$true' };
  const src = (f as any)?.__block ?? S(f);
  return { __block: src.replace(/(^|\(|-and\s+|-or\s+|-not\s+)\s*([A-Za-z][\w]*)(?=\s+-[a-z]+)/gi, (_m: string, pre: string, prop: string) => `${pre}$_.${prop}`) };
}
function resolveUser(d: AdDomain, id: Val, cmd: string): AdUser {
  const s = S(id).replace(/^CN=([^,]+),.*$/i, '$1');
  const u = findUser(d, s) ?? d.users.find((x) => lc(x.name) === lc(s));
  if (!u) throw err(cmd, `Cannot find an object with identity: '${S(id)}' under: '${domainDn(d.fqdn)}'.`);
  return u;
}
function resolveGroup(d: AdDomain, id: Val, cmd: string) {
  const g = findGroup(d, S(id).replace(/^CN=([^,]+),.*$/i, '$1'));
  if (!g) throw err(cmd, `Cannot find an object with identity: '${S(id)}' under: '${domainDn(d.fqdn)}'.`);
  return g;
}
const props = (n: Record<string, Val>) => arr(n.properties).map(S);
const dcEvent = (ps: Ps, id: number, data: Record<string, string>, msg: string) => {
  const w = dcWin(ps);
  if (w) logEvent(w, 'Security', id, { SubjectUserName: ps.user, ...data }, msg);
};

// ---------------- domain info ----------------
C['get-addomain'] = (ps) => {
  const d = adCtx(ps, 'Get-ADDomain', false);
  return [{ __t: 'ADDomain', DNSRoot: d.fqdn, NetBIOSName: d.netbios, DistinguishedName: domainDn(d.fqdn), DomainMode: 'Windows2016Domain', PDCEmulator: `${ps.cli.topo.devices.find((x) => x.ad === d)?.hostname}.${d.fqdn}`, UsersContainer: `CN=Users,${domainDn(d.fqdn)}`, ComputersContainer: `CN=Computers,${domainDn(d.fqdn)}` }];
};
VIEWS.ADDomain = { cols: ['DNSRoot', 'NetBIOSName', 'DistinguishedName', 'DomainMode', 'PDCEmulator', 'UsersContainer', 'ComputersContainer'], list: true };
C['get-addomaincontroller'] = (ps) => {
  const d = adCtx(ps, 'Get-ADDomainController', false);
  const dc = ps.cli.topo.devices.find((x) => x.ad === d)!;
  return [{ __t: 'ADDC', Name: dc.hostname, HostName: `${dc.hostname}.${d.fqdn}`, IPv4Address: dc.ifaces[0].ip, Domain: d.fqdn, IsGlobalCatalog: true, OperationMasterRoles: 'SchemaMaster, DomainNamingMaster, PDCEmulator, RIDMaster, InfrastructureMaster' }];
};
VIEWS.ADDC = { cols: ['Name', 'HostName', 'IPv4Address', 'Domain', 'IsGlobalCatalog', 'OperationMasterRoles'], list: true };
C['get-adforest'] = (ps) => {
  const d = adCtx(ps, 'Get-ADForest', false);
  return [{ __t: 'ADForest', Name: d.fqdn, RootDomain: d.fqdn, Domains: d.fqdn, ForestMode: 'Windows2016Forest', SchemaMaster: `${ps.cli.topo.devices.find((x) => x.ad === d)?.hostname}.${d.fqdn}` }];
};
VIEWS.ADForest = { cols: ['Name', 'RootDomain', 'Domains', 'ForestMode', 'SchemaMaster'], list: true };
C['get-addefaultdomainpasswordpolicy'] = (ps) => {
  const d = adCtx(ps, 'Get-ADDefaultDomainPasswordPolicy', false);
  const p = d.passwordPolicy;
  return [{ __t: 'PwPolicy', ComplexityEnabled: p.complexity, LockoutDuration: `00:${String(p.lockoutMinutes).padStart(2, '0')}:00`, LockoutThreshold: p.lockoutThreshold, MaxPasswordAge: `${p.maxAgeDays}.00:00:00`, MinPasswordLength: p.minLen, PasswordHistoryCount: p.history }];
};
VIEWS.PwPolicy = { cols: ['ComplexityEnabled', 'LockoutDuration', 'LockoutThreshold', 'MaxPasswordAge', 'MinPasswordLength', 'PasswordHistoryCount'], list: true };
C['set-addefaultdomainpasswordpolicy'] = (ps, n) => {
  const d = adCtx(ps, 'Set-ADDefaultDomainPasswordPolicy', true);
  const p = d.passwordPolicy;
  if (n.minpasswordlength !== undefined) p.minLen = Number(n.minpasswordlength);
  if (n.lockoutthreshold !== undefined) p.lockoutThreshold = Number(n.lockoutthreshold);
  if (n.lockoutduration !== undefined) p.lockoutMinutes = Number(S(n.lockoutduration).split(':')[1] ?? n.lockoutduration) || Number(n.lockoutduration);
  if (n.complexityenabled !== undefined) p.complexity = truthy(n.complexityenabled);
  if (n.maxpasswordage !== undefined) p.maxAgeDays = parseInt(S(n.maxpasswordage));
  if (n.passwordhistorycount !== undefined) p.history = Number(n.passwordhistorycount);
  changed(ps);
  return [];
};

// ---------------- users ----------------
C['get-aduser'] = (ps, n, pos) => {
  const d = adCtx(ps, 'Get-ADUser', false);
  const id = pick(n, 'identity') ?? pos[0];
  if (id !== undefined && n.filter === undefined) return [userObj(d, resolveUser(d, id, 'Get-ADUser'), props(n))];
  if (n.filter === undefined) throw err('Get-ADUser', 'Specify -Identity or -Filter (for example -Filter *).');
  const base = pick(n, 'searchbase');
  const blk = filterBlock(n.filter);
  return d.users.filter((u) => !base || lc(userDn(u)).endsWith(lc(S(base)))).map((u) => ({ u, full: userObj(d, u, ['*']) })).filter((x) => truthy(runBlock(ps, blk, x.full).at(-1))).map((x) => userObj(d, x.u, props(n)));
};
C['new-aduser'] = (ps, n, pos) => {
  const path = S(pick(n, 'path') ?? `CN=Users,${domainDn(ps.dom?.fqdn ?? 'x.local')}`);
  const d = adCtx(ps, 'New-ADUser', true, path, 'CreateDeleteUsers');
  const name = S(pick(n, 'name') ?? pos[0]);
  const sam = S(pick(n, 'samaccountname') ?? name).replace(/\s+/g, '');
  if (!name) throw err('New-ADUser', 'Name is required.');
  if (!containerExists(d, path)) throw err('New-ADUser', `Directory object not found (${path}).`);
  if (findUser(d, sam) || d.users.some((u) => lc(u.name) === lc(name) && lc(u.ou) === lc(path))) throw err('New-ADUser', 'The specified account already exists');
  const pw = pick(n, 'accountpassword');
  if (pw && Number((pw as any).len) < d.passwordPolicy.minLen) throw err('New-ADUser', 'The password does not meet the length, complexity, or history requirement of the domain.');
  const en = n.enabled !== undefined && truthy(n.enabled) && lc(S(n.enabled)) !== 'false';
  if (en && !pw) throw err('New-ADUser', 'The password does not meet the length, complexity, or history requirement of the domain. (An enabled account needs -AccountPassword.)');
  d.users.push({ sam, name, given: pick(n, 'givenname') ? S(n.givenname) : undefined, surname: pick(n, 'surname') ? S(n.surname) : undefined, ou: path.replace(/\s*,\s*/g, ','), enabled: en, lockedOut: false, badPwd: 0, pwNeverExpires: false, department: pick(n, 'department') ? S(n.department) : undefined, title: pick(n, 'title') ? S(n.title) : undefined, description: pick(n, 'description') ? S(n.description) : undefined, lastLogonDays: undefined, pwLastSetDays: 0 });
  dcEvent(ps, 4720, { TargetUserName: sam }, `A user account was created. New Account: ${sam}. Subject: ${ps.user}`);
  changed(ps);
  return n.passthru ? [userObj(d, d.users.at(-1)!, [])] : [];
};
C['set-aduser'] = (ps, n, pos) => {
  const d = adCtx(ps, 'Set-ADUser', true);
  const u = resolveUser(d, pick(n, 'identity') ?? pos[0], 'Set-ADUser');
  if (n.department !== undefined) u.department = S(n.department);
  if (n.title !== undefined) u.title = S(n.title);
  if (n.description !== undefined) u.description = S(n.description);
  if (n.passwordneverexpires !== undefined) u.pwNeverExpires = truthy(n.passwordneverexpires) && lc(S(n.passwordneverexpires)) !== 'false';
  if (n.enabled !== undefined) u.enabled = truthy(n.enabled) && lc(S(n.enabled)) !== 'false';
  if (n.serviceprincipalnames !== undefined) u.spn = [];
  if (n.clear !== undefined && /serviceprincipalname/i.test(S(n.clear))) u.spn = [];
  changed(ps);
  return [];
};
C['remove-aduser'] = (ps, n, pos) => {
  const d = adCtx(ps, 'Remove-ADUser', true);
  const u = resolveUser(d, pick(n, 'identity') ?? pos[0], 'Remove-ADUser');
  if (u.sam === 'Administrator' || u.sam === 'krbtgt') throw err('Remove-ADUser', 'Access is denied (critical system object).');
  d.users = d.users.filter((x) => x !== u);
  for (const g of d.groups) g.members = g.members.filter((m) => lc(m) !== lc(u.sam));
  dcEvent(ps, 4726, { TargetUserName: u.sam }, `A user account was deleted: ${u.sam}`);
  changed(ps);
  return [];
};
const idsFrom = (n: Record<string, Val>, pos: Val[], input: Val[]) => {
  const id = pick(n, 'identity') ?? pos[0];
  if (id !== undefined) return arr(id);
  return input.map((x) => (x && typeof x === 'object' ? (x as PsObj).SamAccountName ?? (x as PsObj).Name : x));
};
const enableFlag = (on: boolean) => (ps: Ps, n: Record<string, Val>, pos: Val[], input: Val[]) => {
  const ids = idsFrom(n, pos, input);
  if (!ids.length) throw err(on ? 'Enable-ADAccount' : 'Disable-ADAccount', 'Specify -Identity or pipe accounts in.');
  for (const id of ids) enableOne(on)(ps, { identity: id }, []);
  return [];
};
const enableOne = (on: boolean) => (ps: Ps, n: Record<string, Val>, pos: Val[]) => {
  const d = adCtx(ps, on ? 'Enable-ADAccount' : 'Disable-ADAccount', true);
  const id = pick(n, 'identity') ?? pos[0];
  const c = findComputer(d, S(id));
  if (c && !findUser(d, S(id))) c.enabled = on;
  else {
    const u = resolveUser(d, id, on ? 'Enable-ADAccount' : 'Disable-ADAccount');
    u.enabled = on;
    dcEvent(ps, on ? 4722 : 4725, { TargetUserName: u.sam }, `A user account was ${on ? 'enabled' : 'disabled'}: ${u.sam}`);
  }
  changed(ps);
  return [];
};
C['enable-adaccount'] = enableFlag(true);
C['disable-adaccount'] = enableFlag(false);
C['unlock-adaccount'] = (ps, n, pos, input) => {
  const many = idsFrom(n, pos, input);
  if (many.length > 1) {
    for (const x of many) C['unlock-adaccount'](ps, { identity: x }, [], []);
    return [];
  }
  const id = many[0];
  const d0 = ps.dom;
  const u0 = d0 ? findUser(d0, S(id)) : undefined;
  const d = adCtx(ps, 'Unlock-ADAccount', true, u0?.ou, 'ResetPassword');
  const u = resolveUser(d, id, 'Unlock-ADAccount');
  u.lockedOut = false;
  u.badPwd = 0;
  dcEvent(ps, 4767, { TargetUserName: u.sam }, `A user account was unlocked: ${u.sam}`);
  changed(ps);
  return [];
};
C['set-adaccountpassword'] = (ps, n, pos) => {
  const id = pick(n, 'identity') ?? pos[0];
  const u0 = ps.dom ? findUser(ps.dom, S(id)) : undefined;
  const d = adCtx(ps, 'Set-ADAccountPassword', true, u0?.ou, 'ResetPassword');
  const u = resolveUser(d, id, 'Set-ADAccountPassword');
  if (!n.reset) throw err('Set-ADAccountPassword', 'As an administrator use -Reset -NewPassword (…).');
  if (u.sam === 'krbtgt') d.krbtgtPwAgeDays = 0;
  const pw = pick(n, 'newpassword');
  if (!pw || Number((pw as any).len) < d.passwordPolicy.minLen) throw err('Set-ADAccountPassword', 'The password does not meet the length, complexity, or history requirement of the domain.');
  u.pwLastSetDays = 0;
  dcEvent(ps, 4724, { TargetUserName: u.sam }, `An attempt was made to reset an account's password: ${u.sam}`);
  changed(ps);
  return [];
};
C['set-adaccountcontrol'] = (ps, n, pos) => {
  const d = adCtx(ps, 'Set-ADAccountControl', true);
  const id = pick(n, 'identity') ?? pos[0];
  const c = findComputer(d, S(id));
  if (c && !findUser(d, S(id))) {
    if (n.trustedfordelegation !== undefined) c.unconstrained = truthy(n.trustedfordelegation) && lc(S(n.trustedfordelegation)) !== 'false';
  } else {
    const u = resolveUser(d, id, 'Set-ADAccountControl');
    if (n.passwordneverexpires !== undefined) u.pwNeverExpires = truthy(n.passwordneverexpires) && lc(S(n.passwordneverexpires)) !== 'false';
    if (n.doesnotrequirepreauth !== undefined) u.noPreauth = truthy(n.doesnotrequirepreauth) && lc(S(n.doesnotrequirepreauth)) !== 'false';
  }
  changed(ps);
  return [];
};
C['set-adgroup'] = (ps, n, pos) => {
  const d = adCtx(ps, 'Set-ADGroup', true);
  const g = resolveGroup(d, pick(n, 'identity') ?? pos[0], 'Set-ADGroup');
  if (n.groupscope !== undefined) {
    const to = /^domainlocal/i.test(S(n.groupscope)) ? 'DomainLocal' : /^universal/i.test(S(n.groupscope)) ? 'Universal' : 'Global';
    if (g.scope !== 'Universal' && to !== 'Universal' && g.scope !== to) throw err('Set-ADGroup', `A ${g.scope} group cannot be converted directly to ${to} – convert it to Universal first, then to ${to}.`);
    if (to === 'Global' && g.members.some((m) => findGroup(d, m)?.scope === 'DomainLocal' || findGroup(d, m)?.scope === 'Universal')) throw err('Set-ADGroup', 'The group has members that a global group cannot contain.');
    g.scope = to;
  }
  if (n.description !== undefined) g.description = S(n.description);
  changed(ps);
  return [];
};
C['remove-adgroup'] = (ps, n, pos) => {
  const d = adCtx(ps, 'Remove-ADGroup', true);
  const g = resolveGroup(d, pick(n, 'identity') ?? pos[0], 'Remove-ADGroup');
  if (g.builtin) throw err('Remove-ADGroup', 'Access is denied (built-in group).');
  d.groups = d.groups.filter((x) => x !== g);
  for (const x of d.groups) x.members = x.members.filter((m) => lc(m) !== lc(g.name));
  changed(ps);
  return [];
};
C['remove-adcomputer'] = (ps, n, pos) => {
  const d = adCtx(ps, 'Remove-ADComputer', true);
  const c = findComputer(d, S(pick(n, 'identity') ?? pos[0]));
  if (!c) throw err('Remove-ADComputer', `Cannot find an object with identity: '${S(pick(n, 'identity') ?? pos[0])}'.`);
  d.computers = d.computers.filter((x) => x !== c);
  changed(ps);
  return [];
};
C['search-adaccount'] = (ps, n) => {
  const d = adCtx(ps, 'Search-ADAccount', false);
  const days = n.timespan !== undefined ? parseFloat(S(n.timespan)) : 90;
  let us = d.users.filter((u) => u.sam !== 'krbtgt' && u.sam !== 'Guest');
  if (n.lockedout) us = us.filter((u) => u.lockedOut);
  if (n.accountdisabled) us = us.filter((u) => !u.enabled);
  if (n.accountinactive) us = us.filter((u) => u.enabled && (u.lastLogonDays ?? 0) >= days);
  if (n.passwordneverexpires) us = us.filter((u) => u.pwNeverExpires);
  if (!n.lockedout && !n.accountdisabled && !n.accountinactive && !n.passwordneverexpires) throw err('Search-ADAccount', 'Specify -LockedOut, -AccountDisabled, -AccountInactive or -PasswordNeverExpires.');
  return us.map((u) => ({ __t: 'Search', Name: u.name, SamAccountName: u.sam, Enabled: u.enabled, LockedOut: u.lockedOut, ObjectClass: 'user', DistinguishedName: userDn(u), LastLogonDate: u.lastLogonDays === undefined ? '' : { __t: 'DateTime', days: -u.lastLogonDays } }));
};

// ---------------- groups ----------------
C['get-adgroup'] = (ps, n, pos) => {
  const d = adCtx(ps, 'Get-ADGroup', false);
  const id = pick(n, 'identity') ?? pos[0];
  if (id !== undefined && n.filter === undefined) return [groupObj(resolveGroup(d, id, 'Get-ADGroup'))];
  if (n.filter === undefined) throw err('Get-ADGroup', 'Specify -Identity or -Filter.');
  const blk = filterBlock(n.filter);
  return d.groups.map(groupObj).filter((g) => truthy(runBlock(ps, blk, g).at(-1)));
};
C['new-adgroup'] = (ps, n, pos) => {
  const path = S(pick(n, 'path') ?? `CN=Users,${domainDn(ps.dom?.fqdn ?? 'x.local')}`);
  const d = adCtx(ps, 'New-ADGroup', true, path, 'CreateDeleteUsers');
  const name = S(pick(n, 'name') ?? pos[0]);
  if (!containerExists(d, path)) throw err('New-ADGroup', `Directory object not found (${path}).`);
  if (findGroup(d, name)) throw err('New-ADGroup', 'The specified group already exists');
  const scope = S(pick(n, 'groupscope') ?? pos[1] ?? '');
  if (!scope) throw err('New-ADGroup', 'GroupScope is required (Global, DomainLocal or Universal).');
  d.groups.push({ name, ou: path.replace(/\s*,\s*/g, ','), scope: /^domainlocal|^1$/i.test(scope) ? 'DomainLocal' : /^universal|^2$/i.test(scope) ? 'Universal' : 'Global', category: /^distribution/i.test(S(pick(n, 'groupcategory') ?? 'Security')) ? 'Distribution' : 'Security', members: [], description: n.description ? S(n.description) : undefined });
  changed(ps);
  return [];
};
C['add-adgroupmember'] = (ps, n, pos) => {
  const d = adCtx(ps, 'Add-ADGroupMember', true);
  const g = resolveGroup(d, pick(n, 'identity') ?? pos[0], 'Add-ADGroupMember');
  for (const m of arr(pick(n, 'members') ?? pos[1])) {
    const s = S(m).replace(/^CN=([^,]+),.*$/i, '$1');
    const u = findUser(d, s);
    const gg = findGroup(d, s);
    const c = findComputer(d, s);
    const ref = u?.sam ?? gg?.name ?? (c ? `${c.name}$` : undefined);
    if (!ref) throw err('Add-ADGroupMember', `Cannot find an object with identity: '${S(m)}'.`);
    if (gg && g.scope === 'Global' && gg.scope === 'DomainLocal') throw err('Add-ADGroupMember', 'A domain local group cannot be a member of a global group. (AGDLP: accounts → Global → Domain Local → permissions.)');
    if (gg && lc(gg.name) === lc(g.name)) throw err('Add-ADGroupMember', 'A group cannot be a member of itself.');
    if (!g.members.some((x) => lc(x) === lc(ref))) g.members.push(ref);
    dcEvent(ps, g.scope === 'Global' ? 4728 : g.scope === 'Universal' ? 4756 : 4732, { TargetUserName: g.name, MemberName: ref }, `A member was added to a security-enabled ${g.scope.toLowerCase()} group. Member: ${ref}. Group: ${g.name}. Subject: ${ps.user}`);
  }
  changed(ps);
  return [];
};
C['remove-adgroupmember'] = (ps, n, pos) => {
  const d = adCtx(ps, 'Remove-ADGroupMember', true);
  const g = resolveGroup(d, pick(n, 'identity') ?? pos[0], 'Remove-ADGroupMember');
  for (const m of arr(pick(n, 'members') ?? pos[1])) {
    const s = S(m).replace(/^CN=([^,]+),.*$/i, '$1');
    const before = g.members.length;
    g.members = g.members.filter((x) => lc(x) !== lc(s) && lc(x) !== lc(findUser(d, s)?.sam ?? '#'));
    if (before === g.members.length) throw err('Remove-ADGroupMember', `The specified account name is not a member of the group (${s}).`);
    dcEvent(ps, g.scope === 'Global' ? 4729 : 4733, { TargetUserName: g.name, MemberName: s }, `A member was removed from a security-enabled group. Member: ${s}. Group: ${g.name}`);
  }
  changed(ps);
  return [];
};
C['get-adgroupmember'] = (ps, n, pos) => {
  const d = adCtx(ps, 'Get-ADGroupMember', false);
  const g = resolveGroup(d, pick(n, 'identity') ?? pos[0], 'Get-ADGroupMember');
  const list = n.recursive ? [...new Set(groupMembersRecursive(d, g.name))] : g.members;
  return list.map((m) => {
    const u = findUser(d, m);
    const gg = u ? undefined : findGroup(d, m);
    const c = u || gg ? undefined : findComputer(d, m);
    return { __t: 'ADPrincipal', distinguishedName: u ? userDn(u) : gg ? `CN=${gg.name},${gg.ou}` : c ? `CN=${c.name},${c.ou}` : m, name: u?.name ?? gg?.name ?? c?.name ?? m, objectClass: u ? 'user' : gg ? 'group' : 'computer', SamAccountName: u?.sam ?? gg?.name ?? m };
  });
};
VIEWS.ADPrincipalTable = { cols: ['name', 'objectClass', 'SamAccountName'] };
C['get-adprincipalgroupmembership'] = (ps, n, pos) => {
  const d = adCtx(ps, 'Get-ADPrincipalGroupMembership', false);
  const id = S(pick(n, 'identity') ?? pos[0]);
  const u = findUser(d, id);
  const direct = d.groups.filter((g) => g.members.some((m) => lc(m) === lc(u?.sam ?? id)));
  return [...(u ? [findGroup(d, 'Domain Users')!] : []), ...direct].map(groupObj);
};

// ---------------- OUs, computers, moves, delegation ----------------
C['get-adorganizationalunit'] = (ps, n, pos) => {
  const d = adCtx(ps, 'Get-ADOrganizationalUnit', false);
  const id = pick(n, 'identity') ?? pos[0];
  const list = id && n.filter === undefined ? [findOu(d, S(id))].filter(Boolean) : d.ous;
  if (id && n.filter === undefined && !list.length) throw err('Get-ADOrganizationalUnit', `Cannot find an object with identity: '${S(id)}'.`);
  return list.map((o) => ({ __t: 'ADOU', Name: o!.name, DistinguishedName: o!.dn, ProtectedFromAccidentalDeletion: o!.protected }));
};
C['new-adorganizationalunit'] = (ps, n, pos) => {
  const d = adCtx(ps, 'New-ADOrganizationalUnit', true);
  const name = S(pick(n, 'name') ?? pos[0]);
  const path = S(pick(n, 'path') ?? domainDn(d.fqdn)).replace(/\s*,\s*/g, ',');
  if (!containerExists(d, path)) throw err('New-ADOrganizationalUnit', `Directory object not found (${path}).`);
  const dn = `OU=${name},${path}`;
  if (findOu(d, dn)) throw err('New-ADOrganizationalUnit', 'An attempt was made to add an object to the directory with a name that is already in use');
  d.ous.push({ dn, name, protected: n.protectedfromaccidentaldeletion === undefined ? true : truthy(n.protectedfromaccidentaldeletion) && lc(S(n.protectedfromaccidentaldeletion)) !== 'false', description: n.description ? S(n.description) : undefined });
  changed(ps);
  return [];
};
C['set-adorganizationalunit'] = (ps, n, pos) => {
  const d = adCtx(ps, 'Set-ADOrganizationalUnit', true);
  const o = findOu(d, S(pick(n, 'identity') ?? pos[0]));
  if (!o) throw err('Set-ADOrganizationalUnit', `Cannot find an object with identity: '${S(pick(n, 'identity') ?? pos[0])}'.`);
  if (n.protectedfromaccidentaldeletion !== undefined) o.protected = truthy(n.protectedfromaccidentaldeletion) && lc(S(n.protectedfromaccidentaldeletion)) !== 'false';
  if (n.description !== undefined) o.description = S(n.description);
  changed(ps);
  return [];
};
C['remove-adorganizationalunit'] = (ps, n, pos) => {
  const d = adCtx(ps, 'Remove-ADOrganizationalUnit', true);
  const o = findOu(d, S(pick(n, 'identity') ?? pos[0]));
  if (!o) throw err('Remove-ADOrganizationalUnit', 'Cannot find the OU.');
  if (o.protected) throw err('Remove-ADOrganizationalUnit', 'Access is denied (the OU is protected from accidental deletion).');
  const used = d.users.some((u) => lc(u.ou).endsWith(lc(o.dn))) || d.computers.some((c) => lc(c.ou).endsWith(lc(o.dn))) || d.ous.some((x) => x !== o && lc(x.dn).endsWith(',' + lc(o.dn)));
  if (used && !n.recursive) throw err('Remove-ADOrganizationalUnit', 'The operation cannot be performed because child objects exist. (Use -Recursive.)');
  d.ous = d.ous.filter((x) => x !== o);
  d.links = d.links.filter((l) => lc(l.target) !== lc(o.dn));
  changed(ps);
  return [];
};
C['get-adcomputer'] = (ps, n, pos) => {
  const d = adCtx(ps, 'Get-ADComputer', false);
  const id = pick(n, 'identity') ?? pos[0];
  if (id !== undefined && n.filter === undefined) {
    const c = findComputer(d, S(id));
    if (!c) throw err('Get-ADComputer', `Cannot find an object with identity: '${S(id)}'.`);
    return [compObj(d, c, props(n))];
  }
  const blk = filterBlock(n.filter ?? '*');
  return d.computers.filter((c) => truthy(runBlock(ps, blk, compObj(d, c, ['*'])).at(-1))).map((c) => compObj(d, c, props(n)));
};
C['move-adobject'] = (ps, n, pos) => {
  const d = adCtx(ps, 'Move-ADObject', true);
  const id = S(pick(n, 'identity') ?? pos[0]);
  const target = S(pick(n, 'targetpath') ?? pos[1]).replace(/\s*,\s*/g, ',');
  if (!containerExists(d, target)) throw err('Move-ADObject', `Directory object not found (${target}).`);
  const cn = id.replace(/^CN=([^,]+),.*$/i, '$1');
  const u = d.users.find((x) => lc(userDn(x)) === lc(id) || lc(x.sam) === lc(cn) || lc(x.name) === lc(cn));
  const c = !u && d.computers.find((x) => lc(`CN=${x.name},${x.ou}`) === lc(id) || lc(x.name) === lc(cn));
  const g = !u && !c && d.groups.find((x) => lc(`CN=${x.name},${x.ou}`) === lc(id) || lc(x.name) === lc(cn));
  if (u) u.ou = target;
  else if (c) c.ou = target;
  else if (g) g.ou = target;
  else throw err('Move-ADObject', `Cannot find an object with identity: '${id}'. (Use the full distinguished name, e.g. "CN=Name,OU=…,DC=…".)`);
  changed(ps);
  return [];
};
export function dsacls(ps: Ps, args: string[]): string {
  const d = ps.dom;
  if (!d) return 'Error: the domain could not be contacted.';
  const ou = args[0]?.replace(/^"|"$/g, '');
  const o = ou && findOu(d, ou);
  if (!o) return `Error binding to the object: "${ou ?? ''}" – the object does not exist.`;
  const gi = args.findIndex((a) => /^\/g$/i.test(a));
  if (gi < 0) return [`Owner: ${d.netbios}\\Domain Admins`, 'Access list:', `Allow ${d.netbios}\\Domain Admins     FULL CONTROL`, ...d.delegations.filter((x) => lc(x.ou) === lc(o.dn)).map((x) => `Allow ${x.who.padEnd(24)} ${x.right === 'ResetPassword' ? 'SPECIAL ACCESS for Reset Password <Inherited to user>' : x.right === 'CreateDeleteUsers' ? 'CREATE/DELETE CHILD user' : x.right === 'JoinComputers' ? 'CREATE CHILD computer' : 'FULL CONTROL'}`), 'The command completed successfully'].join('\n');
  if (!isDomainAdmin(ps)) return 'Error: Insufficient access rights to perform the operation.';
  const spec = args[gi + 1]?.replace(/^"|"$/g, '') ?? '';
  const m = spec.match(/^(.+?):(.+)$/);
  if (!m) return 'Error: invalid grant syntax. Example: dsacls "OU=Staff,DC=corp,DC=local" /G "CORP\\Helpdesk:CA;Reset Password;user"';
  const who = m[1];
  const nm = who.replace(/^.*\\/, '');
  if (!findGroup(d, nm) && !findUser(d, nm)) return `Error: No mapping between account names and security IDs was done (${who}).`;
  const r = lc(m[2]);
  const right = r.includes('reset password') ? 'ResetPassword' : r.includes('cc;computer') ? 'JoinComputers' : r.startsWith('cc') || r.includes('cc;user') ? 'CreateDeleteUsers' : r === 'ga' ? 'FullControl' : undefined;
  if (!right) return 'Error: permission not supported in the simulator (use CA;Reset Password;user, CCDC;user, CC;computer or GA).';
  d.delegations.push({ ou: o.dn, who: `${d.netbios}\\${findGroup(d, nm)?.name ?? nm}`, right });
  changed(ps);
  return 'The command completed successfully';
}

// ---------------- Group Policy ----------------
const gpoObj = (g: Gpo) => ({ __t: 'GPO', DisplayName: g.name, Id: g.id.replace(/[{}]/g, ''), GpoStatus: g.status, Owner: 'Domain Admins', ComputerSettings: Object.keys(g.computer).length, UserSettings: Object.keys(g.user).length });
function findGpo(d: AdDomain, n: Val, cmd: string) {
  const g = d.gpos.find((x) => lc(x.name) === lc(S(n)) || lc(x.id.replace(/[{}]/g, '')) === lc(S(n).replace(/[{}]/g, '')));
  if (!g) throw err(cmd, `A GPO with the name "${S(n)}" was not found in the ${d.fqdn} domain.`);
  return g;
}
const gpTarget = (d: AdDomain, t: Val, cmd: string) => {
  const dn = S(t).replace(/\s*,\s*/g, ',');
  if (lc(dn) !== lc(domainDn(d.fqdn)) && !findOu(d, dn)) throw err(cmd, `The "${dn}" container does not exist. Group Policy can be linked to the domain or to OUs (not to CN=Users or CN=Computers).`);
  return lc(dn) === lc(domainDn(d.fqdn)) ? domainDn(d.fqdn) : findOu(d, dn)!.dn;
};
C['get-gpo'] = (ps, n, pos) => {
  const d = adCtx(ps, 'Get-GPO', false);
  if (n.all) return d.gpos.map(gpoObj);
  return [gpoObj(findGpo(d, pick(n, 'name', 'guid') ?? pos[0], 'Get-GPO'))];
};
C['new-gpo'] = (ps, n, pos) => {
  const d = adCtx(ps, 'New-GPO', true);
  const name = S(pick(n, 'name') ?? pos[0]);
  if (d.gpos.some((g) => lc(g.name) === lc(name))) throw err('New-GPO', `A GPO already exists with the name ${name}.`);
  let h = 0;
  for (const ch of name) h = (h * 31 + ch.charCodeAt(0)) >>> 0;
  const hex = (x: number, l: number) => (Math.abs(x) >>> 0).toString(16).toUpperCase().padStart(l, '0').slice(-l);
  d.gpos.push({ name, id: `{${hex(h, 8)}-${hex(h >> 3, 4)}-4${hex(h >> 5, 3)}-A${hex(h >> 7, 3)}-${hex(h * 7, 8)}${hex(h >> 2, 4)}}`, computer: {}, user: {}, filter: ['Authenticated Users'], status: 'AllSettingsEnabled' });
  changed(ps);
  return [gpoObj(d.gpos.at(-1)!)];
};
C['remove-gpo'] = (ps, n, pos) => {
  const d = adCtx(ps, 'Remove-GPO', true);
  const g = findGpo(d, pick(n, 'name') ?? pos[0], 'Remove-GPO');
  d.gpos = d.gpos.filter((x) => x !== g);
  d.links = d.links.filter((l) => l.gpo !== g.name);
  changed(ps);
  return [];
};
C['new-gplink'] = (ps, n, pos) => {
  const d = adCtx(ps, 'New-GPLink', true);
  const g = findGpo(d, pick(n, 'name') ?? pos[0], 'New-GPLink');
  const target = gpTarget(d, pick(n, 'target') ?? pos[1], 'New-GPLink');
  if (d.links.some((l) => l.gpo === g.name && lc(l.target) === lc(target))) throw err('New-GPLink', `The GPO "${g.name}" is already linked to ${target}.`);
  const existing = d.links.filter((l) => lc(l.target) === lc(target));
  const order = pick(n, 'order') !== undefined ? Number(n.order) : existing.length + 1;
  for (const l of existing) if (l.order >= order) l.order++;
  d.links.push({ gpo: g.name, target, enabled: n.linkenabled === undefined || yes(n.linkenabled), enforced: n.enforced !== undefined && yes(n.enforced), order });
  changed(ps);
  return [{ __t: 'GPLink', GpoId: g.id, DisplayName: g.name, Enabled: d.links.at(-1)!.enabled, Enforced: d.links.at(-1)!.enforced, Target: target, Order: order }];
};
C['set-gplink'] = (ps, n, pos) => {
  const d = adCtx(ps, 'Set-GPLink', true);
  const g = findGpo(d, pick(n, 'name') ?? pos[0], 'Set-GPLink');
  const target = gpTarget(d, pick(n, 'target') ?? pos[1], 'Set-GPLink');
  const l = d.links.find((x) => x.gpo === g.name && lc(x.target) === lc(target));
  if (!l) throw err('Set-GPLink', `The GPO "${g.name}" is not linked to ${target}.`);
  if (n.linkenabled !== undefined) l.enabled = yes(n.linkenabled);
  if (n.enforced !== undefined) l.enforced = yes(n.enforced);
  if (n.order !== undefined) {
    const want = Number(n.order);
    const others = d.links.filter((x) => x !== l && lc(x.target) === lc(target)).sort((a, b) => a.order - b.order);
    others.splice(want - 1, 0, l);
    others.forEach((x, i) => (x.order = i + 1));
  }
  changed(ps);
  return [];
};
C['remove-gplink'] = (ps, n, pos) => {
  const d = adCtx(ps, 'Remove-GPLink', true);
  const g = findGpo(d, pick(n, 'name') ?? pos[0], 'Remove-GPLink');
  const target = gpTarget(d, pick(n, 'target') ?? pos[1], 'Remove-GPLink');
  const before = d.links.length;
  d.links = d.links.filter((x) => !(x.gpo === g.name && lc(x.target) === lc(target)));
  if (before === d.links.length) throw err('Remove-GPLink', 'The link does not exist.');
  changed(ps);
  return [];
};
C['set-gpregistryvalue'] = (ps, n, pos) => {
  const d = adCtx(ps, 'Set-GPRegistryValue', true);
  const g = findGpo(d, pick(n, 'name') ?? pos[0], 'Set-GPRegistryValue');
  const key = S(pick(n, 'key')).replace(/^HKEY_LOCAL_MACHINE/i, 'HKLM').replace(/^HKEY_CURRENT_USER/i, 'HKCU');
  const vn = S(pick(n, 'valuename'));
  if (!/^HK(LM|CU)\\/i.test(key) || !vn) throw err('Set-GPRegistryValue', 'Specify -Key HKLM\\… or HKCU\\… and -ValueName.');
  const val = S(pick(n, 'value'));
  const known = settingByReg(key, vn);
  const slot = /^HKLM/i.test(key) ? g.computer : g.user;
  slot[known ?? `reg:${key}\\${vn}`] = val;
  changed(ps);
  return [{ __t: 'GPRV', DisplayName: g.name, KeyPath: key, ValueName: vn, Value: val, Setting: known ? POLICY_SETTINGS[known].label : '(registry value)' }];
};
VIEWS.GPRV = { cols: ['DisplayName', 'KeyPath', 'ValueName', 'Value', 'Setting'], list: true };
C['remove-gpregistryvalue'] = (ps, n, pos) => {
  const d = adCtx(ps, 'Remove-GPRegistryValue', true);
  const g = findGpo(d, pick(n, 'name') ?? pos[0], 'Remove-GPRegistryValue');
  const key = S(pick(n, 'key'));
  const vn = S(pick(n, 'valuename'));
  const known = settingByReg(key, vn) ?? `reg:${key}\\${vn}`;
  delete g.computer[known];
  delete g.user[known];
  changed(ps);
  return [];
};
C['get-gpregistryvalue'] = (ps, n, pos) => {
  const d = adCtx(ps, 'Get-GPRegistryValue', false);
  const g = findGpo(d, pick(n, 'name') ?? pos[0], 'Get-GPRegistryValue');
  return [...Object.entries(g.computer), ...Object.entries(g.user)].map(([k, v]) => ({ __t: 'GPRV', DisplayName: g.name, KeyPath: POLICY_SETTINGS[k]?.reg.replace(/\\[^\\]+$/, '') ?? k.replace(/^reg:/, ''), ValueName: POLICY_SETTINGS[k]?.reg.split('\\').pop() ?? '', Value: v, Setting: POLICY_SETTINGS[k]?.label ?? '' }));
};
C['set-gppermission'] = (ps, n, pos) => {
  const d = adCtx(ps, 'Set-GPPermission', true);
  const g = findGpo(d, pick(n, 'name') ?? pos[0], 'Set-GPPermission');
  const who = S(pick(n, 'targetname'));
  const nm = who.replace(/^.*\\/, '');
  if (lc(nm) !== 'authenticated users' && !findGroup(d, nm) && !findUser(d, nm) && !findComputer(d, nm)) throw err('Set-GPPermission', `Trustee "${who}" could not be found.`);
  const level = lc(S(pick(n, 'permissionlevel') ?? 'GpoApply'));
  const canon = lc(nm) === 'authenticated users' ? 'Authenticated Users' : findGroup(d, nm)?.name ?? findUser(d, nm)?.sam ?? `${findComputer(d, nm)!.name}$`;
  if (level === 'gpoapply') {
    if (!g.filter.some((f) => lc(f) === lc(canon))) g.filter.push(canon);
  } else if (level === 'none' || level === 'gporead') g.filter = g.filter.filter((f) => lc(f) !== lc(canon));
  else throw err('Set-GPPermission', 'PermissionLevel must be GpoApply, GpoRead, GpoEdit, GpoEditDeleteModifySecurity or None.');
  changed(ps);
  return [];
};
C['get-gppermission'] = (ps, n, pos) => {
  const d = adCtx(ps, 'Get-GPPermission', false);
  const g = findGpo(d, pick(n, 'name') ?? pos[0], 'Get-GPPermission');
  return [...g.filter.map((f) => ({ __t: 'GPPerm', Trustee: f, Permission: 'GpoApply' })), { __t: 'GPPerm', Trustee: 'Domain Admins', Permission: 'GpoEditDeleteModifySecurity' }];
};
C['get-gpinheritance'] = (ps, n, pos) => {
  const d = adCtx(ps, 'Get-GPInheritance', false);
  const t = gpTarget(d, pick(n, 'target') ?? pos[0], 'Get-GPInheritance');
  const links = d.links.filter((l) => lc(l.target) === lc(t)).sort((a, b) => a.order - b.order);
  return [{ __t: 'GPInh', Name: t.split(',')[0].replace(/^(OU|DC)=/, ''), ContainerType: lc(t) === lc(domainDn(d.fqdn)) ? 'Domain' : 'OU', Path: t, GpoInheritanceBlocked: !!findOu(d, t)?.blockInheritance, GpoLinks: links.map((l) => `${l.gpo}${l.enabled ? '' : ' (link disabled)'}${l.enforced ? ' (enforced)' : ''}`).join(', ') }];
};
VIEWS.GPInh = { cols: ['Name', 'ContainerType', 'Path', 'GpoInheritanceBlocked', 'GpoLinks'], list: true };
C['set-gpinheritance'] = (ps, n, pos) => {
  const d = adCtx(ps, 'Set-GPInheritance', true);
  const t = gpTarget(d, pick(n, 'target') ?? pos[0], 'Set-GPInheritance');
  const o = findOu(d, t);
  if (!o) throw err('Set-GPInheritance', 'Inheritance can only be blocked on an OU.');
  o.blockInheritance = yes(pick(n, 'isblocked'));
  changed(ps);
  return [];
};

/** Apply Group Policy on this host (gpupdate / restart). */
export function applyGp(ps: Ps, scope: 'all' | 'computer' | 'user' = 'all') {
  const d = ps.dom;
  const w = ps.win;
  if (!d || !w.domain || w.pendingDomain) return 'Updating policy...\n\nComputer Policy update has completed successfully. (Not a domain member – only local policy applies.)';
  const comp = findComputer(d, w.hostname);
  if (!comp) return 'The processing of Group Policy failed. Windows could not resolve the computer name. (No computer account in the domain.)';
  if (!winResolve(ps, `_ldap._tcp.dc._msdcs.${d.fqdn}`, 'SRV').ok) return 'Updating policy...\n\nComputer policy could not be updated successfully. The following errors were encountered:\n\nThe processing of Group Policy failed. Windows could not resolve the computer name. This could be caused by a name resolution failure (check the DNS server setting).';
  const cr = resultantPolicy(d, comp.ou, 'computer', `${comp.name}$`);
  const prev = w.gp;
  w.gp = { applied: cr.applied, denied: cr.denied, settings: cr.settings, at: w.clock, ...(prev?.user ? { user: prev.user, userApplied: prev.userApplied, userSettings: prev.userSettings } : {}) };
  const user = ps.user.includes('\\') && lc(ps.user.split('\\')[0]) === lc(d.netbios) ? findUser(d, ps.user.split('\\')[1]) : undefined;
  if (user && scope !== 'computer') {
    const ur = resultantPolicy(d, user.ou, 'user', user.sam);
    w.gp.user = user.sam;
    w.gp.userApplied = ur.applied;
    w.gp.userSettings = ur.settings;
  }
  if (cr.settings.fwDomain === '1') {
    w.fw.profiles.domain = true;
    w.fw.managed = true;
  }
  changed(ps);
  return 'Updating policy...\n\nComputer Policy update has completed successfully.\nUser Policy update has completed successfully.';
}
export function gpresult(ps: Ps, args: string[]): string {
  const w = ps.win;
  const d = ps.dom;
  if (!args.some((a) => /^\/r$/i.test(a) || /^\/scope/i.test(a) || /^\/v$/i.test(a))) return 'GPRESULT [/S system] [/SCOPE scope] [/R | /V | /Z]';
  if (!d || !w.domain || w.pendingDomain) return `RSOP data for ${ps.user} on ${w.hostname} : Logging Mode\n\nThe user/computer is not a member of a domain – no domain Group Policy objects applied.`;
  const comp = findComputer(d, w.hostname);
  const scope = lc(args[args.findIndex((a) => /^\/scope$/i.test(a)) + 1] ?? '');
  const out: string[] = [`Microsoft (R) Windows (R) Operating System Group Policy Result tool v2.0 (simulated)`, '', `RSOP data for ${ps.user} on ${w.hostname} : Logging Mode`, ''];
  if (scope !== 'user') {
    out.push('COMPUTER SETTINGS', '------------------', `    CN=${w.hostname},${comp?.ou ?? '?'}`, `    Last time Group Policy was applied: ${w.gp ? 'at the last gpupdate/restart' : 'never (run gpupdate /force)'}`, `    Domain Name:                        ${d.netbios}`, '', '    Applied Group Policy Objects', '    -----------------------------', ...(w.gp?.applied.length ? w.gp.applied.map((g) => `        ${g}`) : ['        N/A']), '', '    The following GPOs were not applied because they were filtered out', '    -------------------------------------------------------------------', ...(w.gp?.denied ?? []).flatMap((x) => [`        ${x.name}`, `            Filtering:  ${x.reason}`, '']), '');
  }
  if (scope !== 'computer') {
    out.push('USER SETTINGS', '--------------', ...(w.gp?.user ? [`    ${w.gp.user}`, '', '    Applied Group Policy Objects', '    -----------------------------', ...(w.gp.userApplied?.length ? w.gp.userApplied.map((g) => `        ${g}`) : ['        N/A'])] : ['    (no domain user policy – log on as a domain user and run gpupdate)']));
  }
  return out.join('\n');
}

// ---------------- features, DC promotion, domain join ----------------
C['get-windowsfeature'] = (ps, n, pos) => {
  const all = ['AD-Domain-Services', 'DNS', 'RSAT-AD-PowerShell', 'GPMC', 'FS-FileServer', 'Web-Server'];
  const want = pick(n, 'name') ?? pos[0];
  return all.filter((f) => !want || new RegExp('^' + S(want).replace(/\*/g, '.*') + '$', 'i').test(f)).map((f) => ({ __t: 'Feature', DisplayName: f, Name: f, InstallState: ps.win.features.includes(f) ? 'Installed' : 'Available' }));
};
VIEWS.Feature = { cols: ['DisplayName', 'Name', 'InstallState'] };
C['install-windowsfeature'] = (ps, n, pos) => {
  needAdmin(ps, 'Install-WindowsFeature');
  const names = arr(pick(n, 'name') ?? pos[0]).map(S);
  for (const f of names) {
    if (!['AD-Domain-Services', 'DNS', 'RSAT-AD-PowerShell', 'GPMC', 'FS-FileServer', 'Web-Server'].some((x) => lc(x) === lc(f))) throw err('Install-WindowsFeature', `ArgumentNotValid: The role, role service, or feature name is not valid: '${f}'.`);
    const canon = ['AD-Domain-Services', 'DNS', 'RSAT-AD-PowerShell', 'GPMC', 'FS-FileServer', 'Web-Server'].find((x) => lc(x) === lc(f))!;
    if (!ps.win.features.includes(canon)) ps.win.features.push(canon);
    if (n.includemanagementtools && canon === 'AD-Domain-Services') for (const x of ['RSAT-AD-PowerShell', 'GPMC']) if (!ps.win.features.includes(x)) ps.win.features.push(x);
  }
  changed(ps);
  return [{ __t: 'FeatureResult', Success: true, RestartNeeded: 'No', ExitCode: 'Success', FeatureResult: names.join(', ') }];
};
C['install-addsforest'] = (ps, n) => {
  needAdmin(ps, 'Install-ADDSForest');
  const w = ps.win;
  const dev = ps.cli.dev;
  const fqdn = lc(S(pick(n, 'domainname')));
  if (!w.features.includes('AD-Domain-Services')) throw err('Install-ADDSForest', 'Verification of prerequisites for Domain Controller promotion failed. The Active Directory Domain Services role is not installed (Install-WindowsFeature AD-Domain-Services -IncludeManagementTools).');
  if (!/^[a-z0-9-]+(\.[a-z0-9-]+)+$/.test(fqdn)) throw err('Install-ADDSForest', 'The specified domain name is not a valid fully qualified DNS name (e.g. corp.local).');
  if (!pick(n, 'safemodeadministratorpassword')) throw err('Install-ADDSForest', 'A Directory Services Restore Mode (DSRM) password is required: -SafeModeAdministratorPassword (ConvertTo-SecureString …).');
  if (!dev.ifaces[0].ip || dev.ifaces[0].dhcp) throw err('Install-ADDSForest', 'Verification of prerequisites failed: this computer has a dynamically assigned IP address. A domain controller needs a static IP address (New-NetIPAddress).');
  if (w.domain) throw err('Install-ADDSForest', 'This computer is already a domain member or domain controller.');
  const nb = S(pick(n, 'domainnetbiosname') ?? fqdn.split('.')[0]).toUpperCase();
  const d = newDomain(fqdn, dev.id, w.hostname);
  d.netbios = nb;
  dev.ad = d;
  w.isDC = true;
  w.domain = fqdn;
  if (!w.features.includes('DNS')) w.features.push('DNS');
  dev.dns = dev.ifaces[0].ip;
  d.dnsRecords.push({ name: `${w.hostname}.${fqdn}`, type: 'A', value: dev.ifaces[0].ip! }, { name: fqdn, type: 'A', value: dev.ifaces[0].ip! }, { name: `_ldap._tcp.dc._msdcs.${fqdn}`, type: 'SRV', value: `${w.hostname}.${fqdn}` }, { name: `_kerberos._tcp.${fqdn}`, type: 'SRV', value: `${w.hostname}.${fqdn}` });
  ps.cli.session.user = `${nb}\\Administrator`;
  w.logon = `${nb}\\Administrator`;
  ps.user = `${nb}\\Administrator`;
  ps.dom = d;
  changed(ps);
  return [`WARNING: A delegation for this DNS server cannot be created because the authoritative parent zone cannot be found. (Normal for a new private forest.)\n\nThe server is being promoted to a domain controller and will restart.\n(simulated restart complete – you are now signed in as ${nb}\\Administrator)`];
};
C['add-computer'] = (ps, n) => {
  needAdmin(ps, 'Add-Computer');
  const w = ps.win;
  const fqdn = lc(S(pick(n, 'domainname')));
  const fail = (why: string) => err('Add-Computer', `Computer '${w.hostname}' failed to join domain '${fqdn}' from its current workgroup 'WORKGROUP' with following error message: ${why}`);
  if (w.domain) throw err('Add-Computer', `Cannot add computer '${w.hostname}' to domain '${fqdn}' because it is already in that domain (or another domain).`);
  const srv = winResolve(ps, `_ldap._tcp.dc._msdcs.${fqdn}`, 'SRV');
  if (!srv.ok) throw fail('The specified domain either does not exist or could not be contacted. (No domain controller was found via DNS – is the DNS server set to the DC?)');
  const dcDev = ps.cli.topo.devices.find((x) => x.ad && lc(x.ad.fqdn) === fqdn);
  if (!dcDev) throw fail('The specified domain either does not exist or could not be contacted.');
  const d = dcDev.ad!;
  const cred = S((pick(n, 'credential') as any)?.UserName ?? pick(n, 'credential') ?? '');
  if (!cred) throw err('Add-Computer', 'Specify -Credential DOMAIN\\user (an account allowed to join computers).');
  const cu = findUser(d, cred.replace(/^.*\\/, '').replace(/@.*/, ''));
  if (!cu || !cu.enabled) throw fail('The user name or password is incorrect.');
  if (cu.lockedOut) throw fail('The referenced account is currently locked out and may not be logged on to.');
  const ou = S(pick(n, 'oupath') ?? `CN=Computers,${domainDn(fqdn)}`).replace(/\s*,\s*/g, ',');
  if (!containerExists(d, ou)) throw fail(`The specified OU "${ou}" does not exist.`);
  const isDA = adGroupsOf(d, cu.sam).some((g) => lc(g) === 'domain admins');
  const delegated = d.delegations.some((x) => x.right === 'JoinComputers' && lc(ou).endsWith(lc(x.ou)) && adGroupsOf(d, cu.sam).map((g) => lc(`${d.netbios}\\${g}`)).concat(lc(`${d.netbios}\\${cu.sam}`)).includes(lc(x.who)));
  if (!isDA && !delegated) throw fail('Access is denied. (The account has no right to create computer objects in that OU.)');
  const existing = findComputer(d, w.hostname);
  if (existing && existing.enabled && !n.force) throw fail('The account already exists. (A computer object with this name exists – remove the stale object or rename this computer.)');
  if (existing) existing.ou = ou;
  else d.computers.push({ name: w.hostname, ou, enabled: true, os: 'Windows 11 Enterprise' });
  w.pendingDomain = fqdn;
  w.domain = fqdn;
  logEvent(dcDev.win!, 'Security', 4741, { TargetUserName: `${w.hostname}$`, SubjectUserName: cred }, `A computer account was created: ${w.hostname}$ by ${cred}`);
  changed(ps);
  if (n.restart) return C['restart-computer'](ps, {}, [], []);
  return ['WARNING: The changes will take effect after you restart the computer ' + w.hostname + '.'];
};
C['remove-computer'] = (ps) => {
  needAdmin(ps, 'Remove-Computer');
  delete ps.win.domain;
  delete ps.win.pendingDomain;
  delete ps.win.gp;
  changed(ps);
  return ['WARNING: The changes will take effect after you restart the computer.'];
};
C['restart-computer'] = (ps) => {
  const w = ps.win;
  if (w.pendingDomain) delete w.pendingDomain;
  const dcDev = w.domain ? ps.cli.topo.devices.find((x) => x.ad && lc(x.ad.fqdn) === lc(w.domain!)) : undefined;
  ps.dom = dcDev?.ad;
  const msg = ps.dom ? applyGp(ps, 'computer') : '';
  changed(ps);
  return [`(simulated restart of ${w.hostname} complete)${ps.dom ? '\nGroup Policy processed at startup: ' + (w.gp?.applied.join(', ') || 'none') : ''}${msg.includes('failed') ? '\n' + msg : ''}`];
};
C['test-computersecurechannel'] = (ps) => [!!(ps.dom && ps.win.domain && !ps.win.pendingDomain && findComputer(ps.dom, ps.win.hostname)?.enabled)];
