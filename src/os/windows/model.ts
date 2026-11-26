// Simulated Windows host and Active Directory domain: local accounts, NTFS ACLs and shares,
// Windows Firewall, event logs, services/Defender, and an AD domain (OUs, users, groups, computers,
// GPOs with links, enforcement, block inheritance and security filtering) with resultant-policy calculation.
// Pure data + functions; no UI. Simplifications are documented in the README.
import { inSubnet, parseCidr } from '../../engine/ip';

// ---------------- types ----------------
export type Right = 'F' | 'M' | 'RX' | 'R' | 'W';
export interface Ace {
  who: string; // DOMAIN\name, BUILTIN\Users, Everyone, …
  allow: boolean;
  rights: Right;
  inherited?: boolean; // only in computed ACLs
}
export interface WinNode {
  t: 'd' | 'f';
  name: string; // display name (case preserved)
  owner: string;
  aces: Ace[]; // explicit ACEs
  protected?: boolean; // inheritance disabled
  c?: string;
}
export interface WinShare {
  name: string;
  path: string;
  perms: { who: string; level: 'Full' | 'Change' | 'Read' }[];
}
export interface FwRule {
  name: string;
  dir: 'in' | 'out';
  action: 'allow' | 'block';
  proto: 'tcp' | 'udp' | 'icmp' | 'any';
  port?: number;
  remote?: string; // CIDR or IP, undefined = any
  enabled: boolean;
  profiles: ('domain' | 'private' | 'public')[];
  group?: string;
  gpo?: string; // deployed by GPO
}
export interface WinEvent {
  rec: number;
  t: number;
  log: 'Security' | 'System' | 'Application';
  id: number;
  level: 'Information' | 'Warning' | 'Error' | 'Audit Success' | 'Audit Failure';
  data: Record<string, string>;
  msg: string;
}
export interface WinService {
  name: string;
  display: string;
  status: 'Running' | 'Stopped';
  start: 'Automatic' | 'Manual' | 'Disabled';
  account?: string;
}
export interface LocalUser {
  name: string;
  enabled: boolean;
  pwNeverExpires: boolean;
  pwSet: boolean;
  description?: string;
  builtin?: boolean;
}
export interface WinSys {
  hostname: string;
  users: LocalUser[];
  groups: { name: string; members: string[]; description?: string }[];
  fs: Record<string, WinNode>; // key: lower-case path with backslashes, e.g. c:\shares\finance
  shares: WinShare[];
  fw: { managed: boolean; profiles: Record<'domain' | 'private' | 'public', boolean>; rules: FwRule[]; defaultIn: 'block' | 'allow' };
  events: WinEvent[];
  services: WinService[];
  features: string[]; // installed roles/features (AD-Domain-Services, DNS, RSAT-AD-PowerShell…)
  domain?: string; // joined domain (FQDN) – or the DC's own domain
  pendingDomain?: string; // joined but not yet restarted
  policy: { minPwLen: number; maxPwAge: number; lockoutThreshold: number; lockoutMinutes: number }; // local / effective account policy
  defender: { realtime: boolean; asr: Record<string, 'Enabled' | 'AuditMode' | 'Disabled'>; smb1: boolean; tamper: boolean };
  reg: Record<string, string>; // effective registry-based settings "HKLM\\...\\Value" -> data
  gp?: { applied: string[]; denied: { name: string; reason: string }[]; settings: Record<string, string>; at: number; user?: string; userApplied?: string[]; userSettings?: Record<string, string> };
  clock: number;
  rec: number;
  isDC?: boolean;
  logon?: string; // account signed in at the console (e.g. CORP\\amira or student)
}

export interface AdUser {
  sam: string;
  name: string;
  given?: string;
  surname?: string;
  ou: string; // DN of the container, e.g. OU=Staff,DC=corp,DC=local or CN=Users,DC=corp,DC=local
  enabled: boolean;
  lockedOut: boolean;
  badPwd: number;
  pwNeverExpires: boolean;
  noPreauth?: boolean;
  spn?: string[];
  department?: string;
  title?: string;
  lastLogonDays?: number; // days since last logon (simulated clock)
  pwLastSetDays?: number;
  description?: string;
  adminCount?: number;
}
export interface AdGroup {
  name: string;
  ou: string;
  scope: 'Global' | 'DomainLocal' | 'Universal';
  category: 'Security' | 'Distribution';
  members: string[]; // sam names of users, group names, or computer$ names
  builtin?: boolean;
  description?: string;
}
export interface AdComputer {
  name: string;
  ou: string;
  enabled: boolean;
  unconstrained?: boolean;
  os?: string;
}
export interface Gpo {
  name: string;
  id: string;
  computer: Record<string, string>; // setting key -> value
  user: Record<string, string>;
  filter: string[]; // security filtering principals (default Authenticated Users)
  status: 'AllSettingsEnabled' | 'UserSettingsDisabled' | 'ComputerSettingsDisabled' | 'AllSettingsDisabled';
}
export interface GpLink {
  gpo: string; // name
  target: string; // DN (domain root or OU)
  enabled: boolean;
  enforced: boolean;
  order: number; // 1 = highest precedence at that container
}
export interface AdDomain {
  fqdn: string; // corp.local
  netbios: string; // CORP
  dcId: string; // device id of the DC
  ous: { dn: string; name: string; protected: boolean; blockInheritance?: boolean; description?: string }[];
  users: AdUser[];
  groups: AdGroup[];
  computers: AdComputer[];
  gpos: Gpo[];
  links: GpLink[];
  delegations: { ou: string; who: string; right: 'ResetPassword' | 'CreateDeleteUsers' | 'FullControl' | 'JoinComputers' }[];
  passwordPolicy: { minLen: number; maxAgeDays: number; complexity: boolean; lockoutThreshold: number; lockoutMinutes: number; history: number };
  krbtgtPwAgeDays: number;
  dnsRecords: { name: string; type: 'A' | 'SRV'; value: string }[];
}

// ---------------- helpers ----------------
export const T0 = Date.UTC(2026, 10, 2, 8, 0, 0);
export const domainDn = (fqdn: string) => fqdn.split('.').map((p) => `DC=${p}`).join(',');
export const lc = (s: string) => s.toLowerCase();
export const winKey = (p: string) => lc(p.replace(/\//g, '\\').replace(/\\+$/, '') || p);
export const parentKey = (k: string) => (k.lastIndexOf('\\') > 2 ? k.slice(0, k.lastIndexOf('\\')) : k.length > 3 ? k.slice(0, 3) : '');

export function newWin(hostname: string, o: { users?: string[]; admins?: string[]; managedFw?: boolean } = {}): WinSys {
  const w: WinSys = {
    hostname,
    users: [
      { name: 'Administrator', enabled: false, pwNeverExpires: false, pwSet: true, builtin: true, description: 'Built-in account for administering the computer/domain' },
      { name: 'Guest', enabled: false, pwNeverExpires: true, pwSet: false, builtin: true, description: 'Built-in account for guest access to the computer/domain' },
    ],
    groups: [
      { name: 'Administrators', members: ['Administrator'] },
      { name: 'Users', members: ['NT AUTHORITY\\Authenticated Users'] },
      { name: 'Remote Desktop Users', members: [] },
      { name: 'Guests', members: ['Guest'] },
      { name: 'Backup Operators', members: [] },
      { name: 'Event Log Readers', members: [] },
    ],
    fs: {},
    shares: [],
    fw: { managed: !!o.managedFw, profiles: { domain: true, private: true, public: true }, rules: [], defaultIn: 'block' },
    events: [],
    services: [
      { name: 'WinDefend', display: 'Microsoft Defender Antivirus Service', status: 'Running', start: 'Automatic' },
      { name: 'LanmanServer', display: 'Server', status: 'Running', start: 'Automatic' },
      { name: 'TermService', display: 'Remote Desktop Services', status: 'Running', start: 'Manual' },
      { name: 'Spooler', display: 'Print Spooler', status: 'Running', start: 'Automatic' },
      { name: 'RemoteRegistry', display: 'Remote Registry', status: 'Stopped', start: 'Disabled' },
      { name: 'W32Time', display: 'Windows Time', status: 'Running', start: 'Automatic' },
    ],
    features: [],
    policy: { minPwLen: 0, maxPwAge: 42, lockoutThreshold: 0, lockoutMinutes: 30 },
    defender: { realtime: true, asr: {}, smb1: false, tamper: true },
    reg: {},
    clock: T0,
    rec: 1000,
  };
  const dirs = ['C:\\', 'C:\\Windows', 'C:\\Windows\\System32', 'C:\\Program Files', 'C:\\Users', 'C:\\Users\\Public', 'C:\\Temp'];
  for (const d of dirs) mkNode(w, d, 'd', 'NT AUTHORITY\\SYSTEM', d === 'C:\\' ? [{ who: 'BUILTIN\\Administrators', allow: true, rights: 'F' }, { who: 'NT AUTHORITY\\SYSTEM', allow: true, rights: 'F' }, { who: 'BUILTIN\\Users', allow: true, rights: 'RX' }] : []);
  for (const u of o.users ?? []) addLocalUser(w, u);
  for (const a of o.admins ?? []) addLocalMember(w, 'Administrators', a);
  return w;
}

export function mkNode(w: WinSys, path: string, t: 'd' | 'f', owner: string, aces: Ace[] = [], c?: string, prot = false) {
  const k = winKey(path);
  const p = parentKey(k);
  if (p && !w.fs[p]) mkNode(w, path.slice(0, path.replace(/\\+$/, '').lastIndexOf('\\')) || path.slice(0, 3), 'd', owner);
  w.fs[k] = { t, name: path.replace(/\\+$/, '') || path, owner, aces, protected: prot, c };
  return w.fs[k];
}
export function addLocalUser(w: WinSys, name: string, o: Partial<LocalUser> = {}) {
  w.users.push({ name, enabled: true, pwNeverExpires: false, pwSet: true, ...o });
  addLocalMember(w, 'Users', name);
  mkNode(w, `C:\\Users\\${name}`, 'd', `${w.hostname}\\${name}`, [{ who: `${w.hostname}\\${name}`, allow: true, rights: 'F' }, { who: 'BUILTIN\\Administrators', allow: true, rights: 'F' }, { who: 'NT AUTHORITY\\SYSTEM', allow: true, rights: 'F' }], undefined, true);
}
export function addLocalMember(w: WinSys, group: string, member: string) {
  const g = w.groups.find((x) => lc(x.name) === lc(group));
  if (g && !g.members.some((m) => lc(m) === lc(member))) g.members.push(member);
}

export function logEvent(w: WinSys, log: WinEvent['log'], id: number, data: Record<string, string>, msg: string, level?: WinEvent['level']) {
  w.clock += 1000;
  w.events.push({ rec: ++w.rec, t: w.clock, log, id, level: level ?? (log === 'Security' ? ([4625, 4771, 4776].includes(id) ? 'Audit Failure' : 'Audit Success') : 'Information'), data, msg });
}

// ---------------- AD ----------------
export function newDomain(fqdn: string, dcId: string, dcName: string): AdDomain {
  const root = domainDn(fqdn);
  const nb = fqdn.split('.')[0].toUpperCase();
  return {
    fqdn,
    netbios: nb,
    dcId,
    ous: [{ dn: `OU=Domain Controllers,${root}`, name: 'Domain Controllers', protected: true }],
    users: [
      { sam: 'Administrator', name: 'Administrator', ou: `CN=Users,${root}`, enabled: true, lockedOut: false, badPwd: 0, pwNeverExpires: true, adminCount: 1, lastLogonDays: 0, pwLastSetDays: 30 },
      { sam: 'Guest', name: 'Guest', ou: `CN=Users,${root}`, enabled: false, lockedOut: false, badPwd: 0, pwNeverExpires: true },
      { sam: 'krbtgt', name: 'krbtgt', ou: `CN=Users,${root}`, enabled: false, lockedOut: false, badPwd: 0, pwNeverExpires: false, spn: ['kadmin/changepw'] },
    ],
    groups: [
      { name: 'Domain Admins', ou: `CN=Users,${root}`, scope: 'Global', category: 'Security', members: ['Administrator'], builtin: true },
      { name: 'Enterprise Admins', ou: `CN=Users,${root}`, scope: 'Universal', category: 'Security', members: ['Administrator'], builtin: true },
      { name: 'Schema Admins', ou: `CN=Users,${root}`, scope: 'Universal', category: 'Security', members: ['Administrator'], builtin: true },
      { name: 'Domain Users', ou: `CN=Users,${root}`, scope: 'Global', category: 'Security', members: [], builtin: true },
      { name: 'Domain Computers', ou: `CN=Users,${root}`, scope: 'Global', category: 'Security', members: [], builtin: true },
      { name: 'Domain Controllers', ou: `CN=Users,${root}`, scope: 'Global', category: 'Security', members: [`${dcName}$`], builtin: true },
      { name: 'Administrators', ou: `CN=Builtin,${root}`, scope: 'DomainLocal', category: 'Security', members: ['Domain Admins', 'Enterprise Admins', 'Administrator'], builtin: true },
      { name: 'Account Operators', ou: `CN=Builtin,${root}`, scope: 'DomainLocal', category: 'Security', members: [], builtin: true },
      { name: 'Backup Operators', ou: `CN=Builtin,${root}`, scope: 'DomainLocal', category: 'Security', members: [], builtin: true },
      { name: 'Protected Users', ou: `CN=Users,${root}`, scope: 'Global', category: 'Security', members: [], builtin: true },
    ],
    computers: [{ name: dcName, ou: `OU=Domain Controllers,${root}`, enabled: true, os: 'Windows Server 2022 Standard' }],
    gpos: [
      { name: 'Default Domain Policy', id: '{31B2F340-016D-11D2-945F-00C04FB984F9}', computer: {}, user: {}, filter: ['Authenticated Users'], status: 'AllSettingsEnabled' },
      { name: 'Default Domain Controllers Policy', id: '{6AC1786C-016F-11D2-945F-00C04FB984F9}', computer: {}, user: {}, filter: ['Authenticated Users'], status: 'AllSettingsEnabled' },
    ],
    links: [
      { gpo: 'Default Domain Policy', target: root, enabled: true, enforced: false, order: 1 },
      { gpo: 'Default Domain Controllers Policy', target: `OU=Domain Controllers,${root}`, enabled: true, enforced: false, order: 1 },
    ],
    delegations: [],
    passwordPolicy: { minLen: 7, maxAgeDays: 42, complexity: true, lockoutThreshold: 0, lockoutMinutes: 30, history: 24 },
    krbtgtPwAgeDays: 30,
    dnsRecords: [],
  };
}
export const findUser = (d: AdDomain, id: string) => d.users.find((u) => lc(u.sam) === lc(id.replace(/^.*\\/, '').replace(/@.*$/, '')) || lc(u.name) === lc(id));
export const findGroup = (d: AdDomain, id: string) => d.groups.find((g) => lc(g.name) === lc(id.replace(/^.*\\/, '')));
export const findComputer = (d: AdDomain, id: string) => d.computers.find((c) => lc(c.name) === lc(id.replace(/\$$/, '')));
export const findOu = (d: AdDomain, dn: string) => d.ous.find((o) => lc(o.dn) === lc(dn.replace(/\s*,\s*/g, ',')));
export const containerExists = (d: AdDomain, dn: string) => {
  const root = domainDn(d.fqdn);
  const n = lc(dn.replace(/\s*,\s*/g, ','));
  return n === lc(root) || n === lc(`CN=Users,${root}`) || n === lc(`CN=Computers,${root}`) || !!findOu(d, dn);
};
/** Recursive group membership of a principal (user sam, computer name$ or group). */
export function adGroupsOf(d: AdDomain, principal: string): string[] {
  const out = new Set<string>();
  const isUser = !!findUser(d, principal) && !principal.endsWith('$');
  if (isUser) out.add('Domain Users');
  if (principal.endsWith('$')) out.add('Domain Computers');
  const walk = (p: string) => {
    for (const g of d.groups) if (g.members.some((m) => lc(m) === lc(p)) && !out.has(g.name)) {
      out.add(g.name);
      walk(g.name);
    }
  };
  walk(principal);
  for (const g of [...out]) walk(g);
  return [...out];
}
export function groupMembersRecursive(d: AdDomain, group: string, seen = new Set<string>()): string[] {
  const g = findGroup(d, group);
  if (!g || seen.has(lc(g.name))) return [];
  seen.add(lc(g.name));
  return g.members.flatMap((m) => (findGroup(d, m) && !findUser(d, m) ? groupMembersRecursive(d, m, seen) : [m]));
}

// ---------------- Group Policy ----------------
export interface GpResult {
  applied: string[];
  denied: { name: string; reason: string }[];
  settings: Record<string, string>;
  sources: Record<string, string>; // setting -> winning GPO
}
/** LSDOU processing for an object located in container `dn`. */
export function resultantPolicy(d: AdDomain, dn: string, kind: 'computer' | 'user', principal: string): GpResult {
  const root = domainDn(d.fqdn);
  // containers from the domain root down to the object's OU
  const chain: string[] = [root];
  const parts = dn.split(',');
  const ouParts = parts.filter((p) => /^OU=/i.test(p));
  for (let i = ouParts.length - 1; i >= 0; i--) chain.push([...ouParts.slice(i), root].join(','));
  // block inheritance: the deepest blocking OU cuts everything above it except enforced links
  let blockAt = -1;
  chain.forEach((c, i) => {
    if (findOu(d, c)?.blockInheritance) blockAt = i;
  });
  const ordered: { link: GpLink; level: number }[] = [];
  chain.forEach((c, level) => {
    const links = d.links.filter((l) => lc(l.target) === lc(c)).sort((a, b) => b.order - a.order); // lowest precedence first
    for (const l of links) ordered.push({ link: l, level });
  });
  const groups = adGroupsOf(d, principal).map(lc);
  const res: GpResult = { applied: [], denied: [], settings: {}, sources: {} };
  const normal = ordered.filter((x) => !x.link.enforced);
  const enforced = ordered.filter((x) => x.link.enforced).sort((a, b) => b.level - a.level); // enforced: higher containers win → apply last
  for (const { link, level } of [...normal, ...enforced]) {
    const g = d.gpos.find((x) => x.name === link.gpo);
    if (!g) continue;
    if (!link.enabled) {
      res.denied.push({ name: g.name, reason: 'Disabled Link' });
      continue;
    }
    if (!link.enforced && level < blockAt) {
      res.denied.push({ name: g.name, reason: 'Blocked by inheritance (Block Inheritance on a child OU)' });
      continue;
    }
    const filtered = !g.filter.some((f) => lc(f) === 'authenticated users' || lc(f) === lc(principal) || groups.includes(lc(f.replace(/^.*\\/, ''))));
    if (filtered) {
      res.denied.push({ name: g.name, reason: 'Denied (Security)' });
      continue;
    }
    const off = g.status === 'AllSettingsDisabled' || (kind === 'computer' && g.status === 'ComputerSettingsDisabled') || (kind === 'user' && g.status === 'UserSettingsDisabled');
    const s = kind === 'computer' ? g.computer : g.user;
    if (off || !Object.keys(s).length) {
      res.denied.push({ name: g.name, reason: off ? 'Disabled GPO' : 'Empty' });
      continue;
    }
    res.applied = [...res.applied.filter((x) => x !== g.name), g.name];
    for (const [k, v] of Object.entries(s)) {
      res.settings[k] = v;
      res.sources[k] = g.name;
    }
  }
  return res;
}

/** Friendly policy settings (stored as registry-style keys in GPOs). */
export const POLICY_SETTINGS: Record<string, { label: string; kind: 'computer' | 'user'; reg: string }> = {
  usbStorage: { label: 'Removable storage: deny all access (USBSTOR Start=4)', kind: 'computer', reg: 'HKLM\\SYSTEM\\CurrentControlSet\\Services\\USBSTOR\\Start' },
  llmnr: { label: 'Turn off multicast name resolution (LLMNR)', kind: 'computer', reg: 'HKLM\\Software\\Policies\\Microsoft\\Windows NT\\DNSClient\\EnableMulticast' },
  fwDomain: { label: 'Windows Defender Firewall: Domain profile on', kind: 'computer', reg: 'HKLM\\Software\\Policies\\Microsoft\\WindowsFirewall\\DomainProfile\\EnableFirewall' },
  screenTimeout: { label: 'Screen saver timeout (seconds)', kind: 'user', reg: 'HKCU\\Software\\Policies\\Microsoft\\Windows\\Control Panel\\Desktop\\ScreenSaveTimeOut' },
  screenSecure: { label: 'Password protect the screen saver', kind: 'user', reg: 'HKCU\\Software\\Policies\\Microsoft\\Windows\\Control Panel\\Desktop\\ScreenSaverIsSecure' },
  noControlPanel: { label: 'Prohibit access to Control Panel and PC settings', kind: 'user', reg: 'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer\\NoControlPanel' },
  rdpNla: { label: 'Require Network Level Authentication for RDP', kind: 'computer', reg: 'HKLM\\Software\\Policies\\Microsoft\\Windows NT\\Terminal Services\\UserAuthentication' },
  smb1: { label: 'SMBv1 server disabled', kind: 'computer', reg: 'HKLM\\SYSTEM\\CurrentControlSet\\Services\\LanmanServer\\Parameters\\SMB1' },
  wdigest: { label: 'WDigest: do not store clear-text credentials', kind: 'computer', reg: 'HKLM\\SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\WDigest\\UseLogonCredential' },
  autorun: { label: 'Turn off AutoPlay on all drives', kind: 'computer', reg: 'HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer\\NoDriveTypeAutoRun' },
};
export const settingByReg = (key: string, value: string) => Object.entries(POLICY_SETTINGS).find(([, s]) => lc(`${s.reg}`) === lc(`${key}\\${value}`))?.[0];

// ---------------- NTFS ----------------
export const RIGHT_RANK: Record<Right, number> = { R: 1, RX: 2, W: 1, M: 3, F: 4 };
export const RIGHT_NAME: Record<Right, string> = { F: 'FullControl', M: 'Modify', RX: 'ReadAndExecute', R: 'Read', W: 'Write' };
export function effectiveAcl(w: WinSys, key: string): Ace[] {
  const n = w.fs[key];
  if (!n) return [];
  const p = parentKey(key);
  const inh = n.protected || !p ? [] : effectiveAcl(w, p).map((a) => ({ ...a, inherited: true }));
  return [...n.aces.map((a) => ({ ...a, inherited: false })), ...inh];
}
/** Can the identity (set of principal names) read / write / modify? Deny wins over allow at the same level; explicit beats inherited. */
export function ntfsAccess(w: WinSys, key: string, ids: string[]): { read: boolean; write: boolean; modify: boolean; full: boolean } {
  const acl = effectiveAcl(w, key);
  const mine = acl.filter((a) => ids.some((i) => lc(i) === lc(a.who) || lc(i.replace(/^.*\\/, '')) === lc(a.who.replace(/^.*\\/, ''))));
  const has = (need: 'read' | 'write' | 'modify' | 'full') => {
    const grants = (r: Right) => (need === 'read' ? r !== 'W' : need === 'write' ? r === 'W' || r === 'M' || r === 'F' : need === 'modify' ? r === 'M' || r === 'F' : r === 'F');
    const denyEx = mine.some((a) => !a.allow && !a.inherited && grants(a.rights));
    const allowEx = mine.some((a) => a.allow && !a.inherited && grants(a.rights));
    const denyIn = mine.some((a) => !a.allow && a.inherited && grants(a.rights));
    const allowIn = mine.some((a) => a.allow && a.inherited && grants(a.rights));
    if (denyEx) return false;
    if (allowEx) return true;
    if (denyIn) return false;
    return allowIn;
  };
  return { read: has('read'), write: has('write'), modify: has('modify'), full: has('full') };
}
export function shareAccess(s: WinShare, ids: string[]): 'Full' | 'Change' | 'Read' | 'None' {
  const levels = s.perms.filter((p) => ids.some((i) => lc(i) === lc(p.who) || lc(i.replace(/^.*\\/, '')) === lc(p.who.replace(/^.*\\/, '')))).map((p) => p.level);
  return levels.includes('Full') ? 'Full' : levels.includes('Change') ? 'Change' : levels.includes('Read') ? 'Read' : 'None';
}

/** Security principals for a user on a host: the account, its local/domain groups and well-known identities. */
export function identityOf(host: WinSys, user: string, dom?: AdDomain): string[] {
  const ids = ['Everyone', 'NT AUTHORITY\\Authenticated Users', 'Authenticated Users', 'BUILTIN\\Users', 'Users'];
  const isDomain = user.includes('\\') && dom && lc(user.split('\\')[0]) === lc(dom.netbios);
  const bare = user.replace(/^.*\\/, '');
  ids.push(user, bare);
  if (isDomain && dom) {
    const gs = adGroupsOf(dom, bare);
    for (const g of gs) ids.push(`${dom.netbios}\\${g}`, g);
  }
  // local groups (members may be local names or DOMAIN\names / DOMAIN\groups)
  for (const g of host.groups) if (g.members.some((m) => ids.some((i) => lc(i) === lc(m)) || lc(m) === lc(`${host.hostname}\\${bare}`) && !isDomain)) ids.push(`BUILTIN\\${g.name}`, g.name);
  return [...new Set(ids)];
}
export function isLocalAdmin(host: WinSys, user: string, dom?: AdDomain) {
  return identityOf(host, user, dom).some((i) => lc(i) === 'builtin\\administrators' || (host.isDC && dom && (lc(i) === lc(`${dom.netbios}\\Domain Admins`))));
}

// ---------------- Firewall ----------------
export function winFirewallAllows(w: WinSys, src: string, p: { proto: string; dport?: number; reply?: boolean }, profile: 'domain' | 'private' | 'public'): { allow: boolean; why?: string } {
  if (!w.fw.managed || !w.fw.profiles[profile] || p.reply) return { allow: true };
  const rules = w.fw.rules.filter((r) => r.enabled && r.dir === 'in' && r.profiles.includes(profile));
  const match = (r: FwRule) => (r.proto === 'any' || r.proto === p.proto) && (r.port === undefined || r.port === p.dport) && (!r.remote || (r.remote.includes('/') ? (() => { const c = parseCidr(r.remote!); return !!c && inSubnet(src, c.ip, c.prefix); })() : r.remote === src));
  const block = rules.find((r) => r.action === 'block' && match(r));
  if (block) return { allow: false, why: `Windows Firewall block rule "${block.name}"` };
  const allow = rules.find((r) => r.action === 'allow' && match(r));
  if (allow) return { allow: true };
  return { allow: w.fw.defaultIn === 'allow', why: `Windows Firewall default inbound action (${profile} profile): block` };
}
export const profileOf = (w: WinSys): 'domain' | 'private' | 'public' => (w.domain && !w.pendingDomain ? 'domain' : 'private');
