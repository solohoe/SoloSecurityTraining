// WIN-009 … WIN-015: GP troubleshooting, Windows Firewall, event logs, PowerShell administration,
// authentication failures, endpoint hardening, AD security assessment
import { createRng } from '../../engine/rng';
import type { Topology } from '../../engine/types';
import { winAudit } from '../../os/windows/cmdlets';
import { findComputer, findGroup, findUser, groupMembersRecursive, logEvent, winFirewallAllows, winKey, type FwRule, type WinSys } from '../../os/windows/model';
import { labById } from '../catalog';
import type { FunctionalLab, Task } from '../types';
import { byId, causesCheck, fa, hard, link, mk, nets, pickAnswer } from './common';
import { adIn, answerEq, dcHost, DOMAINS, failR, joinDirect, lcEq, ouDn, pass, PEOPLE, ps, rootDn, samOf, sec, winHost, winIn } from './windowsCommon';

const PW = 'Str0ng-Passw0rd!';
const PROFILES = ['domain', 'private', 'public'] as const;
const fwRule = (name: string, action: FwRule['action'], proto: FwRule['proto'], port?: number, remote?: string, group?: string): FwRule => ({ name, dir: 'in', action, proto, port, remote, enabled: true, profiles: ['domain', 'private', 'public'], group });
const allowsAll = (w: WinSys, src: string, port: number) => PROFILES.every((p) => winFirewallAllows(w, src, { proto: 'tcp', dport: port }, p).allow);
const blocksAll = (w: WinSys, src: string, port: number) => PROFILES.every((p) => !winFirewallAllows(w, src, { proto: 'tcp', dport: port }, p).allow);

// ------------------------------------------------------------------ WIN-009
const GP_FAULTS = {
  disabled: 'The GPO link is disabled',
  wrongou: 'The GPO is linked to the wrong OU',
  filter: 'Security filtering excludes the computer',
  block: 'Block Inheritance on the child OU',
  conflict: 'A conflicting GPO with higher precedence',
} as const;
type GpFault = keyof typeof GP_FAULTS;

export const WIN009: FunctionalLab = {
  meta: labById('WIN-009')!,
  canonicalSeed: 309009,
  concept: `When a GPO "doesn't apply", work through the chain instead of guessing:
1. Is it linked where the object actually is?  Get-GPInheritance -Target "OU=…"  (shows links, disabled links, Block Inheritance)
2. Is the link enabled?                       Set-GPLink -Name GPO -Target OU -LinkEnabled Yes
3. Does security filtering include the object? Get-GPPermission -Name GPO -All   (needs Read + Apply for the computer/user or a group it is in;
   default is Authenticated Users – computers are authenticated users too)
4. Is inheritance blocked below the link?     Set-GPInheritance -Target OU -IsBlocked No   (or Enforce the parent link)
5. Is another GPO winning?                    Later = wins: OU beats domain, child OU beats parent OU, link order 1 beats 2 – unless the parent link is Enforced.
6. Has the client refreshed?                  gpupdate /force, then gpresult /r ("Applied" and "Filtered out" lists with the reason).`,
  takeaways: ['gpresult /r tells you WHY a GPO was filtered (Disabled Link, Denied (Security), …).', 'Child OUs win over parents unless the parent link is Enforced.', 'Fix the cause, then gpupdate /force and re-check – never assume.'],
  related: ['WIN-008', 'WIN-006', 'WIN-015'],
  generate(seed, mode) {
    const rng = createRng(seed);
    const fqdn = rng.pick(DOMAINS);
    const [lan] = nets(rng, 1);
    const t: Topology = { devices: [], links: [] };
    const dc = dcHost(t, 'DC01', rng, 'dc', fqdn, `${lan}.10`, { x: 520, y: 200 });
    const ad = dc.ad!;
    const co = rng.pick(['Corp', 'HQ', 'Main']);
    const C = ouDn(fqdn, co);
    const W = ouDn(fqdn, 'Workstations', co);
    const S = ouDn(fqdn, 'Servers', co);
    ad.ous.push({ dn: C, name: co, protected: true }, { dn: W, name: 'Workstations', protected: true }, { dn: S, name: 'Servers', protected: true });
    ad.groups.push({ name: 'GG-Servers', ou: C, scope: 'Global', category: 'Security', members: [] });
    const G = 'Workstation Security';
    ad.gpos.push({ name: G, id: '{8F1C2A44-7B19-4E0D-9C3A-5D2E11A0B7C1}', computer: { llmnr: '0', usbStorage: '4' }, user: {}, filter: ['Authenticated Users'], status: 'AllSettingsEnabled' });
    const n = hard(mode) ? 2 : 1;
    let pool: GpFault[] = rng.shuffle(Object.keys(GP_FAULTS) as GpFault[]);
    const faults: GpFault[] = [pool[0]];
    if (n > 1) faults.push(pool.slice(1).find((f) => !((f === 'wrongou' && faults[0] === 'disabled') || (f === 'disabled' && faults[0] === 'wrongou')))!);
    pool = faults;
    const has = (f: GpFault) => faults.includes(f);
    ad.links.push({ gpo: G, target: has('wrongou') ? S : C, enabled: !has('disabled'), enforced: false, order: 1 });
    if (has('filter')) ad.gpos.find((g) => g.name === G)!.filter = ['GG-Servers'];
    if (has('block')) ad.ous.find((o) => o.dn === W)!.blockInheritance = true;
    if (has('conflict')) {
      ad.gpos.push({ name: 'Legacy Name Resolution', id: '{2D44A0B1-93E5-4C8B-A1F0-6E7C3B2D9A10}', computer: { llmnr: '1' }, user: {}, filter: ['Authenticated Users'], status: 'AllSettingsEnabled' });
      ad.links.push({ gpo: 'Legacy Name Resolution', target: W, enabled: true, enforced: false, order: 1 });
    }
    const ws = winHost(t, 'WS-310', rng, 'ws', { ip: `${lan}.71`, gw: `${lan}.1`, x: 120, y: 200 });
    mk(t, 'switch', 'SW1', 320, 120, rng, 'sw1');
    link(t, 'ws', ws.ifaces[0].name, 'sw1', fa(1));
    link(t, 'dc', dc.ifaces[0].name, 'sw1', fa(2));
    joinDirect(ws, dc, W);
    const tasks: Task[] = [
      { id: 'applied', text: `WS-310 (in OU=Workstations,OU=${co}) applies "${G}": LLMNR off and USB storage denied.`, explain: 'Find and fix the cause(s), then gpupdate /force on the client.', check: ({ topo }) => {
          const g = winIn(topo, 'ws').gp;
          if (!g?.applied.includes(G)) {
            const den = g?.denied.find((x) => x.name === G);
            return failR(`"${G}" is not applied on WS-310${den ? ` (last gpresult: ${den.reason})` : ''}. Fix the cause, then gpupdate /force.`);
          }
          if (g.settings.llmnr !== '0') return failR(`"${G}" applies, but LLMNR is still on – another GPO wins (${g.applied.join(', ')}).`);
          return g.settings.usbStorage === '4' ? pass('Policy applied and winning.') : failR('USB storage is not denied.');
        } },
      { id: 'scope', text: `"${G}" must not apply to servers in OU=Servers.`, explain: 'Do not "fix" it by linking at the domain root.', check: ({ topo }) => {
          const d = adIn(topo, 'dc');
          if (d.links.some((l) => l.gpo === G && l.enabled && (lcEq(l.target, rootDn(fqdn)) || lcEq(l.target, S)))) return failR(`"${G}" is still linked (enabled) to ${lcEq(d.links.find((l) => l.gpo === G && (lcEq(l.target, S) || lcEq(l.target, rootDn(fqdn))))!.target, S) ? 'OU=Servers' : 'the domain root'}.`);
          return pass('Scope limited to workstations.');
        } },
      { id: 'diagnosis', text: `Record the ${n === 1 ? 'root cause' : `${n} root causes`}.`, explain: 'gpresult /r and Get-GPInheritance show them.', check: ({ answers }) => causesCheck(answers, n, faults.map((f) => GP_FAULTS[f])) },
    ];
    const fix: string[] = [];
    if (has('wrongou')) fix.push(`Remove-GPLink -Name "${G}" -Target "${S}"`, `New-GPLink -Name "${G}" -Target "${C}"`);
    if (has('disabled')) fix.push(`Set-GPLink -Name "${G}" -Target "${C}" -LinkEnabled Yes`);
    if (has('filter')) fix.push(`Set-GPPermission -Name "${G}" -TargetName "Authenticated Users" -TargetType Group -PermissionLevel GpoApply`);
    if (has('block')) fix.push(`Set-GPInheritance -Target "${W}" -IsBlocked No`);
    if (has('conflict')) fix.push(`Remove-GPLink -Name "Legacy Name Resolution" -Target "${W}"`);
    const opts = Object.values(GP_FAULTS);
    return {
      seed,
      brief: `"${G}" (LLMNR off, USB storage denied) is linked for ${fqdn}'s workstations, but WS-310 still has LLMNR on and USB sticks work. Find out why${n > 1 ? ' – there is more than one problem' : ''}, fix it in AD without widening the GPO's scope, and prove it on the client.`,
      summary: faults.join('+'),
      topology: t,
      tasks,
      answers: Array.from({ length: n }, (_, i) => ({ id: `cause${i}`, label: `Root cause ${i + 1}`, options: opts })),
      examMinutes: 30,
      guided: [
        { title: 'What does the client say?', device: 'WS-310', cmd: 'gpresult /r', body: 'Look at "Applied Group Policy Objects" and "The following GPOs were not applied because they were filtered out".' },
        { title: 'Where is it linked?', device: 'DC01', cmd: `Get-GPInheritance -Target "${W}"`, body: `Then Get-GPInheritance -Target "${C}" and -Target "${S}". Links, disabled links and GpoInheritanceBlocked.` },
        { title: 'Who may apply it?', device: 'DC01', cmd: `Get-GPPermission -Name "${G}" -All`, body: 'GpoApply must include Authenticated Users (or a group WS-310$ is in).' },
        { title: 'Fix and refresh', device: 'WS-310', cmd: 'gpupdate /force', body: 'Then gpresult /r again – "Workstation Security" must be applied and LLMNR off.' },
      ],
      hints: ['Link location → link enabled → security filtering → inheritance → precedence → refresh.', 'gpresult /r on WS-310 names the reason a GPO was filtered out.', `Get-GPInheritance -Target "${W}" and Get-GPPermission -Name "${G}" -All on DC01.`, `Fault${n > 1 ? 's' : ''}: ${faults.map((f) => GP_FAULTS[f]).join('; ')}.`, `DC01:\n${fix.join('\n')}\nWS-310: gpupdate /force`],
      solution: `DC01:\n ${fix.join('\n ')}\nWS-310:\n gpupdate /force\nCause${n > 1 ? 's' : ''}: ${faults.map((f) => GP_FAULTS[f]).join('; ')}`,
      solve(t) {
        t = ps(t, 'dc', fix);
        t = ps(t, 'ws', ['gpupdate /force']);
        return { topo: t, answers: Object.fromEntries(faults.map((f, i) => [`cause${i}`, GP_FAULTS[f]])), events: [] };
      },
    };
  },
};

// ------------------------------------------------------------------ WIN-010
export const WIN010: FunctionalLab = {
  meta: labById('WIN-010')!,
  canonicalSeed: 310010,
  concept: `Windows Defender Firewall is a host firewall with three profiles:
• Domain – the network where a domain controller is reachable (domain-joined machines at the office)
• Private – trusted home/work networks      • Public – untrusted networks (default for new networks)
Inbound default: Block (only matching Allow rules let traffic in). Outbound default: Allow.
Rule precedence: a matching Block rule beats an Allow rule. Rules can match protocol, local port, remote address and profile.
  Get-NetFirewallProfile | Format-Table Name,Enabled,DefaultInboundAction
  Set-NetFirewallProfile -Profile Domain,Private,Public -Enabled True -DefaultInboundAction Block
  New-NetFirewallRule -DisplayName "RDP from admin net" -Direction Inbound -Protocol TCP -LocalPort 3389 -RemoteAddress 10.0.99.0/24 -Action Allow
  Set-NetFirewallRule -DisplayName "Remote Desktop - User Mode (TCP-In)" -Enabled False
  netsh advfirewall show allprofiles      (the classic CLI)
In a domain, deploy rules with Group Policy (Computer Configuration → Windows Settings → Security Settings → Windows Defender Firewall).`,
  takeaways: ['Keep all three profiles on with inbound default Block.', 'Scope management ports (RDP, WinRM, SMB) to admin subnets with -RemoteAddress.', 'Broad "allow any" rules silently defeat everything else – audit for them.'],
  related: ['NET-018', 'LNX-009', 'WIN-014'],
  generate(seed, mode) {
    const rng = createRng(seed);
    const [users, admins] = nets(rng, 2);
    const t: Topology = { devices: [], links: [] };
    const d = winHost(t, 'SRV-WEB01', rng, 'srv', { kind: 'server', ip: `${users}.250`, managedFw: true });
    const w = d.win!;
    w.features.push('Web-Server');
    const off = rng.pick(['public', 'private'] as const);
    w.fw.profiles[off] = false;
    w.fw.rules.push(fwRule('Remote Desktop - User Mode (TCP-In)', 'allow', 'tcp', 3389, undefined, 'Remote Desktop'), fwRule('File and Printer Sharing (SMB-In)', 'allow', 'tcp', 445, undefined, 'File and Printer Sharing'));
    if (hard(mode)) w.fw.rules.push(fwRule(rng.pick(['Temp - allow all', 'Vendor support', 'Troubleshooting']), 'allow', 'any'));
    const U = `${users}.${rng.int(20, 200)}`;
    const A = `${admins}.${rng.int(5, 50)}`;
    const ext = `203.0.113.${rng.int(2, 250)}`;
    const tasks: Task[] = [
      { id: 'profiles', text: 'All three firewall profiles are on with the default inbound action Block.', explain: 'Set-NetFirewallProfile', check: ({ topo }) => {
          const f = winIn(topo, 'srv').fw;
          const offp = PROFILES.filter((p) => !f.profiles[p]);
          if (offp.length) return failR(`Profile(s) off: ${offp.join(', ')}.`);
          return f.defaultIn === 'block' ? pass('Profiles on, inbound blocked by default.') : failR('Default inbound action is Allow.');
        } },
      { id: 'web', text: `HTTPS (TCP 443) is reachable from anywhere (e.g. users ${U} and the Internet ${ext}).`, explain: 'New allow rule for 443.', check: ({ topo }) => (allowsAll(winIn(topo, 'srv'), U, 443) && allowsAll(winIn(topo, 'srv'), ext, 443) ? pass('HTTPS open.') : failR('TCP 443 is blocked for some sources or profiles.')) },
      { id: 'rdp', text: `RDP (TCP 3389) only from the admin subnet ${admins}.0/24 – blocked from users (${U}) and the Internet.`, explain: 'Scope the rule with -RemoteAddress.', check: ({ topo }) => {
          const ww = winIn(topo, 'srv');
          if (!allowsAll(ww, A, 3389)) return failR(`RDP from the admin subnet (${A}) is blocked.`);
          if (!blocksAll(ww, U, 3389)) return failR(`RDP from the user subnet (${U}) is still allowed.`);
          return blocksAll(ww, ext, 3389) ? pass('RDP restricted to admins.') : failR('RDP from the Internet is still allowed.');
        } },
      { id: 'smb', text: `SMB (TCP 445) is not reachable from users or the Internet (the web server shares nothing).`, explain: 'Disable the SMB-In rule.', check: ({ topo }) => (blocksAll(winIn(topo, 'srv'), U, 445) && blocksAll(winIn(topo, 'srv'), ext, 445) ? pass('SMB closed.') : failR('TCP 445 is still reachable.')) },
      { id: 'q', text: 'Answer: which profile applies when a domain-joined PC can reach a domain controller?', explain: 'Domain profile.', check: ({ answers }) => pickAnswer(answers, 'q', 'Domain') },
    ];
    const anyRule = w.fw.rules.find((r) => r.proto === 'any');
    const cmds = ['Set-NetFirewallProfile -Profile Domain,Private,Public -Enabled True -DefaultInboundAction Block', 'New-NetFirewallRule -DisplayName "HTTPS-In" -Direction Inbound -Protocol TCP -LocalPort 443 -Action Allow', 'Set-NetFirewallRule -DisplayName "Remote Desktop - User Mode (TCP-In)" -RemoteAddress ' + `${admins}.0/24`, 'Disable-NetFirewallRule -DisplayName "File and Printer Sharing (SMB-In)"', ...(anyRule ? [`Remove-NetFirewallRule -DisplayName "${anyRule.name}"`] : [])];
    return {
      seed,
      brief: `SRV-WEB01 is a web server (HTTPS). Users are on ${users}.0/24, administrators on ${admins}.0/24. Lock the host firewall down: every profile on, HTTPS for everyone, RDP only for admins, nothing else from outside.${hard(mode) ? ' A previous troubleshooting session may have left something behind.' : ''}`,
      summary: `${admins}.0/24`,
      topology: t,
      tasks,
      answers: [{ id: 'q', label: 'Profile used on the corporate network', options: ['Domain', 'Private', 'Public', 'All of them'] }],
      examMinutes: 20,
      guided: [
        { title: 'Profiles', device: 'SRV-WEB01', cmd: 'Get-NetFirewallProfile', body: `The ${off} profile is off. Set-NetFirewallProfile -Profile Domain,Private,Public -Enabled True -DefaultInboundAction Block` },
        { title: 'Inbound rules', device: 'SRV-WEB01', cmd: 'Get-NetFirewallRule | Format-Table DisplayName,Enabled,Action,LocalPort,RemoteAddress', body: 'Which rules let what in?' },
        { title: 'Web + scoped RDP', device: 'SRV-WEB01', cmd: 'New-NetFirewallRule -DisplayName "HTTPS-In" -Direction Inbound -Protocol TCP -LocalPort 443 -Action Allow', body: `Set-NetFirewallRule -DisplayName "Remote Desktop - User Mode (TCP-In)" -RemoteAddress ${admins}.0/24` },
        { title: 'Close SMB', device: 'SRV-WEB01', cmd: 'Disable-NetFirewallRule -DisplayName "File and Printer Sharing (SMB-In)"', body: hard(mode) ? 'Look for any rule with Protocol Any / no port.' : 'Re-list the rules to confirm.' },
      ],
      hints: ['Profiles → default action → only the rules you need, scoped.', 'Get-NetFirewallProfile ; Get-NetFirewallRule', hard(mode) ? 'An allow rule with no protocol/port restriction allows everything.' : 'RemoteAddress accepts CIDR.', 'Set-NetFirewallProfile … ; New-NetFirewallRule … -LocalPort 443 ; Set-NetFirewallRule … -RemoteAddress', cmds.join('\n')],
      solution: cmds.join('\n') + '\nDomain profile.',
      solve(t) {
        t = ps(t, 'srv', cmds);
        return { topo: t, answers: { q: 'Domain' }, events: [] };
      },
    };
  },
};

// ------------------------------------------------------------------ WIN-011
export const WIN011: FunctionalLab = {
  meta: labById('WIN-011')!,
  canonicalSeed: 311011,
  concept: `Key Security log events (Event Viewer → Windows Logs → Security):
  4624 successful logon (LogonType 2 interactive, 3 network, 10 RemoteInteractive/RDP)
  4625 failed logon        4634/4647 logoff        4672 special privileges assigned (admin logon)
  4720 user account created   4722 enabled   4725 disabled   4726 deleted   4738 changed
  4732 member added to a security-enabled local group (e.g. Administrators)   4728 … global group
  4740 account locked out   4767 unlocked   1102 the audit log was cleared (anti-forensics!)
PowerShell:
  Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4625} | Select-Object TimeCreated,TargetUserName,IpAddress
  … | Group-Object IpAddress | Sort-Object Count -Descending
  … | Export-Csv C:\\IR\\failed.csv -NoTypeInformation`,
  takeaways: ['4720 + 4732 together = a new admin account: always investigate.', '1102 means someone cleared the log – treat as an incident.', 'Filter with FilterHashtable, group, sort, export – evidence first, then remediate.'],
  related: ['WIN-013', 'SOC-004', 'LNX-008'],
  generate(seed, mode) {
    const rng = createRng(seed);
    const t: Topology = { devices: [], links: [] };
    const [vf, vl] = rng.pick(PEOPLE);
    const victim = samOf(vf, vl);
    const d = winHost(t, 'SRV-APP02', rng, 'srv', { kind: 'server', users: ['student', victim, 'svc-backup'], admins: ['student'] });
    const w = d.win!;
    const rogue = rng.pick(['supp0rt', 'helpdesk$', 'adm1n', 'sql-svc2', 'backup-op']);
    const attackerIp = `198.51.100.${rng.int(10, 240)}`;
    const otherIp = `10.20.30.${rng.int(10, 240)}`;
    const nFail = rng.int(9, 17);
    const noise = rng.int(1, 3);
    // build the timeline
    logEvent(w, 'Security', 4624, { TargetUserName: 'student', LogonType: '2', IpAddress: '-' }, 'An account was successfully logged on. Logon Type: 2');
    for (let i = 0; i < noise; i++) logEvent(w, 'Security', 4625, { TargetUserName: victim, IpAddress: otherIp, LogonType: '3', Status: '0xC000006A' }, `An account failed to log on. Account: ${victim} Source: ${otherIp} (bad password)`);
    for (let i = 0; i < nFail; i++) logEvent(w, 'Security', 4625, { TargetUserName: rng.pick(['Administrator', 'admin', victim, 'svc-backup']), IpAddress: attackerIp, LogonType: '10', Status: '0xC000006A' }, `An account failed to log on. Source Network Address: ${attackerIp}`);
    logEvent(w, 'Security', 4624, { TargetUserName: 'svc-backup', LogonType: '10', IpAddress: attackerIp }, `An account was successfully logged on. Account: svc-backup Logon Type: 10 Source: ${attackerIp}`);
    logEvent(w, 'Security', 4720, { SubjectUserName: 'svc-backup', TargetUserName: rogue }, `A user account was created. Subject: svc-backup New Account: ${rogue}`);
    logEvent(w, 'Security', 4732, { SubjectUserName: 'svc-backup', MemberName: rogue, TargetUserName: 'Administrators' }, `A member was added to a security-enabled local group. Member: ${rogue} Group: Administrators`);
    if (hard(mode)) logEvent(w, 'Security', 1102, { SubjectUserName: 'svc-backup' }, 'The audit log was cleared. Subject: svc-backup');
    w.users.push({ name: rogue, enabled: true, pwNeverExpires: true, pwSet: true });
    w.groups.find((g) => g.name === 'Administrators')!.members.push(rogue);
    const out = 'C:\\IR\\failed-logons.csv';
    const tasks: Task[] = [
      { id: 'export', text: `All 4625 (failed logon) events are exported to ${out} as evidence.`, explain: "Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4625} | Export-Csv …", check: ({ topo }) => {
          const f = winIn(topo, 'srv').fs[winKey(out)];
          if (!f?.c) return failR(`${out} does not exist.`);
          const rows = f.c.trim().split('\n').slice(1);
          const fails = rows.filter((r) => /"4625"/.test(r)).length;
          return fails === nFail + noise && rows.length === fails ? pass(`${fails} failed logons exported.`) : failR(`${out} has ${rows.length} rows (${fails} are 4625); expected exactly ${nFail + noise} failed logons.`);
        } },
      { id: 'contain', text: `The account created by the intruder is disabled and removed from Administrators; the compromised svc-backup account is disabled.`, explain: 'Contain first; keep the accounts for forensics (disable, do not delete).', check: ({ topo }) => {
          const ww = winIn(topo, 'srv');
          const r = ww.users.find((u) => u.name === rogue);
          if (!r) return failR(`The ${rogue} account was deleted – disable it instead so it can be investigated.`);
          if (r.enabled) return failR(`The rogue account is still enabled.`);
          if (ww.groups.find((g) => g.name === 'Administrators')!.members.some((m) => lcEq(m, rogue))) return failR('The rogue account is still an administrator.');
          return ww.users.find((u) => u.name === 'svc-backup')!.enabled ? failR('svc-backup (used by the attacker) is still enabled.') : pass('Accounts contained.');
        } },
      { id: 'q1', text: 'Answer: source IP address of the brute-force attempts.', explain: 'Group the 4625s by IpAddress.', check: ({ answers }) => answerEq(answers, 'q1', attackerIp, 'IP') },
      { id: 'q2', text: 'Answer: name of the account the attacker created.', explain: '4720 TargetUserName.', check: ({ answers }) => answerEq(answers, 'q2', rogue, 'Account') },
      { id: 'q3', text: 'Answer: which account did the attacker log on with before creating it?', explain: '4624 Logon Type 10 from the attacker IP / 4720 SubjectUserName.', check: ({ answers }) => answerEq(answers, 'q3', 'svc-backup', 'Account') },
      ...(hard(mode) ? [{ id: 'q4', text: 'Answer: which event ID shows the attacker tried to cover their tracks?', explain: '1102 – audit log cleared.', check: ({ answers }: { answers: Record<string, string> }) => answerEq(answers, 'q4', '1102', 'Event ID') }] : []),
    ];
    const cmds = ['New-Item -ItemType Directory -Path C:\\IR -Force', `Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4625} | Export-Csv -Path ${out} -NoTypeInformation`, `Disable-LocalUser -Name '${rogue}'`, `Remove-LocalGroupMember -Group Administrators -Member '${rogue}'`, 'Disable-LocalUser -Name svc-backup'];
    return {
      seed,
      brief: `SRV-APP02 is exposed to the Internet with RDP. The monitoring team saw a burst of failed logons last night and later "something about a new account". Investigate the Security log, export the failed logons as evidence, identify what happened, and contain it.`,
      summary: rogue,
      topology: t,
      tasks,
      answers: [{ id: 'q1', label: 'Brute-force source IP' }, { id: 'q2', label: 'Account created by the attacker' }, { id: 'q3', label: 'Account the attacker used' }, ...(hard(mode) ? [{ id: 'q4', label: 'Anti-forensics event ID' }] : [])],
      examMinutes: 30,
      guided: [
        { title: 'Overview', device: 'SRV-APP02', cmd: "Get-WinEvent -LogName Security | Group-Object Id | Sort-Object Count -Descending", body: 'Which event IDs are there and how many?' },
        { title: 'Failed logons', device: 'SRV-APP02', cmd: "Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4625} | Group-Object IpAddress", body: 'Where do they come from?' },
        { title: 'What happened next', device: 'SRV-APP02', cmd: "Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4624,4720,4732} | Format-List TimeCreated,Id,Message", body: 'Successful logon from the attacker IP → account created → added to Administrators.' },
        { title: 'Evidence', device: 'SRV-APP02', cmd: `Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4625} | Export-Csv -Path ${out} -NoTypeInformation`, body: 'Create C:\\IR first (New-Item -ItemType Directory C:\\IR -Force).' },
        { title: 'Contain', device: 'SRV-APP02', cmd: `Disable-LocalUser -Name '${rogue}'`, body: `Remove-LocalGroupMember -Group Administrators -Member '${rogue}' ; Disable-LocalUser svc-backup.` },
      ],
      hints: ['4625 → 4624 → 4720 → 4732 is a classic intrusion story.', "Get-WinEvent -FilterHashtable @{LogName='Security'; Id=…}", 'Group-Object IpAddress / Format-List Message.', 'Export-Csv -NoTypeInformation ; Disable-LocalUser ; Remove-LocalGroupMember', `${cmds.join('\n')}\nIP ${attackerIp}, account ${rogue}, via svc-backup${hard(mode) ? ', 1102' : ''}`],
      solution: `${cmds.join('\n')}\nBrute force from ${attackerIp}, logged on as svc-backup, created ${rogue} and added it to Administrators.${hard(mode) ? ' Event 1102 = log cleared.' : ''}`,
      solve(t) {
        t = ps(t, 'srv', cmds);
        return { topo: t, answers: { q1: attackerIp, q2: rogue, q3: 'svc-backup', ...(hard(mode) ? { q4: '1102' } : {}) }, events: [] };
      },
    };
  },
};

// ------------------------------------------------------------------ WIN-012
export const WIN012: FunctionalLab = {
  meta: labById('WIN-012')!,
  canonicalSeed: 312012,
  concept: `PowerShell passes OBJECTS through the pipeline, so one line can do bulk administration:
  Import-Csv C:\\Import\\newhires.csv | ForEach-Object {
      New-ADUser -Name "$($_.First) $($_.Last)" -GivenName $_.First -Surname $_.Last -SamAccountName $_.Sam \`
                 -Department $_.Department -Title $_.Title -Path "OU=Staff,DC=corp,DC=local" \`
                 -AccountPassword $pw -Enabled $true
      Add-ADGroupMember -Identity "GG-$($_.Department)" -Members $_.Sam
  }
$_ is the current object; $($_.Prop) expands a property inside a string.
Stale accounts:  Search-ADAccount -AccountInactive -TimeSpan 90 -UsersOnly | Where-Object { $_.SamAccountName -notlike 'svc-*' } | Disable-ADAccount
Discover: Get-Command *ADUser*, Get-Help New-ADUser -Examples, Get-Member.  Test first with -WhatIf or by printing the objects.`,
  takeaways: ['Import-Csv turns rows into objects with properties named after the header.', 'Filter with Where-Object before any destructive cmdlet.', 'Verify the result with a query – Measure-Object counts.'],
  related: ['WIN-005', 'LNX-012', 'WIN-015'],
  generate(seed, mode) {
    const rng = createRng(seed);
    const fqdn = rng.pick(DOMAINS);
    const t: Topology = { devices: [], links: [] };
    const dc = dcHost(t, 'DC01', rng, 'dc', fqdn, '10.10.0.10');
    const ad = dc.ad!;
    const St = ouDn(fqdn, 'Staff');
    ad.ous.push({ dn: St, name: 'Staff', protected: true }, { dn: ouDn(fqdn, 'Groups'), name: 'Groups', protected: true });
    const depts = rng.shuffle(['Sales', 'Finance', 'HR', 'IT', 'Legal']).slice(0, 3);
    for (const dp of depts) ad.groups.push({ name: `GG-${dp}`, ou: ouDn(fqdn, 'Groups'), scope: 'Global', category: 'Security', members: [] });
    const people = rng.shuffle(PEOPLE);
    const hires = people.slice(0, rng.int(5, 7)).map(([f, l]) => ({ f, l, sam: samOf(f, l), dept: rng.pick(depts), title: rng.pick(['Analyst', 'Coordinator', 'Specialist', 'Associate']) }));
    const old = people.slice(9, 9 + rng.int(3, 4)).map(([f, l]) => ({ sam: `${samOf(f, l)}.old`, name: `${f} ${l} (old)` }));
    for (const o of old) ad.users.push({ sam: o.sam, name: o.name, ou: St, enabled: true, lockedOut: false, badPwd: 0, pwNeverExpires: false, lastLogonDays: rng.int(120, 400) });
    ad.users.push({ sam: 'mreyes2', name: 'Active User', ou: St, enabled: true, lockedOut: false, badPwd: 0, pwNeverExpires: false, lastLogonDays: 3 });
    const svc = hard(mode) ? [{ sam: 'svc-backup', name: 'svc-backup' }, { sam: 'svc-scan', name: 'svc-scan' }] : [];
    for (const s of svc) ad.users.push({ sam: s.sam, name: s.name, ou: St, enabled: true, lockedOut: false, badPwd: 0, pwNeverExpires: true, lastLogonDays: rng.int(150, 300), description: 'Service account – logs on as a service, interactive logon not recorded' });
    const csv = ['First,Last,Sam,Department,Title', ...hires.map((h) => `${h.f},${h.l},${h.sam},${h.dept},${h.title}`)].join('\n') + '\n';
    dc.win!.fs[winKey('C:\\Import')] = { t: 'd', name: 'C:\\Import', owner: 'BUILTIN\\Administrators', aces: [] };
    dc.win!.fs[winKey('C:\\Import\\newhires.csv')] = { t: 'f', name: 'C:\\Import\\newhires.csv', owner: 'BUILTIN\\Administrators', aces: [], c: csv };
    const tasks: Task[] = [
      { id: 'users', text: `All ${hires.length} new hires from C:\\Import\\newhires.csv exist in OU=Staff – enabled, with name, given name, surname, department and title from the file.`, explain: 'Import-Csv | ForEach-Object { New-ADUser … }', check: ({ topo }) => {
          const d = adIn(topo, 'dc');
          for (const h of hires) {
            const u = findUser(d, h.sam);
            if (!u) return failR(`${h.sam} does not exist.`);
            if (!lcEq(u.ou, St)) return failR(`${h.sam} is in ${u.ou}.`);
            if (!u.enabled) return failR(`${h.sam} is disabled.`);
            if (u.name !== `${h.f} ${h.l}` || u.given !== h.f || u.surname !== h.l) return failR(`${h.sam}: name fields do not match the CSV.`);
            if (u.department !== h.dept || u.title !== h.title) return failR(`${h.sam}: department/title do not match the CSV.`);
          }
          return pass('All new hires created.');
        } },
      { id: 'groups', text: 'Each new hire is a member of GG-<their department>.', explain: 'Add-ADGroupMember -Identity "GG-$($_.Department)" -Members $_.Sam', check: ({ topo }) => {
          const d = adIn(topo, 'dc');
          for (const h of hires) if (!findGroup(d, `GG-${h.dept}`)!.members.some((m) => lcEq(m, h.sam))) return failR(`${h.sam} is not in GG-${h.dept}.`);
          return pass('Group memberships set.');
        } },
      { id: 'stale', text: `User accounts with no logon for 90+ days are disabled${hard(mode) ? ' – except service accounts (svc-*), which never log on interactively' : ''}; active accounts stay enabled.`, explain: 'Search-ADAccount -AccountInactive -TimeSpan 90 | Disable-ADAccount', check: ({ topo }) => {
          const d = adIn(topo, 'dc');
          for (const o of old) if (findUser(d, o.sam)!.enabled) return failR(`${o.sam} (inactive) is still enabled.`);
          for (const s of svc) if (!findUser(d, s.sam)!.enabled) return failR(`${s.sam} is a service account and must stay enabled.`);
          if (!findUser(d, 'mreyes2')!.enabled || hires.some((h) => findUser(d, h.sam) && !findUser(d, h.sam)!.enabled)) return failR('An active account was disabled.');
          return pass('Stale accounts disabled.');
        } },
      { id: 'q', text: 'Answer: how many accounts did you disable?', explain: 'Count them (Search-ADAccount -AccountDisabled | Measure-Object).', check: ({ answers }) => answerEq(answers, 'q', old.length, 'Count') },
    ];
    const cmds = [
      `$pw = ${sec(PW)}`,
      `Import-Csv C:\\Import\\newhires.csv | ForEach-Object { New-ADUser -Name "$($_.First) $($_.Last)" -GivenName $_.First -Surname $_.Last -SamAccountName $_.Sam -Department $_.Department -Title $_.Title -Path "${St}" -AccountPassword $pw -Enabled $true }`,
      `Import-Csv C:\\Import\\newhires.csv | ForEach-Object { Add-ADGroupMember -Identity "GG-$($_.Department)" -Members $_.Sam }`,
      `Search-ADAccount -AccountInactive -TimeSpan 90 -UsersOnly${hard(mode) ? " | Where-Object { $_.SamAccountName -notlike 'svc-*' }" : ''} | Disable-ADAccount`,
    ];
    return {
      seed,
      brief: `HR sent the onboarding file C:\\Import\\newhires.csv (${hires.length} people). Create the accounts in OU=Staff of ${fqdn} with all fields from the file, put everyone in their department group, and during the same change window disable accounts that have not signed in for 90 days.${hard(mode) ? ' Careful: service accounts do not record interactive logons.' : ''} Doing ${hires.length} users by hand is allowed – but the pipeline is the point of this lab.`,
      summary: `${hires.length} hires`,
      topology: t,
      tasks,
      answers: [{ id: 'q', label: 'Accounts disabled' }],
      examMinutes: 30,
      guided: [
        { title: 'Look at the data', device: 'DC01', cmd: 'Import-Csv C:\\Import\\newhires.csv | Format-Table', body: 'The header row becomes property names: First, Last, Sam, Department, Title.' },
        { title: 'Store a password', device: 'DC01', cmd: `$pw = ${sec(PW)}`, body: 'In real life: Read-Host -AsSecureString and force a change at first logon.' },
        { title: 'Create in bulk', device: 'DC01', cmd: cmds[1], body: 'Then the group loop with Add-ADGroupMember.' },
        { title: 'Stale accounts', device: 'DC01', cmd: 'Search-ADAccount -AccountInactive -TimeSpan 90 -UsersOnly | Select-Object SamAccountName,LastLogonDate', body: `Review first, then pipe to Disable-ADAccount${hard(mode) ? ' (filter out svc-* with Where-Object)' : ''}.` },
      ],
      hints: ['Import-Csv | ForEach-Object { … $_.Column … }', 'Inside strings use $($_.First) to expand a property.', `Groups: ${depts.map((x) => `GG-${x}`).join(', ')}.`, 'Search-ADAccount -AccountInactive -TimeSpan 90 -UsersOnly | Disable-ADAccount', `${cmds.join('\n')}\nDisabled: ${old.length}`],
      solution: `${cmds.join('\n')}\nDisabled: ${old.length}`,
      solve(t) {
        t = ps(t, 'dc', cmds);
        return { topo: t, answers: { q: String(old.length) }, events: [] };
      },
    };
  },
};

// ------------------------------------------------------------------ WIN-013
export const WIN013: FunctionalLab = {
  meta: labById('WIN-013')!,
  canonicalSeed: 313013,
  concept: `Authentication failures – attack or misconfiguration?
• 4740 (on the DC holding the PDC emulator role): "A user account was locked out" – Caller Computer Name = the machine sending the bad passwords.
  Repeated lockouts from one internal PC = stale credentials (mapped drive, saved RDP, phone mail app, service or scheduled task).
• 4625 / 4771 failures for MANY different users from ONE source, each with only a few attempts = password spraying (staying under the lockout threshold).
• Many failures for ONE user from one source = brute force.
Response: unlock (Unlock-ADAccount), fix the stale credential at its source, block the attacking address, and look for any SUCCESSFUL logon (4624) from it.
  Search-ADAccount -LockedOut
  Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4740} | Format-List TimeCreated,TargetUserName,CallerComputerName`,
  takeaways: ['CallerComputerName in 4740 points at the source of a lockout.', 'Spraying = many users, few attempts each, one source.', 'Always check for a successful logon from an attacking source.'],
  related: ['WIN-011', 'SOC-004', 'WIN-010'],
  generate(seed, mode) {
    const rng = createRng(seed);
    const fqdn = rng.pick(DOMAINS);
    const [lan, adm] = nets(rng, 2);
    const t: Topology = { devices: [], links: [] };
    const dc = dcHost(t, 'DC01', rng, 'dc', fqdn, `${lan}.10`, { x: 520, y: 120 });
    const ad = dc.ad!;
    const gw = winHost(t, 'RDGW01', rng, 'gw', { kind: 'server', ip: `${lan}.20`, managedFw: true, x: 520, y: 300 });
    joinDirect(gw, dc, `CN=Computers,${rootDn(fqdn)}`);
    gw.win!.fw.rules.push(fwRule('Remote Desktop Gateway (HTTPS-In)', 'allow', 'tcp', 443));
    const people = rng.shuffle(PEOPLE);
    const all = people.slice(0, 10).map(([f, l]) => ({ sam: samOf(f, l), name: `${f} ${l}` }));
    for (const u of all) ad.users.push({ sam: u.sam, name: u.name, ou: `CN=Users,${rootDn(fqdn)}`, enabled: true, lockedOut: false, badPwd: 0, pwNeverExpires: false, lastLogonDays: 1 });
    ad.passwordPolicy.lockoutThreshold = 5;
    const locked = all[0].sam;
    findUser(ad, locked)!.lockedOut = true;
    const src = `WS-${rng.pick(['FIN', 'HR', 'OPS', 'MKT'])}${rng.int(10, 99)}`;
    const spray = `${rng.pick(['185.220.101', '45.155.205', '193.32.162'])}.${rng.int(2, 250)}`;
    const w = dc.win!;
    for (let i = 0; i < 5; i++) logEvent(w, 'Security', 4771, { TargetUserName: locked, IpAddress: `${lan}.${rng.int(100, 150)}`, Status: '0x18' }, `Kerberos pre-authentication failed. Account: ${locked} (bad password)`);
    logEvent(w, 'Security', 4740, { TargetUserName: locked, CallerComputerName: src }, `A user account was locked out. Account: ${locked} Caller Computer Name: ${src}`);
    const g = gw.win!;
    for (const u of all.slice(1)) for (let k = 0; k < rng.int(1, 2); k++) logEvent(g, 'Security', 4625, { TargetUserName: u.sam, IpAddress: spray, LogonType: '3', Status: '0xC000006A' }, `An account failed to log on. Account: ${u.sam} Source: ${spray}`);
    const hit = hard(mode) ? all[rng.int(2, 9)].sam : undefined;
    if (hit) logEvent(g, 'Security', 4624, { TargetUserName: hit, IpAddress: spray, LogonType: '3' }, `An account was successfully logged on. Account: ${hit} Source: ${spray}`);
    const admin = `${adm}.${rng.int(5, 60)}`;
    const tasks: Task[] = [
      { id: 'unlock', text: `${locked} is unlocked.`, explain: 'Unlock-ADAccount (after you know why it locked).', check: ({ topo }) => (findUser(adIn(topo, 'dc'), locked)!.lockedOut ? failR(`${locked} is still locked out.`) : pass('Account unlocked.')) },
      { id: 'block', text: `The spraying source can no longer reach the RD Gateway (RDGW01, TCP 443); everyone else still can (e.g. ${admin}).`, explain: 'A Block rule beats the allow rule.', check: ({ topo }) => {
          const ww = winIn(topo, 'gw');
          if (!blocksAll(ww, spray, 443)) return failR('The attacking address can still reach TCP 443.');
          return allowsAll(ww, admin, 443) ? pass('Source blocked.') : failR('Legitimate users are blocked too.');
        } },
      ...(hit ? [{ id: 'hit', text: 'Any account the attacker successfully logged on with is disabled and its password reset.', explain: 'Look for 4624 from the attacking IP.', check: ({ topo }: { topo: Topology }) => {
          const u = findUser(adIn(topo, 'dc'), hit)!;
          if (u.enabled) return failR('A compromised account is still enabled.');
          return u.pwLastSetDays === 0 ? pass('Compromised account contained.') : failR('The compromised account password was not reset.');
        } }] : []),
      { id: 'q1', text: `Answer: which computer is causing ${locked}'s lockouts?`, explain: '4740 CallerComputerName.', check: ({ answers }) => answerEq(answers, 'q1', src, 'Computer') },
      { id: 'q2', text: `Answer: the lockout of ${locked} is most likely …`, explain: 'Repeated bad Kerberos pre-auth from one internal PC = stale credentials.', check: ({ answers }) => pickAnswer(answers, 'q2', 'Stale saved credentials (misconfiguration)') },
      { id: 'q3', text: 'Answer: source IP of the password spray.', explain: '4625s on RDGW01 grouped by IpAddress.', check: ({ answers }) => answerEq(answers, 'q3', spray, 'IP') },
    ];
    const dcCmds = [`Unlock-ADAccount -Identity ${locked}`, ...(hit ? [`Disable-ADAccount -Identity ${hit}`, `Set-ADAccountPassword -Identity ${hit} -Reset -NewPassword ${sec('Rotated-Passw0rd-2026!')}`] : [])];
    const gwCmds = [`New-NetFirewallRule -DisplayName "Block spray ${spray}" -Direction Inbound -RemoteAddress ${spray} -Action Block`];
    return {
      seed,
      brief: `Two tickets: (1) ${all[0].name} (${locked}) "keeps getting locked out every morning", and (2) the remote-access gateway RDGW01 shows lots of failed sign-ins overnight. Find the source of the lockouts on DC01, decide whether ${locked} is under attack, unlock the account, and investigate and stop the activity on RDGW01.${hard(mode) ? ' Assume the worst until you have checked for successful logons.' : ''}`,
      summary: `${src}/${spray}`,
      topology: t,
      tasks,
      answers: [{ id: 'q1', label: 'Lockout source computer' }, { id: 'q2', label: 'Lockout cause', options: ['Stale saved credentials (misconfiguration)', 'Brute-force attack from the Internet', 'Password spraying', 'Expired password'] }, { id: 'q3', label: 'Spray source IP' }],
      examMinutes: 35,
      guided: [
        { title: 'Who is locked?', device: 'DC01', cmd: 'Search-ADAccount -LockedOut', body: `Then Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4740} | Format-List TimeCreated,TargetUserName,CallerComputerName` },
        { title: 'Unlock', device: 'DC01', cmd: `Unlock-ADAccount -Identity ${locked}`, body: `And fix the saved password on ${src} (a desktop-side task).` },
        { title: 'Gateway failures', device: 'RDGW01', cmd: "Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4625} | Group-Object IpAddress", body: "Then Group-Object TargetUserName – many users, few attempts each? That's spraying." },
        { title: 'Successful logons?', device: 'RDGW01', cmd: "Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4624} | Format-List TimeCreated,TargetUserName,IpAddress", body: hard(mode) ? 'A success from the attacking IP = compromised account: disable + reset on DC01.' : 'None from the attacker – good.' },
        { title: 'Block', device: 'RDGW01', cmd: gwCmds[0], body: 'Block beats Allow.' },
      ],
      hints: ['Lockouts: 4740 + CallerComputerName. Spraying: many users / one IP.', 'Search-ADAccount -LockedOut ; Get-WinEvent … Id=4740 / 4625 / 4624', `The lockout comes from ${src}.`, 'Unlock-ADAccount ; New-NetFirewallRule -RemoteAddress IP -Action Block', `DC01:\n${dcCmds.join('\n')}\nRDGW01:\n${gwCmds.join('\n')}`],
      solution: `DC01:\n ${dcCmds.join('\n ')}\nRDGW01:\n ${gwCmds.join('\n ')}\nLockouts from ${src} = stale credentials; spray from ${spray}.`,
      solve(t) {
        t = ps(t, 'dc', dcCmds);
        t = ps(t, 'gw', gwCmds);
        return { topo: t, answers: { q1: src, q2: 'Stale saved credentials (misconfiguration)', q3: spray }, events: [] };
      },
    };
  },
};

// ------------------------------------------------------------------ WIN-014
const ASR = { '9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2': 'Block credential stealing from LSASS', 'd4f940ab-401b-4efc-aadc-ad5f3c50688a': 'Block Office apps from creating child processes' };
const AUDIT_CATS: { id: string; prefix: string; text: string }[] = [
  { id: 'defender', prefix: 'Defender', text: 'Defender: real-time protection on, both ASR rules in block mode (Enabled).' },
  { id: 'fw', prefix: 'Firewall', text: 'Firewall: all three profiles on.' },
  { id: 'net', prefix: 'Network', text: 'Network: SMBv1 disabled and LLMNR turned off.' },
  { id: 'acct', prefix: 'Accounts', text: 'Accounts: Guest and the built-in Administrator disabled.' },
  { id: 'cred', prefix: 'Credentials', text: 'Credentials: WDigest clear-text credential caching off (UseLogonCredential = 0).' },
  { id: 'svc', prefix: 'Services', text: 'Services: Print Spooler stopped and disabled (this PC does not print… it is a kiosk).' },
];
export const WIN014: FunctionalLab = {
  meta: labById('WIN-014')!,
  canonicalSeed: 314014,
  concept: `A security baseline (CIS Benchmark, Microsoft Security Baseline) is a list of settings to apply and then AUDIT.
Typical endpoint items and how to set them:
  Defender real-time      Set-MpPreference -DisableRealtimeMonitoring $false
  ASR rules (block mode)  Add-MpPreference -AttackSurfaceReductionRules_Ids <GUID> -AttackSurfaceReductionRules_Actions Enabled
     9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2 Block credential stealing from LSASS
     d4f940ab-401b-4efc-aadc-ad5f3c50688a Block Office apps from creating child processes
  Firewall profiles       Set-NetFirewallProfile -Profile Domain,Private,Public -Enabled True
  SMBv1 off               Set-SmbServerConfiguration -EnableSMB1Protocol $false   (or Disable-WindowsOptionalFeature -FeatureName SMB1Protocol)
  LLMNR off               HKLM:\\Software\\Policies\\Microsoft\\Windows NT\\DNSClient  EnableMulticast = 0
  WDigest off             HKLM:\\SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\WDigest  UseLogonCredential = 0
  Accounts                Disable-LocalUser Guest ; Disable-LocalUser Administrator (use named admin accounts + LAPS)
  Unneeded services       Stop-Service Spooler ; Set-Service Spooler -StartupType Disabled
Verify with an audit tool – here: Invoke-HardeningKitty (simulated: audit mode, lists findings).`,
  takeaways: ['Harden, then audit: the audit result is the evidence.', 'ASR rules need block mode (Enabled), not just AuditMode, to protect.', 'Disable services you do not need – Print Spooler was PrintNightmare.'],
  related: ['WIN-010', 'WIN-008', 'LNX-015'],
  generate(seed, mode) {
    const rng = createRng(seed);
    const t: Topology = { devices: [], links: [] };
    const d = winHost(t, `KIOSK-${rng.int(10, 99)}`, rng, 'ws', { users: ['student', 'kiosk'], admins: ['student'], managedFw: true });
    const w = d.win!;
    const cats = hard(mode) ? AUDIT_CATS.map((c) => c.id) : rng.shuffle(AUDIT_CATS.map((c) => c.id)).slice(0, 4);
    const broken = new Set(cats);
    // categories not chosen start compliant
    if (broken.has('defender')) {
      w.defender.realtime = false;
      w.defender.asr = hard(mode) ? { '9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2': 'AuditMode' } : {};
    } else w.defender.asr = Object.fromEntries(Object.keys(ASR).map((k) => [k, 'Enabled' as const]));
    if (broken.has('fw')) w.fw.profiles[rng.pick(['public', 'private', 'domain'] as const)] = false;
    if (broken.has('net')) w.defender.smb1 = true;
    else w.reg[POL('HKLM\\Software\\Policies\\Microsoft\\Windows NT\\DNSClient\\EnableMulticast')] = '0';
    if (broken.has('acct')) {
      w.users.find((u) => u.name === 'Guest')!.enabled = true;
      w.users.find((u) => u.name === 'Administrator')!.enabled = true;
    }
    if (!broken.has('cred')) w.reg[POL('HKLM\\SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\WDigest\\UseLogonCredential')] = '0';
    else w.reg[POL('HKLM\\SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\WDigest\\UseLogonCredential')] = '1';
    if (!broken.has('svc')) Object.assign(w.services.find((s) => s.name === 'Spooler')!, { status: 'Stopped', start: 'Disabled' });
    const tasks: Task[] = [
      ...AUDIT_CATS.filter((c) => broken.has(c.id)).map((c): Task => ({ id: c.id, text: c.text, explain: 'Invoke-HardeningKitty lists the remaining findings.', check: ({ topo }) => {
          const f = winAudit(winIn(topo, 'ws')).filter((x) => x.startsWith(c.prefix));
          return f.length ? failR(f.join('; ')) : pass(`${c.prefix}: compliant.`);
        } })),
      { id: 'audit', text: 'A final audit (Invoke-HardeningKitty) shows no findings.', explain: 'Evidence that the baseline is in place.', check: ({ topo }) => {
          const f = winAudit(winIn(topo, 'ws'));
          return f.length ? failR(`${f.length} finding(s) remain.`) : pass('Clean audit.');
        } },
      { id: 'kiosk', text: 'The kiosk account still exists and is enabled (do not break the business function).', explain: 'Hardening must not remove what the system is for.', check: ({ topo }) => (winIn(topo, 'ws').users.find((u) => u.name === 'kiosk')?.enabled ? pass('Kiosk account intact.') : failR('The kiosk account was disabled or removed.')) },
      { id: 'q', text: 'Answer: which ASR rule protects against credential dumping from LSASS?', explain: '9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2', check: ({ answers }) => pickAnswer(answers, 'q', '9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2') },
    ];
    const cmds: string[] = [];
    if (broken.has('defender')) cmds.push('Set-MpPreference -DisableRealtimeMonitoring $false', `Add-MpPreference -AttackSurfaceReductionRules_Ids ${Object.keys(ASR).join(',')} -AttackSurfaceReductionRules_Actions Enabled,Enabled`);
    if (broken.has('fw')) cmds.push('Set-NetFirewallProfile -Profile Domain,Private,Public -Enabled True');
    if (broken.has('net')) cmds.push('Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force', "Set-ItemProperty -Path 'HKLM:\\Software\\Policies\\Microsoft\\Windows NT\\DNSClient' -Name EnableMulticast -Value 0 -Type DWord");
    if (broken.has('acct')) cmds.push('Disable-LocalUser -Name Guest', 'Disable-LocalUser -Name Administrator');
    if (broken.has('cred')) cmds.push("Set-ItemProperty -Path 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\WDigest' -Name UseLogonCredential -Value 0 -Type DWord");
    if (broken.has('svc')) cmds.push('Stop-Service -Name Spooler -Force', 'Set-Service -Name Spooler -StartupType Disabled');
    cmds.push('Invoke-HardeningKitty');
    return {
      seed,
      brief: `${d.hostname} is a public lobby kiosk (signed in automatically as "kiosk"). Before it goes on the floor, apply the endpoint baseline and prove it with an audit. Run Invoke-HardeningKitty first to see what fails.`,
      summary: [...broken].join(','),
      topology: t,
      tasks,
      answers: [{ id: 'q', label: 'ASR rule GUID for LSASS protection', options: [...Object.keys(ASR), 'be9ba2d9-53ea-4cdc-84e5-9b1eeee46550', 'd3e037e1-3eb8-44c8-a917-57927947596d'] }],
      examMinutes: 30,
      guided: [
        { title: 'Audit first', device: d.hostname, cmd: 'Invoke-HardeningKitty', body: 'Each [-] line is a finding. Work through them.' },
        { title: 'Defender', device: d.hostname, cmd: 'Get-MpPreference', body: 'DisableRealtimeMonitoring must be False; ASR actions 1 (= Enabled/block).' },
        { title: 'Network & credentials', device: d.hostname, cmd: 'Get-SmbServerConfiguration', body: 'Registry values with Set-ItemProperty -Path HKLM:\\… -Name … -Value 0.' },
        { title: 'Accounts & services', device: d.hostname, cmd: 'Get-LocalUser', body: 'Disable Guest and Administrator; Stop-Service Spooler; Set-Service Spooler -StartupType Disabled.' },
        { title: 'Re-audit', device: d.hostname, cmd: 'Invoke-HardeningKitty', body: 'No findings = done.' },
      ],
      hints: ['Audit → fix → re-audit.', 'Invoke-HardeningKitty names every failing item.', 'Registry paths: see the concept panel.', 'Set-MpPreference / Add-MpPreference / Set-NetFirewallProfile / Set-SmbServerConfiguration / Set-ItemProperty / Disable-LocalUser / Set-Service', cmds.join('\n')],
      solution: cmds.join('\n'),
      solve(t) {
        t = ps(t, 'ws', cmds);
        return { topo: t, answers: { q: '9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2' }, events: [] };
      },
    };
  },
};
function POL(k: string) {
  return k.toLowerCase();
}

// ------------------------------------------------------------------ WIN-015
export const WIN015: FunctionalLab = {
  meta: labById('WIN-015')!,
  canonicalSeed: 315015,
  concept: `Common Active Directory weaknesses (what tools like PingCastle / BloodHound / Purple Knight flag):
• Too many Domain Admins – including stale, nested (group-in-group) and service accounts.   Get-ADGroupMember "Domain Admins" -Recursive
• Kerberoasting: any user with a ServicePrincipalName can have a service ticket requested by ANY user and cracked offline.
  Privileged + SPN + old password = critical. Fix: no SPN accounts in admin groups, long random passwords / gMSA.
    Get-ADUser -Filter {ServicePrincipalName -like "*"} -Properties ServicePrincipalName,MemberOf
• AS-REP roasting: "Do not require Kerberos preauthentication" lets anyone request crackable data for that user.
    Get-ADUser -Filter {DoesNotRequirePreAuth -eq $true}   →   Set-ADAccountControl -Identity x -DoesNotRequirePreAuth $false
• Unconstrained delegation on non-DC computers: they cache TGTs of everyone who connects.
    Get-ADComputer -Filter {TrustedForDelegation -eq $true}   →   Set-ADAccountControl -Identity PC -TrustedForDelegation $false
• "Password never expires" on admin accounts.   • krbtgt password never rotated (Golden Ticket persistence) – reset it (twice, with replication in between, in production).`,
  takeaways: ['Review privileged groups recursively – nesting hides members.', 'SPN on a privileged account = Kerberoasting path to Domain Admin.', 'Remove preauth exemptions and unconstrained delegation; rotate krbtgt.'],
  related: ['WIN-013', 'WIN-009', 'ETH-010'],
  generate(seed, mode) {
    const rng = createRng(seed);
    const fqdn = rng.pick(DOMAINS);
    const t: Topology = { devices: [], links: [] };
    const dc = dcHost(t, 'DC01', rng, 'dc', fqdn, '10.10.0.10');
    const ad = dc.ad!;
    const root = rootDn(fqdn);
    const U = `CN=Users,${root}`;
    const people = rng.shuffle(PEOPLE);
    const [af, al] = people[0];
    const admin = `adm-${samOf(af, al)}`;
    const stale = `${samOf(...(people[1] as [string, string]))}-admin`;
    const regular = samOf(...(people[2] as [string, string]));
    const svc = rng.pick(['svc-sql', 'svc-backup', 'svc-iis', 'svc-crm']);
    const asrep = samOf(...(people[3] as [string, string]));
    const nested = samOf(...(people[4] as [string, string]));
    const mkU = (sam: string, o: Partial<(typeof ad.users)[number]> = {}) => ad.users.push({ sam, name: sam, ou: U, enabled: true, lockedOut: false, badPwd: 0, pwNeverExpires: false, lastLogonDays: 2, ...o });
    mkU(admin, { name: `${af} ${al} (admin)`, adminCount: 1 });
    mkU(stale, { lastLogonDays: 400, pwNeverExpires: true, adminCount: 1 });
    mkU(regular);
    mkU(svc, { spn: [`MSSQLSvc/sql01.${fqdn}:1433`], pwNeverExpires: true, pwLastSetDays: 2100, description: 'Service account', adminCount: 1 });
    mkU(asrep, { noPreauth: true });
    const da = findGroup(ad, 'Domain Admins')!;
    da.members.push(admin, stale, regular, svc);
    if (hard(mode)) {
      mkU(nested);
      ad.groups.push({ name: 'IT-Legacy', ou: U, scope: 'Global', category: 'Security', members: [nested] });
      da.members.push('IT-Legacy');
    }
    const fs = rng.pick(['FS01', 'APP01', 'PRINT01']);
    ad.computers.push({ name: fs, ou: `CN=Computers,${root}`, enabled: true, unconstrained: true, os: 'Windows Server 2016 Standard' });
    ad.krbtgtPwAgeDays = rng.int(900, 2400);
    const keep = ['administrator', admin.toLowerCase()];
    const tasks: Task[] = [
      { id: 'da', text: `Domain Admins (checked recursively) contains only Administrator and ${admin}.`, explain: 'Remove the stale admin, the everyday user account, the service account' + (hard(mode) ? ' and the nested group.' : '.'), check: ({ topo }) => {
          const d = adIn(topo, 'dc');
          const extra = groupMembersRecursive(d, 'Domain Admins').filter((m) => !keep.includes(m.toLowerCase()));
          if (!findGroup(d, 'Domain Admins')!.members.some((m) => lcEq(m, admin))) return failR(`${admin} must remain a Domain Admin.`);
          return extra.length ? failR(`Unexpected effective members: ${extra.join(', ')}.`) : pass('Domain Admins cleaned up.');
        } },
      { id: 'stale', text: `The stale admin account ${stale} (no logon for 400 days) is disabled.`, explain: 'Disable-ADAccount', check: ({ topo }) => (findUser(adIn(topo, 'dc'), stale)?.enabled === false ? pass('Stale admin disabled.') : failR(`${stale} is still enabled (or was deleted – disable, don't delete, during an assessment).`)) },
      { id: 'kerb', text: `The SPN account ${svc} is no longer privileged and its password has been reset (it keeps its SPN – the SQL service needs it).`, explain: 'Kerberoastable + privileged + 6-year-old password.', check: ({ topo }) => {
          const d = adIn(topo, 'dc');
          const u = findUser(d, svc);
          if (!u?.spn?.length) return failR(`${svc} lost its SPN – the application would break. Keep it.`);
          if (groupMembersRecursive(d, 'Domain Admins').some((m) => lcEq(m, svc))) return failR(`${svc} is still a Domain Admin.`);
          return u.pwLastSetDays === 0 ? pass('Service account de-privileged and rotated.') : failR(`${svc}'s password was not reset.`);
        } },
      { id: 'asrep', text: 'No enabled user account has "Do not require Kerberos preauthentication".', explain: 'Set-ADAccountControl -DoesNotRequirePreAuth $false', check: ({ topo }) => {
          const bad = adIn(topo, 'dc').users.filter((u) => u.enabled && u.noPreauth);
          return bad.length ? failR(`Preauth disabled for: ${bad.map((u) => u.sam).join(', ')}.`) : pass('No AS-REP roastable accounts.');
        } },
      { id: 'deleg', text: 'No computer other than domain controllers is trusted for unconstrained delegation.', explain: 'Set-ADAccountControl -Identity PC$ -TrustedForDelegation $false', check: ({ topo }) => {
          const d = adIn(topo, 'dc');
          const bad = d.computers.filter((c) => c.unconstrained && !/Domain Controllers/i.test(c.ou));
          return bad.length ? failR(`Unconstrained delegation on: ${bad.map((c) => c.name).join(', ')}.`) : pass('No unconstrained delegation.');
        } },
      { id: 'krbtgt', text: 'The krbtgt account password has been reset.', explain: `It is ${ad.krbtgtPwAgeDays} days old.`, check: ({ topo }) => (adIn(topo, 'dc').krbtgtPwAgeDays === 0 ? pass('krbtgt rotated.') : failR(`krbtgt password is ${adIn(topo, 'dc').krbtgtPwAgeDays} days old.`)) },
      { id: 'q1', text: 'Answer: which attack abuses the account that has an SPN?', explain: 'Kerberoasting.', check: ({ answers }) => pickAnswer(answers, 'q1', 'Kerberoasting') },
      { id: 'q2', text: `Answer: which account was AS-REP roastable?`, explain: 'Get-ADUser -Filter {DoesNotRequirePreAuth -eq $true}', check: ({ answers }) => answerEq(answers, 'q2', asrep, 'Account') },
    ];
    const cmds = [
      ...[stale, regular, svc, ...(hard(mode) ? ['IT-Legacy'] : [])].map((m) => `Remove-ADGroupMember -Identity "Domain Admins" -Members ${m}`),
      `Disable-ADAccount -Identity ${stale}`,
      `Set-ADAccountPassword -Identity ${svc} -Reset -NewPassword ${sec('Long-Random-Svc-Passw0rd-2026!')}`,
      `Set-ADAccountControl -Identity ${asrep} -DoesNotRequirePreAuth $false`,
      `Set-ADAccountControl -Identity ${fs}$ -TrustedForDelegation $false`,
      `Set-ADAccountPassword -Identity krbtgt -Reset -NewPassword ${sec('Krbtgt-Rotation-Passw0rd-2026!')}`,
    ];
    return {
      seed,
      brief: `You are the security reviewer for ${fqdn}. The only legitimate Domain Admins are the built-in Administrator and ${af} ${al}'s admin account (${admin}). Find and remediate the classic AD weaknesses: excess privileged members${hard(mode) ? ' (including hidden ones)' : ''}, Kerberoastable and AS-REP roastable accounts, unconstrained delegation and an old krbtgt password.`,
      summary: `${svc}/${asrep}/${fs}`,
      topology: t,
      tasks,
      answers: [{ id: 'q1', label: 'Attack against SPN accounts', options: ['Kerberoasting', 'AS-REP roasting', 'Pass-the-hash', 'DCSync'] }, { id: 'q2', label: 'AS-REP roastable account' }],
      examMinutes: 40,
      guided: [
        { title: 'Privileged members', device: 'DC01', cmd: 'Get-ADGroupMember "Domain Admins" -Recursive', body: 'Compare with Get-ADGroupMember "Domain Admins" (direct) – nested groups show up only recursively.' },
        { title: 'SPN accounts', device: 'DC01', cmd: 'Get-ADUser -Filter {ServicePrincipalName -like "*"} -Properties ServicePrincipalName,PasswordLastSet', body: 'krbtgt always has one – ignore it. Any other privileged SPN account?' },
        { title: 'Preauth & delegation', device: 'DC01', cmd: 'Get-ADUser -Filter {DoesNotRequirePreAuth -eq $true}', body: 'And Get-ADComputer -Filter {TrustedForDelegation -eq $true} -Properties TrustedForDelegation' },
        { title: 'krbtgt', device: 'DC01', cmd: 'Get-ADUser krbtgt -Properties PasswordLastSet', body: 'Reset with Set-ADAccountPassword -Identity krbtgt -Reset -NewPassword (…).' },
      ],
      hints: ['Privileged groups → SPNs → preauth → delegation → krbtgt.', 'Get-ADGroupMember "Domain Admins" -Recursive', `Suspicious: ${stale}, ${regular}, ${svc}${hard(mode) ? ', IT-Legacy (nested)' : ''}, ${asrep}, ${fs}.`, 'Remove-ADGroupMember ; Set-ADAccountControl ; Set-ADAccountPassword -Reset', `${cmds.join('\n')}\nKerberoasting ; ${asrep}`],
      solution: `${cmds.join('\n')}\nKerberoasting; AS-REP roastable: ${asrep}`,
      solve(t) {
        t = ps(t, 'dc', cmds);
        return { topo: t, answers: { q1: 'Kerberoasting', q2: asrep }, events: [] };
      },
    };
  },
};
