// WIN-001 … WIN-008: local accounts, NTFS/shares, networking, AD DS, users/groups, OUs, domain join, Group Policy
import { createRng } from '../../engine/rng';
import type { Topology } from '../../engine/types';
import { adGroupsOf, findComputer, findGroup, findOu, findUser, identityOf, ntfsAccess, shareAccess, winKey } from '../../os/windows/model';
import { winResolve } from '../../os/windows/cmdlets';
import { labById } from '../catalog';
import type { FunctionalLab, Task } from '../types';
import { allReach, byId, fa, G0, G1, hard, link, mk, nets, pickAnswer, rIf, setIp } from './common';
import { adIn, answerEq, dcHost, DOMAINS, failR, joinDirect, lcEq, ouDn, pass, PEOPLE, ps, psFor, rootDn, samOf, sec, winHost, winIn } from './windowsCommon';

const lu = (t: Topology, id: string, n: string) => winIn(t, id).users.find((u) => lcEq(u.name, n));
const lgHas = (t: Topology, id: string, g: string, m: string) => !!winIn(t, id).groups.find((x) => lcEq(x.name, g))?.members.some((x) => lcEq(x.replace(/^.*\\/, ''), m));
const PW = 'Str0ng-Passw0rd!';

// ------------------------------------------------------------------ WIN-001
export const WIN001: FunctionalLab = {
  meta: labById('WIN-001')!,
  canonicalSeed: 301001,
  concept: `Local accounts live in the computer's SAM database (lusrmgr.msc in the GUI).
Command line (run as an administrator):
  net user NAME PASSWORD /add          net user NAME /active:no        net user NAME
  net localgroup Administrators NAME /add
  net accounts /minpwlen:12            local password policy
PowerShell (LocalAccounts module):
  New-LocalUser -Name helpdesk -Password (Read-Host -AsSecureString)
  Add-LocalGroupMember -Group "Remote Desktop Users" -Member helpdesk
  Disable-LocalUser / Remove-LocalUser / Set-LocalUser -PasswordNeverExpires $false
  Get-LocalGroupMember Administrators
Built-in groups: Administrators (full control), Users, Remote Desktop Users (may log on via RDP), Guests.
Keep the Administrators group small, keep Guest disabled, and avoid "password never expires" on people's accounts.`,
  takeaways: ['Grant RDP with Remote Desktop Users – not Administrators.', 'Disable and remove unused or temporary admin accounts.', 'Set a local password policy (length 12+).'],
  related: ['WIN-002', 'LNX-003', 'WIN-005'],
  generate(seed, mode) {
    const rng = createRng(seed);
    const [[f1, l1], [f2, l2]] = rng.shuffle(PEOPLE).slice(0, 2);
    const user = samOf(f1, l1);
    const tech = `it-${samOf(f2, l2)}`;
    const temp = rng.pick(['tempadmin', 'setup', 'vendor']);
    const t: Topology = { devices: [], links: [] };
    const d = winHost(t, 'WS-FRONT01', rng, 'ws', { users: ['student', temp], admins: ['student', temp] });
    const pne = hard(mode);
    if (pne) d.win!.users.find((u) => u.name === 'student')!.pwNeverExpires = true;
    const tasks: Task[] = [
      { id: 'user', text: `A standard local account "${user}" exists, is enabled, has a password, and can sign in with Remote Desktop – without admin rights.`, explain: 'Remote Desktop Users, not Administrators.', check: ({ topo }) => {
          const u = lu(topo, 'ws', user);
          if (!u || !u.enabled || !u.pwSet) return failR(`${user} is missing, disabled or has no password.`);
          if (lgHas(topo, 'ws', 'Administrators', user)) return failR(`${user} must not be an administrator.`);
          return lgHas(topo, 'ws', 'Remote Desktop Users', user) ? pass(`${user} ready.`) : failR(`${user} is not in Remote Desktop Users.`);
        } },
      { id: 'tech', text: `An IT account "${tech}" exists with a password and is a member of Administrators.`, explain: 'Named admin accounts make actions traceable.', check: ({ topo }) => (lu(topo, 'ws', tech)?.pwSet && lgHas(topo, 'ws', 'Administrators', tech) ? pass('IT admin account ready.') : failR(`${tech} is missing or not an administrator.`)) },
      { id: 'temp', text: `The leftover "${temp}" account is removed from Administrators and disabled.`, explain: 'Unused admin accounts are a favourite target.', check: ({ topo }) => {
          const u = lu(topo, 'ws', temp);
          if (u && lgHas(topo, 'ws', 'Administrators', temp)) return failR(`${temp} is still an administrator.`);
          return !u || !u.enabled ? pass(`${temp} neutralised.`) : failR(`${temp} is still enabled.`);
        } },
      { id: 'policy', text: 'Local password policy: minimum length 12.', explain: 'net accounts /minpwlen:12', check: ({ topo }) => (winIn(topo, 'ws').policy.minPwLen >= 12 ? pass('Policy set.') : failR(`Minimum length is ${winIn(topo, 'ws').policy.minPwLen}.`)) },
      ...(pne ? [{ id: 'pne', text: 'The student account no longer has "password never expires".', explain: 'Set-LocalUser -Name student -PasswordNeverExpires $false', check: ({ topo }: { topo: Topology }) => (lu(topo, 'ws', 'student')!.pwNeverExpires ? failR('student still never expires.') : pass('Expiry enforced.')) }] : []),
      { id: 'q', text: 'Answer: which built-in group grants Remote Desktop sign-in without admin rights?', explain: 'Remote Desktop Users.', check: ({ answers }) => pickAnswer(answers, 'q', 'Remote Desktop Users') },
    ];
    const solveCmds = ['net accounts /minpwlen:12', `New-LocalUser -Name ${user} -Password ${sec(PW)}`, `Add-LocalGroupMember -Group "Remote Desktop Users" -Member ${user}`, `New-LocalUser -Name ${tech} -Password ${sec(PW)}`, `Add-LocalGroupMember -Group Administrators -Member ${tech}`, `Remove-LocalGroupMember -Group Administrators -Member ${temp}`, `Disable-LocalUser -Name ${temp}`, ...(pne ? ['Set-LocalUser -Name student -PasswordNeverExpires $false'] : [])];
    return {
      seed,
      brief: `Set up the reception PC WS-FRONT01: a standard account for ${f1} ${l1} (${user}) who connects with Remote Desktop, a named admin account for IT technician ${f2} ${l2} (${tech}), clean up the "${temp}" admin account left by the installer, and enforce 12-character passwords.${pne ? ' Also: your own student account was set to never expire.' : ''}`,
      summary: `${user}/${tech}`,
      topology: t,
      tasks,
      answers: [{ id: 'q', label: 'RDP group', options: ['Administrators', 'Remote Desktop Users', 'Power Users', 'Remote Management Users'] }],
      examMinutes: 15,
      guided: [
        { title: 'Inventory', device: 'WS-FRONT01', cmd: 'Get-LocalUser', body: 'Then Get-LocalGroupMember Administrators.' },
        { title: 'Password policy first', device: 'WS-FRONT01', cmd: 'net accounts /minpwlen:12', body: 'New passwords must then be 12+ characters.' },
        { title: 'Create the user', device: 'WS-FRONT01', cmd: `New-LocalUser -Name ${user} -Password (Read-Host -AsSecureString)`, body: `Then Add-LocalGroupMember -Group "Remote Desktop Users" -Member ${user}.` },
        { title: 'IT admin', device: 'WS-FRONT01', cmd: `net user ${tech} ${PW} /add`, body: `then net localgroup Administrators ${tech} /add.` },
        { title: 'Clean up', device: 'WS-FRONT01', cmd: `Remove-LocalGroupMember -Group Administrators -Member ${temp}`, body: `then Disable-LocalUser ${temp}; check with net user ${temp}.` },
      ],
      hints: ['Local users and groups: New-LocalUser / Add-LocalGroupMember / Disable-LocalUser, or net user / net localgroup.', 'Get-LocalGroupMember Administrators and "Remote Desktop Users".', `Accounts: ${user}, ${tech}, ${temp}${pne ? ', student (expiry)' : ''}.`, 'net accounts /minpwlen:12 ; New-LocalUser … -Password (ConvertTo-SecureString …) ; Add-LocalGroupMember …', solveCmds.join('\n')],
      solution: solveCmds.join('\n') + '\nRDP without admin: Remote Desktop Users',
      solve(t) {
        t = ps(t, 'ws', solveCmds);
        return { topo: t, answers: { q: 'Remote Desktop Users' }, events: [] };
      },
    };
  },
};

// ------------------------------------------------------------------ WIN-002
export const WIN002: FunctionalLab = {
  meta: labById('WIN-002')!,
  canonicalSeed: 302002,
  concept: `Two permission layers protect a network share:
• Share permissions (Full / Change / Read) – apply only over the network.
• NTFS permissions (Full, Modify, Read & execute, Read, Write) – apply locally and over the network.
Effective access over the network = the MORE RESTRICTIVE of the two. Common practice: share = Authenticated Users Change (or Full), and do the real control in NTFS.
Inheritance: a folder inherits ACEs from its parent ("(I)" in icacls). To control a folder independently, disable inheritance:
  icacls C:\\Shares\\Finance /inheritance:r      (remove inherited entries)   /inheritance:d (convert to explicit)
  icacls C:\\Shares\\Finance /grant "FinanceTeam:(OI)(CI)(M)"     (OI)(CI) = this folder, subfolders and files
  icacls C:\\Shares\\Finance /remove Users
Deny entries override allows – use them sparingly. Shares: New-SmbShare -Name Finance -Path C:\\Shares\\Finance -ChangeAccess "Authenticated Users".`,
  takeaways: ['Effective network access = most restrictive of share and NTFS.', 'Disable inheritance before removing broad inherited groups like Users.', 'Assign permissions to groups, not individual users.'],
  related: ['WIN-001', 'LNX-004', 'WIN-005'],
  generate(seed, mode) {
    const rng = createRng(seed);
    const dept = rng.pick(['Finance', 'Legal', 'Payroll', 'Research']);
    const [a, b, aud, intern] = rng.shuffle(PEOPLE).slice(0, 4).map(([f, l]) => samOf(f, l));
    const team = `${dept}Team`;
    const t: Topology = { devices: [], links: [] };
    const d = winHost(t, 'FS01', rng, 'fs', { kind: 'server', users: ['student', a, b, aud, intern], admins: ['student'] });
    const w = d.win!;
    w.groups.push({ name: team, members: [a, b] }, { name: 'Auditors', members: [aud] });
    const P = `C:\\Shares\\${dept}`;
    const n = (w.fs[winKey('C:\\Shares')] ??= { t: 'd', name: 'C:\\Shares', owner: 'BUILTIN\\Administrators', aces: [] });
    void n;
    w.fs[winKey(P)] = { t: 'd', name: P, owner: 'BUILTIN\\Administrators', aces: [{ who: 'Everyone', allow: true, rights: 'F' }] };
    w.fs[winKey(`${P}\\budget.xlsx`)] = { t: 'f', name: `${P}\\budget.xlsx`, owner: `FS01\\${a}`, aces: [], c: '(spreadsheet)' };
    if (hard(mode)) w.shares.push({ name: dept, path: P, perms: [{ who: 'Everyone', level: 'Read' }] });
    const access = (topo: Topology, user: string) => {
      const ww = winIn(topo, 'fs');
      const ids = identityOf(ww, user);
      const nt = ntfsAccess(ww, winKey(P), ids);
      const sh = ww.shares.find((s) => s.path.toLowerCase() === P.toLowerCase());
      const share = sh ? shareAccess(sh, ids) : 'None';
      return { nt, share, read: nt.read && share !== 'None', write: (nt.modify || nt.write) && (share === 'Change' || share === 'Full') };
    };
    const tasks: Task[] = [
      { id: 'share', text: `The folder is shared as \\\\FS01\\${dept}.`, explain: 'New-SmbShare or net share.', check: ({ topo }) => (winIn(topo, 'fs').shares.some((s) => s.name.toLowerCase() === dept.toLowerCase() && s.path.toLowerCase() === P.toLowerCase()) ? pass('Share exists.') : failR(`No share named ${dept} for ${P}.`)) },
      { id: 'team', text: `${team} members (${a}, ${b}) can read and change files over the share.`, explain: 'NTFS Modify for the group + share Change (or Full).', check: ({ topo }) => {
          for (const u of [a, b]) {
            const x = access(topo, u);
            if (!x.write) return failR(`${u}: NTFS ${x.nt.modify ? 'Modify' : x.nt.read ? 'read-only' : 'none'}, share ${x.share} – cannot change files over the network.`);
          }
          return pass('Team can work on the share.');
        } },
      { id: 'aud', text: `Auditors (${aud}) can read but not change.`, explain: 'Read & execute for Auditors.', check: ({ topo }) => {
          const x = access(topo, aud);
          return x.read && !x.write ? pass('Auditors read-only.') : failR(x.write ? `${aud} can change files.` : `${aud} cannot read.`);
        } },
      { id: 'others', text: `Nobody else (e.g. ${intern}) can open the folder – not even via inherited "Users" or "Everyone" entries.`, explain: 'Remove Everyone, disable inheritance from C:\\Shares/C:\\ (which grants Users read).', check: ({ topo }) => (access(topo, intern).read || ntfsAccess(winIn(topo, 'fs'), winKey(P), identityOf(winIn(topo, 'fs'), intern)).read ? failR(`${intern} can still read the folder (check Everyone and inherited Users).`) : pass('No access for others.')) },
      { id: 'admin', text: 'Administrators keep Full control.', explain: 'Do not lock out administrators when removing inheritance.', check: ({ topo }) => (ntfsAccess(winIn(topo, 'fs'), winKey(P), ['BUILTIN\\Administrators', 'Administrators']).full ? pass('Admins have Full control.') : failR('Administrators lost Full control.')) },
      { id: 'q', text: `Answer: if a user has share permission Change and NTFS Read, what is their effective access over the network?`, explain: 'Most restrictive wins: Read.', check: ({ answers }) => pickAnswer(answers, 'q', 'Read') },
    ];
    const solveCmds = [`icacls ${P} /inheritance:r /remove Everyone /grant ${team}:(OI)(CI)(M) /grant Auditors:(OI)(CI)(RX) /grant Administrators:(OI)(CI)(F)`, ...(hard(mode) ? [`Grant-SmbShareAccess -Name ${dept} -AccountName "Authenticated Users" -AccessRight Change -Force`, `Revoke-SmbShareAccess -Name ${dept} -AccountName Everyone -Force`] : [`New-SmbShare -Name ${dept} -Path ${P} -ChangeAccess "Authenticated Users"`])];
    return {
      seed,
      brief: `${dept} keeps sensitive files in ${P} on FS01. Right now Everyone has Full Control on the folder${hard(mode) ? ', and the existing share only gives Everyone Read – the team cannot save files' : ' and it is not shared yet'}. Requirements: ${team} edits, Auditors read only, nobody else has access, administrators keep Full Control. Share it as ${dept}.`,
      summary: dept,
      topology: t,
      tasks,
      answers: [{ id: 'q', label: 'Change (share) + Read (NTFS) =', options: ['Read', 'Change', 'Full', 'None'] }],
      examMinutes: 20,
      guided: [
        { title: 'Current ACL', device: 'FS01', cmd: `icacls ${P}`, body: '(I) marks inherited entries. Who has access, and from where?' },
        { title: 'Break inheritance and remove Everyone', device: 'FS01', cmd: `icacls ${P} /inheritance:r /remove Everyone`, body: 'Then grant the groups you want – immediately, so admins are not locked out.' },
        { title: 'Grant groups', device: 'FS01', cmd: `icacls ${P} /grant ${team}:(OI)(CI)(M) /grant Auditors:(OI)(CI)(RX) /grant Administrators:(OI)(CI)(F)`, body: 'Check with icacls again.' },
        { title: 'Share', device: 'FS01', cmd: hard(mode) ? `Get-SmbShareAccess -Name ${dept}` : `New-SmbShare -Name ${dept} -Path ${P} -ChangeAccess "Authenticated Users"`, body: hard(mode) ? 'Grant-SmbShareAccess Change to Authenticated Users and revoke Everyone.' : 'NTFS does the fine-grained control.' },
      ],
      hints: ['Effective = most restrictive of share and NTFS; inheritance brings in parent ACEs.', `icacls ${P} ; Get-SmbShareAccess -Name ${dept}`, `Remove Everyone, disable inheritance, grant ${team} M, Auditors RX, Administrators F; share Change for Authenticated Users.`, 'icacls PATH /inheritance:r /grant GROUP:(OI)(CI)(M) ; New-SmbShare -Name N -Path P -ChangeAccess "Authenticated Users"', solveCmds.join('\n')],
      solution: solveCmds.join('\n') + '\nChange + Read = Read',
      solve(t) {
        t = ps(t, 'fs', solveCmds);
        return { topo: t, answers: { q: 'Read' }, events: [] };
      },
    };
  },
};

// ------------------------------------------------------------------ WIN-003
export const WIN003: FunctionalLab = {
  meta: labById('WIN-003')!,
  canonicalSeed: 303003,
  concept: `Configure and verify Windows networking from the command line:
  ipconfig /all                                    address, gateway, DNS servers
  New-NetIPAddress -InterfaceAlias Ethernet0 -IPAddress 10.1.1.25 -PrefixLength 24 -DefaultGateway 10.1.1.1
  Set-DnsClientServerAddress -InterfaceAlias Ethernet0 -ServerAddresses 10.2.0.53
  netsh interface ip set address name="Ethernet0" static 10.1.1.25 255.255.255.0 10.1.1.1   (the classic way)
Name resolution order (simplified): DNS cache → hosts file (C:\\Windows\\System32\\drivers\\etc\\hosts) → DNS server.
A hosts-file entry silently overrides DNS – a classic malware and misconfiguration trick.
  Resolve-DnsName NAME     nslookup NAME     ipconfig /flushdns     Test-NetConnection HOST -Port 443`,
  takeaways: ['Check address, mask, gateway and DNS in that order.', 'The hosts file overrides DNS – check it when one name resolves "wrong".', 'Test-NetConnection tests a TCP port, not just ping.'],
  related: ['NET-002', 'NET-016', 'LNX-006'],
  generate(seed, mode) {
    const rng = createRng(seed);
    const [lan, srv] = nets(rng, 2);
    const t: Topology = { devices: [], links: [] };
    const ip = `${lan}.${rng.int(20, 80)}`;
    const ws = winHost(t, 'WS-SALES07', rng, 'ws', { ip: `${lan}.200`, prefix: 28, x: 100, y: 260 });
    mk(t, 'switch', 'SW1', 280, 260, rng, 'sw1');
    const r1 = mk(t, 'router', 'R1', 460, 140, rng, 'r1');
    const dns = mk(t, 'server', 'DNS1', 700, 140, rng, 'dns', 'linux');
    const web = mk(t, 'server', 'INTRANET', 700, 320, rng, 'web', 'linux');
    mk(t, 'switch', 'SW2', 600, 230, rng, 'sw2');
    link(t, 'ws', ws.ifaces[0].name, 'sw1', fa(1));
    link(t, 'sw1', 'GigabitEthernet0/1', 'r1', G0);
    link(t, 'r1', G1, 'sw2', 'GigabitEthernet0/1');
    link(t, 'dns', 'eth0', 'sw2', fa(1));
    link(t, 'web', 'eth0', 'sw2', fa(2));
    rIf(r1, G0, `${lan}.1`, 24);
    rIf(r1, G1, `${srv}.1`, 24);
    setIp(dns, `${srv}.53`, 24, `${srv}.1`);
    setIp(web, `${srv}.80`, 24, `${srv}.1`);
    dns.services = [{ name: 'bind9', proto: 'udp', port: 53, running: true }];
    dns.dnsRecords = [{ name: 'intranet.corp.example', ip: `${srv}.80` }];
    web.services = [{ name: 'nginx', proto: 'tcp', port: 80, running: true }, { name: 'nginx-tls', proto: 'tcp', port: 443, running: true }];
    ws.dns = '8.8.8.8';
    if (hard(mode)) ws.win!.fs[winKey('C:\\Windows\\System32\\drivers\\etc\\hosts')] = { t: 'f', name: 'C:\\Windows\\System32\\drivers\\etc\\hosts', owner: 'NT AUTHORITY\\SYSTEM', aces: [], c: `# Copyright (c) Microsoft Corp.\n127.0.0.1 localhost\n203.0.113.66 intranet.corp.example\n` };
    else ws.win!.fs[winKey('C:\\Windows\\System32\\drivers\\etc\\hosts')] = { t: 'f', name: 'C:\\Windows\\System32\\drivers\\etc\\hosts', owner: 'NT AUTHORITY\\SYSTEM', aces: [], c: '# Copyright (c) Microsoft Corp.\n127.0.0.1 localhost\n' };
    const tasks: Task[] = [
      { id: 'ip', text: `WS-SALES07 uses ${ip}/24 with default gateway ${lan}.1 and reaches the INTRANET server by IP.`, explain: 'Wrong mask/address and no gateway right now.', check: ({ topo }) => {
          const d = byId(topo, 'ws')!;
          if (d.ifaces[0].ip !== ip || d.ifaces[0].prefix !== 24) return failR(`Address is ${d.ifaces[0].ip}/${d.ifaces[0].prefix}.`);
          return allReach(topo, [['ws', 'web']]);
        } },
      { id: 'dns', text: `The DNS server is set to the company DNS (${srv}.53).`, explain: 'Public DNS cannot resolve internal names.', check: ({ topo }) => (byId(topo, 'ws')!.dns === `${srv}.53` ? pass('DNS server set.') : failR(`DNS server is ${byId(topo, 'ws')!.dns ?? 'not set'}.`)) },
      { id: 'resolve', text: `intranet.corp.example resolves to ${srv}.80 and HTTPS (443) to it succeeds.`, explain: hard(mode) ? 'Something overrides DNS locally.' : 'Needs DNS + routing.', check: ({ topo }) => {
          const p = psFor(topo, 'ws');
          const r = winResolve(p, 'intranet.corp.example');
          if (!r.ok) return failR(`Name resolution fails: ${r.reason}`);
          if (r.answers![0].value !== `${srv}.80`) return failR(`The name resolves to ${r.answers![0].value} – not the real server.`);
          return pass('Name resolves correctly.');
        } },
      { id: 'q', text: 'Answer: which command clears the Windows DNS client cache?', explain: 'ipconfig /flushdns (or Clear-DnsClientCache).', check: ({ answers }) => answerEq(answers, 'q', 'ipconfig /flushdns', 'Command', (x) => x.trim().toLowerCase().replace('clear-dnsclientcache', 'ipconfig /flushdns')) },
    ];
    const solveCmds = [`New-NetIPAddress -InterfaceAlias ${ws.ifaces[0].name} -IPAddress ${ip} -PrefixLength 24 -DefaultGateway ${lan}.1`, `Set-DnsClientServerAddress -InterfaceAlias ${ws.ifaces[0].name} -ServerAddresses ${srv}.53`, ...(hard(mode) ? ["Set-Content -Path C:\\Windows\\System32\\drivers\\etc\\hosts -Value '127.0.0.1 localhost'"] : [])];
    return {
      seed,
      brief: `A sales PC (WS-SALES07) was re-imaged and "the intranet doesn't work". It must use ${ip}/24, gateway ${lan}.1 and the company DNS server ${srv}.53; intranet.corp.example is at ${srv}.80.${hard(mode) ? ' Users also say the intranet login page "looks different".' : ''}`,
      summary: ip,
      topology: t,
      tasks,
      answers: [{ id: 'q', label: 'Command that clears the DNS cache' }],
      examMinutes: 20,
      consoleDevices: ['ws'],
      guided: [
        { title: 'Look', device: 'WS-SALES07', cmd: 'ipconfig /all', body: 'Address, mask, gateway, DNS – what is wrong?' },
        { title: 'Fix the address', device: 'WS-SALES07', cmd: `Remove-NetIPAddress -InterfaceAlias ${ws.ifaces[0].name}`, body: `Then New-NetIPAddress -InterfaceAlias ${ws.ifaces[0].name} -IPAddress ${ip} -PrefixLength 24 -DefaultGateway ${lan}.1` },
        { title: 'DNS', device: 'WS-SALES07', cmd: `Set-DnsClientServerAddress -InterfaceAlias ${ws.ifaces[0].name} -ServerAddresses ${srv}.53`, body: 'Then Resolve-DnsName intranet.corp.example' },
        { title: 'Verify', device: 'WS-SALES07', cmd: 'Test-NetConnection intranet.corp.example -Port 443', body: hard(mode) ? 'Wrong IP? Get-Content C:\\Windows\\System32\\drivers\\etc\\hosts' : 'TcpTestSucceeded : True' },
      ],
      hints: ['Address/mask, gateway, DNS server – then name resolution.', 'ipconfig /all ; Resolve-DnsName ; Test-NetConnection -Port', hard(mode) ? 'The hosts file overrides DNS.' : `Use ${srv}.53 for DNS.`, 'New-NetIPAddress … ; Set-DnsClientServerAddress … ; ipconfig /flushdns', solveCmds.join('\n')],
      solution: solveCmds.join('\n') + '\nipconfig /flushdns clears the cache.',
      solve(t) {
        t = ps(t, 'ws', [`Remove-NetIPAddress -InterfaceAlias ${ws.ifaces[0].name}`, ...solveCmds]);
        return { topo: t, answers: { q: 'ipconfig /flushdns' }, events: [] };
      },
    };
  },
};

// ------------------------------------------------------------------ WIN-004
export const WIN004: FunctionalLab = {
  meta: labById('WIN-004')!,
  canonicalSeed: 304004,
  concept: `Active Directory Domain Services (AD DS) stores users, groups, computers and policy for a domain.
• Forest: the security boundary – one or more domains sharing a schema. The first domain is the forest root.
• Domain: e.g. corp.local (DNS name) with a NetBIOS name CORP; its objects live under DC=corp,DC=local.
• Domain controller (DC): a server that holds a copy of the directory and authenticates users (Kerberos).
• AD depends on DNS: clients find DCs through SRV records such as _ldap._tcp.dc._msdcs.corp.local.
Building the first DC (PowerShell):
  New-NetIPAddress …                                         a DC needs a static IP
  Install-WindowsFeature AD-Domain-Services -IncludeManagementTools
  Install-ADDSForest -DomainName corp.local -InstallDns -SafeModeAdministratorPassword (Read-Host -AsSecureString)
After the restart: Get-ADDomain, Get-ADDomainController, Resolve-DnsName -Type SRV _ldap._tcp.dc._msdcs.corp.local.
New users and computers go to the default containers CN=Users and CN=Computers (not OUs) unless you choose otherwise.`,
  takeaways: ['Static IP first, then the role, then promotion.', 'No DNS, no AD: clients locate DCs through SRV records.', 'The DC uses itself (its own IP) as DNS server.'],
  related: ['WIN-005', 'WIN-007', 'NET-016'],
  generate(seed, mode) {
    const rng = createRng(seed);
    const fqdn = rng.pick(DOMAINS);
    const [lan] = nets(rng, 1);
    const ip = `${lan}.10`;
    const t: Topology = { devices: [], links: [] };
    const dc = winHost(t, 'SRV-DC01', rng, 'dc', { kind: 'server', ip: `${lan}.${rng.int(100, 150)}`, gw: `${lan}.1`, users: [], admins: [], x: 300, y: 200 });
    dc.ifaces[0].dhcp = true;
    dc.win!.users[0].enabled = true;
    dc.win!.logon = 'Administrator';
    const nb = hard(mode) ? fqdn.split('.')[0].toUpperCase().slice(0, 4) + 'AD' : fqdn.split('.')[0].toUpperCase();
    const tasks: Task[] = [
      { id: 'ip', text: `SRV-DC01 has the static address ${ip}/24 (not DHCP) with gateway ${lan}.1.`, explain: 'A DC must keep its address – clients find it through DNS.', check: ({ topo }) => {
          const i = byId(topo, 'dc')!.ifaces[0];
          return i.ip === ip && i.prefix === 24 && !i.dhcp && byId(topo, 'dc')!.gateway === `${lan}.1` ? pass('Static address set.') : failR(`Address ${i.ip}/${i.prefix}${i.dhcp ? ' (DHCP)' : ''}, gateway ${byId(topo, 'dc')!.gateway}.`);
        } },
      { id: 'forest', text: `The forest/domain ${fqdn} exists with NetBIOS name ${nb}, and SRV-DC01 is its domain controller.`, explain: 'Install-WindowsFeature then Install-ADDSForest.', check: ({ topo }) => {
          const ad = byId(topo, 'dc')!.ad;
          if (!ad) return failR('SRV-DC01 is not a domain controller yet.');
          return ad.fqdn === fqdn && ad.netbios === nb ? pass('Domain created.') : failR(`Domain is ${ad.fqdn} (${ad.netbios}).`);
        } },
      { id: 'dns', text: `The DC runs DNS, points to itself for DNS, and the SRV record _ldap._tcp.dc._msdcs.${fqdn} resolves.`, explain: 'AD-integrated DNS is installed with the forest.', check: ({ topo }) => {
          const d = byId(topo, 'dc')!;
          if (d.dns !== ip) return failR(`The DC's DNS server is ${d.dns}.`);
          const r = winResolve(psFor(topo, 'dc'), `_ldap._tcp.dc._msdcs.${fqdn}`, 'SRV');
          return r.ok ? pass('DC locator records resolve.') : failR(r.reason ?? 'SRV lookup failed.');
        } },
      { id: 'q1', text: 'Answer: which DNS record type do clients use to locate domain controllers?', explain: 'SRV records (service location).', check: ({ answers }) => pickAnswer(answers, 'q1', 'SRV') },
      { id: 'q2', text: `Answer: the default container for new user accounts in ${fqdn}.`, explain: 'CN=Users – a container, not an OU (no GPO links).', check: ({ answers }) => answerEq(answers, 'q2', `CN=Users,${rootDn(fqdn)}`, 'Container', (x) => x.trim().toLowerCase().replace(/\s*,\s*/g, ',')) },
    ];
    const solveCmds = ['Remove-NetIPAddress -InterfaceAlias ' + dc.ifaces[0].name, `New-NetIPAddress -InterfaceAlias ${dc.ifaces[0].name} -IPAddress ${ip} -PrefixLength 24 -DefaultGateway ${lan}.1`, 'Install-WindowsFeature AD-Domain-Services -IncludeManagementTools', `Install-ADDSForest -DomainName ${fqdn} -DomainNetbiosName ${nb} -InstallDns -SafeModeAdministratorPassword ${sec('Dsrm-Recovery-2026!')}`];
    return {
      seed,
      brief: `Build the company's first domain controller. SRV-DC01 currently has a DHCP address. Give it the static address ${ip}/24 (gateway ${lan}.1), install AD DS and create the new forest ${fqdn}${hard(mode) ? ` with the NetBIOS name ${nb} (not the default)` : ''}.`,
      summary: fqdn,
      topology: t,
      tasks,
      answers: [{ id: 'q1', label: 'Record type for DC location', options: ['A', 'MX', 'SRV', 'PTR'] }, { id: 'q2', label: 'Default user container (DN)', placeholder: 'CN=…,DC=…' }],
      examMinutes: 25,
      guided: [
        { title: 'Static IP', device: 'SRV-DC01', cmd: 'ipconfig /all', body: `DHCP enabled. Remove-NetIPAddress, then New-NetIPAddress … -IPAddress ${ip} -PrefixLength 24 -DefaultGateway ${lan}.1` },
        { title: 'Install the role', device: 'SRV-DC01', cmd: 'Install-WindowsFeature AD-Domain-Services -IncludeManagementTools', body: 'Adds AD DS plus the AD PowerShell module and GPMC.' },
        { title: 'Promote', device: 'SRV-DC01', cmd: `Install-ADDSForest -DomainName ${fqdn}${hard(mode) ? ` -DomainNetbiosName ${nb}` : ''} -InstallDns -SafeModeAdministratorPassword (Read-Host -AsSecureString)`, body: 'The server restarts as a DC; you sign back in as DOMAIN\\Administrator.' },
        { title: 'Verify', device: 'SRV-DC01', cmd: 'Get-ADDomain', body: `Then Resolve-DnsName -Type SRV _ldap._tcp.dc._msdcs.${fqdn} and ipconfig /all (DNS = itself).` },
      ],
      hints: ['Static IP → AD DS role → Install-ADDSForest.', 'ipconfig /all ; Get-WindowsFeature AD* ; Get-ADDomain', hard(mode) ? 'Use -DomainNetbiosName.' : 'The DSRM password is required.', solveCmds.slice(1).join(' ; '), `${solveCmds.join('\n')}\nSRV ; CN=Users,${rootDn(fqdn)}`],
      solution: `${solveCmds.join('\n')}\nDCs are located with SRV records; new users go to CN=Users,${rootDn(fqdn)}.`,
      solve(t) {
        t = ps(t, 'dc', solveCmds);
        return { topo: t, answers: { q1: 'SRV', q2: `CN=Users,${rootDn(fqdn)}` }, events: [] };
      },
    };
  },
};

// ------------------------------------------------------------------ WIN-005
export const WIN005: FunctionalLab = {
  meta: labById('WIN-005')!,
  canonicalSeed: 305005,
  concept: `AD security groups and the AGDLP model:
  Accounts → Global groups (by role, e.g. GG-Finance) → Domain Local groups (by resource and access, e.g. DL-FinanceShare-Modify) → Permissions on the resource
Group scopes: Global (members from its own domain; can be used anywhere in the forest), Domain Local (members from anywhere; used for permissions in its own domain), Universal (forest-wide, replicated to Global Catalogs).
A Global group cannot contain a Domain Local group.
PowerShell (ActiveDirectory module):
  New-ADUser -Name "Amira Khan" -GivenName Amira -Surname Khan -SamAccountName akhan -Path "OU=Staff,DC=corp,DC=local" -AccountPassword (Read-Host -AsSecureString) -Enabled $true
  New-ADGroup -Name GG-Finance -GroupScope Global -GroupCategory Security -Path "OU=Groups,DC=corp,DC=local"
  Add-ADGroupMember -Identity GG-Finance -Members akhan,bortiz
  Get-ADGroupMember DL-FinanceShare-Modify -Recursive`,
  takeaways: ['Users go into role (global) groups; role groups go into resource (domain local) groups.', 'Permissions are granted to domain local groups only.', 'An enabled account needs a password that meets the domain policy.'],
  related: ['WIN-004', 'WIN-006', 'WIN-002'],
  generate(seed, mode) {
    const rng = createRng(seed);
    const fqdn = rng.pick(DOMAINS);
    const dept = rng.pick(['Finance', 'Legal', 'Marketing', 'Engineering']);
    const people = rng.shuffle(PEOPLE).slice(0, 3);
    const t: Topology = { devices: [], links: [] };
    const dc = dcHost(t, 'DC01', rng, 'dc', fqdn, '10.10.0.10');
    const ad = dc.ad!;
    ad.ous.push({ dn: ouDn(fqdn, 'Staff'), name: 'Staff', protected: true }, { dn: ouDn(fqdn, 'Groups'), name: 'Groups', protected: true });
    const gg = `GG-${dept}`;
    const dl = `DL-${dept}Share-Modify`;
    if (hard(mode)) ad.groups.push({ name: gg, ou: ouDn(fqdn, 'Groups'), scope: 'DomainLocal', category: 'Security', members: [] });
    const sams = people.map(([f, l]) => samOf(f, l));
    const tasks: Task[] = [
      { id: 'users', text: `Users ${people.map(([f, l]) => `${f} ${l} (${samOf(f, l)})`).join(', ')} exist in OU=Staff, enabled, with given name and surname set.`, explain: 'New-ADUser with -Path, -GivenName, -Surname, -AccountPassword, -Enabled $true.', check: ({ topo }) => {
          const d = adIn(topo, 'dc');
          for (const [i, [f, l]] of people.entries()) {
            const u = findUser(d, sams[i]);
            if (!u) return failR(`${sams[i]} does not exist.`);
            if (u.ou.toLowerCase() !== ouDn(fqdn, 'Staff').toLowerCase()) return failR(`${sams[i]} is in ${u.ou}.`);
            if (!u.enabled) return failR(`${sams[i]} is disabled.`);
            if (u.given !== f || u.surname !== l) return failR(`${sams[i]}: given name/surname not set.`);
          }
          return pass('Users created.');
        } },
      { id: 'gg', text: `${gg} is a Global security group in OU=Groups containing the three users.`, explain: 'Role group.', check: ({ topo }) => {
          const g = findGroup(adIn(topo, 'dc'), gg);
          if (!g) return failR(`${gg} does not exist.`);
          if (g.scope !== 'Global' || g.category !== 'Security') return failR(`${gg} is ${g.scope}/${g.category}.`);
          return sams.every((s) => g.members.includes(s)) ? pass('Role group correct.') : failR(`${gg} is missing members.`);
        } },
      { id: 'dl', text: `${dl} is a Domain Local security group in OU=Groups whose only member is ${gg} (AGDLP).`, explain: 'Resource group contains the role group, not users.', check: ({ topo }) => {
          const g = findGroup(adIn(topo, 'dc'), dl);
          if (!g) return failR(`${dl} does not exist.`);
          if (g.scope !== 'DomainLocal') return failR(`${dl} is ${g.scope}.`);
          return g.members.length === 1 && g.members[0] === gg ? pass('AGDLP nesting correct.') : failR(`${dl} members: ${g.members.join(', ') || 'none'}.`);
        } },
      { id: 'q', text: 'Answer: which group scope should receive permissions on a resource in AGDLP?', explain: 'Domain Local.', check: ({ answers }) => pickAnswer(answers, 'q', 'Domain Local') },
    ];
    const P = ouDn(fqdn, 'Staff');
    const G = ouDn(fqdn, 'Groups');
    const solveCmds = [...people.map(([f, l], i) => `New-ADUser -Name "${f} ${l}" -GivenName ${f} -Surname ${l} -SamAccountName ${sams[i]} -Path "${P}" -AccountPassword ${sec(PW)} -Enabled $true`), ...(hard(mode) ? [`Remove-ADGroup -Identity ${gg}`] : []), `New-ADGroup -Name ${gg} -GroupScope Global -GroupCategory Security -Path "${G}"`, `Add-ADGroupMember -Identity ${gg} -Members ${sams.join(',')}`, `New-ADGroup -Name ${dl} -GroupScope DomainLocal -GroupCategory Security -Path "${G}"`, `Add-ADGroupMember -Identity ${dl} -Members ${gg}`];
    return {
      seed,
      brief: `${dept} is getting a shared folder. Create the three ${dept} staff accounts in OU=Staff of ${fqdn}, a role group ${gg} and a resource group ${dl} following AGDLP (the folder permission will be given to ${dl}).${hard(mode) ? ` Someone already created ${gg} – with the wrong scope.` : ''}`,
      summary: `${fqdn}/${dept}`,
      topology: t,
      tasks,
      answers: [{ id: 'q', label: 'Scope that gets resource permissions', options: ['Global', 'Domain Local', 'Universal', 'Local (SAM)'] }],
      examMinutes: 20,
      guided: [
        { title: 'Create a user', device: 'DC01', cmd: `New-ADUser -Name "${people[0][0]} ${people[0][1]}" -GivenName ${people[0][0]} -Surname ${people[0][1]} -SamAccountName ${sams[0]} -Path "${P}" -AccountPassword (Read-Host -AsSecureString) -Enabled $true`, body: 'Repeat for the others; check with Get-ADUser -Filter * -SearchBase "' + P + '".' },
        { title: 'Role group', device: 'DC01', cmd: `New-ADGroup -Name ${gg} -GroupScope Global -Path "${G}"`, body: `Then Add-ADGroupMember -Identity ${gg} -Members ${sams.join(',')}` },
        { title: 'Resource group', device: 'DC01', cmd: `New-ADGroup -Name ${dl} -GroupScope DomainLocal -Path "${G}"`, body: `Then Add-ADGroupMember -Identity ${dl} -Members ${gg}` },
        { title: 'Verify', device: 'DC01', cmd: `Get-ADGroupMember ${dl} -Recursive`, body: 'Shows the three users through the nesting.' },
      ],
      hints: ['AGDLP: users → global → domain local → permission.', `Get-ADGroup ${gg} shows GroupScope.`, hard(mode) ? `${gg} exists as DomainLocal – remove and recreate it (or convert via Universal).` : 'Create users first, then groups.', 'New-ADUser … ; New-ADGroup -GroupScope Global|DomainLocal ; Add-ADGroupMember', solveCmds.join('\n')],
      solution: solveCmds.join('\n') + '\nPermissions go to Domain Local groups.',
      solve(t) {
        t = ps(t, 'dc', solveCmds);
        return { topo: t, answers: { q: 'Domain Local' }, events: [] };
      },
    };
  },
};

// ------------------------------------------------------------------ WIN-006
export const WIN006: FunctionalLab = {
  meta: labById('WIN-006')!,
  canonicalSeed: 306006,
  concept: `Organizational Units (OUs) are folders in AD that you can (1) link Group Policy to and (2) delegate administration on. The default CN=Users and CN=Computers containers can do neither.
A typical design separates object types and locations:
  OU=Company → OU=Users (→ OU=Sales, OU=IT…), OU=Workstations, OU=Servers, OU=Groups
  New-ADOrganizationalUnit -Name Company -Path "DC=corp,DC=local"          (protected from accidental deletion by default)
  Move-ADObject -Identity "CN=Amira Khan,CN=Users,DC=corp,DC=local" -TargetPath "OU=Users,OU=Company,DC=corp,DC=local"
Delegation of control lets the helpdesk reset passwords in one OU without being Domain Admins:
  dsacls "OU=Users,OU=Company,DC=corp,DC=local" /G "CORP\\Helpdesk:CA;Reset Password;user"
(The GUI equivalent is the Delegation of Control Wizard in ADUC.)`,
  takeaways: ['OUs are for policy and delegation – design them around how you manage objects.', 'Never leave users/computers in the default containers.', 'Delegate narrowly instead of adding people to Domain Admins.'],
  related: ['WIN-005', 'WIN-008', 'WIN-015'],
  generate(seed, mode) {
    const rng = createRng(seed);
    const fqdn = rng.pick(DOMAINS);
    const co = rng.pick(['Acme', 'Contoso', 'Globex', 'Initech']);
    const t: Topology = { devices: [], links: [] };
    const dc = dcHost(t, 'DC01', rng, 'dc', fqdn, '10.10.0.10');
    const ad = dc.ad!;
    const root = rootDn(fqdn);
    const users = rng.shuffle(PEOPLE).slice(0, 4).map(([f, l]) => ({ sam: samOf(f, l), name: `${f} ${l}` }));
    for (const u of users) ad.users.push({ sam: u.sam, name: u.name, ou: `CN=Users,${root}`, enabled: true, lockedOut: false, badPwd: 0, pwNeverExpires: false, lastLogonDays: 2 });
    const comps = ['WS-101', 'WS-102', 'WS-103'];
    for (const c of comps) ad.computers.push({ name: c, ou: `CN=Computers,${root}`, enabled: true });
    ad.groups.push({ name: 'Helpdesk', ou: `CN=Users,${root}`, scope: 'Global', category: 'Security', members: [users[0].sam] });
    if (hard(mode)) ad.groups.find((g) => g.name === 'Domain Admins')!.members.push('Helpdesk');
    const O = (...p: string[]) => ouDn(fqdn, ...p, co);
    const tasks: Task[] = [
      { id: 'ous', text: `OU structure: OU=${co} containing OU=Users, OU=Workstations and OU=Groups – all protected from accidental deletion.`, explain: 'New-ADOrganizationalUnit (protected by default).', check: ({ topo }) => {
          const d = adIn(topo, 'dc');
          for (const dn of [ouDn(fqdn, co), O('Users'), O('Workstations'), O('Groups')]) {
            const o = findOu(d, dn);
            if (!o) return failR(`${dn} does not exist.`);
            if (!o.protected) return failR(`${dn} is not protected.`);
          }
          return pass('OU structure in place.');
        } },
      { id: 'move', text: 'All four staff users are in OU=Users and the three workstations in OU=Workstations; the Helpdesk group in OU=Groups.', explain: 'Move-ADObject with distinguished names.', check: ({ topo }) => {
          const d = adIn(topo, 'dc');
          for (const u of users) if (findUser(d, u.sam)!.ou.toLowerCase() !== O('Users').toLowerCase()) return failR(`${u.sam} is in ${findUser(d, u.sam)!.ou}.`);
          for (const c of comps) if (findComputer(d, c)!.ou.toLowerCase() !== O('Workstations').toLowerCase()) return failR(`${c} is in ${findComputer(d, c)!.ou}.`);
          return findGroup(d, 'Helpdesk')!.ou.toLowerCase() === O('Groups').toLowerCase() ? pass('Objects organised.') : failR('Helpdesk group not in OU=Groups.');
        } },
      { id: 'deleg', text: `The Helpdesk group can reset passwords for users in OU=Users,OU=${co} (delegated – not Domain Admins).`, explain: 'dsacls … /G "DOMAIN\\Helpdesk:CA;Reset Password;user"', check: ({ topo }) => {
          const d = adIn(topo, 'dc');
          if (adGroupsOf(d, 'Helpdesk').includes('Domain Admins')) return failR('Helpdesk is (nested) in Domain Admins – remove it.');
          return d.delegations.some((x) => x.right === 'ResetPassword' && x.ou.toLowerCase() === O('Users').toLowerCase() && x.who.toLowerCase().endsWith('helpdesk')) ? pass('Delegation in place.') : failR('No reset-password delegation for Helpdesk on the Users OU.');
        } },
      { id: 'q', text: 'Answer: why can\'t you link a GPO to CN=Users?', explain: 'It is a container, not an OU.', check: ({ answers }) => pickAnswer(answers, 'q', 'It is a container, not an OU') },
    ];
    const cmds = [`New-ADOrganizationalUnit -Name ${co} -Path "${root}"`, ...['Users', 'Workstations', 'Groups'].map((x) => `New-ADOrganizationalUnit -Name ${x} -Path "${ouDn(fqdn, co)}"`), ...users.map((u) => `Move-ADObject -Identity "CN=${u.name},CN=Users,${root}" -TargetPath "${O('Users')}"`), ...comps.map((c) => `Move-ADObject -Identity "CN=${c},CN=Computers,${root}" -TargetPath "${O('Workstations')}"`), `Move-ADObject -Identity "CN=Helpdesk,CN=Users,${root}" -TargetPath "${O('Groups')}"`, ...(hard(mode) ? ['Remove-ADGroupMember -Identity "Domain Admins" -Members Helpdesk'] : []), `dsacls "${O('Users')}" /G "${ad.netbios}\\Helpdesk:CA;Reset Password;user"`];
    return {
      seed,
      brief: `Everything in ${fqdn} sits in the default CN=Users and CN=Computers containers, so nothing can be targeted with Group Policy or delegated. Build an OU structure for ${co}, move the objects, and let the Helpdesk group reset passwords for staff only.${hard(mode) ? ' Note: the previous admin "solved" helpdesk access a different way – check Domain Admins.' : ''}`,
      summary: co,
      topology: t,
      tasks,
      answers: [{ id: 'q', label: 'Why no GPO on CN=Users?', options: ['It is a container, not an OU', 'Only Domain Admins can link there', 'GPOs only apply to computers', 'Users need a reboot first'] }],
      examMinutes: 25,
      guided: [
        { title: 'Top-level OU', device: 'DC01', cmd: `New-ADOrganizationalUnit -Name ${co} -Path "${root}"`, body: `Then Users, Workstations, Groups with -Path "${ouDn(fqdn, co)}".` },
        { title: 'Move users', device: 'DC01', cmd: `Get-ADUser -Filter * -SearchBase "CN=Users,${root}" | Select-Object DistinguishedName`, body: `Move-ADObject -Identity "CN=…,CN=Users,${root}" -TargetPath "${O('Users')}"` },
        { title: 'Move computers and the group', device: 'DC01', cmd: 'Get-ADComputer -Filter *', body: 'Same with Move-ADObject.' },
        { title: 'Delegate', device: 'DC01', cmd: `dsacls "${O('Users')}" /G "${ad.netbios}\\Helpdesk:CA;Reset Password;user"`, body: `Check with dsacls "${O('Users')}".${hard(mode) ? ' And Get-ADGroupMember "Domain Admins".' : ''}` },
      ],
      hints: ['OUs: New-ADOrganizationalUnit; moves: Move-ADObject; delegation: dsacls.', 'Get-ADOrganizationalUnit -Filter * | Select Name,DistinguishedName', `Target DNs: ${O('Users')}, ${O('Workstations')}, ${O('Groups')}.`, 'Move-ADObject -Identity "CN=…" -TargetPath "OU=…"', cmds.join('\n')],
      solution: cmds.join('\n'),
      solve(t) {
        t = ps(t, 'dc', cmds);
        return { topo: t, answers: { q: 'It is a container, not an OU' }, events: [] };
      },
    };
  },
};

// ------------------------------------------------------------------ WIN-007
export const WIN007: FunctionalLab = {
  meta: labById('WIN-007')!,
  canonicalSeed: 307007,
  concept: `Joining a workstation to a domain:
1. DNS: the client must use a DC (or AD-integrated DNS) as its DNS server – it finds DCs through SRV records. Public DNS (8.8.8.8) cannot.
2. Credentials: an account allowed to create computer objects (Domain Admins or a delegated join account).
3. Join:  Add-Computer -DomainName corp.local -Credential CORP\\joinsvc -OUPath "OU=Workstations,DC=corp,DC=local" -Restart
4. Verify: Test-ComputerSecureChannel, systeminfo | findstr Domain, Get-ADComputer WS01 on the DC.
Common errors: "The specified domain either does not exist or could not be contacted" (DNS), "Access is denied" (account rights), "The account already exists" (a stale computer object with the same name).`,
  takeaways: ['DNS first – nearly every join failure is DNS.', 'Use -OUPath so the computer lands where its GPOs are linked.', 'Use a delegated join account, not Domain Admin.'],
  related: ['WIN-004', 'WIN-006', 'WIN-008'],
  generate(seed, mode) {
    const rng = createRng(seed);
    const fqdn = rng.pick(DOMAINS);
    const [lan] = nets(rng, 1);
    const t: Topology = { devices: [], links: [] };
    const dc = dcHost(t, 'DC01', rng, 'dc', fqdn, `${lan}.10`, { x: 520, y: 200 });
    const ws = winHost(t, 'WS-HR05', rng, 'ws', { ip: `${lan}.55`, gw: `${lan}.1`, dns: '8.8.8.8', x: 120, y: 200 });
    mk(t, 'switch', 'SW1', 320, 120, rng, 'sw1');
    link(t, 'ws', ws.ifaces[0].name, 'sw1', fa(1));
    link(t, 'dc', dc.ifaces[0].name, 'sw1', fa(2));
    const ad = dc.ad!;
    const W = ouDn(fqdn, 'Workstations');
    ad.ous.push({ dn: W, name: 'Workstations', protected: true });
    ad.users.push({ sam: 'svc-join', name: 'svc-join', ou: `CN=Users,${rootDn(fqdn)}`, enabled: true, lockedOut: false, badPwd: 0, pwNeverExpires: true, description: 'Delegated: join computers to OU=Workstations' });
    ad.delegations.push({ ou: W, who: `${ad.netbios}\\svc-join`, right: 'JoinComputers' });
    if (hard(mode)) ad.computers.push({ name: 'WS-HR05', ou: `CN=Computers,${rootDn(fqdn)}`, enabled: true });
    const tasks: Task[] = [
      { id: 'dns', text: `WS-HR05 uses the DC (${lan}.10) as its DNS server.`, explain: 'Clients find DCs via DNS SRV records.', check: ({ topo }) => (byId(topo, 'ws')!.dns === `${lan}.10` ? pass('DNS points to the DC.') : failR(`DNS server is ${byId(topo, 'ws')!.dns}.`)) },
      { id: 'join', text: `WS-HR05 is joined to ${fqdn} (restarted, secure channel OK).`, explain: 'Add-Computer … -Restart', check: ({ topo }) => {
          const w = winIn(topo, 'ws');
          return w.domain === fqdn && !w.pendingDomain && findComputer(adIn(topo, 'dc'), 'WS-HR05')?.enabled ? pass('Joined.') : failR(w.pendingDomain ? 'Joined but not restarted yet.' : 'Not joined.');
        } },
      { id: 'ou', text: 'The computer object is in OU=Workstations.', explain: '-OUPath', check: ({ topo }) => (findComputer(adIn(topo, 'dc'), 'WS-HR05')?.ou.toLowerCase() === W.toLowerCase() ? pass('In the right OU.') : failR(`Computer object is in ${findComputer(adIn(topo, 'dc'), 'WS-HR05')?.ou ?? '(missing)'}.`)) },
      { id: 'acct', text: 'The join was done with the delegated svc-join account, not a Domain Admin.', explain: 'Least privilege.', check: ({ topo }) => (winIn(topo, 'dc').events.some((e) => e.id === 4741 && /svc-join/i.test(e.data.SubjectUserName ?? '')) ? pass('Delegated account used.') : failR('No computer-account creation by svc-join found in the DC Security log.')) },
      { id: 'q', text: 'Answer: what is the usual cause of "The specified domain either does not exist or could not be contacted"?', explain: 'DNS.', check: ({ answers }) => pickAnswer(answers, 'q', 'DNS: the client cannot find a DC') },
    ];
    const cmds = [`Set-DnsClientServerAddress -InterfaceAlias ${ws.ifaces[0].name} -ServerAddresses ${lan}.10`, `Add-Computer -DomainName ${fqdn} -Credential ${ad.netbios}\\svc-join -OUPath "${W}" -Restart`];
    return {
      seed,
      brief: `Join the new HR workstation WS-HR05 to ${fqdn} and put it in OU=Workstations. Use the delegated join account ${ad.netbios}\\svc-join (its password is in the vault – the simulator accepts it).${hard(mode) ? ' This PC replaces an old machine with the same name.' : ''}`,
      summary: fqdn,
      topology: t,
      tasks,
      answers: [{ id: 'q', label: 'Cause of "domain could not be contacted"', options: ['DNS: the client cannot find a DC', 'Wrong password', 'Firewall on the client', 'Expired license'] }],
      examMinutes: 20,
      guided: [
        { title: 'Try it', device: 'WS-HR05', cmd: `Add-Computer -DomainName ${fqdn} -Credential ${ad.netbios}\\svc-join -OUPath "${W}"`, body: 'Read the error carefully.' },
        { title: 'Fix DNS', device: 'WS-HR05', cmd: `Set-DnsClientServerAddress -InterfaceAlias ${ws.ifaces[0].name} -ServerAddresses ${lan}.10`, body: `Resolve-DnsName -Type SRV _ldap._tcp.dc._msdcs.${fqdn}` },
        { title: 'Join and restart', device: 'WS-HR05', cmd: `Add-Computer -DomainName ${fqdn} -Credential ${ad.netbios}\\svc-join -OUPath "${W}" -Restart`, body: hard(mode) ? 'If the account already exists: on DC01 remove the stale object (Remove-ADComputer WS-HR05).' : 'Then Test-ComputerSecureChannel.' },
        { title: 'Verify on the DC', device: 'DC01', cmd: 'Get-ADComputer WS-HR05', body: 'DistinguishedName must be in OU=Workstations.' },
      ],
      hints: ['Join = DNS + permissions + unique name.', `Resolve-DnsName -Type SRV _ldap._tcp.dc._msdcs.${fqdn}`, hard(mode) ? 'A stale WS-HR05 object exists in CN=Computers.' : 'svc-join may only create computers in OU=Workstations – use -OUPath.', `Set-DnsClientServerAddress … ${lan}.10 ; Add-Computer … -OUPath "${W}" -Restart`, `${hard(mode) ? 'DC01: Remove-ADComputer WS-HR05\n' : ''}${cmds.join('\n')}`],
      solution: `${hard(mode) ? 'DC01: Remove-ADComputer WS-HR05\n' : ''}WS-HR05:\n ${cmds.join('\n ')}`,
      solve(t) {
        if (hard(mode)) t = ps(t, 'dc', ['Remove-ADComputer WS-HR05']);
        t = ps(t, 'ws', cmds);
        return { topo: t, answers: { q: 'DNS: the client cannot find a DC' }, events: [] };
      },
    };
  },
};

// ------------------------------------------------------------------ WIN-008
export const WIN008: FunctionalLab = {
  meta: labById('WIN-008')!,
  canonicalSeed: 308008,
  concept: `Group Policy Objects (GPOs) deliver settings to computers and users. Processing order is LSDOU: Local, Site, Domain, OU (parent then child) – later wins, unless a link is Enforced.
Computer settings apply to computers in the linked OU; user settings apply to users in the linked OU.
PowerShell (GroupPolicy module):
  New-GPO -Name "Workstation Security"
  Set-GPRegistryValue -Name "Workstation Security" -Key "HKLM\\Software\\Policies\\Microsoft\\Windows NT\\DNSClient" -ValueName EnableMulticast -Type DWord -Value 0
  New-GPLink -Name "Workstation Security" -Target "OU=Workstations,DC=corp,DC=local"
Account password and lockout policy for domain accounts comes from the domain level (Default Domain Policy):
  Set-ADDefaultDomainPasswordPolicy -Identity corp.local -MinPasswordLength 12 -LockoutThreshold 5
Clients refresh about every 90 minutes; force with gpupdate /force and check with gpresult /r.
Useful registry-based policies in this lab:
  USB storage deny       HKLM\\SYSTEM\\CurrentControlSet\\Services\\USBSTOR  Start = 4
  LLMNR off              HKLM\\Software\\Policies\\Microsoft\\Windows NT\\DNSClient  EnableMulticast = 0
  Screen saver timeout   HKCU\\Software\\Policies\\Microsoft\\Windows\\Control Panel\\Desktop  ScreenSaveTimeOut = 600
  Password-protect it    (same key)  ScreenSaverIsSecure = 1`,
  takeaways: ['Link computer settings to computer OUs and user settings to user OUs.', 'Password policy for domain accounts is set at the domain level.', 'gpupdate /force + gpresult /r to verify on the client.'],
  related: ['WIN-006', 'WIN-009', 'WIN-014'],
  generate(seed, mode) {
    const rng = createRng(seed);
    const fqdn = rng.pick(DOMAINS);
    const [lan] = nets(rng, 1);
    const t: Topology = { devices: [], links: [] };
    const dc = dcHost(t, 'DC01', rng, 'dc', fqdn, `${lan}.10`, { x: 520, y: 200 });
    const ad = dc.ad!;
    const W = ouDn(fqdn, 'Workstations');
    const U = ouDn(fqdn, 'Staff');
    ad.ous.push({ dn: W, name: 'Workstations', protected: true }, { dn: U, name: 'Staff', protected: true });
    const [f, l] = rng.pick(PEOPLE);
    const user = samOf(f, l);
    ad.users.push({ sam: user, name: `${f} ${l}`, ou: U, enabled: true, lockedOut: false, badPwd: 0, pwNeverExpires: false, lastLogonDays: 1 });
    const ws = winHost(t, 'WS-201', rng, 'ws', { ip: `${lan}.61`, gw: `${lan}.1`, logon: `${ad.netbios}\\${user}`, users: [], admins: [], x: 120, y: 200 });
    mk(t, 'switch', 'SW1', 320, 120, rng, 'sw1');
    link(t, 'ws', ws.ifaces[0].name, 'sw1', fa(1));
    link(t, 'dc', dc.ifaces[0].name, 'sw1', fa(2));
    joinDirect(ws, dc, W);
    const timeout = rng.pick([300, 600, 900]);
    const plusUsb = hard(mode);
    const wsGp = (topo: Topology) => winIn(topo, 'ws').gp;
    const tasks: Task[] = [
      { id: 'comp', text: `A GPO "Workstation Security" linked to OU=Workstations turns off LLMNR${plusUsb ? ' and denies USB storage' : ''}, and WS-201 has applied it.`, explain: 'Computer settings → computer OU; then gpupdate /force on the client.', check: ({ topo }) => {
          const g = wsGp(topo);
          if (g?.settings.llmnr !== '0') return failR('WS-201 has not applied "LLMNR off" (check the GPO, link and run gpupdate /force).');
          if (plusUsb && g.settings.usbStorage !== '4') return failR('WS-201 has not applied "USB storage deny".');
          return g.applied.includes('Workstation Security') ? pass('Computer policy applied.') : failR('"Workstation Security" is not in the applied list.');
        } },
      { id: 'user', text: `A GPO "Screen Lock" linked to OU=Staff sets a ${timeout}-second password-protected screen saver, and it applies to ${user} on WS-201.`, explain: 'User settings → user OU.', check: ({ topo }) => {
          const g = wsGp(topo);
          if (g?.user !== user) return failR(`User policy has not been processed for ${user} (gpupdate /force while signed in).`);
          return g.userSettings?.screenTimeout === String(timeout) && g.userSettings?.screenSecure === '1' ? pass('User policy applied.') : failR('Screen saver timeout / password protection not applied to the user.');
        } },
      { id: 'pw', text: 'Domain password policy: minimum length 12, lockout after 5 bad attempts.', explain: 'Set-ADDefaultDomainPasswordPolicy', check: ({ topo }) => {
          const p = adIn(topo, 'dc').passwordPolicy;
          return p.minLen >= 12 && p.lockoutThreshold === 5 ? pass('Password policy set.') : failR(`Min length ${p.minLen}, lockout ${p.lockoutThreshold}.`);
        } },
      { id: 'q', text: 'Answer: in which order is Group Policy processed?', explain: 'LSDOU.', check: ({ answers }) => pickAnswer(answers, 'q', 'Local, Site, Domain, OU') },
    ];
    const dnsKey = 'HKLM\\Software\\Policies\\Microsoft\\Windows NT\\DNSClient';
    const dk = 'HKCU\\Software\\Policies\\Microsoft\\Windows\\Control Panel\\Desktop';
    const dcCmds = ['New-GPO -Name "Workstation Security"', `Set-GPRegistryValue -Name "Workstation Security" -Key "${dnsKey}" -ValueName EnableMulticast -Type DWord -Value 0`, ...(plusUsb ? ['Set-GPRegistryValue -Name "Workstation Security" -Key "HKLM\\SYSTEM\\CurrentControlSet\\Services\\USBSTOR" -ValueName Start -Type DWord -Value 4'] : []), `New-GPLink -Name "Workstation Security" -Target "${W}"`, 'New-GPO -Name "Screen Lock"', `Set-GPRegistryValue -Name "Screen Lock" -Key "${dk}" -ValueName ScreenSaveTimeOut -Type String -Value ${timeout}`, `Set-GPRegistryValue -Name "Screen Lock" -Key "${dk}" -ValueName ScreenSaverIsSecure -Type String -Value 1`, `New-GPLink -Name "Screen Lock" -Target "${U}"`, `Set-ADDefaultDomainPasswordPolicy -Identity ${fqdn} -MinPasswordLength 12 -LockoutThreshold 5`];
    return {
      seed,
      brief: `Security baseline for ${fqdn}: workstations must not use LLMNR${plusUsb ? ' or USB storage' : ''}, staff screens must lock after ${timeout} seconds with a password, and domain passwords need 12 characters with lockout after 5 failed attempts. WS-201 (in OU=Workstations, ${f} ${l} signed in) is your test machine.`,
      summary: `${fqdn}/${timeout}s`,
      topology: t,
      tasks,
      answers: [{ id: 'q', label: 'Processing order', options: ['Local, Site, Domain, OU', 'OU, Domain, Site, Local', 'Domain, OU, Local, Site', 'Site, Local, OU, Domain'] }],
      examMinutes: 30,
      guided: [
        { title: 'Computer GPO', device: 'DC01', cmd: 'New-GPO -Name "Workstation Security"', body: `Set-GPRegistryValue … -Key "${dnsKey}" -ValueName EnableMulticast -Type DWord -Value 0, then New-GPLink -Target "${W}".` },
        { title: 'User GPO', device: 'DC01', cmd: 'New-GPO -Name "Screen Lock"', body: `ScreenSaveTimeOut ${timeout} and ScreenSaverIsSecure 1 under "${dk}", linked to "${U}".` },
        { title: 'Password policy', device: 'DC01', cmd: `Set-ADDefaultDomainPasswordPolicy -Identity ${fqdn} -MinPasswordLength 12 -LockoutThreshold 5`, body: 'Check with Get-ADDefaultDomainPasswordPolicy.' },
        { title: 'Apply and verify', device: 'WS-201', cmd: 'gpupdate /force', body: 'Then gpresult /r – both GPOs listed (computer and user sections).' },
      ],
      hints: ['Computer settings → computer OU, user settings → user OU, password policy → domain.', 'gpresult /r on WS-201 shows what applied; Get-GPInheritance -Target "OU=…" shows links.', `Targets: ${W} and ${U}.`, 'New-GPO ; Set-GPRegistryValue ; New-GPLink ; Set-ADDefaultDomainPasswordPolicy ; gpupdate /force', `DC01:\n${dcCmds.join('\n')}\nWS-201: gpupdate /force`],
      solution: `DC01:\n ${dcCmds.join('\n ')}\nWS-201:\n gpupdate /force\nLSDOU.`,
      solve(t) {
        t = ps(t, 'dc', dcCmds);
        t = ps(t, 'ws', ['gpupdate /force']);
        return { topo: t, answers: { q: 'Local, Site, Domain, OU' }, events: [] };
      },
    };
  },
};
