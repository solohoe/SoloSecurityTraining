// Windows host entry point: a PowerShell-subset shell (with common cmd.exe tools) over the simulated
// Windows/AD model; Phase 1–2 networking commands (ipconfig, ping, nslookup, netsh interface…) fall back
// to the original Windows command set.
import type { CliCtx, EditRequest } from '../../cli/types';
import { runWindows as legacyWindows } from '../../cli/hostCli';
import type { Device, Topology } from '../../engine/types';
import { binop, formatOut, parse, PsError, runNodes, setExternal, type Ps, type Val } from './ps';
import { icacls, netCmd, netshAdvfirewall, resolvePath, whoami, writeText } from './cmdlets';
import { applyGp, dsacls, gpresult } from './adcmdlets';
import { lc, newWin, winKey, type AdDomain, type WinSys } from './model';

void binop;

export function winOf(d: Device): WinSys {
  if (d.win) return d.win;
  d.win = newWin(d.hostname, { users: ['student'], admins: ['student'] });
  return d.win;
}
export function domainFor(topo: Topology, d: Device): AdDomain | undefined {
  const w = d.win;
  if (!w) return undefined;
  if (w.isDC) return d.ad;
  if (!w.domain || w.pendingDomain) return undefined;
  return topo.devices.find((x) => x.ad && lc(x.ad.fqdn) === lc(w.domain!))?.ad;
}

const CMD_TOOLS = new Set(['net', 'net.exe', 'icacls', 'icacls.exe', 'whoami', 'gpupdate', 'gpresult', 'dsacls', 'netsh', 'notepad', 'notepad.exe', 'hostname', 'ipconfig', 'ping', 'nslookup', 'tracert', 'arp', 'route', 'curl', 'cmd', 'systeminfo']);
function splitArgs(s: string): string[] {
  return (s.match(/(?:[^\s"]+|"[^"]*")+/g) ?? []).map((x) => (/^".*"$/.test(x) ? x.slice(1, -1) : x));
}

function runTool(ps: Ps, name: string, args: string[], raw: string): string | undefined {
  const n = lc(name).replace(/\.exe$/, '');
  switch (n) {
    case 'net':
      return netCmd(ps, args);
    case 'icacls':
      return icacls(ps, args);
    case 'whoami':
      return whoami(ps, args);
    case 'gpupdate':
      return applyGp(ps, args.some((a) => /\/target:computer/i.test(a)) ? 'computer' : args.some((a) => /\/target:user/i.test(a)) ? 'user' : 'all');
    case 'gpresult':
      return gpresult(ps, args);
    case 'dsacls':
      return dsacls(ps, args);
    case 'hostname':
      return ps.win.hostname;
    case 'systeminfo':
      return `Host Name:                 ${ps.win.hostname}\nOS Name:                   Microsoft Windows ${ps.win.isDC ? 'Server 2022 Standard' : '11 Enterprise'} (simulated)\nDomain:                    ${ps.win.domain && !ps.win.pendingDomain ? ps.win.domain : 'WORKGROUP'}\nLogon Server:              ${ps.dom ? '\\\\' + (ps.cli.topo.devices.find((d) => d.ad === ps.dom)?.hostname ?? '') : '\\\\' + ps.win.hostname}`;
    case 'notepad': {
      const p = args[0];
      if (!p) return '(simulator: give a file name, e.g. notepad C:\\Temp\\notes.txt)';
      const full = resolvePath(ps, p);
      const node = ps.win.fs[winKey(full)];
      ps.cli.edit = { path: full, content: node?.c ?? '', kind: 'file', asRoot: false, user: ps.user };
      return `(opening ${full} in the editor window)`;
    }
    case 'netsh': {
      const adv = netshAdvfirewall(ps, args);
      if (adv !== undefined) return adv;
      return legacyWindows(ps.cli, raw);
    }
    case 'cmd':
      return '(simulator: this console accepts both PowerShell and common cmd.exe commands – no need to start cmd)';
    default:
      return legacyWindows(ps.cli, raw);
  }
}

setExternal((ps, name, args, raw) => {
  if (!CMD_TOOLS.has(lc(name))) return undefined;
  const out = runTool(ps, name, args, raw);
  return out === undefined ? undefined : out.split('\n');
});

export function runWindowsOS(cli: CliCtx, line: string): string {
  const w = winOf(cli.dev);
  const s = cli.session;
  s.user ??= w.logon ?? (w.isDC && cli.dev.ad ? `${cli.dev.ad.netbios}\\Administrator` : 'student');
  if (w.isDC && cli.dev.ad && !s.user.includes('\\')) s.user = `${cli.dev.ad.netbios}\\${s.user}`;
  s.cwd ??= `C:\\Users\\${s.user.replace(/^.*\\/, '')}`;
  if (!w.fs[winKey(s.cwd)]) s.cwd = 'C:\\';
  const ps: Ps = { cli, win: w, dom: domainFor(cli.topo, cli.dev), user: s.user, cwd: s.cwd, vars: { ...((s.env as Record<string, Val>) ?? {}) }, errors: [], steps: 0 };
  const t = line.trim();
  if (!t) return '';
  if (/^(help|\?)$/i.test(t)) return HELP;
  let text: string;
  try {
    const first = t.split(/\s+/)[0];
    if (CMD_TOOLS.has(lc(first)) && !/\|/.test(t)) text = runTool(ps, first, splitArgs(t).slice(1), t) ?? '';
    else text = formatOut(runNodes(ps, parse(t)));
  } catch (e) {
    if (e instanceof PsError) text = e.message.includes(' : ') || /^The term/.test(e.message) ? e.message : `${e.message}`;
    else throw e;
  }
  s.cwd = ps.cwd;
  s.user = cli.session.user ?? ps.user;
  const keep: Record<string, Val> = {};
  for (const [k, v] of Object.entries(ps.vars)) if (k !== '_' && k !== 'psitem') keep[k] = v;
  s.env = keep as Record<string, string>;
  return text;
}

export function winPrompt(cwd: string | undefined) {
  return `PS ${cwd ?? 'C:\\'}>`;
}

export function winSaveEdit(cli: CliCtx, e: EditRequest, content: string): { output: string; keepOpen: boolean } {
  const w = winOf(cli.dev);
  const ps: Ps = { cli, win: w, dom: domainFor(cli.topo, cli.dev), user: cli.session.user ?? e.user ?? 'student', cwd: 'C:\\', vars: {}, errors: [], steps: 0 };
  try {
    writeText(ps, e.path, content);
    return { output: `Saved ${e.path}`, keepOpen: false };
  } catch (x) {
    return { output: (x as Error).message, keepOpen: true };
  }
}

const HELP = `Simulated Windows console (PowerShell subset + common cmd.exe tools). Examples:
 accounts   Get-LocalUser  New-LocalUser  Add-LocalGroupMember  net user  net localgroup  net accounts  whoami /groups
 files      Get-ChildItem  Set-Location  Get-Content  New-Item  Remove-Item  icacls  Get-Acl  New-SmbShare  Grant-SmbShareAccess  notepad
 network    ipconfig  ping  nslookup  Resolve-DnsName  Test-NetConnection  New-NetIPAddress  Set-DnsClientServerAddress
 firewall   Get-NetFirewallProfile  Set-NetFirewallProfile  New-NetFirewallRule  Get-NetFirewallRule  netsh advfirewall
 logs       Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4625}   Get-EventLog
 security   Get-MpComputerStatus  Set-MpPreference  Add-MpPreference  Set-SmbServerConfiguration  Set-ItemProperty HKLM:\\…
 AD         Install-WindowsFeature  Install-ADDSForest  Get-ADUser  New-ADUser  New-ADGroup  Add-ADGroupMember  Get-ADGroupMember
            New-ADOrganizationalUnit  Move-ADObject  Search-ADAccount  Unlock-ADAccount  Set-ADAccountControl  dsacls  Add-Computer
 GPO        New-GPO  New-GPLink  Set-GPLink  Set-GPRegistryValue  Set-GPPermission  Set-GPInheritance  gpupdate /force  gpresult /r
 pipeline   | Where-Object { $_.Prop -eq 'x' }  | Select-Object A,B  | Sort-Object X -Descending  | Group-Object X  | Measure-Object
            | Format-Table / Format-List  | Export-Csv path   Import-Csv path | ForEach-Object { … }   $var = …   foreach / if
Get-Command lists every simulated cmdlet. This is a simulation, not a real Windows system (no UAC prompts: admin accounts run elevated).`;

export { type WinSys };
