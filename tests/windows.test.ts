import { describe, expect, it } from 'vitest';
import { createRng } from '../src/engine/rng';
import { connect, createDevice } from '../src/engine/network';
import type { Topology } from '../src/engine/types';
import { execute, newSession } from '../src/cli';
import { newWin } from '../src/os/windows/model';

function net(): Topology {
  const rng = createRng(4);
  const t: Topology = { devices: [createDevice('server', 'DC01', 0, 0, rng, 'dc', 'windows'), createDevice('pc', 'WS01', 0, 0, rng, 'ws', 'windows'), createDevice('switch', 'SW', 0, 0, rng, 'sw')], links: [] };
  connect(t, { dev: 'dc', iface: t.devices[0].ifaces[0].name }, { dev: 'sw', iface: 'FastEthernet0/1' });
  connect(t, { dev: 'ws', iface: t.devices[1].ifaces[0].name }, { dev: 'sw', iface: 'FastEthernet0/2' });
  Object.assign(t.devices[0].ifaces[0], { ip: '10.0.0.10', prefix: 24, adminUp: true });
  Object.assign(t.devices[1].ifaces[0], { ip: '10.0.0.50', prefix: 24, adminUp: true });
  t.devices[0].win = newWin('DC01', { users: [], managedFw: false });
  t.devices[0].win.users[0].enabled = true;
  t.devices[0].win.logon = 'Administrator';
  t.devices[1].win = newWin('WS01', { users: ['student'], admins: ['student'] });
  return t;
}
function sess(t0: Topology, dev: string) {
  let t = t0;
  let s = newSession(t, dev);
  return {
    out(line: string) {
      const r = execute(t, s, line);
      t = r.topo;
      s = r.session;
      return r.output;
    },
    get t() {
      return t;
    },
  };
}

describe('Windows / Active Directory', () => {
  it('local accounts, pipelines and formatting', () => {
    const x = sess(net(), 'ws');
    expect(x.out('whoami')).toBe('ws01\\student');
    expect(x.out("New-LocalUser -Name helpdesk -Password (ConvertTo-SecureString 'Sup3r-Secret!' -AsPlainText -Force)")).toMatch(/helpdesk\s+True/);
    x.out('Add-LocalGroupMember -Group "Remote Desktop Users" -Member helpdesk');
    expect(x.out('net localgroup "Remote Desktop Users"')).toMatch(/helpdesk/);
    expect(x.out('Get-LocalUser | Where-Object { $_.Enabled -eq $false } | Select-Object Name')).toMatch(/Administrator[\s\S]*Guest/);
    expect(x.out('(Get-LocalUser).Count')).toBe('4');
    expect(x.out('$u = Get-LocalUser -Name helpdesk; $u.Name.ToUpper()')).toBe('HELPDESK');
    expect(x.out('net accounts /minpwlen:12')).toMatch(/completed successfully/);
    expect(x.out("New-LocalUser -Name t2 -Password (ConvertTo-SecureString 'short' -AsPlainText -Force)")).toMatch(/password policy/);
    expect(x.out('Get-Foo')).toMatch(/is not recognized/);
  });
  it('NTFS and share permissions', () => {
    const x = sess(net(), 'ws');
    x.out('New-Item -Path C:\\Shares\\Finance -ItemType Directory -Force');
    x.out('New-LocalUser -Name ana -NoPassword');
    expect(x.out('icacls C:\\Shares\\Finance /inheritance:r /grant ana:(OI)(CI)(M) /grant Administrators:(OI)(CI)(F)')).toMatch(/Successfully processed 1/);
    expect(x.out('icacls C:\\Shares\\Finance')).toMatch(/WS01\\ana:\(OI\)\(CI\)\(M\)/);
    expect(x.out('icacls C:\\Shares\\Finance')).not.toMatch(/BUILTIN\\Users/);
    x.out('New-SmbShare -Name Finance -Path C:\\Shares\\Finance -ChangeAccess ana');
    expect(x.out('Get-SmbShareAccess -Name Finance')).toMatch(/ana\s+Allow\s+Change/);
  });
  it('promotes a DC, creates objects, joins a client and applies GPOs', () => {
    const t = net();
    const dc = sess(t, 'dc');
    expect(dc.out("Install-ADDSForest -DomainName corp.local -SafeModeAdministratorPassword (ConvertTo-SecureString 'Dsrm-Pass-123' -AsPlainText -Force)")).toMatch(/Domain Services role is not installed/);
    dc.out('Install-WindowsFeature AD-Domain-Services -IncludeManagementTools');
    expect(dc.out("Install-ADDSForest -DomainName corp.local -SafeModeAdministratorPassword (ConvertTo-SecureString 'Dsrm-Pass-123' -AsPlainText -Force)")).toMatch(/CORP\\Administrator/);
    expect(dc.out('whoami')).toBe('corp\\administrator');
    dc.out('New-ADOrganizationalUnit -Name Workstations -Path "DC=corp,DC=local"');
    dc.out('New-ADOrganizationalUnit -Name Staff -Path "DC=corp,DC=local"');
    dc.out("New-ADUser -Name 'Amira Khan' -SamAccountName amira -Path 'OU=Staff,DC=corp,DC=local' -AccountPassword (ConvertTo-SecureString 'Welcome-2026!' -AsPlainText -Force) -Enabled $true");
    expect(dc.out("Get-ADUser -Filter \"Name -like 'Amira*'\" | Select-Object SamAccountName")).toMatch(/amira/);
    dc.out('New-ADGroup -Name Finance -GroupScope Global -Path "OU=Staff,DC=corp,DC=local"');
    dc.out('Add-ADGroupMember -Identity Finance -Members amira');
    expect(dc.out('Get-ADGroupMember Finance | Select-Object name')).toMatch(/Amira Khan/);
    dc.out('New-GPO -Name "WS Hardening"');
    dc.out('Set-GPRegistryValue -Name "WS Hardening" -Key "HKLM\\Software\\Policies\\Microsoft\\Windows NT\\DNSClient" -ValueName EnableMulticast -Type DWord -Value 0');
    dc.out('New-GPLink -Name "WS Hardening" -Target "OU=Workstations,DC=corp,DC=local"');
    const ws = sess(dc.t, 'ws');
    expect(ws.out('Add-Computer -DomainName corp.local -Credential CORP\\Administrator')).toMatch(/could not be contacted/);
    ws.out('Set-DnsClientServerAddress -InterfaceAlias Ethernet0 -ServerAddresses 10.0.0.10');
    expect(ws.out('Resolve-DnsName _ldap._tcp.dc._msdcs.corp.local -Type SRV')).toMatch(/DC01\.corp\.local/);
    ws.out('Add-Computer -DomainName corp.local -Credential CORP\\Administrator -OUPath "OU=Workstations,DC=corp,DC=local" -Restart');
    expect(ws.out('gpresult /r /scope computer')).toMatch(/WS Hardening/);
    expect(ws.t.devices.find((d) => d.id === 'ws')!.win!.gp!.settings.llmnr).toBe('0');
    // filtering
    const dc2 = sess(ws.t, 'dc');
    dc2.out('Set-GPPermission -Name "WS Hardening" -TargetName "Authenticated Users" -TargetType Group -PermissionLevel None');
    const ws2 = sess(dc2.t, 'ws');
    ws2.out('gpupdate /force');
    expect(ws2.out('gpresult /r /scope computer')).toMatch(/Denied \(Security\)/);
  });
  it('firewall rules affect real traffic; event log queries', () => {
    const t = net();
    const ws = t.devices.find((d) => d.id === 'ws')!;
    ws.services = [{ name: 'rdp', proto: 'tcp', port: 3389, running: true }];
    ws.win!.fw.managed = true;
    const x = sess(t, 'dc');
    expect(x.out('Test-NetConnection 10.0.0.50 -Port 3389')).toMatch(/TcpTestSucceeded\s*:\s*False/);
    const w = sess(x.t, 'ws');
    w.out('New-NetFirewallRule -DisplayName "RDP admins" -Direction Inbound -Protocol TCP -LocalPort 3389 -RemoteAddress 10.0.0.0/24 -Action Allow');
    expect(sess(w.t, 'dc').out('Test-NetConnection 10.0.0.50 -Port 3389')).toMatch(/TcpTestSucceeded\s*:\s*True/);
    w.out("New-LocalUser -Name bob -NoPassword");
    expect(w.out("Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4720} | Select-Object Id,TargetUserName")).toMatch(/4720\s+bob/);
    w.out('Get-WinEvent -LogName Security | Export-Csv C:\\Temp\\ev.csv');
    expect(w.out('(Import-Csv C:\\Temp\\ev.csv).Count')).toBe('1');
    expect(w.out('ipconfig')).toMatch(/10\.0\.0\.50/);
    expect(w.out('foreach ($n in 1,2,3) { "n=$n" }')).toBe('n=1\nn=2\nn=3');
  });
});
