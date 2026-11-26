// Simulated network vulnerability scanner (Greenbone/OpenVAS-style). It really probes the topology:
// only ports reachable from the scanner are tested; findings come from installed package versions,
// configuration files and TLS state on the targets. Unauthenticated checks rely on version banners and
// so produce false positives when a distribution backported a fix; credentialed checks read the
// package changelog and do not.
import type { Device, Topology } from '../../engine/types';
import { connectService } from '../../engine/network';
import { servedTls, verifyChain } from './pki';
import { sshdConfig } from './sys';

export interface Vuln { cve: string; pkg: string; name: string; cvss: number; vector: string; affected: (v: string) => boolean; fixedIn: string; kev: boolean; epss: number; local: boolean; port?: number }
const verCmp = (a: string, b: string) => {
  const pa = a.split(/[.\-p~+a-z]+/i).map(Number);
  const pb = b.split(/[.\-p~+a-z]+/i).map(Number);
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
    const d = (pa[i] || 0) - (pb[i] || 0);
    if (d) return d;
  }
  return 0;
};
const upstream = (v: string) => v.split('-')[0];
export const VULNDB: Vuln[] = [
  { cve: 'CVE-2021-41773', pkg: 'apache2', name: 'Apache HTTP Server 2.4.49 path traversal and RCE', cvss: 7.5, vector: 'AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N', affected: (v) => upstream(v) === '2.4.49', fixedIn: '2.4.58-1ubuntu8.4', kev: true, epss: 0.97, local: false, port: 80 },
  { cve: 'CVE-2021-42013', pkg: 'apache2', name: 'Apache HTTP Server 2.4.49/2.4.50 path traversal and RCE', cvss: 9.8, vector: 'AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H', affected: (v) => ['2.4.49', '2.4.50'].includes(upstream(v)), fixedIn: '2.4.58-1ubuntu8.4', kev: true, epss: 0.97, local: false, port: 80 },
  { cve: 'CVE-2011-2523', pkg: 'vsftpd', name: 'vsftpd 2.3.4 backdoor command execution', cvss: 9.8, vector: 'AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H', affected: (v) => upstream(v) === '2.3.4', fixedIn: '3.0.5-0ubuntu3', kev: false, epss: 0.92, local: false, port: 21 },
  { cve: 'CVE-2024-6387', pkg: 'openssh-server', name: 'OpenSSH signal handler race condition (regreSSHion)', cvss: 8.1, vector: 'AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H', affected: (v) => verCmp(upstream(v), '8.5') >= 0 && verCmp(upstream(v), '9.8') < 0, fixedIn: '1:8.9p1-3ubuntu0.10', kev: false, epss: 0.4, local: false, port: 22 },
  { cve: 'CVE-2021-44142', pkg: 'samba', name: 'Samba vfs_fruit out-of-bounds heap read/write', cvss: 9.9, vector: 'AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H', affected: (v) => verCmp(upstream(v), '4.13.17') < 0, fixedIn: '2:4.15.13+dfsg-0ubuntu1', kev: false, epss: 0.6, local: false, port: 445 },
  { cve: 'CVE-2021-23017', pkg: 'nginx', name: 'nginx resolver off-by-one heap write', cvss: 7.7, vector: 'AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H', affected: (v) => verCmp(upstream(v), '1.20.1') < 0, fixedIn: '1.18.0-6ubuntu14.4', kev: false, epss: 0.3, local: false, port: 80 },
  { cve: 'CVE-2021-4034', pkg: 'policykit-1', name: 'polkit pkexec local privilege escalation (PwnKit)', cvss: 7.8, vector: 'AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H', affected: (v) => verCmp(upstream(v), '0.105') <= 0 && !v.includes('ubuntu4.5'), fixedIn: '0.105-33ubuntu0.1', kev: true, epss: 0.85, local: true },
  { cve: 'CVE-2023-22809', pkg: 'sudo', name: 'sudoedit arbitrary file write via EDITOR', cvss: 7.8, vector: 'AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H', affected: (v) => verCmp(upstream(v), '1.9.12') < 0, fixedIn: '1.9.9-1ubuntu2.2', kev: false, epss: 0.05, local: true },
  { cve: 'CVE-2022-3602', pkg: 'openssl', name: 'OpenSSL X.509 email address buffer overflow', cvss: 7.5, vector: 'AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H', affected: (v) => verCmp(upstream(v), '3.0.0') >= 0 && verCmp(upstream(v), '3.0.7') < 0, fixedIn: '3.0.2-0ubuntu1.7', kev: false, epss: 0.1, local: true },
];
/** Is the installed version vulnerable after taking distro backports into account? */
export function reallyVulnerable(d: Device, v: Vuln): boolean {
  const s = d.sys;
  const ver = s?.pkgVer?.[v.pkg];
  if (!s || !ver || !s.installed.includes(v.pkg)) return false;
  if (s.pkgFixed?.[v.pkg]?.includes(v.cve)) return false;
  return v.affected(ver);
}

export interface Finding { host: string; ip: string; port: string; id: string; name: string; cvss: number; severity: string; solution: string; method: 'version banner' | 'package check' | 'config' | 'tls'; fp?: boolean }
const sev = (c: number) => (c >= 9 ? 'Critical' : c >= 7 ? 'High' : c >= 4 ? 'Medium' : c > 0 ? 'Low' : 'Log');
const PKG_PORT: Record<string, number> = { 'openssh-server': 22, apache2: 80, nginx: 80, vsftpd: 21, samba: 445 };

export function scanHost(topo: Topology, scannerId: string, target: Device, credentialed: boolean): { open: number[]; findings: Finding[] } {
  const ip = target.ifaces.find((i) => i.ip)?.ip ?? '';
  const clone = () => JSON.parse(JSON.stringify(topo)) as Topology;
  const open = (target.services ?? []).filter((sv) => sv.running && sv.proto === 'tcp' && connectService(clone(), scannerId, ip, 'tcp', sv.port).ok).map((sv) => sv.port);
  const f: Finding[] = [];
  const add = (x: Omit<Finding, 'host' | 'ip' | 'severity'>) => f.push({ host: target.hostname, ip, severity: sev(x.cvss), ...x });
  const s = target.sys;
  if (s) {
    for (const v of VULNDB) {
      const ver = s.pkgVer?.[v.pkg];
      if (!ver || !s.installed.includes(v.pkg)) continue;
      if (v.local || credentialed) {
        if (!credentialed) continue;
        if (reallyVulnerable(target, v)) add({ port: v.local ? 'general/tcp' : `${v.port}/tcp`, id: v.cve, name: v.name, cvss: v.cvss, solution: `Upgrade ${v.pkg} to ${v.fixedIn} or later (apt install --only-upgrade ${v.pkg})`, method: 'package check' });
      } else {
        const port = v.pkg === 'nginx' || v.pkg === 'apache2' ? open.find((p) => p === 80 || p === 443) : open.includes(PKG_PORT[v.pkg]) ? PKG_PORT[v.pkg] : undefined;
        if (port === undefined) continue;
        if (v.affected(ver)) add({ port: `${port}/tcp`, id: v.cve, name: v.name, cvss: v.cvss, solution: `Upgrade ${v.pkg} to ${v.fixedIn} or later`, method: 'version banner', fp: !reallyVulnerable(target, v) });
      }
    }
    if (open.includes(23)) add({ port: '23/tcp', id: 'CLEARTEXT-TELNET', name: 'Telnet unencrypted cleartext login', cvss: 4.8, solution: 'Disable telnet; use SSH', method: 'config' });
    if (open.includes(21) && /^\s*anonymous_enable\s*=\s*YES/im.test(s.fs['/etc/vsftpd.conf']?.c ?? '')) add({ port: '21/tcp', id: 'FTP-ANON', name: 'Anonymous FTP login allowed', cvss: 6.4, solution: 'Set anonymous_enable=NO in /etc/vsftpd.conf and restart vsftpd', method: 'config' });
    if (open.includes(22)) {
      const c = sshdConfig(s);
      if (c.permitrootlogin === 'yes' && c.passwordauthentication !== 'no') add({ port: '22/tcp', id: 'SSH-ROOT-PASSWORD', name: 'SSH allows root login with a password', cvss: 5.3, solution: 'PermitRootLogin no / PasswordAuthentication no', method: 'config' });
    }
    if (open.includes(161)) add({ port: '161/udp', id: 'SNMP-PUBLIC', name: 'SNMP default community "public"', cvss: 7.5, solution: 'Change the community string or use SNMPv3', method: 'config' });
    const tls = open.includes(443) ? servedTls(target, 443) : undefined;
    if (tls?.chain.length) {
      const leaf = tls.chain[0];
      if (s.clock > leaf.na) add({ port: '443/tcp', id: 'TLS-EXPIRED', name: 'SSL/TLS certificate expired', cvss: 5.0, solution: 'Renew the certificate', method: 'tls' });
      const v = verifyChain(leaf, tls.chain.slice(1), [], s.clock);
      if (v.code === 18) add({ port: '443/tcp', id: 'TLS-SELFSIGNED', name: 'SSL/TLS certificate is self-signed', cvss: 4.0, solution: 'Use a certificate from a trusted (internal) CA', method: 'tls' });
    }
    const app = s.fs['/opt/app/config.ini']?.c ?? '';
    if ((open.includes(8080) || open.includes(80)) && /admin_password\s*=\s*(admin|password|changeme)\s*$/im.test(app)) add({ port: `${open.includes(8080) ? 8080 : 80}/tcp`, id: 'DEFAULT-CREDS', name: 'Web application accepts default credentials (admin/admin)', cvss: 9.8, solution: 'Change the default administrator password', method: 'config' });
  }
  return { open, findings: f };
}
