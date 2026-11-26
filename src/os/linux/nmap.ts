// Simulated nmap. Probes really travel through the simulated network (routing, ACLs, iptables, ufw,
// Windows Firewall), so port states reflect the topology: open (service answered), closed (host sent
// RST), filtered (no answer). Every run is recorded in the scanner's journal (unit "nmap") as an
// engagement log that labs use to check scope compliance.
import type { Device, Topology } from '../../engine/types';
import { connectService, ping } from '../../engine/network';
import { inSubnet } from '../../engine/ip';
import { log, sshdConfig } from './sys';
import { parseConf, webRunning } from './webapp';
import { writeFile, fail, ok, type Out, type Sh } from './shell';

export const TOP_PORTS = [21, 22, 23, 25, 53, 80, 102, 110, 111, 135, 139, 143, 161, 389, 443, 445, 502, 636, 993, 995, 1433, 1883, 3306, 3389, 5432, 5900, 5985, 8000, 8080, 8443, 20000, 44818];
const SVC_NAME: Record<number, string> = { 21: 'ftp', 22: 'ssh', 23: 'telnet', 25: 'smtp', 53: 'domain', 80: 'http', 102: 'iso-tsap', 110: 'pop3', 111: 'rpcbind', 135: 'msrpc', 139: 'netbios-ssn', 143: 'imap', 161: 'snmp', 389: 'ldap', 443: 'https', 445: 'microsoft-ds', 502: 'mbap', 631: 'ipp', 636: 'ldapssl', 993: 'imaps', 995: 'pop3s', 1433: 'ms-sql-s', 1883: 'mqtt', 3306: 'mysql', 3389: 'ms-wbt-server', 5353: 'mdns', 5432: 'postgresql', 5900: 'vnc', 5985: 'wsman', 8000: 'http-alt', 8080: 'http-proxy', 8443: 'https-alt', 20000: 'dnp', 44818: 'EtherNetIP-2' };
const ipNum = (ip: string) => ip.split('.').reduce((n, o) => n * 256 + Number(o), 0);
const numIp = (n: number) => [24, 16, 8, 0].map((s) => (n >>> s) & 255).join('.');

export function expandTargets(spec: string): string[] | null {
  if (/^\d+\.\d+\.\d+\.\d+\/\d+$/.test(spec)) {
    const [ip, p] = spec.split('/');
    const pre = Number(p);
    if (pre < 16) return null;
    const base = ipNum(ip) & (pre === 0 ? 0 : (~0 << (32 - pre)) >>> 0);
    const size = 2 ** (32 - pre);
    return Array.from({ length: size }, (_, i) => numIp((base + i) >>> 0)).filter((_, i) => pre >= 31 || (i !== 0 && i !== size - 1));
  }
  const r = spec.match(/^(\d+\.\d+\.\d+\.)(\d+)-(\d+)$/);
  if (r) return Array.from({ length: Number(r[3]) - Number(r[2]) + 1 }, (_, i) => `${r[1]}${Number(r[2]) + i}`);
  if (/^\d+\.\d+\.\d+\.\d+$/.test(spec)) return [spec];
  return [];
}
function parsePorts(spec: string): number[] | null {
  if (spec === '-') return Array.from({ length: 65535 }, (_, i) => i + 1);
  const out: number[] = [];
  for (const part of spec.replace(/^[TU]:/, '').split(',')) {
    const m = part.match(/^(\d+)(?:-(\d+))?$/);
    if (!m) return null;
    for (let p = Number(m[1]); p <= Number(m[2] ?? m[1]); p++) out.push(p);
  }
  return out;
}
const devByIp = (t: Topology, ip: string) => t.devices.find((d) => d.ifaces.some((i) => i.ip === ip));
const pv = (d: Device, p: string) => d.sys?.pkgVer?.[p]?.replace(/^\d+:/, '');

/** Product/version string as nmap -sV would print it. */
export function versionString(d: Device, port: number, name: string): string {
  if (d.ics && port === 502) return `Modbus TCP (${d.ics.vendor} ${d.ics.model})`;
  if (d.ics && port === 20000) return 'DNP3';
  if (d.ics && port === 4840) return 'OPC UA binary';
  if (d.ics && port === 502) return `Modbus TCP (${d.ics.vendor} ${d.ics.model})`;
  if (d.ics && port === 20000) return 'DNP3';
  if (d.ics && port === 4840) return 'OPC UA binary';
  if (d.kind === 'router' || d.kind === 'switch') return port === 22 ? 'Cisco SSH 1.25 (protocol 2.0)' : port === 23 ? 'Cisco router telnetd' : port === 80 ? 'Cisco IOS http config' : '';
  if (d.os === 'windows') return ({ 3389: 'Microsoft Terminal Services', 445: 'Microsoft Windows Server 2008 R2 - 2012 microsoft-ds', 135: 'Microsoft Windows RPC', 139: 'Microsoft Windows netbios-ssn', 80: 'Microsoft IIS httpd 10.0', 5985: 'Microsoft HTTPAPI httpd 2.0 (SSDP/UPnP)', 53: 'Simple DNS Plus', 389: 'Microsoft Windows Active Directory LDAP' } as Record<number, string>)[port] ?? '';
  const n = name.toLowerCase();
  if (port === 22 || n === 'ssh') {
    const v = pv(d, 'openssh-server') ?? '9.6p1-3ubuntu13';
    return `OpenSSH ${v.split('-')[0]} Ubuntu ${v.split('-').slice(1).join('-')} (Ubuntu Linux; protocol 2.0)`;
  }
  if (n.startsWith('apache')) return `Apache httpd ${(pv(d, 'apache2') ?? '2.4.58').split('-')[0]} ((Ubuntu))`;
  if (n.startsWith('nginx')) return `nginx ${(pv(d, 'nginx') ?? '1.24.0').split('-')[0]} (Ubuntu)`;
  if (n === 'vsftpd') return `vsftpd ${(pv(d, 'vsftpd') ?? '3.0.5').split('-')[0]}`;
  if (n === 'inetd' || port === 23) return 'Linux telnetd';
  if (n === 'smbd' || port === 445) return `Samba smbd ${(pv(d, 'samba') ?? '4.19.5').split(/[-+]/)[0]}`;
  if (n.startsWith('mysql') || port === 3306) return `MySQL ${(pv(d, 'mysql-server') ?? '8.0.36').split('-')[0]}-0ubuntu0.22.04.1`;
  if (n === 'webapp') {
    const c = parseConf(d.sys?.webLive);
    return c.server_tokens ? `Werkzeug httpd 2.0.1 (Python 3.8.10)` : 'ShopLab httpd';
  }
  if (n === 'rest-server') return 'Golang net/http server';
  if (n === 'snmpd') return 'net-snmp; net-snmp SNMPv3 server';
  if (n === 'bind9' || port === 53) return 'ISC BIND 9.18.18-0ubuntu0.22.04.2 (Ubuntu Linux)';
  if (port === 502) return d.ics ? `Modbus TCP (${d.ics.vendor} ${d.ics.model})` : 'Modbus TCP';
  if (n === 'cups' || port === 631) return 'CUPS 2.4';
  if (n === 'mosquitto' || port === 1883) return 'Mosquitto version 2.0.18';
  return '';
}

/** NSE-style default scripts (-sC) based on the target's real configuration. */
function scripts(d: Device, port: number, name: string): string[] {
  const s = d.sys;
  const out: string[] = [];
  if (port === 502 && d.ics) out.push('| modbus-discover: ', `|   sid 0x${d.ics.unitId.toString(16)}: `, `|     Slave ID data: ${d.ics.vendor} ${d.ics.model}`, `|_    Device identification: ${d.ics.vendor} ${d.ics.model} ${d.ics.firmware}`);
  if (!s) return out;
  if (port === 21 && /^\s*anonymous_enable\s*=\s*YES/im.test(s.fs['/etc/vsftpd.conf']?.c ?? '')) out.push('| ftp-anon: Anonymous FTP login allowed (FTP code 230)', '|_drwxr-xr-x    2 0        0            4096 Nov 01 08:00 pub');
  if (port === 22) {
    const c = sshdConfig(s);
    const m = ['publickey', ...(c.passwordauthentication !== 'no' ? ['password'] : []), ...(c.kbdinteractiveauthentication === 'yes' ? ['keyboard-interactive'] : [])];
    out.push('| ssh-auth-methods: ', '|   Supported authentication methods: ', ...m.map((x, i) => `${i === m.length - 1 ? '|_' : '|'}     ${x}`));
  }
  if (port === 23) out.push('|_telnet-encryption: Telnet server does not support encryption (credentials are sent in cleartext)');
  if ((port === 80 || port === 8080) && name === 'webapp' && webRunning(s)) {
    const c = parseConf(s.webLive);
    out.push('|_http-title: ShopLab');
    out.push(`|_http-server-header: ${c.server_tokens ? `ShopLab/${c.version} Werkzeug/2.0.1 Python/3.8.10` : 'ShopLab'}`);
    out.push('| http-robots.txt: 2 disallowed entries ', '|_/admin /backup/');
    try {
      const data = JSON.parse(s.fs['/opt/webapp/data.json']?.c ?? '{}');
      const weak = (data.users ?? []).find((u: { username: string; password: string }) => ['admin', 'password', 'changeme', '123456'].includes(u.password) && u.username === 'admin');
      if (weak) out.push('| http-default-accounts: ', '|   [ShopLab admin] at /login', `|_    admin:${weak.password}`);
    } catch {
      /* ignore */
    }
  } else if ((port === 80 || port === 443 || port === 8080) && s.fs['/var/www/html/index.html']) {
    const title = (s.fs['/var/www/html/index.html'].c ?? '').match(/<title>([^<]*)<\/title>|<h1>([^<]*)<\/h1>/i);
    out.push(`|_http-title: ${title?.[1] ?? title?.[2] ?? 'Site does not have a title (text/html).'}`);
  }
  if (port === 445 && /guest ok\s*=\s*yes/i.test(s.fs['/etc/samba/smb.conf']?.c ?? '')) out.push('| smb-enum-shares: ', '|   \\\\public: ', '|_    Anonymous access: READ/WRITE');
  return out;
}

const pad = (s: string, n: number) => s.padEnd(n);
export function nmap(sh: Sh, argv: string[]): Out {
  const a = [...argv];
  const has = (...k: string[]) => k.some((x) => a.includes(x));
  const val = (...k: string[]) => {
    for (const x of k) {
      const i = a.indexOf(x);
      if (i >= 0) return a[i + 1];
      const j = a.find((y) => y.startsWith(x + '='));
      if (j) return j.split('=')[1];
    }
    return undefined;
  };
  const tm = a.find((x) => /^-T[0-5]$/.test(x)) ?? '-T3';
  const pingOnly = has('-sn', '-sP');
  const udp = has('-sU');
  const sv = has('-sV', '-A');
  const sc = has('-sC', '-A') || a.some((x) => x.startsWith('--script'));
  const osd = has('-O', '-A');
  const pn = has('-Pn');
  if (has('-sS') && !(sh.user === 'root')) return fail('You requested a scan type which requires root privileges.\nQUITTING!');
  const argWith = new Set(['-p', '-oN', '-oG', '-oX', '-oA', '--top-ports', '--exclude', '-iL', '--script', '--max-rate', '--script-args']);
  const targetsRaw: string[] = [];
  for (let i = 0; i < a.length; i++) {
    if (argWith.has(a[i])) {
      i++;
      continue;
    }
    if (a[i].startsWith('-')) continue;
    targetsRaw.push(a[i]);
  }
  const il = val('-iL');
  if (il) {
    const n = sh.sys.fs[il.startsWith('/') ? il : `${sh.cwd}/${il}`.replace(/\/+/g, '/')];
    if (!n) return fail(`Failed to open input file ${il} for reading\nQUITTING!`);
    targetsRaw.push(...(n.c ?? '').split(/\s+/).filter((x) => x && !x.startsWith('#')));
  }
  if (!targetsRaw.length) return fail('Nmap 7.94SVN ( https://nmap.org ) – simulated\nUsage: nmap [Scan Type(s)] [Options] {target specification}\nWARNING: No targets were specified, so 0 hosts scanned.');
  const topo = sh.cli.topo;
  const exclude = new Set((val('--exclude') ?? '').split(',').filter(Boolean).flatMap((x) => expandTargets(x) ?? []));
  const targets: { ip: string; name?: string }[] = [];
  for (const t of targetsRaw) {
    const ex = expandTargets(t);
    if (ex === null) return fail(`Illegal netmask in "${t}" (simulator: use /16 or longer).\nQUITTING!`);
    if (ex.length) ex.forEach((ip) => targets.push({ ip }));
    else {
      const d = topo.devices.find((x) => x.hostname.toLowerCase() === t.toLowerCase()) ?? topo.devices.find((x) => x.dnsRecords?.some(() => false));
      const dns = topo.devices.flatMap((x) => x.dnsRecords ?? []).find((r) => r.name.toLowerCase() === t.toLowerCase());
      const hostsLine = (sh.sys.fs['/etc/hosts']?.c ?? '').split('\n').map((l) => l.trim().split(/\s+/)).find((p) => p.slice(1).some((n) => n.toLowerCase() === t.toLowerCase()));
      const ip = hostsLine?.[0] ?? dns?.ip ?? d?.ifaces.find((i) => i.ip)?.ip;
      if (!ip) {
        return fail(`Failed to resolve "${t}".\nWARNING: No targets were specified, so 0 hosts scanned.`);
      }
      targets.push({ ip, name: t });
    }
  }
  const list = targets.filter((x) => !exclude.has(x.ip));
  const me = sh.cli.dev;
  const myIps = me.ifaces.filter((i) => i.ip).map((i) => ({ ip: i.ip!, prefix: i.prefix ?? 24 }));
  let ports: number[];
  if (val('-p')) {
    const p = parsePorts(val('-p')!);
    if (!p) return fail(`Error #487: Your port specifications are illegal.  Example of proper form: "-100,200-1024,T:3000-4000,U:60000-"\nQUITTING!`);
    ports = p;
  } else if (has('-F')) ports = TOP_PORTS.slice(0, 20);
  else ports = TOP_PORTS;
  if (udp && !val('-p')) ports = [53, 67, 123, 161, 500, 623, 1900, 5353, 47808];
  const proto: 'tcp' | 'udp' = udp ? 'udp' : 'tcp';
  log(sh.sys, 'nmap', `engagement-log user=${sh.user} options="${a.filter((x) => x.startsWith('-')).join(' ')}" timing=${tm} targets=${list.map((x) => x.ip).join(',')}`, 6);
  const out: string[] = [`Starting Nmap 7.94SVN ( https://nmap.org ) at 2026-11-02 08:${String(Math.floor(sh.sys.clock / 60000) % 60).padStart(2, '0')} UTC (simulated)`];
  let up = 0;
  const grep: string[] = [];
  const seen = new Set<string>();
  for (const tg of list) {
    if (seen.has(tg.ip)) continue;
    seen.add(tg.ip);
    const dev = devByIp(topo, tg.ip);
    const local = myIps.some((m) => inSubnet(tg.ip, m.ip, m.prefix));
    if (myIps.some((m) => m.ip === tg.ip)) {
      // scanning yourself
    }
    let alive = false;
    let why = '';
    if (pn) alive = !!dev;
    else if (dev) {
      if (local) {
        alive = ping(topo, me.id, tg.ip, { learnArp: false }).ok || dev.ifaces.some((i) => i.ip === tg.ip && i.adminUp !== false);
        why = 'arp-response';
      } else {
        alive = ping(topo, me.id, tg.ip, { learnArp: false }).ok;
        why = 'echo-reply';
        if (!alive)
          for (const p of [443, 80]) {
            const r = connectService(topo, me.id, tg.ip, 'tcp', p, { learnArp: false });
            if (r.ok || r.refused) {
              alive = true;
              why = r.ok ? 'syn-ack' : 'reset';
              break;
            }
          }
      }
    }
    if (!alive) continue;
    up++;
    const label = tg.name ? `${tg.name} (${tg.ip})` : dev?.dnsRecords?.length ? tg.ip : tg.ip;
    out.push(`Nmap scan report for ${label}`);
    out.push(`Host is up (0.00${local ? '031' : '19'}s latency).`);
    if (pingOnly) {
      if (local && dev) out.push(`MAC Address: ${dev.ifaces.find((i) => i.ip === tg.ip)?.mac.toUpperCase()} (${vendorOf(dev)})`);
      grep.push(`Host: ${tg.ip} ()\tStatus: Up`);
      continue;
    }
    const states: { port: number; state: string; svc: string; ver: string; name: string }[] = [];
    let closed = 0;
    let filtered = 0;
    for (const p of ports) {
      const r = connectService(topo, me.id, tg.ip, proto, p, { learnArp: false });
      const svcObj = dev?.services?.find((x) => x.port === p && x.proto === proto && x.running);
      if (r.ok) states.push({ port: p, state: 'open', svc: SVC_NAME[p] ?? 'unknown', ver: sv && dev ? versionString(dev, p, svcObj?.name ?? '') : '', name: svcObj?.name ?? '' });
      else if (r.refused) {
        if (proto === 'udp') states.push({ port: p, state: 'closed', svc: SVC_NAME[p] ?? 'unknown', ver: '', name: '' });
        else closed++;
      } else if (proto === 'udp' && r.reply?.ok !== false && r.forward.ok) states.push({ port: p, state: 'open|filtered', svc: SVC_NAME[p] ?? 'unknown', ver: '', name: '' });
      else filtered++;
    }
    const shown = states.filter((x) => proto === 'udp' || x.state === 'open');
    const explicitSmall = ports.length <= 10 && !!val('-p');
    if (explicitSmall) {
      // every requested port is listed with its state below
    } else if (filtered && filtered >= closed && ports.length > 1) {
      if (closed) out.push(`Not shown: ${filtered} filtered ${proto} ports (no-response), ${closed} closed ${proto} ports (reset)`);
      else out.push(`Not shown: ${filtered} filtered ${proto} ports (no-response)`);
    } else if (closed && ports.length > 1) out.push(`Not shown: ${closed} closed ${proto} ports (reset)${filtered ? `, ${filtered} filtered ${proto} ports (no-response)` : ''}`);
    const explicit = explicitSmall;
    const rows = explicit
      ? ports.map((p) => {
          const st = states.find((x) => x.port === p);
          if (st) return st;
          const r = connectService(topo, me.id, tg.ip, proto, p, { learnArp: false });
          return { port: p, state: r.refused ? 'closed' : 'filtered', svc: SVC_NAME[p] ?? 'unknown', ver: '', name: '' };
        })
      : shown;
    if (!rows.length && !explicit) out.push(`All ${ports.length} scanned ports on ${label} are in ignored states.`);
    else {
      out.push(`PORT      STATE    SERVICE${sv ? '         VERSION' : ''}`);
      for (const r of rows) {
        out.push(`${pad(`${r.port}/${proto}`, 9)} ${pad(r.state, 8)} ${sv ? pad(r.svc, 15) + ' ' + r.ver : r.svc}`.trimEnd());
        if (sc && r.state === 'open' && dev) out.push(...scripts(dev, r.port, r.name));
      }
    }
    grep.push(`Host: ${tg.ip} ()\tPorts: ${rows.map((r) => `${r.port}/${r.state}/${proto}//${r.svc}//${r.ver}/`).join(', ')}`);
    if (local && dev) out.push(`MAC Address: ${dev.ifaces.find((i) => i.ip === tg.ip)?.mac.toUpperCase()} (${vendorOf(dev)})`);
    if (osd && dev) out.push(`OS details: ${dev.os === 'windows' ? 'Microsoft Windows Server 2019 - 2022' : dev.kind === 'router' ? 'Cisco IOS 15.X' : 'Linux 5.0 - 6.2'}`);
    out.push('');
  }
  const uniq = seen.size;
  out.push(`Nmap done: ${uniq} IP address${uniq === 1 ? '' : 'es'} (${up} host${up === 1 ? '' : 's'} up) scanned in ${(uniq * (pingOnly ? 0.02 : 0.9) + 1.2).toFixed(2)} seconds`);
  const text = out.join('\n') + '\n';
  const errs: string[] = [];
  const oN = val('-oN') ?? (val('-oA') ? `${val('-oA')}.nmap` : undefined);
  const oG = val('-oG') ?? (val('-oA') ? `${val('-oA')}.gnmap` : undefined);
  if (oN) {
    const e = writeFile(sh, oN, `# Nmap 7.94SVN scan initiated as: nmap ${a.join(' ')}\n${text}`);
    if (e) errs.push(e);
  }
  if (oG) {
    const e = writeFile(sh, oG, `# Nmap 7.94SVN scan initiated as: nmap ${a.join(' ')}\n${grep.join('\n')}\n# Nmap done\n`);
    if (e) errs.push(e);
  }
  sh.cli.changed = true;
  return errs.length ? { out: text, err: errs.join('\n') + '\n', code: 1 } : ok(text);
}
function vendorOf(d: Device): string {
  if (/^(pi|rpi|raspberry)/i.test(d.hostname) || d.hostname.includes('PI')) return 'Raspberry Pi Trading';
  if (d.ics) return d.ics.vendor;
  if (d.kind === 'router' || d.kind === 'switch') return 'Cisco Systems';
  if (d.os === 'windows') return 'Dell';
  if (/PRN|PRINT/i.test(d.hostname)) return 'HP';
  if (/CAM/i.test(d.hostname)) return 'Hikvision Digital Technology';
  return 'VMware';
}
