import { tlsHandshake } from '../os/linux/pki';
// Phase 2 host commands: DHCP clients, DNS tools, curl/nc, services (systemctl/ss), ufw and tcpdump.
import { isValidIp, parseCidr, prefixToMask } from '../engine/ip';
import { connectService, getIface, lookupRoute, operUp } from '../engine/network';
import { ifaceCounters } from '../engine/linkq';
import { apipa, dhcpRelease, dhcpRequest, dnsLookup } from '../engine/services';
import type { Device, Frame, Service } from '../engine/types';
import type { CliCtx } from './types';
import { curl6, linuxDhclient6, looksV6, nc6, windowsRelease6, windowsRenew6 } from './host6';

export const KNOWN_SERVICES: Record<string, Omit<Service, 'running'>> = {
  nginx: { name: 'nginx', proto: 'tcp', port: 80 },
  apache2: { name: 'apache2', proto: 'tcp', port: 80 },
  ssh: { name: 'ssh', proto: 'tcp', port: 22 },
  sshd: { name: 'ssh', proto: 'tcp', port: 22 },
  bind9: { name: 'bind9', proto: 'udp', port: 53 },
  named: { name: 'bind9', proto: 'udp', port: 53 },
};

/** Resolve a name to an IP for ping/curl etc. Returns ip or an error string. */
export function resolveName(ctx: CliCtx, target: string): { ip: string } | { err: string } {
  if (isValidIp(target)) return { ip: target };
  const hosts = ctx.dev.sys?.fs['/etc/hosts']?.c;
  if (hosts) {
    for (const line of hosts.split('\n')) {
      const p = line.replace(/#.*$/, '').trim().split(/\s+/);
      if (p.length > 1 && isValidIp(p[0]) && p.slice(1).some((n) => n.toLowerCase() === target.toLowerCase())) return { ip: p[0] };
    }
  }
  const r = dnsLookup(ctx.topo, ctx.dev.id, target);
  if (r.ok) return { ip: r.ip! };
  return { err: r.reason ?? 'resolution failed' };
}

export function applyLease(ctx: CliCtx, ifn: string) {
  const { dev, topo } = ctx;
  const i = getIface(dev, ifn)!;
  const r = dhcpRequest(topo, dev.id, ifn);
  ctx.changed = true;
  if (!r.ok) return r;
  i.ip = r.ip;
  i.prefix = r.prefix;
  i.dhcp = true;
  if (r.gateway) dev.gateway = r.gateway;
  else delete dev.gateway;
  if (r.dns) dev.dns = r.dns;
  return r;
}

function parseUrl(u: string): { host: string; port: number; path: string } | null {
  const m = u.match(/^(?:(https?):\/\/)?([^/:]+)(?::(\d+))?(\/.*)?$/);
  if (!m) return null;
  return { host: m[2], port: m[3] ? Number(m[3]) : m[1] === 'https' ? 443 : 80, path: m[4] ?? '/' };
}

function httpGet(ctx: CliCtx, url: string, windows: boolean, flags: { insecure?: boolean; caFile?: string } = {}): string {
  const u = parseUrl(url);
  if (!u) return `curl: (3) URL using bad/illegal format or missing URL`;
  const res = resolveName(ctx, u.host);
  if ('err' in res) return `curl: (6) Could not resolve host: ${u.host}`;
  const c = connectService(ctx.topo, ctx.dev.id, res.ip, 'tcp', u.port);
  ctx.event = { kind: 'connect', dst: res.ip, ok: c.ok, reason: c.reason, forward: c.forward, reply: c.reply };
  if (c.ok) {
    const svc = c.server!.services?.find((s) => s.port === u.port);
    const https = /^https:/i.test(url) || u.port === 443;
    if (https) {
      const hs = tlsHandshake(ctx.topo, ctx.dev, c.server!, u.host, u.port, flags);
      if (!hs.ok) return hs.curlErr ?? 'curl: (35) TLS handshake failed';
    }
    if (svc?.name === 'ssh') return 'SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13\ncurl: (1) Received HTTP/0.9 when not allowed';
    const page = c.server!.sys?.fs[u.path === '/' ? '/var/www/html/index.html' : `/var/www/html${u.path}`]?.c;
    if (page !== undefined) return page.replace(/\n$/, '');
    return `<!DOCTYPE html>\n<html><head><title>${c.server!.hostname}</title></head>\n<body><h1>${c.server!.hostname}</h1><p>Served by ${svc?.name ?? 'web server'} (simulated)</p></body></html>`;
  }
  if (c.refused) return `curl: (7) Failed to connect to ${u.host} port ${u.port}${windows ? '' : ' after 0 ms'}: Connection refused`;
  if (/no route|default gateway|no IP address|not up/i.test(c.reason ?? '') && c.forward.lastDeviceId === ctx.dev.id) return `curl: (7) Failed to connect to ${u.host} port ${u.port}: No route to host`;
  return `curl: (28) Failed to connect to ${u.host} port ${u.port} after 10002 ms: Connection timed out`;
}

function fmtFrame(f: Frame) {
  const t = new Date(Math.floor(f.t / 1000)).toISOString().slice(11, 23);
  if (f.kind !== 'ip') return `${t} ${f.iface} ${f.dir === 'in' ? 'In ' : 'Out'} ${f.srcMac} > ${f.dstMac}, ${f.info}`;
  return `${t} ${f.iface} ${f.dir === 'in' ? 'In ' : 'Out'} ${f.srcMac} > ${f.dstMac}, IP (ttl ${f.ttl}) ${f.srcIp}${f.sport ? '.' + f.sport : ''} > ${f.dstIp}${f.dport ? '.' + f.dport : ''}: ${f.info}`;
}

/** tcpdump filter: arp | icmp | tcp | udp | host X | port N | combinations with "and". */
export function frameFilter(expr: string[]): ((f: Frame) => boolean) | string {
  const tests: ((f: Frame) => boolean)[] = [];
  for (let i = 0; i < expr.length; i++) {
    const t = expr[i];
    if (t === 'and' || t === '&&') continue;
    if (t === 'arp') tests.push((f) => f.kind !== 'ip');
    else if (t === 'icmp' || t === 'tcp' || t === 'udp') tests.push((f) => f.kind === 'ip' && f.proto === t);
    else if (t === 'host' && expr[i + 1]) {
      const h = expr[++i];
      tests.push((f) => f.srcIp === h || f.dstIp === h);
    } else if (t === 'port' && expr[i + 1]) {
      const p = Number(expr[++i]);
      tests.push((f) => f.sport === p || f.dport === p);
    } else return `tcpdump: syntax error in filter expression near "${t}" (supported: arp, icmp, tcp, udp, host X, port N, and)`;
  }
  return (f) => tests.every((x) => x(f));
}

export function tcpdump(dev: Device, args: string[], ifPrefix = ''): string {
  let iface: string | undefined;
  let count: number | undefined;
  const rest: string[] = [];
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a === '-i') iface = args[++i];
    else if (a === '-c') count = Number(args[++i]);
    else if (a === '-n' || a === '-nn' || a === '-e' || a === '-v') continue;
    else rest.push(a);
  }
  if (iface && iface !== 'any' && !dev.ifaces.some((x) => x.name === iface)) return `tcpdump: ${iface}: No such device exists`;
  const filt = frameFilter(rest);
  if (typeof filt === 'string') return filt;
  let frames = (dev.capture ?? []).filter((f) => (!iface || iface === 'any' || f.iface === iface || f.iface.startsWith(iface + '.')) && filt(f));
  if (count) frames = frames.slice(-count);
  return [`${ifPrefix}tcpdump: listening on ${iface ?? dev.ifaces[0].name}, link-type EN10MB (Ethernet)`, '(simulator: showing frames captured on this device so far – generate traffic, then run tcpdump again)', ...frames.map(fmtFrame), '', `${frames.length} packets captured`].join('\n');
}

export function linuxExtra(ctx: CliCtx, cmd: string, args: string[], sudo: boolean): string | undefined {
  const { dev } = ctx;
  const needRoot = (what: string) => `${what}: Permission denied (are you root? try sudo)`;
  switch (cmd) {
    case 'dhclient': {
      if (!sudo) return needRoot('dhclient');
      if (args.includes('-6')) return linuxDhclient6(ctx, args.filter((a) => a !== '-6'));
      const release = args.includes('-r');
      const ifn = args.filter((a) => !a.startsWith('-'))[0] ?? dev.ifaces[0].name;
      const i = getIface(dev, ifn);
      if (!i) return `Cannot find device "${ifn}"`;
      if (release) {
        dhcpRelease(ctx.topo, dev.id, ifn);
        delete i.ip;
        delete i.prefix;
        i.dhcp = false;
        delete dev.gateway;
        ctx.changed = true;
        return '';
      }
      const r = applyLease(ctx, ifn);
      if (!r.ok) return `DHCPDISCOVER on ${ifn} to 255.255.255.255 port 67 interval 3\nDHCPDISCOVER on ${ifn} to 255.255.255.255 port 67 interval 8\nNo DHCPOFFERS received.\n(simulator: ${r.reason})`;
      return `DHCPDISCOVER on ${ifn} to 255.255.255.255 port 67\nDHCPOFFER of ${r.ip} from ${r.serverIp}${r.relay ? ` (relayed by ${r.relay})` : ''}\nDHCPREQUEST for ${r.ip} on ${ifn} to 255.255.255.255 port 67\nDHCPACK of ${r.ip} from ${r.serverIp}\nbound to ${r.ip} -- renewal in 43200 seconds.`;
    }
    case 'resolvectl': {
      if (args[0] === 'dns' && args[1]) {
        if (!sudo && args[2]) return 'Failed to set DNS configuration: Access denied (try sudo)';
        if (!args[2]) return `Link 2 (${args[1]}): ${dev.dns ?? ''}`;
        if (!isValidIp(args[2])) return `Failed to parse DNS server address: ${args[2]}`;
        dev.dns = args[2];
        ctx.changed = true;
        return '';
      }
      if (!args[0] || args[0] === 'status') return `Global\n       Protocols: +LLMNR -mDNS -DNSOverTLS\nLink 2 (${dev.ifaces[0].name})\n    Current Scopes: DNS\n       DNS Servers: ${[dev.dns, dev.dns6].filter(Boolean).join(' ') || '(none)'}${dev.ifaces[0].dhcp6?.domain ? `\n        DNS Domain: ${dev.ifaces[0].dhcp6.domain}` : ''}`;
      return 'resolvectl: supported here: status | dns IFACE [SERVER]';
    }
    case 'cat': {
      if (args[0] === '/etc/resolv.conf') return `# This is /run/systemd/resolve/resolv.conf (simulated)\nnameserver ${dev.dns ?? '(none configured)'}`;
      return undefined;
    }
    case 'nslookup': {
      const [name, server] = args;
      if (!name) return 'Usage: nslookup NAME [SERVER]';
      const r = dnsLookup(ctx.topo, dev.id, name, server);
      if (!r.server) return ';; no servers could be reached';
      if (r.refused) return `Server:\t\t${r.server}\nAddress:\t${r.server}#53\n\n** server can't find ${name}: REFUSED`;
      if (!r.ok && !r.nx) return `;; communications error to ${r.server}#53: timed out\n;; no servers could be reached\n(simulator: ${r.reason})`;
      if (r.nx) return `Server:\t\t${r.server}\nAddress:\t${r.server}#53\n\n** server can't find ${name}: NXDOMAIN`;
      return `Server:\t\t${r.server}\nAddress:\t${r.server}#53\n\nName:\t${name}\nAddress: ${r.ip}`;
    }
    case 'dig': {
      const server = args.find((a) => a.startsWith('@'))?.slice(1);
      const name = args.find((a) => !a.startsWith('@') && !a.startsWith('+'));
      const short = args.includes('+short');
      if (!name) return 'Usage: dig [@server] NAME [+short]';
      const r = dnsLookup(ctx.topo, dev.id, name, server);
      if (!r.ok && !r.nx && !r.refused) return `;; communications error to ${r.server ?? '?'}#53: timed out\n;; no servers could be reached`;
      if (short) return r.ok ? r.ip! : '';
      return `; <<>> DiG 9.18 <<>> ${name}\n;; ->>HEADER<<- opcode: QUERY, status: ${r.ok ? 'NOERROR' : r.refused ? 'REFUSED' : 'NXDOMAIN'}\n;; flags: qr rd${r.refused ? '' : ' ra'}${r.ad ? ' ad' : ''}; QUERY: 1, ANSWER: ${r.ok ? 1 : 0}\n\n;; ANSWER SECTION:\n${r.ok ? `${name}.\t\t300\tIN\tA\t${r.ip}` : ''}\n\n;; SERVER: ${r.server}#53(${r.server}) (UDP)`;
    }
    case 'curl':
    case 'wget': {
      const ci = args.indexOf('--cacert');
      const url = args.filter((a, i) => !a.startsWith('-') && (ci < 0 || i !== ci + 1)).pop();
      if (!url) return 'curl: try \'curl --help\' for more information';
      const v6 = curl6(ctx, url);
      if (v6 !== undefined) return v6;
      return httpGet(ctx, url, false, { insecure: args.includes('-k') || args.includes('--insecure'), caFile: ci >= 0 ? args[ci + 1] : undefined });
    }
    case 'nc': {
      const nums = args.filter((a) => !a.startsWith('-'));
      const [host, port] = nums;
      if (!host || !port) return 'usage: nc -zv HOST PORT';
      if (looksV6(host)) return nc6(ctx, host, Number(port), args.some((a) => /^-[a-z]*u/.test(a)));
      if (args.includes('-6')) return `nc: getaddrinfo for host "${host}" port ${port}: Address family for hostname not supported`;
      const res = resolveName(ctx, host);
      if ('err' in res) return `nc: getaddrinfo for host "${host}" port ${port}: Name or service not known`;
      const udp = args.some((a) => a.includes('u'));
      const c = connectService(ctx.topo, dev.id, res.ip, udp ? 'udp' : 'tcp', Number(port));
      ctx.event = { kind: 'connect', dst: res.ip, ok: c.ok, reason: c.reason, forward: c.forward, reply: c.reply };
      if (c.ok) return `Connection to ${host} ${port} port [${udp ? 'udp' : 'tcp'}/*] succeeded!`;
      if (c.refused) return `nc: connect to ${host} port ${port} (${udp ? 'udp' : 'tcp'}) failed: Connection refused`;
      return `nc: connect to ${host} port ${port} (${udp ? 'udp' : 'tcp'}) failed: Connection timed out`;
    }
    case 'ss':
    case 'netstat': {
      const svcs = (dev.services ?? []).filter((s) => s.running);
      return ['Netid State  Recv-Q Send-Q Local Address:Port  Peer Address:Port Process', ...svcs.map((s) => `${s.proto.padEnd(5)} ${s.proto === 'tcp' ? 'LISTEN' : 'UNCONN'} 0      ${s.proto === 'tcp' ? '511' : '0  '}    0.0.0.0:${String(s.port).padEnd(11)} 0.0.0.0:*         users:(("${s.name}"))`)].join('\n');
    }
    case 'systemctl': {
      const [op, unitRaw] = args;
      const unit = (unitRaw ?? '').replace(/\.service$/, '');
      if (!op || !unit) return 'Usage: systemctl start|stop|restart|status|enable|disable UNIT';
      const svc = dev.services?.find((s) => s.name === (KNOWN_SERVICES[unit]?.name ?? unit));
      if (op === 'status') {
        if (!svc) return `Unit ${unit}.service could not be found.`;
        return `● ${svc.name}.service\n     Loaded: loaded (/lib/systemd/system/${svc.name}.service; enabled)\n     Active: ${svc.running ? 'active (running)' : 'inactive (dead)'}\n   (listens on ${svc.proto}/${svc.port})`;
      }
      if (!['start', 'stop', 'restart', 'enable', 'disable'].includes(op)) return `Unknown command verb ${op}.`;
      if (!sudo) return `Failed to ${op} ${unit}.service: Access denied\nSee system logs and 'systemctl status ${unit}.service' for details.`;
      if (!svc) return `Failed to ${op} ${unit}.service: Unit ${unit}.service not found.\n(simulator: installable units here are nginx, apache2, ssh, bind9 – install with: sudo apt install <name>)`;
      if (op === 'start' || op === 'restart') svc.running = true;
      if (op === 'stop') svc.running = false;
      ctx.changed = true;
      return '';
    }
    case 'apt':
    case 'apt-get': {
      if (args[0] !== 'install' || !args[1]) return undefined;
      if (!sudo) return 'E: Could not open lock file /var/lib/dpkg/lock-frontend - open (13: Permission denied)';
      const pkg = args[1] === 'openssh-server' ? 'ssh' : args[1];
      const k = KNOWN_SERVICES[pkg];
      if (!k) return `E: Unable to locate package ${args[1]}\n(simulator: available packages are nginx, apache2, openssh-server, bind9)`;
      dev.services = [...(dev.services ?? []).filter((s) => s.name !== k.name), { ...k, running: true }];
      ctx.changed = true;
      return `Reading package lists... Done\nSetting up ${k.name} ...\n(simulated install – the service is now running on ${k.proto}/${k.port})`;
    }
    case 'ethtool': {
      const ifn = args.filter((a) => !a.startsWith('-'))[0] ?? dev.ifaces[0].name;
      const i = getIface(dev, ifn);
      if (!i) return `Cannot get device settings: No such device`;
      if (args[0] === '-s') {
        if (!sudo) return 'Cannot set new settings: Operation not permitted';
        const g = (k: string) => args[args.indexOf(k) + 1];
        if (args.includes('autoneg') && g('autoneg') === 'on') {
          i.duplex = 'auto';
          i.speed = 'auto';
        } else {
          if (args.includes('duplex')) i.duplex = g('duplex') as 'full' | 'half';
          if (args.includes('speed')) i.speed = g('speed') as '10' | '100' | '1000';
        }
        ctx.changed = true;
        return '';
      }
      const k = ifaceCounters(ctx.topo, dev.id, ifn);
      const up = operUp(ctx.topo, dev.id, ifn);
      return `Settings for ${ifn}:\n\tSpeed: ${up ? k.speed + 'Mb/s' : 'Unknown!'}\n\tDuplex: ${up ? (k.duplex === 'full' ? 'Full' : 'Half') : 'Unknown! (255)'}\n\tAuto-negotiation: ${(i.duplex ?? 'auto') === 'auto' && (i.speed ?? 'auto') === 'auto' ? 'on' : 'off'}\n\tLink detected: ${up ? 'yes' : 'no'}\n(rx_crc_errors: ${k.crc}, late collisions: ${k.lateColl})`;
    }
    case 'ufw':
      return ufw(ctx, args, sudo);
    case 'tcpdump':
      if (!sudo) return 'tcpdump: eth0: You don\'t have permission to capture on that device (socket: Operation not permitted)';
      return tcpdump(dev, args);
    default:
      return undefined;
  }
}

function ufw(ctx: CliCtx, args: string[], sudo: boolean): string {
  const { dev } = ctx;
  const fw = (dev.firewall ??= { enabled: false, defaultIn: 'deny', rules: [] });
  const op = args[0];
  if (op !== 'status' && !sudo) return 'ERROR: You need to be root to run this script';
  const rows = (numbered: boolean) => fw.rules.map((r, i) => `${numbered ? `[${String(i + 1).padStart(2)}] ` : ''}${(r.port ? `${r.port}${r.proto ? '/' + r.proto : ''}` : 'Anywhere').padEnd(26)} ${(r.action.toUpperCase() + (numbered ? ' IN' : '')).padEnd(11)} ${r.from ? (r.fromPrefix !== undefined && r.fromPrefix < 32 ? `${r.from}/${r.fromPrefix}` : r.from) : 'Anywhere'}`);
  switch (op) {
    case 'status':
      if (!fw.enabled) return 'Status: inactive';
      return [`Status: active`, args[1] === 'verbose' ? `Default: ${fw.defaultIn} (incoming), allow (outgoing)` : '', '', (args[1] === 'numbered' ? '     ' : '') + 'To                         Action      From', (args[1] === 'numbered' ? '     ' : '') + '--                         ------      ----', ...rows(args[1] === 'numbered')].filter((x, i) => i !== 1 || x).join('\n');
    case 'enable':
      fw.enabled = true;
      ctx.changed = true;
      return 'Firewall is active and enabled on system startup';
    case 'disable':
      fw.enabled = false;
      ctx.changed = true;
      return 'Firewall stopped and disabled on system startup';
    case 'reset':
      dev.firewall = { enabled: false, defaultIn: 'deny', rules: [] };
      ctx.changed = true;
      return 'Resetting all rules to installed defaults.\nFirewall stopped and disabled on system startup';
    case 'default': {
      const pol = args[1];
      if (!['allow', 'deny', 'reject'].includes(pol) || args[2] !== 'incoming') return 'ERROR: supported here: ufw default allow|deny incoming';
      fw.defaultIn = pol === 'allow' ? 'allow' : 'deny';
      ctx.changed = true;
      return `Default incoming policy changed to '${pol}'\n(be sure to update your rules accordingly)`;
    }
    case 'delete': {
      const n = Number(args[1]);
      if (!Number.isInteger(n) || n < 1 || n > fw.rules.length) return 'ERROR: Could not find rule';
      fw.rules.splice(n - 1, 1);
      ctx.changed = true;
      return 'Rule deleted';
    }
    case 'allow':
    case 'deny':
    case 'insert': {
      let rest = args.slice(1);
      let pos: number | undefined;
      let action = op as 'allow' | 'deny';
      if (op === 'insert') {
        pos = Number(args[1]);
        action = args[2] as 'allow' | 'deny';
        rest = args.slice(3);
        if (!Number.isInteger(pos) || !['allow', 'deny'].includes(action)) return 'ERROR: usage: ufw insert N allow|deny ...';
      }
      const rule: { action: 'allow' | 'deny'; port?: number; proto?: 'tcp' | 'udp'; from?: string; fromPrefix?: number } = { action };
      const named: Record<string, [number, 'tcp' | 'udp' | undefined]> = { ssh: [22, 'tcp'], http: [80, 'tcp'], https: [443, 'tcp'], dns: [53, undefined], OpenSSH: [22, 'tcp'], 'Nginx HTTP': [80, 'tcp'] };
      if (rest[0] === 'from') {
        const src = rest[1];
        if (src !== 'any') {
          const c = parseCidr(src.includes('/') ? src : src + '/32');
          if (!c) return `ERROR: Bad source address`;
          rule.from = c.ip;
          rule.fromPrefix = c.prefix;
        }
        if (rest[2] === 'to') {
          const pi = rest.indexOf('port');
          if (pi >= 0) rule.port = Number(rest[pi + 1]);
          const pr = rest.indexOf('proto');
          if (pr >= 0) rule.proto = rest[pr + 1] as 'tcp' | 'udp';
        }
      } else if (rest[0]) {
        const m = rest[0].match(/^(\d+)(?:\/(tcp|udp))?$/);
        if (m) {
          rule.port = Number(m[1]);
          rule.proto = m[2] as 'tcp' | 'udp' | undefined;
        } else if (named[rest.join(' ')]) {
          [rule.port, rule.proto] = named[rest.join(' ')];
        } else return `ERROR: Could not find a profile matching '${rest.join(' ')}'`;
      } else return 'ERROR: Invalid syntax';
      if (rule.port !== undefined && (!Number.isInteger(rule.port) || rule.port < 1 || rule.port > 65535)) return 'ERROR: Bad port';
      if (fw.rules.some((r) => JSON.stringify(r) === JSON.stringify(rule))) return 'Skipping adding existing rule';
      if (pos) fw.rules.splice(Math.max(0, pos - 1), 0, rule);
      else fw.rules.push(rule);
      ctx.changed = true;
      return pos ? 'Rule inserted' : 'Rule added';
    }
    default:
      return 'Usage: ufw enable|disable|status [verbose]|default deny incoming|allow|deny RULE|insert N RULE|delete N|reset';
  }
}

// ---------------- Windows ----------------

export function windowsExtra(ctx: CliCtx, cmd: string, args: string[]): string | undefined {
  const { dev } = ctx;
  const low = args.map((a) => a.toLowerCase());
  switch (cmd) {
    case 'ipconfig': {
      if (low[0] === '/renew6') return windowsRenew6(ctx);
      if (low[0] === '/release6') return windowsRelease6(ctx);
      if (low[0] === '/release') {
        const i = dev.ifaces[0];
        dhcpRelease(ctx.topo, dev.id, i.name);
        if (i.dhcp) {
          delete i.ip;
          delete i.prefix;
          delete dev.gateway;
          ctx.changed = true;
        }
        return `\nWindows IP Configuration\n\nEthernet adapter ${i.name}:\n\n   Connection-specific DNS Suffix  . :\n   Default Gateway . . . . . . . . . :`;
      }
      if (low[0] === '/renew') {
        const i = dev.ifaces[0];
        if (!i.dhcp) return `\nWindows IP Configuration\n\nAn error occurred while renewing interface ${i.name} : DHCP is not enabled on this adapter.\n(use: netsh interface ip set address name="${i.name}" dhcp)`;
        const r = applyLease(ctx, i.name);
        if (!r.ok) {
          i.ip = apipa(i.mac);
          i.prefix = 16;
          delete dev.gateway;
          return `\nWindows IP Configuration\n\nAn error occurred while renewing interface ${i.name} : unable to contact your DHCP server. Request has timed out.\n(simulator: ${r.reason})\nThe adapter fell back to an APIPA address ${i.ip}/16.`;
        }
        return `\nWindows IP Configuration\n\nEthernet adapter ${i.name}:\n\n   IPv4 Address. . . . . . . . . . . : ${r.ip}\n   Subnet Mask . . . . . . . . . . . : ${prefixToMask(r.prefix!)}\n   Default Gateway . . . . . . . . . : ${r.gateway ?? ''}`;
      }
      if (low[0] === '/flushdns') return '\nWindows IP Configuration\n\nSuccessfully flushed the DNS Resolver Cache.';
      return undefined;
    }
    case 'nslookup': {
      const [name, server] = args;
      if (!name) return `Default Server:  ${dev.dns ?? 'UnKnown'}\nAddress:  ${dev.dns ?? '(none)'}\n(interactive mode is not simulated – use: nslookup NAME [SERVER])`;
      const r = dnsLookup(ctx.topo, dev.id, name, server);
      if (!r.server) return '*** Default servers are not available\nServer:  UnKnown\nAddress:  127.0.0.1';
      if (!r.ok && !r.nx) return `DNS request timed out.\n    timeout was 2 seconds.\nServer:  UnKnown\nAddress:  ${r.server}\n\n*** Request to UnKnown timed-out`;
      if (r.nx) return `Server:  ${r.serverName}\nAddress:  ${r.server}\n\n*** ${r.serverName} can't find ${name}: Non-existent domain`;
      return `Server:  ${r.serverName}\nAddress:  ${r.server}\n\nName:    ${name}\nAddress:  ${r.ip}`;
    }
    case 'curl': {
      const url = args.filter((a) => !a.startsWith('-')).pop();
      if (!url) return "curl: try 'curl --help' for more information";
      return httpGet(ctx, url, true);
    }
    default:
      return undefined;
  }
}

export function needsRoute(ctx: CliCtx, ip: string) {
  return lookupRoute(ctx.topo, ctx.dev, ip);
}
