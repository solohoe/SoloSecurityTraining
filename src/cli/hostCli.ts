// Simulated end-host shells (Linux bash-style and Windows cmd-style).
// Output is generated from the live topology; config commands modify it.

import { isValidIp, maskToPrefix, parseCidr, prefixToMask, broadcastAddr, networkAddr, inSubnet } from '../engine/ip';
import { getIface, lookupRoute, operUp, ping, routingTable, traceroute, ifaceStatus } from '../engine/network';
import type { Device, Topology } from '../engine/types';
import type { CliCtx } from './types';
import { applyLease, linuxExtra, resolveName, windowsExtra } from './hostExtra';
import { apipa } from '../engine/services';
import { lostProbes, pathQuality } from '../engine/linkq';
import { gateway6, inet6Lines, ipconfig6, linuxIp6, linuxPing6, linuxTrace6, looksV6, netsh6, windowsPing6, windowsTrace6 } from './host6';

const PLANNED_LINUX = new Set(['iptables', 'nft', 'nmap', 'hydra', 'msfconsole', 'john', 'hashcat', 'wireshark', 'tshark', 'snort', 'suricata', 'zeek']);
const PLANNED_WIN = new Set(['netstat', 'dir', 'cd', 'mkdir', 'type', 'findstr', 'whoami', 'net', 'gpupdate', 'gpresult', 'powershell', 'icacls', 'wevtutil', 'sc', 'tasklist']);

function simLatency(hops: number, seq: number) {
  return (0.25 + hops * 0.6 + ((seq * 37) % 10) / 40).toFixed(3);
}

function needsSudo(ctx: CliCtx, isSudo: boolean): string | null {
  if (isSudo) return null;
  return 'RTNETLINK answers: Operation not permitted\n(hint: network configuration requires root – prefix the command with sudo)';
}

function routersIn(topo: Topology, path: string[]) {
  return path.slice(1, -1).filter((id) => topo.devices.find((d) => d.id === id)?.kind === 'router').length;
}

function initialTtl(topo: Topology, id: string) {
  const d = topo.devices.find((x) => x.id === id)!;
  return d.kind === 'router' ? 255 : d.os === 'windows' ? 128 : 64;
}

export function runLinux(ctx: CliCtx, line: string): string {
  const { dev, topo } = ctx;
  let tokens = line.trim().split(/\s+/);
  let sudo = false;
  if (tokens[0] === 'sudo') {
    sudo = true;
    tokens = tokens.slice(1);
    if (!tokens.length) return 'usage: sudo command';
  }
  const [cmd, ...args] = tokens;
  switch (cmd) {
    case 'help':
      return linuxHelp();
    case 'hostname':
      return dev.hostname;
    case 'clear':
      ctx.clear = true;
      return '';
    case 'ip':
      if (args[0] === '-6') return linuxIp6(ctx, args.slice(1), sudo);
      return ipCmd(ctx, args, sudo);
    case 'ifconfig':
      return ifconfigCmd(ctx, args, sudo);
    case 'ping6':
    case 'ping': {
      let target = args.filter((a, i) => !a.startsWith('-') && !(args[i - 1] ?? '').match(/^-[cWiw]$/)).pop();
      if (!target) return 'ping: usage error: Destination address required';
      if (cmd === 'ping6' || args.includes('-6') || looksV6(target)) {
        if (!looksV6(target)) return `ping: ${target}: Address family for hostname not supported\n(simulator: IPv6 names are not in DNS – use the address)`;
        const ci = args.indexOf('-c');
        return linuxPing6(ctx, target, ci >= 0 ? Math.max(1, Math.min(10, Number(args[ci + 1]) || 4)) : 4);
      }
      if (!isValidIp(target)) {
        const r = resolveName(ctx, target);
        if ('err' in r) return `ping: ${target}: Temporary failure in name resolution\n(simulator: ${r.err})`;
        target = r.ip;
      }
      const cIdx = args.indexOf('-c');
      const count = cIdx >= 0 ? Math.max(1, Math.min(10, Number(args[cIdx + 1]) || 4)) : 4;
      return linuxPing(ctx, target, count);
    }
    case 'traceroute6':
    case 'traceroute':
    case 'tracepath': {
      let target = args.find((a) => !a.startsWith('-'));
      if (!target) return 'Usage: traceroute HOST';
      if (looksV6(target)) return linuxTrace6(ctx, target);
      if (cmd === 'traceroute6' || args.includes('-6')) return `traceroute: ${target}: Address family for hostname not supported (use an IPv6 address)`;
      if (!isValidIp(target)) {
        const r = resolveName(ctx, target);
        if ('err' in r) return `${target}: Temporary failure in name resolution`;
        target = r.ip;
      }
      const r = traceroute(topo, dev.id, target);
      const lines = [`traceroute to ${target} (${target}), 30 hops max, 60 byte packets`];
      r.hops.forEach((h, i) => lines.push(h.ip ? ` ${h.ttl}  ${h.ip} (${h.ip})  ${simLatency(i + 1, 1)} ms  ${simLatency(i + 1, 2)} ms  ${simLatency(i + 1, 3)} ms` : ` ${h.ttl}  * * *`));
      ctx.event = { kind: 'traceroute', dst: target, ok: !!r.hops.at(-1)?.reached, reason: r.reason };
      return lines.join('\n');
    }
    case 'arp': {
      if (args[0] === '-d') {
        if (!sudo) return 'SIOCDARP(dontpub): Operation not permitted';
        const ip = args[1];
        const before = dev.arp.length;
        dev.arp = dev.arp.filter((a) => a.ip !== ip);
        ctx.changed = true;
        return before === dev.arp.length ? `No ARP entry for ${ip}` : '';
      }
      if (!dev.arp.length) return '';
      return ['Address                  HWtype  HWaddress           Flags Mask            Iface', ...dev.arp.map((a) => `${a.ip.padEnd(25)}ether   ${a.mac}   C                     ${a.iface}`)].join('\n');
    }
    case 'route':
      return linuxRouteTable(ctx);
    default: {
      const ex = linuxExtra(ctx, cmd, args, sudo);
      if (ex !== undefined) return ex;
    }
      if (PLANNED_LINUX.has(cmd)) return `${cmd}: not available on this simulated host yet (planned for a later phase). This host simulates networking commands only.`;
      if (['ipconfig', 'tracert', 'netsh', 'cls'].includes(cmd)) return `${cmd}: command not found  (this is a Linux host – try the Linux equivalent)`;
      return `${cmd}: command not found`;
  }
}

function linuxHelp() {
  return `Simulated Linux host – supported commands:
  ip addr [show] | ip a            ip link [show]
  sudo ip addr add A.B.C.D/NN dev IFACE    sudo ip addr del A.B.C.D/NN dev IFACE
  sudo ip addr flush dev IFACE     sudo ip link set IFACE up|down
  ip route [show]                  sudo ip route add default via GW
  sudo ip route add NET/NN via GW  sudo ip route del default | NET/NN
  ifconfig [IFACE]                 sudo ifconfig IFACE A.B.C.D netmask M [up]
  ip neigh | arp -n                sudo arp -d IP     route -n
  ping [-c N] HOST                 traceroute HOST    hostname   clear
  sudo dhclient [-r] eth0          sudo dhclient -6 [-S] [-r] eth0   traceroute -6 ADDR
  sudo resolvectl dns eth0 SERVER  resolvectl status                 nc -6 -zv ADDR PORT   curl -g http://[ADDR]/
  nslookup NAME [SERVER]           dig [@SERVER] NAME [+short]       cat /etc/resolv.conf
  curl http://HOST[:PORT]          nc -zv HOST PORT                  ss -tuln
  sudo apt install nginx|openssh-server|bind9                         sudo systemctl start|stop|status UNIT
  sudo ufw status [numbered|verbose] | enable | disable | default deny incoming | allow … | deny … | insert N … | delete N | reset
  sudo tcpdump -i eth0 [-c N] [arp|icmp|tcp|udp|host X|port N …]`;
}

function ifaceArg(dev: Device, args: string[]): string | undefined {
  const i = args.indexOf('dev');
  return i >= 0 ? args[i + 1] : undefined;
}

function ipCmd(ctx: CliCtx, args: string[], sudo: boolean): string {
  const { dev, topo } = ctx;
  const sub = args[0] ?? '';
  const op = args[1] ?? 'show';
  const matches = (word: string, full: string) => word.length > 0 && full.startsWith(word);
  if (matches(sub, 'address') || sub === 'a') {
    if (op === 'show' || op === 'list' || op === 'ls') return ipAddrShow(ctx);
    if (op === 'add' || op === 'del' || op === 'delete' || op === 'flush') {
      const deny = needsSudo(ctx, sudo);
      if (deny) return deny;
      const ifn = ifaceArg(dev, args);
      if (!ifn) return 'Error: either "dev" is duplicate, or "dev" is missing.';
      const iface = getIface(dev, ifn);
      if (!iface) return `Cannot find device "${ifn}"`;
      if (op === 'flush') {
        delete iface.ip;
        delete iface.prefix;
        ctx.changed = true;
        return '';
      }
      const c = parseCidr(args[2] ?? '');
      if (!c) return `Error: inet prefix is expected rather than "${args[2] ?? ''}".`;
      if (op === 'add') {
        if (iface.ip) return `Error: this simulator supports one IPv4 address per interface. Remove ${iface.ip}/${iface.prefix} first (sudo ip addr del ${iface.ip}/${iface.prefix} dev ${ifn}).`;
        iface.ip = c.ip;
        iface.prefix = c.prefix;
        ctx.changed = true;
        return '';
      }
      if (iface.ip !== c.ip) return 'RTNETLINK answers: Cannot assign requested address';
      delete iface.ip;
      delete iface.prefix;
      ctx.changed = true;
      return '';
    }
    return `Command "${op}" is unknown, try "ip address help".`;
  }
  if (matches(sub, 'link') || sub === 'l') {
    if (op === 'show') return ipLinkShow(ctx);
    if (op === 'set') {
      const deny = needsSudo(ctx, sudo);
      if (deny) return deny;
      const ifn = args[2] === 'dev' ? args[3] : args[2];
      const state = args.includes('up') ? true : args.includes('down') ? false : null;
      const iface = ifn ? getIface(dev, ifn) : undefined;
      if (!iface) return `Cannot find device "${ifn ?? ''}"`;
      if (state === null) return 'Error: expected "up" or "down".';
      iface.adminUp = state;
      ctx.changed = true;
      return '';
    }
    return `Command "${op}" is unknown, try "ip link help".`;
  }
  if (matches(sub, 'route') || sub === 'r') {
    if (op === 'show' || op === 'list') return linuxIpRoute(ctx);
    if (op === 'add' || op === 'del' || op === 'delete' || op === 'replace') {
      const deny = needsSudo(ctx, sudo);
      if (deny) return deny;
      const dest = args[2];
      const viaI = args.indexOf('via');
      const via = viaI >= 0 ? args[viaI + 1] : undefined;
      const isDefault = dest === 'default' || dest === '0.0.0.0/0';
      const c = isDefault ? { ip: '0.0.0.0', prefix: 0 } : parseCidr(dest ?? '');
      if (!c) return `Error: inet prefix is expected rather than "${dest ?? ''}".`;
      if (op === 'del' || op === 'delete') {
        if (isDefault) {
          if (!dev.gateway) return 'RTNETLINK answers: No such process';
          delete dev.gateway;
        } else {
          const n = dev.routes.length;
          dev.routes = dev.routes.filter((r) => !(r.network === networkAddr(c.ip, c.prefix) && r.prefix === c.prefix));
          if (n === dev.routes.length) return 'RTNETLINK answers: No such process';
        }
        ctx.changed = true;
        return '';
      }
      if (!via || !isValidIp(via)) return 'Error: this simulator requires "via <gateway IP>" for routes.';
      const onLink = dev.ifaces.some((i) => i.ip && i.prefix !== undefined && i.adminUp && inSubnet(via, i.ip, i.prefix));
      if (!onLink) return 'Error: Nexthop has invalid gateway.';
      if (isDefault) {
        if (dev.gateway && op === 'add') return 'RTNETLINK answers: File exists';
        dev.gateway = via;
      } else {
        dev.routes = dev.routes.filter((r) => !(r.network === networkAddr(c.ip, c.prefix) && r.prefix === c.prefix));
        dev.routes.push({ network: networkAddr(c.ip, c.prefix), prefix: c.prefix, nextHop: via });
      }
      ctx.changed = true;
      return '';
    }
    if (op === 'get') {
      const dst = args[2];
      if (!dst || !isValidIp(dst)) return 'Error: any valid prefix is expected.';
      const lk = lookupRoute(topo, dev, dst);
      if (!lk.ok) return 'RTNETLINK answers: Network is unreachable';
      const src = getIface(dev, lk.hop.egress)?.ip;
      return `${dst} ${lk.hop.nextHop !== dst ? 'via ' + lk.hop.nextHop + ' ' : ''}dev ${lk.hop.egress} src ${src}`;
    }
    return `Command "${op}" is unknown, try "ip route help".`;
  }
  if (matches(sub, 'neighbour') || matches(sub, 'neighbor') || sub === 'n') {
    return dev.arp.map((a) => `${a.ip} dev ${a.iface} lladdr ${a.mac} REACHABLE`).join('\n');
  }
  if (!sub) return 'Usage: ip [ OPTIONS ] OBJECT { COMMAND | help }\n       OBJECT := { address | link | route | neigh }';
  return `Object "${sub}" is unknown, try "ip help".`;
}

function ipAddrShow(ctx: CliCtx) {
  const { dev, topo } = ctx;
  const out = ['1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 state UNKNOWN\n    link/loopback 00:00:00:00:00:00 brd 00:00:00:00:00:00\n    inet 127.0.0.1/8 scope host lo'];
  dev.ifaces.forEach((i, idx) => {
    const up = operUp(topo, dev.id, i.name);
    const flags = i.adminUp ? (up ? '<BROADCAST,MULTICAST,UP,LOWER_UP>' : '<NO-CARRIER,BROADCAST,MULTICAST,UP>') : '<BROADCAST,MULTICAST>';
    let s = `${idx + 2}: ${i.name}: ${flags} mtu 1500 state ${up ? 'UP' : 'DOWN'}\n    link/ether ${i.mac} brd ff:ff:ff:ff:ff:ff`;
    if (i.ip) s += `\n    inet ${i.ip}/${i.prefix} brd ${broadcastAddr(i.ip, i.prefix!)} scope global ${i.name}`;
    for (const l of inet6Lines(ctx, dev, i.name)) s += `\n${l}`;
    out.push(s);
  });
  return out.join('\n');
}

function ipLinkShow(ctx: CliCtx) {
  const { dev, topo } = ctx;
  return dev.ifaces
    .map((i, idx) => {
      const up = operUp(topo, dev.id, i.name);
      return `${idx + 2}: ${i.name}: <${i.adminUp ? 'BROADCAST,MULTICAST,UP' : 'BROADCAST,MULTICAST'}${up ? ',LOWER_UP' : ''}> mtu 1500 state ${up ? 'UP' : 'DOWN'}\n    link/ether ${i.mac} brd ff:ff:ff:ff:ff:ff`;
    })
    .join('\n');
}

function linuxIpRoute(ctx: CliCtx) {
  const { dev, topo } = ctx;
  const t = routingTable(topo, dev);
  return t
    .map((r) => {
      if (r.prefix === 0) return `default via ${r.nextHop} dev ${lookupRoute(topo, dev, r.nextHop!).ok ? (lookupRoute(topo, dev, r.nextHop!) as any).hop.egress : '?'}`;
      if (r.code === 'C') return `${r.network}/${r.prefix} dev ${r.iface} proto kernel scope link src ${getIface(dev, r.iface!)?.ip}`;
      return `${r.network}/${r.prefix} via ${r.nextHop}`;
    })
    .join('\n');
}

function linuxRouteTable(ctx: CliCtx) {
  const { dev, topo } = ctx;
  const t = routingTable(topo, dev);
  const rows = t.map((r) => {
    const gw = r.nextHop ?? '0.0.0.0';
    const ifn = r.iface ?? ((lookupRoute(topo, dev, r.nextHop!) as any).hop?.egress ?? '?');
    return `${r.network.padEnd(16)}${gw.padEnd(16)}${prefixToMask(r.prefix).padEnd(16)}${r.nextHop ? 'UG' : 'U '}    0      0        0 ${ifn}`;
  });
  return ['Kernel IP routing table', 'Destination     Gateway         Genmask         Flags Metric Ref    Use Iface', ...rows].join('\n');
}

function ifconfigCmd(ctx: CliCtx, args: string[], sudo: boolean) {
  const { dev, topo } = ctx;
  const show = (name: string) => {
    const i = getIface(dev, name)!;
    const up = operUp(topo, dev.id, i.name);
    let s = `${i.name}: flags=${i.adminUp ? (up ? '4163<UP,BROADCAST,RUNNING,MULTICAST>' : '4099<UP,BROADCAST,MULTICAST>') : '4098<BROADCAST,MULTICAST>'}  mtu 1500`;
    if (i.ip) s += `\n        inet ${i.ip}  netmask ${prefixToMask(i.prefix!)}  broadcast ${broadcastAddr(i.ip, i.prefix!)}`;
    s += `\n        ether ${i.mac}  txqueuelen 1000  (Ethernet)`;
    return s;
  };
  if (!args.length) return dev.ifaces.filter((i) => i.adminUp).map((i) => show(i.name)).join('\n\n');
  const iface = getIface(dev, args[0]);
  if (!iface) return `${args[0]}: error fetching interface information: Device not found`;
  if (args.length === 1) return show(iface.name);
  if (!sudo) return 'SIOCSIFADDR: Operation not permitted';
  let i = 1;
  if (args[i] === 'up' || args[i] === 'down') {
    iface.adminUp = args[i] === 'up';
    ctx.changed = true;
    return '';
  }
  const addr = args[i];
  let ip: string, prefix: number;
  const c = parseCidr(addr);
  if (c) {
    ip = c.ip;
    prefix = c.prefix;
  } else if (isValidIp(addr)) {
    ip = addr;
    const mi = args.indexOf('netmask');
    if (mi < 0) {
      const first = Number(ip.split('.')[0]);
      prefix = first < 128 ? 8 : first < 192 ? 16 : 24; // classful default, like real ifconfig
    } else {
      const p = maskToPrefix(args[mi + 1] ?? '');
      if (p === null) return `${args[mi + 1]}: Unknown host\nifconfig: \`--help' gives usage information.`;
      prefix = p;
    }
  } else return `${addr}: Unknown host`;
  iface.ip = ip;
  iface.prefix = prefix;
  if (args.includes('up')) iface.adminUp = true;
  ctx.changed = true;
  return '';
}

function linuxPing(ctx: CliCtx, target: string, count: number) {
  const { dev, topo } = ctx;
  const lk = lookupRoute(topo, dev, target);
  if (!lk.ok && !dev.ifaces.some((i) => i.ip === target)) {
    ctx.event = { kind: 'ping', dst: target, ok: false, reason: lk.reason };
    return 'ping: connect: Network is unreachable';
  }
  const r = ping(topo, dev.id, target);
  ctx.event = { kind: 'ping', dst: target, ok: r.ok, reason: r.reason, forward: r.forward, reply: r.reply };
  const src = r.srcIp ?? '';
  const lines = [`PING ${target} (${target}) 56(84) bytes of data.`];
  if (r.ok) {
    const ttl = initialTtl(topo, r.forward.lastDeviceId!) - routersIn(topo, r.reply!.path);
    const hops = r.forward.path.length;
    const q = pathQuality(topo, [...(r.forward.links ?? []), ...(r.reply?.links ?? [])]);
    const lost = lostProbes(count, q.loss);
    for (let s = 1; s <= count; s++) if (!lost.has(s)) lines.push(`64 bytes from ${target}: icmp_seq=${s} ttl=${ttl} time=${(Number(simLatency(hops, s)) + q.latency * (0.7 + ((s * 13) % 7) / 10)).toFixed(3)} ms`);
    const recv = count - lost.size;
    lines.push('', `--- ${target} ping statistics ---`, `${count} packets transmitted, ${recv} received, ${Math.round((lost.size / count) * 100)}% packet loss, time ${(count - 1) * 1001}ms`);
    if (recv) lines.push(`rtt min/avg/max/mdev = ${(0.3 + q.latency * 0.7).toFixed(3)}/${(0.5 + q.latency).toFixed(3)}/${(0.8 + q.latency * 1.6).toFixed(3)}/${(0.1 + q.latency * 0.4).toFixed(3)} ms`);
  } else {
    const arpFail = r.forward.ok === false && r.forward.lastDeviceId === dev.id && /ARP/.test(r.reason ?? '');
    if (arpFail) for (let s = 1; s <= count; s++) lines.push(`From ${src} icmp_seq=${s} Destination Host Unreachable`);
    lines.push('', `--- ${target} ping statistics ---`, `${count} packets transmitted, 0 received,${arpFail ? ` +${count} errors,` : ''} 100% packet loss, time ${(count - 1) * 1001}ms`);
  }
  return lines.join('\n');
}

// ---------------- Windows ----------------

export function runWindows(ctx: CliCtx, line: string): string {
  const { dev, topo } = ctx;
  const tokens = line.trim().match(/(?:[^\s"]+|"[^"]*")+/g) ?? [];
  const cmd = (tokens[0] ?? '').toLowerCase();
  const args = tokens.slice(1);
  const ex = windowsExtra(ctx, cmd, args);
  if (ex !== undefined) return ex;
  switch (cmd) {
    case 'help':
      return `Simulated Windows host – supported commands:
  ipconfig [/all]                 hostname        cls
  ping [-n N] IP                  tracert IP      arp -a | arp -d *
  route print
  netsh interface ip set address name="Ethernet0" static IP MASK [GATEWAY]
  netsh interface ip set address name="Ethernet0" dhcp
  netsh interface ip set dns name="Ethernet0" static SERVER
  ipconfig /release | /renew | /flushdns     nslookup NAME [SERVER]     curl http://HOST
  netsh interface set interface name="Ethernet0" admin=enabled|disabled`;
    case 'hostname':
      return dev.hostname;
    case 'cls':
      ctx.clear = true;
      return '';
    case 'ipconfig': {
      const all = args[0]?.toLowerCase() === '/all';
      const out = ['', 'Windows IP Configuration', ''];
      if (all) out.push(`   Host Name . . . . . . . . . . . . : ${dev.hostname}`, '');
      for (const i of dev.ifaces) {
        const up = operUp(topo, dev.id, i.name);
        out.push(`Ethernet adapter ${i.name}:`, '');
        if (!i.adminUp || !up) {
          out.push('   Media State . . . . . . . . . . . : Media disconnected', '');
          continue;
        }
        if (all) out.push(`   Physical Address. . . . . . . . . : ${i.mac.toUpperCase().replace(/:/g, '-')}`, `   DHCP Enabled. . . . . . . . . . . : ${i.dhcp ? 'Yes' : 'No'}`);
        if (i.ip) out.push(`   IPv4 Address. . . . . . . . . . . : ${i.ip}`, `   Subnet Mask . . . . . . . . . . . : ${prefixToMask(i.prefix!)}`);
        else out.push('   Autoconfiguration IPv4 Address. . : (none – no address configured)');
        out.splice(out.length - (i.ip ? 2 : 1), 0, ...ipconfig6(ctx, dev, i.name));
        const g6 = gateway6(ctx, dev);
        out.push(`   Default Gateway . . . . . . . . . : ${g6 ? g6 + '\n                                       ' : ''}${dev.gateway ?? ''}`);
        if (all && (dev.dns || dev.dns6)) out.push(`   DNS Servers . . . . . . . . . . . : ${[dev.dns6, dev.dns].filter(Boolean).join('\n                                       ')}`);
        if (all && i.dhcp6?.addr) out.push(`   DHCPv6 IAID . . . . . . . . . . . : ${parseInt(i.mac.slice(-5).replace(':', ''), 16)}`, `   DHCPv6 Client DUID. . . . . . . . : 00-03-00-01-${i.mac.replace(/:/g, '-').toUpperCase()}`);
        out.push('');
      }
      return out.join('\n');
    }
    case 'ping': {
      let target = args.filter((a, i) => !a.startsWith('-') && !['-n', '-l', '-w'].includes((args[i - 1] ?? '').toLowerCase())).pop();
      if (!target) return 'Usage: ping [-n count] target_name';
      if (looksV6(target) || args.includes('-6')) {
        if (!looksV6(target)) return `Ping request could not find host ${target}. Please check the name and try again.`;
        const ni = args.findIndex((a) => a.toLowerCase() === '-n');
        return windowsPing6(ctx, target, ni >= 0 ? Math.max(1, Math.min(10, Number(args[ni + 1]) || 4)) : 4);
      }
      if (!isValidIp(target)) {
        const r = resolveName(ctx, target);
        if ('err' in r) return `Ping request could not find host ${target}. Please check the name and try again.`;
        target = r.ip;
      }
      const nIdx = args.findIndex((a) => a.toLowerCase() === '-n');
      const count = nIdx >= 0 ? Math.max(1, Math.min(10, Number(args[nIdx + 1]) || 4)) : 4;
      const lk = lookupRoute(topo, dev, target);
      const r = ping(topo, dev.id, target);
      ctx.event = { kind: 'ping', dst: target, ok: r.ok, reason: r.reason, forward: r.forward, reply: r.reply };
      const out = ['', `Pinging ${target} with 32 bytes of data:`];
      if (!lk.ok && !dev.ifaces.some((i) => i.ip === target)) {
        for (let s = 0; s < count; s++) out.push('PING: transmit failed. General failure.');
        out.push('', `Ping statistics for ${target}:`, `    Packets: Sent = ${count}, Received = 0, Lost = ${count} (100% loss),`);
        return out.join('\n');
      }
      let recv = 0;
      if (r.ok) {
        const ttl = initialTtl(topo, r.forward.lastDeviceId!) - routersIn(topo, r.reply!.path);
        const q = pathQuality(topo, [...(r.forward.links ?? []), ...(r.reply?.links ?? [])]);
        const lost = lostProbes(count, q.loss);
        for (let s = 1; s <= count; s++) {
          const ms = Math.round((r.forward.path.length > 2 ? 1 + r.forward.path.length : 0) + q.latency * (0.7 + ((s * 13) % 7) / 10));
          out.push(lost.has(s) ? 'Request timed out.' : `Reply from ${target}: bytes=32 time${ms ? '=' + ms + 'ms' : '<1ms'} TTL=${ttl}`);
        }
        recv = count - lost.size;
      } else {
        const arpFail = r.forward.lastDeviceId === dev.id && /ARP/.test(r.reason ?? '');
        for (let s = 0; s < count; s++) out.push(arpFail ? `Reply from ${r.srcIp}: Destination host unreachable.` : 'Request timed out.');
        recv = arpFail ? count : 0; // Windows counts "destination unreachable" as received, a classic gotcha
      }
      out.push('', `Ping statistics for ${target}:`, `    Packets: Sent = ${count}, Received = ${recv}, Lost = ${count - recv} (${Math.round(((count - recv) / count) * 100)}% loss),`);
      return out.join('\n');
    }
    case 'tracert': {
      let target = args.find((a) => !a.startsWith('-'));
      if (!target) return 'Usage: tracert target_name';
      if (looksV6(target)) return windowsTrace6(ctx, target);
      if (!isValidIp(target)) {
        const r = resolveName(ctx, target);
        if ('err' in r) return `Unable to resolve target system name ${target}.`;
        target = r.ip;
      }
      const r = traceroute(topo, dev.id, target);
      ctx.event = { kind: 'traceroute', dst: target, ok: !!r.hops.at(-1)?.reached, reason: r.reason };
      const out = ['', `Tracing route to ${target} over a maximum of 30 hops`, ''];
      r.hops.forEach((h) => out.push(h.ip ? `  ${String(h.ttl).padStart(2)}    <1 ms    <1 ms    <1 ms  ${h.ip}` : `  ${String(h.ttl).padStart(2)}     *        *        *     Request timed out.`));
      out.push('', r.hops.at(-1)?.reached ? 'Trace complete.' : 'Trace incomplete.');
      return out.join('\n');
    }
    case 'arp': {
      const a0 = (args[0] ?? '').toLowerCase();
      if (a0 === '-d') {
        dev.arp = args[1] === '*' || !args[1] ? [] : dev.arp.filter((a) => a.ip !== args[1]);
        ctx.changed = true;
        return '';
      }
      if (a0 === '-a' || a0 === '-g') {
        if (!dev.arp.length) return 'No ARP Entries Found.';
        const i = dev.ifaces[0];
        return ['', `Interface: ${i.ip ?? '0.0.0.0'} --- 0x4`, '  Internet Address      Physical Address      Type', ...dev.arp.map((a) => `  ${a.ip.padEnd(22)}${a.mac.replace(/:/g, '-').padEnd(22)}dynamic`)].join('\n');
      }
      return 'Displays and modifies the IP-to-Physical address translation tables.\n\nARP -a | ARP -d inet_addr';
    }
    case 'route': {
      if ((args[0] ?? '').toLowerCase() !== 'print') return 'Usage: route print   (route add/delete are simulated in a later phase)';
      const t = routingTable(topo, dev);
      return ['IPv4 Route Table', '===========================================================================', 'Network Destination        Netmask          Gateway       Interface', ...t.map((r) => `${r.network.padStart(18)}  ${prefixToMask(r.prefix).padStart(15)}  ${(r.nextHop ?? 'On-link').padStart(15)}  ${getIface(dev, r.iface ?? dev.ifaces[0].name)?.ip ?? ''}`)].join('\n');
    }
    case 'netsh':
      return netsh(ctx, args);
    default:
      if (PLANNED_WIN.has(cmd)) return `'${cmd}' is not available on this simulated host yet (planned for a later phase). This host simulates networking commands only.`;
      return `'${tokens[0]}' is not recognized as an internal or external command,\noperable program or batch file.`;
  }
}

function netsh(ctx: CliCtx, args: string[]) {
  const { dev } = ctx;
  const v6 = netsh6(ctx, args);
  if (v6 !== undefined) return v6;
  const low = args.map((a) => a.toLowerCase());
  const nameArg = args.find((a) => a.toLowerCase().startsWith('name='));
  const name = nameArg ? nameArg.slice(5).replace(/"/g, '') : undefined;
  const find = () => dev.ifaces.find((i) => i.name.toLowerCase() === (name ?? '').toLowerCase());
  if (low[0] === 'interface' && (low[1] === 'ip' || low[1] === 'ipv4') && low[2] === 'set' && low[3] === 'address') {
    const iface = find();
    if (!iface) return `The filename, directory name, or volume label syntax is incorrect.\n(no interface named "${name ?? ''}" – this host has: ${dev.ifaces.map((i) => i.name).join(', ')})`;
    const rest = args.slice(4).filter((a) => !a.toLowerCase().startsWith('name='));
    const mode = (rest[0] ?? '').toLowerCase().replace('source=', '');
    if (mode === 'dhcp') {
      iface.dhcp = true;
      ctx.changed = true;
      const r = applyLease(ctx, iface.name);
      if (!r.ok) {
        iface.ip = apipa(iface.mac);
        iface.prefix = 16;
        delete dev.gateway;
      }
      return '';
    }
    if (mode !== 'static') return 'The syntax supplied for this command is not valid. Check help for the correct syntax.';
    const [ip, mask, gw] = rest.slice(1).map((v) => v.replace(/^(address|mask|gateway)=/i, ''));
    if (!ip || !isValidIp(ip)) return 'The syntax supplied for this command is not valid. Check help for the correct syntax.';
    const p = maskToPrefix(mask ?? '');
    if (p === null) return 'The parameter is incorrect. (invalid subnet mask)';
    if (gw && !isValidIp(gw)) return 'The parameter is incorrect. (invalid gateway)';
    iface.ip = ip;
    iface.prefix = p;
    iface.dhcp = false;
    if (gw) dev.gateway = gw;
    else delete dev.gateway;
    ctx.changed = true;
    return '';
  }
  if (low[0] === 'interface' && (low[1] === 'ip' || low[1] === 'ipv4') && low[2] === 'set' && (low[3] === 'dns' || low[3] === 'dnsservers')) {
    const ip = args.slice(4).find((a) => isValidIp(a.replace(/^address=/i, '')));
    if (!ip) return 'The syntax supplied for this command is not valid.';
    dev.dns = ip.replace(/^address=/i, '');
    ctx.changed = true;
    return '';
  }
  if (low[0] === 'interface' && low[1] === 'set' && low[2] === 'interface') {
    const iface = find();
    if (!iface) return 'The interface name is not valid.';
    const admin = low.find((a) => a.startsWith('admin='));
    if (!admin) return 'The syntax supplied for this command is not valid.';
    iface.adminUp = admin.endsWith('enabled') || admin.endsWith('enable');
    ctx.changed = true;
    return '';
  }
  if (low[0] === 'interface' && (low[1] === 'ip' || low[1] === 'ipv4') && low[2] === 'show' && (low[3] === 'config' || low[3] === 'addresses')) {
    return dev.ifaces
      .map((i) => `\nConfiguration for interface "${i.name}"\n    DHCP enabled:                         No\n    IP Address:                           ${i.ip ?? '(none)'}\n    Subnet Prefix:                        ${i.ip ? networkAddr(i.ip, i.prefix!) + '/' + i.prefix + ' (mask ' + prefixToMask(i.prefix!) + ')' : ''}\n    Default Gateway:                      ${dev.gateway ?? ''}`)
      .join('\n');
  }
  return 'The following command was not found: netsh ' + args.join(' ') + '\n(supported: netsh interface ip set address | set dns | show config; netsh interface set interface)';
}

export { ifaceStatus };
