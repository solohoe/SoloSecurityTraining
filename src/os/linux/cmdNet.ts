// netplan: persistent network configuration (YAML) applied to the host's interfaces.
import type { Device, LinuxSys } from '../../engine/types';
import { parseCidr } from '../../engine/ip';
import { COMMANDS, fail, isRoot, ok } from './shell';
import { children } from './sys';

export interface NetplanCfg {
  iface?: string;
  dhcp?: boolean;
  addr?: { ip: string; prefix: number };
  gateway?: string;
  dns?: string[];
}

/** Parse the subset of netplan YAML used in labs (ethernets → one interface). Returns an error string for bad YAML. */
export function parseNetplan(text: string): NetplanCfg | string {
  const lines = text.split('\n').filter((l) => l.trim() && !l.trim().startsWith('#'));
  if (!lines.some((l) => /^network:\s*$/.test(l))) return 'missing top-level "network:" key';
  if (lines.some((l) => /\t/.test(l))) return 'tabs are not allowed in YAML – indent with spaces';
  const cfg: NetplanCfg = {};
  const ifm = text.match(/ethernets:\s*\n\s+([A-Za-z0-9]+):/);
  if (!ifm) return 'no interface under "ethernets:"';
  cfg.iface = ifm[1];
  if (/dhcp4:\s*(true|yes)/.test(text)) cfg.dhcp = true;
  const inline = text.match(/addresses:\s*\[\s*([0-9./]+)\s*\]/);
  const list = text.match(/addresses:\s*\n\s*-\s*([0-9./]+)/);
  const a = inline?.[1] ?? list?.[1];
  if (a) {
    const c = parseCidr(a);
    if (!c) return `invalid address "${a}" (use A.B.C.D/NN)`;
    cfg.addr = c;
  }
  const gw4 = text.match(/gateway4:\s*([0-9.]+)/);
  const via = text.match(/-\s*to:\s*(?:default|0\.0\.0\.0\/0)\s*\n\s*via:\s*([0-9.]+)/);
  cfg.gateway = via?.[1] ?? gw4?.[1];
  const ns = text.match(/nameservers:\s*\n\s*addresses:\s*\[([^\]]*)\]/) ?? text.match(/nameservers:\s*\n\s*addresses:\s*\n((?:\s*-\s*[0-9.]+\s*\n?)+)/);
  if (ns) cfg.dns = ns[1].split(/[,\n-]/).map((x) => x.trim()).filter(Boolean);
  if (!cfg.dhcp && !cfg.addr) return 'interface has neither dhcp4: true nor addresses';
  return cfg;
}

export function netplanFiles(s: LinuxSys) {
  return children(s, '/etc/netplan').filter((f) => f.endsWith('.yaml')).map((f) => `/etc/netplan/${f}`);
}

/** Apply the persistent config to the device (what a reboot or "netplan apply" does). */
export function applyNetplan(d: Device): string | null {
  const s = d.sys!;
  const files = netplanFiles(s);
  if (!files.length) return 'No netplan configuration found in /etc/netplan';
  for (const f of files) {
    const cfg = parseNetplan(s.fs[f].c ?? '');
    if (typeof cfg === 'string') return `${f}: ${cfg}`;
    const i = d.ifaces.find((x) => x.name === cfg.iface);
    if (!i) return `${f}: interface "${cfg.iface}" does not exist (this host has ${d.ifaces.map((x) => x.name).join(', ')})`;
    if (cfg.addr) Object.assign(i, { ip: cfg.addr.ip, prefix: cfg.addr.prefix, dhcp: false, adminUp: true });
    if (cfg.gateway) d.gateway = cfg.gateway;
    else if (!cfg.dhcp) delete d.gateway;
    if (cfg.dns?.length) d.dns = cfg.dns[0];
  }
  return null;
}

COMMANDS.netplan = (sh, a) => {
  const op = a[0];
  if (op === 'get') return ok(netplanFiles(sh.sys).map((f) => sh.sys.fs[f].c).join('\n'));
  if (op !== 'apply' && op !== 'try' && op !== 'generate') return fail('usage: netplan [apply|try|generate|get]');
  if (!isRoot(sh)) return fail('Permission denied (you need to be root to apply netplan configuration)');
  for (const f of netplanFiles(sh.sys)) if ((sh.sys.fs[f].mode & 0o077) !== 0) sh.vars.__warn = `** (generate:1234): WARNING **: Permissions for ${f} are too open. Netplan configuration should NOT be accessible by others.\n`;
  const err = applyNetplan(sh.cli.dev);
  if (err) return fail(`Error in network definition ${err}`);
  sh.cli.changed = true;
  const w = sh.vars.__warn ?? '';
  delete sh.vars.__warn;
  return ok(w + (op === 'try' ? 'Configuration accepted.\n' : op === 'generate' ? '' : ''));
};
