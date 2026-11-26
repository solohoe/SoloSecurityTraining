// Phase 11: BIND resolver controls – named.conf.options is loaded when bind9/named (re)starts (or rndc reload),
// rndc flush/flushname/dumpdb manage the cache, named-checkconf validates the file. The resolver itself
// (recursion ACL, cache, forwarders, DNSSEC validation) lives in engine/services.ts.
import { COMMANDS, fail, isRoot, ok, type Sh } from './shell';
import type { LinuxSys } from '../../engine/types';

const C = COMMANDS;
export const BIND_OPTS = '/etc/bind/named.conf.options';

/** Parse the options block. Returns the live settings or an error string. */
export function parseBindOptions(text: string): { recursion: string[]; validation: boolean; forwarders: string[] } | string {
  const clean = text.replace(/\/\/.*$/gm, '').replace(/#.*$/gm, '').replace(/\/\*[\s\S]*?\*\//g, '');
  const open = (clean.match(/{/g) ?? []).length;
  const close = (clean.match(/}/g) ?? []).length;
  if (open !== close) return `${BIND_OPTS}: unbalanced braces ('{' ${open}, '}' ${close})`;
  if (!/options\s*{/.test(clean)) return `${BIND_OPTS}: no options { … }; block`;
  const list = (key: string) => {
    const m = clean.match(new RegExp(`${key}\\s*{([^}]*)}\\s*;`));
    return m ? m[1].split(';').map((x) => x.trim()).filter(Boolean) : undefined;
  };
  const rec = clean.match(/\brecursion\s+(yes|no)\s*;/);
  const val = clean.match(/\bdnssec-validation\s+(\S+?)\s*;/);
  if (val && !['auto', 'yes', 'no'].includes(val[1])) return `${BIND_OPTS}: dnssec-validation: invalid value '${val[1]}' (auto | yes | no)`;
  let recursion = list('allow-recursion') ?? ['localhost', 'localnets'];
  if (rec?.[1] === 'no') recursion = [];
  if (recursion.includes('none')) recursion = [];
  return { recursion, validation: !val || val[1] !== 'no', forwarders: list('forwarders') ?? [] };
}

function load(sh: Sh, flush: boolean): string | null {
  const s: LinuxSys = sh.sys;
  const text = s.fs[BIND_OPTS]?.c;
  if (text === undefined) return `${BIND_OPTS}: file not found`;
  const p = parseBindOptions(text);
  if (typeof p === 'string') return p;
  // "localnets" = the networks this server is directly attached to
  const nets = sh.cli.dev.ifaces.filter((i) => i.ip && i.prefix !== undefined).map((i) => `${i.ip!.split('.').map((o, k) => (k * 8 >= i.prefix! ? '0' : o)).join('.')}/${i.prefix}`);
  s.bindLive = { ...p, recursion: p.recursion.flatMap((x) => (x === 'localnets' ? nets : [x])) };
  if (flush) s.dnsCache = [];
  sh.cli.changed = true;
  return null;
}

const baseSystemctl = C.systemctl;
C.systemctl = (sh, a, stdin) => {
  const op = a.find((x) => !x.startsWith('-'));
  const isBind = a.some((x) => /^(bind9|named)(\.service)?$/.test(x));
  if (isBind && isRoot(sh) && ['restart', 'start', 'reload'].includes(op ?? '')) {
    const err = load(sh, op !== 'reload');
    if (err) return fail(`Job for named.service failed because the control process exited with error code.\nSee "journalctl -xeu named.service" for details.\n(simulator: ${err})`);
  }
  return baseSystemctl(sh, a, stdin);
};

C['named-checkconf'] = (sh) => {
  const text = sh.sys.fs[BIND_OPTS]?.c;
  if (text === undefined) return fail(`${BIND_OPTS}: file not found`);
  const p = parseBindOptions(text);
  return typeof p === 'string' ? fail(p) : ok();
};

C.rndc = (sh, a) => {
  if (!isRoot(sh)) return fail('rndc: neither /etc/bind/rndc.conf nor /etc/bind/rndc.key was readable (try sudo)');
  const s: LinuxSys = sh.sys;
  if (!s.bindLive) return fail('rndc: connect failed: 127.0.0.1#953: connection refused\n(simulator: the BIND resolver is not running – sudo systemctl start bind9)');
  const sub = a[0];
  if (sub === 'flush') {
    s.dnsCache = [];
    sh.cli.changed = true;
    return ok();
  }
  if (sub === 'flushname') {
    if (!a[1]) return fail('rndc: flushname requires a name');
    s.dnsCache = (s.dnsCache ?? []).filter((c) => c.name !== a[1].toLowerCase().replace(/\.$/, ''));
    sh.cli.changed = true;
    return ok();
  }
  if (sub === 'reload' || sub === 'reconfig') {
    const err = load(sh, false);
    return err ? fail(`rndc: '${sub}' failed: ${err}`) : ok(sub === 'reload' ? 'server reload successful\n' : '');
  }
  if (sub === 'dumpdb') {
    const lines = [';', '; Cache dump of view \'_default\' (cache _default)', ';', '$DATE 20261126120000', ...(s.dnsCache ?? []).map((c) => `${c.name}.\t\t${c.forged ? 86400 : 300}\tIN A\t${c.ip}${c.validated ? '\t; secure' : ''}`)];
    for (const d of ['/var/cache', '/var/cache/bind']) s.fs[d] ??= { t: 'd', mode: 0o775, uid: 0, gid: 0, m: s.clock };
    s.fs['/var/cache/bind/named_dump.db'] = { t: 'f', mode: 0o644, uid: 0, gid: 0, c: lines.join('\n') + '\n', m: s.clock };
    sh.cli.changed = true;
    return ok();
  }
  if (sub === 'status') return ok(`version: BIND 9.18 (simulated)\nserver is up and running\nrecursion clients: ${(s.bindLive.recursion.join(' ') || 'none')}\ndnssec-validation: ${s.bindLive.validation ? 'yes' : 'no'}\ncache entries: ${(s.dnsCache ?? []).length}\n`);
  return fail('rndc: supported here: flush | flushname NAME | reload | reconfig | dumpdb -cache | status');
};
