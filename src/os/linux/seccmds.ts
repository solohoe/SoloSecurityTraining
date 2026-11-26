// Phase 4 security commands for the simulated Linux OS: iptables, sysctl, hashing, openssl, TOTP,
// restic, nginx TLS, CA trust store, a vulnerability scanner and versioned package upgrades.
import type { Device } from '../../engine/types';
import { COMMANDS, fail, isRoot, ok, readFile, writeFile, type Out, type Sh } from './shell';
import { PKGS } from './cmdSystem';
import { base32Encode, hex, md5, sha1, sha256, totp } from './hash';
import { iptCommand, iptRestore, iptSave } from './iptables';
import { certDates, certsIn, certText, cnOf, csrIn, decryptText, encryptText, fingerprint, fmtSubj, issue, keyIn, newKey, nginxLoad, nginxTest, parsePem, pem, pkDecrypt, pkEncrypt, pubOf, signText, tlsHandshake, TRUST_BUNDLE, verifyChain, verifySig, type CertObj } from './pki';
import { restic } from './restic';
import { reallyVulnerable, scanHost, VULNDB } from './vulnscan';
import { children, log, userByName } from './sys';

const C = COMMANDS;
const NEED_ROOT = (cmd: string) => fail(`${cmd}: Permission denied (you must be root – use sudo)`, 4);
const read = (sh: Sh, p: string): string | Out => {
  const r = readFile(sh, p);
  return 'e' in r ? fail(`Can't open "${p}" for reading, ${r.e.replace(/^.*: /, '')}`) : r.c;
};
const isOut = (x: unknown): x is Out => typeof x === 'object' && x !== null && 'code' in x;

Object.assign(PKGS, {
  samba: { name: 'smbd', description: 'Samba SMB Daemon', exec: '/usr/sbin/smbd --foreground --no-process-group', port: 445, proto: 'tcp' },
  snmpd: { name: 'snmpd', description: 'Simple Network Management Protocol (SNMP) Daemon', exec: '/usr/sbin/snmpd -LOw -f', port: 161, proto: 'udp' },
  restic: { bin: 'restic' },
  'libpam-google-authenticator': { bin: 'google-authenticator' },
  oathtool: { bin: 'oathtool' },
  'iptables-persistent': { name: 'netfilter-persistent', description: 'netfilter persistent configuration', exec: '/usr/sbin/netfilter-persistent start' },
  suricata: { name: 'suricata', description: 'Suricata IDS/IDP daemon', exec: '/usr/bin/suricata -D --af-packet -c /etc/suricata/suricata.yaml' },
  cups: { name: 'cups', description: 'CUPS Scheduler', exec: '/usr/sbin/cupsd -l', port: 631, proto: 'tcp' },
  'avahi-daemon': { name: 'avahi-daemon', description: 'Avahi mDNS/DNS-SD Stack', exec: '/usr/sbin/avahi-daemon -s', port: 5353, proto: 'udp' },
  rpcbind: { name: 'rpcbind', description: 'RPC bind portmap service', exec: '/sbin/rpcbind -f -w', port: 111, proto: 'tcp' },
});

// ---------------- iptables ----------------
C.iptables = (sh, a) => {
  if (!isRoot(sh)) return fail('iptables v1.8.10 (nf_tables): Could not fetch rule set generation id: Permission denied (you must be root)', 4);
  const r = iptCommand(sh.sys, a);
  sh.cli.changed = true;
  return r.err ? fail(r.err, r.err.startsWith('iptables: Bad rule') ? 1 : 2) : ok(r.out ?? '');
};
C.ip6tables = () => fail('ip6tables: IPv6 filtering is not simulated (use iptables for IPv4)');
C['iptables-save'] = (sh) => (isRoot(sh) ? ok(iptSave(sh.sys)) : NEED_ROOT('iptables-save'));
C['iptables-restore'] = (sh, a, stdin) => {
  if (!isRoot(sh)) return NEED_ROOT('iptables-restore');
  let text = stdin;
  const f = a.find((x) => !x.startsWith('-'));
  if (f) {
    const t = read(sh, f);
    if (isOut(t)) return t;
    text = t;
  }
  if (a.includes('-t') || a.includes('--test')) {
    const copy = { ...sh.sys, ipt: undefined };
    const r = iptRestore(copy, text);
    return r.err ? fail(r.err) : ok();
  }
  const r = iptRestore(sh.sys, text);
  sh.cli.changed = true;
  return r.err ? fail(r.err) : ok();
};
C['netfilter-persistent'] = (sh, a) => {
  if (!isRoot(sh)) return NEED_ROOT('netfilter-persistent');
  if (!sh.sys.installed.includes('iptables-persistent')) return fail('netfilter-persistent: command not found (apt install iptables-persistent)', 127);
  if (a[0] === 'save') {
    if (!sh.sys.fs['/etc/iptables']) sh.sys.fs['/etc/iptables'] = { t: 'd', mode: 0o755, uid: 0, gid: 0, m: sh.sys.clock };
    writeFile(sh, '/etc/iptables/rules.v4', iptSave(sh.sys));
    return ok('run-parts: executing /usr/share/netfilter-persistent/plugins.d/15-ip4tables save\n');
  }
  if (a[0] === 'reload' || a[0] === 'start') {
    const t = sh.sys.fs['/etc/iptables/rules.v4']?.c;
    if (t === undefined) return fail('Warning: skipping IPv4 (no rules to load)');
    const r = iptRestore(sh.sys, t);
    sh.cli.changed = true;
    return r.err ? fail(r.err) : ok('run-parts: executing /usr/share/netfilter-persistent/plugins.d/15-ip4tables start\n');
  }
  return fail('Usage: netfilter-persistent {start|stop|restart|reload|flush|save}');
};

// ---------------- sysctl ----------------
export const SYSCTL_DEFAULTS: Record<string, string> = {
  'net.ipv4.ip_forward': '0',
  'net.ipv4.conf.all.rp_filter': '2',
  'net.ipv4.conf.all.accept_redirects': '1',
  'net.ipv4.conf.all.send_redirects': '1',
  'net.ipv4.conf.all.accept_source_route': '0',
  'net.ipv4.conf.all.log_martians': '0',
  'net.ipv4.tcp_syncookies': '1',
  'net.ipv4.icmp_echo_ignore_broadcasts': '1',
  'kernel.randomize_va_space': '2',
  'kernel.kptr_restrict': '1',
  'kernel.dmesg_restrict': '1',
  'fs.suid_dumpable': '0',
  'fs.protected_symlinks': '1',
  'fs.protected_hardlinks': '1',
};
export const sysctlGet = (s: { sysctl?: Record<string, string> }, k: string) => s.sysctl?.[k] ?? SYSCTL_DEFAULTS[k];
function sysctlFiles(sh: Sh): string[] {
  return ['/etc/sysctl.conf', ...children(sh.sys, '/etc/sysctl.d').filter((f) => f.endsWith('.conf')).sort().map((f) => `/etc/sysctl.d/${f}`)];
}
function applyLine(sh: Sh, line: string, out: string[]): string | null {
  const l = line.replace(/#.*$/, '').trim();
  if (!l) return null;
  const m = l.match(/^([\w.]+)\s*=\s*(\S+)$/);
  if (!m) return `sysctl: ${l}: invalid line`;
  const k = m[1].replace(/\//g, '.');
  if (!(k in SYSCTL_DEFAULTS)) return `sysctl: cannot stat /proc/sys/${k.replace(/\./g, '/')}: No such file or directory`;
  (sh.sys.sysctl ??= {})[k] = m[2];
  out.push(`${k} = ${m[2]}`);
  return null;
}
C.sysctl = (sh, a) => {
  const out: string[] = [];
  if (a.includes('-a')) return ok(Object.keys(SYSCTL_DEFAULTS).sort().map((k) => `${k} = ${sysctlGet(sh.sys, k)}`).join('\n') + '\n');
  if (a.includes('-p') || a.includes('--system')) {
    if (!isRoot(sh)) return fail('sysctl: permission denied on key (run with sudo)');
    const fi = a.indexOf('-p');
    const files = a.includes('--system') ? sysctlFiles(sh) : [a[fi + 1] && !a[fi + 1].startsWith('-') ? a[fi + 1] : '/etc/sysctl.conf'];
    const errs: string[] = [];
    for (const f of files) {
      const t = sh.sys.fs[f]?.c;
      if (t === undefined) {
        if (!a.includes('--system')) errs.push(`sysctl: cannot open "${f}": No such file or directory`);
        continue;
      }
      if (a.includes('--system')) out.push(`* Applying ${f} ...`);
      for (const line of t.split('\n')) {
        const e = applyLine(sh, line, out);
        if (e) errs.push(e);
      }
    }
    sh.cli.changed = true;
    return { out: out.length ? out.join('\n') + '\n' : '', err: errs.length ? errs.join('\n') + '\n' : '', code: errs.length ? 255 : 0 };
  }
  const w = a.includes('-w');
  const keys = a.filter((x) => !x.startsWith('-'));
  if (!keys.length) return fail('Usage: sysctl [-w] key[=value] | -p [file] | --system | -a');
  const errs: string[] = [];
  for (const k of keys) {
    if (k.includes('=')) {
      if (!isRoot(sh)) return fail(`sysctl: permission denied on key "${k.split('=')[0]}"`);
      const e = applyLine(sh, k, out);
      if (e) errs.push(e);
      sh.cli.changed = true;
    } else if (w) errs.push(`sysctl: "${k}" must be of the form name=value`);
    else if (!(k in SYSCTL_DEFAULTS)) errs.push(`sysctl: cannot stat /proc/sys/${k.replace(/\./g, '/')}: No such file or directory`);
    else out.push(`${k} = ${sysctlGet(sh.sys, k)}`);
  }
  return { out: out.length ? out.join('\n') + '\n' : '', err: errs.length ? errs.join('\n') + '\n' : '', code: errs.length ? 255 : 0 };
};

// ---------------- hashing ----------------
function hashCmd(name: string, fn: (s: string) => Uint8Array) {
  return (sh: Sh, a: string[], stdin: string): Out => {
    if (a.includes('-c') || a.includes('--check')) {
      const f = a.find((x) => !x.startsWith('-'));
      const list = f ? read(sh, f) : stdin;
      if (isOut(list)) return list;
      const out: string[] = [];
      let bad = 0;
      let missing = 0;
      for (const line of list.split('\n')) {
        const m = line.match(/^([0-9a-f]+)\s+\*?(.+)$/i);
        if (!m) continue;
        const r = readFile(sh, m[2].trim());
        if ('e' in r) {
          out.push(`${name}: ${m[2]}: No such file or directory\n${m[2]}: FAILED open or read`);
          missing++;
          continue;
        }
        const good = hex(fn(r.c)) === m[1].toLowerCase();
        if (!good) bad++;
        if (!a.includes('--quiet') || !good) out.push(`${m[2]}: ${good ? 'OK' : 'FAILED'}`);
      }
      const warn = [bad ? `${name}: WARNING: ${bad} computed checksum${bad > 1 ? 's' : ''} did NOT match` : '', missing ? `${name}: WARNING: ${missing} listed file${missing > 1 ? 's' : ''} could not be read` : ''].filter(Boolean);
      return { out: out.join('\n') + '\n', err: warn.length ? warn.join('\n') + '\n' : '', code: bad || missing ? 1 : 0 };
    }
    const files = a.filter((x) => !x.startsWith('-'));
    if (!files.length) return ok(`${hex(fn(stdin))}  -\n`);
    const out: string[] = [];
    const errs: string[] = [];
    for (const f of files) {
      const r = readFile(sh, f);
      if ('e' in r) errs.push(`${name}: ${r.e}`);
      else out.push(`${hex(fn(r.c))}  ${f}`);
    }
    return { out: out.length ? out.join('\n') + '\n' : '', err: errs.length ? errs.join('\n') + '\n' : '', code: errs.length ? 1 : 0 };
  };
}
C.sha256sum = hashCmd('sha256sum', (s) => sha256(s));
C.sha1sum = hashCmd('sha1sum', (s) => sha1(s));
C.md5sum = hashCmd('md5sum', (s) => md5(s));

// ---------------- openssl ----------------
const opt = (a: string[], ...k: string[]) => {
  for (const x of k) {
    const i = a.indexOf(x);
    if (i >= 0) return a[i + 1];
  }
  return undefined;
};
const seedFor = (sh: Sh, extra: string) => `${sh.cli.dev.hostname}:${extra}:${sh.sys.clock++}`;
function passOf(sh: Sh, spec?: string): string | Out {
  if (!spec) return fail('(simulator: interactive passphrase prompts are not available – use -pass pass:SECRET, -pass file:PATH or -pass env:VAR)');
  if (spec.startsWith('pass:')) return spec.slice(5);
  if (spec.startsWith('env:')) return sh.vars[spec.slice(4)] ?? '';
  if (spec.startsWith('file:')) {
    const t = read(sh, spec.slice(5));
    return isOut(t) ? t : t.split('\n')[0];
  }
  return fail(`Invalid password argument "${spec}"`);
}
function outOrWrite(sh: Sh, a: string[], text: string, mode?: number): Out {
  const o = opt(a, '-out');
  if (!o) return ok(text);
  const e = writeFile(sh, o, text, false, mode);
  return e ? fail(`Could not open file or uri for output ${o}\n${e}`) : ok();
}
function inText(sh: Sh, a: string[], stdin: string): string | Out {
  const f = opt(a, '-in');
  return f ? read(sh, f) : stdin;
}
const SUB: Record<string, (sh: Sh, a: string[], stdin: string) => Out> = {
  version: () => ok('OpenSSL 3.0.13 30 Jan 2024 (Library: OpenSSL 3.0.13 30 Jan 2024) (simulated)\n'),
  rand: (sh, a) => {
    const n = Number(a.filter((x) => /^\d+$/.test(x)).pop() ?? 16);
    let bytes = new Uint8Array();
    for (let i = 0; bytes.length < n; i++) bytes = new Uint8Array([...bytes, ...sha256(seedFor(sh, `rand${i}`))]);
    bytes = bytes.slice(0, n);
    const t = a.includes('-hex') ? hex(bytes) : a.includes('-base64') ? btoa(String.fromCharCode(...bytes)) : hex(bytes);
    return outOrWrite(sh, a, t + '\n');
  },
  dgst: (sh, a, stdin) => {
    const alg = a.includes('-sha1') ? 'sha1' : a.includes('-md5') ? 'md5' : 'sha256';
    const files = a.filter((x, i) => !x.startsWith('-') && !['-sign', '-verify', '-signature', '-out', '-prverify'].includes(a[i - 1]));
    const sign = opt(a, '-sign');
    const ver = opt(a, '-verify');
    const data = files[0] ? read(sh, files[0]) : stdin;
    if (isOut(data)) return data;
    if (sign) {
      const kt = read(sh, sign);
      if (isOut(kt)) return kt;
      const k = keyIn(kt);
      if (!k || k.k !== 'priv') return fail(`Could not read private key from ${sign}`);
      return outOrWrite(sh, a, signText(data, k) + '\n');
    }
    if (ver) {
      const kt = read(sh, ver);
      if (isOut(kt)) return kt;
      const k = keyIn(kt);
      const sf = opt(a, '-signature');
      if (!k || !sf) return fail('dgst: -verify needs a public key and -signature FILE');
      const sig = read(sh, sf);
      if (isOut(sig)) return sig;
      return verifySig(data, sig, k) ? ok('Verified OK\n') : fail('Verification failure\n40D7C6B4A17F0000:error:02000068:rsa routines:ossl_rsa_verify:bad signature');
    }
    const h = alg === 'sha1' ? sha1(data) : alg === 'md5' ? md5(data) : sha256(data);
    return ok(`${alg === 'sha256' ? 'SHA2-256' : alg.toUpperCase()}(${files[0] ?? 'stdin'})= ${hex(h)}\n`);
  },
  enc: (sh, a, stdin) => {
    const cipher = a.find((x) => /^-(aes|des|chacha|bf|rc4)/i.test(x));
    if (!cipher) return fail('enc: specify a cipher, e.g. -aes-256-cbc');
    if (/des|rc4|bf/i.test(cipher)) return fail(`Error setting cipher ${cipher.slice(1).toUpperCase()}\n(simulator: legacy ciphers are disabled in OpenSSL 3 – use -aes-256-cbc or -aes-256-gcm)`);
    const pass = passOf(sh, opt(a, '-pass', '-k') ? (opt(a, '-pass') ?? `pass:${opt(a, '-k')}`) : undefined);
    if (isOut(pass)) return pass;
    const input = inText(sh, a, stdin);
    if (isOut(input)) return input;
    const warn = a.includes('-pbkdf2') || a.includes('-iter') ? '' : '*** WARNING : deprecated key derivation used.\nUsing -iter or -pbkdf2 would be better.\n';
    if (a.includes('-d')) {
      const r = decryptText(input, pass);
      if (!r.ok) return fail(r.err);
      const o = outOrWrite(sh, a, r.text, 0o600);
      return { ...o, err: warn + o.err };
    }
    const salt = hex(sha256(seedFor(sh, 'salt'))).slice(0, 16);
    const o = outOrWrite(sh, a, encryptText(input, pass, salt), 0o600);
    return { ...o, err: warn + o.err };
  },
  genrsa: (sh, a) => {
    const bits = Number(a.filter((x) => /^\d+$/.test(x)).pop() ?? 2048);
    if (bits < 2048) return fail('Warning: It is not recommended to use less than 2048 bits for RSA keys.\n(simulator: refused – use 2048 or more)');
    return outOrWrite(sh, a, pem(newKey(seedFor(sh, opt(a, '-out') ?? 'k'), 'RSA', bits)), 0o600);
  },
  genpkey: (sh, a) => {
    const alg = (opt(a, '-algorithm') ?? '').toUpperCase();
    if (!['RSA', 'ED25519', 'EC'].includes(alg)) return fail(`genpkey: Error initializing ${alg || '(none)'} context\n(simulated: -algorithm RSA | ED25519 | EC)`);
    const bits = Number(opt(a, '-pkeyopt')?.split(':')[1] ?? 2048);
    return outOrWrite(sh, a, pem(newKey(seedFor(sh, opt(a, '-out') ?? 'k'), alg as 'RSA', bits)), 0o600);
  },
  pkey: (sh, a, stdin) => {
    const t = inText(sh, a, stdin);
    if (isOut(t)) return t;
    const k = keyIn(t);
    if (!k) return fail('Could not read key from input\n(simulator: not a key file)');
    if (a.includes('-pubout')) return outOrWrite(sh, a, pem(pubOf(k)));
    if (a.includes('-text') || a.includes('-noout')) return ok(`${k.alg === 'RSA' ? 'Private-Key' : k.alg + ' Private-Key'}: (${k.bits} bit${k.alg === 'RSA' ? ', 2 primes' : ''})\n(simulated key id ${k.id.slice(0, 16)}…)\n`);
    return outOrWrite(sh, a, pem(k), 0o600);
  },
  rsa: (sh, a, stdin) => SUB.pkey(sh, a, stdin),
  pkeyutl: (sh, a, stdin) => {
    const kf = opt(a, '-inkey');
    if (!kf) return fail('pkeyutl: no key given (-inkey file)');
    const kt = read(sh, kf);
    if (isOut(kt)) return kt;
    const k = keyIn(kt) ?? (certsIn(kt)[0] ? ({ k: 'pub', alg: 'RSA', bits: 2048, id: certsIn(kt)[0].pub } as const) : undefined);
    if (!k) return fail(`Could not read key from ${kf}`);
    const input = inText(sh, a, stdin);
    if (isOut(input)) return input;
    if (a.includes('-encrypt')) return outOrWrite(sh, a, pkEncrypt(input, { ...k, k: 'pub' }));
    if (a.includes('-decrypt')) {
      if (k.k !== 'priv') return fail('pkeyutl: decryption needs the PRIVATE key');
      const r = pkDecrypt(input, k);
      return r.ok ? outOrWrite(sh, a, r.text, 0o600) : fail(r.err);
    }
    return fail('pkeyutl: specify -encrypt or -decrypt (signing: use openssl dgst -sign)');
  },
  req: (sh, a) => {
    let key = opt(a, '-key') ? keyIn(((t) => (isOut(t) ? undefined : t))(read(sh, opt(a, '-key')!))) : undefined;
    if (opt(a, '-key') && !key) return fail(`Could not read private key from ${opt(a, '-key')}`);
    if (!key && opt(a, '-newkey')) {
      const [alg, bits] = opt(a, '-newkey')!.split(':');
      key = newKey(seedFor(sh, opt(a, '-keyout') ?? 'req'), alg.toUpperCase() === 'ED25519' ? 'ED25519' : 'RSA', Number(bits ?? 2048));
      const ko = opt(a, '-keyout');
      if (!ko) return fail('req: -newkey needs -keyout FILE');
      if (!a.includes('-nodes') && !a.includes('-noenc')) return fail('(simulator: encrypting the new key needs an interactive passphrase – add -noenc (or -nodes))');
      const e = writeFile(sh, ko, pem(key), false, 0o600);
      if (e) return fail(e);
    }
    if (!key) return fail('req: specify -key FILE or -newkey rsa:2048 -keyout FILE -noenc');
    const subj = opt(a, '-subj');
    if (!subj) return fail('(simulator: interactive prompts are not available – pass -subj "/C=US/O=Org/CN=name")');
    if (!/CN=/.test(subj)) return fail('req: the subject needs a common name (…/CN=name)');
    const san = (a.map((x, i) => (a[i - 1] === '-addext' && /^subjectAltName\s*=/.test(x) ? x : '')).find(Boolean) ?? '').replace(/^subjectAltName\s*=\s*/, '').split(',').filter(Boolean).map((x) => x.trim().replace(/^DNS:/i, ''));
    if (a.includes('-x509')) {
      const days = Number(opt(a, '-days') ?? 30);
      const c = issue({ subj, san, pub: key.id, alg: key.alg, bits: key.bits, issuer: 'self', issuerKey: key, nb: sh.sys.clock, days, ca: true, serial: hex(sha256(seedFor(sh, 'serial'))).slice(0, 16) });
      return outOrWrite(sh, a, pem(c));
    }
    return outOrWrite(sh, a, pem({ k: 'csr', subj, san, pub: key.id, alg: key.alg, bits: key.bits }));
  },
  x509: (sh, a, stdin) => {
    const input = inText(sh, a, stdin);
    if (isOut(input)) return input;
    if (a.includes('-req')) {
      const csr = csrIn(input);
      if (!csr) return fail('x509: unable to load certificate request (input is not a CSR)');
      const caF = opt(a, '-CA');
      const caKF = opt(a, '-CAkey');
      const sk = opt(a, '-signkey', '-key');
      let issuer: CertObj | 'self';
      let ikey;
      if (caF) {
        const ct = read(sh, caF);
        if (isOut(ct)) return ct;
        issuer = certsIn(ct)[0];
        if (!issuer) return fail(`Could not read CA certificate from ${caF}`);
        if (!caKF) return fail('x509: -CA needs -CAkey FILE');
        const kt = read(sh, caKF);
        if (isOut(kt)) return kt;
        ikey = keyIn(kt);
        if (!ikey || ikey.k !== 'priv') return fail(`Could not read CA private key from ${caKF}`);
        if (ikey.id !== issuer.pub) return fail('Warning: CA private key does not match CA certificate\nx509: key values mismatch');
      } else if (sk) {
        const kt = read(sh, sk);
        if (isOut(kt)) return kt;
        ikey = keyIn(kt);
        if (!ikey) return fail(`Could not read key from ${sk}`);
        issuer = 'self';
      } else return fail('x509: -req needs -CA/-CAkey or -signkey');
      let san: string[] = [];
      let ca = false;
      if (a.includes('-copy_extensions') && opt(a, '-copy_extensions') !== 'none') san = csr.san;
      const ext = opt(a, '-extfile');
      if (ext) {
        const et = read(sh, ext);
        if (isOut(et)) return et;
        const sm = et.match(/subjectAltName\s*=\s*(.+)/);
        if (sm) san = sm[1].split(',').map((x) => x.trim().replace(/^DNS:/i, ''));
        if (/basicConstraints\s*=.*CA:TRUE/i.test(et)) ca = true;
      }
      const days = Number(opt(a, '-days') ?? 30);
      const c = issue({ subj: csr.subj, san, pub: csr.pub, alg: csr.alg, bits: csr.bits, issuer, issuerKey: ikey, nb: sh.sys.clock, days, ca, serial: hex(sha256(seedFor(sh, 'serial'))).slice(0, 16) });
      const o = outOrWrite(sh, a, pem(c));
      return { ...o, err: `Certificate request self-signature ok\nsubject=${fmtSubj(csr.subj)}\n` + o.err };
    }
    const c = certsIn(input)[0];
    if (!c) return fail('Could not read certificate from input\nUnable to load certificate');
    const parts: string[] = [];
    if (a.includes('-text')) parts.push(certText(c));
    if (a.includes('-subject')) parts.push(`subject=${fmtSubj(c.subj)}`);
    if (a.includes('-issuer')) parts.push(`issuer=${fmtSubj(c.issuer)}`);
    if (a.includes('-dates')) parts.push(certDates(c));
    if (a.includes('-enddate')) parts.push(certDates(c).split('\n')[1]);
    if (a.includes('-serial')) parts.push(`serial=${c.serial.toUpperCase()}`);
    if (a.includes('-fingerprint')) parts.push(`sha256 Fingerprint=${fingerprint(c)}`);
    if (a.includes('-pubkey')) parts.push(pem({ k: 'pub', alg: c.alg as 'RSA', bits: c.bits, id: c.pub }).trim());
    const ext = opt(a, '-ext');
    if (ext && /subjectAltName/.test(ext)) parts.push(c.san.length ? `X509v3 Subject Alternative Name:\n    ${c.san.map((s) => `DNS:${s}`).join(', ')}` : 'No extensions matched with -ext subjectAltName');
    const ce = opt(a, '-checkend');
    if (ce !== undefined) return sh.sys.clock + Number(ce) * 1000 > c.na ? fail('Certificate will expire') : ok('Certificate will not expire\n');
    if (!a.includes('-noout')) parts.push(pem(c).trim());
    return ok(parts.join('\n') + '\n');
  },
  verify: (sh, a) => {
    const caF = opt(a, '-CAfile');
    const unF = opt(a, '-untrusted');
    const files = a.filter((x, i) => !x.startsWith('-') && !['-CAfile', '-untrusted', '-verify_hostname'].includes(a[i - 1]));
    const trusted = caF ? certsIn(((t) => (isOut(t) ? '' : t))(read(sh, caF))) : certsIn(sh.sys.fs[TRUST_BUNDLE]?.c);
    const unt = unF ? certsIn(((t) => (isOut(t) ? '' : t))(read(sh, unF))) : [];
    const out: string[] = [];
    let bad = false;
    for (const f of files) {
      const t = read(sh, f);
      if (isOut(t)) return t;
      const [leaf, ...more] = certsIn(t);
      if (!leaf) return fail(`Could not read certificate from ${f}`);
      const v = verifyChain(leaf, [...more, ...unt], trusted, sh.sys.clock, opt(a, '-verify_hostname'));
      if (v.ok) out.push(`${f}: OK`);
      else {
        bad = true;
        const at = v.chain[Math.min(v.depth, v.chain.length - 1)];
        out.push(`${v.code === 62 ? 'CN' : 'C'} = ${cnOf(at.subj)}\nerror ${v.code} at ${v.depth} depth lookup: ${v.msg}\nerror ${f}: verification failed`);
      }
    }
    return bad ? { out: '', err: out.join('\n') + '\n', code: 2 } : ok(out.join('\n') + '\n');
  },
  s_client: (sh, a) => {
    const conn = opt(a, '-connect');
    if (!conn) return fail('s_client: -connect host:port is required');
    const [host, p = '443'] = conn.split(':');
    const sni = opt(a, '-servername') ?? host;
    const dev = sh.cli.topo.devices.find((d) => d.hostname.toLowerCase() === host.toLowerCase() || d.ifaces.some((i) => i.ip === host) || d.dnsRecords?.some(() => false));
    const target = dev ?? resolveDev(sh, host);
    if (!target) return fail(`BIO_lookup_ex:system lib: getaddrinfo: Name or service not known\nconnect:errno=0`);
    const r = tlsReach(sh, target, Number(p));
    if (r) return fail(r);
    const hs = tlsHandshake(sh.cli.topo, sh.cli.dev, target, sni, Number(p), { caFile: opt(a, '-CAfile') });
    if (!hs.served) return fail(`${hs.curlErr ?? 'handshake failure'}\nconnect:errno=104`);
    const chain = hs.served;
    const v = hs.verify!;
    const lines = [`CONNECTED(00000003)`, ...(v.ok ? [] : [`verify error:num=${v.code}:${v.msg}`]), '---', 'Certificate chain', ...chain.flatMap((c, i) => [` ${i} s:${fmtSubj(c.subj)}`, `   i:${fmtSubj(c.issuer)}`, `   v:NotBefore: ${certDates(c).split('\n')[0].slice(10)}; NotAfter: ${certDates(c).split('\n')[1].slice(9)}`]), '---', a.includes('-showcerts') ? chain.map((c) => pem(c).trim()).join('\n') : `Server certificate\n${pem(chain[0]).trim()}`, `subject=${fmtSubj(chain[0].subj)}`, `issuer=${fmtSubj(chain[0].issuer)}`, '---', 'New, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384', `Verify return code: ${v.code} (${v.ok ? 'ok' : v.msg})`, '---', 'DONE'];
    return ok(lines.join('\n') + '\n');
  },
};
function resolveDev(sh: Sh, host: string): Device | undefined {
  const dns = sh.cli.topo.devices.flatMap((d) => d.dnsRecords ?? []).find((r) => r.name.toLowerCase() === host.toLowerCase());
  const hostsFile = sh.sys.fs['/etc/hosts']?.c ?? '';
  const hl = hostsFile.split('\n').map((l) => l.trim().split(/\s+/)).find((p) => p.slice(1).some((n) => n.toLowerCase() === host.toLowerCase()));
  const ip = hl?.[0] ?? dns?.ip;
  return ip ? sh.cli.topo.devices.find((d) => d.ifaces.some((i) => i.ip === ip)) : undefined;
}
import { connectService } from '../../engine/network';
function tlsReach(sh: Sh, target: Device, port: number): string | null {
  const ip = target.ifaces.find((i) => i.ip)?.ip;
  if (!ip) return 'connect: Network is unreachable';
  const c = connectService(JSON.parse(JSON.stringify(sh.cli.topo)), sh.cli.dev.id, ip, 'tcp', port);
  if (!c.ok) return c.refused ? `connect: Connection refused\nconnect:errno=111` : `connect: Connection timed out\nconnect:errno=110\n(simulator: ${c.reason})`;
  return null;
}
C.openssl = (sh, a, stdin) => {
  const sub = a[0];
  if (!sub || sub === 'help') return ok(`openssl (simulated) commands: ${Object.keys(SUB).join(' ')}\n`);
  const f = SUB[sub];
  if (!f) return fail(`Invalid command '${sub}'; type "help" for a list.\n(simulated: ${Object.keys(SUB).join(', ')})`);
  return f(sh, a.slice(1), stdin);
};

// ---------------- CA trust store ----------------
C['update-ca-certificates'] = (sh) => {
  if (!isRoot(sh)) return fail('update-ca-certificates: Permission denied (run with sudo)');
  const dir = '/usr/local/share/ca-certificates';
  const local = children(sh.sys, dir).filter((f) => f.endsWith('.crt'));
  const certs = local.flatMap((f) => certsIn(sh.sys.fs[`${dir}/${f}`].c));
  const bundle = local.map((f) => sh.sys.fs[`${dir}/${f}`].c ?? '').join('');
  writeFile(sh, TRUST_BUNDLE, `# system CA bundle (public roots omitted in the simulator)\n${bundle}`);
  const bad = local.filter((f) => !certsIn(sh.sys.fs[`${dir}/${f}`].c).length);
  return ok(`Updating certificates in /etc/ssl/certs...\n${bad.map((f) => `rehash: warning: skipping ${f},it does not contain exactly one certificate or CRL`).join('\n')}${bad.length ? '\n' : ''}${certs.length} added, 0 removed; done.\nRunning hooks in /etc/ca-certificates/update.d...\ndone.\n`);
};

// ---------------- nginx ----------------
C.nginx = (sh, a) => {
  if (!sh.sys.installed.includes('nginx')) return fail('nginx: command not found', 127);
  if (!isRoot(sh)) return fail('nginx: [alert] could not open error log file: open() "/var/log/nginx/error.log" failed (13: Permission denied)');
  if (a.includes('-t') || a.includes('-T')) {
    const e = nginxTest(sh.sys);
    return e ? fail(`${e}\nnginx: configuration file /etc/nginx/nginx.conf test failed`) : { out: '', err: 'nginx: the configuration file /etc/nginx/nginx.conf syntax is ok\nnginx: configuration file /etc/nginx/nginx.conf test is successful\n', code: 0 };
  }
  if (opt(a, '-s') === 'reload') {
    const e = nginxLoad(sh.sys);
    syncTls(sh);
    sh.cli.changed = true;
    return e ? fail(e) : ok();
  }
  return fail('usage: nginx -t | nginx -s reload (simulated)');
};
function syncTls(sh: Sh) {
  const d = sh.cli.dev;
  d.services = (d.services ?? []).filter((x) => x.name !== 'nginx-tls');
  for (const port of Object.keys(sh.sys.tlsLive ?? {})) d.services.push({ name: 'nginx-tls', proto: 'tcp', port: Number(port), running: true });
}
const baseSystemctl = C.systemctl;
C.systemctl = (sh, a, stdin) => {
  const op = a.find((x) => !x.startsWith('-'));
  const isNginx = a.some((x) => /^nginx(\.service)?$/.test(x));
  if (isNginx && ['reload', 'restart', 'start', 'reload-or-restart'].includes(op ?? '') && isRoot(sh) && sh.sys.installed.includes('nginx')) {
    const e = nginxTest(sh.sys);
    if (e) {
      log(sh.sys, 'nginx', e, 3);
      return fail(`Job for nginx.service failed because the control process exited with error code.\nSee "systemctl status nginx.service" and "journalctl -xeu nginx.service" for details.`);
    }
    nginxLoad(sh.sys);
    syncTls(sh);
  }
  if (isNginx && op === 'stop' && isRoot(sh)) {
    sh.sys.tlsLive = {};
    syncTls(sh);
  }
  return baseSystemctl(sh, a, stdin);
};

// ---------------- TOTP ----------------
C.oathtool = (sh, a) => {
  if (!sh.sys.installed.includes('oathtool')) return fail('oathtool: command not found (apt install oathtool)', 127);
  const secret = a.filter((x, i) => !x.startsWith('-') && !['-N', '--now', '-d', '--digits', '-s', '--time-step-size'].includes(a[i - 1])).pop();
  if (!a.includes('--totp') || !a.includes('-b') && !a.includes('--base32') || !secret) return fail('Usage: oathtool --totp -b SECRET [--now "YYYY-MM-DD HH:MM:SS UTC"] (simulated)');
  const nowArg = opt(a, '-N', '--now');
  const t = nowArg ? Date.parse(nowArg.replace(' UTC', 'Z').replace(' ', 'T')) : sh.sys.clock;
  if (Number.isNaN(t)) return fail(`oathtool: cannot parse time "${nowArg}"`);
  try {
    return ok(totp(secret, t, Number(opt(a, '-s', '--time-step-size') ?? 30), Number(opt(a, '-d', '--digits') ?? 6)) + '\n');
  } catch {
    return fail('oathtool: base32 decoding failed: Base32 string is invalid');
  }
};
export function gaSecret(host: string, user: string) {
  return base32Encode(sha1(`ga:${host}:${user}`).slice(0, 10));
}
C['google-authenticator'] = (sh, a) => {
  if (!sh.sys.installed.includes('libpam-google-authenticator')) return fail('google-authenticator: command not found (apt install libpam-google-authenticator)', 127);
  if (!a.includes('-t') && !a.includes('--time-based')) return fail('(simulator: interactive questions are not available – run non-interactively, e.g. google-authenticator -t -d -f -r 3 -R 30 -w 3)');
  const u = userByName(sh.sys, sh.user)!;
  const secret = gaSecret(sh.cli.dev.hostname, sh.user);
  const scratch = [0, 1, 2, 3, 4].map((i) => String(parseInt(hex(sha256(`${secret}:${i}`)).slice(0, 8), 16) % 1e8).padStart(8, '0'));
  const lines = [secret, `" RATE_LIMIT ${opt(a, '-r') ?? 3} ${opt(a, '-R') ?? 30}`, ...(a.includes('-d') ? ['" DISALLOW_REUSE'] : []), '" TOTP_AUTH', `" WINDOW_SIZE ${opt(a, '-w') ?? 3}`, ...scratch];
  const path = `${u.home}/.google_authenticator`;
  const e = writeFile(sh, path, lines.join('\n') + '\n', false, 0o400);
  if (e) return fail(e);
  const n = sh.sys.fs[path];
  n.mode = 0o400;
  return ok(`Warning: pasting the following URL into your browser exposes the OTP secret to Google:\n  https://www.google.com/chart?chs=200x200&chld=M|0&cht=qr&chl=otpauth://totp/${sh.user}@${sh.cli.dev.hostname}%3Fsecret%3D${secret}%26issuer%3D${sh.cli.dev.hostname}\n\n(QR code omitted in the simulator)\nYour new secret key is: ${secret}\nYour verification code is ${totp(secret, sh.sys.clock)}\nYour emergency scratch codes are:\n${scratch.map((s) => `  ${s}`).join('\n')}\n`);
};

// ---------------- restic ----------------
C.restic = (sh, a) => (sh.sys.installed.includes('restic') ? restic(sh, a) : fail('restic: command not found (apt install restic)', 127));

// ---------------- vulnerability scanner ----------------
C.vulnscan = (sh, a) => {
  if (!sh.sys.installed.includes('vulnscan') && !sh.sys.fs['/usr/local/bin/vulnscan']) return fail('vulnscan: command not found', 127);
  const cred = a.includes('--credentialed') || a.includes('-c');
  const csv = opt(a, '--csv', '-o');
  const targets = a.filter((x, i) => !x.startsWith('-') && !['--csv', '-o'].includes(a[i - 1]));
  if (!targets.length) return fail('usage: vulnscan [--credentialed] [--csv FILE] TARGET… (IP, hostname or CIDR) – simulated network vulnerability scanner');
  const topo = sh.cli.topo;
  const devs: Device[] = [];
  for (const t of targets) {
    if (t.includes('/')) {
      const [net, pfx] = t.split('/');
      const mask = Number(pfx);
      const toN = (ip: string) => ip.split('.').reduce((n, o) => n * 256 + Number(o), 0);
      for (const d of topo.devices) if (d.id !== sh.cli.dev.id && d.ifaces.some((i) => i.ip && Math.floor(toN(i.ip) / 2 ** (32 - mask)) === Math.floor(toN(net) / 2 ** (32 - mask))) && (d.kind === 'server' || d.kind === 'pc')) devs.push(d);
    } else {
      const d = topo.devices.find((x) => x.hostname.toLowerCase() === t.toLowerCase() || x.ifaces.some((i) => i.ip === t));
      if (!d) return fail(`vulnscan: cannot resolve ${t}`);
      devs.push(d);
    }
  }
  const rows: string[] = [];
  const csvRows = ['host,ip,port,id,name,cvss,severity,method,solution'];
  let total = 0;
  for (const d of devs) {
    const r = scanHost(topo, sh.cli.dev.id, d, cred);
    rows.push(`\nHost ${d.hostname} (${d.ifaces.find((i) => i.ip)?.ip}) – open TCP ports: ${r.open.join(', ') || 'none reachable'}${cred && !d.sys ? ' (credentialed checks need a Linux target)' : ''}`);
    for (const f of r.findings.sort((x, y) => y.cvss - x.cvss)) {
      total++;
      rows.push(`  ${f.severity.padEnd(8)} ${f.cvss.toFixed(1).padStart(4)}  ${f.port.padEnd(12)} ${f.id.padEnd(18)} ${f.name}  [${f.method}]`);
      csvRows.push([f.host, f.ip, f.port, f.id, `"${f.name}"`, f.cvss, f.severity, f.method, `"${f.solution}"`].join(','));
    }
    if (!r.findings.length) rows.push('  (no findings)');
  }
  if (csv) {
    const e = writeFile(sh, csv, csvRows.join('\n') + '\n');
    if (e) return fail(e);
  }
  log(sh.sys, 'vulnscan', `scan of ${targets.join(' ')} finished: ${total} findings`, 6);
  return ok(`vulnscan 1.0 (simulated Greenbone-style scanner) – ${cred ? 'credentialed (package) checks' : 'unauthenticated network checks'}${rows.join('\n')}\n\n${total} findings.${csv ? ` Report written to ${csv}.` : ''}${!cred ? '\nNote: unauthenticated checks infer vulnerabilities from version banners; distribution backports can cause false positives. Verify with apt changelog or a --credentialed scan.' : ''}\n`);
};

// ---------------- versioned packages ----------------
const baseApt = C.apt;
C.apt = (sh, a, stdin) => {
  const words = a.filter((x) => !x.startsWith('-'));
  const op = words[0];
  const s = sh.sys;
  if (op === 'changelog') {
    const p = words[1];
    if (!p || !s.installed.includes(p)) return fail(`E: No packages found${p ? ` (${p} is not installed)` : ''}`);
    const ver = s.pkgVer?.[p] ?? '1.0';
    const fixed = s.pkgFixed?.[p] ?? [];
    const out = [`${p} (${ver}) noble-security; urgency=medium`, '', ...(fixed.length ? fixed.map((c) => `  * SECURITY UPDATE: fix for ${c}\n    - debian/patches/${c}.patch: backported upstream fix.\n    - ${c}`) : ['  * No security changes in this version.']), '', ` -- Ubuntu Security Team <security@ubuntu.com>  (simulated)`];
    return ok(out.join('\n') + '\n');
  }
  if (op === 'list' && a.includes('--upgradable')) {
    const up = VULNDB.filter((v) => s.installed.includes(v.pkg) && s.pkgVer?.[v.pkg] && reallyVulnerable({ sys: s } as Device, v));
    const names = [...new Set(up.map((v) => v.pkg))];
    return ok(`Listing... Done\n${names.map((n) => `${n}/noble-security ${VULNDB.find((v) => v.pkg === n)!.fixedIn} amd64 [upgradable from: ${s.pkgVer![n]}]`).join('\n')}${names.length ? '\n' : ''}`);
  }
  if (op === 'list') return ok(s.installed.map((p) => `${p}/noble,now ${s.pkgVer?.[p] ?? '1.0'} amd64 [installed]`).join('\n') + '\n');
  const onlyUp = a.includes('--only-upgrade');
  if ((op === 'upgrade' || op === 'full-upgrade' || (op === 'install' && onlyUp)) && isRoot(sh)) {
    const targets = op === 'install' || words.length > 1 ? words.slice(1) : Object.keys(s.pkgVer ?? {});
    const done: string[] = [];
    for (const p of targets) {
      const vs = VULNDB.filter((v) => v.pkg === p);
      if (!s.installed.includes(p)) {
        if (op === 'install') done.push(`Skipping ${p}, it is not installed and only upgrades are requested.`);
        continue;
      }
      if (!vs.length || !s.pkgVer?.[p]) continue;
      if (!vs.some((v) => reallyVulnerable({ sys: s } as Device, v))) continue;
      const old = s.pkgVer[p];
      s.pkgVer[p] = vs[0].fixedIn;
      s.pkgFixed = { ...(s.pkgFixed ?? {}), [p]: [...new Set([...(s.pkgFixed?.[p] ?? []), ...vs.map((v) => v.cve)])] };
      done.push(`Unpacking ${p} (${vs[0].fixedIn}) over (${old}) ...\nSetting up ${p} (${vs[0].fixedIn}) ...`);
      log(s, 'dpkg', `status installed ${p} ${vs[0].fixedIn}`, 6);
    }
    sh.cli.changed = true;
    if (!done.length && op !== 'install') return baseApt(sh, a, stdin);
    return ok(`Reading package lists... Done\nCalculating upgrade... Done\n${done.join('\n')}\n${done.filter((d) => d.startsWith('Unpacking')).length} upgraded, 0 newly installed, 0 to remove.\n`);
  }
  return baseApt(sh, a, stdin);
};
const baseDpkg = C.dpkg;
C.dpkg = (sh, a, stdin) => {
  if (a[0] === '-l') {
    const pat = a[1];
    const list = sh.sys.installed.filter((p) => !pat || new RegExp('^' + pat.replace(/\*/g, '.*') + '$').test(p));
    return ok(`Desired=Unknown/Install/Remove/Purge/Hold\n||/ Name                 Version                  Architecture Description\n+++-====================-========================-============-=============\n${list.map((p) => `ii  ${p.padEnd(20)} ${(sh.sys.pkgVer?.[p] ?? '1.0').padEnd(24)} amd64        (simulated)`).join('\n')}\n`);
  }
  return baseDpkg(sh, a, stdin);
};
