// Simulated keys, CSRs, X.509 certificates, symmetric file encryption and TLS verification.
// Objects are stored as PEM-armoured JSON (clearly not real DER) but the logic is real: chains are
// built issuer → subject, signatures are tied to the issuer's key, dates are checked against the
// system clock, hostnames against subjectAltName, and keys must match certificates.
import type { Device, LinuxSys, Topology } from '../../engine/types';
import { b64, concat, hex, sha256, unb64, utf8 } from './hash';

export interface KeyObj { k: 'priv' | 'pub'; alg: 'RSA' | 'ED25519' | 'EC'; bits: number; id: string }
export interface CsrObj { k: 'csr'; subj: string; san: string[]; pub: string; alg: string; bits: number }
export interface CertObj { k: 'cert'; serial: string; subj: string; issuer: string; san: string[]; nb: number; na: number; pub: string; sig: string; ca: boolean; alg: string; bits: number; sigAlg: string }
type Obj = KeyObj | CsrObj | CertObj;
const LABEL: Record<string, string> = { priv: 'PRIVATE KEY', pub: 'PUBLIC KEY', csr: 'CERTIFICATE REQUEST', cert: 'CERTIFICATE' };

export function pem(o: Obj): string {
  const body = b64(JSON.stringify(o)).match(/.{1,64}/g)!.join('\n');
  return `-----BEGIN ${LABEL[o.k]}-----\n${body}\n-----END ${LABEL[o.k]}-----\n`;
}
/** All PEM objects in a text (a bundle may contain several certificates). */
export function parsePem(text: string | undefined): Obj[] {
  if (!text) return [];
  const out: Obj[] = [];
  const re = /-----BEGIN ([A-Z ]+)-----\n([\s\S]*?)\n-----END \1-----/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(text))) {
    try {
      const o = JSON.parse(unb64(m[2])) as Obj;
      if (o && typeof o === 'object' && 'k' in o) out.push(o);
    } catch {
      /* not one of ours */
    }
  }
  return out;
}
export const certsIn = (t?: string) => parsePem(t).filter((o): o is CertObj => o.k === 'cert');
export const keyIn = (t?: string) => parsePem(t).find((o): o is KeyObj => o.k === 'priv' || o.k === 'pub');
export const csrIn = (t?: string) => parsePem(t).find((o): o is CsrObj => o.k === 'csr');

export function newKey(seed: string, alg: KeyObj['alg'] = 'RSA', bits = 2048): KeyObj {
  return { k: 'priv', alg, bits: alg === 'ED25519' ? 256 : bits, id: hex(sha256(`key:${seed}`)).slice(0, 40) };
}
export const pubOf = (k: KeyObj): KeyObj => ({ ...k, k: 'pub' });

export function parseSubj(s: string): Record<string, string> {
  const o: Record<string, string> = {};
  for (const p of s.split('/').filter(Boolean)) {
    const [k, ...v] = p.split('=');
    o[k.trim()] = v.join('=').trim();
  }
  return o;
}
export const cnOf = (subj: string) => parseSubj(subj).CN ?? '';
export const fmtSubj = (subj: string) => Object.entries(parseSubj(subj)).map(([k, v]) => `${k} = ${v}`).join(', ');

export function issue(o: { subj: string; san?: string[]; pub: string; alg?: string; bits?: number; issuer: CertObj | 'self'; issuerKey: KeyObj; nb: number; days: number; ca?: boolean; serial: string }): CertObj {
  return { k: 'cert', serial: o.serial, subj: o.subj, issuer: o.issuer === 'self' ? o.subj : o.issuer.subj, san: o.san ?? [], nb: o.nb - 3600000, na: o.nb + o.days * 86400000, pub: o.pub, sig: o.issuerKey.id, ca: !!o.ca, alg: o.alg ?? 'RSA', bits: o.bits ?? 2048, sigAlg: 'sha256WithRSAEncryption' };
}
const dateStr = (t: number) => {
  const d = new Date(t);
  const mon = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'][d.getUTCMonth()];
  return `${mon} ${String(d.getUTCDate()).padStart(2, ' ')} ${d.toISOString().slice(11, 19)} ${d.getUTCFullYear()} GMT`;
};
export function certText(c: CertObj): string {
  return [
    'Certificate:',
    '    Data:',
    '        Version: 3 (0x2)',
    `        Serial Number: ${c.serial}`,
    `        Signature Algorithm: ${c.sigAlg}`,
    `        Issuer: ${fmtSubj(c.issuer)}`,
    '        Validity',
    `            Not Before: ${dateStr(c.nb)}`,
    `            Not After : ${dateStr(c.na)}`,
    `        Subject: ${fmtSubj(c.subj)}`,
    '        Subject Public Key Info:',
    `            Public Key Algorithm: ${c.alg === 'RSA' ? 'rsaEncryption' : c.alg}`,
    `                Public-Key: (${c.bits} bit)`,
    `                (simulated key id ${c.pub.slice(0, 16)}…)`,
    '        X509v3 extensions:',
    '            X509v3 Basic Constraints: critical',
    `                CA:${c.ca ? 'TRUE' : 'FALSE'}`,
    ...(c.san.length ? ['            X509v3 Subject Alternative Name:', `                ${c.san.map((s) => `DNS:${s}`).join(', ')}`] : []),
    `            X509v3 Authority Key Identifier: ${c.sig.slice(0, 16)}…`,
    `    Signature Algorithm: ${c.sigAlg}`,
  ].join('\n');
}
export const certDates = (c: CertObj) => `notBefore=${dateStr(c.nb)}\nnotAfter=${dateStr(c.na)}`;
export const fingerprint = (c: CertObj) => hex(sha256(JSON.stringify(c))).toUpperCase().match(/../g)!.join(':');

// ---------------- chain verification ----------------
export interface VerifyResult { ok: boolean; code: number; msg: string; depth: number; chain: CertObj[] }
const isSelfSigned = (c: CertObj) => c.issuer === c.subj && c.sig === c.pub;
/** Build and verify a chain for `leaf` using presented intermediates and trusted roots. */
export function verifyChain(leaf: CertObj, untrusted: CertObj[], trusted: CertObj[], now: number, host?: string): VerifyResult {
  const chain: CertObj[] = [leaf];
  let cur = leaf;
  for (let depth = 0; depth < 8; depth++) {
    if (now > cur.na) return { ok: false, code: 10, msg: 'certificate has expired', depth, chain };
    if (now < cur.nb) return { ok: false, code: 9, msg: 'certificate is not yet valid', depth, chain };
    const anchor = trusted.find((t) => t.subj === cur.subj && t.pub === cur.pub);
    if (anchor) break;
    if (isSelfSigned(cur)) return { ok: false, code: depth === 0 ? 18 : 19, msg: depth === 0 ? 'self-signed certificate' : 'self-signed certificate in certificate chain', depth, chain };
    const issuer = [...trusted, ...untrusted].find((t) => t.subj === cur.issuer && t.pub === cur.sig);
    if (!issuer) {
      const nameOnly = [...trusted, ...untrusted].some((t) => t.subj === cur.issuer);
      if (nameOnly) return { ok: false, code: 7, msg: 'certificate signature failure', depth, chain };
      return { ok: false, code: depth === 0 ? 20 : 2, msg: depth === 0 ? 'unable to get local issuer certificate' : 'unable to get issuer certificate', depth, chain };
    }
    if (!issuer.ca) return { ok: false, code: 24, msg: 'invalid CA certificate', depth: depth + 1, chain };
    chain.push(issuer);
    if (trusted.includes(issuer)) {
      if (now > issuer.na) return { ok: false, code: 10, msg: 'certificate has expired', depth: depth + 1, chain };
      break;
    }
    cur = issuer;
  }
  if (host && !hostMatches(leaf, host)) return { ok: false, code: 62, msg: `hostname mismatch`, depth: 0, chain };
  return { ok: true, code: 0, msg: 'ok', depth: 0, chain };
}
export function hostMatches(c: CertObj, host: string): boolean {
  const h = host.toLowerCase();
  const names = c.san.length ? c.san : [];
  return names.some((n) => {
    const x = n.toLowerCase();
    if (x.startsWith('*.')) return h.endsWith(x.slice(1)) && h.split('.').length === x.split('.').length;
    return x === h;
  });
}

// ---------------- trust store and TLS servers ----------------
export const TRUST_BUNDLE = '/etc/ssl/certs/ca-certificates.crt';
export function trustStore(s: LinuxSys): CertObj[] {
  return certsIn(s.fs[TRUST_BUNDLE]?.c);
}
/** Certificates/key an nginx TLS server on this host currently serves (the last loaded configuration). */
export function servedTls(d: Device, port = 443): { chain: CertObj[]; key?: KeyObj; serverName?: string; err?: string } | undefined {
  const s = d.sys;
  if (!s) return undefined;
  const live = s.tlsLive?.[port];
  if (!live) return undefined;
  return { chain: certsIn(live.cert), key: keyIn(live.key), serverName: live.serverName };
}
/** Parse nginx TLS server blocks from sites-enabled + conf.d. */
export function nginxTlsConfig(s: LinuxSys): { port: number; serverName?: string; cert?: string; key?: string; file: string }[] {
  const out: { port: number; serverName?: string; cert?: string; key?: string; file: string }[] = [];
  for (const [p, n] of Object.entries(s.fs)) {
    if (n.t !== 'f' || !/^\/etc\/nginx\/(sites-enabled|conf\.d)\//.test(p)) continue;
    const c = (n.c ?? '').replace(/#.*$/gm, '');
    for (const blk of c.split(/server\s*\{/).slice(1)) {
      const lm = blk.match(/listen\s+(?:\[::\]:)?(\d+)\s+ssl/);
      if (!lm) continue;
      out.push({ port: Number(lm[1]), serverName: blk.match(/server_name\s+([^;]+);/)?.[1].trim().split(/\s+/)[0], cert: blk.match(/ssl_certificate\s+([^;]+);/)?.[1].trim(), key: blk.match(/ssl_certificate_key\s+([^;]+);/)?.[1].trim(), file: p });
    }
  }
  return out;
}
/** nginx -t: returns error text or null. */
export function nginxTest(s: LinuxSys): string | null {
  for (const b of nginxTlsConfig(s)) {
    if (!b.cert) return `nginx: [emerg] no "ssl_certificate" is defined for the "listen ... ssl" directive in ${b.file}`;
    const cf = s.fs[b.cert];
    if (!cf) return `nginx: [emerg] cannot load certificate "${b.cert}": BIO_new_file() failed (SSL: error:80000002:system library::No such file or directory)`;
    const certs = certsIn(cf.c);
    if (!certs.length) return `nginx: [emerg] cannot load certificate "${b.cert}": PEM_read_bio_X509_AUX() failed (SSL: error:0480006C:PEM routines::no start line)`;
    if (!b.key || !s.fs[b.key]) return `nginx: [emerg] cannot load certificate key "${b.key ?? '(none)'}": BIO_new_file() failed (SSL: error:80000002:system library::No such file or directory)`;
    const k = keyIn(s.fs[b.key].c);
    if (!k || k.k !== 'priv') return `nginx: [emerg] cannot load certificate key "${b.key}": PEM_read_bio_PrivateKey() failed`;
    if (k.id !== certs[0].pub) return `nginx: [emerg] SSL_CTX_use_PrivateKey("${b.key}") failed (SSL: error:05800074:x509 certificate routines::key values mismatch)`;
  }
  return null;
}
/** Load the current nginx TLS configuration (systemctl reload/restart nginx, nginx -s reload). */
export function nginxLoad(s: LinuxSys): string | null {
  const e = nginxTest(s);
  if (e) return e;
  s.tlsLive = {};
  for (const b of nginxTlsConfig(s)) s.tlsLive[b.port] = { cert: s.fs[b.cert!].c ?? '', key: s.fs[b.key!].c ?? '', serverName: b.serverName };
  return null;
}
/** What a TLS client on `client` sees connecting to `server` for `host`. */
export function tlsHandshake(_topo: Topology, client: Device, server: Device, host: string, port: number, opts: { caFile?: string; insecure?: boolean } = {}): { ok: boolean; err?: string; curlErr?: string; served?: CertObj[]; verify?: VerifyResult } {
  const tls = servedTls(server, port);
  if (!tls) return { ok: false, err: 'no TLS service', curlErr: `curl: (35) OpenSSL/3.0.13: error:0A00010B:SSL routines::wrong version number\n(simulator: nothing on ${server.hostname}:${port} speaks TLS – is nginx configured with "listen ${port} ssl" and reloaded?)` };
  const cs = client.sys;
  const now = Math.max(cs?.clock ?? 0, server.sys!.clock);
  const trusted = opts.caFile ? certsIn(cs?.fs[opts.caFile]?.c) : cs ? trustStore(cs) : [];
  const [leaf, ...rest] = tls.chain;
  const v = verifyChain(leaf, rest, trusted, now, host);
  if (opts.insecure) return { ok: true, served: tls.chain, verify: v };
  if (v.ok) return { ok: true, served: tls.chain, verify: v };
  const curlErr =
    v.code === 62
      ? `curl: (60) SSL: no alternative certificate subject name matches target host name '${host}'`
      : `curl: (60) SSL certificate problem: ${v.msg}\nMore details here: https://curl.se/docs/sslcerts.html`;
  return { ok: false, served: tls.chain, verify: v, curlErr };
}

// ---------------- symmetric encryption (openssl enc) ----------------
// Keystream = SHA-256(passphrase ‖ salt ‖ counter) blocks; a 4-byte check value makes a wrong passphrase
// fail like "bad decrypt". Real AES is not used – the round trip and failure modes are faithful.
function keystream(pass: string, salt: string, n: number): Uint8Array {
  const out = new Uint8Array(n);
  for (let i = 0, c = 0; i < n; c++) {
    const blk = sha256(`${pass}\u0000${salt}\u0000${c}`);
    for (let j = 0; j < 32 && i < n; j++, i++) out[i] = blk[j];
  }
  return out;
}
export function encryptText(plain: string, pass: string, salt: string): string {
  const p = utf8(plain);
  const ks = keystream(pass, salt, p.length);
  const ct = p.map((x, i) => x ^ ks[i]);
  const check = sha256(`${pass}:${salt}:check`).slice(0, 4);
  const blob = concat(utf8('Salted__'), utf8(salt), check, ct);
  let bin = '';
  for (const x of blob) bin += String.fromCharCode(x);
  return btoa(bin).match(/.{1,64}/g)!.join('\n') + '\n';
}
export function decryptText(b64text: string, pass: string): { ok: true; text: string } | { ok: false; err: string } {
  let bytes: Uint8Array;
  try {
    bytes = Uint8Array.from(atob(b64text.replace(/\s+/g, '')), (c) => c.charCodeAt(0));
  } catch {
    return { ok: false, err: 'error reading input file' };
  }
  if (new TextDecoder().decode(bytes.slice(0, 8)) !== 'Salted__') return { ok: false, err: 'bad magic number' };
  const salt = new TextDecoder().decode(bytes.slice(8, 24));
  const check = bytes.slice(24, 28);
  const want = sha256(`${pass}:${salt}:check`).slice(0, 4);
  if (want.some((x, i) => x !== check[i])) return { ok: false, err: 'bad decrypt\n40E7B6C1F87F0000:error:1C800064:Provider routines:ossl_cipher_unpadblock:bad decrypt:../providers/implementations/ciphers/ciphercommon.c:124:' };
  const ct = bytes.slice(28);
  const ks = keystream(pass, salt, ct.length);
  return { ok: true, text: new TextDecoder().decode(ct.map((x, i) => x ^ ks[i])) };
}
/** Public-key encryption bound to a key id: only the matching private key can decrypt. */
export function pkEncrypt(plain: string, pub: KeyObj): string {
  return `-----BEGIN SIMULATED PKCS1 CIPHERTEXT-----\n${encryptText(plain, `pk:${pub.id}`, pub.id.slice(0, 16)).trim()}\n-----END SIMULATED PKCS1 CIPHERTEXT-----\n`;
}
export function pkDecrypt(text: string, priv: KeyObj): { ok: true; text: string } | { ok: false; err: string } {
  const m = text.match(/-----BEGIN SIMULATED PKCS1 CIPHERTEXT-----\n([\s\S]*?)\n-----END/);
  if (!m) return { ok: false, err: 'pkeyutl: Error reading input Data' };
  const r = decryptText(m[1], `pk:${priv.id}`);
  return r.ok ? r : { ok: false, err: 'Public Key operation error\n40B7E1F2D57F0000:error:0200009F:rsa routines:RSA_padding_check_PKCS1_type_2:pkcs decoding error' };
}
export function signText(data: string, priv: KeyObj): string {
  return hex(sha256(`sig:${priv.id}:${hex(sha256(data))}`));
}
export const verifySig = (data: string, sig: string, pub: KeyObj) => sig.trim() === hex(sha256(`sig:${pub.id}:${hex(sha256(data))}`));
