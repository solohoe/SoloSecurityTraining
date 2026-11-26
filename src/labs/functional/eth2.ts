// ETH-009 … ETH-015: broken access control, insecure app configuration, password-policy assessment,
// severity scoring, remediation, remediation validation (retest), and the final assessment report.
import { createRng } from '../../engine/rng';
import type { Topology } from '../../engine/types';
import { cvssScore } from '../../os/linux/ethcmds';
import { reallyVulnerable, VULNDB } from '../../os/linux/vulnscan';
import { labById } from '../catalog';
import type { FunctionalLab, Task } from '../types';
import { byId, causesCheck, fa, hard, link, nets, pickAnswer } from './common';
import { answerEq, dirAt, failR, fileAt, linuxHost, pass, q, sh, sysIn, writeAsRoot } from './linuxCommon';
import { addService, assessLab, confText, liveConf, pkgVuln, shopData, shopHost, simHash, workstation } from './ethCommon';
import { parseConf } from '../../os/linux/webapp';
import { addUser } from '../../os/linux/sys';

// ------------------------------------------------------------------ ETH-009
export const ETH009: FunctionalLab = {
  meta: labById('ETH-009')!,
  canonicalSeed: 509009,
  concept: `Broken access control (OWASP A01) is authorization done wrong – the app authenticates you, then fails to check whether you may access a specific object or function.
• IDOR (Insecure Direct Object Reference): /api/orders/1002 returns another user's order because the app doesn't check ownership. Change the id, get someone else's data.
• Privilege escalation: a client-controlled value decides your role (a "role=admin" cookie the server trusts), so a normal user reaches /admin.
Test with an authorized, logged-in session (a cookie jar):
  curl -c jar -d 'username=alice&password=…' http://host/login       # log in, save cookies
  curl -b jar http://host/api/orders/1002                            # try an object you don't own
  curl -b jar -b 'role=admin' http://host/admin                      # try to elevate
Report each with the request that proves it and the fix (enforce ownership/role server-side).`,
  takeaways: ['IDOR = missing object-ownership check; change the id to reach others\' data.', 'Never trust a client-supplied role/identity value server-side.', 'Prove each flaw with the exact authenticated request.'],
  related: ['ETH-008', 'ETH-010', 'SEC-004'],
  generate(seed, mode) {
    const rng = createRng(seed);
    const [mgmt, tnet] = nets(rng, 2);
    const { t } = assessLab(rng, mgmt, tnet);
    const data = shopData(rng);
    shopHost(t, 'SHOP', rng, 'web', `${tnet}.21`, `${tnet}.1`, { check_object_owner: false, trust_role_cookie: true }, data, 760, 200);
    link(t, 'web', 'eth0', 'swt', fa(2));
    const alice = data.users[0];
    const othersOrder = data.orders.find((o) => o.userId !== alice.id)!;
    const tasks: Task[] = [
      { id: 'idor', text: `Logged in as the normal user ${alice.username}, retrieve another customer's order (#${othersOrder.id}) and save it to ~/engagement/idor.json.`, explain: 'IDOR – no ownership check.', check: ({ topo }) => ((sysIn(topo, 'ws').fs['/home/student/engagement/idor.json']?.c ?? '').includes(othersOrder.item) ? pass('IDOR demonstrated.') : failR(`~/engagement/idor.json does not contain order #${othersOrder.id} (log in as ${alice.username}, then request /api/orders/${othersOrder.id}).`)) },
      { id: 'privesc', text: 'From the same normal-user session, reach the admin console and save the page (with the maintenance token) to ~/engagement/privesc.txt.', explain: 'Trusted role cookie.', check: ({ topo }) => ((sysIn(topo, 'ws').fs['/home/student/engagement/privesc.txt']?.c ?? '').includes(data.flag) ? pass('Privilege escalation demonstrated.') : failR('~/engagement/privesc.txt does not contain the admin page – the app trusts a client "role" cookie.')) },
      { id: 'q1', text: `Answer: the user ID that owns order #${othersOrder.id} (the account you should NOT be able to read as ${alice.username}).`, explain: 'From the leaked order.', check: ({ answers }) => answerEq(answers, 'q1', othersOrder.userId, 'User ID') },
      { id: 'q2', text: 'Answer: which access-control flaw lets you read another user\'s order by changing the id?', explain: 'IDOR.', check: ({ answers }) => pickAnswer(answers, 'q2', 'IDOR (missing object-ownership check)') },
      { id: 'q3', text: 'Answer: the fix for the "role=admin" escalation.', explain: 'Derive the role from the server-side session, never a client cookie.', check: ({ answers }) => pickAnswer(answers, 'q3', 'Determine the role from the server-side session, not a client cookie') },
    ];
    const cmds = [`curl -s -c ~/engagement/jar -d 'username=${alice.username}&password=${alice.password}' http://${tnet}.21/login -o /dev/null`, `curl -s -b ~/engagement/jar http://${tnet}.21/api/orders/${othersOrder.id} -o ~/engagement/idor.json`, `curl -s -b ~/engagement/jar -b 'role=admin' http://${tnet}.21/admin -o ~/engagement/privesc.txt`];
    return {
      seed,
      brief: `Authorized access-control test of the ShopLab app on SHOP (${tnet}.21). You have the normal user account ${alice.username} / ${alice.password}. Log in and demonstrate two broken-access-control flaws: read another customer's order (IDOR) and reach the admin console as a non-admin. Save evidence for each. (Training app.)`,
      summary: `#${othersOrder.id}`,
      topology: t,
      tasks,
      answers: [{ id: 'q1', label: `Owner of order #${othersOrder.id}` }, { id: 'q2', label: 'Order-reading flaw', options: ['IDOR (missing object-ownership check)', 'SQL injection', 'XSS', 'CSRF'] }, { id: 'q3', label: 'Fix for role escalation', options: ['Determine the role from the server-side session, not a client cookie', 'Rename the cookie', 'Use HTTPS only', 'Add a CAPTCHA'] }],
      examMinutes: 30,
      guided: [
        { title: 'Log in', device: 'ASSESS01', cmd: `curl -c ~/engagement/jar -d 'username=${alice.username}&password=${alice.password}' http://${tnet}.21/login`, body: '-c saves the session cookie to a jar.' },
        { title: 'Your own orders', device: 'ASSESS01', cmd: `curl -b ~/engagement/jar http://${tnet}.21/account`, body: 'Note your order ids, then try one that is not yours.' },
        { title: 'IDOR', device: 'ASSESS01', cmd: `curl -b ~/engagement/jar http://${tnet}.21/api/orders/${othersOrder.id}`, body: 'Another customer\'s order – no ownership check.' },
        { title: 'Privilege escalation', device: 'ASSESS01', cmd: `curl -b ~/engagement/jar -b 'role=admin' http://${tnet}.21/admin`, body: 'The app trusts a client-set role cookie.' },
      ],
      hints: ['Authenticate, then test objects and functions you should not reach.', 'curl -c jar to log in, -b jar to reuse the session.', `Order #${othersOrder.id} belongs to another user; add -b 'role=admin' for /admin.`, 'Fix: enforce ownership and derive role server-side.', cmds.join('\n')],
      solution: `${cmds.join('\n')}\nOrder owner: user ${othersOrder.userId}; flaw: IDOR`,
      solve(t) {
        t = sh(t, 'ws', cmds);
        return { topo: t, answers: { q1: String(othersOrder.userId), q2: 'IDOR (missing object-ownership check)', q3: 'Determine the role from the server-side session, not a client cookie' }, events: [] };
      },
    };
  },
};

// ------------------------------------------------------------------ ETH-010
const APP_FAULTS = {
  debug: 'Debug mode is enabled (leaks secrets/stack traces)',
  headers: 'Security headers are missing',
  listing: 'Directory listing exposes backup files',
  tokens: 'The server banner reveals the software version',
  cookies: 'Session cookies are not HttpOnly/Secure',
} as const;
type AppFault = keyof typeof APP_FAULTS;
export const ETH010: FunctionalLab = {
  meta: labById('ETH-010')!,
  canonicalSeed: 510010,
  concept: `Security misconfiguration (OWASP A05) in a web app – found by inspecting responses, fixed in configuration:
• Debug mode on in production → stack traces and secrets in error pages (curl http://host/debug ; trigger an error).
• Missing security headers → check curl -I: Content-Security-Policy, X-Frame-Options, X-Content-Type-Options, Strict-Transport-Security.
• Directory listing → /backup/ lists downloadable backups.
• Verbose server banner → Server: ShopLab/2.3.1 Werkzeug… (version disclosure).
• Cookies without HttpOnly/Secure → stealable by XSS / sent over HTTP.
ShopLab reads /opt/webapp/app.conf and applies it when the service restarts:
  debug, security_headers, directory_listing, server_tokens, secure_cookies = true/false
Fix the flagged settings in app.conf, restart, and re-check with curl -I / curl /debug.`,
  takeaways: ['Inspect responses: /debug, curl -I headers, /backup, Set-Cookie flags.', 'Fix in app.conf and restart to apply.', 'Re-check after the change – evidence of the fix.'],
  related: ['ETH-008', 'SEC-014', 'ETH-014'],
  generate(seed, mode) {
    const rng = createRng(seed);
    const [mgmt, tnet] = nets(rng, 2);
    const { t } = assessLab(rng, mgmt, tnet);
    const data = shopData(rng);
    const n = hard(mode) ? 4 : 3;
    const faults = rng.shuffle(Object.keys(APP_FAULTS) as AppFault[]).slice(0, n);
    const conf = { debug: faults.includes('debug'), security_headers: !faults.includes('headers'), directory_listing: faults.includes('listing'), server_tokens: faults.includes('tokens'), secure_cookies: !faults.includes('cookies') };
    shopHost(t, 'SHOP', rng, 'web', `${tnet}.21`, `${tnet}.1`, conf, data, 760, 200);
    link(t, 'web', 'eth0', 'swt', fa(2));
    // the tester also has authorized shell access on SHOP to fix the config
    addUser(byId(t, 'web')!.sys!, 'student', { groups: ['sudo', 'adm'], pw: 'set' });
    const tasks: Task[] = [
      { id: 'fix', text: 'Fix every flagged misconfiguration in /opt/webapp/app.conf on SHOP and restart the service.', explain: 'Edit the config, systemctl restart webapp.', check: ({ topo }) => {
          const c = liveConf(topo, 'web');
          const bad: string[] = [];
          if (faults.includes('debug') && c.debug) bad.push('debug still on');
          if (faults.includes('headers') && !c.security_headers) bad.push('security headers still off');
          if (faults.includes('listing') && c.directory_listing) bad.push('directory listing still on');
          if (faults.includes('tokens') && c.server_tokens) bad.push('server tokens still on');
          if (faults.includes('cookies') && !c.secure_cookies) bad.push('cookies still insecure');
          // did the running service pick it up?
          if (JSON.stringify(parseConf(sysIn(topo, 'web').webLive)) !== JSON.stringify(c)) bad.push('service not restarted (running config differs from file)');
          return bad.length ? failR(bad.join('; ') + '.') : pass('Misconfigurations fixed and applied.');
        } },
      { id: 'verify', text: `Re-check from ASSESS01 and save the fixed headers to ~/engagement/headers-after.txt (shows the security headers present).`, explain: 'curl -I after the fix.', check: ({ topo }) => (/content-security-policy/i.test(sysIn(topo, 'ws').fs['/home/student/engagement/headers-after.txt']?.c ?? '') ? pass('Fix verified.') : failR('~/engagement/headers-after.txt does not show the security headers – re-check after fixing.')) },
      { id: 'diagnosis', text: `Record the ${n} misconfigurations you found.`, explain: 'From the responses.', check: ({ answers }) => causesCheck(answers, n, faults.map((f) => APP_FAULTS[f])) },
    ];
    const target = confText({ ...conf, debug: false, security_headers: true, directory_listing: false, server_tokens: false, secure_cookies: true });
    const cmds = [...writeAsRoot('/opt/webapp/app.conf', target), 'sudo systemctl restart webapp'];
    return {
      seed,
      brief: `The ShopLab app on SHOP (${tnet}.21) has security misconfigurations. You have authorized shell access on SHOP and can reach it from ASSESS01. Find the misconfigurations by inspecting its responses, fix them in /opt/webapp/app.conf, restart the service, and verify from ASSESS01.${hard(mode) ? ' There are four issues.' : ''} (Training app.)`,
      summary: faults.join('+'),
      topology: t,
      tasks,
      answers: Array.from({ length: n }, (_, i) => ({ id: `cause${i}`, label: `Misconfiguration ${i + 1}`, options: Object.values(APP_FAULTS) })),
      examMinutes: 30,
      guided: [
        { title: 'Inspect responses', device: 'ASSESS01', cmd: `curl -I http://${tnet}.21/`, body: `Missing headers? Then curl http://${tnet}.21/debug and /backup.` },
        { title: 'Read the config', device: 'SHOP', cmd: 'cat /opt/webapp/app.conf', body: 'debug, security_headers, directory_listing, server_tokens, secure_cookies.' },
        { title: 'Fix and restart', device: 'SHOP', cmd: 'sudo nano /opt/webapp/app.conf', body: 'Set the flagged values safely; sudo systemctl restart webapp.' },
        { title: 'Verify', device: 'ASSESS01', cmd: `curl -I http://${tnet}.21/ -o ~/engagement/headers-after.txt`, body: 'Security headers should now be present.' },
      ],
      hints: ['curl -I for headers; /debug and /backup for leaks; Set-Cookie for flags.', 'Config is /opt/webapp/app.conf; restart to apply.', `Issues: ${faults.map((f) => APP_FAULTS[f]).join('; ')}.`, 'debug=false, security_headers=true, directory_listing=false, server_tokens=false, secure_cookies=true.', `SHOP:\n${cmds.join('\n')}`],
      solution: `SHOP:\n ${cmds.join('\n ')}\nFound: ${faults.map((f) => APP_FAULTS[f]).join('; ')}`,
      solve(t) {
        t = sh(t, 'web', cmds);
        t = sh(t, 'ws', [`curl -I http://${tnet}.21/ -o ~/engagement/headers-after.txt`]);
        return { topo: t, answers: Object.fromEntries(faults.map((f, i) => [`cause${i}`, APP_FAULTS[f]])), events: [] };
      },
    };
  },
};

// ------------------------------------------------------------------ ETH-011
export const ETH011: FunctionalLab = {
  meta: labById('ETH-011')!,
  canonicalSeed: 511011,
  concept: `Password-policy assessment measures how guessable an organisation's passwords are and whether the policy follows current guidance.
NIST SP 800-63B (modern): minimum length 8+ (longer is better), screen against breached/common passwords, NO forced periodic rotation without cause, NO composition rules that push "Password1!", allow long passphrases and paste.
Audit (defensive, with authorized access to the hashes): a weak-password check reports which accounts use a commonly-breached password so you can force resets – it does not expose the others.
  pwaudit --min-length=12 hashes.txt
Report: how many accounts are weak, which policy changes to make, and MFA for privileged accounts.`,
  takeaways: ['Judge policy against NIST 800-63B (length + breach screening, not forced rotation/complexity).', 'Audit hashes to count weak accounts and force targeted resets.', 'Privileged accounts need MFA regardless of policy.'],
  related: ['SEC-013', 'ETH-007', 'ETH-013'],
  generate(seed, mode) {
    const rng = createRng(seed);
    const t: Topology = { devices: [], links: [] };
    const d = workstation(t, rng, 'ws', '10.10.0.10', undefined, 300, 200);
    const s = d.sys!;
    const people = ['amira', 'ben', 'chen', 'dana', 'eli', 'farah', 'gus', 'hana'];
    const picks = rng.shuffle(people);
    const weakList = ['password', 'Summer2026', 'Company123', 'admin123', 'changeme', 'Welcome1'];
    const n = rng.int(3, 4);
    const weakUsers = picks.slice(0, n).map((u, i) => ({ u, pw: weakList[i] }));
    const strongUsers = picks.slice(n, n + 3).map((u) => ({ u, pw: `${rng.pick(['Lantern', 'Harbor', 'Willow', 'Cedar'])}-${rng.pick(['Quartz', 'Ember', 'Maple'])}-${rng.int(10, 99)}` }));
    const salt = () => hexSalt(rng);
    const rows = [...weakUsers, ...strongUsers].map((x) => `${x.u}:${simHash(salt(), x.pw)}:19000:0:99999:7:::`);
    dirAt(s, '/home/student/engagement', 0o755, 'student', 'student');
    fileAt(s, '/home/student/engagement/shadow.export', rng.shuffle(rows).join('\n') + '\n', 0o600, 'student', 'student');
    const badPolicy = ['Minimum length: 6', 'Force change every 30 days', 'Must include upper, lower, digit, symbol', 'No breached-password screening', ...(hard(mode) ? ['Password history: 24'] : [])];
    fileAt(s, '/home/student/engagement/current-policy.txt', `Current password policy:\n${badPolicy.map((x) => `  - ${x}`).join('\n')}\n`, 0o644, 'student', 'student');
    const tasks: Task[] = [
      { id: 'audit', text: 'Run the weak-password audit on ~/engagement/shadow.export and save the result to ~/engagement/weak-audit.txt.', explain: 'pwaudit --min-length=12 …', check: ({ topo }) => {
          const c = sysIn(topo, 'ws').fs['/home/student/engagement/weak-audit.txt']?.c ?? '';
          for (const w of weakUsers) if (!c.includes(w.u)) return failR(`The audit output does not flag ${w.u}.`);
          return /WEAK/.test(c) ? pass('Weak-password audit saved.') : failR('~/engagement/weak-audit.txt does not contain the audit results.')
        } },
      { id: 'q1', text: 'Answer: how many accounts use a commonly-breached password?', explain: 'From the audit.', check: ({ answers }) => answerEq(answers, 'q1', n, 'Count') },
      { id: 'q2', text: 'Answer: which current policy rule CONTRADICTS NIST SP 800-63B and should be removed?', explain: 'Forced periodic rotation.', check: ({ answers }) => pickAnswer(answers, 'q2', 'Forced password change every 30 days') },
      { id: 'q3', text: 'Answer: the single most effective policy ADDITION NIST recommends.', explain: 'Screen against breached/common passwords.', check: ({ answers }) => pickAnswer(answers, 'q3', 'Screen new passwords against a breached-password list') },
    ];
    const cmds = ['pwaudit --min-length=12 ~/engagement/shadow.export > ~/engagement/weak-audit.txt'];
    return {
      seed,
      brief: `Assess the password posture. You have an authorized export of account hashes in ~/engagement/shadow.export and the current policy in ~/engagement/current-policy.txt on ASSESS01. Run the weak-password audit, count the weak accounts, and judge the policy against NIST SP 800-63B (length + breach screening; not forced rotation or rigid complexity).`,
      summary: `${n} weak`,
      topology: t,
      tasks,
      answers: [{ id: 'q1', label: 'Weak accounts' }, { id: 'q2', label: 'Rule to remove (contradicts NIST)', options: ['Forced password change every 30 days', 'Minimum length: 6', 'Breached-password screening', 'Allowing passphrases'] }, { id: 'q3', label: 'Best addition', options: ['Screen new passwords against a breached-password list', 'Require a symbol', 'Expire passwords weekly', 'Ban password managers'] }],
      examMinutes: 25,
      guided: [
        { title: 'Audit the hashes', device: 'ASSESS01', cmd: 'pwaudit --min-length=12 ~/engagement/shadow.export', body: 'Reports accounts using commonly-breached passwords; save with > file.' },
        { title: 'Read the policy', device: 'ASSESS01', cmd: 'cat ~/engagement/current-policy.txt', body: 'Which rules conflict with NIST 800-63B?' },
        { title: 'Conclude', device: 'ASSESS01', cmd: 'echo "force resets for weak accounts; drop rotation; add breach screening; MFA for admins"', body: 'The recommendation.' },
      ],
      hints: ['NIST 800-63B: length + breach screening, not forced rotation/complexity.', 'pwaudit --min-length=12 ~/engagement/shadow.export', `${n} accounts are weak.`, 'Remove forced 30-day rotation; add breached-password screening.', cmds.join('\n')],
      solution: `${cmds.join('\n')}\nWeak: ${n}; remove forced rotation; add breach screening.`,
      solve(t) {
        t = sh(t, 'ws', cmds);
        return { topo: t, answers: { q1: String(n), q2: 'Forced password change every 30 days', q3: 'Screen new passwords against a breached-password list' }, events: [] };
      },
    };
  },
};
function hexSalt(rng: { int: (a: number, b: number) => number }) {
  return Array.from({ length: 8 }, () => rng.int(0, 15).toString(16)).join('');
}

// ------------------------------------------------------------------ ETH-012
export const ETH012: FunctionalLab = {
  meta: labById('ETH-012')!,
  canonicalSeed: 512012,
  concept: `CVSS v3.1 base scoring turns a finding into a comparable number from its vector:
  AV (Attack Vector): N network, A adjacent, L local, P physical
  AC (Attack Complexity): L low, H high
  PR (Privileges Required): N none, L low, H high
  UI (User Interaction): N none, R required
  S (Scope): U unchanged, C changed
  C/I/A (Impact): H high, L low, N none
  Example: internet RCE, no auth → CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H = 9.8 (Critical)
Bands: 0.1–3.9 Low, 4.0–6.9 Medium, 7.0–8.9 High, 9.0–10 Critical.
Then adjust for YOUR environment (temporal/environmental, exposure, compensating controls) – a Critical on an isolated lab host may be a lower practical priority than a Medium on an internet-facing crown jewel. Use the cvss calculator to score, then rank.`,
  takeaways: ['Build the vector from the finding, then compute the base score.', 'Severity bands: Low/Medium/High/Critical.', 'Adjust base severity for exposure and compensating controls to get priority.'],
  related: ['SEC-016', 'ETH-006', 'ETH-013'],
  generate(seed, mode) {
    const rng = createRng(seed);
    const t: Topology = { devices: [], links: [] };
    const d = workstation(t, rng, 'ws', '10.10.0.10', undefined, 300, 200);
    const pool = [
      { id: 'F-1', name: 'Unauthenticated RCE in web server', vec: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H' },
      { id: 'F-2', name: 'Reflected XSS in search', vec: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N' },
      { id: 'F-3', name: 'Local privilege escalation (polkit)', vec: 'CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H' },
      { id: 'F-4', name: 'IDOR exposing order data', vec: 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N' },
      { id: 'F-5', name: 'TLS certificate expired', vec: 'CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N' },
      { id: 'F-6', name: 'Anonymous FTP read access', vec: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N' },
    ];
    const n = hard(mode) ? 5 : 4;
    const picks = rng.shuffle(pool).slice(0, n).map((p) => ({ ...p, ...cvssScore(p.vec)! }));
    const csv = ['id,name,vector', ...picks.map((p) => `${p.id},"${p.name}",${p.vec}`)].join('\n') + '\n';
    dirAt(d.sys!, '/home/student/engagement', 0o755, 'student', 'student');
    fileAt(d.sys!, '/home/student/engagement/findings.csv', csv, 0o644, 'student', 'student');
    const order = [...picks].sort((a, b) => b.score - a.score || a.id.localeCompare(b.id)).map((p) => p.id);
    const top = picks.reduce((a, b) => (b.score > a.score ? b : a));
    const tasks: Task[] = [
      { id: 'score', text: 'Write ~/engagement/scored.csv with columns id,score,severity for every finding (use the cvss calculator).', explain: 'cvss VECTOR.', check: ({ topo }) => {
          const c = sysIn(topo, 'ws').fs['/home/student/engagement/scored.csv']?.c ?? '';
          const rows = Object.fromEntries(c.trim().split('\n').slice(c.startsWith('id,') ? 1 : 0).map((l) => l.split(',')).map((p) => [p[0]?.trim(), p]));
          for (const p of picks) {
            const r = rows[p.id];
            if (!r) return failR(`${p.id} missing from scored.csv.`);
            if (Number(r[1]) !== p.score) return failR(`${p.id}: score ${r[1]}, expected ${p.score.toFixed(1)}.`);
            if (!r[2] || r[2].trim().toLowerCase() !== p.severity.toLowerCase()) return failR(`${p.id}: severity "${(r[2] ?? '').trim()}", expected ${p.severity}.`);
          }
          return pass('All findings scored.');
        } },
      { id: 'rank', text: 'Write the finding IDs ranked by base score (highest first) to ~/engagement/ranked.txt, one per line.', explain: 'Ties broken by id.', check: ({ topo }) => {
          const got = (sysIn(topo, 'ws').fs['/home/student/engagement/ranked.txt']?.c ?? '').split('\n').map((x) => x.trim()).filter(Boolean);
          return JSON.stringify(got) === JSON.stringify(order) ? pass('Ranking correct.') : failR(`Ranking ${got.join(',')}; expected ${order.join(',')}.`);
        } },
      { id: 'q1', text: `Answer: the base score of the highest finding (${top.id}).`, explain: 'cvss on its vector.', check: ({ answers }) => answerEq(answers, 'q1', top.score.toFixed(1), 'Score', (x) => Number(x.trim()).toFixed(1)) },
      { id: 'q2', text: `Answer: the severity band of ${top.id}.`, explain: 'From the score.', check: ({ answers }) => answerEq(answers, 'q2', top.severity, 'Severity', (x) => x.trim().toLowerCase()) },
    ];
    const cmds = [`printf '%s\\n' 'id,score,severity' ${picks.map((p) => `'${p.id},${p.score.toFixed(1)},${p.severity}'`).join(' ')} > ~/engagement/scored.csv`, `printf '%s\\n' ${order.join(' ')} > ~/engagement/ranked.txt`];
    return {
      seed,
      brief: `The assessment produced ${n} findings with their CVSS v3.1 vectors in ~/engagement/findings.csv on ASSESS01. Score each with the cvss calculator, record id,score,severity in ~/engagement/scored.csv, and rank the findings by base score in ~/engagement/ranked.txt.`,
      summary: top.id,
      topology: t,
      tasks,
      answers: [{ id: 'q1', label: `Score of ${top.id}` }, { id: 'q2', label: `Severity of ${top.id}` }],
      examMinutes: 25,
      guided: [
        { title: 'Read the vectors', device: 'ASSESS01', cmd: 'cat ~/engagement/findings.csv', body: 'Each finding has a full v3.1 base vector.' },
        { title: 'Score one', device: 'ASSESS01', cmd: `cvss '${picks[0].vec}'`, body: 'Prints the base score and severity band.' },
        { title: 'Build the table', device: 'ASSESS01', cmd: 'nano ~/engagement/scored.csv', body: 'id,score,severity per finding; then rank highest-first in ranked.txt.' },
      ],
      hints: ['cvss VECTOR gives score + band.', 'Bands: <4 Low, <7 Medium, <9 High, else Critical.', `${top.id} is the highest at ${top.score.toFixed(1)}.`, 'Rank by score, ties by id.', cmds.join('\n')],
      solution: `Score each with cvss, then:\nRanking: ${order.join(', ')}\n${top.id} = ${top.score.toFixed(1)} (${top.severity})`,
      solve(t) {
        t = sh(t, 'ws', cmds);
        return { topo: t, answers: { q1: top.score.toFixed(1), q2: top.severity }, events: [] };
      },
    };
  },
};

// ------------------------------------------------------------------ ETH-013
export const ETH013: FunctionalLab = {
  meta: labById('ETH-013')!,
  canonicalSeed: 513013,
  concept: `Good remediation advice is SPECIFIC, actionable and prioritised. For each finding record:
• the exact fix (package to upgrade and version, config directive and value, control to add),
• a compensating control if the fix cannot be applied immediately (network ACL, WAF rule, disable the feature),
• a priority (from severity + exposure) and an owner.
Vague advice ("harden the server", "apply best practices") is not remediation. This lab matches each finding to its correct, concrete remediation.`,
  takeaways: ['Name the package/version, directive/value or control – not "harden it".', 'Give a compensating control for anything that cannot be fixed now.', 'Prioritise by severity and exposure.'],
  related: ['ETH-012', 'SEC-013', 'ETH-014'],
  generate(seed, mode) {
    const rng = createRng(seed);
    const t: Topology = { devices: [], links: [] };
    const d = workstation(t, rng, 'ws', '10.10.0.10', undefined, 300, 200);
    const bank = [
      { f: 'Apache 2.4.49 path traversal (CVE-2021-41773)', fix: 'Upgrade apache2 to the patched package (apt install --only-upgrade apache2)' },
      { f: 'Default admin credentials on the portal', fix: 'Change the default password and enable MFA for the admin account' },
      { f: 'Telnet enabled (cleartext)', fix: 'Disable telnet and use SSH (systemctl disable --now inetd)' },
      { f: 'SQL injection in /products', fix: 'Use parameterised queries / prepared statements' },
      { f: 'Missing security headers', fix: 'Add CSP, X-Frame-Options and HSTS response headers' },
      { f: 'Anonymous FTP enabled', fix: 'Set anonymous_enable=NO in vsftpd.conf and restart' },
      { f: 'Expired TLS certificate', fix: 'Reissue the certificate from the internal CA and serve the full chain' },
      { f: 'Unconstrained delegation on a server', fix: 'Remove TrustedForDelegation (Set-ADAccountControl -TrustedForDelegation $false)' },
    ];
    const n = hard(mode) ? 5 : 4;
    const picks = rng.shuffle(bank).slice(0, n);
    const distractors = ['Reboot the server weekly', 'Harden the system using best practices', 'Install antivirus', 'Change the IP address', 'Add more RAM'];
    const d2 = workstation(t, rng, 'ws', '10.10.0.10', undefined, 300, 200);
    dirAt(d2.sys!, '/home/student/engagement', 0o755, 'student', 'student');
    fileAt(d2.sys!, '/home/student/engagement/findings.txt', picks.map((p, i) => `${i + 1}. ${p.f}`).join('\n') + '\n', 0o644, 'student', 'student');
    const tasks: Task[] = [
      { id: 'plan', text: 'Write ~/engagement/remediation-plan.txt with one line per finding in the form "<finding> => <specific fix>".', explain: 'Concrete fixes, not vague advice.', check: ({ topo }) => {
          const c = (sysIn(topo, 'ws').fs['/home/student/engagement/remediation-plan.txt']?.c ?? '').toLowerCase();
          for (const p of picks) {
            const key = p.fix.toLowerCase().split('(')[0].trim().split(' ').slice(0, 3).join(' ');
            if (!c.includes(key)) return failR(`The plan is missing a concrete fix for "${p.f}".`);
          }
          return pass('Remediation plan written.');
        } },
      ...picks.map((p, i): Task => ({ id: `r${i}`, text: `Select the correct remediation for: "${p.f}"`, explain: p.fix, check: ({ answers }) => pickAnswer(answers, `r${i}`, p.fix) })),
      { id: 'q', text: 'Answer: what must accompany a finding that cannot be fixed immediately?', explain: 'A compensating control.', check: ({ answers }) => pickAnswer(answers, 'q', 'A compensating control') },
    ];
    return {
      seed,
      brief: `Translate ${n} validated findings into concrete remediation. For each one, choose the specific, correct fix (not vague "best practices" advice). A proper remediation names the package, directive or control and sets a priority and owner.`,
      summary: `${n} fixes`,
      topology: t,
      tasks,
      answers: [...picks.map((p, i) => ({ id: `r${i}`, label: p.f.slice(0, 40), options: rng.shuffle([p.fix, ...rng.shuffle(distractors).slice(0, 3)]) })), { id: 'q', label: 'When a fix must wait', options: ['A compensating control', 'A longer deadline', 'A severity downgrade', 'Nothing – just wait'] }],
      examMinutes: 25,
      guided: [
        { title: 'Match fixes', device: 'ASSESS01', cmd: 'echo "each finding → one specific fix"', body: 'Upgrade X to version Y; set directive Z; add control C.' },
        { title: 'Compensating controls', device: 'ASSESS01', cmd: 'echo "if you cannot patch now, restrict access / WAF / disable feature"', body: 'Buys time without leaving the risk open.' },
        { title: 'Prioritise', device: 'ASSESS01', cmd: 'echo "severity + exposure → order; assign an owner"', body: 'So the fixes actually happen.' },
      ],
      hints: ['Specific action, not "harden it".', 'Match each finding to the fix that names the exact change.', 'Upgrades name a package; config fixes name a directive.', 'Un-fixable-now findings need a compensating control.', picks.map((p) => `${p.f} → ${p.fix}`).join('\n')],
      solution: picks.map((p) => `${p.f} → ${p.fix}`).join('\n') + '\nUnpatched now → compensating control.',
      solve(t) {
        t = sh(t, 'ws', [`printf '%s\\n' ${picks.map((p) => `'${p.f.replace(/'/g, '')} => ${p.fix.replace(/'/g, '')}'`).join(' ')} > ~/engagement/remediation-plan.txt`]);
        return { topo: t, answers: { ...Object.fromEntries(picks.map((p, i) => [`r${i}`, p.fix])), q: 'A compensating control' }, events: [] };
      },
    };
  },
};

// ------------------------------------------------------------------ ETH-014
export const ETH014: FunctionalLab = {
  meta: labById('ETH-014')!,
  canonicalSeed: 514014,
  concept: `Validation (retest) confirms that remediation actually worked and introduced no regression. For each fixed finding, re-run the SAME test and record the new status (Closed / Still open / Reopened).
• Re-scan patched hosts (vulnscan --credentialed) – the CVE should be gone.
• Re-test the app flaw (the SQL injection should now fail; the headers should be present).
• Confirm nothing that worked before is now broken (the site still serves, logins still work).
Update the finding tracker with evidence. A fix claimed but not verified is not closed.`,
  takeaways: ['Re-run the exact original test to validate a fix.', 'Check for regressions – the service must still work.', 'Only evidence closes a finding.'],
  related: ['ETH-013', 'SEC-014', 'ETH-015'],
  generate(seed, mode) {
    const rng = createRng(seed);
    const [mgmt, tnet] = nets(rng, 2);
    const { t } = assessLab(rng, mgmt, tnet);
    // WEB: was vulnerable, now needs patching; APP: ShopLab with SQLi to be fixed
    const web = linuxHost(t, 'WEB01', rng, 'web', { ip: `${tnet}.21`, gw: `${tnet}.1`, x: 760, y: 120, users: [{ name: 'student', groups: ['sudo', 'adm'] }] });
    addService(web, 'apache2', 80, 'tcp', '/usr/sbin/apache2 -k start', 'apache2', '2.4.49-1ubuntu1');
    link(t, 'web', 'eth0', 'swt', fa(2));
    const data = shopData(rng);
    const shop = shopHost(t, 'SHOP', rng, 'app', `${tnet}.22`, `${tnet}.1`, { sql_parameterized: false }, data, 760, 320);
    addUser(shop.sys!, 'student', { groups: ['sudo', 'adm'], pw: 'set' });
    link(t, 'app', 'eth0', 'swt', fa(3));
    const admin = data.users[1];
    const tasks: Task[] = [
      { id: 'patch', text: 'Fix the Apache vulnerability on WEB01 (upgrade the package).', explain: 'apt install --only-upgrade apache2.', check: ({ topo }) => (VULNDB.filter((v) => reallyVulnerable(byId(topo, 'web')!, v)).length ? failR('WEB01 is still vulnerable – upgrade apache2.') : pass('WEB01 patched.')) },
      { id: 'fixapp', text: 'Fix the SQL injection on SHOP (enable parameterised queries and restart).', explain: 'Edit app.conf: sql_parameterized=true.', check: ({ topo }) => (liveConf(topo, 'app').sql_parameterized ? pass('SQLi fix applied.') : failR('SHOP still uses string-built queries (sql_parameterized=false) or was not restarted.')) },
      { id: 'retest-scan', text: 'Re-scan WEB01 (credentialed) and save proof of closure to ~/engagement/retest-web.csv.', explain: 'The CVE should be gone.', check: ({ topo }) => {
          const c = sysIn(topo, 'ws').fs['/home/student/engagement/retest-web.csv']?.c;
          if (c === undefined) return failR('~/engagement/retest-web.csv does not exist.');
          return /CVE-2021-41773/.test(c) ? failR('The retest still shows CVE-2021-41773 – patch before retesting.') : pass('Patch validated by rescan.');
        } },
      { id: 'retest-app', text: 'Re-test the SQL injection on SHOP and save the (now-failing) response to ~/engagement/retest-sqli.txt.', explain: 'The injection must no longer leak data.', check: ({ topo }) => {
          const c = sysIn(topo, 'ws').fs['/home/student/engagement/retest-sqli.txt']?.c;
          if (c === undefined) return failR('~/engagement/retest-sqli.txt does not exist.');
          return c.includes(admin.password) ? failR('The injection still leaks credentials – fix it before retesting.') : pass('SQLi fix validated.');
        } },
      { id: 'q', text: 'Answer: what status should a finding have if the fix was applied but you have not re-tested it?', explain: 'Not closed until verified.', check: ({ answers }) => pickAnswer(answers, 'q', 'Still open (pending validation)') },
    ];
    const injection = `http://${tnet}.22/products?id=0%20UNION%20SELECT%20username,password%20FROM%20users`;
    const cmds = ['web::sudo apt install --only-upgrade apache2', 'app::' + writeAsRoot('/opt/webapp/app.conf', confText({ ...parseConf(shop.sys!.webLive), sql_parameterized: true }))[0], 'app::' + (writeAsRoot('/opt/webapp/app.conf', confText({ ...parseConf(shop.sys!.webLive), sql_parameterized: true }))[1] ?? 'true'), 'app::sudo systemctl restart webapp', `ws::vulnscan --credentialed --csv ~/engagement/retest-web.csv ${tnet}.21`, `ws::curl '${injection}' -o ~/engagement/retest-sqli.txt`];
    const webCmds = ['sudo apt install --only-upgrade apache2'];
    const appCmds = [...writeAsRoot('/opt/webapp/app.conf', confText({ ...parseConf(shop.sys!.webLive), sql_parameterized: true })), 'sudo systemctl restart webapp'];
    const wsCmds = [`vulnscan --credentialed --csv ~/engagement/retest-web.csv ${tnet}.21`, `curl '${injection}' -o ~/engagement/retest-sqli.txt`];
    void cmds;
    return {
      seed,
      brief: `The remediation window has closed; validate it. On WEB01 (${tnet}.21) the Apache path-traversal finding was supposed to be patched, and on SHOP (${tnet}.22) the SQL injection was supposed to be fixed – but you must apply and then VALIDATE both. You have authorized shell access on both hosts. Apply the fixes, re-run the original tests from ASSESS01, and save proof that each finding is closed (with no regression).`,
      summary: `${tnet}.21`,
      topology: t,
      tasks,
      answers: [{ id: 'q', label: 'Status if not retested', options: ['Still open (pending validation)', 'Closed', 'False positive', 'Accepted'] }],
      examMinutes: 35,
      guided: [
        { title: 'Patch WEB01', device: 'WEB01', cmd: 'sudo apt install --only-upgrade apache2', body: 'apt list --upgradable shows what needs it.' },
        { title: 'Fix SHOP', device: 'SHOP', cmd: 'sudo nano /opt/webapp/app.conf', body: 'sql_parameterized=true; sudo systemctl restart webapp.' },
        { title: 'Re-scan', device: 'ASSESS01', cmd: `vulnscan --credentialed --csv ~/engagement/retest-web.csv ${tnet}.21`, body: 'The CVE should be gone.' },
        { title: 'Re-test SQLi', device: 'ASSESS01', cmd: `curl '${injection}' -o ~/engagement/retest-sqli.txt`, body: 'Now returns "Invalid product id" instead of leaking data.' },
      ],
      hints: ['Apply, then re-run the exact original test.', 'apt install --only-upgrade apache2; app.conf sql_parameterized=true + restart.', 'Re-scan and re-inject; both must come back clean.', 'A fix is not closed until the retest proves it.', `WEB01: ${webCmds.join(' ; ')}\nSHOP: ${appCmds.join(' ; ')}\nASSESS01: ${wsCmds.join(' ; ')}`],
      solution: `WEB01:\n ${webCmds.join('\n ')}\nSHOP:\n ${appCmds.join('\n ')}\nASSESS01:\n ${wsCmds.join('\n ')}`,
      solve(t) {
        t = sh(t, 'web', webCmds);
        t = sh(t, 'app', appCmds);
        t = sh(t, 'ws', wsCmds);
        return { topo: t, answers: { q: 'Still open (pending validation)' }, events: [] };
      },
    };
  },
};

// ------------------------------------------------------------------ ETH-015
export const ETH015: FunctionalLab = {
  meta: labById('ETH-015')!,
  canonicalSeed: 515015,
  concept: `The report is the deliverable. A good assessment report has:
• Executive summary – business-level risk, no jargon, for leadership.
• Scope & methodology – what was tested, when, how, and what was out of scope.
• Findings – each with a title, severity (CVSS), affected assets, evidence (the request/output), impact and specific remediation.
• Remediation plan – prioritised, with owners and timelines.
• Appendices – raw evidence.
Order findings by severity. Tie every finding to evidence you actually captured. This lab assembles a structured report from the engagement's findings and checks it has the required sections and correct severities.`,
  takeaways: ['Executive summary for leadership; technical findings with evidence for engineers.', 'Every finding: severity, affected asset, evidence, impact, specific fix.', 'Order by severity; back claims with captured evidence.'],
  related: ['ETH-012', 'ETH-014', 'SEC-020'],
  generate(seed, mode) {
    const rng = createRng(seed);
    const t: Topology = { devices: [], links: [] };
    const d = workstation(t, rng, 'ws', '10.10.0.10', undefined, 300, 200);
    const s = d.sys!;
    const findings = [
      { id: 'F-1', title: 'Unauthenticated RCE (Apache 2.4.49 path traversal)', sev: 'Critical', asset: '10.0.20.21', fix: 'Upgrade apache2' },
      { id: 'F-2', title: 'SQL injection leaking credentials', sev: 'Critical', asset: '10.0.20.22', fix: 'Parameterised queries' },
      { id: 'F-3', title: 'Default admin credentials', sev: 'High', asset: '10.0.20.22', fix: 'Change password + MFA' },
      { id: 'F-4', title: 'Telnet cleartext login', sev: 'Medium', asset: '10.0.20.23', fix: 'Disable telnet, use SSH' },
      ...(hard(mode) ? [{ id: 'F-5', title: 'Expired TLS certificate', sev: 'Medium', asset: '10.0.20.21', fix: 'Reissue certificate' }] : []),
    ];
    const order = ['Critical', 'High', 'Medium', 'Low'];
    const ranked = [...findings].sort((a, b) => order.indexOf(a.sev) - order.indexOf(b.sev));
    dirAt(s, '/home/student/engagement', 0o755, 'student', 'student');
    fileAt(s, '/home/student/engagement/findings.csv', ['id,title,severity,asset,remediation', ...findings.map((f) => `${f.id},"${f.title}",${f.sev},${f.asset},"${f.fix}"`)].join('\n') + '\n', 0o644, 'student', 'student');
    const required = ['executive summary', 'scope', 'methodology', 'findings', 'remediation'];
    const tasks: Task[] = [
      { id: 'report', text: 'Write ~/engagement/report.md containing the required sections (an Executive Summary, Scope, Methodology, Findings, and a Remediation plan) with each finding listed.', explain: 'A complete report structure.', check: ({ topo }) => {
          const c = (sysIn(topo, 'ws').fs['/home/student/engagement/report.md']?.c ?? '').toLowerCase();
          const missing = required.filter((r) => !c.includes(r));
          if (missing.length) return failR(`The report is missing section(s): ${missing.join(', ')}.`);
          for (const f of findings) if (!c.includes(f.id.toLowerCase())) return failR(`Finding ${f.id} is not in the report.`);
          return pass('Report has all sections and findings.');
        } },
      { id: 'order', text: 'Write the finding IDs ordered by severity (Critical first) to ~/engagement/finding-order.txt.', explain: 'Highest severity first.', check: ({ topo }) => {
          const got = (sysIn(topo, 'ws').fs['/home/student/engagement/finding-order.txt']?.c ?? '').split('\n').map((x) => x.trim()).filter(Boolean);
          const want = ranked.map((f) => f.id);
          // allow any order within the same severity
          const sevOf = (id: string) => findings.find((f) => f.id === id)?.sev;
          const ok = got.length === want.length && got.every((id, i) => order.indexOf(sevOf(id)!) === order.indexOf(ranked[i].sev));
          return ok ? pass('Findings ordered by severity.') : failR(`Order ${got.join(',')} is not by severity (Critical→High→Medium).`);
        } },
      { id: 'q1', text: 'Answer: which section is written for non-technical leadership?', explain: 'Executive summary.', check: ({ answers }) => pickAnswer(answers, 'q1', 'Executive summary') },
      { id: 'q2', text: 'Answer: how many Critical findings are there?', explain: 'Count them.', check: ({ answers }) => answerEq(answers, 'q2', findings.filter((f) => f.sev === 'Critical').length, 'Count') },
      { id: 'q3', text: 'Answer: what must every finding be backed by?', explain: 'Evidence.', check: ({ answers }) => pickAnswer(answers, 'q3', 'Evidence captured during testing') },
    ];
    const reportBody = `# Security Assessment Report (TRAINING)\n\n## Executive Summary\nThis assessment of the training range identified ${findings.filter((f) => f.sev === 'Critical').length} critical and other findings that place customer data at risk. Priority fixes are listed below.\n\n## Scope\nAuthorized hosts 10.0.20.0/24 (training range). Out of scope: production systems.\n\n## Methodology\nAuthorized discovery, port/service enumeration, credentialed vulnerability scanning and web-app testing, per the agreed Rules of Engagement.\n\n## Findings\n${ranked.map((f) => `### ${f.id} – ${f.title} [${f.sev}]\nAffected: ${f.asset}. Evidence: see appendix. Remediation: ${f.fix}.`).join('\n\n')}\n\n## Remediation Plan\n${ranked.map((f, i) => `${i + 1}. [${f.sev}] ${f.id}: ${f.fix} (owner: system owner).`).join('\n')}\n`;
    const reportLines = reportBody.split('\n').map((l) => `'${l.replace(/'/g, '')}'`).join(' ');
    const cmds = [`printf '%s\\n' ${reportLines} > ~/engagement/report.md`, `printf '%s\\n' ${ranked.map((f) => f.id).join(' ')} > ~/engagement/finding-order.txt`];
    return {
      seed,
      brief: `Assemble the final assessment report from the engagement findings in ~/engagement/findings.csv on ASSESS01. Produce ~/engagement/report.md with an Executive Summary, Scope, Methodology, Findings (each listed) and a Remediation plan, and order the findings by severity in ~/engagement/finding-order.txt.`,
      summary: `${findings.length} findings`,
      topology: t,
      tasks,
      answers: [{ id: 'q1', label: 'Section for leadership', options: ['Executive summary', 'Methodology', 'Appendix', 'Findings'] }, { id: 'q2', label: 'Critical findings' }, { id: 'q3', label: 'Findings backed by', options: ['Evidence captured during testing', 'The scanner name', 'A CVSS score alone', 'The tester\'s opinion'] }],
      examMinutes: 40,
      guided: [
        { title: 'Read the findings', device: 'ASSESS01', cmd: 'cat ~/engagement/findings.csv', body: 'id, title, severity, asset, remediation.' },
        { title: 'Structure the report', device: 'ASSESS01', cmd: 'nano ~/engagement/report.md', body: 'Executive Summary, Scope, Methodology, Findings, Remediation.' },
        { title: 'Order by severity', device: 'ASSESS01', cmd: 'nano ~/engagement/finding-order.txt', body: 'Critical, then High, then Medium.' },
      ],
      hints: ['Executive summary + scope + methodology + findings + remediation.', 'List every finding with severity, asset, evidence and fix.', `${findings.filter((f) => f.sev === 'Critical').length} critical findings.`, 'Order Critical → High → Medium.', cmds.join('\n')],
      solution: `Write report.md with all sections; order: ${ranked.map((f) => f.id).join(', ')}`,
      solve(t) {
        t = sh(t, 'ws', cmds);
        return { topo: t, answers: { q1: 'Executive summary', q2: String(findings.filter((f) => f.sev === 'Critical').length), q3: 'Evidence captured during testing' }, events: [] };
      },
    };
  },
};
