// SEC-001 … SEC-010: risk, CIA, least privilege, RBAC, firewall policy and troubleshooting,
// segmentation, IDS triage, secure remote access, encryption
import { createRng } from '../../engine/rng';
import type { Topology } from '../../engine/types';
import { getIface } from '../../engine/network';
import { can, groupByName, sudoRights, userByName } from '../../os/linux/sys';
import { iptRestore, iptSave } from '../../os/linux/iptables';
import { decryptText, keyIn, newKey, pem, pkDecrypt, pubOf } from '../../os/linux/pki';
import { labById } from '../catalog';
import type { FunctionalLab, Task } from '../types';
import { byId, causesCheck, fa, G0, G1, hard, ios, link, mk, nets, pickAnswer, rIf, setAddrCmds, setIp } from './common';
import { answerEq, dirAt, failR, fileAt, linuxHost, modeOf, pass, q, sh, sysIn, writeAsRoot } from './linuxCommon';
import { addService, fwHost, flows, ipOf, sw, type Ca } from './secCommon';
import { hex, sha256 } from '../../os/linux/hash';

void (null as unknown as Ca);
const PEOPLE = ['amira', 'ben', 'chen', 'dana', 'eli', 'farah', 'gus', 'hana', 'ivan', 'jade', 'kofi', 'lena', 'milo', 'nora'];

// ------------------------------------------------------------------ SEC-001
export const SEC001: FunctionalLab = {
  meta: labById('SEC-001')!,
  canonicalSeed: 401001,
  concept: `Risk management vocabulary:
• Asset – something of value (data, systems, people, reputation).   • Threat – what could cause harm (ransomware gang, insider, flood).
• Vulnerability – a weakness a threat can exploit (telnet enabled, no backups, untrained users).   • Control – a safeguard that reduces risk.
• Risk = Likelihood × Impact (here on 1–5 scales → 1–25). A risk register lists each asset/threat/vulnerability pair with its rating, owner and treatment.
Treatments: mitigate (add a control), transfer (insurance, contract), avoid (stop the activity), accept (document and sign off).
Work from the register: rank by risk, fix the highest risks first, re-rate after treatment (residual risk).
  awk -F, -v OFS=, 'NR==1{print;next}{$6=$4*$5; print}' register.csv > rated.csv     sort -t, -k6 -nr`,
  takeaways: ['Risk = likelihood × impact; rank and treat the highest first.', 'A threat exploits a vulnerability to harm an asset.', 'Mitigating a technical vulnerability is a control you can verify.'],
  related: ['SEC-002', 'SEC-016', 'ICS-002'],
  generate(seed, mode) {
    const rng = createRng(seed);
    const t: Topology = { devices: [], links: [] };
    const [lan] = nets(rng, 1);
    const mgmt = linuxHost(t, 'MGMT01', rng, 'mgmt', { ip: `${lan}.10`, kind: 'pc', x: 120, y: 200 });
    const web = linuxHost(t, 'WEB01', rng, 'web', { ip: `${lan}.80`, x: 520, y: 120 });
    linuxHost(t, 'FILE01', rng, 'file', { ip: `${lan}.20`, x: 520, y: 300 });
    sw(t, 'SW1', rng, 'sw', 320, 200);
    link(t, 'mgmt', 'eth0', 'sw', fa(1));
    link(t, 'web', 'eth0', 'sw', fa(2));
    link(t, 'file', 'eth0', 'sw', fa(3));
    addService(web, 'inetd', 23, 'tcp', '/usr/sbin/inetd', 'telnetd');
    const rows = [
      { asset: 'WEB01', threat: 'Credential theft', vuln: 'Telnet enabled (cleartext logins)' },
      { asset: 'FILE01', threat: 'Ransomware', vuln: 'No offline backups' },
      { asset: 'HR-PC', threat: 'Phishing', vuln: 'Staff not trained' },
      { asset: 'DB01', threat: 'Data breach', vuln: 'Default admin password' },
      ...(hard(mode) ? [{ asset: 'LAPTOPS', threat: 'Theft', vuln: 'Disks not encrypted' }] : []),
    ].map((r) => ({ ...r, l: rng.int(1, 5), i: rng.int(2, 5) }));
    // make the maximum unique
    const max = Math.max(...rows.map((r) => r.l * r.i));
    const tops = rows.filter((r) => r.l * r.i === max);
    if (tops.length > 1) tops.slice(1).forEach((r) => (r.l = Math.max(1, r.l - 1)));
    const top = rows.reduce((a, b) => (b.l * b.i > a.l * a.i ? b : a));
    const csv = ['asset,threat,vulnerability,likelihood,impact,risk', ...rows.map((r) => `${r.asset},${r.threat},${r.vuln},${r.l},${r.i},`)].join('\n') + '\n';
    dirAt(mgmt.sys!, '/home/student/risk', 0o755, 'student', 'student');
    fileAt(mgmt.sys!, '/home/student/risk/register.csv', csv, 0o644, 'student', 'student');
    const tasks: Task[] = [
      { id: 'rate', text: 'Every row of ~/risk/register.csv on MGMT01 has its risk column filled in (likelihood × impact).', explain: 'awk can compute the column.', check: ({ topo }) => {
          const c = sysIn(topo, 'mgmt').fs['/home/student/risk/register.csv']?.c ?? '';
          const lines = c.trim().split('\n').slice(1);
          if (lines.length !== rows.length) return failR(`The register has ${lines.length} data rows; expected ${rows.length}.`);
          for (const r of rows) {
            const l = lines.find((x) => x.startsWith(r.asset + ','));
            const v = l?.split(',')[5]?.trim();
            if (v !== String(r.l * r.i)) return failR(`${r.asset}: risk is "${v ?? ''}", expected likelihood × impact.`);
          }
          return pass('Register rated.');
        } },
      { id: 'telnet', text: 'The telnet vulnerability on WEB01 is mitigated: the telnet service (inetd) is stopped and disabled, and TCP 23 is closed.', explain: 'sudo systemctl disable --now inetd', check: ({ topo }) => {
          const u = sysIn(topo, 'web').units.find((x) => x.name === 'inetd');
          if (u && (u.active === 'active' || u.enabled)) return failR(`inetd is ${u.active}${u.enabled ? ' and enabled at boot' : ''}.`);
          return flows(topo, [{ from: 'mgmt', ip: `${lan}.80`, port: 23, want: false, label: 'Telnet to WEB01' }]);
        } },
      { id: 'q1', text: 'Answer: which asset carries the highest risk?', explain: 'Highest likelihood × impact.', check: ({ answers }) => answerEq(answers, 'q1', top.asset, 'Asset') },
      { id: 'q2', text: '"No offline backups" is a …', explain: 'A weakness → vulnerability.', check: ({ answers }) => pickAnswer(answers, 'q2', 'Vulnerability') },
      { id: 'q3', text: '"Ransomware" is a …', explain: 'Something that can cause harm → threat.', check: ({ answers }) => pickAnswer(answers, 'q3', 'Threat') },
    ];
    const awk = `awk -F, -v OFS=, 'NR==1{print;next}{$6=$4*$5; print}' ~/risk/register.csv > ~/risk/rated.csv`;
    const cmds = [awk, 'mv ~/risk/rated.csv ~/risk/register.csv'];
    const opts = ['Asset', 'Threat', 'Vulnerability', 'Control'];
    return {
      seed,
      brief: `You are building the first risk register for a small office. The draft is in ~/risk/register.csv on MGMT01 – likelihood and impact are rated 1–5, the risk column is empty. Calculate the risks, identify the top risk, and fix the one technical vulnerability you can verify today: telnet on WEB01.`,
      summary: top.asset,
      topology: t,
      tasks,
      answers: [{ id: 'q1', label: 'Highest-risk asset' }, { id: 'q2', label: '"No offline backups" is a', options: opts }, { id: 'q3', label: '"Ransomware" is a', options: opts }],
      examMinutes: 20,
      guided: [
        { title: 'Read the register', device: 'MGMT01', cmd: 'cat ~/risk/register.csv', body: 'Or cat it. Columns: asset, threat, vulnerability, likelihood, impact, risk.' },
        { title: 'Compute risk', device: 'MGMT01', cmd: awk, body: 'Then mv ~/risk/rated.csv ~/risk/register.csv. -v OFS=, keeps the commas.' },
        { title: 'Rank', device: 'MGMT01', cmd: 'sort -t, -k6 -nr ~/risk/register.csv | head -3', body: 'The first data line is the top risk.' },
        { title: 'Mitigate telnet', device: 'WEB01', cmd: 'sudo systemctl disable --now inetd', body: 'Verify from MGMT01: nc -zv WEB01-IP 23 → refused.' },
      ],
      hints: ['Risk = likelihood × impact.', 'awk -F, splits on commas; $4 and $5 are likelihood and impact.', 'sort -t, -k6 -nr ranks by the risk column.', `${awk} ; mv … ; sudo systemctl disable --now inetd (on WEB01)`, `${cmds.join('\n')}\nWEB01: sudo systemctl disable --now inetd\nTop risk: ${top.asset}; backups = vulnerability; ransomware = threat`],
      solution: `MGMT01:\n ${cmds.join('\n ')}\nWEB01:\n sudo systemctl disable --now inetd\nTop risk: ${top.asset}`,
      solve(t) {
        t = sh(t, 'mgmt', cmds);
        t = sh(t, 'web', ['sudo systemctl disable --now inetd']);
        return { topo: t, answers: { q1: top.asset, q2: 'Vulnerability', q3: 'Threat' }, events: [] };
      },
    };
  },
};

// ------------------------------------------------------------------ SEC-002
export const SEC002: FunctionalLab = {
  meta: labById('SEC-002')!,
  canonicalSeed: 402002,
  concept: `The CIA triad:
• Confidentiality – only authorised people can read the data. Controls: permissions, encryption, need-to-know.
• Integrity – data and systems are not changed without authorisation, and changes are detectable. Controls: write permissions, hashes/baselines, signatures, change control.
• Availability – systems and data are there when needed. Controls: redundancy, monitoring, services that start at boot, backups, DDoS protection.
Some incidents hit more than one property; classify by the PRIMARY impact.
  chown root:hr file ; chmod 640 file        (C)
  sha256sum /var/www/html/* > baseline ; sha256sum -c baseline       (I)
  systemctl enable --now service             (A)`,
  takeaways: ['Map each incident to the property it violates, then pick a matching control.', 'Hash baselines make integrity violations detectable.', 'Availability includes "starts automatically after a reboot".'],
  related: ['SEC-001', 'SEC-011', 'SEC-003'],
  generate(seed, mode) {
    const rng = createRng(seed);
    const t: Topology = { devices: [], links: [] };
    const d = linuxHost(t, 'APP01', rng, 'app', { ip: '10.20.0.15', extraGroups: ['hr'], users: [{ name: 'student', groups: ['sudo', 'adm'] }, { name: rng.pick(PEOPLE), groups: ['hr'] }] });
    const s = d.sys!;
    fileAt(s, '/srv/hr/salaries.csv', 'employee,salary\nA. Khan,84000\nB. Ortiz,79000\n', 0o644);
    if (hard(mode)) fileAt(s, '/tmp/salaries-backup.csv', 'employee,salary\nA. Khan,84000\nB. Ortiz,79000\n', 0o644, 'student', 'student');
    const golden = '<html><body><h1>Inventory portal</h1></body></html>\n';
    fileAt(s, '/opt/release/index.html', golden, 0o644);
    fileAt(s, '/opt/release/about.html', '<html><body>About us</body></html>\n', 0o644);
    dirAt(s, '/var/www/html', 0o775, 'www-data', 'www-data');
    fileAt(s, '/var/www/html/index.html', '<html><body><h1>HACKED BY ZeR0</h1></body></html>\n', 0o664, 'www-data', 'www-data');
    fileAt(s, '/var/www/html/about.html', '<html><body>About us</body></html>\n', 0o664, 'www-data', 'www-data');
    s.units.push({ name: 'inventory', description: 'Inventory API', exec: '/usr/sbin/inventory', enabled: false, active: 'failed', port: 8080, proto: 'tcp' });
    const incidents = rng.shuffle([
      { id: 'c', text: 'All staff can open the salary spreadsheet', want: 'Confidentiality' },
      { id: 'i', text: 'The intranet home page was replaced with an attacker message', want: 'Integrity' },
      { id: 'a', text: 'The inventory API did not come back after the weekend reboot', want: 'Availability' },
    ]);
    const tasks: Task[] = [
      { id: 'conf', text: `Confidentiality: /srv/hr/salaries.csv is owned by root:hr with mode 640${hard(mode) ? ', and no stray copies remain in /tmp' : ''}.`, explain: 'chown + chmod.', check: ({ topo }) => {
          const ss = sysIn(topo, 'app');
          const n = ss.fs['/srv/hr/salaries.csv'];
          if (!n) return failR('salaries.csv is missing – do not delete business data.');
          if (n.uid !== 0 || n.gid !== groupByName(ss, 'hr')!.gid || modeOf(n) !== 0o640) return failR(`Owner/mode are ${n.uid}:${n.gid} ${modeOf(n).toString(8)}.`);
          if (ss.fs['/tmp/salaries-backup.csv']) return failR('/tmp/salaries-backup.csv is still world-readable.');
          return pass('Salary data restricted to HR.');
        } },
      { id: 'integ', text: 'Integrity: the web root (/var/www/html and its files) is owned by root and not writable by www-data, the home page is restored from /opt/release, and a SHA-256 baseline of all web files is saved as /var/lib/integrity/www.sha256 (it verifies cleanly).', explain: 'cp, chown -R root:root, chmod, sha256sum.', check: ({ topo }) => {
          const ss = sysIn(topo, 'app');
          const files = ['/var/www/html/index.html', '/var/www/html/about.html'];
          if (ss.fs['/var/www/html/index.html']?.c !== golden) return failR('index.html is not the released version.');
          for (const p of ['/var/www/html', ...files]) if (can(ss, 'www-data', ss.fs[p], 'w')) return failR(`${p} is writable by www-data.`);
          const base = ss.fs['/var/lib/integrity/www.sha256']?.c ?? '';
          for (const f of files) {
            const want = hex(sha256(ss.fs[f].c ?? ''));
            if (!base.split('\n').some((l) => l.startsWith(want) && l.trim().endsWith(f))) return failR(`The baseline has no current SHA-256 line for ${f}.`);
          }
          return pass('Web root protected and baselined.');
        } },
      { id: 'avail', text: 'Availability: the inventory service is running and enabled at boot.', explain: 'systemctl enable --now inventory', check: ({ topo }) => {
          const u = sysIn(topo, 'app').units.find((x) => x.name === 'inventory')!;
          return u.active === 'active' && u.enabled ? pass('Service running and enabled.') : failR(`inventory is ${u.active}${u.enabled ? '' : ', not enabled'}.`);
        } },
      ...incidents.map((x, i): Task => ({ id: `q${i}`, text: `Answer: "${x.text}" is primarily a loss of …`, explain: x.want, check: ({ answers }) => pickAnswer(answers, `q${i}`, x.want) })),
    ];
    const cmds = ['sudo chown root:hr /srv/hr/salaries.csv', 'sudo chmod 640 /srv/hr/salaries.csv', ...(hard(mode) ? ['rm /tmp/salaries-backup.csv'] : []), 'sudo cp /opt/release/index.html /var/www/html/index.html', 'sudo chown -R root:root /var/www/html', 'sudo chmod 755 /var/www/html', 'sudo chmod 644 /var/www/html/index.html /var/www/html/about.html', 'sudo mkdir -p /var/lib/integrity', 'sha256sum /var/www/html/index.html /var/www/html/about.html | sudo tee /var/lib/integrity/www.sha256', 'sha256sum -c /var/lib/integrity/www.sha256', 'sudo systemctl enable --now inventory'];
    return {
      seed,
      brief: `Three incidents were reported on APP01 this week:\n${incidents.map((x, i) => `${i + 1}. ${x.text}.`).join('\n')}\nClassify each by the CIA property it violated and put a control in place for each one.${hard(mode) ? ' Someone also left a copy of the salary file lying around.' : ''}`,
      summary: incidents.map((x) => x.id).join(''),
      topology: t,
      tasks,
      answers: incidents.map((x, i) => ({ id: `q${i}`, label: `Incident ${i + 1}`, options: ['Confidentiality', 'Integrity', 'Availability'] })),
      examMinutes: 20,
      guided: [
        { title: 'Confidentiality', device: 'APP01', cmd: 'ls -l /srv/hr', body: 'sudo chown root:hr … ; sudo chmod 640 …' },
        { title: 'Integrity: restore and lock down', device: 'APP01', cmd: 'ls -la /var/www/html', body: 'Copy the released page back; chown -R root:root; chmod 755 dir / 644 files.' },
        { title: 'Integrity: baseline', device: 'APP01', cmd: 'sha256sum /var/www/html/*.html | sudo tee /var/lib/integrity/www.sha256', body: 'Create /var/lib/integrity first; verify with sha256sum -c.' },
        { title: 'Availability', device: 'APP01', cmd: 'systemctl status inventory', body: 'sudo systemctl enable --now inventory' },
      ],
      hints: ['C → who can read; I → who can change and can we detect change; A → is it up and will it come back.', 'ls -l, systemctl status, sha256sum.', 'Restore index.html from /opt/release before you create the baseline.', 'chown/chmod ; cp ; sha256sum … | sudo tee … ; systemctl enable --now', cmds.join('\n')],
      solution: cmds.join('\n') + '\n' + incidents.map((x, i) => `${i + 1}: ${x.want}`).join('; '),
      solve(t) {
        t = sh(t, 'app', cmds);
        return { topo: t, answers: Object.fromEntries(incidents.map((x, i) => [`q${i}`, x.want])), events: [] };
      },
    };
  },
};

// ------------------------------------------------------------------ SEC-003
export const SEC003: FunctionalLab = {
  meta: labById('SEC-003')!,
  canonicalSeed: 403003,
  concept: `Least privilege: every account gets exactly the rights its job needs – no more, and only while needed.
Audit for excess:
  getent group sudo            who can become root?
  sudo -l -U deploy            what exactly may this account run?
  find / -perm -4000 -type f   setuid programs        ls -ld /srv/*   world-writable directories (others "w")
Reduce:
  sudo gpasswd -d intern sudo
  /etc/sudoers.d/deploy:  deploy ALL=(root) NOPASSWD: /usr/bin/systemctl restart webapp
  sudo chown root:reports /srv/reports ; sudo chmod 2770 /srv/reports     (group work dir, setgid)
  sudo chmod u-s /usr/local/bin/backup.sh
Then VERIFY that legitimate work still functions – least privilege that breaks the business gets rolled back.`,
  takeaways: ['Replace "ALL" sudo rules with the specific commands a role needs.', 'Remove people from admin groups when the need ends.', 'Prove that the legitimate access still works after the change.'],
  related: ['LNX-005', 'SEC-004', 'WIN-015'],
  generate(seed, mode) {
    const rng = createRng(seed);
    const t: Topology = { devices: [], links: [] };
    const [intern, analyst] = rng.shuffle(PEOPLE).slice(0, 2);
    const d = linuxHost(t, 'APP01', rng, 'app', { ip: '10.30.0.20', extraGroups: ['reports'], users: [{ name: 'student', groups: ['sudo', 'adm'] }, { name: intern, groups: ['sudo'] }, { name: analyst, groups: ['reports'] }, { name: 'deploy' }] });
    const s = d.sys!;
    fileAt(s, '/etc/sudoers.d/deploy', 'deploy ALL=(ALL) NOPASSWD: ALL\n', 0o440);
    dirAt(s, '/srv/reports', 0o777);
    fileAt(s, '/srv/reports/q3.csv', 'region,revenue\nnorth,1200\n', 0o666, analyst, 'reports');
    s.units.push({ name: 'webapp', description: 'Web application', exec: '/usr/sbin/webapp', enabled: true, active: 'active' });
    if (hard(mode)) fileAt(s, '/usr/local/bin/backup.sh', '#!/bin/bash\ntar czf /var/backups/etc.tgz /etc\n', 0o4755);
    const tasks: Task[] = [
      { id: 'intern', text: `${intern} (an intern who only needs to log in) is no longer in the sudo group.`, explain: 'gpasswd -d', check: ({ topo }) => (groupByName(sysIn(topo, 'app'), 'sudo')!.members.includes(intern) ? failR(`${intern} is still in sudo.`) : pass('Intern has no admin rights.')) },
      { id: 'deploy', text: 'deploy may run ONLY "/usr/bin/systemctl restart webapp" as root (no ALL).', explain: 'Edit /etc/sudoers.d/deploy with visudo -f.', check: ({ topo }) => {
          const r = sudoRights(sysIn(topo, 'app'), 'deploy');
          if (r.all) return failR('deploy can still run ALL commands.');
          if (!r.cmds.some((c) => c.replace(/\s+/g, ' ').trim() === '/usr/bin/systemctl restart webapp')) return failR('deploy can no longer restart webapp – the deployment pipeline would break.');
          return r.cmds.every((c) => c.replace(/\s+/g, ' ').trim() === '/usr/bin/systemctl restart webapp') ? pass('deploy limited to its job.') : failR(`deploy has extra commands: ${r.cmds.join(', ')}.`);
        } },
      { id: 'reports', text: `/srv/reports is not accessible to "others" any more, is group-owned by reports, and ${analyst} can still read and write q3.csv.`, explain: 'chown root:reports ; chmod 2770 ; fix the file mode too.', check: ({ topo }) => {
          const ss = sysIn(topo, 'app');
          const dn = ss.fs['/srv/reports'];
          const fn = ss.fs['/srv/reports/q3.csv'];
          if ((dn.mode & 0o007) !== 0) return failR('/srv/reports still grants access to others.');
          if (dn.gid !== groupByName(ss, 'reports')!.gid) return failR('/srv/reports is not group-owned by reports.');
          if (!fn || (fn.mode & 0o007) !== 0) return failR('q3.csv is still accessible to others (or was deleted).');
          if (!can(ss, analyst, dn, 'x') || !can(ss, analyst, fn, 'r') || !can(ss, analyst, fn, 'w')) return failR(`${analyst} lost access to the reports – too restrictive.`);
          return pass('Reports restricted to the reports group.');
        } },
      ...(hard(mode) ? [{ id: 'suid', text: '/usr/local/bin/backup.sh is no longer setuid root.', explain: 'chmod u-s', check: ({ topo }: { topo: Topology }) => ((sysIn(topo, 'app').fs['/usr/local/bin/backup.sh'].mode & 0o4000) ? failR('backup.sh is still setuid.') : pass('setuid removed.')) }] : []),
      { id: 'q', text: 'Answer: which principle says accounts get only the rights their job requires?', explain: 'Least privilege.', check: ({ answers }) => pickAnswer(answers, 'q', 'Least privilege') },
    ];
    const cmds = [`sudo gpasswd -d ${intern} sudo`, ...writeAsRoot('/etc/sudoers.d/deploy', 'deploy ALL=(root) NOPASSWD: /usr/bin/systemctl restart webapp\n', '440'), 'sudo visudo -c', 'sudo chown root:reports /srv/reports', 'sudo chmod 2770 /srv/reports', 'sudo chmod 660 /srv/reports/q3.csv', ...(hard(mode) ? ['sudo chmod u-s /usr/local/bin/backup.sh'] : [])];
    return {
      seed,
      brief: `An access review of APP01 found: the intern ${intern} is a sudoer, the deploy account can run anything as root (it only restarts webapp), and the shared reports folder is world-writable.${hard(mode) ? ' The reviewer also flagged an odd setuid script.' : ''} Reduce every account to what it needs – without breaking deployments or the reporting team (${analyst}).`,
      summary: intern,
      topology: t,
      tasks,
      answers: [{ id: 'q', label: 'Principle', options: ['Least privilege', 'Defense in depth', 'Separation of duties', 'Need to know'] }],
      examMinutes: 20,
      guided: [
        { title: 'Who is admin?', device: 'APP01', cmd: 'getent group sudo', body: `sudo gpasswd -d ${intern} sudo` },
        { title: 'What may deploy do?', device: 'APP01', cmd: 'sudo -l -U deploy', body: 'sudo visudo -f /etc/sudoers.d/deploy → deploy ALL=(root) NOPASSWD: /usr/bin/systemctl restart webapp' },
        { title: 'Shared folder', device: 'APP01', cmd: 'ls -ld /srv/reports ; ls -l /srv/reports', body: 'chown root:reports, chmod 2770 on the dir, 660 on the file.' },
        { title: 'Verify', device: 'APP01', cmd: `sudo -u ${analyst} cat /srv/reports/q3.csv`, body: 'And sudo -l -U deploy once more.' },
      ],
      hints: ['Remove group membership, narrow sudo rules, tighten modes.', 'getent group sudo ; sudo -l -U deploy ; ls -ld', hard(mode) ? 'find / -perm -4000' : 'Others must have no bits on /srv/reports.', 'gpasswd -d ; visudo -f ; chown ; chmod', cmds.join('\n')],
      solution: cmds.join('\n'),
      solve(t) {
        t = sh(t, 'app', cmds);
        return { topo: t, answers: { q: 'Least privilege' }, events: [] };
      },
    };
  },
};

// ------------------------------------------------------------------ SEC-004
export const SEC004: FunctionalLab = {
  meta: labById('SEC-004')!,
  canonicalSeed: 404004,
  concept: `Role-based access control (RBAC): permissions are attached to ROLES; people get roles. Change the role, not 50 individual permissions.
On Linux, groups are the roles:
  sudo groupadd role-ap-clerk ; sudo usermod -aG role-ap-clerk amira
  sudo chgrp role-ap-clerk /srv/payments/drafts ; sudo chmod 2770 /srv/payments/drafts
Separation of duties (SoD): no single person may perform two steps that together allow fraud – e.g. CREATE a payment and APPROVE it. If a request asks for both, it must be refused (or approved as a documented exception with compensating controls).
Review regularly: getent group role-ap-manager.`,
  takeaways: ['Grant access through roles (groups), never directly to individuals.', 'Check every role request against separation-of-duty rules.', 'Verify with real access tests.'],
  related: ['SEC-003', 'WIN-005', 'ICS-006'],
  generate(seed, mode) {
    const rng = createRng(seed);
    const t: Topology = { devices: [], links: [] };
    const ppl = rng.shuffle(PEOPLE).slice(0, hard(mode) ? 6 : 5);
    const [c1, c2, m1, a1, conflict, other] = ppl;
    const d = linuxHost(t, 'FIN01', rng, 'fin', { ip: '10.40.0.30', users: [{ name: 'student', groups: ['sudo', 'adm'] }, ...ppl.map((n) => ({ name: n }))] });
    const s = d.sys!;
    for (const dir of ['drafts', 'approved', 'reports']) dirAt(s, `/srv/payments/${dir}`, 0o777);
    const roster = ['user,department,requested_roles', `${c1},Accounts Payable,ap-clerk`, `${c2},Accounts Payable,ap-clerk`, `${m1},Accounts Payable,ap-manager`, `${a1},Internal Audit,auditor`, `${conflict},Accounts Payable,ap-clerk;ap-manager`, ...(other ? [`${other},Marketing,none`] : [])].join('\n') + '\n';
    dirAt(s, '/home/student/hr', 0o755, 'student', 'student');
    fileAt(s, '/home/student/hr/roster.csv', roster, 0o644, 'student', 'student');
    const clerks = [c1, c2, conflict];
    const managers = [m1];
    const auditors = [a1];
    const P = (x: string) => `/srv/payments/${x}`;
    const acc = (ss: typeof s, u: string, dir: string, w: boolean) => {
      const n = ss.fs[P(dir)];
      return can(ss, u, n, 'x') && can(ss, u, n, w ? 'w' : 'r');
    };
    const tasks: Task[] = [
      { id: 'roles', text: 'Groups role-ap-clerk, role-ap-manager and role-auditor exist and contain exactly the people the roster grants (respecting separation of duties).', explain: 'groupadd + usermod -aG.', check: ({ topo }) => {
          const ss = sysIn(topo, 'fin');
          for (const [g, want] of [['role-ap-clerk', clerks], ['role-ap-manager', managers], ['role-auditor', auditors]] as const) {
            const grp = groupByName(ss, g);
            if (!grp) return failR(`Group ${g} does not exist.`);
            const have = [...grp.members].sort().join(',');
            if (have !== [...want].sort().join(',')) return failR(`${g} contains [${have}]; check the roster${g === 'role-ap-manager' ? ' and separation of duties' : ''}.`);
          }
          return pass('Roles assigned.');
        } },
      { id: 'perms', text: 'drafts: clerks read/write; approved: managers read/write; reports: auditors read-only. Nobody else has any access to the three folders.', explain: 'chgrp + chmod 2770 / 2750; owner root.', check: ({ topo }) => {
          const ss = sysIn(topo, 'fin');
          const matrix: [string, string, boolean, boolean][] = [];
          for (const u of ppl) {
            matrix.push([u, 'drafts', clerks.includes(u), clerks.includes(u)]);
            matrix.push([u, 'approved', managers.includes(u), managers.includes(u)]);
            matrix.push([u, 'reports', auditors.includes(u), false]);
          }
          for (const [u, dir, r, w] of matrix) {
            if (acc(ss, u, dir, false) !== r) return failR(`${u} ${r ? 'cannot' : 'can'} read ${P(dir)}.`);
            if (acc(ss, u, dir, true) !== w) return failR(`${u} ${w ? 'cannot' : 'can'} write ${P(dir)}.`);
          }
          return pass('Permissions follow the role matrix.');
        } },
      { id: 'q', text: 'Answer: which user\'s request violated separation of duties?', explain: 'Requested both create and approve.', check: ({ answers }) => answerEq(answers, 'q', conflict, 'User') },
    ];
    const cmds = ['sudo groupadd role-ap-clerk', 'sudo groupadd role-ap-manager', 'sudo groupadd role-auditor', ...clerks.map((u) => `sudo usermod -aG role-ap-clerk ${u}`), ...managers.map((u) => `sudo usermod -aG role-ap-manager ${u}`), ...auditors.map((u) => `sudo usermod -aG role-auditor ${u}`), `sudo chown root:role-ap-clerk ${P('drafts')}`, `sudo chmod 2770 ${P('drafts')}`, `sudo chown root:role-ap-manager ${P('approved')}`, `sudo chmod 2770 ${P('approved')}`, `sudo chown root:role-auditor ${P('reports')}`, `sudo chmod 2750 ${P('reports')}`];
    return {
      seed,
      brief: `Finance wants role-based access on FIN01. HR's roster is in ~/hr/roster.csv. Roles: ap-clerk creates payments (drafts), ap-manager approves them (approved), auditor reads reports. Today the three folders under /srv/payments are open to everyone. Build the roles, apply the matrix, and enforce separation of duties: nobody may both create and approve payments – where a request conflicts, grant only the user's first-listed role and report the conflict.`,
      summary: conflict,
      topology: t,
      tasks,
      answers: [{ id: 'q', label: 'SoD conflict user' }],
      examMinutes: 25,
      guided: [
        { title: 'Read the roster', device: 'FIN01', cmd: 'cat ~/hr/roster.csv', body: 'Who asks for two roles?' },
        { title: 'Create roles', device: 'FIN01', cmd: 'sudo groupadd role-ap-clerk', body: 'Also role-ap-manager and role-auditor; add people with usermod -aG.' },
        { title: 'Folder permissions', device: 'FIN01', cmd: `sudo chown root:role-ap-clerk ${P('drafts')} ; sudo chmod 2770 ${P('drafts')}`, body: 'approved → managers 2770, reports → auditors 2750.' },
        { title: 'Test', device: 'FIN01', cmd: `sudo -u ${m1} ls ${P('drafts')}`, body: 'Should be denied: managers do not create drafts.' },
      ],
      hints: ['Roles = groups; SoD = never clerk AND manager.', 'getent group ; ls -ld /srv/payments/*', `${conflict} requested ap-clerk;ap-manager – grant ap-clerk only.`, 'groupadd ; usermod -aG ; chown root:GROUP ; chmod 2770/2750', cmds.join('\n')],
      solution: `${cmds.join('\n')}\nSoD conflict: ${conflict}`,
      solve(t) {
        t = sh(t, 'fin', cmds);
        return { topo: t, answers: { q: conflict }, events: [] };
      },
    };
  },
};

// ------------------------------------------------------------------ SEC-005 / SEC-006 shared topology
function zoneNet(seed: number) {
  const rng = createRng(seed);
  const [lan, dmz] = nets(rng, 2);
  const wan = `203.0.113`;
  const t: Topology = { devices: [], links: [] };
  fwHost(t, 'FW1', rng, 'fw', [{ ip: `${lan}.1` }, { ip: `${dmz}.1` }, { ip: `${wan}.1` }], { x: 420, y: 220 });
  sw(t, 'SW-LAN', rng, 'swl', 220, 220);
  linuxHost(t, 'PC1', rng, 'pc', { ip: `${lan}.21`, gw: `${lan}.1`, kind: 'pc', x: 80, y: 140 });
  linuxHost(t, 'ADMIN', rng, 'adm', { ip: `${lan}.5`, gw: `${lan}.1`, kind: 'pc', x: 80, y: 300 });
  const web = linuxHost(t, 'WEB-DMZ', rng, 'web', { ip: `${dmz}.80`, gw: `${dmz}.1`, x: 420, y: 60 });
  addService(web, 'nginx', 80);
  addService(web, 'nginx-tls', 443);
  const inet = linuxHost(t, 'INTERNET', rng, 'inet', { ip: `${wan}.50`, gw: `${wan}.1`, x: 680, y: 220 });
  addService(inet, 'nginx-tls', 443);
  link(t, 'pc', 'eth0', 'swl', fa(1));
  link(t, 'adm', 'eth0', 'swl', fa(2));
  link(t, 'swl', G1, 'fw', 'eth0');
  link(t, 'web', 'eth0', 'fw', 'eth1');
  link(t, 'inet', 'eth0', 'fw', 'eth2');
  return { t, rng, lan, dmz, wan };
}
function zoneFlows(lan: string, dmz: string, wan: string, extra = false) {
  return [
    { from: 'inet', ip: `${dmz}.80`, port: 443, want: true, label: 'Internet → web HTTPS' },
    { from: 'inet', ip: `${dmz}.80`, port: 80, want: true, label: 'Internet → web HTTP' },
    { from: 'inet', ip: `${dmz}.80`, port: 22, want: false, label: 'Internet → web SSH' },
    { from: 'inet', ip: `${lan}.21`, port: 22, want: false, label: 'Internet → LAN' },
    { from: 'pc', ip: `${dmz}.80`, port: 443, want: true, label: 'LAN → web HTTPS' },
    { from: 'pc', ip: `${dmz}.80`, port: 22, want: false, label: 'PC1 → web SSH' },
    { from: 'adm', ip: `${dmz}.80`, port: 22, want: true, label: 'ADMIN → web SSH' },
    { from: 'pc', ip: `${wan}.50`, port: 443, want: true, label: 'LAN → Internet HTTPS' },
    { from: 'web', ip: `${lan}.21`, port: 22, want: false, label: 'DMZ → LAN' },
    { from: 'adm', ip: `${lan}.1`, port: 22, want: true, label: 'ADMIN → FW1 SSH' },
    { from: 'pc', ip: `${lan}.1`, port: 22, want: false, label: 'PC1 → FW1 SSH' },
    ...(extra ? [{ from: 'inet', ip: `${wan}.1`, port: 22, want: false, label: 'Internet → FW1 SSH' }] : []),
  ];
}
function goodRuleset(lan: string, dmz: string, log: boolean) {
  return [
    '*filter',
    ':INPUT DROP [0:0]',
    ':FORWARD DROP [0:0]',
    ':OUTPUT ACCEPT [0:0]',
    '-A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT',
    `-A INPUT -s ${lan}.5 -i eth0 -p tcp --dport 22 -j ACCEPT`,
    '-A FORWARD -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT',
    `-A FORWARD -i eth2 -o eth1 -d ${dmz}.80 -p tcp -m multiport --dports 80,443 -j ACCEPT`,
    `-A FORWARD -i eth0 -o eth1 -d ${dmz}.80 -p tcp --dport 443 -j ACCEPT`,
    `-A FORWARD -i eth0 -o eth1 -s ${lan}.5 -d ${dmz}.80 -p tcp --dport 22 -j ACCEPT`,
    '-A FORWARD -i eth0 -o eth2 -p tcp --dport 443 -j ACCEPT',
    ...(log ? ['-A FORWARD -j LOG --log-prefix "FW-DROP "'] : []),
    'COMMIT',
  ].join('\n') + '\n';
}
const persisted = (topo: Topology) => {
  const s = sysIn(topo, 'fw');
  const f = s.fs['/etc/iptables/rules.v4']?.c;
  if (!f) return failR('/etc/iptables/rules.v4 does not exist – the rules would be lost at reboot (netfilter-persistent save).');
  const norm = (x: string) => x.split('\n').filter((l) => l.startsWith('-') || l.startsWith(':')).map((l) => l.replace(/\[\d+:\d+\]/, '').trim()).join('\n');
  return norm(f) === norm(iptSave(s)) ? pass('Running rules are saved.') : failR('rules.v4 differs from the running ruleset – save again.');
};

export const SEC005: FunctionalLab = {
  meta: labById('SEC-005')!,
  canonicalSeed: 405005,
  concept: `A network firewall enforces policy between zones. Write the policy first (who → what → which port), then translate it into ordered rules:
1. Default deny:          iptables -P INPUT DROP ; iptables -P FORWARD DROP
2. Stateful return path:  iptables -A FORWARD -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT   (replies of allowed flows)
3. Specific allows, most specific first, scoped by interface (-i in, -o out), source/destination and port:
   iptables -A FORWARD -i eth2 -o eth1 -d 10.2.0.80 -p tcp -m multiport --dports 80,443 -j ACCEPT
4. (optional) Log what is dropped:  iptables -A FORWARD -j LOG --log-prefix "FW-DROP "
INPUT protects the firewall itself (management SSH from the admin host only); FORWARD handles traffic between zones.
iptables -L -n -v --line-numbers shows order and hit counters. Rules live in memory – save them: netfilter-persistent save (→ /etc/iptables/rules.v4) or iptables-save > /etc/iptables/rules.v4. You can also write the whole policy as a file and load it atomically with iptables-restore.`,
  takeaways: ['Default deny + explicit allows + an ESTABLISHED,RELATED rule.', 'Scope rules by interface, address and port.', 'Persist the ruleset and verify every required flow – allowed AND blocked.'],
  related: ['SEC-006', 'NET-018', 'SEC-007'],
  generate(seed, mode) {
    const { t, lan, dmz, wan } = zoneNet(seed);
    const log = hard(mode);
    const tasks: Task[] = [
      { id: 'policy', text: 'INPUT and FORWARD default policies are DROP.', explain: 'iptables -P', check: ({ topo }) => {
          const p = sysIn(topo, 'fw').ipt!.policy;
          return p.INPUT === 'DROP' && p.FORWARD === 'DROP' ? pass('Default deny.') : failR(`Policies: INPUT ${p.INPUT}, FORWARD ${p.FORWARD}.`);
        } },
      { id: 'flows', text: 'All flows in the policy table behave correctly (allowed ones work, everything else is blocked).', explain: 'Tested with real TCP connections through FW1.', check: ({ topo }) => flows(topo, zoneFlows(lan, dmz, wan, true)) },
      ...(log ? [{ id: 'log', text: 'Dropped forwarded traffic is logged with the prefix "FW-DROP" (last rule of FORWARD).', explain: 'LOG target.', check: ({ topo }: { topo: Topology }) => (sysIn(topo, 'fw').ipt!.rules.FORWARD.at(-1)?.target === 'LOG' && /FW-DROP/.test(sysIn(topo, 'fw').ipt!.rules.FORWARD.at(-1)?.logPrefix ?? '') ? pass('Drops are logged.') : failR('The last FORWARD rule is not a LOG rule with prefix FW-DROP.')) }] : []),
      { id: 'save', text: 'The running ruleset is saved to /etc/iptables/rules.v4.', explain: 'netfilter-persistent save', check: ({ topo }) => persisted(topo) },
      { id: 'q', text: 'Answer: why does a default-deny FORWARD chain need an ESTABLISHED,RELATED rule?', explain: 'Replies are new packets in the other direction.', check: ({ answers }) => pickAnswer(answers, 'q', 'So replies to allowed connections are let back in') },
    ];
    const rs = goodRuleset(lan, dmz, log);
    const cmds = [...writeAsRoot('/root/fw.rules', rs), 'sudo iptables-restore /root/fw.rules', 'sudo netfilter-persistent save'];
    return {
      seed,
      brief: `FW1 joins three zones: LAN ${lan}.0/24 (eth0), DMZ ${dmz}.0/24 (eth1) and the Internet ${wan}.0/24 (eth2). It forwards everything today. Implement this policy:
• Internet → WEB-DMZ (${dmz}.80): HTTP and HTTPS only.
• LAN → WEB-DMZ: HTTPS; SSH only from ADMIN (${lan}.5).
• LAN → Internet: HTTPS.
• DMZ → LAN: nothing. Internet → LAN: nothing.
• SSH to FW1 itself: only from ADMIN on the LAN side.
Everything else is denied. Make it survive a reboot.${log ? ' Also log dropped forwarded packets with the prefix "FW-DROP ".' : ''}`,
      summary: `${lan}/${dmz}`,
      topology: t,
      tasks,
      answers: [{ id: 'q', label: 'Why ESTABLISHED,RELATED?', options: ['So replies to allowed connections are let back in', 'To speed up the firewall', 'To allow ping', 'To log new connections'] }],
      examMinutes: 30,
      guided: [
        { title: 'Current state', device: 'FW1', cmd: 'sudo iptables -L -n -v --line-numbers', body: 'Policy ACCEPT, no rules. sysctl net.ipv4.ip_forward = 1 (it routes).' },
        { title: 'Default deny (careful!)', device: 'FW1', cmd: 'sudo iptables -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT', body: `Add your admin SSH rule (-s ${lan}.5 -i eth0 -p tcp --dport 22 -j ACCEPT) BEFORE -P INPUT DROP.` },
        { title: 'Forwarding rules', device: 'FW1', cmd: 'sudo iptables -A FORWARD -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT', body: 'Then one rule per allowed flow (-i/-o/-s/-d/-p/--dport), then -P FORWARD DROP.' },
        { title: 'Test', device: 'INTERNET', cmd: `nc -zv ${dmz}.80 443`, body: `Succeeds; nc -zv ${dmz}.80 22 must time out.` },
        { title: 'Persist', device: 'FW1', cmd: 'sudo netfilter-persistent save', body: 'cat /etc/iptables/rules.v4' },
      ],
      hints: ['Default deny, ESTABLISHED,RELATED first, then specific allows; INPUT for the firewall, FORWARD between zones.', 'iptables -L -n -v --line-numbers ; nc -zv from each zone.', 'eth0=LAN, eth1=DMZ, eth2=Internet. Use -i/-o to express zone direction.', 'iptables -P … DROP ; -A FORWARD -i eth2 -o eth1 -d WEB -p tcp -m multiport --dports 80,443 -j ACCEPT ; netfilter-persistent save', rs],
      solution: `Write this to a file and load it with sudo iptables-restore FILE, then sudo netfilter-persistent save:\n${rs}`,
      solve(t) {
        t = sh(t, 'fw', cmds);
        return { topo: t, answers: { q: 'So replies to allowed connections are let back in' }, events: [] };
      },
    };
  },
};

const FW_FAULTS = {
  shadow: 'A broad DROP rule shadows a later ACCEPT',
  noest: 'No ESTABLISHED,RELATED rule – replies are dropped',
  port: 'A rule allows the wrong port',
  permissive: 'An over-permissive ACCEPT lets the Internet into the LAN',
  mgmt: 'Firewall SSH is open to everyone',
} as const;
type FwFault = keyof typeof FW_FAULTS;
export const SEC006: FunctionalLab = {
  meta: labById('SEC-006')!,
  canonicalSeed: 406006,
  concept: `Firewall rules are evaluated top-down; the FIRST match wins. Typical faults:
• Shadowing – a broad rule above a specific one (DROP all from eth2 before ACCEPT 443 from eth2) means the specific rule never matches (its counter stays 0).
• Missing state rule – with default DROP and no ESTABLISHED,RELATED rule, connections are opened but replies are dropped.
• Wrong port/zone/address in a rule.
• Over-permissive rules – "-i eth2 -j ACCEPT" quietly opens everything.
Use evidence: iptables -L -n -v --line-numbers (hit counters), the kernel log (LOG rules: grep FW-DROP /var/log/kern.log shows SRC/DST/DPT of dropped packets), and test both what must work AND what must not.
Fix surgically with -D N, -I N, -R N, then save (netfilter-persistent save).`,
  takeaways: ['First match wins – read rules in order and watch the counters.', 'Logs of dropped packets tell you exactly which flow failed.', 'Test denied flows too: over-permissive rules never generate complaints.'],
  related: ['SEC-005', 'SOC-005', 'NET-018'],
  generate(seed, mode) {
    const { t, rng, lan, dmz, wan } = zoneNet(seed);
    const n = hard(mode) ? 3 : 2;
    const faults = rng.shuffle(Object.keys(FW_FAULTS) as FwFault[]).slice(0, n);
    const has = (f: FwFault) => faults.includes(f);
    const lines = [
      '*filter',
      ':INPUT DROP [0:0]',
      ':FORWARD DROP [0:0]',
      ':OUTPUT ACCEPT [0:0]',
      '-A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT',
      has('mgmt') ? '-A INPUT -p tcp --dport 22 -j ACCEPT' : `-A INPUT -s ${lan}.5 -i eth0 -p tcp --dport 22 -j ACCEPT`,
      ...(has('permissive') ? ['-A FORWARD -i eth2 -j ACCEPT'] : []),
      ...(has('noest') ? [] : ['-A FORWARD -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT']),
      ...(has('shadow') ? ['-A FORWARD -i eth2 -o eth1 -p tcp -j DROP'] : []),
      `-A FORWARD -i eth2 -o eth1 -d ${dmz}.80 -p tcp -m multiport --dports 80,443 -j ACCEPT`,
      `-A FORWARD -i eth0 -o eth1 -d ${dmz}.80 -p tcp --dport ${has('port') ? 8443 : 443} -j ACCEPT`,
      `-A FORWARD -i eth0 -o eth1 -s ${lan}.5 -d ${dmz}.80 -p tcp --dport 22 -j ACCEPT`,
      '-A FORWARD -i eth0 -o eth2 -p tcp --dport 443 -j ACCEPT',
      '-A FORWARD -j LOG --log-prefix "FW-DROP "',
      'COMMIT',
    ].join('\n');
    const fw = byId(t, 'fw')!;
    iptRestore(fw.sys!, lines);
    fileAt(fw.sys!, '/etc/iptables/rules.v4', lines + '\n', 0o640);
    // generate some evidence in the kernel log: the symptoms users reported
    for (const f of zoneFlows(lan, dmz, wan)) if (f.want) tcpProbe(t, f.from, f.ip, f.port);
    const tasks: Task[] = [
      { id: 'flows', text: 'Every flow in the policy works as specified again (allowed ones work, everything else is blocked).', explain: 'Same policy as SEC-005.', check: ({ topo }) => flows(topo, zoneFlows(lan, dmz, wan, true)) },
      { id: 'save', text: 'The corrected ruleset is saved to /etc/iptables/rules.v4.', explain: 'netfilter-persistent save', check: ({ topo }) => persisted(topo) },
      { id: 'diagnosis', text: `Record the ${n} root causes.`, explain: 'Counters and the FW-DROP log lines point at them.', check: ({ answers }) => causesCheck(answers, n, faults.map((f) => FW_FAULTS[f])) },
    ];
    const rs = goodRuleset(lan, dmz, true);
    const cmds = [...writeAsRoot('/root/fixed.rules', rs), 'sudo iptables-restore /root/fixed.rules', 'sudo netfilter-persistent save'];
    return {
      seed,
      brief: `A colleague "tidied up" FW1 last night. Tickets this morning: ${has('noest') ? 'nothing through the firewall works at all' : has('shadow') ? 'the public website is down' : has('port') ? 'staff cannot open the web server' : 'staff report odd behaviour'}. The intended policy is unchanged: Internet → WEB-DMZ (${dmz}.80) HTTP/HTTPS; LAN → WEB-DMZ HTTPS and SSH from ADMIN (${lan}.5) only; LAN → Internet HTTPS; nothing from the Internet or the DMZ into the LAN; SSH to FW1 only from ADMIN. Find every fault${n > 2 ? ' (there are three)' : ' (there are two)'} – including problems nobody has complained about – fix, and save.`,
      summary: faults.join('+'),
      topology: t,
      tasks,
      answers: Array.from({ length: n }, (_, i) => ({ id: `cause${i}`, label: `Root cause ${i + 1}`, options: Object.values(FW_FAULTS) })),
      examMinutes: 30,
      guided: [
        { title: 'Read the ruleset in order', device: 'FW1', cmd: 'sudo iptables -L -n -v --line-numbers', body: 'Which rules have 0 hits? Which broad rules sit above specific ones?' },
        { title: 'Evidence of drops', device: 'FW1', cmd: 'sudo grep FW-DROP /var/log/kern.log | tail', body: 'SRC/DST/DPT of what was dropped.' },
        { title: 'Test denied flows too', device: 'INTERNET', cmd: `nc -zv ${lan}.21 22`, body: 'Must NOT connect.' },
        { title: 'Fix surgically', device: 'FW1', cmd: 'sudo iptables -D FORWARD N', body: '-I FORWARD N … to insert, -R to replace. Then sudo netfilter-persistent save.' },
      ],
      hints: ['First match wins; replies need ESTABLISHED,RELATED; check scope and ports.', 'iptables -L -n -v --line-numbers ; grep FW-DROP /var/log/kern.log', `Faults: ${faults.map((f) => FW_FAULTS[f]).join('; ')}.`, 'iptables -D / -I / -R, or rewrite the file and iptables-restore it.', rs],
      solution: `Causes: ${faults.map((f) => FW_FAULTS[f]).join('; ')}\nCorrect ruleset:\n${rs}`,
      solve(t) {
        t = sh(t, 'fw', cmds);
        return { topo: t, answers: Object.fromEntries(faults.map((f, i) => [`cause${i}`, FW_FAULTS[f]])), events: [] };
      },
    };
  },
};
import { connectService } from '../../engine/network';
function tcpProbe(t: Topology, from: string, ip: string, port: number) {
  connectService(t, from, ip, 'tcp', port, { learnArp: false });
  return true;
}

// ------------------------------------------------------------------ SEC-007
export const SEC007: FunctionalLab = {
  meta: labById('SEC-007')!,
  canonicalSeed: 407007,
  concept: `Segmentation places systems with different trust levels and functions in different zones (VLANs/subnets) and controls what crosses between them.
IoT devices such as IP cameras are a classic example: weakly patched, rarely monitored – they belong in their own zone that only the systems that need them (the NVR) may reach.
Steps: 1. define zones and the allowed flows; 2. create the VLAN and move the devices (switchport access vlan, re-address); 3. route it (router-on-a-stick sub-interface); 4. filter between zones (extended ACLs, applied inbound on the zone's gateway sub-interface); 5. test isolation in both directions.
IOS ACLs are stateless: to let replies from a restricted zone back out, permit them with the TCP "established" keyword:
  ip access-list extended CAMS-IN
   permit tcp 10.0.30.0 0.0.0.255 eq 554 host 10.0.20.30 established
   deny ip any any`,
  takeaways: ['Put untrusted device classes in their own zone.', 'Filter at the zone gateway, inbound, with explicit permits.', 'Validate both "should work" and "must be blocked" flows.'],
  related: ['NET-014', 'SEC-005', 'ICS-005'],
  generate(seed, mode) {
    const rng = createRng(seed);
    const [u, s, c] = nets(rng, 3);
    const t: Topology = { devices: [], links: [] };
    const r1 = mk(t, 'router', 'R1', 460, 60, rng, 'r1');
    const sw1 = mk(t, 'switch', 'SW1', 460, 200, rng, 'sw');
    sw1.vlans.push({ id: 10, name: 'USERS' }, { id: 20, name: 'SERVERS' });
    link(t, 'r1', G0, 'sw', G1);
    Object.assign(getIface(sw1, G1)!, { mode: 'trunk', allowedVlans: 'all' });
    getIface(r1, G0)!.adminUp = true;
    r1.ifaces.push({ name: `${G0}.10`, mac: getIface(r1, G0)!.mac, adminUp: true, parent: G0, vlan: 10, ip: `${u}.1`, prefix: 24 }, { name: `${G0}.20`, mac: getIface(r1, G0)!.mac, adminUp: true, parent: G0, vlan: 20, ip: `${s}.1`, prefix: 24 });
    const hosts = [
      { id: 'pc1', name: 'PC1', ip: `${u}.21`, gw: `${u}.1`, vlan: 10, kind: 'pc' as const },
      { id: 'pc2', name: 'PC2', ip: `${u}.22`, gw: `${u}.1`, vlan: 10, kind: 'pc' as const },
      { id: 'cam1', name: 'CAM-1', ip: `${u}.51`, gw: `${u}.1`, vlan: 10, kind: 'pc' as const },
      { id: 'cam2', name: 'CAM-2', ip: `${u}.52`, gw: `${u}.1`, vlan: 10, kind: 'pc' as const },
      { id: 'file', name: 'FILE', ip: `${s}.10`, gw: `${s}.1`, vlan: 20, kind: 'server' as const },
      { id: 'web', name: 'WEB', ip: `${s}.20`, gw: `${s}.1`, vlan: 20, kind: 'server' as const },
      { id: 'nvr', name: 'NVR', ip: `${s}.30`, gw: `${s}.1`, vlan: 20, kind: 'server' as const },
    ];
    hosts.forEach((h, i) => {
      const d = linuxHost(t, h.name, rng, h.id, { ip: h.ip, gw: h.gw, kind: h.kind, x: 60 + i * 135, y: 360 });
      link(t, h.id, 'eth0', 'sw', fa(i + 1));
      getIface(sw1, fa(i + 1))!.accessVlan = h.vlan;
      if (h.id.startsWith('cam')) {
        addService(d, 'rtsp', 554);
        addService(d, 'lighttpd', 80);
      }
    });
    addService(byId(t, 'file')!, 'smbd', 445);
    addService(byId(t, 'web')!, 'nginx-tls', 443);
    const cams = [`${c}.51`, `${c}.52`];
    const tasks: Task[] = [
      { id: 'vlan', text: 'VLAN 30 named CAMERAS exists, both camera ports are access ports in it, and the cameras use addresses ' + `${c}.51/.52 with gateway ${c}.1.`, explain: 'vlan 30 / switchport access vlan 30 / re-address.', check: ({ topo }) => {
          const swd = byId(topo, 'sw')!;
          if (!swd.vlans.some((v) => v.id === 30 && v.name.toUpperCase() === 'CAMERAS')) return failR('VLAN 30 "CAMERAS" does not exist on SW1.');
          for (const [i, id] of ['cam1', 'cam2'].entries()) {
            if (getIface(swd, fa(i + 3))!.accessVlan !== 30) return failR(`SW1 ${fa(i + 3)} (${id.toUpperCase()}) is not in VLAN 30.`);
            const d = byId(topo, id)!;
            if (d.ifaces[0].ip !== cams[i] || d.gateway !== `${c}.1`) return failR(`${d.hostname} has ${d.ifaces[0].ip}/${d.ifaces[0].prefix} gw ${d.gateway}.`);
          }
          return pass('Cameras moved into their own zone.');
        } },
      { id: 'flows', text: 'Zone policy: NVR → cameras RTSP (554) works; users cannot reach cameras at all; cameras cannot reach users or file/web servers; users reach WEB (443) and FILE (445) but not SSH on servers.', explain: 'Extended ACLs inbound on .10 and .30.', check: ({ topo }) =>
          flows(topo, [
            { from: 'nvr', ip: cams[0], port: 554, want: true, label: 'NVR → CAM-1 RTSP' },
            { from: 'nvr', ip: cams[1], port: 554, want: true, label: 'NVR → CAM-2 RTSP' },
            { from: 'pc1', ip: cams[0], port: 80, want: false, label: 'PC1 → CAM-1 web UI' },
            { from: 'pc2', ip: cams[1], port: 554, want: false, label: 'PC2 → CAM-2 RTSP' },
            { from: 'cam1', ip: `${u}.21`, port: 22, want: false, label: 'CAM-1 → PC1' },
            { from: 'cam2', ip: `${s}.10`, port: 445, want: false, label: 'CAM-2 → FILE SMB' },
            { from: 'pc1', ip: `${s}.20`, port: 443, want: true, label: 'PC1 → WEB HTTPS' },
            { from: 'pc2', ip: `${s}.10`, port: 445, want: true, label: 'PC2 → FILE SMB' },
            { from: 'pc1', ip: `${s}.10`, port: 22, want: false, label: 'PC1 → FILE SSH' },
            ...(hard(mode) ? [{ from: 'cam1', ip: `${s}.30`, port: 22, want: false, label: 'CAM-1 → NVR SSH' }] : []),
          ]) },
      { id: 'q', text: 'Answer: IOS ACLs are stateless – which keyword lets TCP replies through without permitting new connections?', explain: 'established', check: ({ answers }) => answerEq(answers, 'q', 'established', 'Keyword') },
    ];
    const swCmds = ['enable', 'configure terminal', 'vlan 30', 'name CAMERAS', 'exit', 'interface fa0/3', 'switchport access vlan 30', 'exit', 'interface fa0/4', 'switchport access vlan 30', 'end'];
    const rCmds = ['enable', 'configure terminal', 'interface g0/0.30', 'encapsulation dot1Q 30', `ip address ${c}.1 255.255.255.0`, 'exit', 'ip access-list extended CAMS-IN', `permit tcp ${c}.0 0.0.0.255 eq 554 host ${s}.30 established`, 'deny ip any any', 'exit', 'ip access-list extended USERS-IN', `deny ip ${u}.0 0.0.0.255 ${c}.0 0.0.0.255`, `permit tcp ${u}.0 0.0.0.255 host ${s}.20 eq 443`, `permit tcp ${u}.0 0.0.0.255 host ${s}.10 eq 445`, `deny ip ${u}.0 0.0.0.255 ${s}.0 0.0.0.255`, 'permit ip any any', 'exit', 'interface g0/0.30', 'ip access-group CAMS-IN in', 'exit', 'interface g0/0.10', 'ip access-group USERS-IN in', 'end'];
    return {
      seed,
      brief: `Two IP cameras (CAM-1, CAM-2) sit in the USERS VLAN 10 (${u}.0/24) next to staff PCs. Create a CAMERAS zone: VLAN 30, ${c}.0/24, gateway ${c}.1 on R1 (router-on-a-stick, Gi0/0 trunk to SW1 Gi0/1). Camera ports are SW1 Fa0/3 and Fa0/4; give the cameras ${cams.join(' and ')}. Policy: only the NVR (${s}.30) may pull video (TCP 554) from the cameras; users must not reach cameras; cameras must not initiate anything; users may use WEB (${s}.20:443) and FILE (${s}.10:445) but nothing else in SERVERS.`,
      summary: `${c}.0/24`,
      topology: t,
      tasks,
      answers: [{ id: 'q', label: 'ACL keyword for replies' }],
      examMinutes: 35,
      guided: [
        { title: 'VLAN and ports', device: 'SW1', cmd: 'vlan 30', body: 'name CAMERAS; interface fa0/3 and fa0/4 → switchport access vlan 30.' },
        { title: 'Gateway', device: 'R1', cmd: 'interface g0/0.30', body: `encapsulation dot1Q 30 ; ip address ${c}.1 255.255.255.0` },
        { title: 'Re-address cameras', device: 'CAM-1', cmd: `sudo ip addr flush dev eth0 ; sudo ip addr add ${cams[0]}/24 dev eth0`, body: `sudo ip route add default via ${c}.1 – same for CAM-2.` },
        { title: 'ACLs', device: 'R1', cmd: 'ip access-list extended CAMS-IN', body: `permit tcp ${c}.0 0.0.0.255 eq 554 host ${s}.30 established ; deny ip any any – then USERS-IN; apply both inbound.` },
        { title: 'Test', device: 'PC1', cmd: `nc -zv ${cams[0]} 80`, body: 'Must fail. From NVR, nc -zv CAM 554 must work.' },
      ],
      hints: ['Zone = VLAN + subnet + gateway + ACL.', 'show vlan brief ; show access-lists (hit counts) ; nc -zv from each zone.', 'ACLs are stateless: camera replies need "established"; users need a deny towards the camera subnet.', 'switchport access vlan 30 ; encapsulation dot1Q 30 ; ip access-group NAME in', `SW1:\n${swCmds.join('\n')}\nR1:\n${rCmds.join('\n')}\nCameras: re-address`],
      solution: `SW1:\n ${swCmds.join('\n ')}\nR1:\n ${rCmds.join('\n ')}\nCAM-1/CAM-2: new address + gateway ${c}.1`,
      solve(t) {
        t = ios(t, 'sw', swCmds);
        t = ios(t, 'r1', rCmds);
        for (const [i, id] of ['cam1', 'cam2'].entries()) t = sh(t, id, setAddrCmds(byId(t, id)!, cams[i], 24, '255.255.255.0', `${c}.1`));
        return { topo: t, answers: { q: 'established' }, events: [] };
      },
    };
  },
};
void rIf;
void setIp;

// ------------------------------------------------------------------ SEC-008
export const SEC008: FunctionalLab = {
  meta: labById('SEC-008')!,
  canonicalSeed: 408008,
  concept: `An IDS (Snort/Suricata) raises alerts when traffic matches a signature. Each alert must be triaged:
• True positive – malicious activity really happened (check: did the attack succeed? HTTP 200 + large response to an SQL injection = data left).
• Benign true positive – the rule matched real activity that is authorised (scheduled vulnerability scans, admin tools).
• False positive – the rule matched something it should not have.
Suricata fast.log line: [**] [gid:sid:rev] message [**] [Classification] [Priority] {proto} src:port -> dst:port
Corroborate with other evidence (web access logs, change calendars, firewall logs).
Respond: contain true positives (block the source, isolate the host); tune noise without blinding yourself:
  /etc/suricata/threshold.config:  suppress gen_id 1, sig_id 2009358, track by_src, ip 10.0.0.5
– suppress ONLY that signature from ONLY that source, never disable the rule globally.`,
  takeaways: ['Triage with corroborating evidence, not the alert text alone.', 'Contain confirmed attacks quickly.', 'Tune narrowly: suppress one SID for one known-good source.'],
  related: ['SOC-003', 'SEC-006', 'ICS-009'],
  generate(seed, mode) {
    const rng = createRng(seed);
    const [lan] = nets(rng, 1);
    const wan = '198.51.100';
    const t: Topology = { devices: [], links: [] };
    fwHost(t, 'FW1', rng, 'fw', [{ ip: `${lan}.1` }, { ip: `${wan}.1` }], { x: 420, y: 200 });
    sw(t, 'SW1', rng, 'sw', 240, 200);
    const ids = linuxHost(t, 'IDS01', rng, 'ids', { ip: `${lan}.9`, gw: `${lan}.1`, x: 240, y: 60 });
    const web = linuxHost(t, 'WEB01', rng, 'web', { ip: `${lan}.80`, gw: `${lan}.1`, x: 60, y: 80 });
    addService(web, 'nginx', 80);
    const ws = linuxHost(t, 'WS-07', rng, 'ws', { ip: `${lan}.107`, gw: `${lan}.1`, kind: 'pc', x: 60, y: 220 });
    linuxHost(t, 'SCANNER', rng, 'scan', { ip: `${lan}.5`, gw: `${lan}.1`, x: 60, y: 340 });
    const atk = `${wan}.${rng.int(20, 60)}`;
    const atkHost = linuxHost(t, 'ATTACKER', rng, 'atk', { ip: atk, gw: `${wan}.1`, x: 680, y: 120 });
    const good = linuxHost(t, 'CUSTOMER', rng, 'cust', { ip: `${wan}.200`, gw: `${wan}.1`, x: 680, y: 300 });
    const c2 = linuxHost(t, 'C2-SERVER', rng, 'c2', { ip: `${wan}.66`, gw: `${wan}.1`, x: 560, y: 360 });
    addService(c2, 'https', 443);
    void atkHost;
    void good;
    void ws;
    link(t, 'web', 'eth0', 'sw', fa(1));
    link(t, 'ws', 'eth0', 'sw', fa(2));
    link(t, 'scan', 'eth0', 'sw', fa(3));
    link(t, 'ids', 'eth0', 'sw', fa(4));
    link(t, 'sw', G1, 'fw', 'eth0');
    sw(t, 'SW-WAN', rng, 'sww', 600, 220);
    link(t, 'fw', 'eth1', 'sww', G1);
    link(t, 'atk', 'eth0', 'sww', fa(1));
    link(t, 'cust', 'eth0', 'sww', fa(2));
    link(t, 'c2', 'eth0', 'sww', fa(3));
    const sids = { scan: 2009358, sqli: 2006446, curl: 2013028, beacon: 2027000 + rng.int(10, 99) };
    const ts = (m: number, s: number) => `11/02/2026-0${8 + Math.floor(m / 60)}:${String(m % 60).padStart(2, '0')}:${String(s).padStart(2, '0')}.${rng.int(100000, 999999)}`;
    const alerts = rng.shuffle([
      { key: 'scan', line: `[**] [1:${sids.scan}:5] ET SCAN Nmap Scripting Engine User-Agent Detected (Nmap Scripting Engine) [**] [Classification: Web Application Attack] [Priority: 1] {TCP} ${lan}.5:${rng.int(40000, 60000)} -> ${lan}.80:80`, want: 'Benign – authorised activity' },
      { key: 'sqli', line: `[**] [1:${sids.sqli}:12] ET WEB_SERVER Possible SQL Injection Attempt UNION SELECT [**] [Classification: Web Application Attack] [Priority: 1] {TCP} ${atk}:${rng.int(40000, 60000)} -> ${lan}.80:80`, want: 'True positive' },
      { key: 'curl', line: `[**] [1:${sids.curl}:4] ET POLICY curl User-Agent Outbound [**] [Classification: Attempted Information Leak] [Priority: 2] {TCP} ${lan}.80:${rng.int(40000, 60000)} -> 91.189.91.83:80`, want: 'Benign – authorised activity' },
      { key: 'beacon', line: `[**] [1:${sids.beacon}:1] ET MALWARE Possible Periodic HTTPS Beacon (60s interval) [**] [Classification: A Network Trojan was detected] [Priority: 1] {TCP} ${lan}.107:${rng.int(40000, 60000)} -> ${wan}.66:443`, want: 'True positive' },
    ]);
    const fast = alerts.map((a, i) => `${ts(10 + i * 7, rng.int(0, 59))}  ${a.line}`).join('\n') + '\n';
    const s = ids.sys!;
    fileAt(s, '/var/log/suricata/fast.log', fast, 0o640, undefined, 'adm');
    fileAt(s, '/etc/suricata/threshold.config', '# Suricata thresholding / suppression (see suricata.readthedocs.io)\n', 0o644);
    s.installed.push('suricata');
    dirAt(s, '/home/student/notes', 0o755, 'student', 'student');
    fileAt(s, '/home/student/notes/change-calendar.txt', `CHG-2291  weekly authenticated vulnerability scan  source ${lan}.5 (SCANNER)  Mon 08:00-12:00\nCHG-2240  WEB01 nightly package updates via curl/apt  09:00\n`, 0o644, 'student', 'student');
    fileAt(web.sys!, '/var/log/nginx/access.log', `${lan}.5 - - [02/Nov/2026:08:${10 + alerts.findIndex((a) => a.key === 'scan') * 7}:12 +0000] "GET /robots.txt HTTP/1.1" 404 162 "-" "Mozilla/5.0 (compatible; Nmap Scripting Engine; https://nmap.org/book/nse.html)"\n${atk} - - [02/Nov/2026:08:${10 + alerts.findIndex((a) => a.key === 'sqli') * 7}:40 +0000] "GET /products.php?id=1%20UNION%20SELECT%20username,password%20FROM%20users HTTP/1.1" 200 48211 "-" "sqlmap/1.8"\n`, 0o640, undefined, 'adm');
    const tasks: Task[] = [
      ...alerts.map((a, i): Task => ({ id: `a${i}`, text: `Triage alert ${i + 1} (SID ${sids[a.key as keyof typeof sids]}).`, explain: a.want, check: ({ answers }) => pickAnswer(answers, `a${i}`, a.want) })),
      { id: 'block', text: `The SQL-injection source cannot reach WEB01 any more; other Internet users (CUSTOMER) still can.`, explain: 'Block at FW1.', check: ({ topo }) => flows(topo, [{ from: 'atk', ip: `${lan}.80`, port: 80, want: false, label: 'Attacker → WEB01' }, { from: 'cust', ip: `${lan}.80`, port: 80, want: true, label: 'Customer → WEB01' }]) },
      { id: 'contain', text: 'WS-07 can no longer reach the beacon destination (or anything on the Internet); the rest of the LAN still can.', explain: 'Contain the infected host at FW1.', check: ({ topo }) => flows(topo, [{ from: 'ws', ip: `${wan}.66`, port: 443, want: false, label: 'WS-07 → C2' }, { from: 'scan', ip: `${wan}.66`, port: 443, want: true, label: 'Other LAN host → Internet' }]) },
      { id: 'tune', text: `The scanner's Nmap alerts (SID ${sids.scan}) are suppressed for the scanner's address only, in /etc/suricata/threshold.config on IDS01.`, explain: 'suppress gen_id 1, sig_id N, track by_src, ip X', check: ({ topo }) => {
          const c = sysIn(topo, 'ids').fs['/etc/suricata/threshold.config']?.c ?? '';
          const lines = c.split('\n').filter((l) => /^\s*suppress/.test(l));
          if (lines.some((l) => new RegExp(`sig_id\\s+${sids.sqli}|sig_id\\s+${sids.beacon}`).test(l))) return failR('You suppressed a true-positive signature!');
          const ok = lines.some((l) => new RegExp(`gen_id\\s+1\\s*,\\s*sig_id\\s+${sids.scan}\\s*,\\s*track\\s+by_src\\s*,\\s*ip\\s+${lan.replace(/\./g, '\\.')}\\.5\\s*$`).test(l.trim()));
          return ok ? pass('Narrow suppression in place.') : failR(lines.length ? 'The suppress line is not scoped to the scanner SID and source address.' : 'No suppress line found.');
        } },
    ];
    const fwCmds = [`sudo iptables -I FORWARD 1 -s ${atk} -j DROP`, `sudo iptables -I FORWARD 1 -s ${lan}.107 -o eth1 -j DROP`];
    const idsCmds = [`echo 'suppress gen_id 1, sig_id ${sids.scan}, track by_src, ip ${lan}.5' | sudo tee -a /etc/suricata/threshold.config`];
    const opts = ['True positive', 'Benign – authorised activity', 'False positive'];
    return {
      seed,
      brief: `Overnight IDS01 (Suricata on a SPAN port) raised the alerts in /var/log/suricata/fast.log. Triage each one using the other evidence available (WEB01's /var/log/nginx/access.log, the change calendar in ~/notes on IDS01). Contain what is real at FW1 (eth0 = LAN, eth1 = Internet) and tune away the noise – narrowly.${hard(mode) ? ' Management wants the containment done without disrupting any other host.' : ''}`,
      summary: alerts.map((a) => a.key[0]).join(''),
      topology: t,
      tasks,
      answers: alerts.map((a, i) => ({ id: `a${i}`, label: `Alert ${i + 1}: ${a.line.match(/\] (ET [^[]+?) \[/)?.[1] ?? ''}`, options: opts })),
      examMinutes: 30,
      guided: [
        { title: 'Read the alerts', device: 'IDS01', cmd: 'sudo cat /var/log/suricata/fast.log', body: 'Note SID, source and destination of each.' },
        { title: 'Corroborate', device: 'WEB01', cmd: 'sudo cat /var/log/nginx/access.log', body: 'HTTP status and response size tell you whether the injection worked.' },
        { title: 'Check the calendar', device: 'IDS01', cmd: 'cat ~/notes/change-calendar.txt', body: 'Authorised scans and updates explain some alerts.' },
        { title: 'Contain', device: 'FW1', cmd: `sudo iptables -I FORWARD 1 -s ${atk} -j DROP`, body: 'And block WS-07 towards the Internet (-s … -o eth1 -j DROP).' },
        { title: 'Tune', device: 'IDS01', cmd: `echo 'suppress gen_id 1, sig_id ${sids.scan}, track by_src, ip ${lan}.5' | sudo tee -a /etc/suricata/threshold.config`, body: 'Only that SID, only that source.' },
      ],
      hints: ['TP = real and malicious; benign = real but authorised; FP = rule misfire.', 'access.log status codes; the change calendar.', `SQLi from ${atk} returned 200 with 48 KB; WS-07 beacons every 60 s.`, 'iptables -I FORWARD 1 -s IP -j DROP ; suppress gen_id 1, sig_id N, track by_src, ip X', `FW1:\n${fwCmds.join('\n')}\nIDS01:\n${idsCmds.join('\n')}`],
      solution: `${alerts.map((a, i) => `Alert ${i + 1}: ${a.want}`).join('\n')}\nFW1:\n ${fwCmds.join('\n ')}\nIDS01:\n ${idsCmds.join('\n ')}`,
      solve(t) {
        t = sh(t, 'fw', fwCmds);
        t = sh(t, 'ids', idsCmds);
        return { topo: t, answers: Object.fromEntries(alerts.map((a, i) => [`a${i}`, a.want])), events: [] };
      },
    };
  },
};

// ------------------------------------------------------------------ SEC-009
export const SEC009: FunctionalLab = {
  meta: labById('SEC-009')!,
  canonicalSeed: 409009,
  concept: `Remote administration options:
• VPN – puts the remote device on the network; broad access once connected (needs segmentation behind it).
• Jump host / bastion – one hardened, monitored entry point; servers accept SSH only from it. Admins hop through it: ssh -J bastion srv1, or in ~/.ssh/config:
    Host srv1
      HostName 10.0.0.31
      ProxyJump bastion
• ZTNA (zero-trust network access) – per-application access decided per request from identity + device posture; no network-level access at all.
Bastion hardening: keys only (PasswordAuthentication no), no root (PermitRootLogin no), only an admin group (AllowGroups ssh-admins), MFA (see SEC-013), logging.
Server side: allow SSH only from the bastion – ufw allow from 10.0.0.10 to any port 22 ; ufw default deny incoming ; ufw enable.`,
  takeaways: ['Funnel admin access through one hardened, logged bastion.', 'Servers accept management traffic only from the bastion.', 'ZTNA grants per-app access by identity and device posture, not network position.'],
  related: ['LNX-007', 'SEC-013', 'ICS-007'],
  generate(seed, mode) {
    const rng = createRng(seed);
    const [lan] = nets(rng, 1);
    const t: Topology = { devices: [], links: [] };
    sw(t, 'SW1', rng, 'sw', 360, 220);
    const names = [['admin', 'ADMIN-PC', 10, 'pc'], ['staff', 'STAFF-PC', 50, 'pc'], ['bastion', 'BASTION', 5, 'server'], ['srv1', 'SRV1', 31, 'server'], ['srv2', 'SRV2', 32, 'server']] as const;
    names.forEach(([id, n, o, k], i) => {
      linuxHost(t, n, rng, id, { ip: `${lan}.${o}`, kind: k, x: 80 + i * 150, y: i % 2 ? 80 : 360, extraGroups: id === 'bastion' ? ['ssh-admins'] : [] });
      link(t, id, 'eth0', 'sw', fa(i + 1));
    });
    addService(byId(t, 'srv1')!, 'nginx-tls', 443);
    const B = `${lan}.5`;
    const srvs = ['srv1', 'srv2'];
    const tasks: Task[] = [
      { id: 'bastion', text: 'BASTION sshd: no passwords (PasswordAuthentication no), no root login, only group ssh-admins may log in (AllowGroups), and student is in ssh-admins. The service runs with the new config.', explain: 'Edit sshd_config, sshd -t, restart ssh.', check: ({ topo }) => {
          const s = sysIn(topo, 'bastion');
          const c = (s.fs['/etc/ssh/sshd_config']?.c ?? '').toLowerCase();
          const val = (k: string) => c.match(new RegExp(`^\\s*${k}\\s+(\\S+)`, 'm'))?.[1];
          if (val('passwordauthentication') !== 'no') return failR('PasswordAuthentication is not "no".');
          if (val('permitrootlogin') !== 'no') return failR('PermitRootLogin is not "no".');
          if (val('allowgroups') !== 'ssh-admins') return failR('AllowGroups ssh-admins is missing.');
          if (!groupByName(s, 'ssh-admins')!.members.includes('student')) return failR('student is not in ssh-admins – you would lock yourself out.');
          return s.units.find((u) => u.name === 'ssh')?.active === 'active' ? pass('Bastion hardened.') : failR('ssh is not running on BASTION.');
        } },
      { id: 'srv', text: 'SRV1 and SRV2: SSH reachable ONLY from BASTION (firewall on, default deny incoming); SRV1 still serves HTTPS to everyone.', explain: 'ufw on each server.', check: ({ topo }) => flows(topo, [...srvs.flatMap((s) => [{ from: 'bastion', ip: ipOf(topo, s), port: 22, want: true, label: `BASTION → ${s.toUpperCase()} SSH` }, { from: 'admin', ip: ipOf(topo, s), port: 22, want: false, label: `ADMIN-PC → ${s.toUpperCase()} SSH (direct)` }, { from: 'staff', ip: ipOf(topo, s), port: 22, want: false, label: `STAFF-PC → ${s.toUpperCase()} SSH` }]), { from: 'staff', ip: ipOf(topo, 'srv1'), port: 443, want: true, label: 'STAFF-PC → SRV1 HTTPS' }, { from: 'admin', ip: B, port: 22, want: true, label: 'ADMIN-PC → BASTION SSH' }]) },
      { id: 'jump', text: 'ADMIN-PC: ~/.ssh/config defines hosts srv1 and srv2 (with their HostName) that use ProxyJump through bastion.', explain: 'One "ssh srv1" then goes through the bastion.', check: ({ topo }) => {
          const c = sysIn(topo, 'admin').fs['/home/student/.ssh/config']?.c ?? '';
          const blocks = c.split(/^Host\s+/m).slice(1);
          const has = (name: string, ip: string) => blocks.some((b) => b.split('\n')[0].split(/\s+/).includes(name) && new RegExp(`HostName\\s+${ip.replace(/\./g, '\\.')}`, 'i').test(b) && /ProxyJump\s+\S+/i.test(b));
          if (!has('srv1', `${lan}.31`) || !has('srv2', `${lan}.32`)) return failR('~/.ssh/config needs Host srv1 / srv2 blocks with HostName and ProxyJump.');
          return pass('Jump configuration in place.');
        } },
      { id: 'q', text: 'Answer: which model grants access per application based on identity and device posture, with no network-level access?', explain: 'ZTNA.', check: ({ answers }) => pickAnswer(answers, 'q', 'ZTNA') },
    ];
    const sshd = `Port 22\nPermitRootLogin no\nPubkeyAuthentication yes\nPasswordAuthentication no\nPermitEmptyPasswords no\nX11Forwarding no\nAllowGroups ssh-admins\nUsePAM yes\n`;
    const bCmds = ['sudo usermod -aG ssh-admins student', ...writeAsRoot('/etc/ssh/sshd_config', sshd), 'sudo sshd -t', 'sudo systemctl restart ssh'];
    const sCmds = (web: boolean) => ['sudo ufw default deny incoming', `sudo ufw allow from ${B} to any port 22`, ...(web ? ['sudo ufw allow 443/tcp'] : []), 'sudo ufw enable'];
    const cfg = `Host bastion\n  HostName ${B}\n  User student\n\nHost srv1\n  HostName ${lan}.31\n  ProxyJump bastion\n\nHost srv2\n  HostName ${lan}.32\n  ProxyJump bastion\n`;
    const aCmds = ['mkdir -p ~/.ssh', `printf '%s' ${q(cfg)} > ~/.ssh/config`, 'chmod 600 ~/.ssh/config'];
    return {
      seed,
      brief: `Administrators currently SSH straight into SRV1 and SRV2 from anywhere on ${lan}.0/24, with passwords. Introduce BASTION (${B}) as the only way in: harden its SSH, restrict the servers so they accept SSH only from it (SRV1 must keep serving HTTPS to staff), and configure ADMIN-PC so "ssh srv1" transparently jumps through the bastion.${hard(mode) ? ' Do not lock yourself out of the bastion.' : ''}`,
      summary: B,
      topology: t,
      tasks,
      answers: [{ id: 'q', label: 'Model', options: ['ZTNA', 'VPN', 'Jump host', 'RDP gateway'] }],
      examMinutes: 30,
      guided: [
        { title: 'Harden the bastion', device: 'BASTION', cmd: 'sudo nano /etc/ssh/sshd_config', body: 'PasswordAuthentication no, PermitRootLogin no, AllowGroups ssh-admins. Add yourself to ssh-admins FIRST.' },
        { title: 'Test and restart', device: 'BASTION', cmd: 'sudo sshd -t && sudo systemctl restart ssh', body: 'sshd -t catches typos before they lock you out.' },
        { title: 'Server firewalls', device: 'SRV1', cmd: `sudo ufw allow from ${B} to any port 22`, body: 'ufw default deny incoming ; ufw allow 443/tcp (SRV1) ; ufw enable – same on SRV2.' },
        { title: 'Jump config', device: 'ADMIN-PC', cmd: 'nano ~/.ssh/config', body: 'Host srv1 → HostName … → ProxyJump bastion.' },
      ],
      hints: ['One hardened entry point; servers trust only it.', 'sshd -T ; ufw status ; nc -zv from each PC.', 'AllowGroups locks out everyone not in the group – including you.', 'sshd_config ; ufw allow from BASTION to any port 22 ; ProxyJump', `BASTION:\n${bCmds.join('\n')}\nSRV1/SRV2:\n${sCmds(true).join('\n')}\nADMIN-PC ~/.ssh/config:\n${cfg}`],
      solution: `BASTION:\n ${bCmds.join('\n ')}\nSRV1: ${sCmds(true).join(' ; ')}\nSRV2: ${sCmds(false).join(' ; ')}\nADMIN-PC ~/.ssh/config:\n${cfg}`,
      solve(t) {
        t = sh(t, 'bastion', bCmds);
        t = sh(t, 'srv1', sCmds(true));
        t = sh(t, 'srv2', sCmds(false));
        t = sh(t, 'admin', aCmds);
        return { topo: t, answers: { q: 'ZTNA' }, events: [] };
      },
    };
  },
};

// ------------------------------------------------------------------ SEC-010
export const SEC010: FunctionalLab = {
  meta: labById('SEC-010')!,
  canonicalSeed: 410010,
  concept: `Symmetric encryption (AES): one shared key encrypts and decrypts – fast, used for data. The problem is sharing the key.
Asymmetric encryption (RSA, ECC): a key PAIR – anyone may encrypt with the PUBLIC key, only the PRIVATE key decrypts. Slow; used to exchange keys and to sign.
Hybrid encryption (TLS, PGP, S/MIME): generate a random session key, encrypt the data with it (AES), encrypt the session key with the recipient's public key (RSA).
OpenSSL:
  openssl enc -aes-256-cbc -pbkdf2 -salt -in file -out file.enc -pass pass:…      (-d to decrypt; pbkdf2 = proper key derivation)
  openssl rand -hex 32 > session.key
  openssl genpkey -algorithm RSA -out me.key ; openssl pkey -in me.key -pubout -out me.pub
  openssl pkeyutl -encrypt -pubin -inkey bob.pub -in session.key -out session.key.enc
  openssl pkeyutl -decrypt -inkey me.key -in session.key.enc
Never leave the plaintext behind after encrypting; protect private keys (chmod 600).
(The simulator's ciphertext format is not real AES/RSA, but keys, passphrases and failure modes behave the same way.)`,
  takeaways: ['Symmetric for bulk data, asymmetric for key exchange and signatures.', 'Hybrid = AES for data + RSA for the session key.', 'Protect private keys and delete plaintext after encrypting.'],
  related: ['SEC-011', 'SEC-012', 'LNX-004'],
  generate(seed, mode) {
    const rng = createRng(seed);
    const t: Topology = { devices: [], links: [] };
    const d = linuxHost(t, 'WS-SEC', rng, 'ws', { ip: '10.50.0.40', kind: 'pc' });
    const s = d.sys!;
    const code = rng.pick(['BLUE-HERON', 'COPPER-FOX', 'NORTH-WIND', 'SILVER-OAK', 'RED-CEDAR']) + '-' + rng.int(10, 99);
    const shared = rng.pick(['Tidal-Lantern-42', 'Quiet-Harbor-17', 'Amber-Falcon-88']);
    const { encryptText } = PKI;
    dirAt(s, '/home/student/inbox', 0o700, 'student', 'student');
    dirAt(s, '/home/student/keys', 0o700, 'student', 'student');
    fileAt(s, '/home/student/inbox/orders.txt.enc', encryptText(`Project code word: ${code}\nShip date: 2026-12-01\n`, shared, 'inboxsalt0000001'), 0o600, 'student', 'student');
    const payroll = 'employee,iban\nA. Khan,DE89370400440532013000\n';
    fileAt(s, '/home/student/payroll.csv', payroll, 0o600, 'student', 'student');
    const bob = newKey(`bob:${seed}`);
    fileAt(s, '/home/student/keys/bob.pub', pem(pubOf(bob)), 0o644, 'student', 'student');
    const pw = rng.pick(['Payroll-Vault-2026!', 'Ledger-Lock-77#', 'Salary-Safe-31$']);
    const file = (topo: Topology, p: string) => sysIn(topo, 'ws').fs[p];
    const tasks: Task[] = [
      { id: 'dec', text: `Decrypt ~/inbox/orders.txt.enc (AES-256-CBC, PBKDF2) with the shared passphrase and save it as ~/inbox/orders.txt.`, explain: 'openssl enc -d …', check: ({ topo }) => (file(topo, '/home/student/inbox/orders.txt')?.c?.includes(code) ? pass('Message decrypted.') : failR('~/inbox/orders.txt does not contain the decrypted message.')) },
      { id: 'enc', text: `Encrypt ~/payroll.csv to ~/payroll.csv.enc with AES-256-CBC + PBKDF2 using the passphrase "${pw}", and remove the plaintext.`, explain: 'openssl enc -aes-256-cbc -pbkdf2 -salt …', check: ({ topo }) => {
          const e = file(topo, '/home/student/payroll.csv.enc');
          if (!e?.c) return failR('~/payroll.csv.enc does not exist.');
          const r = decryptText(e.c, pw);
          if (!r.ok || r.text !== payroll) return failR('payroll.csv.enc does not decrypt to the payroll data with the agreed passphrase.');
          return file(topo, '/home/student/payroll.csv') ? failR('The plaintext ~/payroll.csv is still there.') : pass('Payroll encrypted, plaintext removed.');
        } },
      { id: 'keys', text: 'Generate your own RSA key pair: ~/keys/student.key (mode 600) and the matching public key ~/keys/student.pub.', explain: 'genpkey + pkey -pubout.', check: ({ topo }) => {
          const k = keyIn(file(topo, '/home/student/keys/student.key')?.c);
          const p = keyIn(file(topo, '/home/student/keys/student.pub')?.c);
          if (!k || k.k !== 'priv') return failR('~/keys/student.key is not a private key.');
          if (modeOf(file(topo, '/home/student/keys/student.key')) !== 0o600) return failR('student.key must be mode 600.');
          return p?.k === 'pub' && p.id === k.id ? pass('Key pair ready.') : failR('student.pub is missing or does not match student.key.');
        } },
      { id: 'hybrid', text: 'Hybrid exchange with Bob: create a random 32-byte session key (~/session.key, hex), then encrypt it with Bob\'s public key into ~/session.key.enc – only Bob can recover it.', explain: 'openssl rand -hex 32 ; pkeyutl -encrypt -pubin -inkey bob.pub', check: ({ topo }) => {
          const sk = file(topo, '/home/student/session.key')?.c?.trim();
          const enc = file(topo, '/home/student/session.key.enc')?.c;
          if (!sk || !/^[0-9a-f]{64}$/.test(sk)) return failR('~/session.key is not 32 random bytes in hex.');
          if (!enc) return failR('~/session.key.enc does not exist.');
          const r = pkDecrypt(enc, bob);
          return r.ok && r.text.trim() === sk ? pass("Bob can decrypt the session key – and nobody else.") : failR("session.key.enc cannot be decrypted with Bob's private key to your session key.");
        } },
      { id: 'q1', text: 'Answer: the code word in the decrypted message.', explain: 'Read orders.txt.', check: ({ answers }) => answerEq(answers, 'q1', code, 'Code word') },
      { id: 'q2', text: 'Answer: in hybrid encryption, what is encrypted with the recipient\'s PUBLIC key?', explain: 'Only the small session key.', check: ({ answers }) => pickAnswer(answers, 'q2', 'The session key') },
    ];
    const cmds = [`openssl enc -d -aes-256-cbc -pbkdf2 -in ~/inbox/orders.txt.enc -out ~/inbox/orders.txt -pass pass:${shared}`, `openssl enc -aes-256-cbc -pbkdf2 -salt -in ~/payroll.csv -out ~/payroll.csv.enc -pass pass:'${pw}'`, 'rm ~/payroll.csv', 'openssl genpkey -algorithm RSA -out ~/keys/student.key', 'chmod 600 ~/keys/student.key', 'openssl pkey -in ~/keys/student.key -pubout -out ~/keys/student.pub', 'openssl rand -hex 32 > ~/session.key', 'openssl pkeyutl -encrypt -pubin -inkey ~/keys/bob.pub -in ~/session.key -out ~/session.key.enc'];
    return {
      seed,
      brief: `Encryption hands-on on WS-SEC. (1) A partner sent ~/inbox/orders.txt.enc; the shared passphrase (agreed by phone) is "${shared}". (2) Payroll must be stored encrypted with the passphrase "${pw}". (3) You need your own RSA key pair. (4) Send Bob a fresh session key so you can exchange large files with AES – using his public key in ~/keys/bob.pub.${hard(mode) ? ' Leave no plaintext secrets behind.' : ''}`,
      summary: code,
      topology: t,
      tasks,
      answers: [{ id: 'q1', label: 'Code word' }, { id: 'q2', label: 'Encrypted with the public key', options: ['The session key', 'The whole file', 'The private key', 'The passphrase'] }],
      examMinutes: 25,
      guided: [
        { title: 'Decrypt', device: 'WS-SEC', cmd: `openssl enc -d -aes-256-cbc -pbkdf2 -in ~/inbox/orders.txt.enc -out ~/inbox/orders.txt -pass pass:${shared}`, body: 'A wrong passphrase gives "bad decrypt".' },
        { title: 'Encrypt payroll', device: 'WS-SEC', cmd: `openssl enc -aes-256-cbc -pbkdf2 -salt -in ~/payroll.csv -out ~/payroll.csv.enc -pass pass:'${pw}'`, body: 'Then remove the plaintext.' },
        { title: 'Your key pair', device: 'WS-SEC', cmd: 'openssl genpkey -algorithm RSA -out ~/keys/student.key', body: 'chmod 600; openssl pkey -in … -pubout -out ~/keys/student.pub' },
        { title: 'Hybrid', device: 'WS-SEC', cmd: 'openssl rand -hex 32 > ~/session.key', body: 'openssl pkeyutl -encrypt -pubin -inkey ~/keys/bob.pub -in ~/session.key -out ~/session.key.enc' },
      ],
      hints: ['Shared secret → symmetric; recipient-only → recipient\'s public key.', 'openssl enc / genpkey / pkey / rand / pkeyutl', 'Quote passphrases with special characters.', cmds.slice(0, 4).join(' ; '), cmds.join('\n')],
      solution: cmds.join('\n'),
      solve(t) {
        t = sh(t, 'ws', cmds);
        return { topo: t, answers: { q1: code, q2: 'The session key' }, events: [] };
      },
    };
  },
};
import * as PKI from '../../os/linux/pki';
void userByName;
