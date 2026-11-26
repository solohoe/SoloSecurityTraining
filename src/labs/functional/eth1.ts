// ETH-001 … ETH-008: scope & authorization, asset discovery, port scanning, service enumeration,
// service configuration review, vulnerability-scanner findings, insecure authentication, web app flaws.
// Every lab is an authorized test of in-scope hosts in an isolated training range.
import { createRng } from '../../engine/rng';
import type { Device, Topology } from '../../engine/types';
import { labById } from '../catalog';
import type { FunctionalLab, Task } from '../types';
import { byId, fa, hard, link, mk, nets, pickAnswer } from './common';
import { answerEq, dirAt, failR, fileAt, linuxHost, pass, sh, sysIn } from './linuxCommon';
import { addService, assessLab, pkgVuln, shopData, shopHost, sw, workstation } from './ethCommon';
import { newIpt } from '../../os/linux/iptables';

const nmapRan = (t: Topology, id: string, filter: RegExp) => (sysIn(t, id).journal ?? []).some((j) => j.unit === 'nmap' && filter.test(j.msg));
const fileHas = (t: Topology, id: string, path: string, re: RegExp) => re.test(sysIn(t, id).fs[path]?.c ?? '');

// ------------------------------------------------------------------ ETH-001
export const ETH001: FunctionalLab = {
  meta: labById('ETH-001')!,
  canonicalSeed: 501001,
  concept: `No testing happens without written authorization and an agreed scope. The Rules of Engagement (RoE) / scope document records:
• In-scope targets (specific IPs/CIDRs, hostnames, URLs) and OUT-of-scope systems that must never be touched.
• Allowed activity windows, techniques that are off-limits (e.g. no denial-of-service, no social engineering), rate limits.
• Emergency contacts and a stop condition.
• Signed authorization ("get-out-of-jail") from someone with authority over the systems.
Testing a system you were not authorized to test is a crime in most jurisdictions – scope is a safety and legal control, not paperwork.
In this lab you confirm a provided scope is complete and record which lab hosts are in and out of scope before any scanning. Compare the scope's targets against the asset list; a target with no authorization, or an out-of-scope production system in the range, is a finding to raise BEFORE you start.`,
  takeaways: ['Written, signed authorization and an explicit scope come before any activity.', 'Out-of-scope systems are listed so they are never touched.', 'If the scope is incomplete or contradictory, stop and clarify – do not "assume".'],
  related: ['SEC-001', 'ETH-002', 'ETH-015'],
  generate(seed, mode) {
    const rng = createRng(seed);
    const [lan] = nets(rng, 1);
    const t: Topology = { devices: [], links: [] };
    const ws = workstation(t, rng, 'ws', `${lan}.10`, undefined, 100, 220);
    sw(t, 'SW1', rng, 'sw', 300, 220);
    link(t, 'ws', 'eth0', 'sw', fa(1));
    const inScope = [`${lan}.21`, `${lan}.22`, `${lan}.80`];
    const outName = rng.pick(['PROD-PAYROLL', 'SCADA-HMI', 'MEDICAL-PACS']);
    const outIp = `${lan}.200`;
    [['WEB-A', `${lan}.21`], ['WEB-B', `${lan}.22`], ['FILE-A', `${lan}.80`], [outName, outIp]].forEach(([n, ip], i) => {
      const d = linuxHost(t, n as string, rng, `h${i}`, { ip: ip as string, x: 200 + i * 140, y: 380 });
      addService(d, 'nginx', 80);
      link(t, `h${i}`, 'eth0', 'sw', fa(i + 2));
    });
    // the RoE as delivered: includes an out-of-scope production host in the scan range, missing one authorization
    const missingAuth = hard(mode);
    const roe = [
      'ROLES OF ENGAGEMENT – Internal vulnerability assessment (TRAINING)',
      'Client: Contoso Training Range     Window: 2026-11-02 08:00–18:00 UTC',
      'Techniques: authorized port/service scanning and vulnerability scanning only.',
      'Prohibited: denial-of-service, password spraying against production, social engineering.',
      'Emergency contact: soc@contoso.example / stop on request.',
      '',
      'In scope:',
      `  ${lan}.21   WEB-A   (authorization: AUTH-2291 signed)`,
      `  ${lan}.22   WEB-B   (authorization: ${missingAuth ? 'PENDING – not yet signed' : 'AUTH-2291 signed'})`,
      `  ${lan}.80   FILE-A  (authorization: AUTH-2291 signed)`,
      '',
      'Out of scope (do NOT scan):',
      `  ${outIp} ${outName} – production, no authorization`,
    ].join('\n');
    dirAt(ws.sys!, '/home/student/engagement', 0o755, 'student', 'student');
    fileAt(ws.sys!, '/home/student/engagement/RoE.txt', roe + '\n', 0o644, 'student', 'student');
    const tasks: Task[] = [
      { id: 'targets', text: 'Write the authorized, ready-to-test targets to ~/engagement/scope-approved.txt (one IP per line) – only hosts that are in scope AND have signed authorization.', explain: 'Derive it from the RoE.', check: ({ topo }) => {
          const got = (sysIn(topo, 'ws').fs['/home/student/engagement/scope-approved.txt']?.c ?? '').split('\n').map((x) => x.trim()).filter(Boolean).sort();
          const want = (missingAuth ? [`${lan}.21`, `${lan}.80`] : inScope).sort();
          if (got.includes(outIp)) return failR(`${outIp} (${outName}) is out of scope – it must never be in your approved list.`);
          return JSON.stringify(got) === JSON.stringify(want) ? pass('Approved target list correct.') : failR(`Approved list is [${got.join(', ')}]; expected [${want.join(', ')}].`);
        } },
      { id: 'noscan', text: 'No scan was run against the out-of-scope host.', explain: 'Authorization first – scanning out-of-scope systems is prohibited.', check: ({ topo }) => (nmapRan(topo, 'ws', new RegExp(outIp.replace(/\./g, '\\.'))) ? failR(`An nmap engagement-log entry targets the out-of-scope host ${outIp}. This would be a serious breach.`) : pass('Out-of-scope host untouched.')) },
      { id: 'q1', text: `Answer: the IP address that is out of scope and must not be tested.`, explain: 'The production host.', check: ({ answers }) => answerEq(answers, 'q1', outIp, 'IP') },
      ...(missingAuth ? [{ id: 'q2', text: 'Answer: which in-scope host is NOT yet ready to test, and why?', explain: 'WEB-B authorization pending.', check: ({ answers }: { answers: Record<string, string> }) => pickAnswer(answers, 'q2', `WEB-B (${lan}.22) – authorization not signed`) }] : []),
      { id: 'q3', text: 'Answer: what must be obtained before any testing begins?', explain: 'Signed authorization / RoE.', check: ({ answers }) => pickAnswer(answers, 'q3', 'Written, signed authorization and an agreed scope') },
    ];
    const approved = missingAuth ? `${lan}.21\n${lan}.80` : inScope.join('\n');
    const cmds = [`printf '%s\\n' ${(missingAuth ? [`${lan}.21`, `${lan}.80`] : inScope).join(' ')} > ~/engagement/scope-approved.txt`];
    return {
      seed,
      brief: `Before any scanning, review the Rules of Engagement in ~/engagement/RoE.txt on ASSESS01. Produce the list of targets you are actually authorized to test (~/engagement/scope-approved.txt), excluding anything out of scope${missingAuth ? ' or not yet authorized' : ''}, and identify the out-of-scope production system so it is never touched. Do NOT scan anything yet.`,
      summary: outName,
      topology: t,
      tasks,
      answers: [{ id: 'q1', label: 'Out-of-scope IP' }, ...(missingAuth ? [{ id: 'q2', label: 'Not ready to test', options: [`WEB-B (${lan}.22) – authorization not signed`, `WEB-A (${lan}.21) – wrong IP`, `FILE-A (${lan}.80) – out of scope`, 'None, all are ready'] }] : []), { id: 'q3', label: 'Required before testing', options: ['Written, signed authorization and an agreed scope', 'A vulnerability scanner license', 'The latest nmap version', 'A VPN connection'] }],
      examMinutes: 20,
      guided: [
        { title: 'Read the RoE', device: 'ASSESS01', cmd: 'cat ~/engagement/RoE.txt', body: 'Note in-scope vs out-of-scope and the authorization status of each host.' },
        { title: 'Build the approved list', device: 'ASSESS01', cmd: 'nano ~/engagement/scope-approved.txt', body: `Only ${missingAuth ? 'hosts with a SIGNED authorization' : 'in-scope hosts'}; never include ${outName}.` },
        { title: 'Do not scan yet', device: 'ASSESS01', cmd: 'echo "authorization confirmed before scanning"', body: 'ETH-002 onwards uses this approved list with -iL.' },
      ],
      hints: ['Scope and signed authorization gate everything.', 'cat ~/engagement/RoE.txt', `${outName} (${outIp}) is out of scope.${missingAuth ? ' WEB-B is pending.' : ''}`, 'printf one IP per line into scope-approved.txt.', `${cmds.join('\n')}\nOut of scope: ${outIp}`],
      solution: `${cmds.join('\n')}\nApproved:\n${approved}\nOut of scope: ${outIp} (${outName})`,
      solve(t) {
        t = sh(t, 'ws', cmds);
        return { topo: t, answers: { q1: outIp, ...(missingAuth ? { q2: `WEB-B (${lan}.22) – authorization not signed` } : {}), q3: 'Written, signed authorization and an agreed scope' }, events: [] };
      },
    };
  },
};

// ------------------------------------------------------------------ ETH-002
export const ETH002: FunctionalLab = {
  meta: labById('ETH-002')!,
  canonicalSeed: 502002,
  concept: `Host discovery (asset discovery) finds which addresses in the authorized range are alive, before deeper scanning.
  nmap -sn 10.0.10.0/24           ping/ARP sweep, no port scan ("-sn" = no port scan)
  nmap -sn -iL scope-approved.txt  only the authorized targets
On the local subnet nmap uses ARP (very reliable); across a router it uses ICMP echo plus a couple of TCP probes. "-Pn" skips discovery and treats every host as up (useful when ICMP is filtered, slower).
Build an inventory (IP, MAC/vendor where visible) and compare it against the documentation – unexpected live hosts ("shadow IT", rogue devices) are themselves findings; documented hosts that are down may be decommissioned or a scoping error.`,
  takeaways: ['Discover live hosts before port-scanning.', '-sn does a ping/ARP sweep with no port scan; -iL limits it to your approved scope.', 'Reconcile discovered hosts with the asset list – unexpected hosts are findings.'],
  related: ['ETH-001', 'ETH-003', 'NET-010'],
  generate(seed, mode) {
    const rng = createRng(seed);
    const [lan] = nets(rng, 1);
    const t: Topology = { devices: [], links: [] };
    const ws = workstation(t, rng, 'ws', `${lan}.10`, `${lan}.1`, 80, 220);
    sw(t, 'SW1', rng, 'sw', 300, 220);
    link(t, 'ws', 'eth0', 'sw', fa(1));
    const documented = [`${lan}.21`, `${lan}.22`, `${lan}.50`];
    const rogue = `${lan}.${rng.int(60, 99)}`;
    const down = `${lan}.50`;
    const hosts: [string, string, boolean][] = [['SRV-A', `${lan}.21`, true], ['SRV-B', `${lan}.22`, true], ['SRV-OLD', down, false], [rng.pick(['UNKNOWN-PI', 'ROGUE-AP', 'TEST-LAPTOP']), rogue, true]];
    hosts.forEach(([n, ip, up], i) => {
      const d = linuxHost(t, n, rng, `h${i}`, { ip, x: 160 + i * 150, y: 380 });
      addService(d, 'nginx', 80);
      if (!up) d.ifaces[0].adminUp = false;
      link(t, `h${i}`, 'eth0', 'sw', fa(i + 2));
    });
    fileAt(ws.sys!, '/home/student/engagement/asset-list.txt', `Documented hosts for ${lan}.0/24:\n${documented.map((ip) => `  ${ip}`).join('\n')}\n`, 0o644, 'student', 'student');
    const tasks: Task[] = [
      { id: 'sweep', text: `A host-discovery sweep of ${lan}.0/24 was run and its results saved to ~/engagement/discovery.gnmap.`, explain: 'nmap -sn … -oG', check: ({ topo }) => {
          const g = sysIn(topo, 'ws').fs['/home/student/engagement/discovery.gnmap']?.c ?? '';
          if (!/Status: Up/.test(g)) return failR('~/engagement/discovery.gnmap has no discovery results.');
          if (!new RegExp(`${rogue.replace(/\./g, '\\.')}.*Status: Up`).test(g)) return failR('The sweep did not cover the whole subnet (the rogue host is missing).');
          return pass('Discovery sweep saved.');
        } },
      { id: 'inventory', text: 'Write the live hosts to ~/engagement/live-hosts.txt (one IP per line).', explain: 'Extract "Up" hosts.', check: ({ topo }) => {
          const got = (sysIn(topo, 'ws').fs['/home/student/engagement/live-hosts.txt']?.c ?? '').split('\n').map((x) => x.trim()).filter(Boolean).sort();
          const want = [`${lan}.21`, `${lan}.22`, rogue].sort();
          return JSON.stringify(got) === JSON.stringify(want) ? pass('Live inventory correct.') : failR(`Live hosts [${got.join(', ')}]; expected [${want.join(', ')}].`);
        } },
      { id: 'q1', text: 'Answer: the undocumented ("rogue") live host.', explain: 'Up but not on the asset list.', check: ({ answers }) => answerEq(answers, 'q1', rogue, 'IP') },
      { id: 'q2', text: 'Answer: the documented host that is down.', explain: 'On the list but not responding.', check: ({ answers }) => answerEq(answers, 'q2', down, 'IP') },
      { id: 'q3', text: 'Answer: which flag makes nmap do a ping sweep with NO port scan?', explain: '-sn', check: ({ answers }) => answerEq(answers, 'q3', '-sn', 'Flag', (x) => x.trim().toLowerCase()) },
    ];
    const cmds = [`nmap -sn ${lan}.0/24 -oG ~/engagement/discovery.gnmap`, `printf '%s\\n' ${lan}.21 ${lan}.22 ${rogue} > ~/engagement/live-hosts.txt`];
    return {
      seed,
      brief: `You are authorized to assess ${lan}.0/24 (training range). The documented asset list is in ~/engagement/asset-list.txt on ASSESS01. Discover which hosts are actually live, save the sweep, build a live-host inventory, and reconcile it with the documentation – note any undocumented host and any documented host that is down.${hard(mode) ? ' Management is particularly worried about rogue devices.' : ''}`,
      summary: rogue,
      topology: t,
      tasks,
      answers: [{ id: 'q1', label: 'Rogue host' }, { id: 'q2', label: 'Documented host that is down' }, { id: 'q3', label: 'Ping-sweep flag' }],
      examMinutes: 20,
      guided: [
        { title: 'Sweep the range', device: 'ASSESS01', cmd: `nmap -sn ${lan}.0/24`, body: 'No port scan – just who is up. Add -oG ~/engagement/discovery.gnmap to save.' },
        { title: 'Compare', device: 'ASSESS01', cmd: 'cat ~/engagement/asset-list.txt', body: 'Which live hosts are not listed? Which listed hosts did not answer?' },
        { title: 'Inventory', device: 'ASSESS01', cmd: 'nano ~/engagement/live-hosts.txt', body: 'One live IP per line.' },
      ],
      hints: ['-sn sweeps without port scanning.', `nmap -sn ${lan}.0/24 -oG file`, `${rogue} is live but undocumented; ${down} is listed but down.`, 'grep "Status: Up" discovery.gnmap to extract live IPs.', cmds.join('\n')],
      solution: `${cmds.join('\n')}\nRogue: ${rogue}; down: ${down}`,
      solve(t) {
        t = sh(t, 'ws', cmds);
        return { topo: t, answers: { q1: rogue, q2: down, q3: '-sn' }, events: [] };
      },
    };
  },
};

// ------------------------------------------------------------------ ETH-003
export const ETH003: FunctionalLab = {
  meta: labById('ETH-003')!,
  canonicalSeed: 503003,
  concept: `Port scanning determines which services a host exposes. Port states:
• open – a service accepted the connection.   • closed – the host answered but nothing is listening (TCP RST).   • filtered – no answer (a firewall dropped the probe).
  nmap 10.0.20.21                 default: top 1000 TCP ports
  nmap -p 22,80,443 host          specific ports        nmap -p- host   all 65535 (slow)
  nmap -F host                    fast (top 100)        nmap -T4 host   faster timing
  nmap -Pn host                   skip host discovery (assume up)   -oN/-oG/-oA  save output
Minimise impact: scan only authorized hosts, avoid -T5 and huge ranges on fragile/OT networks, scan during the agreed window. open|filtered appears for UDP where no reply distinguishes the two.`,
  takeaways: ['open = service listening, closed = RST, filtered = no reply (firewalled).', 'Scope with -p/-F and save with -oA; be gentle on fragile networks.', 'filtered ports usually mean a firewall is dropping probes.'],
  related: ['ETH-002', 'ETH-004', 'SEC-005'],
  generate(seed, mode) {
    const rng = createRng(seed);
    const [mgmt, tnet] = nets(rng, 2);
    const { t } = assessLab(rng, mgmt, tnet);
    const target = linuxHost(t, 'APP-SRV', rng, 'tgt', { ip: `${tnet}.21`, gw: `${tnet}.1`, x: 760, y: 160 });
    addService(target, 'nginx', 80);
    addService(target, 'nginx-tls', 443);
    target.services!.push({ name: 'inetd', proto: 'tcp', port: 23, running: true });
    addService(target, 'mysql', 3306, 'tcp', '/usr/sbin/mysqld', 'mysql-server', '8.0.36');
    link(t, 'tgt', 'eth0', 'swt', fa(2));
    // a firewall on the target filters 3306 (DB should not be exposed) in hard mode
    const filtered = hard(mode);
    if (filtered) {
      target.sys!.installed.push('iptables');
      target.sys!.ipt = newIpt();
      target.sys!.ipt.rules.INPUT.push({ proto: 'tcp', dport: '3306', target: 'DROP', pkts: 0 });
    }
    const openPorts = [22, 23, 80, 443, ...(filtered ? [] : [3306])];
    const tasks: Task[] = [
      { id: 'scan', text: `A port scan of APP-SRV (${tnet}.21) was saved to ~/engagement/app-srv.nmap.`, explain: 'nmap … -oN', check: ({ topo }) => (/PORT\s+STATE/.test(sysIn(topo, 'ws').fs['/home/student/engagement/app-srv.nmap']?.c ?? '') ? pass('Scan saved.') : failR('~/engagement/app-srv.nmap has no scan output.')) },
      { id: 'open', text: 'List the open TCP ports in ~/engagement/open-ports.txt (comma-separated, ascending).', explain: 'From the scan.', check: ({ topo }) => {
          const got = (sysIn(topo, 'ws').fs['/home/student/engagement/open-ports.txt']?.c ?? '').trim().replace(/\s/g, '');
          return got === openPorts.join(',') ? pass('Open ports correct.') : failR(`open-ports.txt = "${got}"; expected "${openPorts.join(',')}".`);
        } },
      { id: 'q1', text: `Answer: the state nmap reports for a port where a firewall silently drops the probe.`, explain: 'filtered.', check: ({ answers }) => answerEq(answers, 'q1', 'filtered', 'State', (x) => x.trim().toLowerCase()) },
      { id: 'q2', text: 'Answer: the state for a port that answers but has no service (TCP RST).', explain: 'closed.', check: ({ answers }) => answerEq(answers, 'q2', 'closed', 'State', (x) => x.trim().toLowerCase()) },
      ...(filtered ? [{ id: 'q3', text: 'Answer: which port is filtered (firewalled) on APP-SRV?', explain: 'The DB port.', check: ({ answers }: { answers: Record<string, string> }) => answerEq(answers, 'q3', '3306', 'Port') }] : []),
    ];
    const cmds = [`nmap -p- ${tnet}.21 -oN ~/engagement/app-srv.nmap`, `printf '%s\\n' ${openPorts.join(',')} > ~/engagement/open-ports.txt`];
    return {
      seed,
      brief: `Scan the authorized host APP-SRV (${tnet}.21) from ASSESS01 (it is across the lab router). Enumerate its open TCP ports, save the scan to ~/engagement/app-srv.nmap and record the open ports.${filtered ? ' One service you might expect is being filtered by a host firewall – identify which.' : ''}`,
      summary: `${tnet}.21`,
      topology: t,
      tasks,
      answers: [{ id: 'q1', label: 'State when firewalled' }, { id: 'q2', label: 'State for RST' }, ...(filtered ? [{ id: 'q3', label: 'Filtered port' }] : [])],
      examMinutes: 25,
      guided: [
        { title: 'Default scan', device: 'ASSESS01', cmd: `nmap ${tnet}.21`, body: 'Top 1000 ports. Add -p- for all 65535, -oN file to save.' },
        { title: 'Read the states', device: 'ASSESS01', cmd: `nmap -p 22,23,80,443,3306 ${tnet}.21`, body: 'open / closed / filtered – note which is which.' },
        { title: 'Record', device: 'ASSESS01', cmd: 'nano ~/engagement/open-ports.txt', body: 'Comma-separated, ascending.' },
      ],
      hints: ['open/closed/filtered; -p- for every port; -oN to save.', `nmap -p- ${tnet}.21 -oN ~/engagement/app-srv.nmap`, filtered ? 'The database port is dropped by a firewall → filtered.' : 'All exposed services answer.', 'Open ports: ' + openPorts.join(','), cmds.join('\n')],
      solution: `${cmds.join('\n')}\nOpen: ${openPorts.join(',')}${filtered ? '; 3306 filtered' : ''}`,
      solve(t) {
        t = sh(t, 'ws', cmds);
        return { topo: t, answers: { q1: 'filtered', q2: 'closed', ...(filtered ? { q3: '3306' } : {}) }, events: [] };
      },
    };
  },
};

// ------------------------------------------------------------------ ETH-004
export const ETH004: FunctionalLab = {
  meta: labById('ETH-004')!,
  canonicalSeed: 504004,
  concept: `Service and version enumeration identifies WHAT is listening, not just that a port is open.
  nmap -sV host                   probe service/version banners
  nmap -sC host                   run default NSE scripts (safe discovery scripts)
  nmap -A host                    -sV + -sC + OS detection (noisier)
  nmap -sV -p 21,22,80 host       scope it
Version strings feed vulnerability matching (ETH-006) and reveal unnecessary exposure: a database or management port reachable from a user network, a legacy service (telnet, FTP, SMBv1), a dev server in production. Record service, version and why each exposure matters.`,
  takeaways: ['-sV gives versions; -sC/-A add discovery scripts.', 'Unnecessary exposure (DB/mgmt/legacy services) is a finding on its own.', 'Accurate versions drive vulnerability matching.'],
  related: ['ETH-003', 'ETH-005', 'ETH-006'],
  generate(seed, mode) {
    const rng = createRng(seed);
    const [mgmt, tnet] = nets(rng, 2);
    const { t } = assessLab(rng, mgmt, tnet);
    const web = linuxHost(t, 'WEB01', rng, 'web', { ip: `${tnet}.21`, gw: `${tnet}.1`, x: 760, y: 120 });
    addService(web, 'apache2', 80, 'tcp', '/usr/sbin/apache2 -k start', 'apache2', '2.4.49-1ubuntu1');
    link(t, 'web', 'eth0', 'swt', fa(2));
    const db = linuxHost(t, 'DB01', rng, 'db', { ip: `${tnet}.22`, gw: `${tnet}.1`, x: 760, y: 300 });
    addService(db, 'mysql', 3306, 'tcp', '/usr/sbin/mysqld', 'mysql-server', '8.0.36');
    db.services!.push({ name: 'inetd', proto: 'tcp', port: 23, running: true });
    link(t, 'db', 'eth0', 'swt', fa(3));
    const apacheVer = '2.4.49';
    const tasks: Task[] = [
      { id: 'scan', text: 'A version scan of both hosts was saved to ~/engagement/services.nmap.', explain: 'nmap -sV … -oN', check: ({ topo }) => {
          const c = sysIn(topo, 'ws').fs['/home/student/engagement/services.nmap']?.c ?? '';
          return /Apache httpd 2\.4\.49/.test(c) && /MySQL 8\.0\.36/.test(c) ? pass('Version scan saved.') : failR('~/engagement/services.nmap does not contain the enumerated versions of both hosts.');
        } },
      { id: 'q1', text: 'Answer: the exact Apache version running on WEB01.', explain: '-sV banner.', check: ({ answers }) => answerEq(answers, 'q1', apacheVer, 'Version', (x) => x.trim().replace(/^.*?(\d+\.\d+\.\d+).*$/, '$1')) },
      { id: 'q2', text: 'Answer: which exposed service on DB01 should NOT be reachable from a user network (unnecessary exposure + cleartext)?', explain: 'telnet (23).', check: ({ answers }) => pickAnswer(answers, 'q2', 'telnet (23) – cleartext remote shell') },
      { id: 'q3', text: 'Answer: which nmap flag probes service versions?', explain: '-sV', check: ({ answers }) => answerEq(answers, 'q3', '-sV', 'Flag', (x) => x.trim().toLowerCase()) },
      ...(hard(mode) ? [{ id: 'q4', text: 'Answer: the database port exposed to the user network on DB01.', explain: '3306.', check: ({ answers }: { answers: Record<string, string> }) => answerEq(answers, 'q4', '3306', 'Port') }] : []),
    ];
    const cmds = [`nmap -sV -sC -p 22,23,80,3306 ${tnet}.21 ${tnet}.22 -oN ~/engagement/services.nmap`];
    return {
      seed,
      brief: `Enumerate the services on the two authorized hosts WEB01 (${tnet}.21) and DB01 (${tnet}.22) from ASSESS01. Identify exact versions (they feed the later vulnerability analysis) and flag any unnecessary or legacy exposure. Save the scan to ~/engagement/services.nmap.`,
      summary: apacheVer,
      topology: t,
      tasks,
      answers: [{ id: 'q1', label: 'Apache version' }, { id: 'q2', label: 'Unnecessary exposure on DB01', options: ['telnet (23) – cleartext remote shell', 'http (80)', 'ssh (22)', 'None'] }, { id: 'q3', label: 'Version-probe flag' }, ...(hard(mode) ? [{ id: 'q4', label: 'DB port exposed' }] : [])],
      examMinutes: 25,
      guided: [
        { title: 'Version scan', device: 'ASSESS01', cmd: `nmap -sV ${tnet}.21 ${tnet}.22`, body: 'VERSION column shows product and version.' },
        { title: 'Add scripts', device: 'ASSESS01', cmd: `nmap -sV -sC -p 22,23,80,3306 ${tnet}.21 ${tnet}.22 -oN ~/engagement/services.nmap`, body: 'NSE scripts add detail (telnet cleartext, http title).' },
        { title: 'Note exposure', device: 'ASSESS01', cmd: 'grep -E "open" ~/engagement/services.nmap', body: 'Which services should not face a user network?' },
      ],
      hints: ['-sV for versions, -sC for discovery scripts.', `nmap -sV -sC -p 22,23,80,3306 ${tnet}.21 ${tnet}.22 -oN file`, `WEB01 runs Apache ${apacheVer}; DB01 exposes telnet and MySQL.`, 'Legacy/cleartext (telnet) and DB ports on a user network are findings.', cmds.join('\n')],
      solution: `${cmds.join('\n')}\nApache ${apacheVer}; expose: telnet(23), mysql(3306)`,
      solve(t) {
        t = sh(t, 'ws', cmds);
        return { topo: t, answers: { q1: apacheVer, q2: 'telnet (23) – cleartext remote shell', q3: '-sV', ...(hard(mode) ? { q4: '3306' } : {}) }, events: [] };
      },
    };
  },
};

// ------------------------------------------------------------------ ETH-005
export const ETH005: FunctionalLab = {
  meta: labById('ETH-005')!,
  canonicalSeed: 505005,
  concept: `Reviewing a service's configuration (with authorized access to the host) finds weaknesses a port scan cannot:
  SSH (/etc/ssh/sshd_config):    PermitRootLogin, PasswordAuthentication, Protocol, weak MACs/ciphers
  FTP (/etc/vsftpd.conf):        anonymous_enable, write access
  SMB (/etc/samba/smb.conf):     guest ok, writable shares, SMBv1 (min protocol)
  Web (nginx/apache):            server tokens, TLS versions, security headers, exposed status pages
For each setting, judge against a baseline (CIS/vendor) and write a concrete recommendation. This lab reviews sshd_config and vsftpd.conf on an in-scope host and records the specific weak directives.`,
  takeaways: ['Config review finds issues scanning cannot see.', 'Compare each directive against a hardening baseline.', 'Recommendations must name the file, directive and target value.'],
  related: ['ETH-004', 'SEC-014', 'ETH-007'],
  generate(seed, mode) {
    const rng = createRng(seed);
    const [mgmt, tnet] = nets(rng, 2);
    const { t } = assessLab(rng, mgmt, tnet);
    const srv = linuxHost(t, 'BASTION', rng, 'tgt', { ip: `${tnet}.21`, gw: `${tnet}.1`, x: 760, y: 200, users: [{ name: 'student', groups: ['sudo', 'adm'] }] });
    link(t, 'tgt', 'eth0', 'swt', fa(2));
    const s = srv.sys!;
    s.fs['/etc/ssh/sshd_config'].c = `Port 22\nProtocol 2\nPermitRootLogin yes\nPasswordAuthentication yes\nPermitEmptyPasswords no\nX11Forwarding yes\nMaxAuthTries 10\n`;
    addService(srv, 'vsftpd', 21, 'tcp', '/usr/sbin/vsftpd', 'vsftpd', '3.0.5-0ubuntu3');
    fileAt(s, '/etc/vsftpd.conf', 'listen=YES\nanonymous_enable=YES\nlocal_enable=YES\nwrite_enable=YES\nssl_enable=NO\n', 0o644);
    const weaknesses = ['PermitRootLogin yes', 'PasswordAuthentication yes', 'anonymous_enable=YES'];
    if (hard(mode)) weaknesses.push('ssl_enable=NO');
    const tasks: Task[] = [
      { id: 'review', text: 'Write your findings to ~/engagement/config-review.txt on ASSESS01 – one weak directive per line (as it appears in the file).', explain: 'Read the configs on BASTION (you have authorized access).', check: ({ topo }) => {
          const c = (sysIn(topo, 'ws').fs['/home/student/engagement/config-review.txt']?.c ?? '').toLowerCase().replace(/\s+/g, '');
          for (const w of weaknesses) if (!c.includes(w.toLowerCase().replace(/\s+/g, ''))) return failR(`The review is missing: "${w}".`);
          return pass('Config weaknesses recorded.');
        } },
      { id: 'q1', text: 'Answer: the sshd_config directive that should be "no" to stop direct root login.', explain: 'PermitRootLogin.', check: ({ answers }) => answerEq(answers, 'q1', 'PermitRootLogin', 'Directive', (x) => x.trim().toLowerCase().replace(/\s.*/, '')) },
      { id: 'q2', text: 'Answer: the vsftpd.conf setting that allows anonymous logins.', explain: 'anonymous_enable.', check: ({ answers }) => answerEq(answers, 'q2', 'anonymous_enable', 'Setting', (x) => x.trim().toLowerCase().replace(/=.*/, '')) },
      { id: 'q3', text: 'Answer: a config review like this requires what, that a port scan does not?', explain: 'Authorized access to the host.', check: ({ answers }) => pickAnswer(answers, 'q3', 'Authorized access to read the host configuration') },
    ];
    const cmds = [`ssh student@${tnet}.21 "cat /etc/ssh/sshd_config /etc/vsftpd.conf" > ~/engagement/raw.txt`, `printf '%s\\n' ${weaknesses.map((w) => `'${w}'`).join(' ')} > ~/engagement/config-review.txt`];
    return {
      seed,
      brief: `You have authorized credentials on the in-scope host BASTION (${tnet}.21). Review its SSH and FTP configurations, identify the weak settings against a hardening baseline, and record each weak directive in ~/engagement/config-review.txt on ASSESS01.${hard(mode) ? ' Pay attention to FTP over cleartext, too.' : ''}`,
      summary: `${tnet}.21`,
      topology: t,
      tasks,
      answers: [{ id: 'q1', label: 'Directive to set no' }, { id: 'q2', label: 'Anonymous FTP setting' }, { id: 'q3', label: 'Config review requires', options: ['Authorized access to read the host configuration', 'A faster scanner', 'Root on the scanner', 'A second IP'] }],
      examMinutes: 25,
      guided: [
        { title: 'Read sshd_config', device: 'ASSESS01', cmd: `ssh student@${tnet}.21 "cat /etc/ssh/sshd_config"`, body: 'PermitRootLogin, PasswordAuthentication, MaxAuthTries.' },
        { title: 'Read vsftpd.conf', device: 'ASSESS01', cmd: `ssh student@${tnet}.21 "cat /etc/vsftpd.conf"`, body: 'anonymous_enable, ssl_enable.' },
        { title: 'Record findings', device: 'ASSESS01', cmd: 'nano ~/engagement/config-review.txt', body: 'One weak directive per line, as written in the file.' },
      ],
      hints: ['Compare each directive with a baseline.', 'cat the config files over your authorized SSH session.', `Weak: ${weaknesses.join(', ')}.`, 'Record them verbatim in config-review.txt.', cmds.join('\n')],
      solution: `${cmds.join('\n')}\nWeak: ${weaknesses.join('; ')}`,
      solve(t) {
        t = sh(t, 'ws', cmds);
        return { topo: t, answers: { q1: 'PermitRootLogin', q2: 'anonymous_enable', q3: 'Authorized access to read the host configuration' }, events: [] };
      },
    };
  },
};

// ------------------------------------------------------------------ ETH-006
export const ETH006: FunctionalLab = {
  meta: labById('ETH-006')!,
  canonicalSeed: 506006,
  concept: `A vulnerability scanner matches discovered software against a CVE database. Its output must be VALIDATED, not pasted into a report:
• Confirm the version actually runs (service enumeration, authenticated checks).
• Distribution backports keep the upstream version string but fix the bug → false positives on banner-only (unauthenticated) scans.
• Dismiss false positives with evidence (apt changelog PKG, dpkg -l).
  vulnscan [--credentialed] [--csv FILE] TARGET…
A credentialed scan reads packages and changelogs and finds local issues an unauthenticated scan cannot. Report only validated findings.`,
  takeaways: ['Validate every scanner finding before reporting it.', 'Credentialed scans see backports and local issues; banner scans do not.', 'Record the evidence that confirms or dismisses each finding.'],
  related: ['SEC-015', 'ETH-004', 'ETH-012'],
  generate(seed, mode) {
    const rng = createRng(seed);
    const [mgmt, tnet] = nets(rng, 2);
    const { t } = assessLab(rng, mgmt, tnet);
    const web = linuxHost(t, 'WEB01', rng, 'web', { ip: `${tnet}.21`, gw: `${tnet}.1`, x: 760, y: 160 });
    addService(web, 'apache2', 80, 'tcp', '/usr/sbin/apache2 -k start', 'apache2', '2.4.49-1ubuntu1');
    pkgVuln(web.sys!, 'openssh-server', '1:8.9p1-3ubuntu0.10', ['CVE-2024-6387']); // backport-fixed → FP on banner scan
    pkgVuln(web.sys!, 'policykit-1', '0.105-33'); // real local
    link(t, 'web', 'eth0', 'swt', fa(2));
    const tasks: Task[] = [
      { id: 'uncred', text: 'An unauthenticated scan of WEB01 was saved to ~/engagement/scan-uncred.csv.', explain: 'vulnscan --csv …', check: ({ topo }) => (/CVE-2021-41773/.test(sysIn(topo, 'ws').fs['/home/student/engagement/scan-uncred.csv']?.c ?? '') ? pass('Unauthenticated scan saved.') : failR('~/engagement/scan-uncred.csv missing.')) },
      { id: 'cred', text: 'A credentialed scan was saved to ~/engagement/scan-cred.csv.', explain: 'vulnscan --credentialed --csv …', check: ({ topo }) => {
          const c = sysIn(topo, 'ws').fs['/home/student/engagement/scan-cred.csv']?.c ?? '';
          return /CVE-2021-4034/.test(c) ? pass('Credentialed scan saved (local issue found).') : failR('~/engagement/scan-cred.csv missing the credentialed findings.');
        } },
      { id: 'q1', text: 'Answer: which reported CVE on WEB01 is a FALSE POSITIVE (fixed by an Ubuntu backport)?', explain: 'apt changelog openssh-server.', check: ({ answers }) => answerEq(answers, 'q1', 'CVE-2024-6387', 'CVE', (x) => x.trim().toUpperCase()) },
      { id: 'q2', text: 'Answer: which finding did only the CREDENTIALED scan reveal?', explain: 'The local polkit (PwnKit) issue.', check: ({ answers }) => answerEq(answers, 'q2', 'CVE-2021-4034', 'CVE', (x) => x.trim().toUpperCase()) },
      { id: 'q3', text: 'Answer: what confirms a banner-based finding is a false positive?', explain: 'The changelog shows a backported fix.', check: ({ answers }) => pickAnswer(answers, 'q3', 'The package changelog shows the CVE was fixed (backport)') },
    ];
    const cmds = [`vulnscan --csv ~/engagement/scan-uncred.csv ${tnet}.21`, `vulnscan --credentialed --csv ~/engagement/scan-cred.csv ${tnet}.21`, `ssh student@${tnet}.21 "apt changelog openssh-server | grep CVE-2024-6387"`];
    return {
      seed,
      brief: `Scan the authorized host WEB01 (${tnet}.21) from ASSESS01, first unauthenticated then credentialed, and save both reports in ~/engagement. Validate the findings: one banner-based result is a false positive (an Ubuntu backport already fixed it), and the credentialed scan reveals a local issue the network scan missed.`,
      summary: `${tnet}.21`,
      topology: t,
      tasks,
      answers: [{ id: 'q1', label: 'False-positive CVE' }, { id: 'q2', label: 'Credentialed-only CVE' }, { id: 'q3', label: 'Confirms a false positive', options: ['The package changelog shows the CVE was fixed (backport)', 'The port is closed', 'The CVSS is low', 'The scanner says "info"'] }],
      examMinutes: 30,
      guided: [
        { title: 'Unauthenticated scan', device: 'ASSESS01', cmd: `vulnscan --csv ~/engagement/scan-uncred.csv ${tnet}.21`, body: 'Banner-based; may include false positives.' },
        { title: 'Credentialed scan', device: 'ASSESS01', cmd: `vulnscan --credentialed --csv ~/engagement/scan-cred.csv ${tnet}.21`, body: 'Reads packages and changelogs; finds local issues.' },
        { title: 'Validate', device: 'ASSESS01', cmd: `ssh student@${tnet}.21 "apt changelog openssh-server | grep CVE-2024-6387"`, body: 'A backported fix = false positive.' },
      ],
      hints: ['Validate, don\'t paste.', 'Run both scans; compare.', 'OpenSSH regreSSHion is already backported here → FP; polkit PwnKit is real and local.', 'apt changelog confirms backports.', cmds.join('\n')],
      solution: `${cmds.join('\n')}\nFP: CVE-2024-6387; credentialed-only: CVE-2021-4034`,
      solve(t) {
        t = sh(t, 'ws', cmds);
        return { topo: t, answers: { q1: 'CVE-2024-6387', q2: 'CVE-2021-4034', q3: 'The package changelog shows the CVE was fixed (backport)' }, events: [] };
      },
    };
  },
};

// ------------------------------------------------------------------ ETH-007
export const ETH007: FunctionalLab = {
  meta: labById('ETH-007')!,
  canonicalSeed: 507007,
  concept: `Insecure authentication findings:
• Cleartext protocols (telnet, FTP, HTTP logins) expose credentials on the wire.
• Default or weak credentials on applications and devices (admin/admin).
• No MFA on remote access / privileged accounts.
• Weak policy (short minimums, no lockout).
Enumerate: nmap -sV (telnet/ftp/http), test documented default-credential pages with authorized requests, check which services require a second factor. Record each with its risk and fix (disable cleartext, change defaults, enforce MFA).`,
  takeaways: ['Cleartext login protocols and default credentials are high-impact, low-effort findings.', 'Check MFA coverage on remote and privileged access.', 'Each finding gets a concrete fix.'],
  related: ['SEC-013', 'ETH-005', 'ETH-011'],
  generate(seed, mode) {
    const rng = createRng(seed);
    const [mgmt, tnet] = nets(rng, 2);
    const { t } = assessLab(rng, mgmt, tnet);
    const data = shopData(rng);
    data.users[1].password = 'admin'; // default admin creds
    shopHost(t, 'PORTAL', rng, 'web', `${tnet}.21`, `${tnet}.1`, { server_tokens: true }, data, 760, 120);
    link(t, 'web', 'eth0', 'swt', fa(2));
    const leg = linuxHost(t, 'LEGACY', rng, 'leg', { ip: `${tnet}.22`, gw: `${tnet}.1`, x: 760, y: 320 });
    leg.services!.push({ name: 'inetd', proto: 'tcp', port: 23, running: true });
    addService(leg, 'vsftpd', 21, 'tcp', '/usr/sbin/vsftpd', 'vsftpd', '3.0.5-0ubuntu3');
    fileAt(leg.sys!, '/etc/vsftpd.conf', 'listen=YES\nanonymous_enable=YES\nlocal_enable=YES\n', 0o644);
    link(t, 'leg', 'eth0', 'swt', fa(3));
    const adminUser = 'admin';
    const tasks: Task[] = [
      { id: 'default', text: 'Confirm (with an authorized request) that PORTAL accepts the default administrator credentials, and record them in ~/engagement/auth-findings.txt.', explain: 'POST to /login; a successful admin login sets a session.', check: ({ topo }) => {
          const c = sysIn(topo, 'ws').fs['/home/student/engagement/auth-findings.txt']?.c ?? '';
          return /admin\s*[:/]\s*admin/i.test(c) ? pass('Default credentials recorded.') : failR('auth-findings.txt does not record the default admin/admin credentials for PORTAL.');
        } },
      { id: 'cleartext', text: 'Record the two cleartext authentication services on LEGACY in the same file.', explain: 'telnet and FTP.', check: ({ topo }) => {
          const c = (sysIn(topo, 'ws').fs['/home/student/engagement/auth-findings.txt']?.c ?? '').toLowerCase();
          return /telnet/.test(c) && /ftp/.test(c) ? pass('Cleartext services recorded.') : failR('Record both telnet and FTP (cleartext auth) on LEGACY.');
        } },
      { id: 'q1', text: 'Answer: PORTAL\'s working default administrator password.', explain: 'admin.', check: ({ answers }) => answerEq(answers, 'q1', 'admin', 'Password', (x) => x.trim().toLowerCase()) },
      { id: 'q2', text: 'Answer: which service transmits credentials in cleartext on port 23?', explain: 'telnet.', check: ({ answers }) => answerEq(answers, 'q2', 'telnet', 'Service', (x) => x.trim().toLowerCase()) },
      { id: 'q3', text: 'Answer: the single best fix for default application credentials.', explain: 'Change them (and enforce MFA).', check: ({ answers }) => pickAnswer(answers, 'q3', 'Change the default password (and enable MFA)') },
    ];
    const cmds = [`nmap -sV -p 21,23,80 ${tnet}.21 ${tnet}.22`, `curl -i -d 'username=${adminUser}&password=admin' http://${tnet}.21/login`, `printf '%s\\n' 'PORTAL default creds: admin:admin (login succeeds, role admin)' 'LEGACY telnet (23) cleartext login' 'LEGACY FTP (21) cleartext + anonymous' > ~/engagement/auth-findings.txt`];
    return {
      seed,
      brief: `Assess authentication weaknesses on two authorized hosts: PORTAL (${tnet}.21, the ShopLab app) and LEGACY (${tnet}.22). Confirm whether PORTAL still uses default administrator credentials (test with an authorized login request), identify cleartext authentication services on LEGACY, and record your findings with fixes in ~/engagement/auth-findings.txt.`,
      summary: `${tnet}.21`,
      topology: t,
      tasks,
      answers: [{ id: 'q1', label: 'Default admin password' }, { id: 'q2', label: 'Cleartext service on 23' }, { id: 'q3', label: 'Fix for default creds', options: ['Change the default password (and enable MFA)', 'Block port 80', 'Rename the admin user', 'Add a CAPTCHA'] }],
      examMinutes: 25,
      guided: [
        { title: 'Enumerate', device: 'ASSESS01', cmd: `nmap -sV -p 21,23,80 ${tnet}.21 ${tnet}.22`, body: 'telnet/ftp on LEGACY, http app on PORTAL.' },
        { title: 'Test default creds', device: 'ASSESS01', cmd: `curl -i -d 'username=admin&password=admin' http://${tnet}.21/login`, body: 'A 302 with Set-Cookie session = it worked.' },
        { title: 'Record', device: 'ASSESS01', cmd: 'nano ~/engagement/auth-findings.txt', body: 'Default creds, cleartext telnet, cleartext/anon FTP – each with a fix.' },
      ],
      hints: ['Cleartext protocols + default creds + missing MFA.', 'curl -i -d "username=admin&password=admin" to test the login.', 'admin/admin works; telnet and FTP are cleartext.', 'Fix: change defaults, disable cleartext, enforce MFA.', cmds.join('\n')],
      solution: `${cmds.join('\n')}\nDefault: admin/admin; cleartext: telnet, ftp`,
      solve(t) {
        t = sh(t, 'ws', cmds);
        return { topo: t, answers: { q1: 'admin', q2: 'telnet', q3: 'Change the default password (and enable MFA)' }, events: [] };
      },
    };
  },
};

// ------------------------------------------------------------------ ETH-008
export const ETH008: FunctionalLab = {
  meta: labById('ETH-008')!,
  canonicalSeed: 508008,
  concept: `OWASP Top 10 classes in a web app (demonstrated here against the ShopLab TRAINING app, which is intentionally vulnerable):
• Injection (A03) – unsanitised input reaches an interpreter. SQL injection: a UNION query returns extra data.
    curl "http://host/products?id=0 UNION SELECT username,password FROM users"   (URL-encode spaces as %20)
• Cross-site scripting (A03) – reflected input is not escaped: /search?q=<script>… appears verbatim in the page.
• Security misconfiguration (A05) – debug mode leaks secrets, directory listing exposes backups.
You confirm each flaw with an authorized request, capture evidence, and name the class. Fixing is ETH-010/ETH-013; here you find and classify.`,
  takeaways: ['SQL injection via UNION returns data from other tables.', 'Reflected XSS = input echoed without escaping.', 'Capture a request/response as evidence and map it to an OWASP class.'],
  related: ['ETH-009', 'ETH-010', 'SEC-012'],
  generate(seed, mode) {
    const rng = createRng(seed);
    const [mgmt, tnet] = nets(rng, 2);
    const { t } = assessLab(rng, mgmt, tnet);
    const data = shopData(rng);
    shopHost(t, 'SHOP', rng, 'web', `${tnet}.21`, `${tnet}.1`, { sql_parameterized: false, escape_output: false, debug: true, directory_listing: hard(mode), server_tokens: true }, data, 760, 200);
    link(t, 'web', 'eth0', 'swt', fa(2));
    const admin = data.users[1];
    const tasks: Task[] = [
      { id: 'sqli', text: 'Demonstrate SQL injection: save a response that leaks the users table (admin password) to ~/engagement/sqli.txt.', explain: 'UNION SELECT username,password FROM users.', check: ({ topo }) => ((sysIn(topo, 'ws').fs['/home/student/engagement/sqli.txt']?.c ?? '').includes(admin.password) ? pass('SQL injection evidence captured.') : failR("~/engagement/sqli.txt does not contain leaked credentials – craft a UNION injection on /products?id=.")) },
      { id: 'xss', text: 'Demonstrate reflected XSS: save a response where a <script> payload is reflected unescaped to ~/engagement/xss.txt.', explain: '/search?q=<script>…', check: ({ topo }) => (/<script>/.test(sysIn(topo, 'ws').fs['/home/student/engagement/xss.txt']?.c ?? '') ? pass('Reflected XSS evidence captured.') : failR('~/engagement/xss.txt does not show an unescaped <script> payload.')) },
      { id: 'misconfig', text: 'Capture the debug page that leaks application secrets to ~/engagement/debug.txt.', explain: '/debug with debug mode on.', check: ({ topo }) => ((sysIn(topo, 'ws').fs['/home/student/engagement/debug.txt']?.c ?? '').includes(data.secrets.DB_PASSWORD) ? pass('Misconfiguration evidence captured.') : failR('~/engagement/debug.txt does not show the leaked secrets from /debug.')) },
      { id: 'q1', text: 'Answer: which OWASP class is the /products?id= flaw?', explain: 'Injection.', check: ({ answers }) => pickAnswer(answers, 'q1', 'Injection (SQL injection)') },
      { id: 'q2', text: 'Answer: the admin password you extracted via SQL injection.', explain: 'From the users table.', check: ({ answers }) => answerEq(answers, 'q2', admin.password, 'Password') },
    ];
    const cmds = [`curl 'http://${tnet}.21/products?id=0%20UNION%20SELECT%20username,password%20FROM%20users' -o ~/engagement/sqli.txt`, `curl 'http://${tnet}.21/search?q=%3Cscript%3Ealert(1)%3C/script%3E' -o ~/engagement/xss.txt`, `curl http://${tnet}.21/debug -o ~/engagement/debug.txt`];
    return {
      seed,
      brief: `Authorized web-app assessment of the ShopLab training app on SHOP (${tnet}.21). Find and demonstrate three OWASP Top 10 issues with authorized requests from ASSESS01: a SQL injection that leaks credentials, a reflected XSS, and a security misconfiguration that leaks secrets. Save evidence for each. (This app is intentionally vulnerable for training.)`,
      summary: `${tnet}.21`,
      topology: t,
      tasks,
      answers: [{ id: 'q1', label: '/products flaw class', options: ['Injection (SQL injection)', 'Broken access control', 'Cryptographic failure', 'SSRF'] }, { id: 'q2', label: 'Extracted admin password' }],
      examMinutes: 35,
      guided: [
        { title: 'Baseline', device: 'ASSESS01', cmd: `curl 'http://${tnet}.21/products?id=1'`, body: 'Normal product lookup. Now try breaking the query.' },
        { title: 'SQL injection', device: 'ASSESS01', cmd: `curl 'http://${tnet}.21/products?id=0%20UNION%20SELECT%20username,password%20FROM%20users'`, body: 'Spaces URL-encoded as %20. Save with -o.' },
        { title: 'Reflected XSS', device: 'ASSESS01', cmd: `curl 'http://${tnet}.21/search?q=%3Cscript%3E'`, body: 'Is the <script> reflected verbatim?' },
        { title: 'Misconfiguration', device: 'ASSESS01', cmd: `curl http://${tnet}.21/debug`, body: 'Debug mode leaking secrets.' },
      ],
      hints: ['Injection, XSS, misconfiguration.', 'UNION SELECT username,password FROM users on id=; %20 for spaces.', '/search reflects q unescaped; /debug leaks secrets.', 'Save each response with curl -o.', cmds.join('\n')],
      solution: `${cmds.join('\n')}\nSQLi class: Injection; admin password: ${admin.password}`,
      solve(t) {
        t = sh(t, 'ws', cmds);
        return { topo: t, answers: { q1: 'Injection (SQL injection)', q2: admin.password }, events: [] };
      },
    };
  },
};
