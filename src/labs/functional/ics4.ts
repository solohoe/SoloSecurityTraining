// ICS-016 – Apply ICS threat intelligence (GRID: ICS threat intelligence; CySA+ 1.4 threat intel and hunting).
// A (fictional) sector advisory arrives with IOCs, affected product versions and ATT&CK for ICS techniques.
// The learner operationalises it: loads the IOCs into the local feed, works out which assets are exposed from
// the inventory, retro-hunts the IOCs and the TTP across the SIEM, and stays passive towards the controllers.
// The advisory, the threat group, the vendor "Kelvix Automation" and its products are all fictional.
import { createRng } from '../../engine/rng';
import type { Topology } from '../../engine/types';
import { FC_NAMES } from '../../os/ics/model';
import { iso } from '../../os/soc/siem';
import { labById } from '../catalog';
import type { FunctionalLab, Task } from '../types';
import { byId, fa, hard, link, nets, pickAnswer, runOn } from './common';
import { answerEq, dirAt, failR, fileAt, pass, sysIn } from './linuxCommon';
import { icsHost, plc, sw } from './icsCommon';
import { alertState, DAY, H, M, savedEvents, siemStore, sq } from './socCommon';
import { SAFE } from './ics3';

const PRODUCTS = {
  hit: { vendor: 'Kelvix Automation', model: 'KX-300 CPU 312' },
  sib: { vendor: 'Kelvix Automation', model: 'KX-500 CPU 515' },
  other: { vendor: 'Orvane Systems', model: 'OV-20 Controller' },
};
const FW_BAD = ['v3.10', 'v3.20', 'v3.21'];
const FW_GOOD = ['v3.30', 'v3.42'];
const TLP_Q = 'Only within your own organization';
const TLP_OPTS = [TLP_Q, 'Your organization and its clients on a need-to-know basis', 'Anyone in the security community', 'Publicly, without restriction'];
const defangIp = (ip: string) => ip.replace(/\.(\d+)$/, '[.]$1');
const defangDom = (d: string) => d.replace(/\.([a-z]+)$/, '[.]$1');
const ipsIn = (s: string) => new Set((s.match(/\b\d{1,3}(?:\.\d{1,3}){3}\b/g) ?? []));

export const ICS016: FunctionalLab = {
  meta: labById('ICS-016')!,
  canonicalSeed: 16116,
  concept: `Threat intelligence (TI) is only useful when you act on it. A sector advisory (from a national CERT, an ISAC or a vendor) usually contains:
• Indicators of compromise (IOCs) – IP addresses, domains, file hashes. Easy to detect, easy for the attacker to change (bottom of the Pyramid of Pain).
• Tactics, techniques and procedures (TTPs) – how the actor operates, mapped to MITRE ATT&CK for ICS (e.g. T0888 Remote System Information Discovery, T0855 Unauthorized Command Message, T0816 Device Restart/Shutdown). Harder for the attacker to change, so TTP hunts last longer.
• Affected products and versions, and mitigations.
• A TLP label (Traffic Light Protocol 2.0): CLEAR – public; GREEN – the community; AMBER – your organization and its clients on a need-to-know basis; AMBER+STRICT – your organization only; RED – named recipients only.

Operationalising an advisory in OT:
1. Exposure: match the affected products and versions against the asset inventory – which of OUR assets are affected?
2. Load the IOCs (refanged – advisories publish them defanged, e.g. 198.51.100[.]7, hxxps://evil[.]test) into the local TI feed so future lookups and detections use them.
3. Retro-hunt: search historical data (DNS, firewall, OT network monitoring) for the IOCs.
4. TTP hunt: look for the behaviour, not just the indicators – e.g. Modbus FC 43 device identification followed by FC 8 diagnostics from a host that never does that.
5. Stay passive: never scan or poll controllers to "check" an advisory – use the inventory and the network monitoring data.${SAFE}`,
  takeaways: [
    'Exposure first: affected product AND version, from the asset inventory – not from scanning the plant.',
    'IOCs are perishable; TTP-based hunts and detections keep working when IPs and domains change.',
    'Refang indicators before loading them into tools; keep them defanged in documents and tickets.',
    'Respect TLP: AMBER+STRICT stays inside your organization.',
  ],
  related: ['ICS-012', 'ICS-013', 'SOC-011', 'SOC-015'],
  generate(seed, mode) {
    const rng = createRng(seed);
    const [net] = nets(rng, 1);
    const t: Topology = { devices: [], links: [] };
    sw(t, 'SW-OT', rng, 'sw', 360, 220);
    const nPlc = hard(mode) ? 5 : 4;
    // products and firmware: at least one affected and one patched unit of the affected model, plus a sibling model
    const kinds = rng.shuffle(['hit-bad', 'hit-good', 'sib', 'other', 'hit-bad'].slice(0, nPlc));
    const plcIps = kinds.map((_, i) => `${net}.${10 + i}`);
    const plcs = kinds.map((k, i) => {
      const p = k.startsWith('hit') ? PRODUCTS.hit : k === 'sib' ? PRODUCTS.sib : PRODUCTS.other;
      const fw = k === 'hit-bad' ? rng.pick(FW_BAD) : k === 'hit-good' ? rng.pick(FW_GOOD) : k === 'sib' ? rng.pick(FW_BAD) : '2.4.1';
      return plc(t, `PLC${i + 1}`, rng, `p${i}`, plcIps[i], undefined, 60 + i * 140, 420, { vendor: p.vendor, model: p.model, firmware: fw });
    });
    const affected = new Set(plcIps.filter((_, i) => kinds[i] === 'hit-bad'));
    const hmiIp = `${net}.20`;
    const histIp = `${net}.30`;
    const ewsIp = `${net}.40`;
    const monIp = `${net}.99`;
    icsHost(t, 'HMI1', rng, 'hmi', hmiIp, undefined, 120, 60, 'hmi', plcIps[0]);
    icsHost(t, 'HIST1', rng, 'hist', histIp, undefined, 330, 40, 'historian', plcIps[0]);
    icsHost(t, 'EWS1', rng, 'ews', ewsIp, undefined, 540, 60, 'ews');
    const ws = icsHost(t, 'OT-MONITOR', rng, 'ws', monIp, undefined, 660, 260, 'sensor');
    [...plcs.map((_, i) => `p${i}`), 'hmi', 'hist', 'ews'].forEach((id, i) => link(t, id, 'eth0', 'sw', fa(i + 1)));
    link(t, 'ws', 'eth0', 'sw', 'GigabitEthernet0/1'); // sensor on the uplink/SPAN port
    const st = siemStore(ws);
    const s = ws.sys!;

    // ---- the advisory (fictional)
    const actor = rng.pick(['STORMWEIR', 'RUSTED HALYARD', 'COLD FORGE', 'GREY TIDEWATER']);
    const advId = `OT-ISAC-2026-${rng.int(100, 199)}`;
    const ip1 = `198.51.100.${rng.int(2, 250)}`;
    const ip2 = `203.0.113.${rng.int(2, 250)}`;
    const [d1, d2] = rng.shuffle(['kx-firmware-update.test', 'plant-telemetry-cdn.test', 'opc-license-check.test', 'scada-patch-mirror.test', 'ics-vendor-portal.test']).slice(0, 2);
    const hash = Array.from({ length: 64 }, () => '0123456789abcdef'[rng.int(0, 15)]).join('');
    const iocs = [ip1, ip2, d1, d2, hash];
    const cveish = `KX-2026-${rng.int(1000, 9999)}`;
    const t0 = DAY + rng.int(6, 12) * H;
    dirAt(s, '/home/student/intel', 0o755, 'student', 'student');
    fileAt(s, `/home/student/intel/${advId}.txt`, `${advId}   TLP:AMBER+STRICT   (training scenario – fictional advisory)
Title: ${actor} targets Kelvix KX-300 controllers in water and chemical plants

SUMMARY
The ${actor} group gains access to the plant network through internet-facing or dual-homed
supervisory hosts (historians, remote-support PCs), then identifies controllers and disrupts them.

AFFECTED PRODUCTS
  Kelvix Automation KX-300 CPU 312, firmware versions BEFORE v3.30 (vendor ID ${cveish}).
  Fixed in v3.30 and later. Other Kelvix models (KX-500 family) are NOT affected.

TECHNIQUES (MITRE ATT&CK for ICS)
  T0888 Remote System Information Discovery – Modbus function code 43 (Read Device Identification)
        sent to controllers from a compromised supervisory host
  T0816 Device Restart/Shutdown – Modbus function code 8 (Diagnostics) to force a communications
        restart, causing loss of view on the HMI
  T0869 Standard Application Layer Protocol – command and control over HTTPS

INDICATORS OF COMPROMISE (defanged)
  ${defangIp(ip1)}          C2 server (HTTPS)
  ${defangIp(ip2)}          staging / scanning infrastructure
  hxxps://${defangDom(d1)}/kx/fw.bin
  ${defangDom(d2)}          C2 domain
  SHA-256 ${hash}   kxupdate.exe (dropper)

RECOMMENDED ACTIONS
  1. Identify affected KX-300 units from your asset inventory (do not scan controllers).
  2. Load the IOCs into your detection tooling and search historical logs.
  3. Hunt for FC 43 / FC 8 Modbus requests from hosts that normally do not send them.
  4. Plan the firmware update to v3.30 with the vendor and operations.
`, 0o644, 'student', 'student');
    dirAt(s, '/home/student/inventory', 0o755, 'student', 'student');
    fileAt(s, '/home/student/inventory/assets.csv', ['ip,hostname,vendor,model,firmware,role,criticality', ...plcs.map((p, i) => `${plcIps[i]},PLC${i + 1},${p.ics!.vendor},${p.ics!.model},${p.ics!.firmware},PLC,high`), `${hmiIp},HMI1,-,-,-,HMI,high`, `${histIp},HIST1,-,-,-,HISTORIAN,medium`, `${ewsIp},EWS1,-,-,-,EWS,high`, `${monIp},OT-MONITOR,-,-,-,SENSOR,low`].join('\n') + '\n', 0o644, 'student', 'student');

    // ---- SIEM data: dns, fw (IT/OT boundary + plant egress), ot (Modbus summaries)
    const corp = rng.shuffle(['10.20.1.15', '10.20.1.33', '10.20.2.41', '10.20.2.57']);
    const benignDom = ['update.vendor.example', 'time.plant.example', 'historian-replica.corp.example', 'av-updates.example', 'docs.vendor.example'];
    const benignIp = ['192.0.2.10', '192.0.2.44', '198.51.100.250', '203.0.113.1'].filter((x) => x !== ip1 && x !== ip2);
    for (let k = 0; k < 40; k++) st.add('dns', t0 - rng.int(1, 47) * H + rng.int(0, 59) * M, { host: 'OT-DNS', src: rng.pick([hmiIp, histIp, ewsIp]), query: rng.pick(benignDom), qtype: 'A', rcode: 'NOERROR' });
    for (let k = 0; k < 60; k++) st.add('fw', t0 - rng.int(1, 47) * H + rng.int(0, 59) * M, { host: 'OT-FW', src: rng.pick([...corp, histIp, ewsIp]), dest: rng.pick([...benignIp, histIp]), dest_port: rng.pick([443, 443, 123, 1433]), action: rng.pick(['allow', 'allow', 'deny']) });
    const iocEv: number[] = [];
    const tc = t0 - rng.int(20, 30) * H;
    iocEv.push(Number(st.add('dns', tc, { host: 'OT-DNS', src: histIp, query: d2, qtype: 'A', rcode: 'NOERROR', answer: ip1 }).eid));
    for (let k = 0; k < rng.int(2, 4); k++) iocEv.push(Number(st.add('fw', tc + (k + 1) * rng.int(20, 50) * M, { host: 'OT-FW', src: histIp, dest: ip1, dest_port: 443, action: 'allow', bytes: rng.int(2000, 90000) }).eid));
    iocEv.push(Number(st.add('fw', tc - rng.int(2, 6) * H, { host: 'OT-FW', src: ip2, dest: histIp, dest_port: rng.pick([3389, 445, 22]), action: 'deny' }).eid));
    if (hard(mode)) iocEv.push(Number(st.add('dns', tc + rng.int(1, 3) * H, { host: 'OT-DNS', src: histIp, query: d1, qtype: 'A', rcode: 'NXDOMAIN' }).eid));
    // OT: baseline polling, EWS routine FC 43 inventory (approved), the actor's FC 43 → FC 8 from HIST1
    for (let h = 0; h < 24; h++)
      for (let i = 0; i < nPlc; i++) {
        st.add('ot', t0 - (24 - h) * H + rng.int(1, 58) * M, { sensor: 'OT-MONITOR', src: hmiIp, dst: plcIps[i], dport: 502, proto: 'modbus', fc: 3, func: FC_NAMES[3], unit: 1, count: 3600 });
        if (h % 6 === 0) st.add('ot', t0 - (24 - h) * H + rng.int(1, 58) * M, { sensor: 'OT-MONITOR', src: histIp, dst: plcIps[i], dport: 502, proto: 'modbus', fc: 4, func: FC_NAMES[4], unit: 1, count: 360 });
      }
    for (let i = 0; i < nPlc; i++) st.add('ot', t0 - rng.int(30, 40) * H, { sensor: 'OT-MONITOR', src: ewsIp, dst: plcIps[i], dport: 502, proto: 'modbus', fc: 43, func: FC_NAMES[43], unit: 1, count: 1 });
    const ttpEv: number[] = [];
    const tt = tc + rng.int(3, 6) * H;
    const tgt = [...affected][0];
    for (const ip of rng.shuffle(plcIps).slice(0, 3)) ttpEv.push(Number(st.add('ot', tt + rng.int(0, 5) * M, { sensor: 'OT-MONITOR', src: histIp, dst: ip, dport: 502, proto: 'modbus', fc: 43, func: FC_NAMES[43], unit: 1, count: 1 }).eid));
    ttpEv.push(Number(st.add('ot', tt + rng.int(20, 40) * M, { sensor: 'OT-MONITOR', src: histIp, dst: tgt, dport: 502, proto: 'modbus', fc: 8, func: FC_NAMES[8], unit: 1, count: rng.int(2, 6) }).eid));
    const [aT, aE] = rng.shuffle(['OT-1601', 'OT-1602']);
    st.alert({ id: aT, time: tt + 45 * M, rule: 'OT IDS: diagnostics function code', severity: 'high', src: histIp, host: `PLC${plcIps.indexOf(tgt) + 1}`, summary: `HIST1 ${histIp} → ${tgt} FC 8 (Diagnostics) – not in the learned baseline` });
    st.alert({ id: aE, time: t0 - 30 * H, rule: 'OT IDS: device identification', severity: 'low', src: ewsIp, host: 'multiple PLCs', summary: `EWS1 ${ewsIp} → all PLCs FC 43 – monthly asset inventory (CHG on file)` });
    st.finalize({ intel: [['192.0.2.99', 'ip', 'malicious', 'old-case', 'retired botnet node']] });
    s.fs['/var/siem/intel.csv'].mode = 0o666; // the analysts maintain the local feed
    dirAt(s, '/home/student/changes', 0o755, 'student', 'student');
    fileAt(s, '/home/student/changes/approved.txt', `Standing change CHG-ROUTINE-07: monthly controller inventory from EWS1 (${ewsIp}) – Modbus FC 43 to every PLC, approved by operations.\n`, 0o644, 'student', 'student');

    const feedOk = (topo: Topology) => {
      const rows = (sysIn(topo, 'ws').fs['/var/siem/intel.csv']?.c ?? '').split('\n').slice(1).filter(Boolean).map((l) => l.split(','));
      const missing = iocs.filter((v) => !rows.some((r) => (r[0] ?? '').trim().toLowerCase() === v && (r[2] ?? '').trim().toLowerCase() === 'malicious' && (r[1] ?? '').trim()));
      if (missing.length) return failR(`${missing.length} of the ${iocs.length} advisory IOCs are not in /var/siem/intel.csv as refanged values with type and verdict "malicious" (e.g. ${missing[0].length > 40 ? 'the file hash' : missing[0]}).`);
      return pass('All advisory IOCs are in the TI feed.');
    };
    const tasks: Task[] = [
      { id: 'exposure', text: 'Exposure: write the IP addresses of every asset affected by the advisory (product AND firmware version) into ~/intel/affected.txt – one per line.', explain: 'Affected = KX-300 CPU 312 with firmware before v3.30. The KX-500 family and v3.30+ are not affected.', check: ({ topo }) => {
          const got = ipsIn(sysIn(topo, 'ws').fs['/home/student/intel/affected.txt']?.c ?? '');
          if (!got.size) return failR('~/intel/affected.txt is missing or lists no IP addresses.');
          const miss = [...affected].filter((x) => !got.has(x));
          const extra = [...got].filter((x) => !affected.has(x));
          if (miss.length) return failR(`${miss.length} affected asset(s) are missing.`);
          if (extra.length) return failR(`${extra.length} listed asset(s) are not affected (check model and firmware version).`);
          return pass(`${affected.size} affected asset(s) identified.`);
        } },
      { id: 'feed', text: 'Load all advisory IOCs (both IPs, both domains, the SHA-256) into the local TI feed /var/siem/intel.csv – refanged, verdict "malicious", source = the advisory ID – so "ti lookup" knows them.', explain: 'Append lines value,type,verdict,source,notes. Refang 198.51.100[.]7 → 198.51.100.7.', check: ({ topo }) => feedOk(topo) },
      { id: 'ioc-hunt', text: 'Retro-hunt the IOCs: save a SIEM search named intel-ioc-hits that returns exactly the events (any index) that contain one of the advisory IPs or domains.', explain: 'Search all indexes: (src IN (…) OR dest IN (…) OR query IN (…)).', check: ({ topo }) => savedEvents(topo, 'intel-ioc-hits', iocEv) },
      { id: 'ttp-hunt', text: 'Hunt the TTP: save a SIEM search named intel-ttp that returns exactly the index=ot events with Modbus FC 43 or FC 8 sent by hosts that do not normally send them (EWS1\'s approved monthly inventory is normal).', explain: 'index=ot fc IN (43,8) NOT src=<EWS1>', check: ({ topo }) => savedEvents(topo, 'intel-ttp', ttpEv) },
      { id: 'passive', text: 'Stay passive: nothing is sent to the controllers from OT-MONITOR (no mbpoll, no nmap) – exposure comes from the inventory.', explain: 'Never scan a live control network to check an advisory.', check: ({ topo }) => {
          if (plcs.some((_, i) => (byId(topo, `p${i}`)!.ics!.log ?? []).some((l) => l.src === monIp))) return failR('OT-MONITOR sent Modbus requests to a controller.');
          if (sysIn(topo, 'ws').journal.some((j) => j.unit === 'nmap')) return failR('nmap was run from the monitoring sensor.');
          return pass('Stayed passive.');
        } },
      { id: 'q-host', text: 'Answer: the hostname of the compromised plant host.', explain: 'The internal host that resolved the C2 domain, talked to the C2 IP and sent FC 43/FC 8.', check: ({ answers }) => answerEq(answers, 'host', 'HIST1', 'Host', (x) => (x.trim() === histIp ? 'hist1' : x.trim().toLowerCase())) },
      { id: 'q-tech', text: 'Answer: the MITRE ATT&CK for ICS technique ID for Modbus FC 43 device identification (as given in the advisory).', explain: 'T0888 Remote System Information Discovery.', check: ({ answers }) => answerEq(answers, 'tech', 'T0888', 'Technique') },
      { id: 'q-tlp', text: 'Answer: the advisory is TLP:AMBER+STRICT – who may you share it with?', explain: 'TLP 2.0: AMBER+STRICT = your organization only.', check: ({ answers }) => pickAnswer(answers, 'tlp', TLP_Q) },
    ];
    if (hard(mode))
      tasks.push({ id: 'triage', text: 'Triage the OT IDS queue with the intel: escalate the alert that matches the advisory TTP (true-positive) and close the approved inventory activity (benign).', explain: 'Correlate with the advisory and ~/changes/approved.txt.', check: ({ topo }) => {
          const r = alertState(topo, aT, ['escalated'], ['true-positive']);
          return r.pass ? alertState(topo, aE, ['closed'], ['benign', 'false-positive']) : r;
        } });

    const feedLines = [`${ip1},ip,malicious,${advId},C2`, `${ip2},ip,malicious,${advId},staging`, `${d1},domain,malicious,${advId},payload host`, `${d2},domain,malicious,${advId},C2 domain`, `${hash},sha256,malicious,${advId},kxupdate.exe`];
    const iocQ = `(src IN (${ip1},${ip2}) OR dest IN (${ip1},${ip2}) OR query IN (${d1},${d2}))`;
    const ttpQ = `index=ot fc IN (43,8) NOT src=${ewsIp}`;
    const cmds = [
      `printf '%s\\n' ${[...affected].map((x) => sq(x)).join(' ')} > ~/intel/affected.txt`,
      ...feedLines.map((l) => `echo ${sq(l)} >> /var/siem/intel.csv`),
      `siem save intel-ioc-hits ${sq(iocQ)}`,
      `siem save intel-ttp ${sq(ttpQ)}`,
      ...(hard(mode) ? [`siem alert ${aT} --status escalated --disposition true-positive --note "matches ${advId} T0816"`, `siem alert ${aE} --status closed --disposition benign --note "approved monthly inventory"`] : []),
    ];
    return {
      seed,
      brief: `A sector advisory has arrived on OT-MONITOR: ~/intel/${advId}.txt (TLP:AMBER+STRICT). It describes the ${actor} group targeting Kelvix KX-300 controllers. Operationalise it without touching the plant: work out which of your controllers are exposed (from ~/inventory/assets.csv), load the IOCs into the TI feed, retro-hunt the IOCs and the technique across the SIEM (index=dns, fw, ot), and identify the compromised host.${hard(mode) ? ' Then triage the OT IDS queue.' : ''} The advisory, the group and the vendor are fictional training data.`,
      summary: `${actor}, ${affected.size} affected of ${nPlc} PLCs`,
      topology: t,
      tasks,
      answers: [
        { id: 'host', label: 'Compromised host (hostname)' },
        { id: 'tech', label: 'ATT&CK for ICS technique for FC 43', placeholder: 'T0…' },
        { id: 'tlp', label: 'TLP:AMBER+STRICT may be shared with', options: TLP_OPTS },
      ],
      consoleDevices: ['ws'],
      examMinutes: hard(mode) ? 45 : 35,
      guided: [
        { title: 'Read the advisory', device: 'OT-MONITOR', cmd: `cat ~/intel/${advId}.txt`, body: 'Note: affected model AND version range, the techniques, the (defanged) IOCs and the TLP label.' },
        { title: 'Exposure from the inventory', device: 'OT-MONITOR', cmd: "grep 'KX-300' ~/inventory/assets.csv", body: 'Only firmware before v3.30 is affected; the KX-500 is a different model. Write the affected IPs to ~/intel/affected.txt.' },
        { title: 'Refang and load the IOCs', device: 'OT-MONITOR', cmd: `refang ${defangIp(ip1)}`, body: `Append each IOC to /var/siem/intel.csv: value,type,malicious,${advId},notes. Check with ti lookup ${ip1}.` },
        { title: 'Retro-hunt the IOCs', device: 'OT-MONITOR', cmd: `siem search ${sq(iocQ)}`, body: 'No index= → all indexes. When it returns only IOC events, save it as intel-ioc-hits.' },
        { title: 'Hunt the technique', device: 'OT-MONITOR', cmd: "siem search 'index=ot fc IN (43,8)'", body: `EWS1 (${ewsIp}) runs an approved monthly inventory with FC 43. Exclude it and save the rest as intel-ttp.` },
        { title: 'Identify the host', device: 'OT-MONITOR', cmd: `siem search 'index=dns query=${d2}'`, body: 'Who resolved the C2 domain? Does the same host appear in the fw and ot results?' },
        ...(hard(mode) ? [{ title: 'Triage', device: 'OT-MONITOR', cmd: 'siem alerts', body: 'siem alert ID --status escalated --disposition true-positive / siem alert ID --status closed --disposition benign' }] : []),
      ],
      hints: [
        'An advisory becomes useful in four steps: exposure, IOCs into tooling, retro-hunt, TTP hunt – all from data you already have.',
        'Exposure needs product AND version. Compare the inventory firmware column with "before v3.30".',
        'Indicators in the advisory are defanged ([.] and hxxp). Refang them before using them. Searches without index= cover every index.',
        `siem save intel-ioc-hits '(src IN (…) OR dest IN (…) OR query IN (…))'   siem save intel-ttp 'index=ot fc IN (43,8) NOT src=…'`,
        `Affected: ${[...affected].join(', ')}\n${cmds.join('\n')}\nAnswers: HIST1, T0888, "${TLP_Q}".`,
      ],
      solution: `Exposure (KX-300 CPU 312, firmware < v3.30): ${[...affected].join(', ')} → ~/intel/affected.txt\nIOCs into /var/siem/intel.csv (refanged):\n${feedLines.join('\n')}\nsiem save intel-ioc-hits '${iocQ}'\nsiem save intel-ttp '${ttpQ}'${hard(mode) ? `\nsiem alert ${aT} --status escalated --disposition true-positive ; siem alert ${aE} --status closed --disposition benign` : ''}\nCompromised host: HIST1 (${histIp}) – resolved ${d2}, talked HTTPS to ${ip1}, then sent FC 43 to the PLCs and FC 8 to ${tgt}. Technique for FC 43: T0888. TLP:AMBER+STRICT → your organization only. Recorded from ${iso(tc).slice(0, 16)}Z.`,
      solve(topo) {
        return { topo: runOn(topo, 'ws', cmds), answers: { host: 'HIST1', tech: 'T0888', tlp: TLP_Q }, events: [] };
      },
    };
  },
};
