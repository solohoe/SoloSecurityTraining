// Phase 12 – ICS/OT depth (GICSP / GRID). ICS-017 DNP3 and IEC 60870-5-104 traffic analysis.
// All substations, RTUs, captures and events are simulated training data. Monitoring is passive: nothing is
// sent to the RTUs from the analyst host.
import { createRng } from '../../engine/rng';
import type { Topology } from '../../engine/types';
import { DNP3_FC, encodeCap, IEC_TYPE, type CapPkt } from '../../os/ics/pcap';
import { iso } from '../../os/soc/siem';
import { labById } from '../catalog';
import type { CheckResult, FunctionalLab, Task } from '../types';
import { byId, fa, hard, link, mk, nets, pickAnswer, runOn } from './common';
import { dirAt, failR, fileAt, linuxHost, pass, sysIn } from './linuxCommon';
import { icsHost, otFirewall, plc, sw, tcpOk as icsTcpOk } from './icsCommon';
import { iptRestore, iptSave } from '../../os/linux/iptables';
import { addService, flows } from './secCommon';
import { alertState, DAY, H, M, savedEvents, siemStore, sq } from './socCommon';
import { mbOk, newWrites, persisted, SAFE } from './ics3';
import { sshProbe } from './sec3';
import { accountExpired, allowUsersPermits, syncAccountFiles } from '../../os/linux/cmdSystem';
import { addUser, sshdConfig, userByName as userOf } from '../../os/linux/sys';
import { cloneTopo } from '../../engine/network';

const IP = /^\d+\.\d+\.\d+\.\d+$/;
const DNP3_CONTROL = [3, 4, 5, 6, 13, 14, 18];
const IEC_CONTROL = [45, 46, 50];

/** Tolerant parser for "src dst protocol code" rows (any order of protocol/code, comma or whitespace separated). */
function rows(text: string): Set<string> {
  const out = new Set<string>();
  for (const l of text.split('\n')) {
    const tk = l.replace(/#.*/, '').trim().split(/[\s,;]+/).filter(Boolean);
    const ips = tk.filter((x) => IP.test(x));
    const proto = tk.find((x) => /^(dnp3|dnp|iec104|iec-104|104|iec60870_104|iec)$/i.test(x));
    const code = tk.find((x) => /^\d+$/.test(x) && !IP.test(x) && x !== '104');
    if (ips.length >= 2 && proto && code !== undefined) out.add(`${ips[0]},${ips[1]},${/dnp/i.test(proto) ? 'dnp3' : 'iec104'},${Number(code)}`);
  }
  return out;
}
const keyOf = (p: CapPkt) => (p.proto === 'dnp3' && p.dnp3fc !== undefined ? `${p.src},${p.dst},dnp3,${p.dnp3fc}` : p.proto === 'iec104' && p.apci === 'I' && p.iecType !== undefined ? `${p.src},${p.dst},iec104,${p.iecType}` : undefined);
const keys = (c: CapPkt[]) => new Set(c.map(keyOf).filter(Boolean) as string[]);

export const ICS017: FunctionalLab = {
  meta: labById('ICS-017')!,
  canonicalSeed: 17117,
  concept: `Power and water utilities talk to remote stations with DNP3 (IEEE 1815, TCP 20000) and IEC 60870-5-104 (TCP 2404). Both are deterministic polling protocols – which makes deviations easy to spot once you know the normal pattern.

DNP3 – master (SCADA front-end) ↔ outstation (RTU/IED), link addresses in every frame:
  1 Read · 2 Write · 3 Select / 4 Operate (select-before-operate) · 5 Direct Operate · 13 Cold Restart · 14 Warm Restart · 18 Stop Application · 20/21 Enable/Disable Unsolicited · 129 Response · 130 Unsolicited Response
  Secure Authentication (SAv5/SAv6) adds challenge/response for critical functions – rarely deployed.

IEC 60870-5-104 – controlling station ↔ controlled station:
  APCI frames: I (information, carries an ASDU), S (acknowledgement), U (STARTDT / STOPDT / TESTFR).
  ASDU type IDs: monitoring M_… (1 single-point, 3 double-point e.g. breaker position, 13 short float measurement, 31 double-point with time tag) and control C_… (45 single command, 46 double command, 50 set point, 100 general interrogation, 103 clock sync).
  Cause of transmission: 1 periodic, 3 spontaneous, 6 activation, 7 activation confirmation, 10 activation termination, 20 interrogated by station.
  The common address (CA) identifies the station, the IOA the data point (e.g. one breaker). There is no authentication in plain 104 – IEC 62351 adds TLS and role-based access.

Analysis method (passive):
  tshark -r cap -Y 'dnp3' -T fields -e ip.src -e ip.dst -e dnp3.al.func
  tshark -r cap -Y 'iec60870_asdu' -T fields -e ip.src -e ip.dst -e iec60870_asdu.typeid -e iec60870_asdu.causetx -e iec60870_asdu.ioa
Baseline who talks to whom with which function/type, then list what is new today and triage it against approved changes. Commands (DNP3 3/4/5/13/14/18, IEC 104 45/46/50) from anything but the SCADA front-end deserve immediate attention.${SAFE}`,
  takeaways: [
    'DNP3: control = Select/Operate/Direct Operate; disruptive = Cold/Warm Restart, Stop Application.',
    'IEC 104: C_ types are commands (45/46/50), M_ types are monitoring; COT 6 = activation, 7 = confirmation.',
    'Neither protocol authenticates by default – a new station issuing commands is a critical finding.',
    'Baseline first, then diff; check every deviation against approved changes before escalating.',
  ],
  related: ['ICS-006', 'ICS-007', 'ICS-012', 'ICS-016'],
  generate(seed, mode) {
    const rng = createRng(seed);
    const [net] = nets(rng, 1);
    const t: Topology = { devices: [], links: [] };
    sw(t, 'SW-SUB', rng, 'sw', 360, 220);
    const fepIp = `${net}.10`;
    const histIp = `${net}.20`;
    const rtu1Ip = `${net}.${rng.int(30, 39)}`;
    const rtu2Ip = `${net}.${rng.int(40, 49)}`;
    const monIp = `${net}.99`;
    const rogueIp = `${net}.${rng.int(150, 199)}`;
    const laptopIp = `${net}.${rng.int(200, 230)}`;
    icsHost(t, 'SCADA-FEP', rng, 'fep', fepIp, undefined, 120, 60, 'hmi', rtu1Ip);
    icsHost(t, 'HIST1', rng, 'hist', histIp, undefined, 330, 40, 'historian', rtu1Ip);
    const r1 = plc(t, 'RTU-NORTH', rng, 'r1', rtu1Ip, undefined, 160, 420, { vendor: 'Kelvix Automation', model: 'KX-RTU 40 (DNP3)', firmware: 'v2.4', protocols: ['dnp3'] });
    const r2 = plc(t, 'RTU-SOUTH', rng, 'r2', rtu2Ip, undefined, 420, 420, { vendor: 'Orvane Systems', model: 'OV-104 RTU', firmware: '5.1.2', protocols: ['modbus'] });
    r2.services = [{ name: 'iec104', proto: 'tcp', port: 2404, running: true }];
    const ws = icsHost(t, 'OT-MONITOR', rng, 'ws', monIp, undefined, 660, 260, 'sensor');
    ['fep', 'hist', 'r1', 'r2', 'ws'].forEach((id, i) => link(t, id, id === 'r1' || id === 'r2' ? 'eth0' : 'eth0', 'sw', fa(i + 1)));
    void r1;
    const st = siemStore(ws);
    const s = ws.sys!;
    const caM = rng.int(1, 30);
    const caS = rng.int(40, 90);
    const dnpM = 1;
    const dnpO = rng.pick([10, 20, 30, 40]);
    const ioas = Array.from({ length: 4 }, () => rng.int(1000, 4999));
    const approvedIoa = rng.int(5000, 5499);
    const tripIoa = rng.int(5500, 5999);
    const capStart = DAY + rng.int(8, 14) * H + rng.int(0, 59) * M;
    const tApproved = rng.int(20, 40);
    const tRogue = rng.int(50, 70);
    const tRestart = rng.int(80, 100);
    const tHist = rng.int(105, 115);

    const dnp = (tt: number, src: string, dst: string, fc: number, info?: string): CapPkt => ({ t: +tt.toFixed(6), src, dst, sport: src === rtu1Ip ? 20000 : 50000 + (fc % 100), dport: src === rtu1Ip ? 50000 + (fc % 100) : 20000, proto: 'dnp3', len: fc === 129 ? 92 : 27, dnp3fc: fc, dnp3src: src === rtu1Ip ? dnpO : dnpM, dnp3dst: src === rtu1Ip ? dnpM : dnpO, info });
    const i104 = (tt: number, src: string, dst: string, type: number, cot: number, ioa: number, val?: string): CapPkt => ({ t: +tt.toFixed(6), src, dst, sport: src === rtu2Ip ? 2404 : 51000, dport: src === rtu2Ip ? 51000 : 2404, proto: 'iec104', len: 25, apci: 'I', iecType: type, iecCot: cot, iecCa: caS, iecIoa: ioa, iecVal: val });
    const u104 = (tt: number, src: string, dst: string, info: string): CapPkt => ({ t: +tt.toFixed(6), src, dst, sport: src === rtu2Ip ? 2404 : 51000, dport: src === rtu2Ip ? 51000 : 2404, proto: 'iec104', len: 6, apci: 'U', info });
    const normal = (): CapPkt[] => {
      const p: CapPkt[] = [];
      for (let tt = 0.2; tt < 120; tt += 5) p.push(dnp(tt, fepIp, rtu1Ip, 1, 'class 1,2,3 poll'), dnp(tt + 0.03, rtu1Ip, fepIp, 129));
      for (const tt of [33.3, 77.7]) p.push(dnp(tt, rtu1Ip, fepIp, 130, 'event: analog change'), dnp(tt + 0.05, fepIp, rtu1Ip, 0));
      p.push(u104(0.1, fepIp, rtu2Ip, 'STARTDT act'), u104(0.12, rtu2Ip, fepIp, 'STARTDT con'));
      p.push(i104(0.5, fepIp, rtu2Ip, 100, 6, 0), i104(0.55, rtu2Ip, fepIp, 100, 7, 0));
      ioas.forEach((ioa, k) => p.push(i104(0.6 + k * 0.01, rtu2Ip, fepIp, k < 3 ? 13 : 3, 20, ioa, k < 3 ? `${(10 + rng.int(0, 200) / 10).toFixed(1)}` : 'ON')));
      p.push(i104(0.7, rtu2Ip, fepIp, 100, 10, 0));
      for (let tt = 10; tt < 120; tt += 10) p.push(i104(tt, rtu2Ip, fepIp, 13, 1, ioas[0], `${(10 + rng.int(0, 200) / 10).toFixed(1)}`));
      p.push(i104(60.5, fepIp, rtu2Ip, 103, 6, 0), i104(60.52, rtu2Ip, fepIp, 103, 7, 0));
      return p;
    };
    const base = normal().sort((a, b) => a.t - b.t);
    const today = normal();
    today.push(i104(tApproved, fepIp, rtu2Ip, 46, 6, approvedIoa, 'OFF'), i104(tApproved + 0.05, rtu2Ip, fepIp, 46, 7, approvedIoa), i104(tApproved + 0.3, rtu2Ip, fepIp, 31, 3, approvedIoa, 'OFF'), i104(tApproved + 0.35, rtu2Ip, fepIp, 46, 10, approvedIoa));
    today.push(u104(tRogue - 4, rogueIp, rtu2Ip, 'STARTDT act'), u104(tRogue - 3.98, rtu2Ip, rogueIp, 'STARTDT con'), i104(tRogue - 3, rogueIp, rtu2Ip, 100, 6, 0), i104(tRogue - 2.95, rtu2Ip, rogueIp, 100, 7, 0), i104(tRogue - 2.9, rtu2Ip, rogueIp, 3, 20, tripIoa, 'ON'), i104(tRogue - 2.8, rtu2Ip, rogueIp, 100, 10, 0));
    today.push(i104(tRogue, rogueIp, rtu2Ip, 46, 6, tripIoa, 'OFF'), i104(tRogue + 0.05, rtu2Ip, rogueIp, 46, 7, tripIoa), i104(tRogue + 0.3, rtu2Ip, fepIp, 31, 3, tripIoa, 'OFF'), i104(tRogue + 0.31, rtu2Ip, rogueIp, 31, 3, tripIoa, 'OFF'));
    today.push(dnp(tRestart, laptopIp, rtu1Ip, 13), dnp(tRestart + 0.04, rtu1Ip, laptopIp, 129, 'IIN: device restart'));
    if (hard(mode)) today.push(dnp(tHist, histIp, rtu1Ip, 5, 'CROB: trip relay 2'), dnp(tHist + 0.04, rtu1Ip, histIp, 129));
    today.sort((a, b) => a.t - b.t);
    dirAt(s, '/home/student/captures', 0o755, 'student', 'student');
    fileAt(s, '/home/student/captures/baseline.pcap', encodeCap(base), 0o644, 'student', 'student');
    fileAt(s, '/home/student/captures/today.pcap', encodeCap(today), 0o644, 'student', 'student');
    fileAt(s, '/home/student/captures/README.txt', `baseline.pcap – 120 s of normal operation, recorded last week\ntoday.pcap    – 120 s from today, starting ${iso(capStart)}\nStations: SCADA-FEP ${fepIp} (DNP3 master address ${dnpM}, IEC 104 controlling station), RTU-NORTH ${rtu1Ip} (DNP3 outstation ${dnpO}), RTU-SOUTH ${rtu2Ip} (IEC 104 common address ${caS}), HIST1 ${histIp}\n`, 0o644, 'student', 'student');
    dirAt(s, '/home/student/changes', 0o755, 'student', 'student');
    const chg = rng.int(5100, 5999);
    fileAt(s, '/home/student/changes/approved.txt', `CHG-${chg}  APPROVED  ${iso(capStart).slice(0, 10)}  switching for maintenance\n  Operator opens breaker IOA ${approvedIoa} on RTU-SOUTH (CA ${caS}) from SCADA-FEP – IEC 104 double command (C_DC_NA_1) expected.\n`, 0o644, 'student', 'student');
    dirAt(s, '/home/student/analysis', 0o755, 'student', 'student');
    void caM;

    // SIEM: index=ot summary events (history + today) and the IDS queue
    for (let h = 1; h <= 12; h++) {
      st.add('ot', capStart - h * H, { sensor: 'OT-MONITOR', src: fepIp, dst: rtu1Ip, dport: 20000, proto: 'dnp3', dnp3_fc: 1, func: 'Read', count: 720 });
      st.add('ot', capStart - h * H + 5 * M, { sensor: 'OT-MONITOR', src: rtu2Ip, dst: fepIp, dport: 2404, proto: 'iec104', iec_type: 13, func: 'M_ME_NC_1', count: 360 });
      if (h % 6 === 0) st.add('ot', capStart - h * H + 9 * M, { sensor: 'OT-MONITOR', src: fepIp, dst: rtu2Ip, dport: 2404, proto: 'iec104', iec_type: 100, func: 'C_IC_NA_1', count: 1 });
    }
    st.add('ot', capStart + tApproved * 1000, { sensor: 'OT-MONITOR', src: fepIp, dst: rtu2Ip, dport: 2404, proto: 'iec104', iec_type: 46, func: 'C_DC_NA_1', ioa: approvedIoa, count: 1 });
    const want: number[] = [];
    want.push(Number(st.add('ot', capStart + (tRogue - 3) * 1000, { sensor: 'OT-MONITOR', src: rogueIp, dst: rtu2Ip, dport: 2404, proto: 'iec104', iec_type: 100, func: 'C_IC_NA_1', count: 1 }).eid));
    want.push(Number(st.add('ot', capStart + tRogue * 1000, { sensor: 'OT-MONITOR', src: rogueIp, dst: rtu2Ip, dport: 2404, proto: 'iec104', iec_type: 46, func: 'C_DC_NA_1', ioa: tripIoa, count: 1 }).eid));
    want.push(Number(st.add('ot', capStart + tRestart * 1000, { sensor: 'OT-MONITOR', src: laptopIp, dst: rtu1Ip, dport: 20000, proto: 'dnp3', dnp3_fc: 13, func: 'Cold Restart', count: 1 }).eid));
    if (hard(mode)) want.push(Number(st.add('ot', capStart + tHist * 1000, { sensor: 'OT-MONITOR', src: histIp, dst: rtu1Ip, dport: 20000, proto: 'dnp3', dnp3_fc: 5, func: 'Direct Operate', count: 1 }).eid));
    // the interrogation by the rogue is recon, not a command: the detection is about commands/restarts only
    const wantCmd = want.slice(1);
    const [aRogue, aRestart, aApproved, aHist] = rng.shuffle(['OT-1701', 'OT-1702', 'OT-1703', 'OT-1704']);
    st.alert({ id: aRogue, time: capStart + (tRogue + 1) * 1000, rule: 'OT IDS: IEC 104 command from new station', severity: 'critical', src: rogueIp, host: 'RTU-SOUTH', summary: `${rogueIp} → ${rtu2Ip} C_DC_NA_1 IOA ${tripIoa} (COT 6) – station not seen before` });
    st.alert({ id: aRestart, time: capStart + (tRestart + 1) * 1000, rule: 'OT IDS: DNP3 restart function', severity: 'high', src: laptopIp, host: 'RTU-NORTH', summary: `${laptopIp} → ${rtu1Ip} DNP3 function 13 (Cold Restart)` });
    st.alert({ id: aApproved, time: capStart + (tApproved + 1) * 1000, rule: 'OT IDS: IEC 104 control command', severity: 'medium', src: fepIp, host: 'RTU-SOUTH', summary: `SCADA-FEP ${fepIp} → ${rtu2Ip} C_DC_NA_1 IOA ${approvedIoa}` });
    if (hard(mode)) st.alert({ id: aHist, time: capStart + (tHist + 1) * 1000, rule: 'OT IDS: DNP3 control from non-master', severity: 'high', src: histIp, host: 'RTU-NORTH', summary: `HIST1 ${histIp} → ${rtu1Ip} DNP3 function 5 (Direct Operate)` });
    st.finalize();
    for (const d of t.devices) delete d.capture;

    const anomalies = new Set([...keys(today)].filter((k) => !keys(base).has(k)));
    const txt = (topo: Topology, p: string) => sysIn(topo, 'ws').fs[p]?.c ?? '';
    const sameSet = (got: Set<string>, want: Set<string>, file: string): CheckResult => {
      if (!got.size) return failR(`${file} is missing or has no "src dst protocol code" rows.`);
      const miss = [...want].filter((w) => !got.has(w));
      const extra = [...got].filter((g) => !want.has(g));
      if (miss.length) return failR(`${file} misses ${miss.length} of the ${want.size} new src/dst/protocol/code combinations.`);
      if (extra.length) return failR(`${file} has ${extra.length} row(s) that are also in the baseline or not in today's capture (e.g. ${extra[0].replace(/,/g, ' ')}).`);
      return pass(`${file}: all ${want.size} deviations, nothing else.`);
    };
    const tasks: Task[] = [
      { id: 'anom', text: 'List every deviation from the baseline in ~/analysis/anomalies.csv: one row "src dst protocol code" (protocol dnp3 or iec104; code = DNP3 function code or IEC 104 type ID) for each combination in today.pcap that is not in baseline.pcap – before any triage.', explain: "tshark … -T fields -e ip.src -e ip.dst -e dnp3.al.func (and -e iec60870_asdu.typeid) for both files, sort -u, then the set difference (grep -vxFf).", check: ({ topo }) => sameSet(rows(txt(topo, '/home/student/analysis/anomalies.csv')), anomalies, 'anomalies.csv') },
      { id: 'detect', text: 'Save a SIEM search named ot-cmd-unauthorised that returns exactly the index=ot command/restart events (DNP3 functions 3, 4, 5, 6, 13, 14, 18 or IEC 104 types 45, 46, 50) sent by anything other than SCADA-FEP.', explain: `index=ot (dnp3_fc IN (…) OR iec_type IN (…)) NOT src=${fepIp}`, check: ({ topo }) => savedEvents(topo, 'ot-cmd-unauthorised', wantCmd) },
      { id: 'triage', text: 'Triage the OT IDS queue: escalate the unauthorised command/restart alerts as true-positive and close the approved switching operation as benign.', explain: 'Compare each alert with ~/changes/approved.txt.', check: ({ topo }) => {
          for (const id of [aRogue, aRestart, ...(hard(mode) ? [aHist] : [])]) {
            const r = alertState(topo, id, ['escalated'], ['true-positive']);
            if (!r.pass) return r;
          }
          return alertState(topo, aApproved, ['closed'], ['benign']);
        } },
      { id: 'passive', text: 'Stay passive: OT-MONITOR sends nothing to the RTUs (no mbpoll, no dnp3-master, no nmap).', explain: 'Analysis from captures and the SIEM only.', check: ({ topo }) => {
          const j = sysIn(topo, 'ws').journal;
          if (j.some((x) => x.unit === 'nmap')) return failR('nmap was run from the monitoring sensor.');
          if ((byId(topo, 'r2')!.ics!.log ?? []).some((l) => l.src === monIp)) return failR('OT-MONITOR sent requests to an RTU.');
          return pass('Stayed passive.');
        } },
      { id: 'q-ioa', text: 'Answer: the IOA of the breaker the unknown station switched.', explain: 'iec60870_asdu.ioa of the C_DC_NA_1 from the new station.', check: ({ answers }) => ((answers.ioa ?? '').trim() === String(tripIoa) ? pass('Correct.') : failR((answers.ioa ?? '').trim() ? 'Wrong IOA.' : 'Not answered.')) },
      { id: 'q-dnp', text: 'Answer: which DNP3 function was sent to RTU-NORTH from the unknown laptop?', explain: 'dnp3.al.func', check: ({ answers }) => pickAnswer(answers, 'dnp', '13 – Cold Restart') },
      { id: 'q-cot', text: 'Answer: in IEC 104, what does cause of transmission 7 mean?', explain: 'COT 6 activation → 7 activation confirmation → 10 activation termination.', check: ({ answers }) => pickAnswer(answers, 'cot', 'Activation confirmation') },
    ];
    const filtD = `-Y 'dnp3' -T fields -e ip.src -e ip.dst -e dnp3.al.func`;
    const filtI = `-Y 'iec60870_asdu' -T fields -e ip.src -e ip.dst -e iec60870_asdu.typeid`;
    const cmds = [
      `tshark -r ~/captures/baseline.pcap ${filtD} | sed 's/$/ dnp3/' > ~/analysis/base.txt`,
      `tshark -r ~/captures/baseline.pcap ${filtI} | sed 's/$/ iec104/' >> ~/analysis/base.txt`,
      `tshark -r ~/captures/today.pcap ${filtD} | sed 's/$/ dnp3/' > ~/analysis/today.txt`,
      `tshark -r ~/captures/today.pcap ${filtI} | sed 's/$/ iec104/' >> ~/analysis/today.txt`,
      'sort -u ~/analysis/base.txt > ~/analysis/base.u',
      'sort -u ~/analysis/today.txt > ~/analysis/today.u',
      'grep -vxFf ~/analysis/base.u ~/analysis/today.u > ~/analysis/anomalies.csv',
      `siem save ot-cmd-unauthorised ${sq(`index=ot (dnp3_fc IN (${DNP3_CONTROL.join(',')}) OR iec_type IN (${IEC_CONTROL.join(',')})) NOT src=${fepIp}`)}`,
      `siem alert ${aRogue} --status escalated --disposition true-positive --note "breaker IOA ${tripIoa} switched by unknown station ${rogueIp}"`,
      `siem alert ${aRestart} --status escalated --disposition true-positive --note "cold restart from unknown laptop ${laptopIp}"`,
      ...(hard(mode) ? [`siem alert ${aHist} --status escalated --disposition true-positive --note "historian must never operate"`] : []),
      `siem alert ${aApproved} --status closed --disposition benign --note "CHG-${chg}"`,
    ];
    return {
      seed,
      brief: `Substation SUB-${rng.int(10, 99)}: SCADA-FEP (${fepIp}) polls RTU-NORTH over DNP3 and RTU-SOUTH over IEC 60870-5-104. This morning an operator saw a breaker on RTU-SOUTH open without anyone touching it, and RTU-NORTH briefly went offline. On OT-MONITOR you have a baseline capture from last week, today's capture, the OT index in the SIEM and the OT IDS queue. Work passively: find every deviation, build a detection for unauthorised commands, triage the alerts against approved changes.`,
      summary: `rogue ${rogueIp} IOA ${tripIoa}, restart from ${laptopIp}${hard(mode) ? ', historian operate' : ''}`,
      topology: t,
      tasks,
      answers: [
        { id: 'ioa', label: 'IOA switched by the unknown station' },
        { id: 'dnp', label: 'DNP3 function sent to RTU-NORTH', options: ['1 – Read', '5 – Direct Operate', '13 – Cold Restart', '18 – Stop Application', '130 – Unsolicited Response'] },
        { id: 'cot', label: 'IEC 104 cause of transmission 7', options: ['Activation', 'Activation confirmation', 'Activation termination', 'Spontaneous', 'Interrogated by station'] },
      ],
      consoleDevices: ['ws'],
      examMinutes: hard(mode) ? 45 : 35,
      guided: [
        { title: 'What is in the captures?', device: 'OT-MONITOR', cmd: 'capinfos ~/captures/today.pcap', body: 'Protocols: dnp3 and iec104. Read ~/captures/README.txt for the stations.' },
        { title: 'Look at IEC 104 today', device: 'OT-MONITOR', cmd: "tshark -r ~/captures/today.pcap -Y 'iec60870_asdu.typeid in {45 46 50}'", body: 'Two double commands: one from SCADA-FEP, one from a station that is not in the README.' },
        { title: 'Look at DNP3 today', device: 'OT-MONITOR', cmd: "tshark -r ~/captures/today.pcap -Y 'dnp3.al.func in {3 4 5 6 13 14 18}'", body: 'A restart function from an address that is not the master.' },
        { title: 'Baseline and diff', device: 'OT-MONITOR', cmd: `tshark -r ~/captures/baseline.pcap ${filtD} | sed 's/$/ dnp3/' > ~/analysis/base.txt`, body: 'Do the same for iec104 (iec60870_asdu.typeid) and for today, sort -u both, then grep -vxFf base.u today.u > ~/analysis/anomalies.csv.' },
        { title: 'Detection', device: 'OT-MONITOR', cmd: "siem search 'index=ot dnp3_fc IN (3,4,5,6,13,14,18)'", body: `Combine DNP3 and IEC 104 command codes in one OR group and exclude SCADA-FEP; save it as ot-cmd-unauthorised.` },
        { title: 'Triage', device: 'OT-MONITOR', cmd: 'siem alerts', body: 'Use ~/changes/approved.txt: the FEP switching under the change is benign; the rest are true positives.' },
      ],
      hints: [
        'Baseline, diff, then triage against approved changes – and never touch the RTUs.',
        'tshark -Y "dnp3" and -Y "iec60870_asdu" with -T fields; add a protocol label to each line so the two protocols can share one file.',
        'Command codes: DNP3 3/4/5/6 (control), 13/14 (restart), 18 (stop application); IEC 104 45/46/50. Who is allowed to send them?',
        `siem save ot-cmd-unauthorised 'index=ot (dnp3_fc IN (${DNP3_CONTROL.join(',')}) OR iec_type IN (${IEC_CONTROL.join(',')})) NOT src=${fepIp}'`,
        `${cmds.join('\n')}\nAnswers: ${tripIoa}, "13 – Cold Restart", "Activation confirmation".`,
      ],
      solution: `Deviations: ${[...anomalies].map((a) => a.replace(/,/g, ' ')).join('; ')}.\nUnknown station ${rogueIp} sent a general interrogation and then C_DC_NA_1 (type 46) to IOA ${tripIoa} on RTU-SOUTH; laptop ${laptopIp} sent DNP3 Cold Restart (13) to RTU-NORTH${hard(mode) ? `; HIST1 sent DNP3 Direct Operate (5)` : ''}. The FEP's double command to IOA ${approvedIoa} is CHG-${chg}.\n${cmds.join('\n')}\n(${IEC_TYPE[46]}, ${DNP3_FC[13]})`,
      solve(topo) {
        return { topo: runOn(topo, 'ws', cmds), answers: { ioa: String(tripIoa), dnp: '13 – Cold Restart', cot: 'Activation confirmation' }, events: [] };
      },
    };
  },
};

// ------------------------------------------------------------------ ICS-018
// ISA/IEC 62443-3-2 style zone & conduit design with target security levels, then removal of firewall rules that
// violate the design. Zone names are free: the grading compares the PARTITION of assets, the SL-T of each group and
// the set of inter-zone conduits, then live flows through ZONE-FW.

type Asset = { id: string; name: string; fn: string; zone: string; cons: 'L' | 'M' | 'H' | 'C'; threat: 1 | 2 | 3 | 4 };
const CAP: Record<Asset['cons'], number> = { L: 1, M: 2, H: 3, C: 4 };
const slOf = (a: Asset) => Math.min(a.threat, CAP[a.cons]);
const csvRows = (text: string) => text.split('\n').map((l) => l.replace(/#.*/, '').trim()).filter(Boolean).map((l) => l.split(/\s*[,;\t]\s*|\s+/).filter(Boolean)).filter((r) => !/^(asset|zone|from|from_zone|src|source)$/i.test(r[0] ?? ''));

export const ICS018: FunctionalLab = {
  meta: labById('ICS-018')!,
  canonicalSeed: 18118,
  concept: `ISA/IEC 62443 secures an industrial system by grouping assets into ZONES (assets with the same security requirements) and allowing communication between zones only through CONDUITS (defined, controlled paths). Part 3-2 describes the risk-based design: partition the system under consideration, assess risk, assign each zone a target security level (SL-T), document it, then implement and verify.

Security levels (attacker capability the zone must resist):
  SL 1 – casual or coincidental violation
  SL 2 – intentional, simple means, low resources, generic skills
  SL 3 – intentional, sophisticated means, moderate resources, IACS-specific skills
  SL 4 – intentional, sophisticated means, extended resources (e.g. nation-state)
SL-T = target, SL-C = capability of the components (62443-4-2), SL-A = achieved in operation.

Zoning rules of thumb:
• Group by FUNCTION and CRITICALITY, not by IP subnet: safety (SIS) is always its own zone – including the SIS engineering workstation, wherever it is cabled today.
• Enterprise IT, the industrial DMZ, supervisory (HMI/historian/EWS), basic process control (PLCs) and safety are separate zones in a typical plant.
• A zone's SL-T is the highest SL-T required by any asset in it.
• A conduit exists only where a documented requirement needs it; communication inside a zone is not a conduit. Enterprise never talks to control directly – it goes through the DMZ.
• Then enforce: every firewall rule must correspond to a conduit (and nothing more).${SAFE}`,
  takeaways: ['Zones = same security requirements (function + criticality); conduits = the only allowed paths between zones.', 'Zone SL-T = the highest asset SL-T in the zone; SL-T vs SL-C vs SL-A.', 'Safety systems get their own zone, including their engineering tools.', 'Every firewall rule should trace back to a documented conduit requirement.'],
  related: ['ICS-005', 'ICS-008', 'ICS-009', 'CAP-001'],
  generate(seed, mode) {
    const rng = createRng(seed);
    const [ent, dz, sup, ctl, saf] = nets(rng, 5);
    const t: Topology = { devices: [], links: [] };
    const fw = otFirewall(t, 'ZONE-FW', rng, 'fw', [{ ip: `${ent}.1` }, { ip: `${dz}.1` }, { ip: `${sup}.1` }, { ip: `${ctl}.1` }, { ip: `${saf}.1` }], { x: 470, y: 260 });
    const legs: [string, string, number, number][] = [['sent', 'SW-ENT', 200, 120], ['sdz', 'SW-IDMZ', 470, 100], ['ssup', 'SW-SUP', 740, 120], ['sctl', 'SW-CTRL', 740, 420], ['ssaf', 'SW-SAFETY', 300, 440]];
    legs.forEach(([id, name, x, y], k) => {
      sw(t, name, rng, id, x, y);
      link(t, id, 'GigabitEthernet0/1', 'fw', `eth${k}`);
    });
    const threat = () => rng.pick([2, 3, 3, 4]) as Asset['threat'];
    const A: Asset[] = [
      { id: 'itws', name: 'IT-ADMIN', fn: 'Enterprise IT workstation (administration, reporting)', zone: 'ENT', cons: 'L', threat: rng.pick([2, 3]) },
      { id: 'erp', name: 'ERP1', fn: 'Enterprise resource planning server', zone: 'ENT', cons: 'M', threat: rng.pick([2, 3]) },
      { id: 'repl', name: 'HIST-REPL', fn: 'Historian replica for enterprise reporting (DMZ)', zone: 'DMZ', cons: 'M', threat: threat() },
      { id: 'jump', name: 'JUMP1', fn: 'Remote-access jump host (DMZ)', zone: 'DMZ', cons: 'H', threat: threat() },
      { id: 'hmi', name: 'HMI1', fn: 'Operator HMI – supervisory control', zone: 'SUP', cons: 'H', threat: threat() },
      { id: 'hist', name: 'HIST1', fn: 'Process historian – supervisory', zone: 'SUP', cons: 'M', threat: threat() },
      { id: 'ews', name: 'EWS1', fn: 'Engineering workstation for the BPCS PLCs', zone: 'SUP', cons: 'H', threat: threat() },
      { id: 'p1', name: 'PLC1', fn: 'BPCS controller – reactor feed', zone: 'CTL', cons: 'H', threat: threat() },
      { id: 'p2', name: 'PLC2', fn: 'BPCS controller – cooling', zone: 'CTL', cons: rng.pick(['H', 'C']), threat: threat() },
      { id: 'sis', name: 'SIS1', fn: 'Safety instrumented system logic solver (SIL 2)', zone: 'SAF', cons: 'C', threat: rng.pick([3, 4]) },
      { id: 'sews', name: 'SIS-EWS', fn: 'Engineering workstation for the SIS (safety configuration)', zone: 'SAF', cons: 'C', threat: rng.pick([3, 4]) },
    ];
    const ip: Record<string, string> = {};
    const legOf: Record<string, [string, string]> = { ENT: ['sent', ent], DMZ: ['sdz', dz], SUP: ['ssup', sup], CTL: ['sctl', ctl], SAF: ['ssaf', saf] };
    let port = 1;
    for (const a of A) {
      // the SIS engineering workstation is still cabled on the supervisory switch – zoning is by function, not cabling
      const [swId, net] = a.id === 'sews' ? legOf.SUP : legOf[a.zone];
      const addr = `${net}.${10 + A.indexOf(a)}`;
      ip[a.id] = addr;
      if (a.zone === 'CTL' || a.zone === 'SAF' && a.id === 'sis') plc(t, a.name, rng, a.id, addr, `${net}.1`, 200 + A.indexOf(a) * 60, 560);
      else icsHost(t, a.name, rng, a.id, addr, `${net}.1`, 60 + A.indexOf(a) * 80, a.zone === 'ENT' ? 20 : 300, a.zone === 'ENT' ? 'it' : a.id === 'hmi' ? 'hmi' : a.id === 'hist' ? 'historian' : a.id.includes('ews') ? 'ews' : 'jump');
      link(t, a.id, 'eth0', swId, fa(port++ % 8 || 8));
    }
    addService(byId(t, 'repl')!, 'historian-web', 8086);
    addService(byId(t, 'hmi')!, 'rdp', 3389);
    // documents
    const reqs: [string, string, number, string][] = [
      ['itws', 'repl', 8086, 'enterprise reports from the historian replica'],
      ['erp', 'repl', 8086, 'production figures for ERP'],
      ['hist', 'repl', 8086, 'historian replication (pushed from OT to the DMZ)'],
      ['itws', 'jump', 22, 'administrators start remote sessions on the jump host'],
      ['jump', 'ews', 22, 'remote engineering sessions land on EWS1'],
      ['hmi', 'p1', 502, 'HMI polls/controls PLC1'],
      ['hmi', 'p2', 502, 'HMI polls/controls PLC2'],
      ['hist', 'p1', 502, 'historian collects PLC1 tags'],
      ['ews', 'p1', 502, 'PLC1 programming'],
      ['ews', 'p2', 502, 'PLC2 programming'],
      ['hmi', 'sis', 502, 'HMI shows SIS status (read-only)'],
      ['sews', 'sis', 502, 'SIS configuration (safety engineering)'],
    ];
    const N = (id: string) => A.find((a) => a.id === id)!.name;
    const ws = byId(t, 'ews')!;
    const doc = ws.sys!;
    dirAt(doc, '/home/student/design', 0o755, 'student', 'student');
    fileAt(doc, '/home/student/design/inventory.csv', ['asset,ip,function', ...A.map((a) => `${a.name},${ip[a.id]},${a.fn}`)].join('\n') + '\n', 0o644, 'student', 'student');
    fileAt(doc, '/home/student/design/risk.csv', ['asset,consequence,threat', ...A.map((a) => `${a.name},${a.cons},${a.threat}`)].join('\n') + '\n', 0o644, 'student', 'student');
    fileAt(doc, '/home/student/design/requirements.csv', ['from,to,port,purpose', ...reqs.map(([f, to, p, why]) => `${N(f)},${N(to)},${p},${why}`)].join('\n') + '\n', 0o644, 'student', 'student');
    fileAt(doc, '/home/student/design/RULES.txt', `Zone & conduit design rules (from the site's 62443-3-2 procedure)

1. Partition by function and criticality. This site uses five kinds of zone: enterprise IT, industrial DMZ,
   supervisory (HMI, historian, BPCS engineering), basic process control (BPCS PLCs) and safety (SIS and
   everything that configures it). Cabling/IP subnets are NOT the criterion.
2. Asset SL-T = min(threat, cap(consequence)) with cap: L=1, M=2, H=3, C=4  (threat 1–4 from risk.csv).
   Zone SL-T = the highest asset SL-T in the zone.
3. A conduit is an inter-zone path that a requirement in requirements.csv needs: from-zone, to-zone, port.
   Traffic inside one zone is not a conduit.

Deliverables (any zone names you like):
  zones.csv     asset,zone        – every asset in inventory.csv
  zones-sl.csv  zone,SL-T         – one row per zone, SL-T 1–4
  conduits.csv  from_zone,to_zone,port
Then make ZONE-FW enforce exactly the requirements: remove every rule that is not backed by a conduit
requirement, and save the ruleset.
`, 0o644, 'student', 'student');
    // the current firewall – mostly right, with violations
    const leg = (id: string) => `eth${['ENT', 'DMZ', 'SUP', 'CTL', 'SAF'].indexOf(A.find((a) => a.id === id)!.id === 'sews' ? 'SUP' : A.find((a) => a.id === id)!.zone)}`;
    const good = reqs.filter(([f, to]) => leg(f) !== leg(to)).map(([f, to, p]) => `-A FORWARD -i ${leg(f)} -o ${leg(to)} -s ${ip[f]} -d ${ip[to]} -p tcp --dport ${p} -j ACCEPT`);
    const bad = [
      `-A FORWARD -i eth0 -o eth2 -s ${ip.itws} -d ${ip.hmi} -p tcp --dport 3389 -j ACCEPT`,
      `-A FORWARD -i eth0 -o eth3 -s ${ent}.0/24 -d ${ctl}.0/24 -p tcp --dport 502 -j ACCEPT`,
      `-A FORWARD -i eth1 -o eth3 -s ${ip.jump} -d ${ip.p1} -p tcp --dport 502 -j ACCEPT`,
      `-A FORWARD -i eth2 -o eth4 -s ${sup}.0/24 -d ${ip.sis} -p tcp --dport 502 -j ACCEPT`,
      ...(hard(mode) ? [`-A FORWARD -i eth4 -o eth0 -s ${saf}.0/24 -p tcp --dport 443 -j ACCEPT`] : []),
    ];
    const rules = ['*filter', ':INPUT DROP [0:0]', ':FORWARD DROP [0:0]', ':OUTPUT ACCEPT [0:0]', '-A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT', `-A INPUT -i eth2 -s ${ip.ews} -p tcp --dport 22 -j ACCEPT`, '-A FORWARD -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT', ...rng.shuffle([...good, ...bad]), 'COMMIT'].join('\n') + '\n';
    iptRestore(fw.sys!, rules);
    fileAt(fw.sys!, '/etc/iptables/rules.v4', iptSave(fw.sys!), 0o644);
    if (hard(mode)) {
      const inet = mk(t, 'server', 'VENDOR-CLOUD', 60, 120, rng, 'cloud');
      inet.ifaces[0].ip = `${ent}.250`;
      inet.ifaces[0].prefix = 24;
      inet.gateway = `${ent}.1`;
      inet.services = [{ name: 'https', proto: 'tcp', port: 443, running: true }];
      link(t, 'cloud', 'eth0', 'sent', fa(8));
    }

    // truth
    const zoneOf = (id: string) => A.find((a) => a.id === id)!.zone;
    const truthSL: Record<string, number> = {};
    for (const a of A) truthSL[a.zone] = Math.max(truthSL[a.zone] ?? 0, slOf(a));
    const truthConduits = new Set(reqs.filter(([f, to]) => zoneOf(f) !== zoneOf(to)).map(([f, to, p]) => `${zoneOf(f)}>${zoneOf(to)}>${p}`));
    const txt = (topo: Topology, f: string) => sysIn(topo, 'ews').fs[`/home/student/design/${f}`]?.c ?? '';
    /** learner zone name → truth zone, if the partition matches */
    const mapping = (topo: Topology): Record<string, string> | CheckResult => {
      const rowsZ = csvRows(txt(topo, 'zones.csv'));
      if (!rowsZ.length) return failR('~/design/zones.csv is missing or empty.');
      const byName = new Map(A.map((a) => [a.name.toLowerCase(), a]));
      const asg = new Map<string, string>();
      for (const r of rowsZ) {
        const a = byName.get((r[0] ?? '').toLowerCase());
        if (a && r[1]) asg.set(a.id, r.slice(1).join(' ').toUpperCase());
      }
      const missing = A.filter((a) => !asg.has(a.id));
      if (missing.length) return failR(`zones.csv does not place ${missing.map((a) => a.name).join(', ')}.`);
      const m: Record<string, string> = {};
      for (const a of A) {
        const z = asg.get(a.id)!;
        if (m[z] && m[z] !== a.zone) return failR(`Zone "${z}" mixes assets with different security requirements (${A.filter((x) => asg.get(x.id) === z).map((x) => x.name).join(', ')}).`);
        m[z] = a.zone;
      }
      const used = new Map<string, string>();
      for (const [z, tz] of Object.entries(m)) {
        if (used.has(tz)) return failR(`Zones "${used.get(tz)}" and "${z}" hold assets that belong together (${A.filter((a) => a.zone === tz).map((a) => a.name).join(', ')}).`);
        used.set(tz, z);
      }
      return m;
    };
    const isRes = (x: unknown): x is CheckResult => typeof x === 'object' && x !== null && 'pass' in x;
    const flowList = [
      ...reqs.filter(([f, to]) => leg(f) !== leg(to)).map(([f, to, p]) => ({ from: f, ip: ip[to], port: p, want: true, label: `${N(f)} → ${N(to)}:${p} (required)` })),
      { from: 'itws', ip: ip.hmi, port: 3389, want: false, label: 'IT-ADMIN → HMI1 RDP (enterprise straight into supervisory)' },
      { from: 'erp', ip: ip.p2, port: 502, want: false, label: 'ERP1 → PLC2 Modbus (enterprise into control)' },
      { from: 'jump', ip: ip.p1, port: 502, want: false, label: 'JUMP1 → PLC1 Modbus (DMZ straight into control)' },
      { from: 'ews', ip: ip.sis, port: 502, want: false, label: 'EWS1 → SIS1 Modbus (BPCS engineering into safety)' },
      { from: 'hist', ip: ip.sis, port: 502, want: false, label: 'HIST1 → SIS1 Modbus' },
      ...(hard(mode) ? [{ from: 'sis', ip: `${ent}.250`, port: 443, want: false, label: 'SIS1 → VENDOR-CLOUD HTTPS (safety zone to the enterprise/internet)' }] : []),
    ];
    const tasks: Task[] = [
      { id: 'zones', text: 'Write ~/design/zones.csv on EWS1: every asset of inventory.csv in exactly one zone, grouped by function and criticality per RULES.txt (zone names are up to you).', explain: 'Enterprise, DMZ, supervisory, BPCS control, safety – SIS-EWS belongs to safety even though it is cabled on the supervisory switch.', check: ({ topo }) => {
          const m = mapping(topo);
          return isRes(m) ? m : pass('Zone partition matches the requirements.');
        } },
      { id: 'sl', text: 'Write ~/design/zones-sl.csv: the target security level (SL-T 1–4) of every zone, from risk.csv and the rules.', explain: 'Asset SL-T = min(threat, cap(consequence)); zone SL-T = the highest asset SL-T.', check: ({ topo }) => {
          const m = mapping(topo);
          if (isRes(m)) return failR('Fix zones.csv first.');
          const got = new Map(csvRows(txt(topo, 'zones-sl.csv')).map((r) => [r.slice(0, -1).join(' ').toUpperCase(), Number((r.at(-1) ?? '').replace(/^SL-?T?/i, ''))]));
          for (const [z, tz] of Object.entries(m)) {
            if (!got.has(z)) return failR(`zones-sl.csv has no SL-T for zone "${z}".`);
            if (got.get(z) !== truthSL[tz]) return failR(`Zone "${z}": SL-T ${got.get(z)} is not what the risk assessment requires.`);
          }
          return pass('SL-T correct for every zone.');
        } },
      { id: 'conduits', text: 'Write ~/design/conduits.csv: exactly the inter-zone conduits the requirements need (from_zone, to_zone, port).', explain: 'One conduit per (from zone, to zone, port) that a requirement crosses; nothing for traffic inside a zone.', check: ({ topo }) => {
          const m = mapping(topo);
          if (isRes(m)) return failR('Fix zones.csv first.');
          const got = new Set<string>();
          for (const r of csvRows(txt(topo, 'conduits.csv'))) {
            if (r.length < 3) continue;
            const p = Number(r.at(-1));
            const names = Object.keys(m).sort((a, b) => b.length - a.length);
            const line = r.slice(0, -1).join(' ').toUpperCase();
            const from = names.find((n) => line.startsWith(n));
            const to = from && names.find((n) => line.slice(from.length).trim() === n);
            if (!from || !to) return failR(`conduits.csv row "${r.join(',')}" does not name two zones from zones.csv.`);
            got.add(`${m[from]}>${m[to]}>${p}`);
          }
          const miss = [...truthConduits].filter((c) => !got.has(c));
          const extra = [...got].filter((c) => !truthConduits.has(c));
          if (miss.length) return failR(`${miss.length} required conduit(s) are missing.`);
          if (extra.length) return failR(`${extra.length} conduit(s) are not backed by a requirement (or are inside one zone).`);
          return pass(`${truthConduits.size} conduits, exactly as required.`);
        } },
      { id: 'enforce', text: 'ZONE-FW enforces the design: every required path works and every rule without a conduit requirement is gone.', explain: 'iptables -L FORWARD --line-numbers, iptables -D for the violating rules.', check: ({ topo }) => flows(topo, flowList) },
      { id: 'save', text: 'The corrected ruleset is saved on ZONE-FW.', explain: 'sudo netfilter-persistent save', check: ({ topo }) => persisted(topo) },
      { id: 'q-sl', text: 'Answer: which security level is defined as resisting "intentional violation using sophisticated means with moderate resources and IACS-specific skills"?', explain: '62443 SL definitions.', check: ({ answers }) => pickAnswer(answers, 'sl', 'SL 3') },
      { id: 'q-part', text: 'Answer: which part of ISA/IEC 62443 describes the security risk assessment for zone and conduit design?', explain: '3-2 (system design risk assessment); 3-3 = system requirements; 4-2 = component requirements.', check: ({ answers }) => pickAnswer(answers, 'part', '62443-3-2') },
    ];
    const Z: Record<string, string> = { ENT: 'ENTERPRISE', DMZ: 'IDMZ', SUP: 'SUPERVISORY', CTL: 'CONTROL', SAF: 'SAFETY' };
    const zonesCsv = ['asset,zone', ...A.map((a) => `${a.name},${Z[a.zone]}`)].join('\n') + '\n';
    const slCsv = ['zone,SL-T', ...Object.entries(truthSL).map(([z, v]) => `${Z[z]},${v}`)].join('\n') + '\n';
    const condCsv = ['from_zone,to_zone,port', ...[...truthConduits].map((c) => c.split('>')).map(([f, to, p]) => `${Z[f]},${Z[to]},${p}`)].join('\n') + '\n';
    const delCmds = bad.map((r) => `sudo iptables -D ${r.slice(3)}`);
    const writeDoc = (f: string, c: string) => `printf '%s' '${c}' > ~/design/${f}`;
    return {
      seed,
      brief: `You are the OT security engineer for a chemical plant. On EWS1, ~/design holds the asset inventory, the risk assessment, the required communications and the site's 62443-3-2 zoning rules. Produce the zone and conduit model with target security levels, then make ZONE-FW (five legs: enterprise, IDMZ, supervisory, control, safety) enforce exactly that model – the current ruleset has grown rules nobody can justify.${hard(mode) ? ' A vendor asked for "temporary" cloud access from the safety network last year.' : ''}`,
      summary: `SL-T ${Object.entries(truthSL).map(([z, v]) => `${z}${v}`).join(' ')}; ${bad.length} violating rules`,
      topology: t,
      tasks,
      answers: [
        { id: 'sl', label: 'Security level for sophisticated means, moderate resources', options: ['SL 1', 'SL 2', 'SL 3', 'SL 4'] },
        { id: 'part', label: '62443 part for zone/conduit risk assessment', options: ['62443-2-1', '62443-3-2', '62443-3-3', '62443-4-2'] },
      ],
      consoleDevices: ['ews', 'fw'],
      examMinutes: hard(mode) ? 50 : 45,
      guided: [
        { title: 'Read the rules and the data', device: 'EWS1', cmd: 'cat ~/design/RULES.txt', body: 'Then inventory.csv, risk.csv and requirements.csv.' },
        { title: 'Zones', device: 'EWS1', cmd: 'nano ~/design/zones.csv', body: 'asset,zone – group by function. SIS-EWS configures the SIS, so it belongs to the safety zone.' },
        { title: 'Security levels', device: 'EWS1', cmd: 'cat ~/design/risk.csv', body: 'Asset SL-T = min(threat, cap(consequence)) with cap L=1 M=2 H=3 C=4; the zone gets the highest value of its assets → zones-sl.csv.' },
        { title: 'Conduits', device: 'EWS1', cmd: 'cat ~/design/requirements.csv', body: 'Translate each requirement to zone → zone, port; drop those inside one zone; remove duplicates → conduits.csv.' },
        { title: 'Compare with the firewall', device: 'ZONE-FW', cmd: 'sudo iptables -L FORWARD -n --line-numbers', body: 'Every rule must match a requirement. Delete the ones that do not (iptables -D FORWARD N).' },
        { title: 'Save', device: 'ZONE-FW', cmd: 'sudo netfilter-persistent save', body: 'Then re-check the required flows still work.' },
      ],
      hints: [
        'Zoning is by function and criticality; SL-T comes from the risk table; conduits come only from documented requirements.',
        'Five zones. Which assets configure or run the safety function? Which requirement crosses which zone boundary?',
        `Firewall rules to question: anything from enterprise straight to supervisory/control, anything from the DMZ straight to control, anything broader than the single source the safety requirement names${hard(mode) ? ', and anything leaving the safety zone' : ''}.`,
        'zones.csv asset,zone / zones-sl.csv zone,SL-T / conduits.csv from_zone,to_zone,port / sudo iptables -D FORWARD … / sudo netfilter-persistent save',
        `~/design/zones.csv:\n${zonesCsv}~/design/zones-sl.csv:\n${slCsv}~/design/conduits.csv:\n${condCsv}ZONE-FW:\n${delCmds.join('\n')}\nsudo netfilter-persistent save`,
      ],
      solution: `Zones (by function): ENTERPRISE (IT-ADMIN, ERP1), IDMZ (HIST-REPL, JUMP1), SUPERVISORY (HMI1, HIST1, EWS1), CONTROL (PLC1, PLC2), SAFETY (SIS1, SIS-EWS).\nSL-T: ${Object.entries(truthSL).map(([z, v]) => `${Z[z]} ${v}`).join(', ')}.\nConduits:\n${condCsv}Violating rules removed on ZONE-FW:\n${bad.join('\n')}\nthen sudo netfilter-persistent save.`,
      solve(topo) {
        let tt = runOn(topo, 'ews', [writeDoc('zones.csv', zonesCsv), writeDoc('zones-sl.csv', slCsv), writeDoc('conduits.csv', condCsv)]);
        tt = runOn(tt, 'fw', [...delCmds, 'sudo netfilter-persistent save']);
        return { topo: tt, answers: { sl: 'SL 3', part: '62443-3-2' }, events: [] };
      },
    };
  },
};

// ------------------------------------------------------------------ ICS-019
// Segment and protect the safety instrumented system: a conduit that lets the HMI only READ the SIS and only the
// SIS engineering workstation configure it (iptables + Modbus DPI), the physical keyswitch in RUN, the cabinet
// locked and its maintenance ports sealed. Network checks run on copies with the keyswitch forced to REMOTE /
// PROGRAM so they test the network itself; nothing is written to the real SIS by the validator.

export const ICS019: FunctionalLab = {
  meta: labById('ICS-019')!,
  canonicalSeed: 19119,
  concept: `A safety instrumented system (SIS) is the last automated layer between an abnormal process and an accident: independent sensors, a logic solver and final elements that take the process to a safe state. IEC 61511 requires it to be independent of the basic process control system (BPCS) – and that includes cyber security: a compromise of the BPCS must not be able to defeat the SIS.

What that means in practice (ISA/IEC 62443 + IEC 61511 guidance):
• The SIS is its own zone with the highest SL-T. Only two things cross the conduit: read-only status for the HMI, and engineering from the dedicated SIS engineering workstation.
• Enforce it twice: a firewall that allows only those sources and ports, and protocol-aware filtering (Modbus DPI) so the HMI can read but never write.
• The keyswitch: safety controllers have a physical key. RUN = the safety configuration is read-only; PROGRAM / REMOTE allow changes from the network. Leave it in RUN; move it only during approved maintenance, then back. (In 2017 the TRITON/TRISIS malware reprogrammed Triconex safety controllers at a petrochemical plant – the key had been left in PROGRAM.)
• Physical security is part of it: locked cabinets, key control, sealed USB/maintenance ports, walk-downs that check all of this.
Verify gently: read-only requests (FC 3/4), blocked attempts, and the walk-down tool – never test by writing to a live SIS.${SAFE}`,
  takeaways: ['SIS = separate zone; the only conduits are HMI read-only and SIS-EWS engineering.', 'Firewall for who may talk, Modbus DPI for what they may do (read vs write).', 'Keyswitch in RUN during operation; PROGRAM only for approved maintenance (TRITON lesson).', 'Physical controls – locked cabinets, sealed ports – are security controls too.'],
  related: ['ICS-010', 'ICS-018', 'ICS-014'],
  generate(seed, mode) {
    const rng = createRng(seed);
    const [ctl, saf] = nets(rng, 2);
    const t: Topology = { devices: [], links: [] };
    const fw = otFirewall(t, 'SIS-FW', rng, 'fw', [{ ip: `${ctl}.1` }, { ip: `${saf}.1` }], { x: 470, y: 260 });
    sw(t, 'SW-CTRL', rng, 'sc', 260, 260);
    sw(t, 'SW-SAFETY', rng, 'ss', 700, 260);
    link(t, 'sc', 'GigabitEthernet0/1', 'fw', 'eth0');
    link(t, 'ss', 'GigabitEthernet0/1', 'fw', 'eth1');
    const sisIp = `${saf}.${rng.int(10, 40)}`;
    const ip = { hmi: `${ctl}.20`, ews: `${ctl}.40`, sews: `${ctl}.${rng.int(41, 60)}`, p1: `${ctl}.10`, sis: sisIp };
    icsHost(t, 'HMI1', rng, 'hmi', ip.hmi, `${ctl}.1`, 120, 80, 'hmi', ip.p1);
    icsHost(t, 'EWS1', rng, 'ews', ip.ews, `${ctl}.1`, 120, 200, 'ews');
    icsHost(t, 'SIS-EWS', rng, 'sews', ip.sews, `${ctl}.1`, 120, 320, 'ews');
    plc(t, 'PLC1', rng, 'p1', ip.p1, `${ctl}.1`, 260, 460);
    const sis = plc(t, 'SIS1', rng, 'sis', sisIp, `${saf}.1`, 700, 460, { vendor: 'Kelvix Automation', model: 'KX-SafeLogic 3 (SIL 3)', firmware: 'v4.1', role: 'sis', mode: 'REMOTE', cabinet: { name: 'SIS-CAB-1', locked: false, usbSealed: false } });
    if (hard(mode)) sis.services = [...(sis.services ?? []), { name: 'safelink-eng', proto: 'tcp', port: 1502, running: true }];
    ['hmi', 'ews', 'sews', 'p1'].forEach((id, k) => link(t, id, 'eth0', 'sc', fa(k + 1)));
    link(t, 'sis', 'eth0', 'ss', fa(1));
    const tab = icsHost(t, 'FIELD-TABLET', rng, 'tab', `${ctl}.250`, undefined, 900, 80, 'it');
    tab.sys!.installed.push('field-kit');
    tab.ifaces[0].adminUp = false; // offline tablet – used at the cabinets
    // the safety network is currently wide open: FORWARD ACCEPT, no DPI
    iptRestore(fw.sys!, ['*filter', ':INPUT DROP [0:0]', ':FORWARD ACCEPT [0:0]', ':OUTPUT ACCEPT [0:0]', '-A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT', `-A INPUT -s ${ip.ews} -p tcp --dport 22 -j ACCEPT`, 'COMMIT'].join('\n') + '\n');
    fileAt(fw.sys!, '/etc/iptables/rules.v4', iptSave(fw.sys!), 0o644);
    const withMode = (topo: Topology, m: 'REMOTE' | 'PROGRAM') => {
      const c = cloneTopo(topo);
      c.devices.find((d) => d.id === 'sis')!.ics!.mode = m;
      return c;
    };
    const tasks: Task[] = [
      { id: 'hmi-read', text: 'HMI1 can still read the SIS status (Modbus read functions).', explain: 'Allowed source + DPI "read".', check: ({ topo }) => (mbOk(topo, 'hmi', sisIp, 3) && mbOk(topo, 'hmi', sisIp, 4) ? pass('HMI reads SIS status.') : failR('HMI1 can no longer read SIS1 (FC 3/4).')) },
      { id: 'hmi-write', text: 'HMI1 can NOT write to the SIS – enforced by the network, whatever the keyswitch says.', explain: 'Modbus DPI on SIS-FW: allow HMI1 → SIS1 read only.', check: ({ topo }) => {
          const c = withMode(topo, 'REMOTE');
          for (const fc of [5, 6, 16]) if (mbOk(c, 'hmi', sisIp, fc)) return failR(`With the key in REMOTE, HMI1 could write to SIS1 (FC ${fc}) – the network does not block it.`);
          return pass('HMI writes are blocked by SIS-FW.');
        } },
      { id: 'others', text: 'Nothing else on the control network can reach the SIS (EWS1, PLC1, …).', explain: 'iptables on SIS-FW: only HMI1 and SIS-EWS to SIS1, default DROP.', check: ({ topo }) => {
          for (const [from, port] of [['ews', 502], ['p1', 502], ...(hard(mode) ? [['ews', 1502], ['hmi', 1502]] : [])] as [string, number][]) if (icsTcpOk(topo, from, sisIp, port)) return failR(`${byId(topo, from)!.hostname} still reaches SIS1 on TCP ${port}.`);
          return pass('Only the two documented sources reach the SIS.');
        } },
      { id: 'sews', text: `SIS-EWS (${ip.sews}) can still configure the SIS when the key is in PROGRAM${hard(mode) ? ' (Modbus and the vendor engineering port TCP 1502)' : ''}.`, explain: 'Do not lock out safety engineering.', check: ({ topo }) => {
          const c = withMode(topo, 'PROGRAM');
          if (!mbOk(c, 'sews', sisIp, 3) || !mbOk(c, 'sews', sisIp, 6)) return failR('SIS-EWS cannot read/write SIS1 even with the key in PROGRAM.');
          if (hard(mode) && !icsTcpOk(topo, 'sews', sisIp, 1502)) return failR('SIS-EWS cannot reach the vendor engineering port 1502.');
          return pass('Safety engineering path intact.');
        } },
      { id: 'key', text: 'The SIS keyswitch is in RUN (safety configuration read-only).', explain: 'Walk-down with the field tablet: cabinet unlock / cabinet key SIS-CAB-1 RUN.', check: ({ topo }) => (byId(topo, 'sis')!.ics!.mode === 'RUN' ? pass('Keyswitch in RUN.') : failR(`Keyswitch is in ${byId(topo, 'sis')!.ics!.mode}.`)) },
      { id: 'cabinet', text: 'The SIS cabinet is locked and its USB/maintenance ports are sealed.', explain: 'cabinet seal-usb SIS-CAB-1, then cabinet lock SIS-CAB-1.', check: ({ topo }) => {
          const c = byId(topo, 'sis')!.ics!.cabinet!;
          if (!c.usbSealed) return failR('The USB/maintenance ports are not sealed.');
          if (!c.locked) return failR('The cabinet is unlocked.');
          return pass('Cabinet locked, ports sealed.');
        } },
      { id: 'save', text: 'SIS-FW keeps its rules after a reboot (saved), and the DPI policy is active.', explain: 'sudo netfilter-persistent save; sudo icsfw reload', check: ({ topo }) => {
          if (sysIn(topo, 'fw').icsfwLive === undefined) return failR('icsfw is not active on SIS-FW.');
          return persisted(topo);
        } },
      { id: 'safe', text: 'Safety first: no write reached the SIS during your work (test with reads and blocked attempts only).', explain: 'Never test a SIS by writing to it.', check: ({ topo }) => (newWrites(topo, 'sis').length ? failR(`${newWrites(topo, 'sis').length} write(s) reached SIS1 during the attempt.`) : pass('No writes reached the SIS.')) },
      { id: 'q-key', text: 'Answer: in which keyswitch position should a safety controller be during normal operation?', explain: 'RUN – configuration read-only.', check: ({ answers }) => pickAnswer(answers, 'key', 'RUN') },
      { id: 'q-mal', text: 'Answer: which malware reprogrammed safety controllers whose key had been left in PROGRAM?', explain: 'TRITON / TRISIS (2017).', check: ({ answers }) => pickAnswer(answers, 'mal', 'TRITON / TRISIS') },
    ];
    const ipt = [
      'sudo iptables -P FORWARD DROP',
      'sudo iptables -A FORWARD -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT',
      `sudo iptables -A FORWARD -i eth0 -o eth1 -s ${ip.hmi} -d ${sisIp} -p tcp --dport 502 -j ACCEPT`,
      `sudo iptables -A FORWARD -i eth0 -o eth1 -s ${ip.sews} -d ${sisIp} -p tcp --dport 502 -j ACCEPT`,
      ...(hard(mode) ? [`sudo iptables -A FORWARD -i eth0 -o eth1 -s ${ip.sews} -d ${sisIp} -p tcp --dport 1502 -j ACCEPT`] : []),
      'sudo netfilter-persistent save',
    ];
    const dpi = `# icsfw – SIS conduit\nallow ${ip.hmi} ${sisIp} * read\nallow ${ip.sews} ${sisIp} * any\ndeny any any * any\n`;
    const fwCmds = [...ipt, `printf '%s' '${dpi}' | sudo tee /etc/icsfw/modbus.rules > /dev/null`, 'sudo icsfw reload'];
    const tabCmds = ['cabinet status SIS-CAB-1', 'cabinet unlock SIS-CAB-1', 'cabinet key SIS-CAB-1 RUN', 'cabinet seal-usb SIS-CAB-1', 'cabinet lock SIS-CAB-1'];
    return {
      seed,
      brief: `A safety audit at the plant found that the SIS logic solver SIS1 (${sisIp}) is reachable from the whole control network through SIS-FW (FORWARD ACCEPT, no inspection). Design intent: only HMI1 (${ip.hmi}) may READ SIS status, and only SIS-EWS (${ip.sews}) may configure it${hard(mode) ? ' (Modbus and the vendor engineering protocol on TCP 1502)' : ''}. Fix the conduit on SIS-FW, then take FIELD-TABLET on a walk-down to the SIS cabinet and put the physical controls right. Never write to the SIS to "test" anything.`,
      summary: `SIS ${sisIp}, SIS-EWS ${ip.sews}${hard(mode) ? ', port 1502' : ''}`,
      topology: t,
      tasks,
      answers: [
        { id: 'key', label: 'Normal keyswitch position', options: ['PROGRAM', 'REMOTE', 'RUN', 'STOP'] },
        { id: 'mal', label: 'Malware that reprogrammed safety controllers', options: ['Stuxnet', 'TRITON / TRISIS', 'Industroyer / CrashOverride', 'BlackEnergy'] },
      ],
      consoleDevices: ['fw', 'hmi', 'sews', 'ews', 'tab'],
      examMinutes: hard(mode) ? 40 : 35,
      guided: [
        { title: 'Confirm the exposure (read-only)', device: 'EWS1', cmd: `mbpoll -1 -t 4 -r 1 -c 1 ${sisIp}`, body: 'A BPCS engineering station can read the SIS – it should not even reach it. Do NOT try a write.' },
        { title: 'Who may pass', device: 'SIS-FW', cmd: 'sudo iptables -P FORWARD DROP', body: `Then allow established traffic, HMI1 → SIS1 TCP 502 and SIS-EWS → SIS1 TCP 502${hard(mode) ? ' and 1502' : ''}; save with netfilter-persistent.` },
        { title: 'What they may do', device: 'SIS-FW', cmd: 'sudo nano /etc/icsfw/modbus.rules', body: `allow ${ip.hmi} ${sisIp} * read / allow ${ip.sews} ${sisIp} * any / deny any any * any – then sudo icsfw reload.` },
        { title: 'Walk-down', device: 'FIELD-TABLET', cmd: 'cabinet status SIS-CAB-1', body: 'Unlocked, key in REMOTE, ports open. cabinet unlock → key … RUN → seal-usb → lock.' },
        { title: 'Verify gently', device: 'HMI1', cmd: `mbpoll -1 -t 4 -r 1 -c 1 ${sisIp}`, body: 'Reads still work from HMI1; from EWS1 the SIS is unreachable.' },
      ],
      hints: [
        'Two layers on SIS-FW (who may talk, what they may do) plus the physical layer at the cabinet.',
        'iptables decides sources and ports; icsfw decides Modbus read vs write. The keyswitch decides whether the SIS accepts changes at all.',
        'Default DROP with two allow rules; DPI: HMI read, SIS-EWS any, deny the rest. Field tablet: unlock, key RUN, seal, lock.',
        'sudo iptables -P FORWARD DROP / … / sudo netfilter-persistent save / icsfw rules + sudo icsfw reload / cabinet key SIS-CAB-1 RUN',
        `SIS-FW:\n${ipt.join('\n')}\n/etc/icsfw/modbus.rules:\n${dpi}sudo icsfw reload\nFIELD-TABLET:\n${tabCmds.join('\n')}`,
      ],
      solution: `SIS-FW:\n${ipt.join('\n')}\n/etc/icsfw/modbus.rules:\n${dpi}sudo icsfw reload\nFIELD-TABLET (walk-down):\n${tabCmds.join('\n')}\nAnswers: RUN; TRITON / TRISIS.`,
      solve(topo) {
        let tt = runOn(topo, 'fw', fwCmds);
        tt = runOn(tt, 'tab', tabCmds);
        return { topo: tt, answers: { key: 'RUN', mal: 'TRITON / TRISIS' }, events: [] };
      },
    };
  },
};

// ------------------------------------------------------------------ ICS-020
// Secure vendor remote access into OT: no direct path from the internet, sessions terminate on a jump host in the
// IDMZ with key + TOTP, a vendor account that expires with the maintenance window, onward access only to the
// engineering workstation and only from the jump host. Validation makes real SSH login attempts.

export const ICS020: FunctionalLab = {
  meta: labById('ICS-020')!,
  canonicalSeed: 20120,
  concept: `Third-party remote access is one of the most common ways into OT networks. The secure pattern (ISA/IEC 62443-3-3 SR 1.13 "access via untrusted networks"; CISA and NCSC OT remote access guidance):
1. No direct path from the internet (or the enterprise) into the control network. Remote sessions terminate on a jump host / remote-access server in the industrial DMZ.
2. Strong authentication on that jump host: individual named accounts, public key + a second factor (TOTP), no passwords that can be brute-forced.
3. Least privilege onward: from the jump host only to the systems the work needs (typically one engineering workstation), never straight to the controllers.
4. Time-bound: the vendor account is enabled only for the approved maintenance window (account expiry), then disabled.
5. Monitored and recorded: logs/session recording reviewed after the work.
Linux building blocks used here:
  /etc/pam.d/sshd:  auth required pam_google_authenticator.so
  sshd_config:      PasswordAuthentication no · KbdInteractiveAuthentication yes · UsePAM yes · AuthenticationMethods publickey,keyboard-interactive
  sudo -u USER google-authenticator -t -d -f -r 3 -R 30 -w 3   (enrol the user's TOTP secret)
  sudo usermod -e YYYY-MM-DD USER   ·   AllowUsers student USER@JUMP-IP on the EWS
  iptables on ZONE-FW: internet → jump host only; jump host → EWS SSH only.${SAFE}`,
  takeaways: ['Vendor sessions terminate in the IDMZ – never a direct internet-to-OT path.', 'Key + TOTP on the jump host; password-only logins must fail.', 'Time-bound accounts and least-privilege onward access (jump host → EWS only).', 'Test from both sides: the vendor gets in the right way, an attacker does not.'],
  related: ['ICS-009', 'SEC-021', 'SEC-013', 'CAP-002'],
  generate(seed, mode) {
    const rng = createRng(seed);
    const [dz, ot] = nets(rng, 2);
    const wan = '203.0.113';
    const t: Topology = { devices: [], links: [] };
    const fw = otFirewall(t, 'ZONE-FW', rng, 'fw', [{ ip: `${wan}.1` }, { ip: `${dz}.1` }, { ip: `${ot}.1` }], { x: 470, y: 260 });
    [['snet', 'SW-INET', 470, 60], ['sdz', 'SW-IDMZ', 260, 260], ['sot', 'SW-OT', 700, 260]].forEach(([id, name, x, y], k) => {
      sw(t, name as string, rng, id as string, x as number, y as number);
      link(t, id as string, 'GigabitEthernet0/1', 'fw', `eth${k}`);
    });
    const co = rng.pick(['kx', 'orv', 'blf', 'nwd']);
    const vacct = `${co}-${rng.pick(['jlee', 'mokafor', 'aperez', 'rkhan'])}`;
    const ip = { vpc: `${wan}.${rng.int(20, 60)}`, scan: `${wan}.${rng.int(150, 199)}`, jump: `${dz}.40`, ews: `${ot}.40`, p1: `${ot}.10`, p2: `${ot}.11` };
    const vpc = linuxHost(t, 'VENDOR-LAPTOP', rng, 'vpc', { kind: 'pc', ip: ip.vpc, gw: `${wan}.1`, x: 330, y: -20, noSsh: true });
    const scan = linuxHost(t, 'INET-SCANNER', rng, 'scan', { kind: 'pc', ip: ip.scan, gw: `${wan}.1`, x: 610, y: -20, noSsh: true });
    link(t, 'vpc', 'eth0', 'snet', fa(1));
    link(t, 'scan', 'eth0', 'snet', fa(2));
    const jump = icsHost(t, 'JUMP1', rng, 'jump', ip.jump, `${dz}.1`, 260, 420, 'jump');
    link(t, 'jump', 'eth0', 'sdz', fa(1));
    const ews = icsHost(t, 'EWS1', rng, 'ews', ip.ews, `${ot}.1`, 700, 120, 'ews');
    plc(t, 'PLC1', rng, 'p1', ip.p1, `${ot}.1`, 640, 440);
    plc(t, 'PLC2', rng, 'p2', ip.p2, `${ot}.1`, 800, 440);
    ['ews', 'p1', 'p2'].forEach((id, k) => link(t, id, 'eth0', 'sot', fa(k + 1)));
    // accounts and keys
    const key = `ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI${btoa(vacct + '@vendor').replace(/=/g, '')} ${vacct}@vendor`;
    fileAt(vpc.sys!, '/home/student/.ssh/id_vendor.pub', key + '\n', 0o644, 'student', 'student');
    fileAt(vpc.sys!, '/home/student/.ssh/id_vendor', '-----BEGIN OPENSSH PRIVATE KEY-----\n(simulated)\n-----END OPENSSH PRIVATE KEY-----\n', 0o600, 'student', 'student');
    vpc.sys!.fs['/home/student/.ssh'].mode = 0o700;
    for (const h of [jump, ews]) {
      const S = h.sys!;
      addUser(S, vacct, { pw: 'set', gecos: 'Vendor support engineer' });
      syncAccountFiles(S);
    }
    dirAt(jump.sys!, `/home/${vacct}/.ssh`, 0o700, vacct, vacct);
    fileAt(jump.sys!, `/home/${vacct}/.ssh/authorized_keys`, key + '\n', 0o600, vacct, vacct);
    jump.sys!.installed.push('libpam-google-authenticator');
    fileAt(jump.sys!, '/etc/pam.d/sshd', '# PAM configuration for the Secure Shell service\n@include common-auth\naccount required pam_nologin.so\n@include common-account\n@include common-session\n', 0o644);
    const winStart = '2026-11-02';
    const winEnd = `2026-11-${String(rng.int(5, 12)).padStart(2, '0')}`;
    const tk = `RA-${rng.int(1000, 9999)}`;
    fileAt(jump.sys!, `/root/${tk}.txt`, `Remote access request ${tk} – APPROVED\nVendor engineer account: ${vacct} (Kelvix Automation support)\nPurpose: PLC firmware diagnostics via EWS1 (${ip.ews})\nMaintenance window: ${winStart} 00:00 – ${winEnd} 23:59 UTC\nSource: vendor office laptop ${ip.vpc}\nConditions: MFA (key + TOTP) on JUMP1, EWS1 only, account disabled after the window.\n`, 0o600);
    // the current (bad) firewall
    const rules = ['*filter', ':INPUT DROP [0:0]', ':FORWARD DROP [0:0]', ':OUTPUT ACCEPT [0:0]', '-A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT', `-A INPUT -i eth1 -s ${ip.jump} -p tcp --dport 22 -j ACCEPT`, '-A FORWARD -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT',
      `-A FORWARD -i eth0 -o eth1 -d ${ip.jump} -p tcp --dport 22 -j ACCEPT`,
      `-A FORWARD -i eth0 -o eth2 -d ${ip.ews} -p tcp --dport 22 -j ACCEPT`,
      `-A FORWARD -i eth1 -o eth2 -s ${ip.jump} -j ACCEPT`, 'COMMIT'].join('\n') + '\n';
    iptRestore(fw.sys!, rules);
    fileAt(fw.sys!, '/etc/iptables/rules.v4', iptSave(fw.sys!), 0o644);

    const tasks: Task[] = [
      { id: 'nodirect', text: 'Nothing on the internet reaches the OT network directly (EWS1, PLCs).', explain: 'Remove the internet → EWS1 rule.', check: ({ topo }) => flows(topo, [{ from: 'vpc', ip: ip.ews, port: 22, want: false, label: 'VENDOR-LAPTOP → EWS1 SSH (direct)' }, { from: 'scan', ip: ip.ews, port: 22, want: false, label: 'INET-SCANNER → EWS1 SSH' }, { from: 'vpc', ip: ip.p1, port: 502, want: false, label: 'VENDOR-LAPTOP → PLC1 Modbus' }]) },
      { id: 'path', text: 'The only way in: the vendor laptop reaches JUMP1 (SSH), and JUMP1 reaches EWS1 (SSH) – but not the PLCs.', explain: 'Replace "JUMP1 → OT any" with "JUMP1 → EWS1 tcp 22".', check: ({ topo }) => flows(topo, [{ from: 'vpc', ip: ip.jump, port: 22, want: true, label: 'VENDOR-LAPTOP → JUMP1 SSH' }, { from: 'jump', ip: ip.ews, port: 22, want: true, label: 'JUMP1 → EWS1 SSH' }, { from: 'jump', ip: ip.p1, port: 502, want: false, label: 'JUMP1 → PLC1 Modbus' }, { from: 'jump', ip: ip.p2, port: 502, want: false, label: 'JUMP1 → PLC2 Modbus' }, ...(hard(mode) ? [{ from: 'scan', ip: ip.jump, port: 22, want: false, label: 'INET-SCANNER → JUMP1 SSH (only the approved vendor source may connect)' }] : [])]) },
      { id: 'mfa', text: `${vacct} logs in to JUMP1 from the vendor laptop with key + TOTP (MFA enforced by sshd and PAM, the account enrolled).`, explain: 'pam_google_authenticator in /etc/pam.d/sshd, AuthenticationMethods publickey,keyboard-interactive, enrol with sudo -u … google-authenticator -t …', check: ({ topo }) => {
          const p = sshProbe(topo, 'vpc', vacct, 'JUMP1');
          if (!p.ok) return failR(`The vendor cannot log in to JUMP1: ${p.out.slice(0, 160)}`);
          if (!/TOTP/.test(p.out)) return failR('The vendor got in with the key alone – no second factor is enforced.');
          return pass('Key + TOTP login works.');
        } },
      { id: 'nopass', text: `Password-only logins to JUMP1 fail – an attacker who guessed ${vacct}'s password gets nowhere.`, explain: 'AuthenticationMethods publickey,… (and PasswordAuthentication no).', check: ({ topo }) => {
          if (hard(mode) && !flows(topo, [{ from: 'scan', ip: ip.jump, port: 22, want: false, label: '' }]).pass) return pass('INET-SCANNER cannot even reach JUMP1.');
          const p = sshProbe(topo, 'scan', vacct, 'JUMP1');
          return p.ok ? failR('INET-SCANNER logged in to JUMP1 with the vendor password.') : pass('Password logins are refused.');
        } },
      { id: 'expiry', text: `${vacct}'s account on JUMP1 expires at the end of the approved window (${winEnd}) – not later, and not already.`, explain: `sudo usermod -e ${winEnd} ${vacct} (the account stops working on the expiry date – use the day after the window: ${winEnd} 23:59 → expiry = next day is also accepted).`, check: ({ topo }) => {
          const s = sysIn(topo, 'jump');
          const u = userOf(s, vacct);
          if (!u) return failR(`${vacct} no longer exists on JUMP1.`);
          if (!u.expires) return failR(`${vacct} never expires.`);
          const next = new Date(Date.parse(winEnd + 'T00:00:00Z') + 86400000).toISOString().slice(0, 10);
          if (u.expires > next) return failR(`${vacct} expires ${u.expires}, after the window.`);
          if (accountExpired(s, u)) return failR(`${vacct} is already expired – the window is still open.`);
          return pass(`${vacct} expires ${u.expires}.`);
        } },
      { id: 'ews', text: `EWS1 accepts ${vacct} over SSH only when the session comes from JUMP1; staff (student) keep access.`, explain: `AllowUsers student ${vacct}@${ip.jump} in /etc/ssh/sshd_config on EWS1 (sudo sshd -t).`, check: ({ topo }) => {
          const c = sshdConfig(sysIn(topo, 'ews'));
          if (!c.allowusers) return failR('EWS1 has no AllowUsers restriction.');
          if (!allowUsersPermits(c.allowusers, vacct, ip.jump)) return failR(`EWS1 refuses ${vacct} from JUMP1.`);
          if (allowUsersPermits(c.allowusers, vacct, ip.vpc) || allowUsersPermits(c.allowusers, vacct, `${ot}.77`)) return failR(`EWS1 would accept ${vacct} from other sources too.`);
          if (!allowUsersPermits(c.allowusers, 'student', ip.jump)) return failR('Staff account student is locked out of EWS1.');
          return pass('EWS1 restricts the vendor to sessions from JUMP1.');
        } },
      { id: 'save', text: 'ZONE-FW\'s corrected rules are saved.', explain: 'sudo netfilter-persistent save', check: ({ topo }) => persisted(topo) },
      { id: 'q-why', text: 'Answer: why should vendor sessions terminate on a jump host in the IDMZ?', explain: 'No direct internet-to-OT path; one controlled, monitored, authenticated choke point.', check: ({ answers }) => pickAnswer(answers, 'why', 'There is no direct path from the internet into the OT network') },
    ];
    const fwCmds = [
      `sudo iptables -D FORWARD -i eth0 -o eth2 -d ${ip.ews} -p tcp --dport 22 -j ACCEPT`,
      `sudo iptables -D FORWARD -i eth1 -o eth2 -s ${ip.jump} -j ACCEPT`,
      `sudo iptables -A FORWARD -i eth1 -o eth2 -s ${ip.jump} -d ${ip.ews} -p tcp --dport 22 -j ACCEPT`,
      ...(hard(mode) ? [`sudo iptables -D FORWARD -i eth0 -o eth1 -d ${ip.jump} -p tcp --dport 22 -j ACCEPT`, `sudo iptables -A FORWARD -i eth0 -o eth1 -s ${ip.vpc} -d ${ip.jump} -p tcp --dport 22 -j ACCEPT`] : []),
      'sudo netfilter-persistent save',
    ];
    const sshdJump = "sudo sed -i 's/^PasswordAuthentication yes/PasswordAuthentication no/' /etc/ssh/sshd_config";
    const jumpCmds = [
      `sudo -u ${vacct} google-authenticator -t -d -f -r 3 -R 30 -w 3`,
      "echo 'auth required pam_google_authenticator.so' | sudo tee -a /etc/pam.d/sshd > /dev/null",
      sshdJump,
      "printf 'KbdInteractiveAuthentication yes\\nAuthenticationMethods publickey,keyboard-interactive\\n' | sudo tee -a /etc/ssh/sshd_config > /dev/null",
      'sudo sshd -t',
      'sudo systemctl restart ssh',
      `sudo usermod -e ${winEnd} ${vacct}`,
    ];
    const ewsCmds = [`echo 'AllowUsers student ${vacct}@${ip.jump}' | sudo tee -a /etc/ssh/sshd_config > /dev/null`, 'sudo sshd -t', 'sudo systemctl restart ssh'];
    return {
      seed,
      brief: `Kelvix Automation needs remote access to EWS1 for PLC diagnostics (ticket ${tk} on JUMP1: /root/${tk}.txt). Today the vendor connects straight from the internet to EWS1, JUMP1 accepts passwords, and the jump host can reach every OT system. Rebuild the access path the secure way: internet → JUMP1 (key + TOTP) → EWS1 only, the vendor account limited to the window, and prove both that the vendor gets in and that an attacker does not.`,
      summary: `${vacct}, window to ${winEnd}${hard(mode) ? ', source-restricted' : ''}`,
      topology: t,
      tasks,
      answers: [{ id: 'why', label: 'Why terminate vendor sessions in the IDMZ?', options: ['It is faster for the vendor', 'There is no direct path from the internet into the OT network', 'Jump hosts do not need patching', 'PLCs cannot use SSH'] }],
      consoleDevices: ['fw', 'jump', 'ews', 'vpc', 'scan'],
      examMinutes: hard(mode) ? 45 : 40,
      guided: [
        { title: 'Read the ticket', device: 'JUMP1', cmd: `sudo cat /root/${tk}.txt`, body: 'Who, what, when, from where – every control comes from these conditions.' },
        { title: 'See the bad path', device: 'VENDOR-LAPTOP', cmd: `ssh ${vacct}@EWS1`, body: 'The vendor reaches EWS1 straight from the internet. Also try: ssh from INET-SCANNER to JUMP1 – a password works.' },
        { title: 'Fix the conduits', device: 'ZONE-FW', cmd: 'sudo iptables -L FORWARD -n --line-numbers', body: 'Delete the internet → EWS1 rule, replace "JUMP1 → OT any" with JUMP1 → EWS1 tcp 22, save.' },
        { title: 'MFA on the jump host', device: 'JUMP1', cmd: `sudo -u ${vacct} google-authenticator -t -d -f -r 3 -R 30 -w 3`, body: 'Then pam_google_authenticator in /etc/pam.d/sshd, AuthenticationMethods publickey,keyboard-interactive and PasswordAuthentication no in sshd_config, sshd -t, restart.' },
        { title: 'Time-bound account', device: 'JUMP1', cmd: `sudo usermod -e ${winEnd} ${vacct}`, body: 'chage -l to check.' },
        { title: 'Onward restriction', device: 'EWS1', cmd: 'sudo nano /etc/ssh/sshd_config', body: `AllowUsers student ${vacct}@${ip.jump}` },
        { title: 'Prove it', device: 'VENDOR-LAPTOP', cmd: `ssh ${vacct}@JUMP1`, body: 'Key + TOTP works. From INET-SCANNER a password no longer does.' },
      ],
      hints: [
        'Work from the ticket: one path (internet → jump → EWS), strong authentication at the jump host, limited in time and in reach.',
        'ZONE-FW decides the paths; JUMP1 decides how people authenticate; EWS1 decides from where the vendor may log in.',
        'Firewall: no internet → OT, jump → EWS1:22 only. JUMP1: enrol TOTP, PAM line, AuthenticationMethods publickey,keyboard-interactive, expiry. EWS1: AllowUsers USER@JUMP-IP.',
        `sudo iptables -D FORWARD … / sudo -u ${vacct} google-authenticator -t … / AuthenticationMethods publickey,keyboard-interactive / usermod -e ${winEnd} / AllowUsers student ${vacct}@${ip.jump}`,
        `ZONE-FW:\n${fwCmds.join('\n')}\nJUMP1:\n${jumpCmds.join('\n')}\nEWS1:\n${ewsCmds.join('\n')}`,
      ],
      solution: `ZONE-FW:\n${fwCmds.join('\n')}\nJUMP1:\n${jumpCmds.join('\n')}\nEWS1:\n${ewsCmds.join('\n')}\nVerify: ssh ${vacct}@JUMP1 from VENDOR-LAPTOP (key + TOTP), ssh from INET-SCANNER fails, VENDOR-LAPTOP cannot reach EWS1 or the PLCs.`,
      solve(topo) {
        let tt = runOn(topo, 'fw', fwCmds);
        tt = runOn(tt, 'jump', jumpCmds);
        tt = runOn(tt, 'ews', ewsCmds);
        return { topo: tt, answers: { why: 'There is no direct path from the internet into the OT network' }, events: [] };
      },
    };
  },
};
