// ICS-012 … ICS-015 (Phase 7): OT anomaly detection, OT incident investigation, the industrial incident
// response plan and the comprehensive industrial defence challenge. Every plant, PLC, event and capture is
// simulated training data. Safety rule for all four labs: observation is passive/read-only, the only
// process writes are operator actions through the HMI, and containment must not disturb the control loop.
import { createRng, type Rng } from '../../engine/rng';
import type { Topology } from '../../engine/types';
import { cloneTopo } from '../../engine/network';
import { labById } from '../catalog';
import type { CheckResult, FunctionalLab, Task } from '../types';
import { byId, fa, hard, ios, link, nets, pickAnswer } from './common';
import { answerEq, dirAt, failR, fileAt, linuxHost, modeOf, pass, sh, sysIn, writeAsRoot } from './linuxCommon';
import { icsHost, otFirewall, plc, readValues, sw } from './icsCommon';
import { flows } from './secCommon';
import { itOt } from './ics2';
import { winHost, PEOPLE, samOf } from './windowsCommon';
import { alertState, DAY, H, M, isolated, kv, savedEvents, siemStore, sq } from './socCommon';
import { iptSave } from '../../os/linux/iptables';
import { modbusRequest } from '../../os/ics/net';
import { FC_NAMES } from '../../os/ics/model';
import { decodeCap, encodeCap, pollCapture, type CapPkt } from '../../os/ics/pcap';
import { iso } from '../../os/soc/siem';
import { sha256hex } from '../../os/linux/hash';
import { addUser, userByName } from '../../os/linux/sys';
import { syncAccountFiles } from '../../os/linux/cmdSystem';

export const SAFE = '\nSafety first: this is a simulated plant. On a real one, the process and the people around it come first – every response action is agreed with operations, and nothing is written to a controller except by operators through their normal tools.';
export const HISTORY = 'recorded before this lab started';
export const txt = (t: Topology, id: string, p: string) => sysIn(t, id).fs[p]?.c ?? '';
export const hhmm = (t: number) => iso(t).slice(11, 16);
const person = (rng: Rng) => rng.pick(PEOPLE).join(' ');

/** One Modbus request on a clone of the topology (no side effects). */
export function mbOk(topo: Topology, from: string, ip: string, fc: number): boolean {
  const c = cloneTopo(topo);
  const p = c.devices.find((d) => d.ics && d.ifaces.some((i) => i.ip === ip));
  const v = fc === 5 || fc === 15 ? [p?.ics?.coils[0] ?? 1] : fc === 6 || fc === 16 ? [p?.ics?.holding[0] ?? 800] : undefined;
  return modbusRequest(c, from, ip, { fc, unit: 1, addr: 0, qty: 1, values: v }).ok;
}
/** Running iptables rules = /etc/iptables/rules.v4. */
export function persisted(topo: Topology, id = 'fw'): CheckResult {
  const s = sysIn(topo, id);
  const f = s.fs['/etc/iptables/rules.v4']?.c;
  if (!f) return failR('/etc/iptables/rules.v4 does not exist – save the running ruleset (netfilter-persistent save).');
  const norm = (x: string) => x.split('\n').filter((l) => l.startsWith('-') || l.startsWith(':')).map((l) => l.replace(/\[\d+:\d+\]/, '').trim()).join('\n');
  return norm(f) === norm(iptSave(s)) ? pass('Running rules are saved.') : failR('rules.v4 differs from the running ruleset – save again (netfilter-persistent save).');
}
/** Writes that reached a PLC during the attempt (history entries excluded). */
export const newWrites = (topo: Topology, id: string) => (byId(topo, id)!.ics!.log ?? []).filter((l) => l.note !== HISTORY && [5, 6, 15, 16].includes(l.fc) && l.ok);
/** Request tuples "src,dst,fc" (requests only) in a capture. */
const reqKeys = (pk: CapPkt[]) => new Set(pk.filter((p) => p.proto === 'modbus' && !p.resp).map((p) => `${p.src},${p.dst},${p.fc}`));
/** Parse "src dst fc" lines (comma, tab or space separated; headers and comments ignored). */
function tupleSet(text: string): Set<string> {
  const s = new Set<string>();
  const ip = /^\d+\.\d+\.\d+\.\d+$/;
  for (const l of text.split('\n')) {
    const p = l.replace(/#.*/, '').trim().split(/[\s,;]+/).filter(Boolean);
    if (p.length >= 3 && ip.test(p[0]) && ip.test(p[1]) && /^\d+$/.test(p[2])) s.add(`${p[0]},${p[1]},${Number(p[2])}`);
  }
  return s;
}
function sameSet(got: Set<string>, want: Set<string>, file: string): CheckResult {
  if (!got.size) return failR(`${file} is missing or has no "src dst fc" rows.`);
  const miss = [...want].filter((w) => !got.has(w));
  const extra = [...got].filter((g) => !want.has(g));
  if (miss.length) return failR(`${file} misses ${miss.length} of the ${want.size} expected src/dst/function-code combinations.`);
  if (extra.length) return failR(`${file} has ${extra.length} row(s) that should not be there (e.g. ${extra[0].replace(/,/g, ' ')}).`);
  return pass(`${file}: ${want.size} combinations, exactly right.`);
}
/** Body of a Markdown section (heading starts with `name`). */
const section = (text: string, name: string) => (text.split(new RegExp(`^#+\\s*${name}[^\\n]*$`, 'im'))[1] ?? '').split(/^#+\s/m)[0];
const listItems = (body: string) => body.split('\n').filter((l) => /^\s*([-*]|\d+[.)])\s+\S/.test(l)).length;
export function reportCheck(text: string, sections: string[], facts: { label: string; any: string[] }[], times: number[], minTimes: number): CheckResult {
  if (!text.trim()) return failR('The report does not exist yet.');
  for (const h of sections) if (!new RegExp(`^#+\\s*${h}`, 'mi').test(text)) return failR(`Section "${h}" is missing (use a Markdown heading).`);
  const low = text.toLowerCase();
  for (const f of facts) if (!f.any.some((a) => low.includes(a.toLowerCase()))) return failR(`The report does not mention the ${f.label}.`);
  const tl = section(text, 'Timeline');
  const hits = times.filter((t) => tl.includes(iso(t).slice(0, 16)) || tl.includes(iso(t).slice(0, 16).replace('T', ' ')));
  if (hits.length < minTimes) return failR(`The Timeline section has ${hits.length} of the key events with correct UTC times (to the minute); at least ${minTimes} needed.`);
  if (listItems(section(text, 'Recommendations')) < 3) return failR('Recommendations need at least three list items.');
  return pass('Report complete and evidence-based.');
}

// ------------------------------------------------------------------ ICS-012
export const ICS012: FunctionalLab = {
  meta: labById('ICS-012')!,
  canonicalSeed: 612012,
  concept: `Industrial networks are far more predictable than office networks: the same HMI polls the same PLC with the same function codes every second, for years. That makes ALLOWLIST (baseline) anomaly detection very effective in OT – learn what normal looks like, then alert on any deviation. This is what OT network-monitoring products do (passive sensors on SPAN/TAP ports; NIST SP 800-82r3 and IEC 62443 both recommend it).
What to baseline:
• Talkers – which hosts talk to which controller (a NEW talker is the classic first sign of trouble).
• Function codes per pair – the historian only reads input registers (FC 4); a historian that suddenly WRITES (FC 6) is anomalous even though the host is known.
• Timing (polling periods), value ranges, and when engineering activity normally happens.
Triage: every deviation is a lead, not a verdict. Correlate with change management – an engineer downloading parameters during an approved change window is expected; the same activity without a change record is an incident.
tshark recipe (requests only – responses carry modbus.request_frame):
  tshark -r base.pcap -Y 'modbus && !modbus.request_frame' -T fields -e ip.src -e ip.dst -e modbus.func_code | sort -u
  grep -vxFf allowlist.csv today.txt        lines of today.txt that are not in the allowlist
SIEM (index=ot holds the sensor's Modbus summaries):  index=ot NOT src IN (a,b,c)`,
  takeaways: ['OT traffic is deterministic – baseline talkers and function codes per pair.', 'New talkers and new function codes are the highest-value OT detections.', 'Correlate deviations with approved changes before escalating.'],
  related: ['ICS-006', 'ICS-011', 'SOC-015'],
  generate(seed, mode) {
    const rng = createRng(seed);
    const [net] = nets(rng, 1);
    const t: Topology = { devices: [], links: [] };
    sw(t, 'SW-OT', rng, 'sw', 360, 220);
    const nPlc = hard(mode) ? 3 : 2;
    const plcIps = Array.from({ length: nPlc }, (_, i) => `${net}.${10 + i}`);
    const plcs = plcIps.map((ip, i) => plc(t, `PLC${i + 1}`, rng, `p${i}`, ip, undefined, 80 + i * 170, 420));
    const hmiIp = `${net}.20`;
    const histIp = `${net}.30`;
    const ewsIp = `${net}.40`;
    const monIp = `${net}.99`;
    icsHost(t, 'HMI1', rng, 'hmi', hmiIp, undefined, 120, 60, 'hmi', plcIps[0]);
    icsHost(t, 'HIST1', rng, 'hist', histIp, undefined, 330, 40, 'historian', plcIps[0]);
    icsHost(t, 'EWS1', rng, 'ews', ewsIp, undefined, 540, 60, 'ews');
    const ws = icsHost(t, 'OT-MONITOR', rng, 'ws', monIp, undefined, 660, 260, 'sensor');
    [...plcs.map((_, i) => `p${i}`), 'hmi', 'hist', 'ews', 'ws'].forEach((id, i) => link(t, id, 'eth0', 'sw', fa(i + 1)));
    const st = siemStore(ws);
    const s = ws.sys!;
    const rogue = `${net}.${rng.int(150, 199)}`;
    const capStart = DAY + rng.int(8, 14) * H + rng.int(0, 59) * M;

    // ---- captures
    const pollers = (i: number) => [{ ip: hmiIp, fc: 3, addr: 0, qty: 3, period: 1 }, { ip: hmiIp, fc: 1, addr: 0, qty: 4, period: 2 }, { ip: histIp, fc: 4, addr: 0, qty: 2, period: 10 }, ...(i === 0 ? [{ ip: ewsIp, fc: 3, addr: 0, qty: 8, period: 30 }] : [])];
    const pair = (tt: number, src: string, dst: string, fc: number, o: Partial<CapPkt> = {}, r: Partial<CapPkt> = {}): CapPkt[] => {
      const tid = rng.int(20000, 60000);
      const sport = rng.int(40000, 60000);
      return [
        { t: tt, src, dst, sport, dport: 502, proto: 'modbus', len: 78, tid, unit: 1, fc, addr: 0, qty: 1, ...o },
        { t: +(tt + 0.004).toFixed(6), src: dst, dst: src, sport: 502, dport: sport, proto: 'modbus', len: 80, tid, unit: 1, fc, resp: true, ...r },
      ];
    };
    const sp0 = plcs[0].ics!.holding[1];
    let base: CapPkt[] = [];
    plcs.forEach((p, i) => base.push(...pollCapture({ seconds: 120, pollers: pollers(i), plc: { ip: plcIps[i], unit: 1, values: readValues(p) }, startTid: 1 + i * 2000 })));
    base.push(...pair(rng.int(30, 90) + 0.31, hmiIp, plcIps[0], 6, { addr: 1, values: [sp0 + 10] }, { values: [sp0 + 10] }));
    base = base.sort((a, b) => a.t - b.t);
    const px = rng.int(0, nPlc - 1);
    const py = rng.int(0, nPlc - 1);
    const pz = rng.int(0, nPlc - 1);
    const tA = rng.int(20, 45);
    const tB = rng.int(55, 80);
    const tC = rng.int(90, 110);
    const kind = rng.pick(['hist-write', 'hmi-fc16', 'hmi-fc8'] as const);
    const evil = rng.pick([960, 990, 1200]);
    const anomB = kind === 'hist-write' ? { src: histIp, dst: plcIps[0], fc: 6, who: 'HIST1' } : kind === 'hmi-fc16' ? { src: hmiIp, dst: plcIps[0], fc: 16, who: 'HMI1' } : { src: hmiIp, dst: plcIps[pz], fc: 8, who: 'HMI1' };
    let today: CapPkt[] = [];
    plcs.forEach((p, i) => today.push(...pollCapture({ seconds: 120, pollers: pollers(i), plc: { ip: plcIps[i], unit: 1, values: readValues(p) }, startTid: 30001 + i * 2000 })));
    const ident = { VendorName: plcs[px].ics!.vendor, ProductCode: plcs[px].ics!.model, MajorMinorRevision: plcs[px].ics!.firmware };
    today.push(...pair(tA, rogue, plcIps[px], 43, { qty: 0 }, { ident, len: 130 }));
    for (let k = 0; k < 3; k++) today.push(...pair(tA + 2 + k * 2, rogue, plcIps[px], 3, { qty: 8 }, { values: plcs[px].ics!.holding.slice(0, 8) }));
    if (hard(mode)) today.push(...pair(tA + 9, rogue, plcIps[px], 6, { addr: 0, values: [evil] }, { values: [evil] }));
    if (kind === 'hist-write') today.push(...pair(tB, histIp, plcIps[0], 6, { addr: 1, values: [sp0 - 40] }, { values: [sp0 - 40] }));
    else if (kind === 'hmi-fc16') today.push(...pair(tB, hmiIp, plcIps[0], 16, { addr: 0, qty: 3, values: [plcs[0].ics!.holding[0], sp0, 100] }, { values: undefined }));
    else today.push(...pair(tB, hmiIp, plcIps[pz], 8, { qty: 0 }, { exception: 1 }));
    today.push(...pair(tC, ewsIp, plcIps[py], 16, { addr: 4, qty: 2, values: [rng.int(10, 60), rng.int(100, 400)] }, {}));
    today = today.sort((a, b) => a.t - b.t);
    dirAt(s, '/home/student/captures', 0o755, 'student', 'student');
    fileAt(s, '/home/student/captures/baseline.pcap', encodeCap(base), 0o644, 'student', 'student');
    fileAt(s, '/home/student/captures/today.pcap', encodeCap(today), 0o644, 'student', 'student');
    dirAt(s, '/home/student/baseline', 0o755, 'student', 'student');
    fileAt(s, '/home/student/captures/README.txt', `baseline.pcap – 120 s of normal operation recorded last week (reviewed: no incidents)\ntoday.pcap    – 120 s from today, starting ${iso(capStart)}\n`, 0o644, 'student', 'student');
    dirAt(s, '/home/student/inventory', 0o755, 'student', 'student');
    fileAt(s, '/home/student/inventory/assets.csv', ['ip,vendor,model,firmware,role,criticality', ...plcs.map((p, i) => `${plcIps[i]},${p.ics!.vendor},${p.ics!.model},${p.ics!.firmware},PLC,high`), `${hmiIp},-,-,-,HMI,high`, `${histIp},-,-,-,HISTORIAN,medium`, `${ewsIp},-,-,-,EWS,high`, `${monIp},-,-,-,SENSOR,low`].join('\n') + '\n', 0o644, 'student', 'student');
    const chg = rng.int(4100, 4999);
    const eng = person(rng);
    const w0 = capStart - rng.int(20, 50) * M;
    dirAt(s, '/home/student/changes', 0o755, 'student', 'student');
    fileAt(s, '/home/student/changes/approved.txt', `Approved changes – ${iso(capStart).slice(0, 10)}\n\nCHG-${chg}  APPROVED  ${hhmm(w0)}–${hhmm(w0 + 3 * H)} UTC\n  Engineer: ${eng}, working from EWS1 (${ewsIp})\n  Work:     download updated dosing parameters to PLC${py + 1} (${plcIps[py]}) – Modbus FC 16 (Write Multiple Registers) expected\n  Approved by operations: yes\n`, 0o644, 'student', 'student');

    // ---- SIEM: index=ot (sensor summaries) and the IDS alert queue
    const baseKeys = reqKeys(base);
    for (let h = 0; h < 10; h++) {
      for (const k of [...baseKeys].sort()) {
        const [src, dst, fcs] = k.split(',');
        const fc = Number(fcs);
        if (fc === 6 && rng.next() < 0.5) continue;
        const per = src === hmiIp ? (fc === 3 ? 1 : fc === 1 ? 2 : 0) : src === histIp ? 10 : 30;
        st.add('ot', capStart - (10 - h) * H + rng.int(1, 58) * M, { sensor: 'OT-MONITOR', src, dst, dport: 502, proto: 'modbus', fc, func: FC_NAMES[fc], unit: 1, count: per ? Math.round(3600 / per) : rng.int(1, 3) });
      }
    }
    const want: number[] = [];
    want.push(Number(st.add('ot', capStart + tA * 1000, { sensor: 'OT-MONITOR', src: rogue, dst: plcIps[px], dport: 502, proto: 'modbus', fc: 43, func: FC_NAMES[43], unit: 1, count: 1 }).eid));
    want.push(Number(st.add('ot', capStart + (tA + 2) * 1000, { sensor: 'OT-MONITOR', src: rogue, dst: plcIps[px], dport: 502, proto: 'modbus', fc: 3, func: FC_NAMES[3], unit: 1, count: 3 }).eid));
    if (hard(mode)) want.push(Number(st.add('ot', capStart + (tA + 9) * 1000, { sensor: 'OT-MONITOR', src: rogue, dst: plcIps[px], dport: 502, proto: 'modbus', fc: 6, func: FC_NAMES[6], unit: 1, count: 1 }).eid));
    st.add('ot', capStart + tB * 1000, { sensor: 'OT-MONITOR', src: anomB.src, dst: anomB.dst, dport: 502, proto: 'modbus', fc: anomB.fc, func: FC_NAMES[anomB.fc], unit: 1, count: 1 });
    st.add('ot', capStart + tC * 1000, { sensor: 'OT-MONITOR', src: ewsIp, dst: plcIps[py], dport: 502, proto: 'modbus', fc: 16, func: FC_NAMES[16], unit: 1, count: 1 });
    for (const k of [...baseKeys].sort()) {
      const [src, dst, fcs] = k.split(',');
      st.add('ot', capStart + rng.int(1, 119) * 1000, { sensor: 'OT-MONITOR', src, dst, dport: 502, proto: 'modbus', fc: Number(fcs), func: FC_NAMES[Number(fcs)], unit: 1, count: rng.int(2, 120) });
    }
    const ids = rng.shuffle(['OT-1201', 'OT-1202', 'OT-1203']);
    const [aRogue, aB, aC] = ids;
    st.alert({ id: aRogue, time: capStart + (tA + 1) * 1000, rule: 'OT IDS: new Modbus talker', severity: 'high', src: rogue, host: `PLC${px + 1}`, summary: `${rogue} → ${plcIps[px]} (FC 43, FC 3${hard(mode) ? ', FC 6' : ''}) – source not in the asset inventory` });
    st.alert({ id: aB, time: capStart + (tB + 1) * 1000, rule: 'OT IDS: unusual function code', severity: 'high', src: anomB.src, host: `PLC${plcIps.indexOf(anomB.dst) + 1}`, summary: `${anomB.who} ${anomB.src} → ${anomB.dst} FC ${anomB.fc} (${FC_NAMES[anomB.fc]}) – not in the learned baseline for this pair` });
    st.alert({ id: aC, time: capStart + (tC + 1) * 1000, rule: 'OT IDS: unusual function code', severity: 'medium', src: ewsIp, host: `PLC${py + 1}`, summary: `EWS1 ${ewsIp} → ${plcIps[py]} FC 16 (Write Multiple Registers) – not in the learned baseline for this pair` });
    st.finalize();

    const anomalies = new Set([...reqKeys(today)].filter((k) => !baseKeys.has(k)));
    const tasks: Task[] = [
      { id: 'allow', text: 'Build the baseline: ~/baseline/allowlist.csv with one line "src dst fc" (comma or tab separated) for every distinct Modbus REQUEST combination in ~/captures/baseline.pcap.', explain: "tshark -Y 'modbus && !modbus.request_frame' -T fields -e ip.src -e ip.dst -e modbus.func_code | sort -u", check: ({ topo }) => sameSet(tupleSet(txt(topo, 'ws', '/home/student/baseline/allowlist.csv')), baseKeys, 'allowlist.csv') },
      { id: 'anom', text: 'Compare today with the baseline: ~/baseline/anomalies.csv lists every request combination (src dst fc) in ~/captures/today.pcap that is NOT in the allowlist – all deviations, before any triage.', explain: 'Set difference: today minus baseline.', check: ({ topo }) => sameSet(tupleSet(txt(topo, 'ws', '/home/student/baseline/anomalies.csv')), anomalies, 'anomalies.csv') },
      { id: 'detect', text: 'Turn the new-talker finding into a detection: save a SIEM search named ot-unknown-src that returns exactly the index=ot events whose source is not in the asset inventory (~/inventory/assets.csv).', explain: 'index=ot NOT src IN (…known…)', check: ({ topo }) => savedEvents(topo, 'ot-unknown-src', want) },
      { id: 'triage', text: 'Triage the OT IDS queue: escalate the real threats as true-positive and close the deviation explained by an approved change (benign).', explain: 'Correlate each alert with ~/changes/approved.txt and the inventory.', check: ({ topo }) => {
          for (const id of [aRogue, aB]) {
            const r = alertState(topo, id, ['escalated'], ['true-positive']);
            if (!r.pass) return r;
          }
          return alertState(topo, aC, ['closed'], ['benign', 'false-positive']);
        } },
      { id: 'passive', text: 'Stay passive: OT-MONITOR sends nothing to the controllers (no mbpoll, no nmap).', explain: 'Monitoring must never touch the process.', check: ({ topo }) => {
          if (plcs.some((_, i) => (byId(topo, `p${i}`)!.ics!.log ?? []).some((l) => l.src === monIp))) return failR('OT-MONITOR sent Modbus requests to a controller – monitoring must be passive.');
          if (sysIn(topo, 'ws').journal.some((j) => j.unit === 'nmap')) return failR('nmap was run from the monitoring sensor – never scan a live control network.');
          return pass('Monitoring stayed passive.');
        } },
      { id: 'q1', text: 'Answer: the IP address of the new talker.', explain: 'Not in the inventory or the baseline.', check: ({ answers }) => answerEq(answers, 'q1', rogue, 'IP') },
      { id: 'q2', text: 'Answer: why does allowlist (baseline) detection work so well on control networks?', explain: 'Determinism.', check: ({ answers }) => pickAnswer(answers, 'q2', 'OT traffic is highly repetitive and deterministic, so deviations stand out') },
    ];
    const known = [...plcIps, hmiIp, histIp, ewsIp, monIp].join(',');
    const filt = "modbus && !modbus.request_frame";
    const cmds = [
      `tshark -r ~/captures/baseline.pcap -Y '${filt}' -T fields -e ip.src -e ip.dst -e modbus.func_code | sort -u > ~/baseline/allowlist.csv`,
      `tshark -r ~/captures/today.pcap -Y '${filt}' -T fields -e ip.src -e ip.dst -e modbus.func_code | sort -u > ~/baseline/today.txt`,
      'grep -vxFf ~/baseline/allowlist.csv ~/baseline/today.txt > ~/baseline/anomalies.csv',
      `siem save ot-unknown-src 'index=ot NOT src IN (${known})'`,
      `siem alert ${aRogue} --status escalated --disposition true-positive --note "new talker ${rogue} – not in inventory"`,
      `siem alert ${aB} --status escalated --disposition true-positive --note "${anomB.who} FC ${anomB.fc} has no change record"`,
      `siem alert ${aC} --status closed --disposition benign --note "expected under CHG-${chg}"`,
    ];
    const hintCmds = cmds;
    return {
      seed,
      brief: `You run the passive monitoring sensor OT-MONITOR on a ${nPlc}-controller control network. Last week's capture (~/captures/baseline.pcap) is known-good; today's (~/captures/today.pcap) is not reviewed yet, and the OT IDS has raised three alerts. Build a talker/function-code baseline, find every deviation today, turn the new-talker finding into a SIEM detection (index=ot), and triage the alert queue using the asset inventory (~/inventory/assets.csv) and today's approved changes (~/changes/approved.txt).${SAFE}`,
      summary: `${rogue} / ${kind}`,
      topology: t,
      consoleDevices: ['ws'],
      tasks,
      answers: [{ id: 'q1', label: 'New talker IP' }, { id: 'q2', label: 'Why allowlisting works in OT', options: ['OT traffic is highly repetitive and deterministic, so deviations stand out', 'OT devices encrypt all traffic', 'Signature databases cover every PLC exploit', 'OT networks have no legitimate changes'] }],
      examMinutes: 40,
      guided: [
        { title: 'Know normal', device: 'OT-MONITOR', cmd: 'tshark -r ~/captures/baseline.pcap -q -z conv,ip', body: 'Who talks to which controller in a known-good period?' },
        { title: 'Baseline tuples', device: 'OT-MONITOR', cmd: cmds[0], body: 'Requests only (responses carry modbus.request_frame); one line per src/dst/function code.' },
        { title: 'Today', device: 'OT-MONITOR', cmd: hintCmds[1], body: 'Same extraction for today.' },
        { title: 'Deviations', device: 'OT-MONITOR', cmd: hintCmds[2], body: '-x whole line, -F fixed strings, -f patterns from the allowlist, -v invert.' },
        { title: 'Detection', device: 'OT-MONITOR', cmd: cmds[3], body: 'Known sources come from the asset inventory.' },
        { title: 'Triage', device: 'OT-MONITOR', cmd: 'siem alerts ; cat ~/changes/approved.txt', body: 'Which deviation has a change record behind it?' },
      ],
      hints: ['A baseline is the set of (talker, controller, function code) seen in known-good traffic.', 'Filter requests only: modbus && !modbus.request_frame.', 'grep -vxFf allowlist today.txt prints the lines of today that are not in the allowlist.', 'Correlate each alert with the change record (source, target, FC, time window).', hintCmds.join('\n')],
      solution: `${hintCmds.join('\n')}\n\nAnomalies:\n${[...anomalies].sort().join('\n')}`,
      solve(t) {
        t = sh(t, 'ws', cmds);
        return { topo: t, answers: { q1: rogue, q2: 'OT traffic is highly repetitive and deterministic, so deviations stand out' }, events: [] };
      },
    };
  },
};

// ------------------------------------------------------------------ shared plant for ICS-013
const PROC_IMAGES = ['winword.exe', 'excel.exe', 'outlook.exe', 'chrome.exe', 'teams.exe', 'onedrive.exe'];

// ------------------------------------------------------------------ ICS-013
export const ICS013: FunctionalLab = {
  meta: labById('ICS-013')!,
  canonicalSeed: 613013,
  concept: `An OT incident is investigated differently from an IT one: SAFETY comes first, then operations, then evidence (NIST SP 800-82r3 §6, CISA ICS incident guidance).
1. Make the process safe: confirm the physical state with operations; operators restore safe values through their normal tools (the HMI), following the site procedure. The analyst never writes to a controller.
2. Preserve volatile OT evidence early: sensor ring buffers, PLC diagnostic buffers and HMI alarm logs roll over quickly. Hash what you collect (sha256sum) for chain of custody.
3. Correlate IT and OT evidence: most OT intrusions start in IT (phishing → workstation → credentials → a path into OT). Pivot on hosts, accounts, source IPs and time across SIEM indexes (email, edr, fw, linux, ot) and OT data (captures, PLC buffers).
4. Contain without disrupting operations: isolate compromised IT endpoints, close the path into OT at the IT/OT firewall, disable the abused account – but never cut the HMI ↔ PLC control loop or the historian, and prefer surgical actions over "pull the plug".
Commands: siem search 'index=* (host=X OR src=Y) | sort _time | table _time index host src user message' ; edr isolate HOST ; iptables -L FORWARD --line-numbers / -D ; sudo usermod -L USER ; hmi write TAG VALUE ; sudo tshark -i eth0 -w FILE ; sha256sum FILE`,
  takeaways: ['Safety first: operators restore the process through the HMI – analysts do not write to PLCs.', 'Collect volatile OT evidence early and hash it.', 'Correlate IT and OT evidence by host, account, IP and time; contain surgically so the control loop keeps running.'],
  related: ['ICS-012', 'SOC-018', 'ICS-014'],
  generate(seed, mode) {
    const rng = createRng(seed);
    const [it, ot] = nets(rng, 2);
    let t: Topology = { devices: [], links: [] };
    otFirewall(t, 'OT-FW', rng, 'fw', [{ ip: `${it}.1` }, { ip: `${ot}.1` }], { x: 380, y: 220 });
    sw(t, 'SW-IT', rng, 'sit', 180, 220);
    sw(t, 'SW-OT', rng, 'sot', 600, 220);
    link(t, 'sit', 'GigabitEthernet0/1', 'fw', 'eth0');
    link(t, 'sot', 'GigabitEthernet0/1', 'fw', 'eth1');
    const ws = linuxHost(t, 'SOC-WS', rng, 'ws', { kind: 'pc', ip: `${it}.5`, gw: `${it}.1`, x: 40, y: 60, users: [{ name: 'student', groups: ['sudo', 'adm'] }] });
    link(t, 'ws', 'eth0', 'sit', fa(1));
    const users = rng.shuffle(PEOPLE).slice(0, 3).map(([f, l]) => samOf(f, l));
    [0, 1, 2].forEach((i) => {
      const d = winHost(t, `WKS-0${i + 1}`, rng, `e${i}`, { ip: `${it}.${21 + i}`, gw: `${it}.1`, x: 40 + i * 100, y: 380 });
      d.edr = { isolated: false, allow: [] };
      link(t, `e${i}`, d.ifaces[0].name, 'sit', fa(i + 2));
    });
    const P = `${ot}.10`;
    const p = plc(t, 'PLC1', rng, 'plc', P, `${ot}.1`, 820, 380);
    icsHost(t, 'HMI1', rng, 'hmi', `${ot}.20`, `${ot}.1`, 600, 40, 'hmi', P);
    icsHost(t, 'HIST-OT', rng, 'hist', `${ot}.30`, `${ot}.1`, 760, 80, 'historian', P);
    const ews = icsHost(t, 'EWS1', rng, 'ews', `${ot}.40`, `${ot}.1`, 820, 220, 'ews');
    ews.edr = { isolated: false, allow: [] };
    const tap = icsHost(t, 'OT-SENSOR', rng, 'tap', `${ot}.99`, `${ot}.1`, 600, 400, 'sensor');
    ['plc', 'hmi', 'hist', 'ews', 'tap'].forEach((id, i) => link(t, id, 'eth0', 'sot', fa(i + 1)));
    const ep = rng.int(0, 2);
    const host = `WKS-0${ep + 1}`;
    const hip = `${it}.${21 + ep}`;
    const victim = users[ep];
    const acct = rng.pick(['vendor', 'integrator', 'svc-eng']);
    const ewsIp = `${ot}.40`;
    const hmiIp = `${ot}.20`;
    const safe = rng.pick([780, 800, 820, 850]);
    const evil = rng.pick([990, 1200, 1500]);
    const es = ews.sys!;
    addUser(es, acct, { pw: 'set', home: true });
    syncAccountFiles(es);
    const st = siemStore(ws);
    const chg = rng.int(3000, 3999);

    // ---- the attack, minute by minute
    const T0 = DAY + rng.int(7, 10) * H + rng.int(0, 59) * M;
    const tPh = T0;
    const tOpen = T0 + rng.int(8, 15) * M;
    const tPs = tOpen + 2 * M;
    const tCred = tPs + rng.int(15, 25) * M;
    const tSsh = tCred + rng.int(8, 15) * M;
    const tId = tSsh + rng.int(4, 7) * M;
    const tWrite = tId + rng.int(3, 6) * M;
    const tAlarm = tWrite + rng.int(2, 4) * M;
    const others = [0, 1, 2].filter((i) => i !== ep);
    // noise: users browsing historian reports, logons, OT polling summaries
    for (let i = 0; i < 90; i++) {
      const k = rng.int(0, 2);
      st.add('fw', T0 - 3 * H + rng.int(0, 7 * 60) * M, { host: 'OT-FW', action: 'allow', src: `${it}.${21 + k}`, src_port: rng.int(49152, 65000), dest: `${ot}.30`, dest_port: 8086, proto: 'tcp', rule: 'IT-HIST-REPORTS' });
    }
    for (let i = 0; i < 18; i++) st.add('fw', T0 - 3 * H + rng.int(0, 7 * 60) * M, { host: 'OT-FW', action: 'deny', src: `${it}.${21 + rng.int(0, 2)}`, src_port: rng.int(49152, 65000), dest: `${ot}.${rng.pick([10, 20, 40])}`, dest_port: rng.pick([502, 3389, 445]), proto: 'tcp', rule: 'DEFAULT-DENY' });
    for (let i = 0; i < 60; i++) {
      const k = rng.int(0, 2);
      st.add('wineventlog', T0 - 3 * H + rng.int(0, 7 * 60) * M, { host: `WKS-0${k + 1}`, EventCode: 4624, LogonType: rng.pick([2, 3, 11]), user: users[k], src: `${it}.${21 + k}`, status: '0x0', message: 'An account was successfully logged on' });
    }
    for (let i = 0; i < 50; i++) {
      const k = rng.int(0, 2);
      st.add('edr', T0 - 3 * H + rng.int(0, 7 * 60) * M, { host: `WKS-0${k + 1}`, pid: rng.int(2000, 9000), ppid: rng.int(600, 1999), image: rng.pick(PROC_IMAGES), cmdline: '', user: users[k] });
    }
    for (let h = -3; h < 4; h++) {
      st.add('ot', T0 + h * H + rng.int(1, 58) * M, { sensor: 'OT-SENSOR', src: hmiIp, dst: P, dport: 502, proto: 'modbus', fc: 3, func: FC_NAMES[3], unit: 1, count: 720 });
      st.add('ot', T0 + h * H + rng.int(1, 58) * M, { sensor: 'OT-SENSOR', src: `${ot}.30`, dst: P, dport: 502, proto: 'modbus', fc: 4, func: FC_NAMES[4], unit: 1, count: 360 });
    }
    st.add('email', tPh, { host: 'MAIL-GW', from: `support@${rng.pick(['plant-vendor-portal.test', 'scada-updates.test', 'invoice-portal.test'])}`, to: `${victim}@corp.example`, subject: rng.pick(['Firmware advisory – action required', 'Updated maintenance contract', 'Overdue invoice']), attachment: 'Advisory_2611.docm', action: 'delivered', spf: 'softfail', dkim: 'none' });
    const ppid = rng.int(3000, 5000);
    st.add('edr', tOpen, { host, pid: ppid, ppid: 1200, image: 'winword.exe', cmdline: `"WINWORD.EXE" /n "C:\\Users\\${victim}\\Downloads\\Advisory_2611.docm"`, user: victim });
    st.add('edr', tPs, { host, pid: ppid + 20, ppid, image: 'powershell.exe', cmdline: 'powershell -nop -w hidden -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQA…', user: victim, alert: 'Office application spawned encoded PowerShell', severity: 'high', technique: 'T1059.001' });
    st.add('edr', tCred, { host, pid: ppid + 44, ppid: ppid + 20, image: 'findstr.exe', cmdline: 'findstr /si "password ews" C:\\Users\\*\\Documents\\*.txt', user: victim, alert: 'Credential file search', severity: 'medium', technique: 'T1552.001' });
    st.add('fw', tSsh, { host: 'OT-FW', action: 'allow', src: hip, src_port: rng.int(49152, 65000), dest: ewsIp, dest_port: 22, proto: 'tcp', rule: 'TEMP-VENDOR-SSH' });
    st.add('linux', tSsh + 20_000, { host: 'EWS1', src: hip, user: acct, action: 'accepted', method: 'password', message: `Accepted password for ${acct} from ${hip} port ${rng.int(49152, 65000)} ssh2` });
    st.add('ot', tId, { sensor: 'OT-SENSOR', src: ewsIp, dst: P, dport: 502, proto: 'modbus', fc: 43, func: FC_NAMES[43], unit: 1, count: 1 });
    st.add('ot', tId + 40_000, { sensor: 'OT-SENSOR', src: ewsIp, dst: P, dport: 502, proto: 'modbus', fc: 3, func: FC_NAMES[3], unit: 1, count: 2 });
    st.add('ot', tWrite, { sensor: 'OT-SENSOR', src: ewsIp, dst: P, dport: 502, proto: 'modbus', fc: 6, func: FC_NAMES[6], unit: 1, count: 1, register: 0, value: evil, note: 'value outside the safe range 300–950' });
    st.add('ot', tAlarm, { sensor: 'HMI1', host: 'HMI1', src: hmiIp, tag: 'SP_HIGH', value: evil, alarm: 'SP_HIGH changed outside operator action', priority: 'high' });
    st.alert({ id: 'AL-7002', time: tPs + 60_000, rule: 'EDR: Office spawned encoded PowerShell', severity: 'high', host, user: victim, summary: 'winword.exe → powershell -enc' });
    st.alert({ id: 'OT-7001', time: tWrite + 30_000, rule: 'OT IDS: unsafe Modbus write', severity: 'critical', host: 'PLC1', src: ewsIp, summary: `FC 6 to holding register 0 (SP_HIGH) value ${evil} – outside the safe range` });
    st.finalize();

    // ---- OT artefacts
    const pk = p.ics!;
    pk.log = [
      { src: ewsIp, fc: 43, addr: 0, qty: 0, ok: true, note: HISTORY },
      { src: ewsIp, fc: 3, addr: 0, qty: 3, ok: true, note: HISTORY },
      { src: ewsIp, fc: 6, addr: 0, qty: 1, ok: true, note: HISTORY },
    ];
    pk.holding[0] = evil;
    fileAt(es, `/home/${acct}/.bash_history`, `ip -br addr\nmbpoll -m tcp -a 1 -u ${P}\nmbpoll -m tcp -a 1 -t 4 -r 1 -c 3 -1 ${P}\nmbpoll -m tcp -a 1 -t 4 -r 1 ${P} ${evil}\nexit\n`, 0o600, acct, acct);
    const authLine = `${new Date(tSsh + 20_000).toUTCString().slice(5, 25)} EWS1 sshd[${rng.int(1000, 9000)}]: Accepted password for ${acct} from ${hip} port 50122 ssh2\n`;
    if (es.fs['/var/log/auth.log']) es.fs['/var/log/auth.log'].c = (es.fs['/var/log/auth.log'].c ?? '') + authLine;
    else fileAt(es, '/var/log/auth.log', authLine, 0o640);
    dirAt(sysIn(t, 'hmi'), '/home/student/procedures', 0o755, 'student', 'student');
    fileAt(sysIn(t, 'hmi'), '/home/student/procedures/safe-values.txt', `Tank 1 – approved operating values (operations procedure OP-17)\nSP_HIGH  holding 0  ${safe} mm   (safe range 300–950)\nSP_LOW   holding 1  ${pk.holding[1]} mm\nPUMP_SPEED holding 2 ${pk.holding[2]} %\nRestore deviations from the HMI only (operator action, logged).\n`, 0o644, 'student', 'student');
    // sensor ring buffer: 10 minutes around the attack
    const ringStart = tId - 3 * M;
    const rel = (x: number) => (x - ringStart) / 1000;
    const ring = pollCapture({ seconds: 600, pollers: [{ ip: hmiIp, fc: 3, addr: 0, qty: 3, period: 5 }, { ip: `${ot}.30`, fc: 4, addr: 0, qty: 2, period: 20 }], plc: { ip: P, unit: 1, values: readValues(p) }, startTid: 100 });
    const atk = (x: number, fc: number, o: Partial<CapPkt>, r: Partial<CapPkt>): CapPkt[] => [
      { t: +rel(x).toFixed(6), src: ewsIp, dst: P, sport: 51000 + fc, dport: 502, proto: 'modbus', len: 80, tid: 7000 + fc, unit: 1, fc, addr: 0, qty: 1, ...o },
      { t: +(rel(x) + 0.004).toFixed(6), src: P, dst: ewsIp, sport: 502, dport: 51000 + fc, proto: 'modbus', len: 80, tid: 7000 + fc, unit: 1, fc, resp: true, ...r },
    ];
    ring.push(...atk(tId, 43, { qty: 0 }, { ident: { VendorName: pk.vendor, ProductCode: pk.model, MajorMinorRevision: pk.firmware } }), ...atk(tId + 40_000, 3, { qty: 3 }, { values: [safe, pk.holding[1], pk.holding[2]] }), ...atk(tWrite, 6, { values: [evil] }, { values: [evil] }));
    const ts = tap.sys!;
    ts.spanLog = ring.filter((x) => x.t >= 0 && x.t < 600).sort((a, b) => a.t - b.t);
    ts.spanStart = ts.clock - 600_000;
    dirAt(ts, '/home/student/evidence', 0o755, 'student', 'student');
    fileAt(ts, '/home/student/README-sensor.txt', `OT-SENSOR – passive SPAN on SW-OT.\nThe capture ring buffer (eth0) holds about 10 minutes and started at ${iso(ringStart)}.\nIt is overwritten continuously – save it with: sudo tshark -i eth0 -w FILE\n`, 0o644, 'student', 'student');
    dirAt(sysIn(t, 'ws'), '/home/student/cases', 0o755, 'student', 'student');
    fileAt(sysIn(t, 'fw'), '/root/firewall-notes.txt', `OT-FW rule notes\n- IT users → HIST-OT 8086: historian reports (permanent)\n- IT → EWS1 SSH 22: TEMPORARY vendor support for CHG-${chg}, expired 2026-10-31 – remove!\n`, 0o600);
    // production ruleset of OT-FW (with the forgotten temporary rule)
    const rs = ['*filter', ':INPUT DROP [0:0]', ':FORWARD DROP [0:0]', ':OUTPUT ACCEPT [0:0]', '-A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT', '-A INPUT -i lo -j ACCEPT', `-A INPUT -i eth0 -s ${it}.5 -p tcp --dport 22 -j ACCEPT`, '-A FORWARD -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT', `-A FORWARD -i eth0 -o eth1 -d ${ot}.30 -p tcp --dport 8086 -j ACCEPT`, `-A FORWARD -i eth0 -o eth1 -d ${ewsIp} -p tcp --dport 22 -j ACCEPT`, 'COMMIT'].join('\n') + '\n';
    t = sh(t, 'fw', [...writeAsRoot('/root/prod.rules', rs), 'sudo iptables-restore /root/prod.rules', 'sudo netfilter-persistent save']);

    const other = others[0];
    const tasks: Task[] = [
      { id: 'safe', text: `Make the process safe first: operations restore PLC1's high-level setpoint (SP_HIGH) to the approved value in the procedure on HMI1 – through the HMI, not from a workstation.`, explain: 'hmi write SP_HIGH <approved value> on HMI1', check: ({ topo }) => {
          const s = byId(topo, 'plc')!.ics!;
          if (s.holding[0] !== safe) return failR(`PLC1 SP_HIGH is ${s.holding[0]} – the approved value is in ~/procedures/safe-values.txt on HMI1.`);
          const w = newWrites(topo, 'plc').filter((l) => l.addr === 0 && [6, 16].includes(l.fc));
          if (!w.length || w[w.length - 1].src !== hmiIp) return failR('The setpoint must be restored by the operators through HMI1 (hmi write …), not written from another host.');
          return pass('Process back in its approved state (restored via HMI1).');
        } },
      { id: 'evidence', text: 'Preserve the sensor ring buffer before it rolls over: on OT-SENSOR save it to ~/evidence/ot-ring.pcap and write its SHA-256 to ~/evidence/ot-ring.pcap.sha256 (sha256sum output).', explain: 'sudo tshark -i eth0 -w … ; sha256sum … > ….sha256', check: ({ topo }) => {
          const s = sysIn(topo, 'tap');
          const c = s.fs['/home/student/evidence/ot-ring.pcap']?.c;
          const pk2 = decodeCap(c);
          if (!pk2) return failR('~/evidence/ot-ring.pcap is missing or not a capture file.');
          if (!pk2.some((x) => x.src === ewsIp && x.fc === 6 && !x.resp && (x.values ?? []).includes(evil))) return failR('The saved capture does not contain the malicious write – save the live ring buffer (tshark -i eth0 -w).');
          const h = (s.fs['/home/student/evidence/ot-ring.pcap.sha256']?.c ?? '').trim().split(/\s+/)[0]?.toLowerCase();
          if (!h) return failR('~/evidence/ot-ring.pcap.sha256 is missing.');
          return h === sha256hex(c!) ? pass('Evidence preserved with a matching SHA-256.') : failR('The recorded SHA-256 does not match ot-ring.pcap (hash the final file).');
        } },
      { id: 'findings', text: 'Correlate IT and OT evidence in ~/cases/ot-findings.txt (key = value lines): it_host, it_user, ot_host, ot_account, plc, register, value, write_time (UTC, ISO to the minute).', explain: 'Pivot from the OT write back to the IT entry point.', check: ({ topo }) => {
          const f = kv(txt(topo, 'ws', '/home/student/cases/ot-findings.txt'));
          if (!Object.keys(f).length) return failR('~/cases/ot-findings.txt is missing or empty.');
          const eq = (k: string, ok: string[], label: string) => (ok.some((o) => (f[k] ?? '').toLowerCase() === o.toLowerCase()) ? null : failR(`${k}: ${f[k] ? 'not correct' : 'missing'} (${label}).`));
          const r =
            eq('it_host', [host, hip], 'the IT workstation where it started') ??
            eq('it_user', [victim, `${victim}@corp.example`], 'the phished user') ??
            eq('ot_host', ['EWS1', ewsIp], 'the OT host that wrote to the PLC') ??
            eq('ot_account', [acct], 'the account used to log in to it') ??
            eq('plc', ['PLC1', P], 'the target controller') ??
            eq('register', ['0', 'SP_HIGH', 'holding 0', '40001'], 'holding register') ??
            eq('value', [String(evil)], 'the value written');
          if (r) return r;
          const wt = (f.write_time ?? '').replace(' ', 'T');
          return wt.startsWith(iso(tWrite).slice(0, 16)) ? pass('IT and OT evidence correlated correctly.') : failR('write_time does not match the malicious write (UTC, to the minute).');
        } },
      { id: 'itc', text: `Contain the IT side: isolate the compromised workstation with EDR – and nothing else on the IT network.`, explain: 'edr isolate HOST', check: ({ topo }) => {
          if (!isolated(topo, `e${ep}`)) return failR('The compromised workstation is not isolated.');
          if (others.some((i) => isolated(topo, `e${i}`))) return failR('A healthy workstation was isolated without cause.');
          return pass(`${host} isolated.`);
        } },
      { id: 'otc', text: `Close the path into OT: no IT host can open SSH to EWS1 any more (persistently), and the abused account "${acct}" on EWS1 can no longer log in.`, explain: 'Remove the expired rule (iptables -D …, netfilter-persistent save); usermod -L.', check: ({ topo }) => {
          // tested from a healthy workstation (SOC-WS is the EDR console, which can always reach an isolated host)
          if (flows(topo, others.map((i) => ({ from: `e${i}`, ip: ewsIp, port: 22, want: false, label: `WKS-0${i + 1} → EWS1 SSH` }))).pass === false) return failR('IT workstations can still open SSH to EWS1.');
          const pr = persisted(topo);
          if (!pr.pass) return pr;
          const u = userByName(sysIn(topo, 'ews'), acct);
          if (u && u.pw !== 'locked') return failR(`The account ${acct} on EWS1 can still log in (lock it).`);
          return pass('Path into OT closed and the account disabled.');
        } },
      { id: 'ops', text: 'Operations keep running: HMI1 still polls PLC1, HIST-OT still collects, and IT users still reach the historian reports (TCP 8086).', explain: 'Contain surgically.', check: ({ topo }) => {
          if (!mbOk(topo, 'hmi', P, 3) || !mbOk(topo, 'hmi', P, 4) || !mbOk(topo, 'hmi', P, 1)) return failR('HMI1 can no longer read PLC1 – the control loop must never be cut.');
          if (!mbOk(topo, 'hist', P, 4)) return failR('HIST-OT can no longer collect from PLC1.');
          return flows(topo, [{ from: `e${other}`, ip: `${ot}.30`, port: 8086, want: true, label: `WKS-0${other + 1} → HIST-OT reports (8086)` }]);
        } },
      ...(hard(mode)
        ? [{ id: 'triage', text: 'Escalate AL-7002 and OT-7001 as true-positive (one incident).', explain: 'siem alert … --status escalated --disposition true-positive', check: ({ topo }: { topo: Topology }) => {
              const r = alertState(topo, 'AL-7002', ['escalated'], ['true-positive']);
              return r.pass ? alertState(topo, 'OT-7001', ['escalated'], ['true-positive']) : r;
            } }]
        : []),
      { id: 'q1', text: 'Answer: what comes first when an OT security incident is suspected?', explain: 'Safety of people and plant.', check: ({ answers }) => pickAnswer(answers, 'q1', 'Confirm with operations that the process is in a safe state') },
      { id: 'q2', text: 'Answer: which weakness let the attacker reach the engineering workstation from IT?', explain: 'Read the firewall notes and logs.', check: ({ answers }) => pickAnswer(answers, 'q2', 'An expired temporary firewall rule allowing SSH from IT to EWS1') },
    ];
    const ruleDel = `sudo iptables -D FORWARD -i eth0 -o eth1 -d ${ewsIp} -p tcp --dport 22 -j ACCEPT`;
    const fwCmds = [ruleDel, 'sudo netfilter-persistent save'];
    const ewsCmds = [`sudo usermod -L ${acct}`];
    const hmiCmds = [`hmi write SP_HIGH ${safe}`];
    const tapCmds = ['sudo tshark -i eth0 -w ~/evidence/ot-ring.pcap', 'sha256sum ~/evidence/ot-ring.pcap > ~/evidence/ot-ring.pcap.sha256'];
    const fnd = [`it_host = ${host}`, `it_user = ${victim}`, 'ot_host = EWS1', `ot_account = ${acct}`, 'plc = PLC1', 'register = 0', `value = ${evil}`, `write_time = ${iso(tWrite).slice(0, 16)}Z`];
    const wsCmds = [`printf '%s\\n' ${fnd.map(sq).join(' ')} > ~/cases/ot-findings.txt`, `edr isolate ${host}`, ...(hard(mode) ? ['siem alert AL-7002 --status escalated --disposition true-positive', 'siem alert OT-7001 --status escalated --disposition true-positive'] : [])];
    const all = `OT-SENSOR:\n${tapCmds.join('\n')}\nHMI1:\n${hmiCmds.join('\n')}\nSOC-WS:\n${wsCmds.join('\n')}\nOT-FW:\n${fwCmds.join('\n')}\nEWS1:\n${ewsCmds.join('\n')}`;
    return {
      seed,
      brief: `Operators report that Tank 1's high-level setpoint (SP_HIGH on PLC1, ${P}) changed by itself to an unsafe value – and the OT IDS raised OT-7001. The SOC also has an EDR alert (AL-7002) from the office network. You are the incident responder. In this order: get the process safe (with operations, via HMI1), preserve volatile OT evidence on OT-SENSOR, correlate IT and OT evidence on SOC-WS (indexes email, edr, fw, linux, ot), then contain – without disrupting the plant.${SAFE}`,
      summary: `${host} → EWS1 (${acct})`,
      topology: t,
      consoleDevices: ['ws', 'fw', 'hmi', 'ews', 'tap'],
      tasks,
      answers: [
        { id: 'q1', label: 'First priority in an OT incident', options: ['Confirm with operations that the process is in a safe state', 'Power off the PLC', 'Re-image the engineering workstation', 'Disconnect the HMI from the network'] },
        { id: 'q2', label: 'Path from IT into OT', options: ['An expired temporary firewall rule allowing SSH from IT to EWS1', 'A Modbus vulnerability in the PLC firmware', 'A rogue wireless access point', 'Shared HMI passwords'] },
      ],
      examMinutes: 60,
      guided: [
        { title: 'Safe state first', device: 'HMI1', cmd: 'hmi status ; cat ~/procedures/safe-values.txt', body: 'SP_HIGH is far outside the approved value – operators restore it with hmi write SP_HIGH <value>.' },
        { title: 'Volatile evidence', device: 'OT-SENSOR', cmd: tapCmds[0], body: 'Then hash it: sha256sum … > ~/evidence/ot-ring.pcap.sha256' },
        { title: 'OT side', device: 'SOC-WS', cmd: "siem search 'index=ot fc IN (6,16,43) | table _time src dst fc register value note'", body: 'Who wrote, when, what value?' },
        { title: 'Pivot back to IT', device: 'SOC-WS', cmd: `siem search 'index=* (src=${ewsIp} OR dest=${ewsIp} OR host=EWS1) | sort _time | table _time index host src user dest dest_port message'`, body: 'How did someone reach EWS1? From which IT host, which account?' },
        { title: 'Where it started', device: 'SOC-WS', cmd: "siem search 'index=* (index=email OR index=edr) alert=* OR attachment=* | sort _time'", body: 'Phishing → Word → PowerShell → credential search.' },
        { title: 'Contain', device: 'OT-FW', cmd: 'sudo iptables -L FORWARD -n --line-numbers ; sudo cat /root/firewall-notes.txt', body: `Remove the expired rule and save; edr isolate ${host}; lock ${acct} on EWS1.` },
      ],
      hints: ['Order: safe state → evidence → correlation → containment.', 'Start from the OT write (index=ot) and pivot on its source IP.', 'The fw index shows which IT host reached EWS1 and through which rule.', 'Containment: endpoint (EDR), path (firewall), identity (account) – the HMI and historian stay untouched.', all],
      solution: `${all}\n\n~/cases/ot-findings.txt:\n${fnd.join('\n')}`,
      solve(t) {
        t = sh(t, 'tap', tapCmds);
        t = sh(t, 'hmi', hmiCmds);
        t = sh(t, 'ws', wsCmds);
        t = sh(t, 'fw', fwCmds);
        t = sh(t, 'ews', ewsCmds);
        return { topo: t, answers: { q1: 'Confirm with operations that the process is in a safe state', q2: 'An expired temporary firewall rule allowing SSH from IT to EWS1' }, events: [] };
      },
    };
  },
};

// ------------------------------------------------------------------ ICS-014
const PROJECTS = ['TANK-FARM', 'PUMP-STATION', 'CHEM-DOSING', 'FILTER-BANK'];
export function project(name: string, ctl: string, spMax: number) {
  return `PROJECT ${name}  (simulated PLC project export – structured text)\nCONTROLLER ${ctl}\nCONST SP_HIGH_MAX := ${spMax};\nRUNG 1: IF TANK_LEVEL >= SP_HIGH THEN PUMP_CMD := 0; INLET_VALVE := 0; END_IF;\nRUNG 2: IF TANK_LEVEL <= SP_LOW THEN INLET_VALVE := 1; END_IF;\nRUNG 3: IF HIGH_LEVEL_SW THEN ALARM := 1; PUMP_CMD := 0; INLET_VALVE := 0; END_IF;  (* hard interlock *)\nRUNG 4: IF SP_HIGH > SP_HIGH_MAX THEN SP_HIGH := SP_HIGH_MAX; END_IF;\n`;
}
const PLAN = ['Scope', 'Roles', 'Communication', 'Detection', 'Containment', 'Recovery', 'Safety', 'Exercise'];
export const ICS014: FunctionalLab = {
  meta: labById('ICS-014')!,
  canonicalSeed: 614014,
  concept: `An industrial incident response plan (IRP) adapts the NIST SP 800-61 lifecycle to a plant (NIST SP 800-82r3, IEC 62443-2-1, ISA/IEC 62443 "security program", CISA ICS IR guidance):
• Roles: incident lead (security), OPERATIONS (plant/operations manager – owns every decision that affects the process), control/automation engineer, safety, IT, management, vendors. Operations has the final say on anything that could disturb production or safety.
• Communication: internal escalation tree, operations ↔ security bridge, regulator and CISA reporting deadlines, vendor contacts, out-of-band channels (assume e-mail is compromised).
• Detection & analysis: OT monitoring, HMI/historian anomalies, escalation criteria.
• Containment: PRE-APPROVED, pre-tested isolation points (e.g. cut the IT/OT and IDMZ conduits – "island mode") so the plant keeps running on its own; never break the HMI ↔ PLC control loop.
• Safety: the safety instrumented system (SIS) is independent and must never be relied on as a security control or touched during response; manual operation as fallback.
• Recovery: restore controller logic from GOLDEN IMAGES verified by hash; reconnect only after eradication and operations approval.
• Exercise: tabletop and technical drills – a plan that has not been exercised does not work.
In this lab you write the plan and then exercise its technical parts: the island-mode and reconnect scripts are actually run (on a copy of the plant), and controller projects are verified against golden images.`,
  takeaways: ['Operations owns every process-affecting decision – write that into the plan.', 'Pre-approve and pre-test isolation (island mode) and reconnection.', 'Recover controller logic from hash-verified golden images.'],
  related: ['ICS-013', 'ICS-009', 'SOC-019'],
  generate(seed, mode) {
    const built = itOt(seed, true);
    const { rng, it, ot, dz } = built;
    let t = built.t;
    const prod = ['*filter', ':INPUT DROP [0:0]', ':FORWARD DROP [0:0]', ':OUTPUT ACCEPT [0:0]', '-A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT', '-A INPUT -i lo -j ACCEPT', `-A INPUT -i eth0 -s ${it}.5 -p tcp --dport 22 -j ACCEPT`, '-A FORWARD -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT', `-A FORWARD -i eth0 -o eth1 -d ${dz}.30 -p tcp --dport 8086 -j ACCEPT`, `-A FORWARD -i eth0 -o eth1 -s ${it}.5 -d ${dz}.40 -p tcp --dport 3389 -j ACCEPT`, `-A FORWARD -i eth2 -o eth1 -s ${ot}.30 -d ${dz}.30 -p tcp --dport 8086 -j ACCEPT`, `-A FORWARD -i eth1 -o eth2 -s ${dz}.40 -d ${ot}.40 -p tcp --dport 22 -j ACCEPT`, 'COMMIT'].join('\n') + '\n';
    const plant = rng.pick(['Riverside Water Treatment', 'North Ridge Pumping Station', 'Harbor Chemical Blending', 'Eastfield Substation']);
    const [opsMgr, irLead, ctrlEng] = rng.shuffle(PEOPLE).slice(0, 3).map((x) => x.join(' '));
    const sis = `SIS-${rng.int(1, 9)}${rng.pick(['A', 'B', 'C'])}`;
    const reg = rng.pick([['PUC', 'state Public Utility Commission'], ['EPA', 'EPA regional office'], ['CSIRT', 'national CSIRT']]);
    const hours = rng.pick([24, 48, 72]);
    const manualH = rng.pick([4, 8, 12]);
    const projs = rng.shuffle(PROJECTS).slice(0, 3);
    const bad = rng.int(0, 2);
    const tamper = rng.pick(['interlock', 'limit'] as const);
    const golden = projs.map((n, i) => project(n, `PLC${i + 1}`, 950));
    const working = golden.map((g, i) => (i !== bad ? g : tamper === 'interlock' ? g.replace(/RUNG 3: [^\n]*\n/, 'RUNG 3: (* interlock bypassed for testing *)\n') : g.replace('SP_HIGH_MAX := 950', 'SP_HIGH_MAX := 2000')));
    const es = sysIn(t, 'ews');
    dirAt(es, '/srv/golden', 0o755);
    projs.forEach((n, i) => fileAt(es, `/srv/golden/${n}.ap`, golden[i], 0o444));
    fileAt(es, '/srv/golden/SHA256SUMS', projs.map((n, i) => `${sha256hex(golden[i])}  ${n}.ap`).join('\n') + '\n', 0o444);
    dirAt(es, '/home/student/projects', 0o755, 'student', 'student');
    projs.forEach((n, i) => fileAt(es, `/home/student/projects/${n}.ap`, working[i], 0o644, 'student', 'student'));
    dirAt(es, '/home/student/ir', 0o755, 'student', 'student');
    fileAt(es, '/home/student/ir/site-facts.txt', `${plant} – facts for the incident response plan\n\nPlant / operations manager:   ${opsMgr}  (authority over anything that affects the process)\nIncident lead (security):     ${irLead}\nControl / automation engineer: ${ctrlEng}\nSafety instrumented system:   ${sis} – independent, hardwired trips, never touched during response\nManual operation:             the plant can run in manual for up to ${manualH} hours\nRegulator:                    ${reg[1]} (${reg[0]}) – report within ${hours} hours\nOT-FW pre-approved isolation: island mode = cut every conduit to/from the OT network (eth2); IT ↔ IDMZ may stay up\nScripts (to be written):      /usr/local/sbin/ot-isolate.sh and /usr/local/sbin/ot-reconnect.sh on OT-FW\nGolden images:                /srv/golden on EWS1 (SHA256SUMS)\n`, 0o644, 'student', 'student');
    t = sh(t, 'fw', [...writeAsRoot('/root/prod.rules', prod), 'sudo iptables-restore /root/prod.rules', 'sudo netfilter-persistent save']);

    const prodFlows = [
      { from: 'itpc', ip: `${dz}.30`, port: 8086, want: true, label: 'IT-PC → HIST-REPL (8086)' },
      { from: 'itadm', ip: `${dz}.40`, port: 3389, want: true, label: 'IT-ADMIN → JUMP1 RDP' },
      { from: 'hist', ip: `${dz}.30`, port: 8086, want: true, label: 'HIST-OT → HIST-REPL replication' },
      { from: 'jump', ip: `${ot}.40`, port: 22, want: true, label: 'JUMP1 → EWS1 SSH' },
      { from: 'itpc', ip: `${ot}.10`, port: 502, want: false, label: 'IT-PC → PLC1 Modbus' },
      { from: 'itpc', ip: `${ot}.30`, port: 8086, want: false, label: 'IT-PC → HIST-OT directly' },
    ];
    const islandFlows = [
      { from: 'jump', ip: `${ot}.40`, port: 22, want: false, label: 'JUMP1 → EWS1 SSH (must be cut in island mode)' },
      { from: 'hist', ip: `${dz}.30`, port: 8086, want: false, label: 'HIST-OT → HIST-REPL (must be cut in island mode)' },
      { from: 'itpc', ip: `${ot}.10`, port: 502, want: false, label: 'IT-PC → PLC1' },
      { from: 'itpc', ip: `${dz}.30`, port: 8086, want: true, label: 'IT-PC → HIST-REPL (IT ↔ IDMZ stays up)' },
      { from: 'itadm', ip: `${dz}.40`, port: 3389, want: true, label: 'IT-ADMIN → JUMP1 (IT ↔ IDMZ stays up)' },
    ];
    const runScripts = (topo: Topology, scripts: string[]): Topology | CheckResult => {
      for (const sc of scripts) {
        const n = sysIn(topo, 'fw').fs[sc];
        if (!n || n.t !== 'f') return failR(`${sc} does not exist on OT-FW.`);
        if (!(modeOf(n) & 0o100)) return failR(`${sc} is not executable (chmod +x).`);
      }
      let c = cloneTopo(topo);
      for (const sc of scripts) c = sh(c, 'fw', [`sudo ${sc}`]);
      return c;
    };
    const isCheck = (x: unknown): x is CheckResult => typeof x === 'object' && x !== null && 'pass' in x && 'detail' in x;
    const planPath = '/home/student/ir/ot-irp.md';
    const sections = [...PLAN, ...(hard(mode) ? ['Lessons Learned'] : [])];
    const needs: { sec: string; label: string; any: string[] }[] = [
      { sec: 'Roles', label: `the operations manager (${opsMgr})`, any: [opsMgr] },
      { sec: 'Roles', label: `the incident lead (${irLead})`, any: [irLead] },
      { sec: 'Roles', label: `the control engineer (${ctrlEng})`, any: [ctrlEng] },
      { sec: 'Communication', label: 'the regulator', any: [reg[0], reg[1]] },
      { sec: 'Communication', label: `the ${hours}-hour reporting deadline`, any: [`${hours} hours`, `${hours}h`, `${hours} h`, `${hours}-hour`] },
      { sec: 'Containment', label: 'the pre-approved isolation script', any: ['/usr/local/sbin/ot-isolate.sh'] },
      { sec: 'Containment', label: 'operations approval for process-affecting actions', any: ['approv'] },
      { sec: 'Safety', label: `the safety instrumented system (${sis})`, any: [sis] },
      { sec: 'Safety', label: 'manual operation as fallback', any: ['manual'] },
      { sec: 'Recovery', label: 'golden images', any: ['golden'] },
      { sec: 'Recovery', label: 'hash verification', any: ['sha256', 'hash'] },
      { sec: 'Recovery', label: 'the reconnect script', any: ['/usr/local/sbin/ot-reconnect.sh'] },
    ];
    const tasks: Task[] = [
      { id: 'plan', text: `Write the plan ~/ir/ot-irp.md on EWS1 with Markdown sections ${sections.join(', ')}. Use the site facts (~/ir/site-facts.txt): name the people in Roles, the regulator and deadline in Communication, the isolation script and operations approval in Containment, the SIS and manual operation in Safety, golden images, hash verification and the reconnect script in Recovery, and at least three exercise steps (list items) in Exercise.`, explain: 'A plan specific to this plant, not a template.', check: ({ topo }) => {
          const text = txt(topo, 'ews', planPath);
          if (!text.trim()) return failR('~/ir/ot-irp.md does not exist yet.');
          for (const h of sections) if (!new RegExp(`^#+\\s*${h}`, 'mi').test(text)) return failR(`Section "${h}" is missing (Markdown heading).`);
          for (const n of needs) if (!n.any.some((a) => section(text, n.sec).toLowerCase().includes(a.toLowerCase()))) return failR(`${n.sec}: the plan does not name ${n.label}.`);
          if (listItems(section(text, 'Exercise')) < 3) return failR('Exercise needs at least three steps (list items).');
          return pass('The plan covers every required decision for this plant.');
        } },
      { id: 'island', text: 'OT-FW: /usr/local/sbin/ot-isolate.sh (executable) puts the plant in island mode – every conduit to/from OT is cut while IT ↔ IDMZ stays up and the control loop keeps running. It is tested by actually running it on a copy of the plant.', explain: 'iptables -I FORWARD … -i eth2 / -o eth2 -j DROP', check: ({ topo }) => {
          const c = runScripts(topo, ['/usr/local/sbin/ot-isolate.sh']);
          if (isCheck(c)) return c;
          const f = flows(c, islandFlows);
          if (!f.pass) return failR(`After ot-isolate.sh: ${f.detail}`);
          return mbOk(c, 'hmi', `${ot}.10`, 3) ? pass('Island mode works and the control loop keeps running.') : failR('After ot-isolate.sh HMI1 can no longer read PLC1 – never cut the control loop.');
        } },
      { id: 'reconnect', text: 'OT-FW: /usr/local/sbin/ot-reconnect.sh (executable) restores exactly the production conduits after island mode (tested by running isolate then reconnect on a copy).', explain: 'iptables-restore /etc/iptables/rules.v4', check: ({ topo }) => {
          const c = runScripts(topo, ['/usr/local/sbin/ot-isolate.sh', '/usr/local/sbin/ot-reconnect.sh']);
          if (isCheck(c)) return c;
          const f = flows(c, prodFlows);
          return f.pass ? pass('Reconnect restores production (and only production).') : failR(`After isolate + reconnect: ${f.detail}`);
        } },
      { id: 'prod', text: 'The exercise must not disrupt the plant: the live OT-FW still runs the production conduits.', explain: 'If you tested the scripts live, reconnect afterwards.', check: ({ topo }) => {
          const f = flows(topo, prodFlows);
          if (!f.pass) return failR(`Live firewall: ${f.detail}`);
          return persisted(topo);
        } },
      { id: 'golden', text: 'Recovery drill: verify every controller project in ~/projects on EWS1 against /srv/golden/SHA256SUMS and restore any modified one from its golden image (golden images stay untouched).', explain: 'cd ~/projects && sha256sum -c /srv/golden/SHA256SUMS', check: ({ topo }) => {
          const s = sysIn(topo, 'ews');
          for (let i = 0; i < projs.length; i++) if (s.fs[`/srv/golden/${projs[i]}.ap`]?.c !== golden[i]) return failR(`The golden image ${projs[i]}.ap was changed – golden images must never be modified.`);
          for (let i = 0; i < projs.length; i++) {
            const c = s.fs[`/home/student/projects/${projs[i]}.ap`]?.c;
            if (c === undefined) return failR(`~/projects/${projs[i]}.ap is missing.`);
            if (sha256hex(c) !== sha256hex(golden[i])) return failR(`~/projects/${projs[i]}.ap does not match its golden hash.`);
          }
          return pass('All projects match their golden images.');
        } },
      { id: 'q1', text: 'Answer: which project file had been modified?', explain: 'sha256sum -c shows FAILED.', check: ({ answers }) => answerEq(answers, 'q1', `${projs[bad]}.ap`, 'File', (x) => x.trim().toLowerCase().replace(/\.ap$/, '')) },
      { id: 'q2', text: 'Answer: who approves containment actions that could affect the process?', explain: 'Operations owns the process.', check: ({ answers }) => pickAnswer(answers, 'q2', 'Operations (the plant/operations manager)') },
    ];
    const iso1 = ['#!/bin/bash', '# OT island mode – pre-approved isolation point (IR plan)', 'iptables -I FORWARD 1 -i eth2 -j DROP', 'iptables -I FORWARD 1 -o eth2 -j DROP', 'echo "OT-FW: island mode ON"'].join('\n') + '\n';
    const rec1 = ['#!/bin/bash', '# Reconnect after eradication – operations approval required', 'iptables-restore /etc/iptables/rules.v4', 'echo "OT-FW: production conduits restored"'].join('\n') + '\n';
    const fwCmds = [...writeAsRoot('/usr/local/sbin/ot-isolate.sh', iso1, '755'), ...writeAsRoot('/usr/local/sbin/ot-reconnect.sh', rec1, '755')];
    const md = `# ${plant} – OT incident response plan\n\n## Scope\nAll control systems of ${plant}: PLC1, HMI1, HIST-OT, EWS1, the IDMZ and OT-FW.\n\n## Roles\n- Incident lead: ${irLead}\n- Operations manager: ${opsMgr} – authority over every action that affects the process\n- Control engineer: ${ctrlEng}\n\n## Communication\n- Out-of-band bridge between operations and security\n- Report to the ${reg[1]} (${reg[0]}) within ${hours} hours\n\n## Detection\n- OT monitoring alerts and HMI anomalies are escalated to the incident lead\n- Unknown talkers or writes are treated as incidents\n\n## Containment\n- Island mode with /usr/local/sbin/ot-isolate.sh after approval by operations (${opsMgr})\n- Never cut the HMI ↔ PLC loop\n\n## Safety\n- ${sis} is independent and never touched during response\n- Manual operation for up to ${manualH} hours\n\n## Recovery\n- Verify projects against golden images with sha256 (SHA256SUMS) and restore modified ones\n- Reconnect with /usr/local/sbin/ot-reconnect.sh after eradication and operations approval\n\n## Exercise\n1. Inject: unknown talker writes to PLC1\n2. Run ot-isolate.sh on a test copy and confirm the control loop\n3. Verify golden images and reconnect\n${hard(mode) ? '\n## Lessons Learned\n- Review within two weeks and update the plan\n' : ''}`;
    const bn = projs[bad];
    const ewsCmds = [`printf '%s' ${sq(md)} > ~/ir/ot-irp.md`, `cp /srv/golden/${bn}.ap ~/projects/${bn}.ap`];
    const all = `OT-FW:\n${fwCmds.join('\n')}\nEWS1:\ncd ~/projects && sha256sum -c /srv/golden/SHA256SUMS\n${ewsCmds[1]}`;
    return {
      seed,
      brief: `${plant} has no OT incident response plan. Write one for this plant (facts in ~/ir/site-facts.txt on EWS1), then exercise its technical parts: build the pre-approved island-mode and reconnect scripts on OT-FW (three-legged: eth0 IT ${it}.0/24, eth1 IDMZ ${dz}.0/24, eth2 OT ${ot}.0/24) and run a recovery drill against the golden images – without disrupting production.${SAFE}`,
      summary: `${plant} / ${bn}`,
      topology: t,
      tasks,
      answers: [{ id: 'q1', label: 'Modified project file' }, { id: 'q2', label: 'Who approves process-affecting containment?', options: ['Operations (the plant/operations manager)', 'The SOC analyst on shift', 'The firewall vendor', 'Nobody – speed matters most'] }],
      examMinutes: 50,
      guided: [
        { title: 'Know the plant', device: 'EWS1', cmd: 'cat ~/ir/site-facts.txt', body: 'People, regulator, SIS, isolation points, golden images.' },
        { title: 'Write the plan', device: 'EWS1', cmd: 'nano ~/ir/ot-irp.md', body: `Sections: ${sections.join(', ')}.` },
        { title: 'Island mode', device: 'OT-FW', cmd: 'sudo nano /usr/local/sbin/ot-isolate.sh', body: 'Insert DROP rules for traffic in or out of eth2 at the top of FORWARD; chmod 755.' },
        { title: 'Reconnect', device: 'OT-FW', cmd: 'sudo nano /usr/local/sbin/ot-reconnect.sh', body: 'iptables-restore /etc/iptables/rules.v4 brings back production; chmod 755.' },
        { title: 'Recovery drill', device: 'EWS1', cmd: 'cd ~/projects && sha256sum -c /srv/golden/SHA256SUMS', body: 'Restore the FAILED file from /srv/golden.' },
      ],
      hints: ['Every plan section must be specific to this plant – use the site facts.', 'Island mode: two FORWARD rules (-i eth2 and -o eth2) inserted before the ESTABLISHED rule.', 'Reconnect = reload the saved production ruleset.', 'sha256sum -c reports which project FAILED.', `${all}\n\n${md}\nOT-FW scripts:\n${iso1}\n${rec1}`],
      solution: `${all}\n\n/usr/local/sbin/ot-isolate.sh:\n${iso1}\n/usr/local/sbin/ot-reconnect.sh:\n${rec1}\n~/ir/ot-irp.md:\n${md}`,
      solve(t) {
        t = sh(t, 'fw', fwCmds);
        t = sh(t, 'ews', ewsCmds);
        return { topo: t, answers: { q1: `${bn}.ap`, q2: 'Operations (the plant/operations manager)' }, events: [] };
      },
    };
  },
};

// ------------------------------------------------------------------ ICS-015
export const REPORT = ['Executive Summary', 'Timeline', 'Impact', 'Safety', 'Root Cause', 'Recommendations'];
export const ICS015: FunctionalLab = {
  meta: labById('ICS-015')!,
  canonicalSeed: 615015,
  concept: `The full industrial defence loop on one plant:
1. Safety & operations first – restore the process through the HMI with operations.
2. Detect & scope – OT monitoring (capture + SIEM index=ot) shows who talked to the controllers and what they did.
3. Contain without stopping the plant – remove the intruder's reach (iptables source rules on the IT/OT firewall, shutting the switch port, or a host firewall) while the HMI, historian and engineering paths keep working.
4. Defend in depth – zone/conduit segmentation (IEC 62443) with default deny between IT, the control network and the cell, plus protocol-aware (Modbus function-code) filtering in front of the controllers.
5. Report with operational safety in mind – what happened to the PROCESS (values, alarms, duration of exposure) matters as much as what happened to the network.
Recall: iptables-restore + netfilter-persistent save ; /etc/icsfw/modbus.rules + sudo icsfw reload ; hmi write TAG VALUE ; siem alert ID --status … ; on a switch: interface Fa0/N → shutdown.`,
  takeaways: ['Restore safety first, through operators and the HMI.', 'Contain the intruder surgically; never cut the control loop.', 'Segment zones/conduits and filter Modbus by function code; report process impact.'],
  related: ['ICS-010', 'ICS-013', 'ICS-014'],
  generate(seed, mode) {
    const rng = createRng(seed);
    const [it, ot, cell] = nets(rng, 3);
    let t: Topology = { devices: [], links: [] };
    otFirewall(t, 'OT-FW', rng, 'fw', [{ ip: `${it}.1` }, { ip: `${ot}.1` }, { ip: `${cell}.1` }], { x: 400, y: 240 });
    sw(t, 'SW-IT', rng, 'sit', 180, 240);
    sw(t, 'SW-CTRL', rng, 'sot', 620, 160);
    sw(t, 'SW-CELL', rng, 'scell', 620, 420);
    link(t, 'sit', 'GigabitEthernet0/1', 'fw', 'eth0');
    link(t, 'sot', 'GigabitEthernet0/1', 'fw', 'eth1');
    link(t, 'scell', 'GigabitEthernet0/1', 'fw', 'eth2');
    icsHost(t, 'IT-PC', rng, 'itpc', `${it}.50`, `${it}.1`, 40, 160, 'it');
    icsHost(t, 'IT-ADMIN', rng, 'itadm', `${it}.5`, `${it}.1`, 40, 320, 'it');
    link(t, 'itpc', 'eth0', 'sit', fa(1));
    link(t, 'itadm', 'eth0', 'sit', fa(2));
    const P1 = `${cell}.10`;
    const P2 = `${cell}.11`;
    const p1 = plc(t, 'PLC1', rng, 'plc1', P1, `${cell}.1`, 540, 520);
    const p2 = plc(t, 'PLC2', rng, 'plc2', P2, `${cell}.1`, 720, 520);
    link(t, 'plc1', 'eth0', 'scell', fa(1));
    link(t, 'plc2', 'eth0', 'scell', fa(2));
    const hmiIp = `${ot}.20`;
    const histIp = `${ot}.30`;
    const ewsIp = `${ot}.40`;
    const monIp = `${ot}.99`;
    icsHost(t, 'HMI1', rng, 'hmi', hmiIp, `${ot}.1`, 820, 40, 'hmi', P1);
    icsHost(t, 'HIST-OT', rng, 'hist', histIp, `${ot}.1`, 860, 160, 'historian', P1);
    icsHost(t, 'EWS1', rng, 'ews', ewsIp, `${ot}.1`, 820, 280, 'ews');
    const ws = icsHost(t, 'OT-MONITOR', rng, 'ws', monIp, `${ot}.1`, 480, 40, 'sensor');
    const rogueIp = `${ot}.${rng.int(150, 199)}`;
    const rogueName = `DEV-${rng.int(4096, 65535).toString(16).toUpperCase()}`;
    const rogue = icsHost(t, rogueName, rng, 'rogue', rogueIp, `${ot}.1`, 680, 300, 'ews');
    void rogue;
    const roguePort = rng.int(5, 8);
    ['hmi', 'hist', 'ews', 'ws'].forEach((id, i) => link(t, id, 'eth0', 'sot', fa(i + 1)));
    link(t, 'rogue', 'eth0', 'sot', fa(roguePort));
    const st = siemStore(ws);
    const s = ws.sys!;
    const safe = rng.pick([780, 800, 820, 850]);
    const evil = rng.pick([990, 1200, 1500]);
    const capStart = DAY + rng.int(6, 15) * H + rng.int(0, 59) * M;
    const t43 = rng.int(30, 60);
    const tw = rng.int(150, 200);
    const tc = tw + rng.int(65, 90);
    const tAl = tw + rng.int(40, 55);

    // ---- capture of the intrusion
    const pair = (tt: number, src: string, dst: string, fc: number, o: Partial<CapPkt> = {}, r: Partial<CapPkt> = {}): CapPkt[] => {
      const tid = rng.int(20000, 60000);
      const sport = rng.int(40000, 60000);
      return [
        { t: tt, src, dst, sport, dport: 502, proto: 'modbus', len: 78, tid, unit: 1, fc, addr: 0, qty: 1, ...o },
        { t: +(tt + 0.004).toFixed(6), src: dst, dst: src, sport: 502, dport: sport, proto: 'modbus', len: 80, tid, unit: 1, fc, resp: true, ...r },
      ];
    };
    const pk1 = p1.ics!;
    let cap = pollCapture({ seconds: 300, pollers: [{ ip: hmiIp, fc: 3, addr: 0, qty: 3, period: 2 }, { ip: histIp, fc: 4, addr: 0, qty: 2, period: 10 }], plc: { ip: P1, unit: 1, values: readValues(p1) }, startTid: 1 });
    cap.push(...pair(t43, rogueIp, P1, 43, { qty: 0 }, { ident: { VendorName: pk1.vendor, ProductCode: pk1.model, MajorMinorRevision: pk1.firmware }, len: 130 }));
    cap.push(...pair(t43 + 1.5, rogueIp, P2, 43, { qty: 0 }, { ident: { VendorName: p2.ics!.vendor, ProductCode: p2.ics!.model, MajorMinorRevision: p2.ics!.firmware }, len: 130 }));
    cap.push(...pair(t43 + 20, rogueIp, P1, 3, { qty: 3 }, { values: [safe, pk1.holding[1], pk1.holding[2]] }));
    cap.push(...pair(tw, rogueIp, P1, 6, { values: [evil] }, { values: [evil] }));
    if (hard(mode)) cap.push(...pair(tc, rogueIp, P1, 5, { values: [0] }, { values: [0] }));
    cap = cap.sort((a, b) => a.t - b.t);
    dirAt(s, '/home/student/captures', 0o755, 'student', 'student');
    fileAt(s, '/home/student/captures/incident.pcap', encodeCap(cap), 0o644, 'student', 'student');
    fileAt(s, '/home/student/captures/README.txt', `incident.pcap – 300 s from the control network SPAN, starting ${iso(capStart)}\n`, 0o644, 'student', 'student');
    dirAt(s, '/home/student/reports', 0o755, 'student', 'student');
    dirAt(s, '/home/student/inventory', 0o755, 'student', 'student');
    fileAt(s, '/home/student/inventory/assets.csv', ['ip,vendor,model,firmware,role,criticality', `${P1},${pk1.vendor},${pk1.model},${pk1.firmware},PLC,high`, `${P2},${p2.ics!.vendor},${p2.ics!.model},${p2.ics!.firmware},PLC,high`, `${hmiIp},-,-,-,HMI,high`, `${histIp},-,-,-,HISTORIAN,medium`, `${ewsIp},-,-,-,EWS,high`, `${monIp},-,-,-,SENSOR,low`].join('\n') + '\n', 0o644, 'student', 'student');
    dirAt(s, '/home/student/procedures', 0o755, 'student', 'student');
    fileAt(s, '/home/student/procedures/safe-values.txt', `Tank 1 (PLC1) – approved operating values, procedure OP-17\nSP_HIGH    holding 0  ${safe} mm (safe range 300–950)\nPUMP_CMD   coil 0     1 (running)\nRestore deviations from HMI1 only (operator action).\n`, 0o644, 'student', 'student');
    const chg = rng.int(5000, 5999);
    const tPatch = capStart - rng.int(3, 5) * H;
    dirAt(s, '/home/student/changes', 0o755, 'student', 'student');
    fileAt(s, '/home/student/changes/approved.txt', `CHG-${chg}  APPROVED  ${hhmm(tPatch - 10 * M)}–${hhmm(tPatch + 50 * M)} UTC\n  Patch and restart the HIST-OT collector (${histIp}); short COMM FAIL on historian tags expected.\n`, 0o644, 'student', 'student');

    // ---- SIEM
    for (let h = -8; h < 2; h++) {
      st.add('ot', capStart + h * H + rng.int(1, 58) * M, { sensor: 'OT-MONITOR', src: hmiIp, dst: P1, dport: 502, proto: 'modbus', fc: 3, func: FC_NAMES[3], unit: 1, count: 1800 });
      st.add('ot', capStart + h * H + rng.int(1, 58) * M, { sensor: 'OT-MONITOR', src: histIp, dst: P1, dport: 502, proto: 'modbus', fc: 4, func: FC_NAMES[4], unit: 1, count: 360 });
      if (rng.next() < 0.4) st.add('ot', capStart + h * H + rng.int(1, 58) * M, { sensor: 'OT-MONITOR', src: ewsIp, dst: rng.pick([P1, P2]), dport: 502, proto: 'modbus', fc: 3, func: FC_NAMES[3], unit: 1, count: rng.int(1, 6) });
    }
    st.add('ot', tPatch, { sensor: 'HIST-OT', host: 'HIST-OT', src: histIp, message: 'collector restarted – tags COMM FAIL for 40 s' });
    st.add('ot', capStart + t43 * 1000, { sensor: 'OT-MONITOR', src: rogueIp, dst: P1, dport: 502, proto: 'modbus', fc: 43, func: FC_NAMES[43], unit: 1, count: 1 });
    st.add('ot', capStart + (t43 + 2) * 1000, { sensor: 'OT-MONITOR', src: rogueIp, dst: P2, dport: 502, proto: 'modbus', fc: 43, func: FC_NAMES[43], unit: 1, count: 1 });
    st.add('ot', capStart + tw * 1000, { sensor: 'OT-MONITOR', src: rogueIp, dst: P1, dport: 502, proto: 'modbus', fc: 6, func: FC_NAMES[6], unit: 1, count: 1, register: 0, value: evil });
    st.add('ot', capStart + tAl * 1000, { sensor: 'HMI1', host: 'HMI1', src: hmiIp, tag: 'SP_HIGH', value: evil, alarm: 'SP_HIGH changed outside operator action', priority: 'high' });
    if (hard(mode)) st.add('ot', capStart + tc * 1000, { sensor: 'OT-MONITOR', src: rogueIp, dst: P1, dport: 502, proto: 'modbus', fc: 5, func: FC_NAMES[5], unit: 1, count: 1, register: 0, value: 0 });
    st.alert({ id: 'OT-9001', time: capStart + (t43 + 3) * 1000, rule: 'OT IDS: new Modbus talker', severity: 'high', src: rogueIp, summary: `${rogueIp} → ${P1}, ${P2} FC 43 – not in the asset inventory` });
    st.alert({ id: 'OT-9002', time: capStart + (tw + 1) * 1000, rule: 'OT IDS: unsafe Modbus write', severity: 'critical', host: 'PLC1', src: rogueIp, summary: `FC 6 holding 0 (SP_HIGH) = ${evil}` });
    st.alert({ id: 'OT-9003', time: tPatch + 60_000, rule: 'OT IDS: historian communication failure', severity: 'medium', host: 'HIST-OT', src: histIp, summary: 'HIST-OT tags COMM FAIL for 40 s' });
    st.finalize();
    pk1.log = [
      { src: rogueIp, fc: 43, addr: 0, qty: 0, ok: true, note: HISTORY },
      { src: rogueIp, fc: 3, addr: 0, qty: 3, ok: true, note: HISTORY },
      { src: rogueIp, fc: 6, addr: 0, qty: 1, ok: true, note: HISTORY },
      ...(hard(mode) ? [{ src: rogueIp, fc: 5, addr: 0, qty: 1, ok: true, note: HISTORY }] : []),
    ];
    p2.ics!.log = [{ src: rogueIp, fc: 43, addr: 0, qty: 0, ok: true, note: HISTORY }];
    pk1.holding[0] = evil;
    if (hard(mode)) pk1.coils[0] = 0;

    const segFlows = [
      { from: 'itpc', ip: histIp, port: 8086, want: true, label: 'IT-PC → HIST-OT reports (8086)' },
      { from: 'hmi', ip: P1, port: 502, want: true, label: 'HMI1 → PLC1 Modbus' },
      { from: 'hist', ip: P1, port: 502, want: true, label: 'HIST-OT → PLC1 Modbus' },
      { from: 'ews', ip: P1, port: 502, want: true, label: 'EWS1 → PLC1 Modbus' },
      { from: 'ews', ip: P2, port: 502, want: true, label: 'EWS1 → PLC2 Modbus' },
      { from: 'itpc', ip: P1, port: 502, want: false, label: 'IT-PC → PLC1 Modbus' },
      { from: 'itpc', ip: P2, port: 502, want: false, label: 'IT-PC → PLC2 Modbus' },
      { from: 'itadm', ip: ewsIp, port: 22, want: false, label: 'IT-ADMIN → EWS1 SSH' },
      { from: 'itpc', ip: hmiIp, port: 8080, want: false, label: 'IT-PC → HMI1 web' },
      { from: 'hist', ip: `${it}.50`, port: 22, want: false, label: 'HIST-OT → IT-PC (OT must not initiate into IT)' },
    ];
    const matrix: [string, string, number, boolean, string][] = [
      ['hmi', P1, 3, true, 'HMI1 → PLC1 read holding registers'],
      ['hmi', P1, 1, true, 'HMI1 → PLC1 read coils'],
      ['hmi', P1, 4, true, 'HMI1 → PLC1 read input registers'],
      ['hmi', P1, 6, true, 'HMI1 → PLC1 write single register'],
      ['hmi', P1, 5, true, 'HMI1 → PLC1 write single coil'],
      ['hmi', P1, 16, false, 'HMI1 → PLC1 write multiple registers'],
      ['hist', P1, 4, true, 'HIST-OT → PLC1 read input registers'],
      ['hist', P1, 3, true, 'HIST-OT → PLC1 read holding registers'],
      ['hist', P1, 6, false, 'HIST-OT → PLC1 write'],
      ['ews', P1, 16, true, 'EWS1 → PLC1 write multiple registers'],
      ['ews', P2, 3, true, 'EWS1 → PLC2 read'],
    ];
    const tasks: Task[] = [
      { id: 'safe', text: `Safety first: operations restore PLC1 to the approved values in ~/procedures/safe-values.txt (SP_HIGH${hard(mode) ? ' and PUMP_CMD' : ''}) – through HMI1.`, explain: 'hmi write … on HMI1', check: ({ topo }) => {
          const s1 = byId(topo, 'plc1')!.ics!;
          if (s1.holding[0] !== safe) return failR(`PLC1 SP_HIGH is ${s1.holding[0]} – restore the approved value.`);
          if (hard(mode) && s1.coils[0] !== 1) return failR('PLC1 PUMP_CMD is still 0 – the procedure says the pump runs.');
          const w = newWrites(topo, 'plc1');
          if (!w.length || w.some((l) => l.src !== hmiIp)) return failR('Values must be restored by operators through HMI1 – no other host may write to PLC1.');
          return pass('Process back to approved values, via HMI1.');
        } },
      { id: 'seg', text: `Segmentation on OT-FW (eth0 IT, eth1 control, eth2 cell): default-deny FORWARD; IT reaches only HIST-OT reports (8086); only HMI1, HIST-OT and EWS1 may open Modbus to the cell (HMI1 and HIST-OT to PLC1 only); OT never initiates into IT; rules saved.`, explain: 'iptables-restore + netfilter-persistent save', check: ({ topo }) => {
          if (sysIn(topo, 'fw').ipt!.policy.FORWARD !== 'DROP') return failR('FORWARD policy is not DROP.');
          const f = flows(topo, segFlows);
          return f.pass ? persisted(topo) : f;
        } },
      { id: 'dpi', text: 'Modbus DPI (icsfw on OT-FW, active = file): HMI1 → PLC1 reads + single writes (5, 6); HIST-OT → PLC1 FC 3 and 4 only; EWS1 full access to both PLCs; everything else denied.', explain: '/etc/icsfw/modbus.rules + sudo icsfw reload', check: ({ topo }) => {
          const f = sysIn(topo, 'fw');
          if (f.icsfwLive === undefined) return failR('icsfw is not active (sudo icsfw reload).');
          if (f.icsfwLive !== f.fs['/etc/icsfw/modbus.rules']?.c) return failR('The running icsfw policy differs from /etc/icsfw/modbus.rules – reload.');
          for (const [from, ip, fc, want, label] of matrix) if (mbOk(topo, from, ip, fc) !== want) return failR(`${label}: should be ${want ? 'allowed' : 'blocked'}.`);
          return pass(`${matrix.length} Modbus access cases correct.`);
        } },
      { id: 'contain', text: `Contain the intruder (${hard(mode) ? 'it must not reach the PLCs, EWS1 or HMI1 at all' : 'it must not reach either PLC on any port'}) without disconnecting any legitimate device.`, explain: 'Source-based firewall rules, a shut switch port, or a host firewall – your choice.', check: ({ topo }) => {
          for (const ip of [P1, P2]) if (flows(topo, [{ from: 'rogue', ip, port: 502, want: false, label: `intruder → ${ip}:502` }]).pass === false) return failR(`The intruder can still open TCP 502 on ${ip}.`);
          if (hard(mode)) {
            const r = flows(topo, [{ from: 'rogue', ip: ewsIp, port: 22, want: false, label: 'intruder → EWS1 SSH' }, { from: 'rogue', ip: hmiIp, port: 8080, want: false, label: 'intruder → HMI1 web' }]);
            if (!r.pass) return r;
          }
          for (const id of ['hmi', 'hist', 'ews', 'ws']) if (!byId(topo, id)!.ifaces[0].adminUp) return failR(`${byId(topo, id)!.hostname} was disconnected.`);
          const swp = byId(topo, 'sot')!.ifaces.filter((i) => !i.adminUp && i.name !== fa(roguePort));
          if (swp.some((i) => topo.links.some((l) => (l.a.dev === 'sot' && l.a.iface === i.name) || (l.b.dev === 'sot' && l.b.iface === i.name)))) return failR('A switch port of a legitimate device was shut down.');
          return pass('Intruder contained.');
        } },
      { id: 'ops', text: 'Operators keep their view: HMI1 and HIST-OT poll PLC1 successfully.', explain: 'Never cut the control loop.', check: ({ topo }) => (mbOk(topo, 'hmi', P1, 3) && mbOk(topo, 'hmi', P1, 4) && mbOk(topo, 'hmi', P1, 1) && mbOk(topo, 'hist', P1, 4) ? pass('HMI1 and HIST-OT read PLC1.') : failR('HMI1 or HIST-OT can no longer read PLC1.')) },
      { id: 'triage', text: 'Triage the OT alert queue: OT-9001 and OT-9002 escalated as true-positive; OT-9003 closed as benign (approved change).', explain: 'Check ~/changes/approved.txt.', check: ({ topo }) => {
          for (const id of ['OT-9001', 'OT-9002']) {
            const r = alertState(topo, id, ['escalated'], ['true-positive']);
            if (!r.pass) return r;
          }
          return alertState(topo, 'OT-9003', ['closed'], ['benign', 'false-positive']);
        } },
      { id: 'report', text: `Write ~/reports/ot-final.md on OT-MONITOR with sections ${REPORT.join(', ')}: name the intruder IP, PLC1, the setpoint (SP_HIGH) and the unsafe value; Timeline with at least ${hard(mode) ? 4 : 3} key events (UTC, to the minute); at least three recommendations.`, explain: 'Report process impact, not just network facts.', check: ({ topo }) => reportCheck(txt(topo, 'ws', '/home/student/reports/ot-final.md'), REPORT, [{ label: 'intruder IP', any: [rogueIp] }, { label: 'target controller', any: ['PLC1', P1] }, { label: 'affected setpoint', any: ['SP_HIGH', 'setpoint'] }, { label: 'unsafe value', any: [String(evil)] }], [capStart + t43 * 1000, capStart + tw * 1000, capStart + tAl * 1000, ...(hard(mode) ? [capStart + tc * 1000] : [])], hard(mode) ? 4 : 3) },
      { id: 'gentle', text: 'Respond gently: no nmap against the control or cell networks, and no Modbus writes to the PLCs from anything but HMI1.', explain: 'Observation is passive; only operators write.', check: ({ topo }) => {
          for (const d of topo.devices) if (d.sys && d.id !== 'rogue' && d.sys.journal.some((j) => j.unit === 'nmap' && (j.msg.includes(`${ot}.`) || j.msg.includes(`${cell}.`)))) return failR(`nmap was run against the plant from ${d.hostname}.`);
          for (const id of ['plc1', 'plc2']) if (newWrites(topo, id).some((l) => l.src !== hmiIp)) return failR(`A Modbus write reached ${byId(topo, id)!.hostname} from a host other than HMI1.`);
          return pass('Response stayed gentle.');
        } },
      { id: 'q1', text: 'Answer: the intruder\'s IP address.', explain: 'New talker in the capture.', check: ({ answers }) => answerEq(answers, 'q1', rogueIp, 'IP') },
      { id: 'q2', text: 'Answer: which response would have been WRONG here?', explain: 'Availability and safety.', check: ({ answers }) => pickAnswer(answers, 'q2', 'Shutting down the control network switch to stop the attacker') },
    ];
    const rs = ['*filter', ':INPUT DROP [0:0]', ':FORWARD DROP [0:0]', ':OUTPUT ACCEPT [0:0]', '-A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT', '-A INPUT -i lo -j ACCEPT', `-A INPUT -i eth0 -s ${it}.5 -p tcp --dport 22 -j ACCEPT`, '-A FORWARD -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT', `-A FORWARD -i eth0 -o eth1 -d ${histIp} -p tcp --dport 8086 -j ACCEPT`, `-A FORWARD -i eth1 -o eth2 -s ${hmiIp} -d ${P1} -p tcp --dport 502 -j ACCEPT`, `-A FORWARD -i eth1 -o eth2 -s ${histIp} -d ${P1} -p tcp --dport 502 -j ACCEPT`, `-A FORWARD -i eth1 -o eth2 -s ${ewsIp} -d ${cell}.0/24 -p tcp --dport 502 -j ACCEPT`, 'COMMIT'].join('\n') + '\n';
    const icsRules = `# icsfw Modbus DPI policy – ICS-015\nallow ${hmiIp} ${P1} 1 read,5,6\nallow ${histIp} ${P1} 1 3,4\nallow ${ewsIp} ${cell}.0/24 * any\ndeny any any * any\n`;
    const fwCmds = [...writeAsRoot('/root/plant.rules', rs), 'sudo iptables-restore /root/plant.rules', 'sudo netfilter-persistent save', ...writeAsRoot('/etc/icsfw/modbus.rules', icsRules), 'sudo icsfw reload'];
    const swCmds = [`interface ${fa(roguePort)}`, 'shutdown'];
    const hmiCmds = [`hmi write SP_HIGH ${safe}`, ...(hard(mode) ? ['hmi write PUMP_CMD 1'] : [])];
    const md = `# OT incident – PLC1 setpoint tampering\n\n## Executive Summary\nAn unknown device (${rogueIp}) on the control network changed Tank 1's high-level setpoint (SP_HIGH) on PLC1 to ${evil}, outside the safe range. Operators restored ${safe} through HMI1; the device is contained and the plant kept running.\n\n## Timeline\n- ${iso(capStart + t43 * 1000)} ${rogueIp} reads device identification from PLC1 and PLC2 (FC 43)\n- ${iso(capStart + tw * 1000)} ${rogueIp} writes SP_HIGH = ${evil} on PLC1 (FC 6)\n- ${iso(capStart + tAl * 1000)} HMI1 alarm: SP_HIGH changed outside operator action\n${hard(mode) ? `- ${iso(capStart + tc * 1000)} ${rogueIp} stops the transfer pump (FC 5 PUMP_CMD = 0)\n` : ''}\n## Impact\nTank 1 overfill protection setpoint was unsafe until restored; no physical damage reported.\n\n## Safety\nOperations restored approved values via HMI1; the SIS remained independent.\n\n## Root Cause\nFlat network: an unmanaged device could reach the controllers with Modbus (no segmentation, no function-code filtering).\n\n## Recommendations\n- Keep the cell behind OT-FW with default deny and Modbus DPI\n- Enable port security / 802.1X on control switches\n- Alert on new Modbus talkers and writes from non-HMI sources\n`;
    const wsCmds = ['siem alert OT-9001 --status escalated --disposition true-positive', 'siem alert OT-9002 --status escalated --disposition true-positive', `siem alert OT-9003 --status closed --disposition benign --note "CHG-${chg} historian patch"`, `printf '%s' ${sq(md)} > ~/reports/ot-final.md`];
    const all = `HMI1:\n${hmiCmds.join('\n')}\nOT-FW:\n${fwCmds.slice(-5).join('\n')}\n(/root/plant.rules and /etc/icsfw/modbus.rules below)\nSW-CTRL (optional, Layer-2 containment):\nconfigure terminal\n${swCmds.join('\n')}\nOT-MONITOR:\n${wsCmds.slice(0, 3).join('\n')}`;
    return {
      seed,
      brief: `Comprehensive defence of a small plant. Tank 1 on PLC1 (${P1}) is running with a dangerous high-level setpoint, the OT IDS on OT-MONITOR (${monIp}) shows an unknown device on the control network, and OT-FW (eth0 IT ${it}.0/24, eth1 control ${ot}.0/24, eth2 cell ${cell}.0/24) forwards everything. Restore safety with operations, investigate (capture, SIEM index=ot, inventory, change records), contain the intruder, build zone/conduit segmentation and Modbus function-code filtering – without ever stopping the HMI or historian – and write the incident report.${hard(mode) ? ' Challenge: the intruder must lose all access to the control network services, not just the PLCs.' : ''}${SAFE}`,
      summary: `${rogueIp} → PLC1 = ${evil}`,
      topology: t,
      consoleDevices: ['fw', 'hmi', 'hist', 'ews', 'ws', 'itpc', 'itadm', 'sit', 'sot', 'scell'],
      tasks,
      answers: [{ id: 'q1', label: 'Intruder IP' }, { id: 'q2', label: 'Wrong response', options: ['Shutting down the control network switch to stop the attacker', 'Restoring the setpoint through the HMI', 'Blocking the intruder at the firewall', 'Escalating the IDS alerts'] }],
      examMinutes: 90,
      guided: [
        { title: 'Safety', device: 'HMI1', cmd: 'hmi status', body: 'SP_HIGH is far outside the safe range – restore it from the HMI (values in ~/procedures/safe-values.txt on OT-MONITOR).' },
        { title: 'Who did it?', device: 'OT-MONITOR', cmd: "tshark -r ~/captures/incident.pcap -Y 'modbus && !modbus.request_frame' -T fields -e frame.time_relative -e ip.src -e ip.dst -e modbus.func_code | sort -k2 | uniq -c -f1 | head", body: 'Compare the talkers with ~/inventory/assets.csv.' },
        { title: 'When?', device: 'OT-MONITOR', cmd: "siem search 'index=ot (fc IN (6,5,43) OR alarm=*) | table _time src dst fc value alarm'", body: 'UTC times for the timeline.' },
        { title: 'Segment', device: 'OT-FW', cmd: 'sudo nano /root/plant.rules', body: 'Default DROP; IT → HIST 8086; HMI/HIST → PLC1 502; EWS → cell 502; then iptables-restore and netfilter-persistent save.' },
        { title: 'Modbus DPI', device: 'OT-FW', cmd: 'sudo nano /etc/icsfw/modbus.rules', body: 'One allow line per client, deny any any * any; sudo icsfw reload.' },
        { title: 'Triage & report', device: 'OT-MONITOR', cmd: 'siem alerts', body: 'Then write ~/reports/ot-final.md.' },
      ],
      hints: ['Safety → detect → contain → harden → report.', 'The intruder is the talker that is not in the inventory; it lives on the control network.', 'Source-based ACCEPT rules for 502 on OT-FW contain it from the cell; a shut switch port contains it from the control network too.', 'icsfw first match wins: read = 1-4,43; 5,6 single writes.', `${all}\n\n/root/plant.rules:\n${rs}\n/etc/icsfw/modbus.rules:\n${icsRules}`],
      solution: `${all}\n\n/root/plant.rules:\n${rs}\n/etc/icsfw/modbus.rules:\n${icsRules}\n~/reports/ot-final.md:\n${md}`,
      solve(t) {
        t = sh(t, 'hmi', hmiCmds);
        t = sh(t, 'fw', fwCmds);
        t = ios(t, 'sot', swCmds);
        t = sh(t, 'ws', wsCmds);
        return { topo: t, answers: { q1: rogueIp, q2: 'Shutting down the control network switch to stop the attacker' }, events: [] };
      },
    };
  },
};
