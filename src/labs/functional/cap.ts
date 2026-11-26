// Final capstones (Phase 7): one continuous enterprise-to-plant network – internet, corporate LAN, IDMZ,
// control network and cell behind a five-legged zone firewall. CAP-001 builds and hardens it; CAP-002 is a
// live IT→OT intrusion on the production version of the same plant. Every host, event and capture is simulated.
import { createRng, type Rng } from '../../engine/rng';
import type { Topology } from '../../engine/types';
import { labById } from '../catalog';
import type { CheckResult, FunctionalLab, Task } from '../types';
import { byId, fa, hard, link, nets, pickAnswer } from './common';
import { answerEq, dirAt, failR, fileAt, linuxHost, pass, sh, sysIn, writeAsRoot } from './linuxCommon';
import { addService, icsHost, otFirewall, plc, readValues, sw, VENDORS } from './icsCommon';
import { flows } from './secCommon';
import { winHost, PEOPLE, samOf } from './windowsCommon';
import { actions, alertState, DAY, H, M, isolated, kv, siemStore, sq, WANS } from './socCommon';
import { HISTORY, REPORT, SAFE, hhmm, mbOk, newWrites, persisted, project, reportCheck, txt } from './ics3';
import { FC_NAMES } from '../../os/ics/model';
import { decodeCap, encodeCap, pollCapture, type CapPkt } from '../../os/ics/pcap';
import { iso } from '../../os/soc/siem';
import { sha256hex } from '../../os/linux/hash';
import { addUser, userByName } from '../../os/linux/sys';
import { syncAccountFiles } from '../../os/linux/cmdSystem';

type Flow = { from: string; ip: string; port: number; want: boolean; label: string };

/** The enterprise-to-plant network. ZONE-FW: eth0 internet, eth1 corporate, eth2 IDMZ, eth3 control, eth4 cell. */
function plantNet(seed: number) {
  const rng = createRng(seed);
  const [it, dz, ot, cell] = nets(rng, 4);
  const wan = rng.pick(WANS);
  const t: Topology = { devices: [], links: [] };
  otFirewall(t, 'ZONE-FW', rng, 'fw', [{ ip: `${wan}.1` }, { ip: `${it}.1` }, { ip: `${dz}.1` }, { ip: `${ot}.1` }, { ip: `${cell}.1` }], { x: 470, y: 260 });
  const zones: [string, string, string, number, number][] = [['snet', 'SW-INET', 'eth0', 470, 40], ['scorp', 'SW-CORP', 'eth1', 200, 260], ['sdz', 'SW-IDMZ', 'eth2', 470, 140], ['sot', 'SW-CTRL', 'eth3', 740, 260], ['scell', 'SW-CELL', 'eth4', 740, 460]];
  for (const [id, name, ifc, x, y] of zones) {
    sw(t, name, rng, id, x, y);
    link(t, id, 'GigabitEthernet0/1', 'fw', ifc);
  }
  const webIp = `${wan}.${rng.int(20, 60)}`;
  const c2Ip = `${wan}.${rng.int(100, 160)}`;
  const web = linuxHost(t, 'INET-WEB', rng, 'web', { ip: webIp, gw: `${wan}.1`, x: 330, y: -40 });
  addService(web, 'https', 443);
  const c2 = linuxHost(t, 'INET-C2', rng, 'c2', { ip: c2Ip, gw: `${wan}.1`, x: 610, y: -40 });
  addService(c2, 'https', 443);
  link(t, 'web', 'eth0', 'snet', fa(1));
  link(t, 'c2', 'eth0', 'snet', fa(2));
  const ws = linuxHost(t, 'SOC-WS', rng, 'ws', { kind: 'pc', ip: `${it}.5`, gw: `${it}.1`, x: 40, y: 140, users: [{ name: 'student', groups: ['sudo', 'adm'] }] });
  icsHost(t, 'IT-ADMIN', rng, 'itadm', `${it}.6`, `${it}.1`, 40, 260, 'it');
  link(t, 'ws', 'eth0', 'scorp', fa(1));
  link(t, 'itadm', 'eth0', 'scorp', fa(2));
  const users = rng.shuffle(PEOPLE).slice(0, 3).map(([f, l]) => samOf(f, l));
  [0, 1, 2].forEach((i) => {
    const d = winHost(t, `WKS-0${i + 1}`, rng, `e${i}`, { ip: `${it}.${21 + i}`, gw: `${it}.1`, x: 60 + i * 100, y: 400 });
    d.edr = { isolated: false, allow: [] };
    link(t, `e${i}`, d.ifaces[0].name, 'scorp', fa(3 + i));
  });
  const repl = icsHost(t, 'HIST-REPL', rng, 'repl', `${dz}.30`, `${dz}.1`, 380, 120, 'it');
  addService(repl, 'historian-web', 8086, 'tcp');
  icsHost(t, 'JUMP1', rng, 'jump', `${dz}.40`, `${dz}.1`, 560, 120, 'jump');
  link(t, 'repl', 'eth0', 'sdz', fa(1));
  link(t, 'jump', 'eth0', 'sdz', fa(2));
  const P1 = `${cell}.10`;
  const P2 = `${cell}.11`;
  const vend = rng.shuffle(VENDORS).slice(0, 2);
  const p1 = plc(t, 'PLC1', rng, 'plc1', P1, `${cell}.1`, 660, 560, { ...vend[0] });
  const p2 = plc(t, 'PLC2', rng, 'plc2', P2, `${cell}.1`, 820, 560, { ...vend[1] });
  link(t, 'plc1', 'eth0', 'scell', fa(1));
  link(t, 'plc2', 'eth0', 'scell', fa(2));
  icsHost(t, 'HMI1', rng, 'hmi', `${ot}.20`, `${ot}.1`, 900, 160, 'hmi', P1);
  icsHost(t, 'HIST-OT', rng, 'hist', `${ot}.30`, `${ot}.1`, 940, 260, 'historian', P1);
  const ews = icsHost(t, 'EWS1', rng, 'ews', `${ot}.40`, `${ot}.1`, 900, 360, 'ews');
  ews.edr = { isolated: false, allow: [] };
  icsHost(t, 'OT-SENSOR', rng, 'tap', `${ot}.99`, `${ot}.1`, 740, 380, 'sensor');
  ['hmi', 'hist', 'ews', 'tap'].forEach((id, i) => link(t, id, 'eth0', 'sot', fa(i + 1)));
  const ip = { web: webIp, c2: c2Ip, ws: `${it}.5`, itadm: `${it}.6`, repl: `${dz}.30`, jump: `${dz}.40`, hmi: `${ot}.20`, hist: `${ot}.30`, ews: `${ot}.40`, tap: `${ot}.99`, P1, P2 };
  return { t, rng, it, dz, ot, cell, wan, ip, users, p1, p2, ws };
}
type Net = ReturnType<typeof plantNet>;

/** The approved production ruleset. `weakJump` reproduces the over-broad jump-host conduit used in CAP-002. */
function prodRules(n: Net, weakJump = false) {
  const { it, cell, ip } = n;
  return ['*filter', ':INPUT DROP [0:0]', ':FORWARD DROP [0:0]', ':OUTPUT ACCEPT [0:0]', '-A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT', '-A INPUT -i lo -j ACCEPT', `-A INPUT -i eth1 -s ${ip.itadm} -p tcp --dport 22 -j ACCEPT`, '-A FORWARD -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT', `-A FORWARD -i eth1 -o eth0 -s ${it}.0/24 -p tcp --dport 443 -j ACCEPT`, `-A FORWARD -i eth1 -o eth2 -s ${it}.0/24 -d ${ip.repl} -p tcp --dport 8086 -j ACCEPT`, `-A FORWARD -i eth1 -o eth2 -s ${weakJump ? `${it}.0/24` : ip.itadm} -d ${ip.jump} -p tcp --dport 22 -j ACCEPT`, `-A FORWARD -i eth3 -o eth2 -s ${ip.hist} -d ${ip.repl} -p tcp --dport 8086 -j ACCEPT`, `-A FORWARD -i eth2 -o eth3 -s ${ip.jump} -d ${ip.ews} -p tcp --dport 22 -j ACCEPT`, `-A FORWARD -i eth3 -o eth4 -s ${ip.hmi} -d ${ip.P1} -p tcp --dport 502 -j ACCEPT`, `-A FORWARD -i eth3 -o eth4 -s ${ip.hist} -d ${ip.P1} -p tcp --dport 502 -j ACCEPT`, `-A FORWARD -i eth3 -o eth4 -s ${ip.ews} -d ${cell}.0/24 -p tcp --dport 502 -j ACCEPT`, 'COMMIT'].join('\n') + '\n';
}
const icsRules = (n: Net) => `# icsfw Modbus DPI policy – cell conduit\nallow ${n.ip.hmi} ${n.ip.P1} 1 read,5,6\nallow ${n.ip.hist} ${n.ip.P1} 1 3,4\nallow ${n.ip.ews} ${n.cell}.0/24 * any\ndeny any any * any\n`;
function prodFlows(n: Net, extra: boolean): Flow[] {
  const { ip } = n;
  return [
    { from: 'e0', ip: ip.web, port: 443, want: true, label: 'WKS-01 → internet web (443)' },
    { from: 'e1', ip: ip.repl, port: 8086, want: true, label: 'WKS-02 → HIST-REPL reports (8086)' },
    { from: 'itadm', ip: ip.jump, port: 22, want: true, label: 'IT-ADMIN → JUMP1 SSH' },
    { from: 'hist', ip: ip.repl, port: 8086, want: true, label: 'HIST-OT → HIST-REPL replication (OT pushes out)' },
    { from: 'jump', ip: ip.ews, port: 22, want: true, label: 'JUMP1 → EWS1 SSH' },
    { from: 'hmi', ip: ip.P1, port: 502, want: true, label: 'HMI1 → PLC1 Modbus' },
    { from: 'hist', ip: ip.P1, port: 502, want: true, label: 'HIST-OT → PLC1 Modbus' },
    { from: 'ews', ip: ip.P2, port: 502, want: true, label: 'EWS1 → PLC2 Modbus' },
    { from: 'e0', ip: ip.hist, port: 8086, want: false, label: 'WKS-01 → HIST-OT directly (must go via the IDMZ replica)' },
    { from: 'e0', ip: ip.P1, port: 502, want: false, label: 'WKS-01 → PLC1 Modbus' },
    { from: 'e0', ip: ip.jump, port: 22, want: false, label: 'WKS-01 → JUMP1 (only IT-ADMIN)' },
    { from: 'itadm', ip: ip.ews, port: 22, want: false, label: 'IT-ADMIN → EWS1 directly (must use JUMP1)' },
    { from: 'repl', ip: ip.hist, port: 8086, want: false, label: 'HIST-REPL → HIST-OT (the IDMZ must not initiate into OT)' },
    { from: 'hist', ip: ip.web, port: 443, want: false, label: 'HIST-OT → internet' },
    { from: 'jump', ip: ip.P1, port: 502, want: false, label: 'JUMP1 → PLC1 Modbus' },
    { from: 'hmi', ip: ip.P2, port: 502, want: false, label: 'HMI1 → PLC2 (HMI1 only operates PLC1)' },
    { from: 'web', ip: ip.jump, port: 22, want: false, label: 'internet → JUMP1 SSH' },
    ...(extra
      ? [
          { from: 'ews', ip: ip.web, port: 443, want: false, label: 'EWS1 → internet' },
          { from: 'repl', ip: ip.web, port: 443, want: false, label: 'HIST-REPL → internet (the IDMZ has no internet access)' },
          { from: 'web', ip: ip.repl, port: 8086, want: false, label: 'internet → HIST-REPL' },
        ]
      : []),
  ];
}
const DPI: [string, 'P1' | 'P2', number, boolean, string][] = [
  ['hmi', 'P1', 3, true, 'HMI1 → PLC1 read holding registers'],
  ['hmi', 'P1', 1, true, 'HMI1 → PLC1 read coils'],
  ['hmi', 'P1', 6, true, 'HMI1 → PLC1 write single register'],
  ['hmi', 'P1', 5, true, 'HMI1 → PLC1 write single coil'],
  ['hmi', 'P1', 16, false, 'HMI1 → PLC1 write multiple registers'],
  ['hist', 'P1', 4, true, 'HIST-OT → PLC1 read input registers'],
  ['hist', 'P1', 3, true, 'HIST-OT → PLC1 read holding registers'],
  ['hist', 'P1', 6, false, 'HIST-OT → PLC1 write'],
  ['ews', 'P1', 16, true, 'EWS1 → PLC1 write multiple registers'],
  ['ews', 'P2', 3, true, 'EWS1 → PLC2 read'],
];
function dpiCheck(topo: Topology, n: Net): CheckResult {
  const f = sysIn(topo, 'fw');
  if (f.icsfwLive === undefined) return failR('icsfw is not active on ZONE-FW (sudo icsfw reload).');
  if (f.icsfwLive !== f.fs['/etc/icsfw/modbus.rules']?.c) return failR('The running icsfw policy differs from /etc/icsfw/modbus.rules – reload.');
  for (const [from, p, fc, want, label] of DPI) if (mbOk(topo, from, n.ip[p], fc) !== want) return failR(`${label}: should be ${want ? 'allowed' : 'blocked'}.`);
  return pass(`${DPI.length} Modbus access cases correct.`);
}
function gentle(topo: Topology, n: Net): CheckResult {
  for (const d of topo.devices) if (d.sys && d.sys.journal.some((j) => j.unit === 'nmap' && [n.ot, n.cell, n.dz].some((z) => j.msg.includes(`${z}.`)))) return failR(`nmap was run against the plant from ${d.hostname} – never scan a live control system.`);
  for (const id of ['plc1', 'plc2']) if (newWrites(topo, id).some((l) => l.src !== n.ip.hmi)) return failR(`A Modbus write reached ${byId(topo, id)!.hostname} from a host other than HMI1.`);
  return pass('No scans of the plant, no writes except by operators.');
}
/** Passive SPAN capture of the control network (HMI/historian polling, EWS identification and reads). */
function spanCapture(n: Net, seconds: number, rng: Rng): CapPkt[] {
  const { ip, p1, p2 } = n;
  let pk = pollCapture({ seconds, pollers: [{ ip: ip.hmi, fc: 3, addr: 0, qty: 3, period: 2 }, { ip: ip.hist, fc: 4, addr: 0, qty: 2, period: 10 }, { ip: ip.ews, fc: 3, addr: 0, qty: 8, period: 30 }], plc: { ip: ip.P1, unit: 1, values: readValues(p1) }, startTid: 1 });
  pk = pk.concat(pollCapture({ seconds, pollers: [{ ip: ip.ews, fc: 3, addr: 0, qty: 8, period: 30 }], plc: { ip: ip.P2, unit: 1, values: readValues(p2) }, startTid: 5000 }));
  [p1, p2].forEach((p, i) => {
    const plcIp = i ? ip.P2 : ip.P1;
    const t0 = 0.4 + i * 0.05;
    const sp = rng.int(41000, 45000);
    pk.push({ t: t0, src: ip.ews, dst: plcIp, sport: sp, dport: 502, proto: 'modbus', len: 78, tid: 900 + i, unit: 1, fc: 43, addr: 0, qty: 0 });
    pk.push({ t: t0 + 0.003, src: plcIp, dst: ip.ews, sport: 502, dport: sp, proto: 'modbus', len: 130, tid: 900 + i, unit: 1, fc: 43, resp: true, ident: { VendorName: p.ics!.vendor, ProductCode: p.ics!.model, MajorMinorRevision: p.ics!.firmware } });
  });
  return pk.sort((a, b) => a.t - b.t);
}

// ------------------------------------------------------------------ CAP-001
export const CAP001: FunctionalLab = {
  meta: labById('CAP-001')!,
  canonicalSeed: 701001,
  concept: `Capstone 1 – everything from Network+ to GICSP on one plant. A greenfield site has been cabled: internet, corporate LAN, industrial DMZ, control network and the controller cell all hang off one five-legged zone firewall (ZONE-FW) that currently forwards everything. You build the IEC 62443 zones and conduits, protocol-aware filtering, host hardening and the asset inventory.
Design rules (from ICS-008/009/010, SEC-005):
• Default deny everywhere (INPUT and FORWARD); every conduit is explicit, scoped by interface, source, destination and port; management only from IT-ADMIN.
• Corporate users: web (443) to the internet and historian reports from the IDMZ replica only.
• Remote engineering: IT-ADMIN → JUMP1 (IDMZ) → EWS1, nothing direct.
• Data out: HIST-OT pushes to HIST-REPL; nothing in the IDMZ or IT initiates into OT; OT has no internet.
• Cell: only HMI1/HIST-OT (to PLC1) and EWS1 (to both PLCs) may open Modbus; icsfw limits function codes per client.
• Defence in depth: EWS1 also gets its own host firewall – the zone firewall cannot filter traffic inside the control network.
• Inventory passively from the SPAN capture; never scan the plant.
Tools: iptables-restore, netfilter-persistent save, /etc/icsfw/modbus.rules + icsfw reload, ufw, tshark.`,
  takeaways: ['Zones and conduits = default deny + explicit, scoped conduits.', 'Layer controls: zone firewall, protocol DPI, host firewall.', 'Build the inventory passively – it is the basis for every later detection.'],
  related: ['ICS-009', 'ICS-010', 'CAP-002'],
  generate(seed, mode) {
    const n = plantNet(seed);
    const { t, rng, ip, p1, p2 } = n;
    const ts = sysIn(t, 'tap');
    dirAt(ts, '/home/student/captures', 0o755, 'student', 'student');
    fileAt(ts, '/home/student/captures/span.pcap', encodeCap(spanCapture(n, 120, rng)), 0o644, 'student', 'student');
    dirAt(ts, '/home/student/inventory', 0o755, 'student', 'student');
    fileAt(ts, '/home/student/inventory/criticality.txt', 'Site criticality rules:\n- Controllers (PLC): high\n- Operator HMI: high\n- Engineering workstation (EWS): high\n- Historian: medium\n', 0o644, 'student', 'student');
    dirAt(sysIn(t, 'itadm'), '/home/student/design', 0o755, 'student', 'student');
    fileAt(sysIn(t, 'itadm'), '/home/student/design/conduits.txt', `Approved conduits (ZONE-FW: eth0 internet ${n.wan}.0/24, eth1 corporate ${n.it}.0/24, eth2 IDMZ ${n.dz}.0/24, eth3 control ${n.ot}.0/24, eth4 cell ${n.cell}.0/24)\n1. corporate → internet        TCP 443\n2. corporate → HIST-REPL ${ip.repl}  TCP 8086 (reports)\n3. IT-ADMIN ${ip.itadm} → JUMP1 ${ip.jump}  TCP 22\n4. HIST-OT ${ip.hist} → HIST-REPL  TCP 8086 (replication push)\n5. JUMP1 → EWS1 ${ip.ews}  TCP 22\n6. HMI1 ${ip.hmi} and HIST-OT → PLC1 ${ip.P1}  TCP 502\n7. EWS1 → PLC1, PLC2 ${ip.P2}  TCP 502\nZONE-FW management: SSH from IT-ADMIN only.\nModbus function codes: HMI1 reads + 5,6 ; HIST-OT 3,4 ; EWS1 any. Everything else: denied.\nEWS1 host firewall: inbound SSH from JUMP1 only.\n`, 0o644, 'student', 'student');
    const fl = prodFlows(n, hard(mode));
    const want: Record<string, { v?: string[]; role: string; crit: string }> = {
      [ip.P1]: { v: [p1.ics!.vendor, p1.ics!.model, p1.ics!.firmware], role: 'PLC', crit: 'high' },
      [ip.P2]: { v: [p2.ics!.vendor, p2.ics!.model, p2.ics!.firmware], role: 'PLC', crit: 'high' },
      [ip.hmi]: { role: 'HMI', crit: 'high' },
      [ip.hist]: { role: 'HISTORIAN', crit: 'medium' },
      [ip.ews]: { role: 'EWS', crit: 'high' },
    };
    const tasks: Task[] = [
      { id: 'zones', text: 'ZONE-FW: INPUT and FORWARD default DROP and every approved conduit in ~/design/conduits.txt (on IT-ADMIN) works while everything else between zones is blocked – tested with real connections; rules saved.', challengeText: 'ZONE-FW implements exactly the approved conduits (default deny, saved).', explain: 'iptables-restore a scoped ruleset, then netfilter-persistent save.', check: ({ topo }) => {
          const p = sysIn(topo, 'fw').ipt!.policy;
          if (p.INPUT !== 'DROP' || p.FORWARD !== 'DROP') return failR(`Default policies: INPUT ${p.INPUT}, FORWARD ${p.FORWARD} – both must be DROP.`);
          const f = flows(topo, fl);
          return f.pass ? persisted(topo) : f;
        } },
      { id: 'mgmt', text: 'ZONE-FW management: SSH to the firewall only from IT-ADMIN.', explain: 'INPUT chain, -s IT-ADMIN --dport 22.', check: ({ topo }) => flows(topo, [{ from: 'itadm', ip: `${n.it}.1`, port: 22, want: true, label: 'IT-ADMIN → ZONE-FW SSH' }, { from: 'e2', ip: `${n.it}.1`, port: 22, want: false, label: 'WKS-03 → ZONE-FW SSH' }, { from: 'hmi', ip: `${n.ot}.1`, port: 22, want: false, label: 'HMI1 → ZONE-FW SSH' }]) },
      { id: 'dpi', text: 'Cell conduit Modbus DPI (icsfw active = file): HMI1 → PLC1 reads + 5, 6; HIST-OT → PLC1 FC 3, 4; EWS1 → both PLCs any; deny the rest.', explain: '/etc/icsfw/modbus.rules + sudo icsfw reload', check: ({ topo }) => dpiCheck(topo, n) },
      { id: 'host', text: 'EWS1 host firewall: inbound SSH only from JUMP1; nothing else on the control network can reach EWS1; EWS1 can still program the PLCs.', explain: 'ufw default deny incoming ; ufw allow from JUMP1 to any port 22 ; ufw enable', check: ({ topo }) => {
          const f = flows(topo, [{ from: 'jump', ip: ip.ews, port: 22, want: true, label: 'JUMP1 → EWS1 SSH' }, { from: 'hmi', ip: ip.ews, port: 22, want: false, label: 'HMI1 → EWS1 SSH (same segment – only a host firewall can stop it)' }, { from: 'tap', ip: ip.ews, port: 22, want: false, label: 'OT-SENSOR → EWS1 SSH' }]);
          if (!f.pass) return f;
          return mbOk(topo, 'ews', ip.P1, 3) ? pass('EWS1 hardened and still able to reach the PLCs.') : failR('EWS1 can no longer reach PLC1.');
        } },
      { id: 'inv', text: 'On OT-SENSOR write ~/inventory/assets.csv (header ip,vendor,model,firmware,role,criticality) from the SPAN capture: one row per control/cell device; vendor fields from the identification responses ("-" for hosts); roles PLC, HMI, HISTORIAN, EWS; criticality per ~/inventory/criticality.txt.', explain: 'tshark -q -z conv,ip ; FC 43 responses with -V ; polling behaviour gives the roles.', check: ({ topo }) => {
          const ls = txt(topo, 'tap', '/home/student/inventory/assets.csv').split('\n').map((x) => x.trim()).filter((x) => x && !x.startsWith('#'));
          if (!/^ip,vendor,model,firmware,role,criticality$/i.test(ls[0] ?? '')) return failR('Header must be ip,vendor,model,firmware,role,criticality.');
          const rows = Object.fromEntries(ls.slice(1).map((l) => l.split(',').map((x) => x.trim())).map((r) => [r[0], r]));
          for (const [addr, w] of Object.entries(want)) {
            const r = rows[addr];
            if (!r) return failR(`${addr} is missing from the inventory.`);
            if (w.v && (r[1] !== w.v[0] || r[2] !== w.v[1] || r[3] !== w.v[2])) return failR(`${addr}: vendor/model/firmware do not match its identification response.`);
            if ((r[4] ?? '').toUpperCase() !== w.role) return failR(`${addr}: role "${r[4] ?? ''}" is wrong.`);
            if ((r[5] ?? '').toLowerCase() !== w.crit) return failR(`${addr}: criticality "${r[5] ?? ''}" does not follow the site rules.`);
          }
          const extra = Object.keys(rows).filter((a) => !want[a]);
          return extra.length ? failR(`Not a device seen in the capture: ${extra.join(', ')}.`) : pass('Inventory complete and accurate.');
        } },
      { id: 'gentle', text: 'Work gently: no nmap against the IDMZ, control or cell networks and no Modbus writes to the PLCs.', explain: 'Validate with single connections; inventory passively.', check: ({ topo }) => gentle(topo, n) },
      { id: 'q1', text: 'Answer: which IEC 62443 foundational requirement do zones and conduits implement?', explain: 'FR5.', check: ({ answers }) => pickAnswer(answers, 'q1', 'FR5 Restricted data flow') },
      { id: 'q2', text: 'Answer: why does HIST-OT push to the IDMZ instead of corporate users reading HIST-OT?', explain: 'Direction of initiation.', check: ({ answers }) => pickAnswer(answers, 'q2', 'Nothing outside the OT zone ever initiates a connection into it') },
    ];
    const rs = prodRules(n);
    const fwCmds = [...writeAsRoot('/root/zones.rules', rs), 'sudo iptables-restore /root/zones.rules', 'sudo netfilter-persistent save', ...writeAsRoot('/etc/icsfw/modbus.rules', icsRules(n)), 'sudo icsfw reload'];
    const ewsCmds = ['sudo ufw default deny incoming', `sudo ufw allow from ${ip.jump} to any port 22 proto tcp`, 'sudo ufw enable'];
    const csv = ['ip,vendor,model,firmware,role,criticality', `${ip.P1},${p1.ics!.vendor},${p1.ics!.model},${p1.ics!.firmware},PLC,high`, `${ip.P2},${p2.ics!.vendor},${p2.ics!.model},${p2.ics!.firmware},PLC,high`, `${ip.hmi},-,-,-,HMI,high`, `${ip.hist},-,-,-,HISTORIAN,medium`, `${ip.ews},-,-,-,EWS,high`];
    const tapCmds = [`printf '%s\\n' ${csv.map(sq).join(' ')} > ~/inventory/assets.csv`];
    const all = `ZONE-FW:\n/root/zones.rules:\n${rs}sudo iptables-restore /root/zones.rules\nsudo netfilter-persistent save\n/etc/icsfw/modbus.rules:\n${icsRules(n)}sudo icsfw reload\nEWS1:\n${ewsCmds.join('\n')}\nOT-SENSOR ~/inventory/assets.csv:\n${csv.join('\n')}`;
    return {
      seed,
      brief: `Capstone 1. A new site is cabled and ZONE-FW (eth0 internet ${n.wan}.0/24, eth1 corporate ${n.it}.0/24, eth2 IDMZ ${n.dz}.0/24, eth3 control ${n.ot}.0/24, eth4 cell ${n.cell}.0/24) forwards everything. Before the plant goes live, implement the approved design in ~/design/conduits.txt on IT-ADMIN: zones and conduits with default deny, firewall management from IT-ADMIN only, Modbus function-code filtering for the cell, a host firewall on EWS1, and a passive asset inventory on OT-SENSOR. Validate with single, gentle connections.${hard(mode) ? ' Challenge: the IDMZ and OT have no internet access and nothing from the internet reaches the IDMZ.' : ''}${SAFE}`,
      summary: `${n.it}/${n.dz}/${n.ot}/${n.cell}`,
      topology: t,
      consoleDevices: ['fw', 'ws', 'itadm', 'jump', 'repl', 'hmi', 'hist', 'ews', 'tap', 'snet', 'scorp', 'sdz', 'sot', 'scell'],
      tasks,
      answers: [{ id: 'q1', label: 'IEC 62443 requirement', options: ['FR5 Restricted data flow', 'FR1 Identification and authentication control', 'FR4 Data confidentiality', 'FR7 Resource availability'] }, { id: 'q2', label: 'Why push to the IDMZ?', options: ['Nothing outside the OT zone ever initiates a connection into it', 'Push is faster than pull', 'The replica has more disk space', 'Historians cannot answer queries'] }],
      examMinutes: 120,
      guided: [
        { title: 'Read the design', device: 'IT-ADMIN', cmd: 'cat ~/design/conduits.txt', body: 'Seven conduits, management from IT-ADMIN, DPI and host-firewall rules.' },
        { title: 'Interfaces', device: 'ZONE-FW', cmd: 'ip -br addr', body: 'eth0 internet … eth4 cell – every rule is scoped with -i/-o.' },
        { title: 'Zones and conduits', device: 'ZONE-FW', cmd: 'sudo nano /root/zones.rules', body: 'Default DROP, ESTABLISHED/RELATED, INPUT SSH from IT-ADMIN, one FORWARD ACCEPT per conduit; iptables-restore; netfilter-persistent save.' },
        { title: 'Modbus DPI', device: 'ZONE-FW', cmd: 'sudo nano /etc/icsfw/modbus.rules', body: 'allow lines per client, deny any any * any, sudo icsfw reload.' },
        { title: 'Host firewall', device: 'EWS1', cmd: ewsCmds.join(' ; '), body: 'The zone firewall never sees HMI1 → EWS1 traffic – only the host can stop it.' },
        { title: 'Inventory', device: 'OT-SENSOR', cmd: "tshark -r ~/captures/span.pcap -Y 'modbus.func_code == 43 && modbus.request_frame' -V", body: 'Identity from FC 43 responses; roles from polling behaviour (-q -z conv,ip).' },
      ],
      hints: ['Translate each design line into one scoped rule; default deny does the rest.', 'Replication is initiated by HIST-OT (eth3 → eth2); remote access is eth1 → eth2 → eth3 in two hops.', 'icsfw: read = 1-4,43; 5,6 single writes; first match wins.', 'ufw rules only matter after ufw enable.', all],
      solution: all,
      solve(t) {
        t = sh(t, 'fw', fwCmds);
        t = sh(t, 'ews', ewsCmds);
        t = sh(t, 'tap', tapCmds);
        return { topo: t, answers: { q1: 'FR5 Restricted data flow', q2: 'Nothing outside the OT zone ever initiates a connection into it' }, events: [] };
      },
    };
  },
};

// ------------------------------------------------------------------ CAP-002
const CAP_REPORT = REPORT;
export const CAP002: FunctionalLab = {
  meta: labById('CAP-002')!,
  canonicalSeed: 702002,
  concept: `Capstone 2 – a live IT→OT intrusion on the production plant from Capstone 1. Everything from SOC-020 and ICS-013/014/015 in one incident:
1. Safety first – operators restore the process through HMI1 (procedure on HMI1).
2. Preserve volatile OT evidence – save and hash the OT-SENSOR ring buffer.
3. Investigate across IT and OT – SIEM indexes email, edr, fw, linux, ot on SOC-WS; pivot on host, account, source IP and time from the phishing e-mail to the PLC write.
4. Contain every layer without stopping the plant – the endpoint (EDR), the C2 (ZONE-FW), the path into the IDMZ (the over-broad conduit), the abused account on every host where it was used.
5. Eradicate and recover – the attacker changed controller logic on EWS1: restore it from the golden images and verify by hash.
6. Report – executives and engineers, with process impact and a UTC timeline.
Never: scan the plant, write to a PLC from anywhere but the HMI, isolate the HMI/historian or cut the control loop.`,
  takeaways: ['Safety → evidence → scope → contain → recover → report.', 'An over-broad conduit is as bad as no conduit – scope by source.', 'Recovery in OT includes controller logic, verified against golden images.'],
  related: ['CAP-001', 'ICS-013', 'SOC-020'],
  generate(seed, mode) {
    const n = plantNet(seed);
    let t = n.t;
    const { rng, ip, users, p1 } = n;
    const st = siemStore(n.ws);
    const ep = rng.int(0, 2);
    const host = `WKS-0${ep + 1}`;
    const hip = `${n.it}.${21 + ep}`;
    const victim = users[ep];
    const others = [0, 1, 2].filter((i) => i !== ep);
    const acct = rng.pick(['maint', 'integrator', 'svc-eng']);
    const eng = 'eng01';
    for (const id of ['jump', 'ews']) {
      const s = sysIn(t, id);
      addUser(s, acct, { pw: 'set', home: true });
      addUser(s, eng, { pw: 'set', home: true });
      syncAccountFiles(s);
    }
    const safe = rng.pick([780, 800, 820, 850]);
    const evil = rng.pick([990, 1200, 1500]);
    const chg = rng.int(6000, 6999);
    const T0 = DAY + rng.int(6, 9) * H + rng.int(0, 59) * M;
    const tPh = T0;
    const tOpen = tPh + rng.int(6, 12) * M;
    const tPs = tOpen + 2 * M;
    const tBeacon = tPs + 3 * M;
    const tCred = tPs + rng.int(12, 20) * M;
    const tJump = tCred + rng.int(10, 18) * M;
    const tEws = tJump + rng.int(5, 9) * M;
    const tProj = tEws + rng.int(3, 5) * M;
    const tId = tProj + rng.int(2, 4) * M;
    const tWrite = tId + rng.int(2, 4) * M;
    const tPump = tWrite + rng.int(1, 3) * M;
    const tAlarm = tPump + rng.int(1, 2) * M;
    // ---- background noise
    for (let i = 0; i < 120; i++) {
      const k = rng.int(0, 2);
      st.add('fw', T0 - 4 * H + rng.int(0, 8 * 60) * M, { host: 'ZONE-FW', action: 'allow', src: `${n.it}.${21 + k}`, src_port: rng.int(49152, 65000), dest: rng.pick([ip.web, ip.web, ip.repl]), dest_port: rng.pick([443, 443, 8086]), proto: 'tcp', rule: 'CORP-OUT' });
    }
    for (let i = 0; i < 25; i++) st.add('fw', T0 - 4 * H + rng.int(0, 8 * 60) * M, { host: 'ZONE-FW', action: 'deny', src: `${rng.pick(['45.155.205', '89.248.165', '185.220.101'])}.${rng.int(1, 250)}`, src_port: rng.int(1024, 65000), dest: `${n.wan}.1`, dest_port: rng.pick([22, 3389, 502, 445]), proto: 'tcp', rule: 'DEFAULT-DENY' });
    for (let i = 0; i < 60; i++) {
      const k = rng.int(0, 2);
      st.add('wineventlog', T0 - 4 * H + rng.int(0, 8 * 60) * M, { host: `WKS-0${k + 1}`, EventCode: 4624, LogonType: rng.pick([2, 3, 11]), user: users[k], src: `${n.it}.${21 + k}`, status: '0x0', message: 'An account was successfully logged on' });
    }
    for (let i = 0; i < 8; i++) st.add('linux', T0 - 4 * H + rng.int(0, 3 * 60) * M, { host: rng.pick(['JUMP1', 'EWS1']), src: rng.pick([ip.itadm, ip.jump]), user: eng, action: 'accepted', method: 'publickey', message: `Accepted publickey for ${eng}` });
    for (let h = -4; h < 4; h++) {
      st.add('ot', T0 + h * H + rng.int(1, 58) * M, { sensor: 'OT-SENSOR', src: ip.hmi, dst: ip.P1, dport: 502, proto: 'modbus', fc: 3, func: FC_NAMES[3], unit: 1, count: 1800 });
      st.add('ot', T0 + h * H + rng.int(1, 58) * M, { sensor: 'OT-SENSOR', src: ip.hist, dst: ip.P1, dport: 502, proto: 'modbus', fc: 4, func: FC_NAMES[4], unit: 1, count: 360 });
    }
    // ---- the intrusion
    st.add('email', tPh, { host: 'MAIL-GW', from: `notice@${rng.pick(['plant-vendor-portal.test', 'scada-updates.test', 'secure-docs-share.test'])}`, to: `${victim}@corp.example`, subject: rng.pick(['Mandatory PLC firmware advisory', 'Shift schedule update', 'Updated safety procedure']), attachment: 'Notice_0811.docm', action: 'delivered', spf: 'fail', dkim: 'none' });
    const pid = rng.int(3000, 5000);
    st.add('edr', tOpen, { host, pid, ppid: 1100, image: 'winword.exe', cmdline: `"WINWORD.EXE" /n "C:\\Users\\${victim}\\Downloads\\Notice_0811.docm"`, user: victim });
    st.add('edr', tPs, { host, pid: pid + 16, ppid: pid, image: 'powershell.exe', cmdline: 'powershell -nop -w hidden -enc JABjAD0ATgBlAHcALQBPAGIAagBlAGMAdAA…', user: victim, alert: 'Office application spawned encoded PowerShell', severity: 'high', technique: 'T1059.001' });
    const bpid = pid + 31;
    st.add('edr', tBeacon, { host, pid: bpid, ppid: pid + 16, image: 'rundll32.exe', cmdline: 'rundll32.exe C:\\ProgramData\\cache.dll,Start', user: victim, dest: ip.c2, alert: 'rundll32 outbound connection', severity: 'high', technique: 'T1218.011' });
    for (let i = 0; i < 30; i++) st.add('fw', tBeacon + i * 60_000, { host: 'ZONE-FW', action: 'allow', src: hip, src_port: rng.int(49152, 65000), dest: ip.c2, dest_port: 443, proto: 'tcp', rule: 'CORP-OUT', bytes_out: 610, bytes_in: 140 });
    st.add('edr', tCred, { host, pid: pid + 52, ppid: pid + 16, image: 'rundll32.exe', cmdline: 'rundll32.exe C:\\Windows\\System32\\comsvcs.dll, MiniDump 712 C:\\ProgramData\\l.dmp full', user: victim, alert: 'LSASS memory dump', severity: 'critical', technique: 'T1003.001' });
    st.add('fw', tJump, { host: 'ZONE-FW', action: 'allow', src: hip, src_port: rng.int(49152, 65000), dest: ip.jump, dest_port: 22, proto: 'tcp', rule: 'CORP-JUMP' });
    st.add('linux', tJump + 15_000, { host: 'JUMP1', src: hip, user: acct, action: 'accepted', method: 'password', message: `Accepted password for ${acct} from ${hip} port 50311 ssh2` });
    st.add('fw', tEws, { host: 'ZONE-FW', action: 'allow', src: ip.jump, src_port: rng.int(49152, 65000), dest: ip.ews, dest_port: 22, proto: 'tcp', rule: 'JUMP-EWS' });
    st.add('linux', tEws + 15_000, { host: 'EWS1', src: ip.jump, user: acct, action: 'accepted', method: 'password', message: `Accepted password for ${acct} from ${ip.jump} port 41822 ssh2` });
    const projs = ['TANK-FARM', 'PUMP-STATION'];
    st.add('linux', tProj, { host: 'EWS1', user: acct, action: 'file-modified', message: `audit: ${acct} modified /home/student/projects/${projs[0]}.ap` });
    st.add('ot', tId, { sensor: 'OT-SENSOR', src: ip.ews, dst: ip.P1, dport: 502, proto: 'modbus', fc: 43, func: FC_NAMES[43], unit: 1, count: 1 });
    st.add('ot', tWrite, { sensor: 'OT-SENSOR', src: ip.ews, dst: ip.P1, dport: 502, proto: 'modbus', fc: 6, func: FC_NAMES[6], unit: 1, count: 1, register: 0, value: evil, note: 'value outside the safe range 300–950' });
    st.add('ot', tPump, { sensor: 'OT-SENSOR', src: ip.ews, dst: ip.P1, dport: 502, proto: 'modbus', fc: 5, func: FC_NAMES[5], unit: 1, count: 1, register: 0, value: 0 });
    st.add('ot', tAlarm, { sensor: 'HMI1', host: 'HMI1', src: ip.hmi, tag: 'SP_HIGH', value: evil, alarm: 'SP_HIGH changed outside operator action; transfer pump stopped', priority: 'high' });
    const tRepl = T0 - rng.int(2, 3) * H;
    st.add('ot', tRepl, { sensor: 'HIST-REPL', host: 'HIST-REPL', src: ip.repl, message: `replication paused for patching (CHG-${chg})` });
    st.alert({ id: 'AL-8101', time: tPs + 60_000, rule: 'EDR: Office spawned encoded PowerShell', severity: 'high', host, user: victim, summary: 'winword.exe → powershell -enc' });
    st.alert({ id: 'OT-8102', time: tWrite + 30_000, rule: 'OT IDS: unsafe Modbus write', severity: 'critical', host: 'PLC1', src: ip.ews, summary: `FC 6 holding 0 (SP_HIGH) = ${evil}` });
    st.alert({ id: 'OT-8103', time: tRepl + 5 * M, rule: 'Historian replication delayed', severity: 'medium', host: 'HIST-REPL', src: ip.hist, summary: 'No replication data for 25 minutes' });
    st.finalize();
    dirAt(n.ws.sys!, '/home/student/reports', 0o755, 'student', 'student');
    dirAt(n.ws.sys!, '/home/student/changes', 0o755, 'student', 'student');
    fileAt(n.ws.sys!, '/home/student/changes/approved.txt', `CHG-${chg}  APPROVED  ${hhmm(tRepl - 10 * M)}–${hhmm(tRepl + 50 * M)} UTC\n  Patch HIST-REPL; replication pauses while it restarts.\n`, 0o644, 'student', 'student');
    // ---- OT artefacts
    const pk = p1.ics!;
    pk.log = [
      { src: ip.ews, fc: 43, addr: 0, qty: 0, ok: true, note: HISTORY },
      { src: ip.ews, fc: 6, addr: 0, qty: 1, ok: true, note: HISTORY },
      { src: ip.ews, fc: 5, addr: 0, qty: 1, ok: true, note: HISTORY },
    ];
    pk.holding[0] = evil;
    pk.coils[0] = 0;
    const hs = sysIn(t, 'hmi');
    dirAt(hs, '/home/student/procedures', 0o755, 'student', 'student');
    fileAt(hs, '/home/student/procedures/safe-values.txt', `Tank 1 (PLC1) – approved operating values, procedure OP-17\nSP_HIGH   holding 0  ${safe} mm (safe range 300–950)\nPUMP_CMD  coil 0     1 (running)\nRestore deviations from the HMI only (operator action).\n`, 0o644, 'student', 'student');
    const es = sysIn(t, 'ews');
    const golden = projs.map((p, i) => project(p, `PLC${i + 1}`, 950));
    dirAt(es, '/srv/golden', 0o755);
    projs.forEach((p, i) => fileAt(es, `/srv/golden/${p}.ap`, golden[i], 0o444));
    fileAt(es, '/srv/golden/SHA256SUMS', projs.map((p, i) => `${sha256hex(golden[i])}  ${p}.ap`).join('\n') + '\n', 0o444);
    dirAt(es, '/home/student/projects', 0o755, 'student', 'student');
    projs.forEach((p, i) => fileAt(es, `/home/student/projects/${p}.ap`, i === 0 ? golden[0].replace(/RUNG 3: [^\n]*\n/, 'RUNG 3: (* disabled *)\n') : golden[i], 0o644, 'student', 'student'));
    fileAt(es, `/home/${acct}/.bash_history`, `mbpoll -m tcp -a 1 -u ${ip.P1}\nnano ~student/projects/${projs[0]}.ap\nmbpoll -m tcp -a 1 -t 4 -r 1 ${ip.P1} ${evil}\nmbpoll -m tcp -a 1 -t 0 -r 1 ${ip.P1} 0\nexit\n`, 0o600, acct, acct);
    // sensor ring buffer (10 minutes around the writes)
    const ringStart = tId - 2 * M;
    const rel = (x: number) => +((x - ringStart) / 1000).toFixed(6);
    const ring = pollCapture({ seconds: 600, pollers: [{ ip: ip.hmi, fc: 3, addr: 0, qty: 3, period: 5 }, { ip: ip.hist, fc: 4, addr: 0, qty: 2, period: 20 }], plc: { ip: ip.P1, unit: 1, values: readValues(p1) }, startTid: 100 });
    const atk = (x: number, fc: number, o: Partial<CapPkt>, r: Partial<CapPkt>): CapPkt[] => [
      { t: rel(x), src: ip.ews, dst: ip.P1, sport: 52000 + fc, dport: 502, proto: 'modbus', len: 80, tid: 8000 + fc, unit: 1, fc, addr: 0, qty: 1, ...o },
      { t: rel(x) + 0.004, src: ip.P1, dst: ip.ews, sport: 502, dport: 52000 + fc, proto: 'modbus', len: 80, tid: 8000 + fc, unit: 1, fc, resp: true, ...r },
    ];
    ring.push(...atk(tId, 43, { qty: 0 }, { ident: { VendorName: pk.vendor, ProductCode: pk.model, MajorMinorRevision: pk.firmware } }), ...atk(tWrite, 6, { values: [evil] }, { values: [evil] }), ...atk(tPump, 5, { values: [0] }, { values: [0] }));
    const ts = sysIn(t, 'tap');
    ts.spanLog = ring.filter((x) => x.t >= 0 && x.t < 600).sort((a, b) => a.t - b.t);
    ts.spanStart = ts.clock - 600_000;
    dirAt(ts, '/home/student/evidence', 0o755, 'student', 'student');
    fileAt(ts, '/home/student/README-sensor.txt', `OT-SENSOR – passive SPAN on SW-CTRL. The ring buffer (eth0) holds ~10 minutes, started ${iso(ringStart)}.\nSave it with: sudo tshark -i eth0 -w FILE\n`, 0o644, 'student', 'student');
    // production firewall – with the over-broad jump-host conduit
    t = sh(t, 'fw', [...writeAsRoot('/root/prod.rules', prodRules(n, true)), 'sudo iptables-restore /root/prod.rules', 'sudo netfilter-persistent save', ...writeAsRoot('/etc/icsfw/modbus.rules', icsRules(n)), 'sudo icsfw reload']);

    const other = others[0];
    const nTimes = hard(mode) ? 6 : 5;
    const times = [tPh, tOpen, tPs, tBeacon, tJump, tEws, tProj, tWrite, tPump, tAlarm];
    const tasks: Task[] = [
      { id: 'safe', text: 'Safety first: operators restore PLC1 to the approved values in ~/procedures/safe-values.txt on HMI1 (SP_HIGH and PUMP_CMD) – through the HMI.', explain: 'hmi write SP_HIGH … ; hmi write PUMP_CMD 1', check: ({ topo }) => {
          const s = byId(topo, 'plc1')!.ics!;
          if (s.holding[0] !== safe) return failR(`PLC1 SP_HIGH is ${s.holding[0]} – restore the approved value.`);
          if (s.coils[0] !== 1) return failR('PLC1 PUMP_CMD is 0 – the procedure says the pump runs.');
          const w = newWrites(topo, 'plc1');
          return w.length && w.every((l) => l.src === ip.hmi) ? pass('Process restored by operators via HMI1.') : failR('Values must be restored through HMI1 – no other host may write to PLC1.');
        } },
      { id: 'evidence', text: 'Preserve the OT-SENSOR ring buffer to ~/evidence/ot-ring.pcap and record its SHA-256 in ~/evidence/ot-ring.pcap.sha256.', explain: 'sudo tshark -i eth0 -w … ; sha256sum …', check: ({ topo }) => {
          const s = sysIn(topo, 'tap');
          const c = s.fs['/home/student/evidence/ot-ring.pcap']?.c;
          const caps = decodeCap(c);
          if (!caps) return failR('~/evidence/ot-ring.pcap is missing or not a capture.');
          if (!caps.some((x) => x.src === ip.ews && x.fc === 6 && !x.resp)) return failR('The saved capture does not contain the malicious write.');
          const h = (s.fs['/home/student/evidence/ot-ring.pcap.sha256']?.c ?? '').trim().split(/\s+/)[0]?.toLowerCase();
          return h && h === sha256hex(c!) ? pass('Evidence preserved and hashed.') : failR('~/evidence/ot-ring.pcap.sha256 is missing or does not match the file.');
        } },
      { id: 'findings', text: 'On SOC-WS write ~/cases/findings.txt (key = value): it_host, it_user, c2 (IP), pivot_host, ot_host, ot_account, plc, value, write_time (UTC ISO, to the minute).', explain: 'Trace it end to end: email → edr → fw → linux → ot.', check: ({ topo }) => {
          const f = kv(txt(topo, 'ws', '/home/student/cases/findings.txt'));
          if (!Object.keys(f).length) return failR('~/cases/findings.txt is missing or empty.');
          const need: [string, string[], string][] = [['it_host', [host, hip], 'first compromised workstation'], ['it_user', [victim, `${victim}@corp.example`], 'phished user'], ['c2', [ip.c2], 'command-and-control address'], ['pivot_host', ['JUMP1', ip.jump], 'host used to get into OT'], ['ot_host', ['EWS1', ip.ews], 'host that wrote to the PLC'], ['ot_account', [acct], 'account used on JUMP1/EWS1'], ['plc', ['PLC1', ip.P1], 'target controller'], ['value', [String(evil)], 'unsafe setpoint value']];
          for (const [k, ok, label] of need) if (!ok.some((o) => (f[k] ?? '').toLowerCase() === o.toLowerCase())) return failR(`${k}: ${f[k] ? 'not correct' : 'missing'} (${label}).`);
          return (f.write_time ?? '').replace(' ', 'T').startsWith(iso(tWrite).slice(0, 16)) ? pass('The intrusion is traced end to end.') : failR('write_time does not match the unsafe write (UTC, to the minute).');
        } },
      { id: 'triage', text: 'Alert queue: AL-8101 and OT-8102 escalated as true-positive; OT-8103 closed as benign (approved change).', explain: 'siem alert ID --status … --disposition …', check: ({ topo }) => {
          for (const id of ['AL-8101', 'OT-8102']) {
            const r = alertState(topo, id, ['escalated'], ['true-positive']);
            if (!r.pass) return r;
          }
          return alertState(topo, 'OT-8103', ['closed'], ['benign', 'false-positive']);
        } },
      { id: 'endpoint', text: `Contain the endpoint: isolate the compromised workstation with EDR (no other workstation)${hard(mode) ? ' and terminate the beacon process' : ''}; block the C2 at ZONE-FW for the whole corporate LAN while normal web keeps working.`, explain: 'edr isolate ; iptables -I FORWARD -d C2 -j DROP', check: ({ topo }) => {
          if (!isolated(topo, `e${ep}`)) return failR('The compromised workstation is not isolated.');
          if (others.some((i) => isolated(topo, `e${i}`))) return failR('A healthy workstation was isolated.');
          if (hard(mode) && !actions(topo).some((a) => a.action === 'kill' && a.target.toLowerCase() === host.toLowerCase() && a.detail.includes(`pid=${bpid}`))) return failR('The beacon process (rundll32 with the C2 connection) was not terminated with EDR.');
          return flows(topo, [{ from: `e${other}`, ip: ip.c2, port: 443, want: false, label: `WKS-0${other + 1} → C2` }, { from: `e${other}`, ip: ip.web, port: 443, want: true, label: `WKS-0${other + 1} → normal web` }]);
        } },
      { id: 'path', text: `Close the way in: only IT-ADMIN may reach JUMP1 (fix the conduit, saved), and the abused account "${acct}" can no longer log in on JUMP1 or EWS1 – the engineers' account ${eng} keeps working.`, explain: 'Scope the jump-host rule to IT-ADMIN ; usermod -L on both hosts.', check: ({ topo }) => {
          const f = flows(topo, [...others.map((i) => ({ from: `e${i}`, ip: ip.jump, port: 22, want: false, label: `WKS-0${i + 1} → JUMP1 SSH` })), { from: 'itadm', ip: ip.jump, port: 22, want: true, label: 'IT-ADMIN → JUMP1 SSH' }]);
          if (!f.pass) return f;
          const pr = persisted(topo);
          if (!pr.pass) return pr;
          for (const id of ['jump', 'ews']) {
            const s = sysIn(topo, id);
            const u = userByName(s, acct);
            if (u && u.pw !== 'locked') return failR(`${acct} can still log in on ${byId(topo, id)!.hostname}.`);
            if (userByName(s, eng)?.pw === 'locked' || !userByName(s, eng)) return failR(`${eng} on ${byId(topo, id)!.hostname} was disabled without cause.`);
          }
          return pass('Way in closed on every layer.');
        } },
      { id: 'recover', text: 'Recover controller logic: every project in ~/projects on EWS1 matches /srv/golden/SHA256SUMS (golden images untouched).', explain: 'sha256sum -c, then restore from /srv/golden.', check: ({ topo }) => {
          const s = sysIn(topo, 'ews');
          for (let i = 0; i < projs.length; i++) {
            if (s.fs[`/srv/golden/${projs[i]}.ap`]?.c !== golden[i]) return failR(`The golden image ${projs[i]}.ap was changed.`);
            const c = s.fs[`/home/student/projects/${projs[i]}.ap`]?.c;
            if (c === undefined || sha256hex(c) !== sha256hex(golden[i])) return failR(`~/projects/${projs[i]}.ap does not match its golden hash.`);
          }
          return pass('Controller projects verified against golden images.');
        } },
      { id: 'ops', text: 'The plant keeps running: HMI1 and HIST-OT poll PLC1, replication to HIST-REPL works, users still read reports, and IT-ADMIN → JUMP1 → EWS1 remote engineering still works.', explain: 'Contain surgically.', check: ({ topo }) => {
          if (!mbOk(topo, 'hmi', ip.P1, 3) || !mbOk(topo, 'hmi', ip.P1, 1) || !mbOk(topo, 'hist', ip.P1, 4)) return failR('HMI1 or HIST-OT can no longer read PLC1 – never cut the control loop.');
          return flows(topo, [{ from: 'hist', ip: ip.repl, port: 8086, want: true, label: 'HIST-OT → HIST-REPL replication' }, { from: `e${other}`, ip: ip.repl, port: 8086, want: true, label: 'users → HIST-REPL reports' }, { from: 'jump', ip: ip.ews, port: 22, want: true, label: 'JUMP1 → EWS1 SSH (remote engineering)' }]);
        } },
      { id: 'report', text: `Write ~/reports/capstone.md on SOC-WS with sections ${CAP_REPORT.join(', ')}: name the workstation, the abused account, JUMP1, EWS1, PLC1 and the unsafe value; Timeline with at least ${nTimes} key events (UTC to the minute); at least three recommendations.`, explain: 'Process impact and the IT→OT path.', check: ({ topo }) => reportCheck(txt(topo, 'ws', '/home/student/reports/capstone.md'), CAP_REPORT, [{ label: 'compromised workstation', any: [host] }, { label: 'abused account', any: [acct] }, { label: 'jump host', any: ['JUMP1'] }, { label: 'engineering workstation', any: ['EWS1'] }, { label: 'target controller', any: ['PLC1'] }, { label: 'unsafe value', any: [String(evil)] }], times, nTimes) },
      { id: 'gentle', text: 'Respond gently: no nmap against the plant, no Modbus writes except operators on HMI1.', explain: 'Observation is passive.', check: ({ topo }) => gentle(topo, n) },
      { id: 'q1', text: 'Answer: which design flaw let the attacker reach the IDMZ?', explain: 'Compare the jump-host rule with the design.', check: ({ answers }) => pickAnswer(answers, 'q1', 'The jump-host conduit accepted the whole corporate LAN instead of IT-ADMIN only') },
      { id: 'q2', text: 'Answer: the ATT&CK for ICS technique for changing the setpoint.', explain: 'T0836.', check: ({ answers }) => answerEq(answers, 'q2', 'T0836', 'Technique', (x) => x.trim().toUpperCase().split(/\s/)[0]) },
    ];
    const hmiCmds = [`hmi write SP_HIGH ${safe}`, 'hmi write PUMP_CMD 1'];
    const tapCmds = ['sudo tshark -i eth0 -w ~/evidence/ot-ring.pcap', 'sha256sum ~/evidence/ot-ring.pcap > ~/evidence/ot-ring.pcap.sha256'];
    const fnd = [`it_host = ${host}`, `it_user = ${victim}`, `c2 = ${ip.c2}`, 'pivot_host = JUMP1', 'ot_host = EWS1', `ot_account = ${acct}`, 'plc = PLC1', `value = ${evil}`, `write_time = ${iso(tWrite).slice(0, 16)}Z`];
    const md = `# Capstone incident report – IT to OT intrusion\n\n## Executive Summary\nA phishing e-mail compromised ${host} (${victim}). The attacker moved through JUMP1 to EWS1 with the ${acct} account, changed controller logic and set PLC1's high-level setpoint to ${evil} and stopped the pump. Operators restored safe values; the intrusion is contained.\n\n## Timeline\n- ${iso(tPh)} phishing e-mail delivered\n- ${iso(tPs)} encoded PowerShell on ${host}\n- ${iso(tBeacon)} C2 beacon to ${ip.c2}\n- ${iso(tJump)} SSH to JUMP1 as ${acct}\n- ${iso(tEws)} SSH to EWS1 as ${acct}\n- ${iso(tProj)} PLC project modified on EWS1\n- ${iso(tWrite)} PLC1 SP_HIGH set to ${evil}\n- ${iso(tPump)} transfer pump stopped\n\n## Impact\nTank 1 overfill protection unsafe; pump stopped; controller logic on EWS1 tampered.\n\n## Safety\nValues restored via HMI1 by operators; SIS independent.\n\n## Root Cause\nPhishing plus an over-broad jump-host conduit (whole corporate LAN) and a shared password-based account.\n\n## Recommendations\n- Scope every conduit by source\n- MFA and named accounts on JUMP1 and EWS1\n- Block macros from the internet and alert on LSASS access\n`;
    const wsCmds = ['siem alert AL-8101 --status escalated --disposition true-positive', 'siem alert OT-8102 --status escalated --disposition true-positive', `siem alert OT-8103 --status closed --disposition benign --note "CHG-${chg}"`, `edr isolate ${host}`, ...(hard(mode) ? [`edr kill ${host} ${bpid}`] : []), `printf '%s\\n' ${fnd.map(sq).join(' ')} > ~/cases/findings.txt`, `printf '%s' ${sq(md)} > ~/reports/capstone.md`];
    const fwCmds = [`sudo iptables -D FORWARD -i eth1 -o eth2 -s ${n.it}.0/24 -d ${ip.jump} -p tcp --dport 22 -j ACCEPT`, `sudo iptables -I FORWARD 2 -i eth1 -o eth2 -s ${ip.itadm} -d ${ip.jump} -p tcp --dport 22 -j ACCEPT`, `sudo iptables -I FORWARD 1 -d ${ip.c2} -j DROP`, 'sudo netfilter-persistent save'];
    const lockCmds = [`sudo usermod -L ${acct}`];
    const ewsCmds = [...lockCmds, `cp /srv/golden/${projs[0]}.ap ~/projects/${projs[0]}.ap`];
    const all = `HMI1:\n${hmiCmds.join('\n')}\nOT-SENSOR:\n${tapCmds.join('\n')}\nSOC-WS:\n${wsCmds.slice(0, -2).join('\n')}\nZONE-FW:\n${fwCmds.join('\n')}\nJUMP1:\n${lockCmds.join('\n')}\nEWS1:\ncd ~/projects && sha256sum -c /srv/golden/SHA256SUMS\n${ewsCmds.join('\n')}`;
    return {
      seed,
      brief: `Capstone 2 – the plant from Capstone 1 is in production, and it is under attack. Operators report Tank 1's high-level setpoint changed and the transfer pump stopped; OT-8102 and an EDR alert (AL-8101) are in the queue on SOC-WS. Restore safety with operations, preserve OT evidence, trace the intrusion from IT to the PLC (SIEM indexes email, edr, fw, linux, ot), contain every layer the attacker used, recover controller logic from the golden images on EWS1, and write the report – without stopping the plant.${hard(mode) ? ' Challenge: also kill the beacon process with EDR and put at least six timeline events in the report.' : ''}${SAFE}`,
      summary: `${host} → JUMP1 → EWS1 (${acct})`,
      topology: t,
      consoleDevices: ['fw', 'ws', 'itadm', 'jump', 'repl', 'hmi', 'hist', 'ews', 'tap', 'snet', 'scorp', 'sdz', 'sot', 'scell'],
      tasks,
      answers: [{ id: 'q1', label: 'Design flaw', options: ['The jump-host conduit accepted the whole corporate LAN instead of IT-ADMIN only', 'The PLC firmware was outdated', 'The historian replicated to the IDMZ', 'icsfw allowed the HMI to write'] }, { id: 'q2', label: 'ATT&CK for ICS technique ID' }],
      examMinutes: 120,
      guided: [
        { title: 'Safety', device: 'HMI1', cmd: 'hmi status ; cat ~/procedures/safe-values.txt', body: 'Operators restore SP_HIGH and PUMP_CMD with hmi write.' },
        { title: 'Evidence', device: 'OT-SENSOR', cmd: tapCmds[0], body: 'Then sha256sum it.' },
        { title: 'The OT side', device: 'SOC-WS', cmd: "siem search 'index=ot fc IN (5,6,43) | table _time src dst fc value'", body: 'EWS1 wrote to PLC1 – who was on EWS1?' },
        { title: 'Pivot back', device: 'SOC-WS', cmd: "siem search 'index=linux OR index=fw dest_port=22 | sort _time | table _time index host src dest user message rule'", body: 'EWS1 ← JUMP1 ← which corporate host?' },
        { title: 'Start of the chain', device: 'SOC-WS', cmd: `siem search 'index=* (host=${host} OR src=${hip} OR to=${victim}@corp.example) | sort _time | head 20'`, body: 'Phishing → PowerShell → C2 → LSASS dump.' },
        { title: 'Contain and recover', device: 'ZONE-FW', cmd: 'sudo iptables -L FORWARD -n --line-numbers', body: `Rescope the jump rule to IT-ADMIN, drop the C2, save; edr isolate ${host}; lock ${acct} on JUMP1 and EWS1; restore the project from /srv/golden.` },
      ],
      hints: ['Safety → evidence → scope → contain → recover → report.', 'Start from the PLC write and walk backwards: ot → linux → fw → edr → email.', 'Compare the CORP-JUMP rule with the approved design (Capstone 1).', 'The account was used on two hosts – lock it on both; engineers keep eng01.', all],
      solution: `${all}\n\n~/cases/findings.txt:\n${fnd.join('\n')}\n\n${md}`,
      solve(t) {
        t = sh(t, 'hmi', hmiCmds);
        t = sh(t, 'tap', tapCmds);
        t = sh(t, 'ws', wsCmds);
        t = sh(t, 'fw', fwCmds);
        t = sh(t, 'jump', lockCmds);
        t = sh(t, 'ews', ewsCmds);
        return { topo: t, answers: { q1: 'The jump-host conduit accepted the whole corporate LAN instead of IT-ADMIN only', q2: 'T0836' }, events: [] };
      },
    };
  },
};
