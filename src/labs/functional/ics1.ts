// ICS-001 … ICS-006: components, SCADA architecture, PLC/HMI communication, building an industrial
// network, the Purdue model, and Modbus/TCP traffic analysis. All plants are simulated.
import { createRng } from '../../engine/rng';
import type { Topology } from '../../engine/types';
import { getIface } from '../../engine/network';
import { labById } from '../catalog';
import type { FunctionalLab, Task } from '../types';
import { byId, fa, G0, G1, G2, hard, ios, link, mk, nets, pickAnswer, setAddrCmds } from './common';
import { answerEq, dirAt, failR, fileAt, pass, sh, sysIn, writeAsRoot } from './linuxCommon';
import { icsHost, plc, readValues, sw, writeCapture } from './icsCommon';
import { modbusRequest } from '../../os/ics/net';
import type { CapPkt } from '../../os/ics/pcap';

const lines = (t: Topology, id: string, p: string) => (sysIn(t, id).fs[p]?.c ?? '').split('\n').map((x) => x.trim()).filter((x) => x && !x.startsWith('#'));
const csvMap = (t: Topology, id: string, p: string) => Object.fromEntries(lines(t, id, p).filter((l) => !/^hostname,|^ip,/i.test(l)).map((l) => l.split(',').map((x) => x.trim())).map((r) => [r[0].toUpperCase(), r.slice(1)]));
const SAFE = '\nSafety first: this is a simulated plant. On a real one, coordinate with operations before touching anything – even a read can disturb fragile devices.';

// ------------------------------------------------------------------ ICS-001
export const ICS001: FunctionalLab = {
  meta: labById('ICS-001')!,
  canonicalSeed: 601001,
  concept: `Main industrial control system components:
• PLC (programmable logic controller) – rugged computer that runs the control logic: reads sensors (inputs), drives actuators (outputs) every scan cycle. RTU = similar, built for remote sites/telemetry. IED = intelligent electronic device (protection relays, meters).
• HMI (human-machine interface) – the operator's screen: shows process values and sends commands/setpoints to the PLC.
• Historian – time-series database that continuously collects process values for trends, reports and investigations.
• EWS (engineering workstation) – where engineers program and configure PLCs; the most powerful (and most dangerous) asset on the network.
• Sensors/actuators – field devices (level transmitters, pumps, valves).
Modbus data model: coils (read/write bits), discrete inputs (read-only bits), input registers (read-only 16-bit), holding registers (read/write 16-bit – setpoints). Identify components from documentation and configuration first; light-touch queries (e.g. Modbus "report server ID", FC 17) second.${SAFE}`,
  takeaways: ['PLC = control logic; HMI = operator view; historian = data history; EWS = programming.', 'The EWS is the highest-value target – it can reprogram PLCs.', 'Identify assets from configs and documentation before querying devices.'],
  related: ['ICS-002', 'ICS-011', 'SEC-001'],
  generate(seed, mode) {
    const rng = createRng(seed);
    const [net] = nets(rng, 1);
    const t: Topology = { devices: [], links: [] };
    sw(t, 'SW-OT', rng, 'sw', 360, 220);
    const names = rng.shuffle(['ALPHA', 'BRAVO', 'CHARLIE', 'DELTA']);
    const p = plc(t, `OT-${names[0]}`, rng, 'plc', `${net}.10`, undefined, 140, 360);
    icsHost(t, `OT-${names[1]}`, rng, 'hmi', `${net}.20`, undefined, 360, 80, 'hmi', `${net}.10`);
    icsHost(t, `OT-${names[2]}`, rng, 'hist', `${net}.30`, undefined, 580, 80, 'historian', `${net}.10`);
    const e = icsHost(t, `OT-${names[3]}`, rng, 'ews', `${net}.40`, undefined, 580, 360, 'ews');
    ['plc', 'hmi', 'hist', 'ews'].forEach((id, i) => link(t, id, 'eth0', 'sw', fa(i + 1)));
    const host = (id: string) => byId(t, id)!.hostname;
    fileAt(e.sys!, '/etc/hosts', `127.0.0.1 localhost\n${net}.10 ${host('plc')}\n${net}.20 ${host('hmi')}\n${net}.30 ${host('hist')}\n${net}.40 ${host('ews')}\n`);
    dirAt(e.sys!, '/home/student/inventory', 0o755, 'student', 'student');
    fileAt(e.sys!, '/home/student/inventory/notes.txt', `Site walk-down notes (Tank Farm 2):\n- The operator console in the control room shows tank level and lets operators change setpoints.\n- A server in the rack "collects tag data every few seconds for 5-year trends".\n- The cabinet device on DIN rail drives the transfer pump and inlet valve.\n- This laptop/workstation has the vendor programming software installed.\n`, 0o644, 'student', 'student');
    const ROLE: Record<string, string> = { plc: 'PLC', hmi: 'HMI', hist: 'HISTORIAN', ews: 'EWS' };
    const tasks: Task[] = [
      { id: 'roles', text: 'Write ~/inventory/roles.csv on the EWS: hostname,role for all four devices (roles: PLC, HMI, HISTORIAN, EWS).', explain: 'Use configs (/opt/hmi, /opt/historian on those hosts), notes, and a light Modbus query.', check: ({ topo }) => {
          const m = csvMap(topo, 'ews', '/home/student/inventory/roles.csv');
          for (const id of Object.keys(ROLE)) {
            const got = m[host(id).toUpperCase()]?.[0]?.toUpperCase();
            if (got !== ROLE[id]) return failR(`${host(id)}: role "${got ?? 'missing'}" is wrong.`);
          }
          return pass('All components identified.');
        } },
      { id: 'q1', text: `Answer: the PLC's vendor (ask it politely with Modbus "report server ID": mbpoll -u).`, explain: 'FC 17.', check: ({ answers }) => answerEq(answers, 'q1', p.ics!.vendor, 'Vendor', (x) => x.trim().toLowerCase()) },
      { id: 'q2', text: 'Answer: which Modbus table holds operator-changeable SETPOINTS?', explain: 'Holding registers (read/write 16-bit).', check: ({ answers }) => pickAnswer(answers, 'q2', 'Holding registers') },
      { id: 'q3', text: 'Answer: which asset is the most dangerous if compromised, because it can reprogram controllers?', explain: 'The EWS.', check: ({ answers }) => pickAnswer(answers, 'q3', 'Engineering workstation (EWS)') },
      ...(hard(mode) ? [{ id: 'q4', text: 'Answer: the current tank level reported by the PLC (TANK_LEVEL, input register 1).', explain: 'mbpoll -t 3 -r 1.', check: ({ answers }: { answers: Record<string, string> }) => answerEq(answers, 'q4', p.ics!.input[0], 'Level') }] : []),
    ];
    const cmds = [`mbpoll -m tcp -a 1 -u ${net}.10`, `printf '%s\\n' 'hostname,role' '${host('plc')},PLC' '${host('hmi')},HMI' '${host('hist')},HISTORIAN' '${host('ews')},EWS' > ~/inventory/roles.csv`];
    return {
      seed,
      brief: `You are on the engineering workstation of a small tank farm (all hostnames are anonymised OT-…). Identify what each of the four devices is – PLC, HMI, historian or EWS – using the walk-down notes (~/inventory/notes.txt), the device names in /etc/hosts and a single light-touch Modbus "report server ID" query to the controller. Record the roles in ~/inventory/roles.csv.${SAFE}`,
      summary: p.ics!.vendor,
      topology: t,
      tasks,
      answers: [{ id: 'q1', label: 'PLC vendor' }, { id: 'q2', label: 'Setpoints live in', options: ['Holding registers', 'Coils', 'Discrete inputs', 'Input registers'] }, { id: 'q3', label: 'Most dangerous if compromised', options: ['Engineering workstation (EWS)', 'Historian', 'HMI', 'Network switch'] }, ...(hard(mode) ? [{ id: 'q4', label: 'Tank level' }] : [])],
      examMinutes: 20,
      guided: [
        { title: 'Read the notes', device: host('ews'), cmd: 'cat ~/inventory/notes.txt ; cat /etc/hosts', body: 'Which description matches which kind of component?' },
        { title: 'Check the configs', device: host('hmi'), cmd: 'ls /opt ; cat /opt/hmi/hmi.conf', body: 'An HMI runtime polls a PLC; a historian collector does too (on the other host).' },
        { title: 'Ask the controller', device: host('ews'), cmd: `mbpoll -m tcp -a 1 -u ${net}.10`, body: 'FC 17 "report server ID" – vendor and run state, without touching the process.' },
        { title: 'Record', device: host('ews'), cmd: 'nano ~/inventory/roles.csv', body: 'hostname,role – one line per device.' },
      ],
      hints: ['Configs first, then a single read-only identification query.', 'Look in /opt on each host (hmi or historian).', `${net}.10 answers Modbus → PLC; the host you are on has the programming tools → EWS.`, 'mbpoll -u gives the vendor.', cmds.join('\n')],
      solution: `${cmds.join('\n')}\nVendor: ${p.ics!.vendor}`,
      solve(t) {
        t = sh(t, 'ews', cmds);
        return { topo: t, answers: { q1: p.ics!.vendor, q2: 'Holding registers', q3: 'Engineering workstation (EWS)', ...(hard(mode) ? { q4: String(p.ics!.input[0]) } : {}) }, events: [] };
      },
    };
  },
};

// ------------------------------------------------------------------ ICS-002
export const ICS002: FunctionalLab = {
  meta: labById('ICS-002')!,
  canonicalSeed: 602002,
  concept: `SCADA (supervisory control and data acquisition) supervises GEOGRAPHICALLY DISTRIBUTED assets – pipelines, electric substations, water networks. A central SCADA master (front-end processor + HMI + historian) polls remote RTUs/PLCs over WAN links (radio, cellular, fibre, MPLS) using protocols such as DNP3 or Modbus.
DCS (distributed control system) controls a single plant/site with tightly integrated controllers, typically from one vendor, with continuous process control.
Data flow: field devices (sensors/actuators, Level 0) → RTU/PLC (Level 1) → SCADA master/HMI (Level 2) → historian (Level 3) → business reporting (Level 4).
Critical assets: anything whose loss stops monitoring or control – the SCADA master, the communication front-end and the RTUs.
Test: dnp3-master poll RTU   (an integrity poll asks the outstation for all current values).`,
  takeaways: ['SCADA = wide-area supervision; DCS = single-site process control.', 'Master polls RTUs over WAN links using DNP3/Modbus.', 'The master and the communications path are critical assets.'],
  related: ['ICS-001', 'ICS-005', 'ICS-007'],
  generate(seed, mode) {
    const rng = createRng(seed);
    const [cc, wa, wb] = nets(rng, 3);
    const t: Topology = { devices: [], links: [] };
    const r = mk(t, 'router', 'WAN-RTR', 380, 220, rng, 'r1');
    getIface(r, G0)!.ip = `${cc}.1`;
    getIface(r, G0)!.prefix = 24;
    getIface(r, G0)!.adminUp = true;
    getIface(r, G1)!.ip = `${wa}.1`;
    getIface(r, G1)!.prefix = 24;
    getIface(r, G1)!.adminUp = true;
    Object.assign(getIface(r, G2)!, { ip: `${wb}.1`, prefix: 24, adminUp: true });
    const master = icsHost(t, 'SCADA-MASTER', rng, 'm', `${cc}.10`, `${cc}.1`, 140, 140, 'ews');
    sw(t, 'SW-CC', rng, 'swc', 240, 220);
    link(t, 'm', 'eth0', 'swc', fa(1));
    link(t, 'swc', G1, 'r1', G0);
    const rtus = [['RTU-NORTH', wa, 'ra'], ['RTU-SOUTH', wb, 'rb']] as const;
    for (const [n, net, id] of rtus) {
      const d = plc(t, n, rng, id, `${net}.20`, `${net}.1`, 620, id === 'ra' ? 120 : 320, { role: 'rtu', protocols: ['modbus', 'dnp3'] });
      d.ics!.criticality = 'high';
      // the DNP3 outstation runs on a small comms gateway next to each RTU
      const gw = icsHost(t, `${n}-COMMS`, rng, `${id}g`, `${net}.21`, `${net}.1`, 760, id === 'ra' ? 120 : 320, 'jump');
      gw.services!.push({ name: 'dnp3-outstation', proto: 'tcp', port: 20000, running: true });
      gw.sys!.units.push({ name: 'dnp3-outstation', description: 'DNP3 outstation', exec: '/usr/sbin/dnp3-outstation', enabled: true, active: 'active' });
      fileAt(gw.sys!, '/etc/dnp3/outstation.conf', `outstation_address = ${id === 'ra' ? 11 : 12}\nallowed_masters = ${cc}.10\nsecure_authentication = sav5\nunsolicited = enabled\n`);
      gw.sys!.icsLive = { dnp3: gw.sys!.fs['/etc/dnp3/outstation.conf'].c! };
      sw(t, `SW-${id.toUpperCase()}`, rng, `s${id}`, 690, id === 'ra' ? 120 : 320);
      link(t, id, 'eth0', `s${id}`, fa(1));
      link(t, `${id}g`, 'eth0', `s${id}`, fa(2));
      link(t, `s${id}`, G1, 'r1', id === 'ra' ? G1 : G2);
    }
    dirAt(master.sys!, '/home/student/arch', 0o755, 'student', 'student');
    const tasks: Task[] = [
      { id: 'poll', text: 'From SCADA-MASTER, run a DNP3 integrity poll of both RTU comms gateways and save each output to ~/arch/north.txt and ~/arch/south.txt.', explain: 'dnp3-master poll HOST > file', check: ({ topo }) => {
          for (const f of ['north', 'south']) if (!/integrity poll/i.test(sysIn(topo, 'm').fs[`/home/student/arch/${f}.txt`]?.c ?? '')) return failR(`~/arch/${f}.txt does not contain a successful integrity poll.`);
          return pass('Both outstations polled.');
        } },
      { id: 'crit', text: 'List the critical assets (whose loss stops supervision/control) in ~/arch/critical.txt – one hostname per line: the master, the WAN router and both RTUs.', explain: 'Master + comms path + RTUs.', check: ({ topo }) => {
          const got = lines(topo, 'm', '/home/student/arch/critical.txt').map((x) => x.toUpperCase());
          const want = ['SCADA-MASTER', 'WAN-RTR', 'RTU-NORTH', 'RTU-SOUTH'];
          const miss = want.filter((w) => !got.includes(w));
          return miss.length ? failR(`Missing critical asset(s): ${miss.join(', ')}.`) : pass('Critical assets identified.');
        } },
      { id: 'q1', text: 'Answer: what best distinguishes SCADA from a DCS?', explain: 'Geographic distribution.', check: ({ answers }) => pickAnswer(answers, 'q1', 'SCADA supervises geographically distributed sites; a DCS controls one plant') },
      { id: 'q2', text: 'Answer: which protocol does the master use to poll these RTUs?', explain: 'DNP3 (TCP 20000).', check: ({ answers }) => pickAnswer(answers, 'q2', 'DNP3') },
      ...(hard(mode) ? [{ id: 'q3', text: 'Answer: which DNP3 feature on these outstations authenticates critical requests?', explain: 'Secure Authentication v5.', check: ({ answers }: { answers: Record<string, string> }) => pickAnswer(answers, 'q3', 'Secure Authentication (SAv5)') }] : []),
    ];
    const cmds = [`dnp3-master poll ${wa}.21 > ~/arch/north.txt`, `dnp3-master poll ${wb}.21 > ~/arch/south.txt`, "printf '%s\\n' SCADA-MASTER WAN-RTR RTU-NORTH RTU-SOUTH > ~/arch/critical.txt"];
    return {
      seed,
      brief: `A regional utility runs SCADA: the control centre (${cc}.0/24, SCADA-MASTER) supervises two remote substations over a WAN router – RTU-NORTH on ${wa}.0/24 and RTU-SOUTH on ${wb}.0/24, each with a DNP3 comms gateway (…-COMMS, .21). Trace the data flow by polling both outstations from the master, and identify the critical assets of this architecture.${SAFE}`,
      summary: `${cc}.10`,
      topology: t,
      tasks,
      answers: [{ id: 'q1', label: 'SCADA vs DCS', options: ['SCADA supervises geographically distributed sites; a DCS controls one plant', 'SCADA is wireless; DCS is wired', 'DCS has no HMI', 'SCADA cannot write setpoints'] }, { id: 'q2', label: 'Master ↔ RTU protocol', options: ['DNP3', 'HTTP', 'SMB', 'SNMP'] }, ...(hard(mode) ? [{ id: 'q3', label: 'DNP3 authentication feature', options: ['Secure Authentication (SAv5)', 'TLS 1.0', 'Kerberos', 'None exists'] }] : [])],
      examMinutes: 25,
      guided: [
        { title: 'The master', device: 'SCADA-MASTER', cmd: `dnp3-master poll ${wa}.21`, body: 'Integrity poll: binary and analog inputs from the substation.' },
        { title: 'Save both polls', device: 'SCADA-MASTER', cmd: `dnp3-master poll ${wb}.21 > ~/arch/south.txt`, body: 'And the north one to ~/arch/north.txt.' },
        { title: 'Critical assets', device: 'SCADA-MASTER', cmd: 'nano ~/arch/critical.txt', body: 'What must work for supervision and control to continue?' },
      ],
      hints: ['Field → RTU → WAN → master → historian.', 'dnp3-master poll HOST', 'The router is the only WAN path – a single point of failure.', 'Critical: master, router, RTUs.', cmds.join('\n')],
      solution: cmds.join('\n'),
      solve(t) {
        t = sh(t, 'm', cmds);
        return { topo: t, answers: { q1: 'SCADA supervises geographically distributed sites; a DCS controls one plant', q2: 'DNP3', ...(hard(mode) ? { q3: 'Secure Authentication (SAv5)' } : {}) }, events: [] };
      },
    };
  },
};

// ------------------------------------------------------------------ ICS-003
export const ICS003: FunctionalLab = {
  meta: labById('ICS-003')!,
  canonicalSeed: 603003,
  concept: `HMIs and historians get data by POLLING: the client (Modbus master) sends a request every N milliseconds and the PLC (server/slave) answers. A Modbus/TCP request carries a transaction id, unit id, function code, start address and quantity; the response returns the values.
Timing matters: control networks are deterministic and lightly loaded. If responses are late or lost, the HMI marks tags stale/BAD ("COMM FAIL") and operators lose visibility – which is why an aggressive scan or a flood on an OT network can become a safety issue.
Read a capture: tshark -r poll.pcap -Y 'ip.src == HMI' -T fields -e frame.time_relative -e modbus.func_code -e modbus.reference_num -e modbus.word_cnt
Read the PLC yourself (read-only!): mbpoll -m tcp -a 1 -t 3 -r 1 -c 2 -1 PLC   (-t 3 input registers, -t 4 holding, -t 0 coils, -t 1 discrete inputs)`,
  takeaways: ['HMIs and historians poll PLCs on fixed periods.', 'Lost/late responses → stale or BAD tags on the HMI.', 'Read-only queries only; never "test" writes on a live process.'],
  related: ['ICS-001', 'ICS-006', 'NET-019'],
  generate(seed, mode) {
    const rng = createRng(seed);
    const [net] = nets(rng, 1);
    const t: Topology = { devices: [], links: [] };
    sw(t, 'SW-OT', rng, 'sw', 360, 220);
    const p = plc(t, 'PLC1', rng, 'plc', `${net}.10`, undefined, 140, 360);
    p.ics!.input[0] = rng.int(300, 900);
    icsHost(t, 'HMI1', rng, 'hmi', `${net}.20`, undefined, 360, 80, 'hmi', `${net}.10`);
    icsHost(t, 'HIST1', rng, 'hist', `${net}.30`, undefined, 580, 80, 'historian', `${net}.10`);
    const s = icsHost(t, 'OT-SENSOR', rng, 'tap', `${net}.99`, undefined, 580, 360, 'sensor');
    ['plc', 'hmi', 'hist', 'tap'].forEach((id, i) => link(t, id, 'eth0', 'sw', fa(i + 1)));
    const hmiPeriod = rng.pick([0.5, 1, 2]);
    const histPeriod = rng.pick([5, 10]);
    const hmiQty = rng.pick([3, 4]);
    writeCapture(t, 'tap', '/home/student/captures/poll.pcap', { seconds: 60, pollers: [{ ip: `${net}.20`, fc: 3, addr: 0, qty: hmiQty, period: hmiPeriod }, { ip: `${net}.30`, fc: 4, addr: 0, qty: 2, period: histPeriod }], plc: { ip: `${net}.10`, unit: 1, values: readValues(p) } });
    void s;
    dirAt(sysIn(t, 'tap'), '/home/student/obs', 0o755, 'student', 'student');
    const tasks: Task[] = [
      { id: 'values', text: 'Read the PLC\'s tank level (input register 1) and high setpoint (holding register 1) READ-ONLY from OT-SENSOR and write them to ~/obs/values.txt as "level=N" and "sp_high=N".', explain: 'mbpoll -t 3 and -t 4, no values after the host (= no writes).', check: ({ topo }) => {
          const c = sysIn(topo, 'tap').fs['/home/student/obs/values.txt']?.c ?? '';
          const pl = byId(topo, 'plc')!.ics!;
          if (!new RegExp(`level\\s*=\\s*${pl.input[0]}\\b`).test(c)) return failR(`values.txt has no correct "level=${'N'}" line.`);
          if (!new RegExp(`sp_high\\s*=\\s*${pl.holding[0]}\\b`).test(c)) return failR('values.txt has no correct "sp_high=N" line.');
          if ((pl.log ?? []).some((l) => [5, 6, 15, 16].includes(l.fc))) return failR('A WRITE was sent to the PLC – observation must be read-only.');
          return pass('Live values read without touching the process.');
        } },
      { id: 'q1', text: 'Answer: the HMI\'s polling period in seconds (from the capture).', explain: 'Time between successive HMI queries.', check: ({ answers }) => answerEq(answers, 'q1', hmiPeriod, 'Seconds', (x) => String(Number(x.trim()))) },
      { id: 'q2', text: 'Answer: the Modbus function code the HMI uses.', explain: '3 = Read Holding Registers.', check: ({ answers }) => answerEq(answers, 'q2', 3, 'FC') },
      { id: 'q3', text: 'Answer: how many registers does each HMI request read?', explain: 'modbus.word_cnt.', check: ({ answers }) => answerEq(answers, 'q3', hmiQty, 'Count') },
      { id: 'q4', text: 'Answer: the historian\'s polling period in seconds.', explain: 'From its queries.', check: ({ answers }) => answerEq(answers, 'q4', histPeriod, 'Seconds', (x) => String(Number(x.trim()))) },
      { id: 'q5', text: 'Answer: what does the HMI show when PLC responses stop arriving?', explain: 'Stale/BAD quality.', check: ({ answers }) => pickAnswer(answers, 'q5', 'Tags go stale / BAD quality (COMM FAIL)') },
    ];
    const cmds = [`printf 'level=%s\\nsp_high=%s\\n' ${p.ics!.input[0]} ${p.ics!.holding[0]} > ~/obs/values.txt`];
    const readCmds = [`mbpoll -m tcp -a 1 -t 3 -r 1 -1 ${net}.10`, `mbpoll -m tcp -a 1 -t 4 -r 1 -1 ${net}.10`];
    return {
      seed,
      brief: `Observe how HMI1 (${net}.20) and the historian HIST1 (${net}.30) talk to PLC1 (${net}.10). OT-SENSOR has a 60-second capture of the control network (~/captures/poll.pcap). Work out the polling behaviour from the capture, then read two live values from the PLC yourself – read-only.${hard(mode) ? ' Do not send a single write.' : ''}${SAFE}`,
      summary: `${hmiPeriod}s/${histPeriod}s`,
      topology: t,
      tasks,
      answers: [{ id: 'q1', label: 'HMI period (s)' }, { id: 'q2', label: 'HMI function code' }, { id: 'q3', label: 'Registers per HMI request' }, { id: 'q4', label: 'Historian period (s)' }, { id: 'q5', label: 'When responses stop', options: ['Tags go stale / BAD quality (COMM FAIL)', 'The PLC stops the process', 'Nothing changes', 'The historian takes over control'] }],
      examMinutes: 25,
      guided: [
        { title: 'Overview', device: 'OT-SENSOR', cmd: 'capinfos ~/captures/poll.pcap ; tshark -r ~/captures/poll.pcap -c 8', body: 'Queries and responses alternate.' },
        { title: 'HMI timing', device: 'OT-SENSOR', cmd: `tshark -r ~/captures/poll.pcap -Y 'ip.src == ${net}.20' -T fields -e frame.time_relative -e modbus.func_code -e modbus.word_cnt -c 5`, body: 'Subtract consecutive times.' },
        { title: 'Historian timing', device: 'OT-SENSOR', cmd: `tshark -r ~/captures/poll.pcap -Y 'ip.src == ${net}.30' -T fields -e frame.time_relative -e modbus.func_code`, body: 'Different function code and period.' },
        { title: 'Read live (read-only)', device: 'OT-SENSOR', cmd: readCmds[0], body: 'Then -t 4 for the holding register. Record level= and sp_high=.' },
      ],
      hints: ['Period = time between successive queries from the same client.', "tshark -Y 'ip.src == …' -T fields -e frame.time_relative", `HMI: FC 3 every ${hmiPeriod}s reading ${hmiQty} registers.`, 'mbpoll with no values after the host only reads.', `${readCmds.join('\n')}\n${cmds.join('\n')}`],
      solution: `${readCmds.join('\n')}\n${cmds.join('\n')}\nHMI ${hmiPeriod}s FC3 x${hmiQty}; historian ${histPeriod}s FC4`,
      solve(t) {
        t = sh(t, 'tap', [...readCmds, ...cmds]);
        return { topo: t, answers: { q1: String(hmiPeriod), q2: '3', q3: String(hmiQty), q4: String(histPeriod), q5: 'Tags go stale / BAD quality (COMM FAIL)' }, events: [] };
      },
    };
  },
};

// ------------------------------------------------------------------ ICS-004
export const ICS004: FunctionalLab = {
  meta: labById('ICS-004')!,
  canonicalSeed: 604004,
  concept: `A basic industrial network separates functions into subnets:
• Cell/area network (Level 1) – PLCs and their I/O.
• Control network (Level 2) – HMIs and local operator stations.
• Supervisory/site operations (Level 3) – historian, engineering workstation, OT services.
A router (or L3 switch/firewall) connects them; later labs restrict what crosses. Each device needs a correct address, mask and gateway, and the HMI/historian must point at the PLC's address.
IOS:  interface g0/0 ; ip address 10.0.1.1 255.255.255.0 ; no shutdown
Linux: ip addr add 10.0.2.20/24 dev eth0 ; ip route add default via 10.0.2.1
Verify: hmi status (GOOD quality) and historian status – real application traffic, not just ping.`,
  takeaways: ['Separate PLCs, HMIs and supervisory systems into their own subnets.', 'Address every device with the right gateway.', 'Verify with the application (HMI tag quality), not only ping.'],
  related: ['ICS-005', 'NET-005', 'ICS-008'],
  generate(seed, mode) {
    const rng = createRng(seed);
    const [l1, l2, l3] = nets(rng, 3);
    const t: Topology = { devices: [], links: [] };
    mk(t, 'router', 'OT-RTR', 380, 220, rng, 'r1');
    const r = byId(t, 'r1')!;
    if (!r.ifaces.some((i) => i.name === 'GigabitEthernet0/2')) r.ifaces.push({ name: 'GigabitEthernet0/2', mac: '00:1a:2b:3c:4d:02', adminUp: false });
    sw(t, 'SW-CELL', rng, 's1', 160, 360);
    sw(t, 'SW-CTRL', rng, 's2', 380, 80);
    sw(t, 'SW-SUP', rng, 's3', 600, 360);
    plc(t, 'PLC-A', rng, 'pa', `${l1}.10`, `${l1}.1`, 60, 440);
    plc(t, 'PLC-B', rng, 'pb', `${l1}.11`, `${l1}.1`, 240, 440);
    const hmi = icsHost(t, 'HMI1', rng, 'hmi', `${l2}.99`, undefined, 380, 0, 'hmi', '0.0.0.0');
    const hist = icsHost(t, 'HIST1', rng, 'hist', `${l3}.30`, undefined, 520, 440, 'historian', `${l1}.10`);
    icsHost(t, 'EWS1', rng, 'ews', `${l3}.40`, `${l3}.1`, 700, 440, 'ews');
    hmi.ifaces[0].ip = undefined;
    delete hmi.ifaces[0].prefix;
    hist.gateway = undefined;
    link(t, 'pa', 'eth0', 's1', fa(1));
    link(t, 'pb', 'eth0', 's1', fa(2));
    link(t, 'hmi', 'eth0', 's2', fa(1));
    link(t, 'hist', 'eth0', 's3', fa(1));
    link(t, 'ews', 'eth0', 's3', fa(2));
    link(t, 's1', G1, 'r1', G0);
    link(t, 's2', G1, 'r1', G1);
    link(t, 's3', G1, 'r1', 'GigabitEthernet0/2');
    const plcB = hard(mode);
    const ok = (topo: Topology, from: string, ip: string) => modbusRequest(JSON.parse(JSON.stringify(topo)), from, ip, { fc: 3, unit: 1, addr: 0, qty: 1 }).ok;
    const tasks: Task[] = [
      { id: 'router', text: `OT-RTR routes the three networks: Gi0/0 ${l1}.1/24 (cell), Gi0/1 ${l2}.1/24 (control), Gi0/2 ${l3}.1/24 (supervisory), all up.`, explain: 'ip address + no shutdown.', check: ({ topo }) => {
          const rr = byId(topo, 'r1')!;
          for (const [n, ip] of [[G0, `${l1}.1`], [G1, `${l2}.1`], ['GigabitEthernet0/2', `${l3}.1`]] as const) {
            const i = getIface(rr, n)!;
            if (i.ip !== ip || i.prefix !== 24 || !i.adminUp) return failR(`${n} is ${i.ip ?? 'unaddressed'}/${i.prefix ?? '-'} ${i.adminUp ? 'up' : 'shutdown'}.`);
          }
          return pass('Router configured.');
        } },
      { id: 'hmi', text: `HMI1 uses ${l2}.20/24 with gateway ${l2}.1, its runtime points at PLC-A (${l1}.10), and "hmi status" shows GOOD tags.`, explain: 'Address the host, edit /opt/hmi/hmi.conf, restart the hmi service.', check: ({ topo }) => {
          const d = byId(topo, 'hmi')!;
          if (d.ifaces[0].ip !== `${l2}.20` || d.gateway !== `${l2}.1`) return failR(`HMI1 is ${d.ifaces[0].ip ?? 'unaddressed'} gw ${d.gateway ?? 'none'}.`);
          if (!/plc\s*=\s*/.test(sysIn(topo, 'hmi').fs['/opt/hmi/hmi.conf']?.c ?? '') || !new RegExp(`plc\\s*=\\s*${l1.replace(/\./g, '\\.')}\\.10\\b`).test(sysIn(topo, 'hmi').fs['/opt/hmi/hmi.conf']!.c!)) return failR('hmi.conf does not point at PLC-A.');
          return ok(topo, 'hmi', `${l1}.10`) ? pass('HMI communicates with PLC-A.') : failR('HMI1 cannot reach PLC-A over Modbus.');
        } },
      { id: 'hist', text: `HIST1 (${l3}.30) has default gateway ${l3}.1 and collects from PLC-A${plcB ? ' and can also read PLC-B' : ''}.`, explain: 'Missing gateway.', check: ({ topo }) => {
          if (byId(topo, 'hist')!.gateway !== `${l3}.1`) return failR('HIST1 has no/incorrect default gateway.');
          if (!ok(topo, 'hist', `${l1}.10`)) return failR('HIST1 cannot read PLC-A.');
          if (plcB && !ok(topo, 'hist', `${l1}.11`)) return failR('HIST1 cannot read PLC-B.');
          return pass('Historian collecting.');
        } },
      { id: 'q', text: 'Answer: why verify with the HMI\'s tag quality rather than only ping?', explain: 'Application-level proof.', check: ({ answers }) => pickAnswer(answers, 'q', 'Ping proves IP reachability, not that the industrial protocol works') },
    ];
    const rCmds = ['enable', 'configure terminal', 'interface g0/0', `ip address ${l1}.1 255.255.255.0`, 'no shutdown', 'exit', 'interface g0/1', `ip address ${l2}.1 255.255.255.0`, 'no shutdown', 'exit', 'interface g0/2', `ip address ${l3}.1 255.255.255.0`, 'no shutdown', 'end'];
    const hmiCmds = [...setAddrCmds(hmi, `${l2}.20`, 24, '255.255.255.0', `${l2}.1`), ...writeAsRoot('/opt/hmi/hmi.conf', `# HMI runtime (simulated)\nplc = ${l1}.10\nunit = 1\ntags = TANK_LEVEL:input:0,SP_HIGH:holding:0,SP_LOW:holding:1,PUMP_CMD:coil:0\n`), 'sudo systemctl restart hmi', 'hmi status'];
    const histCmds = [`sudo ip route add default via ${l3}.1`];
    return {
      seed,
      brief: `Commission a small industrial network. OT-RTR joins the cell network (${l1}.0/24: PLC-A .10, PLC-B .11), the control network (${l2}.0/24: HMI1 should be .20) and the supervisory network (${l3}.0/24: HIST1 .30, EWS1 .40). The router is unconfigured, HMI1 has no address and its runtime is not pointed at a PLC, and HIST1 is missing its gateway. Make the HMI show GOOD values from PLC-A and the historian collect.${SAFE}`,
      summary: `${l1}/${l2}/${l3}`,
      topology: t,
      tasks,
      answers: [{ id: 'q', label: 'Why HMI quality, not ping?', options: ['Ping proves IP reachability, not that the industrial protocol works', 'Ping is blocked by PLCs by law', 'HMIs cannot ping', 'There is no difference'] }],
      examMinutes: 35,
      guided: [
        { title: 'Router', device: 'OT-RTR', cmd: 'show ip interface brief', body: 'Address Gi0/0–Gi0/2 and no shutdown.' },
        { title: 'HMI address', device: 'HMI1', cmd: `sudo ip addr add ${l2}.20/24 dev eth0`, body: `sudo ip route add default via ${l2}.1` },
        { title: 'HMI runtime', device: 'HMI1', cmd: 'sudo nano /opt/hmi/hmi.conf', body: `plc = ${l1}.10, then sudo systemctl restart hmi; hmi status.` },
        { title: 'Historian', device: 'HIST1', cmd: `sudo ip route add default via ${l3}.1`, body: 'historian status should read GOOD.' },
      ],
      hints: ['Router first, then hosts, then application config.', 'show ip interface brief ; ip addr ; hmi status', 'HMI needs address + gateway + plc= in hmi.conf + restart.', 'HIST1 only lacks its default route.', `OT-RTR:\n${rCmds.join('\n')}\nHMI1:\n${hmiCmds.join('\n')}\nHIST1:\n${histCmds.join('\n')}`],
      solution: `OT-RTR:\n ${rCmds.join('\n ')}\nHMI1:\n ${hmiCmds.join('\n ')}\nHIST1:\n ${histCmds.join('\n ')}`,
      solve(t) {
        t = ios(t, 'r1', rCmds);
        t = sh(t, 'hmi', hmiCmds);
        t = sh(t, 'hist', histCmds);
        return { topo: t, answers: { q: 'Ping proves IP reachability, not that the industrial protocol works' }, events: [] };
      },
    };
  },
};

// ------------------------------------------------------------------ ICS-005
const PURDUE: Record<string, { level: string; desc: string }> = {
  'FT-101': { level: '0', desc: 'Level transmitter on tank T-1 (4–20 mA)' },
  'PUMP-P1': { level: '0', desc: 'Transfer pump motor' },
  'PLC-A': { level: '1', desc: 'Controller running the tank-fill logic' },
  'SIS-1': { level: '1', desc: 'Safety instrumented system logic solver (high-high level trip)' },
  'HMI-CR1': { level: '2', desc: 'Control-room operator HMI' },
  'HIST-OT': { level: '3', desc: 'Plant historian (OT side)' },
  'EWS-1': { level: '3', desc: 'Engineering workstation with PLC programming software' },
  'HIST-REPL': { level: '3.5', desc: 'Historian replica for business users, between the IT and OT firewalls' },
  'PATCH-SRV': { level: '3.5', desc: 'Patch/AV update staging server in the industrial DMZ' },
  'ERP-1': { level: '4', desc: 'Business ERP / planning system' },
  'MAIL-1': { level: '4', desc: 'Corporate e-mail server' },
  'CLOUD-BI': { level: '5', desc: 'Enterprise analytics in the corporate cloud' },
};
export const ICS005: FunctionalLab = {
  meta: labById('ICS-005')!,
  canonicalSeed: 605005,
  concept: `The Purdue Enterprise Reference Architecture (PERA), as used by ISA/IEC 62443 discussions, layers an industrial enterprise:
  Level 0 – physical process: sensors, actuators, motors, valves
  Level 1 – basic control: PLCs, RTUs, safety instrumented systems (SIS)
  Level 2 – supervisory control: HMIs, local SCADA servers
  Level 3 – site operations: plant historian, engineering workstations, OT domain/AV/patch services
  Level 3.5 – industrial DMZ (IDMZ): brokers between IT and OT – historian replicas, jump hosts, patch staging
  Level 4 – business logistics: ERP, e-mail, corporate IT
  Level 5 – enterprise / internet / cloud
Zones group assets with the same security needs; CONDUITS are the controlled communication paths between zones. No conduit should pass directly from Level 4 to Levels 0–3 – traffic terminates in the IDMZ.`,
  takeaways: ['Place every asset in a level by FUNCTION, not by location.', 'Level 3.5 (IDMZ) brokers all IT↔OT exchange.', 'Conduits are the only allowed paths between zones.'],
  related: ['ICS-002', 'ICS-008', 'ICS-009'],
  generate(seed, mode) {
    const rng = createRng(seed);
    const t: Topology = { devices: [], links: [] };
    const e = icsHost(t, 'ANALYST', rng, 'ws', '10.50.0.10', undefined, 300, 200, 'it');
    const keys = rng.shuffle(Object.keys(PURDUE)).slice(0, hard(mode) ? 12 : 9);
    if (!keys.some((k) => PURDUE[k].level === '3.5')) keys[0] = 'HIST-REPL';
    dirAt(e.sys!, '/home/student/purdue', 0o755, 'student', 'student');
    fileAt(e.sys!, '/home/student/purdue/assets.txt', `Asset register (functions only):\n${keys.map((k) => `${k.padEnd(10)} ${PURDUE[k].desc}`).join('\n')}\n`, 0o644, 'student', 'student');
    const tasks: Task[] = [
      { id: 'levels', text: 'Write ~/purdue/levels.csv with asset,level for every asset in ~/purdue/assets.txt (levels 0, 1, 2, 3, 3.5, 4, 5).', explain: 'By function.', check: ({ topo }) => {
          const m = csvMap(topo, 'ws', '/home/student/purdue/levels.csv');
          for (const k of keys) {
            const got = m[k]?.[0];
            if (got === undefined) return failR(`${k} is missing.`);
            if (got !== PURDUE[k].level) return failR(`${k}: level ${got} is not right for "${PURDUE[k].desc}".`);
          }
          return pass('All assets placed correctly.');
        } },
      { id: 'q1', text: 'Answer: what is Level 3.5?', explain: 'The industrial DMZ.', check: ({ answers }) => pickAnswer(answers, 'q1', 'The industrial DMZ between IT and OT') },
      { id: 'q2', text: 'Answer: in IEC 62443 terms, a controlled communication path between two zones is a …', explain: 'Conduit.', check: ({ answers }) => pickAnswer(answers, 'q2', 'Conduit') },
      { id: 'q3', text: 'Answer: may an ERP server (Level 4) connect directly to a PLC (Level 1)?', explain: 'No – terminate in the IDMZ.', check: ({ answers }) => pickAnswer(answers, 'q3', 'No – IT/OT traffic must terminate in the IDMZ') },
    ];
    const content = ['asset,level', ...keys.map((k) => `${k},${PURDUE[k].level}`)];
    const cmds = [`printf '%s\\n' ${content.map((x) => `'${x}'`).join(' ')} > ~/purdue/levels.csv`];
    return {
      seed,
      brief: `Map the assets of a chemical site onto the Purdue model. The asset register (~/purdue/assets.txt) lists each asset by function only. Assign every asset its level in ~/purdue/levels.csv, then answer questions about zones and conduits.`,
      summary: `${keys.length} assets`,
      topology: t,
      tasks,
      answers: [{ id: 'q1', label: 'Level 3.5 is', options: ['The industrial DMZ between IT and OT', 'The safety system', 'The cloud', 'The field devices'] }, { id: 'q2', label: 'Path between zones', options: ['Conduit', 'Tunnel', 'Trunk', 'Bridge'] }, { id: 'q3', label: 'ERP → PLC directly?', options: ['No – IT/OT traffic must terminate in the IDMZ', 'Yes, over a VPN', 'Yes, if read-only', 'Only on weekends'] }],
      examMinutes: 20,
      guided: [
        { title: 'Read the register', device: 'ANALYST', cmd: 'cat ~/purdue/assets.txt', body: 'Decide by function: physical process, control, supervision, site operations, DMZ, business, enterprise.' },
        { title: 'Write the mapping', device: 'ANALYST', cmd: 'nano ~/purdue/levels.csv', body: 'asset,level per line (use 3.5 for the IDMZ).' },
      ],
      hints: ['0 field, 1 control, 2 supervisory, 3 site ops, 3.5 IDMZ, 4 business, 5 enterprise/cloud.', 'A SIS logic solver is Level 1 (it is a controller).', 'Historian replica and patch staging live in the IDMZ.', 'EWS and the OT historian are Level 3.', content.join('\n')],
      solution: content.join('\n'),
      solve(t) {
        t = sh(t, 'ws', cmds);
        return { topo: t, answers: { q1: 'The industrial DMZ between IT and OT', q2: 'Conduit', q3: 'No – IT/OT traffic must terminate in the IDMZ' }, events: [] };
      },
    };
  },
};

// ------------------------------------------------------------------ ICS-006
export const ICS006: FunctionalLab = {
  meta: labById('ICS-006')!,
  canonicalSeed: 606006,
  concept: `Modbus/TCP has no authentication: anyone who can reach TCP 502 can read or WRITE. Analysts therefore baseline who talks to each PLC and with which function codes.
Function codes: 1 read coils, 2 read discrete inputs, 3 read holding registers, 4 read input registers – READS; 5 write single coil, 6 write single register, 15 write multiple coils, 16 write multiple registers – WRITES; 8 diagnostics, 43 read device identification, 90 vendor programming (Schneider Unity).
Useful tshark filters:
  modbus.func_code in {5 6 15 16}                    all writes
  modbus.func_code in {5 6 15 16} && !modbus.request_frame   only the requests (responses also carry the code)
  -T fields -e frame.time_relative -e ip.src -e modbus.func_code -e modbus.reference_num -e modbus.regval_uint16
  -q -z conv,ip                                      who talks to whom
Unusual: a new IP talking to the PLC, writes outside operator activity, values outside the safe range, identification/diagnostic requests from non-engineering hosts.`,
  takeaways: ['Reads (1–4) vs writes (5, 6, 15, 16) – writes change the process.', 'Baseline talkers and function codes; new talkers + writes = investigate.', 'Extract evidence with -T fields and keep it.'],
  related: ['ICS-003', 'ICS-012', 'NET-019'],
  generate(seed, mode) {
    const rng = createRng(seed);
    const [net] = nets(rng, 1);
    const t: Topology = { devices: [], links: [] };
    sw(t, 'SW-OT', rng, 'sw', 360, 220);
    const p = plc(t, 'PLC1', rng, 'plc', `${net}.10`, undefined, 140, 360);
    icsHost(t, 'HMI1', rng, 'hmi', `${net}.20`, undefined, 360, 80, 'hmi', `${net}.10`);
    icsHost(t, 'OT-SENSOR', rng, 'tap', `${net}.99`, undefined, 580, 360, 'sensor');
    ['plc', 'hmi', 'tap'].forEach((id, i) => link(t, id, 'eth0', 'sw', fa(i + 1)));
    const rogue = `${net}.${rng.int(150, 199)}`;
    const reg = 0;
    const evilVal = rng.pick([990, 1200, 9999]);
    const t0 = rng.int(20, 40);
    const extra: CapPkt[] = [
      { t: 12.31, src: `${net}.20`, dst: `${net}.10`, sport: 41001, dport: 502, proto: 'modbus', len: 80, tid: 9001, unit: 1, fc: 6, addr: 1, qty: 1, values: [210] },
      { t: 12.314, src: `${net}.10`, dst: `${net}.20`, sport: 502, dport: 41001, proto: 'modbus', len: 80, tid: 9001, unit: 1, fc: 6, resp: true, values: [210] },
      { t: t0 - 3, src: rogue, dst: `${net}.10`, sport: 51000, dport: 502, proto: 'modbus', len: 78, tid: 1, unit: 1, fc: 43, addr: 0, qty: 0 },
      { t: t0 - 2.996, src: `${net}.10`, dst: rogue, sport: 502, dport: 51000, proto: 'modbus', len: 120, tid: 1, unit: 1, fc: 43, resp: true, ident: { VendorName: p.ics!.vendor, ProductCode: p.ics!.model, MajorMinorRevision: p.ics!.firmware } },
      { t: t0, src: rogue, dst: `${net}.10`, sport: 51001, dport: 502, proto: 'modbus', len: 80, tid: 2, unit: 1, fc: 6, addr: reg, qty: 1, values: [evilVal] },
      { t: t0 + 0.004, src: `${net}.10`, dst: rogue, sport: 502, dport: 51001, proto: 'modbus', len: 80, tid: 2, unit: 1, fc: 6, resp: true, values: [evilVal] },
      ...(hard(mode)
        ? [
            { t: t0 + 1, src: rogue, dst: `${net}.10`, sport: 51002, dport: 502, proto: 'modbus' as const, len: 79, tid: 3, unit: 1, fc: 5, addr: 0, qty: 1, values: [0] },
            { t: t0 + 1.004, src: `${net}.10`, dst: rogue, sport: 502, dport: 51002, proto: 'modbus' as const, len: 79, tid: 3, unit: 1, fc: 5, resp: true, values: [0] },
          ]
        : []),
    ];
    writeCapture(t, 'tap', '/home/student/captures/incident.pcap', { seconds: 60, pollers: [{ ip: `${net}.20`, fc: 3, addr: 0, qty: 3, period: 1 }], plc: { ip: `${net}.10`, unit: 1, values: readValues(p) }, extra });
    dirAt(sysIn(t, 'tap'), '/home/student/analysis', 0o755, 'student', 'student');
    const writes = extra.filter((x) => !x.resp && [5, 6, 15, 16].includes(x.fc!)).length;
    const tasks: Task[] = [
      { id: 'evidence', text: 'Extract every Modbus WRITE request (not responses) to ~/analysis/writes.tsv with fields: time, source IP, function code, register, value(s).', explain: "tshark -Y 'modbus.func_code in {5 6 15 16} && !modbus.request_frame' -T fields …", check: ({ topo }) => {
          const rows = (sysIn(topo, 'tap').fs['/home/student/analysis/writes.tsv']?.c ?? '').trim().split('\n').filter(Boolean);
          if (rows.length !== writes) return failR(`writes.tsv has ${rows.length} rows; there are ${writes} write requests in the capture (exclude responses).`);
          if (!rows.some((r) => r.includes(rogue) && r.includes(String(evilVal)))) return failR('The suspicious write (source and value) is not in writes.tsv.');
          return pass('Write requests extracted as evidence.');
        } },
      { id: 'q1', text: 'Answer: the IP address that is not a known HMI/EWS but WROTE to the PLC.', explain: 'New talker issuing writes.', check: ({ answers }) => answerEq(answers, 'q1', rogue, 'IP') },
      { id: 'q2', text: 'Answer: the value it wrote to the high-level setpoint (holding register 0 / reference 1).', explain: 'modbus.regval_uint16.', check: ({ answers }) => answerEq(answers, 'q2', evilVal, 'Value') },
      { id: 'q3', text: 'Answer: what did that host do just BEFORE writing (function code 43)?', explain: 'Read Device Identification – reconnaissance.', check: ({ answers }) => pickAnswer(answers, 'q3', 'Read Device Identification (reconnaissance)') },
      { id: 'q4', text: 'Answer: which function code does the legitimate HMI use to change a setpoint in this capture?', explain: 'FC 6 Write Single Register at t≈12 s.', check: ({ answers }) => answerEq(answers, 'q4', 6, 'FC') },
    ];
    const filter = 'modbus.func_code in {5 6 15 16} && !modbus.request_frame';
    const cmds = [`tshark -r ~/captures/incident.pcap -Y '${filter}' -T fields -e frame.time_relative -e ip.src -e modbus.func_code -e modbus.reference_num -e modbus.regval_uint16 > ~/analysis/writes.tsv`];
    return {
      seed,
      brief: `Operators saw the tank overfill alarm setpoint change unexpectedly. OT-SENSOR captured 60 seconds of control-network traffic around the event (~/captures/incident.pcap). The only legitimate Modbus clients are HMI1 (${net}.20) and, occasionally, the engineering workstation (none present in this capture). Analyse the Modbus traffic: separate reads from writes, find the unusual write and its source, and save the write requests as evidence.${SAFE}`,
      summary: rogue,
      topology: t,
      tasks,
      answers: [{ id: 'q1', label: 'Rogue writer IP' }, { id: 'q2', label: 'Value written' }, { id: 'q3', label: 'Before the write (FC 43)', options: ['Read Device Identification (reconnaissance)', 'Firmware upload', 'Write multiple coils', 'Diagnostics restart'] }, { id: 'q4', label: 'HMI setpoint FC' }],
      examMinutes: 30,
      guided: [
        { title: 'Who talks to the PLC?', device: 'OT-SENSOR', cmd: 'tshark -r ~/captures/incident.pcap -q -z conv,ip', body: 'Any conversation that is not HMI1?' },
        { title: 'Writes only', device: 'OT-SENSOR', cmd: `tshark -r ~/captures/incident.pcap -Y '${filter}'`, body: 'Requests with FC 5/6/15/16.' },
        { title: 'Details', device: 'OT-SENSOR', cmd: `tshark -r ~/captures/incident.pcap -Y 'ip.src == ${rogue}' -V`, body: 'What did it ask before writing?' },
        { title: 'Evidence', device: 'OT-SENSOR', cmd: cmds[0], body: 'Fields: time, source, FC, register, value.' },
      ],
      hints: ['Baseline: HMI1 polls with FC 3 every second.', '-q -z conv,ip shows a new talker.', `${rogue} sends FC 43 then FC 6 to reference 0.`, 'Exclude responses with !modbus.request_frame.', cmds[0]],
      solution: `${cmds[0]}\nRogue ${rogue} wrote ${evilVal} (FC 6, register 0) after an FC 43 identification request.`,
      solve(t) {
        t = sh(t, 'tap', cmds);
        return { topo: t, answers: { q1: rogue, q2: String(evilVal), q3: 'Read Device Identification (reconnaissance)', q4: '6' }, events: [] };
      },
    };
  },
};
