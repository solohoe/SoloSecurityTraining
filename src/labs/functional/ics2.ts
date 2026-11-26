// ICS-007 … ICS-011: secure industrial protocols (DNP3, OPC UA), IT/OT segmentation, the industrial
// DMZ, protocol-aware (Modbus DPI) firewall policy and passive asset inventory. All plants are simulated.
import { createRng } from '../../engine/rng';
import type { Topology } from '../../engine/types';
import { labById } from '../catalog';
import type { FunctionalLab, Task } from '../types';
import { byId, fa, hard, link, nets, pickAnswer } from './common';
import { answerEq, dirAt, failR, fileAt, pass, sh, sysIn, writeAsRoot } from './linuxCommon';
import { addService, icsHost, otFirewall, plc, readValues, sw, VENDORS, writeCapture } from './icsCommon';
import { flows } from './secCommon';
import { iptSave } from '../../os/linux/iptables';
import { modbusRequest } from '../../os/ics/net';
import { dnp3Conf, opcEndpoints } from '../../os/linux/icscmds';
import { encodeCap, pollCapture, type CapPkt } from '../../os/ics/pcap';

const SAFE = '\nSafety first: this is a simulated plant. On a real one, every change goes through management of change (MOC) and is scheduled with operations.';
const lines = (t: Topology, id: string, p: string) => (sysIn(t, id).fs[p]?.c ?? '').split('\n').map((x) => x.trim()).filter((x) => x && !x.startsWith('#'));
const persisted = (topo: Topology, id = 'fw') => {
  const s = sysIn(topo, id);
  const f = s.fs['/etc/iptables/rules.v4']?.c;
  if (!f) return failR('/etc/iptables/rules.v4 does not exist – save the running ruleset (netfilter-persistent save).');
  const norm = (x: string) => x.split('\n').filter((l) => l.startsWith('-') || l.startsWith(':')).map((l) => l.replace(/\[\d+:\d+\]/, '').trim()).join('\n');
  return norm(f) === norm(iptSave(s)) ? pass('Running rules are saved.') : failR('rules.v4 differs from the running ruleset – save again.');
};
const mb = (topo: Topology, from: string, ip: string, fc: number, values?: number[]) => {
  const c: Topology = JSON.parse(JSON.stringify(topo));
  const p = c.devices.find((d) => d.ics && d.ifaces.some((i) => i.ip === ip));
  const addr = 0;
  const v = values ?? (fc === 5 ? [p?.ics?.coils[0] ?? 1] : fc === 6 || fc === 16 ? [p?.ics?.holding[0] ?? 800] : undefined);
  return modbusRequest(c, from, ip, { fc, unit: 1, addr, qty: 1, values: v }).ok;
};

// ------------------------------------------------------------------ ICS-007
export const ICS007: FunctionalLab = {
  meta: labById('ICS-007')!,
  canonicalSeed: 607007,
  concept: `Classic industrial protocols (Modbus, DNP3) were designed without security; modern options add it.
DNP3 (TCP 20000, utilities): Secure Authentication v5 (SAv5, IEEE 1815-2012) adds HMAC challenge/response for critical requests (operate, write, restart) – it authenticates, it does NOT encrypt. DNP3 over TLS adds confidentiality. Outstations should also accept only known master addresses.
OPC UA (TCP 4840): built-in security per endpoint –
  SecurityMode None (no protection), Sign (integrity), SignAndEncrypt (integrity + confidentiality)
  SecurityPolicy – Basic256Sha256 / Aes128_Sha256_RsaOaep / Aes256_Sha256_RsaPss are current; Basic128Rsa15 and Basic256 are DEPRECATED (SHA-1).
  User tokens – Anonymous should be disabled; use UserName or X.509 certificates.
  Application certificates – trust only listed client certs (no "trust all").
Simulated configs: /etc/opcua/server.conf (security_modes, security_policies, allow_anonymous, username_password, trust_all_client_certs) and /etc/dnp3/outstation.conf (secure_authentication, allowed_masters). Changes apply after systemctl restart.
Verify: uaclient endpoints opc.tcp://HOST:4840 ; dnp3-master poll HOST`,
  takeaways: ['OPC UA: SignAndEncrypt, current policies, no anonymous, trust list.', 'DNP3 SAv5 authenticates critical requests; it does not encrypt.', 'Restrict outstations to known masters; verify from both a legit and a rogue client.'],
  related: ['ICS-002', 'ICS-010', 'SEC-012'],
  generate(seed, mode) {
    const rng = createRng(seed);
    const [net] = nets(rng, 1);
    const t: Topology = { devices: [], links: [] };
    sw(t, 'SW-OT', rng, 'sw', 360, 220);
    const m = icsHost(t, 'SCADA-MASTER', rng, 'm', `${net}.10`, undefined, 140, 80, 'ews');
    const ua = icsHost(t, 'OPCUA-SRV', rng, 'ua', `${net}.40`, undefined, 580, 80, 'jump');
    const out = icsHost(t, 'RTU-GW', rng, 'out', `${net}.50`, undefined, 580, 360, 'jump');
    const rogue = icsHost(t, 'CONTRACTOR-PC', rng, 'rogue', `${net}.${rng.int(120, 180)}`, undefined, 140, 360, 'ews');
    ['m', 'ua', 'out', 'rogue'].forEach((id, i) => link(t, id, 'eth0', 'sw', fa(i + 1)));
    const uaConf = `# OPC UA server (simulated)\nendpoint = opc.tcp://0.0.0.0:4840\nsecurity_modes = None,Sign,SignAndEncrypt\nsecurity_policies = Basic128Rsa15,Basic256,Basic256Sha256\nallow_anonymous = true\nusername_password = false\ntrust_all_client_certs = true\n`;
    dirAt(ua.sys!, '/etc/opcua', 0o755);
    fileAt(ua.sys!, '/etc/opcua/server.conf', uaConf);
    fileAt(ua.sys!, '/usr/sbin/opcua-server', '#!/bin/sh\n', 0o755);
    addService(ua, 'opcua-server', 4840, 'tcp', '/usr/sbin/opcua-server');
    ua.sys!.icsLive = { opcua: uaConf };
    const dConf = `# DNP3 outstation (simulated)\noutstation_address = 10\nallowed_masters = any\nsecure_authentication = none\nunsolicited = enabled\n`;
    dirAt(out.sys!, '/etc/dnp3', 0o755);
    fileAt(out.sys!, '/etc/dnp3/outstation.conf', dConf);
    fileAt(out.sys!, '/usr/sbin/dnp3-outstation', '#!/bin/sh\n', 0o755);
    addService(out, 'dnp3-outstation', 20000, 'tcp', '/usr/sbin/dnp3-outstation');
    out.sys!.icsLive = { dnp3: dConf };
    dirAt(m.sys!, '/home/student/verify', 0o755, 'student', 'student');
    void rogue;
    const users = hard(mode);
    const tasks: Task[] = [
      { id: 'ua', text: `OPC UA server (running config): only SignAndEncrypt${hard(mode) ? '' : ' (Sign optional)'} endpoints, no deprecated policies (Basic128Rsa15, Basic256), anonymous disabled, client certs from a trust list only.${users ? ' Username/password tokens enabled.' : ''}`, explain: 'Edit /etc/opcua/server.conf, systemctl restart opcua-server.', check: ({ topo }) => {
          const live = sysIn(topo, 'ua').icsLive?.opcua;
          if (live === undefined) return failR('The OPC UA server is not running.');
          const e = opcEndpoints(live);
          if (!e.endpoints.length) return failR('The server exposes no endpoints.');
          if (e.endpoints.some((x) => x.mode === 'None')) return failR('An endpoint with SecurityMode None is still exposed (running config).');
          if (hard(mode) && e.endpoints.some((x) => x.mode !== 'SignAndEncrypt')) return failR('Challenge: only SignAndEncrypt endpoints are allowed.');
          if (e.endpoints.some((x) => ['Basic128Rsa15', 'Basic256'].includes(x.policy))) return failR('A deprecated security policy is still offered.');
          if (e.anonymous) return failR('Anonymous login is still allowed.');
          if (e.certTrust !== 'trust-list') return failR('The server still trusts all client certificates.');
          if (users && !e.users) return failR('Username/password tokens are not enabled.');
          return pass('OPC UA endpoints hardened.');
        } },
      { id: 'dnp3', text: `DNP3 outstation (running config): Secure Authentication v5 enabled and only SCADA-MASTER (${net}.10) accepted as master.`, explain: 'secure_authentication = sav5 ; allowed_masters = …', check: ({ topo }) => {
          const c = dnp3Conf(sysIn(topo, 'out').icsLive?.dnp3);
          if (c.sa !== 'sav5') return failR(`secure_authentication is "${c.sa}" in the running config.`);
          if (c.masters.length !== 1 || c.masters[0] !== `${net}.10`) return failR(`allowed_masters is "${c.masters.join(',')}".`);
          return pass('DNP3 outstation hardened.');
        } },
      { id: 'verify', text: 'On SCADA-MASTER save the verification evidence: uaclient endpoints output to ~/verify/opcua.txt and a successful DNP3 poll to ~/verify/dnp3.txt (run after hardening).', explain: 'Evidence must show the hardened state.', check: ({ topo }) => {
          const fs = sysIn(topo, 'm').fs;
          const o = fs['/home/student/verify/opcua.txt']?.c ?? '';
          const d = fs['/home/student/verify/dnp3.txt']?.c ?? '';
          if (!/GetEndpoints/.test(o)) return failR('~/verify/opcua.txt has no uaclient endpoints output.');
          if (/SecurityMode: None|Anonymous|DEPRECATED/.test(o)) return failR('opcua.txt still shows an insecure endpoint – it was captured before hardening.');
          if (!/integrity poll/i.test(d) || !/SAV5/.test(d)) return failR('~/verify/dnp3.txt must show a successful poll with SAv5 enabled.');
          return pass('Evidence captured.');
        } },
      { id: 'q1', text: 'Answer: what does DNP3 Secure Authentication v5 provide?', explain: 'Authentication/integrity of critical requests – not encryption.', check: ({ answers }) => pickAnswer(answers, 'q1', 'Authentication of critical requests (no encryption)') },
      { id: 'q2', text: 'Answer: which OPC UA security mode protects confidentiality?', explain: 'SignAndEncrypt.', check: ({ answers }) => pickAnswer(answers, 'q2', 'SignAndEncrypt') },
    ];
    const newUa = `# OPC UA server (simulated) – hardened\nendpoint = opc.tcp://0.0.0.0:4840\nsecurity_modes = SignAndEncrypt\nsecurity_policies = Basic256Sha256,Aes256_Sha256_RsaPss\nallow_anonymous = false\nusername_password = ${users ? 'true' : 'false'}\ntrust_all_client_certs = false\n`;
    const newD = `# DNP3 outstation (simulated) – hardened\noutstation_address = 10\nallowed_masters = ${net}.10\nsecure_authentication = sav5\nunsolicited = enabled\n`;
    const uaCmds = [...writeAsRoot('/etc/opcua/server.conf', newUa), 'sudo systemctl restart opcua-server'];
    const dCmds = [...writeAsRoot('/etc/dnp3/outstation.conf', newD), 'sudo systemctl restart dnp3-outstation'];
    const mCmds = [`uaclient endpoints opc.tcp://${net}.40:4840 > ~/verify/opcua.txt`, `dnp3-master poll ${net}.50 > ~/verify/dnp3.txt`];
    return {
      seed,
      brief: `Two protocol servers on the control network were installed with vendor defaults: OPCUA-SRV (${net}.40) offers unsecured and deprecated OPC UA endpoints with anonymous access, and the DNP3 outstation on RTU-GW (${net}.50) accepts any master without authentication. Harden both, then capture verification evidence from SCADA-MASTER (${net}.10). CONTRACTOR-PC lets you test what an unauthorised client sees.${SAFE}`,
      summary: `${net}.40/${net}.50`,
      topology: t,
      tasks,
      answers: [{ id: 'q1', label: 'DNP3 SAv5 provides', options: ['Authentication of critical requests (no encryption)', 'Full encryption of all traffic', 'Firewalling', 'Nothing – it is deprecated'] }, { id: 'q2', label: 'Confidentiality mode', options: ['SignAndEncrypt', 'Sign', 'None', 'Anonymous'] }],
      examMinutes: 30,
      guided: [
        { title: 'See the problem', device: 'SCADA-MASTER', cmd: `uaclient endpoints opc.tcp://${net}.40:4840`, body: 'None mode, deprecated policies, Anonymous token, trust-all.' },
        { title: 'Harden OPC UA', device: 'OPCUA-SRV', cmd: 'sudo nano /etc/opcua/server.conf', body: 'security_modes = SignAndEncrypt ; security_policies = Basic256Sha256 ; allow_anonymous = false ; trust_all_client_certs = false. Then sudo systemctl restart opcua-server.' },
        { title: 'Harden DNP3', device: 'RTU-GW', cmd: 'sudo nano /etc/dnp3/outstation.conf', body: `secure_authentication = sav5 ; allowed_masters = ${net}.10 ; restart dnp3-outstation.` },
        { title: 'Test as the contractor', device: 'CONTRACTOR-PC', cmd: `dnp3-master poll ${net}.50`, body: 'Should now be rejected.' },
        { title: 'Evidence', device: 'SCADA-MASTER', cmd: mCmds[0], body: 'And the DNP3 poll to ~/verify/dnp3.txt.' },
      ],
      hints: ['Two config files, two restarts, then verify.', 'cat /etc/opcua/server.conf ; cat /etc/dnp3/outstation.conf', 'Remove None from security_modes and Basic128Rsa15/Basic256 from policies.', 'Running config only changes on systemctl restart.', `OPCUA-SRV:\n${uaCmds.join('\n')}\nRTU-GW:\n${dCmds.join('\n')}\nSCADA-MASTER:\n${mCmds.join('\n')}`],
      solution: `OPCUA-SRV:\n${newUa}\nRTU-GW:\n${newD}\nSCADA-MASTER:\n${mCmds.join('\n')}`,
      solve(t) {
        t = sh(t, 'ua', uaCmds);
        t = sh(t, 'out', dCmds);
        t = sh(t, 'm', mCmds);
        return { topo: t, answers: { q1: 'Authentication of critical requests (no encryption)', q2: 'SignAndEncrypt' }, events: [] };
      },
    };
  },
};

// ------------------------------------------------------------------ shared IT/OT topology
export function itOt(seed: number, dmz: boolean) {
  const rng = createRng(seed);
  const [it, ot, dz] = nets(rng, 3);
  const t: Topology = { devices: [], links: [] };
  otFirewall(t, 'OT-FW', rng, 'fw', [{ ip: `${it}.1` }, { ip: `${dmz ? dz : ot}.1` }, ...(dmz ? [{ ip: `${ot}.1` }] : [])], { x: 380, y: 220 });
  const otIf = dmz ? 'eth2' : 'eth1';
  sw(t, 'SW-IT', rng, 'sit', 160, 220);
  sw(t, 'SW-OT', rng, 'sot', 600, 220);
  link(t, 'sit', 'GigabitEthernet0/1', 'fw', 'eth0');
  link(t, 'sot', 'GigabitEthernet0/1', 'fw', otIf);
  icsHost(t, 'IT-PC', rng, 'itpc', `${it}.50`, `${it}.1`, 40, 120, 'it');
  icsHost(t, 'IT-ADMIN', rng, 'itadm', `${it}.5`, `${it}.1`, 40, 320, 'it');
  link(t, 'itpc', 'eth0', 'sit', fa(1));
  link(t, 'itadm', 'eth0', 'sit', fa(2));
  plc(t, 'PLC1', rng, 'plc', `${ot}.10`, `${ot}.1`, 720, 360);
  icsHost(t, 'HMI1', rng, 'hmi', `${ot}.20`, `${ot}.1`, 720, 80, 'hmi', `${ot}.10`);
  const hist = icsHost(t, 'HIST-OT', rng, 'hist', `${ot}.30`, `${ot}.1`, 600, 420, 'historian', `${ot}.10`);
  addService(hist, 'ssh', 22, 'tcp');
  const e = icsHost(t, 'EWS1', rng, 'ews', `${ot}.40`, `${ot}.1`, 820, 220, 'ews');
  addService(e, 'ssh', 22, 'tcp');
  ['plc', 'hmi', 'hist', 'ews'].forEach((id, i) => link(t, id, 'eth0', 'sot', fa(i + 1)));
  if (dmz) {
    sw(t, 'SW-IDMZ', rng, 'sdz', 380, 60);
    link(t, 'sdz', 'GigabitEthernet0/1', 'fw', 'eth1');
    const rep = icsHost(t, 'HIST-REPL', rng, 'repl', `${dz}.30`, `${dz}.1`, 280, -40, 'it');
    addService(rep, 'historian-web', 8086, 'tcp');
    const j = icsHost(t, 'JUMP1', rng, 'jump', `${dz}.40`, `${dz}.1`, 480, -40, 'jump');
    addService(j, 'xrdp', 3389, 'tcp');
    link(t, 'repl', 'eth0', 'sdz', fa(1));
    link(t, 'jump', 'eth0', 'sdz', fa(2));
  }
  return { t, rng, it, ot, dz };
}

// ------------------------------------------------------------------ ICS-008
export const ICS008: FunctionalLab = {
  meta: labById('ICS-008')!,
  canonicalSeed: 608008,
  concept: `IT/OT segmentation puts a firewall between business IT and the control network so a compromised office PC cannot reach PLCs. Principles:
• Default deny in both directions; allow only documented, business-justified flows (here: business users read the historian's web reports).
• No industrial protocols (Modbus 502, DNP3 20000, S7 102, EtherNet/IP 44818) from IT into OT.
• OT should not initiate connections to IT.
• Manage the firewall only from an admin host.
• Validate SAFELY: confirm the allowed flow works and that a blocked flow fails with a single, gentle, read-only check (e.g. one mbpoll read). Never point an aggressive scanner (nmap -T4/-A, full port sweeps) at a live control network – fragile PLCs and network modules have crashed from scans.
iptables on a Linux firewall (eth0 IT, eth1 OT):
  -P FORWARD DROP ; -A FORWARD -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
  -A FORWARD -i eth0 -o eth1 -d HIST -p tcp --dport 8086 -j ACCEPT
Save: netfilter-persistent save.`,
  takeaways: ['Default deny between IT and OT; document every allowed flow.', 'No industrial protocols from IT into OT.', 'Validate with gentle, read-only checks – never aggressive scans of PLCs.'],
  related: ['ICS-009', 'SEC-005', 'ICS-010'],
  generate(seed, mode) {
    const { t, it, ot } = itOt(seed, false);
    const fl = [
      { from: 'itpc', ip: `${ot}.30`, port: 8086, want: true, label: 'IT-PC → HIST-OT reports (8086)' },
      { from: 'itpc', ip: `${ot}.10`, port: 502, want: false, label: 'IT-PC → PLC1 Modbus' },
      { from: 'itpc', ip: `${ot}.40`, port: 22, want: false, label: 'IT-PC → EWS1 SSH' },
      { from: 'itpc', ip: `${ot}.30`, port: 22, want: false, label: 'IT-PC → HIST-OT SSH' },
      { from: 'itadm', ip: `${ot}.10`, port: 502, want: false, label: 'IT-ADMIN → PLC1 Modbus' },
      { from: 'hmi', ip: `${ot}.10`, port: 502, want: true, label: 'HMI1 → PLC1 Modbus (inside OT)' },
      { from: 'itadm', ip: `${it}.1`, port: 22, want: true, label: 'IT-ADMIN → OT-FW SSH' },
      { from: 'itpc', ip: `${it}.1`, port: 22, want: false, label: 'IT-PC → OT-FW SSH' },
    ];
    const tasks: Task[] = [
      { id: 'policy', text: 'OT-FW: INPUT and FORWARD default policies DROP.', explain: 'iptables -P', check: ({ topo }) => {
          const p = sysIn(topo, 'fw').ipt!.policy;
          return p.INPUT === 'DROP' && p.FORWARD === 'DROP' ? pass('Default deny.') : failR(`Policies: INPUT ${p.INPUT}, FORWARD ${p.FORWARD}.`);
        } },
      { id: 'flows', text: 'All required flows behave as specified (tested with real connections).', explain: 'Allowed and blocked.', check: ({ topo }) => flows(topo, fl) },
      { id: 'otit', text: 'OT hosts cannot open new connections into IT (e.g. HIST-OT → IT-PC SSH).', explain: 'No OT → IT rule.', check: ({ topo }) => {
          const r = flows(topo, [{ from: 'hist', ip: `${it}.50`, port: 22, want: false, label: 'HIST-OT → IT-PC SSH' }]);
          return r;
        } },
      { id: 'save', text: 'Rules saved to /etc/iptables/rules.v4.', explain: 'netfilter-persistent save', check: ({ topo }) => persisted(topo) },
      { id: 'safe', text: 'Validate SAFELY from IT-PC: save ONE read-only Modbus attempt to PLC1 (it must fail) in ~/validation.txt. No nmap against the OT network.', explain: 'mbpoll -1 … > ~/validation.txt 2>&1', check: ({ topo }) => {
          const s = sysIn(topo, 'itpc');
          const v = s.fs['/home/student/validation.txt']?.c ?? '';
          if (!v.trim()) return failR('~/validation.txt is empty or missing.');
          if (!/timed out|blocked|unreachable|refused|no route|filtered|fail/i.test(v)) return failR('validation.txt does not show the Modbus read failing – is the firewall in place?');
          const scans = [...s.journal, ...sysIn(topo, 'itadm').journal].filter((j) => j.unit === 'nmap' && j.msg.includes(`${ot}.`));
          if (scans.length) return failR('nmap was pointed at the OT network – on a real plant that could crash controllers.');
          const w = (byId(topo, 'plc')!.ics!.log ?? []).filter((l) => [5, 6, 15, 16].includes(l.fc) && !l.src.startsWith(`${ot}.`));
          return w.length ? failR('A Modbus WRITE reached PLC1 from IT – never test with writes.') : pass('Safe, read-only validation recorded.');
        } },
      { id: 'q', text: 'Answer: why not validate the segmentation with "nmap -A -T4" against the PLC subnet?', explain: 'Fragile devices.', check: ({ answers }) => pickAnswer(answers, 'q', 'Aggressive scans can crash or disrupt fragile control devices') },
    ];
    void mode;
    const rs = ['*filter', ':INPUT DROP [0:0]', ':FORWARD DROP [0:0]', ':OUTPUT ACCEPT [0:0]', '-A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT', '-A INPUT -i lo -j ACCEPT', `-A INPUT -i eth0 -s ${it}.5 -p tcp --dport 22 -j ACCEPT`, '-A FORWARD -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT', `-A FORWARD -i eth0 -o eth1 -d ${ot}.30 -p tcp --dport 8086 -j ACCEPT`, 'COMMIT'].join('\n') + '\n';
    const cmds = [...writeAsRoot('/root/itot.rules', rs), 'sudo iptables-restore /root/itot.rules', 'sudo netfilter-persistent save'];
    const vCmds = [`mbpoll -m tcp -a 1 -t 3 -r 1 -1 ${ot}.10 > ~/validation.txt 2>&1`];
    return {
      seed,
      brief: `OT-FW sits between business IT (${it}.0/24, eth0) and the control network (${ot}.0/24, eth1: PLC1 .10, HMI1 .20, HIST-OT .30, EWS1 .40) but forwards everything. Implement the approved policy:
• IT → OT: only HTTP reports on HIST-OT TCP 8086. Nothing else – especially no Modbus.
• OT → IT: no new connections.
• OT-FW management (SSH): only from IT-ADMIN (${it}.5).
Save the rules, then validate safely from IT-PC.${SAFE}`,
      summary: `${it}/${ot}`,
      topology: t,
      tasks,
      answers: [{ id: 'q', label: 'Why not nmap -A -T4?', options: ['Aggressive scans can crash or disrupt fragile control devices', 'nmap cannot scan Modbus', 'It is too slow', 'It needs a licence'] }],
      examMinutes: 35,
      guided: [
        { title: 'Today', device: 'IT-PC', cmd: `mbpoll -m tcp -a 1 -t 3 -r 1 -1 ${ot}.10`, body: 'An office PC can read the PLC – it could also write.' },
        { title: 'Ruleset', device: 'OT-FW', cmd: 'sudo nano /root/itot.rules', body: 'Default DROP, ESTABLISHED/RELATED, admin SSH, IT → HIST 8086.' },
        { title: 'Load & save', device: 'OT-FW', cmd: 'sudo iptables-restore /root/itot.rules', body: 'Then sudo netfilter-persistent save.' },
        { title: 'Safe validation', device: 'IT-PC', cmd: vCmds[0], body: 'One read, expected to fail. curl the historian on 8086 to confirm the allowed flow.' },
      ],
      hints: ['Write the policy as an iptables-restore file.', 'Remember the INPUT chain and the return traffic rule.', 'HMI↔PLC is inside OT – it never crosses the firewall.', 'One gentle mbpoll read is enough evidence.', `OT-FW:\n${rs}\n${cmds.slice(-2).join('\n')}\nIT-PC:\n${vCmds[0]}`],
      solution: `OT-FW /root/itot.rules:\n${rs}\nsudo iptables-restore /root/itot.rules\nsudo netfilter-persistent save\nIT-PC: ${vCmds[0]}`,
      solve(t) {
        t = sh(t, 'fw', cmds);
        t = sh(t, 'itpc', vCmds);
        return { topo: t, answers: { q: 'Aggressive scans can crash or disrupt fragile control devices' }, events: [] };
      },
    };
  },
};

// ------------------------------------------------------------------ ICS-009
export const ICS009: FunctionalLab = {
  meta: labById('ICS-009')!,
  canonicalSeed: 609009,
  concept: `The industrial DMZ (IDMZ, Purdue Level 3.5) breaks every direct IT↔OT connection: each side talks only to brokers in the DMZ.
• Data out: the OT historian PUSHES to a replica historian in the IDMZ; business users read the replica, never the OT historian.
• Remote access in: users connect to a hardened jump host (RDP/SSH with MFA) in the IDMZ; only the jump host may reach specific OT engineering services.
• Patches/AV: staged on a server in the IDMZ and pulled from OT.
• No traffic traverses the IDMZ end-to-end; nothing in the IDMZ may initiate arbitrary connections into OT.
A three-legged firewall (eth0 IT, eth1 IDMZ, eth2 OT) or two firewalls from different vendors implement it. Test each conduit and each forbidden path.`,
  takeaways: ['No direct IT↔OT flows – everything terminates in the IDMZ.', 'OT pushes data out; IT pulls from the replica.', 'Remote access only via a jump host, only to named OT services.'],
  related: ['ICS-005', 'ICS-008', 'ICS-010'],
  generate(seed, mode) {
    const { t, it, ot, dz } = itOt(seed, true);
    const fl = [
      { from: 'itpc', ip: `${dz}.30`, port: 8086, want: true, label: 'IT-PC → HIST-REPL (8086)' },
      { from: 'itadm', ip: `${dz}.40`, port: 3389, want: true, label: 'IT-ADMIN → JUMP1 RDP' },
      { from: 'hist', ip: `${dz}.30`, port: 8086, want: true, label: 'HIST-OT → HIST-REPL replication (8086)' },
      { from: 'jump', ip: `${ot}.40`, port: 22, want: true, label: 'JUMP1 → EWS1 SSH' },
      { from: 'itpc', ip: `${ot}.30`, port: 8086, want: false, label: 'IT-PC → HIST-OT directly' },
      { from: 'itpc', ip: `${ot}.10`, port: 502, want: false, label: 'IT-PC → PLC1 Modbus' },
      { from: 'itadm', ip: `${ot}.40`, port: 22, want: false, label: 'IT-ADMIN → EWS1 directly' },
      { from: 'itpc', ip: `${dz}.40`, port: 3389, want: false, label: 'IT-PC → JUMP1 (not an admin)' },
      { from: 'repl', ip: `${ot}.30`, port: 8086, want: false, label: 'HIST-REPL → HIST-OT (DMZ must not initiate into OT)' },
      { from: 'jump', ip: `${ot}.10`, port: 502, want: false, label: 'JUMP1 → PLC1 Modbus' },
      { from: 'hist', ip: `${it}.50`, port: 22, want: false, label: 'HIST-OT → IT-PC' },
      ...(hard(mode) ? [{ from: 'jump', ip: `${ot}.30`, port: 22, want: false, label: 'JUMP1 → HIST-OT SSH (only EWS1 is approved)' }] : []),
    ];
    const tasks: Task[] = [
      { id: 'policy', text: 'OT-FW: FORWARD default policy DROP.', explain: 'iptables -P FORWARD DROP', check: ({ topo }) => (sysIn(topo, 'fw').ipt!.policy.FORWARD === 'DROP' ? pass('Default deny.') : failR('FORWARD policy is not DROP.')) },
      { id: 'flows', text: 'Every conduit works and every forbidden path is blocked (tested with real connections).', explain: 'See the flow table in the brief.', check: ({ topo }) => flows(topo, fl) },
      { id: 'save', text: 'Rules saved to /etc/iptables/rules.v4.', explain: 'netfilter-persistent save', check: ({ topo }) => persisted(topo) },
      { id: 'q1', text: 'Answer: how should business users get plant data in this design?', explain: 'From the replica in the IDMZ.', check: ({ answers }) => pickAnswer(answers, 'q1', 'From the historian replica in the IDMZ, which OT pushes to') },
      { id: 'q2', text: 'Answer: what is the core IDMZ rule?', explain: 'No direct traversal.', check: ({ answers }) => pickAnswer(answers, 'q2', 'No traffic passes directly between IT and OT – it terminates in the IDMZ') },
    ];
    const rs = ['*filter', ':INPUT DROP [0:0]', ':FORWARD DROP [0:0]', ':OUTPUT ACCEPT [0:0]', '-A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT', '-A INPUT -i lo -j ACCEPT', `-A INPUT -i eth0 -s ${it}.5 -p tcp --dport 22 -j ACCEPT`, '-A FORWARD -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT', `-A FORWARD -i eth0 -o eth1 -d ${dz}.30 -p tcp --dport 8086 -j ACCEPT`, `-A FORWARD -i eth0 -o eth1 -s ${it}.5 -d ${dz}.40 -p tcp --dport 3389 -j ACCEPT`, `-A FORWARD -i eth2 -o eth1 -s ${ot}.30 -d ${dz}.30 -p tcp --dport 8086 -j ACCEPT`, `-A FORWARD -i eth1 -o eth2 -s ${dz}.40 -d ${ot}.40 -p tcp --dport 22 -j ACCEPT`, 'COMMIT'].join('\n') + '\n';
    const cmds = [...writeAsRoot('/root/idmz.rules', rs), 'sudo iptables-restore /root/idmz.rules', 'sudo netfilter-persistent save'];
    return {
      seed,
      brief: `Build an industrial DMZ on the three-legged OT-FW: eth0 IT (${it}.0/24: IT-PC .50, IT-ADMIN .5), eth1 IDMZ (${dz}.0/24: HIST-REPL .30, JUMP1 .40), eth2 OT (${ot}.0/24: PLC1 .10, HMI1 .20, HIST-OT .30, EWS1 .40). Today the firewall forwards everything. Required conduits:
• IT users → HIST-REPL TCP 8086 (reports)
• IT-ADMIN only → JUMP1 RDP 3389
• HIST-OT → HIST-REPL TCP 8086 (replication, OT pushes out)
• JUMP1 → EWS1 SSH 22 only
Everything else between zones is blocked – in particular nothing direct between IT and OT, and the DMZ never initiates into OT except JUMP1 → EWS1 SSH.${SAFE}`,
      summary: `${it}/${dz}/${ot}`,
      topology: t,
      tasks,
      answers: [{ id: 'q1', label: 'Business access to plant data', options: ['From the historian replica in the IDMZ, which OT pushes to', 'Directly from the OT historian over a VPN', 'From the PLC over Modbus', 'By e-mailed CSV files from operators'] }, { id: 'q2', label: 'Core IDMZ rule', options: ['No traffic passes directly between IT and OT – it terminates in the IDMZ', 'The IDMZ allows everything outbound', 'Only UDP crosses the IDMZ', 'The IDMZ replaces the OT firewall'] }],
      examMinutes: 40,
      guided: [
        { title: 'Map interfaces', device: 'OT-FW', cmd: 'ip -br addr', body: 'eth0 IT, eth1 IDMZ, eth2 OT.' },
        { title: 'Write the conduits', device: 'OT-FW', cmd: 'sudo nano /root/idmz.rules', body: 'Default DROP, ESTABLISHED/RELATED, then one ACCEPT per conduit with -i/-o/-s/-d/--dport.' },
        { title: 'Load & save', device: 'OT-FW', cmd: 'sudo iptables-restore /root/idmz.rules', body: 'sudo netfilter-persistent save' },
        { title: 'Test both ways', device: 'IT-PC', cmd: `curl -s http://${dz}.30:8086/ ; mbpoll -m tcp -a 1 -t 3 -r 1 -1 ${ot}.10`, body: 'The first should work, the second must fail.' },
      ],
      hints: ['Four ACCEPT rules plus return traffic.', 'Scope with -i and -o so a rule cannot be used from the wrong zone.', 'Replication is initiated by HIST-OT (eth2 → eth1).', 'JUMP1 → EWS1 only, port 22 only.', `${rs}\n${cmds.slice(-2).join('\n')}`],
      solution: `/root/idmz.rules:\n${rs}\nsudo iptables-restore /root/idmz.rules\nsudo netfilter-persistent save`,
      solve(t) {
        t = sh(t, 'fw', cmds);
        return { topo: t, answers: { q1: 'From the historian replica in the IDMZ, which OT pushes to', q2: 'No traffic passes directly between IT and OT – it terminates in the IDMZ' }, events: [] };
      },
    };
  },
};

// ------------------------------------------------------------------ ICS-010
export const ICS010: FunctionalLab = {
  meta: labById('ICS-010')!,
  canonicalSeed: 610010,
  concept: `Port-based rules ("allow TCP 502") cannot tell a harmless read from a write that moves a valve. Industrial firewalls do deep packet inspection (DPI) of the protocol and filter by function code, unit id and even register range.
icsfw (simulated) – /etc/icsfw/modbus.rules, first match wins, implicit deny for Modbus once active:
  allow|deny  SRC  DST  UNIT  FUNCS
  allow 10.0.2.20 10.0.1.10 1 read,5,6      # HMI: reads + single writes
  allow 10.0.3.30 10.0.1.10 1 3,4           # historian: read registers only
  allow 10.0.3.40 10.0.1.10 * any           # EWS: full access (programming)
  deny  any any * any
FUNCS: list/ranges, "read" (1-4,43), "write" (5,6,15,16), or any. Load with: sudo icsfw reload ; check: icsfw status ; dry-run: icsfw test SRC DST FC.
Blocked requests are logged in the kernel log ("icsfw: DENY modbus …") – journalctl -k.`,
  takeaways: ['Filter Modbus by function code, not just port 502.', 'Least privilege per client: historian read-only, HMI limited writes, EWS full.', 'Verify with real requests and read the DENY log.'],
  related: ['ICS-006', 'ICS-008', 'SEC-005'],
  generate(seed, mode) {
    const rng = createRng(seed);
    const [cell, ctl] = nets(rng, 2);
    const t: Topology = { devices: [], links: [] };
    otFirewall(t, 'ICS-FW', rng, 'fw', [{ ip: `${ctl}.1` }, { ip: `${cell}.1` }], { x: 380, y: 220 });
    sw(t, 'SW-CTRL', rng, 'sc', 160, 220);
    link(t, 'sc', 'GigabitEthernet0/1', 'fw', 'eth0');
    const p = plc(t, 'PLC1', rng, 'plc', `${cell}.10`, `${cell}.1`, 620, 220);
    link(t, 'plc', 'eth0', 'fw', 'eth1');
    icsHost(t, 'HMI1', rng, 'hmi', `${ctl}.20`, `${ctl}.1`, 40, 60, 'hmi', `${cell}.10`);
    icsHost(t, 'HIST1', rng, 'hist', `${ctl}.30`, `${ctl}.1`, 40, 200, 'historian', `${cell}.10`);
    icsHost(t, 'EWS1', rng, 'ews', `${ctl}.40`, `${ctl}.1`, 40, 340, 'ews');
    icsHost(t, 'VENDOR-LAPTOP', rng, 'lap', `${ctl}.${rng.int(100, 199)}`, `${ctl}.1`, 200, 420, 'ews');
    ['hmi', 'hist', 'ews', 'lap'].forEach((id, i) => link(t, id, 'eth0', 'sc', fa(i + 1)));
    const lapIp = byId(t, 'lap')!.ifaces[0].ip!;
    const P = `${cell}.10`;
    void p;
    const cases: [string, number, boolean, string][] = [
      ['hmi', 3, true, 'HMI1 read holding registers'],
      ['hmi', 1, true, 'HMI1 read coils'],
      ['hmi', 6, true, 'HMI1 write single register (setpoint)'],
      ['hmi', 5, true, 'HMI1 write single coil (pump)'],
      ['hmi', 16, false, 'HMI1 write MULTIPLE registers'],
      ['hist', 4, true, 'HIST1 read input registers'],
      ['hist', 3, true, 'HIST1 read holding registers'],
      ['hist', 6, false, 'HIST1 write'],
      ['hist', 5, false, 'HIST1 write coil'],
      ['ews', 16, true, 'EWS1 write multiple registers'],
      ['lap', 3, false, 'VENDOR-LAPTOP read'],
      ['lap', 6, false, 'VENDOR-LAPTOP write'],
      ...(hard(mode) ? ([['hist', 1, false, 'HIST1 read coils (registers only)']] as [string, number, boolean, string][]) : []),
    ];
    const tasks: Task[] = [
      { id: 'live', text: 'The icsfw Modbus DPI engine is active on ICS-FW with your policy loaded (running = file on disk).', explain: 'sudo icsfw reload', check: ({ topo }) => {
          const s = sysIn(topo, 'fw');
          if (s.icsfwLive === undefined) return failR('icsfw is not active (sudo icsfw reload).');
          return s.icsfwLive === s.fs['/etc/icsfw/modbus.rules']?.c ? pass('Policy active.') : failR('The running policy differs from /etc/icsfw/modbus.rules – reload.');
        } },
      { id: 'matrix', text: 'Every client gets exactly its allowed Modbus functions to PLC1 (tested with real requests).', explain: 'See the access matrix.', check: ({ topo }) => {
          for (const [from, fc, want, label] of cases) if (mb(topo, from, P, fc) !== want) return failR(`${label}: should be ${want ? 'allowed' : 'blocked'}.`);
          return pass(`${cases.length} access cases correct.`);
        } },
      { id: 'hmi', text: 'HMI1 status shows GOOD tags after the change.', explain: 'Operator visibility preserved.', check: ({ topo }) => (mb(topo, 'hmi', P, 3) && mb(topo, 'hmi', P, 4) && mb(topo, 'hmi', P, 1) ? pass('HMI tags readable.') : failR('HMI1 can no longer read all its tags (holding, input, coils).')) },
      { id: 'q', text: 'Answer: why is a plain "allow TCP 502" rule insufficient?', explain: 'Port rules cannot distinguish reads from writes.', check: ({ answers }) => pickAnswer(answers, 'q', 'It cannot distinguish reads from writes or programming commands') },
    ];
    const rules = `# icsfw Modbus DPI policy\n# allow|deny  SRC  DST  UNIT  FUNCS\nallow ${ctl}.20 ${P} 1 read,5,6\nallow ${ctl}.30 ${P} 1 3,4\nallow ${ctl}.40 ${P} * any\ndeny any any * any\n`;
    const cmds = [...writeAsRoot('/etc/icsfw/modbus.rules', rules), 'sudo icsfw reload'];
    return {
      seed,
      brief: `ICS-FW protects PLC1 (${P}) in the cell network. Today any device on the control network (${ctl}.0/24) can read and write. Write a function-code-level Modbus policy in /etc/icsfw/modbus.rules and activate it:
• HMI1 (${ctl}.20): reads (FC 1–4) and single writes (FC 5, 6) – no multi-writes.
• HIST1 (${ctl}.30): read registers only (FC 3, 4).
• EWS1 (${ctl}.40): full access.
• Anyone else (e.g. VENDOR-LAPTOP ${lapIp}): nothing.
Operators must not lose their HMI.${SAFE}`,
      summary: P,
      topology: t,
      tasks,
      answers: [{ id: 'q', label: 'Why not "allow TCP 502"?', options: ['It cannot distinguish reads from writes or programming commands', 'Port 502 is UDP', 'Firewalls cannot see port numbers', 'It would block the HMI'] }],
      examMinutes: 30,
      guided: [
        { title: 'Today', device: 'VENDOR-LAPTOP', cmd: `mbpoll -m tcp -a 1 -t 4 -r 1 -1 ${P}`, body: 'Anyone can read – and write.' },
        { title: 'Policy', device: 'ICS-FW', cmd: 'sudo nano /etc/icsfw/modbus.rules', body: 'One allow line per client, then deny any any * any.' },
        { title: 'Dry run', device: 'ICS-FW', cmd: `icsfw test ${ctl}.30 ${P} 6`, body: 'Should DENY a historian write.' },
        { title: 'Activate', device: 'ICS-FW', cmd: 'sudo icsfw reload', body: 'Then hmi status on HMI1 and journalctl -k | grep icsfw.' },
      ],
      hints: ['First match wins; finish with an explicit deny.', 'read = 1-4,43; write = 5,6,15,16.', 'HMI: read,5,6. Historian: 3,4. EWS: any.', 'sudo icsfw reload activates; icsfw status shows the live policy.', `${rules}\nsudo icsfw reload`],
      solution: `/etc/icsfw/modbus.rules:\n${rules}\nsudo icsfw reload`,
      solve(t) {
        t = sh(t, 'fw', cmds);
        return { topo: t, answers: { q: 'It cannot distinguish reads from writes or programming commands' }, events: [] };
      },
    };
  },
};

// ------------------------------------------------------------------ ICS-011
export const ICS011: FunctionalLab = {
  meta: labById('ICS-011')!,
  canonicalSeed: 611011,
  concept: `You cannot protect what you do not know. ICS asset inventories (IEC 62443, NIST SP 800-82, CISA guidance) record for each device: address, vendor, model, firmware, role, location and criticality.
PASSIVE discovery is preferred on live plants: listen on a SPAN/TAP port and let normal traffic reveal devices – who polls whom, which protocols, and any identification exchanges (Modbus FC 43 "Read Device Identification" responses carry VendorName, ProductCode, MajorMinorRevision).
Active queries are used sparingly, coordinated with operations, never as broad scans.
tshark -r cap.pcap -q -z conv,ip
tshark -r cap.pcap -Y 'modbus.func_code == 43 && modbus.request_frame' -V    (responses carry request_frame)
tshark -r cap.pcap -Y '!modbus.request_frame' -T fields -e ip.src -e ip.dst -e modbus.func_code | sort | uniq -c`,
  takeaways: ['Inventory: IP, vendor, model, firmware, role, criticality.', 'Prefer passive discovery from a SPAN/TAP.', 'FC 43 responses reveal identity without touching the device yourself.'],
  related: ['ICS-001', 'ICS-006', 'SEC-016'],
  generate(seed, mode) {
    const rng = createRng(seed);
    const [net] = nets(rng, 1);
    const t: Topology = { devices: [], links: [] };
    sw(t, 'SW-OT', rng, 'sw', 360, 220);
    const nPlc = hard(mode) ? 3 : 2;
    const vend = rng.shuffle(VENDORS).slice(0, nPlc);
    const plcIps = Array.from({ length: nPlc }, (_, i) => `${net}.${10 + i}`);
    const plcs = plcIps.map((ip, i) => plc(t, `CTRL-${i + 1}`, rng, `p${i}`, ip, undefined, 80 + i * 160, 420, { ...vend[i] }));
    const hmiIp = `${net}.${rng.int(20, 29)}`;
    const histIp = `${net}.${rng.int(30, 39)}`;
    icsHost(t, 'OT-NODE-A', rng, 'hmi', hmiIp, undefined, 160, 60, 'hmi', plcIps[0]);
    icsHost(t, 'OT-NODE-B', rng, 'hist', histIp, undefined, 560, 60, 'historian', plcIps[0]);
    icsHost(t, 'OT-SENSOR', rng, 'tap', `${net}.99`, undefined, 640, 300, 'sensor');
    [...plcs.map((_, i) => `p${i}`), 'hmi', 'hist', 'tap'].forEach((id, i) => link(t, id, 'eth0', 'sw', fa(i + 1)));
    // passive capture: HMI polls every PLC (FC3, 1 s), historian (FC4, 10 s); the EWS... absent; one FC43 exchange per PLC from the HMI at start-up
    let pk: CapPkt[] = [];
    plcs.forEach((p, i) => {
      pk.push(...pollCapture({ seconds: 60, pollers: [{ ip: hmiIp, fc: 3, addr: 0, qty: 3, period: 1 }, { ip: histIp, fc: 4, addr: 0, qty: 2, period: 10 }], plc: { ip: plcIps[i], unit: 1, values: readValues(p) }, startTid: 1 + i * 1000 }));
      const t0 = 0.05 + i * 0.01;
      pk.push({ t: t0, src: hmiIp, dst: plcIps[i], sport: 39000 + i, dport: 502, proto: 'modbus', len: 78, tid: 900 + i, unit: 1, fc: 43, addr: 0, qty: 0 });
      pk.push({ t: t0 + 0.003, src: plcIps[i], dst: hmiIp, sport: 502, dport: 39000 + i, proto: 'modbus', len: 130, tid: 900 + i, unit: 1, fc: 43, resp: true, ident: { VendorName: p.ics!.vendor, ProductCode: p.ics!.model, MajorMinorRevision: p.ics!.firmware } });
    });
    pk = pk.sort((a, b) => a.t - b.t);
    fileAt(sysIn(t, 'tap'), '/home/student/captures/span.pcap', encodeCap(pk), 0o644, 'student', 'student');
    void writeCapture;
    dirAt(sysIn(t, 'tap'), '/home/student/inventory', 0o755, 'student', 'student');
    fileAt(sysIn(t, 'tap'), '/home/student/inventory/criticality.txt', 'Site criticality rules:\n- Controllers (PLC): high\n- Operator HMI: high (loss of view)\n- Historian: medium\n', 0o644, 'student', 'student');
    const want: Record<string, { vendor?: string; model?: string; firmware?: string; role: string; crit: string }> = {
      [hmiIp]: { role: 'HMI', crit: 'high' },
      [histIp]: { role: 'HISTORIAN', crit: 'medium' },
    };
    plcs.forEach((p, i) => (want[plcIps[i]] = { vendor: p.ics!.vendor, model: p.ics!.model, firmware: p.ics!.firmware, role: 'PLC', crit: 'high' }));
    const tasks: Task[] = [
      { id: 'csv', text: 'Create ~/inventory/assets.csv with header ip,vendor,model,firmware,role,criticality and one row per OT device seen in the capture (use - for unknown vendor fields of non-PLC hosts).', explain: 'Roles: PLC, HMI, HISTORIAN.', check: ({ topo }) => {
          const ls = lines(topo, 'tap', '/home/student/inventory/assets.csv');
          if (!/^ip,vendor,model,firmware,role,criticality$/i.test(ls[0] ?? '')) return failR('Header must be ip,vendor,model,firmware,role,criticality.');
          const rows = Object.fromEntries(ls.slice(1).map((l) => l.split(',').map((x) => x.trim())).map((r) => [r[0], r]));
          for (const [ip, w] of Object.entries(want)) {
            const r = rows[ip];
            if (!r) return failR(`${ip} is missing from the inventory.`);
            if (w.vendor && (r[1] !== w.vendor || r[2] !== w.model || r[3] !== w.firmware)) return failR(`${ip}: vendor/model/firmware do not match its identification response.`);
            if ((r[4] ?? '').toUpperCase() !== w.role) return failR(`${ip}: role "${r[4] ?? ''}" is wrong.`);
            if ((r[5] ?? '').toLowerCase() !== w.crit) return failR(`${ip}: criticality "${r[5] ?? ''}" does not follow the site rules.`);
          }
          const extra = Object.keys(rows).filter((ip) => !want[ip]);
          return extra.length ? failR(`Not an OT device in the capture: ${extra.join(', ')}.`) : pass('Inventory complete and accurate.');
        } },
      { id: 'passive', text: 'Stay passive: no packets from OT-SENSOR to any device (no nmap, no mbpoll).', explain: 'The PLCs\' diagnostic buffers and the scanner log are checked.', check: ({ topo }) => {
          const src = `${net}.99`;
          if (plcs.some((_, i) => (byId(topo, `p${i}`)!.ics!.log ?? []).some((l) => l.src === src))) return failR('OT-SENSOR sent Modbus requests to a controller – this task is passive only.');
          if (sysIn(topo, 'tap').journal.some((j) => j.unit === 'nmap')) return failR('nmap was run – this inventory must be passive.');
          return pass('Discovery was passive.');
        } },
      { id: 'q1', text: 'Answer: how many controllers (PLCs) are in the capture?', explain: 'Devices answering on 502.', check: ({ answers }) => answerEq(answers, 'q1', nPlc, 'Count') },
      { id: 'q2', text: 'Answer: why prefer passive discovery on an operating plant?', explain: 'No risk to the process.', check: ({ answers }) => pickAnswer(answers, 'q2', 'It adds no traffic that could disturb fragile devices') },
    ];
    const csv = ['ip,vendor,model,firmware,role,criticality', ...plcs.map((p, i) => `${plcIps[i]},${p.ics!.vendor},${p.ics!.model},${p.ics!.firmware},PLC,high`), `${hmiIp},-,-,-,HMI,high`, `${histIp},-,-,-,HISTORIAN,medium`];
    const cmds = [`printf '%s\\n' ${csv.map((x) => `'${x}'`).join(' ')} > ~/inventory/assets.csv`];
    return {
      seed,
      brief: `Build the asset inventory of a control network you have never seen – passively. OT-SENSOR has a 60-second SPAN capture (~/captures/span.pcap) of normal operation including the HMI's start-up identification requests. The hosts have anonymous names (OT-NODE-A/B, CTRL-n). Work out every device's role from its traffic, read vendor/model/firmware from the identification responses, apply the site criticality rules (~/inventory/criticality.txt) and write ~/inventory/assets.csv. Do not send a single packet to the plant.${SAFE}`,
      summary: `${nPlc} PLCs`,
      topology: t,
      tasks,
      answers: [{ id: 'q1', label: 'Number of PLCs' }, { id: 'q2', label: 'Why passive?', options: ['It adds no traffic that could disturb fragile devices', 'It is faster than nmap', 'Active scans are illegal', 'PLCs do not answer active queries'] }],
      examMinutes: 35,
      guided: [
        { title: 'Who talks to whom', device: 'OT-SENSOR', cmd: 'tshark -r ~/captures/span.pcap -q -z conv,ip', body: 'Pollers vs servers (port 502).' },
        { title: 'Roles from behaviour', device: 'OT-SENSOR', cmd: "tshark -r ~/captures/span.pcap -Y '!modbus.request_frame' -T fields -e ip.src -e modbus.func_code | sort | uniq -c", body: 'Fast FC 3 polling = HMI; slow FC 4 collection = historian.' },
        { title: 'Identity', device: 'OT-SENSOR', cmd: "tshark -r ~/captures/span.pcap -Y 'modbus.func_code == 43 && modbus.request_frame' -V", body: 'VendorName, ProductCode, MajorMinorRevision.' },
        { title: 'Write the CSV', device: 'OT-SENSOR', cmd: 'nano ~/inventory/assets.csv', body: 'One row per device; criticality from the site rules.' },
      ],
      hints: ['Everything you need is in the capture.', 'Servers answer from port 502; clients poll them.', 'HMI = frequent polls, historian = slow FC 4.', "FC 43 responses (-Y 'modbus.func_code == 43') hold the identity.", csv.join('\n')],
      solution: csv.join('\n'),
      solve(t) {
        t = sh(t, 'tap', cmds);
        return { topo: t, answers: { q1: String(nPlc), q2: 'It adds no traffic that could disturb fragile devices' }, events: [] };
      },
    };
  },
};
