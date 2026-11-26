// SEC-021 – Compliance audit of third-party (vendor) remote access (Security+ 5.3 third-party risk,
// 5.4 compliance, 5.5 audits). The learner audits a payment server against a company standard that maps to
// PCI DSS v4.0 requirement 8.2.7 and ISO/IEC 27001:2022 A.5.19–A.5.22, records the pre-remediation result per
// control, and remediates. Validation probes real SSH logins through the simulator and reads account/sudo state.
import { execute, newSession } from '../../cli';
import { cloneTopo } from '../../engine/network';
import { createRng } from '../../engine/rng';
import type { Topology } from '../../engine/types';
import { accountExpired, sshdErrors } from '../../os/linux/cmdSystem';
import { groupByName, sshdConfig, sudoRights, sudoRules, userByName } from '../../os/linux/sys';
import { labById } from '../catalog';
import type { CheckResult, FunctionalLab, Task } from '../types';
import { fa, hard, link, mk, nets } from './common';
import { answerEq, dirAt, failR, fileAt, linuxHost, pass, q, sh, sysIn, writeAsRoot } from './linuxCommon';

const CONTROLS = ['VA-1', 'VA-2', 'VA-3', 'VA-4', 'VA-5'] as const;

/** Try an SSH login from a host's console (as its default user) on a throw-away copy of the network. */
export function sshProbe(topo: Topology, fromId: string, user: string, target: string): { ok: boolean; out: string } {
  const t = cloneTopo(topo);
  const r = execute(t, newSession(t, fromId), `ssh ${user}@${target}`);
  return { ok: /logged in with/.test(r.output), out: r.output.replace(/\n+/g, ' ').trim() };
}

function pubKey(tag: string) {
  return `ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI${btoa(tag).replace(/=/g, '')} ${tag}`;
}

export const SEC021: FunctionalLab = {
  meta: labById('SEC-021')!,
  canonicalSeed: 21121,
  concept: `Compliance means showing – with evidence – that systems meet the requirements of a law, regulation, contract or standard (Security+ 5.4). Third-party risk management (5.3) covers the vendors who connect to your systems: due diligence before the contract, security terms IN the contract (rules of engagement, right to audit, SLA/MSA/SOW, NDA), monitoring during it, and offboarding when it ends.

Vendor remote access is a classic audit finding. PCI DSS v4.0 requirement 8.2.7 says accounts used by third parties for remote access must be enabled only for the time needed, disabled when not in use, and monitored. ISO/IEC 27001:2022 Annex A 5.19–5.22 cover supplier relationships, security in supplier agreements and monitoring supplier services.

An internal audit (5.5) works like this:
1. Read the standard: each control is a testable statement.
2. Collect evidence from the system itself, not from what people say: account expiry (chage -l USER), group membership (id USER), sudo rights (sudo -l -U USER, /etc/sudoers.d), SSH policy (sudo sshd -T, /etc/ssh/sshd_config), and live tests (try the login).
3. Record PASS / FAIL per control at the time of the audit – this is the finding, even if you fix it five minutes later.
4. Remediate, then re-test (validation).

Linux controls used here:
  sudo usermod -e 2027-03-31 USER   or   sudo chage -E 2027-03-31 USER   ← account expiry
  sudo usermod -L USER / passwd -l   ← locks the PASSWORD only – SSH keys still work!
  sudo usermod -e 1 USER, usermod -s /usr/sbin/nologin USER, or userdel -r USER   ← really disable an account
  sudo gpasswd -d USER sudo ; /etc/sudoers.d/FILE with exact commands (visudo -c)
  AllowUsers alice bob vendor@203.0.113.5   in sshd_config (USER@HOST limits where a user may log in from)`,
  takeaways: [
    'An audit finding is the state you observed – record it before you fix it.',
    'Locking a password does not stop SSH key logins: expire the account, give it a nologin shell or remove it.',
    'Vendor accounts: named, time-limited to the contract, least privilege (exact sudo commands), restricted origin, monitored.',
    'PCI DSS v4.0 8.2.7 and ISO/IEC 27001:2022 A.5.19–A.5.22 are the usual references for third-party access.',
  ],
  related: ['SEC-003', 'LNX-005', 'LNX-007', 'ETH-001'],
  generate(seed, mode) {
    const rng = createRng(seed);
    const [n] = nets(rng, 1);
    const t: Topology = { devices: [], links: [] };
    mk(t, 'switch', 'SW1', 420, 200, rng, 'sw');
    const vendors = rng.shuffle([
      { co: 'Acme Payments Ltd', short: 'acme' },
      { co: 'Nordwind Systems AB', short: 'nordw' },
      { co: 'Kestrel Integrators', short: 'kestrel' },
      { co: 'Bluefin Support GmbH', short: 'bluefin' },
    ]);
    const engs = rng.shuffle(['jlee', 'mokafor', 'tsvensson', 'aperez', 'rkhan', 'lnguyen']);
    const act = { ...vendors[0], acct: `${vendors[0].short}-${engs[0]}`, contract: `CT-${rng.int(1000, 9999)}`, end: `2027-${String(rng.int(1, 12)).padStart(2, '0')}-${rng.pick(['15', '28', '30'])}` };
    if (act.end.endsWith('-30') && act.end.slice(5, 7) === '02') act.end = act.end.slice(0, 8) + '28';
    const term = { ...vendors[1], acct: `${vendors[1].short}-${engs[1]}`, contract: `CT-${rng.int(1000, 9999)}`, end: `2026-${String(rng.int(6, 9)).padStart(2, '0')}-30` };
    const act2 = hard(mode) ? { ...vendors[2], acct: `${vendors[2].short}-${engs[2]}`, contract: `CT-${rng.int(1000, 9999)}`, end: `2027-${String(rng.int(1, 12)).padStart(2, '0')}-15` } : undefined;
    const vgwIp = `${n}.${rng.int(200, 230)}`;
    const vgw2Ip = act2 ? `${n}.${rng.int(231, 250)}` : undefined;
    const srvIp = `${n}.${rng.int(10, 30)}`;
    const offIp = `${n}.${rng.int(50, 90)}`;
    const admin2 = rng.pick(['opsadmin', 'dbadmin', 'sysop']);
    const cmdsOk = ['/usr/bin/systemctl restart payapp', '/usr/bin/systemctl status payapp'];

    // ----- findings at audit time (VA-1..VA-4 always fail; VA-5 depends on the seed, always fails in hard mode)
    const expiryVariant = rng.pick(['none', 'late'] as const);
    const sudoVariant = rng.pick(['group', 'file'] as const);
    const sshVariant = rng.pick(['none', 'nameonly'] as const);
    const va5Fail = hard(mode) || rng.next() < 0.5;
    const truth: Record<string, 'PASS' | 'FAIL'> = { 'VA-1': 'FAIL', 'VA-2': 'FAIL', 'VA-3': 'FAIL', 'VA-4': 'FAIL', 'VA-5': va5Fail ? 'FAIL' : 'PASS' };

    const srv = linuxHost(t, 'PAYSRV', rng, 'srv', {
      ip: srvIp,
      x: 420,
      y: 60,
      users: [
        { name: 'student', groups: ['sudo', 'adm'] },
        { name: admin2, groups: ['sudo'] },
        { name: act.acct, groups: sudoVariant === 'group' ? ['sudo'] : [], gecos: `${act.co} (${act.contract})` },
        { name: term.acct, gecos: `${term.co} (${term.contract})`, pw: 'locked' },
        ...(act2 ? [{ name: act2.acct, gecos: `${act2.co} (${act2.contract})` }] : []),
      ],
      services: [{ name: 'payapp', description: 'Payment application', exec: '/opt/payapp/bin/payapp', port: 8443, proto: 'tcp' }],
    });
    const S = srv.sys!;
    link(t, 'srv', 'eth0', 'sw', fa(1));
    const vgw = linuxHost(t, 'VENDOR-GW', rng, 'vgw', { ip: vgwIp, kind: 'pc', x: 200, y: 360, noSsh: true });
    link(t, 'vgw', 'eth0', 'sw', fa(2));
    const off = linuxHost(t, 'OFFICE-PC', rng, 'off', { ip: offIp, kind: 'pc', x: 420, y: 360, noSsh: true });
    link(t, 'off', 'eth0', 'sw', fa(3));
    const vgw2 = act2 ? linuxHost(t, 'VENDOR-GW2', rng, 'vgw2', { ip: vgw2Ip!, kind: 'pc', x: 640, y: 360, noSsh: true }) : undefined;
    if (vgw2) link(t, 'vgw2', 'eth0', 'sw', fa(4));

    // keys: the vendor engineers' keys live on their gateways; one was also copied to an office PC
    const k1 = pubKey(`${act.acct}@vendor`);
    const kT = pubKey(`${term.acct}@vendor`);
    const k2 = act2 ? pubKey(`${act2.acct}@vendor`) : '';
    const putKey = (host: typeof vgw, k: string, name: string) => {
      fileAt(host.sys!, `/home/student/.ssh/${name}.pub`, k + '\n', 0o644, 'student', 'student');
      fileAt(host.sys!, `/home/student/.ssh/${name}`, '-----BEGIN OPENSSH PRIVATE KEY-----\n(simulated)\n-----END OPENSSH PRIVATE KEY-----\n', 0o600, 'student', 'student');
      host.sys!.fs['/home/student/.ssh'].mode = 0o700;
    };
    putKey(vgw, k1, 'id_vendor');
    putKey(vgw, kT, 'id_former');
    putKey(off, k1, 'id_vendor'); // the contractor copied the key to an office PC
    if (vgw2) putKey(vgw2, k2, 'id_vendor2');
    const auth = (acct: string, k: string) => {
      dirAt(S, `/home/${acct}/.ssh`, 0o700, acct, acct);
      fileAt(S, `/home/${acct}/.ssh/authorized_keys`, k + '\n', 0o600, acct, acct);
    };
    auth(act.acct, k1);
    auth(term.acct, kT);
    if (act2) auth(act2.acct, k2);
    if (expiryVariant === 'late') userByName(S, act.acct)!.expires = `${Number(act.end.slice(0, 4)) + 1}${act.end.slice(4)}`;
    if (act2) userByName(S, act2.acct)!.expires = act2.end; // compliant
    if (sudoVariant === 'file') fileAt(S, `/etc/sudoers.d/${act.short}`, `# ${act.co} support access\n${act.acct} ALL=(ALL) NOPASSWD: ALL\n`, 0o440);
    if (act2) fileAt(S, `/etc/sudoers.d/${act2.short}`, `# ${act2.co} support access – approved by change CHG-${rng.int(10000, 99999)}\n${act2.acct} ALL=(root) ${cmdsOk.join(', ')}\n`, 0o440);
    let sshd = S.fs['/etc/ssh/sshd_config'].c!.replace('PermitRootLogin yes', va5Fail ? 'PermitRootLogin yes' : 'PermitRootLogin no');
    if (sshVariant === 'nameonly') sshd = sshd.replace('#AllowUsers', `AllowUsers student ${admin2} ${act.acct} ${term.acct}${act2 ? ' ' + act2.acct : ''}`);
    S.fs['/etc/ssh/sshd_config'].c = sshd;

    // ----- audit documents
    const reg = ['vendor,contract,account,status,contract_end,approved_gateway,approved_sudo', `${act.co},${act.contract},${act.acct},active,${act.end},${vgwIp},"${cmdsOk.join('; ')}"`, `${term.co},${term.contract},${term.acct},terminated,${term.end},-,-`, ...(act2 ? [`${act2.co},${act2.contract},${act2.acct},active,${act2.end},${vgw2Ip},"${cmdsOk.join('; ')}"`] : [])];
    fileAt(S, '/srv/compliance/vendor-register.csv', reg.join('\n') + '\n', 0o644);
    fileAt(S, '/srv/compliance/VRA-standard.txt', `VENDOR REMOTE ACCESS STANDARD  (internal, v2.1)
Scope: every system in the cardholder data environment, including PAYSRV.
References: PCI DSS v4.0 req. 8.2.7 (third-party remote access accounts); ISO/IEC 27001:2022 Annex A
5.19 (information security in supplier relationships), 5.20 (security within supplier agreements),
5.22 (monitoring, review and change management of supplier services), 8.2 (privileged access rights).

VA-1  Lifetime. Every ACTIVE vendor account has an account expiry date that is not later than the
      contract end date in the vendor register.
VA-2  Offboarding. Accounts of TERMINATED vendors cannot be used to log in by any method
      (password or SSH key).
VA-3  Least privilege. Vendor accounts have no general administrative rights (no sudo group, no ALL);
      they may run only the approved_sudo commands from the register via sudo.
VA-4  Restricted origin. Vendor accounts may log in over SSH only from their approved_gateway.
      Staff administrators keep their access.
VA-5  No direct root. Remote root login over SSH is disabled (PermitRootLogin no).

Audit procedure: test each control on the live system and record the result as found, BEFORE any
change, in /srv/compliance/audit-${new Date(S.clock).toISOString().slice(0, 7)}.txt – one line per control:
VA-1: PASS   or   VA-1: FAIL
Then remediate every FAIL and re-test.
`, 0o644);
    fileAt(S, `/srv/compliance/contracts/${act.contract}.txt`, `${act.co} – support contract ${act.contract}\nTerm: ${act.end.slice(0, 4) === '2027' ? '2025' : '2026'}-01-01 to ${act.end}\nScope: restart and status checks of the payment application (payapp) only.\nAccess: SSH from the vendor gateway ${vgwIp}, named account ${act.acct}, key-based.\nRight to audit: yes (clause 14).\n`, 0o644);
    fileAt(S, `/srv/compliance/contracts/${term.contract}.txt`, `${term.co} – integration contract ${term.contract}\nTerm: 2025-10-01 to ${term.end}\nStatus: TERMINATED ${term.end} (project complete). Offboarding ticket: OFF-${rng.int(1000, 9999)} – "password locked".\n`, 0o644);
    const auditPath = `/srv/compliance/audit-${new Date(S.clock).toISOString().slice(0, 7)}.txt`;

    // ----- checks
    const acctOk = (topo: Topology, a: { acct: string; end: string }): CheckResult => {
      const s = sysIn(topo, 'srv');
      const u = userByName(s, a.acct);
      if (!u) return failR(`${a.acct} was removed – the vendor is still under contract and needs access.`);
      if (!u.expires) return failR(`${a.acct} has no account expiry date.`);
      if (u.expires > a.end) return failR(`${a.acct} expires ${u.expires}, after the contract end ${a.end}.`);
      if (accountExpired(s, u)) return failR(`${a.acct} is already expired (${u.expires}) – the contract is still running.`);
      return pass(`${a.acct} expires ${u.expires} (contract end ${a.end}).`);
    };
    const leastPriv = (topo: Topology, acct: string): CheckResult => {
      const s = sysIn(topo, 'srv');
      const { errors } = sudoRules(s);
      if (errors.length) return failR(`sudoers has errors: ${errors[0]} – sudo would refuse to run.`);
      const sudoG = groupByName(s, 'sudo');
      if (sudoG?.members.includes(acct)) return failR(`${acct} is still in the sudo group.`);
      const r = sudoRights(s, acct);
      if (r.all) return failR(`${acct} can still run ALL commands as root.`);
      const norm = (c: string) => c.replace(/\s+/g, ' ').trim();
      const extra = r.cmds.map(norm).filter((c) => !cmdsOk.includes(c));
      if (extra.length) return failR(`${acct} may run commands outside the approved list: ${extra.join(', ')}`);
      if (!cmdsOk.every((c) => r.cmds.map(norm).includes(c))) return failR(`${acct} must still be able to run the approved commands (${cmdsOk.join('; ')}).`);
      return pass(`${acct}: only the approved payapp commands.`);
    };
    const tasks: Task[] = [
      { id: 'audit', text: `Record the audit result for each control, as found BEFORE remediation, in ${auditPath} (one line per control: "VA-1: PASS" or "VA-1: FAIL").`, explain: 'The finding is the observed state at audit time. Test each control against the live system first.', check: ({ topo }) => {
          const c = sysIn(topo, 'srv').fs[auditPath]?.c;
          if (!c) return failR(`${auditPath} does not exist.`);
          const got: Record<string, string> = {};
          for (const l of c.split('\n')) {
            const m = l.trim().match(/^(VA-\d)\s*[:=-]\s*(PASS|FAIL)\b/i);
            if (m) got[m[1].toUpperCase()] = m[2].toUpperCase();
          }
          const missing = CONTROLS.filter((k) => !got[k]);
          if (missing.length) return failR(`No result recorded for ${missing.join(', ')}.`);
          const wrong = CONTROLS.filter((k) => got[k] !== truth[k]);
          return wrong.length ? failR(`${wrong.length} recorded result(s) do not match what the system showed at audit time (${wrong.join(', ')}).`) : pass('Audit results match the evidence.');
        } },
      { id: 'va1', text: `VA-1: ${act.acct}'s account expires no later than its contract end date${act2 ? ` (and ${act2.acct} stays compliant)` : ''}.`, explain: 'usermod -e YYYY-MM-DD or chage -E YYYY-MM-DD; check with chage -l.', check: ({ topo }) => {
          const r = acctOk(topo, act);
          return !r.pass || !act2 ? r : acctOk(topo, act2);
        } },
      { id: 'va2', text: `VA-2: the terminated vendor account ${term.acct} can no longer log in – not even with its SSH key.`, explain: 'Expire the account, set a nologin shell or remove it. Locking the password is not enough.', check: ({ topo }) => {
          const p = sshProbe(topo, 'vgw', term.acct, 'PAYSRV');
          return p.ok ? failR(`${term.acct} can still log in from VENDOR-GW with its key: ${p.out.slice(0, 120)}`) : pass(`${term.acct} is refused.`);
        } },
      { id: 'va3', text: `VA-3: ${act.acct} has no general admin rights and may sudo only the approved payapp commands.`, explain: 'Remove from the sudo group / replace ALL with the exact commands in /etc/sudoers.d; check with sudo -l -U and visudo -c.', check: ({ topo }) => leastPriv(topo, act.acct) },
      { id: 'va4', text: `VA-4: ${act.acct} can log in over SSH from VENDOR-GW (${vgwIp}) but not from anywhere else (e.g. OFFICE-PC); staff admins (student, ${admin2}) keep their SSH access.`, explain: `AllowUsers student ${admin2} ${act.acct}@${vgwIp} in sshd_config (check with sudo sshd -t).`, check: ({ topo }) => {
          const cfg = sysIn(topo, 'srv').fs['/etc/ssh/sshd_config']?.c ?? '';
          const err = sshdErrors(cfg);
          if (err) return failR(`sshd_config has an error, sshd would not restart: ${err}`);
          const ok = sshProbe(topo, 'vgw', act.acct, 'PAYSRV');
          if (!ok.ok) return failR(`${act.acct} cannot log in from VENDOR-GW: ${ok.out.slice(0, 140)}`);
          const bad = sshProbe(topo, 'off', act.acct, 'PAYSRV');
          if (bad.ok) return failR(`${act.acct} can log in from OFFICE-PC (${offIp}) – only ${vgwIp} is approved.`);
          for (const a of ['student', admin2]) {
            const p = sshProbe(topo, 'off', a, 'PAYSRV');
            if (!p.ok) return failR(`Staff admin ${a} lost SSH access from OFFICE-PC: ${p.out.slice(0, 120)}`);
          }
          if (act2 && vgw2) {
            const p2 = sshProbe(topo, 'vgw2', act2.acct, 'PAYSRV');
            if (!p2.ok) return failR(`${act2.acct} lost access from its approved gateway VENDOR-GW2.`);
          }
          return pass('Vendor logins limited to the approved gateway; admins unaffected.');
        } },
      { id: 'va5', text: 'VA-5: remote root login over SSH is disabled.', explain: 'PermitRootLogin no in sshd_config.', check: ({ topo }) => (sshdConfig(sysIn(topo, 'srv')).permitrootlogin === 'no' ? pass('PermitRootLogin no.') : failR(`PermitRootLogin is ${sshdConfig(sysIn(topo, 'srv')).permitrootlogin}.`)) },
      { id: 'q-term', text: 'Answer: which account belongs to a TERMINATED vendor?', explain: 'The vendor register lists contract status.', check: ({ answers }) => answerEq(answers, 'term', term.acct, 'Account') },
      { id: 'q-pci', text: 'Answer: which PCI DSS v4.0 requirement number does the standard cite for third-party remote-access accounts?', explain: 'Read the standard: 8.2.7.', check: ({ answers }) => answerEq(answers, 'pci', '8.2.7', 'Requirement', (x) => x.trim().replace(/^req(uirement)?\.?\s*/i, '')) },
    ];
    if (act2) tasks.splice(4, 0, { id: 'va3b', text: `VA-3 also holds for ${act2.acct} (do not break the compliant vendor).`, explain: 'Least privilege, but the approved commands must keep working.', check: ({ topo }) => leastPriv(topo, act2.acct) });

    const allow = `AllowUsers student ${admin2} ${act.acct}@${vgwIp}${act2 ? ` ${act2.acct}@${vgw2Ip}` : ''}`;
    const report = CONTROLS.map((k) => `${k}: ${truth[k]}`).join('\n') + '\n';
    const fixCmds = [
      `sudo usermod -e ${act.end} ${act.acct}`,
      `sudo usermod -e 1 -s /usr/sbin/nologin ${term.acct}`,
      ...(sudoVariant === 'group' ? [`sudo gpasswd -d ${act.acct} sudo`] : []),
      ...writeAsRoot(`/etc/sudoers.d/${act.short}`, `${act.acct} ALL=(root) ${cmdsOk.join(', ')}\n`, '440'),
      ...(sshVariant === 'nameonly' ? [`sudo sed -i 's/^AllowUsers.*/${allow}/' /etc/ssh/sshd_config`] : [`echo ${q(allow)} | sudo tee -a /etc/ssh/sshd_config > /dev/null`]),
      ...(va5Fail ? ["sudo sed -i 's/^PermitRootLogin yes/PermitRootLogin no/' /etc/ssh/sshd_config"] : []),
      'sudo sshd -t',
      'sudo systemctl restart ssh',
    ];
    return {
      seed,
      brief: `You are the internal auditor for the cardholder data environment. Audit PAYSRV (${srvIp}) against the Vendor Remote Access Standard in /srv/compliance/VRA-standard.txt, using the vendor register and contracts in /srv/compliance. First record each control's result as you find it, then remediate every failing control without breaking vendor work that is still under contract or the staff admins' access. VENDOR-GW and OFFICE-PC consoles are available to test logins (they hold the vendor engineers' keys).`,
      summary: `${act.acct} (to ${act.end}), terminated ${term.acct}, VA-5 ${truth['VA-5']}`,
      topology: t,
      tasks,
      answers: [
        { id: 'term', label: 'Terminated vendor account' },
        { id: 'pci', label: 'PCI DSS v4.0 requirement', placeholder: 'x.y.z' },
      ],
      consoleDevices: ['srv', 'vgw', 'off', ...(vgw2 ? ['vgw2'] : [])],
      examMinutes: hard(mode) ? 50 : 40,
      guided: [
        { title: 'Read the standard', device: 'PAYSRV', cmd: 'cat /srv/compliance/VRA-standard.txt', body: 'Five testable controls. Note where the audit record goes.' },
        { title: 'Read the register', device: 'PAYSRV', cmd: 'cat /srv/compliance/vendor-register.csv', body: 'Which vendor is active, which terminated, contract end dates, approved gateway and commands.' },
        { title: 'VA-1 evidence', device: 'PAYSRV', cmd: `sudo chage -l ${act.acct}`, body: '"Account expires" must be on or before the contract end.' },
        { title: 'VA-2 evidence', device: 'VENDOR-GW', cmd: `ssh ${term.acct}@PAYSRV`, body: 'Live test: the offboarding ticket says "password locked", but does the key still work?' },
        { title: 'VA-3 evidence', device: 'PAYSRV', cmd: `sudo -l -U ${act.acct}`, body: `Also: id ${act.acct}, sudo ls /etc/sudoers.d (the directory is root-only).` },
        { title: 'VA-4 / VA-5 evidence', device: 'PAYSRV', cmd: 'sudo sshd -T', body: `Is there an AllowUsers line, and does it restrict ${act.acct} to ${vgwIp}? Test from OFFICE-PC: ssh ${act.acct}@PAYSRV. What is permitrootlogin?` },
        { title: 'Record the audit', device: 'PAYSRV', cmd: `sudo nano ${auditPath}`, body: 'One line per control: VA-1: FAIL … – as found, before any fix.' },
        { title: 'Remediate', device: 'PAYSRV', cmd: `sudo usermod -e ${act.end} ${act.acct}`, body: `Then disable ${term.acct} for real (usermod -e 1 / nologin / userdel), fix sudo (exact commands in /etc/sudoers.d, visudo -c), add "${allow}" to sshd_config${va5Fail ? ', set PermitRootLogin no' : ''}, sudo sshd -t, restart ssh.` },
        { title: 'Re-test', device: 'OFFICE-PC', cmd: `ssh ${act.acct}@PAYSRV`, body: 'Must be refused now; from VENDOR-GW it must still work, and staff admins must still get in.' },
      ],
      hints: [
        'An audit is evidence-driven: test each control on the live system, write down PASS/FAIL, then fix.',
        `Evidence commands: chage -l, id, sudo -l -U, ls /etc/sudoers.d, sudo sshd -T – and real login attempts from VENDOR-GW and OFFICE-PC.`,
        `Compare everything with the register: contract end ${act.end}, approved gateway ${vgwIp}, approved sudo commands. ${term.acct} belongs to a terminated contract.`,
        `usermod -e DATE, usermod -e 1 / -s /usr/sbin/nologin, gpasswd -d USER sudo, /etc/sudoers.d with exact paths, AllowUsers USER@IP, PermitRootLogin no.`,
        `${auditPath}:\n${report}\nThen on PAYSRV:\n${fixCmds.join('\n')}`,
      ],
      solution: `Audit (as found):\n${report}\nRemediation on PAYSRV:\n• VA-1: sudo usermod -e ${act.end} ${act.acct}\n• VA-2: sudo usermod -e 1 -s /usr/sbin/nologin ${term.acct} (or userdel -r) – "passwd -l" alone leaves the SSH key working\n• VA-3: ${sudoVariant === 'group' ? `sudo gpasswd -d ${act.acct} sudo; ` : ''}/etc/sudoers.d/${act.short}: ${act.acct} ALL=(root) ${cmdsOk.join(', ')} (visudo -c)\n• VA-4: ${allow} in /etc/ssh/sshd_config\n• VA-5: ${va5Fail ? 'PermitRootLogin no' : 'already compliant'}\nsudo sshd -t && sudo systemctl restart ssh, then re-test logins from VENDOR-GW and OFFICE-PC.`,
      solve(topo) {
        let tt = sh(topo, 'srv', [...writeAsRoot(auditPath, report), ...fixCmds]);
        return { topo: tt, answers: { term: term.acct, pci: '8.2.7' }, events: [] };
      },
    };
  },
};

