// LNX-001 … LNX-008: filesystem, files, users, permissions, sudo, networking, SSH, processes/services
import { createRng } from '../../engine/rng';
import type { Topology } from '../../engine/types';
import { gidsOf, sshdConfig, sudoRights, sudoRules, userByName, groupByName } from '../../os/linux/sys';
import { sshLogin } from '../../os/linux/cmdSystem';
import { parseNetplan, applyNetplan, netplanFiles } from '../../os/linux/cmdNet';
import type { Sh } from '../../os/linux/shell';
import { labById } from '../catalog';
import type { FunctionalLab, Task } from '../types';
import { allReach, byId, fa, G0, hard, ios, link, mk, nets, rIf, setIp } from './common';
import { answerEq, dirAt, failR, fileAt, linuxHost, modeOf, nodeOf, ownerOf, pass, q, sh, sysIn, writeAsRoot } from './linuxCommon';

const PROJECTS = ['atlas', 'orion', 'phoenix', 'vega', 'nimbus', 'cobalt'];
const NAMES = ['amira', 'ben', 'chen', 'dana', 'eli', 'farah', 'gus', 'hana', 'ivan', 'jade', 'kofi', 'lena', 'milo', 'nora', 'omar', 'pia'];
const codeOf = (rng: { int: (a: number, b: number) => number }) => `${['RED', 'BLUE', 'GOLD', 'JADE', 'ONYX'][rng.int(0, 4)]}-${rng.int(100, 999)}`;
const home = (u: string) => `/home/${u}`;

// ------------------------------------------------------------------ LNX-001
export const LNX001: FunctionalLab = {
  meta: labById('LNX-001')!,
  canonicalSeed: 201001,
  concept: `Linux has one directory tree starting at / (the Filesystem Hierarchy Standard):
  /etc   configuration        /var/log  logs            /home/<user>  user files
  /root  root's home          /tmp      temporary       /usr/bin      programs
  /srv   data served by this system   /opt  add-on software   /proc  kernel/process info

Paths: absolute (/srv/atlas/docs) start at /; relative (docs/plan.txt) start at the current directory.
  pwd                 where am I?
  ls -la              list, including hidden (dot) files, with permissions
  cd /srv  cd ..  cd ~  cd -    move around (~ = home, - = previous directory)
  find / -name 'x*'   search (add 2>/dev/null to hide "Permission denied")
  cat FILE / less FILE   read a file`,
  takeaways: ['Hidden files start with a dot – use ls -a.', 'Absolute paths always work; relative paths depend on pwd.', 'Know where things live: configs in /etc, logs in /var/log, user data in /home.'],
  related: ['LNX-002', 'LNX-009'],
  generate(seed, mode) {
    const rng = createRng(seed);
    const t: Topology = { devices: [], links: [] };
    const d = linuxHost(t, 'FILESRV', rng, 'srv');
    const s = d.sys!;
    const proj = rng.pick(PROJECTS);
    const code = codeOf(rng);
    const deep = hard(mode);
    const target = rng.pick(['budget-q3.xlsx', 'roadmap.md', 'contract-signed.pdf', 'vendor-list.csv']);
    const sub = rng.pick(['finance', 'legal', 'planning', 'ops']);
    const targetPath = deep ? `/srv/${proj}/archive/2025/${sub}/old/${target}` : `/srv/${proj}/${sub}/${target}`;
    for (const x of ['finance', 'legal', 'planning', 'ops']) fileAt(s, `/srv/${proj}/${x}/README.txt`, `${x} documents for ${proj}\n`);
    fileAt(s, targetPath, '(binary document – simulated)\n');
    fileAt(s, `/srv/${proj}/archive/notes.txt`, 'older notes\n');
    fileAt(s, `${home('student')}/inbox/.handover`, `Handover note: the access code for the ${proj} vault is ${code}\n`, 0o600, 'student', 'student');
    fileAt(s, `${home('student')}/inbox/welcome.txt`, 'Welcome! Some notes are hidden in this folder.\n', 0o644, 'student', 'student');
    const nLogs = rng.int(3, 6);
    for (let i = 0; i < nLogs; i++) fileAt(s, `/var/log/${proj}/app-${i + 1}.log`, `log ${i}\n`);
    const tasks: Task[] = [
      { id: 'path', text: `Answer: the absolute path of the file named ${target}.`, explain: 'find /srv -name NAME prints absolute paths when you search from an absolute start.', check: ({ answers }) => answerEq(answers, 'path', targetPath, 'Path', (x) => x.trim().replace(/\/+$/, '')) },
      { id: 'logs', text: `Answer: how many files are in /var/log/${proj}?`, explain: 'ls /var/log/<dir> | wc -l counts entries.', check: ({ answers }) => answerEq(answers, 'logs', nLogs, 'Count') },
      { id: 'fhs', text: 'Answer: which directory holds system-wide configuration files?', explain: '/etc – "editable text configuration".', check: ({ answers }) => answerEq(answers, 'fhs', '/etc', 'Directory') },
      { id: 'code', text: 'Find the hidden handover note in your inbox and save just the access code into ~/answers/code.txt.', explain: 'ls -a shows dot files; mkdir creates the folder; echo CODE > file writes it.', check: ({ topo }) => {
          const n = nodeOf(topo, 'srv', `${home('student')}/answers/code.txt`);
          if (!n) return failR('~/answers/code.txt does not exist.');
          return (n.c ?? '').trim() === code ? pass('Code saved.') : failR('The file does not contain exactly the access code.');
        } },
    ];
    return {
      seed,
      brief: `You were given an account on FILESRV. Explore the filesystem: locate the ${target} document in the ${proj} project data${deep ? ' (it was archived somewhere deep)' : ''}, count the ${proj} application logs, and recover the access code from a hidden note in your inbox.`,
      summary: `${proj} / ${target}`,
      topology: t,
      tasks,
      answers: [
        { id: 'path', label: `Absolute path of ${target}`, placeholder: '/…' },
        { id: 'logs', label: `Files in /var/log/${proj}` },
        { id: 'fhs', label: 'Config directory', options: ['/etc', '/var', '/usr', '/opt'] },
      ],
      examMinutes: 15,
      guided: [
        { title: 'Where am I?', device: 'FILESRV', cmd: 'pwd', body: 'Your home directory, /home/student. ls -la lists everything including hidden files.' },
        { title: 'Explore the project', device: 'FILESRV', cmd: `ls /srv/${proj}`, body: 'Or search directly: find /srv -name ' + target },
        { title: 'Count log files', device: 'FILESRV', cmd: `ls /var/log/${proj} | wc -l`, body: 'wc -l counts lines; ls prints one name per line into a pipe.' },
        { title: 'Hidden files', device: 'FILESRV', cmd: 'ls -a inbox', body: 'Names starting with a dot are hidden. Read it with cat inbox/.handover' },
        { title: 'Save the code', device: 'FILESRV', cmd: 'mkdir -p ~/answers', body: 'then echo THE-CODE > ~/answers/code.txt and check with cat.' },
      ],
      hints: ['Use find for the document, ls | wc -l for counting, ls -a for hidden files.', `find /srv -name ${target}`, 'Hidden files: ls -a ~/inbox', 'mkdir -p ~/answers ; echo CODE > ~/answers/code.txt', `Path: ${targetPath}\nLogs: ${nLogs}\nConfig: /etc\nCode: ${code} → echo ${code} > ~/answers/code.txt`],
      solution: `find /srv -name ${target} → ${targetPath}\nls /var/log/${proj} | wc -l → ${nLogs}\n/etc\ncat ~/inbox/.handover → ${code}\nmkdir -p ~/answers && echo ${code} > ~/answers/code.txt`,
      solve(t) {
        t = sh(t, 'srv', ['mkdir -p ~/answers', `echo ${code} > ~/answers/code.txt`]);
        return { topo: t, answers: { path: targetPath, logs: String(nLogs), fhs: '/etc' }, events: [] };
      },
    };
  },
};

// ------------------------------------------------------------------ LNX-002
export const LNX002: FunctionalLab = {
  meta: labById('LNX-002')!,
  canonicalSeed: 202002,
  concept: `Core file commands:
  mkdir -p a/b/c          create nested directories
  cp SRC DST / cp -r DIR DST   copy (directories need -r)
  mv SRC DST              move or rename
  rm FILE / rm -r DIR     delete (no recycle bin!)    rmdir DIR (only if empty)
  ln -s TARGET LINK       symbolic link (a shortcut)
Globbing lets the shell expand patterns before the command runs:
  *.log   any name ending in .log      report-?.txt   exactly one character    [0-9]*  starts with a digit
find selects by name, type, size or age and can act on results:
  find ~/inbox -name '*.tmp' -delete
  find . -type f -name '*.log' -exec mv {} ~/archive/logs \\;
Quote names with spaces: mv "Q3 summary.txt" reports/`,
  takeaways: ['Test a glob with ls before using it with rm.', 'cp -r for directories; mv both moves and renames.', 'find … -exec/-delete handles nested folders that a glob would miss.'],
  related: ['LNX-001', 'LNX-004'],
  generate(seed, mode) {
    const rng = createRng(seed);
    const t: Topology = { devices: [], links: [] };
    const d = linuxHost(t, 'WS-OPS', rng, 'srv', { kind: 'pc' });
    const s = d.sys!;
    const H = home('student');
    const nLog = rng.int(3, 5);
    const nCsv = rng.int(2, 4);
    const nTmp = rng.int(3, 6);
    const nested = hard(mode);
    const logs: string[] = [];
    const csvs: string[] = [];
    const tmps: string[] = [];
    for (let i = 0; i < nLog; i++) logs.push(nested && i % 2 ? `old/app-${i}.log` : `app-${i}.log`);
    for (let i = 0; i < nCsv; i++) csvs.push(nested && i === 0 ? `exports/sales ${i}.csv` : `sales-${i}.csv`);
    for (let i = 0; i < nTmp; i++) tmps.push(nested && i % 2 ? `old/cache-${i}.tmp` : `cache-${i}.tmp`);
    for (const f of [...logs, ...csvs, ...tmps]) fileAt(s, `${H}/inbox/${f}`, `${f}\n`, 0o644, 'student', 'student');
    for (const r of ['q1.md', 'q2.md', 'summary.md']) fileAt(s, `${H}/reports/${r}`, `# ${r}\n`, 0o644, 'student', 'student');
    for (const p of [`${H}/inbox`, `${H}/inbox/old`, `${H}/inbox/exports`, `${H}/reports`]) if (s.fs[p]) Object.assign(s.fs[p], { uid: 1000, gid: 1000 });
    const A = `${H}/archive/2026`;
    const base = (f: string) => f.slice(f.lastIndexOf('/') + 1);
    const tasks: Task[] = [
      { id: 'dirs', text: 'Create ~/archive/2026/logs and ~/archive/2026/data.', explain: 'mkdir -p creates the whole path in one go.', check: ({ topo }) => (nodeOf(topo, 'srv', `${A}/logs`)?.t === 'd' && nodeOf(topo, 'srv', `${A}/data`)?.t === 'd' ? pass('Directories exist.') : failR('Missing ~/archive/2026/logs or ~/archive/2026/data.')) },
      { id: 'logs', text: `Move every .log file from ~/inbox${nested ? ' (including sub-folders)' : ''} into ~/archive/2026/logs.`, explain: nested ? 'Globs only match one level – use find … -exec mv.' : 'mv ~/inbox/*.log ~/archive/2026/logs/', check: ({ topo }) => {
          const fs = sysIn(topo, 'srv').fs;
          const missing = logs.filter((l) => !fs[`${A}/logs/${base(l)}`]);
          const left = Object.keys(fs).filter((k) => k.startsWith(`${H}/inbox`) && k.endsWith('.log'));
          return missing.length ? failR(`Not in archive yet: ${missing.map(base).join(', ')}.`) : left.length ? failR(`Still in the inbox: ${left.map(base).join(', ')} (move, don't copy).`) : pass(`${logs.length} log files archived.`);
        } },
      { id: 'csv', text: 'Move every .csv file into ~/archive/2026/data.', explain: nested ? 'One CSV is in a sub-folder and has a space in its name – quote it, or use find.' : 'mv ~/inbox/*.csv ~/archive/2026/data/', check: ({ topo }) => {
          const fs = sysIn(topo, 'srv').fs;
          const missing = csvs.filter((c) => !fs[`${A}/data/${base(c)}`]);
          const left = Object.keys(fs).filter((k) => k.startsWith(`${H}/inbox`) && k.endsWith('.csv'));
          return missing.length || left.length ? failR(`${missing.length} CSV file(s) not archived, ${left.length} still in the inbox.`) : pass('CSV files archived.');
        } },
      { id: 'tmp', text: 'Delete all .tmp files.', explain: 'rm ~/inbox/*.tmp – or find ~/inbox -name \'*.tmp\' -delete for sub-folders.', check: ({ topo }) => {
          const left = Object.keys(sysIn(topo, 'srv').fs).filter((k) => k.endsWith('.tmp'));
          return left.length ? failR(`${left.length} .tmp file(s) remain.`) : pass('Temporary files removed.');
        } },
      { id: 'backup', text: 'Copy the whole ~/reports folder to ~/backup/reports (keep the original).', explain: 'cp -r copies directories recursively.', check: ({ topo }) => {
          const fs = sysIn(topo, 'srv').fs;
          const ok2 = ['q1.md', 'q2.md', 'summary.md'].every((r) => fs[`${H}/backup/reports/${r}`] && fs[`${H}/reports/${r}`]);
          return ok2 ? pass('Backup copy complete.') : failR('~/backup/reports must contain q1.md, q2.md and summary.md, and ~/reports must still exist.');
        } },
      { id: 'link', text: 'Create a symbolic link ~/current pointing to ~/archive/2026.', explain: 'ln -s TARGET LINKNAME', check: ({ topo }) => {
          const n = nodeOf(topo, 'srv', `${H}/current`);
          return n?.t === 'l' && [`${A}`, 'archive/2026', '~/archive/2026', `${A}/`].includes(n.to ?? '') ? pass('Link created.') : failR(n ? '~/current is not a symlink to ~/archive/2026.' : '~/current does not exist.');
        } },
      { id: 'count', text: 'Answer: how many .tmp files did you delete?', explain: 'Count before you delete: find ~/inbox -name "*.tmp" | wc -l', check: ({ answers }) => answerEq(answers, 'count', nTmp, 'Count') },
    ];
    const solveCmds = ['mkdir -p ~/archive/2026/logs ~/archive/2026/data', "find ~/inbox -name '*.log' -exec mv {} /home/student/archive/2026/logs \\;", "find ~/inbox -name '*.csv' -exec mv {} /home/student/archive/2026/data \\;", "find ~/inbox -name '*.tmp' -delete", 'mkdir -p ~/backup', 'cp -r ~/reports ~/backup/', 'ln -s /home/student/archive/2026 ~/current'];
    return {
      seed,
      brief: `Your inbox (~/inbox) is a mess of logs, CSV exports and temporary files${nested ? ', some in sub-folders and one with a space in its name' : ''}. Organise it into an archive, clean up, back up your reports and add a shortcut.`,
      summary: `${nLog} log / ${nCsv} csv / ${nTmp} tmp`,
      topology: t,
      tasks,
      answers: [{ id: 'count', label: '.tmp files deleted' }],
      examMinutes: 20,
      guided: [
        { title: 'Look first', device: 'WS-OPS', cmd: 'ls -R ~/inbox', body: '-R lists sub-folders too.' },
        { title: 'Create the archive', device: 'WS-OPS', cmd: 'mkdir -p ~/archive/2026/logs ~/archive/2026/data', body: 'mkdir accepts several paths.' },
        { title: 'Move logs', device: 'WS-OPS', cmd: 'mv ~/inbox/*.log ~/archive/2026/logs/', body: nested ? 'Sub-folders: find ~/inbox -name "*.log" -exec mv {} ~/archive/2026/logs \\;' : 'Then the same for *.csv into data/.' },
        { title: 'Count and delete temp files', device: 'WS-OPS', cmd: "find ~/inbox -name '*.tmp' | wc -l", body: "Then find ~/inbox -name '*.tmp' -delete" },
        { title: 'Back up and link', device: 'WS-OPS', cmd: 'mkdir -p ~/backup && cp -r ~/reports ~/backup/', body: 'Then ln -s ~/archive/2026 ~/current and ls -l ~ to see the arrow.' },
      ],
      hints: ['mkdir -p, mv with globs (or find -exec), rm/find -delete, cp -r, ln -s.', 'ls -R ~/inbox shows everything – are some files in sub-folders?', 'Check the archive and inbox with find ~/archive ~/inbox -type f.', 'find ~/inbox -name "*.log" -exec mv {} ~/archive/2026/logs \\;   cp -r ~/reports ~/backup/   ln -s ~/archive/2026 ~/current', `${solveCmds.join('\n')}\n.tmp count: ${nTmp}`],
      solution: solveCmds.join('\n') + `\nDeleted .tmp files: ${nTmp}`,
      solve(t) {
        t = sh(t, 'srv', solveCmds);
        return { topo: t, answers: { count: String(nTmp) }, events: [] };
      },
    };
  },
};

// ------------------------------------------------------------------ LNX-003
export const LNX003: FunctionalLab = {
  meta: labById('LNX-003')!,
  canonicalSeed: 203003,
  concept: `Accounts live in three files:
  /etc/passwd   name:x:UID:GID:comment:home:shell        (world-readable)
  /etc/shadow   name:hash:…  (root only – ! or * means locked/no login)
  /etc/group    group:x:GID:member1,member2
Commands (need root):
  useradd -m -s /bin/bash -c "Full Name" -G group1,group2 NAME   (-m creates the home directory)
  usermod -aG GROUP NAME     add to a group (-a = append! without it -G REPLACES all groups)
  usermod -L NAME / passwd -l NAME    lock     userdel -r NAME   delete incl. home
  groupadd NAME / gpasswd -d USER GROUP
Check: id NAME, groups NAME, getent passwd NAME, sudo passwd -S NAME`,
  takeaways: ['usermod -G without -a silently removes other groups.', 'Lock accounts of leavers first; delete when data is no longer needed.', 'A user\'s primary group is in /etc/passwd; supplementary groups in /etc/group.'],
  related: ['LNX-004', 'LNX-005', 'WIN-001'],
  generate(seed, mode) {
    const rng = createRng(seed);
    const [n1, n2, n3, leaver, contractor] = rng.shuffle(NAMES).slice(0, 5);
    const team = rng.pick(['devops', 'finance', 'research', 'support']);
    const t: Topology = { devices: [], links: [] };
    const d = linuxHost(t, 'APP01', rng, 'srv', { users: [{ name: 'student', groups: ['sudo', 'adm'] }, { name: leaver, groups: [team] }, { name: contractor, groups: ['developers'] }], extraGroups: ['developers'] });
    const s = d.sys!;
    groupByName(s, team) || s.groups.push({ name: team, gid: 2000, members: [] });
    if (!groupByName(s, team)!.members.includes(leaver)) groupByName(s, team)!.members.push(leaver);
    fileAt(s, `${home(leaver)}/notes.txt`, 'personal notes\n', 0o600, leaver, leaver);
    const trap = hard(mode);
    if (trap) groupByName(s, 'developers')!.members.push(n1); // n1 already a developer – must keep it
    const leaverUid = userByName(s, leaver)!.uid;
    const tasks: Task[] = [
      { id: 'group', text: `Group "${team}" exists and ${n1}, ${n2} and ${n3} are members.`, explain: 'groupadd if needed, then usermod -aG.', check: ({ topo }) => {
          const g = groupByName(sysIn(topo, 'srv'), team);
          if (!g) return failR(`Group ${team} does not exist.`);
          const miss = [n1, n2, n3].filter((n) => !g.members.includes(n));
          return miss.length ? failR(`Not members of ${team}: ${miss.join(', ')}.`) : pass('Group membership correct.');
        } },
      { id: 'users', text: `Accounts ${n1}, ${n2}, ${n3} exist with a home directory and /bin/bash as their shell.`, explain: 'useradd -m -s /bin/bash NAME', check: ({ topo }) => {
          const ss = sysIn(topo, 'srv');
          for (const n of [n1, n2, n3]) {
            const u = userByName(ss, n);
            if (!u) return failR(`${n} does not exist.`);
            if (u.shell !== '/bin/bash') return failR(`${n} has shell ${u.shell}.`);
            if (ss.fs[u.home]?.t !== 'd' || ss.fs[u.home].uid !== u.uid) return failR(`${n} has no home directory owned by them (use -m).`);
          }
          return pass('Accounts created.');
        } },
      ...(trap ? [{ id: 'keep', text: `${n1} must keep the existing "developers" membership.`, explain: 'usermod -G without -a replaces groups – use -aG.', check: ({ topo }: { topo: Topology }) => (groupByName(sysIn(topo, 'srv'), 'developers')!.members.includes(n1) ? pass(`${n1} is still a developer.`) : failR(`${n1} lost the developers group (usermod -G without -a?).`)) }] : []),
      { id: 'leaver', text: `${leaver} has left: delete the account and the home directory.`, explain: 'userdel -r removes the home directory too.', check: ({ topo }) => {
          const ss = sysIn(topo, 'srv');
          if (userByName(ss, leaver)) return failR(`${leaver} still exists.`);
          return ss.fs[home(leaver)] ? failR(`${home(leaver)} still exists (use userdel -r).`) : pass('Leaver removed.');
        } },
      { id: 'lock', text: `Lock ${contractor}'s account (contract paused) without deleting it.`, explain: 'usermod -L or passwd -l puts "!" in front of the hash.', check: ({ topo }) => {
          const u = userByName(sysIn(topo, 'srv'), contractor);
          return !u ? failR(`${contractor} was deleted – it should only be locked.`) : u.pw === 'locked' ? pass('Account locked.') : failR(`${contractor} is not locked.`);
        } },
      { id: 'uid', text: `Answer: what UID did ${leaver} have? (look it up before deleting)`, explain: 'id NAME or getent passwd NAME', check: ({ answers }) => answerEq(answers, 'uid', leaverUid, 'UID') },
    ];
    const solveCmds = [`sudo groupadd ${team} || true`, ...[n1, n2, n3].map((n) => `sudo useradd -m -s /bin/bash ${n}`), ...[n1, n2, n3].map((n) => `sudo usermod -aG ${team} ${n}`), `sudo userdel -r ${leaver}`, `sudo usermod -L ${contractor}`];
    return {
      seed,
      brief: `HR request for APP01: new starters ${n1}, ${n2} and ${n3} join the ${team} team (bash shell, home directories). ${leaver} has left the company – remove the account and data. ${contractor}'s contract is paused – block logins but keep the account.${trap ? ` Note: ${n1} already exists as a developer account – keep that access.` : ''}`,
      summary: `${team}: ${n1},${n2},${n3}`,
      topology: t,
      tasks,
      answers: [{ id: 'uid', label: `${leaver}'s UID` }],
      examMinutes: 20,
      guided: [
        { title: 'Look at the current accounts', device: 'APP01', cmd: 'getent passwd | tail', body: `Also id ${leaver} – note the UID before deleting.` },
        { title: 'Create the group', device: 'APP01', cmd: `sudo groupadd ${team}`, body: '"already exists" is fine.' },
        { title: 'Create users', device: 'APP01', cmd: `sudo useradd -m -s /bin/bash ${n2}`, body: trap ? `${n1} already exists – skip useradd for them, but check their shell and home.` : 'Repeat for each new starter.' },
        { title: 'Add to the group', device: 'APP01', cmd: `sudo usermod -aG ${team} ${n2}`, body: 'The -a is essential.' },
        { title: 'Leaver and contractor', device: 'APP01', cmd: `sudo userdel -r ${leaver}`, body: `Then sudo usermod -L ${contractor} and check with sudo passwd -S ${contractor} (L = locked).` },
      ],
      hints: ['useradd -m -s, usermod -aG, userdel -r, usermod -L.', `id ${n1}; groups ${n1}; getent group ${team}`, trap ? `${n1} exists already – does it have /bin/bash and a home? Did -G drop developers?` : 'Check every account with id and getent.', 'sudo useradd -m -s /bin/bash NAME ; sudo usermod -aG GROUP NAME ; sudo userdel -r NAME ; sudo usermod -L NAME', `${solveCmds.join('\n')}${trap ? `\n(${n1}: sudo usermod -s /bin/bash ${n1}; sudo mkdir /home/${n1}; sudo chown ${n1}: /home/${n1})` : ''}\nUID: ${leaverUid}`],
      solution: `${solveCmds.join('\n')}\n${leaver}'s UID was ${leaverUid}.`,
      solve(t) {
        t = sh(t, 'srv', solveCmds);
        if (trap) t = sh(t, 'srv', [`sudo usermod -s /bin/bash ${n1}`, `sudo mkdir -p /home/${n1}`, `sudo chown ${n1}:${n1} /home/${n1}`]);
        return { topo: t, answers: { uid: String(leaverUid) }, events: [] };
      },
    };
  },
};

// ------------------------------------------------------------------ LNX-004
export const LNX004: FunctionalLab = {
  meta: labById('LNX-004')!,
  canonicalSeed: 204004,
  concept: `Every file has an owner, a group and three permission sets: user / group / others, each r (4) w (2) x (1).
  -rw-r----- = 640     drwxrwx--- = 770     -rwxr-x--- = 750
On directories: r = list names, w = create/delete entries, x = enter/use paths inside.
  chmod 640 file    chmod g+w,o-rwx dir    chown alice:finance file    chgrp finance dir
Special bits:
  setgid on a directory (2xxx, "s" in the group slot): new files inherit the directory's group – ideal for shared folders
  sticky bit (1xxx, "t"): only the owner may delete their files – /tmp
  setuid on a program (4xxx): runs with the owner's rights – dangerous on unexpected binaries
umask removes permissions from new files: umask 027 → files 640, directories 750.`,
  takeaways: ['Shared team folder = group owner + 2770.', 'Never leave world-writable files; check with find / -perm -o+w -type f.', 'An unexpected SUID root binary is a privilege-escalation risk.'],
  related: ['LNX-003', 'LNX-005', 'WIN-002'],
  generate(seed, mode) {
    const rng = createRng(seed);
    const team = rng.pick(['finance', 'research', 'payroll', 'design']);
    const [a, b, outsider] = rng.shuffle(NAMES).slice(0, 3);
    const t: Topology = { devices: [], links: [] };
    const d = linuxHost(t, 'SHARE01', rng, 'srv', { users: [{ name: 'student', groups: ['sudo', 'adm'] }, { name: a, groups: [team] }, { name: b, groups: [team] }, { name: outsider }], extraGroups: [team] });
    const s = d.sys!;
    const P = `/srv/${team}`;
    dirAt(s, P, 0o777, 'root', 'root');
    fileAt(s, `${P}/budget.ods`, 'numbers\n', 0o666, a, team);
    fileAt(s, '/opt/deploy/deploy.sh', '#!/bin/bash\necho deploying\n', 0o777, 'root', 'root');
    dirAt(s, '/srv/dropbox', 0o777);
    const suid = hard(mode);
    if (suid) fileAt(s, '/usr/local/bin/backup-helper', '(simulated binary backup-helper)', 0o4755, 'root', 'root');
    const tasks: Task[] = [
      { id: 'share', text: `${P} is owned by root:${team}, mode 2770 (team only, new files inherit the group).`, explain: 'chgrp + chmod 2770; the 2 is setgid.', check: ({ topo }) => {
          const n = nodeOf(topo, 'srv', P);
          const o = ownerOf(topo, 'srv', n);
          return o.group !== team ? failR(`Group is ${o.group}.`) : modeOf(n) !== 0o2770 ? failR(`Mode is ${modeOf(n).toString(8)}.`) : pass('Shared folder secured.');
        } },
      { id: 'access', text: `${a} and ${b} can create files in ${P}; ${outsider} cannot even list it (tested with their accounts).`, explain: 'Check by switching user: sudo -u NAME touch …', check: ({ topo }) => {
          const ss = sysIn(topo, 'srv');
          const n = ss.fs[P];
          const canW = (u: string) => {
            const gs = gidsOf(ss, u);
            const uu = userByName(ss, u)!;
            const bits = uu.uid === n.uid ? n.mode >> 6 : gs.includes(n.gid) ? n.mode >> 3 : n.mode;
            return (bits & 3) === 3;
          };
          const canR = (u: string) => {
            const gs = gidsOf(ss, u);
            const uu = userByName(ss, u)!;
            const bits = uu.uid === n.uid ? n.mode >> 6 : gs.includes(n.gid) ? n.mode >> 3 : n.mode;
            return (bits & 4) !== 0;
          };
          if (!canW(a) || !canW(b)) return failR('Team members cannot create files.');
          return canR(outsider) ? failR(`${outsider} can still read ${P}.`) : pass('Access works as designed.');
        } },
      { id: 'file', text: `${P}/budget.ods: owner ${a}, group ${team}, mode 660 (no access for others).`, explain: 'It is world-writable now (666).', check: ({ topo }) => {
          const n = nodeOf(topo, 'srv', `${P}/budget.ods`);
          const o = ownerOf(topo, 'srv', n);
          return o.user === a && o.group === team && modeOf(n) === 0o660 ? pass('File permissions fixed.') : failR(`budget.ods is ${o.user}:${o.group} ${modeOf(n).toString(8)}.`);
        } },
      { id: 'script', text: '/opt/deploy/deploy.sh: root-owned, mode 750 (others must not run or change it).', explain: '777 lets anyone edit a script that root runs – a classic escalation path.', check: ({ topo }) => (modeOf(nodeOf(topo, 'srv', '/opt/deploy/deploy.sh')) === 0o750 ? pass('Script locked down.') : failR(`deploy.sh is ${modeOf(nodeOf(topo, 'srv', '/opt/deploy/deploy.sh')).toString(8)}.`)) },
      { id: 'drop', text: '/srv/dropbox: everyone can add files but only delete their own (mode 1777).', explain: 'The sticky bit, like /tmp.', check: ({ topo }) => (modeOf(nodeOf(topo, 'srv', '/srv/dropbox')) === 0o1777 ? pass('Sticky bit set.') : failR(`/srv/dropbox is ${modeOf(nodeOf(topo, 'srv', '/srv/dropbox')).toString(8)}.`)) },
      ...(suid ? [{ id: 'suid', text: 'Remove the setuid bit from the unexpected SUID binary in /usr/local/bin.', explain: 'find / -perm -4000 -type f lists SUID files.', check: ({ topo }: { topo: Topology }) => (modeOf(nodeOf(topo, 'srv', '/usr/local/bin/backup-helper')) & 0o4000 ? failR('backup-helper is still SUID.') : pass('SUID removed.')) }] : []),
      { id: 'q', text: 'Answer: the octal mode for rwxr-x---', explain: 'rwx=7, r-x=5, ---=0', check: ({ answers }) => answerEq(answers, 'q', '750', 'Mode') },
    ];
    const solveCmds = [`sudo chgrp ${team} ${P}`, `sudo chmod 2770 ${P}`, `sudo chown ${a}:${team} ${P}/budget.ods`, `sudo chmod 660 ${P}/budget.ods`, 'sudo chmod 750 /opt/deploy/deploy.sh', 'sudo chmod 1777 /srv/dropbox', ...(suid ? ['sudo chmod u-s /usr/local/bin/backup-helper'] : [])];
    return {
      seed,
      brief: `The ${team} team share on SHARE01 was set up "quickly" with 777 everywhere. Lock it down: team-only shared folder with group inheritance, private budget file, a deploy script only root and admins can run, and a public drop folder where people cannot delete each other's files.${suid ? ' An audit also flagged an unexpected SUID binary.' : ''}`,
      summary: team,
      topology: t,
      tasks,
      answers: [{ id: 'q', label: 'Octal for rwxr-x---' }],
      examMinutes: 20,
      guided: [
        { title: 'Inspect', device: 'SHARE01', cmd: `ls -la ${P}`, body: 'Read the mode string: d rwx rwx rwx = owner / group / others.' },
        { title: 'Group and mode on the share', device: 'SHARE01', cmd: `sudo chgrp ${team} ${P}`, body: `then sudo chmod 2770 ${P} – ls -ld shows drwxrws---.` },
        { title: 'Fix the file', device: 'SHARE01', cmd: `sudo chown ${a}:${team} ${P}/budget.ods`, body: 'then sudo chmod 660 …' },
        { title: 'Script and drop folder', device: 'SHARE01', cmd: 'sudo chmod 750 /opt/deploy/deploy.sh', body: 'and sudo chmod 1777 /srv/dropbox (ls -ld shows drwxrwxrwt).' },
        { title: 'Test as the users', device: 'SHARE01', cmd: `sudo -u ${a} touch ${P}/test.txt`, body: `then sudo -u ${outsider} ls ${P} should be denied.${suid ? ' Finally: sudo find / -perm -4000 -type f' : ''}` },
      ],
      hints: ['chgrp/chown set ownership, chmod sets mode; 2 = setgid, 1 = sticky, 4 = setuid.', 'ls -ld on each path; stat -c "%a %U:%G" PATH prints octal + owner.', `Paths: ${P}, ${P}/budget.ods, /opt/deploy/deploy.sh, /srv/dropbox${suid ? ', find / -perm -4000' : ''}.`, 'sudo chmod 2770 DIR ; sudo chown USER:GROUP FILE ; sudo chmod 1777 DIR ; sudo chmod u-s FILE', solveCmds.join('\n') + '\nrwxr-x--- = 750'],
      solution: solveCmds.join('\n') + '\nrwxr-x--- = 750',
      solve(t) {
        t = sh(t, 'srv', solveCmds);
        return { topo: t, answers: { q: '750' }, events: [] };
      },
    };
  },
};

// ------------------------------------------------------------------ LNX-005
export const LNX005: FunctionalLab = {
  meta: labById('LNX-005')!,
  canonicalSeed: 205005,
  concept: `sudo lets named users run named commands as root, and logs every use to /var/log/auth.log.
Rules live in /etc/sudoers and /etc/sudoers.d/* – always edit with visudo (it refuses to save broken syntax; a broken sudoers file can lock everyone out of sudo).
  WHO   HOSTS=(RUNAS)  [NOPASSWD:] COMMANDS
  %ops  ALL=(ALL:ALL) ALL                                  ← whole group, everything
  carol ALL=(root) /usr/bin/systemctl restart nginx         ← one exact command
  sudo visudo -f /etc/sudoers.d/carol      sudo visudo -c   (check all files)
Commands must be full paths. Prefer group rules, grant the minimum, and avoid NOPASSWD: ALL.
  sudo -l                 what may I run?
  grep sudo /var/log/auth.log   who ran what?`,
  takeaways: ['Least privilege: give exact commands, not ALL.', 'Always use visudo – syntax errors break sudo for everyone.', 'auth.log records every sudo attempt, allowed or not.'],
  related: ['LNX-004', 'LNX-009', 'WIN-008'],
  generate(seed, mode) {
    const rng = createRng(seed);
    const [helper, legacy, opsA, intruder] = rng.shuffle(NAMES).slice(0, 4);
    const svc = rng.pick(['nginx', 'apache2']);
    const t: Topology = { devices: [], links: [] };
    const d = linuxHost(t, 'WEB01', rng, 'srv', { users: [{ name: 'student', groups: ['sudo', 'adm'] }, { name: helper }, { name: legacy }, { name: opsA }, { name: intruder }], extraGroups: ['ops'] });
    const s = d.sys!;
    groupByName(s, 'ops')!.members.push(opsA);
    fileAt(s, '/etc/sudoers.d/legacy', `# added in 2019 "temporarily"\n${legacy} ALL=(ALL) NOPASSWD: ALL\n`, 0o440);
    if (hard(mode)) fileAt(s, '/etc/sudoers.d/webteam', `# webteam\n${helper} ALL=(ALL) /usr/bin/vim\n`, 0o440);
    // a history of sudo use
    for (const [u, c] of [[opsA, '/usr/bin/apt update'], [intruder, '/usr/bin/cat /etc/shadow'], [legacy, '/usr/bin/systemctl restart cron']] as const) {
      s.clock += 3600000;
      s.fs['/var/log/auth.log'].c += `Nov  2 ${String(9 + s.journal.length).padStart(2, '0')}:1${s.journal.length}:07 WEB01 sudo: ${u} : ${u === intruder ? 'command not allowed' : 'TTY=pts/1'} ; PWD=/home/${u} ; USER=root ; COMMAND=${c}\n`;
      s.journal.push({ t: s.clock, unit: 'sudo', prio: u === intruder ? 3 : 5, msg: `${u} : COMMAND=${c}` });
    }
    const cmd = `/usr/bin/systemctl restart ${svc}`;
    const tasks: Task[] = [
      { id: 'helper', text: `${helper} (helpdesk) may run exactly "${cmd}" as root – nothing else.`, explain: 'A rule in /etc/sudoers.d with the full command path.', check: ({ topo }) => {
          const r = sudoRights(sysIn(topo, 'srv'), helper);
          if (r.all) return failR(`${helper} has ALL.`);
          if (!r.cmds.includes(cmd)) return failR(`${helper} cannot run ${cmd} via sudo.`);
          const extra = r.cmds.filter((c) => c !== cmd);
          return extra.length ? failR(`${helper} can also run: ${extra.join(', ')}.`) : pass('Least-privilege rule in place.');
        } },
      { id: 'legacy', text: `Remove ${legacy}'s unrestricted passwordless sudo.`, explain: 'Delete the legacy file or its rule.', check: ({ topo }) => (sudoRights(sysIn(topo, 'srv'), legacy).all || sudoRights(sysIn(topo, 'srv'), legacy).cmds.length ? failR(`${legacy} still has sudo rights.`) : pass('Legacy rule removed.')) },
      { id: 'ops', text: 'Every member of the "ops" group has full sudo (with password).', explain: '%ops ALL=(ALL:ALL) ALL', check: ({ topo }) => {
          const ss = sysIn(topo, 'srv');
          const rule = sudoRules(ss).rules.find((r) => r.who === '%ops' && r.cmds.includes('ALL'));
          if (!rule) return failR('No %ops rule granting ALL.');
          return rule.nopasswd ? failR('The ops rule must not be NOPASSWD.') : pass('Group rule in place.');
        } },
      { id: 'syntax', text: 'All sudoers files parse cleanly (sudo visudo -c).', explain: 'A syntax error disables sudo.', check: ({ topo }) => (sudoRules(sysIn(topo, 'srv')).errors.length ? failR(sudoRules(sysIn(topo, 'srv')).errors[0]) : pass('Syntax OK.')) },
      { id: 'audit', text: 'Answer: which user tried to read /etc/shadow with sudo (see auth.log)?', explain: 'grep shadow /var/log/auth.log', check: ({ answers }) => answerEq(answers, 'audit', intruder, 'User') },
    ];
    const rules = `${helper} ALL=(root) ${cmd}\n`;
    const solveCmds = [...writeAsRoot(`/etc/sudoers.d/${helper}`, rules, '440'), 'sudo rm /etc/sudoers.d/legacy', ...writeAsRoot('/etc/sudoers.d/ops', '%ops ALL=(ALL:ALL) ALL\n', '440'), ...(hard(mode) ? ['sudo rm /etc/sudoers.d/webteam'] : [])];
    return {
      seed,
      brief: `Clean up privileged access on WEB01. The helpdesk (${helper}) needs to restart ${svc} and nothing else. ${legacy} still has a "temporary" passwordless full-root rule from 2019. The ops team should get full sudo as a group. Also check auth.log: someone tried to read the password hashes.${hard(mode) ? ' Watch out for existing rules that give an editor as root (an editor can spawn a root shell).' : ''}`,
      summary: `${helper}/${legacy}/${intruder}`,
      topology: t,
      tasks,
      answers: [{ id: 'audit', label: 'User who tried to read /etc/shadow' }],
      examMinutes: 20,
      guided: [
        { title: 'Current rules', device: 'WEB01', cmd: 'sudo ls /etc/sudoers.d', body: 'sudo cat /etc/sudoers.d/legacy – what does NOPASSWD: ALL mean?' },
        { title: 'Least-privilege rule', device: 'WEB01', cmd: `sudo visudo -f /etc/sudoers.d/${helper}`, body: `In the editor write: ${helper} ALL=(root) ${cmd} – save; visudo rejects mistakes.` },
        { title: 'Remove the legacy rule', device: 'WEB01', cmd: 'sudo rm /etc/sudoers.d/legacy', body: 'Then a group rule: sudo visudo -f /etc/sudoers.d/ops with %ops ALL=(ALL:ALL) ALL' },
        { title: 'Verify', device: 'WEB01', cmd: 'sudo visudo -c', body: `Then sudo -l -U is not simulated; instead: sudo su - ${helper} → sudo -l → exit.` },
        { title: 'Audit', device: 'WEB01', cmd: 'sudo grep shadow /var/log/auth.log', body: 'Who was it, and was it allowed?' },
      ],
      hints: ['Rules in /etc/sudoers.d/, edited with visudo -f, commands as full paths.', 'sudo visudo -c lists every file; cat each one.', `Files: /etc/sudoers.d/legacy${hard(mode) ? ', /etc/sudoers.d/webteam' : ''}; new: /etc/sudoers.d/${helper}, /etc/sudoers.d/ops.`, `${helper} ALL=(root) ${cmd}\n%ops ALL=(ALL:ALL) ALL`, `sudo visudo -f /etc/sudoers.d/${helper} → ${rules.trim()}\nsudo rm /etc/sudoers.d/legacy${hard(mode) ? ' /etc/sudoers.d/webteam' : ''}\nsudo visudo -f /etc/sudoers.d/ops → %ops ALL=(ALL:ALL) ALL\nauth.log: ${intruder}`],
      solution: `/etc/sudoers.d/${helper}: ${rules.trim()}\nRemove /etc/sudoers.d/legacy${hard(mode) ? ' and /etc/sudoers.d/webteam (vim as root = root shell)' : ''}\n/etc/sudoers.d/ops: %ops ALL=(ALL:ALL) ALL\nsudo visudo -c\nThe shadow attempt came from ${intruder}.`,
      solve(t) {
        t = sh(t, 'srv', solveCmds);
        return { topo: t, answers: { audit: intruder }, events: [] };
      },
    };
  },
};

// ------------------------------------------------------------------ LNX-006
export const LNX006: FunctionalLab = {
  meta: labById('LNX-006')!,
  canonicalSeed: 206006,
  concept: `Runtime vs persistent configuration:
  sudo ip addr add 10.1.1.20/24 dev eth0     ← works now, gone after a reboot
  sudo ip route add default via 10.1.1.1
Ubuntu Server persists network settings with netplan (YAML – spaces, never tabs):
  # /etc/netplan/01-netcfg.yaml
  network:
    version: 2
    ethernets:
      eth0:
        dhcp4: false
        addresses: [10.1.1.20/24]
        routes:
          - to: default
            via: 10.1.1.1
        nameservers:
          addresses: [10.1.1.53]
  sudo netplan try    (rolls back if you lose access)    sudo netplan apply
The file should be readable by root only (chmod 600). Verify with ip addr, ip route, ping.`,
  takeaways: ['ip commands are temporary; netplan files survive reboots.', 'YAML indentation matters – spaces only.', 'Test after applying: address, default route, then name resolution.'],
  related: ['NET-002', 'LNX-007', 'WIN-003'],
  generate(seed, mode) {
    const rng = createRng(seed);
    const [lan, srvNet] = nets(rng, 2);
    const t: Topology = { devices: [], links: [] };
    const host = linuxHost(t, 'APP02', rng, 'app', { x: 120, y: 260 });
    mk(t, 'switch', 'SW1', 300, 260, rng, 'sw1');
    const r1 = mk(t, 'router', 'R1', 480, 140, rng, 'r1');
    const dns = mk(t, 'server', 'DNS1', 700, 260, rng, 'dns', 'linux');
    link(t, 'app', 'eth0', 'sw1', fa(1));
    link(t, 'sw1', 'GigabitEthernet0/1', 'r1', G0);
    link(t, 'r1', 'GigabitEthernet0/1', 'dns', 'eth0');
    rIf(r1, G0, `${lan}.1`, 24);
    rIf(r1, 'GigabitEthernet0/1', `${srvNet}.1`, 24);
    setIp(dns, `${srvNet}.53`, 24, `${srvNet}.1`);
    dns.services = [{ name: 'bind9', proto: 'udp', port: 53, running: true }];
    const ip = `${lan}.${rng.int(20, 60)}`;
    const s = host.sys!;
    // stale persistent file from the old network, and DHCP-style empty runtime config
    fileAt(s, '/etc/netplan/01-netcfg.yaml', `network:\n  version: 2\n  ethernets:\n    ${hard(mode) ? 'ens33' : 'eth0'}:\n      dhcp4: false\n      addresses: [192.168.50.20/24]\n      routes:\n        - to: default\n          via: 192.168.50.1\n`, 0o644);
    delete host.ifaces[0].ip;
    delete host.ifaces[0].prefix;
    const persisted = (topo: Topology) => {
      const c = JSON.parse(JSON.stringify(topo)) as Topology;
      const d = byId(c, 'app')!;
      delete d.ifaces[0].ip;
      delete d.gateway;
      const err = applyNetplan(d);
      return { c, err };
    };
    const tasks: Task[] = [
      { id: 'now', text: `APP02 is configured now as ${ip}/24 with default gateway ${lan}.1 and reaches DNS1 (${srvNet}.53).`, explain: 'Runtime config: ip addr / ip route (or netplan apply).', check: ({ topo }) => {
          const d = byId(topo, 'app')!;
          if (d.ifaces[0].ip !== ip || d.ifaces[0].prefix !== 24) return failR(`eth0 is ${d.ifaces[0].ip ?? 'unconfigured'}/${d.ifaces[0].prefix ?? ''}.`);
          return allReach(topo, [['app', 'dns']]);
        } },
      { id: 'persist', text: 'The configuration survives a reboot (the validator re-applies /etc/netplan and tests again).', explain: 'Fix the netplan YAML: interface name, address, default route.', check: ({ topo }) => {
          const { c, err } = persisted(topo);
          if (err) return failR(`After a reboot: ${err}`);
          const d = byId(c, 'app')!;
          if (d.ifaces[0].ip !== ip) return failR(`After a reboot eth0 would be ${d.ifaces[0].ip}.`);
          const r = allReach(c, [['app', 'dns']]);
          return r.pass ? pass('Persistent config works after reboot.') : failR(`After a reboot: ${r.detail}`);
        } },
      { id: 'dns', text: `The persistent config sets DNS server ${srvNet}.53.`, explain: 'nameservers: addresses: [...]', check: ({ topo }) => {
          const f = netplanFiles(sysIn(topo, 'app'))[0];
          const cfg = f ? parseNetplan(sysIn(topo, 'app').fs[f].c ?? '') : 'missing';
          return typeof cfg !== 'string' && cfg.dns?.includes(`${srvNet}.53`) ? pass('DNS configured.') : failR('No nameserver with the DNS1 address in the netplan file.');
        } },
      { id: 'perm', text: 'The netplan file is readable by root only (600).', explain: 'netplan warns about world-readable configs (they can contain Wi-Fi keys).', check: ({ topo }) => {
          const f = netplanFiles(sysIn(topo, 'app'))[0];
          return f && modeOf(sysIn(topo, 'app').fs[f]) === 0o600 ? pass('Permissions OK.') : failR('Set chmod 600 on the netplan file.');
        } },
    ];
    const yaml = `network:\n  version: 2\n  ethernets:\n    eth0:\n      dhcp4: false\n      addresses: [${ip}/24]\n      routes:\n        - to: default\n          via: ${lan}.1\n      nameservers:\n        addresses: [${srvNet}.53]\n`;
    return {
      seed,
      brief: `APP02 was moved to a new network: it must use ${ip}/24, gateway ${lan}.1 and DNS ${srvNet}.53. Its netplan file still has the old datacenter settings${hard(mode) ? ' – and the wrong interface name from the old VM template' : ''}, and right now eth0 has no address.`,
      summary: ip,
      topology: t,
      tasks,
      answers: [],
      examMinutes: 20,
      consoleDevices: ['app'],
      guided: [
        { title: 'Inspect', device: 'APP02', cmd: 'ip addr', body: 'Then cat /etc/netplan/01-netcfg.yaml – which settings are wrong?' },
        { title: 'Edit the YAML', device: 'APP02', cmd: 'sudo nano /etc/netplan/01-netcfg.yaml', body: `Address ${ip}/24, default route via ${lan}.1, nameservers [${srvNet}.53]. Spaces only.` },
        { title: 'Apply', device: 'APP02', cmd: 'sudo netplan apply', body: 'Errors point to the line. Then sudo chmod 600 the file.' },
        { title: 'Verify', device: 'APP02', cmd: `ping -c 2 ${srvNet}.53`, body: 'ip route should show "default via …".' },
      ],
      hints: ['Persistent = /etc/netplan/*.yaml + netplan apply.', 'ip -br addr, ip route, cat the YAML; compare interface names with ip link.', `Interface eth0, address ${ip}/24, gateway ${lan}.1, DNS ${srvNet}.53.`, 'sudo nano /etc/netplan/01-netcfg.yaml ; sudo netplan apply ; sudo chmod 600 /etc/netplan/01-netcfg.yaml', yaml],
      solution: `/etc/netplan/01-netcfg.yaml:\n${yaml}\nsudo chmod 600 /etc/netplan/01-netcfg.yaml\nsudo netplan apply`,
      solve(t) {
        t = sh(t, 'app', [...writeAsRoot('/etc/netplan/01-netcfg.yaml', yaml, '600'), 'sudo netplan apply']);
        return { topo: t, answers: {}, events: [] };
      },
    };
  },
};

// ------------------------------------------------------------------ LNX-007
function sshFrom(topo: Topology, fromId: string, user: string, host: string, as: string) {
  const c = JSON.parse(JSON.stringify(topo)) as Topology;
  const dev = byId(c, fromId)!;
  const cli = { topo: c, dev, session: { deviceId: fromId, mode: 'priv' as const, user: as }, changed: false };
  const sh0: Sh = { cli, sys: dev.sys!, user: as, cwd: userByName(dev.sys!, as)!.home, vars: {}, args: [], depth: 0, steps: 0 };
  return sshLogin(sh0, user, host, Number(sshdConfig(byId(c, 'srv')!.sys!).port), undefined);
}
export const LNX007: FunctionalLab = {
  meta: labById('LNX-007')!,
  canonicalSeed: 207007,
  concept: `Harden SSH in three steps – in this order, so you never lock yourself out:
1. Keys: on your workstation  ssh-keygen -t ed25519  then  ssh-copy-id user@server
   (appends your public key to ~/.ssh/authorized_keys on the server)
2. Test the key login works:  ssh user@server
3. Then in /etc/ssh/sshd_config:
     PasswordAuthentication no
     PermitRootLogin no
     AllowUsers deploy student        (optional allow-list)
   sudo sshd -t   (test the syntax)   sudo systemctl restart ssh
StrictModes: sshd ignores authorized_keys if ~/.ssh or the file is writable by group/others – ~/.ssh 700, authorized_keys 600.
Failed and accepted logins are logged in /var/log/auth.log.`,
  takeaways: ['Install and test keys before disabling passwords.', 'sshd -t before restart – a broken config stops the service.', 'Wrong permissions on ~/.ssh silently break key logins.'],
  related: ['LNX-006', 'LNX-013', 'LNX-014'],
  generate(seed, mode) {
    const rng = createRng(seed);
    const [lan] = nets(rng, 1);
    const t: Topology = { devices: [], links: [] };
    linuxHost(t, 'ADMIN-WS', rng, 'ws', { kind: 'pc', ip: `${lan}.10`, noSsh: true, x: 120, y: 200 });
    const srv = linuxHost(t, 'BASTION', rng, 'srv', { ip: `${lan}.20`, users: [{ name: 'student', groups: ['sudo', 'adm'] }, { name: 'deploy' }], x: 520, y: 200 });
    mk(t, 'switch', 'SW1', 320, 120, rng, 'sw1');
    link(t, 'ws', 'eth0', 'sw1', fa(1));
    link(t, 'srv', 'eth0', 'sw1', fa(2));
    const s = srv.sys!;
    if (hard(mode)) {
      fileAt(s, '/home/student/.ssh/authorized_keys', '# old keys\n', 0o666, 'student', 'student');
      Object.assign(s.fs['/home/student/.ssh'], { mode: 0o777, uid: 1000, gid: 1000 });
    }
    const keyLogin = (topo: Topology) => sshFrom(topo, 'ws', 'student', `${lan}.20`, 'student');
    const tasks: Task[] = [
      { id: 'key', text: 'student on ADMIN-WS can log in to BASTION as student with a public key (no password).', explain: 'ssh-keygen + ssh-copy-id, and correct ~/.ssh permissions on the server.', check: ({ topo }) => {
          const r = keyLogin(topo);
          return /public key/.test(r.out) ? pass('Key-based login works.') : failR(`Key login fails: ${(r.err || r.out).split('\n').slice(-1)[0] || r.err}`);
        } },
      { id: 'nopw', text: 'Password authentication is disabled on BASTION.', explain: 'PasswordAuthentication no', check: ({ topo }) => (sshdConfig(sysIn(topo, 'srv')).passwordauthentication === 'no' ? pass('Passwords disabled.') : failR('PasswordAuthentication is not "no".')) },
      { id: 'noroot', text: 'Root cannot log in over SSH.', explain: 'PermitRootLogin no', check: ({ topo }) => (sshdConfig(sysIn(topo, 'srv')).permitrootlogin === 'no' ? pass('Root login disabled.') : failR(`PermitRootLogin is ${sshdConfig(sysIn(topo, 'srv')).permitrootlogin}.`)) },
      { id: 'allow', text: 'Only student and deploy may log in (AllowUsers).', explain: 'AllowUsers student deploy', check: ({ topo }) => {
          const v = (sshdConfig(sysIn(topo, 'srv')).allowusers ?? '').split(/\s+/).filter(Boolean).sort().join(' ');
          return v === 'deploy student' ? pass('Allow-list set.') : failR(v ? `AllowUsers is "${v}".` : 'No AllowUsers line.');
        } },
      { id: 'running', text: 'sshd is running with the new configuration (service active).', explain: 'sshd -t, then systemctl restart ssh. A config error leaves the service failed.', check: ({ topo }) => {
          const u = sysIn(topo, 'srv').units.find((x) => x.name === 'ssh');
          return u?.active === 'active' ? pass('ssh service active.') : failR(`ssh service is ${u?.active ?? 'missing'}.`);
        } },
      { id: 'q', text: 'Answer: the command that tests sshd_config for errors before a restart.', explain: 'sshd -t (as root)', check: ({ answers }) => answerEq(answers, 'q', 'sshd -t', 'Command', (x) => x.trim().replace(/^sudo\s+/, '').replace(/\/usr\/sbin\//, '')) },
    ];
    return {
      seed,
      brief: `BASTION (${lan}.20) still allows password and root logins over SSH. Set up key-based login for student from ADMIN-WS (${lan}.10), then disable passwords and root login and restrict SSH to student and deploy – without locking yourself out.${hard(mode) ? ' A previous admin left ~/.ssh on BASTION with loose permissions.' : ''}`,
      summary: `${lan}.20`,
      topology: t,
      tasks,
      answers: [{ id: 'q', label: 'Config test command' }],
      examMinutes: 25,
      guided: [
        { title: 'Generate a key on the workstation', device: 'ADMIN-WS', cmd: 'ssh-keygen -t ed25519', body: 'Creates ~/.ssh/id_ed25519 (private) and .pub (public).' },
        { title: 'Copy it to the server', device: 'ADMIN-WS', cmd: `ssh-copy-id student@${lan}.20`, body: `Then test: ssh student@${lan}.20 – it should say "public key".` },
        { title: 'Harden sshd_config', device: 'BASTION', cmd: 'sudo nano /etc/ssh/sshd_config', body: 'PasswordAuthentication no, PermitRootLogin no, add AllowUsers student deploy.' },
        { title: 'Test and restart', device: 'BASTION', cmd: 'sudo sshd -t', body: 'No output = OK. Then sudo systemctl restart ssh and systemctl status ssh.' },
        { title: 'Prove it', device: 'ADMIN-WS', cmd: `ssh root@${lan}.20`, body: 'Must be denied; ssh student@… must still work with the key.' },
      ],
      hints: ['Keys first, then sshd_config, then sshd -t and restart.', 'Watch sudo tail /var/log/auth.log on BASTION while you try to log in.', hard(mode) ? 'StrictModes: chmod 700 ~/.ssh and 600 ~/.ssh/authorized_keys on BASTION.' : 'Edit /etc/ssh/sshd_config on BASTION.', `ssh-keygen ; ssh-copy-id student@${lan}.20 ; sudo sed -i 's/^PasswordAuthentication yes/PasswordAuthentication no/' /etc/ssh/sshd_config`, `ADMIN-WS: ssh-keygen -t ed25519 ; ssh-copy-id student@${lan}.20\nBASTION: ${hard(mode) ? 'chmod 700 ~/.ssh ; chmod 600 ~/.ssh/authorized_keys ; ' : ''}edit sshd_config (PasswordAuthentication no / PermitRootLogin no / AllowUsers student deploy) ; sudo sshd -t ; sudo systemctl restart ssh`],
      solution: `ADMIN-WS: ssh-keygen -t ed25519 ; ssh-copy-id student@${lan}.20\nBASTION:${hard(mode) ? '\n chmod 700 ~/.ssh ; chmod 600 ~/.ssh/authorized_keys' : ''}\n /etc/ssh/sshd_config: PasswordAuthentication no, PermitRootLogin no, AllowUsers student deploy\n sudo sshd -t && sudo systemctl restart ssh`,
      solve(t) {
        t = sh(t, 'ws', ['ssh-keygen -t ed25519', `ssh-copy-id student@${lan}.20`]);
        t = sh(t, 'srv', [...(hard(mode) ? ['chmod 700 ~/.ssh', 'chmod 600 ~/.ssh/authorized_keys'] : []), "sudo sed -i 's/^PasswordAuthentication yes/PasswordAuthentication no/; s/^PermitRootLogin yes/PermitRootLogin no/' /etc/ssh/sshd_config", "echo 'AllowUsers student deploy' | sudo tee -a /etc/ssh/sshd_config", 'sudo sshd -t', 'sudo systemctl restart ssh']);
        return { topo: t, answers: { q: 'sshd -t' }, events: [] };
      },
    };
  },
};

// ------------------------------------------------------------------ LNX-008
export const LNX008: FunctionalLab = {
  meta: labById('LNX-008')!,
  canonicalSeed: 208008,
  concept: `Processes: ps aux (all processes with user, %CPU, %MEM), top (live view – one snapshot here), pgrep NAME, kill PID (SIGTERM, polite), kill -9 PID (SIGKILL, forced).
Services are managed by systemd:
  systemctl status NAME        is it running? why did it fail?
  systemctl list-units --failed
  sudo systemctl start|stop|restart NAME
  sudo systemctl enable|disable NAME   (start at boot – "enable --now" also starts it)
  journalctl -u NAME -p err    the service's error messages
A unit file (/etc/systemd/system/NAME.service) defines ExecStart; after editing run systemctl daemon-reload.
Common failure causes: missing or non-executable ExecStart program, bad config file, port already in use.`,
  takeaways: ['Read status and journalctl before changing anything.', 'enable ≠ start: one is "at boot", the other is "now".', 'Unknown high-CPU processes from /tmp under a service account are a red flag.'],
  related: ['LNX-009', 'LNX-011', 'WIN-011'],
  generate(seed, mode) {
    const rng = createRng(seed);
    const app = rng.pick(['webapp', 'billing-api', 'inventory', 'reportd']);
    const t: Topology = { devices: [], links: [] };
    const d = linuxHost(t, 'APP03', rng, 'srv', { services: [{ name: 'inetd', description: 'Internet superserver (telnet)', exec: '/usr/sbin/inetd', port: 23, proto: 'tcp', enabled: true, active: 'active' }] });
    const s = d.sys!;
    d.services!.push({ name: 'inetd', proto: 'tcp', port: 23, running: true });
    fileAt(s, `/opt/${app}/run.sh`, `#!/bin/bash\nexec /opt/${app}/server --port 8080\n`, 0o644);
    fileAt(s, `/etc/systemd/system/${app}.service`, `[Unit]\nDescription=${app} service\n\n[Service]\nExecStart=/opt/${app}/run.sh\nUser=www-data\nRestart=on-failure\n\n[Install]\nWantedBy=multi-user.target\n`);
    s.units.push({ name: app, description: `${app} service`, exec: `/opt/${app}/run.sh`, user: 'www-data', enabled: false, active: 'failed', port: 8080, proto: 'tcp', failReason: 'Permission denied' });
    s.journal.push({ t: s.clock, unit: app, prio: 3, msg: `Failed to execute /opt/${app}/run.sh: Permission denied` }, { t: s.clock + 1000, unit: 'systemd', prio: 3, msg: `${app}.service: Failed with result 'exit-code'.` });
    const minerPid = 4000 + rng.int(100, 900);
    const minerName = rng.pick(['/tmp/.cache/kworkerd', '/tmp/.x11/xmrig -o pool.example:3333', '/var/tmp/.sys/dbus-helper']);
    s.procs.push({ pid: minerPid, user: 'www-data', cmd: minerName, cpu: 97.8, mem: 3.1 });
    if (hard(mode)) s.procs.push({ pid: minerPid + 7, user: 'www-data', cmd: minerName.replace(/(\w+)( |$)/, '$1-2$2'), cpu: 88.2, mem: 2.8 });
    const tasks: Task[] = [
      { id: 'miner', text: 'Stop the suspicious high-CPU process(es) running from a temp directory.', explain: 'ps aux --sort / top to find it; kill (or kill -9).', check: ({ topo }) => {
          const left = sysIn(topo, 'srv').procs.filter((p) => /\/tmp\/|\/var\/tmp\//.test(p.cmd));
          return left.length ? failR(`${left.length} suspicious process(es) still running.`) : pass('Suspicious processes stopped.');
        } },
      { id: 'app', text: `The ${app} service is running and starts at boot.`, explain: 'Read the error: the start script is not executable.', check: ({ topo }) => {
          const u = sysIn(topo, 'srv').units.find((x) => x.name === app)!;
          return u.active !== 'active' ? failR(`${app} is ${u.active}.`) : !u.enabled ? failR(`${app} is not enabled.`) : pass(`${app} running and enabled.`);
        } },
      { id: 'telnet', text: 'The telnet service (inetd) is stopped and disabled.', explain: 'Telnet sends passwords in clear text.', check: ({ topo }) => {
          const u = sysIn(topo, 'srv').units.find((x) => x.name === 'inetd');
          return !u || (u.active !== 'active' && !u.enabled) ? pass('Telnet off.') : failR(`inetd is ${u.active}${u.enabled ? ' and enabled' : ''}.`);
        } },
      { id: 'pid', text: 'Answer: the PID of the process that used the most CPU when you logged in.', explain: 'ps aux --sort=-%cpu | head or top.', check: ({ answers }) => answerEq(answers, 'pid', minerPid, 'PID') },
      { id: 'q', text: 'Answer: which signal number does kill -9 send?', explain: '9 = SIGKILL (cannot be caught); default is 15 = SIGTERM.', check: ({ answers }) => answerEq(answers, 'q', 'SIGKILL', 'Signal', (x) => x.trim().toUpperCase().replace(/^(SIG)?KILL$/, 'SIGKILL').replace(/^9$/, 'SIGKILL')) },
    ];
    const kills = [minerPid, ...(hard(mode) ? [minerPid + 7] : [])];
    const solveCmds = [`sudo kill -9 ${kills.join(' ')}`, `sudo chmod 755 /opt/${app}/run.sh`, `sudo systemctl enable --now ${app}`, 'sudo systemctl disable --now inetd'];
    return {
      seed,
      brief: `APP03 is slow and the ${app} service is down. Users report the box "sounds like a jet engine". Find and stop what is eating the CPU, get ${app} running (and starting at boot), and turn off the legacy telnet service.`,
      summary: `${app} / pid ${minerPid}`,
      topology: t,
      tasks,
      answers: [{ id: 'pid', label: 'PID of the top CPU process' }, { id: 'q', label: 'kill -9 sends', options: ['SIGTERM', 'SIGKILL', 'SIGHUP', 'SIGSTOP'] }],
      examMinutes: 20,
      guided: [
        { title: 'Who uses the CPU?', device: 'APP03', cmd: 'top', body: 'Or ps aux – note PID, user and the path of the binary.' },
        { title: 'Stop it', device: 'APP03', cmd: `sudo kill ${minerPid}`, body: 'Check it is gone with ps aux; kill -9 if it ignores SIGTERM. (Investigating persistence is LNX-011.)' },
        { title: 'Why is the app down?', device: 'APP03', cmd: `systemctl status ${app}`, body: `Then journalctl -u ${app} -p err and ls -l /opt/${app}/run.sh.` },
        { title: 'Fix and enable', device: 'APP03', cmd: `sudo chmod 755 /opt/${app}/run.sh`, body: `then sudo systemctl enable --now ${app}.` },
        { title: 'Telnet off', device: 'APP03', cmd: 'sudo systemctl disable --now inetd', body: 'systemctl list-units shows what is running.' },
      ],
      hints: ['top/ps for processes, systemctl + journalctl for services.', `ps aux ; systemctl list-units --failed ; journalctl -u ${app}`, `The process runs from a temp folder as www-data; the ${app} start script lacks the execute bit.`, 'sudo kill -9 PID ; sudo chmod +x SCRIPT ; sudo systemctl enable --now UNIT ; sudo systemctl disable --now inetd', `${solveCmds.join('\n')}\nPID ${minerPid}, kill -9 = SIGKILL`],
      solution: `${solveCmds.join('\n')}\nTop CPU PID: ${minerPid}. kill -9 sends SIGKILL.`,
      solve(t) {
        t = sh(t, 'srv', solveCmds);
        return { topo: t, answers: { pid: String(minerPid), q: 'SIGKILL' }, events: [] };
      },
    };
  },
};

export { ios, q };
