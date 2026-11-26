import { describe, expect, it } from 'vitest';
import { createRng } from '../src/engine/rng';
import { connect, createDevice } from '../src/engine/network';
import type { Topology } from '../src/engine/types';
import { execute, newSession, saveEditor } from '../src/cli';
import { createSys } from '../src/os/linux/sys';

function host(): Topology {
  const rng = createRng(3);
  const t: Topology = { devices: [createDevice('server', 'SRV1', 0, 0, rng, 's1', 'linux'), createDevice('pc', 'WS1', 0, 0, rng, 'w1', 'linux')], links: [] };
  connect(t, { dev: 's1', iface: 'eth0' }, { dev: 'w1', iface: 'eth0' });
  Object.assign(t.devices[0].ifaces[0], { ip: '10.0.0.10', prefix: 24, adminUp: true });
  Object.assign(t.devices[1].ifaces[0], { ip: '10.0.0.20', prefix: 24, adminUp: true });
  t.devices[0].sys = createSys({ hostname: 'SRV1', users: [{ name: 'student', groups: ['sudo', 'adm'] }, { name: 'alice' }] });
  t.devices[0].services = [{ name: 'ssh', proto: 'tcp', port: 22, running: true }];
  t.devices[1].sys = createSys({ hostname: 'WS1', users: [{ name: 'student', groups: ['sudo'] }], noSsh: true });
  return t;
}
function sess(t: Topology, dev: string) {
  let s = newSession(t, dev);
  return {
    run(line: string) {
      const r = execute(t, s, line);
      t = r.topo;
      s = r.session;
      return r;
    },
    out(line: string) {
      return this.run(line).output;
    },
    get t() {
      return t;
    },
    get s() {
      return s;
    },
  };
}

describe('Linux shell basics', () => {
  it('navigates, creates files, pipes and redirects', () => {
    const x = sess(host(), 's1');
    expect(x.out('pwd')).toBe('/home/student');
    x.run('mkdir -p projects/a/b && cd projects');
    expect(x.out('pwd')).toBe('/home/student/projects');
    x.run('echo "hello world" > a/notes.txt; echo second >> a/notes.txt');
    expect(x.out('cat a/notes.txt | wc -l')).toBe('2');
    expect(x.out('grep -c o a/notes.txt')).toBe('2');
    x.run('cp a/notes.txt b.txt && mv b.txt c.txt');
    expect(x.out('ls')).toBe('a  c.txt');
    expect(x.out('ls *.txt')).toBe('c.txt');
    expect(x.out('cd /etc && cd - ')).toContain('/home/student/projects');
    expect(x.out('cat /nope')).toMatch(/No such file/);
    expect(x.out('echo $HOME $USER')).toBe('/home/student student');
    expect(x.out('echo $(whoami)-$((2+3))')).toBe('student-5');
    expect(x.out("printf '%s=%d\\n' a 1 b 2")).toBe('a=1\nb=2');
  });
  it('enforces permissions and sudo', () => {
    const x = sess(host(), 's1');
    expect(x.out('cat /etc/shadow')).toMatch(/Permission denied/);
    expect(x.out('sudo cat /etc/shadow')).toMatch(/^root:/);
    expect(x.out('touch /etc/x')).toMatch(/Permission denied/);
    expect(x.out('ls /root')).toMatch(/Permission denied/);
    x.run('sudo useradd -m -s /bin/bash bob');
    expect(x.out('id bob')).toMatch(/uid=1002\(bob\)/);
    x.run('sudo groupadd devs && sudo usermod -aG devs bob');
    expect(x.out('groups bob')).toBe('bob : bob devs');
    x.run('sudo mkdir /srv/shared && sudo chgrp devs /srv/shared && sudo chmod 2770 /srv/shared');
    expect(x.out('ls -ld /srv/shared')).toMatch(/^drwxrws--- 1 root\s+devs/);
    expect(x.out('touch /srv/shared/f')).toMatch(/Permission denied/);
    expect(x.out('stat -c %a /srv/shared')).toBe('2770');
    x.run('chmod u=rwx,go= projects 2>/dev/null; mkdir p2 && chmod 750 p2');
    expect(x.out('stat -c "%A %U" p2')).toBe('drwxr-x--- student');
    // su to alice: no permission into student's 750 home for others
    x.run('sudo su - alice');
    expect(x.out('whoami')).toBe('alice');
    expect(x.out('ls /home/student')).toMatch(/Permission denied/);
    expect(x.out('sudo ls')).toMatch(/not in the sudoers file/);
    x.run('exit');
    expect(x.out('whoami')).toBe('student');
    expect(x.out('sudo grep "not allowed" /var/log/auth.log')).toMatch(/alice : command not allowed/);
  });
  it('validates sudoers edits and grants least-privilege rules', () => {
    const x = sess(host(), 's1');
    const r = x.run('sudo visudo -f /etc/sudoers.d/alice');
    expect(r.edit?.kind).toBe('sudoers');
    const bad = saveEditor(x.t, x.s, r.edit!, 'alice ALL=(root) systemctl restart nginx');
    expect(bad.keepOpen).toBe(true);
    const good = saveEditor(x.t, x.s, r.edit!, 'alice ALL=(root) NOPASSWD: /usr/bin/systemctl restart nginx');
    expect(good.keepOpen).toBe(false);
    const y = sess(good.topo, 's1');
    y.run('sudo su - alice');
    expect(y.out('sudo -l')).toMatch(/\/usr\/bin\/systemctl restart nginx/);
    expect(y.out('sudo cat /etc/shadow')).toMatch(/not allowed to execute/);
  });
  it('runs scripts with loops, conditions and arguments', () => {
    const x = sess(host(), 's1');
    const r = x.run('nano count.sh');
    const saved = saveEditor(x.t, x.s, r.edit!, '#!/bin/bash\n# count failed logins per IP\nfile=${1:-/tmp/log}\nif [ ! -f "$file" ]; then\n  echo "missing $file"\n  exit 2\nfi\nfor ip in $(grep Failed "$file" | awk \'{print $NF}\' | sort -u); do\n  n=$(grep -c "$ip" "$file")\n  echo "$ip $n"\ndone\n');
    const y = sess(saved.topo, 's1');
    y.run('printf "Failed from 1.1.1.1\\nFailed from 2.2.2.2\\nok\\nFailed from 1.1.1.1\\n" > /tmp/log');
    expect(y.out('./count.sh')).toMatch(/Permission denied/);
    y.run('chmod +x count.sh');
    expect(y.out('./count.sh')).toBe('1.1.1.1 2\n2.2.2.2 1'.replace('\n', '\n'));
    expect(y.out('./count.sh /nope; echo rc=$?')).toBe('missing /nope\nrc=2');
    expect(y.out('i=0; while read l; do i=$((i+1)); done < /tmp/log; echo $i')).toBe('4');
    expect(y.out("awk '/Failed/ {c++} END {print c}' /tmp/log")).toBe('3');
    expect(y.out("cut -d' ' -f3 /tmp/log | sort | uniq -c | sort -rn | head -1")).toMatch(/2 1\.1\.1\.1/);
    expect(y.out("sed -n 's/Failed from //p' /tmp/log | head -1")).toBe('1.1.1.1');
  });
  it('manages services, processes, logs and cron', () => {
    const x = sess(host(), 's1');
    expect(x.out('systemctl status ssh')).toMatch(/active \(running\)/);
    expect(x.out('systemctl stop ssh')).toMatch(/Access denied/);
    x.run("sudo sed -i 's/^PasswordAuthentication yes/PasswordAuthentication maybe/' /etc/ssh/sshd_config");
    expect(x.out('sudo sshd -t')).toMatch(/unsupported option/);
    expect(x.out('sudo systemctl restart ssh')).toMatch(/failed/);
    expect(x.out('systemctl is-active ssh')).toBe('failed');
    expect(x.out('journalctl -u ssh -p err')).toMatch(/unsupported option/);
    x.run("sudo sed -i 's/maybe/no/' /etc/ssh/sshd_config && sudo systemctl restart ssh");
    expect(x.out('systemctl is-active ssh')).toBe('active');
    const pid = x.out('pgrep sshd');
    x.run(`sudo kill -9 ${pid}`);
    expect(x.out('systemctl is-active ssh')).toBe('failed');
    const r = x.run('crontab -e');
    const c1 = saveEditor(x.t, x.s, r.edit!, '61 * * * * /home/student/backup.sh');
    expect(c1.keepOpen).toBe(true);
    const c2 = saveEditor(x.t, x.s, r.edit!, '30 2 * * * /home/student/backup.sh');
    expect(sess(c2.topo, 's1').out('crontab -l')).toMatch(/^30 2/);
  });
  it('SSH key login, hardening and StrictModes', () => {
    const x = sess(host(), 'w1');
    expect(x.out('ssh student@10.0.0.10')).toMatch(/logged in with a password/);
    x.run('ssh-keygen -t ed25519');
    expect(x.out('ssh-copy-id student@10.0.0.10')).toMatch(/Number of key\(s\) added: 1/);
    expect(x.out('ssh student@SRV1')).toMatch(/public key/);
    const y = sess(x.t, 's1');
    y.run("sudo sed -i 's/^PasswordAuthentication yes/PasswordAuthentication no/; s/^PermitRootLogin yes/PermitRootLogin no/' /etc/ssh/sshd_config");
    y.run('sudo systemctl restart ssh; chmod 777 ~/.ssh');
    const z = sess(y.t, 'w1');
    expect(z.out('ssh student@SRV1')).toMatch(/Permission denied \(publickey\)/);
    const y2 = sess(z.t, 's1');
    y2.run('chmod 700 ~/.ssh');
    expect(sess(y2.t, 'w1').out('ssh student@SRV1')).toMatch(/public key/);
    expect(sess(y2.t, 'w1').out('ssh root@SRV1')).toMatch(/Permission denied/);
  });
});
