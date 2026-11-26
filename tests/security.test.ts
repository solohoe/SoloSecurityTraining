import { describe, expect, it } from 'vitest';
import { createRng } from '../src/engine/rng';
import type { Topology } from '../src/engine/types';
import { execute, newSession } from '../src/cli';
import { hex, md5, sha1, sha256, totp } from '../src/os/linux/hash';
import { fileAt, linuxHost } from '../src/labs/functional/linuxCommon';
import { link, mk } from '../src/labs/functional/common';
import { connectService } from '../src/engine/network';

function sess(t0: Topology, dev: string) {
  let t = t0;
  let s = newSession(t, dev);
  return {
    out(line: string) {
      const r = execute(t, s, line);
      t = r.topo;
      s = r.session;
      return r.output;
    },
    get t() {
      return t;
    },
    set t(v: Topology) {
      t = v;
    },
  };
}

describe('security primitives', () => {
  it('hash functions match published test vectors', () => {
    expect(hex(sha256('abc'))).toBe('ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
    expect(hex(sha256(''))).toBe('e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855');
    expect(hex(sha1('abc'))).toBe('a9993e364706816aba3e25717850c26c9cd0d89d');
    expect(hex(md5('abc'))).toBe('900150983cd24fb0d6963f7d28e17f72');
    expect(hex(sha256('a'.repeat(1000)))).toBe('41edece42d63e8d9bf515a9ba6932e1c20cbc9f5a5d134645adb5db1b9737ea3');
    // RFC 6238 test vector (SHA-1, 8 digits): T = 59 s → 94287082
    expect(totp('GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ', 59000, 30, 8)).toBe('94287082');
    expect(totp('GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ', 1111111109000, 30, 8)).toBe('07081804');
  });

  it('iptables on a Linux firewall: forwarding, stateful rules, logging, persistence', () => {
    const rng = createRng(7);
    const t: Topology = { devices: [], links: [] };
    const fw = linuxHost(t, 'FW1', rng, 'fw', { ip: '10.1.0.1' });
    fw.ifaces.push({ name: 'eth1', mac: '00:50:56:00:00:02', adminUp: true, ip: '10.2.0.1', prefix: 24 });
    const pc = linuxHost(t, 'PC1', rng, 'pc', { ip: '10.1.0.10', gw: '10.1.0.1', kind: 'pc' });
    const web = linuxHost(t, 'WEB1', rng, 'web', { ip: '10.2.0.80', gw: '10.2.0.1' });
    web.services!.push({ name: 'nginx', proto: 'tcp', port: 80, running: true });
    link(t, 'pc', 'eth0', 'fw', 'eth0');
    link(t, 'web', 'eth0', 'fw', 'eth1');
    void pc;
    expect(connectService(JSON.parse(JSON.stringify(t)), 'pc', '10.2.0.80', 'tcp', 80).reason).toMatch(/ip_forward = 0/);
    const x = sess(t, 'fw');
    x.out('sudo sysctl -w net.ipv4.ip_forward=1');
    expect(connectService(JSON.parse(JSON.stringify(x.t)), 'pc', '10.2.0.80', 'tcp', 80).ok).toBe(true);
    x.out('sudo iptables -P FORWARD DROP');
    x.out('sudo iptables -A FORWARD -i eth0 -o eth1 -p tcp --dport 80 -j ACCEPT');
    const r1 = connectService(JSON.parse(JSON.stringify(x.t)), 'pc', '10.2.0.80', 'tcp', 80);
    expect(r1.ok).toBe(false);
    expect(r1.reason).toMatch(/ESTABLISHED/);
    x.out('sudo iptables -I FORWARD 1 -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT');
    expect(connectService(JSON.parse(JSON.stringify(x.t)), 'pc', '10.2.0.80', 'tcp', 80).ok).toBe(true);
    expect(connectService(JSON.parse(JSON.stringify(x.t)), 'pc', '10.2.0.80', 'tcp', 22).ok).toBe(false);
    x.out('sudo iptables -A FORWARD -j LOG --log-prefix "FW-DROP "');
    connectService(x.t, 'pc', '10.2.0.80', 'tcp', 22);
    expect(x.out('sudo grep FW-DROP /var/log/kern.log')).toMatch(/SRC=10\.1\.0\.10 DST=10\.2\.0\.80 PROTO=TCP .*DPT=22/);
    const list = x.out('sudo iptables -L FORWARD -n -v --line-numbers');
    expect(list).toMatch(/1 +\d+ ACCEPT +all/);
    expect(x.out('sudo iptables -A FORWARD -p tcp --dport 80 -j JUMPY')).toMatch(/Couldn't load target/);
    x.out('sudo apt install iptables-persistent');
    x.out('sudo netfilter-persistent save');
    expect(x.out('cat /etc/iptables/rules.v4')).toMatch(/-A FORWARD -i eth0 -o eth1 -p tcp -m tcp --dport 80 -j ACCEPT/);
    x.out('sudo iptables -F');
    x.out('sudo netfilter-persistent reload');
    expect(x.out('sudo iptables -S FORWARD')).toMatch(/-P FORWARD DROP[\s\S]*ESTABLISHED/);
  });

  it('openssl: encryption round trip, keys, CA-signed certificates and verification', () => {
    const rng = createRng(9);
    const t: Topology = { devices: [], links: [] };
    linuxHost(t, 'CA1', rng, 'ca', { ip: '10.0.0.5' });
    const x = sess(t, 'ca');
    x.out("echo 'top secret payroll' > p.txt");
    x.out('openssl enc -aes-256-cbc -pbkdf2 -salt -in p.txt -out p.enc -pass pass:Hunter2!');
    expect(x.out('cat p.enc')).not.toMatch(/payroll/);
    expect(x.out('openssl enc -d -aes-256-cbc -pbkdf2 -in p.enc -pass pass:wrong')).toMatch(/bad decrypt/);
    expect(x.out('openssl enc -d -aes-256-cbc -pbkdf2 -in p.enc -pass pass:Hunter2!')).toBe('top secret payroll');
    expect(x.out('sha256sum p.txt')).toMatch(/^[0-9a-f]{64}  p\.txt/);
    x.out('openssl genpkey -algorithm RSA -out ca.key');
    x.out('openssl req -x509 -new -key ca.key -subj "/O=Corp/CN=Corp Root CA" -days 3650 -out ca.crt');
    x.out('openssl genpkey -algorithm RSA -out web.key');
    x.out('openssl req -new -key web.key -subj "/CN=portal.corp.example" -addext "subjectAltName=DNS:portal.corp.example" -out web.csr');
    x.out('openssl x509 -req -in web.csr -CA ca.crt -CAkey ca.key -days 90 -out nosan.crt');
    expect(x.out('openssl x509 -in nosan.crt -noout -ext subjectAltName')).toMatch(/No extensions/);
    x.out('openssl x509 -req -in web.csr -CA ca.crt -CAkey ca.key -days 90 -copy_extensions copy -out web.crt');
    expect(x.out('openssl x509 -in web.crt -noout -subject -issuer')).toMatch(/subject=CN = portal.corp.example\nissuer=O = Corp, CN = Corp Root CA/);
    expect(x.out('openssl verify -CAfile ca.crt web.crt')).toBe('web.crt: OK');
    expect(x.out('openssl verify web.crt')).toMatch(/error 20 at 0 depth lookup: unable to get local issuer certificate/);
    x.out('openssl pkey -in web.key -pubout -out web.pub');
    x.out("echo 'session-key-123' > k.txt");
    x.out('openssl pkeyutl -encrypt -pubin -inkey web.pub -in k.txt -out k.bin');
    expect(x.out('openssl pkeyutl -decrypt -inkey ca.key -in k.bin')).toMatch(/pkcs decoding error/);
    expect(x.out('openssl pkeyutl -decrypt -inkey web.key -in k.bin')).toBe('session-key-123');
    x.out('openssl dgst -sha256 -sign web.key -out p.sig p.txt');
    expect(x.out('openssl dgst -sha256 -verify web.pub -signature p.sig p.txt')).toBe('Verified OK');
    x.out("echo 'tampered' >> p.txt");
    expect(x.out('openssl dgst -sha256 -verify web.pub -signature p.sig p.txt')).toMatch(/Verification failure/);
  });

  it('TLS: nginx serves the loaded chain; curl checks trust, expiry and hostname', () => {
    const rng = createRng(11);
    const t: Topology = { devices: [], links: [] };
    const web = linuxHost(t, 'WEB1', rng, 'web', { ip: '10.0.0.80' });
    const cl = linuxHost(t, 'CL1', rng, 'cl', { ip: '10.0.0.20', kind: 'pc' });
    mk(t, 'switch', 'SW', 0, 0, rng, 'sw');
    link(t, 'web', 'eth0', 'sw', 'FastEthernet0/1');
    link(t, 'cl', 'eth0', 'sw', 'FastEthernet0/2');
    web.sys!.installed.push('nginx');
    cl.dnsRecords = [];
    fileAt(cl.sys!, '/etc/hosts', '127.0.0.1 localhost\n10.0.0.80 portal.corp.example\n');
    const w = sess(t, 'web');
    for (const c of ['openssl genpkey -algorithm RSA -out /tmp/ca.key', 'openssl req -x509 -new -key /tmp/ca.key -subj "/CN=Corp Root CA" -days 3650 -out /tmp/ca.crt', 'sudo openssl genpkey -algorithm RSA -out /etc/ssl/private/portal.key', 'openssl req -new -key /tmp/ca.key -subj "/CN=x" -out /dev/null']) w.out(c);
    w.out('sudo mkdir -p /etc/ssl/private /etc/nginx/sites-enabled');
    w.out('sudo openssl genpkey -algorithm RSA -out /etc/ssl/private/portal.key');
    w.out('sudo openssl req -new -key /etc/ssl/private/portal.key -subj "/CN=portal.corp.example" -addext "subjectAltName=DNS:portal.corp.example" -out /tmp/p.csr');
    w.out('sudo openssl x509 -req -in /tmp/p.csr -CA /tmp/ca.crt -CAkey /tmp/ca.key -days 90 -copy_extensions copy -out /etc/ssl/certs/portal.crt');
    w.out("echo 'server { listen 443 ssl; server_name portal.corp.example; ssl_certificate /etc/ssl/certs/portal.crt; ssl_certificate_key /etc/ssl/private/portal.key; }' | sudo tee /etc/nginx/sites-enabled/portal");
    expect(w.out('sudo nginx -t')).toMatch(/test is successful/);
    w.out('sudo systemctl reload nginx');
    const c = sess(w.t, 'cl');
    expect(c.out('curl https://portal.corp.example')).toMatch(/unable to get local issuer certificate/);
    c.t = w.t;
    const caPem = w.out('cat /tmp/ca.crt');
    const t2 = w.t;
    fileAt(t2.devices.find((d) => d.id === 'cl')!.sys!, '/usr/local/share/ca-certificates/corp.crt', caPem + '\n');
    const c2 = sess(t2, 'cl');
    expect(c2.out('sudo update-ca-certificates')).toMatch(/1 added/);
    expect(c2.out('curl https://portal.corp.example')).not.toMatch(/curl: \(/);
    expect(c2.out('curl https://10.0.0.80')).toMatch(/no alternative certificate subject name/);
    expect(c2.out('openssl s_client -connect portal.corp.example:443')).toMatch(/Verify return code: 0 \(ok\)/);
  });

  it('restic: password, backup, restore, append-only remote', () => {
    const rng = createRng(13);
    const t: Topology = { devices: [], links: [] };
    const a = linuxHost(t, 'APP1', rng, 'app', { ip: '10.0.0.10' });
    const b = linuxHost(t, 'BKP1', rng, 'bkp', { ip: '10.0.0.20' });
    mk(t, 'switch', 'SW', 0, 0, rng, 'sw');
    link(t, 'app', 'eth0', 'sw', 'FastEthernet0/1');
    link(t, 'bkp', 'eth0', 'sw', 'FastEthernet0/2');
    a.sys!.installed.push('restic');
    b.sys!.units.push({ name: 'rest-server', description: 'Rest Server', exec: '/usr/local/bin/rest-server --path /srv/restic --listen :8000 --append-only', port: 8000, proto: 'tcp', enabled: true, active: 'active' });
    b.services!.push({ name: 'rest-server', proto: 'tcp', port: 8000, running: true });
    fileAt(a.sys!, '/var/www/html/index.html', '<h1>v1</h1>\n');
    const x = sess(t, 'app');
    expect(x.out('sudo restic -r /srv/bk init')).toMatch(/Please specify repository password/);
    x.out("echo 'Backup-Pass-1' | sudo tee /root/.restic-pw");
    x.out('sudo chmod 600 /root/.restic-pw');
    x.out('sudo mkdir -p /srv');
    expect(x.out('sudo restic -r /srv/bk --password-file /root/.restic-pw init')).toMatch(/created restic repository/);
    expect(x.out('sudo restic -r /srv/bk --password-file /root/.restic-pw backup /var/www')).toMatch(/snapshot \w{8} saved/);
    x.out("echo nope > /tmp/wrong");
    expect(x.out('sudo restic -r /srv/bk --password-file /tmp/wrong snapshots')).toMatch(/wrong password/);
    x.out("echo 'ENCRYPTED' | sudo tee /var/www/html/index.html");
    x.out('sudo restic -r /srv/bk --password-file /root/.restic-pw restore latest --target /');
    expect(x.out('cat /var/www/html/index.html')).toBe('<h1>v1</h1>');
    expect(x.out('sudo restic -r rest:http://BKP1:8000/app1 --password-file /root/.restic-pw init')).toMatch(/created/);
    x.out('sudo restic -r rest:http://BKP1:8000/app1 --password-file /root/.restic-pw backup /var/www');
    x.out('sudo restic -r rest:http://BKP1:8000/app1 --password-file /root/.restic-pw backup /var/www');
    expect(x.out('sudo restic -r rest:http://BKP1:8000/app1 --password-file /root/.restic-pw forget --keep-last 1')).toMatch(/403 Forbidden/);
    expect(x.out('sudo restic -r rest:http://BKP1:8000/app1 --password-file /root/.restic-pw snapshots')).toMatch(/2 snapshots/);
  });
});
