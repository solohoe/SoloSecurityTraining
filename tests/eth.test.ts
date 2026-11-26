import { describe, expect, it } from 'vitest';
import { createRng } from '../src/engine/rng';
import type { Topology } from '../src/engine/types';
import { execute, newSession } from '../src/cli';
import { cvssScore, simHash } from '../src/os/linux/ethcmds';
import { addService, sw } from '../src/labs/functional/secCommon';
import { linuxHost, fileAt, dirAt } from '../src/labs/functional/linuxCommon';
import { link } from '../src/labs/functional/common';

function sess(t0: Topology, dev: string) {
  let t = t0; let s = newSession(t, dev);
  return { out(l: string) { const r = execute(t, s, l); t = r.topo; s = r.session; return r.output; }, get t() { return t; } };
}
function shopData() {
  return JSON.stringify({
    users: [{ id: 1, username: 'alice', password: 'Sunflower-93', role: 'user', email: 'alice@shop.example' }, { id: 2, username: 'admin', password: 'admin', role: 'admin', email: 'admin@shop.example' }],
    orders: [{ id: 1001, userId: 1, item: 'Blue widget', total: '$19.00' }, { id: 1002, userId: 2, item: 'Server rack', total: '$900.00' }],
    products: [{ id: 1, name: 'Widget', price: '$19.00' }, { id: 2, name: 'Gadget', price: '$29.00' }],
    secrets: { DB_PASSWORD: 'hunter2-db', SECRET_KEY: 'k3y-aaa' }, backupFiles: { 'db.sql.bak': 'INSERT INTO users …\n' }, flag: 'MAINT-TOKEN-7731',
  });
}

describe('CVSS v3.1 calculator', () => {
  it('matches published vectors', () => {
    expect(cvssScore('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H')!.score).toBe(9.8);
    expect(cvssScore('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N')!.score).toBe(7.5);
    expect(cvssScore('CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H')!.score).toBe(7.8);
    expect(cvssScore('CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H')!.score).toBe(9.9);
    expect(cvssScore('CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N')!.score).toBe(3.1);
    expect(cvssScore('bogus')).toBeNull();
  });
});

describe('nmap', () => {
  it('reports open/closed/filtered through ACLs and firewalls', () => {
    const rng = createRng(3);
    const t: Topology = { devices: [], links: [] };
    const scanner = linuxHost(t, 'KALI', rng, 'kali', { ip: '10.0.0.9', kind: 'pc' });
    scanner.sys!.installed.push('nmap');
    const web = linuxHost(t, 'TARGET', rng, 'tgt', { ip: '10.0.0.80' });
    addService(web, 'nginx', 80); addService(web, 'nginx-tls', 443);
    web.services!.push({ name: 'inetd', proto: 'tcp', port: 23, running: true });
    web.sys!.installed.push('iptables');
    sw(t, 'SW', rng, 'sw', 0, 0);
    link(t, 'kali', 'eth0', 'sw', 'FastEthernet0/1');
    link(t, 'tgt', 'eth0', 'sw', 'FastEthernet0/2');
    const x = sess(t, 'kali');
    const out = x.out('nmap -p 22,23,80,443,3306 10.0.0.80');
    expect(out).toMatch(/23\/tcp\s+open\s+telnet/);
    expect(out).toMatch(/80\/tcp\s+open\s+http/);
    expect(out).toMatch(/22\/tcp\s+open\s+ssh/);
    expect(out).toMatch(/3306\/tcp\s+closed/);
    expect(out).toMatch(/443\/tcp\s+open/);
    expect(out).toMatch(/Nmap done: 1 IP address \(1 host up\)/);
    // firewall the target: drop 23
    const fx = sess(x.t, 'tgt');
    fx.out('sudo iptables -A INPUT -p tcp --dport 23 -j DROP');
    const out2 = sess(fx.t, 'kali').out('nmap -p 23,80 10.0.0.80');
    expect(out2).toMatch(/23\/tcp\s+filtered/);
    expect(out2).toMatch(/80\/tcp\s+open/);
    // version + engagement log
    const out3 = sess(fx.t, 'kali').out('nmap -sV -p 80 10.0.0.80');
    expect(out3).toMatch(/80\/tcp\s+open\s+http\s+nginx/);
    expect(sess(fx.t, 'kali').out('nmap -sn 10.0.0.0/24')).toMatch(/Host is up/);
  });
  it('writes engagement log and honours -iL and --exclude', () => {
    const rng = createRng(5);
    const t: Topology = { devices: [], links: [] };
    const k = linuxHost(t, 'KALI', rng, 'kali', { ip: '10.0.0.9', kind: 'pc' });
    k.sys!.installed.push('nmap');
    fileAt(k.sys!, '/home/student/scope.txt', '10.0.0.80\n10.0.0.81\n', 0o644, 'student', 'student');
    const w1 = linuxHost(t, 'A', rng, 'a', { ip: '10.0.0.80' }); addService(w1, 'nginx', 80);
    const w2 = linuxHost(t, 'B', rng, 'b', { ip: '10.0.0.81' }); addService(w2, 'nginx', 80);
    const w3 = linuxHost(t, 'C', rng, 'c', { ip: '10.0.0.82' }); addService(w3, 'nginx', 80);
    sw(t, 'SW', rng, 'sw', 0, 0);
    for (const [i, id] of ['kali','a','b','c'].entries()) link(t, id, 'eth0', 'sw', `FastEthernet0/${i+1}`);
    const x = sess(t, 'kali');
    const out = x.out('nmap -iL scope.txt -oG /tmp/scan.gnmap -p 80');
    expect(out).toMatch(/10\.0\.0\.80/); expect(out).toMatch(/10\.0\.0\.81/);
    expect(out).not.toMatch(/10\.0\.0\.82/);
    const g = sess(x.t, 'kali').out('cat /tmp/scan.gnmap');
    expect(g).toMatch(/Host: 10\.0\.0\.80.*80\/open/);
    expect(x.out('grep engagement /var/log/syslog')).toMatch(/engagement-log user=student/);
  });
});

describe('ShopLab training app via curl', () => {
  function build(conf: string) {
    const rng = createRng(7);
    const t: Topology = { devices: [], links: [] };
    const tester = linuxHost(t, 'KALI', rng, 'kali', { ip: '10.0.0.9', kind: 'pc' });
    const web = linuxHost(t, 'SHOP', rng, 'shop', { ip: '10.0.0.80' });
    addService(web, 'webapp', 80, 'tcp', '/opt/webapp/run');
    dirAt(web.sys!, '/opt/webapp', 0o755);
    fileAt(web.sys!, '/opt/webapp/run', '#!/bin/sh\n', 0o755);
    fileAt(web.sys!, '/opt/webapp/app.conf', conf);
    fileAt(web.sys!, '/opt/webapp/data.json', shopData());
    web.sys!.webLive = conf;
    sw(t, 'SW', rng, 'sw', 0, 0);
    link(t, 'kali', 'eth0', 'sw', 'FastEthernet0/1');
    link(t, 'shop', 'eth0', 'sw', 'FastEthernet0/2');
    return sess(t, 'kali');
  }
  it('is safe when configured securely', () => {
    const x = build('sql_parameterized=true\nescape_output=true\ncheck_object_owner=true\ntrust_role_cookie=false\ndebug=false\nsecurity_headers=true\nserver_tokens=false\n');
    expect(x.out("curl 'http://10.0.0.80/products?id=1'")).toMatch(/Widget/);
    expect(x.out("curl 'http://10.0.0.80/products?id=1%20OR%201=1'")).toMatch(/Invalid product id/);
    expect(x.out('curl -i http://10.0.0.80/')).toMatch(/Content-Security-Policy/);
  });
  it('demonstrates injection and broken access control when misconfigured', () => {
    const x = build('sql_parameterized=false\nescape_output=false\ncheck_object_owner=false\ntrust_role_cookie=true\ndebug=true\nsecurity_headers=false\ndirectory_listing=true\nserver_tokens=true\n');
    // SQL injection union reveals users
    expect(x.out("curl 'http://10.0.0.80/products?id=0%20UNION%20SELECT%20username,password%20FROM%20users'")).toMatch(/admin/);
    // IDOR: read another user's order without owning it
    const login = x.out("curl -i -c /tmp/j -d 'username=alice&password=Sunflower-93' http://10.0.0.80/login");
    expect(login).toMatch(/Set-Cookie: session=/);
    expect(x.out('curl -b /tmp/j http://10.0.0.80/api/orders/1002')).toMatch(/Server rack/);
    // privilege escalation via trusted role cookie
    expect(x.out('curl -b /tmp/j -b role=admin http://10.0.0.80/admin')).toMatch(/MAINT-TOKEN-7731/);
    // debug leaks secrets
    expect(x.out('curl http://10.0.0.80/debug')).toMatch(/DB_PASSWORD=hunter2-db/);
    // reflected XSS payload is not escaped
    expect(x.out("curl 'http://10.0.0.80/search?q=%3Cscript%3E'")).toMatch(/<script>/);
    // directory listing + server banner
    expect(x.out('curl http://10.0.0.80/backup')).toMatch(/db.sql.bak/);
    expect(x.out('curl -I http://10.0.0.80/')).toMatch(/Server: ShopLab\/2.3.1/);
  });
  it('restart reloads the configuration', () => {
    const x = build('debug=true\n');
    expect(x.out('curl http://10.0.0.80/debug')).toMatch(/DB_PASSWORD/);
    const shop = sess(x.t, 'shop');
    shop.out("printf 'debug=false\\n' | sudo tee /opt/webapp/app.conf");
    shop.out('sudo systemctl restart webapp');
    expect(sess(shop.t, 'kali').out('curl http://10.0.0.80/debug')).toMatch(/Not Found/);
  });
});

describe('pwaudit', () => {
  it('flags weak passwords only', () => {
    const rng = createRng(9);
    const t: Topology = { devices: [], links: [] };
    const d = linuxHost(t, 'AUD', rng, 'aud', { ip: '10.0.0.5' });
    d.sys!.installed.push('pwaudit');
    fileAt(d.sys!, '/home/student/hashes.txt', `alice:${simHash('s1','Sunflower-93')}\nbob:${simHash('s2','password')}\ncarol:${simHash('s3','Summer2026')}\n`, 0o644, 'student', 'student');
    const out = sess(t, 'aud').out('pwaudit --min-length=12 hashes.txt');
    expect(out).toMatch(/bob\s+matches common password "password"/);
    expect(out).toMatch(/carol\s+matches common password "Summer2026"/);
    expect(out).not.toMatch(/alice/);
  });
});
