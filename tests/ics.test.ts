import { describe, expect, it } from 'vitest';
import { createRng } from '../src/engine/rng';
import type { Topology } from '../src/engine/types';
import { execute, newSession } from '../src/cli';
import { compileFilter, decodeCap, pollCapture } from '../src/os/ics/pcap';
import { icsfwDecide, parseIcsfw } from '../src/os/ics/model';
import { otFirewall, icsHost, plc, sw, writeCapture, readValues } from '../src/labs/functional/icsCommon';
import { fileAt } from '../src/labs/functional/linuxCommon';
import { link } from '../src/labs/functional/common';

function sess(t0: Topology, dev: string) {
  let t = t0;
  let s = newSession(t, dev);
  return { out(l: string) { const r = execute(t, s, l); t = r.topo; s = r.session; return r.output; }, get t() { return t; } };
}
function plant() {
  const rng = createRng(21);
  const t: Topology = { devices: [], links: [] };
  otFirewall(t, 'OTFW', rng, 'fw', [{ ip: '10.1.1.1' }, { ip: '10.1.2.1' }]);
  const p = plc(t, 'PLC1', rng, 'plc', '10.1.1.10', '10.1.1.1', 100, 100);
  icsHost(t, 'HMI1', rng, 'hmi', '10.1.2.20', '10.1.2.1', 300, 100, 'hmi', '10.1.1.10');
  icsHost(t, 'HIST1', rng, 'hist', '10.1.2.30', '10.1.2.1', 300, 200, 'historian', '10.1.1.10');
  icsHost(t, 'TAP1', rng, 'tap', '10.1.1.99', '10.1.1.1', 100, 300, 'sensor');
  sw(t, 'SW-L1', rng, 'sw1', 50, 50);
  sw(t, 'SW-L2', rng, 'sw2', 400, 50);
  link(t, 'plc', 'eth0', 'sw1', 'FastEthernet0/1');
  link(t, 'tap', 'eth0', 'sw1', 'FastEthernet0/2');
  link(t, 'sw1', 'GigabitEthernet0/1', 'fw', 'eth0');
  link(t, 'hmi', 'eth0', 'sw2', 'FastEthernet0/1');
  link(t, 'hist', 'eth0', 'sw2', 'FastEthernet0/2');
  link(t, 'sw2', 'GigabitEthernet0/1', 'fw', 'eth1');
  return { t, p };
}

describe('Modbus/TCP and the PLC model', () => {
  it('reads and writes registers through a routed firewall; PLC has no shell', () => {
    const { t } = plant();
    const h = sess(t, 'hmi');
    const r = h.out('mbpoll -m tcp -a 1 -t 4 -r 1 -c 3 -1 10.1.1.10');
    expect(r).toMatch(/\[1\]: \t800/);
    expect(r).toMatch(/\[3\]: \t50/);
    expect(h.out('mbpoll -m tcp -a 1 -t 4 -r 1 10.1.1.10 850')).toMatch(/Written 1 references/);
    expect(h.out('mbpoll -m tcp -a 1 -t 4 -r 1 -1 10.1.1.10')).toMatch(/\[1\]: \t850/);
    expect(h.out('mbpoll -m tcp -a 1 -t 4 -r 1 10.1.1.10 9999')).toMatch(/UNSAFE: SP_HIGH/);
    expect(h.out('mbpoll -m tcp -a 1 -t 4 -r 50 -1 10.1.1.10')).toMatch(/Illegal data address/);
    expect(h.out('hmi status')).toMatch(/TANK_LEVEL\s+input\s+0\s+512\s+GOOD/);
    expect(sess(h.t, 'plc').out('ls')).toMatch(/no command shell/);
  });
  it('the industrial DPI firewall allows reads and blocks writes per source', () => {
    const { t } = plant();
    const fw = sess(t, 'fw');
    fw.out("printf '%s\\n' 'allow 10.1.2.20 10.1.1.10 1 read,write' 'allow 10.1.2.30 10.1.1.10 1 read' | sudo tee /etc/icsfw/modbus.rules");
    expect(fw.out('sudo icsfw reload')).toMatch(/loaded 2 rule/);
    const hist = sess(fw.t, 'hist');
    expect(hist.out('mbpoll -m tcp -a 1 -t 3 -r 1 -c 2 -1 10.1.1.10')).toMatch(/\[1\]: \t512/);
    expect(hist.out('mbpoll -m tcp -a 1 -t 4 -r 1 10.1.1.10 700')).toMatch(/Connection timed out[\s\S]*DPI firewall blocked Modbus function 6/);
    expect(sess(hist.t, 'hmi').out('mbpoll -m tcp -a 1 -t 4 -r 1 10.1.1.10 700')).toMatch(/Written/);
    expect(sess(hist.t, 'fw').out('sudo grep icsfw /var/log/kern.log')).toMatch(/DENY modbus SRC=10\.1\.2\.30 .*FC=6/);
    const { rules } = parseIcsfw('allow any 10.0.0.1 * read\ndeny any any * any');
    expect(icsfwDecide(rules, '1.1.1.1', '10.0.0.1', 1, 3).allow).toBe(true);
    expect(icsfwDecide(rules, '1.1.1.1', '10.0.0.1', 1, 16).allow).toBe(false);
    expect(parseIcsfw('allow foo bar 1 read').errors.length).toBe(1);
  });
});

describe('captures and tshark', () => {
  it('records live traffic on a tap and filters by function code', () => {
    const { t } = plant();
    const h = sess(t, 'hmi');
    h.out('mbpoll -m tcp -a 1 -t 3 -r 1 -c 2 -1 10.1.1.10');
    h.out('mbpoll -m tcp -a 1 -t 4 -r 2 10.1.1.10 150');
    const tap = sess(h.t, 'tap');
    expect(tap.out('sudo tshark -i eth0 -w /home/student/captures/live.pcap')).toMatch(/4 packets captured/);
    const all = tap.out('tshark -r /home/student/captures/live.pcap');
    expect(all).toMatch(/Query: Trans:\s+\d+; Unit:\s+1, Func:\s+4: Read Input Registers/);
    const w = tap.out("tshark -r /home/student/captures/live.pcap -Y 'modbus.func_code in {5 6 15 16} && !modbus.request_frame' -T fields -e ip.src -e modbus.func_code -e modbus.reference_num -e modbus.regval_uint16");
    expect(w.trim()).toBe('10.1.2.20\t6\t1\t150');
    expect(tap.out('capinfos /home/student/captures/live.pcap')).toMatch(/Number of packets:\s+4/);
    expect(tap.out("tshark -r /home/student/captures/live.pcap -Y 'bogus.field == 1'")).toMatch(/neither a field/);
  });
  it('generated polling captures and filter engine', () => {
    const { t, p } = plant();
    writeCapture(t, 'tap', '/home/student/captures/poll.pcap', { seconds: 10, pollers: [{ ip: '10.1.2.20', fc: 3, addr: 0, qty: 3, period: 1 }, { ip: '10.1.2.30', fc: 4, addr: 0, qty: 2, period: 5 }], plc: { ip: '10.1.1.10', unit: 1, values: readValues(p) } });
    const cap = decodeCap(t.devices.find((d) => d.id === 'tap')!.sys!.fs['/home/student/captures/poll.pcap'].c)!;
    expect(cap.length).toBe(2 * (10 + 2));
    const f = compileFilter('ip.src == 10.1.2.30 and modbus.func_code == 4 and not modbus.request_frame');
    expect(typeof f).toBe('function');
    expect(cap.filter(f as (x: unknown) => boolean).length).toBe(2);
    expect(pollCapture({ seconds: 2, pollers: [], plc: { ip: 'x', unit: 1, values: () => [] } }).length).toBe(0);
  });
});

describe('OPC UA and DNP3 tools', () => {
  it('reports endpoint security and enforces DNP3 master allow-lists', () => {
    const { t } = plant();
    const srv = t.devices.find((d) => d.id === 'hist')!;
    srv.services!.push({ name: 'opcua-server', proto: 'tcp', port: 4840, running: true }, { name: 'dnp3-outstation', proto: 'tcp', port: 20000, running: true });
    srv.sys!.units.push({ name: 'opcua-server', description: 'OPC UA', exec: '/usr/sbin/opcua-server', enabled: true, active: 'active' }, { name: 'dnp3-outstation', description: 'DNP3', exec: '/usr/sbin/dnp3-outstation', enabled: true, active: 'active' });
    fileAt(srv.sys!, '/etc/opcua/server.conf', 'security_modes = None,Sign\nsecurity_policies = Basic128Rsa15\nallow_anonymous = true\n');
    fileAt(srv.sys!, '/etc/dnp3/outstation.conf', 'outstation_address = 10\nallowed_masters = 10.1.2.20\nsecure_authentication = none\n');
    srv.sys!.icsLive = { opcua: srv.sys!.fs['/etc/opcua/server.conf'].c!, dnp3: srv.sys!.fs['/etc/dnp3/outstation.conf'].c! };
    const h = sess(t, 'hmi');
    h.out('sudo apt install opcua-client');
    const e = h.out('uaclient endpoints opc.tcp://10.1.2.30:4840');
    expect(e).toMatch(/SecurityMode: None/);
    expect(e).toMatch(/Basic128Rsa15\s+\(DEPRECATED\)/);
    expect(e).toMatch(/Anonymous/);
    expect(h.out('dnp3-master poll 10.1.2.30')).toMatch(/Secure Authentication: DISABLED/);
    expect(sess(h.t, 'tap').out('dnp3-master poll 10.1.2.30')).toMatch(/not in allowed_masters/);
  });
});
