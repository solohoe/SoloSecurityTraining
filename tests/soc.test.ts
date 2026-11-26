import { describe, expect, it } from 'vitest';
import { runQuery, formatResult, type SiemEvent } from '../src/os/soc/siem';
import { defang, refang } from '../src/os/linux/soccmds';

const T = Date.parse('2026-11-18T10:00:00Z');
const ev: SiemEvent[] = [
  ...Array.from({ length: 30 }, (_, i) => ({ _time: T + i * 1000, index: 'fw', action: 'deny', src: '203.0.113.9', dest: '10.0.0.5', dest_port: 1000 + i })),
  ...Array.from({ length: 5 }, (_, i) => ({ _time: T + i * 60000, index: 'fw', action: 'allow', src: '10.0.0.7', dest: '198.51.100.4', dest_port: 443, bytes: 100 * (i + 1) })),
  { _time: T, index: 'dns', src: '10.0.0.7', query: 'aGVsbG8gd29ybGQ.x.evil.test' },
];
const q = (s: string) => runQuery(ev, s);
describe('SIEM query language', () => {
  it('filters, stats, sort, where, eval, delta, top, IN, NOT, OR, time', () => {
    let r = q('index=fw action=deny | stats count dc(dest_port) as ports by src');
    expect(typeof r).not.toBe('string');
    if (typeof r === 'string') return;
    expect(r.rows).toEqual([{ src: '203.0.113.9', count: 30, ports: 30 }]);
    r = q('index=fw | stats sum(bytes) as b count by src | where count > 10') as never;
    expect((r as any).rows.length).toBe(1);
    r = q('index=fw dest_port>=1025 dest_port<1030') as never;
    expect((r as any).rows.length).toBe(5);
    r = q('index=fw src IN (10.0.0.7, 1.2.3.4) | sort _time | delta _time as gap | table _time gap') as never;
    expect((r as any).rows.map((x: any) => x.gap)).toEqual(['', 60, 60, 60, 60]);
    r = q('index=dns | eval qlen=len(query) | table query qlen') as never;
    expect((r as any).rows[0].qlen).toBe(27);
    r = q('index=fw NOT action=deny') as never;
    expect((r as any).rows.length).toBe(5);
    r = q('index=fw (dest_port=1000 OR dest_port=443)') as never;
    expect((r as any).rows.length).toBe(6);
    r = q('index=* src=10.* | top limit=1 index') as never;
    expect((r as any).rows[0]).toMatchObject({ index: 'fw', count: 5 });
    r = q('index=fw earliest=-1m') as never;
    expect((r as any).rows.length).toBe(2);
    expect(formatResult(q('index=fw action=allow | table src dest bytes') as never, { csv: true }).split('\n')[0]).toBe('src,dest,bytes');
    expect(q('index=fw | bogus')).toMatch(/Unknown search command/);
  });
  it('defang/refang', () => {
    expect(defang('http://evil.example.com/a 10.1.2.3 bob@evil.test')).toBe('hxxp://evil.example[.]com/a 10.1.2[.]3 bob[@]evil[.]test');
    expect(refang('hxxp://evil.example[.]com/a 10.1.2[.]3')).toBe('http://evil.example.com/a 10.1.2.3');
  });
});

import { parseDateStr } from '../src/os/linux/soccmds';
import { SOC012, SOC016 } from '../src/labs/functional/soc2';
import { execute, newSession } from '../src/cli';
import type { Topology } from '../src/engine/types';

function run(t: Topology, dev: string, cmd: string) {
  const r = execute(t, newSession(t, dev), cmd);
  return { t: r.topo, out: r.output };
}
describe('SOC tooling', () => {
  it('date parses the timestamp formats used in SOC-016', () => {
    expect(parseDateStr('2026-11-18 09:14:07 -0800')).toBe(Date.parse('2026-11-18T17:14:07Z'));
    expect(parseDateStr('18/Nov/2026:18:25:00 +0100')).toBe(Date.parse('2026-11-18T17:25:00Z'));
    expect(parseDateStr('11/18/2026 9:40:22 AM -0800')).toBe(Date.parse('2026-11-18T17:40:22Z'));
    expect(parseDateStr('@1795540822')).toBe(1795540822000);
    expect(parseDateStr('2026-11-18T22:50:03+05:30')).toBe(Date.parse('2026-11-18T17:20:03Z'));
  });
  it('siem/edr from the analyst shell; isolation is enforced by the network', () => {
    const sc = SOC012.generate(712012, 'practice');
    let t = sc.topology;
    let r = run(t, 'ws', "siem search 'index=edr alert=* | stats count by host'");
    expect(r.out).toMatch(/WKS-0\d\s+\d/);
    r = run(t, 'ws', 'edr hosts');
    expect(r.out).toMatch(/online/);
    const host = t.devices.find((d) => d.id === 'e0')!.hostname;
    r = run(t, 'ws', `edr isolate ${host}`);
    t = r.t;
    expect(t.devices.find((d) => d.id === 'e0')!.edr!.isolated).toBe(true);
    r = run(t, 'ws', `ping -c 1 ${t.devices.find((d) => d.id === 'e0')!.ifaces[0].ip}`);
    expect(r.out).toMatch(/1 received|bytes from/);
    r = run(t, 'ws', 'siem alerts');
    expect(r.out).toMatch(/AL-600[12]/);
    r = run(t, 'ws', "siem search 'index=edr | bogus'");
    expect(r.out).toMatch(/Unknown search command/);
    const s16 = SOC016.generate(1, 'guided');
    r = run(s16.topology, 'ws', "date -u -d '2026-11-18 09:14:07 -0800' +%Y-%m-%dT%H:%M:%SZ");
    expect(r.out).toContain('2026-11-18T17:14:07Z');
  });
});
