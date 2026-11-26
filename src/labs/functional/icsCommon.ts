// Helpers for Phase 5 ICS/OT labs: PLCs, HMIs, historians, engineering workstations, passive sensors
// and the industrial firewall. All plants are simulated; no real control equipment is involved.
import type { Rng } from '../../engine/rng';
import type { Device, Topology } from '../../engine/types';
import { tankPlc, type IcsState } from '../../os/ics/model';
import { encodeCap, pollCapture, type CapPkt } from '../../os/ics/pcap';
import { connectService } from '../../engine/network';
import { addService, fwHost, sw } from './secCommon';
import { dirAt, fileAt, linuxHost, sysIn } from './linuxCommon';
import { byId, mk } from './common';

export { sw, fwHost, addService };
export const VENDORS: { vendor: string; model: string; firmware: string }[] = [
  { vendor: 'Schneider Electric', model: 'Modicon M340 BMX P34 2020', firmware: 'v3.10' },
  { vendor: 'Rockwell Automation', model: 'CompactLogix 5370 L33ER', firmware: 'v32.011' },
  { vendor: 'Siemens', model: 'SIMATIC S7-1200 CPU 1214C', firmware: 'V4.5.2' },
  { vendor: 'WAGO', model: 'PFC200 750-8212', firmware: '03.10.08' },
  { vendor: 'Phoenix Contact', model: 'AXC F 2152', firmware: '2023.0.4' },
];

/** A PLC (no shell) speaking Modbus/TCP (and optionally other protocols). */
export function plc(t: Topology, name: string, rng: Rng, id: string, ip: string, gw: string | undefined, x: number, y: number, o: Partial<IcsState> = {}): Device {
  const v = rng.pick(VENDORS);
  const d = mk(t, 'server', name, x, y, rng, id);
  d.ifaces[0].ip = ip;
  d.ifaces[0].prefix = 24;
  if (gw) d.gateway = gw;
  d.ics = tankPlc({ ...v, serial: `SN${rng.int(100000, 999999)}`, ...o });
  d.services = [{ name: 'modbus', proto: 'tcp', port: 502, running: true }];
  if (d.ics.protocols.includes('dnp3')) d.services.push({ name: 'dnp3', proto: 'tcp', port: 20000, running: true });
  if (d.ics.protocols.includes('s7')) d.services.push({ name: 's7', proto: 'tcp', port: 102, running: true });
  if (d.ics.protocols.includes('enip')) d.services.push({ name: 'enip', proto: 'tcp', port: 44818, running: true });
  return d;
}
/** Linux-based HMI / historian / EWS / sensor hosts with the industrial tools installed. */
export function icsHost(t: Topology, name: string, rng: Rng, id: string, ip: string, gw: string | undefined, x: number, y: number, role: 'hmi' | 'historian' | 'ews' | 'sensor' | 'it' | 'jump', plcIp?: string): Device {
  const d = linuxHost(t, name, rng, id, { ip, gw, x, y, kind: role === 'it' ? 'pc' : 'server', users: [{ name: 'student', groups: ['sudo', 'adm'] }] });
  const s = d.sys!;
  s.installed.push('mbpoll', 'tshark');
  if (role === 'ews' || role === 'jump') s.installed.push('nmap', 'opcua-client');
  if (role === 'hmi' || role === 'historian') {
    const dir = role === 'hmi' ? '/opt/hmi' : '/opt/historian';
    dirAt(s, dir, 0o755);
    fileAt(s, `${dir}/${role}.conf`, `# ${role === 'hmi' ? 'HMI runtime' : 'Historian collector'} (simulated)\nplc = ${plcIp ?? ''}\nunit = 1\ntags = ${role === 'hmi' ? 'TANK_LEVEL:input:0,SP_HIGH:holding:0,SP_LOW:holding:1,PUMP_CMD:coil:0' : 'TANK_LEVEL:input:0,TEMP_x10:input:1'}\n`);
    fileAt(s, `${dir}/run`, '#!/bin/sh\n', 0o755);
    addService(d, role, role === 'hmi' ? 8080 : 8086, 'tcp', `${dir}/run`);
  }
  if (role === 'sensor') {
    s.spanTap = true;
    s.spanStart = s.clock;
    dirAt(s, '/home/student/captures', 0o755, 'student', 'student');
  }
  return d;
}
/** A Linux industrial firewall/gateway: iptables + the icsfw Modbus DPI engine (inactive until loaded). */
export function otFirewall(t: Topology, name: string, rng: Rng, id: string, addrs: { ip: string; prefix?: number }[], o: { x?: number; y?: number } = {}): Device {
  const d = fwHost(t, name, rng, id, addrs, o);
  dirAt(d.sys!, '/etc/icsfw', 0o755);
  fileAt(d.sys!, '/etc/icsfw/modbus.rules', '# icsfw Modbus DPI policy (simulated)\n# allow|deny  SRC  DST  UNIT  FUNCS   (FUNCS: list/ranges, read, write, any)\n');
  d.sys!.installed.push('tshark');
  return d;
}
export const ews = (t: Topology, rng: Rng, id: string, ip: string, gw: string | undefined, x: number, y: number) => icsHost(t, 'EWS01', rng, id, ip, gw, x, y, 'ews');

/** Write a realistic polling capture (plus extra packets) into a capture file. */
export function writeCapture(t: Topology, hostId: string, path: string, o: Parameters<typeof pollCapture>[0]) {
  const s = sysIn(t, hostId);
  fileAt(s, path, encodeCap(pollCapture(o)), 0o644, 'student', 'student');
}
export function readValues(p: Device) {
  return (fc: number, addr: number, qty: number) => {
    const s = p.ics!;
    const arr = fc === 1 ? s.coils : fc === 2 ? s.discrete : fc === 4 ? s.input : s.holding;
    return arr.slice(addr, addr + qty);
  };
}
export type { CapPkt };
export const tcpOk = (t: Topology, from: string, ip: string, port: number) => connectService(JSON.parse(JSON.stringify(t)), from, ip, 'tcp', port).ok;
export const plcOf = (t: Topology, id: string) => byId(t, id)!.ics!;
