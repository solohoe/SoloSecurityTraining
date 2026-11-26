// Modbus/TCP over the simulated network: the request is routed like any TCP packet (ACLs, iptables,
// ufw) and additionally inspected by industrial DPI firewalls (icsfw) on the path. Passive taps
// (sys.spanTap) record every transaction for later analysis with tshark.
import type { Device, Topology } from '../../engine/types';
import { deliver, getDevice, serviceOn } from '../../engine/network';
import { modbusApply, type ModbusReq, type ModbusResp } from './model';
import type { CapPkt } from './pcap';

let tidSeq = 1;
export interface MbResult { ok: boolean; err?: 'timeout' | 'refused' | 'exception' | 'no-route'; reason?: string; resp?: ModbusResp; server?: Device }

export function modbusRequest(topo: Topology, srcId: string, dstIp: string, req: ModbusReq, opts: { port?: number } = {}): MbResult {
  const port = opts.port ?? 502;
  const sport = 40000 + (tidSeq % 20000);
  const tid = tidSeq++;
  const app = { proto: 'modbus' as const, fc: req.fc, unit: req.unit };
  const fwd = deliver(topo, srcId, dstIp, { learnArp: false, pkt: { proto: 'tcp', sport, dport: port, app } });
  if (!fwd.ok) return { ok: false, err: 'timeout', reason: fwd.reason };
  const server = getDevice(topo, fwd.lastDeviceId!);
  if (!serviceOn(server, 'tcp', port) || !server.ics) return { ok: false, err: 'refused', reason: `${server.hostname} does not accept Modbus/TCP on port ${port}`, server };
  const back = deliver(topo, server.id, fwd.finalSrcIp!, { learnArp: false, srcIp: fwd.finalDst, pkt: { proto: 'tcp', sport: port, dport: sport, reply: true, app } });
  if (!back.ok) return { ok: false, err: 'timeout', reason: `request reached ${server.hostname} but the response was lost: ${back.reason}`, server };
  const resp = modbusApply(server.ics, fwd.finalSrcIp!, req);
  // passive taps see the transaction
  const src = fwd.finalSrcIp!;
  for (const d of topo.devices) {
    const s = d.sys;
    if (!s?.spanTap) continue;
    const t0 = (s.clock - (s.spanStart ?? s.clock)) / 1000;
    const q: CapPkt = { t: +t0.toFixed(6), src, dst: dstIp, sport, dport: port, proto: 'modbus', len: 66 + (req.values?.length ?? 0) * 2 + 12, tid, unit: req.unit, fc: req.fc, addr: req.addr, qty: req.qty, values: req.values };
    const r: CapPkt = { t: +(t0 + 0.004).toFixed(6), src: dstIp, dst: src, sport: port, dport: sport, proto: 'modbus', len: 75, tid, unit: req.unit, fc: req.fc, resp: true, values: resp.ok ? resp.values : undefined, exception: resp.ok ? undefined : resp.exception, ident: resp.ident };
    s.spanLog = [...(s.spanLog ?? []), q, r].slice(-2000);
    s.clock += 500;
  }
  return resp.ok ? { ok: true, resp, server } : { ok: false, err: 'exception', resp, server };
}
