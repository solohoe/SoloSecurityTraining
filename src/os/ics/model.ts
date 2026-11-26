// Simulated industrial control system devices (PLCs/RTUs) and the Modbus/TCP application layer.
// A PLC is a Device with an `ics` block: register tables, an operating mode, identity (vendor/model/
// firmware) and an optional simple process (a tank with a pump and inlet valve). Requests travel
// through the simulated network like any TCP connection, and protocol-aware ("deep packet inspection")
// firewall policies can allow or block individual Modbus function codes.

export type IcsRole = 'plc' | 'rtu' | 'ied' | 'gateway' | 'sis';
export interface IcsTag { name: string; table: 'coil' | 'discrete' | 'input' | 'holding'; addr: number; desc: string; units?: string }
export interface IcsState {
  role: IcsRole;
  vendor: string;
  model: string;
  firmware: string;
  serial: string;
  unitId: number;
  mode: 'RUN' | 'PROGRAM' | 'REMOTE';
  coils: number[];
  discrete: number[];
  input: number[];
  holding: number[];
  tags: IcsTag[];
  /** Holding registers that must stay within limits (else the process trips) – used to judge write impact. */
  limits?: Record<number, { min: number; max: number; name: string }>;
  protocols: ('modbus' | 'dnp3' | 'opcua' | 's7' | 'enip')[];
  criticality?: 'high' | 'medium' | 'low';
  location?: string;
  /** physical cabinet (walk-down tool): door lock and USB/maintenance port seals */
  cabinet?: { name: string; locked: boolean; usbSealed: boolean };
  /** recent Modbus transactions served (bounded) – the PLC's own diagnostic buffer */
  log?: { src: string; fc: number; addr: number; qty: number; ok: boolean; note?: string }[];
}

export const FC_NAMES: Record<number, string> = {
  1: 'Read Coils',
  2: 'Read Discrete Inputs',
  3: 'Read Holding Registers',
  4: 'Read Input Registers',
  5: 'Write Single Coil',
  6: 'Write Single Register',
  8: 'Diagnostics',
  15: 'Write Multiple Coils',
  16: 'Write Multiple Registers',
  17: 'Report Server ID',
  43: 'Read Device Identification',
  90: 'Unity (Schneider) programming – vendor specific',
};
export const READ_FCS = [1, 2, 3, 4, 43];
export const WRITE_FCS = [5, 6, 15, 16];
export const isWrite = (fc: number) => WRITE_FCS.includes(fc) || fc === 8 || fc === 90;
export const EXC: Record<number, string> = { 1: 'Illegal function', 2: 'Illegal data address', 3: 'Illegal data value', 4: 'Server device failure', 6: 'Server device busy' };

export interface ModbusReq { fc: number; unit: number; addr: number; qty: number; values?: number[] }
export interface ModbusResp { ok: boolean; values?: number[]; exception?: number; ident?: Record<string, string>; note?: string }

const tableFor = (s: IcsState, fc: number): { arr: number[]; name: string } | null => {
  if (fc === 1 || fc === 5 || fc === 15) return { arr: s.coils, name: 'coil' };
  if (fc === 2) return { arr: s.discrete, name: 'discrete input' };
  if (fc === 4) return { arr: s.input, name: 'input register' };
  if (fc === 3 || fc === 6 || fc === 16) return { arr: s.holding, name: 'holding register' };
  return null;
};

/** Apply a Modbus request to a PLC (after it has crossed the network). Mutates state for writes. */
export function modbusApply(s: IcsState, src: string, r: ModbusReq): ModbusResp {
  const done = (resp: ModbusResp) => {
    s.log = [...(s.log ?? []), { src, fc: r.fc, addr: r.addr, qty: r.qty, ok: resp.ok, note: resp.note }].slice(-200);
    return resp;
  };
  if (r.unit !== s.unitId && r.unit !== 0 && r.unit !== 255) return done({ ok: false, exception: 11, note: 'gateway target failed to respond' });
  if (r.fc === 43) return done({ ok: true, ident: { VendorName: s.vendor, ProductCode: s.model, MajorMinorRevision: s.firmware, SerialNumber: s.serial } });
  if (r.fc === 17) return done({ ok: true, ident: { ServerId: `${s.vendor} ${s.model}`, RunIndicator: s.mode === 'RUN' ? 'ON' : 'OFF' } });
  if (r.fc === 8 || r.fc === 90) return done({ ok: false, exception: 1, note: 'function not supported by this simulator' });
  const t = tableFor(s, r.fc);
  if (!t) return done({ ok: false, exception: 1 });
  if (r.addr < 0 || r.addr + r.qty > t.arr.length || r.qty < 1 || r.qty > 125) return done({ ok: false, exception: 2 });
  if (!isWrite(r.fc)) return done({ ok: true, values: t.arr.slice(r.addr, r.addr + r.qty) });
  // writes
  // safety controllers: the physical keyswitch decides – RUN makes the safety configuration read-only
  if (s.role === 'sis' && s.mode === 'RUN') return done({ ok: false, exception: 4, note: 'keyswitch RUN – safety configuration is read-only' });
  if (s.mode === 'RUN' && s.role === 'plc' && s.tags.some((x) => x.name === 'WRITE_LOCK') && s.coils[s.tags.find((x) => x.name === 'WRITE_LOCK')!.addr]) return done({ ok: false, exception: 4, note: 'write lock (keyswitch RUN, remote writes disabled)' });
  const vals = r.values ?? [];
  if (r.fc === 5 || r.fc === 15) for (let i = 0; i < vals.length; i++) t.arr[r.addr + i] = vals[i] ? 1 : 0;
  else {
    for (let i = 0; i < vals.length; i++) {
      const v = vals[i];
      if (v < 0 || v > 65535) return done({ ok: false, exception: 3 });
      t.arr[r.addr + i] = v;
    }
  }
  const trip = Object.entries(s.limits ?? {}).find(([a, l]) => s.holding[Number(a)] < l.min || s.holding[Number(a)] > l.max);
  return done({ ok: true, values: vals, note: trip ? `UNSAFE: ${trip[1].name} outside ${trip[1].min}–${trip[1].max}` : undefined });
}

/** Default tank-process PLC. */
export function tankPlc(o: Partial<IcsState> & { vendor: string; model: string; firmware: string; serial: string }): IcsState {
  return {
    role: 'plc',
    unitId: 1,
    mode: 'RUN',
    coils: [1, 0, 0, 0, 0, 0, 0, 0], // 0 pump, 1 inlet valve, 2 alarm ack, 3 WRITE_LOCK
    discrete: [1, 0, 0, 0, 0, 0, 0, 0], // 0 pump running, 1 high-level switch
    input: [512, 213, 0, 0, 0, 0, 0, 0], // 0 level (mm*?), 1 temperature x10
    holding: [800, 200, 50, 0, 0, 0, 0, 0], // 0 high setpoint, 1 low setpoint, 2 pump speed %
    tags: [
      { name: 'PUMP_CMD', table: 'coil', addr: 0, desc: 'Transfer pump run command' },
      { name: 'INLET_VALVE', table: 'coil', addr: 1, desc: 'Inlet valve open command' },
      { name: 'ALARM_ACK', table: 'coil', addr: 2, desc: 'Alarm acknowledge' },
      { name: 'PUMP_RUNNING', table: 'discrete', addr: 0, desc: 'Pump running feedback' },
      { name: 'HIGH_LEVEL_SW', table: 'discrete', addr: 1, desc: 'High-level switch' },
      { name: 'TANK_LEVEL', table: 'input', addr: 0, desc: 'Tank level', units: 'mm' },
      { name: 'TEMP_x10', table: 'input', addr: 1, desc: 'Process temperature x10', units: '°C/10' },
      { name: 'SP_HIGH', table: 'holding', addr: 0, desc: 'High-level setpoint', units: 'mm' },
      { name: 'SP_LOW', table: 'holding', addr: 1, desc: 'Low-level setpoint', units: 'mm' },
      { name: 'PUMP_SPEED', table: 'holding', addr: 2, desc: 'Pump speed', units: '%' },
    ],
    limits: { 0: { min: 300, max: 950, name: 'SP_HIGH' }, 1: { min: 50, max: 400, name: 'SP_LOW' }, 2: { min: 0, max: 100, name: 'PUMP_SPEED' } },
    protocols: ['modbus'],
    criticality: 'high',
    ...o,
  };
}

// ---------------- protocol-aware industrial firewall ("icsfw") ----------------
// /etc/icsfw/modbus.rules on a Linux firewall/gateway; loaded by `icsfw reload` (or service start).
//   allow|deny  SRC  DST  UNIT  FUNCS      e.g.  allow 10.0.2.10 10.0.1.10 1 1-6,15,16
// SRC/DST: IP, CIDR or any.  UNIT: number or *.  FUNCS: list/ranges, "read" (1-4,43), "write" (5,6,15,16), or any.
export interface IcsfwRule { action: 'allow' | 'deny'; src: string; dst: string; unit: string; funcs: number[] | 'any'; line: number; hits: number }
export function parseIcsfw(text: string): { rules: IcsfwRule[]; errors: string[] } {
  const rules: IcsfwRule[] = [];
  const errors: string[] = [];
  text.split('\n').forEach((raw, i) => {
    const l = raw.replace(/#.*$/, '').trim();
    if (!l) return;
    const p = l.split(/\s+/);
    if (p.length !== 5 || !['allow', 'deny'].includes(p[0])) {
      errors.push(`line ${i + 1}: expected "allow|deny SRC DST UNIT FUNCS" – got "${l}"`);
      return;
    }
    const ip = /^(any|\d+\.\d+\.\d+\.\d+(\/\d+)?)$/;
    if (!ip.test(p[1]) || !ip.test(p[2])) {
      errors.push(`line ${i + 1}: bad address "${!ip.test(p[1]) ? p[1] : p[2]}"`);
      return;
    }
    if (!/^(\*|\d+)$/.test(p[3])) {
      errors.push(`line ${i + 1}: bad unit "${p[3]}" (number or *)`);
      return;
    }
    let funcs: number[] | 'any' = [];
    if (p[4] === 'any') funcs = 'any';
    else {
      for (const part of p[4].split(',')) {
        if (part === 'read') (funcs as number[]).push(...READ_FCS);
        else if (part === 'write') (funcs as number[]).push(...WRITE_FCS);
        else {
          const m = part.match(/^(\d+)(?:-(\d+))?$/);
          if (!m) {
            errors.push(`line ${i + 1}: bad function list "${p[4]}"`);
            return;
          }
          for (let f = Number(m[1]); f <= Number(m[2] ?? m[1]); f++) (funcs as number[]).push(f);
        }
      }
    }
    rules.push({ action: p[0] as 'allow' | 'deny', src: p[1], dst: p[2], unit: p[3], funcs, line: i + 1, hits: 0 });
  });
  return { rules, errors };
}
const ipNum = (ip: string) => ip.split('.').reduce((n, o) => n * 256 + Number(o), 0);
export function addrIn(spec: string, ip: string) {
  if (spec === 'any') return true;
  if (!spec.includes('/')) return spec === ip;
  const [n, p] = spec.split('/');
  const m = Number(p) === 0 ? 0 : (~0 << (32 - Number(p))) >>> 0;
  return ((ipNum(n) & m) >>> 0) === ((ipNum(ip) & m) >>> 0);
}
export function icsfwDecide(rules: IcsfwRule[], src: string, dst: string, unit: number, fc: number): { allow: boolean; rule?: IcsfwRule } {
  for (const r of rules) {
    if (!addrIn(r.src, src) || !addrIn(r.dst, dst)) continue;
    if (r.unit !== '*' && Number(r.unit) !== unit) continue;
    if (r.funcs !== 'any' && !r.funcs.includes(fc)) continue;
    r.hits++;
    return { allow: r.action === 'allow', rule: r };
  }
  return { allow: false }; // implicit deny for Modbus once the DPI engine is active
}
