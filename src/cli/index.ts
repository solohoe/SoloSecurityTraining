// Entry point for the simulated terminal. Picks the shell for the device type and
// always works on a copy of the topology so React state updates stay immutable.

import { cloneTopo, getDevice } from '../engine/network';
import { hsrpSync } from '../engine/l3proto';
import type { Topology } from '../engine/types';
import { iosPrompt, runIos } from './iosCli';
import type { CliResult, CliSession, EditRequest } from './types';
import { linuxPromptFor, runLinuxOS, saveEdit } from '../os/linux';
import { runWindowsOS, winPrompt, winSaveEdit } from '../os/windows';
import '../os/windows/adcmdlets';

export type { CliResult, CliSession, EditRequest } from './types';

export function newSession(topo: Topology, deviceId: string): CliSession {
  const d = getDevice(topo, deviceId);
  return { deviceId, mode: d.kind === 'router' || d.kind === 'switch' ? 'exec' : 'priv' };
}

export function promptFor(topo: Topology, s: CliSession): string {
  const d = topo.devices.find((x) => x.id === s.deviceId);
  if (!d) return '$';
  if (d.kind === 'router' || d.kind === 'switch') {
    const p = iosPrompt(d.hostname, s.mode);
    return s.mode === 'if' && s.iface?.includes('.') ? p.replace('(config-if)', '(config-subif)') : p;
  }
  return d.os === 'windows' ? winPrompt(s.cwd ?? (d.win ? undefined : 'C:\\Users\\student')) : linuxPromptFor(s, d.hostname, d.sys?.users);
}

export function execute(topo: Topology, session: CliSession, line: string): CliResult {
  const work = cloneTopo(topo);
  const dev = work.devices.find((d) => d.id === session.deviceId);
  const sess = { ...session };
  if (!dev) return { output: 'Device no longer exists.', topo, session, changed: false };
  const ctx = { topo: work, dev, session: sess, changed: false } as any;
  let output: string;
  if (!line.trim()) output = '';
  else if (dev.ics && !dev.sys) output = `${dev.hostname} is a ${dev.ics.vendor} ${dev.ics.model} ${dev.ics.role.toUpperCase()} (firmware ${dev.ics.firmware}) – it has no command shell.\nTalk to it over its industrial protocols from an engineering workstation, HMI or historian (e.g. mbpoll -m tcp -a ${dev.ics.unitId} -t 4 -r 1 -c 4 -1 ${dev.ifaces.find((i) => i.ip)?.ip ?? 'IP'}).`;
  else if (dev.kind === 'router' || dev.kind === 'switch') output = runIos(ctx, line);
  else output = dev.os === 'windows' ? runWindowsOS(ctx, line) : runLinuxOS(ctx, line);
  if (ctx.changed) hsrpSync(work); // persist HSRP roles so preemption behaves like the real protocol
  // ARP learning from pings changes state but isn't a configuration change; still return new topo.
  return { output, topo: work, session: ctx.session, changed: ctx.changed, clear: ctx.clear, event: ctx.event, edit: ctx.edit };
}

/** Save the in-app editor content (nano/vi, visudo, crontab -e) back into the simulated host. */
export function saveEditor(topo: Topology, session: CliSession, edit: EditRequest, content: string): CliResult & { keepOpen: boolean } {
  const work = cloneTopo(topo);
  const dev = work.devices.find((d) => d.id === session.deviceId)!;
  const ctx = { topo: work, dev, session: { ...session }, changed: false } as any;
  const r = dev.os === 'windows' ? winSaveEdit(ctx, edit, content) : saveEdit(ctx, edit, content);
  return { output: r.output, topo: work, session: ctx.session, changed: ctx.changed, keepOpen: r.keepOpen };
}
