import { createDevice, getIface } from '../engine/network';
import { createRng } from '../engine/rng';
import type { Topology } from '../engine/types';
import { linuxHost } from '../labs/functional/linuxCommon';

export const COMMAND_DRILLS = ['IP address', 'Static route', 'File permissions'] as const;
export type CommandDrill = typeof COMMAND_DRILLS[number];

export function commandPractice(drill: CommandDrill, seed: number) {
  const rng = createRng(seed);
  const topo: Topology = { devices: [], links: [] };
  const minutes = 2;
  if (drill === 'Static route') {
    const router = createDevice('router', 'EDGE', 0, 0, rng, 'device');
    const destination = `172.18.${rng.int(1, 250)}.0`;
    const nextHop = `192.0.2.${rng.int(2, 60)}`;
    Object.assign(router.ifaces[0], { ip: '192.0.2.1', prefix: 24, adminUp: true });
    topo.devices.push(router);
    return {
      topo, minutes,
      prompt: `Add a static route to ${destination}/24 via ${nextHop} on EDGE.`,
      check: (current: Topology) => !!current.devices.find((d) => d.id === 'device')?.routes.some((route) =>
        route.network === destination && route.prefix === 24 && route.nextHop === nextHop),
    };
  }

  const host = linuxHost(topo, 'WORKSTATION', rng, 'device', { kind: 'pc' });
  if (drill === 'File permissions') {
    const path = `/home/student/report-${rng.int(100, 999)}.txt`;
    host.sys!.fs[path] = { t: 'f', c: 'Training report\n', uid: 1000, gid: 1000, mode: 0o644, m: host.sys!.clock };
    return {
      topo, minutes,
      prompt: `Give the owner read/write access and remove all group and other permissions on ${path}.`,
      check: (current: Topology) => {
        const file = current.devices.find((d) => d.id === 'device')?.sys?.fs[path];
        return file?.t === 'f' && file.mode === 0o600 && file.uid === 1000 && file.gid === 1000 && file.c === 'Training report\n';
      },
    };
  }

  const network = `10.20.${rng.int(1, 250)}`;
  const base = rng.int(0, 7) * 32;
  const subnet = `${network}.${base}`;
  const address = `${network}.${base + 3}`;
  return {
    topo, minutes,
    prompt: `Assign eth0 the third usable address in ${subnet}/27. Bring the interface up.`,
    check: (current: Topology) => {
      const device = current.devices.find((d) => d.id === 'device');
      const iface = device && getIface(device, 'eth0');
      return !!iface?.adminUp && iface.ip === address && iface.prefix === 27;
    },
  };
}
