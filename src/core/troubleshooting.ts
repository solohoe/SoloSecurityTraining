import { checkRepair, injectFaults } from '../engine/faults';
import type { Rng } from '../engine/rng';
import type { Topology } from '../engine/types';

export function unseenTroubleshooting(topo: Topology, rng: Rng) {
  const result = injectFaults(topo, 1, rng, ['mask', 'gateway', 'route', 'nic-down', 'router-ip', 'shutdown', 'vlan', 'trunk', 'cable', 'duplex']);
  if ('error' in result) return result;
  const name = (id: string) => topo.devices.find((device) => device.id === id)?.hostname ?? id;
  const evidence = checkRepair(result.topo, result.baseline).results.filter((path) => !path.ok)
    .map((path) => ({ from: name(path.a), to: name(path.b), initialFinding: path.reason }));
  return { ...result, evidence };
}
