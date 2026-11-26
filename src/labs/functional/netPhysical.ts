import { createRng } from '../../engine/rng';
import type { Topology } from '../../engine/types';
import { CATALOG } from '../catalog';
import type { FunctionalLab, Task } from '../types';
import { byId, hard } from './common';
import { dirAt, failR, fileAt, linuxHost, pass, q, sh } from './linuxCommon';

interface Rack {
  room: string;
  units: number;
  pduA: number;
  pduB: number;
  upsWh: number;
  humidity: number;
  cooling: string;
  suppression: string;
}

function readRackPlan(content: string) {
  const fields = content.trim().split(/\s+/);
  if (fields.length !== 6) return undefined;
  const [room, media, label, intake, feeds, suppression] = fields;
  return { room, media, label, intake, feeds, suppression };
}

export const NET026: FunctionalLab = {
  meta: CATALOG.find((lab) => lab.id === 'NET-026')!,
  canonicalSeed: 26,
  related: ['NET-001', 'ADV-012', 'NET-013'],
  concept: 'An IDF extends the MDF to a service area. Size racks and redundant power for a feed failure, check UPS runtime at actual load, and select media for distance and the cable pathway.',
  takeaways: ['Budget rack units and watts against measured requirements.', 'Check hot/cold aisle orientation and site environmental policy.', 'Label both ends of a channel and choose media for the entire path.'],
  generate(seed, mode) {
    const rng = createRng(seed);
    const topology: Topology = { devices: [], links: [] };
    const planner = linuxHost(topology, 'FACILITIES', rng, 'planner');
    const units = rng.int(5, 9);
    const watts = rng.int(440, 790);
    const minutes = hard(mode) ? 30 : 20;
    const distance = rng.int(hard(mode) ? 101 : 85, 115);
    const label = `MDF-P${rng.int(10, 30)}-IDF-P${rng.int(10, 30)}`;
    const reserve = Math.ceil(watts * minutes / 60);
    const racks: Rack[] = rng.shuffle([
      { room: 'NORTH', units: units + 2, pduA: watts + 100, pduB: watts + 70, upsWh: reserve + 80, humidity: 45, cooling: 'cold-aisle', suppression: 'clean-agent' },
      { room: 'SOUTH', units: units + 4, pduA: watts + 80, pduB: watts + 80, upsWh: reserve + 55, humidity: 50, cooling: 'cold-aisle', suppression: 'clean-agent' },
      { room: 'WEST', units: units - 1, pduA: watts + 50, pduB: watts - 100, upsWh: reserve - 10, humidity: 65, cooling: 'hot-aisle', suppression: 'wet-pipe' },
    ]);
    const path = '/home/student/install/plan.txt';
    dirAt(planner.sys!, '/home/student/install', 0o755, 'student');
    const rooms = racks.map((r) => `${r.room} ${r.units} ${r.pduA} ${r.pduB} ${r.upsWh} ${r.humidity} ${r.cooling} ${r.suppression}`).join('\n');
    fileAt(planner.sys!, '/home/student/install/survey.txt', `New IDF serving the floor from the existing MDF. Required: ${units}U, ${watts}W, ${minutes} min runtime.
Room free-U PDU-A-W PDU-B-W usable-UPS-Wh humidity-percent aisle suppression
${rooms}
Each feed must carry the entire load. Runtime in minutes = 60 × usable Wh / load W.
Site policy: 40–60% RH, intake from the cold aisle, clean-agent suppression in the selected room.
The MDF-to-IDF path is ${distance} m including patch cords and passes through a plenum.
Approved stock: cat6-plenum (100 m), fibre-plenum (400 m), fibre-pvc (400 m, non-plenum only).
Label both ends ${label}.
Write plan.txt on one line: ROOM MEDIA LABEL INTAKE FEEDS SUPPRESSION.
Use cold-aisle for intake and A+B or B+A for redundant feeds.
`, 0o644);
    const plan = (topo: typeof topology) => readRackPlan(byId(topo, 'planner')?.sys?.fs[path]?.c ?? '');
    const tasks: Task[] = [
      { id: 'power', text: 'Select a room with sufficient rack space, redundant power and runtime.', explain: 'Either feed must support the whole rack. Compare battery energy at actual load.', check: ({ topo }) => {
        const p = plan(topo);
        const rack = racks.find((item) => item.room === p?.room);
        return rack && rack.units >= units && Math.min(rack.pduA, rack.pduB) >= watts && rack.upsWh * 60 >= watts * minutes
          && ['A+B', 'B+A'].includes(p!.feeds) ? pass('Rack, redundant feeds and runtime meet the brief.') : failR('Check rack units, both feeds and runtime.');
      } },
      { id: 'environment', text: 'Select compliant HVAC, humidity and suppression.', explain: 'Align device intakes with the cold aisle and follow the site suppression policy.', check: ({ topo }) => {
        const p = plan(topo);
        const rack = racks.find((item) => item.room === p?.room);
        return rack && rack.humidity >= 40 && rack.humidity <= 60 && rack.cooling === 'cold-aisle'
          && p?.intake === rack.cooling && rack.suppression === 'clean-agent' && p.suppression === rack.suppression
          ? pass('Room and installation meet environmental requirements.') : failR('Check humidity, intake orientation and suppression.');
      } },
      { id: 'path', text: 'Choose rated MDF-to-IDF media and the required patch-panel label.', explain: 'Check full channel length as well as the pathway rating.', check: ({ topo }) => {
        const p = plan(topo);
        const maxMetres = p?.media === 'fibre-plenum' ? 400 : p?.media === 'cat6-plenum' ? 100 : 0;
        return distance <= maxMetres && p?.label === label ? pass('The media and patch-panel label match the site survey.') : failR('Check the channel length, plenum rating and both patch-panel identifiers.');
      } },
    ];
    const line = `NORTH ${distance > 100 ? 'fibre-plenum' : 'cat6-plenum'} ${label} cold-aisle A+B clean-agent`;
    const solution = `On FACILITIES, write ${line} to ~/install/plan.txt.`;
    return {
      seed, topology, tasks, answers: [], examMinutes: 18,
      brief: 'Plan a new floor IDF. The site survey on FACILITIES contains the room, power and cable constraints. Save your proposed installation as ~/install/plan.txt.',
      guided: [
        { title: 'Read the survey', device: 'FACILITIES', cmd: 'cat ~/install/survey.txt', body: 'Compare each candidate room against the stated constraints.' },
        { title: 'Save the plan', device: 'FACILITIES', cmd: 'nano ~/install/plan.txt', body: 'Use the six fields in the survey. Validate after saving.' },
      ],
      hints: ['The MDF feeds the new floor IDF.', 'Calculate with the load after one feed fails.', 'Check the cooling and fire requirements as well as power.', 'Use a plenum-rated medium whose maximum distance covers the entire channel.', solution],
      solution,
      solve: (topo) => ({ topo: sh(topo, 'planner', [`printf '%s' ${q(line)} > ~/install/plan.txt`]), answers: {}, events: [] }),
    };
  },
};
