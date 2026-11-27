import { describe, expect, it } from 'vitest';
import { CATALOG, FUNCTIONAL, FUNCTIONAL_IDS } from '../src/labs';
import { validate } from '../src/core/validation';
import { cloneTopo } from '../src/engine/network';
import type { LearningMode } from '../src/labs/types';

const MODES: LearningMode[] = ['guided', 'practice', 'challenge', 'exam'];

describe('curriculum catalog', () => {
  it('has 152 unique labs with required metadata', () => {
    expect(CATALOG).toHaveLength(152);
    expect(new Set(CATALOG.map((l) => l.id)).size).toBe(152);
    for (const l of CATALOG) {
      expect(l.objectives.length).toBeGreaterThan(0);
      expect(l.certs.length).toBeGreaterThan(0);
      expect(l.durationMin).toBeGreaterThan(0);
      for (const p of l.prereqs) expect(CATALOG.some((x) => x.id === p)).toBe(true);
    }
    const counts = Object.fromEntries(['NET', 'ADV', 'LNX', 'WIN', 'SEC', 'SOC', 'ETH', 'ICS', 'CAP'].map((m) => [m, CATALOG.filter((l) => l.module === m).length]));
    expect(counts).toEqual({ NET: 26, ADV: 18, LNX: 15, WIN: 15, SEC: 21, SOC: 20, ETH: 15, ICS: 20, CAP: 2 });
  });
  it('marks only implemented labs as functional', () => {
    expect(CATALOG.filter((l) => l.status === 'functional').map((l) => l.id)).toEqual(FUNCTIONAL_IDS);
    expect(Object.keys(FUNCTIONAL).sort()).toEqual([...FUNCTIONAL_IDS].sort());
  });
});

for (const id of FUNCTIONAL_IDS) {
  const lab = FUNCTIONAL[id];
  describe(`${id} ${lab.meta.title}`, () => {
    it('starting state fails validation even with correct answers typed in (hands-on work is required)', () => {
      for (let seed = 1; seed <= 60; seed++) {
        for (const mode of MODES) {
          const sc = lab.generate(seed, mode);
          const sol = sc.solve(cloneTopo(sc.topology));
          const rep = validate(sc, { topo: sc.topology, answers: sol.answers, events: [] });
          if (rep.allPass) throw new Error(`seed ${seed} ${mode} passes without any configuration work`);
        }
      }
    }, 480_000);
    it('is deterministic for a seed (reproducible attempts)', () => {
      const a = lab.generate(12345, 'practice');
      const b = lab.generate(12345, 'practice');
      expect(JSON.stringify(a.topology)).toBe(JSON.stringify(b.topology));
      expect(a.brief).toBe(b.brief);
    });
    it('every randomized scenario is solvable (200 seeds × all modes)', () => {
      for (let seed = 1; seed <= 200; seed++) {
        for (const mode of MODES) {
          const sc = lab.generate(seed, mode);
          const sol = sc.solve(cloneTopo(sc.topology));
          const rep = validate(sc, { topo: sol.topo, answers: sol.answers, events: sol.events });
          if (!rep.allPass) throw new Error(`seed ${seed} ${mode}: ${rep.results.filter((r) => !r.pass).map((r) => r.id + ': ' + r.detail).join(' | ')}`);
        }
      }
    }, 480_000);
    it('rejects wrong answers / incomplete solutions', () => {
      const sc = lab.generate(lab.canonicalSeed, 'practice');
      const sol = sc.solve(cloneTopo(sc.topology));
      if (sc.answers.length) {
        const bad = Object.fromEntries(Object.keys(sol.answers).map((k) => [k, 'wrong']));
        expect(validate(sc, { topo: sol.topo, answers: bad, events: sol.events }).allPass).toBe(false);
      }
    });
  });
}
