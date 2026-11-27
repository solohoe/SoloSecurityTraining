import { describe, expect, it } from 'vitest';
import { CATALOG, FUNCTIONAL } from '../src/labs';
import { CERT_MAPS, domainLabs, objectivesForLab } from '../src/data/objectives';
import { CERT_EXAMS, EXAMS, examById } from '../src/labs/exams';
import { examResults, planExam } from '../src/store/exams';
import { emptyData, type AppData, type ExamSession } from '../src/core/model';

describe('Objective-level certification mapping', () => {
  it('maps only existing labs that are tagged with that certification', () => {
    for (const m of CERT_MAPS)
      for (const d of m.domains)
        for (const ob of d.objectives)
          for (const id of ob.labs) {
            const l = CATALOG.find((x) => x.id === id);
            expect(l, `${m.cert} ${ob.id} → ${id}`).toBeTruthy();
            expect(l!.certs, `${id} is mapped to ${m.cert} ${ob.id} but not tagged ${m.cert}`).toContain(m.cert);
          }
  });

  it('maps every lab tagged with a certification to at least one of its objectives', () => {
    for (const m of CERT_MAPS) {
      const mapped = new Set(m.domains.flatMap(domainLabs));
      const missing = CATALOG.filter((l) => l.certs.includes(m.cert) && !mapped.has(l.id)).map((l) => l.id);
      expect(missing, `${m.cert} unmapped labs`).toEqual([]);
    }
  });

  it('has unique objective ids, and official weights that sum to 100', () => {
    for (const m of CERT_MAPS) {
      const ids = m.domains.flatMap((d) => d.objectives.map((o) => o.id));
      expect(new Set(ids).size).toBe(ids.length);
      if (m.kind !== 'academy') expect(m.domains.filter((d) => !d.foundation).reduce((a, d) => a + (d.weight ?? 0), 0)).toBe(100);
    }
  });

  it('maps all three Phase 14 Network+ objectives to their labs and practical exam pools', () => {
    const netp = CERT_MAPS.find((map) => map.cert === 'NETP')!;
    const objectives = netp.domains.flatMap((domain) => domain.objectives);
    const pools = CERT_EXAMS.find((exam) => exam.cert === 'NETP')!.sections.flatMap((section) => section.pool);
    for (const [objective, lab] of [['1.3', 'NET-025'], ['2.3', 'NET-024'], ['2.4', 'NET-026']]) {
      expect(objectives.find((item) => item.id === objective)?.labs).toContain(lab);
      expect(pools).toContain(lab);
    }
  });

  it('lists the objectives a lab practises', () => {
    const obs = objectivesForLab('NET-016');
    expect(obs.some((o) => o.cert === 'NETP' && o.id === '5.3')).toBe(true);
    expect(objectivesForLab('LNX-001')).toEqual([]); // foundation only
  });
});

describe('Certification-aligned practical exams', () => {
  it('builds one exam per certification with functional, non-capstone pools', () => {
    expect(CERT_EXAMS.map((e) => e.id)).toEqual(['PXC-NETP', 'PXC-SECP', 'PXC-CYSA', 'PXC-GICSP', 'PXC-GRID']);
    for (const e of CERT_EXAMS) {
      expect(examById(e.id)).toBe(e);
      expect(EXAMS).toContain(e);
      expect(e.sections.length).toBeGreaterThanOrEqual(4);
      for (const s of e.sections) {
        expect(s.pool.length, `${e.id} ${s.area}`).toBeGreaterThan(0);
        for (const id of s.pool) {
          expect(FUNCTIONAL[id], id).toBeTruthy();
          expect(id.startsWith('CAP-')).toBe(false);
        }
      }
    }
    expect(CERT_EXAMS[0].sections.map((s) => s.weight)).toEqual([23, 20, 19, 14, 24]);
    expect(examById('PXC-GICSP')!.sections.every((s) => s.weight === undefined)).toBe(true);
  });

  it('plans a sitting for every cert exam', () => {
    for (const e of CERT_EXAMS) {
      let n = 0;
      const p = planExam(e.id, (m) => n++ % m);
      expect(p.sections).toHaveLength(e.sections.length);
      for (const s of p.sections) expect(e.sections.find((x) => x.area === s.area)!.pool).toContain(s.labId);
      expect(p.minutes).toBeGreaterThan(0);
    }
  });

  it('never draws the same lab twice in a sitting when the pools allow it', () => {
    for (const e of CERT_EXAMS)
      for (let seed = 1; seed <= 200; seed++) {
        let x = seed;
        const p = planExam(e.id, (m) => { x = (x * 1103515245 + 12345) % 2147483648; return x % m; });
        const ids = p.sections.map((s) => s.labId);
        expect(new Set(ids).size, `${e.id} seed ${seed}: ${ids.join(',')}`).toBe(ids.length);
      }
  }, 60_000);

  it('weights the score by domain and lists objectives to review from weak sections', () => {
    const def = examById('PXC-NETP')!;
    const scores = [100, 100, 100, 100, 0]; // fail troubleshooting (24 %)
    const d: AppData = emptyData();
    const s: ExamSession = {
      id: 'x', examId: def.id, startedAt: 0, deadline: 1e15, status: 'in-progress',
      sections: def.sections.map((sec, i) => ({ area: sec.area, labId: sec.pool[0], seed: 1, attemptId: `a${i}` })),
    };
    d.attempts = scores.map((sc, i) => ({ id: `a${i}`, labId: s.sections[i].labId, status: 'completed', score: sc, validations: [] }) as any);
    const r = examResults(d, s, 0);
    expect(r.score).toBe(76); // weighted: 76, equal weighting would be 80
    expect(r.passed).toBe(false);
    expect(r.reviewObjectives.length).toBeGreaterThan(0);
    expect(r.reviewObjectives.every((o) => o.cert === 'NETP')).toBe(true);
    const lab5 = s.sections[4].labId;
    expect(r.reviewObjectives.map((o) => o.id)).toEqual(objectivesForLab(lab5).filter((o) => o.cert === 'NETP').map((o) => o.id));
  });

  it('keeps equal weighting for the existing domain exams', () => {
    const def = examById('PXN-001')!;
    expect(def.sections.every((x) => x.weight === undefined)).toBe(true);
  });
});
