import { describe, expect, it } from 'vitest';
import { NETWORK_PLUS_OUTLINE, networkExercises, networkLessons } from '../src/data/networkCourse';
import { networkTerms } from '../src/data/networkTerms';
import { certMap } from '../src/data/objectives';
import { BANK } from '../src/data/questions';
import { CATALOG } from '../src/labs/catalog';

describe('Network+ N10-009 course', () => {
  const domains = certMap('NETP').domains;

  it('teaches all 25 objectives in blueprint order with a knowledge check', () => {
    const ids = domains.flatMap(({ objectives }) => objectives.map(({ id }) => id));
    expect([...networkLessons.keys()]).toEqual(ids);
    expect([...networkTerms.keys()]).toEqual(ids);
    for (const { terms, reminder } of networkTerms.values()) {
      expect(terms.length).toBeGreaterThanOrEqual(5);
      expect(new Set(terms.map(({ term }) => term)).size).toBe(terms.length);
      expect(terms.every(({ term, definition }) => term.trim() && definition.trim())).toBe(true);
      expect(reminder.trim().length).toBeGreaterThan(20);
    }
    expect(ids).toHaveLength(25);
    expect(domains.reduce((total, domain) => total + (domain.weight ?? 0), 0)).toBe(100);
    expect(new URL(NETWORK_PLUS_OUTLINE).protocol).toBe('https:');
    for (const { id, title, sections, check } of networkLessons.values()) {
      expect(title).toBeTruthy();
      expect(sections.length).toBeGreaterThanOrEqual(2);
      for (const section of sections) {
        expect(section.title.trim()).toBeTruthy();
        expect(section.text.trim().length).toBeGreaterThan(100);
      }
      expect(check.question.trim().endsWith('?')).toBe(true);
      expect(check.answer.trim().length).toBeGreaterThan(20);
      expect(BANK.some((question) => question.cert === 'NETP' && question.obj === id)).toBe(true);
    }
  });

  it('connects each domain exercise to a playable lab', () => {
    expect(Object.keys(networkExercises)).toEqual(domains.map(({ id }) => id));
    for (const { title, tasks, solution, lab } of Object.values(networkExercises)) {
      expect(title.trim()).toBeTruthy();
      expect(tasks.length).toBeGreaterThanOrEqual(2);
      expect(solution.length).toBeGreaterThanOrEqual(2);
      expect(CATALOG.find(({ id }) => id === lab)?.status).toBe('functional');
    }
  });
});
