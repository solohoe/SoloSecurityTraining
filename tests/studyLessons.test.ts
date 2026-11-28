import { describe, expect, it } from 'vitest';
import { CERT_MAPS } from '../src/data/objectives';
import { lessonExplanations, lessonScenarios } from '../src/data/studyLessons';

describe('certification lessons', () => {
  it('explains every non-foundation objective without stale objective keys', () => {
    const keys = CERT_MAPS.flatMap(({ cert, domains }) => domains.filter((domain) => !domain.foundation)
      .flatMap(({ objectives }) => objectives.map(({ id }) => `${cert} ${id}`)));
    expect([...lessonExplanations.keys()].sort()).toEqual(keys.sort());
    for (const explanation of lessonExplanations.values()) expect(explanation.trim().length).toBeGreaterThan(100);
  });

  it('includes a worked example and revealable knowledge check for each lesson', () => {
    const keys = CERT_MAPS.flatMap(({ cert, domains }) => domains.filter((domain) => !domain.foundation)
      .map(({ id }) => `${cert} ${id}`));
    expect([...lessonScenarios.keys()].sort()).toEqual(keys.sort());
    for (const { example, question, answer } of lessonScenarios.values()) {
      expect(example.trim().length).toBeGreaterThan(30);
      expect(question.trim().endsWith('?')).toBe(true);
      expect(answer.trim().length).toBeGreaterThan(20);
    }
  });
});
