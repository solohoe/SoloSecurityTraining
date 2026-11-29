import { describe, expect, it } from 'vitest';
import { CERT_MAPS } from '../src/data/objectives';
import { lessonExplanations, lessonScenarios } from '../src/data/studyLessons';
import { studyTopics } from '../src/data/studyTopics';
import { certificationVocabulary } from '../src/data/certificationVocabulary';

describe('certification lessons', () => {
  it('provides detailed teaching and practice material in every certification domain', () => {
    let count = 0;
    const sheetTitles: string[] = [];
    for (const { cert, domains } of CERT_MAPS) {
      for (const { id, foundation } of domains) {
        if (foundation) continue;
        const topics = studyTopics(cert, id);
        expect(topics.length).toBeGreaterThanOrEqual(2);
        expect(new Set(topics.map(({ title }) => title)).size).toBe(topics.length);
        for (const { title, lesson, question, answer } of topics) {
          expect(title.trim()).toBeTruthy();
          expect(lesson.trim().length).toBeGreaterThan(200);
          expect(question.trim().endsWith('?')).toBe(true);
          expect(answer.trim().length).toBeGreaterThan(20);
          if (cert !== 'NETP') {
            sheetTitles.push(title);
            const vocabulary = certificationVocabulary.get(title);
            expect(vocabulary?.reminder.trim().length).toBeGreaterThan(20);
            expect(vocabulary?.terms).toHaveLength(4);
            expect(vocabulary?.terms.every(({ term, definition }) => term.trim() && definition.trim())).toBe(true);
          }
        }
        count += topics.length;
      }
    }
    expect(count).toBe(55);
    expect([...certificationVocabulary.keys()].sort()).toEqual(sheetTitles.sort());
    expect(sheetTitles).toHaveLength(40);
  });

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
