import { expect, it } from 'vitest';
import { gradeLessonRecall, isLessonRecall, lessonRecallKey } from '../src/core/lessonRecall';
import { DAY } from '../src/core/progress';
import { emptyData } from '../src/core/model';
import { exportJson, parseBackup } from '../src/store/db';

it('spaces successful recall, caps the interval and retries a miss shortly', () => {
  const now = 1_000_000;
  let result = gradeLessonRecall(undefined, true, now);
  expect(result).toMatchObject({ box: 1, due: now + DAY, correct: 1, wrong: 0, lastAt: now });
  for (const days of [3, 7, 14, 30, 30]) {
    result = gradeLessonRecall(result, true, now);
    expect(result.due).toBe(now + days * DAY);
  }
  expect(gradeLessonRecall(result, false, now)).toMatchObject({
    box: 0, due: now + 600_000, correct: 6, wrong: 1,
  });
});

it('keeps lesson recall records in backups with distinct keys from flashcards', () => {
  const data = emptyData();
  const key = lessonRecallKey('1.7');
  const securityKey = lessonRecallKey('identity-and-access', 'SECP');
  data.flash[key] = gradeLessonRecall(undefined, false, 1_000_000);
  data.flash[securityKey] = gradeLessonRecall(undefined, true, 1_000_000);
  expect(isLessonRecall(key)).toBe(true);
  expect(isLessonRecall(securityKey)).toBe(true);
  expect(isLessonRecall('b1')).toBe(false);
  expect(parseBackup(exportJson(data)).flash[key]).toEqual(data.flash[key]);
  expect(parseBackup(exportJson(data)).flash[securityKey]).toEqual(data.flash[securityKey]);
});
