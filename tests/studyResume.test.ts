import { expect, it } from 'vitest';
import { emptyData } from '../src/core/model';
import { gradeLessonRecall, lessonRecallKey } from '../src/core/lessonRecall';
import { certificationTopicId, studyResume } from '../src/core/studyResume';
import { exportJson, parseBackup } from '../src/store/db';

it('resumes a saved sheet, suggests related questions and counts due reviews by certification', () => {
  const data = emptyData();
  expect(studyResume(data, 0)).toMatchObject({ href: '#study/NETP', dueCount: 0 });
  const topic = certificationTopicId('1.0', 'Use cryptography with the right trust model');
  data.settings.lastStudy = { cert: 'SECP', topic };
  data.flash[lessonRecallKey(topic, 'SECP')] = gradeLessonRecall(undefined, false, 0);
  data.flash[lessonRecallKey('1.7')] = gradeLessonRecall(undefined, false, 0);
  data.flash[lessonRecallKey('unknown')] = gradeLessonRecall(undefined, false, 0);
  expect(studyResume(parseBackup(exportJson(data)), 600_000)).toMatchObject({
    href: `#study/SECP/${topic}`,
    practice: '#questions/SECP/1.0',
    dueCount: 2,
    review: { cert: 'SECP', count: 1 },
  });
  data.settings.lastStudy = { cert: 'NETP', topic: '1.7' };
  expect(studyResume(data, 0)).toMatchObject({ practice: '#questions/NETP/1.0/1.7', dueCount: 0 });
  data.settings.lastStudy = { cert: 'NETP', topic: 'removed' };
  expect(studyResume(data, 0)).toMatchObject({ href: '#study/NETP' });
});
