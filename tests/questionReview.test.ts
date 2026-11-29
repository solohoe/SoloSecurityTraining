import { expect, it } from 'vitest';
import { BANK } from '../src/data/questions';
import { differentQuestion, questionReviewHref, questionRetryHref, questionStudyTopic, reviewQuestion } from '../src/core/questionReview';

it('opens a mapped study sheet and offers a different question for every certification objective', () => {
  for (const missed of BANK) {
    const topic = questionStudyTopic(missed);
    expect(topic, missed.id).toBeTruthy();
    expect(questionReviewHref(missed)).toBe(`#study/${missed.cert}/${topic}/${missed.id}`);
    expect(questionRetryHref(missed)).toBe(`#questions/${missed.cert}/${missed.domain}/${missed.obj}/${missed.id}`);
    expect(reviewQuestion(missed.id, missed.cert, { objective: missed.obj, domain: missed.domain, topic })).toBe(missed);
    expect(reviewQuestion(missed.id, missed.cert, { domain: 'invalid' })).toBeUndefined();
    expect(reviewQuestion(missed.id, missed.cert, { objective: 'invalid' })).toBeUndefined();
    expect(reviewQuestion(missed.id, missed.cert, { topic: 'invalid' })).toBeUndefined();
    const retry = differentQuestion(missed, []);
    expect(retry).toHaveLength(1);
    expect(retry[0]).toMatchObject({ cert: missed.cert, obj: missed.obj, domain: missed.domain });
    expect(retry[0].id).not.toBe(missed.id);
  }
  const other = BANK.find(({ cert }) => cert !== 'NETP')!;
  expect(reviewQuestion(other.id, 'NETP', { objective: other.obj, domain: other.domain })).toBeUndefined();
});
