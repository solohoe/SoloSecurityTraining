import { expect, it } from 'vitest';
import { BANK } from '../src/data/questions';
import { differentQuestion, networkReviewHref, networkReviewQuestion } from '../src/core/questionReview';

it('offers a different question for every Network+ objective and rejects mismatched review links', () => {
  for (const missed of BANK.filter(({ cert }) => cert === 'NETP')) {
    expect(networkReviewHref(missed)).toBe(`#study/NETP/${missed.obj}/${missed.id}`);
    expect(networkReviewQuestion(missed.id, missed.obj, missed.domain)).toBe(missed);
    expect(networkReviewQuestion(missed.id, missed.obj, 'invalid')).toBeUndefined();
    expect(networkReviewQuestion(missed.id, 'invalid')).toBeUndefined();
    const retry = differentQuestion(missed, []);
    expect(retry).toHaveLength(1);
    expect(retry[0]).toMatchObject({ cert: 'NETP', obj: missed.obj, domain: missed.domain });
    expect(retry[0].id).not.toBe(missed.id);
  }
  const other = BANK.find(({ cert }) => cert !== 'NETP')!;
  expect(networkReviewQuestion(other.id, other.obj, other.domain)).toBeUndefined();
});
