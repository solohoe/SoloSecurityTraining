import { describe, expect, it } from 'vitest';
import { checkAnswer, hashString, normalize, shuffleBy } from '../src/core/flashQuiz';

describe('flashcard shuffle', () => {
  const items = Array.from({ length: 30 }, (_, i) => `card-${i}`);
  it('is stable for a seed, changes with the seed, and keeps every card', () => {
    const a = shuffleBy(items, 1, (x) => x);
    expect(shuffleBy(items, 1, (x) => x)).toEqual(a);
    expect(shuffleBy(items, 2, (x) => x)).not.toEqual(a);
    expect(a).not.toEqual(items);
    expect([...a].sort()).toEqual([...items].sort());
  });
  it('does not reorder the remaining cards when one is removed', () => {
    const a = shuffleBy(items, 7, (x) => x);
    const b = shuffleBy(items.filter((x) => x !== a[3]), 7, (x) => x);
    expect(b).toEqual(a.filter((x) => x !== a[3]));
    expect(hashString('x')).toBe(hashString('x'));
  });
});

describe('typed answer check', () => {
  it('accepts short exact and number-based answers', () => {
    expect(checkAnswer('tcp 22', 'TCP 22').verdict).toBe('correct');
    expect(checkAnswer('22', 'TCP 22').verdict).toBe('correct');
    expect(checkAnswer('Port 443', 'TCP 443 (HTTPS)').verdict).toBe('correct');
    expect(checkAnswer('30 W', 'PoE 15.4 W · PoE+ 30 W · PoE++ 60 W (Type 3) or 90–100 W (Type 4)').verdict).toBe('close');
  });
  it('rejects a wrong number even when the words match', () => {
    const r = checkAnswer('TCP 23', 'TCP 22');
    expect(r.verdict).not.toBe('correct');
    expect(r.missingNumbers).toEqual(['22']);
  });
  it('accepts a paraphrase that covers the key words and flags partial answers as close', () => {
    const back = 'Lowest bridge ID: priority first (default 32768 + VLAN), then lowest MAC';
    expect(checkAnswer('lowest bridge id, priority 32768 then lowest mac', back).verdict).toBe('correct');
    expect(checkAnswer('the lowest bridge priority', back).verdict).toBe('close');
    expect(checkAnswer('the fastest switch', back).verdict).toBe('incorrect');
    expect(checkAnswer('', back).verdict).toBe('incorrect');
  });
  it('normalizes punctuation and case', () => {
    expect(normalize('  Wi-Fi 6E, 802.11ax!  ')).toBe('wi fi 6e 802.11ax');
  });
});
