// Flashcard shuffle and typed-answer quiz (0.29.0).
//
// The quiz compares a typed answer with the card's back. Card backs are often a short explanation, not one exact
// word, so the check is a suggestion: it looks at the key words and every number in the answer (ports, wattages,
// layer numbers). The learner always makes the final call with "I got it" / "I missed it".

/** Small deterministic string hash (FNV-1a). */
export function hashString(s: string): number {
  let h = 0x811c9dc5;
  for (let i = 0; i < s.length; i++) {
    h ^= s.charCodeAt(i);
    h = Math.imul(h, 0x01000193);
  }
  return h >>> 0;
}

/** A stable shuffle: the same seed gives the same order, and removing an item does not reorder the rest. */
export function shuffleBy<T>(items: T[], seed: number, key: (item: T) => string): T[] {
  return [...items].map((item) => ({ item, r: hashString(`${seed}:${key(item)}`) })).sort((a, b) => a.r - b.r).map((x) => x.item);
}

const STOP = new Set(
  'a an the and or but of to in on at by for with from as is are was were be been it its this that these those than then which who what when where how why can could may might will would should do does did not no yes into over under about via per your you they them their there here also only just more most less some any each every both either neither one use used uses using such other often commonly usually typically e g i'.split(' '),
);

export function normalize(s: string): string {
  return s.toLowerCase().replace(/[’']/g, '').replace(/[^a-z0-9.]+/g, ' ').replace(/(^|\s)\.+|\.+(\s|$)/g, ' ').replace(/\s+/g, ' ').trim();
}

const tokens = (s: string) => normalize(s).split(' ').filter(Boolean);
const isNumber = (t: string) => /\d/.test(t);
const stem = (t: string) => (isNumber(t) ? t : t.slice(0, 5));

export type Verdict = 'correct' | 'close' | 'incorrect';
export interface AnswerCheck {
  verdict: Verdict;
  coverage: number; // share of the answer's key words found in the typed answer (0–1)
  missingNumbers: string[]; // numbers in the answer that were not typed
}

export function checkAnswer(typed: string, answer: string): AnswerCheck {
  const t = tokens(typed);
  const key = [...new Set(tokens(answer).filter((w) => !STOP.has(w) && (w.length > 1 || isNumber(w))))];
  if (!t.length || !key.length) return { verdict: 'incorrect', coverage: 0, missingNumbers: key.filter(isNumber) };
  const typedStems = new Set(t.map(stem));
  const found = key.filter((w) => typedStems.has(stem(w)));
  const coverage = found.length / key.length;
  const numbers = key.filter(isNumber);
  const missingNumbers = numbers.filter((n) => !t.includes(n));
  const numbersOk = missingNumbers.length === 0;
  let verdict: Verdict;
  if (numbers.length && numbersOk && (coverage >= 0.3 || numbers.length >= key.length / 2)) verdict = 'correct';
  else if (numbersOk && coverage >= 0.6) verdict = 'correct';
  else if (coverage >= 0.3 || (numbers.length > 0 && numbers.length > missingNumbers.length)) verdict = 'close';
  else verdict = 'incorrect';
  return { verdict, coverage, missingNumbers };
}
