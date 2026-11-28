import type { FlashProgress } from './model';
import { DAY } from './progress';

const PREFIX = 'netp-recall:';
const REVIEW_DAYS = [1, 3, 7, 14, 30];

export const lessonRecallKey = (id: string) => PREFIX + id;
export const isLessonRecall = (key: string) => key.startsWith(PREFIX);

export function gradeLessonRecall(previous: FlashProgress | undefined, remembered: boolean, now: number): FlashProgress {
  const box = remembered ? Math.min(REVIEW_DAYS.length, (previous?.box ?? 0) + 1) : 0;
  const delay = box > 0 ? REVIEW_DAYS[box - 1] * DAY : 10 * 60_000;
  return {
    box,
    due: now + delay,
    correct: (previous?.correct ?? 0) + Number(remembered),
    wrong: (previous?.wrong ?? 0) + Number(!remembered),
    lastAt: now,
  };
}
