import { FUNCTIONAL } from '../labs';
import type { AppData, Attempt } from './model';
import { canPause, pause } from './timer';

export function handoffAttempt(data: AppData): Attempt | undefined {
  return data.attempts.filter((attempt) => attempt.status === 'in-progress' && FUNCTIONAL[attempt.labId])
    .sort((a, b) => b.timer.lastSeenAt - a.timer.lastSeenAt || b.startedAt - a.startedAt)[0];
}

export function handoffData(data: AppData, now: number): AppData {
  const active = handoffAttempt(data);
  if (!active || !canPause(active.timer)) return data;
  const timer = pause(active.timer, now);
  return timer === active.timer ? data : {
    ...data, attempts: data.attempts.map((attempt) => attempt.id === active.id ? { ...attempt, timer } : attempt),
  };
}
