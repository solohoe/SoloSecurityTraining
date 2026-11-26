// Timer engine (pure functions). Tracks active practice time separately from wall-clock elapsed time,
// survives page refreshes, and treats a long gap with no heartbeat (closed tab / sleeping iPad)
// as a pause rather than practice time – except in exam mode, where the clock never stops.

export type TimerMode = 'untimed' | 'stopwatch' | 'countdown' | 'exam';

export interface TimerState {
  mode: TimerMode;
  limitMs?: number;
  startedAt: number;
  running: boolean;
  lastResumeAt?: number;
  activeMs: number; // accumulated active time, excluding the current running segment
  lastSeenAt: number;
  stoppedAt?: number;
  pauses: number;
  autoPaused?: boolean;
}

export const HEARTBEAT_GAP_MS = 90_000;

export function startTimer(mode: TimerMode, now: number, limitMs?: number): TimerState {
  return { mode, limitMs, startedAt: now, running: true, lastResumeAt: now, activeMs: 0, lastSeenAt: now, pauses: 0 };
}

export function canPause(s: TimerState) {
  return s.mode !== 'exam' && !s.stoppedAt;
}

export function pause(s: TimerState, now: number, auto = false): TimerState {
  if (!s.running || !canPause(s)) return s;
  return { ...s, running: false, activeMs: s.activeMs + (now - (s.lastResumeAt ?? now)), lastResumeAt: undefined, lastSeenAt: now, pauses: s.pauses + (auto ? 0 : 1), autoPaused: auto };
}

export function resume(s: TimerState, now: number): TimerState {
  if (s.running || s.stoppedAt) return s;
  return { ...s, running: true, lastResumeAt: now, lastSeenAt: now, autoPaused: false };
}

export function heartbeat(s: TimerState, now: number): TimerState {
  return { ...s, lastSeenAt: now };
}

/** Called on load: if the page was gone for longer than the heartbeat gap, stop counting at lastSeenAt. */
export function recover(s: TimerState, now: number): TimerState {
  if (!s.running || s.stoppedAt || s.mode === 'exam') return s;
  if (now - s.lastSeenAt <= HEARTBEAT_GAP_MS) return s;
  return { ...s, running: false, activeMs: s.activeMs + Math.max(0, s.lastSeenAt - (s.lastResumeAt ?? s.lastSeenAt)), lastResumeAt: undefined, autoPaused: true };
}

export function stop(s: TimerState, now: number): TimerState {
  if (s.stoppedAt) return s;
  const active = activeMs(s, now);
  return { ...s, running: false, activeMs: active, lastResumeAt: undefined, stoppedAt: now, lastSeenAt: now };
}

export function activeMs(s: TimerState, now: number): number {
  return s.activeMs + (s.running && s.lastResumeAt !== undefined ? Math.max(0, now - s.lastResumeAt) : 0);
}

export function elapsedMs(s: TimerState, now: number): number {
  return (s.stoppedAt ?? now) - s.startedAt;
}

/** Remaining ms for countdown (active-time based) and exam (wall-clock based). undefined when not limited. */
export function remainingMs(s: TimerState, now: number): number | undefined {
  if (!s.limitMs) return undefined;
  if (s.mode === 'exam') return s.limitMs - elapsedMs(s, now);
  if (s.mode === 'countdown') return s.limitMs - activeMs(s, now);
  return undefined;
}

export function isExpired(s: TimerState, now: number) {
  const r = remainingMs(s, now);
  return r !== undefined && r <= 0;
}

export function fmt(ms: number): string {
  const neg = ms < 0;
  const t = Math.floor(Math.abs(ms) / 1000);
  const h = Math.floor(t / 3600);
  const m = Math.floor((t % 3600) / 60);
  const sec = t % 60;
  const body = h ? `${h}:${String(m).padStart(2, '0')}:${String(sec).padStart(2, '0')}` : `${m}:${String(sec).padStart(2, '0')}`;
  return neg ? '-' + body : body;
}
