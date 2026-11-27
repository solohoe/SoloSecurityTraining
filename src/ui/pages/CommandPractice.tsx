import { useEffect, useState } from 'react';
import { COMMAND_DRILLS, commandPractice, type CommandDrill } from '../../core/commandPractice';
import { fmt, isExpired, remainingMs, startTimer, stop } from '../../core/timer';
import { randomSeed } from '../../engine/rng';
import { Terminal } from '../components/Terminal';

export function CommandPractice() {
  const [drill, setDrill] = useState<CommandDrill>(COMMAND_DRILLS[0]);
  const [attempt, setAttempt] = useState<{
    id: number;
    task: ReturnType<typeof commandPractice>;
    timer: ReturnType<typeof startTimer>;
    passed: boolean;
    checked: boolean;
  }>();
  const [now, setNow] = useState(Date.now);
  const expired = !!attempt && isExpired(attempt.timer, now);
  const ticking = !!attempt?.timer.running && !expired;
  useEffect(() => {
    if (!ticking) return;
    const timer = window.setInterval(() => setNow(Date.now()), 250);
    return () => window.clearInterval(timer);
  }, [ticking]);
  const ended = expired || !!attempt?.passed;
  const start = () => {
    const at = Date.now();
    const task = commandPractice(drill, randomSeed());
    setNow(at);
    setAttempt({ id: (attempt?.id ?? 0) + 1, task, timer: startTimer('exam', at, task.minutes * 60000), passed: false, checked: false });
  };
  const check = () => {
    const at = Date.now();
    setNow(at);
    setAttempt((previous) => {
      if (!previous || previous.passed || isExpired(previous.timer, at)) return previous;
      const passed = previous.task.check(previous.task.topo);
      return { ...previous, passed, checked: true, timer: passed ? stop(previous.timer, at) : previous.timer };
    });
  };
  return (
    <div className="col" style={{ gap: 12, maxWidth: 900 }}>
      <h1>Command practice</h1>
      <div className="row">
        <label className="f">Drill<select value={drill} onChange={(event) => setDrill(event.target.value as CommandDrill)}>
          {COMMAND_DRILLS.map((item) => <option key={item}>{item}</option>)}
        </select></label>
        <button className="btn primary" onClick={start}>{attempt ? 'Start a new drill' : 'Start timed drill'}</button>
        <a href="#commands">Command library</a>
      </div>
      {attempt && (
        <section className="card col" style={{ gap: 10 }}>
          <div className="row">
            <b className="grow">{attempt.task.prompt}</b>
            <span className="mono" aria-label="Time remaining">{fmt(Math.max(0, (remainingMs(attempt.timer, now) ?? 0) + (ended ? 0 : 999)))}</span>
          </div>
          <div style={{ height: 320 }}>
            <Terminal key={attempt.id} topo={attempt.task.topo} deviceId="device" onDeviceChange={() => undefined}
              disabled={ended ? 'Drill ended.' : undefined}
              onExec={(result) => setAttempt((previous) => previous && !previous.passed && !isExpired(previous.timer, Date.now())
                ? { ...previous, task: { ...previous.task, topo: result.topo }, checked: false } : previous)} />
          </div>
          <div className="row">
            <button className="btn primary" onClick={check} disabled={ended}>Check outcome</button>
            <span role="status">{attempt.passed ? 'Outcome verified.' : expired ? 'Time expired.' : attempt.checked ? 'The current state does not meet the objective yet.' : ''}</span>
          </div>
        </section>
      )}
    </div>
  );
}
