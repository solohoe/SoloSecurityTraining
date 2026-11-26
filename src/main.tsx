import { createRoot } from 'react-dom/client';
import './styles.css';
import { App } from './ui/App';
import { cloudSync, flush, getData, init, startCloud, update } from './store/store';
import * as T from './core/timer';

// Auto-pause running (non-exam) timers when the app goes to the background, resume when it returns.
document.addEventListener('visibilitychange', () => {
  const now = Date.now();
  const hidden = document.visibilityState === 'hidden';
  update((d) => ({
    ...d,
    attempts: d.attempts.map((a) => {
      if (a.status !== 'in-progress') return a;
      if (hidden) return { ...a, timer: T.pause(a.timer, now, true) };
      return a.timer.autoPaused ? { ...a, timer: T.resume(a.timer, now) } : a;
    }),
  }));
  if (hidden) flush();
  else cloudSync(); // pick up progress made on another device
});
window.addEventListener('pagehide', () => flush());

init().then(() => {
  createRoot(document.getElementById('root')!).render(<App />);
  void getData;
  startCloud();
});
