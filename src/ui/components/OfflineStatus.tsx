/// <reference types="vite/client" />

import { useEffect, useState } from 'react';

export function OfflineStatus() {
  const [status, setStatus] = useState('');
  useEffect(() => {
    if (!import.meta.env.PROD || !window.isSecureContext || !('serviceWorker' in navigator) || location.protocol === 'file:') return;
    let active = true;
    const report = () => {
      if (active) setStatus(navigator.onLine ? 'Ready offline' : 'Offline');
    };
    const timeout = window.setTimeout(() => { if (active) setStatus('Offline setup unavailable'); }, 20000);
    void navigator.serviceWorker.register('./service-worker.js').then(() => navigator.serviceWorker.ready).then(async (registration) => {
      window.clearTimeout(timeout);
      if (!await caches.match(new URL('./', registration.scope))) {
        if (active) setStatus('Offline setup unavailable');
        return;
      }
      report();
      if (active) {
        window.addEventListener('online', report);
        window.addEventListener('offline', report);
      }
    }).catch(() => {
      window.clearTimeout(timeout);
      if (active) setStatus('Offline setup unavailable');
    });
    return () => {
      active = false;
      window.clearTimeout(timeout);
      window.removeEventListener('online', report);
      window.removeEventListener('offline', report);
    };
  }, []);
  return status ? <span className="tiny muted" role="status">{status}</span> : null;
}
