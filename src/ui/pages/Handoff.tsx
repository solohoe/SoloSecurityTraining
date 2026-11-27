import { useRef, useState } from 'react';
import { handoffAttempt, handoffData } from '../../core/handoff';
import { dayKey } from '../../core/model';
import { download, exportJson, parseBackup } from '../../store/db';
import { getData, replaceData, useData } from '../../store/store';
import { navigate, toast } from '../components/common';
import { ask, tell } from '../components/dialogs';

export function Handoff() {
  const data = useData();
  const active = handoffAttempt(data);
  const file = useRef<HTMLInputElement>(null);
  const busyRef = useRef(false);
  const [busy, setBusy] = useState(false);
  const importFile = async (input: File) => {
    if (busyRef.current) return;
    busyRef.current = true;
    setBusy(true);
    try {
      const next = parseBackup(await input.text());
      const resume = handoffAttempt(next);
      if (!await ask(
        `Import ${next.attempts.length} attempt(s)${resume ? ` and open ${resume.labId}` : ''}? This replaces all training data on this device and the cloud copy if sync is enabled. Export this device’s data first if you need it.`,
        { title: 'Import device handoff', ok: 'Replace training data', danger: true },
      )) return;
      await replaceData(next);
      toast('Device handoff imported.');
      navigate(resume ? `lab-${resume.labId}-work` : 'study');
    } catch (error) {
      await tell((error as Error).message, 'Handoff could not be imported');
    } finally {
      busyRef.current = false;
      setBusy(false);
    }
  };
  return (
    <section className="card col">
      <h2>Desktop and iPad handoff</h2>
      <p className="small">Export your progress to a private folder you can access on both devices, such as a shared Files location. The file contains your saved training data. Open the academy on the other device and import the file here.</p>
      <p className="small">{active ? `The import opens ${active.labId}. Practice timers pause in the transferred copy. Exam timers keep running.` : 'Training progress will open in the Study Guide.'}</p>
      <div className="row">
        <button className="btn primary" disabled={busy} onClick={async () => {
          const now = Date.now();
          if (!await download(`academy-handoff-${dayKey(now)}.json`, exportJson(handoffData(getData(), now)), 'application/json')) {
            await tell('The browser could not save the handoff file.', 'Export failed');
          }
        }}>Export device handoff</button>
        <button className="btn" disabled={busy} onClick={() => file.current?.click()}>Import and resume…</button>
        <input ref={file} type="file" accept=".json,application/json" hidden onChange={(event) => {
          const selected = event.currentTarget.files?.[0];
          event.currentTarget.value = '';
          if (selected) void importFile(selected);
        }} />
      </div>
    </section>
  );
}
