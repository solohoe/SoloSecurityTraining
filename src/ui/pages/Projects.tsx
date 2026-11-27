import { useMemo, useState } from 'react';
import { uid, type SocProjectReport, type SocProjectRun } from '../../core/model';
import {
  newSocProject, projectMarkdown, socProjectChecks, socProjectDebrief, socProjectScenario,
  SOC_PROJECT_LABS, SOC_PROJECT_MINUTES, SOC_PROJECT_RUBRIC, SOC_PROJECT_SECTIONS, SOC_PROJECT_TITLE,
} from '../../core/socProject';
import { randomSeed } from '../../engine/rng';
import { download } from '../../store/db';
import { flush, getData, update, useData } from '../../store/store';
import { Terminal } from '../components/Terminal';
import { fmtDate, toast } from '../components/common';

const EVIDENCE_FIELDS = [
  ['account', 'Affected account'], ['host', 'Affected workstation'], ['signInId', 'Sign-in event ID'],
  ['endpointId', 'Endpoint event ID'], ['firewallId', 'Firewall event ID'],
] as const;

export function Projects({ runId }: { runId?: string }) {
  const data = useData();
  const [starting, setStarting] = useState(false);
  const selected = data.projects.find((run) => run.id === runId);
  if (selected) return <ProjectWorkspace key={selected.id} run={selected} />;
  const start = async () => {
    if (starting) return;
    setStarting(true);
    const run = newSocProject(uid('soc-project'), randomSeed(), Date.now());
    update((current) => ({ ...current, projects: [run, ...current.projects] }));
    try {
      await flush();
      location.hash = `#projects/${run.id}`;
    } finally { setStarting(false); }
  };

  return (
    <div className="col" style={{ maxWidth: 960, gap: 12 }}>
      <h1>Projects</h1>
      <section className="card col">
        <h2>{SOC_PROJECT_TITLE}</h2>
        <div className="small muted">SOC investigation · Simulated training · {SOC_PROJECT_MINUTES} min suggested</div>
        <p>Take over a fictional alert at shift change. Investigate the evidence in your own order and write a report that another analyst could act on.</p>
        <div className="row" style={{ flexWrap: 'wrap' }}>
          <b className="small">Recommended labs</b>
          {SOC_PROJECT_LABS.map((id) => <a key={id} href={`#lab-${id}`}>{id}</a>)}
        </div>
        <div className="row"><button className="btn primary" onClick={start} disabled={starting}>{data.projects.length ? 'Start another case' : 'Start project'}</button></div>
      </section>
      {data.projects.length > 0 && <section className="card col">
        <h2>Your cases</h2>
        {data.projects.map((run) => <div className="row" key={run.id}>
          <span className="grow">Case {run.seed} · {fmtDate(run.startedAt)}</span>
          <a className="btn sm" href={`#projects/${run.id}`}>{run.submittedAt === undefined ? 'Resume draft' : 'Open report'}</a>
        </div>)}
      </section>}
    </div>
  );
}

function ProjectWorkspace({ run }: { run: SocProjectRun }) {
  const scenario = useMemo(() => socProjectScenario(run.seed), [run.seed]);
  const [topology, setTopology] = useState(scenario.topology);
  const [checked, setChecked] = useState(false);
  const [saving, setSaving] = useState(false);
  const completed = run.submittedAt !== undefined;
  const checks = socProjectChecks(run.report, scenario);
  const setField = <K extends keyof SocProjectReport,>(field: K, value: SocProjectReport[K]) => {
    if (completed || saving) return;
    setChecked(false);
    update((data) => ({
      ...data, projects: data.projects.map((item) => item.id === run.id && item.submittedAt === undefined
        ? { ...item, report: { ...item.report, [field]: value } } : item),
    }));
  };
  const submit = async () => {
    setChecked(true);
    const current = getData().projects.find((item) => item.id === run.id);
    if (!current || current.submittedAt !== undefined || saving || !socProjectChecks(current.report, scenario).every((check) => check.passed)) return;
    setSaving(true);
    try {
      update((data) => ({
        ...data, projects: data.projects.map((item) => item.id === run.id && item.submittedAt === undefined
          ? { ...item, submittedAt: Date.now() } : item),
      }));
      await flush();
      toast('Project report saved to your portfolio.');
    } finally { setSaving(false); }
  };

  return (
    <div className="col" style={{ maxWidth: 960, gap: 12 }}>
      <div className="row"><h1 className="grow">{SOC_PROJECT_TITLE}</h1><a href="#projects">All projects</a></div>
      <section className="card col">
        <h2>Shift handover</h2>
        <p>Operations flagged an unusual sign-in and a possible data transfer. Find the affected account and workstation, trace the evidence across sources, then recommend what the next analyst should do. The handover is due in about an hour.</p>
        <p className="small">Start with alert <b>{scenario.alertId}</b>. Available sources are identity (<code>signin</code>), endpoint (<code>edr</code>) and firewall (<code>fw</code>).</p>
        <p className="small"><code>siem alerts</code> lists the queue. Use <code>siem search 'index=signin'</code> or change the index to inspect another source. Keep the event IDs for your report.</p>
        <div style={{ height: 320 }}>
          <Terminal topo={topology} deviceId="ws" consoleDevices={['ws']} onDeviceChange={() => undefined}
            onExec={(result) => setTopology(result.topo)} />
        </div>
      </section>
      <section className="card col">
        <h2>Incident report</h2>
        <p className="small">The app checks event references and the transfer outcome. Use the self-review to assess the quality of your written conclusions.</p>
        <fieldset className="col" disabled={completed || saving}>
          <legend>Evidence references</legend>
          <div className="grid g2">{EVIDENCE_FIELDS.map(([id, label]) => (
            <label className="f" key={id}>{label}<input value={run.report[id]} onChange={(event) => setField(id, event.target.value)} /></label>
          ))}</div>
          <label className="f">Observed outbound transfer
            <select value={run.report.transfer} onChange={(event) => setField('transfer', event.target.value as SocProjectReport['transfer'])}>
              <option value="">Choose an outcome</option>
              <option value="blocked">Blocked by the firewall</option>
              <option value="confirmed">Confirmed successful</option>
              <option value="unknown">No firewall evidence</option>
            </select>
          </label>
        </fieldset>
        <fieldset className="col" disabled={completed || saving}>
          <legend>Report draft</legend>
          {SOC_PROJECT_SECTIONS.map(({ id, title, prompt }) => (
            <label className="f" key={id}>{title}<textarea rows={4} placeholder={prompt} value={run.report[id]}
              onChange={(event) => setField(id, event.target.value)} /></label>
          ))}
        </fieldset>
        <fieldset className="col" disabled={completed || saving}>
          <legend>Self-review</legend>
          {SOC_PROJECT_RUBRIC.map((item, index) => (
            <label className="row small" key={item}><input type="checkbox" checked={run.report.reviewed.includes(index)}
              onChange={(event) => setField('reviewed', event.target.checked ? [...run.report.reviewed, index] : run.report.reviewed.filter((value) => value !== index))} />{item}</label>
          ))}
        </fieldset>
        {!completed && <div className="row">
          <button className="btn" disabled={saving} onClick={async () => { await flush(); toast('Draft saved.'); }}>Save draft</button>
          <button className="btn primary" disabled={saving} onClick={submit}>Submit report</button>
        </div>}
        {checked && !completed && <ul className="small" role="status">
          {checks.map((check) => <li key={check.label}>{check.passed ? 'Met' : 'Needs review'} · {check.label}</li>)}
        </ul>}
      </section>
      {completed && !saving && <section className="card col">
        <h2>Investigation debrief</h2>
        <ol className="small">{socProjectDebrief(scenario).map((entry) => <li key={entry}>{entry}</li>)}</ol>
        <p className="small">Escalate the correlated activity for account and endpoint review. A blocked transfer supports a conclusion about this attempt. Review other destinations and time windows before assessing wider data loss.</p>
        <div className="row">
          <button className="btn primary" onClick={() => void download(`soc-case-${run.seed}.md`, projectMarkdown(run), 'text/markdown')}>Export incident report</button>
          <a href="#portfolio">Project Portfolio</a>
        </div>
      </section>}
    </div>
  );
}
