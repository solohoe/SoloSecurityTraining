import { completedSocProjects, SOC_PROJECT_TITLE } from '../../core/socProject';
import { portfolioProjects, skillsReport } from '../../core/portfolio';
import { download } from '../../store/db';
import { useData } from '../../store/store';
import { fmtDate, toast } from '../components/common';

export function Portfolio() {
  const data = useData();
  const projects = portfolioProjects(data);
  const reports = completedSocProjects(data);
  return (
    <div className="col" style={{ gap: 12, maxWidth: 1000 }}>
      <div className="row">
        <h1 className="grow">Project portfolio</h1>
        <button className="btn" disabled={!projects.length && !reports.length}
          onClick={async () => {
            if (!await download('training-skills-report.md', skillsReport(data), 'text/markdown')) toast('The skills report could not be saved.');
          }}>Export skills report</button>
      </div>
      {!projects.length && !reports.length && <p className="muted">Complete a project or lab, or record external lab work to add evidence here.</p>}
      {reports.length > 0 && <section className="card col">
        <h2>Submitted projects</h2>
        {reports.map((run) => <div className="row" key={run.id}>
          <a className="grow" href={`#projects/${run.id}`}>{SOC_PROJECT_TITLE} · Case {run.seed}</a>
          <span className="badge b-functional">Simulated training project</span>
          <span className="small">{fmtDate(run.submittedAt!)}</span>
        </div>)}
      </section>}
      {projects.map(({ lab, latest, successful, external }) => (
        <article className="card col" key={lab.id}>
          <h2><a href={`#lab-${lab.id}`}>{lab.id} {lab.title}</a></h2>
          {latest && (
            <section className="col">
              <div className="row">
                <span className="badge b-functional">Simulated training</span>
                <span className="small">{successful} successful · {latest.mode} · {fmtDate(latest.endedAt ?? latest.startedAt)}
                  {latest.score !== undefined && ` · ${latest.score}%`}</span>
              </div>
              <ul className="small">{lab.objectives.map((objective) => <li key={objective}>{objective}</li>)}</ul>
              {latest.reflection.trim() && <div className="small" style={{ whiteSpace: 'pre-wrap' }}><b>Learner reflection</b>{'\n'}{latest.reflection}</div>}
            </section>
          )}
          {external.map((entry, index) => (
            <section className="col" key={`${entry.at}-${index}`}>
              <div className="row"><span className="badge">Self-reported external lab experience</span><span className="small">{entry.date}</span></div>
              {entry.note && <div className="small" style={{ whiteSpace: 'pre-wrap' }}>{entry.note}</div>}
            </section>
          ))}
        </article>
      ))}
    </div>
  );
}
