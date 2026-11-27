import { portfolioProjects, skillsReport } from '../../core/portfolio';
import { download } from '../../store/db';
import { useData } from '../../store/store';
import { fmtDate, toast } from '../components/common';

export function Portfolio() {
  const data = useData();
  const projects = portfolioProjects(data);
  return (
    <div className="col" style={{ gap: 12, maxWidth: 1000 }}>
      <div className="row">
        <h1 className="grow">Project portfolio</h1>
        <button className="btn" disabled={!projects.length}
          onClick={async () => {
            if (!await download('training-skills-report.md', skillsReport(data), 'text/markdown')) toast('The skills report could not be saved.');
          }}>Export skills report</button>
      </div>
      {!projects.length && <p className="muted">Complete a lab or record external lab work to add evidence here.</p>}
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
