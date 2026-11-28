import { useMemo, useState } from 'react';
import { STUDY_ORDER, studyPlan, studyReadiness } from '../../core/study';
import { CERTS } from '../../labs/catalog';
import type { CertId } from '../../labs/types';
import { useData } from '../../store/store';
import { Bar, fmtDate } from '../components/common';

export function StudyGuide() {
  const [cert, setCert] = useState<CertId>(STUDY_ORDER[0]);
  const data = useData();
  const plan = useMemo(() => studyPlan(cert, data), [cert, data]);
  const status = useMemo(() => studyReadiness(cert, data, Date.now()), [cert, data]);
  const active = plan.weeks.findIndex((week) => week.items.some((item) => !item.done));
  const name = CERTS.find((item) => item.id === cert)!.name;
  return (
    <div className="col" style={{ gap: 12, maxWidth: 1100 }}>
      <div className="row"><h1 className="grow">Study guide</h1><a className="btn" href="#review-coach">Network+ Review Coach</a></div>
      <div className="row" style={{ flexWrap: 'wrap' }}>
        {STUDY_ORDER.map((id) => (
          <button key={id} className={`btn ${id === cert ? 'primary' : ''}`} aria-pressed={id === cert}
            onClick={() => setCert(id)}>{CERTS.find((item) => item.id === id)!.name}</button>
        ))}
      </div>
      <section className="card col">
        <h2>Ready to book?</h2>
        <p className="small muted">Use this academy evidence to plan your next review. It cannot predict a certification result.</p>
        <div className="grid g4">
          <div className="stat"><div className="k">Question-bank readiness</div>
            <div className="v">{status.hasQuestionEvidence ? `${status.questionReadiness}%` : '—'}</div>
            <a className="small" href={`#questions/${cert}`}>Practise questions</a>
          </div>
          <div className="stat"><div className="k">Recent timed mocks · target {status.mockTarget}%</div>
            {status.mocks.length ? <ul className="small">{status.mocks.map((mock) => (
              <li key={mock.id}>{fmtDate(mock.endedAt ?? mock.startedAt)} · {mock.score}% · {(mock.score ?? 0) >= status.mockTarget ? 'met target' : 'below target'}</li>
            ))}</ul> : <div className="small muted">No scored mocks</div>}
            <a className="small" href={`#questions/${cert}/mock`}>Timed mocks</a>
          </div>
          <div className="stat"><div className="k">PXC-{cert} practical</div>
            <div className="v">{status.practical ? `${status.practical.score}%` : '—'}</div>
            {status.practical && <div className="small">{status.practical.passed ? 'Met academy target' : 'Below academy target'}</div>}
            <a className="small" href="#exams">Practical exams</a>
          </div>
          <div className="stat"><div className="k">Mapped labs completed</div>
            <div className="v">{status.labDone}/{status.labTotal}</div>
            <Bar pct={100 * status.labDone / Math.max(1, status.labTotal)} />
          </div>
        </div>
      </section>
      <section className="card col">
        <div className="row"><h2 className="grow">{name} weekly plan</h2><a className="btn sm" href={`#flashcards/cert/${cert}`}>Study flashcards</a></div>
        <div className="small">{plan.completed}/{plan.total} activities complete · {plan.budget / 60} hours per week from <a href="#app-settings">Settings</a></div>
        <Bar pct={100 * plan.completed / Math.max(1, plan.total)} />
        {plan.budget === 0 && <div className="muted">Set a weekly schedule to group activities into weeks.</div>}
        {plan.weeks.map((week, index) => (
          <details key={`${cert}-${index}`} open={index === active || undefined}>
            <summary>Week {index + 1} · {week.minutes} min · {week.items.filter((item) => item.done).length}/{week.items.length} complete</summary>
            {week.minutes > plan.budget && <div className="small muted">This activity needs more time than the weekly target.</div>}
            <ul className="col">
              {week.items.map((item) => (
                <li key={item.key} className="small">
                  <a href={item.href}>{item.title}</a> · {item.kind} · {item.minutes} min · {item.done ? 'Complete' : 'To do'}
                </li>
              ))}
            </ul>
          </details>
        ))}
        <div className="tiny muted">Progress uses successful lab attempts, three distinct questions answered per objective and one review of each card in a deck.</div>
      </section>
    </div>
  );
}
