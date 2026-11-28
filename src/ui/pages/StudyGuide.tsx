import { useMemo, useState } from 'react';
import { STUDY_ORDER, studyPlan, studyReadiness } from '../../core/study';
import { certMap, domainLabs } from '../../data/objectives';
import { lessonExplanations, lessonScenarios } from '../../data/studyLessons';
import { studyTopics } from '../../data/studyTopics';
import { CATALOG, CERTS } from '../../labs/catalog';
import type { CertId } from '../../labs/types';
import { useData } from '../../store/store';
import { Bar, fmtDate } from '../components/common';
import { NetworkCourse } from './NetworkCourse';

const EXAM_OUTLINES: Record<Exclude<CertId, 'NETP'>, string> = {
  SECP: 'https://assets.ctfassets.net/82ripq7fjls2/6TYWUym0Nudqa8nGEnegjG/0f9b974d3b1837fe85ab8e6553f4d623/CompTIA-Security-Plus-SY0-701-Exam-Objectives.pdf',
  CYSA: 'https://assets.ctfassets.net/82ripq7fjls2/7Jv57l5txHwf8jLAOsJLJy/fbd613435dca8013df644cc765d8f212/CompTIA_CySA__CS0-004_Exam_Objectives_2.0.pdf',
  GICSP: 'https://www.giac.org/certifications/global-industrial-cyber-security-professional-gicsp/',
  GRID: 'https://www.giac.org/certifications/response-industrial-defense-grid/',
};

export function StudyGuide({ networkObjective }: { networkObjective?: string }) {
  const [cert, setCert] = useState<CertId>(STUDY_ORDER[0]);
  const [view, setView] = useState<'lessons' | 'plan'>('lessons');
  const data = useData();
  const plan = useMemo(() => studyPlan(cert, data), [cert, data]);
  const status = useMemo(() => studyReadiness(cert, data, Date.now()), [cert, data]);
  const active = plan.weeks.findIndex((week) => week.items.some((item) => !item.done));
  const name = CERTS.find((item) => item.id === cert)!.name;
  return (
    <div className="col" style={{ gap: 12, maxWidth: 1100 }}>
      <h1>Study guide</h1>
      <div className="row" style={{ flexWrap: 'wrap' }}>
        {STUDY_ORDER.map((id) => (
          <button key={id} className={`btn ${id === cert ? 'primary' : ''}`} aria-pressed={id === cert}
            onClick={() => setCert(id)}>{CERTS.find((item) => item.id === id)!.name}</button>
        ))}
      </div>
      <div className="row study-actions" aria-label="Study guide views">
        <button className={view === 'lessons' ? 'btn primary' : 'btn'} aria-pressed={view === 'lessons'}
          onClick={() => setView('lessons')}>Lessons</button>
        <button className={view === 'plan' ? 'btn primary' : 'btn'} aria-pressed={view === 'plan'}
          onClick={() => setView('plan')}>Weekly plan &amp; readiness</button>
        {cert === 'NETP' && <a className="btn" href="#review-coach">Network+ Review Coach</a>}
      </div>
      {view === 'lessons' ? (cert === 'NETP' ? <NetworkCourse objectiveId={networkObjective} />
        : <CertificationLessons key={cert} cert={cert} name={name} />) : <>
      <section className="card col">
        <h2>Ready to book?</h2>
        <p className="small muted">Use this academy evidence to plan your next review. It cannot predict a certification result.</p>
        <div className="grid g4">
          <div className="stat"><div className="k">Question-bank readiness</div>
            <div className="v">{status.hasQuestionEvidence ? `${status.questionReadiness}%` : '—'}</div>
            <a className="small" href={`#questions/${cert}`}>Practice questions</a>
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
      </>}
    </div>
  );
}

function CertificationLessons({ cert, name }: { cert: Exclude<CertId, 'NETP'>; name: string }) {
  const map = certMap(cert);
  const domains = map.domains.filter((domain) => !domain.foundation);
  const [domainIndex, setDomainIndex] = useState(0);
  const domain = domains[domainIndex];
  const scenario = lessonScenarios.get(`${cert} ${domain.id}`);
  const topics = studyTopics(cert, domain.id);
  const practiceLabs = domainLabs(domain)
    .map((id) => CATALOG.find((lab) => lab.id === id && lab.status === 'functional'))
    .filter((lab) => lab !== undefined)
    .filter((lab) => !lab.id.startsWith('ETH-'))
    .slice(0, 3);

  const openLesson = (index: number) => {
    setDomainIndex(index);
    requestAnimationFrame(() => document.getElementById('study-lesson-title')?.focus());
  };

  return (
    <>
      <div className="study-course">
        <nav className="card col study-outline" aria-label={`${name} lesson outline`}>
          <h2>{name} lessons</h2>
          <a className="small" href={EXAM_OUTLINES[cert]} target="_blank" rel="noreferrer">Official exam outline ↗</a>
          {domains.map((item, index) => (
            <button key={item.id} className={index === domainIndex ? 'btn primary' : 'btn'}
              aria-current={index === domainIndex ? 'step' : undefined}
              onClick={() => openLesson(index)}>{item.title}</button>
          ))}
        </nav>
        <article key={domain.id} className="card study-lesson" aria-labelledby="study-lesson-title">
          <h2 id="study-lesson-title" tabIndex={-1}>{domain.title}</h2>
          {topics.map((topic) => (
            <section key={topic.title} className="study-topic">
              <h3>{topic.title}</h3>
              <p>{topic.lesson}</p>
              <details>
                <summary>Practice question</summary>
                <p>{topic.question}</p>
                <details>
                  <summary>Reveal answer</summary>
                  <p>{topic.answer}</p>
                </details>
              </details>
            </section>
          ))}
          <details className="study-topic">
            <summary>Objective summaries and practice sets</summary>
            {cert === 'CYSA' && <p className="small muted">
              These summaries and question sets use the academy’s earlier objective numbering.
            </p>}
            {domain.objectives.map((objective) => (
              <section key={objective.id} className="study-topic">
                <h3>{objective.id} · {objective.title}</h3>
                <p>{lessonExplanations.get(`${cert} ${objective.id}`)}</p>
                <a className="small" href={`#questions/${cert}/${domain.id}/${objective.id}`}>
                  Practice objective {objective.id}
                </a>
              </section>
            ))}
          </details>
          {scenario && <section className="study-topic">
            <h3>Worked example</h3>
            <p>{scenario.example}</p>
            <h3>Check your understanding</h3>
            <p>{scenario.question}</p>
            <details>
              <summary>Reveal answer</summary>
              <p>{scenario.answer}</p>
            </details>
          </section>}
          <section className="study-topic">
            <h3>Practice this lesson</h3>
            <div className="row study-actions">
              <a className="btn" href={`#questions/${cert}/${domain.id}`}>Domain questions</a>
              <a className="btn" href={`#flashcards/cert/${cert}`}>Study flashcards</a>
            </div>
            {practiceLabs.length > 0 && <ul>
              {practiceLabs.map((lab) => <li key={lab.id}><a href={`#lab-${lab.id}`}>{lab.title}</a></li>)}
            </ul>}
          </section>
          {domainIndex + 1 < domains.length && <button className="btn primary study-next"
            onClick={() => openLesson(domainIndex + 1)}>Next lesson · {domains[domainIndex + 1].title}</button>}
        </article>
      </div>
      <p className="small muted">{map.basis}</p>
    </>
  );
}
