import { useMemo, useState } from 'react';
import { certMap } from '../../data/objectives';
import { networkReview } from '../../core/reviewCoach';
import { labById } from '../../labs/catalog';
import { FUNCTIONAL } from '../../labs';
import { scenarioFor, useData } from '../../store/store';

export function ReviewCoach() {
  const data = useData();
  const [selected, setSelected] = useState('');
  const plan = useMemo(() => networkReview(data, selected || undefined), [data, selected]);
  if (!plan) return null;
  const { objective, domain, lab, deck, misses, recent, current, prior } = plan;
  const attempt = lab?.latest && data.attempts.find((entry) => entry.labId === lab.id && entry.validations.at(-1) === lab.latest);
  const weakTask = attempt && FUNCTIONAL[attempt.labId] && lab?.latest?.failed[0]
    ? scenarioFor(attempt).tasks.find((task) => task.id === lab.latest!.failed[0]) : undefined;
  return (
    <div className="col" style={{ gap: 12, maxWidth: 900 }}>
      <h1>Network+ Review Coach</h1>
      <label className="f">Objective<select value={selected} onChange={(event) => setSelected(event.target.value)}>
        <option value="">Recommended focus</option>
        {certMap('NETP').domains.flatMap((item) => item.objectives).map((item) => <option key={item.id} value={item.id}>{item.id} {item.title}</option>)}
      </select></label>
      <section className="card col">
        <h2>{objective.id} {objective.title}</h2>
        <div className="small muted">30-minute review session</div>
        <p className="small">{plan.score ? `${misses} missed out of ${recent.length} recent answers${lab?.failed ? ` and ${lab.failed} unmet checks in ${lab.id}` : ''}.`
          : 'Start with this objective to gather more review evidence.'}</p>
        <ol className="col">
          <li><a href={`#questions/NETP/${domain.id}/${objective.id}`}>Practice this objective</a> · 7 min</li>
          <li>{lab ? <a href={`#lab-${lab.id}`}>{lab.id} {labById(lab.id)?.title}</a> : <a href="#sandbox">Try an unseen troubleshooting drill</a>} · 18 min
            {weakTask && <div className="small muted">Focus on the check you missed: {weakTask.text}</div>}</li>
          <li><a href={`#flashcards/${encodeURIComponent(deck)}`}>{deck} flashcards</a> · 5 min</li>
        </ol>
        <div className="small muted">Spend the lab block on one task. Resume the lab later if you need more time.</div>
      </section>
      <section className="card col">
        <h2>Progress on this objective</h2>
        <div className="small">{current === null ? 'Answer practice questions to establish a baseline.'
          : prior === null ? `Recent question accuracy: ${current}%`
          : `Question accuracy: ${prior}% over the preceding answers, ${current}% over the latest answers.`}</div>
        {lab?.latest && <div className="small">{lab.id}: {lab.previous && `${lab.previous.passed}/${lab.previous.total} checks in the previous attempt → `}
          {lab.latest.passed}/{lab.latest.total} checks in the latest attempt.</div>}
      </section>
      <div className="row"><a href="#study">Study Guide</a><a href="#sandbox">Unseen troubleshooting drills</a></div>
    </div>
  );
}
