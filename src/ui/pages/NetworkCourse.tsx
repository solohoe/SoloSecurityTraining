import { useLayoutEffect, useRef } from 'react';
import { certMap } from '../../data/objectives';
import { NETWORK_PLUS_OUTLINE, networkExercises, networkLessons } from '../../data/networkCourse';
import { studyTopics } from '../../data/studyTopics';
import { CATALOG } from '../../labs/catalog';

const domains = certMap('NETP').domains;
const objectives = domains.flatMap((domain) => domain.objectives);
const lessonHref = (id: string) => `#study/NETP/${id}`;

export function NetworkCourse({ objectiveId }: { objectiveId?: string }) {
  const heading = useRef<HTMLHeadingElement>(null);
  const index = Math.max(0, objectives.findIndex((objective) => objective.id === objectiveId));
  const objective = objectives[index];
  const domain = domains.find((item) => item.objectives.includes(objective))!;
  const lesson = networkLessons.get(objective.id)!;
  const exercise = networkExercises[domain.id];
  const labs = CATALOG.filter((lab) => lab.status === 'functional' && objective.labs.includes(lab.id));
  const exerciseLab = CATALOG.find((lab) => lab.id === exercise.lab && lab.status === 'functional')!;

  useLayoutEffect(() => {
    if (objectiveId) heading.current?.focus();
  }, [objectiveId]);

  return (
    <div className="study-course">
      <nav className="card col study-outline" aria-label="Network+ course outline">
        <h2>Network+ N10-009</h2>
        <a className="small" href={NETWORK_PLUS_OUTLINE} target="_blank" rel="noreferrer">CompTIA exam objectives ↗</a>
        <h3>Exam domains</h3>
        {domains.map((item) => (
          <a key={item.id} className={item === domain ? 'btn primary' : 'btn'}
            href={lessonHref(item.objectives[0].id)} aria-current={item === domain ? 'true' : undefined}>
            {item.title} · {item.weight}%
          </a>
        ))}
        <h3>Lessons in this domain</h3>
        {domain.objectives.map((item) => (
          <a key={item.id} className={item === objective ? 'btn primary' : 'btn'}
            href={lessonHref(item.id)} aria-current={item === objective ? 'page' : undefined}>
            {item.id} · {networkLessons.get(item.id)?.title}
          </a>
        ))}
      </nav>
      <article className="card study-lesson" aria-labelledby="study-lesson-title">
        <div className="small muted">Lesson {index + 1} of {objectives.length} · Objective {objective.id}</div>
        <h2 id="study-lesson-title" ref={heading} tabIndex={-1}>{lesson.title}</h2>
        {lesson.sections.map((section) => (
          <section key={section.title} className="study-topic">
            <h3>{section.title}</h3>
            <p>{section.text}</p>
          </section>
        ))}
        <section className="study-topic">
          <h3>Check your understanding</h3>
          <p>{lesson.check.question}</p>
          <details>
            <summary>Reveal answer</summary>
            <p>{lesson.check.answer}</p>
          </details>
        </section>
        <section className="study-topic">
          <h3>Practice objective {objective.id}</h3>
          <div className="row study-actions">
            <a className="btn" href={`#questions/NETP/${domain.id}/${objective.id}`}>Objective questions</a>
            <a className="btn" href="#flashcards/cert/NETP">Network+ flashcards</a>
          </div>
          {labs.length > 0 && <ul>
            {labs.map((lab) => <li key={lab.id}><a href={`#lab-${lab.id}`}>{lab.title}</a></li>)}
          </ul>}
        </section>
        <details className="study-topic">
          <summary>Domain exercise · {exercise.title}</summary>
          <ol>{exercise.tasks.map((task) => <li key={task}>{task}</li>)}</ol>
          <details>
            <summary>Reveal worked solution</summary>
            <ol>{exercise.solution.map((step) => <li key={step}>{step}</li>)}</ol>
          </details>
          <a href={`#lab-${exerciseLab.id}`}>Open related simulator lab · {exerciseLab.title}</a>
        </details>
        <details className="study-topic">
          <summary>More domain practice</summary>
          {studyTopics('NETP', domain.id).map((topic) => (
            <details key={topic.title} className="study-topic">
              <summary>{topic.title}</summary>
              <p>{topic.lesson}</p>
              <p>{topic.question}</p>
              <details>
                <summary>Reveal answer</summary>
                <p>{topic.answer}</p>
              </details>
            </details>
          ))}
          <div className="row study-actions">
            <a href={`#questions/NETP/${domain.id}`}>Domain questions</a>
            <a href="#questions/NETP/mock">Timed mock</a>
          </div>
        </details>
        <div className="row study-actions study-next">
          {index > 0 && <a className="btn" href={lessonHref(objectives[index - 1].id)}>Previous lesson</a>}
          {index + 1 < objectives.length
            ? <a className="btn primary" href={lessonHref(objectives[index + 1].id)}>Next lesson</a>
            : <a className="btn primary" href="#questions/NETP/mock">Take a timed mock</a>}
        </div>
      </article>
    </div>
  );
}
