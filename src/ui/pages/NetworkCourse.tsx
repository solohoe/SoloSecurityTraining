import { useEffect, useLayoutEffect, useRef, useState } from 'react';
import { gradeLessonRecall, lessonRecallKey } from '../../core/lessonRecall';
import { certMap } from '../../data/objectives';
import { NETWORK_PLUS_OUTLINE, networkExercises, networkLessons } from '../../data/networkCourse';
import { studyTopics } from '../../data/studyTopics';
import { CATALOG } from '../../labs/catalog';
import { flush, getData, update, useData } from '../../store/store';
import { fmtDateTime } from '../components/common';

const domains = certMap('NETP').domains;
const objectives = domains.flatMap((domain) => domain.objectives);
const lessonHref = (id: string) => `#study/NETP/${id}`;

export function NetworkCourse({ objectiveId }: { objectiveId?: string }) {
  const data = useData();
  const [now, setNow] = useState(Date.now);
  useEffect(() => {
    const timer = window.setInterval(() => setNow(Date.now()), 15_000);
    return () => window.clearInterval(timer);
  }, []);
  const recall = objectives.flatMap(({ id }) => {
    const progress = data.flash[lessonRecallKey(id)];
    return progress ? [{ id, progress }] : [];
  });
  const due = recall.filter(({ progress }) => progress.due <= now)
    .sort((a, b) => a.progress.due - b.progress.due);
  const review = objectiveId === 'review';
  const next = objectives.find(({ id }) => !data.flash[lessonRecallKey(id)]);
  const nextDue = recall.reduce<number | undefined>((earliest, { progress }) =>
    earliest === undefined ? progress.due : Math.min(earliest, progress.due), undefined);

  return (
    <section className="net-course" aria-label="Network+ study course">
      <header className="net-course-head">
        <div>
          <div className="net-course-code">N10-009</div>
          <h2>Network+ Study Guide</h2>
          <p>{recall.length} of {objectives.length} lessons practiced</p>
        </div>
        <a className={review ? 'btn' : 'btn primary'} href={review ? lessonHref(next?.id ?? '1.1') : lessonHref('review')}>
          {review ? 'Back to lessons' : `Review due (${due.length})`}
        </a>
      </header>
      {review ? <ReviewSession due={due.map(({ id }) => id)} nextDue={nextDue} nextLesson={next?.id} />
        : <LessonBody objectiveId={objectiveId} />}
    </section>
  );
}

function LessonBody({ objectiveId }: { objectiveId?: string }) {
  const heading = useRef<HTMLHeadingElement>(null);
  const outline = useRef<HTMLDetailsElement>(null);
  const [mode, setMode] = useState<'learn' | 'recall' | 'apply'>('learn');
  const index = Math.max(0, objectives.findIndex((objective) => objective.id === objectiveId));
  const objective = objectives[index];
  const domain = domains.find((item) => item.objectives.includes(objective))!;
  const lesson = networkLessons.get(objective.id)!;

  useLayoutEffect(() => {
    if (objectiveId) heading.current?.focus();
  }, [objectiveId]);

  return (
    <>
      <details ref={outline} className="net-outline">
        <summary>Course outline <span>{domain.title} · {domain.weight}%</span></summary>
        <nav aria-label="Network+ course outline">
          {domains.map((item) => (
            <div key={item.id} className="net-outline-domain">
              <h3>{item.title} <span>{item.weight}%</span></h3>
              {item.objectives.map((chapter) => (
                <a key={chapter.id} href={lessonHref(chapter.id)}
                  aria-current={chapter.id === objective.id ? 'page' : undefined}
                  onClick={() => { if (outline.current) outline.current.open = false; }}>
                  <span>{chapter.id}</span> {networkLessons.get(chapter.id)?.title}
                </a>
              ))}
            </div>
          ))}
          <a className="small" href={NETWORK_PLUS_OUTLINE} target="_blank" rel="noreferrer">CompTIA exam objectives ↗</a>
        </nav>
      </details>
      <article className="card net-lesson" aria-labelledby="study-lesson-title">
        <header className="net-lesson-head">
          <div className="small muted">Lesson {index + 1} of {objectives.length} · Objective {objective.id}</div>
          <h2 id="study-lesson-title" ref={heading} tabIndex={-1}>{lesson.title}</h2>
          <div className="net-steps" aria-label="Lesson activities">
            {(['learn', 'recall', 'apply'] as const).map((step, position) => (
              <button key={step} type="button" aria-pressed={mode === step} onClick={() => setMode(step)}>
                <span aria-hidden="true">{position + 1}</span>{step === 'learn' ? 'Learn' : step === 'recall' ? 'Recall' : 'Apply'}
              </button>
            ))}
          </div>
        </header>

        {mode === 'learn' && <div className="net-lesson-body">
          {lesson.sections.map((section) => (
            <section className="net-reading" key={section.title}>
              <h3>{section.title}</h3>
              <p>{section.text}</p>
            </section>
          ))}
          <button className="btn primary" onClick={() => { setMode('recall'); heading.current?.focus(); }}>Try from memory</button>
        </div>}
        {mode === 'recall' && <div className="net-lesson-body">
          <RecallCard key={objective.id} id={objective.id} />
          <button className="btn" onClick={() => { setMode('apply'); heading.current?.focus(); }}>Apply this lesson</button>
        </div>}
        {mode === 'apply' && <div className="net-lesson-body"><LessonPractice objective={objective} domain={domain} /></div>}

        <footer className="net-lesson-footer">
          {index > 0 && <a className="btn" href={lessonHref(objectives[index - 1].id)}>Previous lesson</a>}
          {index + 1 < objectives.length
            ? <a className="btn" href={lessonHref(objectives[index + 1].id)}>Next lesson</a>
            : <a className="btn" href="#questions/NETP/mock">Take a timed mock</a>}
        </footer>
      </article>
    </>
  );
}

function RecallCard({ id, onNext }: { id: string; onNext?: () => void }) {
  const { check } = networkLessons.get(id)!;
  const [revealed, setRevealed] = useState(false);
  const [saving, setSaving] = useState(false);
  const [reviewAt, setReviewAt] = useState<number>();
  const answer = useRef<HTMLParagraphElement>(null);
  useLayoutEffect(() => { if (revealed) answer.current?.focus(); }, [revealed]);
  const grade = async (remembered: boolean) => {
    if (saving || reviewAt !== undefined) return;
    setSaving(true);
    const key = lessonRecallKey(id);
    update((data) => {
      const result = gradeLessonRecall(data.flash[key], remembered, Date.now());
      return { ...data, flash: { ...data.flash, [key]: result } };
    });
    try {
      await flush();
      setReviewAt(getData().flash[key].due);
    } finally {
      setSaving(false);
    }
  };

  return (
    <section className="net-recall">
      <h3>{onNext ? 'Recall from memory' : 'Close the notes and recall'}</h3>
      <p className="muted">Say your answer out loud or write it down before revealing the explanation.</p>
      <p className="net-prompt">{check.question}</p>
      <label className="f net-recall-response">Your answer (optional)
        <textarea rows={2} readOnly={revealed} />
      </label>
      {!revealed ? <button className="btn primary" onClick={() => setRevealed(true)}>Reveal answer</button> : <>
        <p className="net-answer" ref={answer} tabIndex={-1}>{check.answer}</p>
        {reviewAt === undefined ? <div className="row study-actions">
          <button className="btn" disabled={saving} onClick={() => grade(false)}>Need more practice</button>
          <button className="btn primary" disabled={saving} onClick={() => grade(true)}>I remembered</button>
        </div> : <div role="status" className="row study-actions">
          <span>Next review {fmtDateTime(reviewAt)}</span>
          {onNext && <button className="btn primary" onClick={onNext}>Continue review</button>}
        </div>}
      </>}
    </section>
  );
}

function ReviewSession({ due, nextDue, nextLesson }: { due: string[]; nextDue?: number; nextLesson?: string }) {
  const [active, setActive] = useState<string | undefined>(due[0]);
  const current = active ?? due[0];
  const heading = useRef<HTMLHeadingElement>(null);
  useLayoutEffect(() => { heading.current?.focus(); }, [current]);
  return (
    <article className="card net-lesson net-lesson-body">
      <h2 ref={heading} tabIndex={-1}>Spaced review</h2>
      {current ? <>
        <p className="small muted">Objective {current} · {networkLessons.get(current)!.title}</p>
        <RecallCard key={current} id={current} onNext={() => setActive(due.find((id) => id !== current))} />
        <a href={lessonHref(current)}>Open lesson notes</a>
      </> : <>
        <p>{nextDue ? `You’re caught up. Next review ${fmtDateTime(nextDue)}.` : 'Finish a Recall check to start building your review queue.'}</p>
        <a className="btn" href={lessonHref(nextLesson ?? '1.1')}>{nextLesson ? 'Continue learning' : 'Open course'}</a>
      </>}
    </article>
  );
}

function LessonPractice({ objective, domain }: { objective: typeof objectives[number]; domain: typeof domains[number] }) {
  const exercise = networkExercises[domain.id];
  const labs = CATALOG.filter((lab) => lab.status === 'functional' && objective.labs.includes(lab.id));
  return (
    <>
      <section className="net-reading">
        <h3>{exercise.title}</h3>
        <ol>{exercise.tasks.map((task) => <li key={task}>{task}</li>)}</ol>
        <details>
          <summary>Reveal worked solution</summary>
          <ol>{exercise.solution.map((step) => <li key={step}>{step}</li>)}</ol>
        </details>
        <p><a href={`#lab-${exercise.lab}`}>Open related simulator lab</a></p>
      </section>
      <section className="net-reading">
        <h3>Practice objective {objective.id}</h3>
        <div className="row study-actions">
          <a className="btn" href={`#questions/NETP/${domain.id}/${objective.id}`}>Objective questions</a>
          <a className="btn" href="#flashcards/cert/NETP">Network+ flashcards</a>
        </div>
        {labs.length > 0 && <ul>{labs.map((lab) => <li key={lab.id}><a href={`#lab-${lab.id}`}>{lab.title}</a></li>)}</ul>}
      </section>
      <details className="net-reading">
        <summary>More domain practice</summary>
        {studyTopics('NETP', domain.id).map((topic) => (
          <details key={topic.title} className="study-topic">
            <summary>{topic.title}</summary>
            <p>{topic.lesson}</p>
            <p>{topic.question}</p>
            <details><summary>Reveal answer</summary><p>{topic.answer}</p></details>
          </details>
        ))}
        <div className="row study-actions">
          <a href={`#questions/NETP/${domain.id}`}>Domain questions</a>
          <a href="#questions/NETP/mock">Timed mock</a>
        </div>
      </details>
    </>
  );
}
