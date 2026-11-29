import { useEffect, useLayoutEffect, useRef, useState } from 'react';
import { gradeLessonRecall, lessonRecallKey } from '../../core/lessonRecall';
import type { CertId } from '../../labs/types';
import { flush, getData, update, useData } from '../../store/store';
import { fmtDateTime } from '../components/common';

export interface RecallTopic {
  id: string;
  title: string;
  check: { question: string; answer: string };
}

export function useStudyReview(cert: CertId, topics: readonly RecallTopic[]) {
  const data = useData();
  const [now, setNow] = useState(Date.now);
  useEffect(() => {
    const timer = window.setInterval(() => setNow(Date.now()), 15_000);
    return () => window.clearInterval(timer);
  }, []);
  const recall = topics.flatMap((topic) => {
    const progress = data.flash[lessonRecallKey(topic.id, cert)];
    return progress ? [{ topic, due: progress.due }] : [];
  }).sort((a, b) => a.due - b.due);
  return {
    due: recall.filter(({ due }) => due <= now).map(({ topic }) => topic),
    nextDue: recall[0]?.due,
    next: topics.find(({ id }) => !data.flash[lessonRecallKey(id, cert)]),
  };
}

export function RecallCard({ cert, topic, onNext }: { cert: CertId; topic: RecallTopic; onNext?: () => void }) {
  const { id, check } = topic;
  const [revealed, setRevealed] = useState(false);
  const [saving, setSaving] = useState(false);
  const [reviewAt, setReviewAt] = useState<number>();
  const answer = useRef<HTMLParagraphElement>(null);
  useLayoutEffect(() => { if (revealed) answer.current?.focus(); }, [revealed]);
  const grade = async (remembered: boolean) => {
    if (saving || reviewAt !== undefined) return;
    setSaving(true);
    const key = lessonRecallKey(id, cert);
    update((data) => {
      const result = gradeLessonRecall(data.flash[key], remembered, Date.now());
      return { ...data, flash: { ...data.flash, [key]: result } };
    });
    const due = getData().flash[key].due;
    try {
      await flush();
      setReviewAt(due);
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

export function StudyReview({ cert, due, nextDue, next, libraryHref }: {
  cert: CertId; due: RecallTopic[]; nextDue?: number; next?: RecallTopic; libraryHref: string;
}) {
  const [active, setActive] = useState<RecallTopic | undefined>(due[0]);
  const current = active ?? due[0];
  const heading = useRef<HTMLHeadingElement>(null);
  useLayoutEffect(() => { heading.current?.focus(); }, [current?.id]);
  return (
    <>
      <a className="net-back" href={libraryHref}>← All topics</a>
      <article className="card net-lesson net-lesson-body">
        <h2 ref={heading} tabIndex={-1}>Spaced review</h2>
        {current ? <>
          <p className="small muted">{current.title}</p>
          <RecallCard key={current.id} cert={cert} topic={current} onNext={() => setActive(due.find(({ id }) => id !== current.id))} />
          <a href={`${libraryHref}/${current.id}`}>Open study sheet</a>
        </> : <>
          <p>{nextDue ? `You’re caught up. Next review ${fmtDateTime(nextDue)}.` : 'Finish a recall question to start building your review queue.'}</p>
          <a className="btn" href={next ? `${libraryHref}/${next.id}` : libraryHref}>{next ? 'Continue studying' : 'Browse topics'}</a>
        </>}
      </article>
    </>
  );
}
