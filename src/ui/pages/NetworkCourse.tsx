import { certMap } from '../../data/objectives';
import { questionRetryHref, reviewQuestion } from '../../core/questionReview';
import { NETWORK_PLUS_OUTLINE, networkExercises, networkLessons } from '../../data/networkCourse';
import { networkTerms } from '../../data/networkTerms';
import { studyTopics } from '../../data/studyTopics';
import { CATALOG } from '../../labs/catalog';
import { StudyLibrary, StudySheet } from './StudyLibrary';
import { RecallCard, StudyReview, useStudyReview } from './StudyRecall';

const domains = certMap('NETP').domains;
const objectives = domains.flatMap((domain) => domain.objectives);
const lessonHref = (id: string) => `#study/NETP/${id}`;
const libraryHref = '#study/NETP';
const groups = domains.map((domain) => ({
  ...domain,
  topics: domain.objectives.map(({ id, title }) => {
    const lesson = networkLessons.get(id)!;
    const { terms, reminder } = networkTerms.get(id)!;
    return {
      id,
      reference: id,
      title: lesson.title,
      href: lessonHref(id),
      searchText: [id, domain.title, title, lesson.title, reminder, ...terms.flatMap(({ term, definition }) => [term, definition])]
        .join(' ').toLowerCase(),
    };
  }),
}));
const recallTopics = [...networkLessons.values()];

export function NetworkCourse({ objectiveId, missedQuestion }: { objectiveId?: string; missedQuestion?: string }) {
  const review = useStudyReview('NETP', recallTopics);
  return (
    <section className="net-course" aria-label="Network+ study course">
      {objectiveId === 'review' ? <StudyReview cert="NETP" libraryHref={libraryHref} {...review} />
        : objectiveId && networkLessons.has(objectiveId)
          ? <LessonBody objectiveId={objectiveId} missedQuestion={missedQuestion} dueCount={review.due.length} />
          : <><ExamAtAGlance /><StudyLibrary name="Network+" exam="COMPTIA · N10-009" groups={groups} outline={NETWORK_PLUS_OUTLINE}
            examples="DNS, VLAN or subnet mask"
            action={<a className="net-library-review" href={lessonHref('review')}>
              Spaced review{review.due.length > 0 ? ` · ${review.due.length} due` : ''}
            </a>} /></>}
    </section>
  );
}

function LessonBody({ objectiveId, missedQuestion, dueCount }: { objectiveId: string; missedQuestion?: string; dueCount: number }) {
  const index = objectives.findIndex((objective) => objective.id === objectiveId);
  const objective = objectives[index];
  const domain = domains.find((item) => item.objectives.includes(objective))!;
  const lesson = networkLessons.get(objective.id)!;
  const vocabulary = networkTerms.get(objective.id)!;
  const missed = reviewQuestion(missedQuestion, 'NETP', { objective: objective.id, domain: domain.id });

  return (
    <>
      <StudySheet cert="NETP" topic={objective.id} libraryHref={libraryHref} label={`${domain.title} · ${objective.id}`} title={lesson.title}
        vocabulary={vocabulary} footer={<>
          {missed && <a className="btn primary" href={questionRetryHref(missed)}>Try a different question</a>}
          {index > 0 && <a className="btn" href={lessonHref(objectives[index - 1].id)}>← Previous topic</a>}
          {index + 1 < objectives.length
            ? <a className={missed ? 'btn' : 'btn primary'} href={lessonHref(objectives[index + 1].id)}>Next topic →</a>
            : <a className="btn" href={libraryHref}>All topics</a>}
        </>}>
        <details className="net-reading net-background">
          <summary>Read in more detail</summary>
          {lesson.sections.map((section) => (
            <section key={section.title}>
              <h3>{section.title}</h3><p>{section.text}</p>
            </section>
          ))}
        </details>
      </StudySheet>
      <details className="net-outline">
        <summary>Optional practice{dueCount > 0 && <span>{dueCount} due for review</span>}</summary>
        <div className="net-lesson-body">
          <RecallCard cert="NETP" topic={lesson} />
          <a href={lessonHref('review')}>Open spaced review</a>
          <LessonPractice objective={objective} domain={domain} />
          <a href={NETWORK_PLUS_OUTLINE} target="_blank" rel="noreferrer">CompTIA exam objectives ↗</a>
        </div>
      </details>
    </>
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

/** Exam facts and a study route through the academy (0.27.0). Facts follow CompTIA's published N10-009 details. */
function ExamAtAGlance() {
  const weights = domains.map((d) => `${d.id} ${d.title} ${d.weight}%`);
  return (
    <details className="card col exam-glance" style={{ gap: 6, marginBottom: 12 }}>
      <summary><b>Network+ N10-009 exam at a glance</b> <span className="small muted">· format, domains and how to prepare here</span></summary>
      <ul className="small" style={{ margin: '8px 0 0', paddingInlineStart: 18, display: 'grid', gap: 4 }}>
        <li><b>Format:</b> up to 90 questions, multiple choice and performance-based (PBQs: hands-on tasks such as configuring or troubleshooting), 90 minutes.</li>
        <li><b>Passing score:</b> 720 on a scale of 100–900. CompTIA recommends A+ level knowledge and about 9–12 months of networking experience.</li>
        <li><b>Domains:</b> {weights.join(' · ')}.</li>
        <li><b>Check before booking:</b> confirm N10-009 is still the current version and the details above on comptia.org (exam details can change).</li>
      </ul>
      <div className="small"><b>How to prepare in this academy</b></div>
      <ol className="small" style={{ margin: 0, paddingInlineStart: 18, display: 'grid', gap: 4 }}>
        <li>Read each topic below and write notes with <b>✎ Write notes</b>. Do the knowledge check and the spaced review.</li>
        <li>Study the Network+ <a href="#flashcards/cert/NETP">flashcards</a> daily: ports, standards, the 7 troubleshooting steps, PoE and STP.</li>
        <li>Practise in the <a href="#questions/NETP">Question Bank</a>, then use “only questions I got wrong”.</li>
        <li>Do the NET and ADV <a href="#library">labs</a>: they are your PBQ practice (configuring, subnetting, troubleshooting).</li>
        <li>Take timed <a href="#questions/NETP/mock">mock exams</a> until you consistently score 80% or more, then check <a href="#review-coach">Review Coach</a> and the PXC-NETP <a href="#exams">practical exam</a>.</li>
      </ol>
    </details>
  );
}
