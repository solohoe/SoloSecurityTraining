import { certMap, domainLabs } from '../../data/objectives';
import { certificationTopicId } from '../../core/studyResume';
import { questionRetryHref, reviewQuestion } from '../../core/questionReview';
import { certificationVocabulary } from '../../data/certificationVocabulary';
import { lessonExplanations, lessonScenarios } from '../../data/studyLessons';
import { studyTopics } from '../../data/studyTopics';
import { CATALOG } from '../../labs/catalog';
import type { CertId } from '../../labs/types';
import { StudyLibrary, StudySheet } from './StudyLibrary';
import { RecallCard, StudyReview, useStudyReview } from './StudyRecall';

type Certification = Exclude<CertId, 'NETP'>;
const OUTLINES: Record<Certification, string> = {
  SECP: 'https://assets.ctfassets.net/82ripq7fjls2/6TYWUym0Nudqa8nGEnegjG/0f9b974d3b1837fe85ab8e6553f4d623/CompTIA-Security-Plus-SY0-701-Exam-Objectives.pdf',
  CYSA: 'https://assets.ctfassets.net/82ripq7fjls2/7Jv57l5txHwf8jLAOsJLJy/fbd613435dca8013df644cc765d8f212/CompTIA_CySA__CS0-004_Exam_Objectives_2.0.pdf',
  GICSP: 'https://www.giac.org/certifications/global-industrial-cyber-security-professional-gicsp/',
  GRID: 'https://www.giac.org/certifications/response-industrial-defense-grid/',
};
const EXAMPLES: Record<Certification, string> = {
  SECP: 'zero trust or encryption', GICSP: 'PLC or Purdue',
  CYSA: 'SIEM or vulnerability', GRID: 'containment or historian',
};

export function CertificationCourse({ cert, name, selected, missedQuestion }: {
  cert: Certification; name: string; selected?: string; missedQuestion?: string;
}) {
  const map = certMap(cert);
  const libraryHref = `#study/${cert}`;
  const hrefFor = (id: string) => `${libraryHref}/${id}`;
  const groups = map.domains.filter(({ foundation }) => !foundation).map((domain) => ({
    ...domain,
    topics: studyTopics(cert, domain.id).map((topic) => {
      const vocabulary = certificationVocabulary.get(topic.title)!;
      const id = certificationTopicId(domain.id, topic.title);
      return {
        id,
        title: topic.title,
        href: hrefFor(id),
        check: { question: topic.question, answer: topic.answer },
        lesson: topic.lesson,
        domain,
        vocabulary,
        searchText: [topic.title, domain.title, topic.lesson, vocabulary.reminder,
          ...vocabulary.terms.flatMap(({ term, definition }) => [term, definition])].join(' ').toLowerCase(),
      };
    }),
  }));
  const sheets = groups.flatMap(({ topics }) => topics);
  const review = useStudyReview(cert, sheets);
  const index = sheets.findIndex(({ id }) => id === selected);
  const sheet = sheets[index];
  const missed = sheet ? reviewQuestion(missedQuestion, cert, { topic: sheet.id, domain: sheet.domain.id }) : undefined;
  const missedObjective = missed && sheet.domain.objectives.find(({ id }) => id === missed.obj);

  return (
    <section className="net-course" aria-label={`${name} study course`}>
      {selected === 'review' ? <StudyReview cert={cert} libraryHref={libraryHref} {...review} /> : sheet ? <>
        <StudySheet cert={cert} topic={sheet.id} libraryHref={libraryHref} label={sheet.domain.title} title={sheet.title} vocabulary={sheet.vocabulary}
          footer={<>
            {missed && <a className="btn primary" href={questionRetryHref(missed)}>Try a different question</a>}
            {index > 0 && <a className="btn" href={sheets[index - 1].href}>← Previous topic</a>}
            {index + 1 < sheets.length ? <a className={missed ? 'btn' : 'btn primary'} href={sheets[index + 1].href}>Next topic →</a>
              : <a className="btn" href={libraryHref}>All topics</a>}
          </>}>
          {missedObjective && <section className="net-reading">
            <h3>{missedObjective.title}</h3>
            <p>{lessonExplanations.get(`${cert} ${missedObjective.id}`)}</p>
          </section>}
          <details className="net-reading net-background">
            <summary>Read in more detail</summary>
            <section><p>{sheet.lesson}</p></section>
            {sheet.domain.objectives.map((objective) => (
              <section key={objective.id}>
                <h3>{objective.title}</h3>
                <p>{lessonExplanations.get(`${cert} ${objective.id}`)}</p>
              </section>
            ))}
          </details>
        </StudySheet>
        <details className="net-outline">
          <summary>Optional practice{review.due.length > 0 && <span>{review.due.length} due for review</span>}</summary>
          <div className="net-lesson-body">
            <RecallCard cert={cert} topic={sheet} />
            <a href={hrefFor('review')}>Open spaced review</a>
            <CertificationPractice cert={cert} domain={sheet.domain} />
          </div>
        </details>
      </> : <>
        <StudyLibrary name={name} exam={map.version} outline={OUTLINES[cert]} examples={EXAMPLES[cert]}
          groups={groups}
          action={<a className="net-library-review" href={hrefFor('review')}>
            Spaced review{review.due.length > 0 ? ` · ${review.due.length} due` : ''}
          </a>} />
        <p className="small muted">{map.basis}</p>
      </>}
    </section>
  );
}

function CertificationPractice({ cert, domain }: { cert: Certification; domain: ReturnType<typeof certMap>['domains'][number] }) {
  const scenario = lessonScenarios.get(`${cert} ${domain.id}`);
  const labs = domainLabs(domain).flatMap((id) => {
    const lab = CATALOG.find((entry) => entry.id === id && entry.status === 'functional' && !id.startsWith('ETH-'));
    return lab ? [lab] : [];
  }).slice(0, 3);

  return (
    <>
      {scenario && <section className="net-reading">
        <h3>Worked example</h3>
        <p>{scenario.example}</p>
        <details className="study-topic"><summary>Check your understanding</summary>
          <p>{scenario.question}</p>
          <details><summary>Reveal answer</summary><p>{scenario.answer}</p></details>
        </details>
      </section>}
      <section className="net-reading">
        <h3>Practice this domain</h3>
        {cert === 'CYSA' && <p className="small muted">The Question Bank uses the academy’s earlier CySA+ objective mapping.</p>}
        <div className="row study-actions">
          <a className="btn" href={`#questions/${cert}/${domain.id}`}>Domain questions</a>
          <a className="btn" href={`#flashcards/cert/${cert}`}>Study flashcards</a>
        </div>
        <details className="study-topic">
          <summary>Objective practice sets</summary>
          <ul>{domain.objectives.map((objective) => (
            <li key={objective.id}><a href={`#questions/${cert}/${domain.id}/${objective.id}`}>{objective.title}</a></li>
          ))}</ul>
        </details>
        {labs.length > 0 && <ul>{labs.map((lab) => <li key={lab.id}><a href={`#lab-${lab.id}`}>{lab.title}</a></li>)}</ul>}
      </section>
    </>
  );
}
