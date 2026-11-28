import { useLayoutEffect, useRef, useState, type ReactNode } from 'react';
import type { CertId } from '../../labs/types';
import { flush, update } from '../../store/store';

interface TopicGroup {
  id: string;
  title: string;
  weight?: number | null;
  topics: { id: string; reference?: string; title: string; href: string; searchText: string }[];
}

interface Vocabulary {
  reminder: string;
  terms: readonly { term: string; definition: string }[];
}

function useStudyHeading() {
  const heading = useRef<HTMLHeadingElement>(null);
  useLayoutEffect(() => {
    heading.current?.closest('.content')?.scrollTo(0, 0);
    heading.current?.focus({ preventScroll: true });
  }, []);
  return heading;
}

export function StudyLibrary({ name, exam, groups, outline, examples, action }: {
  name: string;
  exam: string;
  groups: TopicGroup[];
  outline: string;
  examples: string;
  action?: ReactNode;
}) {
  const [query, setQuery] = useState('');
  const heading = useStudyHeading();
  const words = query.toLowerCase().trim().split(/\s+/).filter(Boolean);
  const matches = groups.map((group) => ({
    ...group,
    topics: group.topics.filter(({ searchText }) => words.every((word) => searchText.includes(word))),
  })).filter((group) => group.topics.length);

  return (
    <>
      <header className="net-library-head">
        <div>
          <div className="net-course-code">{exam}</div>
          <h2 ref={heading} tabIndex={-1}>{name} Study Library</h2>
          <p>Pick a topic, or look up a term like {examples}.</p>
        </div>
        {action}
      </header>
      <form className="net-library-search" role="search" onSubmit={(event) => event.preventDefault()}>
        <label htmlFor="net-topic-search">Find a topic or term</label>
        <input id="net-topic-search" type="search" value={query} onChange={(event) => setQuery(event.target.value)} />
        {query && <button className="btn" type="button" onClick={() => setQuery('')}>Clear</button>}
      </form>
      {matches.length ? <div className="net-modules">
        {matches.map((group) => (
          <section key={group.id} className="net-module">
            <header><h3>{group.title}</h3>{group.weight != null && <span>{group.weight}% of exam</span>}</header>
            <ul>
              {group.topics.map(({ id, reference, title, href }) => (
                <li key={id}><a href={href}>
                  <span>{reference && <span className="net-topic-id">{reference}</span>}{title}</span>
                  <span className="net-topic-arrow" aria-hidden="true">→</span>
                </a></li>
              ))}
            </ul>
          </section>
        ))}
      </div> : <p role="status">No topics match “{query.trim()}”. Try a shorter term.</p>}
      <a className="small" href={outline} target="_blank" rel="noreferrer">Official exam objectives ↗</a>
    </>
  );
}

export function StudySheet({ cert, topic, libraryHref, label, title, vocabulary, children, footer }: {
  cert: CertId;
  topic: string;
  libraryHref: string;
  label: string;
  title: string;
  vocabulary: Vocabulary;
  children: ReactNode;
  footer: ReactNode;
}) {
  const heading = useStudyHeading();
  useLayoutEffect(() => {
    update((data) => data.settings.lastStudy?.cert === cert && data.settings.lastStudy.topic === topic ? data : ({
      ...data, settings: { ...data.settings, lastStudy: { cert, topic } },
    }));
    void flush();
  }, [cert, topic]);
  return (
    <>
      <a className="net-back" href={libraryHref}>← All topics</a>
      <article className="net-sheet" aria-labelledby="study-lesson-title">
        <header className="net-sheet-head">
          <div className="net-course-code">{label}</div>
          <h2 id="study-lesson-title" ref={heading} tabIndex={-1}>{title}</h2>
        </header>
        <div className="net-sheet-body">
          <aside className="net-memory">
            <h3>Remember this</h3>
            <p>{vocabulary.reminder}</p>
          </aside>
          <section className="net-term-cards">
            <h3>Key terms</h3>
            <dl>
              {vocabulary.terms.map(({ term, definition }) => (
                <div key={term}><dt>{term}</dt><dd>{definition}</dd></div>
              ))}
            </dl>
          </section>
          {children}
        </div>
        <footer className="net-lesson-footer">{footer}</footer>
      </article>
    </>
  );
}
