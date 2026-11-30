import { useEffect, useRef, useState } from 'react';
import { update, useData } from '../store/store';
import { storageMode } from '../store/db';
import { Dashboard, Analytics } from './pages/Dashboard';
import { Checklist, Library, LearningPaths } from './pages/Curriculum';
import { LabPage } from './pages/LabPage';
import { NetworkSandbox } from './pages/Sandbox';
import { CertTracker, CommandLibrary, CyberSandbox, DailyTraining, Flashcards, KnowledgeBase, MistakeJournal, PracticalExams, ReviewQueue, Settings } from './pages/Pages';
import { QuestionBank } from './pages/QuestionBank';
import { StudyGuide } from './pages/StudyGuide';
import { CommandPractice } from './pages/CommandPractice';
import { Projects } from './pages/Projects';
import { Portfolio } from './pages/Portfolio';
import { ReviewCoach } from './pages/ReviewCoach';
import { OfflineStatus } from './components/OfflineStatus';
import { TutorDock } from './components/TutorDock';
import { ToastHost } from './components/common';
import { DialogHost } from './components/dialogs';
import { onSync, syncState } from '../store/cloud';

const NAV: { id: string; label: string; ico: string; tag?: string }[] = [
  { id: 'dashboard', label: 'Dashboard', ico: '◧' },
  { id: 'study', label: 'Study Guide', ico: '▤' },
  { id: 'daily', label: 'Daily Training', ico: '☀' },
  { id: 'paths', label: 'Learning Paths', ico: '⤳' },
  { id: 'library', label: 'Lab Library', ico: '▤' },
  { id: 'checklist', label: 'Master Lab Checklist', ico: '☑' },
  { id: 'sandbox', label: 'Network Sandbox', ico: '⌬' },
  { id: 'cyber', label: 'Cybersecurity Labs', ico: '⛨' },
  { id: 'exams', label: 'Practical Exams', ico: '⏱' },
  { id: 'questions', label: 'Question Bank', ico: '?' },
  { id: 'review-coach', label: 'Review Coach', ico: '↻' },
  { id: 'review', label: 'Review Queue', ico: '↻' },
  { id: 'certs', label: 'Certification Tracker', ico: '🎓' },
  { id: 'commands', label: 'Command Library', ico: '›_' },
  { id: 'flashcards', label: 'Flashcards', ico: '❏' },
  { id: 'mistakes', label: 'Mistake Journal', ico: '✎' },
  { id: 'kb', label: 'Knowledge Base', ico: '📓' },
  { id: 'projects', label: 'Projects', ico: '□' },
  { id: 'portfolio', label: 'Project Portfolio', ico: '🗂' },
  { id: 'analytics', label: 'Performance Analytics', ico: '📈' },
  { id: 'app-settings', label: 'Settings', ico: '⚙' },
];

function useRoute() {
  // #lab-NET-001-work -> lab/NET-001/work ; #checklist -> checklist (legacy #/x also accepted)
  const get = () => {
    const h = location.hash.replace(/^#\/?/, '') || 'dashboard';
    const m = h.match(/^lab[-/]([A-Z]{3}-\d{3})(?:[-/](work))?$/);
    return m ? `lab/${m[1]}${m[2] ? '/work' : ''}` : h;
  };
  const [r, setR] = useState(get);
  useEffect(() => {
    const f = () => setR(get());
    window.addEventListener('hashchange', f);
    return () => window.removeEventListener('hashchange', f);
  }, []);
  return r;
}

function Navigation({ current, onSelect }: { current: string; onSelect: (id: string) => void }) {
  return (
    <ul className="nav">
      {NAV.map((n) => (
        <li key={n.id}>
          <button className={current === n.id ? 'active' : ''} aria-current={current === n.id ? 'page' : undefined}
            onClick={() => onSelect(n.id)} title={n.label} aria-label={n.label}>
            <span className="ico" aria-hidden="true">{n.ico}</span><span className="lbl">{n.label}</span>{n.tag && <span className="tag">{n.tag}</span>}
          </button>
        </li>
      ))}
    </ul>
  );
}

export function App() {
  const data = useData();
  const route = useRoute();
  const [, setTick] = useState(0);
  const menu = useRef<HTMLDialogElement>(null);
  const [menuOpen, setMenuOpen] = useState(false);
  useEffect(() => onSync(() => setTick((x) => x + 1)), []);
  useEffect(() => { menu.current?.close(); }, [route]);
  useEffect(() => {
    const desktop = window.matchMedia('(min-width: 901px)');
    const closeOnDesktop = () => { if (desktop.matches) menu.current?.close(); };
    desktop.addEventListener('change', closeOnDesktop);
    return () => desktop.removeEventListener('change', closeOnDesktop);
  }, []);
  const sync = syncState();
  const parts = route.split('/');
  const collapsed = data.settings.sidebarCollapsed;
  useEffect(() => {
    document.documentElement.dataset.theme = data.settings.theme;
  }, [data.settings.theme]);
  const isWork = parts[0] === 'lab' && parts[2] === 'work';
  const current = parts[0] === 'lab' ? 'library' : parts[0] === 'command-practice' ? 'commands' : parts[0];
  const title = parts[0] === 'lab' ? parts[1] : NAV.find((n) => n.id === current)?.label ?? '';
  const selectPage = (id: string) => {
    menu.current?.close();
    location.hash = '#' + id;
  };

  let page;
  switch (parts[0]) {
    case 'study': page = <StudyGuide key={route} certification={parts[1]} topic={parts[2]} missedQuestion={parts[3]} />; break;
    case 'daily': page = <DailyTraining />; break;
    case 'paths': page = <LearningPaths />; break;
    case 'library': page = <Library />; break;
    case 'checklist': page = <Checklist />; break;
    case 'sandbox': page = <NetworkSandbox />; break;
    case 'cyber': page = <CyberSandbox />; break;
    case 'exams': page = <PracticalExams />; break;
    case 'questions': page = <QuestionBank key={route} initialCert={parts[1]} initialDomain={parts[2]} initialObjective={parts[3]} retryQuestion={parts[4]} />; break;
    case 'review-coach': page = <ReviewCoach />; break;
    case 'review': page = <ReviewQueue />; break;
    case 'certs': page = <CertTracker />; break;
    case 'commands': page = <CommandLibrary />; break;
    case 'command-practice': page = <CommandPractice />; break;
    case 'flashcards': page = <Flashcards key={route} initialTopic={parts[1]} initialCert={parts[2]} />; break;
    case 'mistakes': page = <MistakeJournal />; break;
    case 'kb': page = <KnowledgeBase />; break;
    case 'projects': page = <Projects key={route} runId={parts[1]} />; break;
    case 'portfolio': page = <Portfolio />; break;
    case 'analytics': page = <Analytics />; break;
    case 'app-settings': page = <Settings />; break;
    case 'lab': page = <LabPage labId={parts[1]} work={parts[2] === 'work'} />; break;
    default: page = <Dashboard />;
  }

  return (
    <div className={`app ${collapsed ? 'collapsed' : ''}`}>
      <aside className="sidebar" aria-label="Main navigation">
        <div className="brand"><span className="logo">CA</span><span className="lbl">Cyber Training Academy</span></div>
        <Navigation current={current} onSelect={selectPage} />
        <div style={{ marginTop: 'auto', padding: 10 }}>
          <button className="btn sm ghost" onClick={() => update((d) => ({ ...d, settings: { ...d.settings, sidebarCollapsed: !collapsed } }))} title="Collapse sidebar">{collapsed ? '»' : '« Collapse'}</button>
        </div>
      </aside>
      <main className="main">
        <div className="topbar">
          <button className="btn mobile-menu-button" aria-haspopup="dialog" aria-controls="mobile-navigation"
            aria-expanded={menuOpen} onClick={() => { menu.current?.showModal(); setMenuOpen(true); }}>
            <span aria-hidden="true">☰</span> Menu
          </button>
          <span className="title">{title}</span>
          <span className="spacer" />
          <OfflineStatus />
          {storageMode === 'memory' && <span className="badge b-bad" title="IndexedDB unavailable">Not saving – memory only</span>}
          {sync.state === 'local' && <span className="tiny muted" title={sync.msg || 'Progress is stored in this browser. Use Settings → backup to move it between devices.'}>Saved locally</span>}
          {sync.state === 'connecting' && <span className="tiny muted">Connecting sync…</span>}
          {sync.state === 'syncing' && <span className="tiny muted">Syncing…</span>}
          {sync.state === 'synced' && <span className="tiny" style={{ color: 'var(--accent)' }} title="Mirrored to your private store on this Claude artifact – available on your other devices">● Synced</span>}
          {sync.state === 'error' && <span className="badge b-bad" title={sync.msg}>Sync issue – saved locally</span>}
          <button className="btn sm" onClick={() => update((d) => ({ ...d, settings: { ...d.settings, theme: d.settings.theme === 'dark' ? 'light' : 'dark' } }))} aria-label="Toggle theme">{data.settings.theme === 'dark' ? '☾' : '☀'}</button>
        </div>
        <div className={`content ${isWork ? 'flush' : ''}`}>{page}</div>
      </main>
      <dialog id="mobile-navigation" className="mobile-navigation" ref={menu} aria-labelledby="mobile-navigation-title"
        onClose={() => setMenuOpen(false)} onClick={(event) => {
          if (event.target === event.currentTarget) menu.current?.close();
        }}>
        <div className="mobile-navigation-panel">
          <div className="brand"><span className="logo" aria-hidden="true">CA</span>
            <span className="grow" id="mobile-navigation-title">Cyber Training Academy</span>
            <button className="btn ghost" autoFocus onClick={() => menu.current?.close()}>Close</button>
          </div>
          <nav aria-label="Main navigation"><Navigation current={current} onSelect={selectPage} /></nav>
        </div>
      </dialog>
      <TutorDock route={route} title={title} />
      <ToastHost />
      <DialogHost />
    </div>
  );
}
