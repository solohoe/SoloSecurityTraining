// Persistent data model. Everything is JSON-serialisable for IndexedDB and backup/restore.

import type { Topology } from '../engine/types';
import type { CertId, LearningMode, SessionEvent } from '../labs/types';
import type { TimerMode, TimerState } from './timer';

export const SCHEMA_VERSION = 1;

export type AttemptStatus = 'in-progress' | 'success' | 'failed' | 'abandoned' | 'expired';

export interface ValidationRecord {
  at: number;
  passed: number;
  total: number;
  failed: string[]; // task ids
}

export interface Attempt {
  id: string;
  labId: string;
  labVersion: number;
  attemptNo: number;
  seed: number;
  randomized: boolean;
  mode: LearningMode;
  timerMode: TimerMode;
  difficulty: string;
  startedAt: number;
  endedAt?: number;
  status: AttemptStatus;
  timer: TimerState;
  activeMs: number;
  elapsedMs: number;
  score?: number;
  objectivesPassed: string[];
  validations: ValidationRecord[];
  commands: { t: number; device: string; cmd: string }[];
  configChanges: { t: number; device: string; what: string }[];
  hintLevel: number; // highest progressive hint revealed (0-5)
  solutionViewed: boolean;
  topo: Topology;
  answers: Record<string, string>;
  events: SessionEvent[];
  reflection: string;
  summary?: string;
  /** AI tutor conversation for this attempt (0.24.0; absent on older attempts). */
  tutor?: { t: number; q: string; a: string; phase: 'during' | 'after' }[];
}

export interface ExternalCompletion {
  at: number;
  date: string;
  note: string;
}

export interface LabProgress {
  labId: string;
  reviewStage: number;
  dueAt?: number;
  external: ExternalCompletion[];
  notes: string;
}

export interface MasteryConfig {
  independentRequired: number;
  randomizedRequired: number;
  delayedReviewRequired: number;
  reviewMinDays: number;
  minAccuracy: number;
  requireReflection: boolean;
}

export interface Settings {
  theme: 'dark' | 'light';
  schedule: number[]; // hours Mon..Sun
  theoryPct: number;
  mastery: MasteryConfig;
  reviewIntervals: number[]; // days
  sidebarCollapsed: boolean;
  certVersions: Record<string, string>;
  lastStudy?: { cert: CertId; topic: string };
}

export interface Note {
  id: string;
  title: string;
  body: string;
  tags: string[];
  labIds: string[];
  createdAt: number;
  updatedAt: number;
}

export interface SandboxSnapshot {
  id: string;
  name: string;
  at: number;
  topo: Topology;
}

export interface Sandbox {
  id: string;
  name: string;
  topo: Topology;
  updatedAt: number;
  snapshots: SandboxSnapshot[];
  challenge?: SandboxChallenge;
}

export interface SandboxChallenge {
  startedAt: number;
  faults: { kind: string; desc: string; hint: string }[];
  baseline: { a: string; b: string; ip: string }[];
  hintsShown: number;
  revealed: boolean;
  solvedAt?: number;
  checks: number;
  snapshotId: string;
  evidence?: { from: string; to: string; initialFinding: string }[];
}

export interface Mistake {
  id: string;
  at: number;
  labId: string;
  attemptId: string;
  taskId: string;
  text: string;
  detail: string;
  explain: string;
  note: string;
}

export interface FlashCard {
  id: string;
  topic: string;
  front: string;
  back: string;
  custom?: boolean;
}

export interface FlashProgress {
  box: number; // Leitner box 0-5
  due: number;
  correct: number;
  wrong: number;
  lastAt?: number;
}

export interface SocProjectReport {
  summary: string;
  timeline: string;
  impact: string;
  recommendation: string;
  account: string;
  host: string;
  signInId: string;
  endpointId: string;
  firewallId: string;
  transfer: '' | 'blocked' | 'confirmed' | 'unknown';
  reviewed: number[];
}

export interface SocProjectRun {
  id: string;
  seed: number;
  startedAt: number;
  submittedAt?: number;
  report: SocProjectReport;
}

export interface AppData {
  schema: number;
  attempts: Attempt[];
  labs: Record<string, LabProgress>;
  settings: Settings;
  notes: Note[];
  sandboxes: Sandbox[];
  mistakes: Mistake[];
  customCards: FlashCard[];
  flash: Record<string, FlashProgress>;
  activity: Record<string, number>; // yyyy-mm-dd -> active minutes outside labs (e.g. flashcards)
  exams: ExamSession[]; // practical exam sessions (each section is a normal exam-mode lab attempt)
  projects: SocProjectRun[];
  quiz: QuizData; // question bank: practice answers and mock exam sittings
  tutor: TutorData; // academy-wide AI tutor conversation (0.25.0)
  cardNotes: Record<string, string>; // flashcard id -> what the learner wrote beside that card (0.30.0)
}

export interface TutorChatTurn {
  t: number;
  q: string;
  a: string;
  page: string; // where the question was asked (page title)
}
export interface TutorData {
  turns: TutorChatTurn[];
}

export interface QuizAnswer {
  qid: string;
  at: number;
  correct: boolean;
  mode: 'practice' | 'mock';
}
export interface MockSitting {
  id: string;
  cert: string;
  startedAt: number;
  deadline: number;
  endedAt?: number;
  qids: string[];
  answers: Record<string, number[]>; // qid -> chosen option indexes (in the shuffled order stored in `order`)
  order: Record<string, number[]>; // qid -> option permutation shown to the learner
  status: 'in-progress' | 'completed' | 'expired' | 'abandoned';
  score?: number;
}
export interface QuizData {
  answers: QuizAnswer[];
  mocks: MockSitting[];
}

export interface ExamSession {
  id: string;
  examId: string;
  startedAt: number;
  deadline: number; // overall time limit
  endedAt?: number;
  status: 'in-progress' | 'completed' | 'expired' | 'abandoned';
  sections: { area: string; labId: string; seed: number; attemptId?: string }[];
  score?: number;
  passed?: boolean;
}

export const DEFAULT_SETTINGS: Settings = {
  theme: 'dark',
  schedule: [2, 2, 2, 2, 4, 4, 4],
  theoryPct: 30,
  mastery: { independentRequired: 3, randomizedRequired: 1, delayedReviewRequired: 1, reviewMinDays: 1, minAccuracy: 80, requireReflection: true },
  reviewIntervals: [1, 3, 7, 14, 30, 60, 90],
  sidebarCollapsed: false,
  certVersions: {},
};

export function emptyData(): AppData {
  return { schema: SCHEMA_VERSION, attempts: [], labs: {}, settings: structuredClone(DEFAULT_SETTINGS), notes: [], sandboxes: [], mistakes: [], customCards: [], flash: {}, activity: {}, exams: [], projects: [], quiz: { answers: [], mocks: [] }, tutor: { turns: [] }, cardNotes: {} };
}

export function uid(prefix = 'id') {
  return `${prefix}-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 8)}`;
}

export function dayKey(t: number) {
  const d = new Date(t);
  return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')}`;
}
