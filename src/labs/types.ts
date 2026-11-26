import type { Topology } from '../engine/types';

export type Difficulty = 'Beginner' | 'Intermediate' | 'Advanced' | 'Expert';
export type EnvType = 'browser-sim' | 'real-vm' | 'real-container' | 'external-guided';
export type LearningMode = 'guided' | 'practice' | 'challenge' | 'exam';
export type CertId = 'NETP' | 'SECP' | 'CYSA' | 'GICSP' | 'GRID';
export type ModuleId = 'NET' | 'ADV' | 'LNX' | 'WIN' | 'SEC' | 'SOC' | 'ETH' | 'ICS' | 'CAP';

export interface LabMeta {
  id: string;
  version: number;
  title: string;
  module: ModuleId;
  difficulty: Difficulty;
  prereqs: string[];
  durationMin: number;
  objectives: string[];
  certs: CertId[];
  env: EnvType;
  status: 'functional' | 'planned';
  phase: number;
  completion: string; // measurable completion requirement
}

export interface SessionEvent {
  t: number;
  device: string; // device id
  kind: 'ping' | 'traceroute' | 'connect';
  dst: string;
  ok: boolean;
}

export interface CheckCtx {
  topo: Topology;
  answers: Record<string, string>;
  events: SessionEvent[];
}

export interface CheckResult {
  pass: boolean;
  detail: string;
}

export interface Task {
  id: string;
  text: string;
  challengeText?: string; // shown in challenge/exam mode instead of text (less prescriptive)
  explain: string; // concept behind the objective, used by the mistake journal
  check: (ctx: CheckCtx) => CheckResult;
}

export interface AnswerField {
  id: string;
  label: string;
  placeholder?: string;
  options?: string[];
}

export interface GuidedStep {
  title: string;
  body: string;
  device?: string; // hostname
  cmd?: string;
  expect?: string;
}

export interface Scenario {
  seed: number;
  brief: string;
  topology: Topology;
  tasks: Task[];
  answers: AnswerField[];
  guided: GuidedStep[];
  hints: [string, string, string, string, string]; // conceptual, diagnostic, area, command, solution
  solution: string;
  examMinutes: number;
  /** Devices whose console the learner may open (default: all). Others are "remote" hosts. */
  consoleDevices?: string[];
  /** Hide addressing details in the GUI properties panel so the learner must use commands. */
  hideDetails?: boolean;
  /** Short parameter summary shown in attempt history (e.g. assigned subnet). */
  summary?: string;
  /** Test-only reference solver: proves the generated scenario is solvable. */
  solve: (topo: Topology) => { topo: Topology; answers: Record<string, string>; events: SessionEvent[] };
}

export interface FunctionalLab {
  meta: LabMeta;
  concept: string;
  takeaways: string[];
  related: string[];
  canonicalSeed: number;
  generate: (seed: number, mode: LearningMode) => Scenario;
}
