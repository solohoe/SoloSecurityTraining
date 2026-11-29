import { BANK, QUESTION_BY_ID } from '../data/questions';
import { studyTopics } from '../data/studyTopics';
import { pickPractice, type Question } from './quiz';
import { certificationTopicId } from './studyResume';
import type { QuizAnswer } from './model';
import type { CertId } from '../labs/types';

const TOPIC_MAP = `
SECP 1.1 1.2 1.3|Choose the right control and explain zero trust
SECP 1.4|Use cryptography with the right trust model
SECP 2.1 2.2 2.4|Connect threat paths, signals and controls
SECP 2.3 2.5|Identify weakness classes from evidence
SECP 3.1 3.2|Compare architecture and access patterns
SECP 3.3 3.4|Protect data and practice recovery design
SECP 4.6|Trace identities from enrollment to offboarding
SECP 4.4 4.7 4.8 4.9|From telemetry to containment and recovery
SECP 4.1 4.2 4.3 4.5|Secure assets and validate weaknesses
SECP 5.2|Quantify risk and choose a response
SECP 5.1 5.3 5.4 5.5 5.6|Govern suppliers, audits and awareness
CYSA 1.1 1.2 1.3 1.5|Follow the evidence across SIEM, EDR and network telemetry
CYSA 1.4|Build a useful hunt and threat model
CYSA 2.2 2.4|CS0-004 application and supply-chain assessment
CYSA 2.1 2.3 2.5|Choose a scanning vantage and prioritize remediation
CYSA 3.1|Compare response frameworks and technique choices
CYSA 3.2 3.3|Run the response process from alert to corrective action
CYSA 4.1 4.2|Report evidence, impact and next decisions separately
GICSP G1.1|Follow a control loop
GICSP G1.2|Compare supervisory and safety functions
GICSP G1.3|Follow a control loop
GICSP G2.1 G2.2 G2.3 G2.4|Read protocol evidence and select protections
GICSP G3.1 G3.2 G3.3|Design zones, conduits and the industrial DMZ
GICSP G3.4|Model risk by process consequence
GICSP G4.1 G4.5|Harden and patch Windows and Linux in OT
GICSP G4.2 G4.3 G4.4|Protect Purdue levels by their function
GICSP G5.1 G5.2|Make operational risk decisions explicit
GICSP G5.3|Set up governance and recovery ownership
GRID R1.1|Build inventory from passive visibility
GRID R1.2|Baseline each plant mode
GRID R2.1 R2.3|Determine what a packet proves
GRID R2.2|Distinguish lossy collection from anomalous polling
GRID R3.1 R3.2 R3.3|Turn intelligence into a hunt
GRID R4.1|Preserve evidence while keeping the plant safe
GRID R4.2 R4.3|Select reversible containment with operations
GRID R5.1|Validate known-good recovery
GRID R5.2|Report consequences and verify corrective action
`;

const topicByObjective = new Map(TOPIC_MAP.trim().split('\n').flatMap((row) => {
  const [keys, title] = row.split('|');
  const [cert, ...objectives] = keys.split(' ');
  return objectives.map((objective) => [`${cert} ${objective}`, title] as const);
}));

export function questionStudyTopic(question: Question) {
  if (question.cert === 'NETP') return question.obj;
  const title = topicByObjective.get(`${question.cert} ${question.obj}`);
  return title && studyTopics(question.cert, question.domain).some((topic) => topic.title === title)
    ? certificationTopicId(question.domain, title) : undefined;
}

export function questionReviewHref(question: Question) {
  const topic = questionStudyTopic(question);
  return topic ? `#study/${question.cert}/${topic}/${question.id}` : undefined;
}

export function reviewQuestion(id: string | undefined, cert: CertId, filter: { objective?: string; domain?: string; topic?: string }) {
  const question = id ? QUESTION_BY_ID[id] : undefined;
  return question?.cert === cert && (filter.objective === undefined || question.obj === filter.objective)
    && (filter.domain === undefined || question.domain === filter.domain)
    && (filter.topic === undefined || questionStudyTopic(question) === filter.topic)
    ? question : undefined;
}

export const questionRetryHref = (question: Question) =>
  `#questions/${question.cert}/${question.domain}/${question.obj}/${question.id}`;

export function differentQuestion(missed: Question, answers: QuizAnswer[]) {
  return pickPractice(BANK.filter(({ id }) => id !== missed.id), answers, {
    cert: missed.cert, domain: missed.domain, obj: missed.obj,
  }, 1);
}
