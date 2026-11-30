import { BUILTIN_CARDS } from '../data/flashcards';
import { certMap } from '../data/objectives';
import { BANK } from '../data/questions';
import { CATALOG } from '../labs/catalog';
import type { CertId } from '../labs/types';
import type { AppData } from './model';
import { certReadiness, MOCK, objectiveStats, readiness } from './quiz';
import { labRows } from './progress';

export const STUDY_ORDER: readonly CertId[] = ['NETP', 'SECP', 'GICSP', 'CYSA', 'GRID'];

const DECKS: Record<CertId, Record<string, string[]>> = {
  NETP: { '1.0': ['Subnetting', 'Cloud Concepts'], '2.0': ['VLANs', 'Routing', 'Wireless', 'Physical Installation'], '3.0': ['DHCP', 'DNS'], '4.0': ['Layer 2 Security'], '5.0': ['Troubleshooting'] },
  SECP: { '1.0': ['CIA', 'Crypto'], '2.0': ['Vuln Mgmt'], '3.0': ['Firewalls'], '4.0': ['Access Control'], '5.0': ['Risk', 'Compliance'] },
  GICSP: { G1: ['OT Principles', 'Purdue'], G2: ['Modbus', 'DNP3 & IEC 104'], G3: ['IEC 62443 Design'], G4: ['OT Remote Access'], G5: ['SIS & Safety'] },
  CYSA: { '1.0': ['SIEM', 'EDR', 'Hunting'], '2.0': ['Vuln Mgmt'], '3.0': ['Incident Response'], '4.0': ['Reporting'] },
  GRID: { R1: ['Asset Inventory'], R2: ['DNP3 & IEC 104'], R3: ['OT Anomaly Detection', 'ICS Threat Intel'], R4: ['OT Incident Response', 'OT Defense'], R5: ['OT IR Planning'] },
};

const EXTRA_CERT_DECKS: Record<CertId, string[]> = {
  NETP: [
    'Networking', 'Ports', 'Layer 1', 'IPv6', 'IPv6 Services', 'IPv6 Security',
    'IPv6 Troubleshooting', 'STP', 'EtherChannel', 'OSPF', 'OSPFv3', 'HSRP', 'NAT',
    'Network Operations', 'Network Security', 'Segmentation', 'ACLs', 'VPN', 'Traffic Analysis', 'Design',
  ],
  SECP: [
    'Security Controls', 'Threats & Mitigations', 'Security Architecture', 'Security Operations',
    'Governance', 'PKI', 'Hashing', 'Identity', 'MFA', 'Hardening', 'Backups', 'Third Parties',
    'Assessment', 'Incident Response', 'Phishing', 'Logs', 'Segmentation', 'IDS',
  ],
  GICSP: [
    'ICS Components', 'SCADA', 'Polling', 'OPC UA', 'ICS Firewall', 'IDMZ', 'IEC 62443',
    'Asset Inventory', 'OT Incident Response', 'OT IR Planning', 'OT Defense',
  ],
  CYSA: [
    'SOC Analysis', 'Traffic Analysis', 'Timeline', 'IOC', 'ATT&CK', 'Email Headers',
    'Event IDs', 'CVSS', 'Vuln Scanning', 'Remediation', 'Validation', 'SOC',
  ],
  GRID: ['Modbus', 'OPC UA', 'OT Remote Access', 'ICS Firewall', 'SIS & Safety', 'Timeline'],
};

export function certificationDecks(cert: CertId) {
  return new Set([...Object.values(DECKS[cert]).flat(), ...EXTRA_CERT_DECKS[cert]]);
}

export interface StudyItem {
  key: string;
  title: string;
  href: string;
  minutes: number;
  kind: 'Lab' | 'Questions' | 'Flashcards';
  done: boolean;
}

function completedLabs(data: AppData) {
  return new Set(data.attempts.filter((attempt) => attempt.status === 'success').map((attempt) => attempt.labId));
}

export function studyPlan(cert: CertId, data: AppData) {
  const budget = Math.round(data.settings.schedule.reduce((total, hours) => total + (Number.isFinite(hours) ? Math.max(0, hours) : 0), 0) * 60);
  const done = completedLabs(data);
  const uniqueAnswers = [...new Map(data.quiz.answers.map((answer) => [answer.qid, answer])).values()];
  const stats = objectiveStats(BANK, uniqueAnswers);
  const seenLabs = new Set<string>();
  const items: StudyItem[] = [];
  const domains = certMap(cert).domains.filter((domain) => !domain.foundation);
  for (const domain of domains) {
    for (const objective of domain.objectives) {
      const answered = stats.get(`${cert}|${objective.id}`)?.answered ?? 0;
      items.push({
        key: `obj-${objective.id}`, title: `${objective.id} ${objective.title}`, minutes: 10,
        href: `#questions/${cert}/${domain.id}/${objective.id}`, kind: 'Questions', done: answered >= 3,
      });
      for (const lab of CATALOG.filter((entry) => objective.labs.includes(entry.id) && entry.status === 'functional')) {
        if (seenLabs.has(lab.id)) continue;
        seenLabs.add(lab.id);
        items.push({
          key: lab.id, title: `${lab.id} ${lab.title}`, minutes: lab.durationMin,
          href: `#lab-${lab.id}`, kind: 'Lab', done: done.has(lab.id),
        });
      }
    }
    for (const deck of DECKS[cert][domain.id] ?? []) {
      const cards = BUILTIN_CARDS.filter((card) => card.topic === deck);
      if (!cards.length) continue;
      items.push({
        key: `deck-${deck}`, title: deck, minutes: Math.ceil(cards.length / 2),
        href: `#flashcards/${encodeURIComponent(deck)}`, kind: 'Flashcards',
        done: cards.every((card) => (data.flash[card.id]?.correct ?? 0) + (data.flash[card.id]?.wrong ?? 0) > 0),
      });
    }
  }
  const weeks: { minutes: number; items: StudyItem[] }[] = [];
  if (budget > 0) {
    for (const item of items) {
      let week = weeks.at(-1);
      if (!week || week.minutes + item.minutes > budget) {
        week = { minutes: 0, items: [] };
        weeks.push(week);
      }
      week.items.push(item);
      week.minutes += item.minutes;
    }
  }
  return { budget, weeks, total: items.length, completed: items.filter((item) => item.done).length };
}

export function studyReadiness(cert: CertId, data: AppData, now: number) {
  const done = completedLabs(data);
  const labs = new Set(certMap(cert).domains.filter((domain) => !domain.foundation).flatMap((domain) => domain.objectives.flatMap((objective) => objective.labs)));
  const rows = new Map(labRows(data, now).map((row) => [row.id, row.status]));
  const scores = readiness(cert, BANK, data, (id) => rows.get(id) ?? 'not-started');
  const mocks = data.quiz.mocks.filter((sitting) => sitting.cert === cert && sitting.score !== undefined
    && (sitting.status === 'completed' || sitting.status === 'expired'))
    .sort((a, b) => (b.endedAt ?? b.startedAt) - (a.endedAt ?? a.startedAt)).slice(0, 3);
  const practical = data.exams.filter((sitting) => sitting.examId === `PXC-${cert}` && sitting.score !== undefined
    && (sitting.status === 'completed' || sitting.status === 'expired'))
    .sort((a, b) => (b.endedAt ?? b.startedAt) - (a.endedAt ?? a.startedAt))[0];
  return {
    questionReadiness: certReadiness(cert, scores), hasQuestionEvidence: scores.some((score) => (score.questions?.answered ?? 0) >= 2),
    mocks, mockTarget: MOCK[cert].target, practical, labTotal: labs.size,
    labDone: [...labs].filter((id) => done.has(id)).length,
  };
}
