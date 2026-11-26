// Practical exams: a timed set of sections, each a real lab scenario in exam mode with its own seed.
// Sections are drawn at random from per-area pools, so every sitting is different.
import { CERT_MAPS, domainLabs } from '../data/objectives';
import { CATALOG, CERTS } from './catalog';
import type { CertId } from './types';

export interface ExamDef {
  id: string;
  title: string;
  status: 'functional' | 'planned';
  phase: number;
  passPct: number;
  minSectionPct: number;
  /** weight: optional relative section weight (e.g. official domain %); default equal weighting. */
  sections: { area: string; pool: string[]; weight?: number }[];
  blurb: string;
  /** Certification-aligned exam: sections are that cert's domains, pools come from the objective map. */
  cert?: CertId;
}

/** Labs that make good exam sections: functional, not a 2-hour capstone, and not beginner (unless nothing else). */
function examPool(ids: string[]): string[] {
  const metas = ids.map((id) => CATALOG.find((l) => l.id === id)!).filter((l) => l && l.status === 'functional' && l.module !== 'CAP');
  const harder = metas.filter((l) => l.difficulty !== 'Beginner');
  return (harder.length ? harder : metas).map((l) => l.id);
}

/** One practical exam per certification, built from the objective map (one section per exam domain). */
export const CERT_EXAMS: ExamDef[] = CERT_MAPS.map((m) => {
  const c = CERTS.find((x) => x.id === m.cert)!;
  const domains = m.domains.filter((d) => !d.foundation && examPool(domainLabs(d)).length);
  const weighted = domains.every((d) => d.weight);
  return {
    id: `PXC-${m.cert}`,
    title: `${c.name} (${m.version}) aligned practical`,
    status: 'functional',
    phase: 8,
    passPct: 80,
    minSectionPct: 50,
    cert: m.cert,
    blurb: `One randomized hands-on section per ${m.kind === 'academy' ? 'topic area' : 'exam domain'}, each drawn from the labs mapped to that ${m.kind === 'academy' ? 'area' : 'domain'}'s objectives.${weighted ? ' The overall score is weighted by the official domain weights.' : ' Sections are weighted equally.'} Your results are also shown per objective. This measures practical skill in the simulator only. It does not predict a certification result.`,
    sections: domains.map((d) => ({ area: `${d.id} ${d.title}`, pool: examPool(domainLabs(d)), weight: weighted ? d.weight : undefined })),
  };
});

export const EXAMS: ExamDef[] = [
  {
    id: 'PXN-001',
    title: 'Network engineer practical exam',
    status: 'functional',
    phase: 2,
    passPct: 80,
    minSectionPct: 50,
    blurb: 'Five randomized hands-on sections across switching/wireless, routing, IPv6, services/security and troubleshooting/installation. Each section is a full lab scenario in exam mode (no hints, auto-graded).',
    sections: [
      { area: 'Switching & wireless', pool: ['NET-013', 'ADV-007', 'ADV-008', 'ADV-006', 'NET-022', 'NET-024'] },
      { area: 'Routing', pool: ['ADV-002', 'NET-010', 'ADV-003'] },
      { area: 'IPv6', pool: ['ADV-004', 'ADV-005', 'ADV-016', 'ADV-017', 'ADV-018'] },
      { area: 'Services & security', pool: ['ADV-011', 'ADV-009', 'ADV-013', 'NET-017', 'NET-021', 'NET-023', 'NET-025'] },
      { area: 'Troubleshooting & installation', pool: ['ADV-012', 'NET-020', 'ADV-010', 'NET-026'] },
    ],
  },
  {
    id: 'PXL-001',
    title: 'Linux administrator practical exam',
    status: 'functional',
    phase: 3,
    passPct: 80,
    minSectionPct: 50,
    blurb: 'Five randomized hands-on sections on a simulated Ubuntu server: files and permissions, accounts and sudo, services and scheduling, logs and scripting, hardening and troubleshooting.',
    sections: [
      { area: 'Files & permissions', pool: ['LNX-002', 'LNX-004'] },
      { area: 'Users & privilege', pool: ['LNX-003', 'LNX-005'] },
      { area: 'Services & scheduling', pool: ['LNX-008', 'LNX-011'] },
      { area: 'Logs & scripting', pool: ['LNX-009', 'LNX-010', 'LNX-012'] },
      { area: 'Hardening & troubleshooting', pool: ['LNX-007', 'LNX-013', 'LNX-014', 'LNX-015'] },
    ],
  },
  {
    id: 'PXW-001',
    title: 'Windows and Active Directory practical exam',
    status: 'functional',
    phase: 3,
    passPct: 80,
    minSectionPct: 50,
    blurb: 'Five randomized hands-on sections on simulated Windows Server / Windows 11 hosts and an AD domain: local security, directory administration, Group Policy, logs and authentication, and hardening and assessment.',
    sections: [
      { area: 'Local Windows security', pool: ['WIN-001', 'WIN-002', 'WIN-010'] },
      { area: 'Directory administration', pool: ['WIN-005', 'WIN-006', 'WIN-007', 'WIN-012'] },
      { area: 'Group Policy', pool: ['WIN-008', 'WIN-009'] },
      { area: 'Logs & authentication', pool: ['WIN-011', 'WIN-013'] },
      { area: 'Hardening & assessment', pool: ['WIN-014', 'WIN-015'] },
    ],
  },
  {
    id: 'PXS-001',
    title: 'Security administrator practical exam',
    status: 'functional',
    phase: 4,
    passPct: 80,
    minSectionPct: 50,
    blurb: 'Five randomized hands-on sections across the security fundamentals module: access control, network defense, cryptography and PKI, vulnerability management and hardening, and resilience.',
    sections: [
      { area: 'Access control', pool: ['SEC-003', 'SEC-004', 'SEC-009', 'SEC-013', 'SEC-021'] },
      { area: 'Network defense', pool: ['SEC-005', 'SEC-006', 'SEC-007', 'SEC-008'] },
      { area: 'Cryptography & PKI', pool: ['SEC-010', 'SEC-011', 'SEC-012'] },
      { area: 'Vulnerability management & hardening', pool: ['SEC-014', 'SEC-015', 'SEC-016', 'SEC-017'] },
      { area: 'Resilience', pool: ['SEC-018', 'SEC-019'] },
    ],
  },
  {
    id: 'PXE-001',
    title: 'Ethical hacking / assessment practical exam',
    status: 'functional',
    phase: 4,
    passPct: 80,
    minSectionPct: 50,
    blurb: 'Five randomized hands-on sections covering an authorized assessment end to end: scoping and discovery, scanning and enumeration, web-application testing, findings and scoring, and remediation and validation. All work is against isolated, in-scope training hosts.',
    sections: [
      { area: 'Scoping & discovery', pool: ['ETH-001', 'ETH-002'] },
      { area: 'Scanning & enumeration', pool: ['ETH-003', 'ETH-004', 'ETH-005', 'ETH-006'] },
      { area: 'Web application testing', pool: ['ETH-008', 'ETH-009', 'ETH-010'] },
      { area: 'Findings & scoring', pool: ['ETH-007', 'ETH-011', 'ETH-012'] },
      { area: 'Remediation & validation', pool: ['ETH-013', 'ETH-014', 'ETH-015'] },
    ],
  },
  {
    id: 'PXI-001',
    title: 'ICS cybersecurity defense assessment',
    status: 'functional',
    phase: 5,
    passPct: 80,
    minSectionPct: 50,
    blurb: 'Five randomized hands-on sections on a simulated plant: identify components and architecture, observe and analyse industrial protocols, harden protocol servers, segment IT/OT and build an IDMZ, and enforce a Modbus DPI policy and passive inventory. Read-only and safety-first rules apply throughout.',
    sections: [
      { area: 'Components & architecture', pool: ['ICS-001', 'ICS-002', 'ICS-005'] },
      { area: 'Industrial communications', pool: ['ICS-003', 'ICS-004', 'ICS-006', 'ICS-017'] },
      { area: 'Secure protocols', pool: ['ICS-007'] },
      { area: 'Segmentation & IDMZ', pool: ['ICS-008', 'ICS-009', 'ICS-018', 'ICS-020'] },
      { area: 'Policy & inventory', pool: ['ICS-010', 'ICS-011', 'ICS-019'] },
    ],
  },
  {
    id: 'PXO-001',
    title: 'SOC analyst investigation',
    status: 'functional',
    phase: 6,
    passPct: 80,
    minSectionPct: 50,
    blurb: 'Five randomized hands-on sections in a simulated SOC: SIEM search and log analysis, identity and authentication investigations, e-mail and IOC analysis, endpoint and network detection, and response (timeline, ATT&CK, containment, reporting).',
    sections: [
      { area: 'SIEM & log analysis', pool: ['SOC-002', 'SOC-003', 'SOC-005'] },
      { area: 'Identity investigations', pool: ['SOC-004', 'SOC-006', 'SOC-007', 'SOC-008'] },
      { area: 'E-mail & IOCs', pool: ['SOC-009', 'SOC-010', 'SOC-011'] },
      { area: 'Endpoint & network detection', pool: ['SOC-012', 'SOC-013', 'SOC-014', 'SOC-015'] },
      { area: 'Response', pool: ['SOC-016', 'SOC-017', 'SOC-018', 'SOC-019'] },
    ],
  },
  {
    id: 'PXG-001',
    title: 'OT detection and response practical (GRID-style)',
    status: 'functional',
    phase: 7,
    passPct: 80,
    minSectionPct: 50,
    blurb: 'Five randomized hands-on sections on industrial defence: passive OT monitoring and inventory, OT incident investigation with IT/OT correlation, the industrial IR plan with tested isolation and golden-image recovery, plant defence under attack, and IT-side containment. Safety-first rules apply throughout: operators restore the process through the HMI and nothing scans or writes to controllers.',
    sections: [
      { area: 'OT monitoring & inventory', pool: ['ICS-012', 'ICS-011', 'ICS-006', 'ICS-016', 'ICS-017'] },
      { area: 'OT incident investigation', pool: ['ICS-013'] },
      { area: 'IR planning & recovery', pool: ['ICS-014'] },
      { area: 'Plant defence', pool: ['ICS-015', 'ICS-010'] },
      { area: 'IT-side response', pool: ['SOC-018', 'SOC-020'] },
    ],
  },
  {
    id: 'PXF-001',
    title: 'Final cross-domain practical exam',
    status: 'functional',
    phase: 7,
    passPct: 80,
    minSectionPct: 50,
    blurb: 'The academy final: six randomized sections, one per domain, drawn from the hardest labs – network troubleshooting and design, Linux and Windows administration, security engineering, authorized assessment, SOC investigation, and industrial defence. Every section is a full lab in exam mode.',
    sections: [
      { area: 'Networking', pool: ['ADV-015', 'ADV-014', 'NET-020'] },
      { area: 'Systems (Linux & Windows)', pool: ['LNX-015', 'WIN-015', 'WIN-009'] },
      { area: 'Security engineering', pool: ['SEC-020', 'SEC-017', 'SEC-006'] },
      { area: 'Assessment', pool: ['ETH-015', 'ETH-014'] },
      { area: 'SOC investigation', pool: ['SOC-020', 'SOC-018'] },
      { area: 'Industrial defence', pool: ['ICS-015', 'ICS-013', 'CAP-002'] },
    ],
  },
];
EXAMS.push(...CERT_EXAMS);
export const examById = (id: string) => EXAMS.find((e) => e.id === id);
