// Objective-level certification mapping (Phase 8, v0.13.0).
// Each certification is broken into its exam domains and objectives, and every objective lists the labs
// that practise it. Objectives with no lab are kept on purpose: the tracker shows them as gaps
// (theory / flashcards only) instead of hiding them.
//
// Accuracy notes (shown in the UI):
// - Network+ N10-009 and Security+ SY0-701: official domain names, weights and objective numbering.
// - CySA+ CS0-004: the four V4 domains and weights (34/26/24 from CompTIA; 16% from the draft objectives).
//   Objective-level V4 numbering was not verified, so objectives use the CS0-003 wording grouped under
//   the V4 domains. Check the official CS0-004 objectives PDF.
// - GICSP and GRID: GIAC publishes outcome statements, not numbered objectives. These are academy topic
//   areas aligned to those statements, not GIAC's own wording.
// Labs only map to a certification they are tagged with in the catalog (tests/objectives.test.ts).

import type { CertId } from '../labs/types';

export interface CertObjective {
  id: string;
  title: string;
  labs: string[];
}
export interface CertDomain {
  id: string;
  title: string;
  /** Exam weight in percent (official, where published). */
  weight?: number;
  /** Prerequisite skills that are not an exam objective. Excluded from exams and weighting. */
  foundation?: boolean;
  objectives: CertObjective[];
}
export interface CertMap {
  cert: CertId;
  version: string;
  kind: 'official' | 'official-domains' | 'academy';
  basis: string;
  domains: CertDomain[];
}

const o = (id: string, title: string, labs: string[] = []): CertObjective => ({ id, title, labs });

export const CERT_MAPS: CertMap[] = [
  {
    cert: 'NETP',
    version: 'N10-009',
    kind: 'official',
    basis: 'Official N10-009 domains, weights and objective numbering.',
    domains: [
      {
        id: '1.0', title: 'Networking Concepts', weight: 23, objectives: [
          o('1.1', 'Explain concepts related to the OSI reference model', ['NET-003', 'NET-019', 'NET-004']),
          o('1.2', 'Compare and contrast networking appliances, applications and functions', ['NET-006', 'NET-018', 'NET-017', 'ADV-013']),
          o('1.3', 'Summarize cloud concepts and connectivity options', ['NET-025']),
          o('1.4', 'Explain common networking ports, protocols, services and traffic types', ['NET-019', 'NET-015', 'NET-016', 'NET-018']),
          o('1.5', 'Compare and contrast transmission media and transceivers', ['NET-001']),
          o('1.6', 'Compare and contrast network topologies, architectures and types', ['NET-006', 'ADV-014', 'ADV-015', 'CAP-001']),
          o('1.7', 'Given a scenario, use appropriate IPv4 network addressing', ['NET-002', 'NET-005', 'NET-004', 'ADV-003']),
          o('1.8', 'Summarize evolving use cases for modern network environments (incl. IPv6)', ['ADV-004', 'ADV-005', 'ADV-016']),
        ],
      },
      {
        id: '2.0', title: 'Network Implementation', weight: 20, objectives: [
          o('2.1', 'Explain characteristics of routing technologies', ['NET-007', 'NET-009', 'ADV-001', 'ADV-002', 'ADV-003', 'ADV-005', 'ADV-010', 'NET-017']),
          o('2.2', 'Given a scenario, configure switching technologies and features', ['NET-011', 'NET-012', 'NET-013', 'NET-014', 'ADV-006', 'ADV-008', 'NET-021', 'NET-022']),
          o('2.3', 'Given a scenario, select and configure wireless devices and technologies', ['NET-024']),
          o('2.4', 'Explain important factors of physical installations', ['NET-026']),
        ],
      },
      {
        id: '3.0', title: 'Network Operations', weight: 19, objectives: [
          o('3.1', 'Explain the purpose of organizational processes and procedures', ['ADV-014', 'NET-020']),
          o('3.2', 'Given a scenario, use network monitoring technologies', ['NET-019', 'ADV-012']),
          o('3.3', 'Explain disaster recovery (DR) concepts', ['ADV-010']),
          o('3.4', 'Given a scenario, implement IPv4 and IPv6 network services', ['NET-015', 'ADV-011', 'NET-016', 'ADV-016', 'NET-023']),
          o('3.5', 'Compare and contrast network access and management methods', ['ADV-013']),
        ],
      },
      {
        id: '4.0', title: 'Network Security', weight: 14, objectives: [
          o('4.1', 'Explain the importance of basic network security concepts', ['ADV-013', 'ADV-014', 'NET-017']),
          o('4.2', 'Summarize various types of attacks and their impact to the network', ['NET-021', 'NET-022', 'NET-023']),
          o('4.3', 'Given a scenario, apply network security features, defense techniques and solutions', ['NET-018', 'ADV-009', 'ADV-014', 'ADV-007', 'NET-013', 'CAP-001', 'NET-021', 'ADV-017', 'NET-022', 'NET-023']),
        ],
      },
      {
        id: '5.0', title: 'Network Troubleshooting', weight: 24, objectives: [
          o('5.1', 'Explain the troubleshooting methodology', ['NET-004', 'NET-010', 'NET-020', 'ADV-015', 'ADV-018']),
          o('5.2', 'Given a scenario, troubleshoot common cabling and physical interface issues', ['NET-001', 'NET-008', 'ADV-012']),
          o('5.3', 'Given a scenario, troubleshoot common issues with network services', ['NET-014', 'NET-015', 'NET-016', 'ADV-011', 'ADV-002', 'ADV-018', 'NET-023']),
          o('5.4', 'Given a scenario, troubleshoot common performance issues', ['ADV-012', 'ADV-007']),
          o('5.5', 'Given a scenario, use the appropriate tool or protocol to solve networking issues', ['NET-003', 'NET-010', 'NET-016', 'NET-019', 'LNX-006', 'WIN-003', 'ADV-018']),
        ],
      },
    ],
  },
  {
    cert: 'SECP',
    version: 'SY0-701',
    kind: 'official',
    basis: 'Official SY0-701 domains, weights and objective numbering.',
    domains: [
      {
        id: '1.0', title: 'General Security Concepts', weight: 12, objectives: [
          o('1.1', 'Compare and contrast various types of security controls', ['SEC-002', 'SEC-005', 'SEC-017']),
          o('1.2', 'Summarize fundamental security concepts (CIA, AAA, zero trust)', ['SEC-002', 'SEC-003', 'SEC-009', 'SEC-013']),
          o('1.3', 'Explain the importance of change management processes and the impact to security', ['SEC-017', 'WIN-008', 'WIN-009']),
          o('1.4', 'Explain the importance of using appropriate cryptographic solutions', ['SEC-010', 'SEC-011', 'SEC-012', 'ADV-013', 'LNX-007']),
        ],
      },
      {
        id: '2.0', title: 'Threats, Vulnerabilities and Mitigations', weight: 22, objectives: [
          o('2.1', 'Compare and contrast common threat actors and motivations', ['SEC-001']),
          o('2.2', 'Explain common threat vectors and attack surfaces', ['SOC-009', 'ETH-002', 'ETH-004', 'SEC-014']),
          o('2.3', 'Explain various types of vulnerabilities', ['SEC-015', 'ETH-005', 'ETH-008', 'ETH-009', 'ETH-010']),
          o('2.4', 'Given a scenario, analyze indicators of malicious activity', ['SEC-008', 'LNX-015', 'SOC-009', 'NET-021', 'NET-022', 'NET-023']),
          o('2.5', 'Explain the purpose of mitigation techniques used to secure the enterprise', ['SEC-003', 'SEC-007', 'SEC-017', 'LNX-014', 'WIN-014', 'ADV-009', 'NET-018']),
        ],
      },
      {
        id: '3.0', title: 'Security Architecture', weight: 18, objectives: [
          o('3.1', 'Compare and contrast security implications of different architecture models', ['ADV-014', 'SEC-007', 'CAP-001']),
          o('3.2', 'Given a scenario, apply security principles to secure enterprise infrastructure', ['SEC-005', 'SEC-006', 'SEC-009', 'NET-017', 'ADV-013', 'LNX-013', 'WIN-010', 'CAP-001', 'ADV-017', 'NET-022']),
          o('3.3', 'Compare and contrast concepts and strategies to protect data', ['SEC-010', 'SEC-011', 'LNX-004', 'WIN-002']),
          o('3.4', 'Explain the importance of resilience and recovery in security architecture', ['SEC-018', 'SEC-019']),
        ],
      },
      {
        id: '4.0', title: 'Security Operations', weight: 28, objectives: [
          o('4.1', 'Given a scenario, apply common security techniques to computing resources', ['LNX-007', 'LNX-008', 'LNX-014', 'WIN-008', 'WIN-009', 'WIN-014', 'SEC-017']),
          o('4.2', 'Explain the security implications of proper hardware, software and data asset management', ['SEC-001', 'ETH-002']),
          o('4.3', 'Explain various activities associated with vulnerability management', ['SEC-014', 'SEC-015', 'ETH-003', 'ETH-013']),
          o('4.4', 'Explain security alerting and monitoring concepts and tools', ['SEC-008', 'LNX-015']),
          o('4.5', 'Given a scenario, modify enterprise capabilities to enhance security', ['SEC-005', 'SEC-006', 'NET-018', 'ADV-009', 'LNX-013', 'WIN-010', 'NET-021', 'NET-023']),
          o('4.6', 'Given a scenario, implement and maintain identity and access management', ['LNX-003', 'LNX-005', 'WIN-001', 'WIN-004', 'WIN-005', 'WIN-006', 'WIN-007', 'WIN-012', 'SEC-003', 'SEC-004', 'SEC-013', 'ETH-007', 'ETH-011', 'SEC-021', 'ICS-020']),
          o('4.7', 'Explain the importance of automation and orchestration related to secure operations', ['WIN-008', 'WIN-012', 'LNX-011']),
          o('4.8', 'Explain appropriate incident response activities', ['SEC-020', 'LNX-015']),
          o('4.9', 'Given a scenario, use data sources to support an investigation', ['LNX-009', 'SOC-009']),
        ],
      },
      {
        id: '5.0', title: 'Security Program Management and Oversight', weight: 20, objectives: [
          o('5.1', 'Summarize elements of effective security governance', ['SEC-004', 'WIN-015']),
          o('5.2', 'Explain elements of the risk management process', ['SEC-001', 'SEC-020']),
          o('5.3', 'Explain the processes associated with third-party risk assessment and management', ['SEC-021', 'ICS-020']),
          o('5.4', 'Summarize elements of effective security compliance', ['SEC-021']),
          o('5.5', 'Explain types and purposes of audits and assessments', ['ETH-001', 'ETH-002', 'ETH-003', 'ETH-004', 'ETH-005', 'ETH-015', 'WIN-015', 'SEC-014', 'SEC-021']),
          o('5.6', 'Given a scenario, implement security awareness practices', ['SOC-009']),
        ],
      },
      {
        id: 'F', title: 'Foundations (prerequisite skills, not an exam objective)', foundation: true, objectives: [
          o('F.1', 'Linux filesystem and file management used throughout the security labs', ['LNX-001', 'LNX-002']),
        ],
      },
    ],
  },
  {
    cert: 'CYSA',
    version: 'CS0-004 (V4)',
    kind: 'official-domains',
    basis: 'V4 domain names and weights (34/26/24 published by CompTIA; 16% from the draft objectives). Objectives use CS0-003 wording grouped under the V4 domains – verify against the official CS0-004 objectives.',
    domains: [
      {
        id: '1.0', title: 'Security Operations', weight: 34, objectives: [
          o('1.1', 'Explain the importance of system and network architecture concepts in security operations', ['NET-019', 'LNX-009', 'LNX-014', 'WIN-011', 'WIN-014', 'WIN-015', 'SOC-001']),
          o('1.2', 'Given a scenario, analyze indicators of potentially malicious activity', ['SOC-003', 'SOC-004', 'SOC-005', 'SOC-006', 'SOC-007', 'SOC-008', 'SOC-012', 'SOC-013', 'SOC-014', 'WIN-013', 'SEC-008', 'ADV-012']),
          o('1.3', 'Given a scenario, use appropriate tools or techniques to determine malicious activity', ['SOC-001', 'SOC-002', 'SOC-009', 'SOC-010', 'SOC-011', 'LNX-010', 'LNX-012', 'NET-019', 'SEC-006']),
          o('1.4', 'Compare and contrast threat-intelligence and threat-hunting concepts', ['SOC-011', 'SOC-015', 'ICS-016']),
          o('1.5', 'Explain the importance of efficiency and process improvement in security operations', ['LNX-012', 'SOC-002']),
        ],
      },
      {
        id: '2.0', title: 'Vulnerability Management', weight: 26, objectives: [
          o('2.1', 'Given a scenario, implement vulnerability scanning methods and concepts', ['ETH-001', 'ETH-002', 'ETH-003', 'ETH-004', 'SEC-014']),
          o('2.2', 'Given a scenario, analyze output from vulnerability assessment tools', ['ETH-005', 'ETH-006', 'ETH-008', 'SEC-015']),
          o('2.3', 'Given a scenario, analyze data to prioritize vulnerabilities', ['SEC-016', 'ETH-012']),
          o('2.4', 'Given a scenario, recommend controls to mitigate attacks and software vulnerabilities', ['ETH-007', 'ETH-008', 'ETH-009', 'ETH-010', 'ETH-013']),
          o('2.5', 'Explain concepts related to vulnerability response, handling and management', ['ETH-013', 'ETH-014', 'SEC-020', 'LNX-015']),
        ],
      },
      {
        id: '3.0', title: 'Incident Response and Management', weight: 24, objectives: [
          o('3.1', 'Explain concepts related to attack methodology frameworks', ['SOC-017']),
          o('3.2', 'Given a scenario, perform incident response activities', ['SOC-013', 'SOC-016', 'SOC-018', 'SOC-020', 'LNX-015', 'CAP-002']),
          o('3.3', 'Explain the preparation and post-incident activity phases of the incident management life cycle', ['SOC-019', 'SOC-020']),
        ],
      },
      {
        id: '4.0', title: 'Reporting and Communication', weight: 16, objectives: [
          o('4.1', 'Explain the importance of vulnerability management reporting and communication', ['ETH-015', 'SEC-020']),
          o('4.2', 'Explain the importance of incident response reporting and communication', ['SOC-019', 'CAP-002']),
        ],
      },
    ],
  },
  {
    cert: 'GICSP',
    version: 'GICSP',
    kind: 'academy',
    basis: 'Academy topic areas aligned to GIAC’s published GICSP outcome statements (GIAC does not publish numbered objectives).',
    domains: [
      {
        id: 'G1', title: 'ICS components and architecture', objectives: [
          o('G1.1', 'Identify PLCs, HMIs, historians, engineering workstations and field devices', ['ICS-001']),
          o('G1.2', 'Describe SCADA and DCS architectures and data flow', ['ICS-002']),
          o('G1.3', 'Place assets in the Purdue reference model', ['ICS-005']),
        ],
      },
      {
        id: 'G2', title: 'Industrial communications and protocols', objectives: [
          o('G2.1', 'Explain HMI-to-PLC polling, registers and coils', ['ICS-003']),
          o('G2.2', 'Analyse Modbus TCP traffic and function codes', ['ICS-006']),
          o('G2.3', 'Compare DNP3 and OPC UA security features', ['ICS-007', 'ICS-017']),
          o('G2.4', 'Analyse DNP3 and IEC 60870-5-104 traffic', ['ICS-017']),
        ],
      },
      {
        id: 'G3', title: 'Zones, conduits and the industrial DMZ', objectives: [
          o('G3.1', 'Build and address cell, control and supervisory networks', ['ICS-004']),
          o('G3.2', 'Segment IT and OT with zones and conduits', ['ICS-008', 'CAP-001', 'ICS-018']),
          o('G3.3', 'Design an industrial DMZ (historian replica, jump host, no direct IT-OT path)', ['ICS-009', 'CAP-001', 'ICS-020']),
          o('G3.4', 'Assign target security levels (ISA/IEC 62443 SL-T) to zones', ['ICS-018']),
        ],
      },
      {
        id: 'G4', title: 'Access control, hardening and monitoring', objectives: [
          o('G4.1', 'Harden industrial protocol servers', ['ICS-007']),
          o('G4.2', 'Enforce industrial firewall and function-code (DPI) policy', ['ICS-010', 'CAP-001', 'ICS-019']),
          o('G4.3', 'Maintain a passively collected asset inventory', ['ICS-011']),
          o('G4.4', 'Physical security and safety instrumented systems', ['ICS-019']),
          o('G4.5', 'Secure third-party remote access', ['ICS-020']),
        ],
      },
      {
        id: 'G5', title: 'Incident response, recovery and governance', objectives: [
          o('G5.1', 'Plan safe containment and recovery with operations', ['ICS-014', 'CAP-002']),
          o('G5.2', 'Defend a plant during an intrusion', ['ICS-015', 'CAP-002']),
          o('G5.3', 'Security governance and risk programmes (ISA/IEC 62443, NIST SP 800-82)', ['ICS-014', 'ICS-018']),
        ],
      },
    ],
  },
  {
    cert: 'GRID',
    version: 'GRID',
    kind: 'academy',
    basis: 'Academy topic areas aligned to GIAC’s published GRID outcome statements (GIAC does not publish numbered objectives).',
    domains: [
      {
        id: 'R1', title: 'Passive asset identification and network security monitoring', objectives: [
          o('R1.1', 'Identify OT assets passively', ['ICS-011']),
          o('R1.2', 'Baseline normal industrial traffic', ['ICS-012', 'ICS-006', 'ICS-017']),
        ],
      },
      {
        id: 'R2', title: 'Industrial protocol analysis', objectives: [
          o('R2.1', 'Decode Modbus reads and writes and spot unusual writes', ['ICS-006']),
          o('R2.2', 'Assess DNP3 and OPC UA configurations', ['ICS-007']),
          o('R2.3', 'Analyse DNP3 and IEC 60870-5-104 commands and restarts', ['ICS-017']),
        ],
      },
      {
        id: 'R3', title: 'Threat detection and hunting in OT', objectives: [
          o('R3.1', 'Detect new talkers and unusual function codes', ['ICS-012', 'ICS-017']),
          o('R3.2', 'Detect an intrusion while the plant is running', ['ICS-015']),
          o('R3.3', 'Use ICS-specific threat intelligence', ['ICS-016']),
        ],
      },
      {
        id: 'R4', title: 'OT incident response and active defence', objectives: [
          o('R4.1', 'Investigate safety-first and correlate IT and OT evidence', ['ICS-013', 'CAP-002']),
          o('R4.2', 'Contain without disrupting operations', ['ICS-010', 'ICS-013', 'ICS-015', 'CAP-002']),
          o('R4.3', 'Control and monitor remote access paths into OT', ['ICS-020']),
        ],
      },
      {
        id: 'R5', title: 'Recovery and lessons learned', objectives: [
          o('R5.1', 'Exercise an industrial IR plan with tested isolation and golden-image recovery', ['ICS-014']),
          o('R5.2', 'Report with operational safety in mind', ['ICS-015', 'CAP-002']),
        ],
      },
    ],
  },
];

export const certMap = (c: CertId) => CERT_MAPS.find((m) => m.cert === c)!;

/** Every certification objective a lab practises (foundation items excluded). */
export function objectivesForLab(labId: string): { cert: CertId; domain: string; id: string; title: string }[] {
  const out: { cert: CertId; domain: string; id: string; title: string }[] = [];
  for (const m of CERT_MAPS) for (const d of m.domains) if (!d.foundation) for (const ob of d.objectives) if (ob.labs.includes(labId)) out.push({ cert: m.cert, domain: d.id, id: ob.id, title: ob.title });
  return out;
}

/** Labs mapped to any objective in a domain, de-duplicated, in first-seen order. */
export const domainLabs = (d: CertDomain) => [...new Set(d.objectives.flatMap((x) => x.labs))];
