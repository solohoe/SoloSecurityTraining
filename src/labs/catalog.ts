// The 152-lab curriculum (150 domain labs + 2 final capstones). Compact pipe-delimited rows keep this easy to edit/extend:
// ID | Title | Difficulty(B/I/A/E) | minutes | Env(s=browser sim, v=real VM, c=real container, x=external guided) | certs | prereqs | objectives (;-separated)
// Labs listed in FUNCTIONAL_IDS are implemented; everything else is clearly marked "planned".

import type { CertId, Difficulty, EnvType, LabMeta, ModuleId } from './types';

export const MODULES: { id: ModuleId; name: string; phase: number }[] = [
  { id: 'NET', name: 'Networking Fundamentals', phase: 2 },
  { id: 'ADV', name: 'Advanced Networking', phase: 2 },
  { id: 'LNX', name: 'Linux Administration and Security', phase: 3 },
  { id: 'WIN', name: 'Windows and Active Directory', phase: 3 },
  { id: 'SEC', name: 'Cybersecurity Fundamentals', phase: 4 },
  { id: 'SOC', name: 'SOC Operations and Incident Response', phase: 6 },
  { id: 'ETH', name: 'Ethical Hacking and Vulnerability Assessment', phase: 4 },
  { id: 'ICS', name: 'ICS and OT Cybersecurity', phase: 5 },
  { id: 'CAP', name: 'Final Capstones (enterprise to plant)', phase: 7 },
];

/** Agreed build order (prerequisites and certification path): Network+ → Security+ → GICSP → CySA+ → GRID. (Cloud/Azure removed from scope: cybersecurity only.) */
export const ROADMAP: { phase: number; title: string; cert: string; links?: { label: string; route: string }[] }[] = [
  { phase: 1, title: 'Core platform', cert: '', links: [{ label: 'Dashboard', route: 'dashboard' }] },
  { phase: 2, title: 'Networking Academy (NET + ADV) and network engineer practical exam', cert: 'Network+' },
  { phase: 3, title: 'Systems Administration: Linux, Windows and Active Directory', cert: 'Security+ / CySA+ foundations' },
  { phase: 4, title: 'Cybersecurity Fundamentals and Ethical Hacking', cert: 'Security+' },
  { phase: 5, title: 'ICS/OT foundations (ICS-001 – ICS-011)', cert: 'GICSP' },
  { phase: 6, title: 'SOC Operations and Incident Response', cert: 'CySA+' },
  { phase: 7, title: 'ICS/OT defence (ICS-012 – ICS-015) and final capstones', cert: 'GRID' },
  { phase: 8, title: 'Certification objective mapping and aligned practical exams', cert: '', links: [{ label: 'Certification Tracker', route: 'certs' }, { label: 'Practical Exams', route: 'exams' }] },
  { phase: 9, title: 'Labs for exam-objective gaps: Layer 2 attacks (NET-021), vendor compliance audit (SEC-021), ICS threat intelligence (ICS-016)', cert: 'Network+ / Security+ / GRID' },
  { phase: 10, title: 'IPv6 completion: DHCPv6 (ADV-016), IPv6 ACLs (ADV-017), IPv6 troubleshooting with traceroute (ADV-018)', cert: 'Network+' },
  { phase: 11, title: 'Network+ attack pack: VLAN hopping and rogue STP roots (NET-022), DHCP starvation and DNS cache poisoning (NET-023)', cert: 'Network+ / Security+' },
  { phase: 12, title: 'ICS/OT depth: DNP3 and IEC 104 analysis (ICS-017), 62443 zones and security levels (ICS-018), SIS segmentation and physical security (ICS-019), secure vendor remote access (ICS-020)', cert: 'GICSP / GRID' },
  { phase: 13, title: 'Question Bank, timed mocks and objective readiness', cert: '', links: [{ label: 'Question Bank', route: 'questions' }] },
  { phase: 14, title: 'Network+ gaps: wireless (NET-024), cloud networking (NET-025) and physical installation (NET-026)', cert: 'Network+' },
  { phase: 15, title: 'Study Guide, readiness dashboard, command practice and project portfolio', cert: '', links: [{ label: 'Study Guide', route: 'study' }, { label: 'Command Practice', route: 'command-practice' }, { label: 'Project Portfolio', route: 'portfolio' }] },
  { phase: 16, title: 'Network+ Review Coach, unseen troubleshooting, expanded questions and device handoff', cert: 'Network+', links: [{ label: 'Review Coach', route: 'review-coach' }, { label: 'Network Sandbox', route: 'sandbox' }, { label: 'Device handoff', route: 'app-settings' }] },
  { phase: 17, title: 'SOC investigation project with an incident report', cert: '', links: [{ label: 'Projects', route: 'projects' }, { label: 'Project Portfolio', route: 'portfolio' }] },
  { phase: 18, title: 'Certification flashcards and Terms & Definitions', cert: '', links: [{ label: 'Flashcards', route: 'flashcards' }] },
];

const PHASE_OVERRIDE: Record<string, number> = { 'ICS-012': 7, 'ICS-013': 7, 'ICS-014': 7, 'ICS-015': 7, 'NET-021': 9, 'SEC-021': 9, 'ICS-016': 9, 'ADV-016': 10, 'ADV-017': 10, 'ADV-018': 10, 'NET-022': 11, 'NET-023': 11, 'ICS-017': 12, 'ICS-018': 12, 'ICS-019': 12, 'ICS-020': 12, 'NET-024': 14, 'NET-025': 14, 'NET-026': 14 };

export const FUNCTIONAL_IDS = [...Array.from({ length: 26 }, (_, i) => `NET-${String(i + 1).padStart(3, '0')}`), 'ADV-001', 'ADV-002', 'ADV-003', 'ADV-004', 'ADV-005', 'ADV-006', 'ADV-007', 'ADV-008', 'ADV-009', 'ADV-010', 'ADV-011', 'ADV-012', 'ADV-013', 'ADV-014', 'ADV-015', 'ADV-016', 'ADV-017', 'ADV-018', ...Array.from({ length: 15 }, (_, i) => `LNX-${String(i + 1).padStart(3, '0')}`), ...Array.from({ length: 15 }, (_, i) => `WIN-${String(i + 1).padStart(3, '0')}`), ...Array.from({ length: 21 }, (_, i) => `SEC-${String(i + 1).padStart(3, '0')}`), ...Array.from({ length: 20 }, (_, i) => `SOC-${String(i + 1).padStart(3, '0')}`), ...Array.from({ length: 15 }, (_, i) => `ETH-${String(i + 1).padStart(3, '0')}`), ...Array.from({ length: 20 }, (_, i) => `ICS-${String(i + 1).padStart(3, '0')}`), 'CAP-001', 'CAP-002'];

const ROWS = `
NET-001|Connect two computers|B|20|s|NETP||Cable two hosts with a crossover-equivalent link;Assign IPv4 addresses in a common subnet;Verify Layer 3 connectivity with ping
NET-002|Configure static IP addresses|B|30|s|NETP|NET-001|Apply an addressing plan to Linux and Windows hosts;Configure masks and default gateways;Verify the configuration with ipconfig / ip addr
NET-003|Understand MAC addresses and ARP|B|30|s|NETP|NET-002|Read MAC addresses from interface output;Populate and inspect ARP caches;Map an IP address to the physical host that owns it
NET-004|Troubleshoot incorrect IP configurations|I|40|s|NETP|NET-003|Use a layered troubleshooting method;Diagnose mask, address, gateway, duplicate-IP and interface faults;Restore connectivity and verify
NET-005|Subnetting and CIDR|I|45|s|NETP|NET-002|Divide an address block into equal subnets;Identify network, broadcast and usable host ranges;Address hosts correctly within assigned subnets
NET-006|Connect two different networks|B|35|s|NETP|NET-005|Add a router between two LANs;Configure router interface addresses;Verify inter-network reachability
NET-007|Configure default gateways|B|30|s|NETP|NET-006|Explain local vs remote delivery;Configure host default gateways;Diagnose missing or incorrect gateways
NET-008|Configure router interfaces|B|30|s|NETP|NET-006|Address and enable router interfaces;Interpret show ip interface brief;Explain administratively down vs down
NET-009|Configure static routes|I|40|s|NETP|NET-008|Build a multi-router topology;Configure static and default routes;Verify bidirectional reachability
NET-010|Troubleshoot routing tables|I|45|s|NETP|NET-009|Read routing tables;Find missing and incorrect routes;Use traceroute to locate the failing hop
NET-011|Create VLANs|B|30|s|NETP|NET-002|Create and name VLANs;Verify with show vlan brief;Explain broadcast domain separation
NET-012|Configure access ports|B|30|s|NETP|NET-011|Assign access ports to VLANs;Verify isolation between VLANs;Correct mis-assigned ports
NET-013|Configure trunk ports|I|40|s|NETP|NET-012|Configure 802.1Q trunks;Restrict allowed VLANs;Diagnose native VLAN and allowed-list problems
NET-014|Configure inter-VLAN routing|I|45|s|NETP|NET-013;NET-008|Configure router-on-a-stick sub-interfaces;Set VLAN gateways;Verify routing between VLANs
NET-015|Configure DHCP|I|40|s|NETP|NET-008|Configure a DHCP pool and exclusions;Observe DORA;Troubleshoot clients without leases
NET-016|Configure and troubleshoot DNS|I|40|s|NETP|NET-007|Configure DNS clients and records;Use nslookup and dig;Diagnose resolution failures
NET-017|Configure NAT and PAT|I|45|s|NETP;SECP|NET-009|Configure inside/outside interfaces;Configure PAT overload;Verify translations
NET-018|Configure basic firewall rules|I|40|s|NETP;SECP|NET-009|Write ordered allow/deny rules;Apply implicit deny;Verify permitted and blocked flows
NET-019|Analyze network packets|I|45|s|NETP;CYSA|NET-003|Inspect Ethernet/IP/ICMP headers;Follow an ARP exchange;Apply capture filters
NET-020|Comprehensive network troubleshooting challenge|A|60|s|NETP|NET-010;NET-014;NET-016|Restore a multi-fault network;Document root causes;Verify end-to-end service
NET-021|Defend against Layer 2 attacks|A|50|s|NETP;SECP|NET-015;NET-012|Identify a rogue DHCP server, ARP spoofing and MAC flooding from switch and client evidence;Configure DHCP snooping and Dynamic ARP Inspection with correct trusted ports;Apply port security and verify every attack is contained while users keep working
NET-022|Stop VLAN hopping and rogue root bridges|A|50|s|NETP;SECP|NET-013;ADV-006;NET-021|Recognise DTP switch spoofing, double tagging and a rogue STP root from switch evidence;Harden access ports (static access, nonegotiate, BPDU guard / root guard) and trunk native VLANs;Pin the root bridge and verify users still work
NET-023|Defend against DHCP starvation and DNS cache poisoning|A|50|s|NETP;SECP|NET-021;NET-016|Recognise DHCP pool exhaustion and a poisoned DNS resolver cache;Stop starvation with port security or DHCP snooping rate limits and recover the pool;Harden the resolver (DNSSEC validation, no open recursion), flush the cache and verify
NET-024|Configure staff and guest wireless|I|35|s|NETP|NET-012;NET-013|Choose Wi-Fi bands and channels from a survey;Configure WPA3 and VLAN mappings;Verify association, access and guest isolation
NET-025|Build a vendor-neutral cloud network|I|45|s|NETP|NET-017;NET-018|Explain cloud models, connectivity and elasticity;Configure public ingress and private NAT egress;Apply a stateless ACL and a stateful workload policy
NET-026|Plan a physical network installation|I|25|s|NETP|NET-001|Select an IDF and size rack power and runtime;Apply environmental requirements;Specify compliant cabling and patch-panel labels
ADV-001|Configure OSPF|I|45|s|NETP|NET-010|Enable single-area OSPF;Verify neighbor adjacencies;Compare OSPF and static routes
ADV-002|Troubleshoot OSPF neighbors|A|50|s|NETP|ADV-001|Diagnose area, timer and network-type mismatches;Use FRR/IOS show commands;Restore adjacency
ADV-003|Route summarization|A|40|s|NETP|ADV-001|Calculate summary routes;Configure summarization;Verify smaller routing tables
ADV-004|IPv6 addressing|I|40|s|NETP|NET-005|Configure global unicast and link-local addresses;Use EUI-64;Verify with ping6
ADV-005|IPv6 routing|A|45|s|NETP|ADV-004|Configure IPv6 static routes;Enable OSPFv3;Verify dual-stack reachability
ADV-006|Spanning Tree Protocol|I|45|s|NETP|NET-013|Identify root bridge and port roles;Tune bridge priority;Explain convergence
ADV-007|Diagnose switching loops|A|45|s|NETP|ADV-006|Recognise broadcast storm symptoms;Locate the loop;Apply BPDU guard and fixes
ADV-008|Configure link aggregation|I|40|s|NETP|NET-013|Configure LACP EtherChannel;Verify bundle state;Fix mismatched member ports
ADV-009|Configure access control lists|I|45|s|NETP;SECP|NET-009|Write standard and extended ACLs;Place ACLs correctly;Verify hit counters
ADV-010|Configure network redundancy|A|50|s|NETP|ADV-001|Configure first-hop redundancy (HSRP/VRRP);Test failover;Measure convergence
ADV-011|Configure DHCP relay|I|35|s|NETP|NET-015;NET-014|Configure ip helper-address;Serve multiple VLANs from one server;Troubleshoot relay failures
ADV-012|Diagnose packet loss and latency|A|45|s|NETP;CYSA|NET-010|Measure loss and latency;Identify congestion and duplex faults;Recommend fixes
ADV-013|Simulated site-to-site VPN|A|50|s|NETP;SECP|NET-017|Configure IKE/IPsec parameters;Define interesting traffic;Verify the tunnel
ADV-014|Design a segmented enterprise network|A|60|s|NETP;SECP|NET-014;ADV-009|Produce a VLAN and addressing design;Apply segmentation policy;Justify design decisions
ADV-015|Advanced enterprise networking challenge|E|90|s|NETP|ADV-002;ADV-010;ADV-014|Build and troubleshoot a multi-site enterprise;Validate redundancy;Document the result
ADV-016|Configure DHCPv6 (stateless and stateful)|I|40|s|NETP|ADV-004;NET-015|Explain the RA A, M and O flags;Configure stateless and stateful DHCPv6 pools (and a relay);Verify client addressing and DNS on Linux and Windows
ADV-017|Secure IPv6 traffic with ACLs|I|40|s|NETP;SECP|ADV-005;ADV-009|Write named IPv6 ACLs with prefixes and ports;Apply them with ipv6 traffic-filter in the right place;Keep Neighbor Discovery working and verify allowed and blocked flows
ADV-018|IPv6 troubleshooting with traceroute|A|45|s|NETP|ADV-005;NET-010|Use traceroute -6 to find where an IPv6 path breaks;Diagnose routes, next hops, interfaces, filters and return paths;Fix multiple faults and verify end to end
LNX-001|Navigate the Linux filesystem|B|25|s|SECP|NET-001|Use pwd, ls, cd;Understand the FHS;Use absolute and relative paths
LNX-002|Manage files and directories|B|30|s|SECP|LNX-001|Create, copy, move and remove files;Use globbing;Find files
LNX-003|Manage users and groups|B|30|s|SECP|LNX-002|Create users and groups;Manage memberships;Inspect /etc/passwd and /etc/group
LNX-004|Configure file permissions|B|35|s|SECP|LNX-003|Apply chmod/chown;Use umask;Configure special permission bits safely
LNX-005|Sudo and privilege management|I|35|s|SECP|LNX-004|Configure sudoers with visudo;Apply least privilege;Audit sudo use
LNX-006|Configure Linux networking|I|35|s|NETP|LNX-001;NET-002|Configure addresses and routes with ip;Persist configuration with netplan/nmcli;Verify connectivity
LNX-007|Configure secure SSH access|I|40|s|SECP|LNX-006|Configure key-based authentication;Disable password and root login;Verify hardened sshd
LNX-008|Manage processes and services|I|35|s|SECP|LNX-002|Use ps/top/kill;Manage systemd units;Diagnose failed services
LNX-009|Analyze system logs|I|35|s|SECP;CYSA|LNX-008|Use journalctl;Read auth and syslog files;Identify significant events
LNX-010|Search and filter logs|I|35|s|CYSA|LNX-009|Use grep, awk, sort, uniq;Build log pipelines;Extract indicators
LNX-011|Configure scheduled tasks|I|30|s|SECP|LNX-008|Create cron and systemd timers;Verify execution;Review scheduled tasks for persistence
LNX-012|Bash scripting|I|50|s|CYSA|LNX-010|Write scripts with variables, loops and conditionals;Handle errors;Automate a log report
LNX-013|Configure a Linux firewall|I|40|s|SECP|LNX-006;NET-018|Configure nftables/ufw rules;Apply default deny;Verify allowed services
LNX-014|Harden a Linux server|A|60|s|SECP;CYSA|LNX-007;LNX-013|Apply a hardening baseline;Remove unnecessary services;Verify with an audit tool
LNX-015|Linux security troubleshooting challenge|A|60|s|SECP;CYSA|LNX-014|Investigate a misconfigured server;Fix permission, service and firewall faults;Document findings
WIN-001|Manage local Windows users|B|25|s|SECP|NET-002|Create local users and groups;Configure password settings;Use lusrmgr and net user
WIN-002|Configure NTFS permissions|B|35|s|SECP|WIN-001|Apply NTFS and share permissions;Understand inheritance;Calculate effective access
WIN-003|Configure Windows networking|B|30|s|NETP|NET-002|Configure adapters with netsh/PowerShell;Verify with ipconfig;Troubleshoot name resolution
WIN-004|Understand Active Directory domains|B|35|s|SECP|WIN-003|Install a domain controller;Explain forests, domains and DNS;Inspect AD structure
WIN-005|Create Active Directory users and groups|B|30|s|SECP|WIN-004|Create users and security groups;Apply group nesting;Use ADUC and PowerShell
WIN-006|Configure organizational units|B|30|s|SECP|WIN-005|Design an OU structure;Delegate control;Move objects
WIN-007|Join a workstation to a domain|I|30|s|SECP|WIN-004|Configure DNS for domain join;Join and verify;Troubleshoot join failures
WIN-008|Configure Group Policy|I|40|s|SECP|WIN-006|Create and link GPOs;Configure security settings;Verify with gpresult
WIN-009|Troubleshoot Group Policy|I|40|s|SECP|WIN-008|Diagnose precedence, filtering and replication problems;Use RSoP;Fix and verify
WIN-010|Configure Windows Firewall|I|35|s|SECP|WIN-003|Configure inbound/outbound rules;Use profiles;Deploy rules via GPO
WIN-011|Analyze Windows Event Logs|I|40|s|CYSA|WIN-001|Navigate Event Viewer;Interpret 4624/4625/4720 events;Filter with PowerShell
WIN-012|PowerShell administration|I|45|s|SECP|WIN-005|Use cmdlets and the pipeline;Manage AD objects with PowerShell;Write a simple admin script
WIN-013|Investigate authentication failures|A|45|s|CYSA|WIN-011|Correlate logon failures;Identify lockout sources;Distinguish attack vs misconfiguration
WIN-014|Harden a Windows endpoint|A|50|s|SECP;CYSA|WIN-010|Apply a security baseline;Configure Defender and ASR;Verify with an audit
WIN-015|Active Directory security assessment|A|60|s|SECP;CYSA|WIN-009;WIN-013|Review privileged groups;Identify risky configurations;Recommend remediations
SEC-001|Identify assets, threats and vulnerabilities|B|30|s|SECP|NET-001|Build an asset list;Match threats to vulnerabilities;Estimate risk
SEC-002|Apply the CIA triad|B|25|s|SECP|SEC-001|Classify controls by C/I/A;Analyse a scenario's impact;Select appropriate controls
SEC-003|Implement least privilege|B|30|s|SECP|SEC-002|Audit excessive permissions;Reduce rights to job need;Verify access still works
SEC-004|Role-based access control|I|35|s|SECP|SEC-003|Design roles;Map users to roles;Validate separation of duties
SEC-005|Configure firewall policies|I|40|s|SECP|NET-018|Translate requirements into rules;Order rules correctly;Verify flows
SEC-006|Troubleshoot firewall rules|I|40|s|SECP;CYSA|SEC-005|Diagnose shadowed and over-permissive rules;Use logs;Fix and verify
SEC-007|Network segmentation|I|45|s|SECP|NET-014;SEC-005|Define security zones;Restrict inter-zone traffic;Validate isolation
SEC-008|Analyze IDS and IPS alerts|I|40|s|SECP;CYSA|SEC-007|Read Snort/Suricata-style alerts;Triage true vs false positives;Recommend tuning
SEC-009|Configure secure remote access|I|40|s|SECP|SEC-005|Compare VPN, jump host and ZTNA;Configure secure remote access;Enforce MFA
SEC-010|Understand encryption|B|30|s|SECP|SEC-002|Compare symmetric and asymmetric encryption;Choose algorithms;Encrypt and decrypt sample data
SEC-011|Verify file integrity using hashing|B|25|s|SECP|SEC-010|Generate SHA-256 hashes;Detect modified files;Explain collision resistance
SEC-012|Digital certificates and PKI|I|40|s|SECP|SEC-010|Inspect certificate chains;Diagnose expired and mismatched certificates;Explain CA trust
SEC-013|Multifactor authentication|B|25|s|SECP|SEC-003|Compare MFA factors;Configure TOTP;Evaluate phishing-resistant MFA
SEC-014|Identify insecure configurations|I|40|s|SECP;CYSA|SEC-007|Find default credentials and open services;Compare against a baseline;Prioritise fixes
SEC-015|Interpret vulnerability scan results|I|40|s|SECP;CYSA|SEC-014|Read scanner output;Understand CVSS;Remove false positives
SEC-016|Prioritize vulnerabilities|I|40|s|CYSA|SEC-015|Combine CVSS, EPSS and asset criticality;Build a remediation order;Justify decisions
SEC-017|Implement system hardening|I|45|s|SECP|SEC-014|Apply benchmark controls;Disable unused services;Verify hardening
SEC-018|Configure secure backups|I|35|s|SECP|SEC-002|Apply the 3-2-1 rule;Configure immutable backups;Protect backup credentials
SEC-019|Validate backup restoration|I|35|s|SECP|SEC-018|Perform a test restore;Measure RTO/RPO;Document results
SEC-020|Comprehensive cybersecurity challenge|A|75|s|SECP;CYSA|SEC-006;SEC-016;SEC-019|Assess and secure a small environment;Fix multiple weaknesses;Report residual risk
SEC-021|Compliance audit of third-party vendor access|I|45|s|SECP|SEC-003;LNX-007|Audit a system against a written standard and record findings with evidence;Assess third-party (vendor) access against contract and register;Remediate account lifetime, offboarding, least privilege and access origin, then re-test
SOC-001|Navigate a SIEM dashboard|B|25|s|CYSA|SEC-008|Navigate dashboards;Read alert fields;Pivot between data sources
SOC-002|Search and filter security logs|B|30|s|CYSA|SOC-001|Write SIEM queries;Filter by time and field;Save searches
SOC-003|Analyze firewall logs|I|35|s|CYSA|SOC-002|Identify scans and blocked attempts;Find allowed suspicious flows;Summarise activity
SOC-004|Analyze Windows authentication logs|I|35|s|CYSA|SOC-002;WIN-011|Interpret logon types;Detect password spraying;Identify anomalous logons
SOC-005|Analyze Linux authentication logs|I|35|s|CYSA|SOC-002;LNX-009|Read auth.log/secure;Detect SSH brute force;Identify successful compromise
SOC-006|Investigate suspicious login activity|I|40|s|CYSA|SOC-004|Detect impossible travel;Correlate sign-ins;Decide on escalation
SOC-007|Investigate repeated authentication failures|I|35|s|CYSA|SOC-004;SOC-005|Distinguish brute force from misconfiguration;Find the source;Recommend containment
SOC-008|Investigate a suspicious user account|I|40|s|CYSA|SOC-006|Review account creation and privilege changes;Build a timeline;Recommend actions
SOC-009|Investigate phishing emails|I|35|s|CYSA;SECP|SOC-002|Identify phishing indicators;Analyse links and attachments safely;Determine scope
SOC-010|Analyze email headers|I|35|s|CYSA|SOC-009|Trace Received headers;Interpret SPF/DKIM/DMARC;Detect spoofing
SOC-011|Identify indicators of compromise|I|35|s|CYSA|SOC-003|Extract IOCs;Classify IOC types;Search for IOCs across logs
SOC-012|Analyze endpoint security alerts|I|40|s|CYSA|SOC-011|Interpret EDR alerts and process trees;Assess severity;Recommend response
SOC-013|Investigate suspicious network traffic|A|45|s|CYSA|SOC-003;NET-019|Identify beaconing;Analyse flows;Correlate with endpoint data
SOC-014|Identify potential data exfiltration|A|45|s|CYSA|SOC-013|Detect unusual outbound volume;Identify DNS tunnelling indicators;Scope data loss
SOC-015|Threat hunting|A|50|s|CYSA|SOC-012;SOC-013|Form a hypothesis;Hunt across data sources;Document findings
SOC-016|Build an incident timeline|I|40|s|CYSA|SOC-008|Normalise timestamps;Order events;Identify initial access
SOC-017|Map activity to MITRE ATT&CK|I|40|s|CYSA|SOC-016|Map observed behaviour to tactics and techniques;Identify detection gaps;Use ATT&CK Navigator concepts
SOC-018|Contain a simulated security incident|A|45|s|CYSA|SOC-016|Choose containment actions;Balance business impact;Verify containment
SOC-019|Write an incident response report|I|45|s|CYSA|SOC-018|Write an executive summary;Document timeline and impact;Provide recommendations
SOC-020|Full SOC analyst investigation challenge|E|90|s|CYSA|SOC-015;SOC-019|Investigate a multi-stage incident end to end;Contain and report;Defend conclusions with evidence
ETH-001|Assessment scope and authorization|B|25|s|SECP;CYSA|SEC-001|Define scope and rules of engagement;Obtain written authorization;Identify out-of-scope assets
ETH-002|Asset discovery|B|30|s|SECP;CYSA|ETH-001|Discover hosts in an isolated lab;Build an inventory;Compare against documentation
ETH-003|Authorized port scanning|I|35|s|SECP;CYSA|ETH-002|Run authorized nmap scans in the lab;Interpret port states;Minimise impact
ETH-004|Identify exposed services|I|35|s|SECP;CYSA|ETH-003|Enumerate service versions;Identify unnecessary exposure;Record findings
ETH-005|Analyze service configurations|I|40|s|SECP;CYSA|ETH-004|Review service configs;Find weak settings;Recommend secure configuration
ETH-006|Interpret vulnerability scanner findings|I|40|s|CYSA|ETH-004;SEC-015|Run a scanner against lab targets;Validate findings;Remove false positives
ETH-007|Identify insecure authentication|I|40|s|SECP;CYSA|ETH-005|Find cleartext and default-credential services;Assess MFA coverage;Recommend fixes
ETH-008|Common web application vulnerabilities|I|50|s|SECP;CYSA|ETH-004|Identify OWASP Top 10 issues in an intentionally vulnerable app;Explain impact;Recommend mitigations
ETH-009|Broken access controls|A|45|s|SECP;CYSA|ETH-008|Test authorization logic in a training app;Identify IDOR and privilege flaws;Recommend fixes
ETH-010|Insecure application configurations|I|40|s|SECP;CYSA|ETH-008|Find debug modes, verbose errors and weak headers;Assess risk;Harden configuration
ETH-011|Assess password policy weaknesses|I|35|s|SECP|ETH-007|Evaluate policy against current guidance;Audit lab hashes for weak passwords;Recommend policy
ETH-012|Evaluate vulnerability severity|I|35|s|CYSA|ETH-006;SEC-016|Score findings with CVSS;Adjust for environment;Rank findings
ETH-013|Recommend remediation|I|35|s|SECP;CYSA|ETH-012|Write specific remediation steps;Provide compensating controls;Set priorities
ETH-014|Validate remediation effectiveness|I|40|s|CYSA|ETH-013|Retest fixed findings;Confirm no regression;Update status
ETH-015|Complete a security assessment report|A|60|s|SECP;CYSA|ETH-014|Write executive and technical sections;Present evidence;Track remediation
ICS-001|Identify industrial control system components|B|30|s|GICSP|SEC-001|Identify PLCs, HMIs, historians and engineering workstations;Explain their roles;Map a process
ICS-002|Understand SCADA architecture|B|35|s|GICSP|ICS-001|Describe SCADA, DCS and field devices;Trace data flow;Identify critical assets
ICS-003|PLC and HMI communication|I|40|s|GICSP|ICS-002|Observe HMI-PLC polling;Read registers and coils;Explain timing dependence
ICS-004|Build a simulated industrial network|I|50|s|GICSP|ICS-003;NET-014|Build cell, control and supervisory networks;Address devices;Verify communications
ICS-005|Understand the Purdue Model|B|30|s|GICSP|ICS-002|Place assets in Purdue levels;Identify conduits;Explain the IDMZ
ICS-006|Analyze simulated Modbus TCP traffic|I|45|s|GICSP;GRID|ICS-003;NET-019|Decode Modbus function codes;Distinguish reads and writes;Spot unusual writes
ICS-007|Understand DNP3 and OPC UA|I|40|s|GICSP;GRID|ICS-006|Compare DNP3 and OPC UA;Identify security features;Recommend secure configurations
ICS-008|Segment IT and OT networks|I|45|s|GICSP|ICS-005;SEC-007|Define zones and conduits;Restrict IT-to-OT flows;Validate segmentation safely
ICS-009|Design an industrial DMZ|A|50|s|GICSP|ICS-008|Place historian replicas and jump hosts;Prevent direct IT-OT paths;Justify the design
ICS-010|Configure simulated industrial firewall policies|A|45|s|GICSP;GRID|ICS-009|Allow only required industrial protocols;Restrict write functions;Verify policy
ICS-011|Create an industrial asset inventory|I|40|s|GICSP;GRID|ICS-004|Passively identify assets;Record firmware and criticality;Maintain the inventory
ICS-012|Identify anomalous industrial network traffic|A|45|s|GRID|ICS-011;ICS-006|Baseline normal traffic;Detect new talkers and unusual function codes;Triage alerts
ICS-013|Investigate a simulated OT security incident|A|60|s|GRID|ICS-012|Investigate with safety first;Correlate IT and OT evidence;Recommend containment without disrupting operations
ICS-014|Develop an industrial incident response plan|A|50|s|GICSP;GRID|ICS-013|Define roles with operations;Plan safe containment and recovery;Exercise the plan
ICS-015|Comprehensive industrial cybersecurity defense challenge|E|90|s|GICSP;GRID|ICS-010;ICS-014|Defend a simulated plant;Detect and contain an intrusion;Report with operational safety in mind
ICS-016|Apply ICS threat intelligence|A|45|s|GRID;CYSA|ICS-012;SOC-011|Assess exposure to an advisory from the asset inventory;Operationalise IOCs and retro-hunt them across SIEM data;Hunt the advisory's ATT&CK for ICS techniques passively and identify the compromised host
ICS-017|Analyze DNP3 and IEC 60870-5-104 traffic|A|50|s|GICSP;GRID|ICS-006;ICS-012|Decode DNP3 functions and IEC 104 ASDU types and causes of transmission;Baseline a substation's polling and list every deviation;Detect and triage unauthorised commands and restarts passively
ICS-018|Design ISA/IEC 62443 zones, conduits and security levels|A|50|s|GICSP|ICS-008;ICS-009|Partition assets into zones by function and criticality;Derive target security levels from a risk assessment and conduits from requirements;Make the firewall enforce exactly the documented conduits
ICS-019|Segment and protect the safety instrumented system|A|45|s|GICSP|ICS-010;ICS-018|Restrict the SIS conduit to read-only HMI access and the SIS engineering workstation;Enforce read vs write with Modbus deep packet inspection;Apply physical controls: keyswitch in RUN, locked cabinet, sealed ports
ICS-020|Secure vendor remote access into OT|A|45|s|GICSP;GRID;SECP|ICS-009;SEC-021;SEC-013|Remove direct internet-to-OT paths and terminate vendor sessions on an IDMZ jump host;Enforce key + TOTP MFA and a time-bound vendor account;Restrict onward access to the engineering workstation and prove it with real login attempts
CAP-001|Capstone: build and harden an enterprise-to-plant network|E|120|s|NETP;SECP;GICSP|ICS-009;ICS-010;SEC-005|Implement zones and conduits from internet to cell;Enforce Modbus function-code policy;Harden the engineering workstation and inventory the plant passively
CAP-002|Capstone: respond to a live IT-to-OT intrusion|E|120|s|CYSA;GICSP;GRID|CAP-001;ICS-013;SOC-020|Restore safety and preserve evidence;Trace the intrusion from phishing to the PLC and contain every layer;Recover controller logic and report
`;

const D: Record<string, Difficulty> = { B: 'Beginner', I: 'Intermediate', A: 'Advanced', E: 'Expert' };
const E: Record<string, EnvType> = { s: 'browser-sim', v: 'real-vm', c: 'real-container', x: 'external-guided' };

export const CATALOG: LabMeta[] = ROWS.trim()
  .split('\n')
  .map((row) => {
    const [id, title, d, min, env, certs, prereqs, objs] = row.split('|');
    const module = id.split('-')[0] as ModuleId;
    const functional = FUNCTIONAL_IDS.includes(id);
    const mod = MODULES.find((m) => m.id === module)!;
    return {
      id,
      version: 1,
      title,
      module,
      difficulty: D[d],
      durationMin: Number(min),
      env: E[env],
      certs: certs.split(';').filter(Boolean) as CertId[],
      prereqs: prereqs.split(';').filter(Boolean),
      objectives: objs.split(';'),
      status: functional ? 'functional' : 'planned',
      phase: PHASE_OVERRIDE[id] ?? mod.phase,
      completion: functional
        ? 'All technical objectives pass automated validation against the live simulated environment.'
        : `Planned: completion will require automated validation of every objective (${objs.split(';').length} objectives).`,
    } satisfies LabMeta;
  });

export const ENV_LABEL: Record<EnvType, string> = {
  'browser-sim': 'Browser simulation',
  'real-vm': 'Real virtual machine lab',
  'real-container': 'Real container lab',
  'external-guided': 'External guided lab',
};

export const CERTS: { id: CertId; name: string; exam: string; source: string; note: string }[] = [
  { id: 'NETP', name: 'CompTIA Network+', exam: 'N10-009', source: 'https://www.comptia.org/certifications/network', note: 'Verify current version before booking.' },
  { id: 'SECP', name: 'CompTIA Security+', exam: 'SY0-701', source: 'https://www.comptia.org/certifications/security', note: 'A successor version was expected late 2026 – verify on comptia.org.' },
  { id: 'CYSA', name: 'CompTIA CySA+', exam: 'CS0-004 (V4)', source: 'https://www.comptia.org/certifications/cybersecurity-analyst', note: 'V3 (CS0-003) English exam retires 22 Dec 2026.' },
  { id: 'GICSP', name: 'GIAC GICSP', exam: 'GICSP', source: 'https://www.giac.org/certifications/global-industrial-cyber-security-professional-gicsp/', note: 'GIAC publishes outcome statements, not numbered objectives: the tracker uses academy topic areas aligned to them.' },
  { id: 'GRID', name: 'GIAC GRID', exam: 'GRID', source: 'https://www.giac.org/certifications/response-industrial-defense-grid/', note: 'GIAC publishes outcome statements, not numbered objectives: the tracker uses academy topic areas aligned to them.' },
];

export function labById(id: string) {
  return CATALOG.find((l) => l.id === id);
}
