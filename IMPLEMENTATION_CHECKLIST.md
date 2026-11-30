# Implementation checklist

Legend: [x] done & tested · [~] partial · [ ] planned

## Network+ recall and study layout (0.23.5)
- [x] Focused Learn, Recall and Apply lesson activities
- [x] Collapsible course outline and scheduled review queue
- [x] Offline rating persistence and compatibility with existing backups

## Network+ course (0.23.4)
- [x] 25 N10-009 objective lessons based on CompTIA document version 6.0
- [x] Five domain exercises with worked solutions and simulator lab links
- [x] Offline lesson navigation, objective questions, flashcards and timed mock links

## Expanded certification study (0.23.3)
- [x] 55 detailed topics and original practice questions across all five certifications
- [x] Official outlines and additional CS0-004 theory
- [ ] Full audit of each individual exam subtopic and CS0-004 Question Bank remap

## Study Guide lessons (0.23.2)
- [x] 24 lessons with 100 mapped objective explanations, worked examples, and self-checks
- [x] Objective questions, mapped labs, and certification flashcard links
- [x] Weekly plan and readiness remain available in a separate view

## Phase 18 (0.23.1)
- [x] Certification and topic filters backed by the Study Guide decks
- [x] Searchable Terms & Definitions and separate recall practice

## Phase 17 (0.22.0)
- [x] Separate Projects entry with one open-order simulated SOC investigation
- [x] Seeded identity, endpoint and firewall evidence in the existing simulated terminal
- [x] Factual evidence checks and learner self-review of the report
- [x] Saved drafts, completed project reports, Markdown export and portfolio integration

## Phase 16 (0.21.0)
- [x] Evidence-based Network+ Review Coach with objective override and recent performance comparisons
- [x] Unseen simulated troubleshooting drills with initial symptoms, baseline repair and debrief
- [x] 24 original Network+ questions appended without moving existing IDs
- [x] Desktop/iPad file handoff with lab state, timer treatment and explicit restore confirmation
- [x] Phase documentation, standalone build and six focused regression tests

## Phase 14 (0.19.0)
- [x] NET-024 wireless survey, WPA3/enterprise identity, SSID-to-VLAN mapping, live association and guest isolation (Network+ 2.3)
- [x] NET-025 vendor-neutral cloud model, public HTTPS and private PAT, stateless ACL and stateful workload policy (1.3)
- [x] NET-026 seeded rack, UPS, environmental and cabling constraints with alternate valid plans (2.4)
- [x] Register all three labs and update Network+ objectives and both practical exam pools
- [x] Wireless, Cloud Concepts and Physical Installation flashcard decks
- [x] Nine wrong-approach and valid-alternative tests, plus four generic lab tests per new lab

## Phase 15 (0.20.0)
- [x] Certification-ordered weekly plans from Settings, with lab, question and flashcard progress
- [x] Ready to book? dashboard with question readiness, mock targets, aligned practical result and lab coverage
- [x] Timed, state-validated command drills in the existing simulator
- [x] Cybersecurity Labs links to working SOC and security labs. Verified that all practical exams are functional.
- [x] Project Portfolio and Markdown skills report with source labels
- [x] Phase documentation, standalone build and eight focused regression tests

## Phase 7
- [x] ICS-012 anomalous industrial traffic (allowlist baseline, deviations, SIEM index=ot detection, IDS triage with change records)
- [x] ICS-013 OT incident investigation (safe state via HMI, hashed ring-buffer evidence, IT↔OT correlation, surgical containment)
- [x] ICS-014 industrial IR plan (plant-specific plan checks, island-mode/reconnect scripts run on a copy of the plant, golden-image recovery drill)
- [x] ICS-015 comprehensive industrial defence challenge (safety, detection, containment, zone/conduit segmentation, Modbus DPI, triage, report)
- [x] Shell: grep -f / -x, wc with several files; reusable SIEM store for any analyst host
- [x] OT flashcards (anomaly detection, OT IR, IR planning, IEC 62443, OT defence) and command-library entries
- [x] Final capstones (approved): CAP-001 build and harden, CAP-002 live IT→OT intrusion, PXG-001 and PXF-001 exams

## Phase 6
- [x] SOC engine: SIEM (indexes, SPL-like query language, saved searches, alert queue), EDR console with network-enforced isolation, threat-intel lookup, defang/refang, date conversion
- [x] SOC-001 – SOC-020 functional, PXO-001 SOC analyst practical exam
- [x] Phase 7: ICS-012 – ICS-015 and the final capstones (see Phase 7)

## Phase 5
- [x] ICS/OT engine: simulated PLCs/RTUs with Modbus/TCP data model and process limits, Modbus routed through the network engine, Modbus DPI firewall (icsfw) enforced on forwarding hosts, SPAN/TAP capture, SIMPCAP files with a tshark display-filter subset, HMI/historian runtimes, OPC UA and DNP3 server models
- [x] ICS-001 – ICS-011 functional, PXI-001 ICS defense practical exam
- [x] Bash redirection now follows fd-assignment order (`> f 2>&1` captures stderr in f)
- [x] ICS-012 – ICS-015 (done in Phase 7)

## Phase 4
- [x] Part A: Linux security tooling (iptables, sysctl, hashing, openssl/PKI/TLS, TOTP, restic, vulnscan), SEC-001 – SEC-020, PXS-001 exam
- [x] Part B: assessment tooling (nmap, curl+ShopLab, pwaudit, cvss), ETH-001 – ETH-015, PXE-001 exam

## Phase 3
- [x] Part A: simulated Linux OS + LNX-001 – LNX-015, PXL-001 exam, in-app editor
- [x] Part B: simulated Windows OS + AD + PowerShell subset, WIN-001 – WIN-015, PXW-001 exam
- [x] Scope change: Cloud/Azure module removed (cybersecurity only)

## Phase 2
- [x] Part A: NET-006 – NET-020 functional; engine + CLI support for sub-interfaces, ACLs, NAT/PAT, DHCP, DNS, ufw, services, capture
- [x] Sandbox enterprise template
- [x] Part B: ADV-001, 002, 003, 006, 007, 008, 009, 010, 011 (OSPF, STP, EtherChannel, HSRP, ACL counters, DHCP relay)
- [x] Part C: ADV-004, 005 (IPv6), ADV-012 (loss/latency), ADV-013 (VPN), ADV-014 (design), ADV-015 (capstone)
- [x] Part C: sandbox fault injection / generated challenges (baseline-checked repair, hints, reveal)
- [x] Part C: PXN-001 Network engineer practical exam (multi-lab, timed, results + recommendations)
- [x] IPv6 traceroute, IPv6 ACLs, DHCPv6 (Phase 10)

## Phase 13 (0.18.0)
- [x] Question bank engine (DSL parser, grading, practice selection, mock plans by domain weight, readiness)
- [x] 300 questions, ≥3 per objective for NETP/SECP/CYSA/GICSP/GRID, explanations for every option
- [x] Question Bank page: practice, missed review, timed mocks with history and review, readiness by objective
- [x] Readiness in Certification Tracker; "Scenario-based quizzes" planned panel removed
- [x] Persistence (IndexedDB, backup, sync), 13 Exam Strategy flashcards, tests/quiz.test.ts
- [ ] Not included: performance-based items inside mocks (use labs), adaptive difficulty

## Phase 12 (0.17.0)
- [x] IEC 104 + DNP3 addresses in captures/tshark; SIS keyswitch; cabinet walk-down tool; SSH MFA enforcement
- [x] ICS-017 DNP3/IEC 104, ICS-018 62443 zones & SL-T, ICS-019 SIS segmentation & physical security, ICS-020 vendor remote access
- [x] 65 flashcards, 4 command-library entries, GICSP SIS gap closed, PXI-001/PXG-001 pools
- [ ] Not simulated: live DNP3/IEC 104 servers, real TOTP code entry

## Phase 11 (0.16.0)
- [x] DTP + nonegotiate, native VLAN per trunk (+ mismatch), tag native, root guard, VLAN-hopping exposure
- [x] DHCP starvation (persistent fake bindings) + snooping rate limit
- [x] BIND resolver: recursion ACL, cache, forwarders, DNSSEC validation; rndc, named-checkconf
- [x] NET-022 VLAN hopping and rogue roots, NET-023 DHCP starvation and DNS cache poisoning
- [x] 38 flashcards, 7 command-library entries, objective map + PXN-001 pools
- [ ] Not simulated: crafted attack packets, DNSSEC keys/trust anchors, lease/TTL expiry

## Phase 10 (0.15.0)
- [x] IPv6 ACLs with ND behaviour, traffic-filter, counters
- [x] DHCPv6 stateless/stateful/relay, RA M/O/A flags, Linux + Windows clients
- [x] IPv6 TCP/UDP services (nc -6, curl -g) and traceroute (Linux/Windows/IOS)
- [x] ADV-016 DHCPv6, ADV-017 IPv6 ACLs, ADV-018 IPv6 troubleshooting with traceroute
- [x] 42 flashcards, 6 command-library entries, objective map + PXN-001 pool
- [ ] Not simulated: IPv6 NAT, DAD, prefix delegation, RA Guard / DHCPv6 Guard, ufw for IPv6

## Phase 9 (0.14.0)
- [x] Layer 2 security engine: port security, DHCP snooping + bindings, DAI + static bindings, CAM overflow, rogue DHCP / ARP spoof / MAC flood attackers
- [x] NET-021 Defend against Layer 2 attacks (Network+ 4.2)
- [x] Linux account expiry, AllowUsers USER@HOST, sudo -l -U
- [x] SEC-021 Compliance audit of third-party vendor access (Security+ 5.3 / 5.4)
- [x] ICS-016 Apply ICS threat intelligence (GRID)
- [x] 71 flashcards, 8 command-library entries, objective map + exam pools updated
- [ ] Remaining gaps (no simulator support): Network+ 1.3 cloud, 2.3 wireless, 2.4 physical installation; GICSP physical security / SIS

## Phase 8 (0.13.0)
- [x] Objective map for NETP, SECP, CYSA, GICSP, GRID (`src/data/objectives.ts`), basis labelled per cert
- [x] Every cert-tagged lab mapped; uncovered objectives shown as gaps (tests/objectives.test.ts)
- [x] Certification tracker: domain/objective breakdown, weakest-domain recommendation
- [x] Lab page lists exam objectives
- [x] PXC-NETP / PXC-SECP / PXC-CYSA / PXC-GICSP / PXC-GRID exams, weighted scoring, objectives to review
- [x] 47 Exam Blueprints flashcards
- [ ] CySA+ objective-level wording for CS0-004 (needs the final official objectives document)

## Phase 1
- [x] 152-lab curriculum catalog (planned labs clearly marked)
- [x] Master lab checklist (all columns, filters, module & total %, status legend, self-reported distinction)
- [x] Persistent progress (IndexedDB, autosave, refresh-safe)
- [x] Unlimited replay: start / resume / restart / repeat original / randomized / timed / untimed / challenge / exam / history / previous solutions
- [x] Timer system (untimed, stopwatch, countdown, exam; pause/resume; active vs elapsed; refresh recovery; auto-stop on success; expired attempts)
- [x] Attempt history (all required fields incl. seed, commands, config changes, hints, solution viewed)
- [x] Network simulation engine (state-based)
- [x] Interactive terminal connected to the engine
- [x] Automatic lab validation (state-based, multiple solutions accepted)
- [x] NET-001 – NET-005 functional (Phase 2A: NET-006 – NET-020 added)
- [x] Performance dashboard + analytics charts
- [x] Mastery levels (configurable), review scheduling (configurable)
- [x] JSON backup/restore, CSV and Markdown export, typed confirmation before deleting data
- [x] Network sandbox: blank/office/multi-site/enterprise templates, save, snapshots, export, fault injection
- [x] Certification tracker: domain and objective-level mapping (Phase 8), weights, gaps shown, next lab for weakest domain, exam version + source
- [x] Practical exams: 14 multi-section exams, incl. 5 certification-aligned exams scored by domain weight with per-objective review (Phase 8)
- [x] Flashcards (built-in + custom, Leitner review, missed cards, topic filter)
- [x] Mistake journal (auto from submitted/expired attempts, recurring detection, notes)
- [x] Knowledge base (Markdown-lite, tags, search, lab links, export)
- [x] Command library (searchable, all required fields)
- [x] Study Guide notes (0.26.0): Write notes pop-up, Publish to My notes, Erase
- [x] Academy-wide AI tutor (0.25.0): Ask the tutor on every page, page + progress aware
- [x] AI tutor (0.24.0) – via the published Claude artifact (`sample` capability); unavailable offline, where built-in hints remain
- [x] SOC simulator (Phase 6)
- [x] Project portfolio (Phase 15)
- [ ] Account sync (needs backend)

## Testing requirements (spec §32)
- [x] Correct configurations pass / incorrect fail (labs.test, core.test)
- [x] Multiple valid solutions accepted (core.test)
- [x] Labs repeat indefinitely, history preserved (core.test, e2e)
- [x] Timers measure correctly incl. refresh recovery (core.test)
- [x] Refresh preserves progress (core.test reload from IndexedDB; e2e in Chrome)
- [x] Guided vs independent distinguished; personal records computed on equivalent attempts (core.test)
- [x] Mastery requirements (core.test)
- [x] Randomized scenarios solvable (200 seeds × 4 modes × 5 labs)
- [x] Unsupported commands return errors (engine.test)
- [~] Saved sandbox environments restore (manual check; automated UI test planned)
- [x] Exported progress can be imported (core.test)
- [x] Planned labs identified (labs.test)
- [~] Desktop and iPad layouts (checked at 1366×900, 1180×820, 820×1180 in headless Chrome; not yet on a physical iPad)
