# Changelog

## 0.30.1 – Erase answers
- Each flashcard **Your answer** box shows an **Erase** button once it has text, which clears that card's answer.
- **Erase all answers (N)** in the Study list clears the answers on the cards currently shown (respecting the certification, topic and search filters), after a confirmation.
- Adds 1 test in `tests/cardNotes.test.ts`.

## 0.30.0 – Answer boxes beside flashcards
- The Flashcards Study list now shows an empty **Your answer** box beside each term and definition, so you can write the answer in your own words while you look at the card. Flashcard practice shows the same box under the current card.
- **✎ Answer boxes on/off** turns the boxes on or off; the choice is remembered on that device.
- What you write is saved per card shortly after you stop typing, and is included in backups and sync (`AppData.cardNotes`, new KV key `cardNotes`, validated on restore; older backups load with no answers).
- Adds 1 test in `tests/cardNotes.test.ts`.

## 0.29.0 – Shuffle and type-the-answer quiz
- **Shuffle** in Flashcards: a 🔀 Shuffle on/off button in the Study list, Flashcard practice and the new quiz shows cards in a random order, and **Reshuffle** deals a new order. The choice is remembered on that device; the order stays steady while you work through a set.
- **Quiz (type the answer)**: a new Flashcards tab shows the front of a card, you type the answer and press Check (or Enter). The quiz compares your key words and every number (ports, wattages, layers) with the card, shows the real answer, and you decide with **I got it** / **I missed it**, which updates the card's review box like flashcard practice. It works with Due / Missed / All cards, topic and certification filters, keeps a session score, and has an "I don't know – show answer" button.
- While a quiz card is unanswered, the AI tutor helps you think it through but does not give the answer.
- Adds 6 tests in `tests/flashQuiz.test.ts`.

## 0.28.1 – See the cards while you type
- When the iPad on-screen keyboard opens, the notepad (Flashcards and Study Guide) now sits just above the keyboard in a compact form: only the note box and Publish/Erase stay visible, and in Flashcards the current card scrolls back into view above it, so you can read the card and type at the same time.
- New **−** and **+** buttons size the notepad (small, medium, large); the choice is remembered on that device.
- On touch screens the notepad no longer opens the keyboard by itself; tap in the note box when you are ready to type.

## 0.28.0 – Flashcard notes
- Adds **✎ Write notes** to Flashcards: the same docked notepad as the Study Guide (beside the cards on desktop and iPad landscape, below them on iPad portrait), labelled with the selected certification and the current deck, with **Publish** and **Erase**.
- Adds a **My notes** tab next to Study list and Flashcard practice. It lists flashcard notes for the selected certification (or all), with Edit and Delete.
- Flashcard notes are Knowledge Base notes tagged `flashcards`, so they stay separate from Study Guide notes but are searchable and exportable in the Knowledge Base and included in backups and sync.
- The notepad code is now shared (`NotesDialog`, `NotesList` in `StudyNotes.tsx`); Study Guide notes behave as before.
- Adds 1 test in `tests/studyNotes.test.ts`.

## 0.27.0 – Network+ exam coverage check
- Audited the Network+ Study Guide against the N10-009 exam outline (all 25 objectives were already taught) and added the specific facts the exam asks for that were missing:
  - the 7 troubleshooting steps in exact exam order with their sub-steps (5.1)
  - 802.11 a/b/g/n/ac/ax bands and speeds, 802.3 Ethernet names (1000BASE-T, 10GBASE-SR/LR…), Cat 5e/6/6A/7/8 limits, STP vs UTP, satellite latency (1.5)
  - PoE standards 802.3af/at/bt power, cable and transceiver faults (5.2); STP port states and roles (2.2, 5.3)
  - DHCP lease timers T1/T2, ip helper-address, non-authoritative DNS answers (3.4); Layer 1/2/3 diagrams (3.1)
  - RBAC, geofencing, time-based authentication, PCI DSS and GDPR (4.1); rogue APs and spoofing vs poisoning (4.2)
  - IaC and SD-WAN vocabulary (1.8); network security groups vs lists and direct connections (1.3); Cisco-style show commands and Nmap (5.5)
- 13 new lesson sections, 26 new key terms, 30 new Network+ flashcards (appended, so card progress is kept; new "Network Security" deck) and 15 new Network+ questions (114 in total; existing question IDs unchanged).
- Adds a "Network+ N10-009 exam at a glance" card to the Network+ Study Guide: format, passing score, domain weights and a study route through the academy.

## 0.26.1 – Notepad beside the lesson
- The Study Guide notepad no longer covers the screen. On desktop and iPad landscape it docks on the right and the lesson moves over to stay fully visible; on iPad portrait and narrow windows it docks along the bottom and the lesson scrolls above it. The lesson stays readable, scrollable and selectable while you write.
- The notepad stays open, with your draft, while you move between topics or certifications.
- Publish saves to My notes and keeps the notepad open (it shows "Saved to My notes"), so you can keep studying; editing a published note still closes it after saving.

## 0.26.0 – Study Guide notes
- Adds a **Write notes** button to the Study Guide. It opens a pop-up with a title and a large writing area, labelled with the certification and the topic you are reading.
- **Publish** saves the note to the new **My notes** tab (per certification, newest first, with Edit and Delete). Published notes are Knowledge Base notes tagged `study-guide` and the certification, so they are also searchable and exportable there, and included in backups and sync.
- **Erase** clears what you have written, after a confirmation inside the pop-up. An unpublished draft is kept on that device until you publish or erase it.
- Fixes confirmations opened from the AI tutor panel appearing behind it: Clear now confirms inside the panel.
- Adds 2 tests in `tests/studyNotes.test.ts`.

## 0.25.0 – AI tutor everywhere
- Adds an "Ask the tutor" button to every page. It opens a chat panel (a side panel on desktop, full width on small screens) that reads the page you are on and a summary of your progress for all five certifications: question-bank readiness, weakest objectives, recent mocks, mapped labs, due reviews and recent lab mistakes.
- Page-aware suggestions: explain a lesson, a memory trick for a flashcard, the idea behind a question, what to study this week.
- Fairness: off while a timed mock or practical exam is running; on an unanswered Question Bank practice question it helps you reason but does not reveal the answer. Inside a lab workspace the lab tutor (Hints and Results tabs, with its hint-level rule) is used instead.
- One saved conversation (the newest 60 turns), included in backups and sync; older backups load with an empty conversation.
- Adds 8 tests in `tests/assistant.test.ts`.

## 0.24.0 – AI tutor
- Adds an AI tutor to every lab. Ask questions in the Hints tab during an attempt, or in the Results tab for a debrief after it ends.
- The tutor reads the lab's tasks, the live check results, the current device configuration and recent commands. During an attempt it coaches without giving the exact fix; asking counts as hint level 3, like "Area to investigate". After the attempt it may explain the full solution, with no effect on the score. It is off while an exam is running.
- Uses the viewer's own Claude account through the published Claude artifact (no API key). In the offline file and Home Screen app it shows as unavailable, and the built-in hints keep working.
- Saves the conversation with the attempt (backups and sync include it) and adds a `tutor_questions` column to the attempts CSV.
- Adds 11 tests in `tests/tutor.test.ts`.

## 0.23.15 – Touch-friendly lab workspace
- Adds Tasks, Topology and Terminal tabs in narrow lab windows, with a Tools tab for the Network Sandbox.
- Adds a larger command input, a Run button, command history and punctuation shortcuts for touch-sized layouts.
- Adds a device picker, tap-to-connect cabling, larger device targets, and zoom and fit controls. Keeps the wide desktop workspace and keyboard shortcuts.

## 0.23.14 – Small-screen navigation menu
- Adds a Menu button for narrow windows, with a full-label navigation drawer that closes after selecting a page.
- Retains the desktop sidebar and its collapse preference.

## 0.23.13 – Review missed questions across all certifications
- Adds study-sheet links and different-question follow-ups for Security+, GICSP, CySA+, and GRID alongside Network+.
- Shows the specific missed objective on the corresponding study sheet, with the existing Question Bank mapping preserved.

## 0.23.12 – Review missed Network+ questions
- Links missed Network+ practice and graded mock questions to the matching study sheet.
- Starts a different question on the same objective directly from that sheet.

## 0.23.11 – Continue studying
- Adds a dashboard shortcut to the last study sheet, a count of due study sheet reviews, and one suggested next activity.
- Saves the last sheet with existing local settings and backups.

## 0.23.10 – Flashcard study list
- Opens Flashcards to a searchable study list with a term box and a definition box for each card.
- Supports showing all answers, hiding all answers, and revealing or hiding individual definitions during self-study.
- Retains the existing practice, scheduling, filters and custom cards.

## 0.23.9 – Study Libraries for all certifications
- Brings searchable libraries and topic sheets to Security+, GICSP, CySA+, and GRID, with 160 definition cards and 40 memory cues.
- Adds saved, certification-specific spaced review while preserving the existing lessons, practice links, and Network+ progress.

## 0.23.8 – Network+ Study Library
- Replaces the lesson picker with a searchable library grouped by exam domain.
- Opens topics as separate study sheets with a memory cue and readable definition cards. Detailed notes and practice stay available on demand.

## 0.23.7 – Network+ key terms
- Adds 194 vocabulary entries and a memory note for each of the 25 objective lessons.
- Makes terminology the first thing shown and keeps the longer explanations and practice available on demand.

## 0.23.6 – Reading-first Network+ guide
- Opens directly to the reading with a lesson picker and next/previous links.
- Groups recall, spaced review and lab activities under Optional practice.
- Provides a direct way back from Network+ objective questions to the matching lesson.

## 0.23.5 – Network+ learning layout and spaced review
- Replaces the dense Network+ study page with a focused lesson view, collapsible course outline and Learn, Recall and Apply activities.
- Adds self-rated recall with explanations, short retries for misses and progressively spaced reviews for successful recall. Review ratings are included in existing backups.

## 0.23.4 – Network+ N10-009 course
- Rebuilds Network+ Lessons around all 25 numbered objectives in CompTIA’s N10-009 exam outline, document version 6.0.
- Adds individual lesson links, original knowledge checks, five domain exercises and worked solutions, and direct access to existing labs, flashcards, practice questions and mocks.

## 0.23.3 – Expanded certification study material
- Adds 55 detailed study topics with original practice questions and explanations across all five certification tracks.
- Adds official exam outline links and teaches newer CySA+ material, including AI governance and application and supply-chain assessment. The existing CySA+ question mapping remains labeled.
- Uses American spelling for practice across the app.

## 0.23.2 – Certification Study Guide lessons
- Opens the Study Guide in Lessons and keeps the schedule and readiness evidence in a separate view.
- Adds 24 offline lessons with explanations for 100 mapped objectives across five certifications, plus worked examples, knowledge checks and links to practice.

## 0.23.1 – Flashcard coverage and practice
- Adds 88 cards and brings existing topic decks into the five certification filters. Existing card IDs and progress are preserved.
- Advances practice after a missed card when another card is available. Missed cards remain eligible for review.

## 0.23.0 – Phase 18: Flashcard study (2026-11-28)
- Adds certification and topic filters, searchable side-by-side terms and definitions, and direct Study Guide links.
- Keeps recall practice, review progress and custom cards in the same Flashcards page.

## 0.22.0 – Phase 17: SOC investigation project (2026-11-27)
- Adds a Projects workspace with a seeded SOC handover, read-and-query evidence, factual checks and a report self-review rubric.
- Saves drafts and submitted reports with training progress. Submitted reports appear separately in the portfolio and can be exported as Markdown.
- Adds five project tests for simulated evidence, checks, export, backwards compatibility and storage.

## 0.21.2 – Backup and dependency fixes (2026-11-26)
- Validates backup structure before restore and replaces progress in one IndexedDB transaction. Interrupted or failed restores retain existing local progress.
- Updates Vite, the React plugin and Vitest to releases with a clean npm audit. Uses Node.js 24 LTS for development.
- Saves a finished mock before displaying its result, so an immediate reload retains the score.
- Adds four regression tests for legacy imports, restore rollback, competing restores and mock result persistence.

## 0.21.1 – Offline iPad launch (2026-11-26)
- Adds a Home Screen web app manifest, icons and an offline app cache for the hosted academy. The top bar confirms when setup is ready.
- Keeps the standalone HTML entry point. Offline study progress uses the same local IndexedDB store.

## 0.21.0 – Phase 16: Review Coach and device handoff (2026-11-26)
- **Network+ Review Coach:** recommends a 30-minute session from recent missed questions and failed lab checks. It links to the objective, a lab task and relevant flashcards, and compares recent performance against earlier work.
- **Unseen troubleshooting drills:** start with a broken office or two-site network, use the reported symptoms and verify the repair against its working baseline. The debrief connects the symptom, initial finding, fault and diagnostic check.
- **Question Bank:** 24 original Network+ scenarios across 14 objectives. Existing question IDs are preserved. Network+ now has 99 questions, and the bank has 324 overall.
- **Desktop and iPad handoff:** export a progress snapshot and resume the most recent active lab on the other device after confirming the import. Practice clocks pause in the transferred copy and exam clocks continue.
- Six focused regression tests, for 799 automated tests.

## 0.20.0 – Phase 15: Study guide (2026-11-26)
- **Study Guide:** week-by-week plans for Network+, Security+, GICSP, CySA+ and GRID, sized from Settings. Study items link to mapped labs, objective-filtered questions and domain flashcard decks. Progress comes from saved training activity.
- **Ready to book?** Each certification shows question-bank readiness, recent graded mocks against their target, the latest aligned practical exam and mapped lab completion. Results describe academy performance.
- **Command practice:** two-minute simulated terminal drills for subnet addressing, static routing and file permissions. Validation checks resulting state and accepts equivalent commands.
- **Project Portfolio:** previews completed lab evidence and learner reflections, labels external experience as self-reported and exports a Markdown skills report.
- Replaced the stale Cybersecurity Sandbox placeholder with links to existing functional SOC and security labs. All 14 practical exams are functional.
- Eight new regression tests, for 793 automated tests in total.

## 0.19.0 – Phase 14: Network+ gaps (2026-11-26)
- **NET-024 (Wireless, 2.3):** use a site survey, choose clear channels, apply WPA3 and SSID-to-VLAN mappings, and verify association, connectivity and guest isolation.
- **NET-025 (Cloud concepts, 1.3):** configure public HTTPS and private PAT egress, apply a stateless edge ACL and a stateful workload policy, and select service, deployment and connectivity models and an elasticity strategy.
- **NET-026 (Physical installation, 2.4):** choose an IDF and validate rack units, redundant PDU capacity, UPS runtime, environment, plenum media, channel length and patch-panel labels.
- Mapped all three labs to Network+ and the PXN-001 and PXC-NETP exam pools. Added 25 flashcards and nine focused regression tests.
- 152 functional labs, 14 practical exams, 300 questions and 785 automated tests.

## 0.18.0 – Phase 13: Question Bank (2026-11-26)
- New **Question Bank** page: 300 original exam-style scenario questions – Network+ 75, Security+ 84, CySA+ 45, GICSP 57, GRID 39 – at least 3 per objective/topic area of the objective map (including the lab gaps: cloud, wireless, physical installation), each option with an explanation. Single-answer and "Choose TWO" items.
- Practice: sets of 10 by certification, domain or objective; unseen questions and weak objectives first; "only questions I last got wrong" review.
- Timed mock exams per certification (NETP 40 q / 45 min, SECP 40 / 40, CYSA 30 / 40, GICSP 30 / 45, GRID 25 / 40, target 80%), questions per domain by the official weights (equal for GIAC topic areas), shuffled questions and options, timer survives closing the app, results by domain, objectives to review and explained review of missed questions.
- Readiness per objective (last-5 accuracy 60% + mapped labs 40%) and a domain-weighted readiness estimate on the Question Bank and in the Certification Tracker. The old "Scenario-based quizzes" planned panel is replaced.
- Persistence: `quiz` data (answers, mock sittings) in IndexedDB, backups and cloud sync; older backups load with empty quiz data.
- 13 flashcards (Exam Strategy).
- Tests: `tests/quiz.test.ts` (bank integrity incl. coverage of every objective and mock pool sizes, parser, grading, practice selection, shuffled mock grading, readiness, store and backup round trip). 764 tests, 149 labs.

## 0.17.0 – Phase 12: ICS/OT depth (GICSP / GRID) (2026-11-26)
- ICS-017 Analyze DNP3 and IEC 60870-5-104 traffic: a substation with a DNP3 RTU and an IEC 104 RTU. Baseline vs today's capture → every new src/dst/protocol/code combination; a SIEM detection for commands/restarts from anything but the SCADA front-end; triage of the OT IDS queue against an approved switching change (an unknown station's interrogation + breaker double command, a DNP3 Cold Restart from an unknown laptop; challenge/exam: the historian sending Direct Operate). Passive only.
- ICS-018 Design ISA/IEC 62443 zones, conduits and security levels: zones by function and criticality (free zone names – the asset partition is graded), SL-T per zone from a risk matrix, conduits from documented requirements, then remove every ZONE-FW rule without a conduit (live flows) and save.
- ICS-019 Segment and protect the safety instrumented system: SIS-FW default deny with only HMI1 and SIS-EWS allowed, Modbus DPI read-only for the HMI, safety engineering intact, and a walk-down: keyswitch to RUN, port seals, cabinet locked; no write may reach the SIS during the attempt (challenge/exam: the vendor engineering port too).
- ICS-020 Secure vendor remote access into OT: remove the direct internet-to-EWS path, JUMP1 → EWS1 SSH only, key + TOTP on JUMP1 (proved with a real login, while an attacker's password login fails), a vendor account that expires with the window, EWS1 AllowUsers USER@JUMP1 (challenge/exam: only the vendor's source may reach the jump host).
- Engine: IEC 104 + DNP3 link addresses in captures and tshark; IcsRole "sis" with keyswitch-gated writes; cabinet state and the `cabinet` field-tablet tool; SSH MFA enforcement in logins.
- Objective map: GICSP physical security / SIS (former gap) now covered; new topic areas G2.4, G3.4, G4.5, R2.3, R4.3; PXI-001 and PXG-001 pools updated.
- 65 flashcards (DNP3 & IEC 104, IEC 62443 Design, SIS & Safety, OT Remote Access) and 4 command-library entries.
- Tests: `tests/phase12.test.ts` (12 wrong-approach / valid-alternative tests). 753 tests, 149 labs.

## 0.16.0 – Phase 11: Network+ attack pack (2026-11-26)
- NET-022 Stop VLAN hopping and rogue root bridges: a laptop that negotiates a trunk through DTP on a factory "dynamic auto" desk port, a device in VLAN 1 double-tagging across trunks whose native VLAN is 1, and a small switch with priority 0 (and the lowest MAC) on two desk ports that becomes root. Fix with static access + nonegotiate, BPDU guard or root guard on desk ports, an unused native VLAN on both ends of every trunk (or `vlan dot1q tag native`), and a pinned root; challenge/exam also require unused ports shut down.
- NET-023 Defend against DHCP starvation and DNS cache poisoning: new laptops get no lease because a random-MAC DISCOVER flood filled R1's pool, and the office BIND resolver – an open resolver without DNSSEC validation – cached a forged answer for the bank portal. Stop the flood (port security or a DHCP snooping rate limit), clear the fake bindings, renew; restrict recursion (or block DNS from the internet on R1), enable DNSSEC validation, flush/restart and verify the validated answer (challenge/exam: two poisoned names and HTTPS to the real portal).
- Switching engine: DTP dynamic auto/desirable and nonegotiate with operational trunking used for STP and frame forwarding, per-trunk native VLANs with real mismatch leaks, `vlan dot1q tag native`, root guard evaluated on port roles (root guard on an uplink really blocks it), VLAN-hopping exposure analysis. New IOS commands: `switchport mode dynamic auto|desirable`, `switchport nonegotiate`, `switchport trunk native vlan`, `vlan dot1q tag native`, `spanning-tree guard root|none`, `ip dhcp snooping limit rate` (now enforced, err-disable reason dhcp-rate-limit), `show dtp interface`, `show interfaces X switchport`, `show spanning-tree inconsistentports`; `show interfaces trunk` shows negotiated trunks, native VLANs and CDP mismatch warnings.
- DHCP starvation in the DHCP engine (fake bindings persist until `clear ip dhcp binding`). DNS: a BIND caching resolver in the DNS engine (allow-recursion, forwarders, cache, DNSSEC validation for signed zones, spoofers that win only against an open, non-validating resolver), Linux `rndc` (flush, flushname, reload, reconfig, dumpdb, status) and `named-checkconf`; `dig` shows REFUSED and the ad flag.
- Objective map: Network+ 2.2, 3.4, 4.2, 4.3, 5.3 and Security+ 2.4, 3.2, 4.5; PXN-001 pools updated.
- 38 flashcards (Switch Attacks, DHCP & DNS Attacks) and 7 command-library entries.
- Tests: `tests/phase11.test.ts` (13 wrong-approach / valid-alternative tests). 725 tests, 145 labs.

## 0.15.0 – Phase 10: IPv6 completion (2026-11-26)
- IPv6 ACLs (`src/engine/acl6.ts`, IOS in `src/cli/ios6.ts`): `ipv6 access-list NAME` mode with sequence numbers, `permit|deny ipv6|tcp|udp|icmp`, any / host / prefix, `eq` and `range` ports, ICMPv6 types (echo-request/reply, nd-ns/nd-na, router-solicitation/advertisement, time-exceeded, unreachable, packet-too-big), `log`, `remark`, `no sequence N`; `ipv6 traffic-filter NAME in|out`; `show ipv6 access-list` with match counters (host tests count too), `clear ipv6 access-list counters`. The implicit nd-na/nd-ns permits come before the implicit deny, and Neighbor Discovery is evaluated against inbound filters – an explicit `deny ipv6 any any` breaks neighbour resolution as on real IOS.
- DHCPv6 (`src/engine/dhcp6.ts`): stateless and stateful pools (`ipv6 dhcp pool`, `address prefix`, `dns-server`, `domain-name`), `ipv6 dhcp server`, `ipv6 dhcp relay destination` (pool chosen by the relay's link-address), RA flags `ipv6 nd managed-config-flag` / `other-config-flag` and `ipv6 nd prefix … no-autoconfig`; NoAddrsAvail for stateful requests against a stateless pool; `show ipv6 dhcp pool|binding|interface`; `show ipv6 interface` shows the RA flags and filters. Clients: `sudo dhclient -6 [-S] [-r] eth0`, Windows `ipconfig /renew6` (follows the M/O flags) and `/release6`; DHCPv6 addresses are /128 with the on-link /64 from the RA; DNS shows in `resolvectl status` and `ipconfig /all`.
- IPv6 services and traceroute: `connect6` (TCP/UDP through ACLs to a listening service and back), `nc -6 -zv ADDR PORT`, `curl -g http://[ADDR]/`; `traceroute -6`/`traceroute6` (UDP probes), Windows `tracert -6` (ICMP), IOS `traceroute ipv6 ADDR` and `traceroute ADDR` – replacing the former "planned" messages.
- Labs: ADV-016 Configure DHCPv6 (stateless STAFF LAN, stateful SECURE LAN; challenge/exam via a relay to a central DHCPv6 router), ADV-017 Secure IPv6 traffic with ACLs (challenge/exam: an inherited ACL with an explicit deny that killed Neighbor Discovery), ADV-018 IPv6 troubleshooting with traceroute (2–3 random faults from six: missing route, IPv6 routing off, an ND-breaking filter that must be fixed rather than removed, wrong next hop, interface down, wrong server gateway).
- Objective map: Network+ 1.8, 3.4, 4.3, 5.1, 5.3, 5.5 and Security+ 3.2; the IPv6 section of PXN-001 now draws from five labs.
- 42 flashcards (IPv6 Services, IPv6 Security, IPv6 Troubleshooting) and 6 command-library entries.
- Tests: `tests/ipv6x.test.ts` (wrong approaches and valid alternatives for all three labs). 704 tests, 143 labs.

## 0.14.0 – Phase 9: labs for exam-objective gaps (2026-11-26)
- NET-021 Defend against Layer 2 attacks (Network+ 4.2 / 4.3 / 2.2, Security+ 2.4 / 4.5): users got leases from a rogue DHCP server, an ARP spoofer poisons the gateway entry and a MAC flood fills the CAM table. Find each attacker from client and switch evidence, then harden the access switch with DHCP snooping (trusted uplink), Dynamic ARP Inspection (trusted uplink; static binding for a static printer in challenge/exam) and port security, renew the clients and prove they reach the server through the real gateway.
- New Layer 2 security engine (`src/engine/l2sec.ts`, `src/cli/iosL2sec.ts`): port security, DHCP snooping with a binding table, Dynamic ARP Inspection with static `ip source binding`, err-disabled on violation, CAM-table overflow, and the show commands (`show port-security [interface]`, `show ip dhcp snooping [binding]`, `show ip arp inspection [vlan|interfaces]`, `show mac address-table [interface|count]`, `show interfaces status err-disabled`). The attacks are evaluated from live config in DHCP and packet delivery.
- SEC-021 Compliance audit of third-party vendor access (Security+ 5.3 / 5.4 / 5.5): audit a payment server against a written vendor-access standard (mapped to PCI DSS v4.0 8.2.7 and ISO/IEC 27001:2022 A.5.19–5.22), record PASS/FAIL per control as found, then fix account lifetime, real offboarding (a locked password does not stop SSH keys), exact sudo rights and SSH origin (AllowUsers USER@HOST) without locking out admins. Validation makes real SSH login attempts from the vendor gateway and an office PC.
- ICS-016 Apply ICS threat intelligence (GRID, CySA+ 1.4): a fictional TLP:AMBER+STRICT sector advisory. Work out exposure from the inventory (product AND firmware), load refanged IOCs into the TI feed, retro-hunt IOCs across all SIEM indexes, hunt the ATT&CK for ICS technique (FC 43 → FC 8) while excluding approved activity, stay passive and identify the compromised historian.
- Linux simulator: account expiry (`useradd/usermod -e`, `chage -E`, shown by `chage -l` and in /etc/shadow; enforced on SSH logins), `sshd AllowUsers USER@HOST` with wildcards, `sudo -l -U USER`, and `cp` may now overwrite a writable file in a directory the user cannot write (as real cp does).
- Objective map: NET-021, SEC-021 and ICS-016 now cover Network+ 4.2, Security+ 5.3 and 5.4, and GRID R3.3 (former gaps), and are added to the cert-aligned exams and to PXN-001, PXS-001 and PXG-001 pools.
- 71 flashcards (Layer 2 Security, Compliance, Third Parties, ICS Threat Intel) and 8 command-library entries.
- Tests: `tests/l2sec.test.ts` (engine behaviour and wrong approaches for NET-021) and `tests/phase9.test.ts` (SEC-021 and ICS-016 wrong approaches and valid alternatives). 678 tests, 140 labs.

## 0.13.0 – Phase 8: objective-level certification mapping and cert-aligned exams (2026-11-26)
- Objective map (`src/data/objectives.ts`): every certification broken into exam domains and objectives, each listing the labs that practise it.
  - Network+ N10-009 and Security+ SY0-701: official domains, weights and objective numbering.
  - CySA+ CS0-004: the four V4 domains and weights (34/26/24 from CompTIA, 16% from the draft objectives). Objectives use the CS0-003 wording grouped under the V4 domains, because V4 objective-level numbering was not verified. Labelled in the app.
  - GICSP and GRID: academy topic areas aligned to GIAC's outcome statements, because GIAC does not publish numbered objectives. Labelled in the app.
  - Objectives that no lab covers (e.g. Network+ wireless, cloud, physical installation; Security+ third-party risk and compliance; GICSP physical security / SIS; GRID ICS threat intelligence) stay in the list as "gap · theory only" instead of being hidden.
- Certification tracker: a per-domain, per-objective breakdown with lab status, domain weight, gap count, a "next lab for the weakest domain" button and a link to the cert's practical exam. The old "objective mapping planned" note is gone.
- Lab pages list the exam objectives each lab practises.
- Five new certification-aligned practical exams (PXC-NETP, PXC-SECP, PXC-CYSA, PXC-GICSP, PXC-GRID): one randomized section per domain, drawn from the non-beginner, non-capstone labs mapped to it. CompTIA exams are scored by the official domain weights; GIAC areas are weighted equally. Pass = 80% overall and at least 50% in every section. 14 practical exams in total.
- Exam results now list the objectives to review (those practised by sections under the pass mark), alongside the recommended labs.
- 47 new flashcards (deck "Exam Blueprints": domains and weights, key objectives, ISA/IEC 62443, the ICS Cyber Kill Chain, how PXC exams are scored). No new commands in this phase, so no command-library entries.
- Fix: the `--ok` colour (used for PASS on exam results) was never defined; it is now defined in both themes.
- Tests: new `tests/objectives.test.ts` (every mapped lab exists and carries that cert tag; every tagged lab is mapped; official weights sum to 100; gaps stay visible; cert exams plan without repeating a lab when the pools allow it, and score with domain weights). 645 tests in total.
- Exam planner: overlapping section pools no longer draw the same lab twice in one sitting when an alternative exists.

## 0.12.0 – Phase 7 (part 2): final capstones (2026-11-25)
- New CAP module with two capstone labs on one enterprise-to-plant network (internet, corporate LAN, IDMZ, control network, cell behind a five-legged ZONE-FW):
  - CAP-001 build and harden: zones and conduits with default deny, firewall management from IT-ADMIN only, cell Modbus DPI, an EWS host firewall (only the jump host may SSH in) and a passive asset inventory.
  - CAP-002 live IT→OT intrusion on the production plant: restore safety through the HMI, preserve and hash the sensor ring buffer, trace phishing → C2 → LSASS dump → jump host → EWS → PLC across every SIEM index, contain each layer (EDR, C2 block, rescoped jump conduit, the abused account on both hosts), restore tampered controller logic from golden images, triage and report.
- Two new practical exams: PXG-001 OT detection and response (GRID-style) and PXF-001 Final cross-domain practical (six sections, one per domain).
- 12 capstone flashcards and 2 command-library entries; capstone wrong-approach tests in tests/ics7.test.ts (635 tests in total).
- Catalog: 137 labs (135 domain labs + 2 capstones), all functional; 9 practical exams.

## 0.11.0 – Phase 7 (part 1): ICS/OT detection, incident response and defence (2026-11-25)
- Labs ICS-012 – ICS-015 functional (all 15 ICS labs now work):
  - ICS-012 anomalous industrial traffic: build a talker/function-code allowlist from a known-good capture, list every deviation in today's capture, turn the new-talker finding into a SIEM detection (index=ot) and triage OT IDS alerts against approved changes.
  - ICS-013 OT incident investigation: restore the process through the HMI first, preserve and hash the sensor ring buffer, correlate IT and OT evidence (email, EDR, firewall, Linux auth, OT index, EWS shell history) and contain at the endpoint, the IT/OT firewall and the abused account without touching the control loop.
  - ICS-014 industrial incident response plan: write a plant-specific plan (roles with operations, communication and reporting, containment, safety/SIS, recovery, exercise), build island-mode and reconnect scripts that are validated by actually running them on a copy of the plant, and run a golden-image recovery drill.
  - ICS-015 comprehensive industrial defence challenge: restore safety, investigate an intruder on the control network, contain it surgically (firewall, switch port or host firewall), build zone/conduit segmentation and Modbus function-code DPI, triage alerts and write an incident report with process impact.
- SIEM store helper (`siemStore`) so any analyst host can carry a SIEM/EDR console (used by the OT monitor and SOC workstation).
- Shell: `grep -f FILE` (patterns from a file) and `grep -x` (whole-line match), so `grep -vxFf allowlist today` works; `wc` with several files prints each file plus a total.
- Catalog: the Phase 7 ICS labs are labelled Phase 7 when functional, too.
- 88 new flashcards (OT anomaly detection, OT incident response, OT IR planning, IEC 62443, OT defence); 6 new command-library entries.
- Tests: 625 (new `tests/ics7.test.ts` proves wrong approaches fail and valid alternatives pass); the sync test now has a 30 s timeout (it re-imports the app twice and took ~7 s, over the 5 s default).
- The final capstones are not built yet: they are proposed to the owner first.

## 0.10.0 – Phase 6: SOC operations and incident response (2026-11-25)
- SOC engine: a simulated SIEM (indexes under /var/siem, SPL-like search language with filters, OR groups, IN, NOT, time ranges and the stats/top/rare/sort/head/tail/table/dedup/where/eval/delta/rename pipes, CSV output, saved searches, alert queue with status/owner/disposition/notes, dashboard), an EDR console (hosts, alerts, process trees, isolate/release enforced by the network engine, kill, quarantine, action log), a threat-intel lookup (ti), defang/refang, and date -d/-u/+FORMAT for timestamp conversion.
- Labs SOC-001 – SOC-020 functional: SIEM navigation, search and filtering, firewall logs, Windows and Linux authentication (spraying, brute force), impossible travel and MFA fatigue, misconfiguration vs attack, rogue privileged accounts, phishing triage and scoping, e-mail header analysis (SPF/DKIM/DMARC), IOC extraction and sweeps, EDR process-tree triage and response, beaconing, DNS tunnelling and bulk exfiltration, threat hunting, multi-format timeline normalisation, MITRE ATT&CK mapping, containment with business-impact checks, incident reporting, and a full multi-stage investigation challenge.
- PXO-001 SOC analyst practical exam (5 sections).
- 173 new SOC flashcards; 4 new command-library entries.

## 0.9.0 – Phase 5: ICS/OT security foundations (2026-11-25)
- ICS engine: simulated PLCs/RTUs (Modbus data model, identity, limits, diagnostic buffer), Modbus/TCP routed through the network engine, icsfw protocol-aware Modbus firewall enforced on forwarding Linux hosts, live SPAN/TAP capture, SIMPCAP capture files with a tshark display-filter compiler, HMI and historian runtimes, OPC UA and DNP3 server models; nmap -sV and modbus-discover recognise industrial services; PLCs report "no command shell" in the terminal.
- Tools: mbpoll, tshark, capinfos, hmi, historian, icsfw, uaclient, dnp3-master.
- Labs ICS-001 – ICS-011 functional: component identification, SCADA architecture with DNP3 polling, HMI/PLC polling analysis, commissioning a three-tier industrial network, Purdue mapping, Modbus incident traffic analysis, OPC UA/DNP3 hardening, IT/OT segmentation with safe validation, an industrial DMZ on a three-legged firewall, a function-code Modbus policy, and passive asset inventory.
- PXI-001 ICS cybersecurity defense practical exam (5 sections).
- 142 new ICS/OT flashcards; 7 new command-library entries.
- Fix: bash redirections are applied as fd assignments in order, so `cmd > file 2>&1` now captures stderr in the file.

## 0.8.0 – Phase 4B: Ethical hacking / assessment (2026-11-25)
- Assessment tooling on Linux: nmap (discovery, TCP/UDP scans with real open/closed/filtered states through firewalls and ACLs, -sV/-sC/-A/-O/-Pn, output files, engagement logging), a full curl (methods, data, headers, cookie jars, -i/-I/-L/-o) driving the ShopLab training web app, pwaudit (defensive weak-password screen), and a CVSS v3.1 base-score calculator.
- ShopLab: an intentionally vulnerable TRAINING web app configured via /opt/webapp/app.conf (reloaded on restart) – SQL injection, reflected XSS, IDOR, trusted-role-cookie privilege escalation, debug secret leakage, directory listing, missing security headers, verbose banner and insecure cookies, each toggleable so a host can be exploited and then fixed and retested.
- Labs ETH-001 – ETH-015 functional: scope/authorization, asset discovery, authorized port scanning, service enumeration, config review, scanner-finding validation, insecure authentication, OWASP web flaws, broken access control, insecure app configuration, password-policy assessment, CVSS scoring, remediation, remediation validation (retest), and the final assessment report.
- PXE-001 Ethical hacking / assessment practical exam (5 sections).
- 72 new assessment flashcards; 5 new command-library entries.
- Ethics: all ETH labs are authorized tests of isolated, in-scope training hosts; tooling is assessment/defense-oriented; the vulnerable app is a clearly-labelled simulation confined to the lab.

## 0.7.0 – Phase 4A: Security fundamentals (2026-11-25)
- Linux security tooling: iptables (stateful filter table enforced on forwarded and inbound packets, LOG to kern.log, save/restore/persistence), sysctl with sysctl.d, real SHA-256/SHA-1/MD5 and TOTP, openssl (symmetric encryption, key pairs, public-key encryption, signatures, CSRs, CA signing, verification, s_client), CA trust store, nginx TLS with chain/date/SAN/key checks (curl https now verifies), restic with local and append-only rest-server repositories, a simulated vulnerability scanner, versioned packages and apt changelog; awk gained -v, field assignment and next; Linux hosts honour /etc/hosts.
- Labs SEC-001 – SEC-020 functional: risk register, CIA, least privilege, RBAC/SoD, zone firewall policy, firewall troubleshooting (5 fault types), IoT segmentation with VLANs and ACLs, IDS alert triage and tuning, bastion access, encryption, hashing/FIM, PKI repair, TOTP MFA, insecure configurations, vulnerability scanning with false-positive validation, risk-based prioritisation (KEV/EPSS), kernel and service hardening, 3-2-1 immutable backups, ransomware restore with RPO, and a comprehensive challenge.
- PXS-001 Security administrator practical exam (5 sections).
- 131 new security flashcards; 13 new Linux security command-library entries.

## 0.6.0 – Phase 3B: Windows and Active Directory (2026-11-24)
- New simulated Windows OS (src/os/windows): local SAM accounts and groups, NTFS ACLs with inheritance and deny/explicit precedence, SMB shares with share permissions, Windows Defender Firewall (profiles, default action, rule precedence, enforced in the network engine), Security/System event logs, services, Defender + ASR rules, registry-based policy, hosts file and DNS client.
- Active Directory model: forest/domain creation (Install-ADDSForest), DNS SRV records, users, groups with scope rules (AGDLP), OUs with protection, computers, domain join with real failure modes (DNS, delegated rights, stale object), delegation (dsacls), password/lockout policy, account flags (SPN, preauth, delegation), krbtgt.
- Group Policy: GPOs with registry-based settings, links, link order, enforced, block inheritance, security filtering, GPO status; LSDOU resultant policy; gpupdate and gpresult with real filtering reasons.
- PowerShell-subset interpreter: pipelines of objects, script blocks, $_, variables, hashtables, arrays, if/foreach, comparison operators, string interpolation with $(...), Format-Table/List, Import/Export-Csv, Group/Sort/Measure/Select/Where-Object; CMD tools (net, icacls, whoami, gpupdate, gpresult, netsh advfirewall, dsacls) inside the same shell.
- Labs WIN-001 – WIN-015 functional (local accounts, NTFS/share access, Windows networking and the hosts file, building a DC, AD users/groups, OUs and delegation, domain join, GPOs, GP troubleshooting with 5 fault types, firewall, event-log intrusion investigation, bulk administration from CSV, lockouts vs password spraying, endpoint hardening with an audit, AD security assessment).
- PXW-001 Windows and Active Directory practical exam (5 sections).
- 120 new Windows/AD flashcards (548 total), 21 new PowerShell command-library entries.

## 0.5.0 – Phase 3A: Linux administration (2026-11-24)
- Scope: the Cloud/Azure module (CLD-001 – 015), AZ-900/Azure certifications, the cloud exam and Azure cards were removed – the curriculum is now 135 cybersecurity labs.
- New simulated Linux OS (src/os/linux): virtual filesystem with permissions and special bits, accounts and groups, sudoers parsing and enforcement, su, systemd units/processes/journal, auth.log and syslog, cron, SSH key login with StrictModes, netplan, apt, a Lynis-style audit, and a bash-subset shell (pipes, redirects, globs, variables, $(...), arithmetic, if/elif/else, for, while read, test, scripts with arguments). Phase 1–2 networking commands keep working inside the new shell.
- In-app editor for nano/vi, visudo (rejects broken syntax) and crontab -e (rejects invalid schedules).
- Labs LNX-001 – LNX-015 functional (navigation, files, users, permissions, sudo, netplan networking, SSH hardening, processes/services, log analysis, log pipelines, cron and persistence hunting, scripting graded on unseen input, ufw, server hardening, multi-fault troubleshooting challenge).
- PXL-001 Linux administrator practical exam.
- 152 new Linux flashcards (428 total after removing the Azure cards), 15 new command-library entries. Flashcard answers may now contain shell pipes.
- Fixes: grep -o returned nothing after a match test; sed now honours escaped delimiters and \t/\n in replacements.

## 0.4.0 – Phase 2C: Advanced Networking complete (2026-11-24)
- Engine: link quality (speed/duplex negotiation, duplex mismatch, damaged cables, loss/latency, interface error counters); IPsec site-to-site VPN (crypto maps, phase 1/2 matching, mirrored ACLs, NAT-before-crypto, encaps/decaps); full IPv6 stack (RFC 5952 formatting, EUI-64, link-local, SLAAC, NDP, static routes, OSPFv3 incl. router-ID requirement and default-information originate); sandbox fault injection engine.
- CLI: IOS `duplex`, `speed`, `show interfaces <if>`, `crypto isakmp policy/key`, `crypto ipsec transform-set`, `crypto map`, `show crypto isakmp sa / ipsec sa / map`, `debug crypto isakmp`, ACL sequence numbers (`5 deny …` inserts), `ipv6 unicast-routing`, `ipv6 address [eui-64|link-local]`, `ipv6 enable`, `ipv6 route`, `ipv6 ospf`, `ipv6 router ospf`, `show ipv6 interface [brief] / route / ospf [neighbor] / neighbors`, `ping ipv6`; Linux `ethtool`, `ip -6 addr/route/neigh`, `ping -6`/`ping6`, link-local `%eth0`; Windows IPv6 in `ipconfig`, `ping -6`, `netsh interface ipv6`.
- Labs ADV-004, 005, 012, 013, 014, 015 functional – all 35 Phase 2 labs now work.
- PXN-001 Network engineer practical exam: five randomized sections (switching, routing, IPv6, services & security, troubleshooting), overall timer, per-section exam attempts, pass rule (80% overall, ≥ 50% per section), results history and practice recommendations.
- Sandbox: inject 1–3 hidden faults into your own working network (11 fault types), hints, reveal, check repair against the recorded baseline, automatic "Before fault injection" snapshot. Cabling dialog: "Replace cable".
- 86 new flashcards (279 total), 10 new command-library entries. Tests: 189.
- Fix: interface error counters were attributed to the wrong end of a link with a duplex mismatch; topology memo key now includes speed and IPv6 settings.

## 0.3.0 – Phase 2B: Advanced Networking, part 1 (2026-11-24)
- Engine: OSPFv2 (multi-area, DR/BDR election, passive, router-id, area range summarisation, default-information originate, AD 110), spanning tree per VLAN with storm detection, PortFast/BPDU guard (err-disabled), LACP/static EtherChannel, HSRP with preempt/tracking/virtual MAC, ACL hit counters.
- CLI: router ospf mode, network/area/passive/router-id, ip ospf cost/hello/dead, show ip ospf neighbor/interface brief/protocols, debug ip ospf adj; spanning-tree vlan priority/root, show spanning-tree, show interfaces status; channel-group, interface port-channel, show etherchannel summary; standby ip/priority/preempt/track, show standby brief; show access-lists with matches, clear access-list counters. Global commands now work from sub-modes like real IOS; (config-subif) prompt.
- Labs ADV-001, 002, 003, 006, 007, 008, 009, 010, 011 functional.
- Topology view: STP-blocked links (amber, "STP BLK"), bundled links (thick), err-disabled (red), parallel links drawn side by side.
- 45 new flashcards (193 total), 6 new command-library entries.
- Fix: IOS log-style output (e.g. %LINK-5-CHANGED after shutdown) is no longer mistaken for an error when recording configuration changes.

## 0.2.0 – Phase 2A: Networking Fundamentals complete (2026-11-24)
- Engine: router-on-a-stick sub-interfaces, ACLs (standard/extended/named, in/out), NAT/PAT incl. static NAT with proxy ARP, DHCP server/relay/APIPA, DNS server and client tools, ufw host firewall, TCP/UDP services, packet capture per device, OS-specific TTLs.
- CLI: ~45 new IOS commands (dot1Q, access-list, ip nat, ip dhcp, ip dns/host, show access-lists / ip nat translations / ip dhcp binding / hosts); Linux dhclient, resolvectl, nslookup, dig, curl, nc, ss, systemctl, apt install, ufw, tcpdump; Windows ipconfig /renew /release, nslookup, curl, netsh dns/dhcp.
- Labs NET-006 – NET-020 functional (routing, router interfaces, static routes, routing troubleshooting, VLANs, access ports, trunks, inter-VLAN routing, DHCP, DNS, NAT/PAT, host firewall, packet analysis, comprehensive challenge), each with 4 modes, seeded randomisation and reference solvers.
- Tests: 109; every lab solved for 200 seeds × 4 modes through the real CLI, and proven unsolved for 60 seeds × 4 modes even with correct answers typed.
- Sandbox: Enterprise template (VLANs, router-on-a-stick, DHCP, DNS, intranet server). 56 new flashcards (148 total – earlier notes overstated this). 14 new command-library entries.
- Fix: two built-in flashcards were split incorrectly by a stray delimiter.

## 0.1.0 – Phase 1 core platform (2026-11-24)
- Network simulation engine: L2 broadcast domains with VLAN/trunk handling, routing tables with longest-prefix match, ARP, TTL, ping/traceroute with bidirectional checks and failure explanations.
- CLI: Linux & Windows host shells; Cisco IOS-style router/switch CLI with modes, abbreviations, `do`, FRR CIDR syntax; unsupported commands return explicit errors.
- Labs NET-001 – NET-005 fully functional with guided/practice/challenge/exam modes, deterministic seeds, randomized faults (NET-004), 5-level hints, solutions, takeaways.
- 150-lab catalog with IDs, difficulty, prerequisites, duration, objectives, cert mapping, environment type, completion requirements; planned labs labelled.
- Timer engine (untimed/stopwatch/countdown/exam), active vs elapsed time, refresh recovery, auto-pause in background.
- Attempt history, personal records (equivalent-attempt comparison), mastery levels 0–5, spaced review queue, mistake journal.
- Dashboard, analytics, master checklist, library, learning paths, daily planner, cert tracker, command library, flashcards (92 cards), knowledge base, network sandbox with snapshots, settings with JSON backup/restore and CSV/Markdown export.
