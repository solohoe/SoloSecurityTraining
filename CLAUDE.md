# Cyber Training Academy – project guide for Claude Code

Owner: Nisael. IT support professional working toward ICS/OT security. Cert targets, in order: Network+, Security+,
GICSP, CySA+, GRID. **No Azure content.** Learns best hands-on, and uses the app on desktop and iPad.

## What this is
A hands-on cybersecurity training academy: a single-page React + TypeScript app (Vite) with a simulated
network/OS engine. Every lab runs against simulated devices in the browser, with no real hosts.
Build output is one self-contained file: `dist/index.html`.

## Commands
- `npm install` – first time only
- `npm run dev` – local dev server
- `npx tsc --noEmit -p .` – type check (must be clean)
- `npx vitest run` – full suite (~32 min on the Windows verification host; every lab is solved for 200 seeds × 4 modes)
- `npx vitest run tests/labs.test.ts -t "ICS-01"` – test only some labs
- `npx vite build` – produces dist/index.html

## Non-negotiable rules
- **No fake results.** Validation checks real simulated state (configs, files, live connections via the
  network engine, alert state, saved searches re-run against the data). Never check that a command was
  typed. Accept any correct solution.
- **Start state must fail** even with the correct answers typed in, so every lab needs real hands-on work.
  tests/labs.test.ts enforces this.
- **Randomized and replayable.** `generate(seed, mode)` gives different IPs, names and values per seed.
  Unlimited replay. There are 4 modes: guided / practice / challenge / exam. Exam mode has a timer, and
  history is kept. `hard(mode)` adds extra tasks in challenge and exam modes.
- **Each lab** has a concept, takeaways, tasks with checks, answers, guided steps, 5 hints (the last one is
  the full solution), a solution, and a `solve()` that really solves it. solve() is used by the tests.
- **Planned features are clearly labelled as planned.** Never present unimplemented things as working.
- **Ethics.** ETH labs are authorized assessments of isolated, in-scope training hosts. Tooling is
  defensive/assessment-oriented (e.g. `pwaudit`, not a password cracker). Do not add cracking or
  exploitation tooling.
- **OT safety.** ICS labs are read-only and safety-first: no writes or aggressive scans against PLCs
  unless the task requires it. Passive methods are preferred, and validation must be gentle.
- **Lots of flashcards** for every new topic (the owner studies with them). Add them to
  `src/data/flashcards.ts` (`Deck|Front|Back` lines). Also add command-library entries in
  `src/data/commands.ts`.

## Code map
- `src/engine/` – topology, network delivery (routing, ACLs, iptables, icsfw DPI, EDR isolation, L2 security).
- `src/os/linux/` – Linux shell and commands. Newer tool sets:
  - `seccmds.ts` (Phase 4A)
  - `ethcmds.ts`, `nmap.ts`, `webapp.ts` (4B)
  - `icscmds.ts` (5)
  - `soccmds.ts` (6): `siem`, `edr`, `ti`, `defang`, `date -d`
- `src/os/ics/` – PLC model and Modbus (`model.ts`), Modbus over the network (`net.ts`), SIMPCAP captures
  and the tshark filter compiler (`pcap.ts`).
- `src/os/soc/siem.ts` – SIEM event store and the SPL-like query language.
- `src/labs/catalog.ts` – the curriculum table. Rows look like `ID|title|level|min|status|certs|prereqs|objectives`,
  with status `s`. `FUNCTIONAL_IDS` must list functional labs **in catalog order**.
- `src/labs/index.ts` – the map from lab ID to its FunctionalLab.
- `src/labs/exams.ts` – practical exams (sections that draw from pools of lab IDs), incl. generated cert exams.
- `src/data/objectives.ts` – certification domains/objectives → labs.
- `src/labs/functional/*.ts` – the labs, plus helpers:
  - `common.ts`, `linuxCommon.ts`, `windowsCommon.ts`, `secCommon.ts`
  - `ethCommon.ts`, `icsCommon.ts` (`plc`, `icsHost`, `otFirewall`, `writeCapture`, `readValues`)
  - `socCommon.ts` (`socEnv`, noise generators, `savedEvents`, `savedTop`, `alertState`, `actions`, `reach`)
- `tests/` – vitest. Engine tests per domain (`ics.test.ts`, `soc.test.ts`, …) and `labs.test.ts`
  (solvability + start-state-fails).

## Registering a new lab
1. Write the FunctionalLab in `src/labs/functional/<file>.ts` (copy the structure of ics2.ts or soc2.ts).
2. Import it and add it to the map in `src/labs/index.ts`.
3. Add its ID to `FUNCTIONAL_IDS` in `catalog.ts` (catalog order!) and make sure the catalog row status is `s`.
4. Run `npx vitest run tests/labs.test.ts -t "<ID>"`.

## Status
- Done:
  - Phase 2 Networking (NET-001–020, ADV-001–015)
  - Phase 3 Linux (LNX), Windows/AD (WIN)
  - Phase 4 Security fundamentals (SEC-001–020), Ethical hacking (ETH-001–015)
  - Phase 5 ICS/OT (ICS-001–011, PXI-001)
  - Phase 6 SOC (SOC-001–020, PXO-001)
  - Phase 7 labs ICS-012–015 (`src/labs/functional/ics3.ts`): OT anomaly detection, OT incident investigation,
    industrial IR plan, comprehensive defence challenge. OT labs host a SIEM on any analyst box via
    `siemStore()` in socCommon (device id must be `ws`); `tests/ics7.test.ts` holds the wrong-approach /
    valid-alternative checks.
  - Final capstones (`src/labs/functional/cap.ts`, module CAP): CAP-001 build and harden, CAP-002 live IT→OT
    intrusion, on one enterprise-to-plant network (`plantNet()`, five-legged ZONE-FW). Exams PXG-001, PXF-001.
  - Phase 8 (0.13.0): objective-level cert mapping in `src/data/objectives.ts` (`CERT_MAPS`, `objectivesForLab`).
    NETP/SECP official numbering; CYSA = V4 domains + CS0-003 objective wording (labelled); GICSP/GRID = academy
    topic areas. Uncovered objectives stay listed as gaps. Five cert-aligned exams `PXC-<CERT>` are generated from
    the map in `exams.ts` (`CERT_EXAMS`, weighted by domain %). A new cert-tagged lab must be added to the map
    (tests/objectives.test.ts enforces it).
  - Phase 9 (0.14.0): gap labs NET-021 (`l2attacks.ts`; L2 security engine `src/engine/l2sec.ts` + IOS commands
    `src/cli/iosL2sec.ts`; attacker devices carry `attack: { rogueDhcp | arpSpoof | macFlood }`), SEC-021
    (`sec3.ts`, `sshProbe` = real SSH login attempt on a clone), ICS-016 (`ics4.ts`, fictional advisory/vendor).
    Linux: account expiry (`LinuxUser.expires`), AllowUsers USER@HOST. Wrong-approach tests: `tests/l2sec.test.ts`,
    `tests/phase9.test.ts`.
  - Phase 10 (0.15.0): IPv6 completion – `src/engine/acl6.ts` (IPv6 ACLs, ND through inbound filters),
    `src/engine/dhcp6.ts` (DHCPv6 + relay), `connect6`/`traceroute6` in ipv6.ts, IOS commands in `src/cli/ios6.ts`
    (modes `acl6`, `dhcp6`), host commands in `src/cli/host6.ts`. Labs ADV-016/017/018 in `ipv6b.ts`;
    wrong-approach tests in `tests/ipv6x.test.ts`.
  - Phase 11 (0.16.0): Network+ attack pack – NET-022/NET-023 in `l2attacks2.ts`. Engine: DTP (`Iface.dtp`,
    `nonegotiate`, `effMode`/`operTrunk` in l2sec.ts), `nativeVlan`, `rootGuard` (l2.ts `stp` → `solveStp`),
    `vlanHopExposure`, DHCP starvation (`starvationActive` in services.ts), BIND resolver (`bindLive`, `dnsCache`,
    `dnssecZones`; Linux `src/os/linux/dnscmds.ts`). Tests: `tests/phase11.test.ts`.
  - Phase 12 (0.17.0): ICS/OT depth – ICS-017..020 in `ics5.ts`. Engine: IEC 104/DNP3 fields in `src/os/ics/pcap.ts`,
    `IcsRole 'sis'` keyswitch-gated writes + `cabinet` (model.ts), `cabinet` tool in icscmds.ts, SSH MFA in
    `sshLogin` (cmdSystem.ts). Tests: `tests/phase12.test.ts`.
  - Phase 13 (0.18.0): Question Bank – `src/core/quiz.ts` (DSL `@ CERT OBJ DIFF` / `? stem` / `+ right :: why` /
    `- wrong :: why`, pickPractice, mockPlan/buildMock/gradeMock, readiness), questions in `src/data/questions/*.ts`
    (≥3 per objective – tests/quiz.test.ts enforces it, so a new objective needs questions), store actions
    `src/store/quiz.ts`, page `src/ui/pages/QuestionBank.tsx` (#questions). AppData.quiz {answers, mocks}.
  - Phase 14 (0.19.0): NET-024 wireless (2.3), NET-025 vendor-neutral cloud networking (1.3) and NET-026 physical installation (2.4). All three are mapped to PXN-001 and PXC-NETP. Regression tests: `tests/phase14.test.ts`.
  - Phase 15 (0.20.0): Study Guide, Ready to book? dashboard, three timed command drills, Cybersecurity Labs navigation and a Project Portfolio with Markdown export. Focused tests: `tests/phase15.test.ts`.
  - Phase 16 (0.21.0): Network+ Review Coach, unseen troubleshooting drills, 24 new Network+ questions and file-based device handoff. Focused tests: tests/phase16.test.ts.
  - Phase 17 (0.22.0): Projects workspace with a simulated SOC investigation, separate factual checks and report rubric, saved drafts, and incident-report export.
  - Phase 18 (0.23.0): Flashcards supports certification selection, topic filters, searchable Terms & Definitions and recall practice. Version 0.23.1 adds 88 cards and fixes advancement after a miss. Version 0.23.2 adds 24 offline lessons with explanations for all 100 mapped objectives, plus examples and checks. Version 0.23.3 adds 55 detailed topics and official exam outline links. Version 0.23.4 adds the Network+ N10-009 objective-by-objective course. Version 0.23.5 adds the focused lesson layout and offline spaced recall.
  - 0.24.0 AI tutor: `src/core/tutor.ts` `buildTutorContext` (tasks + live check results + compact device configs + recent commands; the reference solution only after the attempt ends), `tutorRules`, `buildTutorInput`. UI `src/ui/components/TutorPanel.tsx` (Hints tab during an attempt, Results tab for the debrief), store `src/store/tutor.ts`. It calls Claude through the artifact runtime `sample` capability (`claudeUse('sample')` in `src/store/cloud.ts`), so it only works when the app is opened as the published Claude artifact; elsewhere it shows as unavailable. Tests: `tests/tutor.test.ts`.
  - 0.25.0 academy-wide AI tutor: `src/core/assistant.ts`, `src/ui/components/TutorDock.tsx` (every page except a lab workspace), `src/store/assistant.ts`, `AppData.tutor`. Off during running mocks/practical exams; `data-tutor-unanswered="true"` marks content it must not give away. Tests: `tests/assistant.test.ts`.
  - 0.26.0 Study Guide notes: `src/core/studyNotes.ts`, `src/store/studyNotes.ts`, `src/ui/pages/StudyNotes.tsx` (Write notes pop-up with Publish/Erase, My notes tab; notes are Knowledge Base notes tagged `study-guide`). Never call `ask()` from inside a modal `<dialog>` (it opens underneath); confirm inline. Tests: `tests/studyNotes.test.ts`.
  - 0.27.0 Network+ coverage audit: extra lesson sections in `src/data/networkCourse.ts`, terms in `networkTerms.ts`, 30 flashcards appended (card IDs are index-based: always append), 15 NETP questions appended (IDs are per-objective counters in file order: always append). Exam-at-a-glance card in `NetworkCourse.tsx`.
  - 0.28.0 Flashcard notes: shared `NotesDialog`/`NotesList` in `src/ui/pages/StudyNotes.tsx` with a `source` (`study-guide` or `flashcards`); `publishNote`/`notesFor`/`noteTopic` in core/store `studyNotes.ts`.
  - 0.29.0 Flashcards shuffle and typed-answer quiz: `src/core/flashQuiz.ts` (`shuffleBy`, `checkAnswer`), `src/ui/pages/FlashQuiz.tsx`. Tests: `tests/flashQuiz.test.ts`.
  - 0.30.0 Flashcard answer boxes: `src/ui/pages/CardNote.tsx`, `src/store/cardNotes.ts`, `AppData.cardNotes` (KV key `cardNotes`). Tests: `tests/cardNotes.test.ts`.
- 152 functional labs (all), 14 practical exams, 339 questions. The full suite contains 846 tests.

## Remaining
- Phases 1–18 of the agreed roadmap are complete. Future scope is listed in `AGENTS.md` and awaits direction.

## After every phase (always)
1. Full tests pass, tsc is clean, `npx vite build` succeeds.
2. Do a browser check of a couple of the new labs (open dist/index.html, solve a lab, check the console for errors).
3. Update `README.md` (status block + simulator scope/limits), `CHANGELOG.md` (new version entry), and
   `IMPLEMENTATION_CHECKLIST.md`, `AGENTS.md` and this file.
4. Report to the owner:
   - what was completed and what is functional
   - limitations
   - how to run and test
   - which labs to practise
   - what the next phase is
