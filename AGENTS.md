# AGENTS.md – Cyber Training Academy

This file is the complete hand-over for coding agents (OpenAI Codex or others). It does not assume access to any
earlier conversation. Read it fully before changing code. `CLAUDE.md` holds the same rules in shorter form. If the
two disagree, the code and tests are the source of truth; update both files when you change something.

---

## 1. Purpose and original requirements

**Owner:** Nisael, an IT support professional moving into ICS/OT (industrial control system) security.

**Certification path, in this order:** CompTIA Network+ (N10-009) → Security+ (SY0-701) → GIAC GICSP →
CompTIA CySA+ (CS0-004) → GIAC GRID.

**What the app is:** a personal, hands-on cybersecurity training academy that runs entirely in the browser. Every
lab runs against simulated devices (routers, switches, Linux and Windows hosts, PLCs, SIEM/EDR consoles), with
no real hosts. The owner learns best hands-on and uses the app on **desktop and iPad**.

**Original requirements (still binding):**
- A full curriculum catalog with a master lab checklist. Planned items are always visibly labelled "planned".
- A state-based simulation engine, an interactive terminal per device, and automatic validation of lab state.
- Unlimited replay: randomized scenarios per seed, start/resume/restart/repeat, and 4 learning modes
  (guided / practice / challenge / exam).
- A timer system: untimed, stopwatch, countdown and exam. It supports pause/resume, tracks active vs elapsed
  time and recovers after a refresh.
- Full attempt history: seed, commands, config changes, hints used, solution viewed, score.
- Mastery levels, spaced review, performance analytics, a mistake journal, flashcards (Leitner), a knowledge
  base, a command library, a certification tracker, practical exams, and JSON backup/restore plus CSV/Markdown
  export.
- **No Azure content anywhere** (the owner's explicit decision; the cloud/Azure module was removed).
- Honesty: scores and readiness describe performance in this app only. Never claim they predict an exam
  result, and never present unimplemented features as working.

---

## 2. Technology stack and architecture

- **Stack:** React 18 + TypeScript 5 (strict), built with Vite 7 and `vite-plugin-singlefile`. Tests use
  Vitest 5 (node environment), with `fake-indexeddb` and `jsdom` available. There is no backend.
- **Build output:** one self-contained file, `dist/index.html` (about 2.4 MB, no external requests).
  **`dist/index.html` is committed** and must be rebuilt (`npx vite build`) whenever `src/` changes.
- **Persistence:** IndexedDB (`src/store/db.ts`) with a diff-based autosave (`src/store/store.ts`). Optional
  cloud mirroring (`src/store/cloud.ts`) works only when the app runs as a published Claude artifact with
  `db`/`user` capabilities. Everywhere else it is a no-op and the app is local-only.
- **Routing:** hash routes (`#dashboard`, `#questions`, `#lab-NET-001`, `#lab-NET-001-work`), handled in
  `src/ui/App.tsx`.

### Code map

```
src/
  engine/          Pure-TS network simulation (no UI)
    types.ts         Topology / Device / Iface types
    network.ts       Devices, links, L2 broadcast domains, VLANs/trunks, routing, ARP, delivery, ping, traceroute
    ip.ts, rng.ts    IPv4 maths; seeded PRNG (mulberry32) – all randomness must come from it
    acl.ts, acl6.ts  IPv4 ACLs; IPv6 ACLs (implicit ND permits before the implicit deny)
    services.ts      DHCP, DNS, NAT, services, DHCP starvation, BIND resolver
    l2.ts, l2sec.ts  STP (+ root guard), EtherChannel; port security, DHCP snooping, DAI, DTP, native VLAN
    l3proto.ts       OSPF, HSRP
    ipv6.ts, dhcp6.ts  IPv6 addressing/SLAAC/NDP/OSPFv3/connect6/traceroute6; DHCPv6 + relay
    linkq.ts, vpn.ts, faults.ts   Duplex/cable faults; IPsec; sandbox fault injection
  cli/             Command parsers (IOS CLI: iosCli.ts, iosL2sec.ts, ios6.ts; host shells: hostCli.ts, host6.ts…)
  os/linux/        Simulated Linux: VFS, users, sudo, systemd, sshd, shell (bash subset) and tool sets:
                   seccmds.ts (iptables, openssl, restic, vulnscan…), ethcmds.ts/nmap.ts/webapp.ts (assessment),
                   icscmds.ts (mbpoll, hmi, historian, tshark, cabinet…), soccmds.ts (siem, edr, ti, defang),
                   dnscmds.ts (rndc, named-checkconf)
  os/windows/      Simulated Windows + Active Directory + PowerShell subset (ps.ts, cmdlets.ts, adcmdlets.ts)
  os/ics/          PLC/RTU model + Modbus (model.ts), Modbus over the network (net.ts), SIMPCAP + tshark (pcap.ts)
  os/soc/siem.ts   SIEM event store + SPL-like query language
  labs/
    catalog.ts       Curriculum table (pipe-delimited rows) + FUNCTIONAL_IDS + CERTS + MODULES
    index.ts         Map lab ID → FunctionalLab
    types.ts         FunctionalLab / Scenario / Task / CertId types
    exams.ts         Practical exams (sections drawn from lab-ID pools) + generated cert exams (CERT_EXAMS)
    functional/*.ts  The labs, plus helpers: common.ts, linuxCommon.ts, windowsCommon.ts, secCommon.ts,
                     ethCommon.ts, icsCommon.ts, socCommon.ts
  core/            model.ts (AppData), progress.ts (mastery/review), timer.ts, validation.ts, quiz.ts (question bank)
  data/            flashcards.ts, commands.ts, objectives.ts (cert → domains → objectives → labs), questions/*.ts
  store/           db.ts, store.ts, cloud.ts, exams.ts (practical exam actions), quiz.ts (question bank actions)
  ui/              App.tsx (nav + routes), pages/*.tsx, components/*.tsx (Terminal, Topology, dialogs, common)
tests/             Vitest suites (see §6)
```

### Lab model (`src/labs/types.ts`)
A `FunctionalLab` has `meta`, `concept`, `takeaways`, `related`, `canonicalSeed`, and
`generate(seed, mode) → Scenario`. A `Scenario` contains:
- `brief` and the `topology`
- `tasks` – each with `check(ctx)` that inspects real topology state
- `answers` – typed answer fields
- `guided` – guided steps
- `hints` – exactly 5: conceptual, diagnostic, area, command, then the full solution
- `solution` and `examMinutes`
- `solve(topo)` – a reference solver that drives the real CLI; the tests use it

Use `hard(mode)` (challenge or exam) to add extra tasks.

### Catalog rows (`src/labs/catalog.ts`)
Each row is `ID|title|difficulty(B/I/A/E)|minutes|env|certs(;)|prereqs(;)|objectives(;)`. For a browser lab,
`env` is `s`. A lab is "functional" only if its ID is in `FUNCTIONAL_IDS`, which **must list labs in catalog
order**. `tests/labs.test.ts` asserts the total lab count (currently 152), so update that number when adding a
row.

---

## 3. Completed development phases

All phases below are implemented, tested and committed. `CHANGELOG.md` has the details per version.

| Phase | Version | Content |
|---|---|---|
| 1 | – | Catalog, checklist, persistence, replay, timers, history, engine, terminal, validation, analytics, mastery, flashcards, KB, mistake journal, backup |
| 2 | – | Networking NET-001–020, ADV-001–015 (OSPF, STP, EtherChannel, HSRP, IPv6, VPN, design), sandbox + fault injection, PXN-001 |
| 3 | – | Linux LNX-001–015 (PXL-001); Windows/AD WIN-001–015 (PXW-001) |
| 4 | – | Security fundamentals SEC-001–020 (PXS-001); Ethical hacking ETH-001–015 (PXE-001), defensive tooling only |
| 5 | – | ICS/OT ICS-001–011 (PLCs, Modbus, DPI firewall, captures, OPC UA/DNP3 models), PXI-001 |
| 6 | – | SOC-001–020 (SIEM, EDR, threat intel), PXO-001 |
| 7 | – | ICS-012–015 (OT detection, OT IR, IR plan, defence challenge); capstones CAP-001/002; exams PXG-001, PXF-001 |
| 8 | 0.13.0 | Objective-level cert mapping (`src/data/objectives.ts`), gaps shown; 5 cert-aligned exams PXC-NETP/SECP/CYSA/GICSP/GRID |
| 9 | 0.14.0 | NET-021 L2 attacks (port security, DHCP snooping, DAI), SEC-021 vendor-access audit, ICS-016 ICS threat intel |
| 10 | 0.15.0 | IPv6 ACLs, DHCPv6, IPv6 services/traceroute; ADV-016/017/018 |
| 11 | 0.16.0 | DTP/VLAN hopping, native VLAN, root guard, DHCP starvation, BIND/DNSSEC; NET-022/023 |
| 12 | 0.17.0 | IEC 104/DNP3 captures, ISA/IEC 62443 zones/SL-T, SIS keyswitch + cabinet walk-down, SSH MFA; ICS-017–020 |
| 13 | 0.18.0 | Question Bank: 300 original MCQs (≥3 per objective), practice, missed review, timed mocks by domain weight, readiness per objective (60% questions + 40% labs) |
| 14 | 0.19.0 | NET-024 wireless, NET-025 vendor-neutral cloud networking, NET-026 physical installation; Network+ objectives and practical exam pools, 25 flashcards |
| 15 | 0.20.0 | Schedule-based Study Guide, Ready to book? dashboard, timed command drills and Project Portfolio with Markdown skills report |
| 16 | 0.21.0 | Network+ Review Coach, unseen troubleshooting and debriefs, 24 new Network+ questions, desktop/iPad file handoff |
| 17 | 0.22.0 | SOC investigation project with an open-order evidence workspace, saved incident reports and portfolio integration |
| 18 | 0.23.0 | Certification flashcard filters and searchable Terms & Definitions view |
| – | 0.24.0 | AI tutor in every lab (Claude account via the published artifact; coaching during attempts, debrief after) |
| – | 0.25.0 | Academy-wide AI tutor: "Ask the tutor" on every page, reads the page and a progress summary |
| – | 0.30.1 | Erase buttons for flashcard answers: per box, and Erase all answers for the cards shown (`eraseCardNotes`) |
| – | 0.30.0 | Flashcard answer boxes beside each card (Study list + practice) with on/off switch; `AppData.cardNotes` |
| – | 0.29.0 | Flashcards shuffle (stable seeded order) and Quiz (type the answer) tab with key-word/number check (`src/core/flashQuiz.ts`, `FlashQuiz.tsx`) |
| – | 0.28.1 | Notepad follows the on-screen keyboard (visualViewport, compact mode) and has −/+ size buttons |
| – | 0.28.0 | Flashcard notes: Write notes notepad and My notes tab in Flashcards (notes tagged `flashcards`) |
| – | 0.27.0 | Network+ coverage audit: missing exam facts added to lessons, terms, flashcards and 15 questions; exam-at-a-glance card |
| – | 0.26.0 | Study Guide notes: Write notes pop-up with Publish/Erase, My notes tab (Knowledge Base notes tagged `study-guide`) |

**Current totals:** 152 functional labs (every catalog row), 14 practical exams, 339 questions and **847 automated tests**.

---

## 4. Remaining phases and implementation checklist

The agreed roadmap from 2026-11-26 is complete through Phase 18.

### Longer-term / not scheduled (keep labelled "planned")
- Account sync outside the Claude-artifact environment (needs a backend).
- Remap CySA+ to CompTIA’s published CS0-004 Version 2.0 blueprint and add coverage where needed. The current map uses V4 domains and CS0-003 objective wording. Preserve or migrate saved question IDs.

---

## 5. Coding conventions and development rules

### 5.1 Non-negotiable rules
1. **No fake results.** Validation checks real simulated state: configs, files, live connections through the
   network engine, alert state, and saved searches re-run against the data. **Never check that a command was
   typed.** Accept any correct solution; tests prove that alternatives pass.
2. **The start state must fail**, even with the correct answers typed in. Every lab needs real hands-on work
   (enforced by `tests/labs.test.ts`).
3. **Randomized and replayable.** `generate(seed, mode)` must be deterministic per seed (use the seeded RNG
   from `src/engine/rng.ts`, never `Math.random` in lab/engine code) and must vary IPs, names and values per
   seed. All 4 modes must work. Exam mode has a timer.
4. **Each lab is complete:** concept, takeaways, tasks with checks, answers, guided steps, **5 hints (the last
   is the full solution)**, a solution, and a `solve()` that really solves it through the CLI/engine.
5. **Planned features are clearly labelled planned** (the `<Planned>` component, `tag: 'planned'`). Never
   present unimplemented things as working.
6. **Ethics.** ETH labs are authorized assessments of isolated, in-scope training hosts. Tooling is
   defensive/assessment-oriented (e.g. `pwaudit`, not a password cracker). **Do not add cracking or
   exploitation tooling.**
7. **OT safety.** ICS labs are read-only and safety-first: no writes or aggressive scans against PLCs unless
   the task requires it. Prefer passive methods, and keep validation gentle.
8. **Lots of flashcards for every new topic.** Add `Deck|Front|Back` lines to the `RAW` template string in
   `src/data/flashcards.ts`. Avoid a literal `|` in the front; backs may contain pipes. Also add
   command-library entries in `src/data/commands.ts` for new commands.
9. **No Azure content.** Cloud material is vendor-neutral.
10. **Certification mapping:** a new lab tagged with a cert must be added to `CERT_MAPS` in
    `src/data/objectives.ts` (enforced by `tests/objectives.test.ts`). A new objective needs **at least 3
    questions** (enforced by `tests/quiz.test.ts`).
11. **Honest wording:** questions are original practice items (never real or leaked exam items). Scores and
    readiness are study aids, not pass predictions. Document simulation limits in README "Simulator scope".
12. **Do not break existing features or data.** `AppData` changes must stay backward compatible: add new
    fields to `emptyData()` in `src/core/model.ts`, add new KV keys to both `KV_KEYS` (db.ts) and `KV`
    (store.ts), and make sure older backups still load (`parseBackup`).

### 5.2 Style
- TypeScript strict; 2-space indent, single quotes, semicolons, trailing commas, lines up to about 120 chars
  (code is compact, often with one-line JSX).
- Engine and OS code is pure (no React), and the UI reads state through `useData()` and changes it through
  `update(fn)` (immutable updates) in `src/store/store.ts`.
- Realistic CLI behaviour: real-style error messages, abbreviations in IOS, and a clear "not available"
  message for unsupported commands (never a silent success).
- Responsive layout: it must work at desktop widths and on iPad (portrait 820×1180 and landscape 1180×820).
- British/international English in user-facing text, matching the existing content.

### 5.3 Registering a new lab
1. Write the `FunctionalLab` in `src/labs/functional/<file>.ts`. Copy the structure of a recent lab such as
   `ics5.ts`, `l2attacks2.ts` or `ipv6b.ts`, and use the helpers in `common.ts` (`mk`, `link`, `setIp`,
   `rIf`, `ios`, `runOn`, `reachCheck`, `hard`, …).
2. Import it and add it to `FUNCTIONAL` in `src/labs/index.ts`.
3. Add or update its catalog row in `src/labs/catalog.ts` (env `s`), add its ID to `FUNCTIONAL_IDS` **in catalog
   order**, and bump the lab count in `tests/labs.test.ts` if you added a row.
4. Map it in `src/data/objectives.ts`, and add it to exam pools in `src/labs/exams.ts` if relevant.
5. Run `npx vitest run tests/labs.test.ts -t "<ID>"`.
6. Add wrong-approach / valid-alternative tests (e.g. `tests/phase14.test.ts`) that show common mistakes fail
   and alternative correct solutions pass.

### 5.4 Adding questions
Questions live in `src/data/questions/{netp,secp,cysa,gicsp,grid}.ts` as template strings in this format,
with blocks separated by a blank line:
```
@ NETP 2.3 2
? Scenario stem text (may continue on more lines).
+ Correct option :: why it is right
- Wrong option :: why it is wrong
```
The header is `@ CERT OBJECTIVE DIFFICULTY(1-3)`. Use two `+` lines with "(Choose TWO.)" in the stem for
multi-answer questions. Do not use backticks, and do not use ` :: ` except as the separator. IDs are generated
as `CERT-OBJ-n` in file order, so **append new questions at the end of an objective's group or file to keep
existing IDs stable** (saved answers reference them).

### 5.5 Git
- Work on a feature branch and commit with descriptive messages (`Phase <number> (<version>): …`). Don't commit secrets.
- Commit the rebuilt `dist/index.html` together with source changes.

---

## 6. Testing requirements and commands

```bash
npm install                                   # first time only
npm run dev                                   # dev server, http://localhost:5173
npx tsc --noEmit -p .                         # type check – must be clean
npx vitest run                                # full suite – 815 tests, ~32 min on Windows (every lab × 200 seeds × 4 modes)
npx vitest run tests/labs.test.ts -t "NET-02" # only some labs
npx vitest run tests/quiz.test.ts             # question bank (fast)
npx vite build                                # produces dist/index.html
```

Test suites:
- `labs.test.ts` – for every lab: the start state fails, generation is deterministic, 200 seeds × 4 modes are
  solvable, and wrong answers are rejected.
- `core.test.ts` – timer, mastery, persistence, backup. `backup.test.ts` covers validation, atomic rollback, queued restores and immediate mock result persistence.
- `objectives.test.ts` – cert map and exams.
- `quiz.test.ts` – question-bank integrity and engine.
- `sync.test.ts` – cloud sync.
- Engine/domain suites: `engine`, `linux`, `windows`, `security`, `eth`, `ics`, `ics7`, `soc`, `l2sec`,
  `ipv6x`.
- Per-phase wrong-approach suites: `phase2*`, `phase9`, `phase11`, `phase12`, `phase14`, `phase15`, `phase16`.

The full suite is slow. Run targeted suites while developing, and run the full suite once per phase (in the
background is fine).

---

## 7. Definition of done – after every phase (always)
1. The full test suite passes, `tsc` is clean, and `npx vite build` succeeds.
2. Browser check: open `dist/index.html` (e.g. with Playwright/Chromium), solve a couple of the new labs in the
   UI, and confirm there are **no console errors**.
3. Update `README.md` (status block + "Simulator scope (honest limits)"), `CHANGELOG.md` (new version entry), `IMPLEMENTATION_CHECKLIST.md`, and the Status/Remaining sections of **both**
   `CLAUDE.md` and this `AGENTS.md`, including the test count.
4. Report to the owner:
   - what was completed and what is functional
   - limitations
   - how to run and test
   - which labs to practise
   - what the next phase is

---

## 8. Current features (all functional)
- **Lab Library / Master Lab Checklist:** 152 hands-on labs across 9 modules: NET, ADV, LNX, WIN, SEC, ETH,
  ICS, SOC and CAP.
- **Lab workspace:** topology view, a terminal per device (IOS, Linux bash subset, Windows PowerShell subset,
  PLC tools), and a packet inspector. It also has tasks, answer fields, the 4 modes, timers, hints, the
  solution, validation and attempt history.
- **Practical exams:** 14 multi-lab timed exams, including 5 cert-aligned exams scored by domain weight.
- **Question Bank** (`#questions`): practice sets, a missed-question review, timed mocks with per-domain results
  and explained review, and readiness per objective.
- **Certification Tracker:**
  - per-cert domain and objective breakdown with lab coverage
  - gaps shown honestly
  - question-bank readiness
  - next lab for the weakest domain
  - exam version editing
- Study Guide (`#study`): weekly plans sized from Settings. Progress uses successful lab attempts, distinct questions and reviewed cards. Its readiness dashboard includes scored mocks and the aligned practical exam.
- Command practice (`#command-practice`): two-minute drills in the existing terminal, graded on simulated state.
- Project Portfolio (`#portfolio`): lab evidence, self-reported external experience and Markdown skills report.
- Review Coach (`#review-coach`): Network+ objective recommendations, a 30-minute review and performance comparisons. Network Sandbox supports unseen drills with a debrief.
- Hosted offline app: the service worker caches the static academy build and app icons. Only recognised academy HTML is cached. Online HTTP responses still enforce sign-in. Offline mode is ready after the user opens the Home Screen app online and sees **Ready offline**. Deploy the complete dist directory.
- Projects (`#projects`) is separate from the lab catalogue. The SOC project preserves draft and submitted reports in `AppData.projects` and includes them in backups. Facts are checked against the seeded evidence, and written judgment is self-reviewed.
- Settings device handoff exports a complete local snapshot and resumes the most recent active lab on import. It is a file transfer with an explicit replacement prompt.
- Cybersecurity Labs (`#cyber`): links to functional SOC and security labs.
- Network Sandbox (templates, snapshots, fault injection), Daily Training, Learning Paths, and a Review Queue
  (spaced review).
- Flashcards (built-in + custom, Leitner), Command Library, Mistake Journal, Knowledge Base, and Performance
  Analytics.
- Settings: schedule, mastery and review configuration, theme, JSON backup/restore, CSV/Markdown export, and
  delete-all with typed confirmation.

## 9. Known issues and limitations
- App release versions are tracked in `CHANGELOG.md`. `package.json` retains the original private package version.
- Command drills reset when leaving the page. Weekly plans use duration estimates, and external portfolio work is self-reported.
- Simulation simplifications are documented in README "Simulator scope (honest limits)". The main ones:
  - OSPF/STP/IKE converge instantly; there is no ECMP; there is no TLS on the wire.
  - IPv6 has no NAT/DAD/RA Guard, and ufw is IPv4 only.
  - Attacks are modelled as conditions, not crafted packets.
  - DNSSEC is modelled without keys.
  - DNP3/IEC 104 exist only in captures and SIEM data (no live server).
  - TOTP entry is simulated.
  - SIMPCAP is a text capture format.
  - Wireless uses seeded survey data and simplified association profiles. Cloud service models, site connectivity and elasticity are design choices. Physical installation checks a saved plan against seeded constraints.
  - The SIEM query language is a subset.
  - Windows GUI consoles are not simulated.
- The question bank is small (about 3 questions per objective), so mocks repeat questions. Mocks are shorter
  than the real exams and have no performance-based items.
- CySA+ objectives use CS0-003 wording under the CS0-004 domains (this is labelled in the UI).
- Tested layouts: desktop and iPad sizes in headless Chromium; not yet tested on a physical iPad.
- Account sync works only inside the Claude-artifact environment; elsewhere use JSON backup/restore.
- The AI tutor works only when the app is opened as the published Claude artifact (the `sample` runtime capability, on the viewer's Claude account). It is unavailable in the offline file and Home Screen app, and its answers can be wrong. The published artifact is https://claude.ai/artifact/EZZsB844YN9D6nq5YUX4eG and declares `db`, `downloads`, `user` and `sample`; republishing must keep all four.

---

## 10. Exactly where to resume

**Version 0.25.0 adds the academy-wide AI tutor** on top of the 0.24.0 lab tutor (see CHANGELOG).
- Lab tutor: `src/core/tutor.ts`, `src/ui/components/TutorPanel.tsx`, `src/store/tutor.ts`, `tests/tutor.test.ts`.
- Academy-wide tutor: `src/core/assistant.ts` (progress summary, page context, rules, `assistantBlocked`), `src/ui/components/TutorDock.tsx` (rendered by `App.tsx` on every page except a lab workspace), `src/store/assistant.ts`, `AppData.tutor` (KV key `tutor`), `tests/assistant.test.ts`. Pages can flag content the tutor must not give away with `data-tutor-unanswered="true"` (used by Question Bank practice).
- Both call Claude only through the published artifact's `sample` capability. Outside it they show as unavailable; a browser check can stub `window.claude.use('sample')`.

**0.26.0 Study Guide notes:** `src/core/studyNotes.ts`, `src/store/studyNotes.ts`, `src/ui/pages/StudyNotes.tsx` (pop-up + My notes tab, wired in `StudyGuide.tsx`), `tests/studyNotes.test.ts`. Drafts live in localStorage per device; published notes are `AppData.notes`. Since 0.26.1 the notepad is a non-modal docked `<dialog>` (`show()`, body class `notes-open` reserves room in `.content`) that stays open across Study Guide routes. Do not open `ask()` confirmations from inside a modal `<dialog>`: they render underneath it. Confirm inline instead.

The agreed roadmap is complete; see §4 for remaining ideas (CySA+ CS0-004 remap, backend account sync).
