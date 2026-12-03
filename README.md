# Cyber Training Academy

A personal, hands-on cybersecurity and networking training platform: a 152-lab curriculum catalog, a
state-based network simulator with an interactive terminal, automatic lab validation, unlimited replay,
timers, attempt history, mastery tracking and spaced review.

> **Status: 0.29.0.** The academy has 152 functional labs, 14 practical exams and 339 practice questions, study guides, flashcards, projects, and an AI tutor on every page when opened through Claude.
>
> **Study notes (0.26.0):** in the Study Guide, tap **Write notes** to open a notepad beside the lesson (below it on iPad portrait) and write while you read, **Publish** to save to the **My notes** tab (also in the Knowledge Base), or **Erase** to clear what you wrote. Flashcards has the same **Write notes** notepad and its own **My notes** tab (0.28.0).
>
> **AI tutor (0.24.0 labs, 0.25.0 everywhere):** open the academy through its published Claude artifact link. Use **Ask the tutor** on any page (it reads the page and a summary of your progress; off during timed mocks and practical exams; it will not reveal an unanswered practice question), or in a lab ask in the Hints tab (coaching, counts as hint level 3) or Results tab (debrief). It uses your own Claude account; there is no API key. In the offline file or Home Screen app it shows as unavailable. Answers can be wrong; the automatic checks stay the source of truth.
>
> **Phase 7 milestone:** Networking (NET-001 – NET-020,
> ADV-001 – ADV-015), Linux administration (LNX-001 – LNX-015), Windows / Active Directory (WIN-001 – WIN-015),
> Security fundamentals (SEC-001 – SEC-020), Ethical hacking / assessment (ETH-001 – ETH-015), ICS/OT security
> (ICS-001 – ICS-015, including OT anomaly detection, OT incident response, the industrial IR plan and the
> comprehensive defence challenge) and SOC operations / incident response (SOC-001 – SOC-020) are fully
> functional, plus two final capstones on one enterprise-to-plant network (CAP-001 build and harden,
> CAP-002 live IT→OT intrusion) – all 137 labs – and nine practical exams (PXN-001, PXL-001, PXW-001,
> PXS-001, PXE-001, PXI-001, PXO-001, PXG-001 OT detection and response, PXF-001 final cross-domain)
> plus sandbox fault injection.
> **Phase 8 (0.13.0):** objective-level certification mapping (Network+ N10-009, Security+ SY0-701,
> CySA+ CS0-004 domains, GICSP and GRID topic areas) with gaps shown honestly in the certification tracker,
> and five certification-aligned practical exams (PXC-NETP, PXC-SECP, PXC-CYSA, PXC-GICSP, PXC-GRID) scored
> by domain weight, for 14 practical exams in total.
> **Phase 9 (0.14.0):** three labs that close exam-objective gaps – NET-021 Layer 2 attacks (rogue DHCP,
> ARP spoofing, MAC flooding vs DHCP snooping, Dynamic ARP Inspection and port security; Network+ 4.2),
> SEC-021 compliance audit of third-party vendor access (Security+ 5.3 / 5.4) and ICS-016 applying ICS threat
> intelligence (GRID) – for 140 functional labs.
> **Phase 10 (0.15.0):** IPv6 completion – IPv6 ACLs, DHCPv6 (stateless, stateful, relay), IPv6 TCP/UDP services
> and traceroute in the engine, with three labs: ADV-016 DHCPv6, ADV-017 IPv6 ACLs, ADV-018 IPv6
> troubleshooting with traceroute – 143 functional labs.
> **Phase 11 (0.16.0):** Network+ attack pack – DTP switch spoofing, double tagging, rogue STP root bridges, DHCP
> starvation and DNS cache poisoning in the engine, with NET-022 (VLAN hopping and rogue roots) and NET-023 (DHCP
> starvation and DNS cache poisoning) – 145 functional labs.
> **Phase 12 (0.17.0):** ICS/OT depth for GICSP and GRID – ICS-017 DNP3 and IEC 60870-5-104 traffic analysis,
> ICS-018 ISA/IEC 62443 zones, conduits and security levels, ICS-019 SIS segmentation and physical security
> (keyswitch, cabinet, port seals), ICS-020 secure vendor remote access (IDMZ jump host, key + TOTP) – 149 labs.
> **Phase 13 (0.18.0):** Question Bank – 300 original exam-style scenario questions (3+ per objective for Network+,
> Security+, CySA+, GICSP and GRID, every option explained), practice by domain/objective with missed-question review,
> timed mock exams weighted by domain, and readiness per objective (questions + labs) in the Certification Tracker.
> **Phase 14 (0.19.0):** NET-024 wireless, NET-025 vendor-neutral cloud networking and NET-026 physical installation close Network+ objectives 2.3, 1.3 and 2.4. All three are eligible for Network+ practical exams.
> **Phase 15 (0.20.0):** The Study Guide combines labs, questions and flashcards in weekly plans sized to your schedule. It includes a readiness dashboard. Command Library links to timed state-based drills, and Project Portfolio exports training evidence as Markdown.
>
> **Ethics note:** the ethical-hacking labs are authorized assessments against isolated, in-scope training
> hosts. The tools are defensive/assessment-oriented (discovery, scanning, finding, scoring, remediation,
> validation, reporting); the one intentionally vulnerable web app (ShopLab) is a simulation that exists
> only inside the lab and is clearly labelled as such.

## Run it

Use Node.js 24 LTS for local development.

```bash
npm install
npm run dev        # http://localhost:5173 – development server
npm test           # 845 automated tests (engine, CLI, labs, timer, mastery, persistence, sync) – about 32 min on the Windows verification host
npm run build      # type-check + single self-contained dist/index.html
```

`dist/index.html` is one file (~2.4 MB) with no external requests. Open it in any modern browser
(desktop or iPad Safari) or host it anywhere static.

## Architecture

```
src/
  engine/        Simulation engine (pure TypeScript, no UI)
    ip.ts          IPv4 maths (masks, CIDR, network/broadcast)
    network.ts     Devices, links, L2 broadcast domains (VLANs/trunks), routing tables,
                   longest-prefix match, ARP, packet delivery, ping, traceroute
    rng.ts         Seeded PRNG (mulberry32) for reproducible scenarios
    acl.ts, services.ts, l2.ts, l3proto.ts   ACLs, DHCP/DNS, STP/EtherChannel, OSPF/HSRP
    linkq.ts       Speed/duplex negotiation, damaged cables, loss/latency, interface counters
    vpn.ts         IKEv1 / IPsec crypto-map tunnels
    ipv6.ts        IPv6 addressing (EUI-64, link-local, SLAAC), NDP, static routes, OSPFv3, delivery,
                   connect6 (TCP/UDP), traceroute6; acl6.ts IPv6 ACLs; dhcp6.ts DHCPv6 server/relay/client
    faults.ts      Sandbox fault injection against a reachability baseline
  os/linux/      Simulated Linux OS: virtual filesystem with Unix permissions, users/groups, sudoers,
                 systemd units, processes, journal/auth.log, cron, sshd, netplan, and a bash-subset shell
                 (pipes, redirects, globbing, $(...), if/for/while, scripts)
  os/windows/    Simulated Windows OS + Active Directory: local SAM accounts, NTFS ACLs with inheritance,
                 SMB shares, Windows Defender Firewall, event logs, services, Defender/ASR, registry policy,
                 an AD domain model (OUs, users, groups, computers, GPOs with LSDOU/enforced/block/filtering,
                 delegation, password policy, DNS records) and a PowerShell-subset interpreter
    model.ts       Data model, resultant policy (RSoP), NTFS/share effective access, firewall evaluation
    ps.ts          PowerShell tokenizer/parser/interpreter (pipelines, script blocks, $_, hashtables, …)
    cmdlets.ts     Local cmdlets + CMD tools (net, icacls, whoami, netsh advfirewall, gpupdate, …)
    adcmdlets.ts   ActiveDirectory/GroupPolicy modules, domain promotion, domain join, gpresult, dsacls
  cli/           Command parser – separate from the engine
    hostCli.ts     Linux (ip/ifconfig/ping/traceroute/arp) and Windows (ipconfig/netsh/ping/tracert/arp) shells
    iosCli.ts      Cisco IOS-style CLI with abbreviations, modes and real-style errors; FRR CIDR forms
  labs/          Lab definitions
    catalog.ts     152-lab curriculum (pipe-delimited rows – easy to edit)
    functional/    Functional labs – scenario generator, tasks with state-based checks,
                   guided steps, 5-level hints, solution, reference solver (tests only)
    exams.ts       Practical exam definitions (sections drawn from lab pools)
  core/          Validation, timer, progress/mastery/review, data model
  store/         IndexedDB persistence (db.ts) and app store with diff-based autosave (store.ts)
  ui/            React UI (components + pages)
  data/          Flashcards and command reference
tests/           Vitest suites
```

### Key design rules

* **No canned results.** Every ping/traceroute/show command is computed from the topology. A packet is
  delivered only if cabling, interface state, address/mask, VLANs, routes, ARP and the *return path* work.
* **Validation checks state, not keystrokes.** Any configuration method (netsh, ip, ifconfig, GUI panel)
  that produces the right state passes; tests prove alternative solutions are accepted.
* **Every scenario is solvable.** Each lab ships a reference solver that drives the real CLI; tests solve
  200 random seeds × 4 modes per lab.
* **History is append-only.** Starting a new attempt closes an unfinished one as *abandoned*; nothing is deleted
  except via Settings → Delete all (typed confirmation).

### Adding a lab

1. Create `src/labs/functional/xxx.ts` exporting a `FunctionalLab` (see `net001.ts` for the smallest example).
2. Register it in `src/labs/index.ts` and add the ID to `FUNCTIONAL_IDS` in `catalog.ts`.
3. `npm test` automatically checks determinism, unsolved-start-fails and 200-seed solvability.

## Data & devices

Progress is stored in IndexedDB **in the browser where you use it**. It does not sync between desktop and
iPad. Use **Settings → Export JSON backup / Restore** to move data. CSV (attempts) and Markdown (notes)
exports are also in Settings. Account-based sync is planned (needs a backend).

## Use the academy offline on iPad

Open the hosted academy while connected and sign in if prompted. In Safari, choose **Share → Add to Home Screen → Open as Web App**. Launch it from the new icon while online and wait for **Ready offline** in the top bar. You can then reopen it without internet. Study progress is saved on that iPad. Sign-in and transfers between devices still need connectivity as appropriate, and clearing website data removes the offline copy.

Hosts must serve the full `dist/` directory over HTTPS for this feature. Opening `dist/index.html` directly still runs the standalone build.

## Review coach and troubleshooting

Open **Review Coach** for a 30-minute Network+ session based on recent misses and lab checks. Choose a particular objective to revisit it after practicing. Network Sandbox has a **Start unseen troubleshooting drill** button. Inspect the reported symptoms, diagnose and repair the simulated network, and use **Check repair** to compare it to the working baseline. After solving or revealing, the debrief shows the cause and the initial findings.

## Desktop and iPad handoff

Open the academy on both devices from the standalone build or the same static site. In **Settings → Desktop and iPad handoff**, export a copy of your training data to a private location both devices can access. On the other device use **Import and resume** and confirm replacement of its current data. Export a backup there first if it has independent work. A handoff is a one-way snapshot. The app rejects invalid backup structures and restores the accepted snapshot in a single local database transaction. It preserves the current lab state and progress, pauses its practice timer in the copy, and leaves exam clocks running.

## Flashcards by certification

Open **Flashcards** and use the **Study list** to search or filter terms and definitions shown side by side. Choose **Hide all definitions** to quiz yourself, tap the definition box to reveal or hide one answer, or choose **Show all definitions** to read the deck. Switch to **Flashcard practice** for due, missed or all cards in the same selection. The **Study flashcards** button in each certification’s Study Guide opens its decks directly. Marking a card **Missed it** advances practice and keeps the card available for review.

## Projects

Projects are multi-step assignments with an open investigation order and a deliverable. Open **Projects** to start the simulated SOC investigation. It uses three evidence sources and a one-hour handover brief. Enter the evidence references, write your own report, and complete the self-review. The app checks the facts separately from the report rubric. Submitted reports can be exported individually or included in the **Project Portfolio** skills report. Drafts and submissions are kept with the rest of your training data.

## Study guide and skills report

After missing a question in any of the five certifications, choose **Review this topic** to open its study sheet. **Try a different question** starts a follow-up on the same objective.

In a narrow lab workspace, use **Tasks**, **Topology** or **Terminal**. The terminal keeps its draft and output while you switch. In the **Network Sandbox**, tap **Add device**, then **Connect** and select two devices to choose their ports. Use **Fit** to reset the diagram view.

On iPad or in a narrow window, tap **Menu** to open the full navigation. Choose a page to close it automatically.

On the **Dashboard**, use **Continue studying** to resume your last study sheet, open a due review queue, or try one related activity.

Open **Study Guide → CompTIA Network+ → Lessons** for the N10-009 course. The five weighted domains contain 25 individually linkable objective lessons based on CompTIA’s objectives document version 6.0. The **Study Library** lists all 25 topics by exam domain. Search using a topic name or a term such as VLAN. Select a topic to open a study sheet with a memory cue and key-term cards. **Read in more detail** opens the longer explanation, and **All topics** returns to the library. **Optional practice** contains the recall question, scheduled reviews and links to related activities. Misses return after ten minutes, and successful recalls move to 1, 3, 7, 14, then 30 days. Ratings are stored with local progress and included in backups. The optional activities link to existing objective questions and simulator labs. Each domain also includes an original performance-based exercise with a worked solution. The entire course works offline. Use the CompTIA outline linked in the course to check the scope for your appointment.

Use the certification selector for the Security+, GICSP, CySA+, and GRID libraries. Their 40 study sheets include key-term cards, memory cues, and optional practice. The detailed lessons and domain objective summaries still work offline. Recall ratings and due reviews are tracked separately by certification. Each certification links to its official outline for checking remaining coverage. CySA+ includes new CS0-004 material alongside the earlier academy question mappings. Open **Weekly plan & readiness** for the schedule and readiness evidence. Weekly estimates use the hours in Settings and keep individual activities together. Use **Ready to book?** to compare academy evidence across questions, mocks, practical exams and labs. Open **Command Library → Timed command practice** for a two-minute drill, or **Project Portfolio** to review and export your completed lab evidence.

## Simulator scope (honest limits)

Study Guide estimates are based on scheduled hours and activity durations. An activity can exceed a small weekly budget. Command drills are temporary simulator sessions. The portfolio uses successful simulator attempts and labels separately recorded external lab work as self-reported.

Certification mapping limits: Network+ and Security+ use the official objective numbering. CySA+ uses the
CS0-004 domains and weights, but the objectives under them use the CS0-003 wording (V4 objective-level mapping is pending). CompTIA’s [CS0-004 objectives document](https://assets.ctfassets.net/82ripq7fjls2/7Jv57l5txHwf8jLAOsJLJy/fbd613435dca8013df644cc765d8f212/CompTIA_CySA__CS0-004_Exam_Objectives_2.0.pdf) is available. GICSP and GRID use academy topic areas, because GIAC
publishes outcome statements, not numbered objectives. The Phase 14 labs provide practical coverage for Network+ wireless, cloud and physical installation. The tracker shows mapped lab coverage by objective. Exam and tracker lab percentages measure lab work only. They do not predict a certification result.

Phase 14 simulation scope: Wi-Fi association uses simplified band, channel, VLAN and authentication profiles. Survey results are seeded, with no RF or cryptographic handshake simulation. Cloud networking uses the IPv4 engine for route, PAT, ACL and workload policy checks. Cloud service models, site connectivity and elasticity are design choices. Physical installation uses a seeded site survey and checks a saved plan against its stated constraints. UPS runtime uses usable watt-hours at fixed load.

Question Bank limits (Phase 13): the questions are original practice items written for this academy, not real or
leaked exam questions, and there are about 3 per objective (324 in total after the Network+ expansion), so mocks repeat questions sooner than a
commercial bank would. Mock exams are shorter than the real exams (25–40 questions) and have no performance-based
items – the labs are the performance-based practice. Readiness = 60% accuracy on your last 5 answers per objective +
40% mapped labs done (labs alone count at most 50%); it is a study aid, not a pass prediction. Answers and mock
sittings are stored with the rest of your data (backups and sync include them).

Layer 2 security (Phase 9): port security (maximum, shutdown/restrict/protect, sticky and static secure MACs,
err-disabled), DHCP snooping (per VLAN, trusted ports, binding table, rogue offers dropped) and Dynamic ARP
Inspection (bindings and static ip source bindings, trusted ports), against three simulated attacker conditions
on lab devices: a rogue DHCP server, an ARP spoofer and a MAC flooder. Simulation limits: attacks are continuous
conditions, not packets you can craft; the ARP spoofer intercepts but never forwards (MITM shows as lost
connectivity plus a poisoned cache); option 82, ARP ACLs, DHCP rate limiting, VLAN hopping and port security on
trunks are not simulated; an err-disabled port recovers once its cause is gone. Linux accounts now have an
expiry date (usermod -e, chage -E – an expired account cannot log in even with an SSH key) and sshd honours
AllowUsers USER@HOST.

Network+ attack pack (Phase 11): DTP (dynamic auto/desirable, nonegotiate) with operational trunking toward a
DTP-spoofing host or another switch, per-trunk native VLANs (mismatches leak untagged traffic, CDP-style warning),
`vlan dot1q tag native`, root guard (a guarded port that would stop being designated goes root-inconsistent and
spanning tree is recomputed), DHCP starvation (random-MAC flood fills the pool with fake bindings that stay until
cleared; stopped by port security or `ip dhcp snooping limit rate`), and a BIND caching resolver
(`/etc/bind/named.conf.options` loaded on restart/`rndc reload`: allow-recursion, forwarders, dnssec-validation;
cache with `rndc flush|flushname|dumpdb`, `named-checkconf`, `dig` ad flag). Simulation limits: VLAN hopping and
spoofing are exposure/conditions computed from the config, not packets you craft; DNSSEC is "signed zone +
validating resolver = forged answers rejected" (no keys, no trust anchors); DHCP leases and DNS records do not
expire on their own.

ICS/OT depth (Phase 12): IEC 60870-5-104 and richer DNP3 in SIMPCAP captures and the tshark filter/field engine
(iec60870_asdu.typeid/causetx/addr/ioa, dnp3.src/dst, decoded summaries and -V output), safety controllers whose
physical keyswitch gates writes (RUN = read-only), a field-tablet walk-down tool (`cabinet`: door, keyswitch, port
seals – a simulated physical action, logged), and SSH MFA enforcement (AuthenticationMethods publickey,keyboard-
interactive + pam_google_authenticator: an un-enrolled user is locked out; a password alone is refused).
Simulation limits: DNP3/104 exist in captures and SIEM data only (there is no live DNP3/104 server engine);
62443 design files are graded against the lab's documented rules; TOTP codes are simulated as entered correctly.

Simulated: IPv4 addressing, connected/static/default routing, multi-router forwarding with OS-specific TTLs,
ARP, duplicate-IP conflicts, access/trunk VLANs (802.1Q, native VLAN 1, allowed lists), router-on-a-stick
sub-interfaces, interface admin/oper state, host gateways, DHCP (IOS pools, exclusions, relay, APIPA),
DNS (IOS `ip dns server`/`ip host`, nslookup/dig/resolvectl), NAT/PAT (overload + static, proxy-ARP for
static globals), standard/extended/named ACLs (in/out, implicit deny, `established`, ICMP types),
Linux ufw (ordered, stateful), services (nginx/ssh/bind9/mysql via apt/systemctl), curl/nc/ss, and
tcpdump over frames captured by each device; OSPFv2 (multi-area, passive interfaces, router IDs, ABR
summarisation, default origination, adjacency mismatch detection with `debug ip ospf adj`), per-VLAN rapid
spanning tree (root election, costs, alternate ports, broadcast storms when disabled), PortFast/BPDU guard,
LACP/static EtherChannel with suspended members, HSRP (priority, preempt, tracking, virtual MAC) and ACL
hit counters; speed/duplex negotiation with duplex-mismatch and damaged-cable faults (deterministic loss,
added latency, CRC/runts/late-collision counters, `show interfaces`, `ethtool`); policy-based IPsec
site-to-site VPN (ISAKMP policies, pre-shared keys, transform sets, mirrored crypto ACLs, NAT exemption,
UDP 500 reachability, encaps/decaps counters); IPv6 (global/EUI-64/link-local addresses, SLAAC from router
advertisements, NDP over the L2 domain, static routes, OSPFv3 with router-ID rules and default origination,
dual stack, Linux `ip -6`/`ping -6`, Windows `ipconfig`/`netsh interface ipv6`); Phase 10 adds IPv6 ACLs
(named `ipv6 access-list`, sequence numbers, `eq`/`range` ports, ICMPv6 types, the implicit nd-na/nd-ns
permits before the implicit deny – so an explicit `deny ipv6 any any` really breaks Neighbor Discovery –
applied with `ipv6 traffic-filter`, match counters), DHCPv6 (stateless and stateful pools, relay, RA M/O
flags and `no-autoconfig`, `dhclient -6 [-S]`, `ipconfig /renew6`), TCP/UDP services over IPv6
(`nc -6`, `curl -g http://[ADDR]/`) and IPv6 traceroute (`traceroute -6`, `tracert -6`, `traceroute ipv6`).
Simplifications: OSPF/STP/IKE converge instantly (no timers), one best path (no ECMP), inter-area SPF is
computed on the whole graph; no IKEv2/NAT-T/DPD; IPv6 has no NAT/DAD/prefix delegation/RA Guard/DHCPv6 Guard,
IPv6 ACLs are not reflexive and have no `established`, DHCPv6 has no lease timers, a SLAAC address disappears
as soon as the A flag is cleared, host firewalls (ufw) filter IPv4 only, and SLAAC uses EUI-64 on every OS
(real Windows randomizes). Not yet: SVIs, TLS.

Linux hosts (Phase 3) run a simulated Ubuntu-like OS: files and directories with owner/group/mode
(incl. setuid/setgid/sticky, umask), users/groups/shadow state (useradd/usermod/userdel/passwd/chage),
sudo with real sudoers parsing (least-privilege rules, NOPASSWD, syntax errors that break sudo), su,
systemd services that really fail for real reasons (missing execute bit, bad sshd_config), processes
(ps/top/kill), journal and /var/log/auth.log, cron (user and system crontabs, validation), SSH logins
between hosts with keys, StrictModes and sshd_config, netplan, ufw, apt for a set of packages, a Lynis-
style audit, and a bash-subset shell with text tools (grep, awk, sed, sort, uniq, cut, find, …) and
scripts. An in-app editor stands in for nano/vi, visudo (syntax-checked) and crontab -e.
Not simulated: real binaries, compilers, kernel, mounts, SELinux/AppArmor, interactive programs
(top refreshes once, less prints the file), real password hashing. Hosts simulate networking commands only; filesystem/user
commands return a clear "not available yet" message. **This is not a real operating system.**

Windows hosts (Phase 3B) run a simulated Windows 11 / Windows Server with a PowerShell-subset shell
(`PS C:\>` prompt; CMD tools like ipconfig, net, icacls, gpupdate, gpresult, netsh advfirewall, whoami and
dsacls work inside it). Implemented: ~130 cmdlets – LocalAccounts, NTFS/Get-Acl, SMB shares (effective
access = most restrictive of share and NTFS), NetTCPIP/DnsClient, NetSecurity firewall (profiles, rule
precedence, enforced on packets in the network engine), event logs with FilterHashtable, services,
Defender/ASR, registry policy, ActiveDirectory (users, groups with scope rules, OUs, computers, account
control flags, Search-ADAccount, password policy, krbtgt) and GroupPolicy (GPOs, links, order, enforced,
block inheritance, security filtering, registry-based settings, RSoP via gpresult). Domain controllers are
built with Install-WindowsFeature + Install-ADDSForest; workstations join with Add-Computer (DNS, rights and
stale-object errors are real). Pipelines pass objects: Where-Object, ForEach-Object, Select/Sort/Group/
Measure-Object, Import/Export-Csv, Format-Table/List, string interpolation including $($_.Prop).
Not simulated: the GUI consoles (ADUC, GPMC, Event Viewer – the PowerShell equivalents are used), Kerberos
on the wire, replication/multiple DCs, WMI/CIM, .NET method calls beyond common string methods, real
Defender scanning, and most of the thousands of real policy settings (the labs use a documented set).
Invoke-HardeningKitty is a simulated audit covering the items in WIN-014.

Security tooling on Linux hosts (Phase 4A): **iptables** (filter table: INPUT/FORWARD/OUTPUT, policies,
-A/-I/-D/-R/-F/-L -n -v --line-numbers/-S, multiport, conntrack NEW vs ESTABLISHED, LOG to kern.log,
iptables-save/-restore, netfilter-persistent) enforced by the network engine for packets to and through
Linux hosts (forwarding needs net.ipv4.ip_forward=1); **sysctl** (-w, -p, --system, sysctl.d);
**sha256sum/sha1sum/md5sum** with real hash implementations (-c manifests); **openssl** enc, dgst
(-sign/-verify), rand, genpkey/pkey, pkeyutl, req, x509 (-req, -copy_extensions, -extfile), verify,
s_client; **update-ca-certificates**; nginx TLS (nginx -t, reload) with real chain building, date,
SAN and key-match checks also used by curl https; **google-authenticator** + **oathtool** (real RFC 6238
TOTP); **restic** (init/backup/snapshots/ls/restore/forget/check; local and rest-server repositories,
--append-only enforced); **vulnscan**, a simulated Greenbone-style scanner that probes reachable ports
and reads package versions/configs (banner-based false positives from backports, credentialed checks);
versioned packages with apt changelog / list --upgradable / install --only-upgrade.

Assessment tooling on Linux hosts (Phase 4B): **nmap** (host discovery -sn, TCP/UDP port scans with real
open/closed/filtered states derived from the topology and its firewalls/ACLs, -sV version strings, -sC NSE-
style scripts, -A, -O, -Pn, -p/-p-/-F, -iL, --exclude, -oN/-oG/-oX/-oA; every run is written to the
scanner's journal as an engagement log, used to check scope compliance); a full **curl** (-X, -d/--data-
urlencode, -H, -b/-c cookie jars, -i/-I, -L, -o) that drives the **ShopLab** training web app; **pwaudit**,
a defensive weak-password screen; and a **cvss** v3.1 base-score calculator. ShopLab is an intentionally
vulnerable TRAINING app whose behaviour is set by /opt/webapp/app.conf (loaded on service restart): SQL
injection, reflected XSS, IDOR, trusted-role-cookie privilege escalation, debug-mode secret leakage,
directory listing, missing security headers, verbose banners and insecure cookies can each be turned on or
off, so the same host is used to find a flaw and then to fix and retest it.
Simulation limits: nmap/curl/the app model realistic states, banners and responses but are not the real
tools or a real HTTP stack; the ShopLab "SQL" is a small UNION/boolean interpreter over fixed tables, not a
database; CVSS is base-score only (no temporal/environmental sub-scores); pwaudit screens a fixed common-
weak list, not a full dictionary.
ICS/OT on the simulated plant (Phase 5): **PLCs/RTUs** are devices without a shell that hold a Modbus data
model (coils, discrete inputs, input and holding registers), identity (vendor/model/firmware, FC 17/43), run
mode, setpoint limits and a diagnostic request buffer; Modbus/TCP requests travel through the normal network
engine (routing, ACLs, iptables) and an optional **icsfw** Modbus DPI policy (allow/deny by source,
destination, unit and function code; kernel-log DENY entries). Linux tools: **mbpoll**, **hmi** / **historian**
runtimes (tag quality GOOD / BAD / COMM FAIL), **tshark** and **capinfos** over SIMPCAP captures (a display-
filter subset with Modbus fields, -T fields, -V, -z conv,ip) and live SPAN taps, **uaclient** (OPC UA
GetEndpoints) and **dnp3-master** (integrity poll) against configurable OPC UA and DNP3 server models.
Simulation limits: SIMPCAP is a text capture format, not pcap/pcapng; protocol payloads are modelled at field
level (no byte-level decoding); the tank process is static between requests (no continuous physics);
OPC UA/DNP3 security is modelled by configuration (modes, policies, SAv5, allowed masters), not real
cryptographic handshakes; S7comm/EtherNet/IP are listed as services only. Labs keep a strict safety rule:
observation is read-only and segmentation is validated without aggressive scans.
OT detection and response (Phase 7): the OT monitoring sensor carries a SIEM with an **index=ot** (Modbus
talker/function-code summaries, HMI alarms, PLC write events) and an OT IDS alert queue; OT investigations
correlate it with the IT indexes (email, edr, fw, linux) and the SOC EDR console, which can also contain Linux
engineering workstations. Sensors keep a live capture ring buffer that can be saved with `tshark -i eth0 -w`;
PLCs keep a diagnostic buffer of recent requests, so validation can tell operator restores through the HMI
from writes by any other host. Incident-response scripts (island mode/reconnect) are validated by really
running them on a copy of the plant, and controller projects are checked against hash-verified golden images.
Simulation limits: the OT IDS is a set of generated alerts plus your own saved searches (there is no live
detection engine); PLC "projects" are short structured-text files, not real vendor project formats; the
plan check in ICS-014 looks for plant-specific facts and decisions in each section, it cannot judge writing
quality.
Capstones: one five-legged zone firewall stands in for the usual pair of firewalls (corporate edge and
IT/OT); Windows workstations are represented by their EDR telemetry and agent, as in the SOC labs.
SOC tooling on the analyst workstation (Phase 6): a **SIEM** whose indexes (fw, proxy, dns, vpn, signin,
wineventlog, edr, email, linux) are JSON-lines files under /var/siem, queried with an SPL-like language
(field filters with wildcards, comparisons, IN, NOT, OR groups, earliest/latest; pipes stats/top/rare/sort/
head/tail/table/dedup/where/eval/delta/rename; --csv), saved searches, and an alert queue with status,
owner, disposition and notes; an **EDR** console (process trees from telemetry, isolate/release – enforced by
the network engine so an isolated host can only reach the console – kill, quarantine; every action is
logged to /var/siem/actions.log); **ti** (local threat-intel feed), **defang/refang**, and **date -d** for
timestamp normalisation. Labs check real state: saved searches are re-run against the data and must return
exactly the relevant events (or rank the right entity first), alerts must carry the right disposition,
containment is verified with live connections (attacker paths fail, business paths work).
Simulation limits: the query language is a documented subset (no subsearches, joins, regex extraction or
timecharts); events are generated per scenario (hundreds, not millions); Windows endpoints are represented by
their telemetry and EDR agent (their own consoles are not part of SOC labs); `date` is UTC-only apart from
explicit offsets in -d strings.
Simulation limits: ciphertext, keys and certificates use a documented PEM-wrapped format, not real
AES/RSA/DER (keys, passphrases and failure modes behave faithfully); only the iptables filter table (no
NAT/custom chains/IPv6); conntrack is simplified to "reply of an allowed flow"; the vulnerability database
covers the ~10 CVEs used in labs; EPSS values in SEC-016 are training values; Suricata is represented by
its log and threshold files, not a running engine.
