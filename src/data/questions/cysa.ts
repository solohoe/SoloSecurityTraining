// CySA+ practice questions (objective wording per the academy map: CS0-004 domains, CS0-003 objective text) –
// original items written for this academy, not real exam questions.
export const CYSA_Q = `
@ CYSA 1.1 1
? Why should all servers send logs with synchronised timestamps (NTP) to a central collector?
+ So events from different systems can be correlated into one accurate timeline :: Clock drift breaks correlation.
- To encrypt the logs :: NTP does not encrypt.
- To reduce log volume :: It does not.
- To replace the SIEM :: It feeds the SIEM.

@ CYSA 1.1 2
? An analyst must investigate a Windows server, but the local Security log rolls over every two hours. What architecture change helps most?
+ Forward events to a central log platform with adequate retention :: Logs survive local rollover and tampering.
- Disable auditing :: Removes evidence.
- Increase the screen resolution :: Irrelevant.
- Move the server to a new VLAN :: Does not keep logs.

@ CYSA 1.1 3
? Which statement about logging in segmented networks is correct?
+ Sensors and log sources must exist in each segment; otherwise east-west activity is invisible :: Visibility follows architecture.
- Perimeter logs show all internal traffic :: Internal flows never reach the perimeter.
- Encryption makes logging unnecessary :: Metadata and endpoint logs are still needed.
- One switch SPAN port sees the whole enterprise :: Only that switch's traffic.

@ CYSA 1.2 1
? A host connects to the same external IP every 60 seconds with similar small payloads. What does this indicate?
+ Beaconing to a command-and-control server :: Regular check-ins are typical of C2.
- A DNS outage :: Not indicated.
- Normal web browsing :: Browsing is irregular.
- A port scan :: Scans touch many ports/hosts.

@ CYSA 1.2 2
? Which signs suggest DNS tunnelling? (Choose TWO.)
+ Very long, random-looking subdomains to one domain :: Data encoded in queries.
+ An unusually high volume of TXT queries from one host :: TXT records carry tunnelled data.
- A few A record lookups for common sites :: Normal.
- NTP traffic to the domain controller :: Normal.

@ CYSA 1.2 2
? An EDR alert shows winword.exe spawning powershell.exe with an encoded command. What is the most likely explanation?
+ A malicious macro document executing a payload :: Office should not launch encoded PowerShell.
- A normal Office update :: Updates do not run encoded PowerShell from Word.
- A printer driver install :: Unrelated.
- A user typing in PowerShell :: The parent is Word, not explorer.

@ CYSA 1.3 1
? Which tool would an analyst use to look up the reputation of a suspicious IP and domain?
+ A threat intelligence platform/feed lookup :: Reputation and context for indicators.
- A packet generator :: Creates traffic.
- A disk imager :: Forensic acquisition.
- A password cracker :: Not for reputation.

@ CYSA 1.3 2
? An analyst opens a suspicious attachment to see what it does. Where should this be done?
+ In an isolated sandbox / detonation environment :: Observes behaviour without risking the network.
- On their own workstation :: Risk of infection.
- On a domain controller :: Highest-value target.
- On the e-mail server :: Production risk.

@ CYSA 1.3 2
? Which e-mail header check confirms that a message was signed by the claimed sending domain and not altered?
+ DKIM signature verification :: A cryptographic signature over headers/body.
- The Received chain alone :: Can be forged in part.
- The Subject line :: Arbitrary text.
- The X-Mailer header :: Client information only.

@ CYSA 1.4 1
? Which statement describes threat hunting?
+ Proactively searching for adversaries that existing alerts did not detect, starting from a hypothesis :: Hypothesis-driven, proactive.
- Waiting for SIEM alerts :: Reactive monitoring.
- Running a vulnerability scan :: Finds weaknesses, not adversaries.
- Patching systems :: Remediation.

@ CYSA 1.4 2
? Which intelligence type describes an adversary's tactics, techniques and procedures for defenders?
+ Tactical/operational intelligence (TTPs) :: Actionable for detection engineering and hunting.
- Strategic intelligence :: High-level trends for executives.
- Open-source software licences :: Unrelated.
- Financial intelligence :: Unrelated.

@ CYSA 1.4 2
? Why are TTP-based detections more durable than IOC-based ones?
+ Attackers change IPs, domains and hashes cheaply, but changing techniques is costly :: The Pyramid of Pain.
- IOCs never change :: They change often.
- TTPs are easier to collect :: Usually harder.
- IOCs are always false positives :: Not true.

@ CYSA 1.5 1
? What is a benefit of a SOAR playbook that automatically enriches phishing alerts?
+ Analysts get context (reputation, sandbox result, recipients) faster and consistently :: Efficiency and consistency.
- It closes every alert automatically :: Judgement is still needed.
- It removes the need for e-mail security :: It complements it.
- It deletes evidence :: It should not.

@ CYSA 1.5 2
? Which metric shows how long, on average, it takes the SOC to detect incidents?
+ Mean time to detect (MTTD) :: Time from occurrence to detection.
- Mean time to repair (MTTR) :: Time to recover/remediate.
- RPO :: Data loss tolerance.
- Uptime :: Availability.

@ CYSA 1.5 2
? A Bash script greps auth.log every morning and e-mails failed SSH logins per source. What process improvement is this?
+ Automating a repetitive analysis task :: Saves time and makes results consistent.
- Threat intelligence sharing :: Not sharing.
- Patch management :: Not patching.
- Change management :: Not a change process.

@ CYSA 2.1 1
? Which scan type logs into hosts to inspect installed packages and configuration?
+ Credentialed (authenticated) scan :: More accurate, fewer false positives.
- Non-credentialed scan :: Sees only exposed services.
- Ping sweep :: Discovery only.
- Passive scan :: Observes traffic.

@ CYSA 2.1 2
? An OT network must be assessed without disturbing fragile controllers. Which approach is preferred?
+ Passive discovery (traffic analysis) and asset inventory, with any active checks agreed and scheduled :: Avoids crashing controllers.
- Aggressive full-port scans during production :: Can disrupt the process.
- Exploit testing on the PLCs :: Unsafe.
- No assessment at all :: Leaves risk unknown.

@ CYSA 2.1 2
? What must be agreed before running authorised vulnerability scans?
+ Scope, timing, scan profile and contacts :: Rules of engagement prevent impact and confusion.
- Only the scanner licence :: Not sufficient.
- That results will not be reported :: Results must be reported.
- That firewalls will be disabled :: Not required.

@ CYSA 2.2 1
? A scanner reports an Apache vulnerability, but the server runs a distribution build where the fix is backported. What should the analyst do?
+ Verify the package changelog and mark it as a false positive with evidence :: Backports keep the version string but fix the CVE.
- Upgrade to the newest upstream source immediately :: May break support.
- Ignore all Apache findings :: Overly broad.
- Report it as critical without checking :: Wastes effort.

@ CYSA 2.2 2
? Which tool output identifies service versions on open ports?
+ nmap -sV :: Service/version detection.
- traceroute :: Path discovery.
- whois :: Domain registration.
- dig :: DNS queries.

@ CYSA 2.2 2
? A web scan finds missing security headers and a verbose error page revealing the framework version. How should these be classified?
+ Misconfiguration / information disclosure findings of low-to-medium severity :: They aid attackers but are not direct compromise.
- Critical remote code execution :: Not indicated.
- False positives :: They are real.
- Out of scope always :: Depends on the scope.

@ CYSA 2.3 1
? Two findings both have CVSS 9.8. One is on an internet-facing server with a public exploit, the other on an isolated lab box. Which goes first?
+ The internet-facing server with a known exploit :: Exposure and exploitability raise priority.
- The lab box :: Lower exposure.
- Both at once regardless of effort :: Prioritisation exists to order work.
- Neither – CVSS is the same :: Context matters.

@ CYSA 2.3 2
? What does EPSS estimate?
+ The probability that a vulnerability will be exploited in the wild in the next 30 days :: Exploit Prediction Scoring System.
- The technical severity :: That is CVSS.
- The cost of patching :: Not EPSS.
- The number of affected assets :: Not EPSS.

@ CYSA 2.3 2
? Which factors raise remediation priority? (Choose TWO.)
+ The asset is business-critical :: Higher impact.
+ The vulnerability is listed in CISA KEV (known exploited) :: Active exploitation.
- The finding is informational :: Low priority.
- The asset is decommissioned next week and offline :: Lower priority.

@ CYSA 2.4 1
? Which control mitigates SQL injection in application code?
+ Parameterised queries (prepared statements) :: Input is never interpreted as SQL.
- Longer passwords :: Unrelated.
- Disabling HTTPS :: Unrelated.
- Hiding the login page :: Security through obscurity.

@ CYSA 2.4 2
? A web app trusts a "role=user" cookie, and changing it to "role=admin" grants admin access. Which fix is correct?
+ Enforce authorization server-side using the session identity, never client-controlled values :: Broken access control.
- Base64-encode the cookie :: Encoding is not protection.
- Hide the cookie :: Still client-controlled.
- Add a CAPTCHA :: Unrelated.

@ CYSA 2.4 2
? A legacy service cannot be patched for six months. What is the best interim recommendation?
+ Compensating controls such as restricting access by firewall/ACL and extra monitoring, documented as an exception :: Reduces risk until the fix.
- Accept the risk silently :: Must be documented and approved.
- Turn off logging :: Reduces visibility.
- Share the admin password :: Increases risk.

@ CYSA 2.5 1
? What is the purpose of a vulnerability exception (risk acceptance) process?
+ Document why a finding cannot be fixed now, who accepted the risk and until when :: Controlled, time-bound acceptance.
- Hide findings from auditors :: Not legitimate.
- Close tickets faster :: Not the goal.
- Delete scan results :: Not acceptable.

@ CYSA 2.5 2
? After remediation, the rescan still shows the vulnerability. What should happen?
+ Reopen the ticket and investigate (patch not applied, wrong host, service not restarted) :: Validation failed.
- Close it anyway :: The risk remains.
- Ignore the rescan :: Validation is the point.
- Lower the CVSS score :: Not how scoring works.

@ CYSA 2.5 2
? Which items belong in a remediation SLA policy? (Choose TWO.)
+ Maximum days to remediate per severity (e.g. critical within 15 days) :: Sets expectations.
+ Escalation when deadlines are missed :: Ensures follow-up.
- A rule that scans happen once a decade :: Far too rare.
- No ownership assignment :: Owners are essential.

@ CYSA 3.1 1
? Which framework is a knowledge base of adversary tactics and techniques with IDs such as T1059?
+ MITRE ATT&CK :: Tactics, techniques and sub-techniques.
- OWASP Top 10 :: Web application risk categories.
- ISO 27001 :: Management system standard.
- PCI DSS :: Card data security.

@ CYSA 3.1 2
? Which model describes an intrusion with four features: adversary, capability, infrastructure and victim?
+ The Diamond Model of Intrusion Analysis :: Relates the four core features.
- The Cyber Kill Chain :: Seven sequential stages.
- STRIDE :: Threat modelling categories.
- CVSS :: Severity scoring.

@ CYSA 3.1 2
? In the Lockheed Martin Cyber Kill Chain, which stage comes immediately after delivery?
+ Exploitation :: Delivery → exploitation → installation → C2 → actions on objectives.
- Reconnaissance :: The first stage.
- Weaponization :: Before delivery.
- Actions on objectives :: The final stage.

@ CYSA 3.2 1
? During an incident, what should be preserved first from a running compromised host?
+ Volatile data such as memory and active connections :: Order of volatility – it is lost on shutdown.
- Archived backups :: Least volatile.
- Printed documentation :: Not volatile.
- The building access log :: Not on the host.

@ CYSA 3.2 2
? A compromised account is used for lateral movement. Which containment steps are appropriate? (Choose TWO.)
+ Disable the account (and revoke its sessions/tokens) :: Stops further use.
+ Isolate the hosts it is active on via EDR :: Stops lateral movement while preserving evidence.
- Delete the account's audit logs :: Destroys evidence.
- Announce the incident publicly before scoping :: Premature.

@ CYSA 3.2 2
? Why must containment actions be balanced against business impact?
+ Over-broad containment (e.g. shutting the whole network) can cause more harm than the attack :: Proportionate, targeted containment.
- Business impact never matters :: It always matters.
- Containment is optional :: It is essential.
- Only legal should decide :: Technical, business and legal input are needed.

@ CYSA 3.3 1
? Which activity belongs to the preparation phase of incident management?
+ Writing and exercising playbooks and defining roles :: Preparation enables effective response.
- Wiping infected hosts :: Eradication/recovery.
- Writing the lessons-learned report :: Post-incident.
- Isolating hosts :: Containment.

@ CYSA 3.3 2
? What is the main output of a lessons-learned meeting?
+ Improvements to controls, detections and procedures to prevent recurrence :: Feeds back into preparation.
- Blame for individuals :: Counter-productive.
- Deleted evidence :: Evidence must be retained.
- A new firewall vendor by default :: Not automatic.

@ CYSA 3.3 2
? A tabletop exercise is used to…
+ Walk through a scenario to test the plan and roles without touching production systems :: Discussion-based exercise.
- Deploy patches :: Not an exercise.
- Run a live penetration test :: Hands-on, technical.
- Restore all backups :: Technical test.

@ CYSA 4.1 1
? Who is the primary audience for a vulnerability management executive summary?
+ Leadership – risk, trends and business impact in non-technical language :: Supports decisions.
- Only developers :: Need technical detail instead.
- Attackers :: Never.
- The scanner vendor :: Not the audience.

@ CYSA 4.1 2
? Which metrics help show the effectiveness of a vulnerability management programme? (Choose TWO.)
+ Mean time to remediate by severity :: Shows speed of fixing.
+ Percentage of critical findings past the SLA :: Shows backlog risk.
- Number of scanner licences :: Not effectiveness.
- Number of meetings held :: Not effectiveness.

@ CYSA 4.1 2
? A critical vulnerability affects a system owned by another department. What should the report include?
+ The affected asset, risk, evidence, recommended fix, owner and deadline :: Actionable for the owner.
- Only the CVE number :: Not actionable.
- The exploit code to attack it :: Inappropriate.
- Nothing until it is exploited :: Too late.

@ CYSA 4.2 1
? Which section of an incident report summarises what happened, impact and status for executives?
+ The executive summary :: Concise, non-technical.
- The appendix of raw logs :: For technical readers.
- The IOC list :: Technical.
- The timeline only :: Detail, not summary.

@ CYSA 4.2 2
? A breach may involve personal data. Who must be involved in communication decisions?
+ Legal/privacy (and management) to meet notification obligations :: Regulators and individuals may have to be notified within deadlines.
- Only the SOC analyst :: Not their decision alone.
- No one – keep it secret :: May violate law.
- Social media first :: Uncoordinated disclosure.

@ CYSA 4.2 2
? Which items belong in the technical part of an incident report? (Choose TWO.)
+ A timeline with normalised (UTC) timestamps :: Shows the sequence of events.
+ Indicators of compromise and root cause :: Supports detection and prevention.
- Personal opinions about colleagues :: Unprofessional.
- Unverified rumours :: Must be evidence-based.
`;
