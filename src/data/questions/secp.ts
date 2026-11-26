// Security+ (SY0-701) practice questions – original items written for this academy, not real exam questions.
export const SECP_Q = `
@ SECP 1.1 1
? A data centre adds mantraps and security guards at the entrance. Which control category is this?
+ Physical :: Mantraps and guards protect physical access.
- Technical :: Technical controls are implemented in systems (firewalls, encryption).
- Managerial :: Policies, risk assessments, planning.
- Operational :: Day-to-day procedures run by people (e.g. awareness training).

@ SECP 1.1 2
? A company cannot patch a legacy server, so it isolates it in its own VLAN with strict ACLs. What control type is the isolation?
+ Compensating :: It reduces risk when the primary control (patching) is not possible.
- Deterrent :: Discourages attackers (e.g. warning signs).
- Corrective :: Fixes after an incident (e.g. restore from backup).
- Directive :: Instructs behaviour (e.g. policy).

@ SECP 1.1 2
? Which pair correctly matches control type and example? (Choose TWO.)
+ Detective – an IDS alert :: It identifies an event after it occurs.
+ Corrective – restoring a server from backup after ransomware :: It repairs the damage.
- Preventive – CCTV recording :: CCTV detects/deters; it does not prevent entry.
- Deterrent – a firewall rule :: A firewall rule is preventive.

@ SECP 1.2 1
? Which element of the CIA triad is primarily protected by hashing a file and comparing hashes?
+ Integrity :: A changed hash shows the file was modified.
- Confidentiality :: Hashing does not hide content.
- Availability :: Hashing does not keep systems running.
- Non-repudiation alone :: Needs digital signatures, not just hashes.

@ SECP 1.2 2
? In a zero trust architecture, which component decides whether a subject may access a resource?
+ Policy engine (with the policy administrator) in the control plane :: It evaluates identity, device and context.
- Policy enforcement point in the data plane :: It enforces, but does not decide.
- Implicit trust zone :: Zero trust minimises implicit trust.
- The perimeter firewall :: Not the decision point in ZTA.

@ SECP 1.2 2
? Which technology provides non-repudiation for an e-mail?
+ A digital signature with the sender's private key :: Only the holder of the private key could have signed.
- Encryption with the recipient's public key :: Provides confidentiality, not proof of origin.
- TLS between mail servers :: Protects transport only.
- A hash of the message alone :: Anyone could compute a hash.

@ SECP 1.3 1
? Before a firewall change is applied in production, which item must the change request include so the team can undo it?
+ A backout plan :: Defines how to roll back if the change fails.
- A risk register :: A list of risks, not rollback steps.
- An NDA :: Legal agreement.
- An acceptable use policy :: User rules.

@ SECP 1.3 2
? A patch requires a service restart. Which change-management consideration addresses the business impact?
+ A scheduled maintenance window and stakeholder approval :: Restarts happen when the business can tolerate them.
- Disabling logging during the change :: Weakens visibility.
- Skipping testing to save time :: Increases risk.
- Changing the change owner afterwards :: Ownership must be clear before.

@ SECP 1.3 2
? Why does change management require updating documentation and diagrams after a change?
+ So later troubleshooting, audits and incident response rely on accurate information :: Out-of-date documentation causes errors.
- To increase the number of tickets :: Not a goal.
- Because it replaces testing :: It does not.
- To avoid needing approvals :: Approvals are still needed.

@ SECP 1.4 1
? Which algorithm type uses the same key to encrypt and decrypt?
+ Symmetric (e.g. AES) :: One shared secret key.
- Asymmetric (e.g. RSA) :: Public/private key pair.
- Hashing (e.g. SHA-256) :: One-way, no decryption.
- Key stretching (e.g. PBKDF2) :: Derives keys from passwords.

@ SECP 1.4 2
? A web server's certificate expired yesterday. What will browsers do and what fixes it?
+ Show a certificate error; renew and install a new certificate from the CA :: Expired certificates fail validation.
- Silently downgrade to HTTP :: Browsers warn instead.
- Accept it for 30 days :: There is no grace period in validation.
- Revoke the CA root :: Unrelated.

@ SECP 1.4 3
? Which choices protect stored passwords best? (Choose TWO.)
+ A unique random salt per password :: Defeats rainbow tables and identical-password matching.
+ A slow key-derivation function such as bcrypt, scrypt or Argon2 :: Makes brute force expensive.
- Encrypting all passwords with one AES key :: Reversible if the key leaks.
- MD5 without a salt :: Fast and vulnerable to rainbow tables.

@ SECP 2.1 1
? A group with large resources and long-term goals targets a country's power grid. Which threat actor is this most likely?
+ Nation-state :: High sophistication and resources, strategic goals.
- Script kiddie :: Low skill, uses existing tools.
- Hacktivist :: Ideologically motivated, usually less resourced.
- Insider :: Already has authorised access.

@ SECP 2.1 2
? An employee who was passed over for promotion copies customer data to a USB drive. What is the motivation and actor type?
+ Revenge; malicious insider :: An insider with legitimate access acting on a grievance.
- Espionage; nation-state :: No state involvement indicated.
- Ideology; hacktivist :: No ideological goal.
- Financial gain; organised crime :: Not indicated.

@ SECP 2.1 2
? What is "shadow IT"?
+ Systems or services used without IT approval or oversight :: Unmanaged assets increase risk.
- An attacker inside the network :: That is an intruder.
- A backup data centre :: Unrelated.
- A honeypot :: A decoy.

@ SECP 2.2 1
? An attacker sends a text message with a fake delivery link to employees' phones. What is this?
+ Smishing :: Phishing via SMS.
- Vishing :: Voice phishing.
- Whaling :: Phishing that targets executives.
- Pharming :: Redirecting via DNS/hosts manipulation.

@ SECP 2.2 2
? Attackers compromise a website frequently visited by a target industry to infect its visitors. What is this vector?
+ Watering hole attack :: The attacker waits where the victims go.
- Typosquatting :: Lookalike domains.
- Business e-mail compromise :: Abuse of a real mailbox.
- Brand impersonation :: Faking a brand, not compromising a site.

@ SECP 2.2 2
? Which items enlarge an organisation's attack surface? (Choose TWO.)
+ Unused services left listening on internet-facing servers :: More reachable code to attack.
+ Default credentials on devices :: Easy initial access.
- Disabling legacy protocols :: Reduces the surface.
- Removing unused accounts :: Reduces the surface.

@ SECP 2.3 2
? A web form passes user input directly into a database query, and entering ' OR 1=1 -- returns all records. Which vulnerability is this?
+ SQL injection :: Input is interpreted as part of the SQL query.
- Cross-site scripting :: Injects script into pages for other users.
- Buffer overflow :: Writing past a memory buffer.
- CSRF :: Forges authenticated requests.

@ SECP 2.3 2
? A vulnerability is exploited before the vendor knows about it or has a patch. What is it called?
+ Zero-day :: No fix exists when exploitation starts.
- Race condition :: A timing flaw.
- Misconfiguration :: An insecure setting, not an unknown flaw.
- Legacy :: An unsupported system.

@ SECP 2.3 3
? A program checks a file's permissions and then opens it, but an attacker swaps the file in between. Which vulnerability is this?
+ Time-of-check to time-of-use (TOCTOU) race condition :: The state changes between check and use.
- Memory leak :: Gradual loss of memory.
- Integer overflow :: Arithmetic wrap-around.
- Directory traversal :: Path manipulation (../).

@ SECP 2.4 1
? Many accounts show one failed login each from the same IP address within minutes. What attack does this indicate?
+ Password spraying :: One or few common passwords tried across many accounts.
- Brute force on one account :: Would show many failures for one user.
- Credential stuffing :: Uses leaked username/password pairs – often successes on some accounts.
- Pass-the-hash :: Uses NTLM hashes, not repeated failures.

@ SECP 2.4 2
? A user's account logs in from London and then from Singapore 10 minutes later. What is this indicator called?
+ Impossible travel :: Physically impossible to be in both places.
- Concurrent session usage :: Related, but impossible travel is the specific indicator.
- Resource consumption :: Unrelated.
- Account lockout :: Not indicated.

@ SECP 2.4 2
? Which indicators suggest ransomware activity on a file server? (Choose TWO.)
+ Many files renamed with a new extension in a short time :: Mass encryption.
+ A ransom note file appearing in many directories :: Typical ransomware artefact.
- A single failed login :: Normal noise.
- An NTP synchronisation message :: Normal.

@ SECP 2.5 1
? Which mitigation allows only approved applications to run on a kiosk PC?
+ Application allow list :: Default-deny execution.
- Antivirus signatures :: Block known bad, allow the rest.
- Full-disk encryption :: Protects data at rest.
- DLP :: Prevents data loss.

@ SECP 2.5 2
? After an employee leaves, what should happen to their accounts?
+ Disable/remove them promptly as part of deprovisioning :: Prevents misuse of orphaned accounts.
- Keep them active for a year :: Leaves an attack path.
- Change the display name :: Access remains.
- Share the password with the manager :: Violates accountability.

@ SECP 2.5 2
? Which mitigation stops a compromised workstation from spreading malware to the finance network?
+ Network segmentation with access controls between zones :: Limits lateral movement.
- A longer password policy :: Does not stop network spread.
- Screen locks :: Unrelated.
- Disk encryption :: Protects data at rest only.

@ SECP 3.1 1
? Which responsibility always stays with the customer in every cloud model (IaaS, PaaS, SaaS)?
+ Data and identity/access management of its users :: The shared responsibility model leaves data and accounts with the customer.
- Physical security of the data centre :: Provider.
- Hypervisor patching :: Provider.
- Operating system patching in SaaS :: Provider.

@ SECP 3.1 2
? A company runs many small services in containers. What is a key security consideration?
+ Use trusted, scanned images and keep the shared host kernel patched :: Containers share the host kernel.
- Containers need no patching :: Images contain vulnerable packages.
- Each container has its own kernel :: That describes VMs.
- Containers cannot be networked :: They can.

@ SECP 3.1 2
? What is a security concern specific to embedded/IoT and ICS devices?
+ Limited ability to patch and long life cycles :: Often run outdated firmware for years.
- They always use strong encryption :: Often not.
- They cannot be connected to networks :: Increasingly connected.
- They have unlimited processing power :: Constrained resources.

@ SECP 3.2 1
? Where should a public web server be placed?
+ In a screened subnet (DMZ) between the internet and the internal network :: Limits the impact of a compromise.
- On the internal user LAN :: Exposes internal systems.
- On the management network :: Mixes trust levels.
- Directly on the internet with no firewall :: No filtering.

@ SECP 3.2 2
? A firewall rule base ends with "permit any any". What principle does this violate?
+ Implicit deny / least privilege :: Everything not explicitly needed should be denied.
- Separation of duties :: About people, not rules.
- Non-repudiation :: Proof of origin.
- Availability :: Not the issue.

@ SECP 3.2 2
? Remote staff need access to internal web apps without a full network-level VPN. Which approach fits zero trust?
+ Zero trust network access (ZTNA) / identity-aware proxy per application :: Grants access to specific apps after identity and device checks.
- Port-forward the apps through the firewall :: Exposes them to the internet.
- A full-tunnel VPN for everyone :: Network-level access, broader than needed.
- Share one admin account :: Breaks accountability.

@ SECP 3.3 1
? Which data state is protected by TLS?
+ Data in transit :: Encrypts data moving across networks.
- Data at rest :: Use disk/database encryption.
- Data in use :: Needs memory protection/secure enclaves.
- Archived tapes :: At rest.

@ SECP 3.3 2
? A company replaces credit card numbers in its database with random values and keeps the mapping in a secure vault. What is this?
+ Tokenization :: Tokens have no mathematical relationship to the original data.
- Hashing :: One-way and deterministic, not vault-based.
- Masking :: Hides part of the data for display.
- Steganography :: Hiding data inside other data.

@ SECP 3.3 2
? Which control prevents sensitive data from being e-mailed outside the company?
+ Data loss prevention (DLP) :: Inspects content and blocks or alerts on policy violations.
- A web application firewall :: Protects web apps from attacks.
- NAC :: Controls device network access.
- A load balancer :: Distributes traffic.

@ SECP 3.4 1
? Which backup rule recommends three copies, on two media types, with one off-site?
+ The 3-2-1 rule :: Resilient against device failure and site loss.
- RAID 1 :: Mirroring, not a backup.
- Snapshot only :: Usually on the same storage.
- GFS rotation :: A rotation scheme, not the 3-2-1 rule.

@ SECP 3.4 2
? Why should at least one backup copy be immutable or offline?
+ Ransomware with admin rights can delete or encrypt online backups :: Immutable/offline copies survive.
- It makes backups faster :: Not the reason.
- It removes the need for testing :: Restores must still be tested.
- It saves storage :: Not the reason.

@ SECP 3.4 2
? How do you prove backups meet the RTO?
+ Perform regular test restores and time them :: Untested backups are assumptions.
- Check the backup job says "success" :: Does not prove restorability or speed.
- Increase backup frequency :: Affects RPO, not proof of RTO.
- Encrypt the backups :: Protects confidentiality only.

@ SECP 4.1 1
? Which action is part of hardening a new Linux server?
+ Disabling unused services and closing unneeded ports :: Reduces the attack surface.
- Enabling root login over SSH :: Weakens security.
- Installing every available package :: Increases the attack surface.
- Disabling logging :: Reduces visibility.

@ SECP 4.1 2
? A company wants every workstation configured identically to a secure standard and checked for drift. What should it use?
+ A secure baseline (e.g. CIS benchmark) enforced with configuration management / Group Policy :: Baselines plus enforcement prevent drift.
- Manual setup per PC :: Inconsistent.
- Only antivirus :: Not configuration management.
- Disabling updates :: Increases risk.

@ SECP 4.1 2
? Which mobile device deployment model gives the company most control over the device?
+ COBO (corporate-owned, business-only) :: The company owns and fully manages it.
- BYOD :: Personal device, limited control.
- CYOD :: Company-owned from a list, often with personal use.
- COPE :: Company-owned, personal use allowed.

@ SECP 4.2 1
? Why is an accurate asset inventory essential for security?
+ You cannot protect, patch or monitor what you do not know you have :: Inventory drives vulnerability and risk management.
- It replaces firewalls :: It does not.
- It is only for accounting :: It is a security foundation.
- It encrypts data :: It does not.

@ SECP 4.2 2
? A company decommissions laptops that stored customer data. What should happen to the drives?
+ Sanitize them (e.g. cryptographic erase or degaussing/shredding) and document a certificate of destruction :: Prevents data recovery.
- Delete the files and sell the laptops :: Deleted data can be recovered.
- Format quickly :: Data is recoverable.
- Keep them forever in a cupboard :: Not secure disposal.

@ SECP 4.2 2
? Who is accountable for classifying a dataset and deciding who may access it?
+ The data owner :: Business owner of the data.
- The data custodian :: Implements controls day to day.
- The data processor :: Processes on behalf of the controller.
- Any user :: Users follow the classification.

@ SECP 4.3 1
? Which scoring system rates the severity of a vulnerability from 0.0 to 10.0?
+ CVSS :: Common Vulnerability Scoring System.
- CVE :: An identifier, not a score.
- EPSS :: Probability of exploitation.
- SCAP :: A suite of standards.

@ SECP 4.3 2
? A scanner reports a vulnerability, but the system uses a backported patched package. What is this?
+ A false positive :: The finding is not actually exploitable/present.
- A false negative :: A missed real vulnerability.
- A true positive :: A real finding.
- A zero-day :: Unknown vulnerability.

@ SECP 4.3 2
? After patching a critical vulnerability, what proves it is fixed?
+ A rescan / validation test :: Verification is part of vulnerability management.
- The patch ticket is closed :: Paperwork is not proof.
- The vendor's advisory :: Says a fix exists, not that it is installed.
- Rebooting :: Not verification.

@ SECP 4.4 1
? What does a SIEM primarily do?
+ Aggregates and correlates logs from many sources to generate alerts :: Central visibility and correlation.
- Blocks malware on endpoints :: That is EDR/antivirus.
- Encrypts e-mail :: Not a SIEM function.
- Assigns IP addresses :: DHCP.

@ SECP 4.4 2
? An analyst sees many alerts that turn out to be normal backup jobs. What should be done?
+ Tune the rule (e.g. exclude the known backup source/time) :: Reduces false positives without losing coverage.
- Disable the SIEM :: Removes visibility.
- Delete the logs :: Destroys evidence.
- Ignore all alerts from that day :: Risks missing real events.

@ SECP 4.4 2
? Which tool monitors critical system files and alerts when they change?
+ File integrity monitoring (FIM) :: Hash-based change detection.
- A port scanner :: Finds open ports.
- A load balancer :: Distributes traffic.
- DHCP snooping :: Switch feature.

@ SECP 4.5 1
? Which device inspects HTTP traffic to a web application and blocks SQL injection attempts?
+ A web application firewall (WAF) :: Application-layer protection for web apps.
- A NAT router :: Translates addresses.
- A DHCP server :: Leases addresses.
- A VPN concentrator :: Terminates tunnels.

@ SECP 4.5 2
? Which e-mail security mechanisms help a receiving server detect spoofed sender domains? (Choose TWO.)
+ SPF :: Lists servers allowed to send for a domain.
+ DMARC :: Policy and reporting that ties SPF/DKIM to the From domain.
- SNMP :: Network management.
- NTP :: Time synchronisation.

@ SECP 4.5 2
? A company wants to block users from visiting newly registered and malicious domains. What is the most direct control?
+ DNS filtering / web filtering by category and reputation :: Blocks resolution or access to bad domains.
- Full-disk encryption :: Unrelated.
- RAID :: Unrelated.
- Port security :: Unrelated.

@ SECP 4.6 1
? Which authentication factor category is a fingerprint?
+ Something you are :: Biometric.
- Something you know :: Password/PIN.
- Something you have :: Token/smart card.
- Somewhere you are :: Location.

@ SECP 4.6 2
? Which MFA method resists phishing best?
+ FIDO2/WebAuthn security keys :: Bound to the real site's origin – a phishing site cannot reuse the response.
- SMS one-time codes :: Can be phished or SIM-swapped.
- TOTP app codes :: Can be relayed by a real-time phishing proxy.
- Security questions :: Knowledge-based and guessable.

@ SECP 4.6 2
? Users log in once and access many cloud apps without re-entering passwords. Which technology enables this?
+ Single sign-on with federation (e.g. SAML / OpenID Connect) :: The identity provider vouches for the user.
- Kerberos only on the LAN :: Does not extend to cloud apps by itself.
- Shared passwords :: Insecure.
- Local accounts per app :: Requires separate logins.

@ SECP 4.7 1
? What is a benefit of security automation (e.g. SOAR playbooks)?
+ Faster, consistent response to common events :: Reduces manual effort and errors.
- It removes the need for any analysts :: Human judgement is still needed.
- It guarantees zero incidents :: It does not.
- It replaces logging :: It depends on logs.

@ SECP 4.7 2
? A script automatically disables accounts of leavers when HR closes their record. Which concern must be managed?
+ The automation must be tested and monitored – a bug could disable many valid accounts :: Automation can fail at scale.
- Automation makes accounts more secure without testing :: Untested automation is risky.
- Scripts never need maintenance :: They do.
- Automation removes audit needs :: Logging is still required.

@ SECP 4.7 2
? Which is an example of guardrails in automation?
+ Templates that prevent deploying a server without encryption and logging :: Enforce secure defaults automatically.
- Letting any user run any script :: No guardrails.
- Removing approvals :: Fewer controls.
- Deploying manually :: Not automation.

@ SECP 4.8 1
? What is the correct order of incident response phases?
+ Preparation, detection, analysis, containment, eradication, recovery, lessons learned :: The SY0-701 order.
- Recovery, containment, detection :: Wrong order.
- Eradication before containment :: Containment comes first.
- Lessons learned first :: It is the last step.

@ SECP 4.8 2
? Ransomware is spreading from one workstation. What is the best immediate containment step?
+ Isolate the affected host from the network :: Stops further spread while preserving evidence.
- Wipe the host immediately :: Destroys evidence; containment first.
- Pay the ransom :: Not containment.
- Restore backups onto the infected host :: Reinfection risk.

@ SECP 4.8 2
? Why is a chain of custody maintained for evidence?
+ To prove the evidence was handled properly and not altered :: Required for legal admissibility.
- To speed up recovery :: Not its purpose.
- To encrypt the evidence :: Not its purpose.
- To delete evidence after analysis :: Evidence must be preserved.

@ SECP 4.9 1
? Which data source shows which websites a user visited through the company proxy?
+ Web proxy logs :: Record requested URLs per user/host.
- DHCP logs :: Map IPs to MACs.
- Badge reader logs :: Physical access.
- BIOS logs :: Firmware events.

@ SECP 4.9 2
? Which data source helps map an internal IP address at a given time to a specific computer?
+ DHCP lease logs :: Show which MAC/hostname held the IP at that time.
- Firewall rule base :: Shows rules, not assignments.
- Vulnerability scan report :: Shows findings.
- E-mail headers :: Show mail routing.

@ SECP 4.9 2
? Which Windows event ID records a successful logon?
+ 4624 :: Successful logon.
- 4625 :: Failed logon.
- 4720 :: User account created.
- 4740 :: Account locked out.

@ SECP 5.1 1
? Which document sets mandatory high-level management direction for security?
+ A policy :: High-level statement of intent and requirements.
- A procedure :: Step-by-step instructions.
- A guideline :: Recommended, not mandatory.
- A baseline :: Minimum technical configuration.

@ SECP 5.1 2
? Which governance structure ensures one person cannot both request and approve a payment?
+ Separation of duties :: Splits critical tasks.
- Job rotation :: Rotates roles to detect fraud.
- Mandatory vacation :: Forces others to perform duties.
- Least privilege :: Limits rights.

@ SECP 5.1 2
? What is the role of a data protection officer (DPO) under GDPR?
+ Oversee data protection compliance and act as the contact for the supervisory authority :: A formal GDPR role.
- Administer firewalls :: Operational IT role.
- Write application code :: Developer role.
- Approve every purchase :: Not their role.

@ SECP 5.2 1
? A risk is avoided by stopping the risky activity altogether. Which strategy is this?
+ Risk avoidance :: Eliminates the activity that creates the risk.
- Transfer :: Shift to another party (e.g. insurance).
- Mitigation :: Reduce with controls.
- Acceptance :: Live with the risk.

@ SECP 5.2 2
? An asset is worth 200,000 and a flood would destroy 25% of it; floods occur once every 10 years. What is the ALE?
+ 5,000 :: SLE = 200,000 × 0.25 = 50,000; ARO = 0.1; ALE = 50,000 × 0.1.
- 50,000 :: That is the SLE.
- 20,000 :: Incorrect calculation.
- 500,000 :: Incorrect calculation.

@ SECP 5.2 2
? Where are identified risks, their owners and treatments recorded?
+ A risk register :: Central record for risk management.
- A change log :: Records changes.
- A CMDB :: Configuration items.
- An incident ticket :: A single event.

@ SECP 5.3 1
? Before signing a contract, a company sends a vendor a security questionnaire and reviews its independent audit reports. What is this?
+ Vendor due diligence / third-party risk assessment :: Assess the vendor before trusting it with data or access.
- Penetration testing of the vendor without permission :: Unauthorised.
- Change management :: Internal process.
- Incident response :: Not an incident.

@ SECP 5.3 2
? Which agreement defines measurable service levels such as 99.9% uptime and the penalties for missing them?
+ SLA :: Service-level agreement.
- NDA :: Confidentiality.
- MOU :: Statement of intent, usually not binding.
- BPA :: Business partnership terms.

@ SECP 5.3 2
? Which contract clause lets a company verify a supplier's security controls itself?
+ Right-to-audit clause :: Allows audits or independent assessments of the supplier.
- Force majeure :: Excuses performance in extraordinary events.
- Indemnification only :: Allocates liability, not verification.
- Non-compete :: Unrelated.

@ SECP 5.4 1
? A company that processes card payments must comply with which standard?
+ PCI DSS :: Payment Card Industry Data Security Standard.
- HIPAA :: US health data.
- SOX :: US financial reporting.
- FERPA :: US education records.

@ SECP 5.4 2
? What can be consequences of non-compliance? (Choose TWO.)
+ Fines and sanctions from regulators :: Direct financial and legal penalties.
+ Reputational damage and loss of contracts :: Customers and partners lose trust.
- Automatic improvement of security :: Non-compliance does not improve anything.
- Lower insurance premiums :: Usually the opposite.

@ SECP 5.4 2
? Under PCI DSS v4.0 requirement 8.2.7, how must third-party remote-access accounts be managed?
+ Enabled only for the time needed, disabled when not in use, and monitored :: Time-bound and monitored vendor access.
- Left enabled permanently for convenience :: Violates 8.2.7.
- Shared among all vendors :: Accounts must be individual.
- Exempt from logging :: Use must be monitored.

@ SECP 5.5 1
? Before a penetration test begins, what must be in place?
+ Written authorization and agreed rules of engagement :: Defines scope, timing and limits legally.
- A public announcement :: Not required.
- Disabled logging :: Not appropriate.
- Production backups deleted :: Never.

@ SECP 5.5 2
? Testers receive network diagrams and some credentials before the test. What kind of test is this?
+ Partially known environment (grey box) :: Some information is shared.
- Known environment (white box) :: Full information.
- Unknown environment (black box) :: No information.
- Red team only :: A team, not a knowledge level.

@ SECP 5.5 2
? Which assessment is performed by an independent party to give assurance to customers and regulators?
+ An external audit :: Independence provides assurance.
- A self-assessment :: Internal.
- A tabletop exercise :: Tests IR plans.
- A vulnerability scan by IT :: Internal technical test.

@ SECP 5.6 1
? What is the main goal of a phishing simulation campaign?
+ Train users to recognise and report phishing, and measure improvement :: Awareness and behaviour change.
- Punish employees :: Counter-productive.
- Collect passwords :: Not the goal.
- Test the mail server's speed :: Unrelated.

@ SECP 5.6 2
? An employee receives an urgent e-mail from the "CEO" asking for gift cards. What should training teach them to do?
+ Verify via a known, separate channel and report it :: Classic business e-mail compromise / impersonation.
- Buy the cards quickly :: Exactly what the attacker wants.
- Reply asking if it is real :: The attacker controls the reply.
- Forward it to all staff :: Spreads the lure.

@ SECP 5.6 2
? Which practice best builds security awareness over time?
+ Regular, short role-based training with reporting channels and feedback :: Continuous and relevant.
- One annual long lecture :: Low retention.
- Hiding incidents from staff :: Loses learning opportunities.
- Disabling e-mail :: Not practical.
`;
