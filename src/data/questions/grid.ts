// GRID practice questions mapped to the academy's GRID topic areas (GIAC publishes outcome statements, not
// numbered objectives) – original items written for this academy, not real exam questions.
export const GRID_Q = `
@ GRID R1.1 1
? Where should a passive OT network sensor get its traffic from?
+ A SPAN/mirror port or a network TAP on the control network switches :: Observes without injecting packets.
- A route through the sensor as default gateway :: Puts it inline.
- An active scan of every subnet :: Not passive.
- The internet :: Unrelated.

@ GRID R1.1 2
? Which information can passive monitoring reveal about a PLC without querying it?
+ Its IP/MAC, the protocols it speaks and who talks to it – and identity data when others ask it (e.g. FC 43 replies) :: Observed traffic.
- Its password :: Modbus has none, and passive tools do not reveal secrets.
- Its physical keyswitch position directly :: Not visible on the network.
- Its future failures :: Not predictable this way.

@ GRID R1.1 2
? Why do ICS defenders prefer passive asset identification during production?
+ Active probes can crash or slow fragile devices and disturb the process :: Safety and availability first.
- Passive tools are always more complete :: Only devices that talk are seen.
- Active scanning is forbidden by law :: It is not.
- Passive tools need no hardware :: They need a sensor and a SPAN/TAP.

@ GRID R1.2 1
? What makes baseline-based anomaly detection effective in OT?
+ Industrial traffic is repetitive and deterministic, so new talkers and new functions stand out :: Stable baselines.
- OT traffic is random :: It is highly regular.
- OT protocols are encrypted :: Usually not.
- Baselines never change :: They need maintenance with approved changes.

@ GRID R1.2 2
? Which items belong in an OT communication baseline? (Choose TWO.)
+ Source, destination and protocol function codes per pair :: Who talks and what they do.
+ Normal timing/polling periods :: Detect unusual frequency.
- User e-mail addresses :: Not OT traffic.
- Desktop wallpapers :: Irrelevant.

@ GRID R1.2 2
? A deviation from the baseline matches an approved change ticket. What should the analyst do?
+ Close the alert as benign with the ticket reference, and update the baseline if the change is permanent :: Triage against approved changes.
- Escalate as an attack anyway :: Wastes response capacity.
- Delete the evidence :: Never.
- Disable monitoring :: Loses visibility.

@ GRID R2.1 1
? A capture shows Modbus function 6 from the historian to a PLC. Why is this suspicious?
+ A historian should only read; function 6 writes a register :: Wrong role for the source.
- Function 6 is a read :: It is a write.
- Historians always write setpoints :: They do not.
- Modbus has no writes :: It does.

@ GRID R2.1 2
? Which tshark display filter shows Modbus write requests only?
+ modbus.func_code in {5 6 15 16} :: The write function codes.
- modbus.func_code == 3 :: Read holding registers.
- dnp3 :: A different protocol.
- tcp.port == 80 :: HTTP.

@ GRID R2.1 2
? A Modbus response carries an exception code. What does it tell the analyst?
+ The PLC rejected the request (e.g. illegal function, illegal address, device busy) :: Failed attempts can indicate reconnaissance or blocked writes.
- The request succeeded :: Exceptions mean failure.
- The network is down :: The PLC answered.
- The data is encrypted :: Unrelated.

@ GRID R2.2 1
? An OPC UA server uses security mode None. What is the risk?
+ Messages are neither signed nor encrypted, so they can be read and altered on the path :: No integrity or confidentiality.
- The server cannot be reached :: It can.
- Only the port changes :: Not the issue.
- Clients must use certificates :: Not with None.

@ GRID R2.2 2
? Which DNP3 configuration reduces the risk of unauthorised commands?
+ Allow only the known master addresses/hosts and enable Secure Authentication :: Restrict who can command.
- Accept commands from any master :: Unsafe.
- Disable event logging :: Reduces visibility.
- Use UDP broadcast :: Not a control.

@ GRID R2.2 2
? Why is unsolicited reporting (DNP3 function 130) not by itself suspicious?
+ Outstations legitimately report events spontaneously to the master :: Normal behaviour when enabled.
- It always indicates malware :: Not true.
- It is a restart command :: That is 13/14.
- It comes from the master :: It comes from the outstation.

@ GRID R2.3 1
? Which IEC 104 messages from a station that has never been seen before are most alarming?
+ C_ type commands such as 46 (double command) after a general interrogation :: Recon followed by control.
- Periodic M_ME_NC_1 measurements from the RTU :: Normal monitoring.
- S-format acknowledgements :: Normal.
- Clock synchronisation from the SCADA master :: Normal.

@ GRID R2.3 2
? Which DNP3 functions are disruptive and should come only from authorised engineering activity? (Choose TWO.)
+ 13 Cold Restart :: Restarts the outstation.
+ 18 Stop Application :: Stops the application.
- 1 Read :: Normal polling.
- 129 Response :: Normal reply.

@ GRID R2.3 2
? Which malware used IEC 60870-5-104 to open breakers in the Ukrainian grid?
+ Industroyer / CrashOverride (2016); Industroyer2 (2022) also used IEC 104 :: ICS-protocol-aware malware.
- Stuxnet :: Targeted Siemens PLCs controlling centrifuges.
- WannaCry :: IT ransomware.
- TRITON :: Targeted safety controllers.

@ GRID R3.1 1
? An OT IDS alert says "new Modbus talker". What should be checked first?
+ Whether the source is in the asset inventory or an approved change :: Distinguish a new legitimate device from an intruder.
- Reboot the PLC :: Unsafe and premature.
- Delete the alert :: Loses evidence.
- Scan the source aggressively :: Risky in OT.

@ GRID R3.1 2
? Which SIEM query finds Modbus events from sources that are not known assets?
+ index=ot NOT src IN (known asset IPs) :: Allowlist-based detection.
- index=ot src IN (known asset IPs) :: Returns only known sources.
- index=fw action=allow :: Firewall events, not OT talkers.
- index=ot fc=3 :: Only reads, any source.

@ GRID R3.1 2
? Why is Modbus FC 43 from an unknown host a reconnaissance indicator?
+ It reads device identification (vendor, model, firmware) – typical first step before targeted attacks :: Recon.
- It writes a setpoint :: It does not.
- It restarts the PLC :: It does not.
- It is used by every HMI every second :: Not normal polling.

@ GRID R3.2 1
? While the plant is running, which response to suspicious PLC writes is appropriate first?
+ Restore safe values through the HMI with operations and preserve evidence :: Safety first, then investigate.
- Power off the PLC :: Unsafe.
- Ignore it until the next outage :: Leaves the process at risk.
- Write random values to test it :: Unsafe.

@ GRID R3.2 2
? Which data sources help detect an intrusion in a running plant? (Choose TWO.)
+ OT network monitoring (protocol-level events) :: Shows commands and talkers.
+ EWS/HMI host logs and EDR where supported :: Shows tools and sessions used.
- The marketing website's analytics :: Unrelated.
- Printer toner levels :: Unrelated.

@ GRID R3.2 2
? According to the SANS ICS Cyber Kill Chain, what happens in Stage 2?
+ The attacker develops, tests and executes the ICS-specific attack against the process :: Stage 1 is the IT/OT intrusion.
- Initial phishing of enterprise users :: Stage 1.
- Patching of the controllers :: Defender action.
- Writing the incident report :: Defender action.

@ GRID R3.3 1
? An ICS advisory is published. What is the first step before loading its IOCs?
+ Assess exposure: match affected products and versions against the asset inventory :: Know whether you are affected.
- Scan the controllers to check firmware :: Risky; use the inventory.
- Ignore it if it is TLP:AMBER :: TLP limits sharing, not use.
- Forward it to the public :: May violate TLP.

@ GRID R3.3 2
? What may you do with a TLP:AMBER+STRICT advisory?
+ Share it only within your own organisation :: AMBER+STRICT restricts to the organisation.
- Post it publicly :: That is TLP:CLEAR.
- Share it with the whole community :: TLP:GREEN.
- Share it with clients on a need-to-know basis :: That is TLP:AMBER (without STRICT).

@ GRID R3.3 2
? Why are IOCs from an advisory refanged before loading them into tools?
+ Defanged values (e.g. 198.51.100[.]7) never match real log data :: Tools need the real indicator.
- Refanging encrypts them :: It does not.
- To make them clickable in reports :: Reports should keep them defanged.
- Because TLP requires it :: TLP is about sharing.

@ GRID R4.1 1
? In an OT incident, why correlate IT and OT evidence?
+ Most OT intrusions start in IT (phishing, VPN, jump hosts) before reaching the control network :: The full attack path spans both.
- OT logs are always complete :: Often limited.
- IT evidence is irrelevant in OT :: It is usually where the attack began.
- To speed up patching :: Not the purpose.

@ GRID R4.1 2
? Which evidence should be preserved early on an engineering workstation used in an attack?
+ Volatile data and shell/session history, plus the project files' hashes :: Shows what the attacker did and changed.
- Nothing – reimage first :: Loses evidence.
- Only the desktop background :: Irrelevant.
- The printer queue :: Irrelevant.

@ GRID R4.1 2
? What is the right attitude towards the process during an OT investigation?
+ Safety first: investigators observe; operators make process changes through their normal tools :: No investigator writes to controllers.
- Investigators may write to PLCs to test theories :: Unsafe.
- Stop the plant for every alert :: Disproportionate.
- Ignore operations :: They own the process.

@ GRID R4.2 1
? Which containment action protects the process while stopping an intruder's access from IT?
+ Block or rescope the IT-to-OT conduit at the firewall and disable the abused account :: Cuts the attacker's path without stopping control traffic.
- Shut down all OT switches :: Stops the process.
- Reboot every controller :: Disruptive.
- Turn off the HMIs :: Operators lose view.

@ GRID R4.2 2
? Which statement about EDR isolation in OT is correct?
+ Isolate compromised IT/OT hosts carefully – never a host whose loss would stop the process without operations' agreement :: Coordinate with operations.
- Isolate PLCs with EDR :: PLCs do not run EDR.
- Isolation is never appropriate in OT :: It can be, when coordinated.
- Isolate every HMI at the first alert :: Loses operator view.

@ GRID R4.2 2
? An attacker's jump-host rule allows a whole subnet into OT. What is the best containment?
+ Replace it with a rule scoped to the approved source and destination only :: Removes the attacker's path while keeping legitimate engineering access.
- Delete all firewall rules :: Breaks everything or opens everything.
- Allow any to any for troubleshooting :: Worse.
- Do nothing until the investigation ends :: Leaves the path open.

@ GRID R4.3 1
? Which remote access design is most defensible for OT?
+ Vendor → IDMZ jump host (MFA, recorded) → one engineering workstation :: Controlled choke point.
- Vendor VPN directly into the control network :: Too broad.
- RDP port-forwarded to the HMI :: Internet exposure.
- A 4G modem in the PLC cabinet :: Uncontrolled backdoor.

@ GRID R4.3 2
? Which items help monitor remote access to OT? (Choose TWO.)
+ Session recording and logs on the jump host :: Shows what was done.
+ Alerts on logins outside approved windows :: Detects misuse.
- Disabling authentication logs :: Removes evidence.
- Shared vendor accounts :: Prevents attribution.

@ GRID R4.3 2
? Among the SANS "Five ICS Cybersecurity Critical Controls", which one directly addresses vendor access?
+ Secure remote access :: One of the five.
- Unlimited internet browsing from OT :: Not a control.
- Disabling all monitoring :: Opposite.
- Removing incident response plans :: Opposite.

@ GRID R5.1 1
? What makes an ICS incident response plan different from an IT plan?
+ Roles and decisions are shared with operations and safety, with safe containment and recovery steps for the process :: Process safety drives decisions.
- It has no containment phase :: It does.
- It ignores IT systems :: IT is often involved.
- It is never exercised :: It must be exercised.

@ GRID R5.1 2
? Why test isolation scripts and golden-image restores before an incident?
+ To prove that isolation does not stop the process and that restores actually work :: Untested plans fail when needed.
- Because auditors require screenshots :: Not the real reason.
- To make the plan longer :: No.
- Tests are not needed in OT :: They are essential.

@ GRID R5.1 2
? Which of the SANS Five ICS Critical Controls is the foundation for responding well?
+ An ICS-specific incident response plan :: Listed first among the five.
- Annual password changes only :: Not one of the five.
- Removing network segmentation :: Opposite of defensible architecture.
- Turning off logging :: Opposite of visibility.

@ GRID R5.2 1
? What must an OT incident report include beyond an IT report?
+ Process and safety impact, and operational decisions taken with operations :: Explains the effect on the physical process.
- Only malware hashes :: Insufficient.
- Personal blame :: Unprofessional.
- Nothing about operations :: Operations impact is central.

@ GRID R5.2 2
? Which report elements help prevent recurrence? (Choose TWO.)
+ Root cause and the attack path across IT and OT :: Shows what to fix.
+ Recommended control improvements (segmentation, remote access, monitoring) :: Drives change.
- Unverified rumours :: Not evidence-based.
- The investigators' personal opinions of staff :: Irrelevant.

@ GRID R5.2 2
? Who should receive a concise, non-technical summary of an OT incident?
+ Plant management and executives :: Decisions on risk, investment and communication.
- Only the attacker :: Never.
- Nobody :: Leadership must be informed.
- Only the vendor :: Internal leadership first.
`;
