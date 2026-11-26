// GICSP practice questions mapped to the academy's GICSP topic areas (GIAC publishes outcome statements, not
// numbered objectives) – original items written for this academy, not real exam questions.
export const GICSP_Q = `
@ GICSP G1.1 1
? Which device executes control logic close to the process and drives outputs such as pumps and valves?
+ A programmable logic controller (PLC) :: Reads inputs, runs logic, writes outputs in a scan cycle.
- A historian :: Stores process data.
- An HMI :: Operator interface.
- An engineering workstation :: Programs the PLC but does not run the process.

@ GICSP G1.1 2
? What is the main role of a process historian?
+ Collect and store time-series process data for trends, reporting and analysis :: Often replicated to the IDMZ for business users.
- Run safety logic :: That is the SIS.
- Program controllers :: That is the EWS.
- Route traffic between zones :: That is a firewall/router.

@ GICSP G1.1 2
? Why is the engineering workstation (EWS) a high-value target?
+ It holds the project files and software that can change controller logic :: Compromise allows process manipulation.
- It stores enterprise e-mail :: Not typical.
- It is the internet gateway :: Should not be.
- It has no network access :: It must reach the controllers.

@ GICSP G1.2 1
? What distinguishes SCADA from a DCS in typical usage?
+ SCADA supervises geographically dispersed sites over WAN links; a DCS controls a process within one plant :: Scope and distribution.
- SCADA has no HMI :: It does.
- A DCS cannot use networks :: It uses plant networks.
- They are identical terms :: Usage differs.

@ GICSP G1.2 2
? In a SCADA system, which component communicates with remote stations and collects their data for the master?
+ The front-end processor / SCADA master polling RTUs :: Polls remote terminal units over the communications network.
- The historian :: Stores data after collection.
- The safety controller :: Independent protection.
- The enterprise ERP :: Business system.

@ GICSP G1.2 2
? A pipeline's remote stations report through a radio link to a control centre. What device typically sits at each station?
+ An RTU (remote terminal unit) :: Designed for remote telemetry and control.
- A domain controller :: IT identity system.
- A web proxy :: IT filtering.
- An HMI only :: Needs a field controller.

@ GICSP G1.3 1
? At which Purdue level are HMIs and supervisory control typically placed?
+ Level 2 :: Area supervisory control.
- Level 0 :: Field devices (sensors/actuators).
- Level 1 :: Basic control (PLCs).
- Level 4 :: Enterprise business systems.

@ GICSP G1.3 2
? Where does a historian replica for business users belong in the Purdue model?
+ The industrial DMZ (Level 3.5) :: Business users read the replica, never the OT historian directly.
- Level 1 :: Controllers.
- Level 0 :: Field devices.
- Level 5 internet edge without filtering :: Not appropriate.

@ GICSP G1.3 2
? Which assets are Level 0 in the Purdue model?
+ Sensors, actuators, drives and other field instruments :: The physical process.
- PLCs :: Level 1.
- HMIs :: Level 2.
- ERP servers :: Level 4.

@ GICSP G2.1 1
? Which Modbus function code reads holding registers?
+ 3 :: Read Holding Registers.
- 4 :: Read Input Registers.
- 6 :: Write Single Register.
- 1 :: Read Coils.

@ GICSP G2.1 2
? An HMI polls a PLC every second. Why does this make network monitoring easier?
+ Polling is periodic and deterministic, so deviations stand out :: Baselines are stable.
- HMIs encrypt all traffic :: Usually not.
- The PLC logs every packet :: Not generally.
- Polling hides writes :: Writes are visible.

@ GICSP G2.1 2
? Which statement about Modbus data tables is correct?
+ Coils and holding registers are read/write; discrete inputs and input registers are read-only :: Bits vs 16-bit words, RW vs RO.
- All four tables are read-only :: Coils and holding registers are writable.
- Input registers are written by the HMI :: They come from the field.
- Coils store 16-bit values :: Coils are bits.

@ GICSP G2.2 1
? Which Modbus function codes are writes? (Choose TWO.)
+ 6 – Write Single Register :: Changes a value.
+ 16 – Write Multiple Registers :: Changes values.
- 3 – Read Holding Registers :: Read.
- 43 – Read Device Identification :: Read.

@ GICSP G2.2 2
? Which Modbus property makes it risky on an open network?
+ No authentication or encryption – any host that can reach TCP 502 can read or write :: Trust is based on network reachability.
- It only works over serial :: Modbus TCP exists.
- It uses TLS by default :: Plain Modbus TCP does not.
- It requires a password per request :: It does not.

@ GICSP G2.2 2
? What does Modbus function 43 (MEI type 14) return?
+ Device identification: vendor, product code and firmware revision :: Useful for passive inventory and for attackers' reconnaissance.
- The current setpoint :: Use reads of holding registers.
- A list of connected HMIs :: Not part of Modbus.
- The PLC password :: Modbus has none.

@ GICSP G2.3 1
? Which OPC UA security mode both signs and encrypts messages?
+ SignAndEncrypt :: Integrity and confidentiality.
- None :: No protection.
- Sign :: Integrity only.
- Anonymous :: That is an authentication token type, not a security mode.

@ GICSP G2.3 2
? Which DNP3 feature adds challenge-response authentication for critical functions?
+ Secure Authentication (SAv5/SAv6) :: Defined in IEEE 1815.
- Unsolicited responses :: Event reporting.
- Class 0 polling :: Static data poll.
- Link-layer addressing :: Not authentication.

@ GICSP G2.3 2
? What is the default TCP port for OPC UA binary communication?
+ 4840 :: Registered OPC UA port.
- 502 :: Modbus.
- 20000 :: DNP3.
- 102 :: S7comm / ISO-TSAP.

@ GICSP G2.4 1
? Which IEC 60870-5-104 type ID is a double command, for example to open or close a breaker?
+ 46 (C_DC_NA_1) :: Double command.
- 13 (M_ME_NC_1) :: Measured value, float.
- 100 (C_IC_NA_1) :: General interrogation.
- 3 (M_DP_NA_1) :: Double-point information (status).

@ GICSP G2.4 2
? A DNP3 outstation receives function 13 from an address that is not the SCADA master. What is it and why does it matter?
+ Cold Restart – it can take the outstation offline and must only come from authorised masters :: A disruptive function.
- Read – harmless polling :: Function 1.
- Unsolicited response :: Function 130, from the outstation.
- Confirm :: Function 0.

@ GICSP G2.4 2
? In IEC 104, what does cause of transmission 7 indicate after a command?
+ Activation confirmation from the controlled station :: 6 = activation, 7 = confirmation, 10 = termination.
- A spontaneous change :: That is 3.
- A periodic measurement :: That is 1.
- Interrogated by station :: That is 20.

@ GICSP G3.1 1
? Why separate cell/area networks from the supervisory network?
+ Limit the blast radius and control which systems may reach controllers :: Segmentation within OT.
- To increase broadcast traffic :: Opposite.
- Because PLCs require separate DNS :: Not the reason.
- To avoid documenting assets :: Not a reason.

@ GICSP G3.1 2
? A new control network must be addressed. Which practice helps operations and security?
+ A documented, structured addressing plan per zone/cell with static addresses for controllers :: Predictable and auditable.
- DHCP with short leases for PLCs :: Controllers need stable addresses.
- Random public IP ranges :: Routable and confusing.
- One flat /16 for the whole plant :: No segmentation.

@ GICSP G3.1 2
? What is the security risk of a "flat" plant network?
+ Any compromised host can reach every controller :: No containment of lateral movement.
- It is too slow for Modbus :: Not the main issue.
- PLCs stop working without VLANs :: They work.
- It prevents patching :: Not directly.

@ GICSP G3.2 1
? What is a conduit in ISA/IEC 62443?
+ A grouping of communication channels between zones, where controls are applied :: The only allowed paths between zones.
- A cable tray :: Physical meaning, not the 62443 concept.
- A zone with no assets :: Not a definition.
- An encrypted VPN only :: A conduit may or may not be encrypted.

@ GICSP G3.2 2
? Enterprise users need production reports. Which flow respects IT/OT segmentation?
+ OT pushes data to a replica in the IDMZ; enterprise users read the replica :: No direct enterprise-to-OT session.
- Enterprise users connect directly to the OT historian :: Crosses zones directly.
- Open RDP from the enterprise to the HMI :: Dangerous.
- Put enterprise PCs into the control VLAN :: Breaks segmentation.

@ GICSP G3.2 2
? Which statement about zoning is correct?
+ Assets are grouped by common security requirements (function, criticality), not by cabling or subnet alone :: 62443 zoning principle.
- Every IP subnet is automatically a zone :: Not necessarily.
- Zones must contain exactly one asset :: Not required.
- Traffic within a zone needs a conduit :: Conduits connect zones.

@ GICSP G3.3 1
? What is the purpose of an industrial DMZ (IDMZ)?
+ A buffer where data and remote access are brokered so no traffic flows directly between enterprise and OT :: Break direct IT-OT sessions.
- Host the PLCs :: Controllers stay in OT zones.
- Replace the enterprise firewall :: It is an additional zone.
- Store backups only :: Not its primary purpose.

@ GICSP G3.3 2
? Which services commonly live in the IDMZ? (Choose TWO.)
+ Historian replica / data mirror :: Business data access.
+ Remote access jump host :: Brokered remote sessions.
- Safety controllers :: SIS zone.
- Field instruments :: Level 0.

@ GICSP G3.3 2
? A firewall rule allows enterprise PCs to reach PLCs on TCP 502 "for reporting". What is the correct fix?
+ Remove it; provide reporting from the IDMZ replica fed by OT :: No direct enterprise-to-control paths.
- Keep it but log it :: Still a direct path.
- Allow TCP 502 from any source :: Worse.
- Move the PLCs to the enterprise network :: Removes segmentation.

@ GICSP G3.4 1
? Which 62443 security level targets attackers with sophisticated means, moderate resources and IACS-specific skills?
+ SL 3 :: SL3 definition.
- SL 1 :: Casual or coincidental violation.
- SL 2 :: Simple means, low resources.
- SL 4 :: Extended resources.

@ GICSP G3.4 2
? A zone contains assets that require SL-T 2, 2 and 3. What is the zone's SL-T?
+ 3 :: The zone takes the highest requirement of its assets (or the assets are re-zoned).
- 2 :: Too low for the most demanding asset.
- 7 :: SLs are not added.
- 1 :: Too low.

@ GICSP G3.4 2
? What is the difference between SL-T and SL-A?
+ SL-T is the target from the risk assessment; SL-A is the level actually achieved in operation :: Gap = work to do.
- They are the same :: Different concepts.
- SL-A is set by the vendor :: That is closer to SL-C (capability).
- SL-T applies only to IT :: It is an IACS concept.

@ GICSP G4.1 1
? An OPC UA server accepts anonymous connections with security mode None. What is the first hardening step?
+ Require SignAndEncrypt and authenticated users (certificates/credentials) :: Remove anonymous and unprotected access.
- Change the port only :: Obscurity.
- Disable logging :: Reduces visibility.
- Allow more anonymous sessions :: Worse.

@ GICSP G4.1 2
? Which practice reduces risk from DNP3 outstations?
+ Restrict allowed masters and enable Secure Authentication where supported :: Only authorised masters may issue commands.
- Enable unsolicited responses to all hosts :: Not a security control.
- Allow any master :: Increases risk.
- Remove the firewall :: Increases risk.

@ GICSP G4.1 2
? Why is patching ICS devices often delayed compared with IT?
+ Patches need vendor qualification, testing and outage windows; availability and safety come first :: Risk-based patching with compensating controls.
- ICS devices never have vulnerabilities :: They do.
- Patching is illegal in OT :: It is not.
- ICS devices patch themselves daily :: They do not.

@ GICSP G4.2 1
? Why use a protocol-aware (DPI) firewall in front of PLCs?
+ To allow reads but block write or programming functions from systems that do not need them :: Function-level control.
- To speed up Modbus :: Not the purpose.
- Because IP firewalls cannot see ports :: They can; they cannot see function codes.
- To encrypt Modbus :: DPI does not encrypt.

@ GICSP G4.2 2
? A historian only needs to read process values. Which policy is appropriate?
+ Allow Modbus read functions (e.g. 3, 4) from the historian; deny writes :: Least privilege at protocol level.
- Allow all functions from the historian :: Too broad.
- Allow writes only :: Wrong direction.
- Block the historian completely :: Breaks the function.

@ GICSP G4.2 2
? Which rule order is correct for an industrial firewall policy?
+ Specific allows first, a final deny-all at the end :: First match wins; default deny.
- Deny-all first :: Nothing would pass.
- Allow any any first :: Everything would pass.
- Rules are evaluated randomly :: They are ordered.

@ GICSP G4.3 1
? Why is passive asset discovery preferred in OT networks?
+ Active scanning can disrupt fragile controllers; passive monitoring observes existing traffic :: Safety and availability.
- Passive discovery finds everything instantly :: Only what talks.
- Active scans are illegal :: Not illegal; just risky.
- Passive tools need no network access :: They need a SPAN/TAP.

@ GICSP G4.3 2
? Which attributes belong in an OT asset inventory? (Choose TWO.)
+ Firmware version and model :: Needed for vulnerability matching.
+ Criticality and physical location :: Needed for risk and response.
- The user's favourite colour :: Irrelevant.
- Only the IP address :: Insufficient.

@ GICSP G4.3 2
? How does an asset inventory help when an ICS advisory is published?
+ It shows quickly which deployed devices match the affected product and version :: Exposure assessment without scanning.
- It patches devices automatically :: It does not.
- It blocks attackers :: It is information, not a control.
- It replaces the advisory :: No.

@ GICSP G4.4 1
? What does an SIS do?
+ Takes the process to a safe state when dangerous conditions are detected, independently of the BPCS :: Independent protection layer.
- Optimises production :: That is the BPCS.
- Stores trends :: Historian.
- Provides remote access :: Not its role.

@ GICSP G4.4 2
? In normal operation, which keyswitch position should a safety controller be in?
+ RUN :: Configuration read-only; PROGRAM/REMOTE only during approved maintenance.
- PROGRAM :: Allows changes.
- REMOTE :: Allows changes from the network.
- It does not matter :: TRITON exploited a key left in PROGRAM.

@ GICSP G4.4 2
? Which physical controls protect control cabinets? (Choose TWO.)
+ Locked doors with key management :: Prevents unauthorised physical access.
+ Tamper-evident seals on USB and maintenance ports :: Shows if ports were used.
- Posting the PLC IP on the door :: Helps attackers.
- Leaving keys in the keyswitch :: Defeats the key control.

@ GICSP G4.5 1
? How should vendors reach OT systems remotely?
+ Through a jump host in the IDMZ with MFA, time-limited accounts and monitoring :: Brokered, controlled access.
- Port-forward RDP to the HMI :: Direct internet exposure.
- Install their own 4G modem in the cabinet :: Uncontrolled backdoor.
- Share the plant admin password :: No accountability.

@ GICSP G4.5 2
? A vendor's account should exist only during a maintenance window. Which control implements this?
+ Account expiry / just-in-time enablement tied to the approved window :: Time-bound access.
- A longer password :: Not time-bound.
- Disabling MFA :: Weakens security.
- A shared account :: No accountability.

@ GICSP G4.5 2
? From the jump host, what should the vendor be able to reach?
+ Only the specific systems the work requires (e.g. one EWS) :: Least privilege.
- Every OT device :: Too broad.
- The enterprise domain controllers :: Unrelated.
- The internet from the OT zone :: Not needed.

@ GICSP G5.1 1
? During an OT incident, what takes priority?
+ Safety of people and the process, in coordination with operations :: Safety first.
- Preserving every log at any cost :: Important, but not above safety.
- Shutting down the whole plant immediately :: Can be unsafe; decide with operations.
- Restoring e-mail :: IT priority, not OT.

@ GICSP G5.1 2
? Why is "pull the plug" containment risky in OT?
+ Sudden loss of control or view can create unsafe process states :: Containment must be planned with operations.
- It always deletes logs :: Not the main reason.
- PLCs reboot faster without network :: Irrelevant.
- It is required by 62443 :: It is not.

@ GICSP G5.1 2
? What is a golden image in OT recovery?
+ A verified, known-good copy of controller logic or system images used to restore after compromise :: Enables trustworthy recovery.
- A screenshot of the HMI :: Not restorable logic.
- The latest backup regardless of integrity :: May contain the compromise.
- A vendor marketing image :: No.

@ GICSP G5.2 1
? An unknown host appears on the control network and sends Modbus reads. What is the first safe step?
+ Identify it from switch/port data and asset records while monitoring passively :: Understand before acting.
- Scan the whole control network aggressively :: Risky.
- Write test values to the PLC :: Unsafe.
- Ignore it :: Could be an intruder.

@ GICSP G5.2 2
? Which containment option for an intruder on a control network causes the least process disruption?
+ Shutting the intruder's switch port or blocking it at the conduit firewall :: Surgical.
- Powering off the core switch :: Cuts all control traffic.
- Rebooting every PLC :: Disrupts the process.
- Disconnecting the HMI :: Operators lose view.

@ GICSP G5.2 2
? After an intrusion, how is a tampered PLC program restored safely?
+ Compare with the golden image and restore it under operations' change control :: Verified, coordinated restoration.
- Upload whatever is on the EWS :: Could be compromised.
- Leave it running :: Malicious logic remains.
- Factory reset during production without notice :: Unsafe.

@ GICSP G5.3 1
? Which NIST publication is the guide to operational technology security?
+ NIST SP 800-82 (Rev. 3: Guide to OT Security) :: Primary US OT security guidance.
- NIST SP 800-53 only :: General control catalogue (800-82 tailors it for OT).
- NIST SP 800-63 :: Digital identity.
- FIPS 140-3 :: Cryptographic modules.

@ GICSP G5.3 2
? Which part of ISA/IEC 62443 defines requirements for an asset owner's IACS security programme?
+ 62443-2-1 :: Security programme requirements.
- 62443-4-1 :: Product development lifecycle.
- 62443-4-2 :: Component technical requirements.
- 62443-3-3 :: System requirements.

@ GICSP G5.3 2
? Why does IT/OT security governance need operations and safety engineers involved?
+ Security decisions affect availability and safety, which operations own :: Shared responsibility.
- Because IT cannot configure firewalls :: Not the reason.
- To slow down projects :: Not a goal.
- Only for audits :: Ongoing collaboration is needed.
`;
