// Network+ (N10-009) practice questions – original items written for this academy, not real exam questions.
export const NETP_Q = `
@ NETP 1.1 1
? A technician confirms the link light is on and the NIC has a valid MAC address, but frames are being discarded because of CRC errors. At which OSI layer are CRC errors detected?
+ Layer 2 – Data Link :: The frame check sequence (CRC) is part of the Ethernet frame trailer at Layer 2.
- Layer 1 – Physical :: Layer 1 moves bits; it does not compute frame checksums (though bad cabling often causes the errors).
- Layer 3 – Network :: IP has a header checksum in IPv4 but frames are dropped by the NIC at Layer 2.
- Layer 4 – Transport :: TCP checksums cover segments, not Ethernet frames.

@ NETP 1.1 2
? A user can reach a web server by IP address but not by its hostname. Which layer's service is the most likely problem?
+ Layer 7 – Application (DNS) :: Name resolution is an application-layer service; IP connectivity is clearly working.
- Layer 3 – Network :: Routing works, because the IP address is reachable.
- Layer 2 – Data Link :: Local delivery works or the IP test would also fail.
- Layer 6 – Presentation :: Encoding/encryption is not involved in resolving a name.

@ NETP 1.1 2
? Which PDU name and addressing pair belongs to the transport layer?
+ Segments (TCP) or datagrams (UDP), identified by port numbers :: Layer 4 multiplexes conversations with source and destination ports.
- Packets, identified by IP addresses :: That is Layer 3.
- Frames, identified by MAC addresses :: That is Layer 2.
- Bits, identified by signalling :: That is Layer 1.

@ NETP 1.2 1
? A company wants one device that inspects traffic up to the application layer, identifies applications regardless of port and blocks known exploits. Which device fits best?
+ Next-generation firewall (NGFW) :: NGFWs combine stateful filtering, application awareness and IPS.
- Layer 2 switch :: Switches forward frames by MAC address; they do not inspect applications.
- Load balancer :: Distributes connections across servers; it is not a security inspection device.
- Packet-filtering router ACL :: Stateless ACLs match addresses and ports only.

@ NETP 1.2 2
? Users in a branch office complain that the same large software updates are downloaded over the slow WAN link many times a day. Which appliance or function reduces this?
+ A caching proxy / content cache :: Repeated content is served locally after the first download.
- An IDS :: Detects attacks; it does not store content.
- A VPN concentrator :: Terminates tunnels; it does not reduce repeated downloads.
- A NAT gateway :: Translates addresses only.

@ NETP 1.2 2
? Which statement correctly contrasts an IDS and an IPS?
+ An IPS sits inline and can block traffic; an IDS monitors a copy and only alerts :: Placement (inline vs SPAN/TAP) is the key difference.
- An IDS blocks and an IPS only alerts :: Reversed.
- Both must be inline :: An IDS usually receives a copy of traffic.
- An IPS works only on wireless networks :: IPS is not tied to wireless.

@ NETP 1.3 1
? A team rents virtual machines from a provider but installs and patches the operating systems themselves. Which cloud service model is this?
+ IaaS :: The provider supplies compute, storage and network; the customer manages the OS and up.
- SaaS :: The provider manages everything; the customer only uses the application.
- PaaS :: The provider manages the OS and runtime; the customer deploys code.
- On-premises :: The servers would then be owned and run by the company itself.

@ NETP 1.3 2
? An organisation needs a private, dedicated connection from its data centre to a cloud provider that does not traverse the public internet. What is this called?
+ A direct connect / dedicated interconnect :: Providers offer private circuits into their network for predictable latency and no internet path.
- A site-to-site VPN over the internet :: Encrypted, but it does traverse the public internet.
- A NAT gateway :: Lets private cloud subnets reach the internet; not a private link.
- A content delivery network :: Caches content near users; not a private interconnect.

@ NETP 1.3 2
? In a cloud virtual network, which construct controls which ports are allowed to reach individual virtual machines or network interfaces?
+ Security groups (instance-level stateful filters) :: Security groups are applied to instances/interfaces.
- Internet gateway :: Provides internet connectivity; it does not filter per instance.
- VPC peering :: Connects two virtual networks; it is not a filter.
- Elastic IP :: A static public address, not a firewall.

@ NETP 1.4 1
? A firewall must allow secure file transfer using the SSH subsystem. Which port should be permitted?
+ TCP 22 :: SFTP runs over SSH on TCP 22.
- TCP 21 :: FTP control channel, unencrypted.
- TCP 990 :: FTPS (implicit TLS), not SFTP.
- UDP 69 :: TFTP, unauthenticated and unencrypted.

@ NETP 1.4 2
? A network monitoring server polls switches and also receives alerts sent by them. Which ports must be open toward the monitoring server for the alerts?
+ UDP 162 (SNMP traps) :: Agents send traps to the manager on UDP 162; polling uses UDP 161 on the agents.
- UDP 161 :: That is where the agent listens for polls.
- UDP 514 :: Syslog, not SNMP.
- TCP 443 :: HTTPS.

@ NETP 1.4 2
? Which protocol pairs are correct? (Choose TWO.)
+ LDAPS – TCP 636 :: LDAP over TLS uses 636.
+ RDP – TCP 3389 :: Remote Desktop Protocol uses 3389.
- SMB – TCP 139 only :: Modern SMB uses TCP 445 (139 is NetBIOS session).
- NTP – TCP 123 :: NTP uses UDP 123.

@ NETP 1.5 1
? A 300 m link between two buildings must run at 10 Gbps and be immune to electrical interference. Which medium is best?
+ Multimode or single-mode fibre with matching SFP+ transceivers :: Fibre is immune to EMI and supports 10G over that distance (OM3/OM4 multimode or single-mode).
- Cat 6 UTP :: Copper 10GBASE-T is limited to 55–100 m and is susceptible to EMI.
- Coaxial cable :: Not used for 10G Ethernet links like this.
- Cat 5e :: Rated for 1 Gbps at 100 m.

@ NETP 1.5 2
? Two switches are connected with fibre and the link stays down. One side uses a 1310 nm LR SFP, the other an 850 nm SR SFP. What is the issue?
+ Mismatched transceiver types/wavelengths :: Both ends must use compatible optics (and the matching fibre type).
- The fibre is too short :: Length is not the reason a mismatched pair fails.
- Duplex mismatch :: Fibre links with mismatched optics simply do not come up.
- Wrong VLAN :: A VLAN issue would not keep the physical link down.

@ NETP 1.5 2
? Which statement about single-mode fibre is correct?
+ It has a small core and is used for long distances with laser light sources :: Single-mode (≈9 µm core) supports kilometres.
- It has a large core and is used only inside racks :: That describes multimode (50/62.5 µm) for shorter runs.
- It uses LEDs only :: Single-mode uses lasers.
- It is copper with a fibre shield :: Fibre is glass or plastic.

@ NETP 1.6 1
? Which topology describes a branch office where every switch connects to two core switches for redundancy?
+ Partial mesh / hierarchical with redundant uplinks :: Each access switch dual-homes to the core.
- Bus :: A single shared cable – obsolete for Ethernet.
- Ring :: Devices form a loop; not dual uplinks to a core.
- Point-to-point :: A single link between two endpoints.

@ NETP 1.6 2
? A data centre uses a design where every leaf switch connects to every spine switch, so any server is the same number of hops from any other. What is this architecture?
+ Spine-and-leaf :: Predictable east-west latency with equal-cost paths.
- Three-tier (core/distribution/access) :: Traditional hierarchy, optimised for north-south traffic.
- Collapsed core :: Core and distribution combined in two tiers.
- Hub-and-spoke WAN :: A WAN topology, not a data centre fabric.

@ NETP 1.6 2
? A remote site's routers all connect to the headquarters, and traffic between two branches passes through headquarters. What is this WAN topology?
+ Hub-and-spoke :: All spokes connect through the hub.
- Full mesh :: Every site would connect directly to every other site.
- Spine-and-leaf :: A data centre design.
- Star bus :: Not a WAN design term in this context.

@ NETP 1.7 2
? A network uses 192.168.40.0/26. What is the broadcast address of the subnet containing 192.168.40.77?
+ 192.168.40.127 :: /26 = blocks of 64; .77 lies in .64–.127.
- 192.168.40.63 :: That is the broadcast of the first /26.
- 192.168.40.255 :: That would be /24.
- 192.168.40.191 :: Broadcast of the .128 block.

@ NETP 1.7 1
? A Windows PC shows the address 169.254.12.7. What does this tell you?
+ The PC could not get a DHCP lease and assigned itself an APIPA address :: 169.254.0.0/16 is link-local (APIPA).
- The PC has a valid public address :: It is not routable.
- DHCP gave a reserved address :: DHCP never hands out APIPA.
- The DNS server is down :: DNS does not assign addresses.

@ NETP 1.7 2
? How many usable host addresses does a /27 provide, and which range is private? (Choose TWO.)
+ 30 usable hosts :: 2^5 = 32 minus network and broadcast.
+ 172.16.0.0/12 is an RFC 1918 private range :: Along with 10.0.0.0/8 and 192.168.0.0/16.
- 32 usable hosts :: Network and broadcast are not usable.
- 172.32.0.0/16 is private :: The private block is 172.16.0.0–172.31.255.255.

@ NETP 1.8 1
? Which IPv6 address type is automatically present on every IPv6 interface and is used for neighbour discovery?
+ Link-local (fe80::/10) :: Always present and only valid on the link.
- Global unicast (2000::/3) :: Must be configured or learned.
- Unique local (fc00::/7) :: Optional private addressing.
- Multicast (ff00::/8) :: A group address, not an interface's own unicast address.

@ NETP 1.8 2
? An organisation wants network devices configured from version-controlled templates so every switch is identical and changes are repeatable. Which concept is this?
+ Infrastructure as code (IaC) :: Configuration is defined in code and deployed automatically.
- Zero trust :: An access philosophy, not configuration management.
- SASE :: Cloud-delivered networking and security.
- VXLAN :: An overlay encapsulation.

@ NETP 1.8 3
? Which statement best describes zero trust architecture?
+ No implicit trust based on network location; every access request is authenticated, authorised and continuously evaluated :: Identity and context drive access decisions.
- Everything inside the firewall is trusted :: That is the perimeter model zero trust replaces.
- Only VPN users are trusted :: A VPN alone grants network-level trust.
- It means no firewalls are needed :: Segmentation and enforcement points remain.

@ NETP 2.1 1
? Two routing sources offer a route to 10.20.0.0/16: OSPF (AD 110) and a static route (AD 1). Which is installed?
+ The static route :: Lower administrative distance wins between different sources.
- The OSPF route :: 110 is higher than 1.
- Both, load-balanced :: Different sources are not load-balanced; AD decides.
- Neither – they conflict :: The router picks the lower AD.

@ NETP 2.1 2
? A router has routes 10.1.0.0/16 and 10.1.5.0/24 to different next hops. Where does a packet to 10.1.5.9 go?
+ The /24 next hop :: Longest prefix match is always applied first.
- The /16 next hop :: Shorter prefix loses.
- Both alternately :: Only equal routes are load-balanced.
- It is dropped :: A matching route exists.

@ NETP 2.1 2
? Two routers share a virtual IP so hosts keep their default gateway if one router fails. Which protocol family provides this?
+ First hop redundancy (HSRP/VRRP) :: A virtual IP/MAC moves to the standby router.
- OSPF :: Routes between routers; hosts still need one gateway address.
- NAT :: Translates addresses.
- STP :: Prevents Layer 2 loops.

@ NETP 2.2 1
? A port connects an IP phone and a PC. The phone traffic must be in VLAN 50 and the PC in VLAN 10. What is the usual switch configuration?
+ Access port in VLAN 10 with a voice VLAN 50 :: The phone tags its traffic for the voice VLAN; the PC is untagged in the access VLAN.
- Trunk allowing all VLANs :: Exposes every VLAN to the desk.
- Two access VLANs on one port :: An access port has one data VLAN.
- Port security maximum 1 :: Two devices need at least 2 MACs.

@ NETP 2.2 2
? Users on two switches in the same VLAN cannot talk. The trunk between the switches is up. What should you check first?
+ That the VLAN is in the allowed list on both trunk ends :: A VLAN missing from the allowed list is not carried.
- The default gateway :: Same-VLAN traffic does not use the gateway.
- DNS :: Not involved in local delivery.
- NAT :: Not used inside a LAN.

@ NETP 2.2 3
? Spanning tree blocks one of two links between switches A and B. What can you do to use both links' bandwidth while keeping a loop-free topology?
+ Bundle them with link aggregation (LACP EtherChannel) :: STP then sees one logical link.
- Disable STP :: Creates a loop and a broadcast storm.
- Set both ports to PortFast :: PortFast is for host ports, not inter-switch links.
- Change the native VLAN :: Does not affect blocking.

@ NETP 2.3 1
? Which 802.11 standard introduced OFDMA and BSS colouring and is marketed as Wi-Fi 6?
+ 802.11ax :: Wi-Fi 6/6E.
- 802.11ac :: Wi-Fi 5.
- 802.11n :: Wi-Fi 4.
- 802.11g :: 54 Mbps in 2.4 GHz.

@ NETP 2.3 2
? Three access points in a 2.4 GHz area interfere with each other. Which channel plan avoids overlap?
+ Channels 1, 6 and 11 :: The only three non-overlapping 20 MHz channels in 2.4 GHz (North America).
- Channels 1, 2 and 3 :: Heavily overlapping.
- Channels 6, 7 and 8 :: Overlapping.
- All APs on channel 6 :: Co-channel interference.

@ NETP 2.3 2
? A company wants each employee to authenticate to Wi-Fi with their own credentials, checked against the directory. Which configuration is correct?
+ WPA3-Enterprise (802.1X with a RADIUS server) :: Individual authentication via EAP and RADIUS.
- WPA3-Personal (SAE) :: One shared passphrase.
- Open network with a captive portal :: No encryption between client and AP.
- WEP with MAC filtering :: Broken encryption; MACs are easily spoofed.

@ NETP 2.4 1
? Which practice belongs to physical installation of network equipment?
+ Provide adequate power (UPS/PDU) and cooling with hot/cold aisle airflow :: Power and environment are core physical installation factors.
- Configure VLANs before racking :: A logical task, not physical installation.
- Use SNMPv3 :: A management protocol choice.
- Disable unused services :: A hardening task.

@ NETP 2.4 2
? What is the main purpose of an intermediate distribution frame (IDF)?
+ A wiring closet that connects floor/area cabling back to the main distribution frame (MDF) :: IDFs serve a floor or area; the MDF is the central point.
- The building's main entrance for carrier circuits :: That is the demarcation point / MDF.
- A redundant power supply :: Not a wiring location.
- A firewall zone :: Not a physical closet.

@ NETP 2.4 2
? A rack must be grounded and cable runs must not exceed copper limits. Which limit applies to a structured-cabling horizontal Cat 6 run?
+ 90 m permanent link plus 10 m patch cords (100 m channel) :: TIA-568 horizontal cabling limits.
- 300 m :: Fibre distances, not Cat 6.
- 25 m :: Too short – not the standard limit.
- No limit if shielded :: Shielding does not extend the length limit.

@ NETP 3.1 1
? Before changing a production router configuration, which document must be approved according to good practice?
+ A change request with impact analysis and a back-out plan :: Change management controls risk.
- A network diagram only :: Documentation, not approval.
- An incident report :: Written after incidents.
- An SLA :: A service agreement, not a change approval.

@ NETP 3.1 2
? A network team keeps a record of every device's model, serial number, firmware and location. What is this?
+ An asset inventory :: Needed for lifecycle, licensing and vulnerability management.
- A baseline configuration :: The approved configuration settings, not the device list.
- A physical diagram :: Shows connections and placement.
- A runbook :: Step-by-step procedures.

@ NETP 3.1 2
? Which document describes how cables, ports and devices are connected and is updated after every change?
+ Physical network diagram / rack and port documentation :: Keeps troubleshooting and changes accurate.
- Acceptable use policy :: User behaviour rules.
- Non-disclosure agreement :: Legal confidentiality.
- Business continuity plan :: Keeping the business running during disruptions.

@ NETP 3.2 1
? Which protocol lets a central server collect log messages from routers and switches?
+ Syslog :: Devices send log messages (UDP 514 / TLS 6514) to a collector.
- SMTP :: E-mail.
- NTP :: Time synchronisation.
- LLDP :: Neighbour discovery.

@ NETP 3.2 2
? A network team wants to know which applications and hosts use the most WAN bandwidth over time, without capturing full packets. Which technology fits?
+ Flow data (NetFlow / IPFIX / sFlow) :: Summarises conversations: who talked to whom, how much, which ports.
- Port mirroring to a protocol analyser :: Full packet capture – heavy and short-term.
- SNMP traps only :: Event notifications, not traffic breakdowns.
- Ping sweeps :: Reachability only.

@ NETP 3.2 2
? Why should all network devices use NTP?
+ Accurate, synchronised timestamps make logs from different devices correlate :: Essential for troubleshooting and forensics.
- NTP encrypts management traffic :: It does not.
- NTP assigns IP addresses :: That is DHCP.
- NTP replaces SNMP :: Different purpose.

@ NETP 3.3 1
? A recovery site has power, cooling and network connectivity but no installed equipment. What is it?
+ A cold site :: Lowest cost, longest recovery time.
- A hot site :: Fully equipped and synchronised.
- A warm site :: Some equipment and data, partial readiness.
- A mirror site :: An active duplicate.

@ NETP 3.3 2
? The business accepts losing at most 15 minutes of data and needs systems back within 4 hours. Which pair of metrics is this?
+ RPO 15 minutes, RTO 4 hours :: RPO = acceptable data loss; RTO = time to restore service.
- RTO 15 minutes, RPO 4 hours :: Reversed.
- MTBF 15 minutes, MTTR 4 hours :: Reliability metrics, not recovery objectives.
- SLA 15 minutes, SLO 4 hours :: Not these terms.

@ NETP 3.3 2
? Two firewalls both pass traffic at the same time and share the load; if one fails the other carries everything. What is this configuration?
+ Active-active :: Both units forward traffic.
- Active-passive :: One unit waits as standby.
- Cold standby :: Spare hardware not running.
- Load testing :: A test, not a redundancy mode.

@ NETP 3.4 1
? Which DHCP feature makes sure a printer always receives the same IP address from the server?
+ A reservation (MAC-to-IP binding) :: The server always offers the reserved address to that MAC.
- An exclusion :: Prevents an address from being leased at all.
- A larger scope :: Does not guarantee a fixed address.
- A shorter lease :: Does not bind an address.

@ NETP 3.4 2
? Clients in VLAN 20 get no DHCP lease. The DHCP server is in a different subnet. What is missing on the VLAN 20 gateway?
+ A DHCP relay (ip helper-address) pointing to the server :: DISCOVER broadcasts are not routed without a relay.
- A DNS record :: DNS is not used to get a lease.
- A trunk :: The gateway already serves VLAN 20.
- An ACL permitting ICMP :: DHCP uses UDP 67/68.

@ NETP 3.4 2
? Which DNS record maps a name to an IPv6 address?
+ AAAA :: A = IPv4, AAAA = IPv6.
- A :: IPv4.
- PTR :: Reverse lookup.
- MX :: Mail exchanger.

@ NETP 3.5 1
? Administrators manage switches through a separate network that user traffic never uses. What is this called?
+ Out-of-band management :: A dedicated management path (console servers, management VLAN/network).
- In-band management :: Management over the production network.
- Split tunnelling :: A VPN client setting.
- Jump box only :: A jump box can be used with either approach.

@ NETP 3.5 2
? Which remote access method encrypts the session and should replace Telnet for device CLI access?
+ SSH :: Encrypted remote shell.
- HTTP :: Unencrypted web.
- TFTP :: File transfer without authentication.
- SNMPv1 :: Monitoring with community strings in clear text.

@ NETP 3.5 2
? A remote worker's VPN sends only corporate traffic through the tunnel; internet traffic goes directly out. What is this?
+ Split tunnel :: Only selected routes use the tunnel.
- Full tunnel :: All traffic goes through the VPN.
- Clientless VPN :: Browser-based access.
- Site-to-site VPN :: Connects networks, not a single user.

@ NETP 4.1 1
? Which principle says users and systems should have only the access they need to do their job?
+ Least privilege :: Limits the damage of mistakes and compromise.
- Defense in depth :: Multiple layers of controls.
- Separation of duties :: Splitting critical tasks between people.
- Non-repudiation :: Proof of who did something.

@ NETP 4.1 2
? A company wants every device to authenticate before it gets network access on a wired port. Which standard is used?
+ IEEE 802.1X with a RADIUS server :: Port-based network access control.
- 802.1Q :: VLAN tagging.
- 802.3af :: Power over Ethernet.
- 802.11ax :: Wi-Fi 6.

@ NETP 4.1 2
? Which pair correctly matches the AAA functions?
+ Authentication = who you are; Authorization = what you may do; Accounting = what you did :: AAA, e.g. via RADIUS or TACACS+.
- Authentication = what you may do; Authorization = who you are :: Reversed.
- Accounting = encryption of sessions :: Accounting records activity.
- Authorization = proof of identity :: That is authentication.

@ NETP 4.2 2
? Users suddenly receive addresses with a gateway that belongs to an unknown device on an access port. Which attack is most likely?
+ A rogue DHCP server :: It answers DISCOVERs first and hands out itself as gateway/DNS.
- MAC flooding :: Fills the CAM table; does not hand out addresses.
- DNS poisoning :: Corrupts name resolution, not DHCP leases.
- VLAN hopping :: Reaches other VLANs, does not lease addresses.

@ NETP 4.2 2
? An attacker on an access port in the native VLAN sends frames with two 802.1Q tags to reach another VLAN. What is this attack and a defence?
+ Double tagging – use an unused native VLAN on trunks (or tag the native VLAN) :: The first switch strips the outer tag; an unused native VLAN breaks the attack.
- MAC flooding – port security :: Different attack.
- Switch spoofing – BPDU guard :: Switch spoofing uses DTP; BPDU guard addresses STP.
- ARP spoofing – DHCP snooping alone :: ARP spoofing needs DAI.

@ NETP 4.2 3
? A small DNS request with a spoofed source address causes a large response to be sent to a victim, and thousands of open resolvers are used. What is this?
+ A DNS amplification (reflected) DDoS :: Open resolvers amplify traffic toward the spoofed victim.
- DNS cache poisoning :: Corrupts resolver caches; not a flood.
- Evil twin :: A rogue wireless AP.
- On-path attack :: Interception, not amplification.

@ NETP 4.3 1
? Which switch feature limits the number of MAC addresses allowed on an access port?
+ Port security :: Stops MAC flooding and unauthorised devices.
- DHCP snooping :: Filters DHCP server messages.
- Root guard :: Protects the STP root.
- Storm control :: Limits broadcast/multicast rates.

@ NETP 4.3 2
? Which control prevents hosts on an untrusted port from poisoning ARP caches?
+ Dynamic ARP Inspection using the DHCP snooping binding table :: ARP replies must match a binding.
- Port security :: Limits MAC addresses, not ARP content.
- BPDU guard :: STP protection.
- 802.1Q tagging :: VLAN tagging.

@ NETP 4.3 2
? Guests need internet access but must never reach internal servers. What is the simplest effective design?
+ A separate guest VLAN/SSID with an ACL/firewall policy allowing only internet access :: Segmentation plus filtering.
- Put guests in the server VLAN with strong passwords :: No segmentation.
- Disable DHCP for guests :: Does not prevent access.
- Use MAC filtering on the server VLAN :: Easily bypassed.

@ NETP 5.1 1
? According to the CompTIA troubleshooting methodology, what comes immediately after "Identify the problem"?
+ Establish a theory of probable cause :: Then test the theory.
- Implement the solution :: Comes after testing the theory and planning.
- Document findings :: The final step.
- Verify full system functionality :: Comes after implementation.

@ NETP 5.1 2
? A technician fixed a problem and confirmed users can work. What should happen next?
+ Document findings, actions, outcomes and lessons learned :: The last step of the methodology.
- Establish a new theory :: The problem is solved.
- Escalate :: Not needed after a verified fix.
- Question the users again :: Part of identifying the problem.

@ NETP 5.1 2
? The theory "the switch port is disabled" is tested and proved wrong. What should the technician do?
+ Establish a new theory (or escalate) :: The methodology loops back when a theory is not confirmed.
- Implement the original fix anyway :: The theory was disproved.
- Document and close :: The problem is not solved.
- Replace all cables :: Not based on evidence.

@ NETP 5.2 1
? A link shows many CRC errors and late collisions; one side is full duplex, the other half duplex. What is the problem?
+ Duplex mismatch :: Late collisions on the half-duplex side and CRC errors on the full-duplex side.
- Wrong VLAN :: VLANs do not cause collisions.
- Bad DNS :: Not a physical problem.
- MTU mismatch :: Causes drops of large packets, not late collisions.

@ NETP 5.2 2
? A cable tester shows pins 1 and 2 swapped with 3 and 6 on one end. What kind of cable is it?
+ A crossover cable :: TX and RX pairs are swapped.
- A straight-through cable :: Pins map 1-1, 2-2 …
- A rollover cable :: All pins reversed – used for console.
- A coaxial cable :: Not an RJ45 pinout.

@ NETP 5.2 2
? A PoE camera reboots whenever the IR lights switch on at night. What is the most likely cause?
+ The switch port's PoE budget/class is insufficient for the camera's peak power :: IR LEDs raise power draw above the port's allocation.
- Wrong VLAN :: Would affect connectivity, not reboots at night.
- DNS failure :: Unrelated to power.
- Duplex mismatch :: Not tied to IR lights.

@ NETP 5.3 1
? Users can browse by IP but not by name; ipconfig shows the DNS server as 10.1.1.99, which does not exist. Where is the fault most likely?
+ The DHCP scope's DNS option :: DHCP handed out a wrong DNS server.
- The default gateway :: Routing works.
- The switch VLAN :: Local connectivity works.
- The web server :: Works by IP.

@ NETP 5.3 2
? New laptops get 169.254.x.x addresses; existing PCs keep working. The DHCP server shows no free addresses. What is the issue?
+ DHCP scope exhaustion (or a starvation attack) :: No addresses left to lease.
- DNS misconfiguration :: Does not cause APIPA.
- Wrong default gateway :: The laptops do not get any address at all.
- A duplex mismatch :: Physical issue would affect all.

@ NETP 5.3 3
? Two hosts get the message "Duplicate IP address detected". What are the most likely causes? (Choose TWO.)
+ A device was configured statically with an address inside the DHCP scope :: Exclude static addresses from the scope.
+ A rogue or second DHCP server leases from an overlapping range :: Two servers handing out the same addresses.
- The switch has no VLANs :: Unrelated.
- The DNS server is down :: Unrelated.

@ NETP 5.4 1
? Voice calls are choppy although bandwidth is sufficient; packets arrive with very variable delay. Which metric describes this?
+ Jitter :: Variation in delay, critical for real-time media.
- Latency :: Average delay.
- Throughput :: Data rate.
- Packet loss :: Lost packets – related, but not variable delay.

@ NETP 5.4 2
? Which QoS approach gives voice packets priority over bulk transfers on a congested WAN link?
+ Classify and mark voice (e.g. DSCP EF) and use a priority queue :: QoS prioritises delay-sensitive traffic.
- Increase the DHCP lease time :: Unrelated.
- Disable STP :: Unrelated and dangerous.
- Use a larger MTU :: Increases serialisation delay.

@ NETP 5.4 2
? Large file transfers fail across a VPN but small pings work. ping with a large size and DF bit set fails. What is the issue?
+ MTU/fragmentation problem on the path :: Encapsulation lowers the effective MTU; packets with DF set are dropped.
- DNS :: Names are not involved.
- Duplex mismatch :: Would affect all traffic.
- Wrong subnet mask :: Small pings would fail too.

@ NETP 5.5 1
? Which command shows each router hop on the path to a destination?
+ traceroute / tracert :: Increments TTL and records Time Exceeded replies.
- ping :: Tests reachability only.
- nslookup :: Name resolution.
- arp -a :: Local ARP cache.

@ NETP 5.5 2
? Which tool shows which TCP ports a server is listening on, run on the server itself?
+ netstat / ss :: Lists listening sockets and connections locally.
- tracert :: Path discovery.
- dig :: DNS queries.
- ipconfig :: Interface addressing.

@ NETP 5.5 2
? A technician needs to see the actual packets exchanged during a failed TLS handshake. Which tool is appropriate?
+ A protocol analyser such as Wireshark/tcpdump :: Captures and decodes the handshake.
- A cable certifier :: Tests copper/fibre.
- A toner probe :: Traces cables.
- A Wi-Fi analyser :: RF survey.

@ NETP 1.3 2
? A private worker pulls updates over HTTPS. It has no public address and must reject unsolicited Internet traffic. Which path fits?
+ Private route to a NAT gateway :: Translates outgoing sessions and restores their replies.
- Public IP on the worker :: Unnecessary public exposure.
- Inbound load balancer :: Handles incoming requests.
- Direct circuit to headquarters :: Does not by itself provide Internet egress.

@ NETP 1.3 2
? An application team deploys its own code, while the provider patches the runtime and operating system. Which service model is this?
+ PaaS :: The provider operates the platform while the customer deploys code.
- IaaS :: The customer ordinarily manages the guest OS.
- SaaS :: The provider supplies the finished application.
- Colocation :: The facility houses customer-operated hardware.

@ NETP 1.7 2
? A subnet is 10.20.44.96/27. Which address is its third usable host?
+ 10.20.44.99 :: The network is .96, then .97, .98 and .99 are hosts.
- 10.20.44.98 :: This is the second host.
- 10.20.44.127 :: This is the broadcast address.
- 10.20.44.97 :: This is the first host.

@ NETP 1.7 2
? A monitoring appliance needs 26 usable IPv4 addresses on one segment. What is the smallest prefix that fits?
+ /27 :: It leaves five host bits and 30 usable addresses.
- /28 :: It allows only 14 usable addresses.
- /26 :: It fits but is larger than required.
- /30 :: It allows only two usable addresses.

@ NETP 2.1 2
? A router has routes for 10.50.0.0/16 and 10.50.12.0/24 plus a default. Which route is selected for 10.50.12.9?
+ 10.50.12.0/24 :: It is the longest matching prefix.
- 10.50.0.0/16 :: It is a less specific match.
- The default route :: It is the least specific match.
- Whichever route was installed first :: Route order does not override prefix length.

@ NETP 2.1 2
? One of two identical-length static routes is intended only as backup. What setting makes it less preferred while both are available?
+ A higher administrative distance :: For identical prefixes the router prefers the lower distance.
- A smaller prefix length :: It changes what destinations the route covers.
- A lower administrative distance :: It would prefer the backup.
- A larger MTU :: It does not decide route preference.

@ NETP 2.2 2
? A new switch trunk passes the staff VLAN but all guest devices lose access to the gateway. Both ports trunk. What should you compare first?
+ The trunk allowed VLAN lists on both ends :: A missing guest VLAN prevents it crossing the trunk.
- The staff subnet mask :: Staff connectivity already works.
- The router console speed :: It affects serial console access.
- The DNS resolver address :: Guests cannot reach their gateway yet.

@ NETP 2.2 2
? Two parallel switch links must operate as one logical link, with both switches dynamically agreeing on the bundle. Which feature fits?
+ LACP :: It negotiates which links join an aggregate.
- DHCP relay :: It forwards address requests across routed networks.
- Port mirroring :: It copies frames for monitoring.
- Root guard :: It controls spanning-tree root changes.

@ NETP 2.3 2
? A site survey shows heavy use of 2.4 GHz channels 1 and 6. The guest clients require 2.4 GHz. Which 20 MHz channel would you test first?
+ 11 :: It is the remaining commonly non-overlapping channel in the plan.
- 3 :: It overlaps channels 1 and 6.
- 8 :: It overlaps channel 6.
- 6 :: It shares airtime with the busy network already on 6.

@ NETP 2.3 2
? A contractor leaves, and the administrator wants to revoke only that person's Wi-Fi access. Which design best supports this?
+ Enterprise Wi-Fi with per-user authentication :: The administrator can disable one identity in the authentication service.
- A single shared passphrase :: Revocation requires changing it for everyone.
- A hidden SSID :: Suppressing the name does not identify individual users.
- An open SSID :: It does not authenticate individual users.

@ NETP 2.4 2
? A rack load is 600 W. Each independent PDU is rated for 400 W. The normal load balances across both. Does it meet a single-feed failure requirement?
+ No, one surviving PDU would need to carry 600 W :: Redundancy must handle the full required load after a failure.
- Yes, 800 W combined is enough :: Combined rating does not describe a single surviving feed.
- Yes, if both PDUs feed one circuit :: That adds a shared point of failure.
- No, because PDUs must be identical brands :: Brand is not the limiting condition here.

@ NETP 2.4 2
? A horizontal copper run is 92 m before adding 12 m of patch leads. The channel is limited to 100 m. What should the technician do?
+ Redesign the run or choose suitable media :: The full channel would be 104 m.
- Approve it because 92 is below 100 :: Patch leads count toward the channel length.
- Install a larger patch panel :: It does not shorten the path.
- Change the label on the far end :: Labelling does not change channel length.

@ NETP 3.4 2
? Clients in one VLAN self-assign 169.254 addresses after a move. The DHCP server has free leases and works on its own segment. Which setting should you check?
+ The DHCP relay on the new VLAN gateway :: Local client broadcasts need relay across the router.
- The DNS forwarder :: It does not deliver DHCP offers.
- The NTP poll interval :: It does not distribute IPv4 addresses.
- The server's TLS certificate :: DHCP address selection does not use it.

@ NETP 3.4 2
? IPv6 clients already get addresses from router advertisements and only need DNS settings supplied by DHCPv6. Which configuration matches?
+ Stateless DHCPv6 with the Other Configuration flag :: Router advertisements provide addressing and DHCPv6 supplies options.
- Stateful DHCPv6 for address assignment :: This changes how addresses are obtained.
- Disable all router advertisements :: Clients lose the advertised prefix and default-router information.
- IPv4 DHCP relay only :: It does not supply IPv6 options.

@ NETP 4.3 2
? Guests need Internet access, while staff file shares must remain unreachable. What should enforce the boundary?
+ Separate guest VLAN and an explicit routing policy :: Distinct broadcast domains and layer-three filtering control cross-network access.
- A different SSID name alone :: A name does not isolate traffic if both SSIDs bridge together.
- Different channel widths :: Width affects airtime, not policy.
- A shared staff passphrase :: It grants access rather than enforcing segmentation.

@ NETP 4.3 2
? A new employee connects a personal switch in a desk port. What feature protects the intended spanning-tree root from a superior BPDU on that port?
+ Root guard :: It blocks an interface that receives a superior BPDU while the condition persists.
- DHCP relay :: It forwards address assignment broadcasts.
- Port mirroring :: It creates a monitoring copy.
- NAT overload :: It translates IPv4 sources.

@ NETP 5.1 2
? A reboot fixed a symptom, but the same issue returned after the next change window. What should be captured before another reboot?
+ Relevant logs, counters and a timeline :: Capture evidence while the fault is present so the hypothesis can be tested.
- A new administrator password :: It does not document the recurring symptom.
- A bulk change to every switch :: It obscures causal evidence.
- A completed incident closure record :: Verification and documentation should follow a tested fix.

@ NETP 5.2 2
? One copper leg of a redundant connection reports rising CRC errors while other legs stay clean. What is the best first isolation test?
+ Swap in a known-good patch lead and retest that leg :: It changes one likely physical cause while preserving the comparison.
- Change DNS settings on all clients :: DNS does not cause CRC errors.
- Widen the DHCP scope :: Address capacity does not change frame checksums.
- Disable spanning tree everywhere :: It introduces risk without isolating the cable.

@ NETP 5.3 2
? A user can ping a server by IP but the hostname resolves to an old IP. What should you compare before restarting the application?
+ The authoritative DNS record and the client's cached response :: This distinguishes a stale cache from a bad record.
- Trunk speed and duplex :: Those do not explain the wrong DNS answer.
- The NTP stratum only :: It is unrelated to the resolved address.
- The switch's MAC ageing time :: Layer-two learning does not determine DNS answers.

@ NETP 5.3 2
? Two newly addressed hosts intermittently lose connectivity and captures show different MACs replying for the same IPv4 address. What should you investigate?
+ A duplicate IPv4 address :: Competing ARP replies explain why delivery alternates.
- A missing DNS suffix :: It affects name lookup, not IP ownership.
- An expired HTTPS certificate :: It does not cause competing ARP replies.
- An empty MAC table :: It does not explain two devices claiming one address.

@ NETP 5.4 2
? A backup saturates the WAN every night while voice calls develop delay and jitter. Which evidence should guide the change?
+ Interface utilisation and queue drops during the backup :: The time correlation and queue data show whether congestion is affecting calls.
- The port label on the patch panel :: It does not measure congestion.
- The total number of configured VLANs :: It is not a measurement of the WAN queue.
- The DNS record TTL :: It does not explain traffic shaping or link saturation.

@ NETP 5.5 2
? A client reaches the default gateway but not a remote network. You need to identify the last router that responds along the path. Which tool helps?
+ Traceroute :: It uses hop-limited probes to expose responding routers.
- ARP cache display :: It shows local neighbour mappings.
- A Wi-Fi survey :: It shows radio channels and signal levels.
- A DNS zone transfer :: It retrieves name records.

@ NETP 5.5 2
? A server responds to ping, but an application cannot reach TCP 443. What test helps distinguish IP reachability from a listening service or TCP policy?
+ A TCP connection probe to port 443 :: It exercises the actual protocol and destination port.
- A second ICMP ping :: It repeats a different protocol.
- A cable toner test :: It identifies a cable, not a service.
- An ARP cache flush :: It does not test the TCP listener.

@ NETP 1.8 2
? Two routers use the same IPv6 link-local address on different links. A host specifies that address as a next hop. What else must be supplied?
+ The outgoing interface or zone identifier :: Link-local addresses are scoped to individual links.
- The global DNS suffix :: It is unrelated to IPv6 link scope.
- A port number :: Routing next hops do not use transport ports.
- A public IPv4 address :: IPv6 link scope does not depend on IPv4.

@ NETP 5.1 1
? A technician has identified the problem and established a theory of probable cause. According to the CompTIA troubleshooting methodology, what is the NEXT step?
+ Test the theory to determine the cause :: Step 3 follows establishing a theory.
- Establish a plan of action :: That is step 4, after the theory is confirmed.
- Document findings :: That is the final step.
- Verify full system functionality :: That is step 6, after implementing the fix.

@ NETP 5.1 2
? A fix has been implemented and users confirm the application works again. Which TWO actions belong to the remaining steps? (Choose TWO.)
+ Implement preventive measures if applicable :: Part of step 6, verify full system functionality.
+ Document findings, actions, outcomes and lessons learned :: Step 7.
- Question users about recent changes :: Part of step 1, identifying the problem.
- Establish a new theory of probable cause :: Only needed when a theory is not confirmed.

@ NETP 5.2 2
? A new PTZ camera needs 50 W, but it powers off when its pan motor starts. The switch port is 802.3at. What is the most likely cause?
+ 802.3at (PoE+) supplies up to 30 W per port, so the camera needs an 802.3bt port or injector :: 802.3bt supplies 60 W or more.
- The cable is plenum rated :: Jacket rating does not limit PoE power.
- The camera needs a Cat 5e cable for PoE :: Cat 5e already supports PoE.
- 802.3at supplies only 15.4 W :: That is 802.3af.

@ NETP 1.5 2
? Which cabling supports 10 Gb/s Ethernet over copper at the full 100 m channel length?
+ Cat 6A :: Cat 6A is rated for 10GBASE-T to 100 m.
- Cat 5e :: Rated for 1 Gb/s.
- Cat 6 :: Supports 10 Gb/s only to about 55 m.
- RG-6 coaxial :: Not used for 10GBASE-T.

@ NETP 1.5 2
? A warehouse needs Wi-Fi that works for older clients on 2.4 GHz only and newer clients on 5 GHz. Which standard supports both bands?
+ 802.11n :: Wi-Fi 4 can operate in 2.4 GHz and 5 GHz.
- 802.11a :: 5 GHz only.
- 802.11b :: 2.4 GHz only, up to 11 Mb/s.
- 802.11ac :: 5 GHz only.

@ NETP 1.5 2
? A link between buildings 8 km apart needs 10 Gb/s. Which optic fits best?
+ 10GBASE-LR over single-mode fiber :: Long-range optics reach about 10 km on single-mode.
- 10GBASE-SR over multimode fiber :: Short range, typically a few hundred meters.
- 10GBASE-T over Cat 6A :: Copper is limited to 100 m.
- 1000BASE-SX :: Gigabit short-range multimode.

@ NETP 2.2 2
? A workstation is plugged into a classic 802.1D switch port and needs about 30 seconds before it can send traffic. Which STP states cause the delay?
+ Listening and learning :: Each lasts one forward-delay interval (15 s by default) before forwarding.
- Blocking and disabled :: Disabled is an administratively shut port.
- Discarding and forwarding :: Discarding is an RSTP state; forwarding sends traffic.
- Root and designated :: These are port roles, not states.

@ NETP 5.3 2
? Users across several VLANs report a sudden outage. Switch CPUs are at 100%, interface broadcast counters are climbing fast, and MAC addresses flap between ports. What is the most likely cause?
+ A switching loop causing a broadcast storm :: Loops multiply broadcasts and make MACs appear on several ports.
- DHCP pool exhaustion :: Would leave new clients without leases, not flood broadcasts.
- An incorrect default gateway on one host :: Affects only that host.
- A duplex mismatch :: Affects one link with collisions and errors.

@ NETP 3.4 2
? nslookup returns "Non-authoritative answer" for a public website. What does this mean?
+ The answer came from the resolver's cache rather than the zone's own server :: Authoritative answers come from a server hosting the zone.
- The record is forged :: Non-authoritative does not mean invalid.
- DNSSEC validation failed :: That produces a failure, not this label.
- The record has no TTL :: Every record has a TTL.

@ NETP 3.4 2
? A DHCP lease is 8 days. When does a typical client first try to renew with its original server?
+ After 4 days (50% of the lease, T1) :: At 87.5% (T2) it rebinds with any server.
- After 7 days :: That is T2 (87.5%) rebinding.
- Only when the lease expires :: Clients renew well before expiry.
- Every hour :: Renewal is based on the lease length.

@ NETP 4.1 2
? A company wants to block administrative sign-ins unless the device is physically in the US. Which control does this describe?
+ Geofencing :: Location-based access control.
- RBAC :: Grants permissions by role, not location.
- Time-based authentication :: Restricts by time of day.
- Data locality :: About where data is stored.

@ NETP 4.1 1
? Which regulation or standard specifically applies to organizations that store, process or transmit payment-card data?
+ PCI DSS :: The Payment Card Industry Data Security Standard.
- GDPR :: EU personal-data regulation.
- SLA :: A service agreement.
- TACACS+ :: An AAA protocol.

@ NETP 4.2 2
? An employee plugs a consumer wireless router into an office wall port to get better Wi-Fi. What is this called?
+ A rogue access point :: An unauthorized AP connected to the network.
- An evil twin :: Impersonates a trusted SSID to lure users.
- ARP poisoning :: Corrupts IP-to-MAC mappings.
- MAC flooding :: Fills the switch CAM table.

@ NETP 5.5 2
? Which Cisco-style command shows how much PoE power each port draws and the remaining budget?
+ show power inline :: Displays PoE allocation and budget.
- show mac address-table :: Maps MAC addresses to ports.
- show vlan :: Lists VLANs and access ports.
- show ip route :: Displays the routing table.

@ NETP 1.3 2
? A cloud architect needs a stateless filter that applies to an entire subnet. Some providers call it which of the following?
+ A network security list :: Subnet-level and stateless (rules needed in both directions).
- A network security group :: Commonly workload-level and stateful.
- A NAT gateway :: Provides outbound access for private workloads.
- An internet gateway :: Provides a public routing path.
`;
