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
`;
