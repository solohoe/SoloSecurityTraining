import type { FlashCard } from '../core/model';

// Built-in deck. Format: topic | front | back
const RAW = `
Ports|SSH port|TCP 22
Ports|Telnet port (and why to avoid it)|TCP 23 – cleartext credentials; replace with SSH
Ports|SMTP / SMTPS (submission)|TCP 25 / TCP 465 (implicit TLS), 587 (submission with STARTTLS)
Ports|DNS port(s)|UDP 53 for queries; TCP 53 for zone transfers and large responses
Ports|DHCP server / client ports|UDP 67 (server) / UDP 68 (client)
Ports|HTTP / HTTPS|TCP 80 / TCP 443
Ports|NTP|UDP 123
Ports|SNMP / SNMP traps|UDP 161 / UDP 162
Ports|LDAP / LDAPS|TCP 389 / TCP 636
Ports|SMB|TCP 445
Ports|RDP|TCP 3389
Ports|Kerberos|TCP/UDP 88
Ports|Syslog|UDP 514 (TCP 6514 for syslog over TLS)
Ports|Modbus TCP|TCP 502
Ports|DNP3|TCP/UDP 20000
Ports|OPC UA (default)|TCP 4840
Ports|EtherNet/IP (CIP)|TCP 44818 explicit messaging, UDP 2222 implicit I/O
Ports|BACnet/IP|UDP 47808
Ports|S7comm (Siemens)|TCP 102
Networking|OSI layers 1–7|Physical, Data Link, Network, Transport, Session, Presentation, Application
Networking|What does ARP resolve?|An IPv4 address to a MAC address within the local broadcast domain
Networking|ARP request destination MAC|ff:ff:ff:ff:ff:ff (broadcast); the reply is unicast
Networking|What is an OUI?|The first 24 bits (3 bytes) of a MAC address, identifying the vendor
Networking|How does a host decide if a destination is local?|AND both addresses with its own mask; same network → deliver directly (ARP), else send to the default gateway
Networking|Symptom: local pings work, remote fail|Default gateway missing/wrong, or router/return-path problem
Networking|Symptom: nothing works from one host|Link/interface down, wrong IP subnet, or wrong mask
Networking|What does TTL do?|Decremented by each router; at 0 the packet is dropped and ICMP Time Exceeded is sent (traceroute uses this)
Networking|Administratively down vs down|Admin down = shutdown configured; down = enabled but no link/carrier (e.g. cable or far end)
Networking|Access port vs trunk port|Access carries one untagged VLAN; trunk carries multiple VLANs tagged with 802.1Q
Networking|What is the native VLAN?|The VLAN sent untagged on an 802.1Q trunk (VLAN 1 by default)
Networking|Static route next hop requirement|The next-hop address must be reachable via a connected network (or an exit interface is given)
Networking|Default route notation|0.0.0.0/0 (IOS: ip route 0.0.0.0 0.0.0.0 <next-hop>)
Networking|Longest prefix match|The most specific matching route (longest prefix) is used, regardless of order
Networking|Why might ping fail only in one direction?|The reply path is broken – e.g. destination has a wrong gateway or a router lacks the return route
Networking|Duplicate IP symptoms|Intermittent connectivity, wrong host answering, ARP table MAC flapping, OS conflict warnings
Networking|What is APIPA?|169.254.0.0/16 self-assigned when DHCP fails (Windows)
Networking|RFC 1918 private ranges|10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16
Subnetting|Usable hosts in /24, /25, /26, /27, /28|254, 126, 62, 30, 14
Subnetting|/26 mask and block size|255.255.255.192 – block size 64
Subnetting|/27 mask and block size|255.255.255.224 – block size 32
Subnetting|/28 mask and block size|255.255.255.240 – block size 16
Subnetting|/30 use case|Point-to-point links – 2 usable hosts (or /31 per RFC 3021)
Subnetting|Broadcast of 192.168.1.70/26|192.168.1.127 (subnet .64–.127)
Subnetting|Network address of 10.4.7.200/27|10.4.7.192
Subnetting|Formula for usable hosts|2^(32 − prefix) − 2
Subnetting|/22 mask|255.255.252.0 – 1022 usable hosts
Linux|Show IPv4 addresses|ip addr (or ip a); legacy: ifconfig
Linux|Show routing table|ip route; legacy: route -n
Linux|Add a default gateway|sudo ip route add default via <gw>
Linux|Show neighbour (ARP) table|ip neigh; legacy: arp -n
Linux|Bring an interface up|sudo ip link set <iface> up
Linux|Why does ip addr add fail without sudo?|Changing network config requires root (CAP_NET_ADMIN)
Linux|Where are auth logs?|/var/log/auth.log (Debian/Ubuntu) or /var/log/secure (RHEL); also journalctl
Linux|chmod 640 means|Owner read/write, group read, others none
Windows|Show IP configuration|ipconfig (ipconfig /all for MAC, DNS, DHCP)
Windows|Set static IP with netsh|netsh interface ip set address name="Ethernet0" static IP MASK GW
Windows|Show ARP cache|arp -a
Windows|Trace a route|tracert <ip>
Windows|Event ID 4624 / 4625|Successful logon / failed logon
Windows|Event ID 4720|A user account was created
Windows|Event ID 4740|A user account was locked out
Windows|PowerShell: show IP config|Get-NetIPConfiguration (or Get-NetIPAddress)
Cisco|Enter privileged EXEC|enable
Cisco|Enter global config|configure terminal (conf t)
Cisco|Enable an interface|interface X → no shutdown
Cisco|Quick interface status|show ip interface brief
Cisco|Run a show command from config mode|Prefix it with do (do show ip route)
Cisco|Assign access VLAN|switchport mode access; switchport access vlan N
Cisco|Static route syntax|ip route <network> <mask> <next-hop or exit-interface>
Cisco|Routing table codes C / L / S / S*|Connected / Local /32 / Static / Static default candidate
Security|CIA triad|Confidentiality, Integrity, Availability
Security|ICS priority order (commonly)|Safety and availability first, then integrity, then confidentiality
Security|Least privilege|Grant only the access needed for the task, for the time needed
Security|Defense in depth|Multiple independent layers of controls so one failure isn't a breach
Security|Hashing vs encryption|Hashing is one-way (integrity); encryption is reversible with a key (confidentiality)
Security|Symmetric vs asymmetric|One shared key (fast, e.g. AES) vs key pair (e.g. RSA/ECC) for key exchange and signatures
Security|CVSS measures|Technical severity of a vulnerability (0–10), not business risk on its own
Security|Implicit deny|Traffic not explicitly permitted by a firewall rule/ACL is dropped
Security|IOC examples|Malicious IPs/domains, file hashes, registry keys, unusual processes, user-agent strings
Security|MFA factor types|Something you know, have, are (plus location/behaviour signals)
SOC|Brute force vs password spray|Many passwords against one account vs one/few passwords against many accounts
SOC|Impossible travel|Logins from distant locations within a time too short to travel between them
SOC|MITRE ATT&CK tactic vs technique|Tactic = the adversary's goal (why); technique = how it is achieved
SOC|First step of incident response (NIST)|Preparation – then Detection & Analysis, Containment/Eradication/Recovery, Post-incident
Security|Shared responsibility (hosted/outsourced services)|Provider secures the cloud; customer secures what they put in it (identity, data, config)
ICS|What is a PLC?|Programmable logic controller – ruggedised controller executing control logic on I/O
ICS|What is an HMI?|Human-machine interface – operator view/control of the process
ICS|Purdue Level 0–1|Level 0: field devices (sensors/actuators); Level 1: basic control (PLCs, RTUs)
ICS|Purdue Level 3.5|Industrial DMZ between enterprise (L4–5) and operations (L0–3)
ICS|Why is Modbus insecure?|No authentication or encryption – any reachable client can read/write registers
ICS|Modbus function codes 3 and 16|3 = Read Holding Registers; 16 = Write Multiple Registers
ICS|Zones and conduits come from|ISA/IEC 62443
ICS|Why avoid active scanning in OT?|Fragile devices may crash or misbehave – prefer passive discovery and approved maintenance windows
Routing|What does a router need before a connected route appears?|An IP address on the interface and the interface up/up (no shutdown + working link)
Routing|Static route syntax (IOS)|ip route <network> <mask> <next-hop or exit-interface>
Routing|Why can a configured static route be missing from show ip route?|Its next hop is not reachable via a connected network (or its exit interface is down)
Routing|The most common static-routing mistake|Forgetting the return route on the far-side router(s)
Routing|traceroute shows hops 1–2 then * * *|The router after hop 2 (or its return path) is where to look first
Routing|Administrative distance: connected vs static|Connected 0, static 1 (lower is preferred)
Routing|/30 transit link usable hosts|2 – one for each router
VLANs|Access port vs trunk|Access: one untagged VLAN. Trunk: many VLANs, 802.1Q-tagged (native VLAN untagged)
VLANs|Create and name VLAN 20|vlan 20 → name ENGINEERING
VLANs|Put a port in VLAN 20|interface fa0/5 → switchport mode access → switchport access vlan 20
VLANs|Make a trunk carrying only VLANs 10 and 20|switchport mode trunk → switchport trunk allowed vlan 10,20
VLANs|Can two hosts in the same IP subnet but different VLANs ping each other?|No – different broadcast domains; ARP never reaches the other host
VLANs|Show which ports are in which VLAN|show vlan brief (trunks: show interfaces trunk)
VLANs|Router-on-a-stick sub-interface for VLAN 10|interface g0/0.10 → encapsulation dot1Q 10 → ip address <gateway> <mask>
VLANs|Router-on-a-stick: what must the switch port to the router be?|A trunk carrying the routed VLANs
VLANs|Router-on-a-stick: what about the physical parent interface?|It must be no shutdown – sub-interfaces follow it
DHCP|DORA|Discover, Offer, Request, Acknowledge
DHCP|Why must the DHCP server be on the client's LAN (or relayed)?|Discover is a broadcast; routers don't forward broadcasts unless ip helper-address relays them
DHCP|Reserve static addresses on an IOS DHCP server|ip dhcp excluded-address <first> [<last>]
DHCP|IOS DHCP pool options|network, default-router, dns-server (and domain-name, lease…)
DHCP|Linux: request a DHCP lease|sudo dhclient eth0 (release: sudo dhclient -r eth0)
DHCP|Windows: renew a DHCP lease|ipconfig /renew (release: ipconfig /release)
DHCP|Client shows 169.254.x.x|APIPA – it got no DHCP answer
DHCP|Show leases on an IOS router|show ip dhcp binding
DHCP|ip helper-address does what?|Relays DHCP broadcasts as unicast to a DHCP server on another subnet
DNS|nslookup "timed out" vs "NXDOMAIN"|Timed out: no answer from the server. NXDOMAIN: server answered, name doesn't exist
DNS|DNS transport and port|UDP 53 for normal queries (TCP 53 for large responses / zone transfers)
DNS|Make an IOS router answer DNS with a local record|ip dns server → ip host NAME A.B.C.D
DNS|Linux: set the DNS server (systemd-resolved)|sudo resolvectl dns eth0 <server>; check with resolvectl status
DNS|Windows: set the DNS server|netsh interface ip set dns name="Ethernet0" static <server>
DNS|dig option for just the answer|+short
NAT|Why NAT for RFC 1918 addresses?|ISPs don't route private ranges, so replies to them could never come back
NAT|PAT (overload) one-liner|ip nat inside source list 1 interface g0/1 overload
NAT|Static NAT one-liner|ip nat inside source static <inside local> <inside global>
NAT|What must be marked for NAT to work?|ip nat inside / ip nat outside on the right interfaces
NAT|Inside local vs inside global|Inside local = private address of the host; inside global = public address it appears as
NAT|Show live NAT entries|show ip nat translations
ACLs|Standard vs extended ACL|Standard (1-99) matches source only; extended (100-199 / named) matches protocol, source, destination and ports
ACLs|What is at the end of every ACL?|An implicit deny any
ACLs|Wildcard for a /24|0.0.0.255
ACLs|Apply an ACL inbound on an interface|ip access-group <name or number> in
ACLs|What happens if an interface references an ACL that doesn't exist (IOS)?|All traffic is permitted
ACLs|Allow only replies to inside-initiated TCP|permit tcp any <inside> established
Firewall|ufw: block everything by default|sudo ufw default deny incoming
Firewall|ufw: allow SSH only from one admin PC|sudo ufw allow from <ip> to any port 22 proto tcp
Firewall|ufw: rule order|Top-down, first match wins – view with ufw status numbered
Firewall|ufw: remove a rule|sudo ufw delete <number>
Firewall|Connection refused vs timed out|Refused: host reached, nothing listening (TCP RST). Timed out: dropped by a firewall/ACL or unreachable
Tools|List listening sockets on Linux|ss -tuln
Tools|Test a TCP port without a client app|nc -zv HOST PORT
Tools|Capture only ICMP on eth0|sudo tcpdump -i eth0 -n icmp
Tools|TTL 63 arriving from one router away suggests|A Linux/Unix sender (start 64); 127 suggests Windows (128)
Tools|MAC addresses across a router hop|Rewritten at every hop – the source MAC becomes the router's egress interface
OSPF|What kind of routing protocol is OSPF?|Link-state: routers flood LSAs and each runs Dijkstra's SPF algorithm
OSPF|Enable OSPF on 10.0.12.0/30 in area 0 (IOS)|router ospf 1 → network 10.0.12.0 0.0.0.3 area 0
OSPF|Same in FRRouting|router ospf → network 10.0.12.0/30 area 0
OSPF|What must match for two OSPF neighbours?|Area, hello/dead timers, subnet and mask, authentication, network type – and router IDs must differ
OSPF|Default OSPF hello/dead on broadcast links|10 s / 40 s
OSPF|What does passive-interface do?|Advertises the network but sends no hellos (no neighbours on that interface)
OSPF|Command that shows the exact adjacency mismatch|debug ip ospf adj
OSPF|Show OSPF neighbours and their state|show ip ospf neighbor (want FULL)
OSPF|Router ID selection order|router-id command → highest loopback IP → highest active interface IP
OSPF|What is an ABR?|Area Border Router – has interfaces in area 0 and another area
OSPF|Route code for an inter-area OSPF route|O IA
OSPF|Summarise area 1 networks on an ABR|router ospf 1 → area 1 range <network> <mask>
OSPF|Advertise a default route into OSPF|default-information originate (router needs a default route itself unless "always")
OSPF|OSPF cost with the default 100 Mbps reference|100 / interface bandwidth in Mbps (min 1) – FastEthernet and Gigabit both cost 1
Summarisation|Summarise 172.16.4.0/24 – 172.16.7.0/24|172.16.4.0/22
Summarisation|Summarise 10.1.8.0/24 – 10.1.15.0/24|10.1.8.0/21
Summarisation|Why must a summary block be aligned?|The first network must be a multiple of the block size or the summary covers addresses you don't own
STP|What problem does STP solve?|Layer-2 loops: broadcast storms, MAC table instability, duplicate frames
STP|How is the root bridge elected?|Lowest bridge ID: priority first (default 32768 + VLAN), then lowest MAC
STP|STP port costs (short method)|10 Mb 100 · FastEthernet 19 · Gigabit 4 · 10 Gig 2
STP|Make a switch root for VLAN 10|spanning-tree vlan 10 priority 4096 (or spanning-tree vlan 10 root primary)
STP|Valid STP priority values|Multiples of 4096 from 0 to 61440
STP|Port roles in RSTP|Root, Designated, Alternate (blocking), Backup
STP|What does PortFast do?|Puts an access port straight into forwarding – only for single-host ports
STP|What does BPDU guard do?|err-disables a port that receives a BPDU (protects against rogue switches)
STP|Symptom of a switching loop without STP|Whole VLAN down at once, high CPU, MAC flapping – a broadcast storm
STP|Show blocked ports|show spanning-tree vlan N (Role Altn, Sts BLK)
EtherChannel|Why bundle links?|More bandwidth and redundancy without STP blocking the extra links
EtherChannel|LACP modes|active (initiates), passive (responds); on = static, no negotiation
EtherChannel|Which LACP pair never forms a channel?|passive + passive
EtherChannel|Verify a bundle|show etherchannel summary – members flagged (P) are bundled, (s) suspended, (I) stand-alone
EtherChannel|Where should trunk settings for a bundle be configured?|On interface port-channel N – they apply to all members
HSRP|What does HSRP provide?|A virtual gateway IP/MAC shared by routers – first-hop redundancy
HSRP|HSRP virtual MAC format (v1)|0000.0c07.acXX where XX = group number in hex
HSRP|Configure HSRP group 1 with VIP 10.1.1.1|interface g0/0 → standby 1 ip 10.1.1.1
HSRP|What decides the active HSRP router?|Highest priority (default 100), then highest interface IP – plus preempt to take over
HSRP|Why use standby preempt?|So a recovered higher-priority router takes the active role back
HSRP|Why use standby track?|Lower priority when an uplink fails so the other router becomes active
HSRP|Verify HSRP|show standby brief
ACLs|Where do extended ACLs usually go?|Inbound, close to the source
ACLs|Where do standard ACLs usually go?|Close to the destination (they match source only)
ACLs|How do you prove an ACL line matched?|show access-lists – hit counters per line (clear access-list counters to reset)
DHCP|What is giaddr?|The relay agent's interface address – the server uses it to choose the pool
DHCP|Two requirements on the server side for DHCP relay|A pool for the client subnet and a route back to the relay address
IPv6|How many bits is an IPv6 address?|128 bits – 8 groups (hextets) of 4 hex digits
IPv6|Rules for shortening an IPv6 address|Drop leading zeros in each group; replace ONE run of all-zero groups with :: (the longest run)
IPv6|Compress 2001:0db8:0000:0000:0000:ff00:0042:8329|2001:db8::ff00:42:8329
IPv6|Why can :: appear only once?|Otherwise the number of zero groups each :: stands for would be ambiguous
IPv6|Link-local prefix|FE80::/10 (used as FE80::/64 on every link)
IPv6|Global unicast range|2000::/3
IPv6|Unique local address (ULA) range|FC00::/7 (in practice FD00::/8) – private, like RFC 1918
IPv6|Multicast prefix|FF00::/8
IPv6|FF02::1 and FF02::2|All-nodes and all-routers link-local multicast groups
IPv6|FF02::5 / FF02::6|OSPFv3 all-routers / all-DR routers
IPv6|Loopback address|::1
IPv6|Unspecified address|:: (all zeros)
IPv6|Typical site and subnet prefix sizes|A site gets a /48 (or /56); each subnet is a /64
IPv6|Why /64 subnets?|SLAAC and EUI-64 need a 64-bit interface ID
IPv6|EUI-64 – how is the interface ID built?|Split the MAC in half, insert FFFE, flip bit 7 (U/L bit) of the first byte
IPv6|EUI-64 of MAC 00:1A:2B:3C:4D:5E|021A:2BFF:FE3C:4D5E
IPv6|What is SLAAC?|Stateless address autoconfiguration – the host builds its own address from the router-advertised /64 prefix
IPv6|What does a host need for SLAAC to work?|A router on the link sending Router Advertisements with a /64 prefix
IPv6|Which IOS command makes a router send RAs and forward IPv6?|ipv6 unicast-routing
IPv6|NDP replaces which IPv4 protocol?|ARP (Neighbor Solicitation / Neighbor Advertisement, ICMPv6)
IPv6|Four key NDP messages|Router Solicitation, Router Advertisement, Neighbor Solicitation, Neighbor Advertisement (plus Redirect)
IPv6|Does IPv6 use broadcast?|No – it uses multicast (solicited-node multicast for address resolution)
IPv6|What is DAD?|Duplicate Address Detection – a host checks with NS that nobody else uses its new address
IPv6|Default gateway on IPv6 hosts is usually…|The router's link-local address (learned from RAs)
IPv6|Linux: show IPv6 addresses / routes|ip -6 addr / ip -6 route
IPv6|Linux: ping a link-local address|ping fe80::1%eth0 – the %interface (zone ID) is required
IPv6|IOS: configure an EUI-64 address|ipv6 address 2001:db8:1:20::/64 eui-64
IPv6|IOS: set a manual link-local address|ipv6 address FE80::1 link-local
IPv6|IOS: verify IPv6 interfaces|show ipv6 interface brief
IPv6|IOS: static route with a link-local next hop|ipv6 route 2001:db8:2::/64 g0/1 FE80::2 – the exit interface is mandatory
IPv6|IOS: IPv6 default route|ipv6 route ::/0 NEXT-HOP
IPv6|Subnet-router anycast address|The address with all host bits 0 in a prefix (e.g. 2001:db8:1::) – don't assign it to a host
IPv6|What is dual stack?|Running IPv4 and IPv6 side by side on the same devices and links
IPv6|Windows: IPv6 addresses in ipconfig|"IPv6 Address" (global) and "Link-local IPv6 Address … %11" (zone index)
IPv6|Does real Windows use EUI-64 for SLAAC by default?|No – it uses randomized interface IDs (privacy); Linux varies by distro
OSPFv3|How is OSPFv3 enabled on IOS?|Per interface: ipv6 ospf 1 area 0 (no network statements)
OSPFv3|OSPFv3 router-ID format|A 32-bit dotted-decimal value, e.g. 1.1.1.1 – even in IPv6-only networks
OSPFv3|Why does OSPFv3 fail on an IPv6-only router?|No IPv4 address to derive a router-ID from – configure router-id under ipv6 router ospf
OSPFv3|OSPFv3 next-hop addresses|The neighbours' link-local addresses
OSPFv3|Verify OSPFv3|show ipv6 ospf neighbor / show ipv6 route ospf
OSPFv3|Advertise a default route in OSPFv3|ipv6 router ospf 1 → default-information originate (router must have ::/0)
OSPFv3|OSPFv3 neighbour requirements|Same area, matching hello/dead timers, unique router IDs, link up and IPv6 enabled
OSPFv3|Code for an external default route in show ipv6 route|OE2
VPN|What does IPsec provide?|Confidentiality (encryption), integrity, authentication and anti-replay for IP traffic
VPN|IKE phase 1 vs phase 2|Phase 1 builds a secure ISAKMP/IKE SA between peers; phase 2 negotiates the IPsec SAs that carry data
VPN|IKE port|UDP 500 (UDP 4500 with NAT traversal)
VPN|ESP protocol number|IP protocol 50 (AH is 51)
VPN|Phase 1 parameters that must match (HAGLE)|Hash, Authentication, Group (DH), Lifetime, Encryption
VPN|What is a transform set?|The phase-2 proposal: ESP encryption + integrity algorithms, e.g. esp-aes 256 esp-sha256-hmac
VPN|What is "interesting traffic"?|Traffic matched by the crypto ACL that must be encrypted
VPN|Crypto ACLs on the two peers must be…|Mirror images (source and destination swapped)
VPN|Where is a crypto map applied?|On the outside (internet-facing) interface
VPN|Why is NAT exemption needed?|NAT runs before encryption – if LAN-to-LAN traffic is translated it no longer matches the crypto ACL
VPN|How is NAT exemption done on IOS?|A deny for LAN→remote-LAN at the top of the NAT ACL
VPN|show crypto isakmp sa state when phase 1 is up|QM_IDLE
VPN|MM_NO_STATE in show crypto isakmp sa usually means…|Phase 1 failed – policy mismatch, wrong key, or no reachability on UDP 500
VPN|How to prove packets are encrypted?|show crypto ipsec sa – #pkts encaps/decaps increasing
VPN|Policy-based vs route-based VPN|Policy-based uses crypto ACLs/maps; route-based uses a tunnel interface (VTI) and routing
VPN|Recommended DH groups today|14 or higher (19/20 ECC); groups 1, 2 and 5 are weak
VPN|What does PFS add?|A new DH exchange for each phase-2 SA so one key compromise does not expose others
Layer 1|What causes a duplex mismatch?|One end hard-coded (autoneg off), the other on auto – the auto side falls back to half duplex
Layer 1|Duplex mismatch symptoms|Slow transfers, some packet loss; CRC/runts on the full side, late collisions on the half side
Layer 1|CRC errors without late collisions point to…|A physical problem – cable, connector, port or interference
Layer 1|What is a late collision?|A collision after the first 64 bytes – impossible on a correct half-duplex segment; classic duplex-mismatch sign
Layer 1|Best practice for speed/duplex|Auto on both ends (or hard-code both ends identically)
Layer 1|Linux: show/set NIC speed and duplex|ethtool eth0 / sudo ethtool -s eth0 autoneg on
Layer 1|IOS: see duplex and error counters|show interfaces g0/0
Layer 1|Runts|Frames smaller than 64 bytes – often collision fragments
Layer 1|Giants|Frames larger than the maximum (1518 bytes untagged) – MTU or jumbo mismatch
Layer 1|Latency vs loss vs jitter|Delay of a packet / packets that never arrive / variation in delay
Design|Usable hosts in a /p IPv4 subnet|2^(32 − p) − 2
Design|Smallest subnet for 200 hosts|/24 (254 usable)
Design|Smallest subnet for 100 hosts|/25 (126 usable)
Design|Smallest subnet for 20 hosts|/27 (30 usable)
Design|Where should extended ACLs go?|As close to the source as possible
Design|Where should standard ACLs go?|As close to the destination as possible (they only match the source)
Design|What is a flow matrix?|A table of which groups/zones may talk to which, on which ports – written before the ACLs
Design|Why segment a network?|Limit blast radius, enforce least privilege, contain broadcasts, simplify policy and monitoring
Design|Router-on-a-stick|One physical router port trunked to a switch with a sub-interface per VLAN (encapsulation dot1Q N)
Design|Why put guests in their own VLAN?|Untrusted devices – isolate from internal systems while still giving internet access
Troubleshooting|Bottom-up troubleshooting order|Physical → data link (VLAN/trunk/STP) → network (IP/gateway/routes) → transport/ACL → application
Troubleshooting|After fixing a DHCP problem the client must…|Renew its lease (dhclient / ipconfig /renew)
Troubleshooting|169.254.x.x on a Windows client means…|APIPA – no DHCP server answered
Troubleshooting|First check when "only some users" fail|What do the failing users have in common – VLAN, switch, gateway, subnet?
Troubleshooting|How to test first-hop redundancy|Fail the active router's link and re-test from the hosts
Troubleshooting|EtherChannel member suspended (s) usually means…|Mismatched settings between members or LACP mode mismatch
Linux|Print the current directory|pwd
Linux|List all files incl. hidden, long format|ls -la
Linux|Go to your home / previous directory|cd ~ (or just cd) / cd -
Linux|Absolute vs relative path|Absolute starts at / and always works; relative starts from the current directory
Linux|What makes a file hidden?|Its name starts with a dot (.bashrc) – show with ls -a
Linux|FHS: /etc|System-wide configuration files
Linux|FHS: /var/log|Log files (auth.log, syslog, application logs)
Linux|FHS: /home vs /root|Users' home directories vs the root user's home
Linux|FHS: /tmp|Temporary files, world-writable with the sticky bit (1777)
Linux|FHS: /opt and /srv|Add-on software / data served by this system
Linux|FHS: /usr/bin and /usr/sbin|User programs / system administration programs
Linux|Create nested directories|mkdir -p a/b/c
Linux|Copy a directory|cp -r SRC DST
Linux|Move or rename|mv SRC DST
Linux|Delete a directory and its contents|rm -r DIR (no recycle bin – double-check first)
Linux|Create a symbolic link|ln -s TARGET LINKNAME
Linux|Glob: *, ?, [0-9]|Any characters / exactly one character / one character from the set
Linux|Find files by name below a directory|find DIR -name 'pattern'
Linux|Find and delete matching files|find DIR -name '*.tmp' -delete
Linux|Run a command on every find result|find … -exec CMD {} \\; (or + to batch)
Linux|Find world-writable files|find / -perm -o+w -type f 2>/dev/null
Linux|Find SUID files|find / -perm -4000 -type f 2>/dev/null
Linux|Hide error messages|append 2>/dev/null (stderr to the null device)
Linux|> vs >>|Overwrite vs append output to a file
Linux|Send stderr to the same place as stdout|2>&1
Linux|What does a pipe do?|Sends one command's output into the next command's input
Linux|Count lines|wc -l
Linux|First/last N lines|head -n N / tail -n N (tail -f follows a growing file)
Linux|Case-insensitive, recursive, count grep|grep -i / grep -r / grep -c
Linux|Print only the matching part|grep -o 'pattern'
Linux|Invert a grep match|grep -v
Linux|Top N most frequent values|… | sort | uniq -c | sort -rn | head
Linux|Unique lines|sort -u (or sort | uniq)
Linux|Print a column|awk '{print $3}' (or cut -d' ' -f3)
Linux|awk with a different field separator|awk -F: '{print $1}' /etc/passwd
Linux|Filter rows with awk|awk '$9 == 404' access.log
Linux|Replace text in a file|sed -i 's/old/new/g' FILE
Linux|Write output to a file and the screen|… | tee FILE (tee -a appends)
Linux|Write a root-owned file from a pipe|echo text | sudo tee /path/file (sudo echo > file does NOT work)
Linux|Why does "sudo echo x > /etc/file" fail?|The redirection is done by your (non-root) shell, not by sudo
Users|/etc/passwd fields|name:x:UID:GID:comment:home:shell
Users|Where are password hashes?|/etc/shadow – readable only by root (and group shadow)
Users|"!" or "*" at the start of the shadow hash|The account is locked / has no usable password
Users|UID 0 means…|root privileges – only root should have it
Users|Typical UID ranges (Ubuntu)|0 root, 1–999 system accounts, 1000+ human users
Users|Create a user with home and bash|sudo useradd -m -s /bin/bash NAME (or adduser NAME)
Users|Add a user to a group (keep other groups)|sudo usermod -aG GROUP NAME
Users|Danger of usermod -G without -a|It REPLACES all supplementary groups
Users|Lock / unlock an account|sudo usermod -L NAME / -U (or passwd -l / -u)
Users|Delete a user and the home directory|sudo userdel -r NAME
Users|Show a user's groups / IDs|groups NAME / id NAME
Users|Password status of an account|sudo passwd -S NAME (P set, L locked, NP none)
Users|Password aging settings|chage -l NAME ; defaults PASS_MAX_DAYS in /etc/login.defs
Users|Primary vs supplementary group|Primary in /etc/passwd (owns new files); supplementary listed in /etc/group
Users|Accounts that cannot log in interactively|Shell /usr/sbin/nologin or /bin/false
Permissions|r w x values|r = 4, w = 2, x = 1 – add per set (rwx = 7)
Permissions|Octal for rw-r-----|640
Permissions|Octal for rwxr-x---|750
Permissions|Octal for rwxrwx--- with setgid|2770
Permissions|What does x mean on a directory?|Permission to enter it and access paths inside
Permissions|What does w mean on a directory?|Create, rename and delete entries in it
Permissions|Change owner and group|sudo chown USER:GROUP FILE (-R recursive)
Permissions|Symbolic chmod example|chmod u+x,g-w,o= FILE
Permissions|Setgid on a directory|New files inherit the directory's group – for shared team folders
Permissions|Sticky bit|Only the owner may delete their files in the directory (/tmp, 1777)
Permissions|Setuid on a program|It runs with the file owner's privileges – unexpected SUID root binaries are a red flag
Permissions|What is umask?|Bits removed from new files' permissions – umask 027 gives files 640, directories 750
Permissions|Show octal mode and owner|stat -c '%a %U:%G' FILE
Permissions|Why is a 777 script run by root dangerous?|Anyone can edit it and gain root when it runs
Sudo|Where are sudo rules?|/etc/sudoers and /etc/sudoers.d/*
Sudo|How must sudoers be edited?|visudo (or visudo -f FILE) – it checks syntax before saving
Sudo|Check all sudoers files|sudo visudo -c
Sudo|Sudoers rule format|WHO HOSTS=(RUNAS) [NOPASSWD:] COMMANDS
Sudo|Give a group full sudo|%ops ALL=(ALL:ALL) ALL
Sudo|Allow one exact command|carol ALL=(root) /usr/bin/systemctl restart nginx
Sudo|Why must sudo commands be full paths?|To stop a user substituting their own program with the same name
Sudo|Why is sudo vim (or less) risky?|Editors and pagers can spawn a shell – that shell is root
Sudo|What may I run with sudo?|sudo -l
Sudo|Where is sudo use logged?|/var/log/auth.log (journalctl too)
Sudo|What happens with a sudoers syntax error?|sudo refuses to run for everyone – fix it via su -, recovery mode or console
Sudo|Root shell with sudo|sudo -i (login shell) – exit to return
Sudo|su vs sudo|su switches user with THAT user's password; sudo runs a command with YOUR password and a policy
Networking|Persistent network config on Ubuntu Server|netplan YAML in /etc/netplan/*.yaml, then sudo netplan apply
Networking|netplan default route syntax|routes: - to: default via: GATEWAY
Networking|Why chmod 600 netplan files?|They can contain secrets (Wi-Fi keys); netplan warns if others can read them
Networking|netplan try|Applies the config and rolls back unless you confirm – protects remote sessions
SSH|Generate an SSH key pair|ssh-keygen -t ed25519
SSH|Install your public key on a server|ssh-copy-id user@server
SSH|Where does the server keep allowed keys?|~/.ssh/authorized_keys of the target user
SSH|Correct permissions for ~/.ssh and authorized_keys|700 and 600, owned by the user (StrictModes)
SSH|Disable password logins|PasswordAuthentication no in /etc/ssh/sshd_config
SSH|Disable root login|PermitRootLogin no
SSH|Limit who may log in|AllowUsers user1 user2 (or AllowGroups)
SSH|Test sshd_config before restarting|sudo sshd -t
SSH|Order of SSH hardening|Install and test keys → disable passwords → restart → test again
SSH|Default SSH port|TCP 22
Processes|List all processes|ps aux (or ps -ef)
Processes|Live process view|top (htop)
Processes|Find a PID by name|pgrep NAME
Processes|SIGTERM vs SIGKILL|15 asks a process to exit cleanly; 9 forces it and cannot be caught
Processes|kill -9 sends which signal?|SIGKILL
Processes|Red flags in ps output|Unknown binaries in /tmp or hidden folders, high CPU, running as a service account
Services|Service status|systemctl status NAME
Services|Start now vs start at boot|systemctl start NAME vs systemctl enable NAME (enable --now does both)
Services|List failed services|systemctl list-units --failed
Services|After editing a unit file|sudo systemctl daemon-reload
Services|A service's error log|journalctl -u NAME -p err
Services|Which user does a service run as?|User= in the unit file (systemctl cat NAME)
Logs|Ubuntu login/sudo log|/var/log/auth.log (RHEL: /var/log/secure)
Logs|General system log|/var/log/syslog (or journalctl)
Logs|Journal: errors only|journalctl -p err
Logs|Journal for one unit|journalctl -u ssh
Logs|Brute-force pattern in auth.log|Many "Failed password" from one IP, often followed by "Accepted password"
Logs|Persistence after a break-in|New accounts ("new user: name=") and group additions (sudo) right after the login
Logs|Recent successful / failed logins|last / sudo lastb
Logs|Who can read the whole journal?|root and members of adm or systemd-journal
Logs|Count failures per IP|grep 'Failed password' auth.log | grep -o 'from [0-9.]*' | sort | uniq -c | sort -rn
Logs|nginx access log fields|$1 client IP, $7 path, $9 status code (combined log format)
Cron|Crontab fields|minute hour day-of-month month day-of-week command
Cron|"30 2 * * *" means|Every day at 02:30
Cron|"*/15 * * * *" means|Every 15 minutes
Cron|"0 9 * * 1-5" means|09:00 Monday to Friday
Cron|Edit / list / remove your crontab|crontab -e / -l / -r
Cron|Another user's crontab|sudo crontab -l -u USER
Cron|System cron locations|/etc/crontab, /etc/cron.d/*, /etc/cron.{hourly,daily,weekly}
Cron|Extra field in /etc/cron.d files|A user column before the command
Cron|Why cron is used for persistence|It silently restarts the attacker's code (e.g. curl … | bash) after you kill it
Cron|Systemd alternative to cron|Timers – systemctl list-timers
Scripting|Shebang for bash scripts|#!/bin/bash
Scripting|Number of arguments / first argument|$# / $1
Scripting|Exit status of the last command|$?
Scripting|Default value for a variable|\${VAR:-default}
Scripting|Command substitution|VAR=$(command)
Scripting|Test if a file exists|[ -f "$file" ]
Scripting|Numeric comparison in [ ]|-eq -ne -lt -le -gt -ge
Scripting|Print to stderr|echo "message" >&2
Scripting|Read a file line by line|while read line; do …; done < FILE
Scripting|Why quote "$variables"?|Unquoted values with spaces split into several words
Scripting|Check a script's syntax without running it|bash -n script.sh
Firewall|ufw default policy for a server|sudo ufw default deny incoming
Firewall|Allow SSH only from a subnet|sudo ufw allow from 10.20.0.0/24 to any port 22
Firewall|Insert a rule at the top|sudo ufw insert 1 deny from IP
Firewall|Show rules with numbers / delete one|sudo ufw status numbered / sudo ufw delete N
Firewall|Why add the SSH rule before ufw enable?|A default-deny firewall would cut your remote session
Firewall|ufw rule evaluation|First match wins – put specific denies before broad allows
Firewall|What does ufw manage underneath?|iptables / nftables rules
Hardening|What is a CIS Benchmark?|A consensus security configuration baseline for an OS or product
Hardening|Lynis|Open-source auditing tool: sudo lynis audit system gives warnings and a hardening index
Hardening|Find accounts with UID 0|awk -F: '$3 == 0' /etc/passwd
Hardening|Correct /etc/shadow permissions|640 root:shadow (never world-readable)
Hardening|Remove an unneeded service|sudo apt remove PACKAGE (or systemctl disable --now)
Hardening|After hardening always…|Re-test the business service and admin access
Windows Accounts|Where are local accounts stored?|The SAM database of that computer (lusrmgr.msc / Get-LocalUser)
Windows Accounts|Create a local user in PowerShell|New-LocalUser -Name X -Password (Read-Host -AsSecureString)
Windows Accounts|Add a user to a local group (2 ways)|Add-LocalGroupMember -Group Administrators -Member X  |  net localgroup Administrators X /add
Windows Accounts|Group that grants RDP sign-in without admin rights|Remote Desktop Users
Windows Accounts|Set the local minimum password length to 12|net accounts /minpwlen:12
Windows Accounts|Why disable the built-in Administrator?|Well-known name/SID 500, a favourite brute-force target; use named admin accounts (plus LAPS)
Windows Accounts|Turn off "password never expires" for a local user|Set-LocalUser -Name X -PasswordNeverExpires $false
Windows Accounts|Group that lets a user read the Security log without being admin|Event Log Readers
NTFS|Two permission layers on a network share|Share permissions (network only) and NTFS permissions (local + network)
NTFS|Effective access over a share|The MOST restrictive of the share and NTFS permissions
NTFS|Share Change + NTFS Read =|Read
NTFS|Deny vs Allow|Deny wins over Allow at the same level; explicit entries beat inherited ones
NTFS|icacls (OI)(CI) means|Object Inherit + Container Inherit = applies to this folder, subfolders and files
NTFS|icacls /inheritance:r|Removes inherited ACEs (disable inheritance); /inheritance:d converts them to explicit
NTFS|Grant Modify to a group with icacls|icacls C:\\Data /grant "Team:(OI)(CI)(M)"
NTFS|(I) in icacls output|The entry is inherited from a parent folder
NTFS|Best practice for share permissions|Authenticated Users Change/Full at the share; do the real control in NTFS with groups
Windows Networking|Set a static IP in PowerShell|New-NetIPAddress -InterfaceAlias Ethernet0 -IPAddress A -PrefixLength 24 -DefaultGateway G
Windows Networking|Set DNS servers in PowerShell|Set-DnsClientServerAddress -InterfaceAlias Ethernet0 -ServerAddresses 10.0.0.10
Windows Networking|Windows hosts file path|C:\\Windows\\System32\\drivers\\etc\\hosts – overrides DNS
Windows Networking|Clear the DNS client cache|ipconfig /flushdns  (or Clear-DnsClientCache)
Windows Networking|Test a TCP port from PowerShell|Test-NetConnection HOST -Port 443 (TcpTestSucceeded)
Windows Networking|PowerShell equivalent of nslookup|Resolve-DnsName NAME [-Type SRV]
Active Directory|Forest vs domain|Forest = security boundary sharing one schema; domain = an administrative/replication unit inside it (e.g. corp.local)
Active Directory|What is a domain controller?|A server holding a writable copy of AD that authenticates users (Kerberos) and serves LDAP/DNS
Active Directory|Why does a DC need a static IP?|Clients find it through DNS records that point to its address
Active Directory|How do clients locate a DC?|DNS SRV records, e.g. _ldap._tcp.dc._msdcs.corp.local
Active Directory|Install the AD DS role|Install-WindowsFeature AD-Domain-Services -IncludeManagementTools
Active Directory|Create a new forest|Install-ADDSForest -DomainName corp.local -InstallDns -SafeModeAdministratorPassword (…)
Active Directory|What is the DSRM password for?|Directory Services Restore Mode – offline recovery of a DC
Active Directory|Default container for new users|CN=Users,DC=… – a container, not an OU (no GPO links, no delegation)
Active Directory|Container vs OU|OUs can have GPOs linked and permissions delegated; default containers (CN=Users/Computers) cannot
Active Directory|DN of user amira in OU Staff of corp.local|CN=Amira Khan,OU=Staff,DC=corp,DC=local
Active Directory|AGDLP|Accounts → Global groups → Domain Local groups → Permissions
Active Directory|Global group scope|Members from its own domain; usable for permissions anywhere in the forest
Active Directory|Domain Local group scope|Members from anywhere; used for permissions on resources in its own domain
Active Directory|Universal group scope|Members from any domain in the forest; stored in the Global Catalog
Active Directory|Convert a Global group to Domain Local|Go via Universal: Global → Universal → Domain Local
Active Directory|Create an AD user|New-ADUser -Name "First Last" -SamAccountName x -Path "OU=…" -AccountPassword $pw -Enabled $true
Active Directory|Move an object to another OU|Move-ADObject -Identity "CN=…" -TargetPath "OU=…"
Active Directory|Protect an OU from accidental deletion|Default with New-ADOrganizationalUnit; Set-ADOrganizationalUnit -ProtectedFromAccidentalDeletion $true
Active Directory|Delegate password reset to Helpdesk on an OU|dsacls "OU=Users,…" /G "CORP\\Helpdesk:CA;Reset Password;user" (or the Delegation of Control Wizard)
Active Directory|Find accounts not used for 90 days|Search-ADAccount -AccountInactive -TimeSpan 90 -UsersOnly
Active Directory|Find locked-out accounts|Search-ADAccount -LockedOut
Active Directory|Unlock an account|Unlock-ADAccount -Identity x
Active Directory|Reset a user's password as an admin|Set-ADAccountPassword -Identity x -Reset -NewPassword (…)
Active Directory|Show nested members of a group|Get-ADGroupMember "Domain Admins" -Recursive
Domain Join|Most common cause of "domain could not be contacted"|DNS – the client does not use a DC/AD DNS server
Domain Join|Join a PC to a domain into an OU|Add-Computer -DomainName corp.local -Credential CORP\\joinsvc -OUPath "OU=Workstations,…" -Restart
Domain Join|"The account already exists" on join|A stale computer object with the same name – remove/reset it
Domain Join|Check the computer's trust with the domain|Test-ComputerSecureChannel (-Repair to fix)
Domain Join|Event ID for a computer account created|4741
Group Policy|GPO processing order|LSDOU: Local, Site, Domain, OU (parent then child) – last applied wins
Group Policy|What does Enforced do?|The link's settings win over lower links and ignore Block Inheritance
Group Policy|What does Block Inheritance do?|Stops GPOs linked above this OU from applying (except Enforced links)
Group Policy|Link order 1 vs 2 on the same OU|Link order 1 has the highest precedence (applied last)
Group Policy|Default security filtering of a GPO|Authenticated Users (Read + Apply) – includes computer accounts
Group Policy|Computer settings apply to…|Computers located in the OU where the GPO is linked
Group Policy|User settings apply to…|Users located in the OU where the GPO is linked (unless loopback processing)
Group Policy|Where is the domain password policy set?|At the domain level (Default Domain Policy) – Set-ADDefaultDomainPasswordPolicy
Group Policy|Force a policy refresh|gpupdate /force
Group Policy|See applied and filtered GPOs on a client|gpresult /r (or /h report.html)
Group Policy|gpresult reason "Denied (Security)"|Security filtering does not give the computer/user Apply rights
Group Policy|gpresult reason "Disabled Link"|The GPO link is disabled on that container
Group Policy|Show links and inheritance of an OU|Get-GPInheritance -Target "OU=…"
Group Policy|Enable a disabled GPO link|Set-GPLink -Name GPO -Target OU -LinkEnabled Yes
Group Policy|Registry setting to turn off LLMNR|HKLM\\Software\\Policies\\Microsoft\\Windows NT\\DNSClient EnableMulticast = 0
Group Policy|Block USB storage via registry|HKLM\\SYSTEM\\CurrentControlSet\\Services\\USBSTOR Start = 4
Group Policy|Default refresh interval|About 90 minutes (± random 30) for members; 5 minutes for DCs
Windows Firewall|Three firewall profiles|Domain, Private, Public
Windows Firewall|Default inbound / outbound actions|Inbound Block, Outbound Allow
Windows Firewall|Block rule vs Allow rule|A matching Block rule wins
Windows Firewall|Turn all profiles on|Set-NetFirewallProfile -Profile Domain,Private,Public -Enabled True
Windows Firewall|Allow RDP only from an admin subnet|New-NetFirewallRule -DisplayName X -Direction Inbound -Protocol TCP -LocalPort 3389 -RemoteAddress 10.0.99.0/24 -Action Allow
Windows Firewall|Classic CLI to show firewall state|netsh advfirewall show allprofiles
Event IDs|4624|Successful logon
Event IDs|4625|Failed logon
Event IDs|Logon type 2 / 3 / 10|Interactive / Network / RemoteInteractive (RDP)
Event IDs|4672|Special privileges assigned to new logon (admin logon)
Event IDs|4720|User account created
Event IDs|4722 / 4725 / 4726|Account enabled / disabled / deleted
Event IDs|4728 / 4732|Member added to a global / local security group
Event IDs|4740|Account locked out (CallerComputerName = source)
Event IDs|4767|Account unlocked
Event IDs|4771|Kerberos pre-authentication failed (bad password on a DC)
Event IDs|1102|Security audit log cleared – possible anti-forensics
Event IDs|Filter the Security log by ID in PowerShell|Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4625}
Event IDs|Count failures by source IP|… | Group-Object IpAddress | Sort-Object Count -Descending
Authentication|Password spraying pattern|Many accounts, few attempts each, one source – stays under the lockout threshold
Authentication|Brute-force pattern|Many attempts against one account
Authentication|Repeated lockouts from one internal PC|Stale saved credentials (mapped drive, RDP, mobile mail, service, task)
Authentication|After blocking an attacking IP, what must you check?|Successful logons (4624) from that IP – compromised accounts
PowerShell|$_ in a pipeline|The current object
PowerShell|Expand a property inside a string|"$($_.First) $($_.Last)"
PowerShell|Import-Csv produces…|Objects whose property names come from the header row
PowerShell|Filter objects|Where-Object { $_.Enabled -eq $true }
PowerShell|Discover cmdlets and help|Get-Command *ADUser* ; Get-Help New-ADUser -Examples ; Get-Member
PowerShell|Export objects as evidence|… | Export-Csv C:\\IR\\file.csv -NoTypeInformation
PowerShell|Count results|… | Measure-Object
Hardening|Turn Defender real-time protection on|Set-MpPreference -DisableRealtimeMonitoring $false
Hardening|ASR rule 9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2|Block credential stealing from LSASS
Hardening|ASR rule d4f940ab-401b-4efc-aadc-ad5f3c50688a|Block Office applications from creating child processes
Hardening|ASR action values|0 Disabled, 1 Enabled (block), 2 AuditMode
Hardening|Disable SMBv1|Set-SmbServerConfiguration -EnableSMB1Protocol $false
Hardening|Stop WDigest storing clear-text passwords|HKLM\\SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\WDigest UseLogonCredential = 0
Hardening|Why disable Print Spooler on non-print systems?|PrintNightmare (CVE-2021-34527) and related spooler RCE/LPE bugs
Hardening|Disable a service permanently|Stop-Service X ; Set-Service X -StartupType Disabled
Hardening|What is LAPS?|Local Administrator Password Solution – unique, rotated local admin passwords stored in AD/Entra
AD Security|Kerberoasting|Any user requests a service ticket for an account with an SPN and cracks it offline
AD Security|Find Kerberoastable accounts|Get-ADUser -Filter {ServicePrincipalName -like "*"} -Properties ServicePrincipalName
AD Security|Mitigate Kerberoasting|No SPNs on privileged accounts; long random passwords or gMSAs; AES only
AD Security|AS-REP roasting|Abuses accounts with "Do not require Kerberos preauthentication"
AD Security|Fix AS-REP roastable account|Set-ADAccountControl -Identity x -DoesNotRequirePreAuth $false
AD Security|Unconstrained delegation risk|The server caches TGTs of every user who connects – compromise = impersonate them (incl. admins)
AD Security|Remove unconstrained delegation|Set-ADAccountControl -Identity PC$ -TrustedForDelegation $false
AD Security|Why rotate the krbtgt password?|Invalidates forged Golden Tickets – reset twice with replication in between
AD Security|Golden Ticket|A TGT forged with the krbtgt hash – domain-wide persistence
AD Security|Protected Users group|Members get no NTLM, no delegation, no DES/RC4, short TGT lifetime
AD Security|Tools that assess AD weaknesses|PingCastle, Purple Knight, BloodHound (attack paths)
AD Security|Tier model principle|Tier 0 (DCs, AD admins) credentials never used on lower-tier systems
Risk|Asset vs threat vs vulnerability|Asset = something of value; threat = what could cause harm; vulnerability = weakness a threat exploits
Risk|Basic risk formula|Risk = likelihood × impact
Risk|Four risk treatments|Mitigate, transfer, avoid, accept
Risk|Residual risk|Risk remaining after controls – must be formally accepted by an owner
Risk|Inherent risk|Risk before any controls are applied
Risk|What is a risk register?|A list of risks with asset, threat, vulnerability, rating, owner and treatment
Risk|Who accepts a risk?|The business/risk owner, documented with compensating controls and a review date
CIA|Confidentiality|Only authorised people can read the data
CIA|Integrity|Data/systems are not changed without authorisation and changes are detectable
CIA|Availability|Systems and data are accessible when needed
CIA|Defaced web page violates…|Integrity
CIA|DDoS attack primarily violates…|Availability
CIA|Leaked salary file violates…|Confidentiality
CIA|Control that detects integrity violations|Hash baselines / file integrity monitoring (sha256sum -c, AIDE)
Access Control|Least privilege|Accounts get only the rights their job requires, only while needed
Access Control|Separation of duties|No single person can complete a sensitive process alone (e.g. create AND approve payments)
Access Control|RBAC|Permissions are attached to roles; users are assigned roles
Access Control|Need to know|Access to specific information only when required for the task
Access Control|Restrict a sudo rule to one command|user ALL=(root) NOPASSWD: /usr/bin/systemctl restart webapp
Access Control|List what a user may run with sudo|sudo -l -U user
Access Control|Remove a user from a group|sudo gpasswd -d user group
Access Control|setgid bit on a shared directory (2770)|New files inherit the directory's group
Access Control|Find setuid programs|find / -perm -4000 -type f
Access Control|Access review / recertification|Periodic check that every account's rights are still needed
Firewalls|iptables chains in the filter table|INPUT (to the host), FORWARD (routed through), OUTPUT (from the host)
Firewalls|Set a default-deny policy|iptables -P FORWARD DROP
Firewalls|Why an ESTABLISHED,RELATED rule?|So replies to allowed connections are let back in
Firewalls|Stateful return rule|iptables -A FORWARD -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
Firewalls|Rule order|First matching rule wins
Firewalls|Rule shadowing|A broad rule above a specific one prevents the specific rule from ever matching
Firewalls|List rules with counters and numbers|iptables -L -n -v --line-numbers
Firewalls|Insert a rule at position 1|iptables -I FORWARD 1 …
Firewalls|Delete rule number 3|iptables -D FORWARD 3
Firewalls|Log dropped packets|iptables -A FORWARD -j LOG --log-prefix "FW-DROP "
Firewalls|Persist iptables rules (Debian/Ubuntu)|netfilter-persistent save → /etc/iptables/rules.v4
Firewalls|Load a saved ruleset atomically|iptables-restore < rules.v4
Firewalls|Enable routing on Linux|sysctl -w net.ipv4.ip_forward=1
Firewalls|DROP vs REJECT|DROP silently discards; REJECT sends an error back
Firewalls|DMZ|A zone for Internet-facing servers, separated from the internal LAN
Segmentation|Why segment IoT devices?|They are weakly patched and monitored; limit who can reach them and what they can reach
Segmentation|IOS ACL keyword for TCP replies|established
Segmentation|Where to apply a zone ACL|Inbound on the zone's gateway (sub-)interface
Segmentation|Microsegmentation|Fine-grained policy per workload, often host-based
IDS|IDS vs IPS|IDS detects and alerts; IPS sits inline and can block
IDS|True positive|Alert on real malicious activity
IDS|False positive|Alert where no real matching activity occurred (rule misfire)
IDS|Benign true positive|Rule matched real but authorised activity (e.g. scheduled scan)
IDS|False negative|Malicious activity with no alert – the worst case
IDS|Suricata suppression line|suppress gen_id 1, sig_id N, track by_src, ip X
IDS|Why suppress narrowly?|Disabling a rule globally blinds you to real attacks
IDS|Signature vs anomaly detection|Signature = known patterns; anomaly = deviation from a baseline
IDS|Evidence that SQL injection succeeded|HTTP 200 with an unusually large response to the injected request
Remote Access|Jump host / bastion|A single hardened, monitored entry point for administration
Remote Access|SSH through a bastion in one command|ssh -J bastion srv1 (or ProxyJump in ~/.ssh/config)
Remote Access|ZTNA|Per-application access based on identity and device posture, no network-level access
Remote Access|VPN risk|Grants broad network access once connected – needs segmentation behind it
Remote Access|Lock SSH to an admin group|AllowGroups ssh-admins in sshd_config
Remote Access|Allow SSH only from the bastion (ufw)|ufw allow from BASTION_IP to any port 22
Crypto|Symmetric encryption|One shared key encrypts and decrypts (AES) – fast, key-distribution problem
Crypto|Asymmetric encryption|Public key encrypts, private key decrypts (RSA, ECC) – slow, solves key exchange
Crypto|Hybrid encryption|Encrypt data with a random AES session key; encrypt that key with the recipient's public key
Crypto|Digital signature|Hash signed with the sender's PRIVATE key; verified with their PUBLIC key
Crypto|Encrypt a file with OpenSSL|openssl enc -aes-256-cbc -pbkdf2 -salt -in f -out f.enc
Crypto|Why -pbkdf2?|Derives the key from the passphrase with a slow, salted KDF
Crypto|Generate an RSA key|openssl genpkey -algorithm RSA -out key.pem
Crypto|Extract a public key|openssl pkey -in key.pem -pubout -out pub.pem
Crypto|Encrypt to a public key|openssl pkeyutl -encrypt -pubin -inkey pub.pem -in f -out f.enc
Crypto|Random 32 bytes as hex|openssl rand -hex 32
Crypto|Encryption at rest vs in transit|At rest = stored data (disk, files); in transit = network (TLS)
Hashing|Properties of a cryptographic hash|Fixed length, one-way, collision resistant, avalanche effect
Hashing|SHA-256 digest length|256 bits = 64 hex characters
Hashing|Broken hash algorithms|MD5 and SHA-1 (collisions) – not for security decisions
Hashing|Verify files against a manifest|sha256sum -c SHA256SUMS
Hashing|Limitation of sha256sum -c|Only checks listed files – added files need find/compare
Hashing|Hashing vs encryption|Hashing is one-way; encryption is reversible with a key
Hashing|Password storage|Salted, slow hash/KDF (bcrypt, scrypt, Argon2, yescrypt)
Hashing|Trust in a published hash|Only as good as the channel it came from (HTTPS, signed SHA256SUMS)
PKI|What does a client check in a server certificate?|Validity dates, host name vs SAN, chain to a trusted root
PKI|Which field holds host names?|subjectAltName (SAN) – CN alone is ignored by modern clients
PKI|"unable to get local issuer certificate"|Missing intermediate or untrusted root
PKI|What should a server send?|Leaf + intermediate certificates (full chain), not the root
PKI|Inspect a live TLS server|openssl s_client -connect host:443 -servername host
PKI|Show cert dates and SAN|openssl x509 -in c.pem -noout -dates -ext subjectAltName
PKI|Create a CSR with SAN|openssl req -new -key k -subj "/CN=h" -addext "subjectAltName=DNS:h" -out h.csr
PKI|Sign a CSR keeping its SAN|openssl x509 -req … -CA int.crt -CAkey int.key -copy_extensions copy
PKI|Add a root CA to Ubuntu's trust store|Copy .crt to /usr/local/share/ca-certificates/ then update-ca-certificates
PKI|Root vs intermediate CA|Root is the offline trust anchor; intermediates issue end-entity certificates
PKI|Certificate revocation|CRL or OCSP – tells clients a certificate is no longer valid
PKI|Test nginx config|nginx -t, then systemctl reload nginx
PKI|"key values mismatch"|The private key does not belong to the certificate
MFA|Three factor categories|Something you know, have, are
MFA|TOTP algorithm|HMAC-SHA1(shared secret, time/30 s) truncated to 6 digits
MFA|Why TOTP needs synced clocks|Codes are derived from the current 30-second time step
MFA|Phishing-resistant MFA|FIDO2/WebAuthn security keys and passkeys (origin-bound)
MFA|Weak MFA types|SMS (SIM swap), push fatigue, TOTP relayed by phishing proxies
MFA|PAM line for TOTP on SSH|auth required pam_google_authenticator.so
MFA|sshd setting for key + code|AuthenticationMethods publickey,keyboard-interactive
MFA|Compute a TOTP from the CLI|oathtool --totp -b SECRET
Insecure Config|Most urgent insecure configuration|Default credentials – no exploit needed
Insecure Config|Cleartext protocols to remove|Telnet, FTP, HTTP logins, SNMPv1/v2c
Insecure Config|vsftpd setting for anonymous access|anonymous_enable=NO
Insecure Config|Default SNMP communities|public (read) and private (write)
Insecure Config|Correct /etc/shadow permissions|640 root:shadow
Vuln Mgmt|CVSS severity bands|Low 0.1–3.9, Medium 4–6.9, High 7–8.9, Critical 9–10
Vuln Mgmt|CVSS measures…|Technical severity, not risk
Vuln Mgmt|EPSS|Probability of exploitation in the next 30 days
Vuln Mgmt|CISA KEV|Catalog of vulnerabilities known to be exploited in the wild
Vuln Mgmt|Credentialed vs unauthenticated scan|Credentialed reads packages and configs – more accurate, finds local issues
Vuln Mgmt|Why do backports cause false positives?|Distros patch the code but keep the old upstream version string
Vuln Mgmt|Check if Ubuntu fixed a CVE|apt changelog PKG | grep CVE-…
Vuln Mgmt|Upgrade just one package|apt install --only-upgrade PKG
Vuln Mgmt|Vulnerability management cycle|Discover → assess → prioritise → remediate → verify (rescan) → report
Vuln Mgmt|CVE-2021-41773|Apache 2.4.49 path traversal / RCE (KEV)
Vuln Mgmt|CVE-2021-4034|PwnKit – polkit pkexec local privilege escalation (KEV)
Vuln Mgmt|CVE-2024-6387|regreSSHion – OpenSSH signal-handler race condition
Hardening|Disable IP forwarding on a non-router|net.ipv4.ip_forward = 0
Hardening|Strict reverse-path filtering|net.ipv4.conf.all.rp_filter = 1
Hardening|Ignore ICMP redirects|net.ipv4.conf.all.accept_redirects = 0
Hardening|Persist sysctl settings|/etc/sysctl.d/99-hardening.conf + sysctl --system
Hardening|Hardening benchmarks|CIS Benchmarks, DISA STIGs, vendor security baselines
Hardening|Linux audit daemon|auditd
Backups|3-2-1 rule|3 copies, 2 different media, 1 off-site
Backups|3-2-1-1-0|…plus 1 immutable/offline copy and 0 restore errors
Backups|RPO|Recovery point objective – maximum acceptable data loss (time)
Backups|RTO|Recovery time objective – maximum acceptable downtime
Backups|Immutable backup with restic|rest-server --append-only
Backups|restic password best practice|--password-file /root/.restic-pass (mode 600), never in scripts
Backups|Restore after ransomware|Use the last snapshot taken BEFORE the infection
Backups|Restore all paths in place with restic|restic restore ID --target /
Backups|Why test restores?|An untested backup may be incomplete, corrupt or unusable
Backups|Full vs incremental vs differential|Full = everything; incremental = since last backup; differential = since last full
Assessment|What must precede any security test?|Written, signed authorization and an agreed scope (Rules of Engagement)
Assessment|Rules of Engagement (RoE) contents|In/out-of-scope targets, allowed windows, prohibited techniques, contacts, stop conditions
Assessment|Why list out-of-scope systems?|So they are never touched – testing them may be illegal and unsafe
Assessment|Vulnerability assessment vs penetration test|Assessment finds and rates weaknesses; a pentest also exploits them to prove impact
Assessment|Black-box vs white-box vs grey-box|No prior info / full info / partial info given to the tester
Assessment|What is a "get-out-of-jail" letter?|Signed authorization proving the testing is sanctioned
Assessment|Order of an assessment|Scope → discover → enumerate → find → score → report → remediate → validate
Discovery|Host discovery with nmap|nmap -sn 10.0.0.0/24 (ping/ARP sweep, no port scan)
Discovery|Limit a scan to approved targets|nmap -iL scope-approved.txt
Discovery|A live host not on the asset list is…|A rogue/shadow-IT device – itself a finding
Discovery|Why reconcile discovery with documentation?|Find rogue devices and decommissioned/incorrectly scoped hosts
Scanning|nmap port states|open (service answered), closed (RST), filtered (no reply, firewalled)
Scanning|Scan all 65535 TCP ports|nmap -p- host
Scanning|Fast scan (top 100 ports)|nmap -F host
Scanning|Skip host discovery (assume up)|nmap -Pn host
Scanning|Save nmap output three ways|-oN normal, -oG greppable, -oX XML (-oA = all)
Scanning|UDP scan|nmap -sU host (slow; open|filtered when no reply)
Scanning|Be gentle on fragile/OT networks|Avoid -T5 and huge ranges; scan in the agreed window
Enumeration|Probe service versions|nmap -sV host
Enumeration|Run default NSE scripts|nmap -sC host
Enumeration|Aggressive scan (version + scripts + OS)|nmap -A host
Enumeration|Why do versions matter?|They drive CVE matching and reveal legacy/unnecessary exposure
Enumeration|Unnecessary exposure examples|DB/management ports on a user network, telnet, SMBv1, dev servers in prod
Config Review|What does config review find that scanning cannot?|Weak settings inside a service (needs authorized host access)
Config Review|SSH settings to check|PermitRootLogin, PasswordAuthentication, weak ciphers/MACs, MaxAuthTries
Config Review|FTP setting that allows anonymous|anonymous_enable=YES
Config Review|SMB weak settings|guest ok = yes, writable shares, SMBv1 (min protocol)
Vuln Scanning|Validate findings because…|Backports cause false positives; confirm the version and context
Vuln Scanning|Credentialed vs unauthenticated scan|Credentialed reads packages/changelogs and local issues; banner scans miss backports
Vuln Scanning|Confirm a false positive|apt changelog PKG shows the CVE was fixed (backport)
Insecure Auth|Highest-impact, lowest-effort finding|Default credentials (no exploit needed)
Insecure Auth|Cleartext auth protocols|telnet (23), FTP (21), HTTP logins
Insecure Auth|Test a default-credential login (authorized)|curl -i -d 'username=admin&password=admin' http://host/login
Insecure Auth|Fix for default app credentials|Change the password and enable MFA
Web Vulns|OWASP A03 Injection|Untrusted input reaches an interpreter (SQL, OS, LDAP)
Web Vulns|SQL injection with UNION|?id=0 UNION SELECT username,password FROM users
Web Vulns|Reflected XSS|Input echoed into the page without escaping (/search?q=<script>)
Web Vulns|Stored vs reflected XSS|Stored is saved and served to others; reflected comes back in the response
Web Vulns|OWASP A05 Security misconfiguration|Debug mode, directory listing, verbose banners, missing headers
Web Vulns|URL-encode a space in curl|%20
Web Vulns|Save a response as evidence|curl URL -o evidence.txt
Access Control|OWASP A01 Broken access control|App authenticates but fails to authorize a specific object/function
Access Control|IDOR|Insecure Direct Object Reference – change an id to reach others' data
Access Control|Privilege escalation via cookie|App trusts a client-set role/identity value
Access Control|Fix for IDOR|Enforce object ownership checks server-side
Access Control|Fix for role escalation|Derive the role from the server-side session, never a client cookie
Access Control|Reuse a login session in curl|curl -c jar to save cookies, -b jar to send them
App Config|Check response headers|curl -I (CSP, X-Frame-Options, X-Content-Type-Options, HSTS)
App Config|Danger of debug mode in production|Stack traces and secrets leaked in error pages
App Config|Cookie flags that matter|HttpOnly (no JS access), Secure (HTTPS only), SameSite
App Config|Directory listing risk|Exposes backup files and source for download
Password Policy|NIST 800-63B guidance|Length 8+, screen breached passwords, no forced rotation, no rigid complexity
Password Policy|Rule that contradicts NIST|Forced periodic password rotation without cause
Password Policy|Best single addition|Screen new passwords against a breached-password list
Password Policy|Privileged accounts need…|MFA, regardless of password policy
CVSS|CVSS v3.1 base metrics|AV, AC, PR, UI, S, C, I, A
CVSS|Attack Vector values|N network, A adjacent, L local, P physical
CVSS|Severity bands|0.1–3.9 Low, 4–6.9 Medium, 7–8.9 High, 9–10 Critical
CVSS|Unauthenticated network RCE score|CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H = 9.8
CVSS|Scope changed (S:C)|The vulnerability affects resources beyond its security scope
CVSS|CVSS measures…|Technical severity, not environmental risk – adjust for exposure
Remediation|Good remediation advice is…|Specific and actionable (package/version, directive/value, control)
Remediation|Compensating control|A temporary control when the fix cannot be applied immediately
Remediation|Prioritise remediation by…|Severity and exposure (and exploitation evidence)
Validation|Validation (retest) confirms…|The fix worked and introduced no regression
Validation|When is a finding "closed"?|Only when a retest provides evidence the fix works
Validation|Retest method|Re-run the exact original test (re-scan, re-inject)
Reporting|Report sections|Executive summary, scope, methodology, findings, remediation, appendices
Reporting|Executive summary audience|Non-technical leadership (business risk, no jargon)
Reporting|Each finding must include|Severity, affected asset, evidence, impact, specific remediation
Reporting|Order findings by…|Severity (Critical first)
Reporting|Every finding must be backed by…|Evidence captured during testing
ICS Components|PLC|Programmable logic controller – runs control logic each scan cycle: read inputs, execute, write outputs
ICS Components|RTU|Remote terminal unit – controller built for remote sites and telemetry, often polled over WAN by SCADA
ICS Components|IED|Intelligent electronic device – protection relay, meter or other smart field device (common in substations)
ICS Components|HMI|Human-machine interface – operator screen that displays process values and sends commands/setpoints
ICS Components|Historian|Time-series database that continuously collects process data for trends, reports and investigations
ICS Components|EWS|Engineering workstation – programs and configures PLCs; the highest-value target on an OT network
ICS Components|Most dangerous asset if compromised|The engineering workstation, because it can reprogram controllers
ICS Components|SIS|Safety instrumented system – independent logic that drives the process to a safe state (e.g. high-high level trip)
ICS Components|Why is the SIS separate from the BPCS?|So a failure or compromise of normal control cannot defeat the safety function
ICS Components|BPCS|Basic process control system – the normal control layer (PLCs/DCS) as opposed to the SIS
ICS Components|PLC scan cycle|Read inputs → execute logic → update outputs → housekeeping, repeated every few ms
ICS Components|Field devices|Sensors (transmitters, switches) and actuators (valves, pumps, motors) – Purdue Level 0
ICS Components|Identify components safely|Documentation and configs first, then a single light read-only query (e.g. Modbus FC 17)
Modbus|Modbus/TCP port|TCP 502
Modbus|Modbus authentication|None – anyone who can reach TCP 502 can read and write
Modbus|Coils|Read/write single bits (FC 1 read, FC 5/15 write) – e.g. pump run command
Modbus|Discrete inputs|Read-only bits (FC 2) – e.g. limit switch state
Modbus|Input registers|Read-only 16-bit values (FC 4) – e.g. measured level
Modbus|Holding registers|Read/write 16-bit values (FC 3 read, FC 6/16 write) – setpoints
Modbus|Where do setpoints live?|Holding registers
Modbus|FC 1|Read Coils
Modbus|FC 2|Read Discrete Inputs
Modbus|FC 3|Read Holding Registers
Modbus|FC 4|Read Input Registers
Modbus|FC 5|Write Single Coil
Modbus|FC 6|Write Single Register
Modbus|FC 15|Write Multiple Coils
Modbus|FC 16|Write Multiple Registers
Modbus|FC 8|Diagnostics – can restart communications; treat as dangerous
Modbus|FC 17|Report Server ID
Modbus|FC 43 (MEI 14)|Read Device Identification – vendor, product code, firmware revision
Modbus|FC 90|Schneider Unity programming (vendor-specific) – start/stop/download logic
Modbus|Write function codes|5, 6, 15, 16
Modbus|Read function codes|1, 2, 3, 4
Modbus|Unit ID|Identifies the target device behind a gateway (slave address)
Modbus|Transaction ID|Matches a Modbus/TCP response to its request
Modbus|Exception code 2|Illegal data address
Modbus|Exception code 1|Illegal function
Modbus|Modbus master/slave (client/server)|HMI/historian are clients (masters); the PLC is the server (slave)
Modbus|mbpoll read input register 1|mbpoll -m tcp -a 1 -t 3 -r 1 -1 HOST
Modbus|mbpoll -t 4|Holding registers (-t 0 coils, -t 1 discrete, -t 3 input)
Modbus|How does mbpoll write?|Values after the host, e.g. mbpoll -t 4 -r 1 HOST 750 – never on a live process without approval
Polling|What is polling?|The client sends a request every N ms and the PLC answers
Polling|HMI symptom when PLC replies stop|Tags go stale / BAD quality (COMM FAIL)
Polling|Why aggressive scans are dangerous in OT|Fragile PLCs/network modules can crash or lose determinism
Polling|Polling period from a capture|Time between successive requests from the same client
Polling|Verify an industrial network|Application-level: HMI tag quality GOOD, historian collecting – not only ping
SCADA|SCADA|Supervisory control and data acquisition – supervises geographically distributed assets
SCADA|DCS|Distributed control system – integrated control of a single plant
SCADA|SCADA vs DCS|SCADA = wide area, polling remote RTUs; DCS = one site, continuous process control
SCADA|SCADA data flow|Field devices → RTU/PLC → WAN → master/HMI → historian → business
SCADA|Integrity poll|DNP3 class 0 poll – the master requests all current values
SCADA|Critical SCADA assets|The master, the communication path (router/WAN) and the RTUs
SCADA|Front-end processor (FEP)|SCADA component that handles communications with RTUs
DNP3|DNP3 port|TCP/UDP 20000
DNP3|DNP3 is used mainly in…|Electric and water utilities (master ↔ outstation)
DNP3|Outstation|The DNP3 field side (RTU/IED) that answers the master
DNP3|Unsolicited responses|Outstation reports changes without being polled
DNP3|DNP3 Secure Authentication v5|HMAC challenge/response on critical requests – authentication, not encryption
DNP3|Standard defining DNP3 SAv5|IEEE 1815-2012
DNP3|Add confidentiality to DNP3|DNP3 over TLS (IEC 62351)
DNP3|Restrict DNP3 masters|Configure the outstation to accept only known master addresses
OPC UA|OPC UA port|TCP 4840
OPC UA|OPC UA security modes|None, Sign, SignAndEncrypt
OPC UA|Mode with confidentiality|SignAndEncrypt
OPC UA|Deprecated OPC UA policies|Basic128Rsa15 and Basic256 (SHA-1)
OPC UA|Current OPC UA policies|Basic256Sha256, Aes128_Sha256_RsaOaep, Aes256_Sha256_RsaPss
OPC UA|OPC UA user tokens|Anonymous, UserName, X509Certificate – disable Anonymous
OPC UA|Application certificate trust|Trust only listed client certificates – never "trust all"
OPC UA|GetEndpoints|Client call that lists a server's endpoints, modes, policies and user tokens
OPC UA|OPC UA vs Modbus|OPC UA has built-in security and a rich information model; Modbus has neither
Other protocols|S7comm port|TCP 102 (Siemens)
Other protocols|EtherNet/IP port|TCP 44818 (CIP explicit), UDP 2222 (implicit I/O)
Other protocols|BACnet port|UDP 47808 (building automation)
Other protocols|IEC 61850|Substation automation standard (MMS, GOOSE)
Other protocols|IEC 60870-5-104|Telecontrol protocol over TCP 2404 (European utilities)
Purdue|Purdue Level 0|Physical process – sensors, actuators
Purdue|Purdue Level 1|Basic control – PLCs, RTUs, SIS
Purdue|Purdue Level 2|Supervisory control – HMIs, local SCADA
Purdue|Purdue Level 3|Site operations – historian, EWS, OT AD/AV/patch
Purdue|Purdue Level 3.5|Industrial DMZ between IT and OT
Purdue|Purdue Level 4|Business logistics – ERP, e-mail
Purdue|Purdue Level 5|Enterprise / internet / cloud
Purdue|Purdue level of a SIS logic solver|Level 1 (it is a controller)
Purdue|Purdue level of a historian replica|Level 3.5 (IDMZ)
Purdue|Place assets in Purdue by…|Function, not physical location
IEC 62443|Zone|Group of assets with the same security requirements
IEC 62443|Conduit|Controlled communication path between zones
IEC 62443|Security Level (SL)|Target protection level of a zone, SL 1 (casual) to SL 4 (state-level)
IEC 62443|IEC 62443 scope|Security for industrial automation and control systems (asset owners, integrators, vendors)
IEC 62443|NIST guide for OT security|NIST SP 800-82
Segmentation|IT/OT firewall default|Deny in both directions; allow only documented flows
Segmentation|Industrial protocols from IT to OT|Never – block Modbus, DNP3, S7, EtherNet/IP from IT
Segmentation|OT → IT connections|Should not be initiated from OT
Segmentation|Validate segmentation safely|One gentle read-only check per blocked path; no aggressive scans of PLC subnets
Segmentation|Return traffic rule|-A FORWARD -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
Segmentation|Persist iptables rules|netfilter-persistent save (/etc/iptables/rules.v4)
IDMZ|Core IDMZ rule|No traffic passes directly between IT and OT – it terminates in the IDMZ
IDMZ|Historian in the IDMZ|A replica; the OT historian pushes to it and IT users read it
IDMZ|Remote access to OT|Through a hardened jump host in the IDMZ, with MFA, to named OT services only
IDMZ|Patches into OT|Staged on a server in the IDMZ and pulled from OT
IDMZ|Three-legged firewall|One firewall with IT, IDMZ and OT interfaces
IDMZ|Dual-firewall IDMZ|Two firewalls (ideally different vendors) on either side of the IDMZ
IDMZ|Who initiates replication?|The OT historian (OT → IDMZ), never IT → OT
ICS Firewall|Why "allow TCP 502" is not enough|It cannot distinguish reads from writes or programming commands
ICS Firewall|Industrial DPI firewall|Inspects the protocol and filters by function code, unit ID, register range
ICS Firewall|Historian Modbus rights|Read only (FC 3, 4)
ICS Firewall|HMI Modbus rights (typical)|Reads plus single writes (FC 1–6)
ICS Firewall|EWS Modbus rights|Full access – but only from the EWS
ICS Firewall|icsfw rule syntax|allow|deny SRC DST UNIT FUNCS – first match wins, implicit deny
ICS Firewall|Activate icsfw|sudo icsfw reload ; check with icsfw status
ICS Firewall|Dry-run an icsfw decision|icsfw test SRC DST FC
ICS Firewall|Where are icsfw denies logged?|Kernel log – journalctl -k | grep icsfw
ICS Firewall|Data diode|Hardware one-way link – data can leave OT but nothing can enter
Traffic Analysis|tshark: all Modbus writes|-Y 'modbus.func_code in {5 6 15 16}'
Traffic Analysis|tshark: requests only|-Y '!modbus.request_frame' (responses carry request_frame)
Traffic Analysis|tshark: who talks to whom|tshark -r FILE -q -z conv,ip
Traffic Analysis|tshark: extract fields|-T fields -e frame.time_relative -e ip.src -e modbus.func_code
Traffic Analysis|Value written by FC 6|modbus.regval_uint16
Traffic Analysis|Register address field|modbus.reference_num
Traffic Analysis|capinfos|Summarises a capture: packets, duration, protocols
Traffic Analysis|Unusual Modbus activity|New talkers, writes outside operator activity, out-of-range values, FC 8/43/90 from non-engineering hosts
Traffic Analysis|FC 43 before a write suggests…|Reconnaissance – the attacker identified the device first
Traffic Analysis|SPAN port|Switch port that mirrors traffic to a sensor
Traffic Analysis|Network TAP|Hardware device that copies traffic passively, no switch config needed
Asset Inventory|Minimum inventory fields|IP, vendor, model, firmware, role, location, criticality
Asset Inventory|Passive discovery|Listen on SPAN/TAP; no packets sent to the plant
Asset Inventory|Why passive in OT?|It adds no traffic that could disturb fragile devices
Asset Inventory|Identify HMI vs historian from traffic|HMI polls fast (≈1 s); historian polls slowly (5–10 s) for trends
Asset Inventory|Source of firmware versions passively|Modbus FC 43 identification responses seen on the wire
Asset Inventory|Why record firmware?|To match devices against vendor advisories (ICS-CERT/CISA)
Asset Inventory|CISA ICS advisories|Published vulnerability advisories for industrial products (ICSA-…)
Asset Inventory|Active query rule in OT|Sparingly, coordinated with operations, never broad scans
OT Principles|OT security priority order|Safety, then availability/integrity, then confidentiality
OT Principles|Management of change (MOC)|Formal review and approval before any OT change
OT Principles|Why OT patches lag|Vendor certification, uptime requirements, maintenance windows
OT Principles|Compensating control|Alternative control (segmentation, monitoring) when you cannot patch
OT Principles|Stuxnet target|Siemens S7-315/417 PLCs controlling uranium centrifuges (2010)
OT Principles|TRITON/TRISIS target|Schneider Triconex safety instrumented systems (2017)
OT Principles|Industroyer/CrashOverride|Malware that spoke IEC 104/61850 to cut power in Ukraine (2016)
OT Principles|Ukraine 2015 grid attack technique|Remote access to SCADA HMIs to open breakers, plus wiping and serial firmware attacks
OT Principles|Never "test" in production by…|Writing values, rebooting devices or scanning aggressively
SIEM|What a SIEM does|Collects logs into indexes, normalises fields, correlates with rules, raises alerts, supports search and reporting
SIEM|Index|A named store of events from one kind of source (fw, proxy, wineventlog…)
SIEM|Field normalisation|Mapping vendor-specific names to common fields (src, dest, user, action) so one query works across sources
SIEM|Alert triage order|By severity, then age; take ownership before investigating
SIEM|Alert dispositions|True positive, false positive, benign (true but expected)
SIEM|Benign vs false positive|Benign: the rule fired correctly on authorised activity; false positive: the rule fired on something it should not match
SIEM|Pivoting|Using a field from one event (host, user, IP) to search other data sources
SIEM|Why save searches?|Repeatable investigations, reports and future detections
SIEM|First thing to set in a search|The time range
SIEM|stats count by src|Counts events per source value
SIEM|dc(field)|Distinct count – e.g. dc(dest_port) for port scans, dc(user) for spraying
SIEM|sum(bytes_out) by src|Total outbound volume per host – exfiltration sizing
SIEM|sort -count|Sort descending by count
SIEM|top limit=5 field|Most common values with counts and percent
SIEM|rare field|Least common values – useful for hunting outliers
SIEM|where vs search filter|where filters after aggregation (e.g. where count>5)
SIEM|eval qlen=len(query)|Computes query length – DNS tunnelling detection
SIEM|delta _time as gap|Time between consecutive events – beacon interval
SIEM|earliest=-24h|Relative time window (last 24 hours)
SIEM|field IN (a,b,c)|Matches any of several values
SIEM|NOT field=value|Excludes matching events
SIEM|Wildcard search|action=*powershell* matches substrings
SIEM|Alert fatigue|Too many low-value alerts → missed real ones; fix by tuning
SIEM|Tuning a noisy rule|Add precise exclusions (known-good hosts/accounts), thresholds or context – never disable blindly
SIEM|SOAR|Security orchestration, automation and response – playbooks that automate enrichment and response
SIEM|UEBA|User and entity behaviour analytics – baselines users/hosts and flags deviations
Firewall Logs|Vertical port scan|One source, many ports on one target
Firewall Logs|Horizontal sweep|One source, one port, many targets
Firewall Logs|More important than denied scans|Allowed connections to unusual destinations or ports
Firewall Logs|Suspicious outbound ports|4444, 1337, 6667, 8443 to rare IPs, or any non-web port to new destinations
Firewall Logs|Find unusual allowed traffic|action=allow NOT dest_port IN (80,443,53,123) | stats count by src dest dest_port
Windows Auth|4624|Successful logon
Windows Auth|4625|Failed logon
Windows Auth|4634 / 4647|Logoff / user-initiated logoff
Windows Auth|4648|Logon with explicit credentials (runas, lateral movement)
Windows Auth|4672|Special privileges assigned to new logon (admin)
Windows Auth|4720|User account created
Windows Auth|4722|User account enabled
Windows Auth|4724|Password reset attempt
Windows Auth|4728|Member added to a security-enabled global group
Windows Auth|4732|Member added to a security-enabled local group
Windows Auth|4740|User account locked out
Windows Auth|4768|Kerberos TGT requested
Windows Auth|4769|Kerberos service ticket requested (Kerberoasting shows RC4 0x17 tickets)
Windows Auth|4771|Kerberos pre-authentication failed
Windows Auth|4698|Scheduled task created
Windows Auth|7045|Service installed (System log)
Windows Auth|1102|Security audit log cleared
Windows Auth|Logon type 2|Interactive (keyboard)
Windows Auth|Logon type 3|Network (SMB, mapped drive)
Windows Auth|Logon type 4|Batch (scheduled task)
Windows Auth|Logon type 5|Service
Windows Auth|Logon type 7|Unlock
Windows Auth|Logon type 10|RemoteInteractive (RDP)
Windows Auth|Logon type 11|Cached interactive
Windows Auth|0xC000006A|Bad password for an existing account
Windows Auth|0xC0000064|User name does not exist
Windows Auth|0xC0000234|Account locked out
Windows Auth|0xC0000072|Account disabled
Windows Auth|Password spraying pattern|One source, many accounts, few attempts each
Windows Auth|Brute force pattern|Many attempts against one account
Windows Auth|After detecting spraying, check…|Any 4624 success from the same source
Windows Auth|Stale service credential pattern|One account, one host, regular interval, same failure code after a password change
Linux Auth|Linux auth log locations|/var/log/auth.log (Debian/Ubuntu), /var/log/secure (RHEL)
Linux Auth|SSH failure line|Failed password for [invalid user] NAME from IP port N ssh2
Linux Auth|SSH success line|Accepted password|publickey for NAME from IP
Linux Auth|Failures per source|grep 'Failed password' auth.log | awk '{print $(NF-3)}' | sort | uniq -c | sort -rn
Linux Auth|Brute force + Accepted from same IP means…|The account is compromised
Linux Auth|Lock a Linux account|usermod -L USER (or passwd -l)
Linux Auth|Block one source on a host|iptables -I INPUT -s IP -j DROP
Linux Auth|Where attacker sudo activity appears|sudo: lines in auth.log with COMMAND=
Identity|Impossible travel|Two sign-ins whose distance/time implies impossible speed
Identity|Benign impossible-travel causes|Corporate VPN egress, cloud proxies, mobile carriers
Identity|MFA fatigue|Repeated push prompts until the user approves (push bombing)
Identity|MFA fatigue indicator|Several mfa=denied then mfa=approved from an unusual IP
Identity|MFA fatigue mitigation|Number matching, rate limits, phishing-resistant MFA (FIDO2)
Identity|Rogue account response|Disable the new account, reset the creator's credentials, review both accounts' activity
Identity|Revoke sessions after credential theft|Password reset alone may not kill existing tokens – revoke sessions/refresh tokens
Phishing|Phishing indicators|Look-alike domain, urgency, credential/payment request, link text ≠ real target, unexpected attachment
Phishing|Safe analysis|Read the raw .eml as text; never click; hash attachments; use sandboxes
Phishing|Scope a phishing campaign|Mail gateway logs: same sender/subject/message-id → all recipients
Phishing|Who clicked?|Proxy logs to the phishing domain (GET = visited, POST = submitted)
Phishing|Response for credential submitters|Reset passwords and revoke sessions
Phishing|Defang|evil.test → evil[.]test, https → hxxps – prevents accidental clicks
Phishing|Risky attachment types|.html, .iso, .img, .zip with scripts, macro .docm/.xlsm, .lnk, .one
Phishing|Purge|Remove the message from all mailboxes after scoping
Email Headers|Read Received headers…|Bottom-up – the lowest is closest to the origin
Email Headers|SPF|Checks the sending IP is authorised for the envelope sender (Return-Path) domain
Email Headers|DKIM|Cryptographic signature from the signing domain (d=)
Email Headers|DMARC|SPF or DKIM must pass AND align with the visible From domain; policy none/quarantine/reject
Email Headers|SPF softfail|~all – sender not authorised but domain asks receivers not to reject outright
Email Headers|Reply-To on another domain|Classic BEC sign – replies go to the attacker
Email Headers|BEC|Business email compromise – impersonating executives/vendors to redirect payments
Email Headers|Return-Path|Envelope sender used for SPF and bounces
IOC|IOC|Indicator of compromise – observable artefact (IP, domain, URL, hash, file name, registry key)
IOC|IOA|Indicator of attack – behaviour in progress (e.g. Office spawning PowerShell)
IOC|Pyramid of pain (bottom → top)|Hash, IP, domain, network/host artefacts, tools, TTPs
IOC|Easiest IOC for attackers to change|File hash
IOC|Hardest for attackers to change|TTPs (behaviour)
IOC|Refang|Turn [.] back into . and hxxp into http before searching
IOC|Sweep|Search all data sources and fields for a set of IOCs
IOC|STIX / TAXII|Threat intel format / transport protocol
IOC|TLP:AMBER|Share only within your organisation (and clients) on a need-to-know basis
IOC|Unknown in a TI feed means…|Unknown – not the same as benign
EDR|Process tree|Parent/child chain of processes – judge alerts by the whole chain
EDR|Office spawning cmd/PowerShell|Strong indicator of malicious macro execution
EDR|powershell -enc|Base64-encoded command – common obfuscation
EDR|LOLBins|Signed Windows binaries abused by attackers: rundll32, regsvr32, mshta, certutil, bitsadmin
EDR|Host isolation|Network containment keeping only the EDR channel – preserves forensic state
EDR|Isolate vs power off|Isolation keeps memory evidence; powering off destroys it
EDR|Kill vs quarantine|Kill stops a process; quarantine removes/locks the file
EDR|Benign PowerShell example|SCCM/ccmexec running a signed inventory script from C:\\Windows\\CCM
Network|Beaconing indicators|Regular interval, constant small size, one host → rare domain, often off-hours
Network|Jitter|Random variation added to beacon sleep to evade detection
Network|Measure beacon interval|sort _time | delta _time as gap | stats avg(gap)
Network|Odd user agent|Obsolete or hard-coded strings (MSIE 7) suggest malware
Network|Block C2|Egress firewall/proxy/DNS sinkhole on the destination
Exfiltration|DNS tunnelling indicators|Long high-entropy subdomains, many unique names of one parent domain, TXT/NULL queries, high volume from one host
Exfiltration|Volume-based exfil detection|sum(bytes_out) by src dest – unusual destinations, off-hours
Exfiltration|Exfil scoping questions|Who, what data, how much, where to, when
Exfiltration|Staging before exfil|Archives (.zip/.7z/.tgz) created in temp folders
Exfiltration|1 MB in this lab|1,000,000 bytes
Hunting|Threat hunting|Proactive search for undetected threats starting from a hypothesis
Hunting|Good hypothesis|Specific and testable – e.g. persistence via scheduled tasks running scripts from user-writable paths
Hunting|Hunt steps|Hypothesis → data → query → findings → detection
Hunting|Baseline first|Know normal (vendor updaters) to spot outliers
Hunting|Hunt outcome with no findings|Still documented – it narrows the search and may reveal visibility gaps
Timeline|Normalise timestamps to…|UTC
Timeline|-0800 to UTC|Add 8 hours
Timeline|+0100 to UTC|Subtract 1 hour
Timeline|+05:30 to UTC|Subtract 5 h 30 min
Timeline|Syslog timestamp problem|No year and no zone – take them from the host
Timeline|Epoch conversion|date -u -d @SECONDS
Timeline|Initial access|The earliest malicious event in the timeline
Timeline|Clock skew|Sources whose clocks differ – correct with NTP evidence
ATT&CK|Tactic vs technique|Tactic = the goal (why); technique = the method (how)
ATT&CK|T1566.001|Spearphishing Attachment
ATT&CK|T1566.002|Spearphishing Link
ATT&CK|T1059.001|PowerShell
ATT&CK|T1053.005|Scheduled Task
ATT&CK|T1078|Valid Accounts
ATT&CK|T1110.003|Password Spraying
ATT&CK|T1003.001|LSASS Memory dumping
ATT&CK|T1021.001|Remote Desktop Protocol
ATT&CK|T1021.002|SMB/Windows Admin Shares
ATT&CK|T1046|Network Service Discovery
ATT&CK|T1071.001|C2 over web protocols
ATT&CK|T1071.004|C2 over DNS
ATT&CK|T1567.002|Exfiltration to Cloud Storage
ATT&CK|T1041|Exfiltration over C2 channel
ATT&CK|T1562.001|Disable or modify security tools
ATT&CK|T1070.001|Clear Windows event logs
ATT&CK|T1486|Data encrypted for impact (ransomware)
ATT&CK|T1218.011|Rundll32 proxy execution
ATT&CK|T1136.002|Create domain account
ATT&CK|Detection gap|A technique observed in an incident that no alert caught
ATT&CK|ATT&CK Navigator|Tool to colour techniques by coverage/observation – shows gaps
ATT&CK|The 14 Enterprise tactics start with…|Reconnaissance, Resource Development, Initial Access, Execution, Persistence, Privilege Escalation, Defense Evasion…
Incident Response|NIST SP 800-61 phases|Preparation; Detection & Analysis; Containment, Eradication & Recovery; Post-Incident Activity
Incident Response|Short-term containment|Isolate hosts, block infrastructure, disable accounts
Incident Response|Contain without breaking business|Do not isolate uncompromised critical servers; verify business paths
Incident Response|Verify containment|Attacker paths fail AND business paths still work
Incident Response|Eradication|Remove malware, persistence and attacker access; patch the entry point
Incident Response|Recovery|Restore systems and monitor for re-infection
Incident Response|Lessons learned|Post-incident review that improves controls and detections
Incident Response|Chain of custody|Documented handling of evidence so it remains trustworthy
Incident Response|Order of volatility|Collect most volatile first: memory, network state, processes, disk, logs, backups
Incident Response|Escalate when…|A true positive affects confidentiality/integrity/availability beyond a single benign explanation
Reporting|Executive summary|Plain language: what happened, impact, containment status, decisions needed
Reporting|Technical report sections|Timeline, impact/scope, root cause, indicators, actions taken, recommendations
Reporting|Good recommendation|Specific, prioritised, owned, addresses the root cause
Reporting|Facts vs assumptions|Mark assumptions explicitly; every claim traces to evidence
Reporting|Share IOCs in reports…|Defanged
OT Anomaly Detection|Why does allowlist (baseline) detection work well in OT?|OT traffic is deterministic: the same masters poll the same controllers with the same function codes on fixed periods, so deviations stand out
OT Anomaly Detection|Allowlisting vs signature detection|Allowlisting alerts on anything not seen in normal operation (catches unknown attacks); signatures only catch known patterns
OT Anomaly Detection|What to baseline on a control network|Talkers (who talks to which controller), function codes per pair, polling periods, value ranges and when engineering work normally happens
OT Anomaly Detection|New talker|A host never seen before communicating with a controller – the highest-value OT detection
OT Anomaly Detection|Unusual function code|A known host using a function code it never used in the baseline (e.g. a historian that writes, FC 8 diagnostics, FC 90 programming)
OT Anomaly Detection|Historian sends FC 6 to a PLC – why suspicious?|A historian only collects data (reads FC 3/4); any write from it is outside its role
OT Anomaly Detection|Where does a passive OT sensor get its traffic?|From a SPAN (mirror) port or a network TAP – it never sends packets itself
OT Anomaly Detection|SPAN vs TAP|SPAN = switch mirror port (free, may drop under load); TAP = hardware splitter (sees everything, no switch dependency)
OT Anomaly Detection|Baseline tuple extraction with tshark|tshark -r base.pcap -Y 'modbus && !modbus.request_frame' -T fields -e ip.src -e ip.dst -e modbus.func_code | sort -u
OT Anomaly Detection|Why filter !modbus.request_frame?|Responses carry modbus.request_frame; excluding them keeps only the requests (who asked for what)
OT Anomaly Detection|Lines in today.txt that are not in allowlist.csv|grep -vxFf allowlist.csv today.txt
OT Anomaly Detection|grep -vxFf flags|-v invert, -x whole-line match, -F fixed strings, -f read patterns from a file
OT Anomaly Detection|First step when an OT IDS deviation fires|Correlate with change management – is there an approved change (source, target, function, time window)?
OT Anomaly Detection|Deviation with a matching approved change|Expected activity – close as benign and note the change number
OT Anomaly Detection|Same deviation without a change record|Treat as an incident – escalate
OT Anomaly Detection|SIEM search for sources not in the inventory|index=ot NOT src IN (known IPs…)
OT Anomaly Detection|Why keep the asset inventory current for detection?|New-talker detection is only as good as the list of known assets
OT Anomaly Detection|Typical first attacker steps on Modbus|FC 43/17 identification and FC 1–4 reads (reconnaissance) before any write
OT Anomaly Detection|Process-level anomaly|A value outside its normal or safe range (e.g. a setpoint above the engineering limit) even when the network looks normal
OT Anomaly Detection|Learning-mode caveat|A baseline learned while an attacker is already present treats the attacker as normal – review it before trusting it
OT Anomaly Detection|Why must monitoring be passive?|Active probing adds traffic that can disturb fragile controllers and changes the evidence
OT Incident Response|First priority in an OT incident|Safety of people and the plant – confirm with operations that the process is in a safe state
OT Incident Response|Priority order in OT vs IT|OT: safety → availability/operations → integrity → confidentiality; IT usually starts with confidentiality
OT Incident Response|Who restores a process value after tampering?|Operators, through the HMI and the site procedure – never the analyst from a workstation
OT Incident Response|Why not write the PLC from your laptop to fix it?|Unapproved writes are themselves a process risk and bypass operator awareness, logging and procedures
OT Incident Response|Volatile OT evidence|Sensor ring buffers, PLC diagnostic buffers, HMI alarm logs, switch MAC tables – collect early
OT Incident Response|Save a capture ring buffer|sudo tshark -i eth0 -w ~/evidence/ring.pcap ; then sha256sum it
OT Incident Response|Why hash collected evidence?|Proves integrity (chain of custody) – any later change alters the SHA-256
OT Incident Response|Correlating IT and OT evidence|Pivot on source IP, host, account and time across email, EDR, firewall, auth and OT indexes
OT Incident Response|Typical IT-to-OT intrusion path|Phishing → IT workstation → credential theft → path through the IT/OT boundary → engineering workstation → controller
OT Incident Response|Contain the IT side|Isolate the compromised endpoint (EDR) and disable the abused accounts
OT Incident Response|Close the path into OT|Remove the firewall rule/remote-access path the attacker used and save the change persistently
OT Incident Response|What must containment never cut?|The HMI ↔ PLC control loop (operator view and control) and safety systems
OT Incident Response|Why is "pull the plug" dangerous in OT?|Loss of view/control can create an unsafe process state and an outage worse than the attack
OT Incident Response|Engineering workstation (EWS) in an incident|Prime target – it can program controllers; isolate or lock its abused accounts, preserve its logs and shell history
OT Incident Response|Temporary vendor firewall rule|Classic root cause – temporary access that never expires; review and time-box every exception
OT Incident Response|Shell history as OT evidence|~/.bash_history on an EWS can show the exact mbpoll/programming commands an intruder ran
OT Incident Response|PLC diagnostic buffer|The controller's own log of recent requests (source, function code) – read it before it is overwritten
OT Incident Response|Write-time correlation|Match the PLC write (OT index/capture) to the login on the EWS and the firewall allow in IT to build the chain
OT Incident Response|After containment in OT|Verify: attacker paths fail, HMI/historian/business paths still work, process values are approved
OT IR Planning|Who owns process-affecting decisions in an OT IRP?|Operations (plant/operations manager) – security advises, operations approves
OT IR Planning|Core roles in an OT incident response plan|Incident lead, operations manager, control/automation engineer, safety, IT, management/legal, vendors
OT IR Planning|Out-of-band communication|Phone/radio/separate channel – assume e-mail and chat may be compromised
OT IR Planning|Island mode|Pre-approved isolation that cuts the OT network from IT/IDMZ so the plant keeps running on its own
OT IR Planning|Why pre-test isolation scripts?|An untested isolation step can cut the control loop or fail when needed – exercise it on a copy first
OT IR Planning|Reconnect after island mode|Only after eradication and operations approval – restore the saved production ruleset (iptables-restore rules.v4)
OT IR Planning|Golden image|A verified known-good copy of controller logic/configuration, stored offline with hashes
OT IR Planning|Verify PLC projects against golden images|cd ~/projects && sha256sum -c /srv/golden/SHA256SUMS
OT IR Planning|Project fails the golden hash – next step|Treat as tampered: preserve it as evidence, restore from the golden image, investigate how it changed
OT IR Planning|Role of the SIS in incident response|Independent safety layer – never touched or relied on as a security control during response
OT IR Planning|Manual operation fallback|The plan states how long the plant can run in manual and who decides to switch
OT IR Planning|Regulatory reporting in the plan|Name the regulator/authority and the deadline (e.g. hours) and who reports
OT IR Planning|Tabletop exercise|Discussion-based walk-through of a scenario to test roles, decisions and communication
OT IR Planning|Technical (functional) exercise|Actually perform plan steps – run isolation on a test copy, restore from golden images
OT IR Planning|A plan that was never exercised…|…will not work under pressure – exercise and update it regularly
OT IR Planning|Lessons learned in OT|Post-incident review with operations; update the plan, detections, architecture and procedures
OT IR Planning|SANS five ICS critical controls|ICS incident response plan; defensible architecture; ICS network visibility and monitoring; secure remote access; risk-based vulnerability management
OT IR Planning|NIST SP 800-61 Rev. 3 (2025)|Incident response recommendations aligned to the CSF 2.0 functions (Govern, Identify, Protect, Detect, Respond, Recover)
OT IR Planning|NIST SP 800-82 Rev. 3|Guide to Operational Technology (OT) Security – OT overlay, architecture and incident response guidance
OT IR Planning|Escalation criteria in an OT IRP|Clear triggers (unknown talker, unauthorized write, safety alarm) that move an event to an incident
IEC 62443|IEC 62443 part groups|-1 general; -2 policies & procedures (asset owner); -3 system; -4 component
IEC 62443|IEC 62443-2-1|Security program requirements for IACS asset owners
IEC 62443|IEC 62443-3-2|Security risk assessment for system design – zones and conduits
IEC 62443|IEC 62443-3-3|System security requirements and security levels
IEC 62443|IEC 62443-4-1 / 4-2|Secure product development lifecycle / technical security requirements for components
IEC 62443|SL-T, SL-C, SL-A|Target security level, capability of a component/system, achieved level in operation
IEC 62443|Security Level 1|Protection against casual or coincidental violation
IEC 62443|Security Level 2|Intentional violation with simple means, low resources, generic skills
IEC 62443|Security Level 3|Intentional violation with sophisticated means, moderate resources, IACS-specific skills
IEC 62443|Security Level 4|Intentional violation with sophisticated means, extended resources, IACS-specific skills, high motivation
IEC 62443|The 7 foundational requirements|IAC, use control, system integrity, data confidentiality, restricted data flow, timely response to events, resource availability
IEC 62443|FR5 Restricted data flow – implemented by|Zones and conduits: segmentation, firewalls, IDMZ, protocol filtering
IEC 62443|FR6 Timely response to events – implemented by|Audit logs, monitoring and incident response
OT Defense|Defense in depth for a cell|Default-deny zone firewall + Modbus function-code DPI + monitoring + port security
OT Defense|Contain a rogue device on the control network without stopping the plant|Source-based firewall rules toward the cell, shut its switch port, or host firewalls – leave HMI/historian paths up
OT Defense|Why shut the switch port instead of the switch?|Removes only the intruder; the rest of the control network keeps running
OT Defense|Report process impact|Which value changed, how far outside the safe range, for how long, alarms raised, how it was restored
OT Defense|ICS Cyber Kill Chain stages|Stage 1: IT intrusion and reconnaissance; Stage 2: ICS attack development and execution
OT Defense|ATT&CK for ICS T0855|Unauthorized Command Message
OT Defense|ATT&CK for ICS T0836|Modify Parameter
OT Defense|ATT&CK for ICS T0843|Program Download
OT Defense|ATT&CK for ICS tactics unique to ICS|Inhibit Response Function, Impair Process Control (plus Impact on the physical process)
OT Defense|TRITON / TRISIS (2017)|Malware targeting a Schneider Triconex safety instrumented system
OT Defense|Ukraine 2015 grid attack|Phishing → VPN/IT access → HMI takeover to open breakers, plus firmware wiping and KillDisk
OT Defense|Industroyer / CrashOverride (2016)|Malware that spoke grid protocols (IEC 104, IEC 61850, OPC DA) to operate breakers
OT Defense|Stuxnet lesson for monitoring|It replayed normal values to operators – process data shown on the HMI can be falsified
OT Defense|FrostyGoop (2024)|Malware that used Modbus TCP to manipulate heating controllers in Ukraine
OT Defense|Secure remote access to OT|Through an IDMZ jump host with MFA, time-boxed, monitored, only to named targets
Capstone|Five zones of an enterprise-to-plant design|Internet, corporate, industrial DMZ, control network, controller cell
Capstone|Why scope a conduit by source, not by subnet?|A subnet-wide rule lets any compromised host in that subnet use the conduit (e.g. a phished workstation reaching the jump host)
Capstone|Why a host firewall on the EWS when there is a zone firewall?|The zone firewall never sees traffic inside the control network – only the host can filter it
Capstone|Remote engineering path in a zoned plant|IT-ADMIN → jump host (IDMZ) → EWS → PLC; never direct from corporate to OT
Capstone|Containment layers in an IT→OT intrusion|Endpoint (EDR), infrastructure (C2 block), path (conduit), identity (abused accounts on every host), OT (logic restore)
Capstone|Shared password-based account on jump host and EWS|Credential reuse lets one stolen password open both hops – use named accounts with MFA
Capstone|LSASS memory dump (T1003.001)|Credential theft from Windows memory – often followed by lateral movement with valid accounts
Capstone|Order of work in an OT incident|Safety → evidence → scope → contain → eradicate/recover → report
Capstone|Recover controller logic after an intrusion|Verify every project against hash-verified golden images and restore any that differ
Capstone|IT-side kill of a beacon process|EDR kill of the process holding the C2 connection, after isolation and evidence capture
Capstone|Which hosts must never be isolated in an OT response?|HMI, historian collector and anything in the control loop or safety function
Capstone|Why test conduits with single connections?|Proves allowed and blocked paths without scanning fragile OT devices
Exam Blueprints|Network+ N10-009: the five domains and their weights|1.0 Networking Concepts 23% · 2.0 Network Implementation 20% · 3.0 Network Operations 19% · 4.0 Network Security 14% · 5.0 Network Troubleshooting 24%
Exam Blueprints|Network+ N10-009: the most heavily weighted domain|5.0 Network Troubleshooting (24%), then 1.0 Networking Concepts (23%)
Exam Blueprints|Network+ objective 5.1 – the CompTIA troubleshooting methodology (7 steps)|1 Identify the problem · 2 Establish a theory of probable cause · 3 Test the theory · 4 Establish a plan of action · 5 Implement the solution or escalate · 6 Verify full system functionality (and preventive measures) · 7 Document findings, actions, outcomes and lessons learned
Exam Blueprints|Network+ 5.1 – sub-steps of "Identify the problem"|Gather information, question users, identify symptoms, determine what has changed, duplicate the problem, approach multiple problems individually
Exam Blueprints|Network+ 5.1 – three ways to "establish a theory"|Question the obvious; consider multiple approaches: top-to-bottom / bottom-to-top OSI, divide and conquer
Exam Blueprints|Network+ objective 1.7 covers…|Using appropriate IPv4 addressing: public/private (RFC 1918), APIPA, loopback, subnetting/VLSM/CIDR, address classes
Exam Blueprints|Network+ objective 2.1 covers…|Routing technologies: static, dynamic (OSPF, BGP, EIGRP), route selection (AD, prefix length, metric), NAT/PAT, FHRP, VIPs, subinterfaces
Exam Blueprints|Network+ objective 2.2 covers…|Switching: VLANs/VLAN database/SVIs, 802.1Q tagging, native VLAN, voice VLAN, link aggregation, speed/duplex, STP, MTU/jumbo frames
Exam Blueprints|Network+ objective 3.3 covers…|Disaster recovery: RPO, RTO, MTTR, MTBF, DR sites (cold/warm/hot), active-active vs active-passive, testing (tabletop, validation)
Exam Blueprints|Network+ objective 3.4 covers…|IPv4 and IPv6 network services: DHCP (scope, reservation, relay, lease), SLAAC, DNS (records, DNSSEC, DoH/DoT), NTP/PTP/NTS
Exam Blueprints|Network+ objective 4.3 covers…|Applying security features: device hardening, NAC (port security, 802.1X, MAC filtering), key management, ACLs, URL/content filtering, zones (trusted/untrusted, screened subnet)
Exam Blueprints|Network+ objectives with no simulator lab in this academy|1.3 cloud concepts (out of scope), 2.3 wireless, 2.4 physical installations, 4.2 attack types – study them with theory and flashcards
Exam Blueprints|Security+ SY0-701: the five domains and their weights|1.0 General Security Concepts 12% · 2.0 Threats, Vulnerabilities and Mitigations 22% · 3.0 Security Architecture 18% · 4.0 Security Operations 28% · 5.0 Security Program Management and Oversight 20%
Exam Blueprints|Security+ SY0-701: the most heavily weighted domain|4.0 Security Operations (28%)
Exam Blueprints|Security+ 1.1 – the four control categories|Technical, managerial, operational, physical
Exam Blueprints|Security+ 1.1 – the six control types|Preventive, deterrent, detective, corrective, compensating, directive
Exam Blueprints|Security+ 1.2 – what does AAA stand for?|Authentication, authorization, accounting
Exam Blueprints|Security+ 1.2 – zero trust: control plane vs data plane|Control plane: adaptive identity, threat scope reduction, policy-driven access control, policy administrator and policy engine. Data plane: implicit trust zones, subject/system, policy enforcement point
Exam Blueprints|Security+ 1.3 – key parts of change management|Approval process, ownership, stakeholders, impact analysis, test results, backout plan, maintenance window, standard operating procedure; plus allow/deny lists, restarts, dependencies, documentation and version control
Exam Blueprints|Security+ 2.5 – mitigation techniques listed|Segmentation, access control (ACLs, permissions), application allow list, isolation, patching, encryption, monitoring, least privilege, configuration enforcement, decommissioning, hardening techniques
Exam Blueprints|Security+ 3.4 – resilience and recovery topics|High availability, site considerations (hot/cold/warm, geographic dispersion), platform diversity, multi-cloud, continuity of operations, capacity planning, testing, backups, power
Exam Blueprints|Security+ 4.3 – the vulnerability management activities|Identification (scans, app security, threat feeds, pen testing, bug bounty), analysis (confirm, prioritise, CVSS, CVE, classification, exposure factor, environment, risk tolerance), response and remediation, validation (rescan, audit, verification), reporting
Exam Blueprints|Security+ 4.8 – incident response process order|Preparation → detection → analysis → containment → eradication → recovery → lessons learned
Exam Blueprints|Security+ 5.5 – types of penetration test environments|Known (white box), partially known (grey box), unknown (black box)
Exam Blueprints|Security+ 5.5 – what must exist before an assessment starts?|Written authorization and agreed rules of engagement (scope, timing, contacts, permitted techniques)
Exam Blueprints|Security+ objectives with no simulator lab in this academy|5.3 third-party risk management and 5.4 security compliance – study them with theory and flashcards
Exam Blueprints|CySA+ CS0-004 (V4): the four domains and their weights|Security Operations 34% · Vulnerability Management 26% · Incident Response and Management 24% · Reporting and Communication 16% (16% taken from the draft objectives – verify)
Exam Blueprints|CySA+: when does the V3 (CS0-003) English exam retire?|22 December 2026 – plan for CS0-004 (V4)
Exam Blueprints|CySA+ V4: the most heavily weighted domain|Security Operations (34%)
Exam Blueprints|CySA+ vulnerability management: what is the difference between CVSS and EPSS?|CVSS scores severity (impact and exploitability characteristics); EPSS estimates the probability of exploitation in the next 30 days. Combine both with asset criticality to prioritise
Exam Blueprints|CySA+ incident response: which frameworks describe attacker methodology?|MITRE ATT&CK, the Cyber Kill Chain, the Diamond Model of Intrusion Analysis, OSSTMM and the OWASP Testing Guide
Exam Blueprints|CySA+ reporting: what belongs in an incident report?|Executive summary, who/what/when/where/why, timeline, impact, scope, evidence, recommendations, root cause and lessons learned, metrics (MTTD, MTTR, alert volume)
Exam Blueprints|GIAC GICSP: does GIAC publish numbered objectives?|No – GIAC publishes certification objectives as outcome statements. The academy groups them into topic areas; check giac.org for the current list
Exam Blueprints|GICSP is aimed at…|Practitioners who bridge IT, engineering and cybersecurity to secure industrial control systems across the lifecycle
Exam Blueprints|GRID (Response and Industrial Defense) focuses on…|ICS network security monitoring, OT threat detection and hunting, and incident response in industrial environments (SANS ICS515 aligned)
Exam Blueprints|GIAC exam format (typical)|Proctored, open-book (printed notes allowed, no electronic resources), time-limited; GICSP and GRID include questions on ICS scenarios – check giac.org for current length and passing score
Exam Blueprints|Key OT standards to know for GICSP|ISA/IEC 62443 (zones, conduits, security levels), NIST SP 800-82 (Guide to OT Security), NERC CIP (North American bulk electric system)
Exam Blueprints|ISA/IEC 62443: what is a zone?|A grouping of assets with common security requirements
Exam Blueprints|ISA/IEC 62443: what is a conduit?|The logical grouping of communication channels between zones that share security requirements; where controls such as firewalls are applied
Exam Blueprints|ISA/IEC 62443: security levels SL 1–4|SL1 casual/coincidental violation · SL2 intentional, simple means · SL3 sophisticated means, moderate resources · SL4 sophisticated means, extended resources
Exam Blueprints|ISA/IEC 62443 part 3-3 vs 4-2|3-3: system security requirements and security levels; 4-2: technical security requirements for components
Exam Blueprints|What is a safety instrumented system (SIS)?|An independent control system that takes the process to a safe state when limits are exceeded – it must be kept separate from and protected more strictly than the basic process control system
Exam Blueprints|GRID: the SANS ICS Cyber Kill Chain has how many stages?|Two: Stage 1 intrusion into the IT/OT environment (reconnaissance, access, C2), Stage 2 development and execution of the ICS attack (develop, test, deliver, install/modify, execute)
Exam Blueprints|GRID: why is passive monitoring preferred in OT?|Active scans can crash fragile controllers and disrupt the process; passive capture (SPAN/TAP) observes without touching devices
Exam Blueprints|What does the academy's "gap · theory only" badge mean?|The objective has no simulator lab (for example wireless or cloud). Cover it with theory and flashcards – lab completion does not cover it
Exam Blueprints|How is a PXC (cert-aligned) practical exam scored?|One randomized lab per domain in exam mode; overall score weighted by official domain weights (CompTIA) or equal (GIAC areas); pass = 80% overall and ≥50% in every section
Exam Blueprints|Does a PXC exam score predict a certification result?|No – it measures hands-on skill in the simulator only. Certification exams also test theory, wording and question formats the simulator does not cover
Layer 2 Security|What does a rogue DHCP server do?|Answers DHCP requests faster than the real server and hands out its own gateway/DNS – an on-path (MITM) attack or simply an outage
Layer 2 Security|Which switch feature stops rogue DHCP servers?|DHCP snooping – server messages (OFFER/ACK) are only accepted on trusted ports
Layer 2 Security|DHCP snooping: which ports are trusted?|Only ports toward the legitimate DHCP server or relay (usually the uplink); every access port stays untrusted
Layer 2 Security|Enable DHCP snooping for VLAN 10 (IOS)|ip dhcp snooping  +  ip dhcp snooping vlan 10  +  on the uplink: ip dhcp snooping trust
Layer 2 Security|Classic DHCP snooping mistake|Forgetting to trust the uplink – the real server's offers are dropped and nobody gets a lease
Layer 2 Security|What is the DHCP snooping binding table?|A list of MAC, IP, VLAN and port learned from DHCP leases seen by the switch – used by DAI and IP Source Guard
Layer 2 Security|Show DHCP snooping bindings|show ip dhcp snooping binding
Layer 2 Security|What is ARP spoofing / ARP cache poisoning?|Sending unsolicited ARP replies that map someone else's IP (often the gateway) to the attacker's MAC so victims send traffic to the attacker
Layer 2 Security|Symptom of ARP poisoning on a client|arp -n shows the gateway IP with a MAC that is not the router's (often the same MAC as another host's IP)
Layer 2 Security|Which feature stops ARP spoofing?|Dynamic ARP Inspection (DAI) – validates ARP on untrusted ports against the DHCP snooping bindings
Layer 2 Security|Enable DAI for VLAN 10|ip arp inspection vlan 10  +  on the uplink: ip arp inspection trust
Layer 2 Security|Why trust the router uplink for DAI?|The router has a static address and no DHCP binding – its ARP would be dropped
Layer 2 Security|DAI and statically addressed hosts (printers, servers)|They have no DHCP binding: add a static binding (ip source binding MAC vlan V IP interface X) or an ARP ACL, or trust that port
Layer 2 Security|DAI enabled before clients renewed – what happens?|Their ARP is dropped (no bindings yet) until they renew their DHCP lease
Layer 2 Security|What is MAC flooding?|Sending frames from thousands of random source MACs to fill the switch CAM table so it floods unknown unicast out of every port like a hub
Layer 2 Security|What does a switch do when its CAM table is full?|Floods unknown-unicast frames to all ports in the VLAN – an attacker can then capture other people's traffic
Layer 2 Security|Which feature stops MAC flooding?|Port security – limits the number of MAC addresses per access port
Layer 2 Security|Port security: default maximum and violation mode|Maximum 1 MAC; violation shutdown (port goes err-disabled)
Layer 2 Security|Port security violation modes|shutdown – err-disable the port; restrict – drop extra MACs, log and count; protect – drop silently
Layer 2 Security|What does "sticky" mean in port security?|The switch learns the connected MAC dynamically and writes it into the running config as a secure address
Layer 2 Security|Recover an err-disabled port|Remove the cause, then shutdown / no shutdown on the interface (or configure errdisable recovery)
Layer 2 Security|Find which port a MAC address is on|show mac address-table [address MAC | interface X]
Layer 2 Security|Which ports support port security?|Static access ports (and static trunks); IOS rejects it on dynamic (DTP) ports – configure switchport mode access first
Layer 2 Security|Other Layer 2 attacks to know for Network+|VLAN hopping (switch spoofing, double tagging), STP manipulation (rogue root – BPDU guard), DHCP starvation (rate limiting), MAC spoofing
Layer 2 Security|Defence against VLAN hopping|Disable DTP (switchport mode access / nonegotiate), unused native VLAN on trunks, shut unused ports
Compliance|What is compliance?|Showing, with evidence, that systems meet the requirements of a law, regulation, contract or standard
Compliance|Internal vs external audit|Internal: done by the organization's own auditors; external: an independent third party (e.g. a QSA for PCI DSS)
Compliance|What is a finding in an audit?|The observed state that does not meet a control – recorded as found, before remediation
Compliance|Attestation|A formal statement (often signed) that controls are in place, e.g. a PCI DSS Attestation of Compliance
Compliance|Consequences of non-compliance (Security+ 5.4)|Fines, sanctions, reputational damage, loss of licence, contractual impacts
Compliance|PCI DSS v4.0 requirement 8.2.7|Third-party remote-access accounts are enabled only for the time needed, disabled when not in use, and monitored for unexpected activity
Compliance|ISO/IEC 27001:2022 Annex A 5.19|Information security in supplier relationships
Compliance|ISO/IEC 27001:2022 Annex A 5.20|Addressing information security within supplier agreements
Compliance|ISO/IEC 27001:2022 Annex A 5.22|Monitoring, review and change management of supplier services
Compliance|Why is passwd -l not enough to offboard a vendor?|It only locks the password; SSH key logins still work. Expire the account, give it a nologin shell or delete it
Compliance|Linux: expire an account on a date|sudo usermod -e 2027-03-31 USER  (or sudo chage -E 2027-03-31 USER); check with chage -l USER
Compliance|Linux: disable an account immediately|sudo usermod -e 1 USER (expired), and/or usermod -s /usr/sbin/nologin USER, or userdel -r USER
Compliance|sshd: restrict a user to one source host|AllowUsers vendor@203.0.113.5 (and list every admin – once AllowUsers exists everyone else is refused)
Compliance|Audit another user's sudo rights|sudo -l -U USER (plus id USER and the files in /etc/sudoers.d)
Third Parties|What is third-party risk management?|Managing the security risk of vendors and suppliers: assessment before, security terms in, monitoring during, offboarding after the contract
Third Parties|Vendor assessment methods (Security+ 5.3)|Due diligence, questionnaires, penetration testing, right-to-audit clause, independent assessments (e.g. SOC 2 reports), supply chain analysis
Third Parties|MSA|Master Service Agreement – the overall terms between two parties for future work
Third Parties|SOW / WO|Statement of Work / Work Order – the specific deliverables, timelines and scope for one engagement
Third Parties|SLA|Service-Level Agreement – measurable service targets (uptime, response time) and penalties
Third Parties|MOU / MOA|Memorandum of Understanding / Agreement – statement of intent between parties, usually not legally binding (MOA more specific)
Third Parties|BPA|Business Partners Agreement – roles, responsibilities and profit sharing between partners
Third Parties|NDA|Non-Disclosure Agreement – protects confidential information shared with the vendor
Third Parties|Rules of engagement (vendor context)|Agreed scope, timing, methods, contacts and limits for what a third party may do on your systems
Third Parties|Right-to-audit clause|Contract term that lets you audit (or have audited) the vendor's security controls
Third Parties|Least privilege for vendor support accounts|Named account, no general admin rights, sudo only for the exact approved commands, restricted source, time-limited
ICS Threat Intel|What is an IOC?|Indicator of compromise – an observable such as an IP, domain, URL or file hash that suggests malicious activity
ICS Threat Intel|What are TTPs?|Tactics, techniques and procedures – how an adversary operates; harder to change than IOCs
ICS Threat Intel|Pyramid of Pain (bottom to top)|Hash values, IP addresses, domain names, network/host artifacts, tools, TTPs – higher = more painful for the attacker to change
ICS Threat Intel|Why hunt TTPs and not only IOCs?|IOCs are perishable (attackers change IPs/domains cheaply); behaviour-based detections keep working
ICS Threat Intel|Defang / refang|Defang makes indicators unclickable for documents (198.51.100[.]7, hxxps://); refang restores them before loading into tools
ICS Threat Intel|TLP:CLEAR|Public – no restriction on disclosure
ICS Threat Intel|TLP:GREEN|May be shared within the community, but not publicly
ICS Threat Intel|TLP:AMBER|Limited disclosure: your organization and its clients on a need-to-know basis
ICS Threat Intel|TLP:AMBER+STRICT|Your organization only
ICS Threat Intel|TLP:RED|Named recipients only, e.g. in the meeting where it was shared
ICS Threat Intel|ATT&CK for ICS T0888|Remote System Information Discovery (e.g. Modbus FC 43 Read Device Identification)
ICS Threat Intel|ATT&CK for ICS T0816|Device Restart/Shutdown
ICS Threat Intel|ATT&CK for ICS T0855|Unauthorized Command Message
ICS Threat Intel|ATT&CK for ICS T0836|Modify Parameter
ICS Threat Intel|ATT&CK for ICS T0846|Remote System Discovery
ICS Threat Intel|Modbus FC 43 / MEI 14|Read Device Identification – vendor, product code, firmware revision
ICS Threat Intel|Modbus FC 8|Diagnostics – sub-functions can restart communications or force listen-only mode (loss of view)
ICS Threat Intel|First step with an ICS advisory|Exposure: match affected product AND version against the asset inventory – never scan controllers to check
ICS Threat Intel|Operationalising an advisory (4 steps)|1 exposure from the inventory, 2 load refanged IOCs into tooling, 3 retro-hunt historical data, 4 hunt the TTPs
ICS Threat Intel|Sources of ICS threat intelligence|National CERT/CISA ICS advisories, sector ISACs (e.g. E-ISAC, WaterISAC), vendor PSIRT advisories, commercial OT intel providers
ICS Threat Intel|Strategic vs operational vs tactical intel|Strategic: trends for leadership; operational: campaigns and actor capabilities; tactical: IOCs and TTPs for defenders
IPv6 Services|RA flag A (autonomous)|Per prefix: hosts may build a SLAAC address from it. Cleared with ipv6 nd prefix X::/64 no-autoconfig
IPv6 Services|RA flag M (managed)|Hosts get their ADDRESSES from stateful DHCPv6 – ipv6 nd managed-config-flag
IPv6 Services|RA flag O (other)|Hosts get OTHER settings (DNS, domain) from DHCPv6 – ipv6 nd other-config-flag
IPv6 Services|RA flag L (on-link)|The prefix is on this link: hosts reach it directly, without the router
IPv6 Services|Where does an IPv6 host get its default gateway?|Always from Router Advertisements (the router's link-local address) – DHCPv6 has no gateway option
IPv6 Services|SLAAC + stateless DHCPv6 flags|A=1, M=0, O=1 – addresses from SLAAC, DNS from DHCPv6
IPv6 Services|Stateful DHCPv6 flags|M=1 and A=0 for the prefix (otherwise hosts also build a SLAAC address)
IPv6 Services|DHCPv6 ports|Client UDP 546, server/relay UDP 547
IPv6 Services|DHCPv6 multicast address|ff02::1:2 (All_DHCP_Relay_Agents_and_Servers) – link-scoped, so a remote server needs a relay
IPv6 Services|DHCPv6 stateful exchange (4 messages)|Solicit → Advertise → Request → Reply (SARR)
IPv6 Services|DHCPv6 stateless exchange|Information-Request → Reply
IPv6 Services|IOS: stateless DHCPv6 pool|ipv6 dhcp pool NAME / dns-server ADDR / domain-name D – no address prefix; interface: ipv6 dhcp server NAME + ipv6 nd other-config-flag
IPv6 Services|IOS: stateful DHCPv6 pool|ipv6 dhcp pool NAME / address prefix X::/64 / dns-server ADDR; interface: ipv6 dhcp server NAME + ipv6 nd managed-config-flag
IPv6 Services|IOS: DHCPv6 relay|interface IF / ipv6 dhcp relay destination SERVER-ADDR
IPv6 Services|DHCPv6 NoAddrsAvail|The server has no address prefix for the client (stateless-only pool) or the pool is exhausted
IPv6 Services|How does DHCPv6 identify a client?|By its DUID (DHCP Unique Identifier), not by the MAC address
IPv6 Services|Linux: stateful vs stateless DHCPv6 client|sudo dhclient -6 eth0 (address) vs sudo dhclient -6 -S eth0 (options only)
IPv6 Services|Windows: renew DHCPv6|ipconfig /renew6 (follows the RA M/O flags); ipconfig /release6
IPv6 Services|Show DHCPv6 leases on IOS|show ipv6 dhcp binding (and show ipv6 dhcp pool, show ipv6 dhcp interface)
IPv6 Services|SLAAC vs DHCPv6 – who tracks the addresses?|SLAAC: nobody (hosts pick); stateful DHCPv6: the server keeps bindings – useful for audit and IPAM
IPv6 Security|IPv6 ACL on IOS – named or numbered?|Always named: ipv6 access-list NAME
IPv6 Security|Apply an IPv6 ACL to an interface|ipv6 traffic-filter NAME in|out (not ip access-group)
IPv6 Security|Address syntax in IPv6 ACLs|any, host ADDR or PREFIX/LEN – no wildcard masks
IPv6 Security|Implicit entries at the end of every IPv6 ACL|permit icmp any any nd-na; permit icmp any any nd-ns; deny ipv6 any any
IPv6 Security|Why can an explicit "deny ipv6 any any" break IPv6?|It matches Neighbor Discovery before the implicit nd-na/nd-ns permits – hosts can no longer resolve the router
IPv6 Security|Fix for an ACL that must log drops|Add permit icmp any any nd-na and permit icmp any any nd-ns above deny ipv6 any any log
IPv6 Security|Insert / remove an IPv6 ACL entry|sequence 15 permit …  /  no sequence 15
IPv6 Security|Show IPv6 ACL hits|show ipv6 access-list [NAME] – match counters per entry
IPv6 Security|Is an IOS IPv6 ACL stateful?|No – return traffic must be permitted wherever it is filtered (or filter only where the requests enter)
IPv6 Security|ICMPv6 types that must not be blocked blindly|Neighbor Solicitation/Advertisement, Router Solicitation/Advertisement, Packet Too Big (PMTUD), Time Exceeded
IPv6 Security|Why must Packet Too Big pass?|IPv6 routers do not fragment; path MTU discovery depends on ICMPv6 Packet Too Big
IPv6 Security|RA Guard|Switch feature that drops Router Advertisements from host ports – stops rogue routers
IPv6 Security|DHCPv6 Guard|Switch feature that drops DHCPv6 server messages from untrusted ports (the IPv6 counterpart of DHCP snooping)
IPv6 Troubleshooting|traceroute -6 on Linux sends…|UDP probes to ports 33434 and up with hop limit 1, 2, 3 …
IPv6 Troubleshooting|tracert -6 on Windows sends…|ICMPv6 echo requests with increasing hop limit
IPv6 Troubleshooting|IOS IPv6 traceroute|traceroute ipv6 ADDR (or traceroute ADDR)
IPv6 Troubleshooting|What answers each traceroute hop?|The router where the hop limit hits 0 sends ICMPv6 Time Exceeded from the interface the probe arrived on
IPv6 Troubleshooting|traceroute shows "* * *" from hop N|Probes are dropped (no route, ACL, interface down, IPv6 routing off) – or the replies cannot get back
IPv6 Troubleshooting|IOS router forwards no IPv6 at all|ipv6 unicast-routing is missing (it then behaves like an IPv6 host)
IPv6 Troubleshooting|"Neighbour discovery got no Neighbor Advertisement"|Wrong next hop (nothing owns it), interface down, or an ACL blocking ND
IPv6 Troubleshooting|Check order on the last answering router|show ipv6 interface brief → show ipv6 route → ipv6 unicast-routing → show ipv6 interface (filters) → return route
IPv6 Troubleshooting|Linux: show IPv6 routes and default gateway|ip -6 route (default via fe80::… = from RA)
Switch Attacks|What is VLAN hopping?|Gaining access to traffic in a VLAN the attacker is not assigned to – by switch spoofing (DTP) or double tagging
Switch Attacks|What is DTP?|Dynamic Trunking Protocol – Cisco protocol that negotiates whether a link becomes an 802.1Q trunk
Switch Attacks|Switch spoofing (DTP attack)|The attacker sends DTP "desirable" to a port in dynamic auto/desirable mode; the port becomes a trunk and the attacker reaches every allowed VLAN
Switch Attacks|DTP modes that form a trunk|trunk↔auto, trunk↔desirable, desirable↔auto, desirable↔desirable (auto↔auto stays access)
Switch Attacks|Stop switch spoofing on a host port|switchport mode access + switchport nonegotiate
Switch Attacks|Check a port's administrative vs operational mode|show interfaces fa0/3 switchport (and show dtp interface fa0/3)
Switch Attacks|Double tagging attack|Attacker in the trunk's native VLAN sends a frame with two 802.1Q tags (outer = native, inner = target); the first switch strips the outer tag, the next delivers it into the target VLAN – one-way
Switch Attacks|Requirement for double tagging|The attacker's access VLAN must equal the native VLAN of a trunk on its switch
Switch Attacks|Defences against double tagging|Native VLAN = an unused VLAN on both ends of every trunk; no hosts in the native VLAN (never VLAN 1); or vlan dot1q tag native
Switch Attacks|Set a trunk's native VLAN|switchport trunk native vlan 999 (on both ends)
Switch Attacks|Native VLAN mismatch|The two ends of a trunk use different native VLANs – untagged traffic leaks between VLANs; CDP logs %CDP-4-NATIVE_VLAN_MISMATCH
Switch Attacks|Rogue root bridge attack|A switch with a lower bridge ID (priority 0) becomes STP root, redirecting traffic through it or causing topology changes
Switch Attacks|BPDU guard|spanning-tree bpduguard enable – a port that receives any BPDU goes err-disabled; for host (PortFast) ports
Switch Attacks|Root guard|spanning-tree guard root – if the port receives a superior BPDU it goes root-inconsistent (blocked) until they stop; the port must stay designated
Switch Attacks|Where must root guard NOT go?|On uplinks toward the real root bridge – those ports are root ports and would be blocked
Switch Attacks|Show root guard blocks|show spanning-tree inconsistentports
Switch Attacks|Pin the root bridge|spanning-tree vlan N priority 4096 (or 0) / spanning-tree vlan N root primary on the core switch
Switch Attacks|Why does raising the core's priority alone not stop a rogue root?|The rogue can also use priority 0 and win on MAC address – guards on the access ports are needed
Switch Attacks|Best practice for unused switch ports|Shut down, put in an unused (parking) VLAN, static access mode
DHCP & DNS Attacks|DHCP starvation|Flooding DHCP DISCOVERs from random MAC addresses until the pool is exhausted – real clients get no lease (DoS)
DHCP & DNS Attacks|Symptoms of DHCP starvation|show ip dhcp binding full of unknown MACs, no free addresses, new clients APIPA/no address, many MACs on one access port
DHCP & DNS Attacks|Stop DHCP starvation at the switch|Port security (random source MACs violate it) or DHCP snooping rate limiting: ip dhcp snooping limit rate 10
DHCP & DNS Attacks|err-disable reason for exceeding the DHCP snooping rate|dhcp-rate-limit
DHCP & DNS Attacks|DHCP snooping verify mac-address|On by default: drops DHCP packets whose client hardware address differs from the source MAC – stops starvation tools that only randomise chaddr
DHCP & DNS Attacks|After stopping a starvation attack|clear ip dhcp binding * (the fake leases remain until cleared or expired) and renew real clients
DHCP & DNS Attacks|DNS cache poisoning|Getting a resolver to cache a forged record so every user is sent to the attacker's address until the TTL expires
DHCP & DNS Attacks|Kaminsky-style poisoning needs…|The attacker to make the resolver ask (recursion) and win the race with forged replies (guessing transaction ID and port)
DHCP & DNS Attacks|Open resolver|A DNS server that recurses for anyone on the internet – abused for cache poisoning and DNS amplification DDoS
DHCP & DNS Attacks|BIND: restrict recursion|allow-recursion { 10.1.0.0/16; localhost; }; in named.conf.options
DHCP & DNS Attacks|BIND: DNSSEC validation|dnssec-validation auto; in named.conf.options
DHCP & DNS Attacks|What does DNSSEC protect?|Integrity and origin of DNS data (signatures) – not confidentiality
DHCP & DNS Attacks|DNSSEC record types|RRSIG (signature), DNSKEY (public key), DS (delegation signer in the parent), NSEC/NSEC3 (authenticated denial)
DHCP & DNS Attacks|The "ad" flag in a dig answer|Authenticated Data – the resolver validated the answer with DNSSEC
DHCP & DNS Attacks|Flush a BIND cache|sudo rndc flush (or rndc flushname NAME); a restart also empties the cache
DHCP & DNS Attacks|Inspect a BIND cache|sudo rndc dumpdb -cache → /var/cache/bind/named_dump.db
DHCP & DNS Attacks|Check BIND configuration syntax|sudo named-checkconf
DHCP & DNS Attacks|DNS over HTTPS / TLS ports|DoH: TCP 443; DoT: TCP 853 – protect the client-to-resolver leg from eavesdropping and tampering
DHCP & DNS Attacks|DNS amplification|Small spoofed-source queries to open resolvers return large answers to the victim – a reflected DDoS
DNP3 & IEC 104|DNP3 TCP port|20000 (TCP and UDP)
DNP3 & IEC 104|IEC 60870-5-104 TCP port|2404
DNP3 & IEC 104|DNP3 standard number|IEEE 1815
DNP3 & IEC 104|DNP3 roles|Master (SCADA front-end) and outstation (RTU/IED); every frame carries link-layer source and destination addresses
DNP3 & IEC 104|DNP3 function 1|Read
DNP3 & IEC 104|DNP3 functions 3 and 4|Select and Operate – the two steps of select-before-operate control
DNP3 & IEC 104|DNP3 function 5|Direct Operate (control without a prior select)
DNP3 & IEC 104|DNP3 functions 13 and 14|Cold Restart and Warm Restart
DNP3 & IEC 104|DNP3 function 18|Stop Application
DNP3 & IEC 104|DNP3 functions 129 and 130|Response and Unsolicited Response
DNP3 & IEC 104|DNP3 Secure Authentication|SAv5/SAv6 (IEEE 1815) – challenge/response (HMAC) on critical functions; rarely deployed
DNP3 & IEC 104|Wireshark field for the DNP3 function code|dnp3.al.func
DNP3 & IEC 104|IEC 104 APCI frame formats|I (information, carries an ASDU), S (supervisory acknowledgement), U (unnumbered: STARTDT, STOPDT, TESTFR)
DNP3 & IEC 104|IEC 104 type 13 (M_ME_NC_1)|Measured value, short floating point
DNP3 & IEC 104|IEC 104 type 3 (M_DP_NA_1)|Double-point information, e.g. breaker open/closed
DNP3 & IEC 104|IEC 104 type 45 (C_SC_NA_1)|Single command
DNP3 & IEC 104|IEC 104 type 46 (C_DC_NA_1)|Double command – e.g. open/close a breaker
DNP3 & IEC 104|IEC 104 type 50 (C_SE_NC_1)|Set point command, short floating point
DNP3 & IEC 104|IEC 104 type 100 (C_IC_NA_1)|General interrogation – "send me everything"
DNP3 & IEC 104|IEC 104 type 103 (C_CS_NA_1)|Clock synchronisation command
DNP3 & IEC 104|IEC 104 cause of transmission 6 / 7 / 10|Activation / activation confirmation / activation termination
DNP3 & IEC 104|IEC 104 cause of transmission 3 and 20|Spontaneous and interrogated by station
DNP3 & IEC 104|IEC 104 common address (CA) and IOA|CA identifies the station (ASDU address); IOA identifies one data point (e.g. one breaker)
DNP3 & IEC 104|Wireshark fields for IEC 104|iec60870_asdu.typeid, iec60870_asdu.causetx, iec60870_asdu.addr, iec60870_asdu.ioa
DNP3 & IEC 104|Security of plain IEC 104|None – no authentication or encryption; IEC 62351 adds TLS and role-based access control
DNP3 & IEC 104|Which malware spoke IEC 104 to open breakers?|Industroyer / CrashOverride (Ukraine 2016); Industroyer2 (2022) also used IEC 104
DNP3 & IEC 104|Red flags in DNP3/104 traffic|Commands or restarts from anything but the SCADA master, new stations doing general interrogation, unsolicited control outside approved changes
IEC 62443 Design|What is a zone (62443)?|A grouping of assets that share the same security requirements
IEC 62443 Design|What is a conduit (62443)?|The logical grouping of communication channels between zones – the only allowed paths, where controls are applied
IEC 62443 Design|SL 1|Protection against casual or coincidental violation
IEC 62443 Design|SL 2|Intentional violation using simple means, low resources, generic skills
IEC 62443 Design|SL 3|Intentional violation using sophisticated means, moderate resources, IACS-specific skills
IEC 62443 Design|SL 4|Intentional violation using sophisticated means with extended resources
IEC 62443 Design|SL-T vs SL-C vs SL-A|Target (required by risk), Capability (what components/systems can achieve), Achieved (what is actually in place)
IEC 62443 Design|62443-2-1|Requirements for an IACS security programme (asset owner)
IEC 62443 Design|62443-3-2|Security risk assessment for system design: zones, conduits, SL-T
IEC 62443 Design|62443-3-3|System security requirements and security levels (SRs per foundational requirement)
IEC 62443 Design|62443-4-1 and 4-2|4-1: secure product development lifecycle; 4-2: technical security requirements for components
IEC 62443 Design|The 7 foundational requirements (FR)|Identification & authentication control, use control, system integrity, data confidentiality, restricted data flow, timely response to events, resource availability
IEC 62443 Design|How is a zone's SL-T set?|From the risk assessment; the zone gets the highest SL-T required by any asset in it
IEC 62443 Design|Zoning criterion|Function and criticality (security requirements) – not IP subnets or cabling
IEC 62443 Design|Is traffic inside a zone a conduit?|No – conduits connect zones
IEC 62443 Design|Defense in depth in 62443 terms|Multiple zones with conduits, each enforcing controls appropriate to the SL-T
SIS & Safety|What is a SIS?|Safety instrumented system: independent sensors, logic solver and final elements that take the process to a safe state
SIS & Safety|IEC 61511|Functional safety standard for SIS in the process industry (application of IEC 61508)
SIS & Safety|SIL|Safety Integrity Level 1–4 – required risk reduction of a safety function (not a cyber security level)
SIS & Safety|BPCS vs SIS|Basic process control system runs the process; the SIS is the independent protection layer that acts when it fails
SIS & Safety|Why must the SIS be its own zone?|A compromised BPCS must not be able to defeat the safety function – independence includes cyber independence
SIS & Safety|Allowed conduits into a SIS zone (typical)|Read-only status for the HMI/DCS and engineering from the dedicated SIS engineering workstation – nothing else
SIS & Safety|Safety controller keyswitch: RUN|Configuration read-only – normal operating position
SIS & Safety|Safety controller keyswitch: PROGRAM / REMOTE|Configuration can be changed (locally / from the network) – only during approved maintenance
SIS & Safety|TRITON / TRISIS|2017 malware that reprogrammed Schneider Electric Triconex safety controllers at a petrochemical plant; the key was in PROGRAM
SIS & Safety|Physical security controls for control cabinets|Locked doors with key control, tamper-evident seals on USB/maintenance ports, keyswitch management, walk-down inspections
SIS & Safety|How to test SIS segmentation safely|Read-only requests and blocked attempts – never write to a live SIS
SIS & Safety|Two enforcement layers for read-only HMI access|Firewall (who may connect, which port) + protocol DPI (read functions only)
OT Remote Access|Secure vendor remote access pattern|Internet → jump host/remote access server in the IDMZ (MFA) → one engineering workstation – never direct to OT
OT Remote Access|62443-3-3 requirement for remote access|SR 1.13 – access via untrusted networks (monitor and control all remote access)
OT Remote Access|Time-bound vendor accounts|Enabled only for the approved maintenance window (account expiry), disabled afterwards
OT Remote Access|sshd setting for key + TOTP|AuthenticationMethods publickey,keyboard-interactive (with UsePAM yes and pam_google_authenticator)
OT Remote Access|PAM line for TOTP|auth required pam_google_authenticator.so in /etc/pam.d/sshd
OT Remote Access|Enrol a user for TOTP (Linux)|sudo -u USER google-authenticator -t -d -f -r 3 -R 30 -w 3 → ~/.google_authenticator
OT Remote Access|MFA enforced but user not enrolled|pam_google_authenticator fails – the user is locked out (unless nullok)
OT Remote Access|Limit where a vendor may log in from (sshd)|AllowUsers USER@JUMP-HOST-IP
OT Remote Access|Why record/monitor vendor sessions?|Accountability and detection – review what was done during the window
OT Remote Access|Common remote-access mistake in OT|Port-forwarding RDP/VNC/SSH from the internet straight to an HMI or EWS
Exam Strategy|Network+ N10-009 format|Max. 90 questions (MCQ + performance-based), 90 minutes, pass 720 on a 100–900 scale
Exam Strategy|Security+ SY0-701 format|Max. 90 questions (MCQ + performance-based), 90 minutes, pass 750 on a 100–900 scale
Exam Strategy|What is a performance-based question (PBQ)?|A hands-on task (configure, drag-and-drop, analyse a log) – practice them with the labs
Exam Strategy|PBQ time tip|Flag long PBQs, answer the multiple-choice items first, then return – do not let one PBQ eat the clock
Exam Strategy|"Choose TWO" questions|All chosen options must be right – no partial credit is assumed; read each option against the scenario
Exam Strategy|Key words to spot in a stem|FIRST, BEST, MOST, LEAST, NEXT – the answer can be a correct action that is still not the best one
Exam Strategy|Eliminate distractors|Strike options that are wrong for the scenario's layer, role or phase before choosing between the rest
Exam Strategy|GIAC exams (GICSP, GRID) – book policy|Open book with printed notes; build a tabbed index of your notes before the exam
Exam Strategy|Why build your own index for a GIAC exam?|Time is limited – you must find a fact in your printed notes in seconds
Exam Strategy|How should you use mock exam results?|Review every missed question's explanation and practice the weakest objectives – not just retake the mock
Exam Strategy|When are you "ready to book"? (academy rule of thumb)|Consistently ≥80% on fresh mocks and the mapped labs done – a study aid, not a guarantee
Exam Strategy|Spaced practice|Short daily sessions beat cramming – revisit missed questions after a few days
Exam Strategy|Verify the exam version before booking|Objectives change between versions (e.g. CySA+ CS0-003 → CS0-004) – check the vendor site
Wireless|Why prefer channels 1, 6 and 11 at 2.4 GHz?|Their 20 MHz channels are commonly used together without overlap.
Wireless|What is co-channel contention?|Devices on the same channel share airtime. Use survey evidence to assign channels.
Wireless|When is a narrower channel useful?|It leaves more non-overlapping channels and can reduce interference in dense deployments.
Wireless|What does WPA3-Personal use for password-based authentication?|Simultaneous Authentication of Equals (SAE).
Wireless|What does 802.1X with RADIUS provide?|Per-user or per-device authentication and central policy.
Wireless|Why map a guest SSID to a separate VLAN?|It separates guest broadcasts from staff and lets routing policy control cross-network access.
Wireless|Why can a client see an SSID yet fail to associate?|The band, security mode or credentials may be incompatible.
Wireless|What changes when moving from 2.4 GHz to 5 or 6 GHz?|Channel availability and typical propagation change. Confirm client capability and surveyed coverage.
Cloud Concepts|What makes a subnet public?|Its routing provides a path through an internet gateway. Inbound access still depends on addressing and policy.
Cloud Concepts|Why use a NAT gateway for private egress?|It translates private sources so replies can return without exposing an unsolicited inbound path.
Cloud Concepts|How does a stateful security group handle replies?|It permits return traffic for allowed flows based on connection state.
Cloud Concepts|Why do stateless subnet ACLs need return rules?|Each packet is evaluated independently in its own direction.
Cloud Concepts|Which model lets you deploy code without managing the OS?|PaaS, a managed platform or runtime.
Cloud Concepts|How do IaaS and SaaS differ?|IaaS supplies infrastructure you configure. SaaS supplies a finished application.
Cloud Concepts|What makes a deployment hybrid?|Integrated private or on-premises and public cloud resources.
Cloud Concepts|How does elasticity differ from fixed capacity?|Resources are added and removed as demand changes.
Cloud Concepts|How do a site-to-site VPN and a dedicated circuit differ?|The VPN can encrypt traffic over an existing network. A dedicated circuit provides a separate carrier path.
Physical Installation|What is the purpose of the MDF and IDF?|The MDF is the main distribution point. An IDF serves a local floor or area.
Physical Installation|What does 1U mean?|A rack height of 1.75 inches, or 44.45 mm.
Physical Installation|How do you size A/B power in a redundant rack?|Each independent feed must carry the required load on its own after a failure.
Physical Installation|How do you estimate UPS runtime from usable energy?|Multiply usable watt-hours by 60 and divide by the load in watts for minutes.
Physical Installation|Which way should rack air intakes face?|The cold aisle. Exhaust should travel toward the hot aisle.
Physical Installation|What determines whether a cable is suitable for a plenum?|Its listing and jacket rating for the pathway, as required by the site and applicable code.
Physical Installation|What is included in an Ethernet channel length?|The permanent link plus the patch leads at both ends.
Physical Installation|Why label both patch-panel ends?|A technician can trace and document the circuit without guessing or unplugging live links.
Networking|OSI protocol data units|The physical layer carries bits, the data-link layer frames, the network layer packets and the transport layer segments or datagrams.
Networking|Spine-leaf topology|Every leaf connects to every spine, giving east-west traffic predictable hop counts.
Networking|East-west vs north-south traffic|East-west traffic moves between internal systems. North-south traffic enters or leaves the network boundary.
Networking|Multicast|One sender addresses an interested receiver group. Forwarding infrastructure can replicate the traffic where paths diverge.
Networking|Content delivery network (CDN)|A distributed delivery service that serves content from locations closer to users.
Cloud Concepts|Virtual private cloud (VPC)|A logically isolated cloud network where you define address ranges, subnets and routing.
Cloud Concepts|Cloud shared responsibility|The provider secures the underlying service. The customer handles responsibilities such as access and data protection according to the service model.
Layer 1|Single-mode vs multimode fibre|Single-mode uses a small core and is suited to longer links. Multimode is commonly used for shorter runs.
Layer 1|Optical link budget|The maximum optical loss a link can tolerate, estimated from transmitter power and receiver sensitivity with allowance for margin.
Physical Installation|Structured cabling certification|Testing an installed link against its specified category or class, including parameters beyond continuity.
IPv6|IPv6 unique local address (ULA)|An address from fc00::/7 intended for local routing, generally assigned from fd00::/8.
Routing|Equal-cost multipath (ECMP)|Forwarding over multiple routes with equal cost, commonly distributing traffic by flow.
Wireless|Received signal strength vs SNR|Signal strength measures received power. Signal-to-noise ratio compares that power with the noise floor.
Wireless|Channel width trade-off|A wider channel can carry more data but consumes more spectrum and may reduce available non-overlapping channels.
Wireless|Band steering|An access point may encourage capable clients to associate on a preferred frequency band. The client ultimately decides where to associate.
Network Operations|Configuration baseline|A documented, approved device or service configuration used to compare changes and identify drift.
Network Operations|IP address management (IPAM)|A system for tracking address blocks, assignments and related DHCP or DNS information.
Network Operations|SNMP polling vs traps|Polling is a manager requesting values. A trap is an unsolicited notification from an agent.
Network Operations|Flow telemetry vs packet capture|Flow telemetry summarises conversations. A capture records packet-level evidence and may include payload.
Network Operations|Out-of-band management|A management path independent of the production data path, useful when regular connectivity fails.
Network Operations|RTO vs RPO|Recovery time objective sets a target for service restoration. Recovery point objective sets a target for tolerable data loss measured in time.
Network Operations|Mean time between failures (MTBF)|The average operating time between failures of a repairable system under specified conditions.
Network Operations|Hot, warm and cold recovery sites|Hot sites are configured for fast recovery. Warm sites need some setup. Cold sites need more infrastructure or restoration work.
Troubleshooting|One change at a time|Apply and verify one controlled change so its effects can be attributed and rolled back.
Troubleshooting|Late collisions vs CRC errors|Late collisions can indicate duplex mismatch. CRC errors indicate corrupted frames and warrant checking the physical path and interfaces.
Troubleshooting|Time-domain reflectometer (TDR)|A tool that locates impedance changes or faults in copper cabling by measuring reflected signals.
Troubleshooting|Duplex mismatch symptom|A link may stay up while throughput is poor and error counters increase, especially under load.
Security Controls|Control category vs function|Categories describe how controls are implemented, such as technical or physical. Functions describe effects such as preventive, detective or corrective.
Security Controls|Compensating control|An alternate measure that reduces a risk when the preferred control cannot be implemented.
Security Controls|Change rollback criteria|Conditions established before a change that trigger restoration of the previous known-good state.
Security Controls|Zero trust policy enforcement point|A component that allows, monitors or terminates a connection based on the access decision.
Crypto|Perfect forward secrecy|Protection of past session keys from later compromise of a long-term private key, typically using ephemeral key agreement.
PKI|Certificate revocation list (CRL) vs OCSP|A CRL lists revoked certificates. OCSP requests status for a certificate from a responder.
Threats & Mitigations|Threat actor vs threat vector vs attack surface|An actor is the source of the threat. A vector is a path of entry. The attack surface is the collection of exposed points.
Threats & Mitigations|Supply-chain risk|A dependency, supplier or service can introduce security weaknesses into otherwise controlled systems.
Threats & Mitigations|Indicators of suspicious account activity|New locations, unusual times or unexpected privileges can warrant investigation and corroboration with other evidence.
Threats & Mitigations|Data execution prevention (DEP)|An operating system control that marks designated memory regions non-executable to reduce memory corruption risk.
Security Architecture|Data states|Data at rest is stored, data in transit is moving and data in use is being processed.
Security Architecture|Tokenisation vs encryption|Tokenisation substitutes a reference value. Encryption transforms data using a key so authorised parties can decrypt it.
Security Architecture|Data sovereignty|Data can be subject to legal requirements associated with where it is stored or processed.
Security Architecture|Immutable backup|A backup protected from modification or deletion for a configured retention period.
Security Architecture|Fail-open vs fail-closed|A control failure allows access under fail-open behaviour and denies access under fail-closed behaviour.
Security Operations|Secure asset lifecycle|Track acquisition, ownership, deployment, maintenance and verified disposal or sanitisation.
Security Operations|SOAR|Security orchestration, automation and response coordinates tools and can automate repeatable playbook tasks with defined approvals.
Security Operations|Credentialed scan|A vulnerability scan using authorised credentials to inspect local settings and patch levels.
Security Operations|Forensic image|A verified copy of a storage source used to preserve evidence and support repeatable examination.
Security Operations|Log correlation|Linking events from multiple sources by time, identity, systems or other shared attributes to test a hypothesis.
Governance|Policy, standard, procedure and guideline|A policy sets direction, a standard defines mandatory requirements, a procedure gives steps and a guideline offers advice.
Governance|Risk register|A record of identified risks, ratings, owners, treatment plans and review dates.
Governance|Risk appetite vs tolerance|Appetite describes the level and kinds of risk an organisation accepts. Tolerance sets acceptable variation or thresholds.
Governance|Third-party right to audit|A contractual provision for reviewing whether a supplier meets specified requirements.
Governance|Awareness reporting metric|The rate or speed of staff reporting suspicious messages helps assess whether training encourages reporting.
SOC Analysis|Normalising event timestamps|Convert times to a common reference while keeping original values and accounting for clock skew.
SOC Analysis|False positive vs false negative|A false positive flags benign activity. A false negative misses malicious activity.
SOC Analysis|Detection coverage gap|Activity a detection should identify but cannot reliably see due to missing telemetry, rule logic or validation.
SOC Analysis|Threat hunt hypothesis|A testable statement about suspicious behaviour, tied to data sources and alternative explanations.
SOC Analysis|Observable vs indicator of compromise|An observable is a recorded fact such as an IP address. An indicator adds context linking an observable or pattern to suspected compromise.
SOC Analysis|Mean time to detect (MTTD)|The average elapsed time from the defined incident onset to discovery over a measured population.
Vuln Mgmt|CVSS vs EPSS vs known exploitation|CVSS expresses severity. EPSS estimates near-term exploitation probability. Evidence of known exploitation shows observed use in the wild.
Vuln Mgmt|Vulnerability prioritisation|Combine severity, exploit evidence, service exposure, asset importance and compensating controls.
Vuln Mgmt|Vulnerability exception|A documented, approved, time-limited deviation with an owner, rationale and compensating measures.
Vuln Mgmt|Remediation verification|Recheck the affected asset after remediation and confirm the finding is resolved or a documented mitigation is effective.
Incident Response|Containment vs eradication vs recovery|Containment limits impact, eradication removes the cause, and recovery restores and monitors affected services.
Incident Response|Evidence collection deviation|When safety or service constraints prevent normal collection order, record what was skipped, when and why, and preserve available alternatives.
Incident Response|Tabletop exercise|A discussion-based scenario used to test roles, decisions and escalation paths.
Reporting|Technical vs executive incident report|A technical report records evidence and actions. An executive summary prioritises impact, decisions and business risk.
Reporting|Incident scope vs confidence|Scope identifies the systems, accounts and times affected. Confidence reflects how strongly evidence supports that assessment.
Reporting|Remediation service-level target|An agreed time frame for addressing a finding based on severity, business context or policy.
ICS Components|PLC watchdog timer|A timer checks that controller execution completes within its configured limit and triggers the configured fault response if it does not.
ICS Components|Engineering workstation vs HMI|An engineering workstation configures control logic. An HMI displays process information and supports authorised operator interaction.
SCADA|RTU vs PLC|An RTU commonly supports remote telemetry and control at dispersed sites. A PLC commonly executes local control logic.
SCADA|Basic process control vs safety instrumented system|The control system regulates normal operation. The safety instrumented system detects dangerous conditions and acts to reach a safe state.
OPC UA|Trust list|The set of certificates an OPC UA application is configured to trust. Review trust decisions and verify certificate identity before acceptance.
OPC UA|Sign vs SignAndEncrypt|Sign provides message integrity and authenticity. SignAndEncrypt also protects confidentiality.
Modbus|Exception response|A Modbus response with the high bit set in the function code and an exception code that describes the failure.
DNP3 & IEC 104|Industrial time semantics|An event timestamp can describe when a field event occurred, while capture time records when the traffic was observed.
IDMZ|Historian replica in an industrial DMZ|A replicated data service supports business access while separating that access from the control-network historian.
IEC 62443 Design|Asset owner vs service provider vs product supplier|The owner operates the system, service providers integrate or maintain it, and suppliers develop components. Their security responsibilities differ.
OT Remote Access|Vendor session approval and expiry|Authorise access for a specific scope and time window, monitor its use and verify it ends when the work is complete.
ICS Firewall|Industrial rule validation|Confirm approved endpoints, direction and protocol operations against a reviewed process communication matrix.
Asset Inventory|Passive inventory limitations|Silent or rarely active devices may be missed. Cross-check observations against engineering records and approved inspection.
Asset Inventory|Inventory confidence|Record how each device identity was established, when it was last observed and what evidence still needs verification.
OT Anomaly Detection|Process state and network baselines|Compare traffic with the baseline for the same plant state. Startup, shutdown and maintenance can produce legitimate deviations.
OT Anomaly Detection|Network and process evidence correlation|Compare communication changes with historian trends and operator logs to assess whether a network event affected the physical process.
ICS Threat Intel|Indicator relevance in OT|Validate that a reported indicator matches the site’s devices, versions, protocols or access paths before escalating.
OT Incident Response|Operations-approved containment|Agree on a safe containment option with the responsible operator and account for loss of control or visibility.
OT IR Planning|Golden-image restoration acceptance|Confirm the approved version, logic, configuration and expected behaviour with operations before returning equipment to service.
OT IR Planning|OT recovery success criteria|Measure control stability, operator visibility and safety checks alongside IT availability.
Troubleshooting|CompTIA troubleshooting step 1|Identify the problem: gather information, question users, identify symptoms, determine what changed, duplicate the problem, approach multiple problems individually
Troubleshooting|CompTIA troubleshooting step 2|Establish a theory of probable cause: question the obvious; consider top-to-bottom, bottom-to-top or divide and conquer
Troubleshooting|CompTIA troubleshooting step 3|Test the theory to determine the cause: if confirmed, determine next steps; if not, establish a new theory or escalate
Troubleshooting|CompTIA troubleshooting step 4|Establish a plan of action to resolve the problem and identify potential effects
Troubleshooting|CompTIA troubleshooting step 5|Implement the solution or escalate as necessary
Troubleshooting|CompTIA troubleshooting step 6|Verify full system functionality and implement preventive measures if applicable
Troubleshooting|CompTIA troubleshooting step 7|Document findings, actions, outcomes and lessons learned
Troubleshooting|Memory aid for the 7 steps|I Eat Tacos, Plus I Value Dessert – Identify, Establish theory, Test, Plan, Implement, Verify, Document
Layer 1|802.3af / 802.3at / 802.3bt power per port|PoE 15.4 W · PoE+ 30 W · PoE++ 60 W (Type 3) or 90–100 W (Type 4)
Layer 1|Cat 5e / Cat 6 / Cat 6A max Ethernet speed at 100 m|1 Gb/s · 1 Gb/s (10 Gb/s only to ~55 m) · 10 Gb/s
Layer 1|Cat 7 and Cat 8|Cat 7: shielded, 10 Gb/s to 100 m · Cat 8: 25/40 Gb/s over short (~30 m) data-center runs
Layer 1|STP vs UTP cable|Shielded twisted pair resists EMI near motors and power cabling; unshielded is the common default
Layer 1|1000BASE-T vs 1000BASE-SX vs 1000BASE-LX|Gigabit over copper · short-range multimode fiber · long-range (single-mode or multimode) fiber
Layer 1|10GBASE-T / 10GBASE-SR / 10GBASE-LR|10G copper (Cat 6A, 100 m) · 10G short-range multimode · 10G long-range single-mode (~10 km)
Layer 1|TX/RX transposed on fiber|Transmit is connected to transmit, so the link never comes up – swap the pair (fix polarity)
Wireless|802.11a / 802.11b / 802.11g|5 GHz 54 Mb/s · 2.4 GHz 11 Mb/s · 2.4 GHz 54 Mb/s
Wireless|802.11n / 802.11ac / 802.11ax|Wi-Fi 4 (2.4 + 5 GHz) · Wi-Fi 5 (5 GHz) · Wi-Fi 6 (2.4 + 5 GHz), Wi-Fi 6E adds 6 GHz
Wireless|Rogue AP vs evil twin|Unauthorized AP plugged into your network · fake AP copying a trusted SSID to lure users
STP|802.1D port states|Blocking → Listening → Learning → Forwarding (plus Disabled); listening + learning ≈ 30 s
STP|RSTP (802.1w) port states|Discarding, Learning, Forwarding
DHCP|DHCP lease renewal timers|T1 = 50% of the lease: renew with the same server · T2 = 87.5%: rebind with any server
DHCP|Cisco DHCP relay command|ip helper-address <server-IP> on the client-facing interface or SVI
DNS|"Non-authoritative answer" in nslookup|The answer came from a resolver cache, not the server that hosts the zone
Network Operations|Layer 1 / Layer 2 / Layer 3 diagrams|Physical cabling and racks · VLANs and trunks · subnets, gateways and routes
Network Operations|show power inline|Shows PoE draw per port and the remaining switch power budget
Network Operations|show mac address-table vs show arp|Which switch port learned a MAC · which MAC belongs to an IP
Cloud Concepts|Network security group vs network security list|Workload-level stateful filter · subnet-level stateless filter (provider naming varies)
Cloud Concepts|Direct connection to a cloud provider|A private dedicated circuit into the provider instead of the public internet
Network Security|RBAC / geofencing / time-based authentication|Permissions by role · access by location · access by time window
Network Security|PCI DSS vs GDPR|Payment-card data security standard · EU personal-data protection regulation
`;

export const BUILTIN_CARDS: FlashCard[] = RAW.trim()
  .split('\n')
  .map((l, i) => {
    const [topic, front, ...rest] = l.split('|');
    return { id: `b${i + 1}`, topic, front, back: rest.join('|') }; // backs may contain shell pipes
  });
