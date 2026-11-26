// Core data model for the browser network simulation.
// Everything here is plain JSON so topologies can be saved, snapshotted and exported.

export type DeviceKind = 'pc' | 'server' | 'router' | 'switch';

export interface Iface {
  name: string; // canonical full name: eth0, GigabitEthernet0/0, FastEthernet0/1
  mac: string;
  ip?: string;
  prefix?: number;
  adminUp: boolean;
  description?: string;
  // switchport settings (switches only)
  mode?: 'access' | 'trunk';
  accessVlan?: number;
  allowedVlans?: number[] | 'all';
  // router sub-interfaces (router-on-a-stick): name like GigabitEthernet0/0.10
  parent?: string;
  vlan?: number; // encapsulation dot1Q <vlan>
  // router interface features
  aclIn?: string;
  aclOut?: string;
  nat?: 'inside' | 'outside';
  helper?: string[]; // ip helper-address (DHCP relay)
  dhcp?: boolean; // host: address obtained by DHCP
  // OSPF interface settings
  ospfCost?: number;
  ospfHello?: number;
  ospfDead?: number;
  // switch L2 features
  channelGroup?: { id: number; mode: 'active' | 'passive' | 'on' };
  portfast?: boolean;
  bpduguard?: boolean;
  // Layer-2 security (Phase 9)
  portSec?: import('./l2sec').PortSec; // switchport port-security
  snoopTrust?: boolean; // ip dhcp snooping trust
  daiTrust?: boolean; // ip arp inspection trust
  // Network+ attack pack (Phase 11)
  dtp?: 'auto' | 'desirable'; // switchport mode dynamic auto|desirable (DTP negotiates trunking)
  nonegotiate?: boolean; // switchport nonegotiate (no DTP frames)
  nativeVlan?: number; // switchport trunk native vlan N (default 1)
  rootGuard?: boolean; // spanning-tree guard root
  snoopRate?: number; // ip dhcp snooping limit rate N (packets/s)
  virtual?: boolean; // Port-channel logical interface
  cryptoMap?: string;
  duplex?: 'auto' | 'full' | 'half';
  speed?: 'auto' | '10' | '100' | '1000';
  // first-hop redundancy (HSRP)
  // IPv6
  v6?: { addr: string; prefix: number; eui64?: boolean }[]; // configured global/unique-local addresses (addr already expanded with EUI-64)
  v6ll?: string; // manually configured link-local
  v6enable?: boolean; // routers: "ipv6 enable" (link-local only)
  ospf6?: { pid: number; area: number }; // routers: "ipv6 ospf <pid> area <a>"
  slaac?: boolean; // hosts: accept router advertisements (default true)
  // IPv6 completion (Phase 10)
  acl6In?: string; // routers: ipv6 traffic-filter NAME in
  acl6Out?: string; // routers: ipv6 traffic-filter NAME out
  dhcp6Server?: string; // routers: ipv6 dhcp server POOL
  dhcp6Relay?: string[]; // routers: ipv6 dhcp relay destination ADDR
  ndManaged?: boolean; // routers: ipv6 nd managed-config-flag (RA M flag)
  ndOther?: boolean; // routers: ipv6 nd other-config-flag (RA O flag)
  ndNoAuto?: string[]; // routers: ipv6 nd prefix (default | X::/64) no-autoconfig – clears the A flag
  dhcp6?: { addr?: string; dns?: string; domain?: string; server?: string }; // hosts: what DHCPv6 handed out
  standby?: { group: number; ip?: string; priority: number; preempt: boolean; track?: { iface: string; dec: number }; state?: 'active' | 'standby' | 'listen' };
}

export interface OspfConfig {
  pid: number;
  routerId?: string;
  networks: { ip: string; wildcard: string; area: number }[];
  passive: string[];
  ranges: { area: number; network: string; prefix: number }[];
  defaultOriginate?: boolean;
}

export interface StpConfig {
  disabledVlans: number[];
  priority: Record<string, number>;
}

export type Proto = 'icmp' | 'tcp' | 'udp';

export interface AddrMatch {
  any?: boolean;
  ip?: string;
  wildcard?: string; // 0.0.0.0 = host
}

export interface AclRule {
  action: 'permit' | 'deny';
  proto: 'ip' | Proto;
  src: AddrMatch;
  dst?: AddrMatch; // undefined for standard ACLs
  dport?: number; // eq <port>
  sport?: number;
  icmpType?: 'echo' | 'echo-reply';
  established?: boolean;
  remark?: string;
  hits?: number;
}

export interface Acl {
  name: string;
  kind: 'standard' | 'extended';
  rules: AclRule[];
}

export interface NatConfig {
  // ip nat inside source list <acl> interface <outsideIface> overload
  overload?: { acl: string; iface: string };
  statics: { inside: string; outside: string }[];
  translations: { inside: string; outside: string; peer: string; proto: Proto; t: number }[];
}

export interface DhcpPool {
  name: string;
  network?: string;
  prefix?: number;
  gateway?: string;
  dns?: string;
}

export interface DhcpServer {
  pools: DhcpPool[];
  excluded: [string, string][];
  leases: { ip: string; mac: string; host: string; pool: string }[];
}

export interface Service {
  name: string; // nginx, ssh, bind9
  proto: Proto;
  port: number;
  running: boolean;
}

export interface HostFirewall {
  enabled: boolean;
  defaultIn: 'deny' | 'allow';
  rules: { action: 'allow' | 'deny'; port?: number; proto?: Proto; from?: string; fromPrefix?: number }[];
}

export interface Frame {
  t: number;
  iface: string;
  dir: 'in' | 'out';
  srcMac: string;
  dstMac: string;
  kind: 'arp-request' | 'arp-reply' | 'ip';
  srcIp?: string;
  dstIp?: string;
  proto?: Proto;
  sport?: number;
  dport?: number;
  ttl?: number;
  info: string;
}

export interface StaticRoute {
  network: string;
  prefix: number;
  nextHop?: string;
  exitIface?: string;
}

export interface ArpEntry {
  ip: string;
  mac: string;
  iface: string;
}

export interface Device {
  id: string;
  kind: DeviceKind;
  hostname: string;
  x: number;
  y: number;
  ifaces: Iface[];
  gateway?: string; // hosts only
  dns?: string; // hosts only
  routes: StaticRoute[]; // static routes (routers, and hosts' non-default routes)
  vlans: { id: number; name: string }[]; // switches only
  arp: ArpEntry[];
  os?: 'linux' | 'windows'; // hosts: linux uses ip/ifconfig, windows uses ipconfig/netsh
  acls?: Acl[]; // routers
  nat?: NatConfig; // routers
  dhcp?: DhcpServer; // routers
  dnsServer?: boolean; // routers: ip dns server
  dnsRecords?: { name: string; ip: string }[]; // routers: ip host ; servers: zone records
  services?: Service[]; // servers / hosts
  firewall?: HostFirewall; // linux hosts (ufw)
  capture?: Frame[]; // recent frames seen on this device (tcpdump)
  ospf?: OspfConfig; // routers
  stp?: StpConfig; // switches (spanning tree on by default)
  crypto?: CryptoConfig; // routers: IPsec site-to-site VPN
  v6routing?: boolean; // routers: ipv6 unicast-routing
  v6routes?: { net: string; prefix: number; nextHop?: string; iface?: string }[]; // ipv6 route / ip -6 route
  ospf6?: { pid: number; routerId?: string; defaultOriginate?: boolean }; // routers: ipv6 router ospf <pid>
  gw6?: { ip: string; iface?: string }; // hosts: static IPv6 default gateway
  acls6?: import('./acl6').Acl6[]; // routers: IPv6 access lists
  dhcp6Srv?: { pools: { name: string; prefix?: { net: string; len: number }; dns?: string; domain?: string }[]; bindings: { mac: string; addr: string; pool: string; host: string }[] }; // routers: DHCPv6 server
  dns6?: string; // hosts: IPv6 DNS server (from DHCPv6 or configured)
  dnssecZones?: string[]; // authoritative DNS servers: zones signed with DNSSEC
  l2sec?: import('./l2sec').SwitchL2Sec; // switches: DHCP snooping / DAI
  attack?: import('./l2sec').Attack; // simulated attacker behaviour (rogue DHCP, ARP spoofing, MAC flooding)
  edr?: { isolated: boolean; allow?: string[] }; // Phase 6: EDR agent – isolation is enforced by the network engine
  sys?: LinuxSys; // Linux hosts: simulated operating system (files, users, services, logs)
  win?: import('../os/windows/model').WinSys; // Windows hosts: simulated Windows (accounts, NTFS, firewall, events)
  ad?: import('../os/windows/model').AdDomain; // domain controllers: the Active Directory domain
  ics?: import('../os/ics/model').IcsState; // PLCs / RTUs: industrial controller state
}

export interface IsakmpPolicy {
  seq: number;
  enc: string;
  hash: string;
  auth: 'pre-share';
  group: number;
}
export interface TransformSet {
  name: string;
  enc: string;
  hash: string;
}
export interface CryptoMapEntry {
  name: string;
  seq: number;
  peer?: string;
  tset?: string;
  acl?: string;
  encaps?: number;
  decaps?: number;
}
export interface CryptoConfig {
  isakmp: IsakmpPolicy[];
  keys: { peer: string; key: string }[];
  tsets: TransformSet[];
  maps: CryptoMapEntry[];
}

export interface LinkEnd {
  dev: string;
  iface: string;
}

export interface Link {
  id: string;
  a: LinkEnd;
  b: LinkEnd;
  /** Simulated radio link, with AP at end a and station at end b. */
  wireless?: { controller: string; ssid: string; bands: string[]; radiusIdentity?: string };
  damaged?: boolean; // physical fault: CRC errors and packet loss until the cable is replaced
}

export interface Topology {
  devices: Device[];
  links: Link[];
}

/** One step in a simulated packet trace, used for visualisation and "why did it fail" explanations. */
export interface TraceStep {
  device: string; // hostname
  deviceId: string;
  action: 'originate' | 'arp' | 'forward' | 'deliver' | 'drop' | 'reply' | 'time-exceeded' | 'nat' | 'acl' | 'tunnel';
  detail: string;
  srcIp?: string;
  dstIp?: string;
  srcMac?: string;
  dstMac?: string;
  ttl?: number;
  egress?: string;
  ok: boolean;
}

export interface DeliveryResult {
  ok: boolean;
  steps: TraceStep[];
  path: string[]; // device ids visited
  reason?: string; // human explanation when ok=false
  lastDeviceId?: string;
  ttlExpiredAt?: { deviceId: string; ip: string };
  srcIp?: string;
  finalSrcIp?: string; // source address as seen by the destination (after NAT)
  links?: string[]; // physical links crossed (for loss/latency)
  finalDst?: string; // destination address after NAT
}

export interface PingResult {
  ok: boolean;
  srcIp?: string;
  forward: DeliveryResult;
  reply?: DeliveryResult;
  reason?: string;
}

// ---------------- Simulated Linux operating system (Phase 3) ----------------
export interface FsNode {
  t: 'd' | 'f' | 'l'; // directory, regular file, symlink
  mode: number; // permission bits incl. setuid 0o4000, setgid 0o2000, sticky 0o1000
  uid: number;
  gid: number;
  c?: string; // file content
  to?: string; // symlink target
  m: number; // mtime (ms)
}
export interface LinuxUser {
  name: string;
  uid: number;
  gid: number;
  home: string;
  shell: string;
  gecos?: string;
  pw: 'set' | 'none' | 'locked'; // shadow state (no real hashes are stored)
  maxDays?: number; // chage -M
  expires?: string; // account expiry date YYYY-MM-DD (usermod -e / chage -E); unset = never
}
export interface LinuxGroup {
  name: string;
  gid: number;
  members: string[];
}
export interface SysUnit {
  name: string; // without .service
  description: string;
  enabled: boolean;
  active: 'active' | 'inactive' | 'failed';
  exec: string;
  user?: string;
  port?: number;
  proto?: Proto;
  needs?: string; // a file that must exist and be valid for the unit to start
  failReason?: string;
}
export interface SysProc {
  pid: number;
  user: string;
  cmd: string;
  cpu: number;
  mem: number;
  unit?: string;
}
export interface JournalEntry {
  t: number;
  unit: string;
  prio: number; // 0 emerg … 7 debug
  msg: string;
}
export interface LinuxSys {
  fs: Record<string, FsNode>;
  users: LinuxUser[];
  groups: LinuxGroup[];
  units: SysUnit[];
  procs: SysProc[];
  journal: JournalEntry[];
  nextPid: number;
  clock: number; // simulated "now" for logs and timestamps
  installed: string[]; // packages
  ipt?: import('../os/linux/iptables').Ipt; // netfilter filter table
  sysctl?: Record<string, string>; // kernel parameters (net.ipv4.ip_forward …)
  pkgVer?: Record<string, string>; // installed package versions (vulnerability scanning)
  pkgFixed?: Record<string, string[]>; // CVEs fixed by distro backports (apt changelog)
  tlsLive?: Record<number, { cert: string; key: string; serverName?: string }>; // TLS config loaded by nginx
  webLive?: string; // ShopLab webapp config loaded at service start
  icsfwLive?: string; // industrial DPI firewall rules loaded (icsfw reload)
  spanTap?: boolean; // passive network tap / SPAN sensor: records industrial traffic
  spanStart?: number;
  spanLog?: import('../os/ics/pcap').CapPkt[];
  icsLive?: Record<string, string>; // OPC UA / DNP3 server configs loaded at service start
  bindLive?: { recursion: string[]; validation: boolean; forwarders: string[] }; // BIND resolver options loaded at (re)start
  dnsCache?: { name: string; ip: string; forged?: boolean; validated?: boolean }[]; // BIND resolver cache
}
