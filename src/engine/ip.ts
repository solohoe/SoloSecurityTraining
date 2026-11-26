// IPv4 helpers. All addresses are handled as unsigned 32-bit integers internally.

export function isValidIp(s: string): boolean {
  const parts = s.trim().split('.');
  if (parts.length !== 4) return false;
  return parts.every((p) => /^\d{1,3}$/.test(p) && Number(p) <= 255 && String(Number(p)) === p);
}

export function ipToInt(s: string): number {
  if (!isValidIp(s)) throw new Error(`Invalid IPv4 address: ${s}`);
  return s.split('.').reduce((acc, p) => ((acc << 8) + Number(p)) >>> 0, 0) >>> 0;
}

export function intToIp(n: number): string {
  n = n >>> 0;
  return [n >>> 24, (n >>> 16) & 255, (n >>> 8) & 255, n & 255].join('.');
}

export function prefixToMaskInt(prefix: number): number {
  if (prefix <= 0) return 0;
  return (0xffffffff << (32 - prefix)) >>> 0;
}

export function prefixToMask(prefix: number): string {
  return intToIp(prefixToMaskInt(prefix));
}

/** Returns prefix length for a dotted mask, or null if the mask is not contiguous/valid. */
export function maskToPrefix(mask: string): number | null {
  if (!isValidIp(mask)) return null;
  const m = ipToInt(mask);
  for (let p = 0; p <= 32; p++) if (prefixToMaskInt(p) === m) return p;
  return null;
}

export function networkInt(ip: string, prefix: number): number {
  return (ipToInt(ip) & prefixToMaskInt(prefix)) >>> 0;
}

export function networkAddr(ip: string, prefix: number): string {
  return intToIp(networkInt(ip, prefix));
}

export function broadcastAddr(ip: string, prefix: number): string {
  return intToIp((networkInt(ip, prefix) | (~prefixToMaskInt(prefix) >>> 0)) >>> 0);
}

export function inSubnet(ip: string, net: string, prefix: number): boolean {
  return networkInt(ip, prefix) === networkInt(net, prefix);
}

export function usableHosts(prefix: number): number {
  if (prefix >= 31) return prefix === 31 ? 2 : 1;
  return 2 ** (32 - prefix) - 2;
}

/** True if ip is a usable host address (not network or broadcast) for the given prefix. */
export function isHostAddress(ip: string, prefix: number): boolean {
  if (prefix >= 31) return true;
  const n = ipToInt(ip);
  const net = networkInt(ip, prefix);
  const bc = (net | (~prefixToMaskInt(prefix) >>> 0)) >>> 0;
  return n !== net && n !== bc;
}

/** Parse "a.b.c.d/nn" or ("a.b.c.d", "mask") into {ip,prefix}. */
export function parseCidr(s: string): { ip: string; prefix: number } | null {
  const m = s.trim().match(/^(\d+\.\d+\.\d+\.\d+)\/(\d{1,2})$/);
  if (!m) return null;
  const prefix = Number(m[2]);
  if (!isValidIp(m[1]) || prefix > 32) return null;
  return { ip: m[1], prefix };
}

export function isUnicastHost(ip: string): boolean {
  const first = Number(ip.split('.')[0]);
  return first > 0 && first < 224 && first !== 127;
}
