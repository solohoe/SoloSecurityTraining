import type { DeliveryResult, Device, Topology } from '../engine/types';

export type IosMode = 'exec' | 'priv' | 'config' | 'if' | 'vlan' | 'acl' | 'dhcp' | 'router' | 'isakmp' | 'tset' | 'cmap' | 'ospf6' | 'acl6' | 'dhcp6';

export interface CliSession {
  deviceId: string;
  mode: IosMode;
  iface?: string;
  vlanId?: number;
  acl?: string;
  pool?: string;
  isakmp?: number;
  tset?: string;
  cmap?: { name: string; seq: number };
  // Linux shell state
  user?: string;
  cwd?: string;
  oldcwd?: string;
  env?: Record<string, string>;
  userStack?: { user: string; cwd: string }[];
  lastStatus?: number;
}

export interface CliEvent {
  kind: 'ping' | 'traceroute' | 'connect';
  dst: string;
  ok: boolean;
  reason?: string;
  forward?: DeliveryResult;
  reply?: DeliveryResult;
}

export interface CliCtx {
  topo: Topology; // working copy, may be mutated
  dev: Device; // device inside the working copy
  session: CliSession;
  changed: boolean;
  clear?: boolean;
  event?: CliEvent;
  edit?: EditRequest;
}

export interface EditRequest {
  path: string;
  content: string;
  kind: 'file' | 'sudoers' | 'crontab';
  owner?: string; // crontab user
  asRoot: boolean;
  user?: string; // account used to save
}

export interface CliResult {
  edit?: EditRequest;
  output: string;
  topo: Topology;
  session: CliSession;
  changed: boolean;
  clear?: boolean;
  event?: CliEvent;
}
