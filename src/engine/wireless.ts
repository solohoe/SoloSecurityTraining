import type { Device, Link, Topology } from './types';

export const WLAN_CONFIG = '/home/student/wlan.conf';
export const WIFI_PROFILE = '/home/student/wifi.conf';

function fields(device: Device | undefined, path: string): string[][] {
  const file = device?.sys?.fs[path];
  return file?.t === 'f' ? (file.c ?? '').split(/\r?\n/).map((line) => line.trim())
    .filter((line) => line && !line.startsWith('#')).map((line) => line.split(/\s+/)) : [];
}

export function wlanRadio(controller: Device | undefined, ssid: string) {
  const rows = fields(controller, WLAN_CONFIG).filter(([name]) => name === ssid);
  if (rows.length !== 1 || rows[0].length !== 7) return undefined;
  const [, band, channelText, widthText, security, vlanText, credential] = rows[0];
  const channel = Number(channelText);
  const width = Number(widthText);
  const vlan = Number(vlanText);
  const channels = band === '2.4' ? [1, 6, 11] : band === '5' ? [36, 40, 44, 48] : band === '6' ? [5, 21, 37] : [];
  if (!channels.includes(channel) || width !== 20 || !Number.isInteger(vlan) || vlan < 1 || vlan > 4094) return undefined;
  if (!['wpa2-tkip', 'wpa3-personal', 'wpa3-enterprise'].includes(security)) return undefined;
  if (band === '6' && security === 'wpa2-tkip') return undefined;
  return { band, channel, width, security, vlan, credential };
}

export function wirelessAssociated(topo: Topology, link: Link): boolean {
  const wireless = link.wireless;
  if (!wireless) return true;
  const controller = topo.devices.find((device) => device.id === wireless.controller);
  const client = topo.devices.find((device) => device.id === link.b.dev);
  const ap = topo.devices.find((device) => device.id === link.a.dev);
  const port = ap?.ifaces.find((iface) => iface.name === link.a.iface);
  const radio = wlanRadio(controller, wireless.ssid);
  const profile = fields(client, WIFI_PROFILE);
  if (!radio || profile.length !== 1 || profile[0].length !== 4 || !port || port.mode !== 'access') return false;
  const [ssid, band, security, credential] = profile[0];
  return ssid === wireless.ssid && band === radio.band && wireless.bands.includes(band) && security === radio.security
    && credential === radio.credential && port.accessVlan === radio.vlan
    && (radio.security !== 'wpa3-enterprise' || wireless.radiusIdentity === credential);
}
