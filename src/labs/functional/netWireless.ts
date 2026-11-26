import { broadcastDomain, connect, linkFor, operUp } from '../../engine/network';
import { createRng } from '../../engine/rng';
import type { Topology } from '../../engine/types';
import { WIFI_PROFILE, WLAN_CONFIG, wlanRadio } from '../../engine/wireless';
import { CATALOG } from '../catalog';
import type { FunctionalLab, Task } from '../types';
import { allReach, byId, fa, hard, link, mk, nets } from './common';
import { failR, fileAt, linuxHost, pass, q, sh } from './linuxCommon';

export const NET024: FunctionalLab = {
  meta: CATALOG.find((lab) => lab.id === 'NET-024')!,
  canonicalSeed: 24,
  related: ['NET-012', 'NET-013', 'NET-018'],
  concept: 'Match wireless client capabilities and credentials with the SSID and band. Choose channels from survey evidence, and map guest and staff SSIDs to separate VLANs.',
  takeaways: ['At 20 MHz, plan 2.4 GHz around channels 1, 6 and 11.', 'Use WPA3 and move capable clients to a suitable wider band.', 'Enterprise authentication checks a per-user identity through RADIUS.'],
  generate(seed, mode) {
    const rng = createRng(seed);
    const topology: Topology = { devices: [], links: [] };
    const [staffNet, guestNet] = nets(rng, 2);
    const staffVlan = rng.int(10, 29);
    const guestVlan = rng.int(40, 69);
    const guestChannel = rng.pick([1, 6, 11]);
    const channel5 = rng.pick([36, 40, 44, 48]);
    const channel6 = rng.pick([5, 21, 37]);
    const staff = `Staff-${rng.int(100, 999)}`;
    const guest = `Guest-${rng.int(100, 999)}`;
    const security = hard(mode) ? 'wpa3-enterprise' : 'wpa3-personal';
    const identity = hard(mode) ? `user-${rng.int(1000, 9999)}` : `staff-${rng.int(10000, 99999)}`;
    const guestKey = `guest-${rng.int(10000, 99999)}`;
    const controller = linuxHost(topology, 'WLAN-CTRL', rng, 'controller', { x: 315, y: 65 });
    const ap = mk(topology, 'switch', 'AP1', 315, 200, rng, 'ap');
    ap.vlans.push({ id: staffVlan, name: 'staff' }, { id: guestVlan, name: 'guest' });
    const clients = [
      ['staff-client', 'STAFF-LAPTOP', staffNet, 130, staff, staffVlan, identity],
      ['guest-client', 'GUEST-TABLET', guestNet, 500, guest, guestVlan, guestKey],
    ] as const;
    for (const [i, [id, name, net, x, ssid, vlan, credential]] of clients.entries()) {
      const client = linuxHost(topology, name, rng, id, { kind: 'pc', ip: `${net}.10`, x, y: 315 });
      const server = mk(topology, 'server', i === 0 ? 'INTRANET' : 'GUEST-PORTAL', x, 110, rng, `server-${i}`);
      Object.assign(server.ifaces[0], { ip: `${net}.20`, prefix: 24 });
      ap.ifaces[i].accessVlan = vlan;
      ap.ifaces[i + 2].accessVlan = vlan;
      connect(topology, { dev: 'ap', iface: fa(i + 1) }, { dev: client.id, iface: 'eth0' }).wireless = {
        controller: controller.id, ssid, bands: i === 0 ? ['5', '6'] : ['2.4'], ...(i === 0 && hard(mode) ? { radiusIdentity: credential } : {}),
      };
      link(topology, 'ap', fa(i + 3), server.id, 'eth0');
      fileAt(client.sys!, WIFI_PROFILE, `${ssid} 2.4 wpa2-tkip old-key\n`, 0o644, 'student');
    }
    fileAt(controller.sys!, WLAN_CONFIG, `# SSID BAND CHANNEL WIDTH SECURITY VLAN CREDENTIAL
${staff} 2.4 6 20 wpa2-tkip 1 old-key
${guest} 2.4 6 20 wpa2-tkip 1 old-key
`, 0o644, 'student');
    fileAt(controller.sys!, '/home/student/survey.txt', `2.4 GHz survey: ${[1, 6, 11].filter((channel) => channel !== guestChannel).join(' and ')} busy, ${guestChannel} clear.
Clear staff channels: 5 GHz channel ${channel5} or 6 GHz channel ${channel6}.
Use 20 MHz on both radios. Guest tablet supports only 2.4 GHz. Staff laptop supports 5 and 6 GHz.
${staff}: VLAN ${staffVlan}, ${security}, ${hard(mode) ? 'enrolled RADIUS identity' : 'key'} ${identity}.
${guest}: VLAN ${guestVlan}, wpa3-personal, key ${guestKey}.
Edit ~/wlan.conf here: SSID BAND CHANNEL WIDTH SECURITY VLAN CREDENTIAL.
Edit ~/wifi.conf on each client: SSID BAND SECURITY CREDENTIAL.
AP1 already has the corresponding access port VLANs configured.
`, 0o644);
    const radio = (topo: Topology, ssid: string) => wlanRadio(byId(topo, controller.id), ssid);
    const tasks: Task[] = [
      { id: 'radio', text: 'Choose clear channels on both radios using the survey.', explain: 'Keep the guest tablet on 2.4 GHz, and move staff to 5 or 6 GHz at 20 MHz.', check: ({ topo }) => {
        const s = radio(topo, staff);
        const g = radio(topo, guest);
        const staffClear = s?.band === '5' && s.channel === channel5 || s?.band === '6' && s.channel === channel6;
        return staffClear && g?.band === '2.4' && g.channel === guestChannel
          ? pass('Both radios use clear channels.') : failR('Compare the bands and channels against the survey.');
      } },
      { id: 'security', text: 'Configure the required WPA3 authentication and staff/guest VLAN mappings.', explain: 'Enterprise authentication requires the enrolled identity. Each SSID needs its own VLAN.', check: ({ topo }) => {
        const s = radio(topo, staff);
        const g = radio(topo, guest);
        return s?.security === security && s.credential === identity && s.vlan === staffVlan
          && g?.security === 'wpa3-personal' && g.credential === guestKey && g.vlan === guestVlan
          ? pass('Authentication and VLAN mappings match the site policy.') : failR('Check both SSIDs against the site policy.');
      } },
      { id: 'association', text: 'Associate both clients and reach their assigned services.', explain: 'Association gates the wireless link and traffic then follows the VLAN through the engine.', check: ({ topo }) => {
        for (const [id, name, , , ssid] of clients) {
          if (linkFor(topo, id, 'eth0')?.wireless?.ssid !== ssid || !operUp(topo, id, 'eth0')) {
            return failR(`${name} is not associated with ${ssid}.`);
          }
        }
        return allReach(topo, [['staff-client', 'server-0'], ['guest-client', 'server-1']]);
      } },
      { id: 'isolation', text: 'Keep guest traffic off the staff network.', explain: 'A shared radio controller does not imply a shared broadcast domain.', check: ({ topo }) => {
        if (!byId(topo, 'guest-client')) return failR('The guest client is missing.');
        const domain = broadcastDomain(topo, 'guest-client', 'eth0');
        return domain.some((end) => end.dev === 'server-1') && !domain.some((end) => ['staff-client', 'server-0'].includes(end.dev))
          ? pass('The guest broadcast domain includes the portal and excludes staff devices.') : failR('Check guest association and VLAN membership.');
      } },
    ];
    const staffProfile = (band: string) => `${staff} ${band} ${security} ${identity}`;
    const guestProfile = `${guest} 2.4 wpa3-personal ${guestKey}`;
    const config = `${staff} 5 ${channel5} 20 ${security} ${staffVlan} ${identity}\n${guest} 2.4 ${guestChannel} 20 wpa3-personal ${guestVlan} ${guestKey}\n`;
    const solution = `WLAN-CTRL ~/wlan.conf:\n${config}\nSTAFF-LAPTOP ~/wifi.conf: ${staffProfile('5')}\nGUEST-TABLET ~/wifi.conf: ${guestProfile}`;
    const write = (topo: Topology, id: string, path: string, content: string) => sh(topo, id, [`printf '%s' ${q(content)} > ${path}`]);
    return {
      seed, topology, tasks, answers: [], examMinutes: 20,
      brief: 'Replace the legacy wireless configuration. WLAN-CTRL has the channel survey and policy. Configure both radios and update the clients so they associate and reach only their intended network.',
      guided: [
        { title: 'Read the site survey', device: 'WLAN-CTRL', cmd: 'cat ~/survey.txt', body: 'Identify clear channels, supported bands and the VLAN and security policy.' },
        { title: 'Set the WLAN policy', device: 'WLAN-CTRL', cmd: 'nano ~/wlan.conf', body: 'Use one seven-field line per SSID.' },
        { title: 'Associate staff', device: 'STAFF-LAPTOP', cmd: 'nano ~/wifi.conf', body: 'Match the staff radio and credentials.' },
        { title: 'Associate guests', device: 'GUEST-TABLET', cmd: 'nano ~/wifi.conf', body: 'Match the guest radio and credentials, then validate.' },
      ],
      hints: ['Separate the two roles at Layer 2.', 'Check ~/survey.txt for the unused channels.', 'Use WPA3 and align both sets of client credentials.', 'Edit ~/wlan.conf on WLAN-CTRL and ~/wifi.conf on both clients.', solution],
      solution,
      solve(topo) {
        topo = write(topo, 'controller', '~/wlan.conf', config);
        topo = write(topo, 'staff-client', '~/wifi.conf', staffProfile('5'));
        topo = write(topo, 'guest-client', '~/wifi.conf', guestProfile);
        return { topo, answers: {}, events: [] };
      },
    };
  },
};
