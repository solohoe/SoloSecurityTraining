import { cloneTopo, connectService, lookupRoute } from '../../engine/network';
import { createRng } from '../../engine/rng';
import type { Topology } from '../../engine/types';
import { CATALOG } from '../catalog';
import type { FunctionalLab, Task } from '../types';
import { byId, fa, G0, G1, G2, hard, ios, link, mk, nets, rIf, setIp, svc } from './common';
import { answerEq, failR, fileAt, linuxHost, pass, sh } from './linuxCommon';

export const NET025: FunctionalLab = {
  meta: CATALOG.find((lab) => lab.id === 'NET-025')!,
  canonicalSeed: 25,
  related: ['NET-017', 'NET-018', 'ADV-013'],
  concept: 'A public subnet can have a path through an internet gateway. A private workload can initiate egress through NAT while unsolicited inbound traffic is filtered. Network ACLs are stateless; security groups model stateful workload policy.',
  takeaways: ['A public address and an allowed flow are separate decisions.', 'Return traffic needs an explicit stateless ACL rule and a NAT translation.', 'Choose service, deployment and connectivity models based on operational responsibilities.'],
  generate(seed, mode) {
    const rng = createRng(seed);
    const topology: Topology = { devices: [], links: [] };
    const [privateNet] = nets(rng, 1);
    const publicNet = '198.51.100';
    const gwPublic = '192.0.2.2';
    const ispEdge = '192.0.2.1';
    const web = `${publicNet}.${rng.int(20, 60)}`;
    const app = `${privateNet}.${rng.int(20, 60)}`;
    const outside = `203.0.113.${rng.int(20, 60)}`;
    const gateway = mk(topology, 'router', 'CLOUD-EDGE', 335, 155, rng, 'edge');
    const isp = mk(topology, 'router', 'ISP', 550, 155, rng, 'isp');
    const privateSwitch = mk(topology, 'switch', 'PRIVATE-SUBNET', 335, 250, rng, 'private-switch');
    const publicWeb = mk(topology, 'server', 'PUBLIC-WEB', 130, 155, rng, 'web');
    const external = mk(topology, 'server', 'INTERNET', 730, 155, rng, 'outside');
    const appHost = linuxHost(topology, 'PRIVATE-APP', rng, 'app', { x: 220, y: 350, ip: app, gw: `${privateNet}.1` });
    const worker = mk(topology, 'pc', 'PRIVATE-WORKER', 455, 350, rng, 'worker');
    setIp(publicWeb, web, 24, `${publicNet}.1`);
    setIp(external, outside, 24, '203.0.113.1');
    setIp(worker, `${privateNet}.80`, 24, `${privateNet}.1`);
    for (const host of [publicWeb, external, appHost]) {
      host.services = [...(host.services ?? []), { name: 'HTTPS', proto: 'tcp', port: 443, running: true }];
    }
    rIf(gateway, G0, `${privateNet}.1`, 24);
    rIf(gateway, G1, gwPublic, 30);
    rIf(gateway, G2, `${publicNet}.1`, 24);
    rIf(isp, G0, ispEdge, 30);
    rIf(isp, G1, '203.0.113.1', 24);
    isp.routes.push({ network: `${publicNet}.0`, prefix: 24, nextHop: gwPublic });
    link(topology, gateway.id, G0, privateSwitch.id, G1);
    link(topology, gateway.id, G1, isp.id, G0);
    link(topology, gateway.id, G2, publicWeb.id, 'eth0');
    link(topology, isp.id, G1, external.id, 'eth0');
    link(topology, privateSwitch.id, fa(1), appHost.id, 'eth0');
    link(topology, privateSwitch.id, fa(2), worker.id, 'eth0');

    const path = '/home/student/cloud-brief.txt';
    const connectivity = hard(mode) ? 'Dedicated circuit' : 'Site-to-site VPN';
    const deployment = hard(mode) ? 'Hybrid' : 'Public';
    fileAt(appHost.sys!, path, `Cloud tenant: PUBLIC-WEB ${web}, PRIVATE-APP ${app}, private subnet ${privateNet}.0/24.
CLOUD-EDGE Gi0/0 private, Gi0/1 internet gateway uplink (${gwPublic}/30 via ${ispEdge}), Gi0/2 public.
INTERNET runs HTTPS at ${outside}. It should reach only PUBLIC-WEB TCP/443.
PUBLIC-WEB can start HTTPS to PRIVATE-APP. Other workloads cannot. Use ufw on PRIVATE-APP as the security group.
Give the private subnet outbound HTTPS through PAT. Use an incoming extended ACL on Gi0/1:
allow TCP/443 to PUBLIC-WEB and established TCP replies to the PAT address. Deny everything else.
Recommendation: deploy to a managed runtime where the provider patches the OS. Scale replicas with demand.
${hard(mode) ? 'Keep an on-premises private cloud integrated with the public service. The site requires a dedicated carrier path.' : 'Keep the entire workload on provider infrastructure. Connect a branch privately over the existing internet link.'}
`, 0o644);
    const tasks: Task[] = [
      { id: 'egress', text: 'Give the private subnet outbound HTTPS through PAT.', explain: 'The internet gateway needs a default route and the private source must be translated.', check: ({ topo }) => {
        const outsideRouter = byId(topo, 'isp');
        if (!outsideRouter || lookupRoute(topo, outsideRouter, app).ok) return failR('The ISP must have no route to the private subnet.');
        for (const id of ['app', 'worker']) {
          const probe = connectService(cloneTopo(topo), id, outside, 'tcp', 443);
          if (!probe.ok || probe.forward.finalSrcIp !== gwPublic || probe.server?.id !== 'outside') {
            return failR(`${byId(topo, id)?.hostname ?? id}: ${probe.reason ?? 'The private source is not translated to the PAT address.'}`);
          }
        }
        return pass('Both private workloads reach outbound HTTPS using the edge public address.');
      } },
      { id: 'public', text: 'Allow internet HTTPS to the public web endpoint.', explain: 'Retain the public route and permit HTTPS through the network ACL.', check: ({ topo }) => svc(topo, 'outside', web, 'tcp', 443, true, 'PUBLIC-WEB HTTPS') },
      { id: 'acl', text: 'Deny unsolicited internet traffic at the subnet boundary.', explain: 'The inbound ACL is stateless: explicitly permit return TCP as well as the one public service.', check: ({ topo }) => {
        if (byId(topo, 'edge')?.nat?.statics.length) return failR('The private subnet must have no static public mappings.');
        const probe = cloneTopo(topo);
        const router = byId(probe, 'isp');
        if (!router) return failR('The ISP router is missing.');
        router.routes.push({ network: `${privateNet}.0`, prefix: 24, nextHop: gwPublic });
        const blocked = [[app, 443], [app, 22], [web, 22], [gwPublic, 443]] as const;
        const results = blocked.map(([ip, port]) => connectService(probe, 'outside', ip, 'tcp', port).forward);
        return results.every((flow) => !flow.ok && flow.lastDeviceId === 'edge' && flow.reason?.startsWith('Denied by ACL'))
          ? pass('The edge ACL denies unsolicited private and unapproved public flows.') : failR('Block unapproved requests at the edge, including requests to the PAT address.');
      } },
      { id: 'group', text: 'Apply stateful security-group policy on PRIVATE-APP.', explain: 'Permit the web workload to use HTTPS and deny other new sessions. Return traffic is allowed by state.', check: ({ topo }) => {
        const fw = byId(topo, 'app')?.firewall;
        if (!fw?.enabled || fw.defaultIn !== 'deny') return failR('Enable the workload policy with default-deny ingress.');
        const good = svc(topo, 'web', app, 'tcp', 443, true, 'PRIVATE-APP HTTPS');
        if (!good.pass) return good;
        const wrong = connectService(cloneTopo(topo), 'worker', app, 'tcp', 443).forward;
        const ssh = connectService(cloneTopo(topo), 'web', app, 'tcp', 22).forward;
        return [wrong, ssh].every((flow) => !flow.ok && flow.lastDeviceId === 'app' && flow.reason?.includes('host firewall'))
          ? pass('Only the web tier can initiate HTTPS; other checked sessions are denied at the workload.') : failR('Restrict the source and port on the private workload.');
      } },
      { id: 'service', text: 'Choose the managed runtime service model.', explain: 'With PaaS, the provider manages the OS and runtime while you deploy your code.', check: ({ answers }) => answerEq(answers, 'service', 'PaaS') },
      { id: 'deployment', text: 'Choose the deployment model described in the brief.', explain: 'Hybrid integrates private and public cloud resources.', check: ({ answers }) => answerEq(answers, 'deployment', deployment) },
      { id: 'connectivity', text: 'Choose the site connectivity described in the brief.', explain: 'A VPN can use an existing internet link; a dedicated circuit provides a separate carrier path.', check: ({ answers }) => answerEq(answers, 'connectivity', connectivity) },
      { id: 'elastic', text: 'Choose the capacity strategy for variable demand.', explain: 'Elasticity adds and removes capacity as demand changes.', check: ({ answers }) => answerEq(answers, 'elastic', 'Scale out and in with demand') },
    ];
    const edgeCommands = [
      `ip route 0.0.0.0 0.0.0.0 ${ispEdge}`,
      `access-list 1 permit ${privateNet}.0 0.0.0.255`,
      'ip nat inside source list 1 interface g0/1 overload',
      'ip access-list extended INTERNET-IN',
      `permit tcp any host ${gwPublic} established`,
      `permit tcp any host ${web} eq 443`,
      'exit', 'interface g0/0', 'ip nat inside', 'interface g0/1', 'ip nat outside', 'ip access-group INTERNET-IN in',
    ];
    const groupCommands = [
      'sudo ufw default deny incoming', `sudo ufw allow from ${web} to any port 443 proto tcp`, 'sudo ufw enable',
    ];
    const solution = `CLOUD-EDGE (configuration mode):\n${edgeCommands.join('\n')}\nPRIVATE-APP:\n${groupCommands.join('\n')}\nAnswers: PaaS; ${deployment}; ${connectivity}; Scale out and in with demand.`;
    return {
      seed, topology, tasks, examMinutes: 25,
      brief: 'Configure the vendor-neutral cloud tenant. Read ~/cloud-brief.txt on PRIVATE-APP, then configure CLOUD-EDGE and the workload policy and record your design choices.',
      answers: [
        { id: 'service', label: 'Service model', options: ['IaaS', 'PaaS', 'SaaS'] },
        { id: 'deployment', label: 'Deployment model', options: ['Private', 'Public', 'Hybrid'] },
        { id: 'connectivity', label: 'Site connectivity', options: ['Site-to-site VPN', 'Dedicated circuit', 'Public internet only'] },
        { id: 'elastic', label: 'Capacity strategy', options: ['Fixed capacity', 'Scale out and in with demand'] },
      ],
      guided: [
        { title: 'Read the tenant brief', device: 'PRIVATE-APP', cmd: 'cat ~/cloud-brief.txt', body: 'Identify each trust boundary and the required traffic.' },
        { title: 'Configure internet egress', device: 'CLOUD-EDGE', cmd: 'configure terminal', body: 'Enable first. Add a default route, NAT roles and an overload rule for the private subnet.' },
        { title: 'Filter inbound traffic', device: 'CLOUD-EDGE', cmd: 'ip access-list extended INTERNET-IN', body: 'Permit public HTTPS and established replies to the translated address. Apply inbound on Gi0/1.' },
        { title: 'Configure the security group', device: 'PRIVATE-APP', cmd: 'sudo ufw default deny incoming', body: 'Permit the public web endpoint as the only HTTPS source, then enable the firewall.' },
      ],
      hints: ['Public ingress and private egress have different paths.', 'Check the gateway, subnet boundaries and route table.', 'Mark NAT inside and outside and apply the edge ACL on ingress.', 'Use ip nat inside source list 1 interface g0/1 overload and configure the workload with sudo ufw.', solution],
      solution,
      solve(topo) {
        topo = ios(topo, 'edge', edgeCommands);
        topo = sh(topo, 'app', groupCommands);
        return { topo, answers: { service: 'PaaS', deployment, connectivity, elastic: 'Scale out and in with demand' }, events: [] };
      },
    };
  },
};
