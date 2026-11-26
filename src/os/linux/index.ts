// Linux host entry point: the bash-subset shell over the simulated OS, with the Phase 1–2 networking
// commands (ip, ping, ufw, curl, …) reached through a fallback.
import type { CliCtx, CliSession, EditRequest } from '../../cli/types';
import { runLinux as legacyLinux } from '../../cli/hostCli';
import './cmdFiles';
import './cmdNet';
import { installCrontab, syncAccountFiles } from './cmdSystem';
import './seccmds';
import './ethcmds';
import './icscmds';
import './soccmds';
import './dnscmds';
import { COMMANDS, fail, ok, runLinuxShell, setFallback, writeFile, type Sh } from './shell';
import { parseSudoers, sysOf, userByName } from './sys';

setFallback((sh: Sh, argv: string[], _stdin: string) => {
  const q = argv.map((x) => (/[\s"']/.test(x) ? `"${x.replace(/"/g, '\\"')}"` : x)).join(' ');
  const line = sh.user === 'root' && argv[0] !== 'sudo' ? `sudo ${q}` : q;
  const out = legacyLinux(sh.cli, line);
  if (/^[\w.-]+: command not found$/.test(out)) return undefined;
  if (/not available on this simulated host yet/.test(out)) return { out: '', err: `${argv[0]}: not available on this simulated host yet (planned for a later phase).\n`, code: 127 };
  const bad = /fail|denied|unreachable|not found|refused|Error|error|usage/i.test(out.split('\n')[0]) || /100% packet loss| 0 received|Network is unreachable|timed out/.test(out);
  return { out: out ? out + '\n' : '', err: '', code: bad ? 1 : 0 };
});

COMMANDS.help = () =>
  ok(`Simulated Linux shell (bash subset) – supported commands:
 files      ls cd pwd mkdir rmdir touch cp mv rm ln cat less head tail wc stat file find tree du df nano/vi
 text       grep sort uniq cut tr awk sed tee nl rev echo printf    pipes |, > >>, 2>/dev/null, &&, ||, ;
 scripting  VAR=value, $VAR, $(cmd), if/elif/else/fi, for/do/done, while read, [ ], test, bash FILE, ./FILE
 users      id whoami groups useradd adduser usermod userdel groupadd groupdel gpasswd passwd chage getent
 privilege  sudo [-l|-u USER|-i] su [-] USER exit visudo chmod chown chgrp umask
 processes  ps top pgrep kill pkill    services: systemctl journalctl service
 schedule   crontab -l|-e|-r    logs: journalctl, /var/log/auth.log, /var/log/syslog, last, lastb, logger
 packages   apt install|remove|list    ssh: ssh ssh-keygen ssh-copy-id sshd -t
 network    ip ifconfig ping traceroute arp route ss nc curl dig nslookup dhclient ufw tcpdump ethtool
 firewall   iptables iptables-save iptables-restore netfilter-persistent sysctl
 crypto     sha256sum sha1sum md5sum openssl (dgst enc rand genpkey pkey pkeyutl req x509 verify s_client) oathtool
 security   google-authenticator update-ca-certificates nginx -t restic vulnscan apt changelog
 assessment nmap curl (full HTTP) pwaudit cvss
 industrial mbpoll tshark capinfos hmi historian icsfw uaclient dnp3-master
This is a simulation – it is not a real operating system.
`);

export function runLinuxOS(cli: CliCtx, line: string): string {
  const sys = sysOf(cli.dev);
  syncAccountFiles(sys);
  if (cli.dev.dns) sys.fs['/etc/resolv.conf'] = { t: 'f', mode: 0o644, uid: 0, gid: 0, c: `nameserver ${cli.dev.dns}\n`, m: sys.clock };
  const out = runLinuxShell(cli, line);
  syncAccountFiles(sys);
  return out;
}

/** Save the content from the in-app editor (nano/vi, visudo, crontab -e). */
export function saveEdit(cli: CliCtx, e: EditRequest, content: string): { output: string; keepOpen: boolean } {
  const sys = sysOf(cli.dev);
  if (e.kind === 'sudoers') {
    const { errors } = parseSudoers(content, e.path);
    if (errors.length) return { output: `>>> ${e.path}: ${errors[0]} <<<\nWhat now? (not saved – fix the line and save again, or cancel)`, keepOpen: true };
    const ex = sys.fs[e.path];
    sys.fs[e.path] = { t: 'f', mode: ex?.mode ?? 0o440, uid: 0, gid: 0, c: content.endsWith('\n') ? content : content + '\n', m: sys.clock };
    cli.changed = true;
    return { output: `visudo: ${e.path} saved`, keepOpen: false };
  }
  if (e.kind === 'crontab') {
    const err = installCrontab(sys, e.owner!, content);
    if (err) return { output: err + '\nDo you want to retry the same edit? (fix it and save again)', keepOpen: true };
    cli.changed = true;
    return { output: 'crontab: installing new crontab', keepOpen: false };
  }
  const user = e.asRoot ? 'root' : cli.session.user ?? 'student';
  const sh: Sh = { cli, sys, user, cwd: '/', vars: {}, args: [], depth: 0, steps: 0 };
  if (!userByName(sys, user)) return { output: 'unknown user', keepOpen: true };
  const err = writeFile(sh, e.path, content.endsWith('\n') || !content ? content : content + '\n');
  if (err) return { output: `[ Error writing ${err} ]`, keepOpen: true };
  return { output: `[ Wrote ${content.split('\n').length} lines to ${e.path} ]`, keepOpen: false };
}

export function linuxPromptFor(session: CliSession, hostname: string, sysUsers?: { name: string; home: string }[]) {
  const user = session.user ?? 'student';
  const home = sysUsers?.find((u) => u.name === user)?.home ?? (user === 'root' ? '/root' : `/home/${user}`);
  const cwd = session.cwd ?? home;
  const disp = cwd === home || cwd.startsWith(home + '/') ? '~' + cwd.slice(home.length) : cwd;
  return `${user}@${hostname}:${disp}${user === 'root' ? '#' : '$'}`;
}

export { fail };
