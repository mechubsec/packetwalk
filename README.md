<p align="center"><img src="mechub-mark.svg" width="64" alt="mechub mark"></p>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="core-axiom.svg">
    <img src="core-axiom-light.svg" width="604" alt="Core axiom: Deterministic decides. The model explains. A human approves.">
  </picture>
</p>

# packetwalk

> a mechub project — paste a Juniper SRX config and watch a packet try to get through.

![The sample config with one packet walked](docs/screenshot.png)

packetwalk is one offline HTML file. You paste a config and describe a packet.
It walks the first packet of a new session in Junos order: ingress, screen, NAT,
route, policy and egress. Each step shows the config lines that decided it.
When the config does not settle a step, it says "Can't tell".

Nothing leaves the page. A Content Security Policy blocks all network loads and
allows only the built-in script. Nothing is saved.

Unofficial community project, not affiliated with HPE or Juniper.

## Install

Download `index.html` and open it in a browser. There is nothing to install.

## Usage

1. Paste `show configuration` output, curly or `| display set`.
   If the config uses `apply-groups`, add `| display inheritance`.
2. Enter source, destination, protocol and port. Leave ingress on auto, or pick one.
3. Press "Walk the packet". Click a line number to see it in the config.
4. To see what a change does, press "Compare with a second config" and edit the copy.

The same engine runs in Node 22 or later:

```js
import { parse } from './src/junos.js';
import { walk } from './src/walk.js';
import { SAMPLE_CONFIG } from './src/sample.js';

const result = walk(parse(SAMPLE_CONFIG), { sourceIp: '172.16.50.30', destIp: '10.10.10.20', protocol: 'tcp', destPort: 22 });
for (const step of result.steps) console.log(step.stage.padEnd(8), step.state.padEnd(8), step.text);
console.log(result.summary);
console.log(result.commands.join('\n'));
```

```
arrives  pass     Arrives on ge-0/0/2.0 (inferred from the route back to the source), zone guest.
screen   pass     Zone guest has no screen.
dnat     pass     No static or destination NAT rule matches.
route    pass     Connected on ge-0/0/1.0, zone trust.
policy   stop     Policy no-lan denies it.
snat     skipped  Not reached.
egress   skipped  Not reached.
Dropped: Policy no-lan denies it.
show security match-policies from-zone guest to-zone trust source-ip 172.16.50.30 destination-ip 10.10.10.20 source-port 50000 destination-port 22 protocol tcp
show security match-policies global from-zone guest to-zone trust source-ip 172.16.50.30 destination-ip 10.10.10.20 source-port 50000 destination-port 22 protocol tcp
```

## How to read the result

| Verdict | Meaning |
|---|---|
| Gets through | The config lets the first packet out of an interface. |
| Dropped | The config stops it. The red step says where. |
| Delivered to the firewall | The packet is for the device itself and is allowed in. |
| Can't tell | Something in the config, or outside it, decides this. The step names it. |

Read the caveats. They list what was not evaluated for this packet.

Confirm on the device before you rely on a result. Run **both** forms of the
command. `show security match-policies from-zone ...` does not look at global
policies: it can answer "Default-Policy, deny-all" while a global policy permits
the packet. `show security match-policies global from-zone ...` covers those.
The page prints both, filled in.

## Policies with dynamic-application

A policy with `match dynamic-application` is looked up after the policies
without it, whatever the written order. This was seen on a vSRX (26.2R1) among
global policies. Value `any` counts as a match. Other values give "Can't tell".
The case of a zone policy with it against a global policy without it has not
been measured, so different actions there give "Can't tell".

## Limits

- One packet, the first of a session. No replies, IDP, content security or AppID.
- Firewall filters are named but not evaluated. A filter can drop a packet or
  send it to another routing instance.
- Routes come from the config only: connected and static. Learned routes are not known.
- Interface and link state, ARP, proxy-arp, pool exhaustion and licences are not checked.
- Screens: only `tcp land` can be decided from one packet.
- logical-systems, tenants and packet mode are not walked.
- NAT64, NPTv6, dns-name, wildcard and feed addresses are "Can't tell".
- Only well known `junos-*` applications are built in. Others are "Can't tell".
- Source port translation is not modelled.
- Statements that are not understood are listed with their line numbers.

## Development

No dependencies. Node 22 or later for tests and the build.

```
node build.mjs
node --test tests/
```

`src/junos.js` reads the config, `src/walk.js` walks the packet, `src/ui.js` and
`src/page.html` are the page. `build.mjs` puts them into `index.html`, which is
committed. A test fails if it is stale.

Report vulnerabilities [privately](https://github.com/mechubsec/packetwalk/security/advisories/new),
not in a public issue. See the [security policy](https://github.com/mechubsec/.github/blob/main/SECURITY.md).

Licensed under [MIT](LICENSE).
