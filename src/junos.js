// Text to statements to model. Nothing is silently dropped: what is not understood
// is recorded with its line and marks the object (or area) it sits in as unreliable.

/** Port names Junos accepts in place of numbers. */
const PORT_NAMES = {
  ftp: 21, 'ftp-data': 20, ssh: 22, telnet: 23, smtp: 25, tacacs: 49, domain: 53, tftp: 69, finger: 79,
  http: 80, pop3: 110, ident: 113, nntp: 119, ntp: 123, imap: 143, snmp: 161, snmptrap: 162, bgp: 179,
  ldap: 389, https: 443, syslog: 514, rip: 520, radius: 1812, radacct: 1813,
};

const PROTOCOL_NAMES = {
  icmp: 1, igmp: 2, ipip: 4, tcp: 6, egp: 8, udp: 17, rsvp: 46, gre: 47, esp: 50, ah: 51,
  icmp6: 58, icmpv6: 58, ospf: 89, pim: 103, vrrp: 112, sctp: 132,
};

/** Port number (number or Junos name), or null when unreadable. */
export function portNumber(word) {
  if (/^\d+$/.test(word ?? '')) return Number(word) <= 65535 ? Number(word) : null;
  return Object.hasOwn(PORT_NAMES, word ?? '') ? PORT_NAMES[word] : null;
}

/** IP protocol number (number or name), or null when unreadable. */
export function protocolNumber(word) {
  if (/^\d+$/.test(word ?? '')) return Number(word) <= 255 ? Number(word) : null;
  return Object.hasOwn(PROTOCOL_NAMES, word ?? '') ? PROTOCOL_NAMES[word] : null;
}

function parseV4(text) {
  const match = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(text);
  if (!match || match.slice(1).some((octet) => Number(octet) > 255)) return null;
  return match.slice(1).reduce((value, octet) => (value << 8n) | BigInt(octet), 0n);
}

function parseV6(text) {
  let body = text;
  const tail = /^(.*:)(\d+\.\d+\.\d+\.\d+)$/.exec(body);
  if (tail) {
    const embedded = parseV4(tail[2]);
    if (embedded === null) return null;
    body = `${tail[1]}${(embedded >> 16n).toString(16)}:${(embedded & 0xffffn).toString(16)}`;
  }
  const halves = body.split('::');
  if (halves.length > 2) return null;
  const head = halves[0] ? halves[0].split(':') : [];
  const rest = halves[1] ? halves[1].split(':') : [];
  const missing = 8 - head.length - rest.length;
  if (halves.length === 1 ? missing !== 0 : missing < 1) return null;
  const groups = [...head, ...Array(missing).fill('0'), ...rest];
  if (groups.some((group) => !/^[0-9a-f]{1,4}$/i.test(group))) return null;
  return groups.reduce((value, group) => (value << 16n) | BigInt(`0x${group}`), 0n);
}

/** Parse an IPv4 or IPv6 address into {family, value}, or null. */
export function parseIp(text) {
  if (typeof text !== 'string') return null;
  const family = text.includes(':') ? 6 : 4;
  const value = family === 6 ? parseV6(text) : parseV4(text);
  return value === null ? null : { family, value };
}

/** Parse "address[/length]" into {family, value, length}, or null. */
export function parsePrefix(text) {
  const [address, length, extra] = String(text ?? '').split('/');
  const ip = parseIp(address);
  if (!ip || extra !== undefined) return null;
  const bits = ip.family === 4 ? 32 : 128;
  if (length !== undefined && !(/^\d+$/.test(length) && Number(length) <= bits)) return null;
  return { ...ip, length: length === undefined ? bits : Number(length) };
}

/** True when the address is inside the prefix. */
export function contains(prefix, ip) {
  if (prefix.family !== ip.family) return false;
  const shift = BigInt((ip.family === 4 ? 32 : 128) - prefix.length);
  return prefix.value >> shift === ip.value >> shift;
}

/** Write an address the usual way (RFC 5952 for IPv6). */
export function formatIp({ family, value }) {
  if (family === 4) return [24n, 16n, 8n, 0n].map((shift) => String((value >> shift) & 0xffn)).join('.');
  const groups = Array.from({ length: 8 }, (_, i) => ((value >> BigInt(112 - 16 * i)) & 0xffffn).toString(16));
  let best = { start: 0, length: 1 };
  for (let i = 0; i < 8; i++) {
    let end = i;
    while (end < 8 && groups[end] === '0') end++;
    if (end - i > best.length) best = { start: i, length: end - i };
  }
  if (best.length < 2) return groups.join(':');
  return `${groups.slice(0, best.start).join(':')}::${groups.slice(best.start + best.length).join(':')}`;
}

/** Interface name with its unit; Junos reads a bare name as unit 0. */
export function unitName(name) {
  return name.includes('.') ? name : `${name}.0`;
}

// ---------------------------------------------------------------- statements

const PROMPT = /^\s*[\w.-]+@[\w.-]+(?::[\w./-]+)?[>#%]\s?/;
const NOISE = /^\s*(\{(primary|secondary|master|backup|linecard)[^}]*\}|\[edit[^\]]*\]|---\(more.*\)---|show\s.*)?\s*$/;

/** Turn [ a b ] groups into one statement per member. */
function expandLists(words) {
  const open = words.indexOf('[');
  if (open < 0) return words.includes(']') ? null : [words];
  const close = words.indexOf(']', open);
  if (close <= open + 1 || words.slice(open + 1, close).includes('[')) return null;
  const tails = expandLists(words.slice(close + 1));
  if (!tails) return null;
  return words.slice(open + 1, close).flatMap((member) => tails.map((tail) => [...words.slice(0, open), member, ...tail]));
}

const unquote = (word) => (word.startsWith('"') ? word.slice(1, -1).replace(/\\(.)/g, '$1') : word);

function setStatements(lines) {
  const sets = [];
  const deactivated = [];
  const bad = [];
  lines.forEach((raw, index) => {
    const line = index + 1;
    const text = raw.replace(PROMPT, '').trim();
    if (NOISE.test(text) || text.startsWith('#')) return;
    const words = text.match(/"(?:[^"\\]|\\.)*"|\[|\]|[^\s[\]"]+|"/g) ?? [];
    const verb = words.shift();
    const expanded = words.includes('"') ? null : expandLists(words);
    if ((verb !== 'set' && verb !== 'deactivate') || !expanded || !words.length) {
      bad.push({ line, text });
      return;
    }
    for (const tokens of expanded) {
      (verb === 'set' ? sets : deactivated).push({ tokens: tokens.map(unquote), line, text });
    }
  });
  const used = new Set();
  const live = sets.filter(({ tokens }) => {
    const hits = deactivated.filter((off) => off.tokens.every((word, i) => tokens[i] === word));
    for (const hit of hits) used.add(hit);
    return !hits.length;
  });
  // A deactivate that removes nothing means we did not understand what it switches off.
  const unmatched = deactivated.filter((off) => !used.has(off));
  return { statements: live, unmatched, bad };
}

function curlyStatements(lines) {
  const source = lines.map((raw) => {
    const text = raw.replace(PROMPT, '');
    return NOISE.test(text) ? '' : text;
  }).join('\n');
  const lexer = /\/\*[\s\S]*?\*\/|#[^\n]*|"(?:[^"\\\n]|\\.)*"|[{}[\];]|\n|[^\s{}[\];"]+|"/g;
  const statements = [];
  const bad = [];
  const stack = [];
  let words = [];
  let startLine = 0;
  let line = 1;
  const report = (at) => bad.push({ line: at, text: (lines[at - 1] ?? '').trim() });
  const emit = (path, at) => {
    const off = path.some((frame) => frame.off);
    if (off) return;
    const expanded = expandLists(path.flatMap((frame) => frame.words));
    if (!expanded) return report(at);
    for (const tokens of expanded) statements.push({ tokens: tokens.map(unquote), line: at, text: (lines[at - 1] ?? '').trim() });
  };
  const frameOf = () => {
    let off = false;
    while (['inactive:', 'protect:', 'replace:'].includes(words[0])) off = words.shift() === 'inactive:' || off;
    const frame = { words, off, line: startLine, used: false };
    words = [];
    return frame;
  };
  for (const [token] of source.matchAll(lexer)) {
    if (token === '\n') {
      line++;
    } else if (token.startsWith('/*')) {
      line += token.split('\n').length - 1;
    } else if (token.startsWith('#')) {
      continue;
    } else if (token === '{') {
      if (!words.length) report(line);
      if (stack.length) stack[stack.length - 1].used = true;
      stack.push(frameOf());
    } else if (token === ';') {
      if (!words.length) continue;
      if (stack.length) stack[stack.length - 1].used = true;
      const leaf = frameOf();
      emit([...stack, leaf], leaf.line);
    } else if (token === '}') {
      if (words.length) report(startLine);
      words = [];
      // An empty container ("ge-0/0/0.0 { }") still states that the thing exists.
      if (!stack.length) report(line);
      else if (!stack[stack.length - 1].used) emit(stack, stack[stack.length - 1].line);
      stack.pop();
    } else {
      if (token === '"') report(line);
      if (!words.length) startLine = line;
      words.push(token);
    }
  }
  if (words.length) report(startLine);
  if (stack.length) report(stack[stack.length - 1].line);
  return { statements, unmatched: [], bad };
}

/** Read either format into {statements: [{tokens, line, text}], unmatched, bad}. */
export function statementsOf(text) {
  const lines = String(text).replace(/\r/g, '').split('\n');
  const isSet = lines.some((raw) => /^\s*(set|deactivate)\s/.test(raw.replace(PROMPT, '')));
  return isSet ? setStatements(lines) : curlyStatements(lines);
}

// ---------------------------------------------------------------- model

const words = (text) => new Set(text.split(' '));

const TOP_IGNORED = words('version groups system chassis services snmp forwarding-options policy-options class-of-service firewall access event-options poe vlans switch-options ethernet-switching-options virtual-chassis wlan accounting-options smtp multi-chassis bridge-domains dynamic-profiles schedulers');
const SECURITY_IGNORED = words('alg application-firewall application-tracking idp utm ike pki log certificates authentication-key-chains dynamic-address dynamic-application dynamic-vpn flow gprs group-vpn intelligence intrusion-prevention ssh-known-hosts softwires tcp-encap traceoptions user-identification advanced-anti-malware metadata-streaming forwarding-process resource-manager analysis datapath-debug macsec advance-policy-based-routing security-intelligence anti-virus content-security web-filtering cloud ngfw l3vpn remote-access lsys-profile tenant-profile');
const INTERFACE_IGNORED = words('description mtu vlan-tagging flexible-vlan-tagging native-vlan-id encapsulation gigether-options ether-options redundant-ether-options fabric-options aggregated-ether-options optics-options serial-options t1-options dsl-options cellular-options poe ppp-options speed link-mode duplex auto-negotiation no-auto-negotiation per-unit-scheduler hierarchical-scheduler traps no-traps framing hold-time');
const UNIT_IGNORED = words('description vlan-id vlan-tags traps no-traps bandwidth encapsulation point-to-point multipoint accept-source-mac per-session-scheduler hold-time proxy-arp arp-resp inner-vlan-id vlan-id-list');
const FAMILY_IGNORED = words('mtu sampling no-redirects tcp-mss policer accounting targeted-broadcast no-neighbor-learn dad-disable nd6-stale-time dad-attempts');
const NEGOTIATED = words('dhcp dhcp-client dhcpv6-client negotiate-address');
const ROUTING_IGNORED = words('router-id autonomous-system forwarding-table graceful-restart nonstop-routing traceoptions ppm');
const ROUTE_FLAGS = words('no-readvertise readvertise retain install passive active no-resolve');
const ROUTE_VALUES = words('metric tag community color as-path');
const NAT_IGNORED = words('proxy-arp proxy-ndp traceoptions address-persistent port-randomization interface pool-utilization-alarm pool-default-port-range pool-default-twin-port-range session-persistence-scan port-round-robin port-scaling-enlargement natv6v4 allow-overlapping-pools');
const SOURCE_POOL_IGNORED = words('port overflow-pool address-pooling address-persistent address-shared description host-address-base');
const DYNAMIC_PROTOCOLS = words('bgp ospf ospf3 isis rip ripng');

/** Get or create an entry in a name-keyed table with no inherited keys. */
const entry = (table, name, make) => (table[name] ??= make());
const table = () => Object.create(null);

const newInterface = () => ({ addresses: [], virtual: [], families: table(), filters: [], disabled: false, dhcp: false, configured: false, broken: [] });
const newZone = () => ({ interfaces: table(), hostInbound: null, screen: null, book: newBook(), lines: [], broken: [], apbr: [] });
const newBook = () => ({ addresses: table(), sets: table(), attach: [], broken: [] });
const newRule = (name) => ({ name, match: table(), then: {}, lines: [], broken: [] });
const newApp = () => ({ terms: table(), broken: [], lines: [] });
const newHostInbound = () => ({ services: [], protocols: [] });

function newModel() {
  return {
    unsupported: null,
    notUnderstood: [],
    applyGroups: [],
    interfaces: table(),
    zones: table(),
    managementInterfaces: table(),
    screens: table(),
    books: table(),
    policies: { pairs: table(), global: [], defaultAction: 'deny', defaultLines: [] },
    applications: table(),
    applicationSets: table(),
    nat: { source: { pools: table(), ruleSets: table() }, destination: { pools: table(), ruleSets: table() }, static: { pools: table(), ruleSets: table() } },
    routes: [],
    instanceOf: table(),
    dynamic: [],
    inet6Mode: null,
    serviceCustomPort: false,
  };
}

/** Record a statement we cannot interpret. `scope` says what it makes unreliable. */
function lost(context, scope) {
  context.model.notUnderstood.push({ line: context.line, text: context.text, scope });
}

/** Mark an object unreliable and record why. */
function spoil(context, object) {
  object.broken.push(context.line);
  lost(context, 'object');
}

function addInterfaceStatement(context, tokens) {
  const { model, line } = context;
  const [rawName, ...rest] = tokens;
  if (rawName === 'traceoptions') return;
  if (rawName === 'interface-range') return lost(context, 'interfaces');
  const unit = rest[0] === 'unit' ? rest[1] : null;
  const name = unit === null ? rawName : `${rawName}.${unit}`;
  const body = unit === null ? rest : rest.slice(2);
  const port = entry(model.interfaces, name, newInterface);
  port.configured = true;
  const [key, ...args] = body;
  if (key === undefined) return;
  if (key === 'disable') { port.disabled = true; port.disabledLine = line; return; }
  if (unit === null) {
    if (!INTERFACE_IGNORED.has(key)) spoil(context, port);
    return;
  }
  if (key === 'pppoe-options') { model.dynamic.push('PPPoE on an interface'); return; }
  if (key !== 'family') {
    if (!UNIT_IGNORED.has(key)) spoil(context, port);
    return;
  }
  const [family, option, ...values] = args;
  if (family !== 'inet' && family !== 'inet6') return;
  port.families[family] = true;
  if (option === undefined || FAMILY_IGNORED.has(option)) return;
  if (NEGOTIATED.has(option)) {
    port.dhcp = true;
    model.dynamic.push('DHCP or a negotiated address on an interface');
    return;
  }
  if (option === 'filter' || option === 'rpf-check') {
    port.filters.push({ text: option === 'filter' ? values.join(' ') : 'rpf-check', line });
    return;
  }
  if (option !== 'address') return spoil(context, port);
  const prefix = parsePrefix(values[0]);
  if (!prefix || (prefix.family === 4) !== (family === 'inet')) return spoil(context, port);
  let address = port.addresses.find((known) => known.value === prefix.value && known.family === prefix.family);
  if (!address) port.addresses.push(address = { ...prefix, primary: false, lines: [] });
  address.lines.push(line);
  const flag = values[1];
  if (flag === 'primary') address.primary = true;
  else if (flag === 'vrrp-group' || flag === 'vrrp-inet6-group') {
    if (!String(values[3]).startsWith('virtual')) return;
    const virtual = parseIp(values[4]);
    if (virtual) port.virtual.push({ ...virtual, line });
  } else if (flag !== undefined && !['preferred', 'arp', 'ndp', 'broadcast', 'web-authentication', 'master-only'].includes(flag)) {
    spoil(context, port);
  }
}

function addBookStatement(context, book, tokens) {
  const [kind, name, ...args] = tokens;
  if (kind === 'description') return;
  if (kind === 'attach' && name === 'zone' && args.length === 1) { book.attach.push(args[0]); return; }
  if (kind === 'address' && name !== undefined) {
    const address = entry(book.addresses, name, () => ({ type: null, lines: [], broken: [] }));
    address.lines.push(context.line);
    const [first, second, third, fourth] = args;
    if (first === undefined || first === 'description') return;
    if (first === 'dns-name' || first === 'wildcard-address') { address.type = first; return; }
    if (first === 'range-address') {
      const low = parseIp(second?.split('/')[0]);
      const high = parseIp(fourth?.split('/')[0]);
      if (!low || !high || third !== 'to' || low.family !== high.family) return spoil(context, address);
      Object.assign(address, { type: 'range', low, high });
      return;
    }
    const prefix = parsePrefix(first);
    if (!prefix || second !== undefined || address.type) return spoil(context, address);
    Object.assign(address, { type: 'prefix', prefix });
    return;
  }
  if (kind === 'address-set' && name !== undefined) {
    const set = entry(book.sets, name, () => ({ members: [], lines: [], broken: [] }));
    set.lines.push(context.line);
    const [type, member] = args;
    if (type === undefined || type === 'description') return;
    if ((type !== 'address' && type !== 'address-set') || member === undefined) return spoil(context, set);
    set.members.push({ type, name: member });
    return;
  }
  spoil(context, book);
}

function addHostInbound(context, target, tokens) {
  const [group, name, flag] = tokens;
  if (group === undefined) return;
  const list = group === 'system-services' ? target.services : group === 'protocols' ? target.protocols : null;
  if (!list) return lost(context, 'zones');
  if (name === undefined) return;
  if (flag !== undefined && flag !== 'except') return lost(context, 'zones');
  list.push({ name, except: flag === 'except', line: context.line });
}

function addZoneStatement(context, tokens) {
  const { model, line } = context;
  const [kind, name, key, ...args] = tokens;
  if (kind === 'functional-zone') {
    if (tokens[1] === 'management' && tokens[2] === 'interfaces') model.managementInterfaces[unitName(tokens[3] ?? '')] = true;
    return;
  }
  if (kind !== 'security-zone' || name === undefined) return lost(context, 'zones');
  const zone = entry(model.zones, name, newZone);
  zone.lines.push(line);
  if (key === undefined) return;
  if (['description', 'tcp-rst', 'application-tracking', 'source-identity-log', 'unified-access-control', 'enable-reverse-reroute'].includes(key)) return;
  if (key === 'screen') { zone.screen = { name: args[0], line }; return; }
  if (key === 'host-inbound-traffic') return addHostInbound(context, zone.hostInbound ??= newHostInbound(), args);
  if (key === 'address-book') return addBookStatement(context, zone.book, args);
  if (key.startsWith('advance-policy-based-routing')) { zone.apbr.push(line); return; }
  if (key === 'interfaces' && args[0] !== undefined) {
    const [port, sub, ...more] = args;
    if (port === 'all') return spoil(context, zone);
    const member = entry(zone.interfaces, unitName(port), () => ({ hostInbound: null, lines: [] }));
    member.lines.push(line);
    if (sub === 'host-inbound-traffic') addHostInbound(context, member.hostInbound ??= newHostInbound(), more);
    else if (sub !== undefined) spoil(context, zone);
    return;
  }
  spoil(context, zone);
}

const MATCH_LISTS = words('source-address destination-address application from-zone to-zone dynamic-application source-identity url-category source-end-user-profile');
const EXCLUSIONS = words('source-address-excluded destination-address-excluded');

/** The body of a policy, after its name. One statement may carry several criteria. */
function addPolicyBody(context, rule, tokens) {
  rule.lines.push(context.line);
  let at = 0;
  let section = null;
  while (at < tokens.length) {
    const word = tokens[at++];
    if (word === 'match' || word === 'then') { section = word; continue; }
    if (word === 'description' && section === null) { at++; continue; }
    if (word === 'scheduler-name') { rule.scheduler = tokens[at++]; continue; }
    if (section === 'match' && EXCLUSIONS.has(word)) { rule.match[word] = true; continue; }
    if (section === 'match' && MATCH_LISTS.has(word) && at < tokens.length) {
      const list = (rule.match[word] ??= []);
      if (!list.includes(tokens[at])) list.push(tokens[at]);
      at++;
      continue;
    }
    if (section === 'then') {
      if (word === 'permit' || word === 'deny' || word === 'reject') {
        if (rule.then.action && rule.then.action !== word) rule.then.conflict = true;
        rule.then.action = word;
        const [option, value] = tokens.slice(at);
        if (word === 'permit' && option !== undefined) {
          if (option === 'application-services') rule.then.services = true;
          else if (option === 'tunnel') rule.then.tunnel = true;
          else if (option === 'firewall-authentication') rule.then.authentication = true;
          else if (option === 'destination-address' && (value === 'drop-translated' || value === 'drop-untranslated')) rule.then[value] = true;
          else return spoil(context, rule);
          return;
        }
        if (word !== 'permit' && option !== undefined && option !== 'application-services' && option !== 'profile' && option !== 'ssl-proxy') return spoil(context, rule);
        return;
      }
      if (word === 'log' || word === 'count') return;
    }
    return spoil(context, rule);
  }
}

function ruleNamed(list, name) {
  let rule = list.find((known) => known.name === name);
  if (!rule) list.push(rule = newRule(name));
  return rule;
}

function addPolicyStatement(context, tokens) {
  const { model, line } = context;
  const [first, ...rest] = tokens;
  if (first === 'from-zone' && rest[1] === 'to-zone' && rest[3] === 'policy' && rest[4] !== undefined) {
    const [from, , to, , name, ...body] = rest;
    if (from === 'any' || to === 'any') return lost(context, 'policies');
    const list = entry(model.policies.pairs, `${from} ${to}`, () => []);
    return addPolicyBody(context, ruleNamed(list, name), body);
  }
  if (first === 'global' && rest[0] === 'policy' && rest[1] !== undefined) {
    return addPolicyBody(context, ruleNamed(model.policies.global, rest[1]), rest.slice(2));
  }
  if (first === 'default-policy' && (rest[0] === 'permit-all' || rest[0] === 'deny-all')) {
    model.policies.defaultAction = rest[0] === 'permit-all' ? 'permit' : 'deny';
    model.policies.defaultLines = [line];
    return;
  }
  if (['policy-rematch', 'stats', 'traceoptions', 'pre-id-default-policy'].includes(first)) return;
  lost(context, 'policies');
}

function addApplicationFields(context, app, term, tokens) {
  for (let at = 0; at < tokens.length; at += 2) {
    const [key, value] = [tokens[at], tokens[at + 1]];
    if (value === undefined) return spoil(context, app);
    if (['description', 'inactivity-timeout', 'application-protocol', 'alg'].includes(key)) continue;
    if (key === 'protocol') {
      const number = protocolNumber(value);
      if (number === null || (term.protocol ?? number) !== number) return spoil(context, app);
      term.protocol = number;
    } else if (key === 'destination-port' || key === 'source-port') {
      const whole = portNumber(value);
      const [low, high = low] = whole === null && value.split('-').length === 2 ? value.split('-').map(portNumber) : [whole];
      const field = key === 'source-port' ? 'sport' : 'dport';
      if (low === null || high === null || term[field]) return spoil(context, app);
      term[field] = [low, high];
    } else if (key === 'icmp-type' || key === 'icmp6-type') {
      const named = { 'echo-request': key === 'icmp-type' ? 8 : 128, 'echo-reply': key === 'icmp-type' ? 0 : 129 }[value];
      const type = named ?? (/^\d+$/.test(value) ? Number(value) : null);
      if (type === null) return spoil(context, app);
      term.icmpType = type;
    } else if (key === 'icmp-code' || key === 'icmp6-code') {
      if (!/^\d+$/.test(value)) return spoil(context, app);
      term.icmpCode = Number(value);
    } else {
      return spoil(context, app);
    }
  }
}

function addApplicationStatement(context, tokens) {
  const { model, line } = context;
  const [kind, name, ...rest] = tokens;
  if (kind === 'application' && name !== undefined) {
    const app = entry(model.applications, name, newApp);
    app.lines.push(line);
    const inTerm = rest[0] === 'term';
    if (inTerm && rest[1] === undefined) return spoil(context, app);
    const term = entry(app.terms, inTerm ? `term ${rest[1]}` : '', () => ({}));
    return addApplicationFields(context, app, term, inTerm ? rest.slice(2) : rest);
  }
  if (kind === 'application-set' && name !== undefined) {
    const set = entry(model.applicationSets, name, () => ({ members: [], lines: [], broken: [] }));
    set.lines.push(line);
    const [type, member] = rest;
    if (type === undefined || type === 'description') return;
    if ((type !== 'application' && type !== 'application-set') || member === undefined) return spoil(context, set);
    set.members.push(member);
    return;
  }
  lost(context, 'global');
}

/** "N" or "N to M" starting at tokens[at]; returns [range, next] or null. */
function portRange(tokens, at) {
  const low = portNumber(tokens[at]);
  if (tokens[at + 1] !== 'to') return low === null ? null : [[low, low], at + 1];
  const high = portNumber(tokens[at + 2]);
  return low === null || high === null ? null : [[low, high], at + 3];
}

/** `routing-instance default` is the main one, which show output calls master. */
const natInstance = (name) => (name === 'default' ? 'master' : name);

const NAT_CRITERIA = words('source-address source-address-name destination-address destination-address-name destination-port source-port protocol application');

/** Junos static NAT matches addresses and ports only. */
const NOT_STATIC = words('protocol application');

function addNatMatch(context, kind, rule, tokens) {
  let at = 0;
  while (at < tokens.length) {
    const key = tokens[at++];
    if (!NAT_CRITERIA.has(key) || (kind === 'static' && NOT_STATIC.has(key)) || at >= tokens.length) return spoil(context, rule);
    const list = (rule.match[key] ??= []);
    if (key === 'destination-port' || key === 'source-port') {
      const range = portRange(tokens, at);
      if (!range) return spoil(context, rule);
      list.push(range[0]);
      at = range[1];
      continue;
    }
    const raw = tokens[at++];
    const value = key === 'protocol' ? protocolNumber(raw) : key.endsWith('-address') ? parsePrefix(raw) : raw;
    if (value === null) return spoil(context, rule);
    list.push(value);
  }
}

function addNatThen(context, kind, rule, tokens) {
  const { then } = rule;
  const [action, ...args] = tokens;
  const set = (value) => {
    if (then.type && then.type !== value) then.type = 'conflict';
    else then.type = value;
  };
  if (action !== `${kind}-nat`) return spoil(context, rule);
  const [what, value, ...more] = args;
  if (what === undefined) return;
  if (kind !== 'static') {
    if (what === 'off') return set('off');
    if (what === 'pool' && value !== undefined) {
      if (then.pool && then.pool !== value) return spoil(context, rule);
      then.pool = value;
      if (more.length && more[0] !== 'persistent-nat') return spoil(context, rule);
      return set('pool');
    }
    if (kind === 'source' && what === 'interface') {
      if (value !== undefined && value !== 'persistent-nat') return spoil(context, rule);
      return set('interface');
    }
    return spoil(context, rule);
  }
  if (what === 'inet' || what === 'nptv6-prefix') { then.unsimulated = what; return set(what); }
  if (what !== 'prefix' && what !== 'prefix-name') return spoil(context, rule);
  set(what);
  let at = 1;
  while (at < args.length) {
    const word = args[at++];
    if (word === 'routing-instance' && at < args.length) then.instance = natInstance(args[at++]);
    else if (word === 'mapped-port') {
      const range = portRange(args, at);
      if (!range) return spoil(context, rule);
      then.mappedPort = range[0];
      at = range[1];
    } else if (what === 'prefix-name' && !then.name) then.name = word;
    else if (what === 'prefix' && !then.prefix && parsePrefix(word)) then.prefix = parsePrefix(word);
    else return spoil(context, rule);
  }
}

function addNatPool(context, kind, pool, tokens) {
  const [key, ...args] = tokens;
  if (key === undefined || key === 'description') return;
  pool.lines.push(context.line);
  if (key === 'routing-instance' && args.length === 1) { pool.instance = natInstance(args[0]); return; }
  if (key !== 'address') {
    if (!(kind === 'source' && SOURCE_POOL_IGNORED.has(key))) spoil(context, pool);
    return;
  }
  let at = 0;
  while (at < args.length) {
    const word = args[at++];
    if (word === 'port' && kind === 'destination') {
      const port = portNumber(args[at++]);
      if (port === null) return spoil(context, pool);
      pool.port = port;
    } else if (word === 'to') {
      if (args[at] === 'address') at++;
      const high = parsePrefix(args[at++]);
      if (!high) return spoil(context, pool);
      pool.rangeTo = high;
    } else {
      const prefix = parsePrefix(word);
      if (!prefix) return spoil(context, pool);
      if (!pool.addresses.some((known) => known.value === prefix.value && known.length === prefix.length)) pool.addresses.push(prefix);
    }
  }
}

function addNatStatement(context, tokens) {
  const { model, line } = context;
  const [kind, section, name, ...rest] = tokens;
  if (NAT_IGNORED.has(kind)) return;
  if (!Object.hasOwn(model.nat, kind)) return lost(context, 'nat');
  if (NAT_IGNORED.has(section)) return;
  if (section === 'pool' && name !== undefined) {
    const pool = entry(model.nat[kind].pools, name, () => ({ addresses: [], lines: [], broken: [] }));
    return addNatPool(context, kind, pool, rest);
  }
  if (section !== 'rule-set' || name === undefined) return lost(context, 'nat');
  const ruleSet = entry(model.nat[kind].ruleSets, name, () => ({ name, from: [], to: [], rules: [], broken: [] }));
  const [key, ...args] = rest;
  if (key === 'description' || key === undefined) return;
  if (key === 'from' || key === 'to') {
    const [type, value] = args;
    if (!['interface', 'zone', 'routing-instance'].includes(type) || value === undefined || (key === 'to' && kind !== 'source')) return spoil(context, ruleSet);
    ruleSet[key].push({ type, name: type === 'interface' ? unitName(value) : value, line });
    return;
  }
  if (key !== 'rule' || args[0] === undefined) return spoil(context, ruleSet);
  const rule = ruleNamed(ruleSet.rules, args[0]);
  rule.lines.push(line);
  const [part, ...body] = args.slice(1);
  if (part === undefined || part === 'description') return;
  if (part === 'match') return addNatMatch(context, kind, rule, body);
  if (part === 'then') return addNatThen(context, kind, rule, body);
  spoil(context, rule);
}

function addScreenStatement(context, tokens) {
  const { model, line } = context;
  const [kind, name, ...rest] = tokens;
  if (kind === 'traceoptions' || kind === 'trap') return;
  if (kind !== 'ids-option' || name === undefined) return lost(context, 'screen');
  const screen = entry(model.screens, name, () => ({ land: false, alarmOnly: false, others: [], lines: [] }));
  if (rest[0] === 'tcp' && rest[1] === 'land') { screen.land = true; screen.lines.push(line); }
  else if (rest[0] === 'alarm-without-drop') { screen.alarmOnly = true; screen.lines.push(line); }
  else if (rest.length && rest[0] !== 'description') {
    const label = rest.slice(0, 2).filter((word) => !/^\d+$/.test(word)).join(' ');
    if (!screen.others.includes(label)) screen.others.push(label);
  }
}

function addSecurityStatement(context, tokens) {
  const { model } = context;
  const [section, ...rest] = tokens;
  if (section === 'zones') return rest.length ? addZoneStatement(context, rest) : undefined;
  if (section === 'policies') return rest.length ? addPolicyStatement(context, rest) : undefined;
  if (section === 'nat') return rest.length ? addNatStatement(context, rest) : undefined;
  if (section === 'screen') return rest.length ? addScreenStatement(context, rest) : undefined;
  if (section === 'address-book') {
    if (rest[0] === undefined) return;
    return addBookStatement(context, entry(model.books, rest[0], newBook), rest.slice(1));
  }
  if (section === 'ipsec') {
    if (rest.includes('traffic-selector')) model.dynamic.push('IPsec traffic selectors');
    return;
  }
  if (section === 'forwarding-options') {
    const [family, name, mode, value] = rest;
    if (family !== 'family' || mode !== 'mode') return;
    if (name === 'inet6') model.inet6Mode = value;
    if (name === 'inet' && value === 'packet-based') model.unsupported = 'This config sets packet mode, where there are no zones or policies. packetwalk only walks flow mode.';
    return;
  }
  if (!SECURITY_IGNORED.has(section)) lost(context, 'global');
}

function addRouteStatement(context, instance, family, tokens) {
  const { model, line } = context;
  const [destination, ...rest] = tokens;
  const prefix = parsePrefix(destination);
  if (!prefix || (prefix.family === 4) !== (family === 'inet')) return lost(context, 'routing');
  let route = model.routes.find((known) => known.instance === instance && known.prefix.family === prefix.family
    && known.prefix.value === prefix.value && known.prefix.length === prefix.length);
  if (!route) model.routes.push(route = { instance, prefix, text: destination, preference: 5, metric: 0, hops: [], qualified: [], action: null, table: null, lines: [], broken: [] });
  route.lines.push(line);
  const hopNamed = (list, name) => {
    let hop = list.find((known) => known.name === name);
    if (!hop) list.push(hop = { name, line });
    return hop;
  };
  let at = 0;
  while (at < rest.length) {
    const key = rest[at++];
    if (ROUTE_FLAGS.has(key)) continue;
    if (ROUTE_VALUES.has(key) && at < rest.length) {
      if (key === 'metric') route.metric = Number(rest[at]);
      at++;
    } else if (key === 'discard' || key === 'reject') route.action = key;
    else if (key === 'preference' && /^\d+$/.test(rest[at])) route.preference = Number(rest[at++]);
    else if (key === 'next-hop' && at < rest.length) hopNamed(route.hops, rest[at++]);
    else if (key === 'next-table' && at < rest.length) route.table = rest[at++];
    else if (key === 'qualified-next-hop' && at < rest.length) {
      const hop = hopNamed(route.qualified, rest[at++]);
      while (at < rest.length) {
        const [option, value] = [rest[at++], rest[at++]];
        if (option === 'preference' && /^\d+$/.test(value)) hop.preference = Number(value);
        else if (option === 'metric') hop.metric = Number(value);
        else if (option === 'interface') hop.via = unitName(value ?? '');
        else return spoil(context, route);
      }
    } else return spoil(context, route);
  }
}

function addRoutingStatement(context, instance, tokens) {
  const [first, ...rest] = tokens;
  if (first === undefined || ROUTING_IGNORED.has(first)) return;
  if (first === 'static') {
    if (rest[0] === 'route') return addRouteStatement(context, instance, 'inet', rest.slice(1));
    return rest.length ? lost(context, 'routing') : undefined;
  }
  if (first === 'rib') {
    const [ribName, section, route, ...body] = rest;
    const named = /^(?:(.+)\.)?(inet6?)\.0$/.exec(ribName ?? '');
    if (named && section === 'static' && route === 'route') return addRouteStatement(context, named[1] ?? instance, named[2], body);
  }
  lost(context, 'routing');
}

function noteProtocols(context, tokens) {
  if (DYNAMIC_PROTOCOLS.has(tokens[0])) context.model.dynamic.push(tokens[0].toUpperCase());
}

function addInstanceStatement(context, tokens) {
  const { model } = context;
  const [name, key, ...rest] = tokens;
  if (name === undefined || key === undefined) return;
  if (key === 'interface' && rest[0] !== undefined) { model.instanceOf[unitName(rest[0])] = name; return; }
  if (key === 'routing-options') return addRoutingStatement(context, name, rest);
  if (key === 'protocols') return noteProtocols(context, rest);
  if (key === 'vrf-target' || key === 'vrf-import') { model.dynamic.push('VRF route import'); return; }
  if (key === 'instance-type') {
    if (!['virtual-router', 'vrf', 'forwarding', 'no-forwarding'].includes(rest[0])) lost(context, 'routing');
    return;
  }
  if (!['description', 'route-distinguisher', 'vrf-export', 'vrf-table-label'].includes(key)) lost(context, 'routing');
}

/** Keywords after which the next word is somebody's name or a value, not a statement. */
const NAMES_FOLLOW = words('address address-set application application-set policy rule rule-set pool term security-zone ids-option address-book description scheduler-name screen zone from-zone to-zone source-address destination-address source-address-name destination-address-name prefix-name');

/** True when `keyword` stands where a directive can, followed by at most `most` words. */
const directive = (tokens, keyword, most) => tokens.some((word, i) => word === keyword
  && i < tokens.length - 1 && i >= tokens.length - 1 - most && !NAMES_FOLLOW.has(tokens[i - 1]));

function addStatement(context, tokens) {
  const { model, line } = context;
  const [top, ...rest] = tokens;
  if (directive(tokens, 'apply-groups', 1) || directive(tokens, 'apply-groups-except', 1)) {
    if (top !== 'groups') model.applyGroups.push(line);
    return;
  }
  if (top === 'groups' || directive(tokens, 'apply-macro', 3)) return;
  if (top === 'logical-systems' || top === 'tenants') {
    model.unsupported = `This config uses ${top} (line ${line}). packetwalk does not walk those.`;
    return;
  }
  if (top === 'security') return addSecurityStatement(context, rest);
  if (top === 'interfaces') return rest.length ? addInterfaceStatement(context, rest) : undefined;
  if (top === 'applications') return rest.length ? addApplicationStatement(context, rest) : undefined;
  if (top === 'routing-options') return addRoutingStatement(context, 'master', rest);
  if (top === 'routing-instances') return addInstanceStatement(context, rest);
  if (top === 'protocols') return noteProtocols(context, rest);
  if (top === 'system') {
    if (rest[0] === 'services' && rest.includes('port')) model.serviceCustomPort = true;
    return;
  }
  if (!TOP_IGNORED.has(top)) lost(context, 'global');
}

/** Scope of a statement we could not even read, from the words it does contain. */
function scopeOf(tokens) {
  if (tokens[0] === 'security') return ['zones', 'policies', 'nat', 'screen'].includes(tokens[1]) ? tokens[1] : 'global';
  if (tokens[0] === 'interfaces') return 'interfaces';
  if (tokens[0] === 'routing-options' || tokens[0] === 'routing-instances') return 'routing';
  return 'global';
}

/** Policies or NAT rule-sets naming a zone that does not exist would otherwise be skipped silently. */
function findUndefinedZones(model, lines) {
  if (!Object.keys(model.zones).length) return;
  const missing = (name) => name !== 'any' && name !== 'junos-host' && !model.zones[name];
  const report = (line, scope) => model.notUnderstood.push({ line, text: (lines[line - 1] ?? '').trim(), scope });
  for (const [pair, rules] of Object.entries(model.policies.pairs)) {
    if (pair.split(' ').some(missing)) report(rules[0].lines[0], 'policies');
  }
  for (const rule of model.policies.global) {
    if ([...(rule.match['from-zone'] ?? []), ...(rule.match['to-zone'] ?? [])].some(missing)) report(rule.lines[0], 'policies');
  }
  for (const kind of Object.values(model.nat)) {
    for (const set of Object.values(kind.ruleSets)) {
      for (const end of [...set.from, ...set.to]) if (end.type === 'zone' && missing(end.name)) report(end.line, 'nat');
    }
  }
}

/** Parse a pasted Junos config (display set or curly) into the model walk() reads. */
export function parse(text) {
  const model = newModel();
  const { statements, unmatched, bad } = statementsOf(text);
  for (const { tokens, line, text: source } of statements) addStatement({ model, line, text: source }, tokens);
  for (const off of unmatched) model.notUnderstood.push({ line: off.line, text: off.text, scope: scopeOf(off.tokens) });
  for (const problem of bad) model.notUnderstood.push({ ...problem, scope: 'global' });
  findUndefinedZones(model, text.split('\n'));
  model.notUnderstood.sort((a, b) => a.line - b.line);
  const known = statements.some(({ tokens }) => ['security', 'interfaces', 'applications', 'routing-options', 'routing-instances', 'logical-systems', 'tenants'].includes(tokens[0]));
  if (!model.unsupported && !known) model.unsupported = 'No Junos security, interface or routing statements found. Paste the output of "show configuration" (curly or | display set).';
  return model;
}

/** Ingress picker entries. A choice the config no longer has is kept, so the walk can say so. */
export function ingressChoices(model, chosen) {
  const names = Object.values(model.zones).flatMap((zone) => Object.keys(zone.interfaces));
  const choices = [{ value: '', label: 'auto' }, ...names.map((name) => ({ value: name, label: name }))];
  if (chosen && !names.includes(chosen)) choices.push({ value: chosen, label: `${chosen} (not in this config)` });
  return choices;
}
