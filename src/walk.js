// The first packet of a new session, in Junos order. Pure: no DOM, no I/O.
// Every test is three-valued. 'unknown' never becomes 'yes' or 'no' by default.

import { PREDEFINED_APPS, SYSTEM_SERVICES, HOST_PROTOCOLS } from './apps.js';
import { parseIp, contains, formatIp, unitName } from './junos.js';

const YES = { state: 'yes' };
const NO = { state: 'no' };
const unsure = (why) => ({ state: 'unknown', why });
const truth = (value) => (value ? YES : NO);

/** OR over three-valued results. */
const anyOf = (results) => results.find((r) => r.state === 'yes') ?? results.find((r) => r.state === 'unknown') ?? NO;
/** AND over three-valued results. */
const allOf = (results) => results.find((r) => r.state === 'no') ?? results.find((r) => r.state === 'unknown') ?? YES;
const negate = (result) => (result.state === 'unknown' ? result : truth(result.state === 'no'));

const STAGES = ['arrives', 'screen', 'dnat', 'route', 'policy', 'snat', 'egress'];
const MANAGEMENT = /^(fxp|em|me)\d/;

// ---------------------------------------------------------------- applications

function termMatch(term, packet) {
  if (term.protocol === undefined) return unsure('an application term has no protocol');
  if (term.protocol !== packet.number) return NO;
  if (term.dport && !(packet.destPort >= term.dport[0] && packet.destPort <= term.dport[1])) return NO;
  if (term.sport && !(packet.sourcePort >= term.sport[0] && packet.sourcePort <= term.sport[1])) return NO;
  if (term.icmpType !== undefined && term.icmpType !== (packet.number === 58 ? 128 : 8)) return NO;
  return truth(!term.icmpCode);
}

function appMatch(model, name, packet, sets = new Map()) {
  if (name === 'any') return YES;
  if (Object.hasOwn(PREDEFINED_APPS, name)) return anyOf(PREDEFINED_APPS[name].map((term) => termMatch(term, packet)));
  const app = model.applications[name];
  if (app) {
    if (app.broken.length) return unsure(`application ${name} has a statement that is not understood`);
    const terms = Object.values(app.terms).filter((term) => Object.keys(term).length);
    if (!terms.length) return unsure(`application ${name} has no protocol`);
    return anyOf(terms.map((term) => termMatch(term, packet)));
  }
  const set = model.applicationSets[name];
  if (!set) return unsure(`application ${name} is not defined here`);
  // `sets` holds each finished set's result; null means still open, so meeting it again is a loop.
  if (sets.get(name)) return sets.get(name);
  if (set.broken.length || sets.has(name)) return unsure(`application-set ${name} cannot be read`);
  sets.set(name, null);
  const result = anyOf(set.members.map((member) => appMatch(model, member, packet, sets)));
  sets.set(name, result);
  return result;
}

// ---------------------------------------------------------------- addresses

function bookMatch(book, name, ip, sets = new Map()) {
  const address = book.addresses[name];
  if (address) {
    if (address.broken.length) return unsure(`address ${name} has a statement that is not understood`);
    if (address.type === 'prefix') return truth(contains(address.prefix, ip));
    if (address.type === 'range') return truth(address.low.family === ip.family && ip.value >= address.low.value && ip.value <= address.high.value);
    return unsure(`address ${name} is a ${address.type ?? 'n entry with no value'}, which cannot be checked here`);
  }
  const set = book.sets[name];
  if (sets.get(name)) return sets.get(name);
  if (set.broken.length || sets.has(name)) return unsure(`address-set ${name} cannot be read`);
  sets.set(name, null);
  const result = anyOf(set.members.map((member) => (book.addresses[member.name] || book.sets[member.name]
    ? bookMatch(book, member.name, ip, sets)
    : unsure(`address ${member.name} in set ${name} is not defined here`))));
  sets.set(name, result);
  return result;
}

/** Match an address name against the first of the given books that defines it. */
function addressMatch(books, name, ip) {
  if (name === 'any') return YES;
  if (name === 'any-ipv4') return truth(ip.family === 4);
  if (name === 'any-ipv6') return truth(ip.family === 6);
  if (books.some((book) => book.broken.length)) return unsure('the address book has a statement that is not understood');
  const book = books.find((candidate) => candidate.addresses[name] || candidate.sets[name]);
  return book ? bookMatch(book, name, ip) : unsure(`address ${name} is not defined here`);
}

function booksFor(model, zoneName) {
  const attached = Object.entries(model.books).filter(([name, book]) => name !== 'global' && book.attach.includes(zoneName)).map(([, book]) => book);
  const zoneBook = model.zones[zoneName]?.book;
  return [zoneBook, ...attached, model.books.global].filter(Boolean);
}

// ---------------------------------------------------------------- policy

function policyMatch(model, rule, context) {
  if (rule.broken.length) return unsure('it has a statement that is not understood');
  const { match } = rule;
  if (!match['source-address'] || !match['destination-address'] || !match.application) {
    return unsure('it does not name a source address, destination address and application');
  }
  const side = (key, books, ip) => {
    const result = anyOf(match[key].map((name) => addressMatch(books, name, ip)));
    return match[`${key}-excluded`] ? negate(result) : result;
  };
  const dynamic = match['dynamic-application'];
  return allOf([
    side('source-address', context.sourceBooks, context.packet.source),
    side('destination-address', context.destBooks, context.packet.dest),
    anyOf(match.application.map((name) => appMatch(model, name, context.packet))),
    rule.scheduler ? unsure(`it only applies on schedule ${rule.scheduler}`) : YES,
    !dynamic || dynamic.includes('any') ? YES : unsure('it matches a dynamic-application, which the first packet cannot show'),
    match['source-identity'] ? unsure('it matches a source-identity') : YES,
    match['url-category'] ? unsure('it matches a url-category') : YES,
    match['source-end-user-profile'] ? unsure('it matches a source-end-user-profile') : YES,
  ]);
}

/** What the policy does to this packet: permit, tunnel, deny, reject or unknown. */
function policyAction({ then }, translated) {
  if (!then.action || then.conflict || then.authentication) return 'unknown';
  if (then.action !== 'permit') return then.action;
  if (then['drop-translated'] && translated) return 'deny';
  if (then['drop-untranslated'] && !translated) return 'deny';
  return then.tunnel ? 'tunnel' : 'permit';
}

const outcomeClass = (action) => (action === 'reject' ? 'deny' : action);
const hasDynamic = (entry) => Boolean(entry.rule.match['dynamic-application']);
const VERB = { permit: 'permits', tunnel: 'permits (into an IPsec tunnel)', deny: 'denies', reject: 'rejects' };

/**
 * First matching policy: zone pair, then global, then the fallback action. Within a
 * context the device looks at policies with dynamic-application last.
 */
function evaluatePolicies(model, pair, global, fallback, context) {
  const assess = (rule, label, view) => ({ rule, label, result: policyMatch(model, rule, view), action: policyAction(rule, view.translated) });
  // Global policies may only use the global address book.
  const globalBooks = [model.books.global].filter(Boolean);
  const anyZone = { ...context, sourceBooks: globalBooks, destBooks: globalBooks };
  const contexts = [
    pair.map((rule) => assess(rule, `policy ${rule.name}`, context)),
    global.map((rule) => assess(rule, `global policy ${rule.name}`, anyZone)),
  ];
  const ordered = contexts.flatMap((list) => [...list.filter((e) => !hasDynamic(e)), ...list.filter(hasDynamic)]);
  const at = ordered.findIndex((e) => e.result.state === 'yes');
  const hit = ordered[at];
  const maybes = ordered.slice(0, at < 0 ? ordered.length : at).filter((e) => e.result.state === 'unknown');
  const action = hit ? hit.action : fallback;
  const who = hit ? hit.label : 'the default-policy';
  const lines = hit ? hit.rule.lines : model.policies.defaultLines;
  const caveats = [];
  const cannot = (text, extra) => ({ action: 'unknown', text, lines: extra, caveats });

  const differs = maybes.find((e) => e.action === 'unknown' || outcomeClass(e.action) !== outcomeClass(action));
  if (differs) {
    return cannot(`Cannot tell whether ${differs.label} matches: ${differs.result.why ?? 'its action is unclear'}. It would ${differs.action === 'unknown' ? 'do something else' : differs.action} where ${who} would ${action ?? 'not match'}.`, differs.rule.lines);
  }
  if (action === null) return cannot('No junos-host policy matches. Whether the device then allows it is not simulated.', []);
  if (action === 'unknown') return cannot(`${who} matches, but what it does cannot be told (no single clear action, or it needs user authentication).`, lines);

  if (hit && contexts[0].includes(hit) && hasDynamic(hit)) {
    const plain = contexts[1].filter((e) => !hasDynamic(e) && e.result.state !== 'no');
    const sure = plain.findIndex((e) => e.result.state === 'yes');
    const possible = sure < 0 ? plain : plain.slice(0, sure + 1);
    const clash = possible.find((e) => e.action === 'unknown' || outcomeClass(e.action) !== outcomeClass(action));
    if (clash) {
      return cannot(`${hit.label} has dynamic-application and ${clash.label} does not, and they do different things. Which the device picks has not been measured.`, [...hit.rule.lines, ...clash.rule.lines]);
    }
    if (possible.length) caveats.push(`${possible[0].label} may also match. It does the same thing as ${hit.label}; which of the two the device reports is not known.`);
  }
  for (const maybe of maybes) caveats.push(`Cannot tell whether ${maybe.label} matches (${maybe.result.why}). The result is the same either way.`);

  const own = contexts.find((list) => list.includes(hit)) ?? [];
  const passed = hit && !hasDynamic(hit) ? own.slice(0, own.indexOf(hit)).find((e) => hasDynamic(e) && e.result.state !== 'no') : null;
  const reorder = passed ? ` It is picked ahead of ${passed.label}, written earlier, because policies with dynamic-application are looked up last.` : '';
  const text = hit
    ? `${hit.label[0].toUpperCase()}${hit.label.slice(1)} ${VERB[action]} it.${reorder}`
    : `No policy matches, so the default-policy ${VERB[action]} it${lines.length ? '' : ' (Junos denies when none is set)'}.`;
  if (hit?.rule.then.services && action !== 'deny') caveats.push(`${hit.label} applies application-services (IDP, content security and the like). Those act after the first packet and are not evaluated.`);
  return { action, text, lines, caveats };
}

const globalFor = (model, from, to) => model.policies.global.filter((rule) => {
  const fits = (list, zone) => !list || list.includes('any') || list.includes(zone);
  return rule.broken.length || (fits(rule.match['from-zone'], from) && fits(rule.match['to-zone'], to));
});

// ---------------------------------------------------------------- routing

const isLinkLocal = (ip) => ip.family === 6 && ip.value >> 118n === 0x3fan;
const zonesOf = (model, port) => Object.keys(model.zones).filter((name) => model.zones[name].interfaces[port]);
const instanceName = (model, port) => model.instanceOf[port] ?? 'master';
const isManagement = (model, port) => MANAGEMENT.test(port) || Boolean(model.managementInterfaces[port]);

function connectedIn(model, instance, ip) {
  const found = [];
  for (const [name, port] of Object.entries(model.interfaces)) {
    if (port.disabled || model.interfaces[name.split('.')[0]]?.disabled || instanceName(model, name) !== instance) continue;
    for (const address of port.addresses) {
      if (contains(address, ip)) found.push({ type: 'connected', port: name, length: address.length, lines: address.lines, management: isManagement(model, name) });
    }
  }
  return found.sort((a, b) => b.length - a.length || a.management - b.management);
}

function resolveHop(model, instance, hop) {
  const gateway = parseIp(hop.name);
  const port = hop.via ?? (gateway ? null : unitName(hop.name));
  if (port) {
    if (!model.interfaces[port] && !zonesOf(model, port).length) return { why: `next hop interface ${port} is not configured here` };
    const base = model.interfaces[port.split('.')[0]];
    if (model.interfaces[port]?.disabled || base?.disabled) return null;
    return { port, gateway: gateway ? hop.name : null };
  }
  if (isLinkLocal(gateway)) return { why: `next hop ${hop.name} is link-local and names no interface` };
  const via = connectedIn(model, instance, gateway);
  const forwarding = via.find((route) => !route.management);
  if (forwarding) return { port: forwarding.port, gateway: hop.name };
  if (via.length) return { why: `next hop ${hop.name} is only reachable through the management interface, which forwards no transit traffic` };
  const negotiated = Object.entries(model.interfaces).some(([name, p]) => p.dhcp && instanceName(model, name) === instance);
  return negotiated ? { why: `next hop ${hop.name} may be on an interface whose address is learned` } : null;
}

/** Longest-prefix lookup of ip in one routing instance. */
function lookup(model, instance, ip, visited = new Set()) {
  if (visited.has(instance)) return { type: 'unknown', why: 'next-table loops', length: 0, lines: [] };
  visited.add(instance);
  const connected = connectedIn(model, instance, ip);
  const statics = model.routes
    .filter((route) => route.instance === instance && contains(route.prefix, ip))
    .map((route) => ({ type: 'static', route, length: route.prefix.length }));
  const candidates = [...connected.filter((c) => !c.management), ...statics].sort((a, b) => b.length - a.length || (b.type === 'connected') - (a.type === 'connected'));
  const management = connected.find((c) => c.management);
  const hidden = [];
  for (const candidate of candidates) {
    if (management && management.length > candidate.length) break;
    if (candidate.type === 'connected') return { ...candidate, hidden };
    const { route, length } = candidate;
    const base = { length, prefix: route.text, lines: route.lines, hidden };
    if (route.broken.length) return { ...base, type: 'unknown', why: `static route ${route.text} has a statement that is not understood` };
    if (route.action) return { ...base, type: route.action };
    if (route.table) {
      const named = /^(?:(.+)\.)?inet6?\.0$/.exec(route.table);
      if (!named) return { ...base, type: 'unknown', why: `next-table ${route.table} is not simulated` };
      const inner = lookup(model, named[1] ?? 'master', ip, visited);
      return { ...inner, lines: [...route.lines, ...inner.lines] };
    }
    const hops = [
      ...route.hops.map((hop) => ({ ...hop, preference: route.preference, metric: route.metric })),
      ...route.qualified.map((hop) => ({ ...hop, preference: hop.preference ?? route.preference, metric: hop.metric ?? route.metric })),
    ];
    if (!hops.length) return { ...base, type: 'unknown', why: `static route ${route.text} has no next hop` };
    const resolved = hops.map((hop) => ({ hop, to: resolveHop(model, instance, hop) })).filter((r) => r.to)
      .sort((a, b) => a.hop.preference - b.hop.preference || a.hop.metric - b.hop.metric);
    if (!resolved.length) { hidden.push(route.text); continue; }
    const best = resolved.filter((r) => r.hop.preference === resolved[0].hop.preference && r.hop.metric === resolved[0].hop.metric);
    const problem = best.find((r) => r.to.why);
    if (problem) return { ...base, type: 'unknown', why: problem.to.why };
    const zones = new Set(best.map((r) => zonesOf(model, r.to.port).join()));
    if (zones.size > 1) return { ...base, type: 'unknown', why: `static route ${route.text} has equal next hops in different zones` };
    return { ...base, type: 'static', port: best[0].to.port, gateway: best[0].to.gateway, equal: best.length > 1 };
  }
  if (management) return { type: 'unknown', why: `this subnet is on management interface ${management.port}, which forwards no transit traffic`, length: management.length, lines: management.lines };
  return { type: 'none', length: -1, lines: [], hidden };
}

const ownAddress = (model, instance, ip) => {
  for (const [name, port] of Object.entries(model.interfaces)) {
    if (port.disabled || model.interfaces[name.split('.')[0]]?.disabled || instanceName(model, name) !== instance) continue;
    const real = port.addresses.find((a) => a.family === ip.family && a.value === ip.value);
    if (real) return { port: name, lines: real.lines };
    const virtual = port.virtual.find((a) => a.family === ip.family && a.value === ip.value);
    if (virtual) return { port: name, lines: [virtual.line], virtual: true };
  }
  return null;
};

// ---------------------------------------------------------------- NAT

const CONTEXT_RANK = ['interface', 'zone', 'routing-instance'];

function contextRank(entries, place) {
  const ranks = entries.filter((e) => {
    if (e.type === 'interface') return e.name === place.port;
    if (e.type === 'zone') return e.name === place.zone;
    return e.name === place.instance || (e.name === 'default' && place.instance === 'master');
  }).map((e) => CONTEXT_RANK.indexOf(e.type));
  return ranks.length ? Math.min(...ranks) : null;
}

const inRanges = (ranges, packet, port) => (ranges ? truth(packet.protocol !== 'icmp' && ranges.some(([low, high]) => port >= low && port <= high)) : YES);

/** NAT criteria: values within one are OR, criteria are AND. */
function natMatch(model, kind, rule, ruleSet, packet) {
  if (rule.broken.length || ruleSet.broken.length) return unsure('it has a statement that is not understood');
  const { match } = rule;
  if (!Object.keys(match).length) return unsure('it has no match conditions');
  const global = [model.books.global].filter(Boolean);
  const address = (prefixes, names, ip) => (prefixes || names
    ? anyOf([...(prefixes ?? []).map((p) => truth(contains(p, ip))), ...(names ?? []).map((n) => addressMatch(global, n, ip))])
    : YES);
  if (kind !== 'source' && !match['destination-address'] && !match['destination-address-name']) return unsure('it names no destination address');
  return allOf([
    address(match['source-address'], match['source-address-name'], packet.source),
    address(match['destination-address'], match['destination-address-name'], packet.dest),
    inRanges(match['destination-port'], packet, packet.destPort),
    inRanges(match['source-port'], packet, packet.sourcePort),
    match.protocol ? truth(match.protocol.includes(packet.number)) : YES,
    match.application ? anyOf(match.application.map((name) => appMatch(model, name, packet))) : YES,
  ]);
}

/**
 * Pick the NAT rule: the most specific rule-set context wins, then rule order.
 * `tiers` are {rank, set} pairs. `translate(rule, set)` returns the change, or {why}.
 */
function selectNat(tiers, matches, translate, unchanged) {
  const maybes = [];
  const sorted = [...tiers].sort((a, b) => a.rank - b.rank);
  const lost = sorted.find(({ set }) => set.broken.length && !set.rules.length)?.set;
  if (lost) return { why: `rule-set ${lost.name} has a statement that is not understood`, lines: lost.broken };
  let hit = null;
  for (const rank of new Set(sorted.map((t) => t.rank))) {
    for (const { set, rule } of sorted.filter((t) => t.rank === rank).flatMap((t) => t.set.rules.map((r) => ({ set: t.set, rule: r })))) {
      const result = matches(rule, set);
      if (result.state === 'unknown') maybes.push({ set, rule, why: result.why });
      if (result.state !== 'yes') continue;
      hit = { set, rule, rank };
      break;
    }
    if (hit) break;
  }
  const first = sorted[0]?.rank;
  const change = hit ? translate(hit.rule, hit.set) : unchanged;
  if (change.why) return { why: `rule ${hit.rule.name}: ${change.why}`, lines: hit.rule.lines };
  if (hit && hit.rank !== first) {
    return { why: `a more specific rule-set applies but none of its rules match, and whether the device then tries rule ${hit.rule.name} is not simulated`, lines: hit.rule.lines };
  }
  const same = (a, b) => Object.keys({ ...a, ...b }).every((key) => String(a[key]) === String(b[key]));
  const differs = maybes.find(({ rule, set }) => {
    if (rule.broken.length || set.broken.length) return true;
    const other = translate(rule, set);
    return other.why || !same(other, change);
  });
  if (differs) return { why: `cannot tell whether rule ${differs.rule.name} matches (${differs.why})`, lines: differs.rule.lines };
  const caveats = maybes.map((m) => `Cannot tell whether NAT rule ${m.rule.name} matches (${m.why}). The translation is the same either way.`);
  return { hit, change, caveats, lines: hit ? hit.rule.lines : [] };
}

const hostPrefix = (prefix) => prefix.length === (prefix.family === 4 ? 32 : 128);

function destinationChange(model, rule, packet) {
  const { then } = rule;
  const unchanged = { dest: formatIp(packet.dest), port: packet.destPort, instance: null };
  if (then.type === 'off') return unchanged;
  if (then.type !== 'pool') return { why: 'its action cannot be read' };
  const pool = model.nat.destination.pools[then.pool];
  if (!pool) return { why: `pool ${then.pool} is not defined here` };
  if (pool.broken.length) return { why: `pool ${then.pool} has a statement that is not understood` };
  const [address, second] = pool.addresses;
  if (!address || second || pool.rangeTo || !hostPrefix(address)) return { why: `pool ${then.pool} is not a single address, so which one is used cannot be told` };
  if (address.family !== packet.dest.family) return { why: `pool ${then.pool} changes the address family, which is not simulated` };
  return { dest: formatIp(address), port: packet.destPort === null ? null : pool.port ?? packet.destPort, instance: pool.instance ?? null };
}

/** The real prefix a static NAT rule maps to, or {why}. */
function staticTarget(model, rule) {
  const { then } = rule;
  if (then.unsimulated) return { why: `static-nat ${then.unsimulated} is not simulated` };
  if (then.type === 'prefix' && then.prefix) return then.prefix;
  if (then.type === 'prefix-name') {
    const address = model.books.global?.addresses[then.name];
    if (address?.type === 'prefix' && !address.broken.length) return address.prefix;
    return { why: `prefix-name ${then.name} cannot be resolved here` };
  }
  return { why: 'its action cannot be read' };
}

const publicPrefixes = (model, rule) => [
  ...(rule.match['destination-address'] ?? []),
  ...(rule.match['destination-address-name'] ?? []).map((name) => model.books.global?.addresses[name]?.prefix).filter(Boolean),
];

const offset = (ip, from, to) => {
  const bits = BigInt((ip.family === 4 ? 32 : 128) - from.length);
  return formatIp({ family: to.family, value: ((to.value >> bits) << bits) | (ip.value & ((1n << bits) - 1n)) });
};

/** Map a port between the matched range and the mapped range, or null. */
function mapPort(port, ranges, mapped) {
  if (!mapped) return port;
  const [range, extra] = ranges ?? [];
  if (!range || extra || range[1] - range[0] !== mapped[1] - mapped[0]) return null;
  return mapped[0] + (port - range[0]);
}

function staticChange(model, rule, packet) {
  const target = staticTarget(model, rule);
  if (target.why) return target;
  const matched = publicPrefixes(model, rule).find((p) => contains(p, packet.dest));
  if (!matched || target.family !== matched.family || target.length !== matched.length) return { why: 'its two prefixes do not map one to one' };
  // Ping has no port: nothing to map, which is not a failed mapping.
  const port = packet.destPort === null ? null : mapPort(packet.destPort, rule.match['destination-port'], rule.then.mappedPort);
  if (port === null && packet.destPort !== null) return { why: 'its mapped-port range does not line up' };
  return { dest: offset(packet.dest, matched, target), port, instance: rule.then.instance ?? null };
}

/** Static NAT read backwards: a real host leaving is given its public address. */
function reverseStatic(model, ingress, egress, packet) {
  const tiers = Object.values(model.nat.static.ruleSets).map((set) => ({ set, rank: set.broken.length ? 0 : contextRank(set.from, egress) })).filter((t) => t.rank !== null);
  const matches = (rule, set) => {
    if (rule.broken.length || set.broken.length) return unsure('it has a statement that is not understood');
    const target = staticTarget(model, rule);
    if (target.why) return unsure(target.why);
    const ports = rule.then.mappedPort ? [rule.then.mappedPort] : rule.match['destination-port'];
    const { instance } = rule.then;
    const sameInstance = instance || ingress.instance === egress.instance ? truth(!instance || instance === ingress.instance)
      : unsure('it names no routing-instance and the packet crosses between two');
    const global = [model.books.global].filter(Boolean);
    const sources = [...(rule.match['source-address'] ?? []).map((p) => truth(contains(p, packet.dest))),
      ...(rule.match['source-address-name'] ?? []).map((n) => addressMatch(global, n, packet.dest))];
    return allOf([
      truth(contains(target, packet.source)),
      sources.length ? anyOf(sources) : YES,
      inRanges(ports, packet, packet.sourcePort),
      inRanges(rule.match['source-port'], packet, packet.destPort),
      sameInstance,
    ]);
  };
  const translate = (rule) => {
    const target = staticTarget(model, rule);
    const [outside, extra] = publicPrefixes(model, rule);
    if (target.why) return target;
    if (!outside || extra || outside.length !== target.length || outside.family !== target.family) return { why: 'its two prefixes do not map one to one' };
    return { source: offset(packet.source, target, outside) };
  };
  return selectNat(tiers, matches, translate, { source: formatIp(packet.source) });
}

function interfaceAddress(model, port, family) {
  const all = model.interfaces[port]?.addresses.filter((a) => a.family === family && !isLinkLocal(a)) ?? [];
  const chosen = all.find((a) => a.primary) ?? (all.length === 1 ? all[0] : null);
  if (chosen) return formatIp(chosen);
  return all.length ? `one of the addresses on ${port}` : `the address of ${port} (not written in this config)`;
}

function sourceChange(model, rule, packet, egressPort) {
  const { then } = rule;
  if (then.type === 'off') return { source: formatIp(packet.source) };
  if (then.type === 'interface') return { source: interfaceAddress(model, egressPort, packet.source.family) };
  if (then.type !== 'pool') return { why: 'its action cannot be read' };
  const pool = model.nat.source.pools[then.pool];
  if (!pool || pool.broken.length || !pool.addresses.length) return { why: `pool ${then.pool} cannot be read` };
  if (pool.addresses.some((a) => a.family !== packet.source.family)) return { why: `pool ${then.pool} changes the address family, which is not simulated` };
  const [address, second] = pool.addresses;
  if (!second && !pool.rangeTo && hostPrefix(address)) return { source: formatIp(address) };
  const range = pool.rangeTo ? `${formatIp(address)} to ${formatIp(pool.rangeTo)}` : pool.addresses.map((a) => `${formatIp(a)}/${a.length}`).join(', ');
  return { source: `an address from pool ${then.pool} (${range})` };
}

// ---------------------------------------------------------------- host inbound

function hostInbound(model, settings, packet) {
  const group = (items, table, label) => {
    const hit = (item) => {
      if (item.name === 'any-service') return packet.protocol === 'icmp' ? unsure('any-service with ping is not simulated') : YES;
      if (item.name === 'all') {
        const known = anyOf(Object.values(table).flat().map((term) => termMatch(term, packet)));
        return known.state === 'no' && packet.protocol !== 'icmp' ? unsure(`${label} all may include this port`) : known;
      }
      if (!Object.hasOwn(table, item.name)) return unsure(`${label} ${item.name} is not known here`);
      return anyOf(table[item.name].map((term) => termMatch(term, packet)));
    };
    const included = anyOf(items.filter((item) => !item.except).map(hit));
    const excluded = anyOf(items.filter((item) => item.except).map(hit));
    return allOf([included, negate(excluded)]);
  };
  const result = anyOf([group(settings.services, SYSTEM_SERVICES, 'system-services'), group(settings.protocols, HOST_PROTOCOLS, 'protocols')]);
  if (result.state === 'no' && model.serviceCustomPort && settings.services.length) return unsure('a system service is moved to a custom port');
  return result;
}

// ---------------------------------------------------------------- the walk

function readPacket(input) {
  const fail = (field, message) => {
    throw Object.assign(new Error(message), { field });
  };
  const source = parseIp(String(input.sourceIp ?? '').trim()) ?? fail('sourceIp', 'Enter an IPv4 or IPv6 address.');
  const dest = parseIp(String(input.destIp ?? '').trim()) ?? fail('destIp', 'Enter an IPv4 or IPv6 address.');
  if (source.family !== dest.family) fail('destIp', 'Source and destination must be the same IP version.');
  const protocol = String(input.protocol ?? '').toLowerCase();
  if (!['tcp', 'udp', 'icmp'].includes(protocol)) fail('protocol', 'Choose tcp, udp or icmp.');
  const port = (field, value) => {
    const number = Number(value);
    return /^\d+$/.test(String(value).trim()) && number >= 1 && number <= 65535 ? number : fail(field, 'Enter a port from 1 to 65535.');
  };
  const blank = input.sourcePort === undefined || input.sourcePort === '';
  return {
    source,
    dest,
    protocol,
    number: { tcp: 6, udp: 17, icmp: source.family === 6 ? 58 : 1 }[protocol],
    destPort: protocol === 'icmp' ? null : port('destPort', input.destPort ?? ''),
    sourcePort: protocol === 'icmp' ? null : port('sourcePort', blank ? 50000 : input.sourcePort),
    ingress: input.ingress ? unitName(input.ingress) : null,
  };
}

const isSpecial = (ip) => (ip.family === 4
  ? ip.value >> 28n >= 0xen || ip.value >> 24n === 127n || ip.value === 0n || ip.value >> 16n === 0xa9fen
  : ip.value >> 120n === 0xffn || ip.value <= 1n || isLinkLocal(ip));

/** The two commands that ask a real SRX the policy question; the first skips global policies. */
function matchCommands(from, to, packet) {
  const protocol = packet.number === 58 ? '58' : packet.protocol;
  const tail = `from-zone ${from} to-zone ${to} source-ip ${formatIp(packet.source)} destination-ip ${formatIp(packet.dest)} source-port ${packet.sourcePort ?? 1} destination-port ${packet.destPort ?? 1} protocol ${protocol}`;
  return [`show security match-policies ${tail}`, `show security match-policies global ${tail}`];
}

/**
 * Walk one packet through a parsed config.
 * @param {object} model from parse()
 * @param {object} input {sourceIp, destIp, protocol, destPort, sourcePort?, ingress?}
 * @returns {{steps: object[], verdict: string, summary: string, caveats: string[], packetOut: object|null, commands: string[]}}
 * @throws {Error} with .field set, when the packet itself is not valid
 */
export function walk(model, input) {
  const packet = readPacket(input);
  const steps = [];
  const caveats = [];
  let commands = [];
  const step = (stage, state, text, lines = []) => steps.push({ stage, state, text, lines: [...new Set(lines)] });
  const finish = (verdict, summary, packetOut = null) => {
    for (const stage of STAGES) {
      if (!steps.some((s) => s.stage === stage)) step(stage, 'skipped', 'Not reached.');
    }
    return { steps, verdict, summary, caveats: [...new Set(caveats)], packetOut, commands };
  };
  const stop = (stage, text, lines) => { step(stage, 'stop', text, lines); return finish('dropped', `Dropped: ${text}`); };
  const cannot = (stage, text, lines) => { step(stage, 'unknown', text, lines); return finish('unknown', `Can't tell: ${text}`); };
  const lostLines = (...scopes) => model.notUnderstood.filter((n) => scopes.includes(n.scope)).map((n) => n.line);
  const blocked = (stage, ...scopes) => {
    const lines = lostLines(...scopes);
    return lines.length ? cannot(stage, 'Part of this config is not understood, and it could change this step.', lines) : null;
  };

  if (model.unsupported) return { steps: [], verdict: 'unknown', summary: model.unsupported, caveats: [], packetOut: null, commands };
  if (model.applyGroups.length) caveats.push('This config uses apply-groups. Inherited statements are missing unless it was pasted with | display inheritance.');
  if (model.notUnderstood.length) caveats.push('Some statements were not understood. They are listed with their line numbers.');

  // 1. Arrives
  const early = blocked('arrives', 'global', 'zones', 'interfaces');
  if (early) return early;
  if (isSpecial(packet.source) || isSpecial(packet.dest)) return cannot('arrives', 'Multicast, broadcast, loopback and link-local addresses are not simulated.');
  if (packet.source.family === 6) {
    if (model.inet6Mode === 'drop') return stop('arrives', 'IPv6 forwarding is set to drop mode.');
    if (model.inet6Mode && model.inet6Mode !== 'flow-based') return cannot('arrives', `IPv6 is in ${model.inet6Mode} mode, which is not simulated.`);
    if (!model.inet6Mode) caveats.push('IPv6 needs flow-based mode. This config does not set it; packetwalk assumes the device is in flow mode (check show security flow status).');
  }
  const instances = ['master', ...new Set(Object.values(model.instanceOf))];
  const back = instances.map((name) => lookup(model, name, packet.source)).filter((r) => r.type !== 'none').sort((a, b) => b.length - a.length);
  const longest = back.filter((r) => r.length === back[0].length);
  const reverse = longest.length && longest.every((r) => r.port && r.port === longest[0].port) ? longest[0] : null;
  const port = packet.ingress ?? reverse?.port;
  if (!port) return cannot('arrives', 'The config does not show which interface this source arrives on. Choose an ingress interface.', longest.flatMap((r) => r.lines));
  if (isManagement(model, port)) return cannot('arrives', `${port} is a management interface. Traffic arriving there is not simulated.`);
  const inPort = model.interfaces[port];
  if (packet.ingress && !inPort && !zonesOf(model, port).length) return cannot('arrives', `Interface ${port} is not in this config.`);
  const inferred = packet.ingress ? '' : ' (inferred from the route back to the source)';
  if (inPort?.disabled || model.interfaces[port.split('.')[0]]?.disabled) return stop('arrives', `Interface ${port}${inferred} is disabled.`, [inPort?.disabledLine].filter(Boolean));
  if (inPort?.broken.length) return cannot('arrives', `Interface ${port} has a statement that is not understood.`, inPort.broken);
  const inZones = zonesOf(model, port);
  if (inZones.length > 1) return cannot('arrives', `Interface ${port} is in more than one zone.`);
  if (!inZones.length) {
    const broken = Object.values(model.zones).flatMap((z) => z.broken);
    if (broken.length) return cannot('arrives', `No zone lists ${port}, but a zone has a statement that is not understood.`, broken);
    if (!Object.keys(model.zones).length) return cannot('arrives', 'This config has no security zones. Paste the whole configuration.');
    return stop('arrives', `Interface ${port}${inferred} is in no security zone.`);
  }
  const zone = inZones[0];
  const zoneData = model.zones[zone];
  if (zoneData.broken.length) return cannot('arrives', `Zone ${zone} has a statement that is not understood.`, zoneData.broken);
  if (inPort?.configured && Object.keys(inPort.families).length && !inPort.families[packet.source.family === 4 ? 'inet' : 'inet6']) {
    return stop('arrives', `Interface ${port} has no IPv${packet.source.family} configured.`);
  }
  const instance = instanceName(model, port);
  step('arrives', 'pass', `Arrives on ${port}${inferred}, zone ${zone}${instance === 'master' ? '' : `, routing-instance ${instance}`}.`, zoneData.interfaces[port].lines);
  if (!packet.ingress && model.dynamic.length) caveats.push('The ingress interface was inferred from static and connected routes. A learned route could point elsewhere.');
  if (packet.ingress && reverse?.port !== port) caveats.push(`The config's route back to the source does not point to ${port}. Whether the device accepts the packet there is not simulated.`);
  for (const filter of inPort?.filters ?? []) caveats.push(`Firewall filter ${filter.text} on ${port} is not evaluated.`);

  // 2. Screen
  const screenName = zoneData.screen?.name;
  const screen = model.screens[screenName];
  const landLike = packet.protocol === 'tcp' && packet.source.value === packet.dest.value;
  const screenLost = lostLines('screen');
  if (landLike && screenLost.length) return cannot('screen', 'Part of the screen config is not understood.', screenLost);
  if (!screenName) step('screen', 'pass', `Zone ${zone} has no screen.`);
  else if (!screen) {
    if (landLike) return cannot('screen', `Screen ${screenName} is not defined here.`, [zoneData.screen.line]);
    step('screen', 'pass', `Zone ${zone} names screen ${screenName}, which is not defined here.`, [zoneData.screen.line]);
  } else {
    if (landLike && screen.land && !screen.alarmOnly) return stop('screen', `Screen ${screenName} drops it: tcp land (source equals destination).`, screen.lines);
    step('screen', 'pass', `Screen ${screenName}${landLike && screen.land ? ' raises a tcp land alarm but does not drop' : ' passes it'}.`, [zoneData.screen.line, ...screen.lines]);
    if (screen.others.length) caveats.push(`Screen ${screenName} also has checks that one packet cannot decide, not simulated: ${screen.others.join(', ')}.`);
  }

  // 3. Destination NAT (static first)
  const natLost = blocked('dnat', 'nat');
  if (natLost) return natLost;
  const here = { port, zone, instance };
  const inbound = (kind) => Object.values(model.nat[kind].ruleSets)
    .map((set) => ({ set, rank: set.broken.length || !set.from.length ? 0 : contextRank(set.from, here) })).filter((t) => t.rank !== null);
  const same = { dest: formatIp(packet.dest), port: packet.destPort, instance: null };
  let nat = selectNat(inbound('static'), (rule, set) => natMatch(model, 'static', rule, set, packet), (rule) => staticChange(model, rule, packet), same);
  let natKind = 'Static NAT';
  if (!nat.why && !nat.hit) {
    caveats.push(...nat.caveats);
    nat = selectNat(inbound('destination'), (rule, set) => natMatch(model, 'destination', rule, set, packet), (rule) => destinationChange(model, rule, packet), same);
    natKind = 'Destination NAT';
  }
  if (nat.why) return cannot('dnat', `${natKind}: ${nat.why}.`, nat.lines);
  caveats.push(...nat.caveats);
  const moved = nat.change.dest !== same.dest || nat.change.port !== same.port;
  const after = { ...packet, dest: parseIp(nat.change.dest), destPort: nat.change.port };
  const portText = (p) => (p === null ? '' : ` port ${p}`);
  if (!nat.hit) step('dnat', 'pass', 'No static or destination NAT rule matches.');
  else if (!moved) step('dnat', 'pass', `${natKind} rule ${nat.hit.rule.name} matches and leaves the destination alone.`, nat.lines);
  else step('dnat', 'pass', `${natKind} rule ${nat.hit.rule.name}: ${same.dest}${portText(same.port)} becomes ${nat.change.dest}${portText(nat.change.port)}.`, nat.lines);
  const routeInstance = nat.change.instance ?? instance;

  // 4. Route
  const routingLost = blocked('route', 'routing');
  if (routingLost) return routingLost;
  if (zoneData.apbr.length) return cannot('route', `Zone ${zone} uses advance-policy-based-routing, which can pick another route.`, zoneData.apbr);
  const brokenPorts = Object.entries(model.interfaces).filter(([name, p]) => p.broken.length && instanceName(model, name) === routeInstance);
  if (brokenPorts.length) return cannot('route', `Interface ${brokenPorts[0][0]} has a statement that is not understood, so the connected routes are not certain.`, brokenPorts.flatMap(([, p]) => p.broken));

  const own = ownAddress(model, routeInstance, after.dest);
  if (own) {
    if (own.virtual) return cannot('route', `${formatIp(after.dest)} is a virtual address on ${own.port}; whether this device holds it is not in the config.`, own.lines);
    if (isManagement(model, own.port)) return cannot('route', `${formatIp(after.dest)} is the management address on ${own.port}.`, own.lines);
    if (own.port !== port && zonesOf(model, own.port).join() !== zone) {
      return cannot('route', `${formatIp(after.dest)} is this device's address on ${own.port}, outside zone ${zone}. How the SRX treats that is not simulated.`, own.lines);
    }
    step('route', 'pass', `${formatIp(after.dest)} is the firewall's own address on ${own.port}.`, own.lines);
    for (const filter of model.interfaces['lo0.0']?.filters ?? []) caveats.push(`Firewall filter ${filter.text} on lo0.0 also applies to traffic for the firewall and is not evaluated.`);
    const settings = zoneData.interfaces[port].hostInbound ?? zoneData.hostInbound ?? { services: [], protocols: [] };
    const where = zoneData.interfaces[port].hostInbound ? `interface ${port}` : `zone ${zone}`;
    const allowed = hostInbound(model, settings, after);
    const settingLines = [...settings.services, ...settings.protocols].map((item) => item.line);
    if (allowed.state === 'unknown') return cannot('host', `Host-inbound-traffic on ${where}: ${allowed.why}.`, settingLines);
    if (allowed.state === 'no') return stop('host', `Host-inbound-traffic on ${where} does not allow it.`, settingLines);
    step('host', 'pass', `Host-inbound-traffic on ${where} allows it.`, settingLines);
    const pair = model.policies.pairs[`${zone} junos-host`] ?? [];
    const global = model.policies.global.filter((rule) => rule.match['to-zone']?.includes('junos-host')
      && globalFor(model, zone, 'junos-host').includes(rule));
    if (pair.length || global.length) {
      commands = matchCommands(zone, 'junos-host', after);
      const policyLost = blocked('policy', 'policies');
      if (policyLost) return policyLost;
      const verdict = evaluatePolicies(model, pair, global, null, { packet: after, translated: moved, sourceBooks: booksFor(model, zone), destBooks: booksFor(model, 'junos-host') });
      caveats.push(...verdict.caveats);
      if (verdict.action === 'unknown') return cannot('policy', verdict.text, verdict.lines);
      if (verdict.action === 'deny' || verdict.action === 'reject') return stop('policy', verdict.text, verdict.lines);
      step('policy', 'pass', verdict.text, verdict.lines);
    } else {
      const policyLost = blocked('policy', 'policies');
      if (policyLost) return policyLost;
      step('policy', 'pass', `No policy from ${zone} to junos-host is configured, so it is allowed.`);
    }
    step('snat', 'skipped', 'Traffic for the firewall is not source translated.');
    step('egress', 'skipped', 'It does not leave the device.');
    return finish('host', `Delivered to the firewall: ${formatIp(after.dest)} is one of its own addresses.`);
  }

  const route = lookup(model, routeInstance, after.dest);
  const table = routeInstance === 'master' ? '' : ` in routing-instance ${routeInstance}`;
  for (const prefix of route.hidden ?? []) caveats.push(`Static route ${prefix} has a next hop that no connected subnet reaches, so it is not used.`);
  if (route.type === 'unknown') return cannot('route', `${route.why}.`, route.lines);
  if (route.type === 'discard' || route.type === 'reject') return stop('route', `Static route ${route.prefix} is ${route.type}.`, route.lines);
  if (route.type === 'none') {
    if (model.dynamic.length) return cannot('route', `No static or connected route to ${formatIp(after.dest)}${table}, but this config uses ${[...new Set(model.dynamic)].join(', ')}, so a learned route may exist.`);
    return stop('route', `No route to ${formatIp(after.dest)}${table}.`);
  }
  if (route.equal) caveats.push(`Static route ${route.prefix} has several equal next hops in one zone. One is shown.`);
  const out = route.port;
  const gateway = route.type === 'connected' ? null : route.gateway;
  const outPort = model.interfaces[out];
  if (outPort?.broken.length) return cannot('route', `Egress interface ${out} has a statement that is not understood.`, outPort.broken);
  const outZones = zonesOf(model, out);
  if (outZones.length > 1) return cannot('route', `Interface ${out} is in more than one zone.`);
  const via = route.type === 'connected' ? `Connected on ${out}` : `Static route ${route.prefix} via ${gateway ? `${gateway} on ` : ''}${out}`;
  if (!outZones.length) {
    const broken = Object.values(model.zones).flatMap((z) => z.broken);
    if (broken.length) return cannot('route', `No zone lists ${out}, but a zone has a statement that is not understood.`, broken);
    return stop('route', `${via}, which is in no security zone.`, route.lines);
  }
  const outZone = outZones[0];
  const outData = model.zones[outZone];
  if (outData.broken.length) return cannot('route', `Zone ${outZone} has a statement that is not understood.`, outData.broken);
  if (route.type === 'static' && model.dynamic.length) caveats.push('This config also learns routes. A more specific learned route could win over the static one.');
  step('route', 'pass', `${via}${table}, zone ${outZone}.`, route.lines);

  // 5. Policy
  commands = matchCommands(zone, outZone, after);
  const policyLost = blocked('policy', 'policies');
  if (policyLost) return policyLost;
  const verdict = evaluatePolicies(model, model.policies.pairs[`${zone} ${outZone}`] ?? [], globalFor(model, zone, outZone), model.policies.defaultAction,
    { packet: after, translated: moved, sourceBooks: booksFor(model, zone), destBooks: booksFor(model, outZone) });
  caveats.push(...verdict.caveats);
  if (verdict.action === 'unknown') return cannot('policy', verdict.text, verdict.lines);
  if (verdict.action === 'deny' || verdict.action === 'reject') return stop('policy', verdict.text, verdict.lines);
  step('policy', 'pass', verdict.text, verdict.lines);

  // 6. Source NAT (static reverse first). It cannot drop the packet here.
  const there = { port: out, zone: outZone, instance: instanceName(model, out) };
  let snat = reverseStatic(model, here, there, after);
  let snatKind = 'Static NAT (reverse)';
  if (!snat.why && !snat.hit) {
    const tiers = Object.values(model.nat.source.ruleSets).map((set) => {
      if (set.broken.length || !set.from.length || !set.to.length) return { set, rank: 0 };
      const from = contextRank(set.from, here);
      const to = contextRank(set.to, there);
      return { set, rank: from === null || to === null ? null : to * 3 + from };
    }).filter((t) => t.rank !== null);
    caveats.push(...snat.caveats);
    snat = selectNat(tiers, (rule, set) => natMatch(model, 'source', rule, set, after), (rule) => sourceChange(model, rule, after, out), { source: formatIp(packet.source) });
    snatKind = 'Source NAT';
  }
  let source = snat.why ? null : snat.change.source;
  if (snat.why) step('snat', 'unknown', `${snatKind}: ${snat.why}.`, snat.lines);
  else {
    caveats.push(...snat.caveats);
    const changed = source !== formatIp(packet.source);
    if (!snat.hit) step('snat', 'pass', 'No source NAT rule matches. The source stays the same.');
    else if (!changed) step('snat', 'pass', `${snatKind} rule ${snat.hit.rule.name} matches and leaves the source alone.`, snat.lines);
    else step('snat', 'pass', `${snatKind} rule ${snat.hit.rule.name}: source ${formatIp(packet.source)} becomes ${source}.`, snat.lines);
  }

  // 7. Egress
  for (const filter of outPort?.filters ?? []) caveats.push(`Firewall filter ${filter.text} on ${out} is not evaluated.`);
  caveats.push('Only the first packet is checked. IDP, content security, AppID and the reply direction are not evaluated.');
  const tunnel = out.startsWith('st0.') || verdict.action === 'tunnel';
  const leaving = `${tunnel ? 'into the tunnel, ' : ''}by ${out} ${gateway ? `toward ${gateway}` : `to ${formatIp(after.dest)}`}`;
  step('egress', 'pass', `Leaves ${leaving}.`, route.lines);
  const packetOut = { sourceIp: source, destIp: formatIp(after.dest), protocol: packet.protocol, destPort: after.destPort, sourcePort: packet.sourcePort, egress: out, nextHop: gateway };
  return finish('through', `Gets through: leaves ${leaving}${snat.why ? ', but the source address it leaves with cannot be told' : ''}.`, packetOut);
}
