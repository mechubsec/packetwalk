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

function appMatch(model, name, packet, seen = new Set()) {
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
  if (set.broken.length || seen.has(name)) return unsure(`application-set ${name} cannot be read`);
  seen.add(name);
  return anyOf(set.members.map((member) => appMatch(model, member, packet, seen)));
}

// ---------------------------------------------------------------- addresses

function bookMatch(book, name, ip, seen = new Set()) {
  const address = book.addresses[name];
  if (address) {
    if (address.broken.length) return unsure(`address ${name} has a statement that is not understood`);
    if (address.type === 'prefix') return truth(contains(address.prefix, ip));
    if (address.type === 'range') return truth(address.low.family === ip.family && ip.value >= address.low.value && ip.value <= address.high.value);
    return unsure(`address ${name} is a ${address.type ?? 'n entry with no value'}, which cannot be checked here`);
  }
  const set = book.sets[name];
  if (set.broken.length || seen.has(name)) return unsure(`address-set ${name} cannot be read`);
  seen.add(name);
  return anyOf(set.members.map((member) => (book.addresses[member.name] || book.sets[member.name]
    ? bookMatch(book, member.name, ip, seen)
    : unsure(`address ${member.name} in set ${name} is not defined here`))));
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
  if (rule.scheduler) return unsure(`it only applies on schedule ${rule.scheduler}`);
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

