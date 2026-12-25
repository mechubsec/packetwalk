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
  return PORT_NAMES[word] ?? null;
}

/** IP protocol number (number or name), or null when unreadable. */
export function protocolNumber(word) {
  if (/^\d+$/.test(word ?? '')) return Number(word) <= 255 ? Number(word) : null;
  return PROTOCOL_NAMES[word] ?? null;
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
    const hit = deactivated.find((off) => off.tokens.every((word, i) => tokens[i] === word));
    if (hit) used.add(hit);
    return !hit;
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

