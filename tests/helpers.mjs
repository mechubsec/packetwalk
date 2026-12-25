import { parse } from '../src/junos.js';
import { walk } from '../src/walk.js';

export const BASE = `
set interfaces ge-0/0/0 unit 0 family inet address 198.51.100.2/24
set interfaces ge-0/0/1 unit 0 family inet address 10.10.10.1/24
set interfaces ge-0/0/2 unit 0 family inet address 172.16.50.1/24
set routing-options static route 0.0.0.0/0 next-hop 198.51.100.1
set security zones security-zone untrust interfaces ge-0/0/0.0
set security zones security-zone trust interfaces ge-0/0/1.0
set security zones security-zone guest interfaces ge-0/0/2.0
`;

/** A trust-to-untrust packet unless overridden. */
export const packet = (over = {}) => ({ sourceIp: '10.10.10.5', destIp: '203.0.113.9', protocol: 'tcp', destPort: 443, ...over });

export const run = (config, over) => walk(parse(config), packet(over));

export const stage = (result, name) => result.steps.find((s) => s.stage === name);

/** set lines for one policy; criteria default to any. */
export function policy(from, to, name, action = 'permit', match = {}) {
  const head = from === 'global'
    ? `set security policies global policy ${name}`
    : `set security policies from-zone ${from} to-zone ${to} policy ${name}`;
  const all = { 'source-address': 'any', 'destination-address': 'any', application: 'any', ...match };
  return [...Object.entries(all).flatMap(([key, value]) => [value].flat().map((v) => `${head} match ${key} ${v}`)), `${head} then ${action}`].join('\n') + '\n';
}
