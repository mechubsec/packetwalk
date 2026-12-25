import test from 'node:test';
import assert from 'node:assert/strict';
import { BASE, policy, run, stage } from './helpers.mjs';

const verdict = (extra, over) => run(BASE + extra, over).verdict;
const BOOK = 'set security address-book global address lan 10.10.10.0/24\nset security address-book global address host 10.10.10.5/32\n';
const out = (name, action, match) => policy('trust', 'untrust', name, action, match);
const anywhere = (name, action, match) => policy('global', null, name, action, match);

test('policies are read in order', () => {
  assert.equal(verdict(out('a', 'deny') + out('b', 'permit')), 'dropped');
  assert.equal(verdict(out('a', 'permit') + out('b', 'deny')), 'through');
  assert.equal(verdict(out('a', 'reject')), 'dropped');
});

test('global policies come after zone pairs, then the default policy', () => {
  assert.equal(verdict(anywhere('g', 'deny') + out('a', 'permit')), 'through');
  assert.equal(verdict(anywhere('g', 'permit')), 'through');
  assert.equal(verdict(anywhere('g', 'permit', { 'from-zone': 'guest' })), 'dropped');
  assert.equal(verdict(anywhere('g', 'permit', { 'from-zone': ['guest', 'trust'], 'to-zone': 'untrust' })), 'through');
  assert.equal(verdict(''), 'dropped');
  assert.equal(verdict('set security policies default-policy permit-all\n'), 'through');
});

test('traffic inside one zone needs a policy too', () => {
  const inside = { destIp: '10.10.10.99' };
  assert.equal(verdict(out('a', 'permit'), inside), 'dropped');
  assert.equal(verdict(policy('trust', 'trust', 'intra'), inside), 'through');
});

test('excluded addresses invert the match, also when the flag is on its own line', () => {
  const excluded = (address) => `${BOOK}${out('a', 'permit', { 'source-address': address })}set security policies from-zone trust to-zone untrust policy a match source-address-excluded\n`;
  assert.equal(verdict(excluded('host')), 'dropped');
  assert.equal(verdict(excluded('host'), { sourceIp: '10.10.10.6' }), 'through');
});

test('nested address-sets, attached books and zone books, ranges', () => {
  const nested = `set security address-book inner address host 10.10.10.5/32
set security address-book inner address-set one address host
set security address-book inner address-set two address-set one
set security address-book inner attach zone trust
`;
  assert.equal(verdict(nested + out('a', 'permit', { 'source-address': 'two' })), 'through');
  assert.equal(verdict(nested.replace('zone trust', 'zone guest') + out('a', 'permit', { 'source-address': 'two' })), 'unknown');
  const zoneBook = 'set security zones security-zone trust address-book address mine range-address 10.10.10.4 to 10.10.10.6\n';
  assert.equal(verdict(zoneBook + out('a', 'permit', { 'source-address': 'mine' })), 'through');
  assert.equal(verdict(zoneBook + out('a', 'permit', { 'source-address': 'mine' }), { sourceIp: '10.10.10.7' }), 'dropped');
});

test('port ranges, terms, source ports, protocol numbers, application-sets', () => {
  const apps = `set applications application range protocol tcp
set applications application range destination-port 8000-8010
set applications application two term a protocol udp destination-port 53
set applications application two term b protocol tcp destination-port https
set applications application src protocol 6 source-port 1000-2000
set applications application-set inner application range
set applications application-set outer application-set inner
`;
  const with_ = (application) => apps + out('a', 'permit', { application });
  assert.equal(verdict(with_('range'), { destPort: 8010 }), 'through');
  assert.equal(verdict(with_('range'), { destPort: 8011 }), 'dropped');
  assert.equal(verdict(with_('outer'), { destPort: 8000 }), 'through');
  assert.equal(verdict(with_('two'), { destPort: 443 }), 'through');
  assert.equal(verdict(with_('two'), { destPort: 53, protocol: 'udp' }), 'through');
  assert.equal(verdict(with_('two'), { destPort: 53 }), 'dropped');
  assert.equal(verdict(with_('src'), { sourcePort: 1500 }), 'through');
  assert.equal(verdict(with_('src')), 'dropped');
  assert.equal(verdict(with_('junos-icmp-ping'), { protocol: 'icmp' }), 'through');
});

test('what cannot be resolved is unknown: undefined names, dns-name, wildcard, feeds, identity, schedule', () => {
  assert.equal(verdict(out('a', 'permit', { application: 'mystery' })), 'unknown');
  assert.equal(verdict(out('a', 'permit', { application: 'junos-defaults' })), 'unknown');
  assert.equal(verdict(out('a', 'permit', { 'destination-address': 'nowhere' })), 'unknown');
  for (const value of ['dns-name web.example', 'wildcard-address 10.0.0.1/255.0.255.255']) {
    assert.equal(verdict(`set security address-book global address odd ${value}\n${out('a', 'permit', { 'destination-address': 'odd' })}`), 'unknown');
  }
  for (const extra of ['match source-identity any', 'match url-category any', 'scheduler-name office-hours']) {
    assert.equal(verdict(`${out('a', 'permit')}set security policies from-zone trust to-zone untrust policy a ${extra}\n`), 'unknown');
  }
});

test('an unknown policy ahead: same action stands, different action is "can\'t tell"', () => {
  const vague = (action) => out('vague', action, { application: 'mystery' });
  const same = run(BASE + vague('permit') + out('clear', 'permit'));
  assert.equal(same.verdict, 'through');
  assert.ok(same.caveats.some((c) => c.includes('vague')));
  const differ = run(BASE + vague('deny') + out('clear', 'permit'));
  assert.equal(differ.verdict, 'unknown');
  assert.match(differ.summary, /vague/);
  assert.equal(verdict(vague('deny')), 'dropped');
  assert.equal(verdict(vague('permit')), 'unknown');
});

test('a misspelled match keyword never widens a rule', () => {
  const head = 'set security policies from-zone trust to-zone untrust policy a';
  const typo = `${head} match source-adress host\n${head} match source-address any\n${head} match destination-address any\n${head} match application any\n${head} then permit\n`;
  const result = run(BASE + BOOK + typo);
  assert.equal(result.verdict, 'unknown');
  assert.ok(stage(result, 'policy').lines.length >= 5);
  assert.equal(run(BASE + typo.replaceAll(`${head} match source-adress host\n`, '')).verdict, 'through');
  const oneLine = `${head} match source-address any destination-address any aplication junos-ssh application any\n${head} then permit\n`;
  assert.equal(verdict(oneLine), 'unknown');
  assert.equal(verdict(`${head} match source-address any\n${head} then permit\n`), 'unknown');
});

test('a misspelled hierarchy word is not skipped', () => {
  const permit = out('a', 'permit');
  assert.equal(verdict(`set security policies from-zone trust to-zone untrust polcy stop then deny\n${permit}`), 'unknown');
  assert.equal(verdict(`set security polices global policy stop then deny\n${permit}`), 'unknown');
  assert.equal(verdict(`set security zones security-zone trust interfaes ge-0/0/1.0\n${permit}`), 'unknown');
  assert.equal(verdict(`set interfaces ge-0/0/1 unit 0 family inet adress 10.0.0.1/8\n${permit}`), 'unknown');
  assert.equal(verdict(`set security policies from-zone trsut to-zone untrust policy stop match source-address any\n${permit}`), 'unknown');
  assert.equal(verdict(permit, { ingress: 'ge-9/9/9.0' }), 'unknown');
  assert.equal(verdict(`set routing-options satic route 0.0.0.0/0 discard\n${permit}`), 'unknown');
});

const dyn = (from, to, name, action, value = 'any', match = {}) => policy(from, to, name, action, { ...match, 'dynamic-application': value });

test('policies with dynamic-application are looked up after those without', () => {
  const narrow = { 'source-address': 'host' };
  const config = BASE + BOOK + dyn('global', null, 'broad', 'permit') + anywhere('block', 'deny', narrow);
  const picked = run(config);
  assert.equal(picked.verdict, 'dropped');
  assert.match(stage(picked, 'policy').text, /block.*ahead of global policy broad/);
  assert.equal(run(config, { sourceIp: '10.10.10.6' }).verdict, 'through');
  assert.equal(verdict(dyn('trust', 'untrust', 'x', 'permit') + out('y', 'deny')), 'dropped');
  assert.equal(verdict(dyn('trust', 'untrust', 'x', 'permit', 'junos:HTTP')), 'unknown');
  assert.equal(verdict(dyn('trust', 'untrust', 'x', 'permit', 'none')), 'unknown');
});

test('a zone policy with dynamic-application against a global one without: not measured', () => {
  const config = (action) => dyn('trust', 'untrust', 'app', 'permit') + anywhere('plain', action);
  const clash = run(BASE + config('deny'));
  assert.equal(clash.verdict, 'unknown');
  assert.match(clash.summary, /app.*plain/);
  const agree = run(BASE + config('permit'));
  assert.equal(agree.verdict, 'through');
  assert.ok(agree.caveats.some((c) => c.includes('plain')));
});

test('a walk that reaches policy offers both match-policies commands, as the policy sees the packet', () => {
  const nat = `set security nat destination pool p address 10.10.10.20/32
set security nat destination pool p address port 8443
set security nat destination rule-set r from zone untrust
set security nat destination rule-set r rule pub match destination-address 198.51.100.10/32
set security nat destination rule-set r rule pub then destination-nat pool p
`;
  const result = run(BASE + nat, { sourceIp: '203.0.113.50', destIp: '198.51.100.10' });
  const tail = 'from-zone untrust to-zone trust source-ip 203.0.113.50 destination-ip 10.10.10.20 source-port 50000 destination-port 8443 protocol tcp';
  assert.deepEqual(result.commands, [`show security match-policies ${tail}`, `show security match-policies global ${tail}`]);
  assert.deepEqual(run(BASE.replace(/set routing-options.*\n/, '')).commands, []);
});

const SELF = { destIp: '10.10.10.1', destPort: 22 };
const zoneServices = (...names) => names.map((n) => `set security zones security-zone trust host-inbound-traffic system-services ${n}\n`).join('');

test('host-inbound: allowed, refused, except', () => {
  assert.equal(verdict(zoneServices('ssh'), SELF), 'host');
  assert.equal(verdict(zoneServices('ping'), SELF), 'dropped');
  assert.equal(verdict('', SELF), 'dropped');
  assert.equal(verdict(zoneServices('all'), SELF), 'host');
  assert.equal(verdict(zoneServices('all', 'ssh except'), SELF), 'dropped');
  assert.equal(verdict(zoneServices('any-service'), { ...SELF, destPort: 9999 }), 'host');
  assert.equal(verdict(zoneServices('ping'), { ...SELF, protocol: 'icmp' }), 'host');
  assert.equal(verdict(zoneServices('all'), { ...SELF, destPort: 9999 }), 'unknown');
});

test('interface host-inbound replaces the zone setting', () => {
  const port = 'set security zones security-zone trust interfaces ge-0/0/1.0 host-inbound-traffic system-services ping\n';
  assert.equal(verdict(zoneServices('ssh') + port, SELF), 'dropped');
  assert.equal(verdict(port, { ...SELF, protocol: 'icmp' }), 'host');
});

test('junos-host policy applies when configured; no match there is not guessed', () => {
  const ssh = zoneServices('ssh');
  assert.equal(verdict(ssh + policy('trust', 'junos-host', 'no', 'deny'), SELF), 'dropped');
  assert.equal(verdict(ssh + policy('trust', 'junos-host', 'no', 'deny', { application: 'junos-telnet' }), SELF), 'unknown');
  assert.equal(verdict(ssh, { ...SELF, destIp: '172.16.50.1' }), 'unknown');
});
