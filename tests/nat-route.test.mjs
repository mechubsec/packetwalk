import test from 'node:test';
import assert from 'node:assert/strict';
import { BASE, policy, run, stage } from './helpers.mjs';

const VISITOR = { sourceIp: '203.0.113.50', destIp: '198.51.100.10' };
const dnat = (set, rule, address, pool) => `
set security nat destination pool ${pool} address ${address}
set security nat destination rule-set ${set} rule ${rule} match destination-address 198.51.100.10/32
set security nat destination rule-set ${set} rule ${rule} then destination-nat pool ${pool}
`;
const FROM_ZONE = `${BASE}set security nat destination rule-set z from zone untrust\n`;
const PUBLISHED = FROM_ZONE + dnat('z', 'web', '10.10.10.20/32', 'inside');
const OPEN = 'set security policies default-policy permit-all\n';
const natted = (config, over) => stage(run(config, { ...VISITOR, ...over }), 'dnat').text;

test('destination NAT happens before policy, so the policy must name the private address', () => {
  const book = 'set security address-book global address public 198.51.100.10/32\nset security address-book global address private 10.10.10.20/32\n';
  const forPublic = PUBLISHED + book + policy('untrust', 'trust', 'p', 'permit', { 'destination-address': 'public' });
  const forPrivate = PUBLISHED + book + policy('untrust', 'trust', 'p', 'permit', { 'destination-address': 'private' });
  assert.equal(run(forPublic, VISITOR).verdict, 'dropped');
  const result = run(forPrivate, VISITOR);
  assert.equal(result.verdict, 'through');
  assert.equal(result.packetOut.destIp, '10.10.10.20');
  assert.equal(result.packetOut.egress, 'ge-0/0/1.0');
  assert.deepEqual(result.steps.map((s) => s.stage), ['arrives', 'screen', 'dnat', 'route', 'policy', 'snat', 'egress']);
});

test('a pool port written on its own line translates the port', () => {
  const result = run(`${PUBLISHED}set security nat destination pool inside address port 8443\n${OPEN}`, VISITOR);
  assert.equal(result.packetOut.destPort, 8443);
  assert.equal(result.packetOut.destIp, '10.10.10.20');
});

test('static NAT wins over destination NAT, and works backwards for the source', () => {
  const config = `${PUBLISHED}${OPEN}
set security nat static rule-set s from zone untrust
set security nat static rule-set s rule one match destination-address 198.51.100.10/32
set security nat static rule-set s rule one then static-nat prefix 10.10.10.30/32
`;
  assert.equal(run(config, VISITOR).packetOut.destIp, '10.10.10.30');
  const out = run(config, { sourceIp: '10.10.10.30' });
  assert.equal(out.packetOut.sourceIp, '198.51.100.10');
});

test('an interface rule-set beats a zone rule-set', () => {
  const config = `${PUBLISHED}${OPEN}set security nat destination rule-set i from interface ge-0/0/0.0\n${dnat('i', 'other', '10.10.10.40/32', 'b')}`;
  assert.match(natted(config), /rule other/);
});

test('when the more specific rule-set has no matching rule, packetwalk does not guess', () => {
  const config = `${PUBLISHED}${OPEN}set security nat destination rule-set i from interface ge-0/0/0.0
set security nat destination pool b address 10.10.10.40/32
set security nat destination rule-set i rule other match destination-address 198.51.100.99/32
set security nat destination rule-set i rule other then destination-nat pool b
`;
  assert.equal(run(config, VISITOR).verdict, 'unknown');
});

test('first NAT rule wins, and off stops the search', () => {
  assert.match(natted(PUBLISHED + dnat('z', 'second', '10.10.10.40/32', 'b') + OPEN), /rule web/);
  const off = `${FROM_ZONE}set security nat destination rule-set z rule keep match destination-address 198.51.100.10/32
set security nat destination rule-set z rule keep then destination-nat off
${dnat('z', 'web', '10.10.10.20/32', 'inside')}${OPEN}`;
  assert.match(natted(off), /rule keep matches and leaves/);
});

test('a NAT rule with a statement that is not understood cannot be decided', () => {
  const config = `${PUBLISHED}${OPEN}set security nat destination rule-set z rule web match destinaton-port 22\n`;
  const result = run(config, VISITOR);
  assert.equal(result.verdict, 'unknown');
  assert.equal(stage(result, 'dnat').state, 'unknown');
});

test('source NAT: interface, pool, off', () => {
  const rules = (then) => `${BASE}${OPEN}set security nat source pool p address 198.51.100.30/32
set security nat source rule-set out from zone trust
set security nat source rule-set out to zone untrust
set security nat source rule-set out rule r match source-address 10.10.10.0/24
set security nat source rule-set out rule r then source-nat ${then}
`;
  assert.equal(run(rules('interface')).packetOut.sourceIp, '198.51.100.2');
  assert.equal(run(rules('pool p')).packetOut.sourceIp, '198.51.100.30');
  assert.equal(run(rules('off')).packetOut.sourceIp, '10.10.10.5');
});

const routed = (routes, destIp = '10.20.30.40') => run(BASE + OPEN + routes, { destIp });
const route = (prefix, rest) => `set routing-options static route ${prefix} ${rest}\n`;

test('the longest prefix wins and a connected route beats a static one', () => {
  const routes = route('10.20.0.0/16', 'next-hop 10.10.10.9') + route('10.20.30.0/24', 'next-hop 172.16.50.9');
  assert.equal(routed(routes).packetOut.egress, 'ge-0/0/2.0');
  assert.equal(routed(routes).packetOut.nextHop, '172.16.50.9');
  assert.equal(routed(route('172.16.50.0/24', 'next-hop 198.51.100.1'), '172.16.50.7').packetOut.nextHop, null);
});

test('discard, qualified next hops, preference, next-table and st0', () => {
  assert.equal(routed(route('10.20.30.0/24', 'discard')).verdict, 'dropped');
  const two = route('10.20.30.0/24', 'qualified-next-hop 10.10.10.9 preference 20') + route('10.20.30.0/24', 'qualified-next-hop 172.16.50.9 preference 10');
  assert.equal(routed(two).packetOut.egress, 'ge-0/0/2.0');
  const tunnel = `set interfaces st0 unit 1 family inet\nset security zones security-zone vpn interfaces st0.1\n${route('10.20.0.0/16', 'next-hop st0.1')}`;
  assert.match(routed(tunnel).summary, /into the tunnel/);
  const zero = run(`${BASE.replace('next-hop 198.51.100.1', 'next-hop st0.0')}set security zones security-zone vpn interfaces st0.0\n${OPEN}`, {});
  assert.equal(zero.packetOut.egress, 'st0.0');
  const table = `${route('10.20.0.0/16', 'next-table other.inet.0')}set routing-instances other instance-type virtual-router
set routing-instances other routing-options static route 10.20.30.0/24 discard\n`;
  assert.equal(routed(table).verdict, 'dropped');
});

test('a next hop that nothing reaches leaves the route unused', () => {
  const result = routed(route('10.20.30.0/24', 'next-hop 10.99.99.1'));
  assert.equal(result.packetOut.nextHop, '198.51.100.1');
  assert.ok(result.caveats.some((c) => c.includes('not used')));
});

test('no route is dropped, but unknown when routes can be learned', () => {
  const local = `${BASE.replace(/set routing-options.*\n/, '')}${OPEN}`;
  const lost = { destIp: '10.20.30.40' };
  assert.equal(run(local, lost).verdict, 'dropped');
  assert.equal(run(`${local}set protocols bgp group up neighbor 198.51.100.1\n`, lost).verdict, 'unknown');
  assert.equal(run(`${local}set interfaces ge-0/0/3 unit 0 family inet dhcp\n`, lost).verdict, 'unknown');
  const learned = run(`${BASE}${OPEN}set protocols ospf area 0 interface ge-0/0/1.0\n`, lost);
  assert.equal(learned.verdict, 'through');
  assert.ok(learned.caveats.some((c) => c.includes('learned route')));
});

test('routing instances keep their routes apart', () => {
  const config = `${BASE}${OPEN}set routing-instances blue instance-type virtual-router
set routing-instances blue interface ge-0/0/1.0
`;
  assert.equal(run(config, { destIp: '203.0.113.9' }).verdict, 'dropped');
  assert.equal(run(`${config}set routing-instances blue routing-options static route 203.0.113.0/24 next-hop 10.10.10.9\n`, {}).packetOut.egress, 'ge-0/0/1.0');
});

test('the management interface never carries transit traffic', () => {
  const fxp = 'set interfaces fxp0 unit 0 family inet address 172.16.50.200/24\n';
  assert.equal(run(BASE + fxp + OPEN, { destIp: '172.16.50.7' }).packetOut.egress, 'ge-0/0/2.0');
  const narrow = 'set interfaces fxp0 unit 0 family inet address 10.20.30.1/24\n';
  assert.equal(run(BASE + narrow + OPEN, { destIp: '10.20.30.40' }).verdict, 'unknown');
});

test('reth interfaces, vlan units and an address named like its prefix', () => {
  const config = `set interfaces reth0 vlan-tagging
set interfaces reth0 unit 0 vlan-id 10
set interfaces reth0 unit 0 family inet address 10.10.10.1/24
set interfaces reth0 unit 20 vlan-id 20
set interfaces reth0 unit 20 family inet address 172.16.50.1/24
set security zones security-zone trust interfaces reth0.0
set security zones security-zone guest interfaces reth0.20
set security address-book global address 10.10.10.0/24 10.10.10.0/24
${policy('trust', 'guest', 'p', 'permit', { 'source-address': '10.10.10.0/24' })}`;
  const result = run(config, { destIp: '172.16.50.7' });
  assert.equal(result.verdict, 'through');
  assert.equal(result.packetOut.egress, 'reth0.20');
});

test('IPv6 end to end', () => {
  const config = `set security forwarding-options family inet6 mode flow-based
set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8:1::2/64
set interfaces ge-0/0/1 unit 0 family inet6 address 2001:db8:2::1/64
set routing-options rib inet6.0 static route ::/0 next-hop 2001:db8:1::1
set security zones security-zone untrust interfaces ge-0/0/0.0
set security zones security-zone trust interfaces ge-0/0/1.0
set security address-book global address web 2001:db8:2::20/128
set security nat destination pool p address 2001:db8:2::20/128
set security nat destination rule-set r from zone untrust
set security nat destination rule-set r rule pub match destination-address 2001:db8:1::10/128
set security nat destination rule-set r rule pub then destination-nat pool p
${policy('untrust', 'trust', 'in', 'permit', { 'destination-address': 'web', application: 'junos-https' })}`;
  const result = run(config, { sourceIp: '2001:db8:ffff::5', destIp: '2001:db8:1::10' });
  assert.equal(result.verdict, 'through');
  assert.equal(result.packetOut.destIp, '2001:db8:2::20');
  assert.equal(result.packetOut.egress, 'ge-0/0/1.0');
  assert.equal(run(config, { sourceIp: '2001:db8:2::9', destIp: '2001:db8:ffff::1' }).verdict, 'dropped');
  assert.equal(run(config.replace('flow-based', 'drop'), { sourceIp: '2001:db8:ffff::5', destIp: '2001:db8:1::10' }).verdict, 'dropped');
});

test('screen land drops only when source equals destination', () => {
  const config = `${BASE}${OPEN}set security screen ids-option s tcp land\nset security zones security-zone trust screen s\n`;
  assert.equal(stage(run(config, { destIp: '10.10.10.5' }), 'screen').state, 'stop');
  assert.equal(stage(run(config), 'screen').state, 'pass');
  assert.equal(stage(run(`${config}set security screen ids-option s alarm-without-drop\n`, { destIp: '10.10.10.5' }), 'screen').state, 'pass');
});

test('a bad packet names the field', () => {
  assert.throws(() => run(BASE, { sourceIp: '10.1' }), { field: 'sourceIp' });
  assert.throws(() => run(BASE, { destIp: '2001:db8::1' }), { field: 'destIp' });
  assert.throws(() => run(BASE, { destPort: '70000' }), { field: 'destPort' });
});
