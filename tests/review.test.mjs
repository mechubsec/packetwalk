import test from 'node:test';
import assert from 'node:assert/strict';
import { ingressChoices, parse, portNumber, protocolNumber } from '../src/junos.js';
import { BASE, policy, run, stage } from './helpers.mjs';

const OPEN = 'set security policies default-policy permit-all\n';
const out = (name, action, match) => policy('trust', 'untrust', name, action, match);

test('a parent and its child can both be deactivated', () => {
  const model = parse(`${BASE}deactivate interfaces ge-0/0/2\ndeactivate interfaces ge-0/0/2 unit 0\n`);
  assert.deepEqual(model.notUnderstood, []);
});

test('a named port with a hyphen is a port, not a range', () => {
  for (const [key, over] of [['destination-port', { destPort: 20 }], ['source-port', { sourcePort: 20 }]]) {
    const app = `set applications application data protocol tcp ${key} ftp-data\n`;
    assert.equal(run(BASE + app + out('a', 'permit', { application: 'data' }), over).verdict, 'through', key);
  }
});

test('an object or description that says apply-groups or apply-macro is not a directive', () => {
  for (const name of ['apply-groups', 'apply-groups-except', 'apply-macro']) {
    const config = `${BASE}set security address-book global address ${name} 10.10.10.0/24
set security address-book global address ${name} description ${name}
${out(name, 'permit', { 'source-address': name })}`;
    const result = run(config);
    assert.equal(result.verdict, 'through', name);
    assert.equal(parse(config).applyGroups.length, 0, name);
  }
  const real = parse(`${BASE}set apply-groups node0\nset interfaces ge-0/0/0 apply-groups-except x\nset system apply-macro m key value\n`);
  assert.equal(real.applyGroups.length, 2);
  assert.deepEqual(real.notUnderstood, []);
});

test('two sets that share a third are not a loop', () => {
  const apps = `set applications application-set shared application junos-ssh
set applications application-set left application-set shared
set applications application-set right application-set shared
set applications application-set root application-set left
set applications application-set root application-set right
`;
  assert.equal(run(BASE + apps + out('a', 'permit', { application: 'root' })).verdict, 'dropped');
  const book = `set security address-book global address h 172.16.50.9/32
set security address-book global address-set shared address h
set security address-book global address-set left address-set shared
set security address-book global address-set right address-set shared
set security address-book global address-set root address-set left
set security address-book global address-set root address-set right
`;
  assert.equal(run(BASE + book + out('a', 'permit', { 'source-address': 'root' })).verdict, 'dropped');
  const loop = 'set applications application-set x application-set x\n';
  assert.equal(run(BASE + loop + out('a', 'permit', { application: 'x' })).verdict, 'unknown');
});

test('a scheduled policy that cannot match anyway is a plain no', () => {
  const scheduled = (match) => `${BASE}${out('a', 'permit', match)}set security policies from-zone trust to-zone untrust policy a scheduler-name night\n`;
  assert.equal(run(scheduled({ application: 'junos-ssh' })).verdict, 'dropped');
  assert.equal(run(scheduled({})).verdict, 'unknown');
});

const staticRule = (extra = '') => `${BASE}${OPEN}set security nat static rule-set s from zone untrust
set security nat static rule-set s rule one match destination-address 198.51.100.10/32
set security nat static rule-set s rule one then static-nat prefix 10.10.10.30/32
${extra}`;
const PING = { sourceIp: '203.0.113.50', destIp: '198.51.100.10', protocol: 'icmp' };

test('address-only static NAT translates a ping', () => {
  const result = run(staticRule(), PING);
  assert.equal(result.verdict, 'through');
  assert.equal(result.packetOut.destIp, '10.10.10.30');
  assert.equal(result.packetOut.destPort, null);
});

test('a destination pool port does not give a ping a port', () => {
  const nat = `set security nat destination pool p address 10.10.10.20/32
set security nat destination pool p address port 8443
set security nat destination rule-set r from zone untrust
set security nat destination rule-set r rule x match destination-address 198.51.100.10/32
set security nat destination rule-set r rule x then destination-nat pool p
`;
  assert.equal(run(BASE + OPEN + nat, PING).packetOut.destPort, null);
});

test('static NAT has no protocol or application match, so one is not understood', () => {
  for (const extra of ['match protocol udp', 'match application junos-ssh']) {
    const config = staticRule(`set security nat static rule-set s rule one ${extra}\n`);
    assert.equal(parse(config).notUnderstood.length, 1, extra);
    assert.equal(run(config, { sourceIp: '203.0.113.50', destIp: '198.51.100.10' }).verdict, 'unknown', extra);
    assert.equal(stage(run(config, { sourceIp: '10.10.10.30' }), 'snat').state, 'unknown', extra);
  }
});

test('a disabled interface owns none of its units\' addresses', () => {
  const config = `${BASE}set security zones security-zone trust host-inbound-traffic system-services ssh
set interfaces ge-0/0/2 disable
`;
  const result = run(config, { destIp: '172.16.50.1', destPort: 22 });
  assert.doesNotMatch(stage(result, 'route').text, /address on ge-0\/0\/2/);
});

test('a chosen ingress interface stays chosen when the config loses it', () => {
  const model = parse(BASE);
  assert.deepEqual(ingressChoices(model, 'ge-0/0/1.0').map((c) => c.value), ['', 'ge-0/0/0.0', 'ge-0/0/1.0', 'ge-0/0/2.0']);
  const gone = ingressChoices(model, 'ge-9/9/9.0');
  assert.deepEqual(gone.at(-1), { value: 'ge-9/9/9.0', label: 'ge-9/9/9.0 (not in this config)' });
  assert.equal(run(BASE, { ingress: 'ge-9/9/9.0' }).verdict, 'unknown');
});

test('port and protocol words never come from the object prototype', () => {
  for (const word of ['constructor', 'toString', '__proto__']) {
    assert.equal(portNumber(word), null);
    assert.equal(protocolNumber(word), null);
  }
});

test('sets that share members are each worked out once', () => {
  const lines = [];
  for (let layer = 0; layer < 30; layer += 1) {
    for (const side of ['a', 'b']) {
      const members = layer === 29 ? ['h'] : [`a${layer + 1}`, `b${layer + 1}`];
      for (const member of members) {
        lines.push(`set applications application-set ${side}${layer} application${member === 'h' ? '' : '-set'} ${member}`);
        lines.push(`set security address-book global address-set ${side}${layer} address${member === 'h' ? '' : '-set'} ${member}`);
      }
    }
  }
  lines.push('set applications application h protocol tcp destination-port 22', 'set security address-book global address h 192.0.2.9/32');
  const config = `${BASE}${lines.join('\n')}\n${policy('trust', 'untrust', 'deep', 'permit', { application: 'a0' })}${policy('trust', 'untrust', 'deep2', 'permit', { 'destination-address': 'a0' })}`;
  const started = performance.now();
  assert.equal(run(config).verdict, 'dropped');
  assert.ok(performance.now() - started < 1000);
});
