import test from 'node:test';
import assert from 'node:assert/strict';
import { parse } from '../src/junos.js';
import { walk } from '../src/walk.js';
import { EXAMPLES, SAMPLE_CONFIG } from '../src/sample.js';
import { run, stage } from './helpers.mjs';

const SPLIT = `set interfaces ge-0/0/0 unit 0 family inet address 198.51.100.2/24
set interfaces ge-0/0/1 unit 0 family inet address 10.10.10.1/24
set routing-options static route 0.0.0.0/0 next-hop 198.51.100.1
set security zones security-zone untrust interfaces ge-0/0/0.0
set security zones security-zone trust interfaces ge-0/0/1.0
set security address-book global address web 10.10.10.20/32
set applications application web-alt protocol tcp
set applications application web-alt destination-port 8443
set security nat destination pool p address 10.10.10.20/32
set security nat destination rule-set r from zone untrust
set security nat destination rule-set r rule pub match destination-address 198.51.100.10/32
set security nat destination rule-set r rule pub then destination-nat pool p
set security policies from-zone untrust to-zone trust policy web-in match source-address any
set security policies from-zone untrust to-zone trust policy web-in match destination-address web
set security policies from-zone untrust to-zone trust policy web-in match application junos-https
set security policies from-zone untrust to-zone trust policy web-in match application web-alt
set security policies from-zone untrust to-zone trust policy web-in then permit`;

const ONE_LINE = `set interfaces ge-0/0/0 unit 0 family inet address 198.51.100.2/24
set interfaces ge-0/0/1 unit 0 family inet address 10.10.10.1/24
set routing-options static route 0.0.0.0/0 next-hop 198.51.100.1
set security zones security-zone untrust interfaces ge-0/0/0.0
set security zones security-zone trust interfaces ge-0/0/1.0
set security address-book global address web 10.10.10.20/32
user@host# set applications application web-alt protocol tcp destination-port 8443
set security nat destination pool p address 10.10.10.20/32
set security nat destination rule-set r from zone untrust
set security nat destination rule-set r rule pub match destination-address 198.51.100.10/32
set security nat destination rule-set r rule pub then destination-nat pool p
set security policies from-zone untrust to-zone trust policy web-in match source-address any destination-address web application [ junos-https web-alt ]
set security policies from-zone untrust to-zone trust policy web-in then permit`;

const CURLY = `## Last commit: today
interfaces {
    ge-0/0/0 { unit 0 { family inet { address 198.51.100.2/24; } } }
    ge-0/0/1 {
        unit 0 {
            family inet {
                address 10.10.10.1/24;
            }
        }
    }
}
routing-options { static { route 0.0.0.0/0 next-hop 198.51.100.1; } }
security {
    /* a comment
       over two lines */
    address-book { global { address web 10.10.10.20/32; } }
    nat {
        destination {
            pool p { address { 10.10.10.20/32; } }
            rule-set r {
                from zone untrust;
                rule pub {
                    match { destination-address 198.51.100.10/32; }
                    then { destination-nat { pool { p; } } }
                }
            }
        }
    }
    policies {
        from-zone untrust to-zone trust {
            policy web-in {
                description "publish { the web }";
                match {
                    source-address any;
                    destination-address web;
                    application [ junos-https web-alt ];
                }
                then { permit; }
            }
        }
    }
    zones {
        security-zone untrust { interfaces { ge-0/0/0.0; } }
        security-zone trust { interfaces { ge-0/0/1.0 { } } }
    }
}
applications { application web-alt { protocol tcp; destination-port 8443; } }`;

const bare = (result) => JSON.parse(JSON.stringify(result, (key, value) => (key === 'lines' ? undefined : value)));
const PACKETS = [
  { sourceIp: '203.0.113.50', destIp: '198.51.100.10', protocol: 'tcp', destPort: 443 },
  { sourceIp: '203.0.113.50', destIp: '198.51.100.10', protocol: 'tcp', destPort: 8443 },
  { sourceIp: '203.0.113.50', destIp: '10.10.10.21', protocol: 'tcp', destPort: 443 },
  { sourceIp: '10.10.10.5', destIp: '203.0.113.9', protocol: 'udp', destPort: 53 },
];

test('one-line, display-set and curly forms walk the same', () => {
  for (const each of PACKETS) {
    const split = bare(walk(parse(SPLIT), each));
    assert.deepEqual(bare(walk(parse(ONE_LINE), each)), split);
    assert.deepEqual(bare(walk(parse(CURLY), each)), split);
  }
  assert.deepEqual(PACKETS.map((each) => walk(parse(ONE_LINE), each).verdict), ['through', 'through', 'dropped', 'dropped']);
});

test('the one-line match clause is not read as any/any/any', () => {
  const result = run(ONE_LINE, { sourceIp: '203.0.113.50', destIp: '10.10.10.21' });
  assert.equal(result.verdict, 'dropped');
  assert.match(result.summary, /default-policy/);
});

test('a deactivated policy is ignored in both formats', () => {
  const off = 'deactivate security policies from-zone untrust to-zone trust policy web-in';
  const visitor = { sourceIp: '203.0.113.50', destIp: '198.51.100.10' };
  assert.equal(run(`${ONE_LINE}\n${off}`, visitor).verdict, 'dropped');
  assert.equal(run(`${SPLIT}\n${off}`, visitor).verdict, 'dropped');
  assert.equal(run(CURLY.replace('policy web-in', 'inactive: policy web-in'), visitor).verdict, 'dropped');
});

test('a deactivate that switches off nothing we can see is reported, not ignored', () => {
  const result = run(`${ONE_LINE}\ndeactivate security policies from-zone untrust to-zone trust policy web-in match application web-alt destination-address web`,
    { sourceIp: '203.0.113.50', destIp: '198.51.100.10' });
  assert.equal(result.verdict, 'unknown');
});

test('lines point at the source line, in both formats', () => {
  const visitor = { sourceIp: '203.0.113.50', destIp: '198.51.100.10' };
  const set = run(SPLIT, visitor);
  const lineOf = (text, needle) => text.split('\n').findIndex((line) => line.includes(needle)) + 1;
  assert.deepEqual(stage(set, 'policy').lines, [13, 14, 15, 16, 17]);
  assert.ok(stage(set, 'dnat').lines.includes(lineOf(SPLIT, 'match destination-address 198.51.100.10')));
  const curly = CURLY;
  assert.ok(stage(run(curly, visitor), 'policy').lines.includes(lineOf(curly, 'destination-address web;')));
  assert.ok(stage(run(curly, visitor), 'route').lines.includes(lineOf(curly, 'address 10.10.10.1/24')));
});

test('truncated or garbled text gives "can\'t tell", never a result', () => {
  const visitor = { sourceIp: '203.0.113.50', destIp: '198.51.100.10' };
  assert.equal(run(`${SPLIT}\nsecurity-zone wrapped line`, visitor).verdict, 'unknown');
  assert.equal(run(`${SPLIT}\ndelete security policies`, visitor).verdict, 'unknown');
  assert.equal(run(CURLY.slice(0, -40), visitor).verdict, 'unknown');
  assert.equal(run('hello world', visitor).verdict, 'unknown');
  assert.match(run('set logical-systems a security zones security-zone x', visitor).summary, /logical-systems/);
});

test('the sample config walks its three examples', () => {
  const model = parse(SAMPLE_CONFIG);
  assert.deepEqual(model.notUnderstood, []);
  assert.deepEqual(EXAMPLES.map((each) => walk(model, each).verdict), ['through', 'dropped', 'dropped']);
});
