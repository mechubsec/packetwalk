/** A small branch firewall: documentation and private addresses only. */
export const SAMPLE_CONFIG = `set interfaces ge-0/0/0 unit 0 description "to the internet"
set interfaces ge-0/0/0 unit 0 family inet address 198.51.100.2/24
set interfaces ge-0/0/1 unit 0 family inet address 10.10.10.1/24
set interfaces ge-0/0/2 unit 0 family inet address 172.16.50.1/24
set routing-options static route 0.0.0.0/0 next-hop 198.51.100.1
set security screen ids-option edge tcp land
set security screen ids-option edge tcp syn-flood attack-threshold 200
set security zones security-zone untrust screen edge
set security zones security-zone untrust host-inbound-traffic system-services ping
set security zones security-zone untrust interfaces ge-0/0/0.0
set security zones security-zone trust host-inbound-traffic system-services ssh
set security zones security-zone trust host-inbound-traffic system-services ping
set security zones security-zone trust interfaces ge-0/0/1.0
set security zones security-zone guest host-inbound-traffic system-services dhcp
set security zones security-zone guest interfaces ge-0/0/2.0
set security address-book global address web 10.10.10.20/32
set security address-book global address lan 10.10.10.0/24
set security address-book global address guests 172.16.50.0/24
set applications application web-alt protocol tcp destination-port 8443
set security nat destination pool web-server address 10.10.10.20/32
set security nat destination rule-set from-internet from zone untrust
set security nat destination rule-set from-internet rule publish-web match destination-address 198.51.100.10/32
set security nat destination rule-set from-internet rule publish-web match destination-port 443
set security nat destination rule-set from-internet rule publish-web then destination-nat pool web-server
set security nat source rule-set lan-out from zone trust
set security nat source rule-set lan-out from zone guest
set security nat source rule-set lan-out to zone untrust
set security nat source rule-set lan-out rule hide match source-address 0.0.0.0/0
set security nat source rule-set lan-out rule hide then source-nat interface
set security policies from-zone untrust to-zone trust policy web-in match source-address any destination-address web application [ junos-https web-alt ]
set security policies from-zone untrust to-zone trust policy web-in then permit
set security policies from-zone trust to-zone untrust policy lan-out match source-address lan destination-address any application any
set security policies from-zone trust to-zone untrust policy lan-out then permit
set security policies from-zone guest to-zone trust policy no-lan match source-address any destination-address any application any
set security policies from-zone guest to-zone trust policy no-lan then deny
set security policies from-zone guest to-zone untrust policy browse match source-address guests
set security policies from-zone guest to-zone untrust policy browse match destination-address any
set security policies from-zone guest to-zone untrust policy browse match application [ junos-http junos-https junos-dns-udp ]
set security policies from-zone guest to-zone untrust policy browse then permit
`;

/** One-click packets for the sample config. */
export const EXAMPLES = [
  { label: 'Internet to the web server', sourceIp: '203.0.113.50', destIp: '198.51.100.10', protocol: 'tcp', destPort: '443' },
  { label: 'Guest to the server over SSH', sourceIp: '172.16.50.30', destIp: '10.10.10.20', protocol: 'tcp', destPort: '22' },
  { label: 'Internet SSH to the firewall', sourceIp: '203.0.113.50', destIp: '198.51.100.2', protocol: 'tcp', destPort: '22' },
];
