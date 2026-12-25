// Predefined applications and system services. Only entries we are sure of: a name
// that is missing here is reported as unknown, which is safe. A wrong entry is not.

const tcp = (low, high = low) => ({ protocol: 6, dport: [low, high] });
const udp = (low, high = low) => ({ protocol: 17, dport: [low, high] });
const ipProtocol = (protocol) => ({ protocol });
const icmp = (icmpType, protocol = 1) => ({ protocol, icmpType });

/** Predefined junos-* applications as lists of terms. */
export const PREDEFINED_APPS = {
  'junos-http': [tcp(80)],
  'junos-https': [tcp(443)],
  'junos-ssh': [tcp(22)],
  'junos-telnet': [tcp(23)],
  'junos-ftp': [tcp(21)],
  'junos-tftp': [udp(69)],
  'junos-smtp': [tcp(25)],
  'junos-mail': [tcp(25)],
  'junos-smtps': [tcp(465)],
  'junos-pop3': [tcp(110)],
  'junos-imap': [tcp(143)],
  'junos-imaps': [tcp(993)],
  'junos-ldap': [tcp(389)],
  'junos-dns-udp': [udp(53)],
  'junos-dns-tcp': [tcp(53)],
  'junos-ntp': [udp(123)],
  'junos-syslog': [udp(514)],
  'junos-radius': [udp(1812)],
  'junos-radacct': [udp(1813)],
  'junos-tacacs': [tcp(49)],
  'junos-bgp': [tcp(179)],
  'junos-ike': [udp(500)],
  'junos-ike-nat': [udp(4500)],
  'junos-ms-sql': [tcp(1433)],
  'junos-sql-monitor': [udp(1434)],
  'junos-sqlnet-v2': [tcp(1521)],
  'junos-dhcp-client': [udp(68)],
  'junos-dhcp-server': [udp(67)],
  'junos-smb': [tcp(139), tcp(445)],
  'junos-rtsp': [tcp(554)],
  'junos-finger': [tcp(79)],
  'junos-whois': [tcp(43)],
  'junos-ident': [tcp(113)],
  'junos-nntp': [tcp(119)],
  'junos-rip': [udp(520)],
  'junos-gre': [ipProtocol(47)],
  'junos-ospf': [ipProtocol(89)],
  'junos-ping': [ipProtocol(1)],
  'junos-icmp-all': [ipProtocol(1)],
  'junos-icmp-ping': [icmp(8)],
  'junos-pingv6': [ipProtocol(58)],
  'junos-icmp6-all': [ipProtocol(58)],
  'junos-icmp6-echo-request': [icmp(128, 58)],
};

/** host-inbound-traffic system-services, as terms. */
export const SYSTEM_SERVICES = {
  ssh: [tcp(22)],
  telnet: [tcp(23)],
  ping: [icmp(8), icmp(128, 58)],
  http: [tcp(80)],
  https: [tcp(443)],
  ftp: [tcp(21)],
  netconf: [tcp(830)],
  snmp: [udp(161)],
  'snmp-trap': [udp(162)],
  dns: [udp(53), tcp(53)],
  ntp: [udp(123)],
  dhcp: [udp(67)],
  bootp: [udp(67)],
  dhcpv6: [udp(547)],
  ike: [udp(500), udp(4500)],
  tftp: [udp(69)],
  finger: [tcp(79)],
  rlogin: [tcp(513)],
  rsh: [tcp(514)],
  'xnm-clear-text': [tcp(3221)],
  'xnm-ssl': [tcp(3220)],
  traceroute: [udp(33434, 33523)],
  sip: [udp(5060)],
  'ident-reset': [tcp(113)],
};

/** host-inbound-traffic protocols, as terms. */
export const HOST_PROTOCOLS = {
  bgp: [tcp(179)],
  ospf: [ipProtocol(89)],
  ospf3: [ipProtocol(89)],
  rip: [udp(520)],
  ripng: [udp(521)],
  ldp: [udp(646), tcp(646)],
  msdp: [tcp(639)],
  bfd: [udp(3784, 3785), udp(4784)],
  pim: [ipProtocol(103)],
  igmp: [ipProtocol(2)],
  vrrp: [ipProtocol(112)],
};
