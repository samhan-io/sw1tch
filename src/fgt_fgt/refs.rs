//! Qui cite quoi dans une conf FortiGate : réglages dont la valeur est un nom d'interface, ou un nom d'objet.
//!
//! Ces listes sont fermées. Un réglage absent d'ici n'est jamais modifié : s'il contient le nom d'un
//! port renommé, il est signalé.

/// `(sections, réglages)` dont les valeurs sont des noms d'interfaces. `*` à la fin : toutes les sections qui commencent ainsi.
const IFACES: &[(&str, &str)] = &[
    ("system interface", "interface member fail-alert-interfaces dhcp-relay-interface"),
    ("system interface/ipv6", "ip6-upstream-interface interface"),
    ("system interface/ipv6/ip6-delegated-prefix-list", "upstream-interface"),
    ("system interface/ipv6/dhcp6-iapd-list|system interface/vrrp", "interface"),
    ("system switch-interface", "member span-dest-port span-source-port"),
    ("system virtual-wire-pair", "member"),
    ("system zone", "interface"),
    ("system sdwan/members|system virtual-wan-link/members", "interface"),
    ("system sdwan/service|system virtual-wan-link/service", "input-device"),
    ("system sdwan/duplication|system virtual-wan-link/duplication", "srcintf dstintf"),
    ("router bgp/vrf/leak-target|router bgp/vrf6/leak-target|router bgp/vrf-leak/target|router bgp/vrf-leak6/target|system mac-address-table", "interface"),
    ("switch-controller vlan-policy|switch-controller fortilink-settings", "fortilink"),
    ("system pcp-server/pools", "ext-intf intl-intf"),
    ("system dns-database", "source-ip-interface"),
    ("vpn ipsec concentrator", "member"),
    ("wireless-controller vap-group|wireless-controller wtp-profile/*", "vaps"),
    ("system dhcp server|system dhcp6 server", "interface upstream-interface"),
    ("system dhcp6 server/prefix-range", "interface"),
    ("system dns|system ntp|system ntp/ntpserver|system arp-table|system proxy-arp|system nd-proxy|system ipv6-neighbor-cache|system fortiguard|system central-management|system fortimanager|system fortisandbox|system fortindr\
|system email-server|system external-resource|system netflow|system netflow/collectors|system sflow|system sflow/collectors|system vdom-netflow|system vdom-netflow/collectors|system vdom-sflow|system vdom-sflow/collectors|system dedicated-mgmt|system acme|system ptp\
|system gre-tunnel|system ipip-tunnel|system sit-tunnel|system ipv6-tunnel|system vxlan|system geneve|system vne-tunnel|system lte-modem|system modem|system snmp community/hosts|system snmp community/hosts6\
|system snmp user|system ipam/rules|system vdom-dns|system tacacs+accounting|system sso-fortigate-cloud-admin", "interface"),
    ("system ipam/rules", "interface-name"),
    ("system nd-proxy", "member"),
    ("system ptp/server-interface", "server-interface-name"),
    ("system pppoe-interface", "device"),
    ("system ddns", "monitor-interface"),
    ("system link-monitor", "srcintf"),
    ("system csf", "upstream-interface"),
    ("system mobile-tunnel", "roaming-interface"),
    ("system mobile-tunnel/network", "interface"),
    ("system settings", "device dhcp-proxy-interface dhcp6-proxy-interface"),
    ("system admin/gui-dashboard/widget", "interface"),
    ("firewall policy|firewall policy6|firewall policy46|firewall policy64|firewall consolidated policy|firewall security-policy|firewall multicast-policy|firewall multicast-policy6|firewall proxy-policy|firewall shaping-policy|firewall central-snat-map", "srcintf dstintf"),
    ("firewall local-in-policy|firewall local-in-policy6", "intf interface"),
    ("firewall interface-policy|firewall interface-policy6|firewall DoS-policy|firewall DoS-policy6|firewall sniffer|firewall on-demand-sniffer|firewall acl|firewall acl6|firewall decrypted-traffic-mirror", "interface"),
    ("firewall ttl-policy", "srcintf"),
    ("firewall address|firewall address6|firewall multicast-address|firewall multicast-address6", "associated-interface interface"),
    ("firewall vip|firewall vip6|firewall vip46|firewall vip64", "extintf srcintf-filter"),
    ("firewall ippool|firewall ippool6", "associated-interface arp-intf"),
    ("vpn ipsec phase1|vpn ipsec phase1-interface", "interface monitor"),
    ("vpn ipsec phase2|vpn ipsec phase2-interface", "phase1name"),
    ("vpn ipsec manualkey|vpn ipsec manualkey-interface|vpn kmip-server|vpn kmip-server/server-list|vpn certificate setting|vpn ssl client", "interface"),
    ("vpn ipsec fec", "interface"),
    ("system ipsec-aggregate", "member"),
    ("vpn ssl settings|vpn ssl settings/authentication-rule", "source-interface"),
    ("vpn ocvpn", "wan-interface"),
    ("vpn ocvpn/overlays/subnets", "interface"),
    ("user ldap|user radius|user radius/accounting-server|user tacacs+|user fsso|user fsso-polling|user domain-controller|user exchange|user krb-keytab", "interface"),
    ("router static|router static6", "device"),
    ("router policy|router policy6", "input-device output-device"),
    ("router ospf|router ospf6|router rip|router ripng", "passive-interface"),
    ("router ospf/ospf-interface|router ospf6/ospf6-interface|router rip/distribute-list|router rip/offset-list|router ripng/distribute-list|router ripng/offset-list|router bfd/neighbor|router bfd6/neighbor", "interface"),
    ("router bgp/neighbor|router bgp/neighbor-group", "interface update-source"),
    ("router multicast/pim-sm-global", "register-source-interface"),
    ("router route-map/rule", "match-interface"),
    ("log *", "interface"),
    ("web-proxy explicit|web-proxy forward-server|ftp-proxy explicit|endpoint-control fctems|switch-controller system", "interface"),
    ("webfilter ips-urlfilter-setting|webfilter ips-urlfilter-setting6", "device"),
    ("extension-controller extender-profile/lan-extension/backhaul", "port"),
];
/// Sections dont chaque entrée porte le nom d'une interface.
const ENTREES: &str = "|system interface|system dns-server|system speed-test-schedule|system switch-interface|system gre-tunnel|system ipip-tunnel|system sit-tunnel|system ipv6-tunnel|system vxlan|system geneve|system vne-tunnel|system pppoe-interface|system ipsec-aggregate\
|wireless-controller vap|vpn ipsec phase1-interface|router rip/interface|router ripng/interface|router isis/isis-interface|router multicast/interface|router multicast6/interface|";
/// Sections qui créent des interfaces : leur ligne dans « system interface » ne vaut qu'après elles.
pub(crate) const CREATEURS: &[&str] = &["vpn ipsec phase1-interface", "system gre-tunnel", "system ipip-tunnel", "system sit-tunnel", "system ipv6-tunnel", "system vxlan", "system geneve", "system vne-tunnel", "system pppoe-interface", "system ipsec-aggregate", "system switch-interface", "system vdom-link", "wireless-controller vap"];

/// Une adresse, un groupe, une redirection : ce que peut citer une règle.
const ADR: &str = "firewall address|firewall addrgrp|firewall wildcard-fqdn custom|firewall wildcard-fqdn group|system external-resource|firewall proxy-address|firewall proxy-addrgrp|firewall vip|firewall vipgrp|firewall vip46|firewall vipgrp46|firewall access-proxy";
const ADR6: &str = "firewall address6|firewall addrgrp6|firewall address6-template|system external-resource|firewall vip6|firewall vipgrp6|firewall vip64|firewall vipgrp64";
const SERVICES: &str = "firewall service custom|firewall service group";
const GROUPES: &str = "user group";
const COMPTES: &str = "user local|user peer";
const REGLES: &str = "firewall policy|firewall policy6|firewall policy46|firewall policy64|firewall consolidated policy|firewall security-policy|firewall proxy-policy|firewall shaping-policy|firewall local-in-policy|firewall local-in-policy6|firewall interface-policy|firewall DoS-policy|firewall DoS-policy6|firewall central-snat-map|firewall acl|firewall sniffer";
const CERTIFICATS: &str = "vpn certificate local|vpn certificate ca|vpn certificate remote";
const ZONES: &str = "system sdwan/zone";
/// `(sections, réglages, sections où l'objet est défini)`.
const OBJETS: &[(&str, &str, &str)] = &[
    (REGLES, "srcaddr dstaddr internal-addr", ADR),
    (REGLES, "srcaddr6 dstaddr6", ADR6),
    ("firewall central-snat-map", "orig-addr dst-addr nat-ippool", "firewall address|firewall addrgrp|firewall ippool"),
    (REGLES, "service app-service", SERVICES),
    (REGLES, "schedule", "firewall schedule recurring|firewall schedule onetime|firewall schedule group"),
    (REGLES, "poolname", "firewall ippool"),
    (REGLES, "poolname6", "firewall ippool6"),
    (REGLES, "groups", GROUPES),
    (REGLES, "users", "user local"),
    (REGLES, "fsso-groups", "user adgrp"),
    (REGLES, "av-profile", "antivirus profile"),
    (REGLES, "webfilter-profile", "webfilter profile"),
    (REGLES, "dnsfilter-profile", "dnsfilter profile"),
    (REGLES, "emailfilter-profile", "emailfilter profile"),
    (REGLES, "ips-sensor", "ips sensor"),
    (REGLES, "application-list", "application list"),
    (REGLES, "ssl-ssh-profile", "firewall ssl-ssh-profile"),
    (REGLES, "profile-protocol-options", "firewall profile-protocol-options"),
    (REGLES, "profile-group", "firewall profile-group"),
    (REGLES, "file-filter-profile", "file-filter profile"),
    (REGLES, "waf-profile", "waf profile"),
    (REGLES, "icap-profile", "icap profile"),
    (REGLES, "voip-profile", "voip profile"),
    (REGLES, "virtual-patch-profile", "virtual-patch profile"),
    (REGLES, "casb-profile", "casb profile"),
    (REGLES, "dlp-profile", "dlp profile"),
    (REGLES, "dlp-sensor", "dlp sensor"),
    (REGLES, "videofilter-profile", "videofilter profile"),
    (REGLES, "webproxy-profile", "web-proxy profile"),
    (REGLES, "webproxy-forward-server", "web-proxy forward-server|web-proxy forward-server-group"),
    (REGLES, "traffic-shaper traffic-shaper-reverse", "firewall shaper traffic-shaper"),
    (REGLES, "per-ip-shaper", "firewall shaper per-ip-shaper"),
    (REGLES, "vpntunnel", "vpn ipsec phase1"),
    (REGLES, "replacemsg-override-group", "system replacemsg-group"),
    (REGLES, "internet-service-custom internet-service-src-custom internet-service6-custom", "firewall internet-service-custom"),
    (REGLES, "internet-service-custom-group internet-service-src-custom-group", "firewall internet-service-custom-group"),
    (REGLES, "internet-service-group internet-service-src-group", "firewall internet-service-group"),
    ("firewall addrgrp", "member exclude-member", "firewall address|firewall addrgrp|firewall wildcard-fqdn custom"),
    ("firewall addrgrp6", "member exclude-member", "firewall address6|firewall addrgrp6"),
    ("firewall service group", "member", SERVICES),
    ("firewall service custom", "category", "firewall service category"),
    ("firewall schedule group", "member", "firewall schedule recurring|firewall schedule onetime"),
    ("firewall vipgrp", "member", "firewall vip"),
    ("firewall vipgrp6", "member", "firewall vip6"),
    ("firewall vip", "service", SERVICES),
    ("firewall vip|firewall vip6", "ssl-certificate", CERTIFICATS),
    ("firewall vip|firewall vip6", "monitor", "firewall ldb-monitor"),
    ("firewall ssl-ssh-profile", "caname untrusted-caname server-cert", CERTIFICATS),
    ("firewall multicast-policy", "srcaddr", "firewall address|firewall addrgrp"),
    ("firewall multicast-policy", "dstaddr", "firewall multicast-address|firewall address"),
    ("user group", "member", "user local|user ldap|user radius|user tacacs+|user saml|user peer|user adgrp|user pop3|user group"),
    ("user group/match", "server-name", "user ldap|user radius|user tacacs+|user saml"),
    ("user local", "ldap-server", "user ldap"),
    ("user local", "radius-server", "user radius"),
    ("user local", "tacacs+-server", "user tacacs+"),
    ("user peer", "ca", CERTIFICATS),
    ("user peer", "ldap-server", "user ldap"),
    ("user peergrp", "member", "user peer"),
    ("user ldap", "ca-cert client-cert", CERTIFICATS),
    ("user saml", "cert idp-cert", CERTIFICATS),
    ("user setting", "auth-cert auth-ca-cert", CERTIFICATS),
    ("user fsso", "ldap-server", "user ldap"),
    ("system admin", "accprofile", "system accprofile"),
    ("system admin", "remote-group", GROUPES),
    ("system api-user", "accprofile", "system accprofile"),
    ("system global", "admin-server-cert user-server-cert", CERTIFICATS),
    ("system interface", "security-groups", GROUPES),
    ("system automation-stitch", "trigger", "system automation-trigger"),
    ("system automation-stitch/actions", "action", "system automation-action"),
    ("system sdwan/members", "zone", ZONES),
    ("system sdwan/service", "src dst", ADR),
    ("system sdwan/service", "src6 dst6", ADR6),
    ("system sdwan/service", "groups", GROUPES),
    ("system sdwan/service", "users", "user local"),
    ("router static|router static6", "sdwan-zone", ZONES),
    ("router static", "dstaddr", "firewall address|firewall addrgrp"),
    ("router policy", "srcaddr dstaddr", "firewall address|firewall addrgrp"),
    ("router policy", "internet-service-custom", "firewall internet-service-custom"),
    ("router route-map/rule", "match-ip-address match-ip-nexthop", "router access-list|router prefix-list"),
    ("router route-map/rule", "match-as-path", "router aspath-list"),
    ("router route-map/rule", "match-community", "router community-list"),
    ("router bgp/neighbor|router bgp/neighbor-group", "route-map-in route-map-out route-map-out-preferable default-originate-routemap unsuppress-map", "router route-map"),
    ("router bgp/neighbor|router bgp/neighbor-group", "prefix-list-in prefix-list-out", "router prefix-list"),
    ("router bgp/neighbor|router bgp/neighbor-group", "distribute-list-in distribute-list-out", "router access-list"),
    ("router bgp/neighbor|router bgp/neighbor-group", "filter-list-in filter-list-out", "router aspath-list"),
    ("router bgp/network|router bgp/aggregate-address", "route-map", "router route-map"),
    ("router bgp/redistribute|router bgp/redistribute6|router ospf/redistribute|router ospf6/redistribute|router rip/redistribute", "route-map routemap", "router route-map"),
    ("router ospf/distribute-list", "access-list", "router access-list"),
    ("vpn ipsec phase1|vpn ipsec phase1-interface", "certificate", CERTIFICATS),
    ("vpn ipsec phase1|vpn ipsec phase1-interface", "usrgrp authusrgrp", GROUPES),
    ("vpn ipsec phase1|vpn ipsec phase1-interface", "peer", "user peer"),
    ("vpn ipsec phase1|vpn ipsec phase1-interface", "peergrp", "user peergrp"),
    ("vpn ipsec phase1|vpn ipsec phase1-interface", "ipv4-split-include ipv4-split-exclude ipv4-name backup-gateway", "firewall address|firewall addrgrp"),
    ("vpn ipsec phase2|vpn ipsec phase2-interface", "src-name dst-name", "firewall address|firewall addrgrp"),
    ("vpn ipsec phase2|vpn ipsec phase2-interface", "src-name6 dst-name6", "firewall address6|firewall addrgrp6"),
    ("vpn ssl settings", "servercert", CERTIFICATS),
    ("vpn ssl settings", "source-address tunnel-ip-pools", "firewall address|firewall addrgrp"),
    ("vpn ssl settings|vpn ssl settings/authentication-rule", "default-portal portal", "vpn ssl web portal"),
    ("vpn ssl settings/authentication-rule", "groups", GROUPES),
    ("vpn ssl settings/authentication-rule", "users", COMPTES),
    ("vpn ssl web portal", "ip-pools split-tunneling-routing-address", "firewall address|firewall addrgrp"),
    ("authentication rule", "srcaddr dstaddr", ADR),
    ("authentication rule", "active-auth-method sso-auth-method", "authentication scheme"),
    ("authentication scheme", "kerberos-keytab", "user krb-keytab"),
    ("authentication scheme", "user-database", "user ldap|user radius|user tacacs+|user saml|user group|user local"),
    ("firewall shaping-policy", "class-id", ""),
    ("wireless-controller vap", "usergroup", GROUPES),
    ("wireless-controller vap", "radius-server", "user radius"),
];
/// Textes libres et valeurs propres à l'entrée : le nom d'un port n'y désigne pas ce port.
const TEXTES: &str = " comment comments description alias name label global-label hostname buffer script uuid set-name title header-text peerid localid domain fqdn username user-name header footer vdom type role cli-conn-status tags filter email-to ssid protocol icon color snmp-index status mode category ";

fn dans(liste: &str, sec: &str) -> bool {
    liste.split('|').any(|p| p.strip_suffix('*').map_or(p == sec, |d| sec.starts_with(d)))
}
fn mot(liste: &str, k: &str) -> bool {
    liste.split_whitespace().any(|x| x == k)
}
/// Ce réglage cite des interfaces.
pub(crate) fn cite_iface(sec: &str, k: &str) -> bool {
    IFACES.iter().any(|(s, l)| mot(l, k) && dans(s, sec))
}
/// Les entrées de cette section portent le nom d'une interface.
pub(crate) fn entree_iface(sec: &str) -> bool {
    !sec.is_empty() && ENTREES.contains(&format!("|{sec}|"))
}
/// Section dont les entrées ont un nom choisi, qui peut être celui d'un port sans le désigner.
pub(crate) fn nomme_objet(sec: &str) -> bool {
    !["system ", "router ", "switch-controller ", "wireless-controller ", "extension-controller ", "endpoint-control "].iter().any(|p| sec.starts_with(p)) || OBJETS.iter().any(|x| x.2.split('|').any(|s| s == sec)) || ["system zone", "system vdom-link", "system dhcp server"].contains(&sec)
}
/// Sections où sont définis les objets cités par ce réglage.
pub(crate) fn cite_objet(sec: &str, k: &str) -> Option<&'static str> {
    OBJETS.iter().find(|(s, l, c)| !c.is_empty() && mot(l, k) && dans(s, sec)).map(|x| x.2)
}
/// Le nom d'un port dans ce réglage n'est pas une référence à ce port.
pub(crate) fn texte_libre(sec: &str, k: &str) -> bool {
    mot(TEXTES, k) || cite_objet(sec, k).is_some()
}
/// Règles de trafic, comptées et contrôlées une par une.
pub(crate) fn de_regles(sec: &str) -> bool {
    ["firewall policy", "firewall policy6", "firewall policy46", "firewall policy64", "firewall consolidated policy", "firewall security-policy", "firewall proxy-policy", "firewall local-in-policy", "firewall local-in-policy6", "firewall multicast-policy", "firewall multicast-policy6", "firewall central-snat-map", "firewall interface-policy", "firewall interface-policy6", "firewall DoS-policy", "firewall DoS-policy6", "firewall shaping-policy", "firewall acl", "firewall acl6"].contains(&sec)
}
/// Sections que ce module connaît, ou faites de mots connus du masquage. Les autres sont gardées et à relire.
pub(crate) fn connue(sec: &str) -> bool {
    IFACES.iter().any(|x| dans(x.0, sec)) || OBJETS.iter().any(|x| dans(x.0, sec) || dans(x.2, sec)) || entree_iface(sec) || sec.split(' ').all(crate::masque_listes::mot_de_section)
}
