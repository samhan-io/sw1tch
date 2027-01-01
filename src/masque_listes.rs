//! Listes fermées du masquage : tout ce qui peut rester en clair est écrit ici.
//!
//! Une valeur n'est gardée que si elle est prévue pour son réglage. Sa forme (mot court, petit
//! nombre) ne suffit jamais. Un oubli dans ces listes masque trop, il ne dévoile rien.

use crate::outils::*;
use std::collections::{HashMap, HashSet};
use std::sync::OnceLock;

pub const MASQUE: &str = "MASQUE";
pub const INCONNUE: &str = "ligne_masquee";
pub const OBJET: &str = "objet";
pub const IFACE: &str = "if";
pub const REGLE: &str = "regle";
pub const VDOM: &str = "vdom";
pub const COMM: &str = "commentaire";
pub const REGLAGE: &str = "reglage";
pub const CLE: &str = "cle";
pub const SECTION: &str = "section";

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Classe {
    Secret,
    Commentaire,
    Nom(&'static str),
    /// Noms séparés par des virgules.
    Liste(&'static str),
    Adresse,
    /// Valeurs permises : mots, `#min-max` pour un nombre, `@forme` pour une forme vérifiée.
    Clos(&'static str),
    /// Valeur permise, sinon nom d'objet.
    ClosOuNom(&'static str),
    /// Réglage hors des listes : son nom est masqué aussi.
    Inconnu,
}
use Classe::*;

/// Valeurs sans information, que le rapport de conversion ne cite pas : les masquer changerait le résultat.
const NEUTRES: &str = "0 enable disable none auto any never 0.0.0.0 :: ::/0";
const ALGOS: &str = " null des 3des aes aes128 aes192 aes256 aes128gcm aes192gcm aes256gcm aes128ctr aes256ctr aria128 aria192 aria256 seed chacha20poly1305 blowfish cast128 camellia gcm ctr cbc md5 sha sha1 sha2 sha256 sha384 sha512 \
 hmac prfsha1 prfsha256 prfsha384 prfsha512 prfmd5 16 128 192 256 384 512 ";

fn nombre(v: &str, max: i64) -> bool {
    num(v).is_some_and(|n| n <= max) && (v == "0" || !v.starts_with('0'))
}
/// Vrai si `v` figure dans la liste fermée `spec`.
pub fn accepte(spec: &str, v: &str) -> bool {
    spec.split(' ').chain(NEUTRES.split(' ')).any(|s| match s {
        "@ports" => v.split([':', '-']).count() <= 4 && v.split([':', '-']).all(|x| nombre(x, 65_535)),
        "@algos" => v.split(['-', '/', '_']).all(|x| ALGOS.contains(&format!(" {} ", x.to_ascii_lowercase())) && !x.is_empty()),
        "@hexa" => v.strip_prefix("0x").is_some_and(|x| (1..=2).contains(&x.len()) && x.bytes().all(|b| b.is_ascii_hexdigit())),
        "@bits" => v.len() == 6 && v.bytes().all(|b| b == b'0' || b == b'1'),
        "@rang" => v.len() <= 2 && num(v).is_some_and(|n| n <= 10),
        "@masque" => mask2len(v).is_some(),
        _ if s.starts_with('#') => s[1..].split_once('-').is_some_and(|(a, b)| nombre(v, num(b).unwrap_or(0)) && num(v) >= num(a)),
        _ => !s.is_empty() && s.eq_ignore_ascii_case(v),
    })
}

/// Noms fournis par les constructeurs, ou que le convertisseur reconnaît.
const INTEGRES: &str = " any all none always default original internet auto unknown root guest admin super_admin prof_admin no-inspection certificate-inspection deep-inspection custom-deep-inspection \
 all_v4 all_tcp all_udp all_icmp all_icmp6 http https ssh telnet ftp ftp_get ftp_put tftp smtp smtps pop3 pop3s imap imaps ldap ldaps ldap_udp dns dns_udp dns_tcp ntp snmp syslog smb samba rdp ping ping6 \
 traceroute gre ah esp ike ospf bgp rip igmp dhcp dhcp6 kerberos l2tp pptp radius radius-old socks squid mysql ms-sql mssql oracle postgresql sip sip-msnmessenger h323 h323_pre h323_status nfs vnc x-windows irc nntp \
 finger gopher talk uucp webproxy dce-rpc onc-rpc aol bgp4 info_address info_request timestamp mms rtsp sccp windows-ad exchange_server web_access email_access microsoft-ds microsoft-ts firewall_srv http_proxy \
 ephemeral_fw anytime ipsec sslvpn sslvpnd internals firewall_all network_internals blackhole tcp udp icmp icmpv6 vrrp sctp virtual-wan-link sslvpn_tunnel_addr1 sslvpn_tls_settings a_completer a_completer_svc ";
pub fn integre(v: &str) -> bool {
    !v.contains(' ') && INTEGRES.contains(&format!(" {} ", v.to_ascii_lowercase()))
}
/// Nom fait seulement de termes techniques, avec un numéro plausible : `tcp_8443`, `wan1`, `VLAN10`, `port2.300`.
/// Un code postal ou un matricule n'en est pas un.
pub fn generique(v: &str) -> bool {
    const MOTS: &str = " tcp udp icmp icmpv ip proto port sctp esp ah gre all any type lan wan dmz in out internal external mgmt x ha vlan agg eth ethernet loopback bridge wifi ipsec gretun gretap dialup usbethernet modem fortilink inside outside ";
    let b = v.as_bytes();
    let (mut i, mut mot, mut numeros) = (0, String::new(), 0);
    while i < b.len() {
        let suite = |f: fn(&u8) -> bool| b[i..].iter().take_while(|x| f(x)).count();
        let (a, d) = (suite(u8::is_ascii_alphabetic), suite(u8::is_ascii_digit));
        if a > 0 {
            mot = v[i..i + a].to_ascii_lowercase();
            if numeros > 0 || !MOTS.contains(&format!(" {mot} ")) {
                return false;
            }
        } else if d > 0 {
            let sep = if i > 0 { b[i - 1] } else { b' ' };
            let ports = ["tcp", "udp", "sctp"].contains(&mot.as_str());
            let max = match numeros {
                0 if ports => 65_535,
                0 if mot == "vlan" => 4_094,
                0 => 128,
                1 if ports && sep == b'-' => 65_535,
                1 if sep == b'.' => 4_094,
                _ => return false,
            };
            if mot.is_empty() || !nombre(&v[i..i + d], max) {
                return false;
            }
            numeros += 1;
        } else if !(matches!(b[i], b'_' | b'-') || (b[i] == b'.' && numeros == 1)) || i + 1 == b.len() || !b[i + 1].is_ascii_alphanumeric() {
            return false;
        }
        i += (a + d).max(1);
    }
    !mot.is_empty()
}
/// Remplaçant écrit par le masquage : `objet_12`, `wan_m1`, `hote-3.example.net`…
pub fn remplacant(v: &str) -> bool {
    let v = v.to_ascii_lowercase();
    let v = v.rsplit_once("_v").filter(|x| chiffres(x.1)).map_or(v.as_str(), |x| x.0);
    let v = v.strip_prefix("*.").unwrap_or(v);
    let v = v.strip_suffix("@example.net").filter(|x| x.starts_with("utilisateur-")).or_else(|| v.strip_suffix(".example.net")).unwrap_or(v);
    let n = v.trim_end_matches(|c: char| c.is_ascii_digit());
    n.len() < v.len() && (["objet_", "if_", "regle_", "vdom_", "commentaire_", "reglage_", "cle_", "section_", "colonne_", "blackhole_", "deep_", "hote-", "utilisateur-"].contains(&n) || n.strip_suffix("_m").is_some_and(|x| DEBUTS.contains(&x)))
}
/// Ces débuts de nom changent la nature ou le côté d'une interface Stormshield.
pub const DEBUTS: [&str; 14] = ["ethernet", "vlan", "bridge", "agg", "wifi", "gretun", "gretap", "ipsec", "loopback", "dialup", "usbethernet", "out", "wan", "internet"];

/// Réglage dont le nom annonce un secret : une valeur hors de sa liste est retirée et ne doit reparaître nulle part.
pub fn cle_secrete(k: &str) -> bool {
    let k = k.to_lowercase();
    ["pass", "secret", "key", "psk", "token", "community", "hash", "private", "pw", "credential", "serial", "license", "otp", "seed", "pin", "code", "auth"].iter().any(|x| k.contains(x))
}
/// Pour ceux-là, même « enable » ou « 0 » peut être le mot de passe.
pub fn cle_tres_secrete(k: &str) -> bool {
    let k = k.to_lowercase();
    ["pass", "secret", "key", "psk", "token", "community", "pwd", "pin-code"].iter().any(|x| k.contains(x))
}

const FGT: &[(Classe, &str)] = &[
    (Secret, "password passwd psksecret psksecret-remote ppk-secret passphrase sae-password private-key auth-pwd priv-pwd secret secondary-secret tertiary-secret key keyfile api-key authentication-key ddns-key ddns-password \
      ldap-password bind-password group-authentication-secret authpasswd fortimanager-password md5-key community logon-password sso-password"),
    (Commentaire, "comment comments description"),
    (Nom(VDOM), "vdom"),
    (Nom(IFACE), "srcintf dstintf srcintf-filter interface device extintf associated-interface src-interface dst-interface zone sdwan-zone monitor-interface vpntunnel phase1name source-interface"),
    (Nom(OBJET), "member srcaddr dstaddr srcaddr6 dstaddr6 service poolname src-name dst-name schedule groups users fsso-groups internet-service-name internet-service-src-name ztna-ems-tag ztna-ems-tag-secondary ztna-geo-tag \
      av-profile webfilter-profile ips-sensor application-list dnsfilter-profile emailfilter-profile file-filter-profile waf-profile profile-group ssl-ssh-profile profile-protocol-options traffic-shaper traffic-shaper-reverse \
      per-ip-shaper name hostname alias peerid localid peer peergrp certificate fqdn wildcard-fqdn remotegw-ddns username category usrgrp monitor domain server ssid src dst service-name ac-name physical-switch trigger \
      ddns-domain ddns-username internet-service-custom internet-service-custom-group internet-service-group internet-service-src-group internet-service-src-custom internet-service-src-custom-group network-service-dynamic \
      network-service-src-dynamic global-label label admin-server-cert user-name email-to canonical-name contact accprofile ldap-server radius-server \
      tunnel-ip-pools ip-pools source-address source-address6 split-tunneling-routing-address default-portal portal realm user-peer"),
    (Adresse, "ip subnet start-ip end-ip startip endip extip mappedip gateway remote-gw local-gw src-subnet dst-subnet src-start-ip src-end-ip dst-start-ip dst-end-ip iprange wildcard default-gateway dns-server1 dns-server2 \
      dns-server3 dns-server4 macaddr mac vrip vrdst ip6-address remote-ip trusthost1 trusthost2 trusthost3 trusthost4 trusthost5 trusthost6 trusthost7 trusthost8 trusthost9 trusthost10 src-filter natip primary secondary source-ip \
      router-id prefix dhcp-relay-ip dnat ipv4-start-ip ipv4-end-ip gateway1 gateway2"),
    (Clos("@masque"), "netmask ipv4-netmask"),
    // Interrupteurs, et noms gardés dont la valeur est toujours masquée si elle n'est pas neutre.
    (Clos("1"), "exclude mtu-override secondary-IP fortilink central-nat blackhole srcaddr-negate dstaddr-negate service-negate internet-service internet-service-src nat ippool portforward match-vip match-vip-only utm-status \
      logtraffic-start send-deny-packet auto-asic-offload np-acceleration capture-packet inbound outbound tos-negate sgt-check ztna-status schedule-timeout visibility save-password private-data-encryption password-policy \
      rekey reauth eap ppk aggregate-member fec-egress fec-ingress auto-discovery-sender auto-discovery-receiver auto-discovery-forwarder auto-discovery-shortcuts qkd network-overlay passive-mode add-route net-device auto-negotiate \
      keepalive fragmentation mode-cfg pfs replay route-overlap use-natip single-source inbound-dscp-copy monitor-min acct-verify cert-id-validation peercert-id-validation exchange-interface-ip assign-ip default-gw-priority \
      arpforward ndiscforward icmp-send-redirect icmp-accept-redirect src-check dns-server-override dhcp-relay-agent-option dhcp-relay-service lacp-ha-secondary lacp-ha-slave pppoe-unnumbered-negotiate defaultgw \
      device-identification device-user-identification monitor-bandwidth lldp-transmission lldp-reception snat multicast-routing intra-vap-privacy broadcast-ssid sdwan auto-configuration timezone-option ddns-auth forward-error-correction \
      mac-ttl ebgp-multihop tunnel-mode web-mode split-tunneling split-tunneling-routing-negate source-address-negate source-address6-negate reqclientcert client-cert force-two-factor-auth dtls-tunnel \
      limit-user-logins os-check mac-addr-check"),
    // Réglages connus, valeur jamais gardée.
    (Clos(""), "uuid timezone country city region state location latitude longitude phone contact-info snmp-index devindex estimated-upstream-bandwidth estimated-downstream-bandwidth internet-service-id internet-service-src-id src-vendor-mac \
      reputation-minimum sgt encapsulation-address remote-as local-as admintimeout admin-sport admin-port admin-ssh-port serial-number color sub-type cert ca public-certificate icon image-base64 buffer script banner \
      peer-id gui-dashboard uri http-body http-headers headers link-cost fec-base fec-redundant fec-send-timeout fec-receive-timeout fec-codec wizard-type exclude-member area metric servercert dns-suffix url logon-user sso-username"),
    (Clos("none av fw av-fw custom"), "host-check"),
    (Clos("#0-259200"), "idle-timeout auth-timeout"),
    (Clos("ipmask iprange fqdn geography dynamic wildcard wildcard-fqdn interface-subnet mac default folder static ddns dialup static-nat load-balance server-load-balance dns-translation access-proxy physical vlan aggregate redundant \
      tunnel loopback hard-switch switch vap-switch wl-mesh fext-wan vdom-link geneve vxlan emac-vlan vlan-switch one-to-one overload fixed-port-range port-block-allocation password radius ldap tacacs+ email sms hub ipsec regular \
      broadcastmask multicastrange option82 primary secondary firewall fsso-service rsso guest"), "type"),
    (Clos("static dhcp pppoe aggressive main manual priority load-balance sla nat transparent standalone a-a a-p"), "mode"),
    (Clos("up down"), "status"),
    (Clos("lan wan dmz undefined"), "role"),
    (Clos("all utm"), "logtraffic"),
    (Clos("one dialup peergrp peer"), "peertype"),
    (Clos("fqdn user-fqdn keyid address asn1dn"), "localid-type"),
    (Clos("1 2 4 6"), "ike-version ip-version"),
    (Clos("psk signature"), "authmethod authmethod-remote"),
    (Clos("@algos"), "proposal"),
    (Clos("#1-32"), "dhgrp"),
    (Clos("#0-172800"), "keylife keylifeseconds"),
    (Clos("seconds kbs both"), "keylife-type"),
    (Clos("#0-4294967295"), "keylifekbs"),
    (Clos("on-idle on-demand"), "dpd"),
    (Clos("#0-3600"), "dpd-retrycount dpd-retryinterval negotiate-timeout"),
    (Clos("forced"), "nattraversal"),
    (Clos("client pap chap"), "xauthtype"),
    (Clos("suite-b-gcm-128 suite-b-gcm-256"), "suite-b"),
    (Clos("udp udp-fallback-tcp tcp"), "transport"),
    (Clos("tunnel-mode transport-mode gre vxlan vpn-id-ipip"), "encapsulation"),
    (Clos("selectors nexthop"), "tunnel-search"),
    (Clos("pkcs1 pss"), "rsa-signature-format"),
    (Clos("sha1 sha2-256 sha2-384 sha2-512"), "signature-hash-alg"),
    (Clos("range usrgrp dhcp name"), "assign-ip-from"),
    (Clos("@bits"), "ike-dscp"),
    (Clos("#500-9216"), "fragmentation-mtu"),
    (Clos("subnet ip range name subnet6 ip6 range6 name6"), "src-addr-type dst-addr-type"),
    (Clos("TCP/UDP/SCTP TCP/UDP/UDP-Lite/SCTP TCP/UDP tcp udp sctp icmp icmp6 IP ping http https dns twamp tcp-echo udp-echo #0-255"), "protocol"),
    (Clos("@ports"), "src-port dst-port extport mappedport tcp-portrange udp-portrange sctp-portrange start-port end-port"),
    (Clos("#0-255"), "icmptype icmpcode protocol-number distance"),
    (Clos("#0-65535"), "priority cost weight mtu tcp-mss-sender tcp-mss-receiver"),
    (Clos("#0-4094"), "vlanid"),
    (Clos("#0-251"), "vrf"),
    (Clos("#0-8640000"), "lease-time session-ttl"),
    (Clos("8021q 8021ad"), "vlan-protocol"),
    (Clos("static passive active"), "lacp-mode"),
    (Clos("captive-portal 802.1X"), "security-mode"),
    (Clos("dhcp static delegated pppoe"), "ip6-mode"),
    (Clos("proxy flow"), "inspection-mode"),
    (Clos("single group"), "profile-type"),
    (Clos("source destination"), "reputation-direction"),
    (Clos("@hexa"), "tos tos-mask"),
    (Clos("ping https ssh snmp http telnet fgfm radius-acct probe-response fabric ftm speed-test scim icond"), "allowaccess ip6-allowaccess"),
    (Clos("ipsec regular"), "dhcp-relay-type"),
    (Clos("implicit explicit"), "intra-switch-policy"),
    (Clos("allow deny"), "intrazone"),
    (Clos("source-ip-based weight-based usage-based source-dest-ip-based measured-volume-based"), "load-balance-mode"),
    (Clos("local default specify"), "dns-service"),
    (Clos("sparse-mode dense-mode sparse-dense-mode"), "pim-mode"),
    (Clos("open wpa-personal wpa2-only-personal wpa-only-personal wpa-enterprise wpa2-only-enterprise wpa3-sae wpa3-sae-transition wpa3-enterprise owe captive-portal"), "security"),
    (Clos("password-only auth-priv auth-no-priv no-auth-no-priv"), "security-level"),
    (ClosOuNom("accept deny ipsec block assign reserved"), "action"),
    // Valeurs d'usine : gardées pour que le rapport ne les prenne pas pour des réglages.
    (Clos("rpl-all-ext-id"), "stpforward-mode"),
    (Clos("00:00:00:00:00:00"), "substitute-dst-mac"),
    (Clos("2000"), "sample-rate"),
    (Clos("20"), "polling-interval"),
    (Clos("both"), "sample-direction"),
    (Clos("global"), "bfd"),
    (Clos("ping"), "detectprotocol"),
    (Clos("L2 L3 L4"), "algorithm"),
    (Clos("1"), "min-links padt-retry-timeout disc-retry-timeout"),
    (Clos("operational"), "min-links-down"),
    (Clos("slow fast"), "lacp-speed"),
    (Clos("3 5"), "lcp-echo-interval lcp-max-echo-fails default-purdue-level"),
    (Clos("cleartext"), "dns-server-protocol"),
    (Clos("specify local default"), "ntp-service wifi-ac-service"),
    (Clos("1800"), "conflicted-ip-timeout"),
    (Clos("range"), "ip-mode"),
    (Clos("regular"), "server-type"),
    (Clos("300"), "ddns-ttl"),
    (Clos("#0-255"), "addke1 addke2 addke3 addke4 addke5 addke6 addke7"),
];
const SNS: &[(Classe, &str)] = &[
    (Secret, "psk password passwd pass secret key pwd ppk_id ppk_secret community token"),
    (Commentaire, "comment comments description"),
    (Nom(REGLE), "rulename"),
    (Liste(IFACE), "srcif dstif interface interfaces ifname physical bridge agg dialinterface"),
    (Liste(OBJET), "srctarget dsttarget natsrctarget natdsttarget srcuser groups qosid ackqosid"),
    (Nom(OBJET), "name node group gateway remote local peer conf src dst via route schedule fwservice etherproto identifier peeridentifier cert peercert folder smc_folder_prio srcuserdomain user urlfiltering mailfiltering \
      sslfiltering output host gate dns1 dns2 domain mgroup dialservice ssid mail pool udppool primarydns secondarydns"),
    (Liste("ports"), "srcport dstport natsrcport natdstport"),
    (Adresse, "ip begin end address ipv6address ipv6 mac macaddr beginv6 endv6"),
    (Clos("@masque #0-128"), "mask prefixlen"),
    (ClosOuNom("#0-255"), "ipproto proto"),
    (Clos("filter nat ipv4 ipv6 ipsec gateway principalgateway backupgateway"), "type"),
    (Clos("on off 0 1 enabled disabled true false yes no"), "state"),
    (Clos("on off 0 1"), "authsslvpn optional totp osversionstate clientversionstate antivirusstate machinedomainstate localfirewallstate localsesstate userdomainstate blockadminuserstate"),
    (Clos("pass block reset decrypt nat log count"), "action"),
    (Clos("log minor major"), "loglevel"),
    (Clos("on off 1"), "noconnlog count synproxy antivirus sandboxing antispam ftpfiltering webportalexcept inbound beforevpn enforceipsecforward enforceipsecreverse nohasync global protected useclone ike_frag ppk_required force \
      responderonly mobike tfc natsrcarp natdstarp asymmetric"),
    (Clos("firewall ids ips"), "inspection"),
    (Clos("#0-9"), "securityinspection"),
    (Clos("eq ne gt lt"), "srcportop dstportop natsrcportop natdstportop srchostrepop dsthostrepop"),
    (Clos("random roundrobin srchash connhash"), "natsrclb natdstlb natsrcportlb natdstportlb loadbalancing"),
    (Clos("botnet malware phishing spam scanner anonymizer tor"), "srciprep dstiprep"),
    (Clos("#0-255"), "icmptype icmpcode protonumber tos settos"),
    // Colonnes connues dont la valeur n'est jamais gardée.
    (Clos(""), "srcgeo dstgeo srchostrep dsthostrep srcusertype srcusermethod ipstate rate qosfairness ruleid rankid color inactivity phone uid basedn admin mode_admin"),
    (Clos("end #0-99999"), "position"),
    (Clos("@rang"), "index slot"),
    (Clos("static dynamic"), "resolve"),
    (Clos("#0-65535"), "port toport mtu udpport inactive"),
    // Service VPN SSL : son nom public et son domaine ne sont jamais gardés.
    (Clos(""), "serverpublicaddr domainname"),
    (Clos("1 2"), "ikeversion"),
    (Clos("psk pki"), "method"),
    (Clos("main aggressive"), "mode"),
    (Clos("force"), "natt"),
    (Clos("1 2"), "reauth"),
    (Clos("passive low high"), "dpd_mode"),
    (Clos("#0-604800"), "lifetime keepalive"),
    (Clos("#0-32"), "defaultdh dh pfs"),
    (Clos("@algos"), "defaultprf enc auth prf algo"),
    (Clos("mlkem512 mlkem768 mlkem1024"), "kem"),
    (Clos("#0-4096"), "replaywsize"),
    (Clos("#0-4094"), "tag"),
    (Clos("lacp failover static broadcast"), "laggmode"),
    (Clos("pppoe pptp pppol2tp modem"), "dialtype"),
    (Clos("permanent ondemand"), "dialmode"),
    (Clos("wpa wpa2 wpa3 wpawpa2 wpa2wpa3 open"), "wpa"),
    (Clos("icmp tcp"), "monitor"),
    (Clos("pass block"), "onfailpolicy"),
];

fn index(l: &'static [(Classe, &'static str)]) -> HashMap<&'static str, Classe> {
    l.iter().flat_map(|(c, k)| k.split_whitespace().map(move |k| (k, *c))).collect()
}
pub fn classe_fgt(section: &str, k: &str) -> Classe {
    static L: OnceLock<HashMap<&'static str, Classe>> = OnceLock::new();
    match k {
        "name" if section.ends_with("community") => Secret,
        "name" if section == "firewall policy" => Nom(REGLE),
        "port" if section == "vpn ssl settings" => Clos("#0-65535"),
        "member" if ["system interface", "system zone", "system switch-interface"].contains(&section) => Nom(IFACE),
        _ => L.get_or_init(|| index(FGT)).get(k).copied().unwrap_or(Inconnu),
    }
}
/// `iface` : la commande ou la section décrit une interface.
pub fn classe_sns(k: &str, iface: bool) -> Classe {
    static L: OnceLock<HashMap<&'static str, Classe>> = OnceLock::new();
    let sans_rang = k.trim_end_matches(|c: char| c.is_ascii_digit());
    match k {
        "name" if iface => Nom(IFACE),
        _ if k != sans_rang && ["mask", "address"].contains(&sans_rang) && k.len() <= sans_rang.len() + 2 => classe_sns(sans_rang, false),
        _ => L.get_or_init(|| index(SNS)).get(k).copied().unwrap_or(Inconnu),
    }
}
/// Colonnes d'un CSV d'objets Stormshield. La dernière est souvent un commentaire.
pub fn classe_objet(genre: &str, i: usize) -> Classe {
    match (genre, i) {
        (_, 1) => Nom(OBJET),
        ("group" | "servicegroup", 2) | ("router", 2) => Liste(OBJET),
        ("group" | "servicegroup", _) => Commentaire,
        ("host", 2 | 3 | 5) | ("range", 2..=5) | ("network", 2) | ("fqdn", 2 | 3) => Adresse,
        ("host", 4) => Clos("static dynamic"),
        ("network", 3 | 4) => Clos("@masque #0-128"),
        ("service", 2) => ClosOuNom("#0-255"),
        ("service", 3 | 4) => Clos("#0-65535"),
        ("protocol", 2) => Clos("#0-255"),
        _ => Inconnu,
    }
}
/// Colonnes connues de l'en-tête d'un CSV d'objets.
pub const ENTETE_OBJETS: &str = " type name ip ipv4 ipv6 begin end beginv6 endv6 mask prefixlen prefixlenv6 resolve mac proto port firstport lastport toport protonumber elements members comment ";

/// Mots des chemins `config …`.
const SECTIONS: &str = " system firewall router vpn user log global vdom vdom-exception interface zone address address6 addrgrp addrgrp6 vip vip6 vipgrp ippool ippool6 service custom group category policy policy6 policy46 policy64 \
 static static6 bgp ospf ospf6 rip isis multicast multicast6 multicast-address multicast-policy ipsec phase1 phase2 phase1-interface phase2-interface ssl settings web portal local ldap radius tacacs+ saml peer peergrp fsso \
 fsso-polling adgrp fortitoken security-exempt-list setting admin accprofile api-user dns dns-server dns-database ddns ntp ntpserver ha dhcp dhcp6 server snmp community sysinfo hosts sdwan members health-check rule rules \
 switch-interface virtual-switch virtual-wire-pair port secondaryip ipv6 vrrp ip-range exclude-range reserved-address options entries tagging schedule recurring onetime shaper per-ip-shaper traffic-shaper shaping-policy \
 shaping-profile DoS-policy DoS-policy6 local-in-policy local-in-policy6 central-snat-map proxy-address proxy-addrgrp proxy-policy ssl-ssh-profile profile-protocol-options internet-service-custom internet-service-group \
 internet-service-name internet-service-addition antivirus profile webfilter urlfilter content content-header ftgd-local-cat ftgd-local-rating ftgd-wf filters dnsfilter domain-filter emailfilter ips sensor application list \
 file-filter waf dlp voip icap certificate ca crl remote ocsp-server automation-action automation-trigger automation-stitch actions fields replacemsg replacemsg-group replacemsg-image central-management fortiguard \
 autoupdate session-ttl session-helper console email-server alarm ftm-push fm password-policy geoip-override geoip-country ipam link-monitor object-tagging pppoe-interface probe-response proxy-arp sflow netflow \
 vxlan geneve gre-tunnel ipip-tunnel ipsec-aggregate sit-tunnel wccp csf tos-based-priority dscp-based-priority auto-script federated-upgrade standalone-cluster cluster-sync npu alertemail syslogd syslogd2 syslogd3 \
 syslogd4 fortianalyzer fortianalyzer2 fortianalyzer-cloud disk memory null-device webtrends gui-display threat-weight eventfilter filter override-setting override-filter free-style neighbor neighbor-group neighbor-range \
 network aggregate-address redistribute redistribute6 network6 admin-distance area ospf-interface summary-address distribute-list passive-interface virtual-link access-list access-list6 prefix-list prefix-list6 route-map \
 aspath-list community-list key-chain key policy-route wireless-controller vap vap-group wtp wtp-profile wids-profile global-setting switch-controller managed-switch ports location address-civic coordinates elin-number \
 extension-controller extender-profile extender fortigate-profile cellular modem1 modem2 sms-notification lan-extension widget monitor bookmark-group bookmarks split-dns authentication-rule host-check-software client \
 authentication scheme endpoint-control fctems web-proxy explicit forward-server report layout dataset chart videofilter cifs ssh ssh-filter sctp-filter virtual-patch casb ztna access-proxy api-gateway realservers \
 ldb-monitor country dns-entry quality-of-service gui dashboard guest management-tunnel mobile-tunnel nat64 nat dedicated-mgmt modem auto-install resource-limits vdom-property vdom-dns vdom-radius-server vdom-link \
 vdom-netflow vdom-sflow speed-test-server speed-test-schedule sso-admin sso-forticloud-admin ptp lldp storage acme affinity-interrupt affinity-packet-redistribution arp-table mac-address-table ipv6-tunnel ipv6-neighbor-cache ";
pub fn mot_de_section(m: &str) -> bool {
    !m.is_empty() && !m.contains(' ') && SECTIONS.contains(&format!(" {m} "))
}
/// Sections dont les `edit` sont des numéros choisis par l'équipement.
pub fn numerotee(section: &str) -> bool {
    const L: &str = "|firewall policy|firewall policy6|firewall policy46|firewall policy64|firewall multicast-policy|firewall shaping-policy|firewall DoS-policy|firewall local-in-policy|firewall proxy-policy|firewall central-snat-map\
|router static|router static6|router policy|secondaryip|vrrp|ip-range|exclude-range|reserved-address|members|service|actions|rule|rules|system dhcp server|system snmp community|hosts|ntpserver|entries|filters|dns-entry|network|redistribute|realservers|options|system session-helper|authentication-rule|";
    !section.is_empty() && L.contains(&format!("|{section}|"))
}

const COMMANDES: &str = " OBJECT HOST NETWORK FQDN SERVICE PROTOCOL GROUP SERVICEGROUP ROUTER TIME NEW ADDTO REMOVEFROM FILTER RULE INSERT NAT ROUTE ADD DEFAULTROUTE SET INTERFACE CREATE UPDATE ADDRESS RENAME ACTIVATE ADDSEP EXPLICIT \
 EXPORT IPSEC PEER PROFILE PHASE1 PHASE2 PROPOSALS ENCRYPTION AUTHENTICATION KEM POLICY GATEWAY MOBILE RBT PSK PPK CA REMOVE DELETE MOVE SETDEFAULT SETPEER GETPEER CRL OCSP PROPERTY SHOW LIST CHECK GETDEFAULT RELOAD \
 COLLAPSE SLOT DEFAULT GLOBAL CONFIG SYSTEM REBOOT AUTH LDAP RADIUS USER DNS NTP SNMP DHCP PKI LOG SYSLOG URL SSL STATE RANGE RELAY SERVER MULTICASTROUTING STATIC WEBADMIN ACCESS SSH WIFI ON OFF 0 1 PASSWD COMMUNITY INIT OPENVPN HOSTCHECKING TOTP ";
pub fn mot_de_commande(m: &str) -> bool {
    !m.is_empty() && !m.contains(' ') && COMMANDES.contains(&format!(" {} ", m.to_ascii_uppercase()))
}
/// Titres de section Stormshield gardés, hors interfaces.
pub fn section_sns(s: &str) -> bool {
    ["config", "global", "network", "filter", "object", "host", "users", "certificate", "totp", "osversion", "clientversion", "antivirus", "machinedomain", "localfirewall", "localses", "userdomain", "blockadminuser"].iter().any(|x| s.eq_ignore_ascii_case(x))
}

/// Mot écrit dans une de ces listes, ou par l'outil lui-même : un secret qui lui est égal n'a pas fui.
pub fn mot_de_l_outil(m: &str) -> bool {
    static L: OnceLock<HashSet<String>> = OnceLock::new();
    let l = L.get_or_init(|| {
        let mut o: HashSet<String> = [MASQUE, INCONNUE, "example", "net", "example.net", "config", "edit", "next", "append", "select", "unset", "config-version", "opmode", "user", "buildno", "global_vdom", "Firewall_", "Network_", "type_slot", "servicegroup", "protocol"].iter().map(|x| x.to_lowercase()).collect();
        let mut ajoute = |t: &str| o.extend(t.split_whitespace().map(str::to_lowercase));
        for (c, k) in FGT.iter().chain(SNS) {
            ajoute(k);
            if let Clos(s) | ClosOuNom(s) = c {
                ajoute(s);
            }
        }
        [NEUTRES, INTEGRES, SECTIONS, COMMANDES, ENTETE_OBJETS, crate::lit_sns::COLONNES].iter().for_each(|t| ajoute(t));
        o
    });
    l.contains(&m.to_lowercase()) || remplacant(m) || generique(m)
}

/* ---------- secrets reconnus à leur forme ---------- */

/// Mots qui annoncent un mot de passe dans un texte libre.
const ANNONCES: [&str; 16] = ["mot de passe", "motdepasse", "password", "passwd", "passphrase", "psk", "secret", "mdp", "pwd", "token", "api-key", "api_key", "apikey", "clé", "clÉ", "cle"];
/// Reste du texte après chaque mot d'annonce, et vrai si ce mot est « clé », trop courant pour compter seul.
fn annonces(v: &str) -> Vec<(&str, bool)> {
    let bas = v.to_ascii_lowercase();
    ANNONCES.iter().flat_map(|a| bas.match_indices(a).map(move |(i, _)| (i, *a)).collect::<Vec<_>>()).filter_map(|(i, a)| {
        let r = &v[i + a.len()..];
        let r = r.strip_prefix(['s', 'S']).unwrap_or(r);
        (!v[..i].ends_with(char::is_alphabetic) && !r.starts_with(char::is_alphabetic)).then_some((r, a.starts_with("cl")))
    }).collect()
}
/// Ce texte parle d'un mot de passe, sans qu'on puisse dire s'il le donne.
pub fn annonce_secret(v: &str) -> bool {
    !annonces(v).is_empty()
}
fn lettre_et_chiffre(s: &str) -> bool {
    s.chars().any(|c| c.is_ascii_digit()) && s.chars().any(char::is_alphabetic)
}
/// Morceaux d'une valeur qui ont la forme d'un secret : `u:mdp@hôte`, `?x=valeur`, `password=valeur`, `set passwd valeur`, `ENC valeur`.
/// `libre` : texte écrit par quelqu'un. `motif` : filtre d'adresses, où un paramètre n'est pas un secret s'il n'en a pas le nom.
pub fn formes_secretes(v: &str, libre: bool, motif: bool) -> Vec<String> {
    let mut o: Vec<String> = vec![];
    let coupe = |c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '<' | '>' | '`');
    let mots: Vec<&str> = v.split(coupe).filter(|m| !m.is_empty()).collect();
    for (i, m) in mots.iter().enumerate() {
        let nu = m.trim_matches(|c: char| !c.is_alphanumeric());
        let suivant = mots.get(i + 1);
        if let Some(s) = suivant.filter(|s| nu.eq_ignore_ascii_case("enc") && (nu == "ENC" || s.len() >= 6)) {
            o.push(s.to_string());
        }
        if let (true, Some(k), Some(s)) = (*m == "set", suivant, mots.get(i + 2)) {
            if *k != "key" && !["ENC", "enable", "disable"].contains(s) && (classe_fgt("", k) == Secret || ["passw", "secret", "psk"].iter().any(|x| k.to_lowercase().contains(x))) {
                o.push(s.to_string());
            }
        }
        let corps = m.split_once("://").map_or(*m, |x| x.1);
        if let Some((avant, hote)) = corps.rsplit_once('@') {
            if let Some((u, p)) = avant.split_once(':') {
                if !p.is_empty() && !["mailto", "sip", "sips"].contains(&u) && hote.starts_with(|c: char| c.is_alphanumeric() || c == '[') {
                    o.push(p.into());
                }
            }
        }
        if let Some((_, suite)) = m.split_once('?').filter(|x| x.0.contains(['/', '.'])) {
            for (k, x) in suite.split(['&', ';']).filter_map(|p| p.split_once('=')) {
                let nomme = || ["pass", "pwd", "mdp", "secret", "token", "key", "sig", "auth", "code", "psk"].iter().any(|n| k.to_lowercase().contains(n));
                if !x.is_empty() && (!motif || nomme()) {
                    o.push(x.into());
                }
            }
        }
    }
    let fin = |c: char| coupe(c) || matches!(c, '&' | ';' | ',' | ')');
    for (r, cle) in annonces(v) {
        let r1 = r.trim_start_matches(|c: char| c.is_ascii_alphanumeric() || c == '-' || c == '_').trim_start_matches([' ', '"', '\'', '\\']);
        if let Some(x) = r1.strip_prefix([':', '=']) {
            let x = x.trim_start_matches([' ', ':', '=', '"', '\'', '\\', '\t']);
            if x.starts_with(['<', '%', '$', '{', '\n']) {
                continue;
            }
            let x = x.split(fin).next().unwrap_or("");
            if !x.is_empty() && !["enable", "disable"].contains(&x) {
                o.push(x.into());
            }
        } else if libre {
            let l: Vec<&str> = r.split(fin).filter(|x| !x.is_empty()).take(6).collect();
            if let Some(k) = l.iter().position(|x| x.ends_with([':', '='])) {
                o.extend(l.get(k + 1).map(|x| x.to_string()));
            }
            if !cle {
                o.extend(l.iter().take(4).filter(|x| x.len() >= 6 && lettre_et_chiffre(x)).map(|x| x.to_string()));
            }
        }
    }
    uniq(o)
}
/// Cette valeur contient un secret, quel que soit son réglage.
pub fn porte_secret(v: &str, libre: bool, motif: bool) -> bool {
    v == "ENC" || v.contains("PRIVATE KEY") || v.contains("FortinetPasswordMask") || !formes_secretes(v, libre, motif).is_empty()
}
/// Réglage inconnu à une lettre près d'un réglage secret : sans doute le même, abîmé.
pub fn proche_secret(k: &str) -> bool {
    let a: Vec<char> = k.to_lowercase().chars().collect();
    let proche = |b: &str| {
        let b: Vec<char> = b.chars().collect();
        let d = a.iter().zip(&b).take_while(|x| x.0 == x.1).count();
        let f = a[d..].iter().rev().zip(b[d..].iter().rev()).take_while(|x| x.0 == x.1).count();
        a.len().abs_diff(b.len()) <= 1 && a.len().max(b.len()) - d - f <= 1
    };
    FGT.iter().filter(|x| x.0 == Secret).flat_map(|x| x.1.split_whitespace()).any(|s| s.len() >= 6 && proche(s))
}
/// Assez particulier pour être cherché partout sans tomber sur un mot ordinaire.
pub fn secret_fort(s: &str) -> bool {
    let c: Vec<char> = s.chars().collect();
    let interieure = c.windows(2).any(|w| w[1].is_uppercase() && w[0].is_alphabetic()) && c.iter().any(|x| x.is_lowercase());
    c.len() >= 4 && c.iter().any(|x| x.is_alphabetic()) && (c.iter().any(|x| x.is_ascii_digit() || !(x.is_alphanumeric() || " -_.".contains(*x))) || interieure)
        && !mot_de_l_outil(s) && !(s.contains(':') && s.chars().all(|x| x.is_ascii_hexdigit() || ":./%".contains(x)))
}

/// Recherche de nombreuses valeurs en un seul passage. Une valeur de moins de 8 octets ne compte que comme mot entier.
#[derive(Default)]
pub struct Motifs {
    index: HashMap<[u8; 4], Vec<(String, usize)>>,
}
impl Motifs {
    /// `l` : valeurs d'au moins 4 octets, et leur numéro.
    pub fn new(l: impl IntoIterator<Item = (String, usize)>) -> Self {
        let mut index: HashMap<[u8; 4], Vec<(String, usize)>> = HashMap::new();
        for (s, n) in l {
            if let Some(d) = s.as_bytes().first_chunk::<4>() {
                index.entry(*d).or_default().push((s, n));
            }
        }
        index.values_mut().for_each(|v| v.sort_by(|a, b| b.0.len().cmp(&a.0.len()).then_with(|| a.cmp(b))));
        Motifs { index }
    }
    /// Première valeur trouvée à partir de `i` : début, fin, numéro.
    fn suivant(&self, t: &str, i: usize) -> Option<(usize, usize, usize)> {
        let b = t.as_bytes();
        let mot = |x: u8| x.is_ascii_alphanumeric() || x == b'_' || x >= 128;
        (i..b.len()).find_map(|d| {
            let l = self.index.get(b[d..].first_chunk::<4>()?)?;
            l.iter().find(|(s, _)| b[d..].starts_with(s.as_bytes()) && (s.len() >= 8 || !((d > 0 && mot(b[d - 1])) || b.get(d + s.len()).is_some_and(|x| mot(*x))))).map(|(s, n)| (d, d + s.len(), *n))
        })
    }
    pub fn contient(&self, t: &str) -> bool {
        !self.index.is_empty() && self.suivant(t, 0).is_some()
    }
    /// Remplace chaque valeur par `debut` et son numéro.
    pub fn remplacer(&self, t: &str, debut: &str) -> String {
        let (mut o, mut i) = (String::new(), 0);
        while let Some((d, f, n)) = if self.index.is_empty() { None } else { self.suivant(t, i) } {
            o += &t[i..d];
            o += &format!("{debut}{n}");
            if t[f..].starts_with(|c: char| c.is_ascii_digit()) {
                o.push('_');
            }
            i = f;
        }
        o += &t[i..];
        o
    }
}
