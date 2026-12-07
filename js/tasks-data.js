/**
 * Curriculum Data: Simulator Tasks (12 + Sandbox), Port Reference,
 * Packet Tracer Lab Guide, and Quiz Bank.
 */

(function (global) {
  "use strict";

  const PORT_REFERENCE = [
    { port: "20 / 21", keyword: "ftp-data / ftp", proto: "TCP", desc: "FTP adatátvitel (20) és vezérlés (21) – használható: range 20 21" },
    { port: "22", keyword: "22 (nem minden IOS-en 'ssh')", proto: "TCP", desc: "SSH biztonságos távoli elérés (PT-ben számmal add meg: eq 22)" },
    { port: "23", keyword: "telnet", proto: "TCP", desc: "Telnet távoli elérés (titkosítatlan)" },
    { port: "25", keyword: "smtp", proto: "TCP", desc: "E-mail küldés (Simple Mail Transfer Protocol)" },
    { port: "53", keyword: "domain", proto: "UDP és TCP", desc: "DNS névfeloldás (lekérdezés UDP 53, zónatranszfer / nagy válasz TCP 53)" },
    { port: "67 / 68", keyword: "bootps / bootpc", proto: "UDP", desc: "DHCP szerver (67) és kliens (68)" },
    { port: "69", keyword: "tftp", proto: "UDP", desc: "Trivial FTP (konfig/IOS mentés routerre/szerverre)" },
    { port: "80", keyword: "www", proto: "TCP", desc: "HTTP webforgalom (PT-ben 'www' vagy '80')" },
    { port: "110", keyword: "pop3", proto: "TCP", desc: "E-mail letöltés (POP3)" },
    { port: "123", keyword: "123", proto: "UDP", desc: "NTP időszinkronizáció" },
    { port: "143", keyword: "143", proto: "TCP", desc: "IMAP levelezés" },
    { port: "161 / 162", keyword: "snmp / snmptrap", proto: "UDP", desc: "Hálózatfelügyelet (SNMP)" },
    { port: "443", keyword: "443", proto: "TCP", desc: "HTTPS titkosított webforgalom (PT-ben számmal add meg: eq 443)" },
    { port: "514", keyword: "syslog", proto: "UDP", desc: "Syslog naplózás" },
    { port: "3389", keyword: "3389", proto: "TCP / UDP", desc: "RDP (Távoli asztal)" },
    { port: "1024–65535", keyword: "gt 1023", proto: "TCP / UDP", desc: "Dinamikus / magas kliens-forrásportok (ephemeral ports)" }
  ];

  const SIMULATOR_TASKS = [
    {
      id: "std-1",
      category: "Standard – Számozott",
      difficulty: "Kezdő",
      title: "01. Egyetlen gép tiltása (Számozott Standard ACL)",
      goal: "Tiltsd meg, hogy PC3 (Vendég: 192.168.10.30) elérje a DMZ szerverparkot (172.16.10.0/24). Minden más forgalom a DMZ felé maradjon engedélyezve!",
      hints: [
        "Standard ACL szám: 1–99 (pl. access-list 10).",
        "Standard ACL elhelyezési szabály: a CÉLHOZ legközelebbi router/interfész (itt: R2 Gi0/0, OUT irány!).",
        "Ne felejtsd el a végén az explicit 'access-list 10 permit any' sort, különben az implicit deny mindent eldob!"
      ],
      starterR1: "! R1-re ennél a feladatnál nem szükséges ACL",
      starterR2: "! Írd ide R2 konfigurációját (pl. access-list 10 ... és interface Gi0/0 -> ip access-group ...)\n",
      expectedPlacement: { router: "R2", iface: "Gi0/0", dir: "out", aclMode: "numbered", aclType: "standard" },
      solutionR1: "",
      solutionR2: `access-list 10 deny host 192.168.10.30
access-list 10 permit any
interface Gi0/0
 ip access-group 10 out`,
      tests: [
        { desc: "PC3_Vendeg -> WEB_DNS_SRV (Ping)", packet: { srcIp: "192.168.10.30", dstIp: "172.16.10.10", protocol: "icmp", icmpType: "echo" }, expect: "deny" },
        { desc: "PC3_Vendeg -> FTP_APP_SRV (HTTP/TCP)", packet: { srcIp: "192.168.10.30", dstIp: "172.16.10.20", protocol: "tcp", srcPort: 50001, dstPort: 21 }, expect: "deny" },
        { desc: "PC1_Admin -> WEB_DNS_SRV (HTTP)", packet: { srcIp: "192.168.10.10", dstIp: "172.16.10.10", protocol: "tcp", srcPort: 50002, dstPort: 80 }, expect: "permit" },
        { desc: "PC4_Iroda -> FTP_APP_SRV (Ping)", packet: { srcIp: "192.168.20.10", dstIp: "172.16.10.20", protocol: "icmp", icmpType: "echo" }, expect: "permit" },
        { desc: "PC3_Vendeg -> EXT_WEB_SRV (Külső hálózat továbbra is elérhető)", packet: { srcIp: "192.168.10.30", dstIp: "203.0.113.50", protocol: "tcp", srcPort: 50003, dstPort: 80 }, expect: "permit" }
      ]
    },
    {
      id: "std-2",
      category: "Standard – Számozott",
      difficulty: "Kezdő",
      title: "02. Teljes alhálózat tiltása (Wildcard: 0.0.0.255)",
      goal: "Tiltsd le a teljes Külső hálózat (203.0.113.0/24) elérését a LAN2 (Iroda és Pénzügy: 192.168.20.0/24) felé számozott Standard ACL segítségével! Ügyelj arra, hogy a Külső hálózat a DMZ szervereket továbbra is elérje!",
      hints: [
        "Standard ACL csak forrás IP-t tud szűrni, ezért ha a Külső hálózatból jövő forgalmat csak a LAN2 felé akarod tiltani, hová kell tenni?",
        "A célhoz (LAN2) legközelebb: R1 Gi0/1 OUT irányban!",
        "A /24-es alhálózat wildcard maszkja: 0.0.0.255."
      ],
      starterR1: "! Konfiguráld R1-et (célhoz legközelebb: Gi0/1 out)\n",
      starterR2: "! R2-n ne tilts, különben a DMZ sem lesz elérhető!",
      expectedPlacement: { router: "R1", iface: "Gi0/1", dir: "out", aclMode: "numbered", aclType: "standard" },
      solutionR1: `access-list 20 deny 203.0.113.0 0.0.0.255
access-list 20 permit any
interface Gi0/1
 ip access-group 20 out`,
      starterR2Note: "",
      solutionR2: "",
      tests: [
        { desc: "PC6_Kulso -> PC4_Iroda (Ping) – Tiltva", packet: { srcIp: "203.0.113.10", dstIp: "192.168.20.10", protocol: "icmp", icmpType: "echo" }, expect: "deny" },
        { desc: "EXT_WEB_SRV -> PC5_Penzugy (TCP) – Tiltva", packet: { srcIp: "203.0.113.50", dstIp: "192.168.20.20", protocol: "tcp", srcPort: 80, dstPort: 51000 }, expect: "deny" },
        { desc: "PC6_Kulso -> WEB_DNS_SRV (HTTP) – Engedve", packet: { srcIp: "203.0.113.10", dstIp: "172.16.10.10", protocol: "tcp", srcPort: 51001, dstPort: 80 }, expect: "permit" },
        { desc: "PC1_Admin -> PC5_Penzugy (Ping) – Engedve", packet: { srcIp: "192.168.10.10", dstIp: "192.168.20.20", protocol: "icmp", icmpType: "echo" }, expect: "permit" }
      ]
    },
    {
      id: "std-3",
      category: "Standard – VTY ACL",
      difficulty: "Középhaladó",
      title: "03. VTY ACL – SSH védelem és transport input ssh",
      goal: "Védd meg R1 távoli CLI elérését (VTY) a VTY ACL PPT alapján!\n• Hozz létre nevezett Standard ACL-t 'VTY_VEDELEM' néven.\n• Csak PC1_Admin (192.168.10.10) léphessen be.\n• Naplózd a tiltott kísérleteket: deny any log.\n• A 'line vty 0 4' alatt állítsd be: access-class VTY_VEDELEM in, transport input ssh, login local, exec-timeout 5 0! (Így Telneten az Admin se tudjon belépni, csak SSH-n!)",
      hints: [
        "ip access-list standard VTY_VEDELEM -> permit host 192.168.10.10 -> deny any log",
        "VTY módban kizárólag az 'access-class VTY_VEDELEM in' parancs működik (az ip access-group hibát dob!).",
        "A 'transport input ssh' gondoskodik róla, hogy a titkosítatlan Telnet (23) se legyen nyitva."
      ],
      starterR1: "ip access-list standard VTY_VEDELEM\n ! egészítsd ki...\n\nline vty 0 4\n ! access-class ...\n ! transport input ssh\n",
      starterR2: "",
      expectedPlacement: { router: "R1", vty: "in", aclName: "VTY_VEDELEM", aclType: "standard" },
      solutionR1: `ip access-list standard VTY_VEDELEM
 remark Csak az Admin PC lephet be R1 VTY-ra
 permit host 192.168.10.10
 deny any log
line vty 0 4
 access-class VTY_VEDELEM in
 transport input ssh
 login local
 exec-timeout 5 0`,
      solutionR2: "",
      tests: [
        { desc: "PC1_Admin -> R1 SSH (TCP 22) – Engedve", packet: { srcIp: "192.168.10.10", dstIp: "192.168.10.1", protocol: "tcp", srcPort: 51200, dstPort: 22 }, expect: "permit" },
        { desc: "PC1_Admin -> R1 Telnet (TCP 23) – Tiltva (transport input ssh miatt)", packet: { srcIp: "192.168.10.10", dstIp: "192.168.10.1", protocol: "tcp", srcPort: 51205, dstPort: 23 }, expect: "deny" },
        { desc: "PC2_Diak -> R1 SSH (TCP 22) – Tiltva (VTY_VEDELEM)", packet: { srcIp: "192.168.10.20", dstIp: "192.168.10.1", protocol: "tcp", srcPort: 51201, dstPort: 22 }, expect: "deny" },
        { desc: "PC6_Kulso -> R1 SSH (TCP 22) – Tiltva (VTY_VEDELEM)", packet: { srcIp: "203.0.113.10", dstIp: "10.0.0.1", protocol: "tcp", srcPort: 51203, dstPort: 22 }, expect: "deny" },
        { desc: "PC2_Diak -> WEB_DNS_SRV (HTTP) – Áthaladó forgalom engedve", packet: { srcIp: "192.168.10.20", dstIp: "172.16.10.10", protocol: "tcp", srcPort: 51204, dstPort: 80 }, expect: "permit" }
      ]
    },
    {
      id: "std-4",
      category: "Standard – Kivétel & Sorrend",
      difficulty: "Középhaladó",
      title: "04. Kivételkezelés és sorrend (Nevezett Standard ACL)",
      goal: "A Külső hálózat (203.0.113.0/24) felé a LAN1 (192.168.10.0/24) gépei NE férjenek hozzá, KIVÉVE PC1_Admin (192.168.10.10)! A többi hálózat (pl. LAN2, DMZ) elérheti a Külső hálózatot. Használj nevezett Standard ACL-t 'KULSO_FILTER' néven!",
      hints: [
        "Először a specifikus kivételt (permit host 192.168.10.10), utána az általános tiltást (deny 192.168.10.0 0.0.0.255), végül a permit any-t!",
        "Standard ACL elhelyezése: a célhoz legközelebb -> R2 Gi0/1 OUT!"
      ],
      starterR1: "",
      starterR2: "ip access-list standard KULSO_FILTER\n ! Vigyazz a sorrendre!\n",
      expectedPlacement: { router: "R2", iface: "Gi0/1", dir: "out", aclName: "KULSO_FILTER", aclType: "standard" },
      solutionR1: "",
      solutionR2: `ip access-list standard KULSO_FILTER
 permit host 192.168.10.10
 deny 192.168.10.0 0.0.0.255
 permit any
interface Gi0/1
 ip access-group KULSO_FILTER out`,
      tests: [
        { desc: "PC1_Admin -> EXT_WEB_SRV (HTTP) – Kivétel miatt ENGEDVE", packet: { srcIp: "192.168.10.10", dstIp: "203.0.113.50", protocol: "tcp", srcPort: 52001, dstPort: 80 }, expect: "permit" },
        { desc: "PC2_Diak -> PC6_Kulso (Ping) – Tiltva", packet: { srcIp: "192.168.10.20", dstIp: "203.0.113.10", protocol: "icmp", icmpType: "echo" }, expect: "deny" },
        { desc: "PC3_Vendeg -> EXT_WEB_SRV (HTTP) – Tiltva", packet: { srcIp: "192.168.10.30", dstIp: "203.0.113.50", protocol: "tcp", srcPort: 52002, dstPort: 80 }, expect: "deny" },
        { desc: "PC4_Iroda -> EXT_WEB_SRV (HTTPS) – Engedve", packet: { srcIp: "192.168.20.10", dstIp: "203.0.113.50", protocol: "tcp", srcPort: 52003, dstPort: 443 }, expect: "permit" }
      ]
    },
    {
      id: "ext-1",
      category: "Extended – Számozott",
      difficulty: "Középhaladó",
      title: "05. Webforgalom engedélyezése (Számozott Extended ACL)",
      goal: "A LAN2 (192.168.20.0/24) gépei a WEB_DNS_SRV szerveren (172.16.10.10) KIZÁRÓLAG HTTP (80 / www) és HTTPS (443) forgalmat használhassanak! A LAN2 minden egyéb forgalma a többi hálózat felé maradjon engedélyezve, vagyis a DMZ szerverre (172.16.10.10) ne mehessen ping vagy FTP, de más hálózatok felé igen! Használj számozott Extended ACL-t (100)!",
      hints: [
        "Extended ACL elhelyezési szabály: a FORRÁSHOZ legközelebb -> R1 Gi0/1 IN!",
        "Szabályok sorrendje: 1) permit tcp 192.168.20.0 0.0.0.255 host 172.16.10.10 eq 80; 2) ... eq 443; 3) deny ip 192.168.20.0 0.0.0.255 host 172.16.10.10; 4) permit ip any any"
      ],
      starterR1: "! Extended ACL 100 a forráshoz legközelebb (R1 Gi0/1 IN)\n",
      starterR2: "",
      expectedPlacement: { router: "R1", iface: "Gi0/1", dir: "in", aclMode: "numbered", aclType: "extended" },
      solutionR1: `access-list 100 permit tcp 192.168.20.0 0.0.0.255 host 172.16.10.10 eq www
access-list 100 permit tcp 192.168.20.0 0.0.0.255 host 172.16.10.10 eq 443
access-list 100 deny ip 192.168.20.0 0.0.0.255 host 172.16.10.10
access-list 100 permit ip any any
interface Gi0/1
 ip access-group 100 in`,
      solutionR2: "",
      tests: [
        { desc: "PC4_Iroda -> WEB_DNS_SRV HTTP (TCP 80) – Engedve", packet: { srcIp: "192.168.20.10", dstIp: "172.16.10.10", protocol: "tcp", srcPort: 53001, dstPort: 80 }, expect: "permit" },
        { desc: "PC5_Penzugy -> WEB_DNS_SRV HTTPS (TCP 443) – Engedve", packet: { srcIp: "192.168.20.20", dstIp: "172.16.10.10", protocol: "tcp", srcPort: 53002, dstPort: 443 }, expect: "permit" },
        { desc: "PC4_Iroda -> WEB_DNS_SRV Ping (ICMP) – Tiltva", packet: { srcIp: "192.168.20.10", dstIp: "172.16.10.10", protocol: "icmp", icmpType: "echo" }, expect: "deny" },
        { desc: "PC4_Iroda -> WEB_DNS_SRV SSH (TCP 22) – Tiltva", packet: { srcIp: "192.168.20.10", dstIp: "172.16.10.10", protocol: "tcp", srcPort: 53003, dstPort: 22 }, expect: "deny" },
        { desc: "PC4_Iroda -> FTP_APP_SRV FTP (TCP 21) – Másik szerver engedve", packet: { srcIp: "192.168.20.10", dstIp: "172.16.10.20", protocol: "tcp", srcPort: 53004, dstPort: 21 }, expect: "permit" }
      ]
    },
    {
      id: "ext-2",
      category: "Extended – ICMP echo/reply",
      difficulty: "Középhaladó",
      title: "06. Egyirányú Ping (ICMP echo vs echo-reply)",
      goal: "A belső hálózat (LAN1: 192.168.10.0/24) pingelhesse a Külső hálózatot (203.0.113.0/24), DE a Külső hálózat NE kezdeményezhessen pinget (ICMP echo) a LAN1 felé! Használj számozott Extended ACL-t (110) R2 Gi0/1 IN interfészen (a külső forráshoz legközelebb)!",
      hints: [
        "Ha kívülről jön be a válasz a belső pingre, az ICMP típusa 'echo-reply'! A kívülről indított új ping viszont 'echo'!",
        "Tehát R2 Gi0/1 IN-en: permit icmp 203.0.113.0 0.0.0.255 192.168.10.0 0.0.0.255 echo-reply, majd deny icmp 203.0.113.0 0.0.0.255 192.168.10.0 0.0.0.255 echo, végül permit ip any any!"
      ],
      starterR1: "",
      starterR2: "! R2 Gi0/1 IN: engedd az echo-reply-t, tiltsd az echo-t!\n",
      expectedPlacement: { router: "R2", iface: "Gi0/1", dir: "in", aclMode: "numbered", aclType: "extended" },
      solutionR1: "",
      solutionR2: `access-list 110 permit icmp 203.0.113.0 0.0.0.255 192.168.10.0 0.0.0.255 echo-reply
access-list 110 deny icmp 203.0.113.0 0.0.0.255 192.168.10.0 0.0.0.255 echo
access-list 110 permit ip any any
interface Gi0/1
 ip access-group 110 in`,
      tests: [
        { desc: "PC1_Admin -> PC6_Kulso (Ping kérés - echo)", packet: { srcIp: "192.168.10.10", dstIp: "203.0.113.10", protocol: "icmp", icmpType: "echo" }, expect: "permit" },
        { desc: "PC6_Kulso -> PC1_Admin (Ping válasz - echo-reply)", packet: { srcIp: "203.0.113.10", dstIp: "192.168.10.10", protocol: "icmp", icmpType: "echo-reply" }, expect: "permit" },
        { desc: "PC6_Kulso -> PC1_Admin (Új Ping kérés kívülről - echo) – Tiltva", packet: { srcIp: "203.0.113.10", dstIp: "192.168.10.10", protocol: "icmp", icmpType: "echo" }, expect: "deny" },
        { desc: "PC6_Kulso -> WEB_DNS_SRV (HTTP) – Egyéb forgalom engedve", packet: { srcIp: "203.0.113.10", dstIp: "172.16.10.10", protocol: "tcp", srcPort: 54001, dstPort: 80 }, expect: "permit" }
      ]
    },
    {
      id: "ext-3",
      category: "Extended – Nevezett (DNS & FTP)",
      difficulty: "Haladó",
      title: "07. DNS (UDP + TCP 53) és FTP (port 20–21) – Nevezett Extended ACL",
      goal: "Készíts 'LAN1_DMZ_SZABALY' nevű Extended ACL-t R1 Gi0/0 IN interfészre! LAN1 (192.168.10.0/24) a DMZ felé (172.16.10.0/24) kizárólag: 1) DNS lekérdezést (UDP 53 ÉS TCP 53 a WEB_DNS_SRV 172.16.10.10 felé), 2) HTTP/HTTPS-t (80, 443 a 172.16.10.10 felé), 3) FTP-t (range 20 21 az FTP_APP_SRV 172.16.10.20 felé) használhasson! A DMZ felé minden más tiltva (pl. SMTP, Ping), a Külső hálózat felé minden engedélyezve!",
      hints: [
        "A DNS mindkét transzport protokollt használja: UDP 53 ('domain') ÉS TCP 53 ('domain')!",
        "FTP-hez mindkét port kell: 'range 20 21' (vagy külön eq 20 és eq 21).",
        "A végén tiltsd a többi 172.16.10.0/24 forgalmat (deny ip any 172.16.10.0 0.0.0.255), majd permit ip any any a külső hálózat miatt!"
      ],
      starterR1: "ip access-list extended LAN1_DMZ_SZABALY\n ! Ne felejtsd: DNS = UDP 53 + TCP 53, FTP = 20-21!\n",
      starterR2: "",
      expectedPlacement: { router: "R1", iface: "Gi0/0", dir: "in", aclName: "LAN1_DMZ_SZABALY", aclType: "extended" },
      solutionR1: `ip access-list extended LAN1_DMZ_SZABALY
 permit udp 192.168.10.0 0.0.0.255 host 172.16.10.10 eq domain
 permit tcp 192.168.10.0 0.0.0.255 host 172.16.10.10 eq domain
 permit tcp 192.168.10.0 0.0.0.255 host 172.16.10.10 eq 80 443
 permit tcp 192.168.10.0 0.0.0.255 host 172.16.10.20 range 20 21
 deny ip any 172.16.10.0 0.0.0.255
 permit ip any any
interface Gi0/0
 ip access-group LAN1_DMZ_SZABALY in`,
      solutionR2: "",
      tests: [
        { desc: "PC2_Diak -> WEB_DNS_SRV DNS (UDP 53) – Engedve", packet: { srcIp: "192.168.10.20", dstIp: "172.16.10.10", protocol: "udp", srcPort: 55001, dstPort: 53 }, expect: "permit" },
        { desc: "PC2_Diak -> WEB_DNS_SRV DNS (TCP 53) – Engedve", packet: { srcIp: "192.168.10.20", dstIp: "172.16.10.10", protocol: "tcp", srcPort: 55002, dstPort: 53 }, expect: "permit" },
        { desc: "PC2_Diak -> WEB_DNS_SRV HTTPS (TCP 443) – Engedve", packet: { srcIp: "192.168.10.20", dstIp: "172.16.10.10", protocol: "tcp", srcPort: 55003, dstPort: 443 }, expect: "permit" },
        { desc: "PC1_Admin -> FTP_APP_SRV FTP Control (TCP 21) – Engedve", packet: { srcIp: "192.168.10.10", dstIp: "172.16.10.20", protocol: "tcp", srcPort: 55004, dstPort: 21 }, expect: "permit" },
        { desc: "PC1_Admin -> FTP_APP_SRV FTP Data (TCP 20) – Engedve", packet: { srcIp: "192.168.10.10", dstIp: "172.16.10.20", protocol: "tcp", srcPort: 55005, dstPort: 20 }, expect: "permit" },
        { desc: "PC2_Diak -> FTP_APP_SRV SMTP (TCP 25) – Tiltva", packet: { srcIp: "192.168.10.20", dstIp: "172.16.10.20", protocol: "tcp", srcPort: 55006, dstPort: 25 }, expect: "deny" },
        { desc: "PC3_Vendeg -> WEB_DNS_SRV Ping – Tiltva", packet: { srcIp: "192.168.10.30", dstIp: "172.16.10.10", protocol: "icmp", icmpType: "echo" }, expect: "deny" },
        { desc: "PC2_Diak -> EXT_WEB_SRV HTTP (TCP 80) – Külső hálózat engedve", packet: { srcIp: "192.168.10.20", dstIp: "203.0.113.50", protocol: "tcp", srcPort: 55007, dstPort: 80 }, expect: "permit" }
      ]
    },
    {
      id: "ext-4",
      category: "Extended – Port operátorok",
      difficulty: "Haladó",
      title: "08. Port operátorok: neq, gt, lt, range (Nevezett Extended)",
      goal: "Hozz létre egy 'PORT_OPS_ACL' nevű Extended ACL-t R1 Gi0/0 IN-en! Követelmények a LAN1 -> minden cél forgalomra:\n1) A Telnet (TCP 23) legyen tiltva minden irányba!\n2) A magas (regisztrálatlan/dinamikus) TCP portok (gt 1023) legyenek engedélyezve az FTP_APP_SRV (172.16.10.20) felé (pl. passzív FTP adatkapcsolat miatt)!\n3) Az SMTP és POP3 helyett csak az 1024 alatti (lt 1024) TCP portok közül NE legyen engedve a 23-as (vagyis neq 23 / előtte deny tcp ... eq 23), minden más IP forgalom engedélyezett, kivéve az UDP 69 (TFTP) legyen tiltva!",
      hints: [
        "Tiltások előre: deny tcp any any eq telnet (23) és deny udp any any eq tftp (69).",
        "Gyakorold az operátorokat: 'permit tcp 192.168.10.0 0.0.0.255 host 172.16.10.20 gt 1023'.",
        "Végül: 'permit ip any any' (vagy 'permit tcp any any neq 23' + többi protokoll)."
      ],
      starterR1: "ip access-list extended PORT_OPS_ACL\n ! Hasznald a neq, gt, eq operatorokat!\n",
      starterR2: "",
      expectedPlacement: { router: "R1", iface: "Gi0/0", dir: "in", aclName: "PORT_OPS_ACL", aclType: "extended" },
      solutionR1: `ip access-list extended PORT_OPS_ACL
 deny tcp any any eq telnet
 deny udp any any eq tftp
 permit tcp 192.168.10.0 0.0.0.255 host 172.16.10.20 gt 1023
 permit tcp 192.168.10.0 0.0.0.255 any neq 23
 permit ip any any
interface Gi0/0
 ip access-group PORT_OPS_ACL in`,
      solutionR2: "",
      tests: [
        { desc: "PC1_Admin -> FTP_APP_SRV Telnet (TCP 23) – Tiltva", packet: { srcIp: "192.168.10.10", dstIp: "172.16.10.20", protocol: "tcp", srcPort: 56001, dstPort: 23 }, expect: "deny" },
        { desc: "PC2_Diak -> FTP_APP_SRV TFTP (UDP 69) – Tiltva", packet: { srcIp: "192.168.10.20", dstIp: "172.16.10.20", protocol: "udp", srcPort: 56002, dstPort: 69 }, expect: "deny" },
        { desc: "PC1_Admin -> FTP_APP_SRV Passzív adatport (TCP 5000 > 1023) – Engedve", packet: { srcIp: "192.168.10.10", dstIp: "172.16.10.20", protocol: "tcp", srcPort: 56003, dstPort: 5000 }, expect: "permit" },
        { desc: "PC1_Admin -> FTP_APP_SRV SSH (TCP 22) – Engedve", packet: { srcIp: "192.168.10.10", dstIp: "172.16.10.20", protocol: "tcp", srcPort: 56004, dstPort: 22 }, expect: "permit" },
        { desc: "PC2_Diak -> WEB_DNS_SRV HTTP (TCP 80) – Engedve", packet: { srcIp: "192.168.10.20", dstIp: "172.16.10.10", protocol: "tcp", srcPort: 56005, dstPort: 80 }, expect: "permit" }
      ]
    },
    {
      id: "ext-5",
      category: "Extended – established (Stateful)",
      difficulty: "Haladó",
      title: "09. Visszatérő TCP forgalom – 'established' kulcsszó",
      goal: "Védd meg a belső hálózatot (192.168.10.0/24 és 192.168.20.0/24) a Külső hálózatról (203.0.113.0/24) érkező kéretlen TCP kapcsolatoktól! A belső gépek böngészhessenek a Külső Web Szerveren (203.0.113.50:80/443), a Külső hálózat felől érkező TCP forgalom pedig CSAK akkor juthasson be a belső hálózatba, ha már fennálló kapcsolat válasza ('established')! A DMZ szerverek felé (172.16.10.0/24) a külső HTTP/HTTPS továbbra is legyen nyitva. Alkalmazd R2 Gi0/1 IN interfészen!",
      hints: [
        "Ha a külső web szerver válaszol (srcPort 80 -> dstPort > 1023), a TCP ACK/RST flag be van állítva -> 'established' illeszkedik rá!",
        "Ha a külső PC6 új TCP kapcsolatot (SYN) akar nyitni a belső LAN felé, azon NINCS ACK/established -> eldobódik!",
        "Szabályok R2 Gi0/1 IN-en: 1) permit tcp any 192.168.0.0 0.0.255.255 established; 2) permit tcp any host 172.16.10.10 eq 80 443; (opcionálisan icmp echo-reply)."
      ],
      starterR1: "",
      starterR2: "ip access-list extended KULSO_VEDELEM\n ! Hasznald az 'established' kulcsszot!\n",
      expectedPlacement: { router: "R2", iface: "Gi0/1", dir: "in", aclName: "KULSO_VEDELEM", aclType: "extended" },
      solutionR1: "",
      solutionR2: `ip access-list extended KULSO_VEDELEM
 permit tcp 203.0.113.0 0.0.0.255 192.168.0.0 0.0.255.255 established
 permit tcp 203.0.113.0 0.0.0.255 host 172.16.10.10 eq 80 443
 deny ip any any
interface Gi0/1
 ip access-group KULSO_VEDELEM in`,
      tests: [
        { desc: "PC1_Admin -> EXT_WEB_SRV HTTP kérés kifelé – Engedve", packet: { srcIp: "192.168.10.10", dstIp: "203.0.113.50", protocol: "tcp", srcPort: 57001, dstPort: 80, tcpEstablished: false }, expect: "permit" },
        { desc: "EXT_WEB_SRV -> PC1_Admin HTTP válasz (established=true) – Engedve", packet: { srcIp: "203.0.113.50", dstIp: "192.168.10.10", protocol: "tcp", srcPort: 80, dstPort: 57001, tcpEstablished: true }, expect: "permit" },
        { desc: "PC6_Kulso -> PC1_Admin Új TCP/SSH támadás (established=false) – Tiltva", packet: { srcIp: "203.0.113.10", dstIp: "192.168.10.10", protocol: "tcp", srcPort: 57002, dstPort: 22, tcpEstablished: false }, expect: "deny" },
        { desc: "PC6_Kulso -> WEB_DNS_SRV HTTP (új kérés DMZ-be) – Engedve", packet: { srcIp: "203.0.113.10", dstIp: "172.16.10.10", protocol: "tcp", srcPort: 57003, dstPort: 80, tcpEstablished: false }, expect: "permit" },
        { desc: "PC6_Kulso -> FTP_APP_SRV FTP (tiltott DMZ szolgáltatás kívülről) – Tiltva", packet: { srcIp: "203.0.113.10", dstIp: "172.16.10.20", protocol: "tcp", srcPort: 57004, dstPort: 21, tcpEstablished: false }, expect: "deny" }
      ]
    },
    {
      id: "ext-6",
      category: "Extended – Komplex vállalati",
      difficulty: "Mester",
      title: "10. Komplex vállalati szabályzat (több alhálózat + host)",
      goal: "Valósítsd meg R1-en az alábbi teljes vállalati házirendet!\n• LAN1 (R1 Gi0/0 IN):\n  - PC1_Admin (192.168.10.10) mindent elérhet bárhol.\n  - PC2_Diak (192.168.10.20) a DMZ felé (172.16.10.0/24) csak HTTP/HTTPS/DNS (UDP+TCP 53) és Ping forgalmat küldhet; a LAN2 felé nem mehet.\n  - PC3_Vendeg (192.168.10.30) CSAK a Külső Web Szervert (203.0.113.50) érheti el HTTP/HTTPS-en (és kapjon DNS-t a 172.16.10.10 UDP 53-on), minden más belső/DMZ cél tiltva!",
      hints: [
        "Kezdd a legspecifikusabbal: permit ip host 192.168.10.10 any",
        "Utána PC2_Diak szabályai: HTTP/HTTPS/DNS/ICMP a DMZ-be, deny ip host 192.168.10.20 192.168.20.0 0.0.0.255, stb.",
        "Végül PC3_Vendeg: csak UDP 53 a 172.16.10.10-re és TCP 80/443 a 203.0.113.50-re, minden más deny!"
      ],
      starterR1: "ip access-list extended VALLALATI_LAN1\n ! R1 Gi0/0 IN\n",
      starterR2: "",
      expectedPlacement: { router: "R1", iface: "Gi0/0", dir: "in", aclType: "extended" },
      solutionR1: `ip access-list extended VALLALATI_LAN1
 permit ip host 192.168.10.10 any
 permit tcp host 192.168.10.20 172.16.10.0 0.0.0.255 eq 80 443 53
 permit udp host 192.168.10.20 host 172.16.10.10 eq 53
 permit icmp host 192.168.10.20 172.16.10.0 0.0.0.255
 deny ip host 192.168.10.20 any
 permit udp host 192.168.10.30 host 172.16.10.10 eq 53
 permit tcp host 192.168.10.30 host 203.0.113.50 eq 80 443
 deny ip any any
interface Gi0/0
 ip access-group VALLALATI_LAN1 in`,
      solutionR2: "",
      tests: [
        { desc: "PC1_Admin -> PC5_Penzugy (SSH) – Engedve", packet: { srcIp: "192.168.10.10", dstIp: "192.168.20.20", protocol: "tcp", srcPort: 58001, dstPort: 22 }, expect: "permit" },
        { desc: "PC2_Diak -> WEB_DNS_SRV (HTTPS 443) – Engedve", packet: { srcIp: "192.168.10.20", dstIp: "172.16.10.10", protocol: "tcp", srcPort: 58002, dstPort: 443 }, expect: "permit" },
        { desc: "PC2_Diak -> PC4_Iroda (Ping) – Tiltva", packet: { srcIp: "192.168.10.20", dstIp: "192.168.20.10", protocol: "icmp", icmpType: "echo" }, expect: "deny" },
        { desc: "PC2_Diak -> FTP_APP_SRV (FTP 21) – Tiltva", packet: { srcIp: "192.168.10.20", dstIp: "172.16.10.20", protocol: "tcp", srcPort: 58003, dstPort: 21 }, expect: "deny" },
        { desc: "PC3_Vendeg -> WEB_DNS_SRV (DNS UDP 53) – Engedve", packet: { srcIp: "192.168.10.30", dstIp: "172.16.10.10", protocol: "udp", srcPort: 58004, dstPort: 53 }, expect: "permit" },
        { desc: "PC3_Vendeg -> EXT_WEB_SRV (HTTP 80) – Engedve", packet: { srcIp: "192.168.10.30", dstIp: "203.0.113.50", protocol: "tcp", srcPort: 58005, dstPort: 80 }, expect: "permit" },
        { desc: "PC3_Vendeg -> WEB_DNS_SRV (HTTP 80) – Tiltva", packet: { srcIp: "192.168.10.30", dstIp: "172.16.10.10", protocol: "tcp", srcPort: 58006, dstPort: 80 }, expect: "deny" },
        { desc: "PC3_Vendeg -> PC5_Penzugy (Ping) – Tiltva", packet: { srcIp: "192.168.10.30", dstIp: "192.168.20.20", protocol: "icmp", icmpType: "echo" }, expect: "deny" }
      ]
    },
    {
      id: "trb-1",
      category: "Hibakeresés (Troubleshooting)",
      difficulty: "Középhaladó",
      title: "11. Hibakeresés #1 – 'Minden tiltott webes csomag átmegy, és a Ping is elakad!'",
      goal: "Valaki megpróbálta beállítani R1-en, hogy a LAN2 (192.168.20.0/24) ne érje el az FTP szervert (172.16.10.20), csak a Web szervert (172.16.10.10 HTTP/HTTPS-en), de az alábbi konfiguráció teljesen rosszul működik! Találd meg a 3 hibát (sorrend, wildcard és interfész/irány) és javítsd ki!",
      hints: [
        "1. hiba: A 'permit ip any any' az első helyen áll – minden későbbi sor halott kód!",
        "2. hiba: A 192.168.20.0 wildcardja 0.0.255.255 helyett 0.0.0.255 (különben az egész 192.168.0.0/16 beleesne!).",
        "3. hiba: R1 Gi0/1-en OUT helyett IN irányban kell szűrni a LAN2-ből kimenő kéréseket!"
      ],
      starterR1: `ip access-list extended HIBAS_ACL
 10 permit ip any any
 20 deny ip 192.168.20.0 0.0.255.255 host 172.16.10.20
 30 permit tcp 192.168.20.0 0.0.255.255 host 172.16.10.10 eq 80 443
interface Gi0/1
 ip access-group HIBAS_ACL out`,
      starterR2: "",
      expectedPlacement: { router: "R1", iface: "Gi0/1", dir: "in", aclType: "extended" },
      solutionR1: `ip access-list extended HIBAS_ACL
 10 permit tcp 192.168.20.0 0.0.0.255 host 172.16.10.10 eq 80 443
 20 deny ip 192.168.20.0 0.0.0.255 host 172.16.10.20
 30 permit ip any any
interface Gi0/1
 ip access-group HIBAS_ACL in`,
      solutionR2: "",
      tests: [
        { desc: "PC4_Iroda -> FTP_APP_SRV (FTP 21) – Tiltva kell legyen", packet: { srcIp: "192.168.20.10", dstIp: "172.16.10.20", protocol: "tcp", srcPort: 59001, dstPort: 21 }, expect: "deny" },
        { desc: "PC4_Iroda -> WEB_DNS_SRV (HTTPS 443) – Engedve kell legyen", packet: { srcIp: "192.168.20.10", dstIp: "172.16.10.10", protocol: "tcp", srcPort: 59002, dstPort: 443 }, expect: "permit" },
        { desc: "PC5_Penzugy -> EXT_WEB_SRV (HTTP 80) – Engedve kell legyen", packet: { srcIp: "192.168.20.20", dstIp: "203.0.113.50", protocol: "tcp", srcPort: 59003, dstPort: 80 }, expect: "permit" }
      ]
    },
    {
      id: "trb-2",
      category: "Hibakeresés (Troubleshooting)",
      difficulty: "Haladó",
      title: "12. Hibakeresés #2 – 'Nem működik a DNS és az ADMIN elérése!'",
      goal: "A rendszergazda R2-n (Gi0/0 OUT) akarta korlátozni a DMZ-t, hogy:\n- Csak PC1_Admin (192.168.10.10) érje el az FTP_APP_SRV-t (172.16.10.20),\n- Mindenki használhassa a DNS-t (UDP/TCP 53) és HTTP/HTTPS-t a WEB_DNS_SRV-n (172.16.10.10).\nDe az alábbi konfig miatt a DNS és a WEB sem megy! Javítsd ki!",
      hints: [
        "1. hiba: A 'deny tcp any host 172.16.10.20' előtt nincs megadva az Admin engedélye, vagy a végéről lemaradt valami? Nézd meg a portot: HTTP helyett 'eq 8080' van írva, DNS-nél csak TCP van UDP helyett!",
        "2. hiba: A 'host 192.168.10.10' wildcardja helyett '192.168.10.10 255.255.255.255' lett írva – az 255.255.255.255 wildcarddal BÁRMIT jelent ('any')!"
      ],
      starterR1: "",
      starterR2: `access-list 150 permit ip 192.168.10.10 255.255.255.255 host 172.16.10.20
access-list 150 permit tcp any host 172.16.10.10 eq 8080
access-list 150 permit tcp any host 172.16.10.10 eq 53
interface Gi0/0
 ip access-group 150 out`,
      expectedPlacement: { router: "R2", iface: "Gi0/0", dir: "out", aclType: "extended" },
      solutionR1: "",
      solutionR2: `access-list 150 permit ip host 192.168.10.10 host 172.16.10.20
access-list 150 permit tcp any host 172.16.10.10 eq 80 443 53
access-list 150 permit udp any host 172.16.10.10 eq 53
interface Gi0/0
 ip access-group 150 out`,
      tests: [
        { desc: "PC1_Admin -> FTP_APP_SRV (FTP 21) – Engedve", packet: { srcIp: "192.168.10.10", dstIp: "172.16.10.20", protocol: "tcp", srcPort: 59101, dstPort: 21 }, expect: "permit" },
        { desc: "PC2_Diak -> FTP_APP_SRV (FTP 21) – Tiltva kell legyen!", packet: { srcIp: "192.168.10.20", dstIp: "172.16.10.20", protocol: "tcp", srcPort: 59102, dstPort: 21 }, expect: "deny" },
        { desc: "PC4_Iroda -> WEB_DNS_SRV (DNS UDP 53) – Engedve", packet: { srcIp: "192.168.20.10", dstIp: "172.16.10.10", protocol: "udp", srcPort: 59103, dstPort: 53 }, expect: "permit" },
        { desc: "PC4_Iroda -> WEB_DNS_SRV (HTTP 80) – Engedve", packet: { srcIp: "192.168.20.10", dstIp: "172.16.10.10", protocol: "tcp", srcPort: 59104, dstPort: 80 }, expect: "permit" },
        { desc: "PC6_Kulso -> WEB_DNS_SRV (HTTPS 443) – Engedve", packet: { srcIp: "203.0.113.10", dstIp: "172.16.10.10", protocol: "tcp", srcPort: 59105, dstPort: 443 }, expect: "permit" }
      ]
    },
    {
      id: "sandbox",
      category: "Szabad Homokozó",
      difficulty: "Bármilyen",
      title: "13. Szabad Homokozó (Sandbox) – Kísérletezz szabadon!",
      goal: "Írj bármilyen Standard vagy Extended, Számozott vagy Nevezett ACL-t R1-re és/vagy R2-re, majd küldj tesztcsomagokat az 'Egyedi Csomagtesztelővel' bármelyik eszközről bármelyik célra, bármilyen porton!",
      hints: [
        "Próbáld ki a sorozatszámokkal történő beszúrást (pl. 10 ..., 20 ..., majd 15 ... vagy no 10).",
        "Próbálj ki nem összefüggő wildcard maszkot is, pl. 192.168.10.0 0.0.0.254 (csak a páros utolsó oktettű IP-k)!"
      ],
      starterR1: `! Példa: szabad kísérletezéshez
ip access-list extended TESZT_ACL
 10 permit tcp 192.168.10.0 0.0.0.255 host 172.16.10.10 eq 80 443
 20 permit udp any host 172.16.10.10 eq domain
 30 permit ip any any
interface Gi0/0
 ip access-group TESZT_ACL in`,
      starterR2: `! R2 üres alapértelmezés szerint`,
      expectedPlacement: null,
      solutionR1: "",
      solutionR2: "",
      tests: []
    }
  ];

  const PACKET_TRACER_LAB = {
    title: "Vállalati Hálózatbiztonság ACL-ekkel (Cisco Packet Tracer Labor)",
    fileName: "ACL_Gyakorlo_Kezdo.pkt",
    downloadPath: "downloads/ACL_Gyakorlo_Kezdo.pkt",
    setupSummary: [
      { device: "R1 (2911)", interfaces: "Gi0/0: 192.168.10.1/24 | Gi0/1: 192.168.20.1/24 | Gi0/2: 10.0.0.1/30", extra: "Statikus route -> 172.16.10.0/24, 203.0.113.0/24; VTY jelszó: admin / cisco" },
      { device: "R2 (2911)", interfaces: "Gi0/0: 172.16.10.1/24 | Gi0/1: 203.0.113.1/24 | Gi0/2: 10.0.0.2/30", extra: "Statikus route -> 192.168.10.0/24, 192.168.20.0/24; VTY jelszó: admin / cisco" },
      { device: "PC1_Admin", interfaces: "192.168.10.10 /24 | GW: 192.168.10.1 | DNS: 172.16.10.10", extra: "Rendszergazda munkaállomás" },
      { device: "PC2_Diak", interfaces: "192.168.10.20 /24 | GW: 192.168.10.1 | DNS: 172.16.10.10", extra: "Diák munkaállomás" },
      { device: "PC3_Vendeg", interfaces: "192.168.10.30 /24 | GW: 192.168.10.1 | DNS: 172.16.10.10", extra: "Vendég munkaállomás" },
      { device: "PC4_Iroda", interfaces: "192.168.20.10 /24 | GW: 192.168.20.1 | DNS: 172.16.10.10", extra: "Irodai gép" },
      { device: "PC5_Penzugy", interfaces: "192.168.20.20 /24 | GW: 192.168.20.1 | DNS: 172.16.10.10", extra: "Pénzügyi gép" },
      { device: "WEB_DNS_SRV", interfaces: "172.16.10.10 /24 | GW: 172.16.10.1", extra: "HTTP (80), HTTPS (443), DNS (53: www.ceg.hu, ftp.ceg.hu, kulso.net)" },
      { device: "FTP_APP_SRV", interfaces: "172.16.10.20 /24 | GW: 172.16.10.1", extra: "FTP (20/21, user: cisco / cisco)" },
      { device: "PC6_Kulso", interfaces: "203.0.113.10 /24 | GW: 203.0.113.1 | DNS: 172.16.10.10", extra: "Külső kliens" },
      { device: "EXT_WEB_SRV", interfaces: "203.0.113.50 /24 | GW: 203.0.113.1", extra: "Külső webszerver (HTTP/HTTPS)" }
    ],
    tasks: [
      {
        id: "pt-0",
        title: "0. lépés: Alapellenőrzés (ACL-ek előtt)",
        desc: "Nyisd meg az ACL_Gyakorlo_Kezdo.pkt fájlt Packet Tracerben! Győződj meg róla, hogy minden működik az ACL-ek felvétele előtt:",
        checks: [
          "PC1_Admin Command Promptból: ping 172.16.10.10 és ping 203.0.113.50 sikeres.",
          "PC2_Diak Web Browseréből: http://www.ceg.hu és https://172.16.10.10 megnyílik (DNS + HTTP/HTTPS működik).",
          "PC1_Admin Command Promptból: ftp 172.16.10.20 (felhasználó: cisco, jelszó: cisco) belép."
        ],
        verifyCmd: "show ip route | show ip interface brief"
      },
      {
        id: "pt-1",
        title: "1. feladat: VTY ACL és SSH védelem (Standard ACL + access-class)",
        desc: "R1 és R2 routeren (valamint opcionálisan SW1 switchen line vty 0 15 alatt!) állítsd be az SSH-t és egy 'VTY_VEDELEM' nevű Standard ACL-t, amely KIZÁRÓLAG a PC1_Admin (192.168.10.10) gép számára engedélyezi a belépést, a tiltott kísérleteket naplózza ('deny any log'), és csak SSH-t enged ('transport input ssh', 'exec-timeout 5 0')!\n(Ha az SSH kulcs még nincs generálva PT-ben: crypto key generate rsa -> 1024 bit.)",
        checks: [
          "PC1_Admin -> ssh -l admin 192.168.10.1 és ssh -l admin 10.0.0.2 (jelszó: cisco) SIKERES.",
          "PC1_Admin -> telnet 192.168.10.1 SIKERTELEN (transport input ssh miatt).",
          "PC2_Diak -> ssh -l admin 192.168.10.1 SIKERTELEN (% Connection refused).",
          "Routeren: show users, show ssh, show logging mutatja a munkamenetet és a tiltott próbálkozást."
        ],
        verifyCmd: "show running-config | section line vty | show ssh"
      },
      {
        id: "pt-2",
        title: "2. feladat: Számozott Standard ACL – Külső hálózat kizárása LAN2-ből",
        desc: "Használj számozott Standard ACL-t (10) a megfelelő routeren és interfészen (célhoz legközelebb!), hogy a Külső hálózat (203.0.113.0/24) NE érje el a LAN2-t (192.168.20.0/24), de a DMZ-t és LAN1-et (ha nincs más tiltás) elérhesse!",
        checks: [
          "PC6_Kulso -> ping 192.168.20.10 és ping 192.168.20.20 SIKERTELEN (Destination host unreachable).",
          "PC1_Admin -> ping 192.168.20.10 továbbra is SIKERES."
        ],
        verifyCmd: "show access-lists 10"
      },
      {
        id: "pt-3",
        title: "3. feladat: Nevezett Extended ACL – LAN1 szűrése (forráshoz legközelebb)",
        desc: "R1 Gi0/0 IN interfészére készíts egy 'LAN1_SZABALY' nevű Extended ACL-t:\n• PC1_Admin (192.168.10.10): korlátlan hozzáférés.\n• PC2_Diak (192.168.10.20): elérheti a WEB_DNS_SRV-t HTTP/HTTPS/DNS (UDP+TCP 53) portokon, és pingelheti a DMZ-t, de FTP (20–21) tiltva és LAN2 tiltva!\n• PC3_Vendeg (192.168.10.30): csak DNS (UDP 53 a 172.16.10.10-re) és külső web (HTTP/HTTPS a 203.0.113.50-re) engedélyezett, minden más tiltva!",
        checks: [
          "PC2_Diak Web Browser: http://www.ceg.hu BETÖLT.",
          "PC2_Diak Command Prompt: ftp 172.16.10.20 SIKERTELEN; ping 192.168.20.10 SIKERTELEN.",
          "PC3_Vendeg Web Browser: http://kulso.net BETÖLT (DNS működik!), de http://www.ceg.hu SIKERTELEN."
        ],
        verifyCmd: "show access-lists LAN1_SZABALY"
      },
      {
        id: "pt-4",
        title: "4. feladat: Számozott Extended ACL – Külső interfész védelme (established & echo-reply)",
        desc: "R2 Gi0/1 IN interfészére készíts egy 110-es Extended ACL-t:\n• A Külső hálózat (203.0.113.0/24) felől a LAN1/LAN2 (192.168.0.0/16) felé CSAK a már megnyitott TCP kapcsolatok válaszai ('established') és az ICMP 'echo-reply' válaszok jöhessenek be (új kívülről indított ping/TCP kapcsolat TILTVA).\n• A DMZ webszerverre (172.16.10.10) kívülről is mehessen HTTP (80) és HTTPS (443).",
        checks: [
          "PC1_Admin -> ping 203.0.113.10 SIKERES, és http://kulso.net BETÖLT.",
          "PC6_Kulso -> ping 192.168.10.10 SIKERTELEN (új külső ping tiltva).",
          "PC6_Kulso -> http://172.16.10.10 BETÖLT, de ftp 172.16.10.20 SIKERTELEN."
        ],
        verifyCmd: "show access-lists 110"
      },
      {
        id: "pt-5",
        title: "5. feladat: Utolsó simítás, Számláló nullázás & Sorszámos szerkesztés",
        desc: "Ellenőrizd mindkét routeren a találati számlálókat ('show access-lists', előtte 'clear access-list counters'), és gyakorold a modern IOS sorszámos szerkesztést:\n• Szúrj be a 'LAN1_SZABALY' vagy a 10-es számozott ACL közepére egy új sort ('ip access-list standard 10' -> '15 permit ...' vagy 'no 20') a teljes lista törlése nélkül!\n• Figyeld a 'show ip interface Gi0/0' és 'show logging' kimenetét is.",
        checks: [
          "A 'clear access-list counters' utáni újabb pingnél tisztán látszik, melyik soron nő a '(matches)' számláló.",
          "A 'show ip interface Gi0/0' mutatja az Inbound/Outgoing listát.",
          "Mindkét routeren elmentetted a konfigurációt: copy running-config startup-config."
        ],
        verifyCmd: "show access-lists | show ip interface Gi0/0"
      }
    ],
    solutions: {
      r1: `! === R1 MEGOLDÁS (Packet Tracer Labor) ===
! 1. VTY védelem + SSH kulcs (Nevezett Standard ACL)
crypto key generate rsa
! (bitméret kérdésnél: 1024)
ip access-list standard VTY_VEDELEM
 remark Csak a rendszergazda PC1 lephet be
 permit host 192.168.10.10
 deny any log
line vty 0 4
 access-class VTY_VEDELEM in
 transport input ssh
 login local
 exec-timeout 5 0

! 2. Számozott Standard ACL – Külső hálózat tiltása LAN2-ből (célhoz legközelebb!)
access-list 10 deny 203.0.113.0 0.0.0.255
access-list 10 permit any
interface GigabitEthernet0/1
 ip access-group 10 out

! 3. Nevezett Extended ACL – LAN1 szűrése (forráshoz legközelebb!)
ip access-list extended LAN1_SZABALY
 10 permit ip host 192.168.10.10 any
 20 permit tcp host 192.168.10.20 host 172.16.10.10 eq www 443 53
 30 permit udp host 192.168.10.20 host 172.16.10.10 eq domain
 40 permit icmp host 192.168.10.20 172.16.10.0 0.0.0.255
 50 deny ip host 192.168.10.20 any log
 60 permit udp host 192.168.10.30 host 172.16.10.10 eq domain
 70 permit tcp host 192.168.10.30 host 203.0.113.50 eq www 443
 80 deny ip any any log
interface GigabitEthernet0/0
 ip access-group LAN1_SZABALY in`,
      r2: `! === R2 MEGOLDÁS (Packet Tracer Labor) ===
! 1. VTY védelem + SSH kulcs (Nevezett Standard ACL)
crypto key generate rsa
! (bitméret kérdésnél: 1024)
ip access-list standard VTY_VEDELEM
 permit host 192.168.10.10
 deny any log
line vty 0 4
 access-class VTY_VEDELEM in
 transport input ssh
 login local
 exec-timeout 5 0

! 4. Számozott Extended ACL – Külső interfész védelme (Gi0/1 IN)
access-list 110 permit tcp 203.0.113.0 0.0.0.255 192.168.0.0 0.0.255.255 established
access-list 110 permit icmp 203.0.113.0 0.0.0.255 192.168.0.0 0.0.255.255 echo-reply
access-list 110 permit tcp 203.0.113.0 0.0.0.255 host 172.16.10.10 eq www
access-list 110 permit tcp 203.0.113.0 0.0.0.255 host 172.16.10.10 eq 443
access-list 110 deny ip any any log
interface GigabitEthernet0/1
 ip access-group 110 in`
    }
  };

  // Static + Dynamic Quiz Question Bank
  const STATIC_QUIZ = [
    {
      category: "Elmélet & Elhelyezés",
      q: "Melyik állítás IGAZ a Standard ACL elhelyezésére vonatkozóan?",
      options: [
        "Mindig a célhoz legközelebbi router/interfészre helyezzük.",
        "Mindig a forráshoz legközelebbi router/interfészre helyezzük.",
        "Mindig a két router közötti WAN linkre, IN irányba helyezzük.",
        "Csak a Switch SVI interfészére tehető."
      ],
      correct: 0,
      explain: "Mivel a Standard ACL CSAK a forrás IP-címet vizsgálja (a célt nem!), ha a forráshoz közel tennénk, a tiltott forrás semmilyen más célt sem érne el. Ezért a Standard ACL-t a célhoz legközelebb kell elhelyezni!"
    },
    {
      category: "Elmélet & Elhelyezés",
      q: "Melyik tartományok tartoznak az Extended ACL számai közé Cisco IOS-ben?",
      options: [
        "1–99 és 1300–1999",
        "100–199 és 2000–2699",
        "200–299 és 3000–3699",
        "1–199 együttesen"
      ],
      correct: 1,
      explain: "Standard ACL: 1–99 és 1300–1999. Extended ACL: 100–199 és 2000–2699."
    },
    {
      category: "Elmélet & Elhelyezés",
      q: "Mi történik egy olyan csomaggal, amely az ACL egyik explicit sorára sem illeszkedik?",
      options: [
        "Alapértelmezés szerint átengedésre kerül (implicit permit).",
        "A router elküldi a default gateway-nek.",
        "A lista végén lévő láthatatlan implicit deny any / deny ip any any eldobja.",
        "A következő interfész ACL-je bírálja el."
      ],
      correct: 2,
      explain: "Minden Cisco ACL végén van egy láthatatlan implicit 'deny any' (Standard) vagy 'deny ip any any' (Extended). Ha nincs legalább egy 'permit' sor, az ACL minden forgalmat blokkol!"
    },
    {
      category: "Elmélet & Elhelyezés",
      q: "Melyik parancs helyes egy nevezett Standard ACL VTY vonalra történő alkalmazásához?",
      options: [
        "ip access-group ADMIN in",
        "access-class ADMIN in",
        "ip access-class ADMIN in",
        "service-policy ADMIN in"
      ],
      correct: 1,
      explain: "Interfészen 'ip access-group <név|szám> {in|out}' parancsot használunk, míg line vty 0 4 alatt 'access-class <név|szám> {in|out}' szükséges!"
    },
    {
      category: "Elmélet & Elhelyezés",
      q: "Egy interfészre egy adott irányban (pl. Gi0/0 IN) maximum hány IPv4 ACL alkalmazható egyszerre?",
      options: [
        "Korlátlan, de csak az első fut le.",
        "Maximum 2 (egy Standard és egy Extended).",
        "Maximum 1 IPv4 ACL interfészenként és irányonként.",
        "Maximum 10 darab."
      ],
      correct: 2,
      explain: "A klasszikus CCNA / Cisco IOS szabály szerint: 1 ACL interfészenként, irányonként és protokollonként (azaz max 1 IPv4 IN és max 1 IPv4 OUT)."
    },
    {
      category: "Portok & Operátorok",
      q: "Mit jelent a következő Extended ACL feltétel: 'permit tcp any host 172.16.10.20 range 20 21'?",
      options: [
        "Csak a 20-as VAGY a 21-es port kivételével minden TCP-t enged.",
        "Csak az aktív és vezérlő FTP portokat (20 és 21) engedi TCP-n a 172.16.10.20 szerverre.",
        "20-tól 21 másodpercig engedi az FTP-t.",
        "A forrásport legyen 20 és 21 között."
      ],
      correct: 1,
      explain: "A cél IP után álló 'range 20 21' a célport-tartományt jelöli (20 = ftp-data, 21 = ftp)."
    },
    {
      category: "Portok & Operátorok",
      q: "Miért fontos a 'permit tcp any 192.168.10.0 0.0.0.255 established' szabály egy külső (IN) ACL-ben?",
      options: [
        "Mert ez titkosítja a TCP csomagokat.",
        "Mert csak azokat a bejövő TCP csomagokat engedi át, amelyeknél be van állítva az ACK vagy RST bit (tehát egy belső gép által kezdeményezett kapcsolat válaszai), az új külső SYN kéréseket viszont nem.",
        "Mert így a router automatikusan DHCP címet ad.",
        "Mert ez engedélyezi az UDP DNS válaszokat is."
      ],
      correct: 1,
      explain: "Az 'established' csak TCP-vel működik, és az ACK/RST jelzőbiteket nézi. Így a belső hálózatból kifelé indított TCP kapcsolatok visszatérő válaszai átjutnak, a kívülről érkező új SYN kapcsolatok viszont elakadnak."
    },
    {
      category: "Portok & Operátorok",
      q: "Melyik állítás igaz a DNS (port 53) engedélyezésére Extended ACL-ben?",
      options: [
        "Elég az 'eq 53' TCP-vel.",
        "Elég az 'eq 53' UDP-vel minden esetben.",
        "A teljes működéshez UDP 53 (normál lekérdezések) és TCP 53 (nagy válaszok / zónatranszfer) is ajánlott, a Cisco kulcsszó pedig 'domain'.",
        "A DNS az ICMP protokollt használja."
      ],
      correct: 2,
      explain: "A DNS lekérdezések jellemzően UDP 53-on futnak, de 512 byte felett vagy zónatranszfernél TCP 53-at használ. Cisco IOS kulcsszóként a 'domain' jelenti az 53-as portot."
    },
    {
      category: "Wildcard számolás",
      q: "Mit jelent a '192.168.10.0 0.0.0.254' kombináció?",
      options: [
        "Szintaktikai hiba, Cisco IOS nem fogadja el.",
        "A 192.168.10.0/24 hálózat összes PÁROS utolsó oktettű IP-címére illeszkedik.",
        "Csak a .254-es IP-re illeszkedik.",
        "A 192.168.10.0/31 alhálózatra illeszkedik."
      ],
      correct: 1,
      explain: "A 254 binárisan 11111110. A legkisebb helyiértékű bit '0' (ellenőrzött = 0 legyen, azaz páros!), a felső 7 bit '1' (mindegy). Így minden páros IP-címre illeszkedik a /24-ben!"
    },
    {
      category: "Elmélet & Elhelyezés",
      q: "Mi a router belső döntési sorrendje egy beérkező és továbbított csomag esetén?",
      options: [
        "Routing tábla -> Inbound ACL -> Outbound ACL",
        "Inbound ACL -> Routing tábla vizsgálata -> Outbound ACL",
        "Outbound ACL -> Routing tábla -> Inbound ACL",
        "VTY ACL -> Inbound ACL -> Routing tábla"
      ],
      correct: 1,
      explain: "A router először az Inbound ACL-t ellenőrzi, utána keres a routing táblában (ha nincs útvonal, eldobja a csomagot, így az Outbound ACL-ig el sem jut), végül a kimenő interfészen az Outbound ACL fut le."
    },
    {
      category: "Elmélet & Elhelyezés",
      q: "Mi történik, ha egy router Gi0/1 interfészén kifelé (out) van egy Standard ACL, és magáról a router CLI-ből indítunk egy pinget ezen az interfészen át?",
      options: [
        "A kimenő ACL eldobja a router saját pingjét is.",
        "A kifelé (out) kötött ACL csak az áthaladó (transit) forgalmat szűri, a router saját maga által generált csomagjait nem blokkolja.",
        "Csak akkor blokkolja, ha Extended ACL.",
        "A router újraindul."
      ],
      correct: 1,
      explain: "A router kimenő (out) ACL-je kizárólag a routeren áthaladó forgalmat vizsgálja; a router saját maga által generált csomagokat (pl. CLI ping, routing frissítések) nem szűri."
    },
    {
      category: "Elmélet & Elhelyezés",
      q: "Hogyan törölhetünk egyetlen sort (pl. 20-as sorszámot) egy 10-es számozott Standard ACL-ből modern Cisco IOS-ben az egész lista törlése nélkül?",
      options: [
        "Globális módban: no access-list 10",
        "ip access-list standard 10 módban: no 20",
        "interface Gi0/0 módban: no ip access-group 10",
        "clear access-list counters"
      ],
      correct: 1,
      explain: "A 'no access-list 10' globális módban az EGÉSZ 10-es listát törli! Modern IOS-ben a számozott ACL is megnyitható az 'ip access-list standard 10' paranccsal, majd ott 'no 20' törli csak a 20-as sort (és pl. '15 permit ...' szúr be közé)."
    },
    {
      category: "VTY ACL",
      q: "Egy Catalyst 2960 switch VTY vonalait véded ACL-lel, de csak 'line vty 0 4' alatt adtad meg az 'access-class VTY_VEDELEM in' parancsot. Mi a probléma?",
      options: [
        "Semmi, a 2960 switch is csak 5 VTY vonallal rendelkezik.",
        "A 2960 switchen 16 VTY vonal van (line vty 0 15), így az 5–15 vonalak védtelenek maradnak!",
        "Switchen nem létezik access-class parancs.",
        "Az 'in' helyett 'out' irányt kell használni."
      ],
      correct: 1,
      explain: "Routeren általában 5 VTY vonal van (line vty 0 4), switchen viszont 16 (line vty 0 15)! Ha csak a 0 4-et állítod be, az 5–15-ös vonalakon bárki beléphet."
    },
    {
      category: "VTY ACL",
      q: "Miért érdemes 'deny any log' sort írni a VTY ACL végére az implicit deny helyett?",
      options: [
        "Mert különben a VTY ACL nem tilt semmit.",
        "Mert az implicit deny nem naplóz; az explicit 'deny any log' viszont syslog üzenetet küld a sikertelen belépési kísérletekről (show logging).",
        "Mert csak így működik az SSH.",
        "Mert ez állítja be az exec-timeout 5 0 időzítőt."
      ],
      correct: 1,
      explain: "Az ACL végén lévő láthatatlan implicit deny nem generál naplóbejegyzést. A 'deny any log' (vagy Extendednél 'deny ip any any log') viszont minden tiltott találatnál syslog bejegyzést készít."
    },
    {
      category: "VTY ACL",
      q: "Melyik parancsok szükségesek az SSH beállításához egy routeren (ha nulláról állítjuk be)?",
      options: [
        "Csak ip ssh version 2",
        "hostname + ip domain-name + username ... secret + crypto key generate rsa (1024 bit) + transport input ssh + login local",
        "ip access-group VTY in + no shutdown",
        "clear access-list counters + show ssh"
      ],
      correct: 1,
      explain: "Az SSH-hoz kötelező a nem alapértelmezett hostname, az ip domain-name, a helyi felhasználó (username ... secret), az RSA kulcs generálása (legalább 1024 bit) és a VTY vonalakon a 'transport input ssh' + 'login local'."
    }
  ];

  function generateDynamicQuestions() {
    const qs = [];

    // 1. Dynamic Wildcard Questions
    const prefixes = [
      { cidr: 24, mask: "255.255.255.0", wc: "0.0.0.255", net: "192.168.50.0" },
      { cidr: 25, mask: "255.255.255.128", wc: "0.0.0.127", net: "192.168.10.128" },
      { cidr: 26, mask: "255.255.255.192", wc: "0.0.0.63", net: "172.16.20.64" },
      { cidr: 27, mask: "255.255.255.224", wc: "0.0.0.31", net: "10.10.10.32" },
      { cidr: 28, mask: "255.255.255.240", wc: "0.0.0.15", net: "192.168.5.16" },
      { cidr: 22, mask: "255.255.252.0", wc: "0.0.3.255", net: "172.16.4.0" },
      { cidr: 30, mask: "255.255.255.252", wc: "0.0.0.3", net: "10.0.0.4" },
      { cidr: 16, mask: "255.255.0.0", wc: "0.0.255.255", net: "172.16.0.0" }
    ];
    for (const p of prefixes) {
      const distractors = new Set([p.wc]);
      const pool = ["0.0.0.255", "0.0.0.127", "0.0.0.63", "0.0.0.31", "0.0.0.15", "0.0.3.255", "0.0.0.3", "0.0.255.255", p.mask];
      while (distractors.size < 4) {
        distractors.add(pool[Math.floor(Math.random() * pool.length)]);
      }
      const opts = Array.from(distractors).sort(() => Math.random() - 0.5);
      qs.push({
        category: "Wildcard számolás",
        q: `Melyik wildcard maszk tartozik a ${p.net}/${p.cidr} (alhálózati maszk: ${p.mask}) hálózathoz?`,
        options: opts,
        correct: opts.indexOf(p.wc),
        explain: `255.255.255.255 - ${p.mask} = ${p.wc}.`
      });
    }

    // 2. Dynamic "Átmegy vagy Eldobódik?" ACL Evaluation Challenges
    const scenarios = [
      {
        aclText: `access-list 100 deny tcp 192.168.10.0 0.0.0.255 host 172.16.10.10 eq 80\naccess-list 100 permit tcp any host 172.16.10.10 eq 80\naccess-list 100 deny ip any any`,
        pktDesc: "Forrás: 192.168.10.20:51234 -> Cél: 172.16.10.10:80 (TCP)",
        ans: 1, // 0=Átmegy, 1=Eldobódik
        explain: "Az 1. sor ('deny tcp 192.168.10.0 0.0.0.255 host 172.16.10.10 eq 80') azonnal illeszkedik a 192.168.10.20 forrásra és a 80-as célportra, így a router eldobja a csomagot, mielőtt a 2. sorra lépne."
      },
      {
        aclText: `access-list 100 permit ip any any\naccess-list 100 deny tcp 192.168.10.0 0.0.0.255 any eq 23`,
        pktDesc: "Forrás: 192.168.10.10:50000 -> Cél: 172.16.10.20:23 (TCP Telnet)",
        ans: 0,
        explain: "Mivel a 'permit ip any any' az ELSŐ sorban van, minden csomag rögtön az 1. soron átjut (első találat elve). A 2. sor sosem hajtódik végre!"
      },
      {
        aclText: `ip access-list extended WEB_ONLY\n permit tcp 192.168.20.0 0.0.0.255 any eq 80\n permit tcp 192.168.20.0 0.0.0.255 any eq 443`,
        pktDesc: "Forrás: 192.168.20.10 -> Cél: 172.16.10.10 (ICMP Ping)",
        ans: 1,
        explain: "Az ACL csak TCP 80-at és 443-at engedélyez. Az ICMP Ping egyik sorra sem illeszkedik, így a lista végén lévő láthatatlan 'implicit deny ip any any' eldobja!"
      },
      {
        aclText: `access-list 10 deny host 192.168.10.30\naccess-list 10 permit 192.168.10.0 0.0.0.255`,
        pktDesc: "Forrás: 192.168.20.10 -> Cél: 172.16.10.10 (TCP 80)",
        ans: 1,
        explain: "Ez egy Standard ACL: a 192.168.20.10 sem a 192.168.10.30-ra, sem a 192.168.10.0/24-re nem illeszkedik, ezért az implicit 'deny any' eldobja!"
      },
      {
        aclText: `ip access-list extended DNS_ACL\n permit udp any host 172.16.10.10 eq domain\n deny ip any any`,
        pktDesc: "Forrás: 192.168.10.10:54000 -> Cél: 172.16.10.10:53 (UDP)",
        ans: 0,
        explain: "A 'domain' kulcsszó a 53-as portot jelöli, és a protokoll is UDP – az 1. sor pontosan illeszkedik és átengedi a csomagot!"
      },
      {
        aclText: `access-list 120 permit tcp any 192.168.10.0 0.0.0.255 established\naccess-list 120 deny ip any any`,
        pktDesc: "Forrás: 203.0.113.50:80 -> Cél: 192.168.10.10:54111 (TCP, ACK=1 válaszcsomag)",
        ans: 0,
        explain: "Mivel a csomag egy már fennálló kapcsolat visszatérő válasza (ACK=1), az 'established' feltétel teljesül, így az 1. sor átengedi!"
      },
      {
        aclText: `access-list 120 permit tcp any 192.168.10.0 0.0.0.255 established\naccess-list 120 deny ip any any`,
        pktDesc: "Forrás: 203.0.113.10:49100 -> Cél: 192.168.10.10:22 (Új TCP SYN kapcsolat)",
        ans: 1,
        explain: "Új TCP kapcsolat nyitásakor csak a SYN flag aktív (ACK=0, RST=0), ezért az 'established' NEM illeszkedik rá, és a 2. sor (deny ip any any) eldobja!"
      },
      {
        aclText: `access-list 130 deny tcp any any lt 1024\naccess-list 130 permit ip any any`,
        pktDesc: "Forrás: 192.168.10.10:51000 -> Cél: 172.16.10.20:22 (TCP SSH)",
        ans: 1,
        explain: "A célport 22, ami kisebb mint 1024 ('lt 1024'), ezért az 1. sor ('deny tcp any any lt 1024') eldobja!"
      }
    ];

    for (const sc of scenarios) {
      qs.push({
        category: "Átmegy vagy Eldobódik?",
        q: `Mit tesz a router ezzel a csomaggal az alábbi ACL alapján?\n\n[ACL]\n${sc.aclText}\n\n[Csomag]\n${sc.pktDesc}`,
        options: ["ÁTMENGY (Permit)", "ELDOBÓDIK (Deny)"],
        correct: sc.ans,
        explain: sc.explain
      });
    }

    return [...STATIC_QUIZ, ...qs];
  }

  global.AclTasksData = {
    PORT_REFERENCE,
    SIMULATOR_TASKS,
    PACKET_TRACER_LAB,
    STATIC_QUIZ,
    generateDynamicQuestions
  };
})(window);
