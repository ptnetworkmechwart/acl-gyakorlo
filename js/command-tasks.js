/**
 * 32 Command-Building & Diagnostic Tasks covering:
 * - Standard Numbered (1-99, 1300-1999)
 * - Standard Named & Sequence Editing
 * - VTY ACL (Router 0-4, Switch 0-15, Extended VTY, SSH transport)
 * - Extended Numbered & Named across diverse ports/apps
 *   (HTTP 80, HTTPS 443, SSH 22, Telnet 23, FTP 20/21, DNS UDP+TCP 53,
 *    SMTP 25, POP3 110, IMAP 143, DHCP 67/68, TFTP 69, NTP 123,
 *    SNMP 161, Syslog 514, RDP 3389, gt/lt/neq/range, established, echo/echo-reply)
 * - Troubleshooting / Error-fixing tasks
 */
(function (global) {
  "use strict";

  const CMD_BUILDER_TASKS = [
    // ==================== STANDARD SZÁMOZOTT ====================
    {
      id: "cb-01",
      group: "Standard – Számozott",
      title: "01. Egyetlen gép tiltása számozott Standard ACL-lel",
      prompt: "Állíts össze egy 10-es számozott Standard ACL-t, amely megtiltja a 192.168.10.5 gépnek a célhálózat elérését, minden más forrást engedélyez, és alkalmazd a Gi0/1 interfészen OUT irányban!",
      chips: ["access-list 10", "deny host 192.168.10.5", "permit any", "interface Gi0/1", "ip access-group 10 out"],
      starter: "",
      requirements: { aclType: "standard", aclMode: "numbered", target: { kind: "interface", iface: "Gi0/1", dir: "out" } },
      sampleSolution: "access-list 10 deny host 192.168.10.5\naccess-list 10 permit any\ninterface Gi0/1\n ip access-group 10 out",
      tests: [
        { desc: "192.168.10.5 forgalma tiltva", packet: { srcIp: "192.168.10.5", dstIp: "192.168.20.10", protocol: "ip" }, expect: "deny", failHint: "A 192.168.10.5 gépnek tiltva kell lennie (deny host 192.168.10.5)." },
        { desc: "192.168.10.20 forgalma engedve", packet: { srcIp: "192.168.10.20", dstIp: "192.168.20.10", protocol: "ip" }, expect: "permit", failHint: "Ne felejtsd a végéről az 'access-list 10 permit any' sort, különben az implicit deny mindent eldob!" },
        { desc: "172.16.1.10 forgalma engedve", packet: { srcIp: "172.16.1.10", dstIp: "192.168.20.10", protocol: "ip" }, expect: "permit", failHint: "Minden más forrásnak engedélyezettnek kell lennie (permit any)." }
      ]
    },
    {
      id: "cb-02",
      group: "Standard – Számozott",
      title: "02. Csak egy /24-es alhálózat engedélyezése",
      prompt: "Készíts 20-as számozott Standard ACL-t a Gi0/0 interfész OUT irányára úgy, hogy KIZÁRÓLAG a 192.168.10.0/24 alhálózatból érkező forgalom mehessen ki, minden más alhálózat legyen tiltva!",
      chips: ["access-list 20", "permit 192.168.10.0 0.0.0.255", "deny any", "interface Gi0/0", "ip access-group 20 out"],
      starter: "",
      requirements: { aclType: "standard", aclMode: "numbered", target: { kind: "interface", iface: "Gi0/0", dir: "out" } },
      sampleSolution: "access-list 20 permit 192.168.10.0 0.0.0.255\ninterface Gi0/0\n ip access-group 20 out",
      tests: [
        { desc: "192.168.10.45 engedve", packet: { srcIp: "192.168.10.45", dstIp: "10.0.0.10", protocol: "ip" }, expect: "permit", failHint: "Ellenőrizd a /24 wildcard maszkját: 0.0.0.255 (nem 255.255.255.0!)." },
        { desc: "192.168.20.10 tiltva", packet: { srcIp: "192.168.20.10", dstIp: "10.0.0.10", protocol: "ip" }, expect: "deny", failHint: "Más alhálózatot ne engedj át (ne írj permit any-t!)." }
      ]
    },
    {
      id: "cb-03",
      group: "Standard – Számozott",
      title: "03. /25-ös alhálózat tiltása (0.0.0.127 wildcard)",
      prompt: "Tiltsd meg a 172.16.10.128/25 tartományból érkező gépeknek a kilépést a Gi0/0 OUT interfészen egy 30-as Standard ACL-lel! A 172.16.10.0/25 alsó fele és minden más forrás maradjon engedélyezve.",
      chips: ["access-list 30", "deny 172.16.10.128 0.0.0.127", "permit any", "interface Gi0/0", "ip access-group 30 out"],
      starter: "",
      requirements: { aclType: "standard", aclMode: "numbered", target: { kind: "interface", iface: "Gi0/0", dir: "out" } },
      sampleSolution: "access-list 30 deny 172.16.10.128 0.0.0.127\naccess-list 30 permit any\ninterface Gi0/0\n ip access-group 30 out",
      tests: [
        { desc: "172.16.10.130 (/25 felső fele) tiltva", packet: { srcIp: "172.16.10.130", dstIp: "10.0.0.1", protocol: "ip" }, expect: "deny", failHint: "A /25 maszkja 255.255.255.128, ezért a wildcard 0.0.0.127!" },
        { desc: "172.16.10.254 (/25 felső fele) tiltva", packet: { srcIp: "172.16.10.254", dstIp: "10.0.0.1", protocol: "ip" }, expect: "deny", failHint: "A 172.16.10.128–255 tartomány minden címe tiltva legyen." },
        { desc: "172.16.10.50 (/25 alsó fele) engedve", packet: { srcIp: "172.16.10.50", dstIp: "10.0.0.1", protocol: "ip" }, expect: "permit", failHint: "A 172.16.10.50 még az alsó /25-ben van, engedve kell maradnia!" }
      ]
    },
    {
      id: "cb-04",
      group: "Standard – Számozott",
      title: "04. /26-os blokk engedélyezése (0.0.0.63 wildcard)",
      prompt: "Készíts 40-es Standard ACL-t Gi0/1 OUT-ra: CSAK a 10.10.20.64/26 alhálózat (64–127) gépei léphessenek ki, minden más forrás legyen tiltva!",
      chips: ["access-list 40", "permit 10.10.20.64 0.0.0.63", "interface Gi0/1", "ip access-group 40 out"],
      starter: "",
      requirements: { aclType: "standard", aclMode: "numbered", target: { kind: "interface", iface: "Gi0/1", dir: "out" } },
      sampleSolution: "access-list 40 permit 10.10.20.64 0.0.0.63\ninterface Gi0/1\n ip access-group 40 out",
      tests: [
        { desc: "10.10.20.65 engedve", packet: { srcIp: "10.10.20.65", dstIp: "192.168.1.1", protocol: "ip" }, expect: "permit", failHint: "A /26 wildcardja 0.0.0.63, a hálózati cím 10.10.20.64." },
        { desc: "10.10.20.126 engedve", packet: { srcIp: "10.10.20.126", dstIp: "192.168.1.1", protocol: "ip" }, expect: "permit", failHint: "A .126 még beleesik a 64–127 tartományba." },
        { desc: "10.10.20.129 tiltva", packet: { srcIp: "10.10.20.129", dstIp: "192.168.1.1", protocol: "ip" }, expect: "deny", failHint: "A .129 már a következő /26-ban van, nem mehet át." }
      ]
    },
    {
      id: "cb-05",
      group: "Standard – Számozott",
      title: "05. Kivételkezelés és sorrend Standard ACL-ben",
      prompt: "Egy 50-es Standard ACL-lel a Gi0/0 OUT interfészen tiltsd meg a 192.168.10.0/24 alhálózatot, KIVÉVE a 192.168.10.10 rendszergazdai gépet! Minden más hálózat (pl. 192.168.20.0/24) szintén mehessen ki.",
      chips: ["access-list 50", "permit host 192.168.10.10", "deny 192.168.10.0 0.0.0.255", "permit any", "interface Gi0/0", "ip access-group 50 out"],
      starter: "",
      requirements: { aclType: "standard", aclMode: "numbered", target: { kind: "interface", iface: "Gi0/0", dir: "out" } },
      sampleSolution: "access-list 50 permit host 192.168.10.10\naccess-list 50 deny 192.168.10.0 0.0.0.255\naccess-list 50 permit any\ninterface Gi0/0\n ip access-group 50 out",
      tests: [
        { desc: "192.168.10.10 (kivétel) engedve", packet: { srcIp: "192.168.10.10", dstIp: "172.16.10.10", protocol: "ip" }, expect: "permit", failHint: "A 'permit host 192.168.10.10' sornak ELŐBB kell állnia, mint a /24-es tiltásnak!" },
        { desc: "192.168.10.25 (többi LAN1 gép) tiltva", packet: { srcIp: "192.168.10.25", dstIp: "172.16.10.10", protocol: "ip" }, expect: "deny", failHint: "A 192.168.10.0/24 többi gépét tiltani kell." },
        { desc: "192.168.20.15 (más hálózat) engedve", packet: { srcIp: "192.168.20.15", dstIp: "172.16.10.10", protocol: "ip" }, expect: "permit", failHint: "A végén kell a 'permit any', hogy a többi hálózat átjusson." }
      ]
    },
    {
      id: "cb-06",
      group: "Standard – Számozott",
      title: "06. Kiterjesztett Standard számtartomány (1300–1999)",
      prompt: "Használd az 1300-as kiterjesztett Standard ACL számot a Gi0/1 OUT-on! Engedd ki a 192.168.50.0/24 hálózatot és a 10.0.0.5 hostot, minden más legyen tiltva.",
      chips: ["access-list 1300", "permit 192.168.50.0 0.0.0.255", "permit host 10.0.0.5", "interface Gi0/1", "ip access-group 1300 out"],
      starter: "",
      requirements: { aclType: "standard", aclMode: "numbered", target: { kind: "interface", iface: "Gi0/1", dir: "out" } },
      sampleSolution: "access-list 1300 permit 192.168.50.0 0.0.0.255\naccess-list 1300 permit host 10.0.0.5\ninterface Gi0/1\n ip access-group 1300 out",
      tests: [
        { desc: "192.168.50.10 engedve", packet: { srcIp: "192.168.50.10", dstIp: "172.16.1.1", protocol: "ip" }, expect: "permit" },
        { desc: "10.0.0.5 engedve", packet: { srcIp: "10.0.0.5", dstIp: "172.16.1.1", protocol: "ip" }, expect: "permit" },
        { desc: "192.168.60.10 tiltva", packet: { srcIp: "192.168.60.10", dstIp: "172.16.1.1", protocol: "ip" }, expect: "deny" }
      ]
    },

    // ==================== STANDARD NEVEZETT & SZERKESZTÉS ====================
    {
      id: "cb-07",
      group: "Standard – Nevezett",
      title: "07. Nevezett Standard ACL (HR_TILTO)",
      prompt: "Készíts nevezett Standard ACL-t 'HR_TILTO' néven, és kösd a Gi0/0 OUT-ra! A HR alhálózat (192.168.30.0/24) legyen tiltva, mindenki más engedélyezve.",
      chips: ["ip access-list standard HR_TILTO", "deny 192.168.30.0 0.0.0.255", "permit any", "interface Gi0/0", "ip access-group HR_TILTO out"],
      starter: "",
      requirements: { aclType: "standard", aclMode: "named", expectedName: "HR_TILTO", target: { kind: "interface", iface: "Gi0/0", dir: "out" } },
      sampleSolution: "ip access-list standard HR_TILTO\n deny 192.168.30.0 0.0.0.255\n permit any\ninterface Gi0/0\n ip access-group HR_TILTO out",
      tests: [
        { desc: "192.168.30.12 (HR) tiltva", packet: { srcIp: "192.168.30.12", dstIp: "10.0.0.1", protocol: "ip" }, expect: "deny" },
        { desc: "192.168.10.12 (másik LAN) engedve", packet: { srcIp: "192.168.10.12", dstIp: "10.0.0.1", protocol: "ip" }, expect: "permit" }
      ]
    },
    {
      id: "cb-08",
      group: "Standard – Nevezett",
      title: "08. Nevezett Standard ACL megjegyzéssel (SZERVER_VEDELEM)",
      prompt: "Készíts 'SZERVER_VEDELEM' nevű Standard ACL-t 'remark' sorral, és kösd Gi0/1 OUT-ra! Csak a 192.168.10.10 host és a 192.168.20.0/24 alhálózat érhesse el a célhálózatot.",
      chips: ["ip access-list standard SZERVER_VEDELEM", "remark Szerver hozzaferes", "permit host 192.168.10.10", "permit 192.168.20.0 0.0.0.255", "interface Gi0/1", "ip access-group SZERVER_VEDELEM out"],
      starter: "",
      requirements: { aclType: "standard", aclMode: "named", expectedName: "SZERVER_VEDELEM", requireRemark: true, target: { kind: "interface", iface: "Gi0/1", dir: "out" } },
      sampleSolution: "ip access-list standard SZERVER_VEDELEM\n remark Szerver hozzaferes\n permit host 192.168.10.10\n permit 192.168.20.0 0.0.0.255\ninterface Gi0/1\n ip access-group SZERVER_VEDELEM out",
      tests: [
        { desc: "192.168.10.10 engedve", packet: { srcIp: "192.168.10.10", dstIp: "172.16.10.10", protocol: "ip" }, expect: "permit" },
        { desc: "192.168.20.55 engedve", packet: { srcIp: "192.168.20.55", dstIp: "172.16.10.10", protocol: "ip" }, expect: "permit" },
        { desc: "192.168.10.11 tiltva", packet: { srcIp: "192.168.10.11", dstIp: "172.16.10.10", protocol: "ip" }, expect: "deny" }
      ]
    },
    {
      id: "cb-09",
      group: "Standard – Nevezett",
      title: "09. Nem összefüggő wildcard: CSAK páros IP-címek (0.0.0.254)",
      prompt: "Készíts 'PAROS_GEPEK' nevű Standard ACL-t a Gi0/0 OUT-ra, amely a 192.168.10.0/24 alhálózatból KIZÁRÓLAG a páros utolsó oktettű IP-címeket (pl. .10, .20) engedi ki, a páratlanokat (.11, .21) tiltja!",
      chips: ["ip access-list standard PAROS_GEPEK", "permit 192.168.10.0 0.0.0.254", "interface Gi0/0", "ip access-group PAROS_GEPEK out"],
      starter: "",
      requirements: { aclType: "standard", aclMode: "named", expectedName: "PAROS_GEPEK", target: { kind: "interface", iface: "Gi0/0", dir: "out" } },
      sampleSolution: "ip access-list standard PAROS_GEPEK\n permit 192.168.10.0 0.0.0.254\ninterface Gi0/0\n ip access-group PAROS_GEPEK out",
      tests: [
        { desc: "192.168.10.20 (páros) engedve", packet: { srcIp: "192.168.10.20", dstIp: "10.0.0.1", protocol: "ip" }, expect: "permit", failHint: "Páros utolsó oktetthez a 192.168.10.0 és a 0.0.0.254 wildcard szükséges!" },
        { desc: "192.168.10.21 (páratlan) tiltva", packet: { srcIp: "192.168.10.21", dstIp: "10.0.0.1", protocol: "ip" }, expect: "deny", failHint: "A páratlan IP-címeknek el kell akadniuk." }
      ]
    },
    {
      id: "cb-10",
      group: "Standard – Nevezett",
      title: "10. Modern IOS sorszámos szerkesztés (no 20 és 15 permit)",
      prompt: "Az alábbi előre megírt 10-es számozott ACL-ben a 20-as sor hibásan tiltja az egész /24-et, és hiányzik a 192.168.10.7 engedélyezése! Ne töröld az egész listát ('no access-list 10' nélkül!), hanem nyisd meg modern módban ('ip access-list standard 10'), töröld a 20-as sort ('no 20'), és szúrd be a 15-ös helyre a '192.168.10.7' engedélyezését (a 30-as sor elé)!",
      chips: ["ip access-list standard 10", "no 20", "15 permit host 192.168.10.7"],
      starter: "ip access-list standard 10\n 10 deny host 192.168.10.5\n 20 deny 192.168.10.0 0.0.0.255\n 30 deny any\ninterface Gi0/1\n ip access-group 10 out\n\n! Írd alá a módosító parancsokat:\n",
      requirements: { aclType: "standard", aclMode: "any", target: { kind: "interface", iface: "Gi0/1", dir: "out" } },
      sampleSolution: "ip access-list standard 10\n 10 deny host 192.168.10.5\n 15 permit host 192.168.10.7\n 30 deny any\ninterface Gi0/1\n ip access-group 10 out",
      tests: [
        { desc: "192.168.10.5 továbbra is tiltva", packet: { srcIp: "192.168.10.5", dstIp: "10.0.0.1", protocol: "ip" }, expect: "deny" },
        { desc: "192.168.10.7 (15-ös sor) engedve", packet: { srcIp: "192.168.10.7", dstIp: "10.0.0.1", protocol: "ip" }, expect: "permit", failHint: "Töröld a 20-as sort (no 20), és vedd fel a 15-ös sorba: 15 permit host 192.168.10.7!" },
        { desc: "192.168.10.99 tiltva", packet: { srcIp: "192.168.10.99", dstIp: "10.0.0.1", protocol: "ip" }, expect: "deny" }
      ]
    },

    // ==================== VTY ACL (TELNET & SSH) ====================
    {
      id: "cb-11",
      group: "VTY ACL (Telnet/SSH)",
      title: "11. Router VTY védelme: VTY_VEDELEM + csak SSH + log",
      prompt: "Készíts 'VTY_VEDELEM' nevű Standard ACL-t: csak a 192.168.10.5 gép és a 10.10.99.0/24 Management hálózat léphessen be, a többi kísérletet naplózd ('deny any log'). Kösd rá a router VTY vonalaira (0 4), és engedélyezz KIZÁRÓLAG SSH-t ('transport input ssh', 'login local', 'exec-timeout 5 0')!",
      chips: ["ip access-list standard VTY_VEDELEM", "permit host 192.168.10.5", "permit 10.10.99.0 0.0.0.255", "deny any log", "line vty 0 4", "access-class VTY_VEDELEM in", "transport input ssh", "login local", "exec-timeout 5 0"],
      starter: "",
      requirements: { aclType: "standard", aclMode: "named", expectedName: "VTY_VEDELEM", requireLog: true, target: { kind: "vty", minEndLine: 4, requireSshTransport: true } },
      sampleSolution: "ip access-list standard VTY_VEDELEM\n permit host 192.168.10.5\n permit 10.10.99.0 0.0.0.255\n deny any log\nline vty 0 4\n access-class VTY_VEDELEM in\n transport input ssh\n login local\n exec-timeout 5 0",
      tests: [
        { desc: "192.168.10.5 SSH (TCP 22) engedve", packet: { srcIp: "192.168.10.5", dstIp: "192.168.10.1", protocol: "tcp", srcPort: 51000, dstPort: 22 }, expect: "permit" },
        { desc: "10.10.99.20 SSH (TCP 22) engedve", packet: { srcIp: "10.10.99.20", dstIp: "192.168.10.1", protocol: "tcp", srcPort: 51001, dstPort: 22 }, expect: "permit" },
        { desc: "192.168.10.5 Telnet (TCP 23) tiltva (transport input ssh!)", packet: { srcIp: "192.168.10.5", dstIp: "192.168.10.1", protocol: "tcp", srcPort: 51002, dstPort: 23 }, expect: "deny", failHint: "Add meg a 'transport input ssh' parancsot a Telnet tiltásához!" },
        { desc: "192.168.10.20 SSH (TCP 22) tiltva", packet: { srcIp: "192.168.10.20", dstIp: "192.168.10.1", protocol: "tcp", srcPort: 51003, dstPort: 22 }, expect: "deny" }
      ]
    },
    {
      id: "cb-12",
      group: "VTY ACL (Telnet/SSH)",
      title: "12. Switch VTY védelme (mind a 16 vonal: line vty 0 15!)",
      prompt: "Catalyst 2960 switchen állítsd be a 'SW_VTY' Standard ACL-t úgy, hogy MIND a 16 VTY vonalon (0 15!) csak a 192.168.1.10 rendszergazdai gép léphessen be kizárólag SSH-n!",
      chips: ["ip access-list standard SW_VTY", "permit host 192.168.1.10", "deny any log", "line vty 0 15", "access-class SW_VTY in", "transport input ssh", "login local"],
      starter: "",
      requirements: { aclType: "standard", aclMode: "named", expectedName: "SW_VTY", target: { kind: "vty", minEndLine: 15, requireSshTransport: true } },
      sampleSolution: "ip access-list standard SW_VTY\n permit host 192.168.1.10\n deny any log\nline vty 0 15\n access-class SW_VTY in\n transport input ssh\n login local",
      tests: [
        { desc: "192.168.1.10 SSH engedve", packet: { srcIp: "192.168.1.10", dstIp: "192.168.1.2", protocol: "tcp", srcPort: 51000, dstPort: 22 }, expect: "permit" },
        { desc: "192.168.1.50 SSH tiltva", packet: { srcIp: "192.168.1.50", dstIp: "192.168.1.2", protocol: "tcp", srcPort: 51001, dstPort: 22 }, expect: "deny" }
      ]
    },
    {
      id: "cb-13",
      group: "VTY ACL (Telnet/SSH)",
      title: "13. Extended VTY ACL (cél IP helyett any + eq 22)",
      prompt: "Készíts 'VTY_EXT' nevű Extended ACL-t a VTY vonalakra (line vty 0 4 -> access-class)! Csak a 192.168.10.10 gép léphessen be, kizárólag TCP 22-es porton (cél IP-nek 'any' írandó VTY Extended ACL-ben!).",
      chips: ["ip access-list extended VTY_EXT", "permit tcp host 192.168.10.10 any eq 22", "deny ip any any log", "line vty 0 4", "access-class VTY_EXT in"],
      starter: "",
      requirements: { aclType: "extended", aclMode: "named", expectedName: "VTY_EXT", target: { kind: "vty", minEndLine: 4 } },
      sampleSolution: "ip access-list extended VTY_EXT\n permit tcp host 192.168.10.10 any eq 22\n deny ip any any log\nline vty 0 4\n access-class VTY_EXT in",
      tests: [
        { desc: "192.168.10.10 TCP 22 engedve", packet: { srcIp: "192.168.10.10", dstIp: "192.168.10.1", protocol: "tcp", srcPort: 51000, dstPort: 22 }, expect: "permit" },
        { desc: "192.168.10.10 TCP 23 (Telnet) tiltva az ACL által", packet: { srcIp: "192.168.10.10", dstIp: "192.168.10.1", protocol: "tcp", srcPort: 51001, dstPort: 23 }, expect: "deny" },
        { desc: "192.168.10.99 TCP 22 tiltva", packet: { srcIp: "192.168.10.99", dstIp: "192.168.10.1", protocol: "tcp", srcPort: 51002, dstPort: 22 }, expect: "deny" }
      ]
    },
    {
      id: "cb-14",
      group: "VTY ACL (Telnet/SSH)",
      title: "14. Számozott Standard VTY ACL (Telnet és SSH is engedett)",
      prompt: "Készíts 99-es számozott Standard ACL-t, és alkalmazd a VTY 0 4 vonalakon! Csak a 172.16.0.0/16 hálózat léphessen be, és engedd a Telnetet és SSH-t is ('transport input telnet ssh').",
      chips: ["access-list 99", "permit 172.16.0.0 0.0.255.255", "line vty 0 4", "access-class 99 in", "transport input telnet ssh"],
      starter: "",
      requirements: { aclType: "standard", aclMode: "numbered", target: { kind: "vty", minEndLine: 4 } },
      sampleSolution: "access-list 99 permit 172.16.0.0 0.0.255.255\nline vty 0 4\n access-class 99 in\n transport input telnet ssh",
      tests: [
        { desc: "172.16.5.10 SSH engedve", packet: { srcIp: "172.16.5.10", dstIp: "172.16.0.1", protocol: "tcp", srcPort: 51000, dstPort: 22 }, expect: "permit" },
        { desc: "172.16.5.10 Telnet engedve", packet: { srcIp: "172.16.5.10", dstIp: "172.16.0.1", protocol: "tcp", srcPort: 51001, dstPort: 23 }, expect: "permit" },
        { desc: "192.168.10.10 tiltva", packet: { srcIp: "192.168.10.10", dstIp: "172.16.0.1", protocol: "tcp", srcPort: 51002, dstPort: 22 }, expect: "deny" }
      ]
    },

    // ==================== EXTENDED – KÜLÖN PORTOK & ALKALMAZÁSOK ====================
    {
      id: "cb-15",
      group: "Extended – Alkalmazások & Portok",
      title: "15. Web (HTTP 80 + HTTPS 443) engedélyezése, Ping és SSH tiltása (PPT példa)",
      prompt: "Állíts össze egy 110-es számozott Extended ACL-t a Gi0/0 IN interfészre:\n1) 192.168.10.5 ne pingelje (echo) a 10.0.0.10 szervert.\n2) A 192.168.10.0/24 teljes hálózat elérje a 10.0.0.10 szerveren a HTTP-t (80) és HTTPS-t (443), de ne tudjon SSH-zni (22).\n3) A 192.168.10.0/24 minden más forgalma engedélyezve legyen!",
      chips: ["access-list 110", "deny icmp host 192.168.10.5 host 10.0.0.10 echo", "permit tcp 192.168.10.0 0.0.0.255 host 10.0.0.10 eq 80", "eq 443", "deny tcp 192.168.10.0 0.0.0.255 host 10.0.0.10 eq 22", "permit ip 192.168.10.0 0.0.0.255 any", "interface Gi0/0", "ip access-group 110 in"],
      starter: "",
      requirements: { aclType: "extended", aclMode: "numbered", target: { kind: "interface", iface: "Gi0/0", dir: "in" } },
      sampleSolution: "access-list 110 deny icmp host 192.168.10.5 host 10.0.0.10 echo\naccess-list 110 permit tcp 192.168.10.0 0.0.0.255 host 10.0.0.10 eq 80\naccess-list 110 permit tcp 192.168.10.0 0.0.0.255 host 10.0.0.10 eq 443\naccess-list 110 deny tcp 192.168.10.0 0.0.0.255 host 10.0.0.10 eq 22\naccess-list 110 permit ip 192.168.10.0 0.0.0.255 any\ninterface Gi0/0\n ip access-group 110 in",
      tests: [
        { desc: "192.168.10.5 -> 10.0.0.10 Ping (echo) tiltva", packet: { srcIp: "192.168.10.5", dstIp: "10.0.0.10", protocol: "icmp", icmpType: "echo" }, expect: "deny" },
        { desc: "192.168.10.20 -> 10.0.0.10 Ping engedve", packet: { srcIp: "192.168.10.20", dstIp: "10.0.0.10", protocol: "icmp", icmpType: "echo" }, expect: "permit" },
        { desc: "192.168.10.5 -> 10.0.0.10 HTTP (80) engedve", packet: { srcIp: "192.168.10.5", dstIp: "10.0.0.10", protocol: "tcp", srcPort: 50001, dstPort: 80 }, expect: "permit" },
        { desc: "192.168.10.20 -> 10.0.0.10 HTTPS (443) engedve", packet: { srcIp: "192.168.10.20", dstIp: "10.0.0.10", protocol: "tcp", srcPort: 50002, dstPort: 443 }, expect: "permit" },
        { desc: "192.168.10.20 -> 10.0.0.10 SSH (22) tiltva", packet: { srcIp: "192.168.10.20", dstIp: "10.0.0.10", protocol: "tcp", srcPort: 50003, dstPort: 22 }, expect: "deny" }
      ]
    },
    {
      id: "cb-16",
      group: "Extended – Alkalmazások & Portok",
      title: "16. DNS (UDP + TCP 53) és Web (80, 443) – Nevezett Extended",
      prompt: "Készíts 'LAN10_WEB_DNS' nevű Extended ACL-t a Gi0/0 IN interfészre! A 192.168.10.0/24 gépek a 172.16.10.10 szerveren KIZÁRÓLAG DNS-t (UDP 53 ÉS TCP 53!) és HTTP/HTTPS-t (80, 443) használhassanak. A szerverre menő más forgalom tiltva, de minden más célhálózat felé engedélyezve.",
      chips: ["ip access-list extended LAN10_WEB_DNS", "permit udp 192.168.10.0 0.0.0.255 host 172.16.10.10 eq domain", "permit tcp 192.168.10.0 0.0.0.255 host 172.16.10.10 eq domain", "eq 80 443", "deny ip any host 172.16.10.10", "permit ip any any", "interface Gi0/0", "ip access-group LAN10_WEB_DNS in"],
      starter: "",
      requirements: { aclType: "extended", aclMode: "named", expectedName: "LAN10_WEB_DNS", target: { kind: "interface", iface: "Gi0/0", dir: "in" } },
      sampleSolution: "ip access-list extended LAN10_WEB_DNS\n permit udp 192.168.10.0 0.0.0.255 host 172.16.10.10 eq domain\n permit tcp 192.168.10.0 0.0.0.255 host 172.16.10.10 eq domain\n permit tcp 192.168.10.0 0.0.0.255 host 172.16.10.10 eq 80 443\n deny ip any host 172.16.10.10\n permit ip any any\ninterface Gi0/0\n ip access-group LAN10_WEB_DNS in",
      tests: [
        { desc: "DNS UDP 53 engedve", packet: { srcIp: "192.168.10.15", dstIp: "172.16.10.10", protocol: "udp", srcPort: 51001, dstPort: 53 }, expect: "permit", failHint: "A DNS-hez UDP 53 (domain) kötelező!" },
        { desc: "DNS TCP 53 engedve", packet: { srcIp: "192.168.10.15", dstIp: "172.16.10.10", protocol: "tcp", srcPort: 51002, dstPort: 53 }, expect: "permit", failHint: "A feladat TCP 53-at is kért a DNS-hez!" },
        { desc: "HTTP 80 és HTTPS 443 engedve", packet: { srcIp: "192.168.10.15", dstIp: "172.16.10.10", protocol: "tcp", srcPort: 51003, dstPort: 443 }, expect: "permit" },
        { desc: "Ping a 172.16.10.10 szerverre tiltva", packet: { srcIp: "192.168.10.15", dstIp: "172.16.10.10", protocol: "icmp", icmpType: "echo" }, expect: "deny" },
        { desc: "Másik célhálózat (203.0.113.50) engedve", packet: { srcIp: "192.168.10.15", dstIp: "203.0.113.50", protocol: "tcp", srcPort: 51004, dstPort: 80 }, expect: "permit" }
      ]
    },
    {
      id: "cb-17",
      group: "Extended – Alkalmazások & Portok",
      title: "17. FTP szerver szűrése (port 20–21: range 20 21)",
      prompt: "Készíts 'FTP_ACL' nevű Extended ACL-t Gi0/0 IN-re: a 172.16.10.20 FTP szervert (TCP 20 és 21) CSAK az Admin (192.168.10.10) érheti el; a többi gép a 192.168.10.0/24-ből csak HTTP/HTTPS-t (80/443) érhet el bármilyen szerveren, minden más tiltva!",
      chips: ["ip access-list extended FTP_ACL", "permit tcp host 192.168.10.10 host 172.16.10.20 range 20 21", "permit tcp 192.168.10.0 0.0.0.255 any eq 80 443", "deny ip any any", "interface Gi0/0", "ip access-group FTP_ACL in"],
      starter: "",
      requirements: { aclType: "extended", aclMode: "named", expectedName: "FTP_ACL", target: { kind: "interface", iface: "Gi0/0", dir: "in" } },
      sampleSolution: "ip access-list extended FTP_ACL\n permit tcp host 192.168.10.10 host 172.16.10.20 range 20 21\n permit tcp 192.168.10.0 0.0.0.255 any eq 80 443\n deny ip any any\ninterface Gi0/0\n ip access-group FTP_ACL in",
      tests: [
        { desc: "Admin -> FTP Control (TCP 21) engedve", packet: { srcIp: "192.168.10.10", dstIp: "172.16.10.20", protocol: "tcp", srcPort: 52001, dstPort: 21 }, expect: "permit" },
        { desc: "Admin -> FTP Data (TCP 20) engedve", packet: { srcIp: "192.168.10.10", dstIp: "172.16.10.20", protocol: "tcp", srcPort: 52002, dstPort: 20 }, expect: "permit", failHint: "Az FTP adatkapcsolathoz a 20-as port (ftp-data / range 20 21) is kell!" },
        { desc: "Másik PC -> FTP (TCP 21) tiltva", packet: { srcIp: "192.168.10.25", dstIp: "172.16.10.20", protocol: "tcp", srcPort: 52003, dstPort: 21 }, expect: "deny" },
        { desc: "Másik PC -> HTTP (80) engedve", packet: { srcIp: "192.168.10.25", dstIp: "172.16.10.10", protocol: "tcp", srcPort: 52004, dstPort: 80 }, expect: "permit" }
      ]
    },
    {
      id: "cb-18",
      group: "Extended – Alkalmazások & Portok",
      title: "18. Levelező szerver: SMTP (25), POP3 (110) és IMAP (143)",
      prompt: "Készíts 'MAIL_ACL' nevű Extended ACL-t Gi0/0 IN-re! A 192.168.20.0/24 hálózat gépei a 172.16.10.30 levelezőszerveren csak az SMTP (25), POP3 (110) és IMAP (143) TCP portokat használhatják; a szerver többi portja (pl. Telnet 23) tiltva, más szerverek felé minden engedve.",
      chips: ["ip access-list extended MAIL_ACL", "permit tcp 192.168.20.0 0.0.0.255 host 172.16.10.30 eq 25 110 143", "deny ip any host 172.16.10.30", "permit ip any any", "interface Gi0/0", "ip access-group MAIL_ACL in"],
      starter: "",
      requirements: { aclType: "extended", aclMode: "named", expectedName: "MAIL_ACL", target: { kind: "interface", iface: "Gi0/0", dir: "in" } },
      sampleSolution: "ip access-list extended MAIL_ACL\n permit tcp 192.168.20.0 0.0.0.255 host 172.16.10.30 eq 25 110 143\n deny ip any host 172.16.10.30\n permit ip any any\ninterface Gi0/0\n ip access-group MAIL_ACL in",
      tests: [
        { desc: "SMTP (TCP 25) engedve", packet: { srcIp: "192.168.20.10", dstIp: "172.16.10.30", protocol: "tcp", srcPort: 53001, dstPort: 25 }, expect: "permit" },
        { desc: "POP3 (TCP 110) engedve", packet: { srcIp: "192.168.20.10", dstIp: "172.16.10.30", protocol: "tcp", srcPort: 53002, dstPort: 110 }, expect: "permit" },
        { desc: "IMAP (TCP 143) engedve", packet: { srcIp: "192.168.20.10", dstIp: "172.16.10.30", protocol: "tcp", srcPort: 53003, dstPort: 143 }, expect: "permit" },
        { desc: "Telnet (TCP 23) a mail szerverre tiltva", packet: { srcIp: "192.168.20.10", dstIp: "172.16.10.30", protocol: "tcp", srcPort: 53004, dstPort: 23 }, expect: "deny" },
        { desc: "Másik szerver (172.16.10.10 HTTP) engedve", packet: { srcIp: "192.168.20.10", dstIp: "172.16.10.10", protocol: "tcp", srcPort: 53005, dstPort: 80 }, expect: "permit" }
      ]
    },
    {
      id: "cb-19",
      group: "Extended – Alkalmazások & Portok",
      title: "19. DHCP (UDP 67) és TFTP (UDP 69) engedélyezése",
      prompt: "Készíts 'INFRA_ACL' nevű Extended ACL-t Gi0/0 IN-re! Engedd a 172.16.10.50 központi szerver felé a DHCP kérést (UDP 67 / bootps) és a TFTP fájlátvitelt (UDP 69 / tftp), a 172.16.10.50 felé minden más UDP forgalmat tiltsd, minden egyéb forgalmat engedj át!",
      chips: ["ip access-list extended INFRA_ACL", "permit udp any host 172.16.10.50 eq 67 69", "deny udp any host 172.16.10.50", "permit ip any any", "interface Gi0/0", "ip access-group INFRA_ACL in"],
      starter: "",
      requirements: { aclType: "extended", aclMode: "named", expectedName: "INFRA_ACL", target: { kind: "interface", iface: "Gi0/0", dir: "in" } },
      sampleSolution: "ip access-list extended INFRA_ACL\n permit udp any host 172.16.10.50 eq 67 69\n deny udp any host 172.16.10.50\n permit ip any any\ninterface Gi0/0\n ip access-group INFRA_ACL in",
      tests: [
        { desc: "DHCP szerverport (UDP 67) engedve", packet: { srcIp: "192.168.10.20", dstIp: "172.16.10.50", protocol: "udp", srcPort: 68, dstPort: 67 }, expect: "permit" },
        { desc: "TFTP (UDP 69) engedve", packet: { srcIp: "192.168.10.20", dstIp: "172.16.10.50", protocol: "udp", srcPort: 54001, dstPort: 69 }, expect: "permit" },
        { desc: "Másik UDP port (UDP 161) a szerverre tiltva", packet: { srcIp: "192.168.10.20", dstIp: "172.16.10.50", protocol: "udp", srcPort: 54002, dstPort: 161 }, expect: "deny" },
        { desc: "HTTP (TCP 80) engedve", packet: { srcIp: "192.168.10.20", dstIp: "172.16.10.10", protocol: "tcp", srcPort: 54003, dstPort: 80 }, expect: "permit" }
      ]
    },
    {
      id: "cb-20",
      group: "Extended – Alkalmazások & Portok",
      title: "20. Hálózatfelügyelet: SNMP (UDP 161) és Syslog (UDP 514)",
      prompt: "Készíts 'MGMT_LOG' nevű Extended ACL-t Gi0/1 IN-re! A 172.16.10.40 felügyeleti szerverre CSAK a 192.168.10.10 Admin gép küldhessen SNMP (UDP 161) és Syslog (UDP 514) csomagot; a többi gép számára az SNMP és Syslog tiltva legyen, minden más engedve!",
      chips: ["ip access-list extended MGMT_LOG", "permit udp host 192.168.10.10 host 172.16.10.40 eq 161 514", "deny udp any host 172.16.10.40 eq 161 514", "permit ip any any", "interface Gi0/1", "ip access-group MGMT_LOG in"],
      starter: "",
      requirements: { aclType: "extended", aclMode: "named", expectedName: "MGMT_LOG", target: { kind: "interface", iface: "Gi0/1", dir: "in" } },
      sampleSolution: "ip access-list extended MGMT_LOG\n permit udp host 192.168.10.10 host 172.16.10.40 eq 161 514\n deny udp any host 172.16.10.40 eq 161 514\n permit ip any any\ninterface Gi0/1\n ip access-group MGMT_LOG in",
      tests: [
        { desc: "Admin -> SNMP (UDP 161) engedve", packet: { srcIp: "192.168.10.10", dstIp: "172.16.10.40", protocol: "udp", srcPort: 54100, dstPort: 161 }, expect: "permit" },
        { desc: "Admin -> Syslog (UDP 514) engedve", packet: { srcIp: "192.168.10.10", dstIp: "172.16.10.40", protocol: "udp", srcPort: 54101, dstPort: 514 }, expect: "permit" },
        { desc: "Másik gép -> SNMP (UDP 161) tiltva", packet: { srcIp: "192.168.10.30", dstIp: "172.16.10.40", protocol: "udp", srcPort: 54102, dstPort: 161 }, expect: "deny" },
        { desc: "Másik gép -> Syslog (UDP 514) tiltva", packet: { srcIp: "192.168.10.30", dstIp: "172.16.10.40", protocol: "udp", srcPort: 54103, dstPort: 514 }, expect: "deny" }
      ]
    },
    {
      id: "cb-21",
      group: "Extended – Alkalmazások & Portok",
      title: "21. Távoli asztal (RDP 3389) és SSH (22) csak Adminnak",
      prompt: "Készíts 'REMOTE_ADMIN' nevű Extended ACL-t Gi0/0 IN-re! A 172.16.20.10 szerveren a 192.168.10.10 Admin elérheti az SSH-t (22) és az RDP-t (3389); a 192.168.10.0/24 többi gépe csak HTTP/HTTPS-t (80/443) érhet el rajta, minden más tiltva!",
      chips: ["ip access-list extended REMOTE_ADMIN", "permit tcp host 192.168.10.10 host 172.16.20.10 eq 22 3389", "permit tcp 192.168.10.0 0.0.0.255 host 172.16.20.10 eq 80 443", "deny ip any any", "interface Gi0/0", "ip access-group REMOTE_ADMIN in"],
      starter: "",
      requirements: { aclType: "extended", aclMode: "named", expectedName: "REMOTE_ADMIN", target: { kind: "interface", iface: "Gi0/0", dir: "in" } },
      sampleSolution: "ip access-list extended REMOTE_ADMIN\n permit tcp host 192.168.10.10 host 172.16.20.10 eq 22 3389\n permit tcp 192.168.10.0 0.0.0.255 host 172.16.20.10 eq 80 443\n deny ip any any\ninterface Gi0/0\n ip access-group REMOTE_ADMIN in",
      tests: [
        { desc: "Admin -> RDP (TCP 3389) engedve", packet: { srcIp: "192.168.10.10", dstIp: "172.16.20.10", protocol: "tcp", srcPort: 54200, dstPort: 3389 }, expect: "permit" },
        { desc: "Admin -> SSH (TCP 22) engedve", packet: { srcIp: "192.168.10.10", dstIp: "172.16.20.10", protocol: "tcp", srcPort: 54201, dstPort: 22 }, expect: "permit" },
        { desc: "Diák -> RDP (TCP 3389) tiltva", packet: { srcIp: "192.168.10.20", dstIp: "172.16.20.10", protocol: "tcp", srcPort: 54202, dstPort: 3389 }, expect: "deny" },
        { desc: "Diák -> HTTPS (TCP 443) engedve", packet: { srcIp: "192.168.10.20", dstIp: "172.16.20.10", protocol: "tcp", srcPort: 54203, dstPort: 443 }, expect: "permit" }
      ]
    },
    {
      id: "cb-22",
      group: "Extended – Alkalmazások & Portok",
      title: "22. Időszinkronizáció (NTP – UDP 123) és DNS (UDP 53)",
      prompt: "Készíts 120-as számozott Extended ACL-t Gi0/0 IN-re! A 192.168.20.0/24 gépek a 172.16.10.10 szervert KIZÁRÓLAG NTP (UDP 123) és DNS (UDP 53) porton érhessék el; minden más forgalom tiltva legyen!",
      chips: ["access-list 120", "permit udp 192.168.20.0 0.0.0.255 host 172.16.10.10 eq 123 53", "deny ip any any", "interface Gi0/0", "ip access-group 120 in"],
      starter: "",
      requirements: { aclType: "extended", aclMode: "numbered", target: { kind: "interface", iface: "Gi0/0", dir: "in" } },
      sampleSolution: "access-list 120 permit udp 192.168.20.0 0.0.0.255 host 172.16.10.10 eq 123 53\naccess-list 120 deny ip any any\ninterface Gi0/0\n ip access-group 120 in",
      tests: [
        { desc: "NTP (UDP 123) engedve", packet: { srcIp: "192.168.20.10", dstIp: "172.16.10.10", protocol: "udp", srcPort: 54300, dstPort: 123 }, expect: "permit" },
        { desc: "DNS (UDP 53) engedve", packet: { srcIp: "192.168.20.10", dstIp: "172.16.10.10", protocol: "udp", srcPort: 54301, dstPort: 53 }, expect: "permit" },
        { desc: "HTTP (TCP 80) tiltva", packet: { srcIp: "192.168.20.10", dstIp: "172.16.10.10", protocol: "tcp", srcPort: 54302, dstPort: 80 }, expect: "deny" }
      ]
    },
    {
      id: "cb-23",
      group: "Extended – Alkalmazások & Portok",
      title: "23. Titkosítatlan protokollok tiltása (Telnet, FTP, HTTP ki → HTTPS, SSH marad)",
      prompt: "Készíts 'BIZTONSAGOS_ACL' nevű Extended ACL-t Gi0/0 IN-re! Tiltsd le a Telnetet (TCP 23), az FTP-t (TCP 20–21) és a sima HTTP-t (TCP 80) bárhonnan bárhová, minden más (pl. HTTPS 443, SSH 22, Ping) maradjon engedélyezve!",
      chips: ["ip access-list extended BIZTONSAGOS_ACL", "deny tcp any any eq 23", "deny tcp any any range 20 21", "deny tcp any any eq 80", "permit ip any any", "interface Gi0/0", "ip access-group BIZTONSAGOS_ACL in"],
      starter: "",
      requirements: { aclType: "extended", aclMode: "named", expectedName: "BIZTONSAGOS_ACL", target: { kind: "interface", iface: "Gi0/0", dir: "in" } },
      sampleSolution: "ip access-list extended BIZTONSAGOS_ACL\n deny tcp any any eq telnet\n deny tcp any any range 20 21\n deny tcp any any eq www\n permit ip any any\ninterface Gi0/0\n ip access-group BIZTONSAGOS_ACL in",
      tests: [
        { desc: "Telnet (23) tiltva", packet: { srcIp: "192.168.10.10", dstIp: "172.16.10.20", protocol: "tcp", srcPort: 54400, dstPort: 23 }, expect: "deny" },
        { desc: "FTP (21) tiltva", packet: { srcIp: "192.168.10.10", dstIp: "172.16.10.20", protocol: "tcp", srcPort: 54401, dstPort: 21 }, expect: "deny" },
        { desc: "HTTP (80) tiltva", packet: { srcIp: "192.168.10.10", dstIp: "172.16.10.10", protocol: "tcp", srcPort: 54402, dstPort: 80 }, expect: "deny" },
        { desc: "HTTPS (443) engedve", packet: { srcIp: "192.168.10.10", dstIp: "172.16.10.10", protocol: "tcp", srcPort: 54403, dstPort: 443 }, expect: "permit" },
        { desc: "SSH (22) engedve", packet: { srcIp: "192.168.10.10", dstIp: "172.16.10.20", protocol: "tcp", srcPort: 54404, dstPort: 22 }, expect: "permit" }
      ]
    },
    {
      id: "cb-24",
      group: "Extended – Alkalmazások & Portok",
      title: "24. Port operátorok: gt 1023 engedése, lt 1024 tiltása",
      prompt: "Készíts 130-as Extended ACL-t Gi0/0 IN-re! A 192.168.10.0/24 -> 172.16.10.20 forgalomban a jól ismert portok (lt 1024) legyenek tiltva, a dinamikus magas TCP portok (gt 1023) viszont engedélyezve!",
      chips: ["access-list 130", "deny tcp 192.168.10.0 0.0.0.255 host 172.16.10.20 lt 1024", "permit tcp 192.168.10.0 0.0.0.255 host 172.16.10.20 gt 1023", "interface Gi0/0", "ip access-group 130 in"],
      starter: "",
      requirements: { aclType: "extended", aclMode: "numbered", target: { kind: "interface", iface: "Gi0/0", dir: "in" } },
      sampleSolution: "access-list 130 deny tcp 192.168.10.0 0.0.0.255 host 172.16.10.20 lt 1024\naccess-list 130 permit tcp 192.168.10.0 0.0.0.255 host 172.16.10.20 gt 1023\ninterface Gi0/0\n ip access-group 130 in",
      tests: [
        { desc: "TCP 80 (< 1024) tiltva", packet: { srcIp: "192.168.10.10", dstIp: "172.16.10.20", protocol: "tcp", srcPort: 54500, dstPort: 80 }, expect: "deny" },
        { desc: "TCP 5000 (> 1023) engedve", packet: { srcIp: "192.168.10.10", dstIp: "172.16.10.20", protocol: "tcp", srcPort: 54501, dstPort: 5000 }, expect: "permit" }
      ]
    },
    {
      id: "cb-25",
      group: "Extended – Alkalmazások & Portok",
      title: "25. Port operátor: neq (minden TCP port, kivéve Telnet 23)",
      prompt: "Készíts 140-es Extended ACL-t Gi0/0 IN-re az 'neq' operátorral: a 192.168.10.0/24 a 172.16.10.10 szervert bármelyik TCP porton elérheti, KIVÉVE a 23-as (Telnet) portot! Minden más protokoll (pl. UDP, ICMP) legyen tiltva.",
      chips: ["access-list 140", "permit tcp 192.168.10.0 0.0.0.255 host 172.16.10.10 neq 23", "deny ip any any", "interface Gi0/0", "ip access-group 140 in"],
      starter: "",
      requirements: { aclType: "extended", aclMode: "numbered", target: { kind: "interface", iface: "Gi0/0", dir: "in" } },
      sampleSolution: "access-list 140 permit tcp 192.168.10.0 0.0.0.255 host 172.16.10.10 neq 23\naccess-list 140 deny ip any any\ninterface Gi0/0\n ip access-group 140 in",
      tests: [
        { desc: "TCP 23 (Telnet) tiltva", packet: { srcIp: "192.168.10.10", dstIp: "172.16.10.10", protocol: "tcp", srcPort: 54600, dstPort: 23 }, expect: "deny" },
        { desc: "TCP 22 (SSH) engedve", packet: { srcIp: "192.168.10.10", dstIp: "172.16.10.10", protocol: "tcp", srcPort: 54601, dstPort: 22 }, expect: "permit" },
        { desc: "TCP 443 (HTTPS) engedve", packet: { srcIp: "192.168.10.10", dstIp: "172.16.10.10", protocol: "tcp", srcPort: 54602, dstPort: 443 }, expect: "permit" },
        { desc: "ICMP Ping tiltva", packet: { srcIp: "192.168.10.10", dstIp: "172.16.10.10", protocol: "icmp", icmpType: "echo" }, expect: "deny" }
      ]
    },
    {
      id: "cb-26",
      group: "Extended – Alkalmazások & Portok",
      title: "26. Egyirányú Ping: echo-reply engedve, echo tiltva",
      prompt: "Készíts 'PING_SZABALY' nevű Extended ACL-t Gi0/1 IN-re! A külső 203.0.113.0/24 hálózatból a belső 192.168.10.0/24 felé CSAK a ping válaszok (echo-reply) jöhessenek be, az új kívülről indított ping kérések (echo) legyenek tiltva! Minden egyéb IP forgalom engedélyezett.",
      chips: ["ip access-list extended PING_SZABALY", "permit icmp 203.0.113.0 0.0.0.255 192.168.10.0 0.0.0.255 echo-reply", "deny icmp 203.0.113.0 0.0.0.255 192.168.10.0 0.0.0.255 echo", "permit ip any any", "interface Gi0/1", "ip access-group PING_SZABALY in"],
      starter: "",
      requirements: { aclType: "extended", aclMode: "named", expectedName: "PING_SZABALY", target: { kind: "interface", iface: "Gi0/1", dir: "in" } },
      sampleSolution: "ip access-list extended PING_SZABALY\n permit icmp 203.0.113.0 0.0.0.255 192.168.10.0 0.0.0.255 echo-reply\n deny icmp 203.0.113.0 0.0.0.255 192.168.10.0 0.0.0.255 echo\n permit ip any any\ninterface Gi0/1\n ip access-group PING_SZABALY in",
      tests: [
        { desc: "Külső echo-reply (válasz belső pingre) engedve", packet: { srcIp: "203.0.113.10", dstIp: "192.168.10.10", protocol: "icmp", icmpType: "echo-reply" }, expect: "permit" },
        { desc: "Külső echo (új ping befelé) tiltva", packet: { srcIp: "203.0.113.10", dstIp: "192.168.10.10", protocol: "icmp", icmpType: "echo" }, expect: "deny" },
        { desc: "Egyéb forgalom (pl. HTTP) engedve", packet: { srcIp: "203.0.113.10", dstIp: "172.16.10.10", protocol: "tcp", srcPort: 54700, dstPort: 80 }, expect: "permit" }
      ]
    },
    {
      id: "cb-27",
      group: "Extended – Alkalmazások & Portok",
      title: "27. Állapotfüggő szűrés: TCP established + DMZ Web + log",
      prompt: "Készíts 'KULSO_IN' nevű Extended ACL-t Gi0/1 IN-re!\n1) A 203.0.113.0/24-ről a 192.168.10.0/24 felé CSAK a meglévő TCP kapcsolatok válaszai ('established') léphessenek be.\n2) A 172.16.10.10 DMZ webszerverre bárhonnan jöhessen új HTTP (80) és HTTPS (443) kérés.\n3) Minden mást tilts explicit 'deny ip any any log' sorral!",
      chips: ["ip access-list extended KULSO_IN", "permit tcp 203.0.113.0 0.0.0.255 192.168.10.0 0.0.0.255 established", "permit tcp any host 172.16.10.10 eq 80 443", "deny ip any any log", "interface Gi0/1", "ip access-group KULSO_IN in"],
      starter: "",
      requirements: { aclType: "extended", aclMode: "named", expectedName: "KULSO_IN", requireLog: true, target: { kind: "interface", iface: "Gi0/1", dir: "in" } },
      sampleSolution: "ip access-list extended KULSO_IN\n permit tcp 203.0.113.0 0.0.0.255 192.168.10.0 0.0.0.255 established\n permit tcp any host 172.16.10.10 eq 80 443\n deny ip any any log\ninterface Gi0/1\n ip access-group KULSO_IN in",
      tests: [
        { desc: "Meglévő TCP válasz (established=true) -> LAN1 engedve", packet: { srcIp: "203.0.113.50", dstIp: "192.168.10.10", protocol: "tcp", srcPort: 80, dstPort: 54800, tcpEstablished: true }, expect: "permit" },
        { desc: "Új külső TCP kapcsolat (established=false) -> LAN1 tiltva", packet: { srcIp: "203.0.113.10", dstIp: "192.168.10.10", protocol: "tcp", srcPort: 54801, dstPort: 22, tcpEstablished: false }, expect: "deny" },
        { desc: "Külső új HTTP/HTTPS kérés -> DMZ 172.16.10.10 engedve", packet: { srcIp: "203.0.113.10", dstIp: "172.16.10.10", protocol: "tcp", srcPort: 54802, dstPort: 443, tcpEstablished: false }, expect: "permit" }
      ]
    },
    {
      id: "cb-28",
      group: "Extended – Alkalmazások & Portok",
      title: "28. Kiterjesztett számtartomány (2000–2699): Osztályok elszigetelése",
      prompt: "Használd a 2000-es Extended ACL számot Gi0/0 IN-en! A 192.168.10.0/24 Diák hálózat NE érje el a 192.168.20.0/24 Pénzügy hálózatot, KIVÉVE a 192.168.20.100 belső portált HTTPS-en (TCP 443)! A 172.16.10.0/24 DMZ felé minden engedélyezett.",
      chips: ["access-list 2000", "permit tcp 192.168.10.0 0.0.0.255 host 192.168.20.100 eq 443", "deny ip 192.168.10.0 0.0.0.255 192.168.20.0 0.0.0.255", "permit ip any any", "interface Gi0/0", "ip access-group 2000 in"],
      starter: "",
      requirements: { aclType: "extended", aclMode: "numbered", target: { kind: "interface", iface: "Gi0/0", dir: "in" } },
      sampleSolution: "access-list 2000 permit tcp 192.168.10.0 0.0.0.255 host 192.168.20.100 eq 443\naccess-list 2000 deny ip 192.168.10.0 0.0.0.255 192.168.20.0 0.0.0.255\naccess-list 2000 permit ip any any\ninterface Gi0/0\n ip access-group 2000 in",
      tests: [
        { desc: "Diák -> 192.168.20.100 HTTPS (443) engedve", packet: { srcIp: "192.168.10.20", dstIp: "192.168.20.100", protocol: "tcp", srcPort: 54900, dstPort: 443 }, expect: "permit" },
        { desc: "Diák -> 192.168.20.100 HTTP (80) tiltva", packet: { srcIp: "192.168.10.20", dstIp: "192.168.20.100", protocol: "tcp", srcPort: 54901, dstPort: 80 }, expect: "deny" },
        { desc: "Diák -> 192.168.20.10 (Pénzügy PC) tiltva", packet: { srcIp: "192.168.10.20", dstIp: "192.168.20.10", protocol: "icmp", icmpType: "echo" }, expect: "deny" },
        { desc: "Diák -> DMZ 172.16.10.10 engedve", packet: { srcIp: "192.168.10.20", dstIp: "172.16.10.10", protocol: "tcp", srcPort: 54902, dstPort: 80 }, expect: "permit" }
      ]
    },

    // ==================== HIBAKERESÉS & JAVÍTÁS ====================
    {
      id: "cb-29",
      group: "Hibakeresés (Javítsd ki!)",
      title: "29. Hiba javítása #1: Portszám rossz protokollnál (ip vs tcp)",
      prompt: "A lenti parancs hibát dob Packet Tracerben, mert 'ip' protokoll után nem állhat portoperátor! Javítsd ki úgy, hogy a 192.168.10.0/24 elérje a 172.16.10.10-en a HTTP-t (80) és DNS-t (UDP 53), minden más pedig tiltva legyen Gi0/0 IN-en.",
      chips: ["access-list 100 permit tcp ...", "access-list 100 permit udp ...", "eq 80", "eq domain"],
      starter: "access-list 100 permit ip 192.168.10.0 0.0.0.255 host 172.16.10.10 eq 80\naccess-list 100 permit ip 192.168.10.0 0.0.0.255 host 172.16.10.10 eq 53\ninterface Gi0/0\n ip access-group 100 in",
      requirements: { aclType: "extended", aclMode: "numbered", target: { kind: "interface", iface: "Gi0/0", dir: "in" } },
      sampleSolution: "access-list 100 permit tcp 192.168.10.0 0.0.0.255 host 172.16.10.10 eq 80\naccess-list 100 permit udp 192.168.10.0 0.0.0.255 host 172.16.10.10 eq 53\naccess-list 100 permit tcp 192.168.10.0 0.0.0.255 host 172.16.10.10 eq 53\ninterface Gi0/0\n ip access-group 100 in",
      tests: [
        { desc: "HTTP (TCP 80) engedve", packet: { srcIp: "192.168.10.10", dstIp: "172.16.10.10", protocol: "tcp", srcPort: 55000, dstPort: 80 }, expect: "permit" },
        { desc: "DNS (UDP 53) engedve", packet: { srcIp: "192.168.10.10", dstIp: "172.16.10.10", protocol: "udp", srcPort: 55001, dstPort: 53 }, expect: "permit" },
        { desc: "SSH (TCP 22) tiltva", packet: { srcIp: "192.168.10.10", dstIp: "172.16.10.10", protocol: "tcp", srcPort: 55002, dstPort: 22 }, expect: "deny" }
      ]
    },
    {
      id: "cb-30",
      group: "Hibakeresés (Javítsd ki!)",
      title: "30. Hiba javítása #2: Sorrendi hiba (permit ip any any elöl)",
      prompt: "Az alábbi ACL-ben a Telnet (23) tiltása sosem fut le, mert a 'permit ip any any' előtte van! Javítsd ki a sorrendet úgy, hogy a Telnet (TCP 23) tiltva legyen, minden más viszont átmenjen Gi0/0 IN-en.",
      chips: ["deny tcp any any eq 23", "permit ip any any"],
      starter: "ip access-list extended HIBAS_SORREND\n 10 permit ip any any\n 20 deny tcp any any eq 23\ninterface Gi0/0\n ip access-group HIBAS_SORREND in",
      requirements: { aclType: "extended", aclMode: "named", target: { kind: "interface", iface: "Gi0/0", dir: "in" } },
      sampleSolution: "ip access-list extended HIBAS_SORREND\n 10 deny tcp any any eq 23\n 20 permit ip any any\ninterface Gi0/0\n ip access-group HIBAS_SORREND in",
      tests: [
        { desc: "Telnet (TCP 23) tiltva", packet: { srcIp: "192.168.10.10", dstIp: "172.16.10.20", protocol: "tcp", srcPort: 55100, dstPort: 23 }, expect: "deny" },
        { desc: "HTTPS (TCP 443) engedve", packet: { srcIp: "192.168.10.10", dstIp: "172.16.10.10", protocol: "tcp", srcPort: 55101, dstPort: 443 }, expect: "permit" }
      ]
    },
    {
      id: "cb-31",
      group: "Hibakeresés (Javítsd ki!)",
      title: "31. Hiba javítása #3: Subnet maszk wildcardként + hiányzó access-group",
      prompt: "Valaki alhálózati maszkot (255.255.255.0) írt wildcard (0.0.0.255) helyett, ÉS elfelejtette felkötni az ACL-t a Gi0/1 OUT interfészre! Javítsd ki, hogy CSAK a 192.168.20.0/24 jusson ki!",
      chips: ["0.0.0.255", "interface Gi0/1", "ip access-group 15 out"],
      starter: "access-list 15 permit 192.168.20.0 255.255.255.0",
      requirements: { aclType: "standard", aclMode: "numbered", target: { kind: "interface", iface: "Gi0/1", dir: "out" } },
      sampleSolution: "access-list 15 permit 192.168.20.0 0.0.0.255\ninterface Gi0/1\n ip access-group 15 out",
      tests: [
        { desc: "192.168.20.33 engedve", packet: { srcIp: "192.168.20.33", dstIp: "172.16.10.10", protocol: "ip" }, expect: "permit" },
        { desc: "192.168.10.33 tiltva", packet: { srcIp: "192.168.10.33", dstIp: "172.16.10.10", protocol: "ip" }, expect: "deny" }
      ]
    },
    {
      id: "cb-32",
      group: "Hibakeresés (Javítsd ki!)",
      title: "32. Hiba javítása #4: VTY CCNA buktatók switchen (0-15, access-class, ssh)",
      prompt: "A lenti switch konfigurációban 3 CCNA hiba van: 1) VTY alatt 'ip access-group' van 'access-class' helyett; 2) Switchen csak '0 4' van védve '0 15' helyett; 3) Hiányzik a 'transport input ssh'! Javítsd ki, hogy csak 192.168.10.5 léphessen be SSH-n!",
      chips: ["line vty 0 15", "access-class SW_ADMIN in", "transport input ssh"],
      starter: "ip access-list standard SW_ADMIN\n permit host 192.168.10.5\n deny any log\nline vty 0 4\n ip access-group SW_ADMIN in",
      requirements: { aclType: "standard", aclMode: "named", expectedName: "SW_ADMIN", target: { kind: "vty", minEndLine: 15, requireSshTransport: true } },
      sampleSolution: "ip access-list standard SW_ADMIN\n permit host 192.168.10.5\n deny any log\nline vty 0 15\n access-class SW_ADMIN in\n transport input ssh",
      tests: [
        { desc: "192.168.10.5 SSH engedve", packet: { srcIp: "192.168.10.5", dstIp: "192.168.10.2", protocol: "tcp", srcPort: 55200, dstPort: 22 }, expect: "permit" },
        { desc: "192.168.10.5 Telnet tiltva", packet: { srcIp: "192.168.10.5", dstIp: "192.168.10.2", protocol: "tcp", srcPort: 55201, dstPort: 23 }, expect: "deny" },
        { desc: "192.168.10.88 SSH tiltva", packet: { srcIp: "192.168.10.88", dstIp: "192.168.10.2", protocol: "tcp", srcPort: 55202, dstPort: 22 }, expect: "deny" }
      ]
    }
  ];

  function evaluateCommandTask(task, userText) {
    const Engine = global.AclEngine;
    const parsed = Engine.parseRouterConfig(userText || "");
    const issues = [];

    if (!userText || !userText.trim()) {
      return { ok: false, issues: ["Üres a parancsmező! Írd be vagy állítsd össze a Cisco IOS parancsokat."], testResults: [] };
    }

    if (parsed.errors.length > 0) {
      parsed.errors.forEach((e) => issues.push(`Szintaktikai hiba — ${e}`));
      return { ok: false, issues, testResults: [], warnings: parsed.warnings };
    }

    const req = task.requirements;
    let aclRef = null;

    if (req.target.kind === "vty") {
      if (!parsed.vty.in) {
        issues.push("Hiányzó VTY bekötés: a 'line vty ...' alatt add meg az 'access-class <ACL> in' parancsot!");
      } else {
        aclRef = parsed.vty.in;
      }
      if (req.target.minEndLine && (parsed.vty.lineEnd == null || parsed.vty.lineEnd < req.target.minEndLine)) {
        issues.push(`VTY vonal hiba: legalább 'line vty 0 ${req.target.minEndLine}' szükséges (switchen 16 VTY vonal van: 0–15; különben a felső vonalak védtelenek maradnak!).`);
      }
      if (req.target.requireSshTransport) {
        const ti = parsed.vty.transportInput;
        if (!ti || ti.includes("telnet") || ti.includes("all") || !ti.includes("ssh")) {
          issues.push("Hiányzó vagy nem biztonságos transport: állítsd be a 'transport input ssh' parancsot a VTY alatt!");
        }
      }
    } else {
      const ifObj = parsed.interfaces[req.target.iface];
      if (!ifObj || !ifObj[req.target.dir]) {
        // Check if bound to wrong iface or wrong direction
        let foundElsewhere = null;
        for (const [ifn, dirs] of Object.entries(parsed.interfaces)) {
          if (dirs.in) foundElsewhere = `${ifn} IN`;
          if (dirs.out) foundElsewhere = `${ifn} OUT`;
        }
        if (foundElsewhere) {
          issues.push(`Rossz interfész vagy irány: te ide kötötted: ${foundElsewhere}, de a feladat a(z) ${req.target.iface} ${req.target.dir.toUpperCase()} irányát kérte!`);
        } else {
          issues.push(`Az ACL nincs alkalmazva az interfészen! Írd be: interface ${req.target.iface} -> ip access-group <ACL> ${req.target.dir}`);
        }
      } else {
        aclRef = ifObj[req.target.dir];
      }
    }

    const acl = aclRef ? parsed.acls.get(aclRef) : null;
    if (aclRef && !acl) {
      issues.push(`A hivatkozott "${aclRef}" ACL nincs létrehozva! Ellenőrizd a nevet/számot.`);
    }

    if (acl) {
      if (req.aclType && acl.type !== req.aclType) {
        issues.push(`Rossz ACL típus: a feladat ${req.aclType.toUpperCase()} ACL-t kért, de "${acl.id}" típusa ${acl.type.toUpperCase()}.`);
      }
      if (req.aclMode === "numbered" && !/^\d+$/.test(acl.id)) {
        issues.push(`Számozott ACL szükséges (pl. ${req.aclType === "standard" ? "1–99" : "100–199"}), te nevezettet adtál meg ("${acl.id}").`);
      }
      if (req.aclMode === "named" && /^\d+$/.test(acl.id)) {
        issues.push(`Elnevezett (szöveges nevű) ACL szükséges, nem számozott ("${acl.id}").`);
      }
      if (req.expectedName && acl.id !== req.expectedName) {
        issues.push(`A feladat a(z) "${req.expectedName}" ACL nevet kérte (te ezt adtad meg: "${acl.id}").`);
      }
      if (req.requireRemark && !acl.rules.some((r) => r.kind === "remark")) {
        issues.push("A feladat kért egy 'remark' megjegyzés sort is az ACL-be!");
      }
      if (req.requireLog && !acl.rules.some((r) => r.log)) {
        issues.push("A feladat kért naplózást ('log' kulcsszó a tiltó sor végén, pl. 'deny any log' vagy 'deny ip any any log')!");
      }
    }

    // Evaluate all packet tests against the target ACL (+ VTY transportInput)
    const testResults = [];
    let passedTests = 0;
    for (const tc of task.tests) {
      let actual = "permit";
      let reason = "Nincs aktív ACL.";

      if (req.target.kind === "vty" && parsed.vty.transportInput) {
        const ti = parsed.vty.transportInput;
        const reqProto = tc.packet.dstPort === 22 ? "ssh" : tc.packet.dstPort === 23 ? "telnet" : null;
        if (reqProto && !ti.includes("all") && !ti.includes(reqProto)) {
          actual = "deny";
          reason = `VTY 'transport input ${ti.join(" ")}' elutasította a(z) ${reqProto.toUpperCase()} kérést.`;
        } else if (acl) {
          const ev = Engine.evaluateAcl(acl, tc.packet);
          actual = ev.action;
          reason = ev.reason;
        }
      } else if (acl) {
        const ev = Engine.evaluateAcl(acl, tc.packet);
        actual = ev.action;
        reason = ev.reason;
      } else {
        actual = "permit";
        reason = "Nincs felkötött ACL, így minden forgalom akadálytalanul átmegy.";
      }

      const ok = actual === tc.expect;
      if (ok) passedTests++;
      else if (tc.failHint) {
        issues.push(`Teszt hiba (${tc.desc}): ${tc.failHint}`);
      } else {
        issues.push(`Teszt hiba (${tc.desc}): elvárt ${tc.expect.toUpperCase()}, kapott ${actual.toUpperCase()} — ${reason}`);
      }
      testResults.push({ desc: tc.desc, expect: tc.expect, actual, ok, reason });
    }

    const allOk = issues.length === 0 && passedTests === task.tests.length;
    return {
      ok: allOk,
      issues: Array.from(new Set(issues)),
      warnings: parsed.warnings,
      testResults,
      passedTests,
      totalTests: task.tests.length
    };
  }

  global.AclCommandTasks = {
    CMD_BUILDER_TASKS,
    evaluateCommandTask
  };
})(window);
