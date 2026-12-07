/**
 * Packet Tracer Topológiás Feladatlapok (ACL_feladatlap.pdf + Új Standard & Extended feladatok)
 */
(function (global) {
  "use strict";

  // ==================== MINIMALIST SVG HELPERS ====================
  function esc(s) {
    return String(s).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
  }

  function svgBox(x, y, w, h, title, sub, tone) {
    const strokes = { green: "#15803d", red: "#b91c1c", blue: "#1d4ed8", gray: "#64748b" };
    const fills = { green: "#f0fdf4", red: "#fef2f2", blue: "#eff6ff", gray: "#f8fafc" };
    const st = strokes[tone] || "#64748b";
    const fl = fills[tone] || "#ffffff";
    return `
      <rect x="${x}" y="${y}" width="${w}" height="${h}" rx="4" fill="${fl}" stroke="${st}" stroke-width="1.3"/>
      <text x="${x + w / 2}" y="${y + (sub ? h / 2 - 2 : h / 2 + 4)}" text-anchor="middle" fill="#0f172a" font-size="10.5" font-weight="700">${esc(title)}</text>
      ${sub ? `<text x="${x + w / 2}" y="${y + h / 2 + 11}" text-anchor="middle" fill="#475569" font-size="9.2" font-family="monospace">${esc(sub)}</text>` : ""}
    `;
  }

  function svgRouter(x, y, name) {
    return svgBox(x, y, 64, 40, name, "", "blue");
  }

  function svgLink(x1, y1, x2, y2, label, lx, ly) {
    return `
      <line x1="${x1}" y1="${y1}" x2="${x2}" y2="${y2}" stroke="#475569" stroke-width="1.4"/>
      ${label ? `<text x="${lx}" y="${ly}" text-anchor="middle" fill="#334155" font-size="9.2" font-family="monospace">${esc(label)}</text>` : ""}
    `;
  }

  // ==================== 14 WORKSHEET TASKS ====================
  const WORKSHEET_TASKS = [
    // ---------- PDF 1 ----------
    {
      id: "ws-pdf-1",
      source: "Feladatlap PDF #1",
      typeLabel: "Extended ACL",
      title: "1. Feladat: Iskolai hálózat (1 router) – Web és SSH szűrése",
      networkInfo: [
        "Diák hálózat: 10.1.1.0/24 (Gateway: 10.1.1.1, R1 G0/0)",
        "Tanári hálózat: 10.1.2.0/24 (Gateway: 10.1.2.1, R1 G0/1)",
        "Szerver hálózat: 10.1.3.0/24 (Gateway: 10.1.3.1, R1 G0/2)",
        "WebSzerver: 10.1.3.10 (HTTP, HTTPS és SSH fut rajta)"
      ],
      prompt: "Készíts kiterjesztett (Extended) ACL-t az R1 routerre, a forráshoz legközelebbi interfészen (G0/0 in), amely a Diák hálózat forgalmára a következőket valósítja meg:\n1. Tiltsd le az SSH (TCP 22) elérést a WebSzerver felé.\n2. Engedélyezd a HTTP (TCP 80) és HTTPS (TCP 443) forgalmat a WebSzerver felé.\n3. Tilts le minden más forgalmat, amely a Szerver hálózat (10.1.3.0/24) felé irányul.\n4. Engedélyezz minden egyéb IP forgalmat bárhová.",
      svg: `
        ${svgLink(145, 70, 210, 70)}
        ${svgLink(290, 70, 380, 70, "G0/0", 335, 62)}
        ${svgLink(444, 70, 540, 70, "G0/2", 492, 62)}
        ${svgLink(412, 90, 412, 130, "G0/1", 432, 114)}
        ${svgLink(412, 166, 412, 195)}
        ${svgBox(15, 48, 130, 44, "Diák PC-k", "10.1.1.0/24", "green")}
        ${svgBox(210, 52, 80, 36, "Switch1", "", "gray")}
        ${svgRouter(380, 50, "R1")}
        ${svgBox(540, 48, 135, 44, "WebSzerver", "10.1.3.10/24", "red")}
        ${svgBox(372, 130, 80, 36, "Switch2", "", "gray")}
        ${svgBox(347, 195, 130, 44, "Tanári PC-k", "10.1.2.0/24", "green")}
      `,
      sampleSolution: `access-list 110 deny tcp 10.1.1.0 0.0.0.255 host 10.1.3.10 eq 22
access-list 110 permit tcp 10.1.1.0 0.0.0.255 host 10.1.3.10 eq 80
access-list 110 permit tcp 10.1.1.0 0.0.0.255 host 10.1.3.10 eq 443
access-list 110 deny ip 10.1.1.0 0.0.0.255 10.1.3.0 0.0.0.255
access-list 110 permit ip any any
interface GigabitEthernet0/0
 ip access-group 110 in`,
      parts: [
        {
          label: "R1 G0/0 IN (Extended ACL)",
          aclType: "extended",
          target: { kind: "interface", iface: "Gi0/0", dir: "in" },
          tests: [
            { desc: "Diák -> WebSzerver SSH (TCP 22) tiltva", packet: { srcIp: "10.1.1.15", dstIp: "10.1.3.10", protocol: "tcp", srcPort: 50001, dstPort: 22 }, expect: "deny" },
            { desc: "Diák -> WebSzerver HTTP (TCP 80) engedve", packet: { srcIp: "10.1.1.15", dstIp: "10.1.3.10", protocol: "tcp", srcPort: 50002, dstPort: 80 }, expect: "permit" },
            { desc: "Diák -> WebSzerver HTTPS (TCP 443) engedve", packet: { srcIp: "10.1.1.15", dstIp: "10.1.3.10", protocol: "tcp", srcPort: 50003, dstPort: 443 }, expect: "permit" },
            { desc: "Diák -> Szerver LAN (10.1.3.20 Ping) tiltva", packet: { srcIp: "10.1.1.15", dstIp: "10.1.3.20", protocol: "icmp", icmpType: "echo" }, expect: "deny" },
            { desc: "Diák -> Tanári LAN (10.1.2.10) engedve", packet: { srcIp: "10.1.1.15", dstIp: "10.1.2.10", protocol: "icmp", icmpType: "echo" }, expect: "permit" }
          ]
        }
      ]
    },

    // ---------- PDF 2 ----------
    {
      id: "ws-pdf-2",
      source: "Feladatlap PDF #2",
      typeLabel: "Extended ACL",
      title: "2. Feladat: Két üzlet összekötése (2 router) – SSH, DNS, HTTP és ping",
      networkInfo: [
        "Bolt hálózat (R1 LAN): 172.20.0.0/24 (Gateway: 172.20.0.1, R1 G0/0)",
        "WAN (R1 – R2): 10.0.0.0/30 (R1: 10.0.0.1, R2: 10.0.0.2, S0/0/0)",
        "Központ hálózat (R2 LAN): 172.21.0.0/24 (Gateway: 172.21.0.1)",
        "PC_Penztar: 172.20.0.10 · PC_Raktar: 172.20.0.20",
        "KozpontiSzerver: 172.21.0.50 (SSH, HTTP és DNS fut rajta)"
      ],
      prompt: "Állíts össze egy kiterjesztett ACL-t az R1 routeren (a forráshoz legközelebb: G0/0 in), amely a következőket szabályozza:\n1. Tiltsd le a Ping (ICMP echo) kéréseket a teljes 172.20.0.0/24 hálózatból a KozpontiSzerver felé.\n2. Engedélyezd az SSH (TCP 22) elérést kizárólag a PC_Raktar számára a KozpontiSzerver felé.\n3. Tiltsd le az SSH elérést a hálózat többi gépe számára a KozpontiSzerver felé.\n4. Engedélyezd a DNS (UDP 53) és HTTP (TCP 80) forgalmat a teljes 172.20.0.0/24 hálózatból a KozpontiSzerver felé.\n5. Tilts le minden más forgalmat a KozpontiSzerver felé.\n6. Engedélyezz minden egyéb IP forgalmat bárhová.",
      svg: `
        ${svgLink(145, 50, 210, 80)}
        ${svgLink(145, 110, 210, 80)}
        ${svgLink(290, 80, 380, 80, "G0/0", 335, 72)}
        ${svgLink(412, 100, 412, 165, "WAN 10.0.0.0/30 (S0/0/0)", 495, 136)}
        ${svgLink(380, 185, 290, 185, "G0/0", 335, 177)}
        ${svgLink(210, 185, 145, 185)}
        ${svgBox(15, 28, 130, 42, "PC_Penztar", "172.20.0.10/24", "green")}
        ${svgBox(15, 88, 130, 42, "PC_Raktar", "172.20.0.20/24", "green")}
        ${svgBox(210, 62, 80, 36, "Switch_A", "", "gray")}
        ${svgRouter(380, 60, "R1")}
        ${svgRouter(380, 165, "R2")}
        ${svgBox(210, 167, 80, 36, "Switch_B", "", "gray")}
        ${svgBox(15, 163, 130, 44, "KozpontiSzerver", "172.21.0.50/24", "red")}
      `,
      sampleSolution: `access-list 120 deny icmp 172.20.0.0 0.0.0.255 host 172.21.0.50 echo
access-list 120 permit tcp host 172.20.0.20 host 172.21.0.50 eq 22
access-list 120 deny tcp 172.20.0.0 0.0.0.255 host 172.21.0.50 eq 22
access-list 120 permit udp 172.20.0.0 0.0.0.255 host 172.21.0.50 eq 53
access-list 120 permit tcp 172.20.0.0 0.0.0.255 host 172.21.0.50 eq 80
access-list 120 deny ip 172.20.0.0 0.0.0.255 host 172.21.0.50
access-list 120 permit ip any any
interface GigabitEthernet0/0
 ip access-group 120 in`,
      parts: [
        {
          label: "R1 G0/0 IN (Extended ACL)",
          aclType: "extended",
          target: { kind: "interface", iface: "Gi0/0", dir: "in" },
          tests: [
            { desc: "PC_Raktar -> KozpontiSzerver Ping (echo) tiltva", packet: { srcIp: "172.20.0.20", dstIp: "172.21.0.50", protocol: "icmp", icmpType: "echo" }, expect: "deny" },
            { desc: "PC_Raktar -> KozpontiSzerver SSH (22) engedve", packet: { srcIp: "172.20.0.20", dstIp: "172.21.0.50", protocol: "tcp", srcPort: 50101, dstPort: 22 }, expect: "permit" },
            { desc: "PC_Penztar -> KozpontiSzerver SSH (22) tiltva", packet: { srcIp: "172.20.0.10", dstIp: "172.21.0.50", protocol: "tcp", srcPort: 50102, dstPort: 22 }, expect: "deny" },
            { desc: "PC_Penztar -> KozpontiSzerver DNS (UDP 53) engedve", packet: { srcIp: "172.20.0.10", dstIp: "172.21.0.50", protocol: "udp", srcPort: 50103, dstPort: 53 }, expect: "permit" },
            { desc: "PC_Penztar -> KozpontiSzerver HTTP (TCP 80) engedve", packet: { srcIp: "172.20.0.10", dstIp: "172.21.0.50", protocol: "tcp", srcPort: 50104, dstPort: 80 }, expect: "permit" },
            { desc: "PC_Penztar -> KozpontiSzerver HTTPS (443) tiltva", packet: { srcIp: "172.20.0.10", dstIp: "172.21.0.50", protocol: "tcp", srcPort: 50105, dstPort: 443 }, expect: "deny" },
            { desc: "PC_Penztar -> Másik gép (172.21.0.99) engedve", packet: { srcIp: "172.20.0.10", dstIp: "172.21.0.99", protocol: "icmp", icmpType: "echo" }, expect: "permit" }
          ]
        }
      ]
    },

    // ---------- PDF 3 ----------
    {
      id: "ws-pdf-3",
      source: "Feladatlap PDF #3",
      typeLabel: "Standard + VTY ACL",
      title: "3. Feladat: Három telephely (3 router) – Szabványos ACL és VTY védelem",
      networkInfo: [
        "Marketing hálózat (R1 G0/0): 192.168.10.0/24 (Gateway: 192.168.10.1)",
        "Fejlesztés hálózat (R1 G0/1): 192.168.20.0/24 (Gateway: 192.168.20.1)",
        "WAN1 (R1–R2): 10.0.1.0/30 · WAN2 (R2–R3): 10.0.2.0/30",
        "HR hálózat (R3 G0/0): 192.168.30.0/24 (Gateway: 192.168.30.1)",
        "Marketing_Vezeto: 192.168.10.15 · HR_Szerver: 192.168.30.5"
      ],
      prompt: "A) rész: Készíts szabványos (Standard) ACL-t az R3 routeren, a célhoz legközelebbi interfészen (GigabitEthernet0/0, kimenő irányba), amely a HR hálózat elérését szabályozza:\n1. Engedélyezd a hozzáférést a Marketing_Vezeto (192.168.10.15) gépnek.\n2. Tiltsd le a hozzáférést a Marketing hálózat (192.168.10.0/24) többi gépe számára.\n3. Engedélyezd a hozzáférést a teljes Fejlesztés hálózatnak (192.168.20.0/24).\n4. Tilts le minden más forrást.\n\nB) rész: Védd az R3 router távoli elérését: csak a Fejlesztés hálózat (192.168.20.0/24) csatlakozhat a router VTY vonalaira (line vty 0 4). Használj szabványos ACL-t access-class paranccsal.",
      svg: `
        ${svgLink(145, 55, 220, 85, "G0/0", 180, 62)}
        ${svgLink(145, 130, 220, 100, "G0/1", 180, 128)}
        ${svgLink(284, 90, 365, 90, "10.0.1.0/30", 324, 80)}
        ${svgLink(429, 90, 510, 90, "10.0.2.0/30", 470, 80)}
        ${svgLink(542, 110, 542, 165, "G0/0", 562, 142)}
        ${svgBox(15, 34, 130, 42, "Marketing LAN", "192.168.10.0/24", "green")}
        ${svgBox(15, 110, 130, 42, "Fejlesztés LAN", "192.168.20.0/24", "green")}
        ${svgRouter(220, 70, "R1")}
        ${svgRouter(365, 70, "R2")}
        ${svgRouter(510, 70, "R3")}
        ${svgBox(477, 165, 130, 44, "HR_Szerver", "192.168.30.5/24", "red")}
      `,
      sampleSolution: `! A) rész: R3 G0/0 out
access-list 10 permit host 192.168.10.15
access-list 10 deny 192.168.10.0 0.0.0.255
access-list 10 permit 192.168.20.0 0.0.0.255
access-list 10 deny any
interface GigabitEthernet0/0
 ip access-group 10 out

! B) rész: R3 VTY védelem
access-list 20 permit 192.168.20.0 0.0.0.255
line vty 0 4
 access-class 20 in`,
      parts: [
        {
          label: "A) rész – R3 G0/0 OUT (Standard ACL)",
          aclType: "standard",
          target: { kind: "interface", iface: "Gi0/0", dir: "out" },
          tests: [
            { desc: "Marketing_Vezeto (192.168.10.15) -> HR_Szerver engedve", packet: { srcIp: "192.168.10.15", dstIp: "192.168.30.5", protocol: "ip" }, expect: "permit" },
            { desc: "Marketing többi gépe (192.168.10.22) -> HR_Szerver tiltva", packet: { srcIp: "192.168.10.22", dstIp: "192.168.30.5", protocol: "ip" }, expect: "deny" },
            { desc: "Fejlesztés LAN (192.168.20.30) -> HR_Szerver engedve", packet: { srcIp: "192.168.20.30", dstIp: "192.168.30.5", protocol: "ip" }, expect: "permit" },
            { desc: "Egyéb forrás (10.99.0.5) tiltva", packet: { srcIp: "10.99.0.5", dstIp: "192.168.30.5", protocol: "ip" }, expect: "deny" }
          ]
        },
        {
          label: "B) rész – R3 VTY 0 4 (Standard ACL access-class)",
          aclType: "standard",
          target: { kind: "vty", minEndLine: 4 },
          tests: [
            { desc: "Fejlesztés LAN (192.168.20.10) -> R3 VTY engedve", packet: { srcIp: "192.168.20.10", dstIp: "192.168.30.1", protocol: "tcp", srcPort: 50200, dstPort: 22 }, expect: "permit" },
            { desc: "Marketing_Vezeto (192.168.10.15) -> R3 VTY tiltva", packet: { srcIp: "192.168.10.15", dstIp: "192.168.30.1", protocol: "tcp", srcPort: 50201, dstPort: 22 }, expect: "deny" }
          ]
        }
      ]
    },

    // ---------- PDF 4 ----------
    {
      id: "ws-pdf-4",
      source: "Feladatlap PDF #4",
      typeLabel: "Extended ACL",
      title: "4. Feladat: Céges hálózat DMZ-vel (1 router) – kimenő (out) ACL",
      networkInfo: [
        "Iroda hálózat: 192.168.1.0/24 (R1 G0/0, Gateway: 192.168.1.1)",
        "DMZ hálózat: 192.168.100.0/24 (R1 G0/1, Gateway: 192.168.100.1)",
        "Internet felé (ISP): 203.0.113.0/30 (R1 G0/2: 203.0.113.1)",
        "WebSzerver: 192.168.100.10 (HTTP, HTTPS, SSH)",
        "DNSSzerver: 192.168.100.20 (DNS)"
      ],
      prompt: "Készíts kiterjesztett ACL-t az R1 router G0/1 interfészére, kimenő (out) irányba, amely a DMZ felé tartó forgalmat szabályozza:\n1. Engedélyezd a HTTP (TCP 80) és HTTPS (TCP 443) forgalmat bárhonnan a WebSzerver felé.\n2. Engedélyezd a DNS (UDP 53) forgalmat bárhonnan a DNSSzerver felé.\n3. Engedélyezd az SSH (TCP 22) elérést kizárólag az Iroda hálózatból a WebSzerver felé.\n4. Tilts le minden más forgalmat a DMZ felé.",
      svg: `
        ${svgLink(155, 65, 290, 65, "G0/0", 222, 57)}
        ${svgLink(354, 65, 485, 65, "G0/2 (203.0.113.0/30)", 420, 57)}
        ${svgLink(322, 85, 322, 130, "G0/1 (out)", 358, 112)}
        <rect x="170" y="130" width="310" height="90" rx="6" fill="#f8fafc" stroke="#64748b" stroke-dasharray="4 3"/>
        <text x="325" y="148" text-anchor="middle" fill="#334155" font-size="10" font-weight="700">DMZ 192.168.100.0/24</text>
        ${svgBox(185, 160, 130, 44, "WebSzerver", "192.168.100.10", "red")}
        ${svgBox(335, 160, 130, 44, "DNSSzerver", "192.168.100.20", "red")}
        ${svgBox(20, 43, 135, 44, "Iroda LAN", "192.168.1.0/24", "green")}
        ${svgRouter(290, 45, "R1")}
        ${svgBox(485, 45, 120, 40, "Internet", "", "gray")}
      `,
      sampleSolution: `access-list 160 permit tcp any host 192.168.100.10 eq 80
access-list 160 permit tcp any host 192.168.100.10 eq 443
access-list 160 permit udp any host 192.168.100.20 eq 53
access-list 160 permit tcp 192.168.1.0 0.0.0.255 host 192.168.100.10 eq 22
access-list 160 deny ip any any
interface GigabitEthernet0/1
 ip access-group 160 out`,
      parts: [
        {
          label: "R1 G0/1 OUT (Extended ACL)",
          aclType: "extended",
          target: { kind: "interface", iface: "Gi0/1", dir: "out" },
          tests: [
            { desc: "Internet -> WebSzerver HTTP (80) engedve", packet: { srcIp: "203.0.113.2", dstIp: "192.168.100.10", protocol: "tcp", srcPort: 50300, dstPort: 80 }, expect: "permit" },
            { desc: "Iroda -> WebSzerver HTTPS (443) engedve", packet: { srcIp: "192.168.1.15", dstIp: "192.168.100.10", protocol: "tcp", srcPort: 50301, dstPort: 443 }, expect: "permit" },
            { desc: "Bárhonnan -> DNSSzerver DNS (UDP 53) engedve", packet: { srcIp: "203.0.113.2", dstIp: "192.168.100.20", protocol: "udp", srcPort: 50302, dstPort: 53 }, expect: "permit" },
            { desc: "Iroda -> WebSzerver SSH (22) engedve", packet: { srcIp: "192.168.1.15", dstIp: "192.168.100.10", protocol: "tcp", srcPort: 50303, dstPort: 22 }, expect: "permit" },
            { desc: "Internet -> WebSzerver SSH (22) tiltva", packet: { srcIp: "203.0.113.2", dstIp: "192.168.100.10", protocol: "tcp", srcPort: 50304, dstPort: 22 }, expect: "deny" },
            { desc: "Iroda -> DMZ Ping tiltva", packet: { srcIp: "192.168.1.15", dstIp: "192.168.100.10", protocol: "icmp", icmpType: "echo" }, expect: "deny" }
          ]
        }
      ]
    },

    // ---------- PDF 5 ----------
    {
      id: "ws-pdf-5",
      source: "Feladatlap PDF #5",
      typeLabel: "Extended ACL",
      title: "5. Feladat: Iskola az Internet felé (2 router) – established és bejövő védelem",
      networkInfo: [
        "Iskola LAN: 10.50.0.0/24 (R1 G0/0, Gateway: 10.50.0.1)",
        "WAN (R1 – R2/ISP): 10.99.0.0/30 (R1 S0/0/0: 10.99.0.1, R2: 10.99.0.2)",
        "Iskola_PC: a 10.50.0.0/24 hálózat gépei",
        "IskolaWeb: 10.50.0.80 (HTTP szerver, kívülről is elérhető)"
      ],
      prompt: "Készíts kiterjesztett ACL-t az R1 router S0/0/0 interfészére, bejövő (in) irányba, amely az Internet felől érkező forgalmat szabályozza:\n1. Engedélyezd a már felépített TCP kapcsolatok (established) válaszforgalmát bárhonnan az iskola LAN felé.\n2. Engedélyezd a HTTP (TCP 80) forgalmat bárhonnan az IskolaWeb felé.\n3. Engedélyezd a DNS válaszokat (UDP, forrásport 53) az iskola LAN felé.\n4. Engedélyezd a ping válaszokat (ICMP echo-reply) az iskola LAN felé: a belső gépek tudnak pingelni kifelé, de kívülről senki nem pingelheti az iskolát.\n5. Tilts le minden más bejövő forgalmat.",
      svg: `
        ${svgLink(145, 50, 210, 80)}
        ${svgLink(145, 110, 210, 80)}
        ${svgLink(285, 80, 355, 80, "G0/0", 320, 72)}
        ${svgLink(419, 80, 520, 80, "S0/0/0 (in)", 470, 72)}
        ${svgLink(552, 100, 552, 150)}
        ${svgBox(15, 28, 130, 42, "Iskola_PC", "10.50.0.0/24", "green")}
        ${svgBox(15, 88, 130, 42, "IskolaWeb", "10.50.0.80/24", "red")}
        ${svgBox(210, 62, 75, 36, "Switch", "", "gray")}
        ${svgRouter(355, 60, "R1")}
        ${svgRouter(520, 60, "R2 (ISP)")}
        ${svgBox(492, 150, 120, 40, "Internet", "", "gray")}
      `,
      sampleSolution: `access-list 170 permit tcp any 10.50.0.0 0.0.0.255 established
access-list 170 permit tcp any host 10.50.0.80 eq 80
access-list 170 permit udp any eq 53 10.50.0.0 0.0.0.255
access-list 170 permit icmp any 10.50.0.0 0.0.0.255 echo-reply
access-list 170 deny ip any any
interface Serial0/0/0
 ip access-group 170 in`,
      parts: [
        {
          label: "R1 S0/0/0 IN (Extended ACL)",
          aclType: "extended",
          target: { kind: "interface", iface: "Se0/0/0", dir: "in" },
          tests: [
            { desc: "TCP válasz (established=true) -> Iskola LAN engedve", packet: { srcIp: "8.8.8.8", dstIp: "10.50.0.15", protocol: "tcp", srcPort: 443, dstPort: 50400, tcpEstablished: true }, expect: "permit" },
            { desc: "Új külső TCP támadás (established=false) -> Iskola_PC tiltva", packet: { srcIp: "8.8.8.8", dstIp: "10.50.0.15", protocol: "tcp", srcPort: 50401, dstPort: 22, tcpEstablished: false }, expect: "deny" },
            { desc: "Külső HTTP (TCP 80) -> IskolaWeb engedve", packet: { srcIp: "8.8.8.8", dstIp: "10.50.0.80", protocol: "tcp", srcPort: 50402, dstPort: 80, tcpEstablished: false }, expect: "permit" },
            { desc: "DNS válasz (UDP forrásport 53) -> Iskola LAN engedve", packet: { srcIp: "8.8.8.8", dstIp: "10.50.0.15", protocol: "udp", srcPort: 53, dstPort: 50403 }, expect: "permit", failHint: "A forrásport 53-nak a forrás IP UTÁN kell állnia: permit udp any eq 53 10.50.0.0 0.0.0.255!" },
            { desc: "Ping válasz (ICMP echo-reply) -> Iskola LAN engedve", packet: { srcIp: "8.8.8.8", dstIp: "10.50.0.15", protocol: "icmp", icmpType: "echo-reply" }, expect: "permit" },
            { desc: "Külső új Ping kérés (ICMP echo) tiltva", packet: { srcIp: "8.8.8.8", dstIp: "10.50.0.15", protocol: "icmp", icmpType: "echo" }, expect: "deny" }
          ]
        }
      ]
    },

    // ---------- PDF 6 ----------
    {
      id: "ws-pdf-6",
      source: "Feladatlap PDF #6",
      typeLabel: "Extended ACL",
      title: "6. Feladat: Fejlesztői környezet (1 router) – portok tartománya és sorrend",
      networkInfo: [
        "Fejlesztő hálózat: 10.10.10.0/24 (R1 G0/0, Gateway: 10.10.10.1)",
        "Szerver hálózat: 10.10.20.0/24 (R1 G0/1, Gateway: 10.10.20.1)",
        "Teszt hálózat: 10.10.30.0/24 (R1 G0/2, Gateway: 10.10.30.1)",
        "Fejleszto_PC1: 10.10.10.5",
        "AppSzerver: 10.10.20.10 (HTTPS és alkalmazásportok)",
        "BackupSzerver: 10.10.20.20 (SSH)"
      ],
      prompt: "Készíts kiterjesztett ACL-t az R1 router G0/0 interfészére, bejövő (in) irányba, a Fejlesztő hálózat forgalmára:\n1. Engedélyezd a HTTPS (TCP 443) elérést az AppSzerver felé.\n2. Engedélyezd a TCP 8000–8100 portokat (range operátorral) az AppSzerver felé.\n3. Tiltsd le az AppSzerver felé irányuló összes többi TCP forgalmat.\n4. Engedélyezd az SSH (TCP 22) elérést kizárólag a Fejleszto_PC1 számára a BackupSzerver felé.\n5. Tiltsd le az összes többi forgalmat a BackupSzerver felé.\n6. Tiltsd le a Teszt hálózat (10.10.30.0/24) felé irányuló teljes forgalmat.\n7. Engedélyezz minden egyéb IP forgalmat bárhová.",
      svg: `
        ${svgLink(145, 70, 260, 70, "G0/0 (in)", 202, 62)}
        ${svgLink(324, 70, 420, 70, "G0/1", 372, 62)}
        ${svgLink(292, 90, 292, 165, "G0/2", 312, 130)}
        <rect x="420" y="20" width="185" height="126" rx="6" fill="#f8fafc" stroke="#64748b" stroke-dasharray="4 3"/>
        <text x="512" y="36" text-anchor="middle" fill="#334155" font-size="9.5" font-weight="700">Szerver LAN 10.10.20.0/24</text>
        ${svgBox(435, 44, 155, 40, "AppSzerver", "10.10.20.10", "red")}
        ${svgBox(435, 94, 155, 40, "BackupSzerver", "10.10.20.20", "red")}
        ${svgBox(15, 48, 130, 44, "Fejlesztő LAN", "10.10.10.0/24", "green")}
        ${svgRouter(260, 50, "R1")}
        ${svgBox(227, 165, 130, 44, "Teszt LAN", "10.10.30.0/24", "green")}
      `,
      sampleSolution: `access-list 180 permit tcp 10.10.10.0 0.0.0.255 host 10.10.20.10 eq 443
access-list 180 permit tcp 10.10.10.0 0.0.0.255 host 10.10.20.10 range 8000 8100
access-list 180 deny tcp 10.10.10.0 0.0.0.255 host 10.10.20.10
access-list 180 permit tcp host 10.10.10.5 host 10.10.20.20 eq 22
access-list 180 deny ip 10.10.10.0 0.0.0.255 host 10.10.20.20
access-list 180 deny ip 10.10.10.0 0.0.0.255 10.10.30.0 0.0.0.255
access-list 180 permit ip any any
interface GigabitEthernet0/0
 ip access-group 180 in`,
      parts: [
        {
          label: "R1 G0/0 IN (Extended ACL)",
          aclType: "extended",
          target: { kind: "interface", iface: "Gi0/0", dir: "in" },
          tests: [
            { desc: "Fejlesztő -> AppSzerver HTTPS (443) engedve", packet: { srcIp: "10.10.10.20", dstIp: "10.10.20.10", protocol: "tcp", srcPort: 50500, dstPort: 443 }, expect: "permit" },
            { desc: "Fejlesztő -> AppSzerver TCP 8050 (range 8000 8100) engedve", packet: { srcIp: "10.10.10.20", dstIp: "10.10.20.10", protocol: "tcp", srcPort: 50501, dstPort: 8050 }, expect: "permit" },
            { desc: "Fejlesztő -> AppSzerver HTTP (80) tiltva", packet: { srcIp: "10.10.10.20", dstIp: "10.10.20.10", protocol: "tcp", srcPort: 50502, dstPort: 80 }, expect: "deny" },
            { desc: "Fejleszto_PC1 -> BackupSzerver SSH (22) engedve", packet: { srcIp: "10.10.10.5", dstIp: "10.10.20.20", protocol: "tcp", srcPort: 50503, dstPort: 22 }, expect: "permit" },
            { desc: "Másik Fejlesztő PC -> BackupSzerver SSH (22) tiltva", packet: { srcIp: "10.10.10.20", dstIp: "10.10.20.20", protocol: "tcp", srcPort: 50504, dstPort: 22 }, expect: "deny" },
            { desc: "Fejlesztő -> Teszt LAN (10.10.30.10) tiltva", packet: { srcIp: "10.10.10.5", dstIp: "10.10.30.10", protocol: "icmp", icmpType: "echo" }, expect: "deny" },
            { desc: "Fejlesztő -> AppSzerver Ping (ICMP nem TCP!) engedve", packet: { srcIp: "10.10.10.5", dstIp: "10.10.20.10", protocol: "icmp", icmpType: "echo" }, expect: "permit", failHint: "A 3. pont csak a többi TCP forgalmat tiltotta az AppSzerverre, az ICMP a 7. pont miatt átmegy!" }
          ]
        }
      ]
    },

    // ==================== ÚJ STANDARD ACL FELADATLAPOK ====================
    {
      id: "ws-std-7",
      source: "Új Standard Feladat #7",
      typeLabel: "Standard ACL (Számozott)",
      title: "7. Feladat: Kisvállalati iroda (1 router) – Pénzügy szerver védelme",
      networkInfo: [
        "Ügyfél LAN: 192.168.10.0/24 (R1 G0/0, Gateway: 192.168.10.1)",
        "Könyvelés LAN: 192.168.20.0/24 (R1 G0/1, Gateway: 192.168.20.1)",
        "Pénzügy hálózat: 192.168.30.0/24 (R1 G0/2, Gateway: 192.168.30.1)",
        "Ugyvezeto_PC: 192.168.10.5 · PenzugySzerver: 192.168.30.10"
      ],
      prompt: "Készíts sima számozott Standard ACL-t (pl. 10) az R1 routeren a célhoz legközelebbi interfészen (G0/2 out):\n1. Engedélyezd a hozzáférést az Ugyvezeto_PC (192.168.10.5) számára.\n2. Tiltsd le az Ügyfél LAN (192.168.10.0/24) többi gépét.\n3. Engedélyezd a teljes Könyvelés LAN-t (192.168.20.0/24).\n4. Minden más forrás legyen tiltva (Ügyfél LAN továbbra is elérje a Könyvelés LAN-t!).",
      svg: `
        ${svgLink(145, 70, 260, 70, "G0/0", 202, 62)}
        ${svgLink(324, 70, 445, 70, "G0/2 (out)", 385, 62)}
        ${svgLink(292, 90, 292, 165, "G0/1", 312, 130)}
        ${svgBox(15, 48, 130, 44, "Ügyfél LAN", "192.168.10.0/24", "green")}
        ${svgRouter(260, 50, "R1")}
        ${svgBox(445, 48, 145, 44, "PenzugySzerver", "192.168.30.10/24", "red")}
        ${svgBox(227, 165, 130, 44, "Könyvelés LAN", "192.168.20.0/24", "green")}
      `,
      sampleSolution: `access-list 10 permit host 192.168.10.5
access-list 10 deny 192.168.10.0 0.0.0.255
access-list 10 permit 192.168.20.0 0.0.0.255
access-list 10 deny any
interface GigabitEthernet0/2
 ip access-group 10 out`,
      parts: [
        {
          label: "R1 G0/2 OUT (Standard ACL – számozott)",
          aclType: "standard",
          aclMode: "numbered",
          target: { kind: "interface", iface: "Gi0/2", dir: "out" },
          tests: [
            { desc: "Ugyvezeto_PC (192.168.10.5) -> PenzugySzerver engedve", packet: { srcIp: "192.168.10.5", dstIp: "192.168.30.10", protocol: "ip" }, expect: "permit" },
            { desc: "Ügyfél többi gépe (192.168.10.40) -> PenzugySzerver tiltva", packet: { srcIp: "192.168.10.40", dstIp: "192.168.30.10", protocol: "ip" }, expect: "deny" },
            { desc: "Könyvelés LAN (192.168.20.12) -> PenzugySzerver engedve", packet: { srcIp: "192.168.20.12", dstIp: "192.168.30.10", protocol: "ip" }, expect: "permit" },
            { desc: "Egyéb forrás (172.16.0.5) tiltva", packet: { srcIp: "172.16.0.5", dstIp: "192.168.30.10", protocol: "ip" }, expect: "deny" }
          ]
        }
      ]
    },

    {
      id: "ws-std-8",
      source: "Új Standard Feladat #8",
      typeLabel: "Standard ACL (Számozott)",
      title: "8. Feladat: Két telephely (2 router) – Vendég Wi-Fi kizárása az Adatbázisból",
      networkInfo: [
        "Raktár LAN (R1 G0/0): 10.10.0.0/24",
        "Vendég Wi-Fi (R1 G0/1): 10.20.0.0/24",
        "WAN (R1–R2): 10.0.0.0/30",
        "Adatbázis LAN (R2 G0/0): 172.16.50.0/24 · Nyomtató LAN (R2 G0/1): 172.16.60.0/24"
      ],
      prompt: "A Standard ACL elhelyezési szabálya szerint a CÉLHOZ legközelebbi interfészen dolgozz! Tiltsd meg, hogy a Vendég Wi-Fi (10.20.0.0/24) elérje az Adatbázis LAN-t (R2 G0/0 out), DE a Raktár LAN és minden más forrás elérhesse az Adatbázist (és a Vendég Wi-Fi is elérje a Nyomtató LAN-t)! Használj 20-as számozott Standard ACL-t.",
      svg: `
        ${svgLink(145, 50, 220, 80, "G0/0", 182, 56)}
        ${svgLink(145, 115, 220, 90, "G0/1", 182, 118)}
        ${svgLink(284, 85, 375, 85, "10.0.0.0/30", 330, 75)}
        ${svgLink(439, 80, 515, 50, "G0/0 (out)", 474, 54)}
        ${svgLink(439, 95, 515, 120, "G0/1", 478, 122)}
        ${svgBox(15, 28, 130, 40, "Raktár LAN", "10.10.0.0/24", "green")}
        ${svgBox(15, 95, 130, 40, "Vendég Wi-Fi", "10.20.0.0/24", "green")}
        ${svgRouter(220, 65, "R1")}
        ${svgRouter(375, 65, "R2")}
        ${svgBox(515, 28, 145, 40, "Adatbázis LAN", "172.16.50.0/24", "red")}
        ${svgBox(515, 98, 145, 40, "Nyomtató LAN", "172.16.60.0/24", "gray")}
      `,
      sampleSolution: `access-list 20 deny 10.20.0.0 0.0.0.255
access-list 20 permit any
interface GigabitEthernet0/0
 ip access-group 20 out`,
      parts: [
        {
          label: "R2 G0/0 OUT (Standard ACL – számozott)",
          aclType: "standard",
          aclMode: "numbered",
          target: { kind: "interface", iface: "Gi0/0", dir: "out" },
          tests: [
            { desc: "Vendég Wi-Fi (10.20.0.33) -> Adatbázis tiltva", packet: { srcIp: "10.20.0.33", dstIp: "172.16.50.10", protocol: "ip" }, expect: "deny" },
            { desc: "Raktár LAN (10.10.0.12) -> Adatbázis engedve", packet: { srcIp: "10.10.0.12", dstIp: "172.16.50.10", protocol: "ip" }, expect: "permit" }
          ]
        }
      ]
    },

    {
      id: "ws-std-9",
      source: "Új Standard Feladat #9",
      typeLabel: "Standard ACL (Elnevezett + VLSM)",
      title: "9. Feladat: Egyetemi hálózat – Hallgatói /25 és Oktatói /26 szűrése",
      networkInfo: [
        "Hallgatói tartomány (R1 G0/0): 172.30.10.0/25 (0–127)",
        "Oktatói tartomány (R1 G0/0): 172.30.10.128/26 (128–191)",
        "Felugyelo_PC: 172.30.10.10",
        "Vizsgaszerver LAN (R2 G0/1): 192.168.99.0/24"
      ],
      prompt: "Készíts ELNEVEZETT Standard ACL-t 'VIZSGA_VEDELEM' néven az R2 G0/1 kimenő (out) interfészre:\n1. Engedélyezd a teljes Oktatói /26-os hálózatot (wildcard: 0.0.0.63).\n2. Engedélyezd a Felugyelo_PC (172.30.10.10) gépet.\n3. Tilts le minden más forrást (így a Hallgatók /25-ös többi gépe se érje el a Vizsgaszervert).",
      svg: `
        ${svgLink(165, 50, 235, 80)}
        ${svgLink(165, 115, 235, 80)}
        ${svgLink(299, 80, 385, 80, "10.0.0.0/30", 342, 70)}
        ${svgLink(449, 80, 520, 80, "G0/1 (out)", 485, 70)}
        ${svgBox(15, 28, 150, 40, "Hallgatók (/25)", "172.30.10.0/25", "green")}
        ${svgBox(15, 95, 150, 40, "Oktatók (/26)", "172.30.10.128/26", "green")}
        ${svgRouter(235, 60, "R1")}
        ${svgRouter(385, 60, "R2")}
        ${svgBox(520, 58, 145, 44, "Vizsgaszerver", "192.168.99.0/24", "red")}
      `,
      sampleSolution: `ip access-list standard VIZSGA_VEDELEM
 permit 172.30.10.128 0.0.0.63
 permit host 172.30.10.10
 deny any
interface GigabitEthernet0/1
 ip access-group VIZSGA_VEDELEM out`,
      parts: [
        {
          label: "R2 G0/1 OUT (Elnevezett Standard ACL)",
          aclType: "standard",
          aclMode: "named",
          expectedName: "VIZSGA_VEDELEM",
          target: { kind: "interface", iface: "Gi0/1", dir: "out" },
          tests: [
            { desc: "Oktatói gép (172.30.10.140) engedve", packet: { srcIp: "172.30.10.140", dstIp: "192.168.99.10", protocol: "ip" }, expect: "permit" },
            { desc: "Felugyelo_PC (172.30.10.10) engedve", packet: { srcIp: "172.30.10.10", dstIp: "192.168.99.10", protocol: "ip" }, expect: "permit" },
            { desc: "Hallgató (172.30.10.25) tiltva", packet: { srcIp: "172.30.10.25", dstIp: "192.168.99.10", protocol: "ip" }, expect: "deny" },
            { desc: "Tartományon kívüli (172.30.10.200) tiltva", packet: { srcIp: "172.30.10.200", dstIp: "192.168.99.10", protocol: "ip" }, expect: "deny" }
          ]
        }
      ]
    },

    {
      id: "ws-std-10",
      source: "Új Standard Feladat #10",
      typeLabel: "Standard + VTY ACL",
      title: "10. Feladat: Rendszergazda hálózat és VTY (Switch 0–15 + Szerver LAN)",
      networkInfo: [
        "Admin LAN (R1 G0/0): 192.168.50.0/24",
        "Dolgozói LAN (R1 G0/1): 192.168.60.0/24",
        "Szerver LAN (R1 G0/2): 10.200.0.0/24"
      ],
      prompt: "A) rész: Készíts elnevezett Standard ACL-t 'CSAK_ADMIN' néven R1 G0/2 kimenő (out) interfészre, amely KIZÁRÓLAG az Admin LAN (192.168.50.0/24) gépeit engedi be a Szerver LAN-ba.\nB) rész: Ugyanezt a 'CSAK_ADMIN' ACL-t kösd rá a VTY vonalakra is (0 15, csak SSH: transport input ssh)! (Egy Standard ACL több helyre is köthető!)",
      svg: `
        ${svgLink(145, 50, 260, 75, "G0/0", 202, 54)}
        ${svgLink(145, 115, 260, 90, "G0/1", 202, 112)}
        ${svgLink(324, 80, 445, 80, "G0/2 (out)", 385, 72)}
        ${svgBox(15, 28, 130, 40, "Admin LAN", "192.168.50.0/24", "green")}
        ${svgBox(15, 95, 130, 40, "Dolgozói LAN", "192.168.60.0/24", "green")}
        ${svgRouter(260, 60, "R1 / SW")}
        ${svgBox(445, 58, 145, 44, "Szerver LAN", "10.200.0.0/24", "red")}
      `,
      sampleSolution: `ip access-list standard CSAK_ADMIN
 permit 192.168.50.0 0.0.0.255
 deny any log
interface GigabitEthernet0/2
 ip access-group CSAK_ADMIN out
line vty 0 15
 access-class CSAK_ADMIN in
 transport input ssh`,
      parts: [
        {
          label: "A) rész – G0/2 OUT (Standard ACL)",
          aclType: "standard",
          aclMode: "named",
          expectedName: "CSAK_ADMIN",
          target: { kind: "interface", iface: "Gi0/2", dir: "out" },
          tests: [
            { desc: "Admin LAN (192.168.50.10) -> Szerver LAN engedve", packet: { srcIp: "192.168.50.10", dstIp: "10.200.0.10", protocol: "ip" }, expect: "permit" },
            { desc: "Dolgozói LAN (192.168.60.10) -> Szerver LAN tiltva", packet: { srcIp: "192.168.60.10", dstIp: "10.200.0.10", protocol: "ip" }, expect: "deny" }
          ]
        },
        {
          label: "B) rész – VTY 0 15 (SSH)",
          aclType: "standard",
          aclMode: "named",
          expectedName: "CSAK_ADMIN",
          target: { kind: "vty", minEndLine: 15, requireSshTransport: true },
          tests: [
            { desc: "Admin LAN SSH (22) engedve", packet: { srcIp: "192.168.50.10", dstIp: "10.200.0.1", protocol: "tcp", srcPort: 50600, dstPort: 22 }, expect: "permit" },
            { desc: "Admin LAN Telnet (23) tiltva", packet: { srcIp: "192.168.50.10", dstIp: "10.200.0.1", protocol: "tcp", srcPort: 50601, dstPort: 23 }, expect: "deny" },
            { desc: "Dolgozói LAN SSH (22) tiltva", packet: { srcIp: "192.168.60.10", dstIp: "10.200.0.1", protocol: "tcp", srcPort: 50602, dstPort: 22 }, expect: "deny" }
          ]
        }
      ]
    },

    // ==================== ÚJ EXTENDED ACL FELADATLAPOK ====================
    {
      id: "ws-ext-11",
      source: "Új Extended Feladat #11",
      typeLabel: "Extended ACL",
      title: "11. Feladat: Kórházi hálózat (2 router) – Levelezés és FTP szűrése",
      networkInfo: [
        "Orvosi LAN (R1 G0/0): 10.1.0.0/24 · Foorvos_PC: 10.1.0.5",
        "WAN (R1–R2): 10.0.0.0/30",
        "MailSzerver (R2 G0/0): 10.2.0.10 (SMTP 25, POP3 110, IMAP 143)",
        "FajlSzerver (R2 G0/0): 10.2.0.20 (FTP 20–21)"
      ],
      prompt: "Készíts kiterjesztett ACL-t R1 G0/0 IN interfészére:\n1. Az Orvosi LAN elérheti a MailSzerveren az SMTP (25), POP3 (110) és IMAP (143) portokat.\n2. A FajlSzerveren az FTP-t (TCP 20–21, range 20 21) CSAK a Foorvos_PC (10.1.0.5) használhassa.\n3. A 10.2.0.0/24 szerverhálózat felé minden más (pl. Ping, Telnet) tiltva legyen.",
      svg: `
        ${svgLink(145, 70, 220, 70, "G0/0 (in)", 182, 62)}
        ${svgLink(284, 70, 375, 70, "10.0.0.0/30", 330, 60)}
        ${svgLink(439, 65, 515, 45, "G0/0", 478, 45)}
        ${svgLink(439, 75, 515, 100, "", 0, 0)}
        ${svgBox(15, 48, 130, 44, "Orvosi LAN", "10.1.0.0/24", "green")}
        ${svgRouter(220, 50, "R1")}
        ${svgRouter(375, 50, "R2")}
        ${svgBox(515, 22, 145, 40, "MailSzerver", "10.2.0.10", "red")}
        ${svgBox(515, 80, 145, 40, "FajlSzerver", "10.2.0.20", "red")}
      `,
      sampleSolution: `ip access-list extended KORHAZ_IN
 permit tcp 10.1.0.0 0.0.0.255 host 10.2.0.10 eq 25 110 143
 permit tcp host 10.1.0.5 host 10.2.0.20 range 20 21
 deny ip any 10.2.0.0 0.0.0.255
interface GigabitEthernet0/0
 ip access-group KORHAZ_IN in`,
      parts: [
        {
          label: "R1 G0/0 IN (Extended ACL)",
          aclType: "extended",
          target: { kind: "interface", iface: "Gi0/0", dir: "in" },
          tests: [
            { desc: "Orvos -> MailSzerver SMTP (25) engedve", packet: { srcIp: "10.1.0.20", dstIp: "10.2.0.10", protocol: "tcp", srcPort: 50700, dstPort: 25 }, expect: "permit" },
            { desc: "Orvos -> MailSzerver IMAP (143) engedve", packet: { srcIp: "10.1.0.20", dstIp: "10.2.0.10", protocol: "tcp", srcPort: 50701, dstPort: 143 }, expect: "permit" },
            { desc: "Foorvos_PC -> FajlSzerver FTP (21) engedve", packet: { srcIp: "10.1.0.5", dstIp: "10.2.0.20", protocol: "tcp", srcPort: 50702, dstPort: 21 }, expect: "permit" },
            { desc: "Foorvos_PC -> FajlSzerver FTP Data (20) engedve", packet: { srcIp: "10.1.0.5", dstIp: "10.2.0.20", protocol: "tcp", srcPort: 50703, dstPort: 20 }, expect: "permit" },
            { desc: "Másik orvos -> FajlSzerver FTP (21) tiltva", packet: { srcIp: "10.1.0.20", dstIp: "10.2.0.20", protocol: "tcp", srcPort: 50704, dstPort: 21 }, expect: "deny" },
            { desc: "Orvos -> MailSzerver Ping tiltva", packet: { srcIp: "10.1.0.20", dstIp: "10.2.0.10", protocol: "icmp", icmpType: "echo" }, expect: "deny" }
          ]
        }
      ]
    },

    {
      id: "ws-ext-12",
      source: "Új Extended Feladat #12",
      typeLabel: "Extended ACL",
      title: "12. Feladat: Ügyfélszolgálat – RDP (3389) és Telnet (23) tiltása",
      networkInfo: [
        "Ügyfélszolgálat LAN (R1 G0/0): 192.168.40.0/24 · Supervisor_PC: 192.168.40.10",
        "TerminálSzerver LAN (R1 G0/1): 192.168.80.0/24 · TerminalSzerver: 192.168.80.10"
      ],
      prompt: "Készíts kiterjesztett ACL-t R1 G0/0 IN interfészére:\n1. A TerminalSzerverre az RDP-t (TCP 3389) CSAK a Supervisor_PC (192.168.40.10) érheti el; a többiek számára az RDP tiltva!\n2. A Telnet (TCP 23) legyen tiltva minden irányba.\n3. A 192.168.40.0/24 minden egyéb TCP és UDP forgalma (pl. HTTPS 443, DNS 53) engedélyezett, ICMP viszont tiltva!",
      svg: `
        ${svgLink(165, 70, 270, 70, "G0/0 (in)", 218, 62)}
        ${svgLink(334, 70, 440, 70, "G0/1", 387, 62)}
        ${svgBox(15, 48, 150, 44, "Ügyfélszolgálat", "192.168.40.0/24", "green")}
        ${svgRouter(270, 50, "R1")}
        ${svgBox(440, 48, 155, 44, "TerminalSzerver", "192.168.80.10/24", "red")}
      `,
      sampleSolution: `access-list 135 deny tcp any any eq 23
access-list 135 permit tcp host 192.168.40.10 host 192.168.80.10 eq 3389
access-list 135 deny tcp any host 192.168.80.10 eq 3389
access-list 135 permit tcp 192.168.40.0 0.0.0.255 any
access-list 135 permit udp 192.168.40.0 0.0.0.255 any
access-list 135 deny ip any any
interface GigabitEthernet0/0
 ip access-group 135 in`,
      parts: [
        {
          label: "R1 G0/0 IN (Extended ACL)",
          aclType: "extended",
          target: { kind: "interface", iface: "Gi0/0", dir: "in" },
          tests: [
            { desc: "Supervisor_PC -> RDP (3389) engedve", packet: { srcIp: "192.168.40.10", dstIp: "192.168.80.10", protocol: "tcp", srcPort: 50800, dstPort: 3389 }, expect: "permit" },
            { desc: "Ügyintéző PC -> RDP (3389) tiltva", packet: { srcIp: "192.168.40.25", dstIp: "192.168.80.10", protocol: "tcp", srcPort: 50801, dstPort: 3389 }, expect: "deny" },
            { desc: "Supervisor_PC -> Telnet (23) tiltva", packet: { srcIp: "192.168.40.10", dstIp: "192.168.80.10", protocol: "tcp", srcPort: 50802, dstPort: 23 }, expect: "deny" },
            { desc: "Ügyintéző PC -> HTTPS (443) engedve", packet: { srcIp: "192.168.40.25", dstIp: "192.168.80.10", protocol: "tcp", srcPort: 50803, dstPort: 443 }, expect: "permit" },
            { desc: "Ügyintéző PC -> Ping (ICMP) tiltva", packet: { srcIp: "192.168.40.25", dstIp: "192.168.80.10", protocol: "icmp", icmpType: "echo" }, expect: "deny" }
          ]
        }
      ]
    },

    {
      id: "ws-ext-13",
      source: "Új Extended Feladat #13",
      typeLabel: "Extended ACL",
      title: "13. Feladat: Felügyelet és időszinkron (SNMP 161, Syslog 514, TFTP 69, NTP 123)",
      networkInfo: [
        "Munkahálózat (R1 G0/1): 172.18.0.0/24 · Admin_PC: 172.18.0.5",
        "Szerverpark (R2 G0/0): 172.19.0.0/24 · MonitorSzerver: 172.19.0.10"
      ],
      prompt: "Készíts kiterjesztett ACL-t R1 G0/1 IN interfészére:\n1. Az Admin_PC (172.18.0.5) a MonitorSzerveren használhassa az SNMP (UDP 161), Syslog (UDP 514), TFTP (UDP 69) és SSH (TCP 22) portokat.\n2. A teljes 172.18.0.0/24 hálózat használhassa a MonitorSzerveren az NTP (UDP 123) időszinkront.\n3. Minden más forgalom a MonitorSzerver felé legyen tiltva!",
      svg: `
        ${svgLink(155, 70, 230, 70, "G0/1 (in)", 192, 62)}
        ${svgLink(294, 70, 385, 70, "10.0.0.0/30", 340, 60)}
        ${svgLink(449, 70, 520, 70, "G0/0", 485, 62)}
        ${svgBox(15, 48, 140, 44, "Munkahálózat", "172.18.0.0/24", "green")}
        ${svgRouter(230, 50, "R1")}
        ${svgRouter(385, 50, "R2")}
        ${svgBox(520, 48, 145, 44, "MonitorSzerver", "172.19.0.10/24", "red")}
      `,
      sampleSolution: `ip access-list extended FELUGYELET_IN
 permit udp host 172.18.0.5 host 172.19.0.10 eq 161 514 69
 permit tcp host 172.18.0.5 host 172.19.0.10 eq 22
 permit udp 172.18.0.0 0.0.0.255 host 172.19.0.10 eq 123
 deny ip any any
interface GigabitEthernet0/1
 ip access-group FELUGYELET_IN in`,
      parts: [
        {
          label: "R1 G0/1 IN (Extended ACL)",
          aclType: "extended",
          target: { kind: "interface", iface: "Gi0/1", dir: "in" },
          tests: [
            { desc: "Admin_PC -> SNMP (UDP 161) engedve", packet: { srcIp: "172.18.0.5", dstIp: "172.19.0.10", protocol: "udp", srcPort: 50900, dstPort: 161 }, expect: "permit" },
            { desc: "Admin_PC -> Syslog (UDP 514) engedve", packet: { srcIp: "172.18.0.5", dstIp: "172.19.0.10", protocol: "udp", srcPort: 50901, dstPort: 514 }, expect: "permit" },
            { desc: "Admin_PC -> TFTP (UDP 69) engedve", packet: { srcIp: "172.18.0.5", dstIp: "172.19.0.10", protocol: "udp", srcPort: 50902, dstPort: 69 }, expect: "permit" },
            { desc: "Admin_PC -> SSH (TCP 22) engedve", packet: { srcIp: "172.18.0.5", dstIp: "172.19.0.10", protocol: "tcp", srcPort: 50903, dstPort: 22 }, expect: "permit" },
            { desc: "Munkaállomás -> NTP (UDP 123) engedve", packet: { srcIp: "172.18.0.30", dstIp: "172.19.0.10", protocol: "udp", srcPort: 50904, dstPort: 123 }, expect: "permit" },
            { desc: "Munkaállomás -> SNMP (UDP 161) tiltva", packet: { srcIp: "172.18.0.30", dstIp: "172.19.0.10", protocol: "udp", srcPort: 50905, dstPort: 161 }, expect: "deny" }
          ]
        }
      ]
    },

    {
      id: "ws-ext-14",
      source: "Új Extended Feladat #14",
      typeLabel: "Extended ACL",
      title: "14. Feladat: Partner hálózat (2 router) – established, HTTPS portál és log",
      networkInfo: [
        "Belső LAN (R1 G0/0): 192.168.50.0/24 · PortalSzerver: 192.168.50.100",
        "WAN (R1–R2): 10.0.5.0/30",
        "Partner LAN (R2 G0/0): 203.0.113.0/24"
      ],
      prompt: "Készíts kiterjesztett ACL-t R2 G0/0 IN interfészére (a Partner forráshoz legközelebb):\n1. A Partner (203.0.113.0/24) felől érkező meglévő TCP kapcsolatok válaszai ('established') jöhessenek be a 192.168.50.0/24 hálózatba.\n2. A Partner bárhonnan nyithasson új HTTPS (TCP 443) kapcsolatot a PortalSzerverre (192.168.50.100).\n3. A Ping válaszok (ICMP echo-reply) átjöjjenek a 192.168.50.0/24 felé, de új külső ping (echo) ne!\n4. Minden más forgalmat tilts és naplózz ('deny ip any any log').",
      svg: `
        ${svgLink(145, 70, 220, 70, "G0/0", 182, 62)}
        ${svgLink(284, 70, 375, 70, "10.0.5.0/30", 330, 60)}
        ${svgLink(439, 70, 520, 70, "G0/0 (in)", 480, 62)}
        ${svgBox(15, 48, 130, 44, "Belső LAN + Portál", "192.168.50.0/24", "green")}
        ${svgRouter(220, 50, "R1")}
        ${svgRouter(375, 50, "R2")}
        ${svgBox(520, 48, 140, 44, "Partner LAN", "203.0.113.0/24", "red")}
      `,
      sampleSolution: `ip access-list extended PARTNER_IN
 permit tcp 203.0.113.0 0.0.0.255 192.168.50.0 0.0.0.255 established
 permit tcp 203.0.113.0 0.0.0.255 host 192.168.50.100 eq 443
 permit icmp 203.0.113.0 0.0.0.255 192.168.50.0 0.0.0.255 echo-reply
 deny ip any any log
interface GigabitEthernet0/0
 ip access-group PARTNER_IN in`,
      parts: [
        {
          label: "R2 G0/0 IN (Extended ACL + log)",
          aclType: "extended",
          requireLog: true,
          target: { kind: "interface", iface: "Gi0/0", dir: "in" },
          tests: [
            { desc: "Partner -> Belső LAN TCP válasz (established=true) engedve", packet: { srcIp: "203.0.113.20", dstIp: "192.168.50.10", protocol: "tcp", srcPort: 80, dstPort: 51000, tcpEstablished: true }, expect: "permit" },
            { desc: "Partner -> Belső PC új TCP kérés (established=false) tiltva", packet: { srcIp: "203.0.113.20", dstIp: "192.168.50.10", protocol: "tcp", srcPort: 51001, dstPort: 22, tcpEstablished: false }, expect: "deny" },
            { desc: "Partner -> PortalSzerver HTTPS (443) engedve", packet: { srcIp: "203.0.113.20", dstIp: "192.168.50.100", protocol: "tcp", srcPort: 51002, dstPort: 443, tcpEstablished: false }, expect: "permit" },
            { desc: "Partner -> Belső LAN echo-reply engedve", packet: { srcIp: "203.0.113.20", dstIp: "192.168.50.10", protocol: "icmp", icmpType: "echo-reply" }, expect: "permit" },
            { desc: "Partner -> Belső LAN új Ping (echo) tiltva", packet: { srcIp: "203.0.113.20", dstIp: "192.168.50.10", protocol: "icmp", icmpType: "echo" }, expect: "deny" }
          ]
        }
      ]
    }
  ];

  function evaluateWorksheetTask(task, userText) {
    const Engine = global.AclEngine;
    if (!userText || !userText.trim()) {
      return { ok: false, issues: ["Üres a parancsmező! Írd be a Cisco IOS parancsokat."], partResults: [] };
    }

    const parsed = Engine.parseRouterConfig(userText);
    const issues = [];
    if (parsed.errors.length > 0) {
      parsed.errors.forEach((e) => issues.push(`Szintaktikai hiba — ${e}`));
      return { ok: false, issues, warnings: parsed.warnings, partResults: [] };
    }

    const partResults = [];
    let allPartsOk = true;

    for (const part of task.parts) {
      const partIssues = [];
      let aclRef = null;

      if (part.target.kind === "vty") {
        if (!parsed.vty.in) {
          partIssues.push(`${part.label}: Hiányzik az 'access-class <ACL> in' a line vty alatt!`);
        } else {
          aclRef = parsed.vty.in;
        }
        if (part.target.minEndLine && (parsed.vty.lineEnd == null || parsed.vty.lineEnd < part.target.minEndLine)) {
          partIssues.push(`${part.label}: Legalább 'line vty 0 ${part.target.minEndLine}' szükséges!`);
        }
        if (part.target.requireSshTransport) {
          const ti = parsed.vty.transportInput;
          if (!ti || ti.includes("telnet") || ti.includes("all") || !ti.includes("ssh")) {
            partIssues.push(`${part.label}: Hiányzik a 'transport input ssh' a VTY alól!`);
          }
        }
      } else {
        const ifObj = parsed.interfaces[part.target.iface];
        if (!ifObj || !ifObj[part.target.dir]) {
          partIssues.push(`${part.label}: Az ACL nincs bekötve ide: interface ${part.target.iface} -> ip access-group <ACL> ${part.target.dir}`);
        } else {
          aclRef = ifObj[part.target.dir];
        }
      }

      const acl = aclRef ? parsed.acls.get(aclRef) : null;
      if (aclRef && !acl) {
        partIssues.push(`${part.label}: A hivatkozott "${aclRef}" ACL nincs definiálva!`);
      }
      if (acl) {
        if (part.aclType && acl.type !== part.aclType) {
          partIssues.push(`${part.label}: ${part.aclType.toUpperCase()} ACL szükséges (kapott: ${acl.type.toUpperCase()}).`);
        }
        if (part.aclMode === "numbered" && !/^\d+$/.test(acl.id)) {
          partIssues.push(`${part.label}: Számozott ACL-t kér a feladat.`);
        }
        if (part.aclMode === "named" && /^\d+$/.test(acl.id)) {
          partIssues.push(`${part.label}: Elnevezett ACL-t kér a feladat.`);
        }
        if (part.expectedName && acl.id !== part.expectedName) {
          partIssues.push(`${part.label}: A kért ACL név "${part.expectedName}" (kapott: "${acl.id}").`);
        }
        if (part.requireLog && !acl.rules.some((r) => r.log)) {
          partIssues.push(`${part.label}: Hiányzik a naplózás ('deny ip any any log').`);
        }
      }

      const testsOut = [];
      let passed = 0;
      for (const tc of part.tests) {
        let actual = "permit";
        let reason = "Nincs felkötött ACL.";

        if (part.target.kind === "vty" && parsed.vty.transportInput) {
          const ti = parsed.vty.transportInput;
          const reqProto = tc.packet.dstPort === 22 ? "ssh" : tc.packet.dstPort === 23 ? "telnet" : null;
          if (reqProto && !ti.includes("all") && !ti.includes(reqProto)) {
            actual = "deny";
            reason = `VTY 'transport input ${ti.join(" ")}' elutasította a(z) ${reqProto.toUpperCase()} kapcsolatot.`;
          } else if (acl) {
            const ev = Engine.evaluateAcl(acl, tc.packet);
            actual = ev.action;
            reason = ev.reason;
          }
        } else if (acl) {
          const ev = Engine.evaluateAcl(acl, tc.packet);
          actual = ev.action;
          reason = ev.reason;
        }

        const ok = actual === tc.expect;
        if (ok) passed++;
        else {
          partIssues.push(
            tc.failHint
              ? `${part.label} – ${tc.desc}: ${tc.failHint}`
              : `${part.label} – ${tc.desc}: elvárt ${tc.expect.toUpperCase()}, kapott ${actual.toUpperCase()} (${reason})`
          );
        }
        testsOut.push({ desc: tc.desc, expect: tc.expect, actual, ok, reason });
      }

      if (partIssues.length > 0 || passed < part.tests.length) allPartsOk = false;
      issues.push(...partIssues);
      partResults.push({ label: part.label, passed, total: part.tests.length, testsOut });
    }

    return {
      ok: allPartsOk && issues.length === 0,
      issues: Array.from(new Set(issues)),
      warnings: parsed.warnings,
      partResults
    };
  }

  global.AclWorksheets = {
    WORKSHEET_TASKS,
    evaluateWorksheetTask
  };
})(window);
