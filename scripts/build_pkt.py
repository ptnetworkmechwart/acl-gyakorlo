"""Generate the starter Cisco Packet Tracer (.pkt) lab for ACL practice.

Topology:
  R1 (2911) <---10.0.0.0/30---> R2 (2911)
    |-- Gi0/0: 192.168.10.1/24 (LAN1: PC1_Admin .10, PC2_Diak .20, PC3_Vendeg .30)
    |-- Gi0/1: 192.168.20.1/24 (LAN2: PC4_Iroda .10, PC5_Penzugy .20)
    |-- Gi0/2: 10.0.0.1/30     (WAN link to R2 Gi0/2)

  R2 (2911)
    |-- Gi0/0: 172.16.10.1/24  (DMZ: WEB_DNS_SRV .10, FTP_APP_SRV .20)
    |-- Gi0/1: 203.0.113.1/24  (Kulso: PC6_Kulso .10, EXT_WEB_SRV .50)
    |-- Gi0/2: 10.0.0.2/30     (WAN link to R1 Gi0/2)
"""

from __future__ import annotations

import xml.etree.ElementTree as ET
from pathlib import Path

from pkt_core import Lab, decode
from pkt_core.models import Lab as LabModel


def build_r1_config() -> list[str]:
    return [
        "hostname R1",
        "no ip domain-lookup",
        "ip domain-name labor.local",
        "enable secret cisco",
        "username admin privilege 15 secret cisco",
        "interface GigabitEthernet0/0",
        " description LAN1 - Admin / Diak / Vendeg",
        " ip address 192.168.10.1 255.255.255.0",
        " no shutdown",
        "interface GigabitEthernet0/1",
        " description LAN2 - Iroda / Penzugy",
        " ip address 192.168.20.1 255.255.255.0",
        " no shutdown",
        "interface GigabitEthernet0/2",
        " description WAN link to R2",
        " ip address 10.0.0.1 255.255.255.252",
        " no shutdown",
        "ip route 172.16.10.0 255.255.255.0 10.0.0.2",
        "ip route 203.0.113.0 255.255.255.0 10.0.0.2",
        "line con 0",
        " logging synchronous",
        "line vty 0 4",
        " login local",
        " transport input telnet ssh",
        "end",
    ]


def build_r2_config() -> list[str]:
    return [
        "hostname R2",
        "no ip domain-lookup",
        "ip domain-name labor.local",
        "enable secret cisco",
        "username admin privilege 15 secret cisco",
        "interface GigabitEthernet0/0",
        " description DMZ - Szerverpark",
        " ip address 172.16.10.1 255.255.255.0",
        " no shutdown",
        "interface GigabitEthernet0/1",
        " description Kulso / Partner halozat",
        " ip address 203.0.113.1 255.255.255.0",
        " no shutdown",
        "interface GigabitEthernet0/2",
        " description WAN link to R1",
        " ip address 10.0.0.2 255.255.255.252",
        " no shutdown",
        "ip route 192.168.10.0 255.255.255.0 10.0.0.1",
        "ip route 192.168.20.0 255.255.255.0 10.0.0.1",
        "line con 0",
        " logging synchronous",
        "line vty 0 4",
        " login local",
        " transport input telnet ssh",
        "end",
    ]


def build_switch_config(hostname: str) -> list[str]:
    lines = [
        f"hostname {hostname}",
        "no ip domain-lookup",
    ]
    for i in range(1, 25):
        lines.extend([
            f"interface FastEthernet0/{i}",
            " switchport mode access",
            " spanning-tree portfast",
        ])
    lines.append("end")
    return lines


def set_end_device_dns(lab: Lab, dev_id: str, dns_ip: str) -> None:
    el = lab._els[dev_id]
    eng = el.find("ENGINE")
    if eng is not None:
        dns_client = eng.find("DNS_CLIENT")
        if dns_client is not None:
            server_ip = dns_client.find("SERVER_IP")
            if server_ip is not None:
                server_ip.text = dns_ip
    port = el.find(".//PORT")
    if port is not None:
        pdns = port.find("PORT_DNS")
        if pdns is None:
            pdns = ET.SubElement(port, "PORT_DNS")
        pdns.text = dns_ip


def configure_dns_records(lab: Lab, dev_id: str, records: list[tuple[str, str]]) -> None:
    el = lab._els[dev_id]
    dns_srv = el.find(".//DNS_SERVER")
    if dns_srv is None:
        return
    enabled = dns_srv.find("ENABLED")
    if enabled is not None:
        enabled.text = "1"
    db = dns_srv.find("NAMESERVER-DATABASE")
    if db is None:
        db = ET.SubElement(dns_srv, "NAMESERVER-DATABASE")
    for domain, ip in records:
        rec = ET.SubElement(db, "RECORD")
        ET.SubElement(rec, "TYPE").text = "A Record"
        ET.SubElement(rec, "NAME").text = domain
        ET.SubElement(rec, "ADDRESS").text = ip


def main() -> None:
    lab = Lab()
    lab.prune_seed_devices()

    # Routers
    r1 = lab.add_device("2911", "R1", 400, 260, ios_config=build_r1_config())
    r2 = lab.add_device("2911", "R2", 780, 260, ios_config=build_r2_config())
    lab.link(r1, "GigabitEthernet0/2", r2, "GigabitEthernet0/2")

    # Switches
    sw1 = lab.add_device("2960-24TT", "SW1", 210, 140, ios_config=build_switch_config("SW1"))
    sw2 = lab.add_device("2960-24TT", "SW2", 210, 390, ios_config=build_switch_config("SW2"))
    sw3 = lab.add_device("2960-24TT", "SW3", 970, 140, ios_config=build_switch_config("SW3"))
    sw4 = lab.add_device("2960-24TT", "SW4", 970, 390, ios_config=build_switch_config("SW4"))

    lab.link(r1, "GigabitEthernet0/0", sw1, "GigabitEthernet0/1")
    lab.link(r1, "GigabitEthernet0/1", sw2, "GigabitEthernet0/1")
    lab.link(r2, "GigabitEthernet0/0", sw3, "GigabitEthernet0/1")
    lab.link(r2, "GigabitEthernet0/1", sw4, "GigabitEthernet0/1")

    dns_ip = "172.16.10.10"

    # LAN1 PCs
    pc1 = lab.add_device("PC-PT", "PC1_Admin", 70, 60, pc_ip=("192.168.10.10", "255.255.255.0", "192.168.10.1"))
    pc2 = lab.add_device("PC-PT", "PC2_Diak", 70, 140, pc_ip=("192.168.10.20", "255.255.255.0", "192.168.10.1"))
    pc3 = lab.add_device("PC-PT", "PC3_Vendeg", 70, 220, pc_ip=("192.168.10.30", "255.255.255.0", "192.168.10.1"))
    for pc, port in ((pc1, "FastEthernet0/1"), (pc2, "FastEthernet0/2"), (pc3, "FastEthernet0/3")):
        set_end_device_dns(lab, pc, dns_ip)
        lab.link(sw1, port, pc, "FastEthernet0")

    # LAN2 PCs
    pc4 = lab.add_device("PC-PT", "PC4_Iroda", 70, 340, pc_ip=("192.168.20.10", "255.255.255.0", "192.168.20.1"))
    pc5 = lab.add_device("PC-PT", "PC5_Penzugy", 70, 440, pc_ip=("192.168.20.20", "255.255.255.0", "192.168.20.1"))
    for pc, port in ((pc4, "FastEthernet0/1"), (pc5, "FastEthernet0/2")):
        set_end_device_dns(lab, pc, dns_ip)
        lab.link(sw2, port, pc, "FastEthernet0")

    # DMZ Servers
    srv_web = lab.add_device("Server-PT", "WEB_DNS_SRV", 1140, 80, pc_ip=("172.16.10.10", "255.255.255.0", "172.16.10.1"))
    srv_ftp = lab.add_device("Server-PT", "FTP_APP_SRV", 1140, 190, pc_ip=("172.16.10.20", "255.255.255.0", "172.16.10.1"))
    set_end_device_dns(lab, srv_web, dns_ip)
    set_end_device_dns(lab, srv_ftp, dns_ip)
    configure_dns_records(lab, srv_web, [
        ("www.ceg.hu", "172.16.10.10"),
        ("ftp.ceg.hu", "172.16.10.20"),
        ("kulso.net", "203.0.113.50"),
    ])
    lab.link(sw3, "FastEthernet0/1", srv_web, "FastEthernet0")
    lab.link(sw3, "FastEthernet0/2", srv_ftp, "FastEthernet0")

    # Kulso / Partner
    pc6 = lab.add_device("PC-PT", "PC6_Kulso", 1140, 340, pc_ip=("203.0.113.10", "255.255.255.0", "203.0.113.1"))
    srv_ext = lab.add_device("Server-PT", "EXT_WEB_SRV", 1140, 440, pc_ip=("203.0.113.50", "255.255.255.0", "203.0.113.1"))
    set_end_device_dns(lab, pc6, dns_ip)
    set_end_device_dns(lab, srv_ext, dns_ip)
    lab.link(sw4, "FastEthernet0/1", pc6, "FastEthernet0")
    lab.link(sw4, "FastEthernet0/2", srv_ext, "FastEthernet0")

    ver = lab.base.find("VERSION")
    if ver is not None:
        ver.text = "8.2.2.0400"

    out_dir = Path(__file__).resolve().parent.parent / "downloads"
    out_dir.mkdir(parents=True, exist_ok=True)
    out_path = out_dir / "ACL_Gyakorlo_Kezdo.pkt"
    lab.save(str(out_path))
    print(f"Saved: {out_path} ({out_path.stat().st_size} bytes)")

    decoded = decode(str(out_path))
    parsed = LabModel.from_bytes(decoded.xml)
    print(f"Verified decode: {len(parsed.devices)} devices, {len(parsed.links)} links")
    for dev in parsed.devices:
        print(f"  - {dev.name} ({dev.model})")


if __name__ == "__main__":
    main()
