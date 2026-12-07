/**
 * Cisco IOS ACL Parser & Packet Path Simulator Engine
 * Supports Standard & Extended, Numbered & Named ACLs, Sequence Numbers,
 * Wildcard bitmasks, Port operators (eq, neq, gt, lt, range), TCP established,
 * ICMP message types, and VTY access-class.
 */

(function (global) {
  "use strict";

  const PORT_MAP = {
    "ftp-data": 20,
    "ftp": 21,
    "ssh": 22,
    "telnet": 23,
    "smtp": 25,
    "time": 37,
    "tacacs": 49,
    "domain": 53,
    "dns": 53,
    "bootps": 67,
    "bootpc": 68,
    "tftp": 69,
    "www": 80,
    "http": 80,
    "pop2": 109,
    "pop3": 110,
    "ntp": 123,
    "imap": 143,
    "imap4": 143,
    "snmp": 161,
    "snmptrap": 162,
    "bgp": 179,
    "https": 443,
    "syslog": 514,
    "cmd": 514,
    "lpd": 515,
    "rip": 520,
    "rdp": 3389
  };

  const IOS_NON_STANDARD_NAMES = new Set(["ssh", "https", "http", "dns", "ntp", "imap", "imap4", "rdp"]);

  const PORT_NAMES_BY_NUM = {
    20: "ftp-data",
    21: "ftp",
    22: "ssh",
    23: "telnet",
    25: "smtp",
    53: "domain",
    67: "bootps",
    68: "bootpc",
    69: "tftp",
    80: "www",
    110: "pop3",
    123: "ntp",
    143: "imap",
    161: "snmp",
    162: "snmptrap",
    443: "https",
    514: "syslog",
    3389: "rdp"
  };

  const ICMP_TYPES = new Set([
    "echo",
    "echo-reply",
    "unreachable",
    "time-exceeded",
    "ttl-exceeded",
    "net-unreachable",
    "host-unreachable",
    "port-unreachable",
    "packet-too-big",
    "source-quench",
    "redirect",
    "administratively-prohibited"
  ]);

  function isValidIp(str) {
    if (typeof str !== "string") return false;
    const parts = str.trim().split(".");
    if (parts.length !== 4) return false;
    return parts.every((p) => /^\d{1,3}$/.test(p) && Number(p) >= 0 && Number(p) <= 255);
  }

  function ipToInt(ip) {
    const parts = ip.trim().split(".").map(Number);
    return (((parts[0] << 24) >>> 0) + (parts[1] << 16) + (parts[2] << 8) + parts[3]) >>> 0;
  }

  function intToIp(num) {
    const n = num >>> 0;
    return [
      (n >>> 24) & 255,
      (n >>> 16) & 255,
      (n >>> 8) & 255,
      n & 255
    ].join(".");
  }

  function ipToBinaryOctets(ip) {
    return ip.trim().split(".").map((o) => Number(o).toString(2).padStart(8, "0"));
  }

  function wildcardMatches(packetIpInt, ruleIpInt, ruleWildcardInt) {
    // 0 bit in wildcard = must match; 1 bit in wildcard = don't care
    const careMask = (~ruleWildcardInt) >>> 0;
    return ((packetIpInt & careMask) >>> 0) === ((ruleIpInt & careMask) >>> 0);
  }

  function isStandardNumber(num) {
    return (num >= 1 && num <= 99) || (num >= 1300 && num <= 1999);
  }

  function isExtendedNumber(num) {
    return (num >= 100 && num <= 199) || (num >= 2000 && num <= 2699);
  }

  function normalizeInterfaceName(raw) {
    if (!raw) return null;
    const s = raw.trim().toLowerCase().replace(/\s+/g, "");
    let m = s.match(/^(?:gi|gig|gigabitethernet)0\/(?:0\/)?(\d)$/);
    if (m) return "Gi0/" + m[1];
    m = s.match(/^g0\/(?:0\/)?(\d)$/);
    if (m) return "Gi0/" + m[1];
    m = s.match(/^(?:fa|fastethernet)0\/(\d+)$/);
    if (m) return "Fa0/" + m[1];
    m = s.match(/^(?:se?|serial)0\/(\d+)\/(\d+)$/);
    if (m) return `Se0/${m[1]}/${m[2]}`;
    m = s.match(/^(?:se?|serial)0\/(\d+)$/);
    if (m) return `Se0/${m[1]}`;
    return raw.trim();
  }

  function parsePortToken(tok, warnings, lineNo) {
    const low = tok.toLowerCase();
    if (/^\d+$/.test(low)) {
      const n = Number(low);
      if (n < 0 || n > 65535) return { error: `Érvénytelen portszám: ${tok} (0–65535 között kell lennie).` };
      return { port: n };
    }
    if (Object.prototype.hasOwnProperty.call(PORT_MAP, low)) {
      if (IOS_NON_STANDARD_NAMES.has(low) && warnings) {
        warnings.push(
          `Sor ${lineNo}: A(z) "${tok}" név helyett a valódi Cisco IOS / Packet Tracer CLI általában számot vár (pl. ${PORT_MAP[low]}). A szimulátor mindkettőt elfogadja.`
        );
      }
      return { port: PORT_MAP[low] };
    }
    return { error: `Ismeretlen portnév vagy portszám: "${tok}".` };
  }

  function parseAddressTokens(tokens, idx) {
    if (idx >= tokens.length) {
      return { error: "Hiányzó IP-cím / host / any megadás." };
    }
    const t = tokens[idx].toLowerCase();
    if (t === "any") {
      return {
        addr: { type: "any", ip: "0.0.0.0", wildcard: "255.255.255.255", ipInt: 0, wcInt: 0xffffffff, label: "any" },
        nextIdx: idx + 1
      };
    }
    if (t === "host") {
      if (idx + 1 >= tokens.length || !isValidIp(tokens[idx + 1])) {
        return { error: `A "host" kulcsszó után érvényes IPv4-cím szükséges.` };
      }
      const ip = tokens[idx + 1];
      return {
        addr: { type: "host", ip, wildcard: "0.0.0.0", ipInt: ipToInt(ip), wcInt: 0, label: `host ${ip}` },
        nextIdx: idx + 2
      };
    }
    if (isValidIp(tokens[idx])) {
      const ip = tokens[idx];
      if (idx + 1 < tokens.length && isValidIp(tokens[idx + 1])) {
        const wc = tokens[idx + 1];
        return {
          addr: {
            type: wc === "0.0.0.0" ? "host" : "network",
            ip,
            wildcard: wc,
            ipInt: ipToInt(ip),
            wcInt: ipToInt(wc),
            label: wc === "0.0.0.0" ? `host ${ip}` : `${ip} ${wc}`
          },
          nextIdx: idx + 2
        };
      }
      // Bare IP in Cisco IOS = host <ip>
      return {
        addr: { type: "host", ip, wildcard: "0.0.0.0", ipInt: ipToInt(ip), wcInt: 0, label: `host ${ip}` },
        nextIdx: idx + 1
      };
    }
    return { error: `Érvénytelen címformátum: "${tokens[idx]}" (várt: any, host <IP>, vagy <IP> <wildcard>).` };
  }

  function parsePortClause(tokens, idx, warnings, lineNo) {
    if (idx >= tokens.length) return { portSpec: null, nextIdx: idx };
    const op = tokens[idx].toLowerCase();
    if (!["eq", "neq", "gt", "lt", "range"].includes(op)) {
      return { portSpec: null, nextIdx: idx };
    }
    if (op === "range") {
      if (idx + 2 >= tokens.length) {
        return { error: `A "range" operátor után két port szükséges (pl. range 20 21).` };
      }
      const p1 = parsePortToken(tokens[idx + 1], warnings, lineNo);
      if (p1.error) return { error: p1.error };
      const p2 = parsePortToken(tokens[idx + 2], warnings, lineNo);
      if (p2.error) return { error: p2.error };
      const low = Math.min(p1.port, p2.port);
      const high = Math.max(p1.port, p2.port);
      return {
        portSpec: { op: "range", ports: [low, high], label: `range ${low} ${high}` },
        nextIdx: idx + 3
      };
    }
    if (op === "eq") {
      if (idx + 1 >= tokens.length) {
        return { error: `Az "eq" operátor után legalább egy port szükséges.` };
      }
      const ports = [];
      let cur = idx + 1;
      // Consume one or more port tokens until something that looks like an IP/any/host/flag or end
      while (cur < tokens.length) {
        const candidate = tokens[cur].toLowerCase();
        if (candidate === "any" || candidate === "host" || isValidIp(candidate) ||
            candidate === "established" || ICMP_TYPES.has(candidate) || candidate === "log") {
          break;
        }
        const parsed = parsePortToken(tokens[cur], warnings, lineNo);
        if (parsed.error) {
          if (ports.length === 0) return { error: parsed.error };
          break;
        }
        ports.push(parsed.port);
        cur++;
      }
      if (ports.length === 0) {
        return { error: `Az "eq" operátor után érvényes port szükséges.` };
      }
      return {
        portSpec: { op: "eq", ports, label: `eq ${ports.join(" ")}` },
        nextIdx: cur
      };
    }
    // neq, gt, lt
    if (idx + 1 >= tokens.length) {
      return { error: `A(z) "${op}" operátor után egy port szükséges.` };
    }
    const p = parsePortToken(tokens[idx + 1], warnings, lineNo);
    if (p.error) return { error: p.error };
    return {
      portSpec: { op, ports: [p.port], label: `${op} ${p.port}` },
      nextIdx: idx + 2
    };
  }

  function parseStandardRuleTokens(tokens, seqOverride, rawLine) {
    if (tokens.length === 0) return { error: "Üres szabály." };
    const action = tokens[0].toLowerCase();
    if (action === "remark") {
      return { rule: { kind: "remark", seq: seqOverride, text: tokens.slice(1).join(" "), raw: rawLine } };
    }
    if (action !== "permit" && action !== "deny") {
      return { error: `Standard ACL szabálynak "permit", "deny" vagy "remark" kulcsszóval kell kezdődnie (kapott: "${tokens[0]}").` };
    }
    const addrRes = parseAddressTokens(tokens, 1);
    if (addrRes.error) return { error: addrRes.error };

    let log = false;
    for (let k = addrRes.nextIdx; k < tokens.length; k++) {
      if (tokens[k].toLowerCase() === "log") log = true;
      else return { error: `Váratlan elem a Standard ACL végén: "${tokens[k]}". (Standard ACL csak forrás IP-t szűr, protokollt és portot nem!)` };
    }
    return {
      rule: {
        kind: "standard",
        seq: seqOverride,
        action,
        src: addrRes.addr,
        log,
        raw: rawLine
      }
    };
  }

  function parseExtendedRuleTokens(tokens, seqOverride, rawLine, warnings, lineNo) {
    if (tokens.length === 0) return { error: "Üres szabály." };
    const action = tokens[0].toLowerCase();
    if (action === "remark") {
      return { rule: { kind: "remark", seq: seqOverride, text: tokens.slice(1).join(" "), raw: rawLine } };
    }
    if (action !== "permit" && action !== "deny") {
      return { error: `Extended ACL szabálynak "permit", "deny" vagy "remark" kulcsszóval kell kezdődnie (kapott: "${tokens[0]}").` };
    }
    if (tokens.length < 2) {
      return { error: `Extended ACL-ben az akció (${action}) után protokoll (pl. ip, tcp, udp, icmp) szükséges.` };
    }
    const proto = tokens[1].toLowerCase();
    const validProtos = new Set(["ip", "tcp", "udp", "icmp", "ospf", "eigrp", "gre"]);
    if (!validProtos.has(proto)) {
      return { error: `Nem támogatott vagy ismeretlen protokoll: "${tokens[1]}". Használd: ip, tcp, udp, icmp.` };
    }

    const srcRes = parseAddressTokens(tokens, 2);
    if (srcRes.error) return { error: `Forrás hiba: ${srcRes.error}` };
    let cur = srcRes.nextIdx;

    let srcPortSpec = null;
    if (cur < tokens.length && ["eq", "neq", "gt", "lt", "range"].includes(tokens[cur].toLowerCase())) {
      if (proto !== "tcp" && proto !== "udp") {
        return { error: `Port operátor (${tokens[cur]}) csak "tcp" vagy "udp" protokoll mellett használható!` };
      }
      const sp = parsePortClause(tokens, cur, warnings, lineNo);
      if (sp.error) return { error: `Forrás port hiba: ${sp.error}` };
      srcPortSpec = sp.portSpec;
      cur = sp.nextIdx;
    }

    const dstRes = parseAddressTokens(tokens, cur);
    if (dstRes.error) return { error: `Cél hiba: ${dstRes.error}` };
    cur = dstRes.nextIdx;

    let dstPortSpec = null;
    if (cur < tokens.length && ["eq", "neq", "gt", "lt", "range"].includes(tokens[cur].toLowerCase())) {
      if (proto !== "tcp" && proto !== "udp") {
        return { error: `Port operátor (${tokens[cur]}) csak "tcp" vagy "udp" protokoll mellett használható!` };
      }
      const dp = parsePortClause(tokens, cur, warnings, lineNo);
      if (dp.error) return { error: `Cél port hiba: ${dp.error}` };
      dstPortSpec = dp.portSpec;
      cur = dp.nextIdx;
    }

    let established = false;
    let icmpType = null;
    let log = false;

    while (cur < tokens.length) {
      const flag = tokens[cur].toLowerCase();
      if (flag === "established") {
        if (proto !== "tcp") {
          return { error: `Az "established" kulcsszó csak "tcp" protokollal használható!` };
        }
        established = true;
      } else if (flag === "log" || flag === "log-input") {
        log = true;
      } else if (ICMP_TYPES.has(flag)) {
        if (proto !== "icmp") {
          return { error: `Az ICMP üzenettípus ("${flag}") csak "icmp" protokollal használható!` };
        }
        icmpType = flag;
      } else {
        return { error: `Ismeretlen vagy rossz helyen lévő opció az Extended ACL végén: "${tokens[cur]}".` };
      }
      cur++;
    }

    return {
      rule: {
        kind: "extended",
        seq: seqOverride,
        action,
        proto,
        src: srcRes.addr,
        srcPort: srcPortSpec,
        dst: dstRes.addr,
        dstPort: dstPortSpec,
        established,
        icmpType,
        log,
        raw: rawLine
      }
    };
  }

  function stripCliPrompt(line) {
    let s = line.trim();
    // Remove leading Cisco IOS prompts like "R1(config-ext-nacl)#" or "Router#"
    s = s.replace(/^[A-Za-z0-9_-]+(?:\([A-Za-z0-9_-]+\))?[#>]\s*/, "");
    return s.trim();
  }

  function parseRouterConfig(text) {
    const lines = (text || "").split(/\r?\n/);
    const acls = new Map(); // id (string, upper/exact) -> { id, type: 'standard'|'extended', mode: 'numbered'|'named', rules: [] }
    const interfaces = {}; // e.g. 'Gi0/0': { in: aclId|null, out: aclId|null }
    const vty = { in: null, out: null, transportInput: null, lineStart: null, lineEnd: null };
    const errors = [];
    const warnings = [];

    let mode = "global"; // 'global' | 'acl' | 'if' | 'vty'
    let currentAclId = null;
    let currentIf = null;

    function ensureAcl(id, type, aclMode) {
      const key = String(id);
      if (!acls.has(key)) {
        acls.set(key, { id: key, type, mode: aclMode, rules: [], nextSeq: 10 });
      }
      return acls.get(key);
    }

    function insertOrReplaceRule(acl, rule) {
      if (rule.kind === "remark") {
        acl.rules.push(rule);
        return;
      }
      if (rule.seq == null) {
        rule.seq = acl.nextSeq;
        acl.nextSeq += 10;
        acl.rules.push(rule);
      } else {
        const idx = acl.rules.findIndex((r) => r.seq === rule.seq);
        if (idx >= 0) {
          acl.rules[idx] = rule;
        } else {
          acl.rules.push(rule);
          acl.rules.sort((a, b) => (a.seq || 999999) - (b.seq || 999999));
        }
        if (rule.seq >= acl.nextSeq) acl.nextSeq = rule.seq + 10;
      }
    }

    for (let i = 0; i < lines.length; i++) {
      const lineNo = i + 1;
      const cleaned = stripCliPrompt(lines[i]);
      if (!cleaned || cleaned.startsWith("!") || cleaned.startsWith("#")) continue;

      const tokens = cleaned.split(/\s+/);
      const cmd = tokens[0].toLowerCase();

      // Ignore harmless interactive / SSH setup commands
      if (["enable", "en", "configure", "conf", "end", "no shutdown", "no shut"].includes(cleaned.toLowerCase()) ||
          cmd === "hostname" || cmd === "do" || cmd === "username" || cmd === "crypto" ||
          (cmd === "ip" && tokens[1] && ["domain-name", "ssh", "route"].includes(tokens[1].toLowerCase()))) {
        if (cmd === "end") {
          mode = "global";
          currentAclId = null;
          currentIf = null;
        }
        continue;
      }
      if (cmd === "exit") {
        mode = "global";
        currentAclId = null;
        currentIf = null;
        continue;
      }

      // Global mode triggers that can exit sub-modes automatically in real IOS too
      if (cmd === "interface" || cmd === "int") {
        if (tokens.length < 2) {
          errors.push(`Sor ${lineNo}: Hiányzó interfésznév az "interface" parancs után.`);
          continue;
        }
        const ifName = normalizeInterfaceName(tokens.slice(1).join(""));
        if (!interfaces[ifName]) interfaces[ifName] = { in: null, out: null };
        currentIf = ifName;
        mode = "if";
        currentAclId = null;
        continue;
      }

      if (cmd === "line" && tokens[1] && tokens[1].toLowerCase() === "vty") {
        mode = "vty";
        currentAclId = null;
        currentIf = null;
        if (tokens[2] && /^\d+$/.test(tokens[2])) vty.lineStart = Number(tokens[2]);
        if (tokens[3] && /^\d+$/.test(tokens[3])) vty.lineEnd = Number(tokens[3]);
        continue;
      }

      if (cmd === "ip" && tokens[1] && tokens[1].toLowerCase() === "access-list") {
        if (tokens.length < 4) {
          errors.push(`Sor ${lineNo}: Használat: ip access-list {standard|extended} <NEV_VAGY_SZAM>`);
          continue;
        }
        const aclType = tokens[2].toLowerCase();
        const aclName = tokens[3];
        if (aclType !== "standard" && aclType !== "extended") {
          errors.push(`Sor ${lineNo}: Az ACL típusa csak "standard" vagy "extended" lehet (kapott: "${tokens[2]}").`);
          continue;
        }
        const isNum = /^\d+$/.test(aclName);
        if (isNum) {
          const n = Number(aclName);
          if (aclType === "standard" && !isStandardNumber(n)) {
            errors.push(`Sor ${lineNo}: A(z) ${n} szám nem Standard ACL tartományban van (1–99 vagy 1300–1999).`);
            continue;
          }
          if (aclType === "extended" && !isExtendedNumber(n)) {
            errors.push(`Sor ${lineNo}: A(z) ${n} szám nem Extended ACL tartományban van (100–199 vagy 2000–2699).`);
            continue;
          }
        }
        ensureAcl(aclName, aclType, isNum ? "numbered-via-ip-acl" : "named");
        currentAclId = aclName;
        mode = "acl";
        currentIf = null;
        continue;
      }

      if (cmd === "no" && tokens[1] && tokens[1].toLowerCase() === "ip" && tokens[2] && tokens[2].toLowerCase() === "access-list") {
        const aclName = tokens[4] || tokens[3];
        if (aclName) acls.delete(aclName);
        continue;
      }

      if (cmd === "no" && tokens[1] && tokens[1].toLowerCase() === "access-list") {
        if (tokens[2]) acls.delete(tokens[2]);
        continue;
      }

      if (cmd === "access-list") {
        mode = "global";
        currentAclId = null;
        if (tokens.length < 4) {
          errors.push(`Sor ${lineNo}: Túl rövid "access-list" parancs.`);
          continue;
        }
        const num = Number(tokens[1]);
        if (!Number.isInteger(num)) {
          errors.push(`Sor ${lineNo}: A számozott "access-list" parancsban szám szükséges (1–99, 100–199, 1300–1999, 2000–2699).`);
          continue;
        }
        if (isStandardNumber(num)) {
          const acl = ensureAcl(String(num), "standard", "numbered");
          const res = parseStandardRuleTokens(tokens.slice(2), null, cleaned);
          if (res.error) errors.push(`Sor ${lineNo}: ${res.error}`);
          else insertOrReplaceRule(acl, res.rule);
        } else if (isExtendedNumber(num)) {
          const acl = ensureAcl(String(num), "extended", "numbered");
          const res = parseExtendedRuleTokens(tokens.slice(2), null, cleaned, warnings, lineNo);
          if (res.error) errors.push(`Sor ${lineNo}: ${res.error}`);
          else insertOrReplaceRule(acl, res.rule);
        } else {
          errors.push(`Sor ${lineNo}: A(z) ${num} kívül esik az érvényes IP ACL tartományokon (1–99, 100–199, 1300–1999, 2000–2699).`);
        }
        continue;
      }

      // Interface submode commands
      if (mode === "if" && currentIf) {
        if (cmd === "ip" && tokens[1] && tokens[1].toLowerCase() === "access-group") {
          if (tokens.length < 4) {
            errors.push(`Sor ${lineNo}: Használat: ip access-group <SZAM_VAGY_NEV> {in|out}`);
            continue;
          }
          const aclRef = tokens[2];
          const dir = tokens[3].toLowerCase();
          if (dir !== "in" && dir !== "out") {
            errors.push(`Sor ${lineNo}: Az irány csak "in" vagy "out" lehet (kapott: "${tokens[3]}").`);
            continue;
          }
          if (interfaces[currentIf][dir] && interfaces[currentIf][dir] !== aclRef) {
            warnings.push(`Sor ${lineNo}: A(z) ${currentIf} ${dir.toUpperCase()} irányú korábbi ACL-je (${interfaces[currentIf][dir]}) felülíródott ezzel: ${aclRef}.`);
          }
          interfaces[currentIf][dir] = aclRef;
          continue;
        }
        if (cmd === "no" && tokens[1] && tokens[1].toLowerCase() === "ip" && tokens[2] && tokens[2].toLowerCase() === "access-group") {
          const dir = (tokens[4] || tokens[3] || "").toLowerCase();
          if (dir === "in" || dir === "out") interfaces[currentIf][dir] = null;
          continue;
        }
        if (cmd === "description" || cmd === "ip" || cmd === "no" || cmd === "shutdown") {
          continue;
        }
      }

      // VTY submode commands
      if (mode === "vty") {
        if (cmd === "ip" && tokens[1] && tokens[1].toLowerCase() === "access-group") {
          errors.push(`Sor ${lineNo}: VTY vonal alatt az "ip access-group" hibás parancs! Használd az "access-class <ACL> in" parancsot.`);
          continue;
        }
        if (cmd === "access-class") {
          if (tokens.length < 3) {
            errors.push(`Sor ${lineNo}: Használat: access-class <ACL> {in|out}`);
            continue;
          }
          const aclRef = tokens[1];
          const dir = tokens[2].toLowerCase();
          if (dir !== "in" && dir !== "out") {
            errors.push(`Sor ${lineNo}: Az access-class iránya csak "in" vagy "out" lehet.`);
            continue;
          }
          vty[dir] = aclRef;
          continue;
        }
        if (cmd === "transport" && tokens[1] && tokens[1].toLowerCase() === "input") {
          vty.transportInput = tokens.slice(2).map((t) => t.toLowerCase());
          continue;
        }
        if (cmd === "login" || cmd === "password" || cmd === "exec-timeout") continue;
      }

      // Named ACL submode commands
      if (mode === "acl" && currentAclId) {
        const acl = acls.get(currentAclId);
        if (cmd === "no" && tokens.length >= 2 && /^\d+$/.test(tokens[1])) {
          const delSeq = Number(tokens[1]);
          acl.rules = acl.rules.filter((r) => r.seq !== delSeq);
          continue;
        }
        let seqOverride = null;
        let ruleTokens = tokens;
        if (/^\d+$/.test(tokens[0])) {
          seqOverride = Number(tokens[0]);
          ruleTokens = tokens.slice(1);
        }
        if (acl.type === "standard") {
          const res = parseStandardRuleTokens(ruleTokens, seqOverride, cleaned);
          if (res.error) errors.push(`Sor ${lineNo}: ${res.error}`);
          else insertOrReplaceRule(acl, res.rule);
        } else {
          const res = parseExtendedRuleTokens(ruleTokens, seqOverride, cleaned, warnings, lineNo);
          if (res.error) errors.push(`Sor ${lineNo}: ${res.error}`);
          else insertOrReplaceRule(acl, res.rule);
        }
        continue;
      }

      errors.push(`Sor ${lineNo}: Nem értelmezhető vagy rossz kontextusú parancs: "${cleaned}"`);
    }

    // Check referenced but missing ACLs
    for (const [ifName, dirs] of Object.entries(interfaces)) {
      for (const d of ["in", "out"]) {
        const ref = dirs[d];
        if (ref && !acls.has(ref)) {
          warnings.push(`${ifName} (${d.toUpperCase()}): A hivatkozott "${ref}" ACL nincs definiálva – üres/nem létező ACL-ként a forgalom általában átmegy (Cisco IOS viselkedés).`);
        }
      }
    }

    return { acls, interfaces, vty, errors, warnings };
  }

  function matchPortSpec(spec, portNum) {
    if (!spec) return true;
    if (portNum == null) return false;
    switch (spec.op) {
      case "eq":
        return spec.ports.includes(portNum);
      case "neq":
        return portNum !== spec.ports[0];
      case "gt":
        return portNum > spec.ports[0];
      case "lt":
        return portNum < spec.ports[0];
      case "range":
        return portNum >= spec.ports[0] && portNum <= spec.ports[1];
      default:
        return false;
    }
  }

  function evaluateAcl(acl, packet) {
    if (!acl) {
      return { action: "permit", matchedRule: null, reason: "A hivatkozott ACL nem létezik (üres).", trace: [] };
    }
    const srcInt = ipToInt(packet.srcIp);
    const dstInt = ipToInt(packet.dstIp);
    const proto = (packet.protocol || "ip").toLowerCase();
    const trace = [];

    for (const rule of acl.rules) {
      if (rule.kind === "remark") continue;

      let matched = false;
      if (rule.kind === "standard") {
        matched = wildcardMatches(srcInt, rule.src.ipInt, rule.src.wcInt);
      } else {
        // Extended
        const protoOk = rule.proto === "ip" || rule.proto === proto;
        const srcOk = wildcardMatches(srcInt, rule.src.ipInt, rule.src.wcInt);
        const dstOk = wildcardMatches(dstInt, rule.dst.ipInt, rule.dst.wcInt);

        let srcPortOk = true;
        let dstPortOk = true;
        if (rule.srcPort) {
          srcPortOk = (proto === "tcp" || proto === "udp") && matchPortSpec(rule.srcPort, packet.srcPort);
        }
        if (rule.dstPort) {
          dstPortOk = (proto === "tcp" || proto === "udp") && matchPortSpec(rule.dstPort, packet.dstPort);
        }

        let estOk = true;
        if (rule.established) {
          estOk = proto === "tcp" && Boolean(packet.tcpEstablished);
        }

        let icmpOk = true;
        if (rule.icmpType) {
          const pktIcmp = (packet.icmpType || "echo").toLowerCase();
          icmpOk = proto === "icmp" && pktIcmp === rule.icmpType;
        }

        matched = protoOk && srcOk && dstOk && srcPortOk && dstPortOk && estOk && icmpOk;
      }

      trace.push({
        seq: rule.seq,
        raw: rule.raw,
        action: rule.action,
        matched
      });

      if (matched) {
        const logNote = rule.log ? " [SYSLOG: esemény naplózva]" : "";
        return {
          action: rule.action,
          matchedRule: rule,
          reason: `Egyezés a(z) ${rule.seq}. sorral: "${rule.raw}"${logNote}`,
          trace
        };
      }
    }

    return {
      action: "deny",
      matchedRule: null,
      implicitDeny: true,
      reason: acl.type === "standard"
        ? "Egyik sor sem illett -> Implicit 'deny any' eldobta a csomagot!"
        : "Egyik sor sem illett -> Implicit 'deny ip any any' eldobta a csomagot!",
      trace
    };
  }

  // Topology definition matching ACL_Gyakorlo_Kezdo.pkt
  const TOPOLOGY = {
    devices: [
      { id: "PC1_Admin", label: "PC1 (Admin)", ip: "192.168.10.10", subnet: "192.168.10.0/24", router: "R1", iface: "Gi0/0", role: "pc" },
      { id: "PC2_Diak", label: "PC2 (Diák)", ip: "192.168.10.20", subnet: "192.168.10.0/24", router: "R1", iface: "Gi0/0", role: "pc" },
      { id: "PC3_Vendeg", label: "PC3 (Vendég)", ip: "192.168.10.30", subnet: "192.168.10.0/24", router: "R1", iface: "Gi0/0", role: "pc" },
      { id: "PC4_Iroda", label: "PC4 (Iroda)", ip: "192.168.20.10", subnet: "192.168.20.0/24", router: "R1", iface: "Gi0/1", role: "pc" },
      { id: "PC5_Penzugy", label: "PC5 (Pénzügy)", ip: "192.168.20.20", subnet: "192.168.20.0/24", router: "R1", iface: "Gi0/1", role: "pc" },
      { id: "WEB_DNS_SRV", label: "WEB & DNS Szerver", ip: "172.16.10.10", subnet: "172.16.10.0/24", router: "R2", iface: "Gi0/0", role: "server" },
      { id: "FTP_APP_SRV", label: "FTP & Mail Szerver", ip: "172.16.10.20", subnet: "172.16.10.0/24", router: "R2", iface: "Gi0/0", role: "server" },
      { id: "PC6_Kulso", label: "PC6 (Külső Partner)", ip: "203.0.113.10", subnet: "203.0.113.0/24", router: "R2", iface: "Gi0/1", role: "pc" },
      { id: "EXT_WEB_SRV", label: "Külső Web Szerver", ip: "203.0.113.50", subnet: "203.0.113.0/24", router: "R2", iface: "Gi0/1", role: "server" },
      { id: "R1_VTY", label: "R1 Router (VTY/Mgmt)", ip: "192.168.10.1", subnet: "192.168.10.0/24", router: "R1", iface: "VTY", role: "router" },
      { id: "R2_VTY", label: "R2 Router (VTY/Mgmt)", ip: "172.16.10.1", subnet: "172.16.10.0/24", router: "R2", iface: "VTY", role: "router" }
    ],
    subnets: [
      { cidr: "192.168.10.0/24", netInt: ipToInt("192.168.10.0"), maskInt: ipToInt("255.255.255.0"), router: "R1", iface: "Gi0/0" },
      { cidr: "192.168.20.0/24", netInt: ipToInt("192.168.20.0"), maskInt: ipToInt("255.255.255.0"), router: "R1", iface: "Gi0/1" },
      { cidr: "172.16.10.0/24", netInt: ipToInt("172.16.10.0"), maskInt: ipToInt("255.255.255.0"), router: "R2", iface: "Gi0/0" },
      { cidr: "203.0.113.0/24", netInt: ipToInt("203.0.113.0"), maskInt: ipToInt("255.255.255.0"), router: "R2", iface: "Gi0/1" },
      { cidr: "10.0.0.0/30", netInt: ipToInt("10.0.0.0"), maskInt: ipToInt("255.255.255.252"), router: "WAN", iface: "Gi0/2" }
    ],
    routerIps: {
      "192.168.10.1": { router: "R1", iface: "Gi0/0" },
      "192.168.20.1": { router: "R1", iface: "Gi0/1" },
      "10.0.0.1": { router: "R1", iface: "Gi0/2" },
      "172.16.10.1": { router: "R2", iface: "Gi0/0" },
      "203.0.113.1": { router: "R2", iface: "Gi0/1" },
      "10.0.0.2": { router: "R2", iface: "Gi0/2" }
    }
  };

  function locateSubnet(ip) {
    const n = ipToInt(ip);
    for (const sub of TOPOLOGY.subnets) {
      if (((n & sub.maskInt) >>> 0) === sub.netInt) return sub;
    }
    return null;
  }

  function buildPathHops(srcIp, dstIp, protocol, dstPort) {
    const srcSub = locateSubnet(srcIp);
    const dstRouterTarget = TOPOLOGY.routerIps[dstIp];
    const dstSub = locateSubnet(dstIp);

    if (!srcSub) return { error: `A forrás IP (${srcIp}) nem tartozik a topológia egyik alhálózatához sem.` };
    if (!dstSub && !dstRouterTarget) return { error: `A cél IP (${dstIp}) nem tartozik a topológia egyik alhálózatához sem.` };

    const hops = [];
    const srcRouter = srcSub.router === "WAN" ? "R1" : srcSub.router;

    if (dstRouterTarget) {
      // Packet directed to a router itself (e.g., SSH / Telnet / Ping to R1 or R2)
      const targetRouter = dstRouterTarget.router;
      if (srcRouter === targetRouter) {
        hops.push({ router: srcRouter, iface: srcSub.iface, dir: "in" });
      } else {
        hops.push({ router: srcRouter, iface: srcSub.iface, dir: "in" });
        hops.push({ router: srcRouter, iface: "Gi0/2", dir: "out" });
        hops.push({ router: targetRouter, iface: "Gi0/2", dir: "in" });
      }
      if ((protocol === "tcp") && (dstPort === 22 || dstPort === 23)) {
        hops.push({ router: targetRouter, iface: "VTY", dir: "in", isVty: true });
      }
      return { hops };
    }

    const dstRouter = dstSub.router === "WAN" ? "R2" : dstSub.router;

    if (srcRouter === dstRouter && srcSub.iface === dstSub.iface) {
      return { hops: [], sameLan: true };
    }

    if (srcRouter === dstRouter) {
      hops.push({ router: srcRouter, iface: srcSub.iface, dir: "in" });
      hops.push({ router: dstRouter, iface: dstSub.iface, dir: "out" });
    } else {
      hops.push({ router: srcRouter, iface: srcSub.iface, dir: "in" });
      hops.push({ router: srcRouter, iface: "Gi0/2", dir: "out" });
      hops.push({ router: dstRouter, iface: "Gi0/2", dir: "in" });
      hops.push({ router: dstRouter, iface: dstSub.iface, dir: "out" });
    }
    return { hops };
  }

  function simulatePacket(configsByRouter, packet) {
    const proto = (packet.protocol || "ip").toLowerCase();
    const pathRes = buildPathHops(packet.srcIp, packet.dstIp, proto, packet.dstPort);
    if (pathRes.error) {
      return { allowed: false, error: pathRes.error, steps: [] };
    }
    if (pathRes.sameLan) {
      return {
        allowed: true,
        sameLan: true,
        steps: [],
        summary: "A forrás és a cél azonos alhálózatban van – a forgalom nem halad át routeren (Switch továbbítja L2-n)."
      };
    }

    const steps = [];
    for (const hop of pathRes.hops) {
      const cfg = configsByRouter[hop.router];
      if (hop.isVty && cfg && cfg.vty && cfg.vty.transportInput) {
        const ti = cfg.vty.transportInput;
        const reqProto = packet.dstPort === 22 ? "ssh" : packet.dstPort === 23 ? "telnet" : null;
        if (reqProto && !ti.includes("all") && !ti.includes(reqProto)) {
          const step = {
            ...hop,
            aclId: null,
            action: "deny",
            reason: `A VTY 'transport input ${ti.join(" ")}' tiltja a ${reqProto.toUpperCase()} protokollt (% Connection refused).`
          };
          steps.push(step);
          return {
            allowed: false,
            blockedStep: step,
            steps,
            summary: `ELUTASÍTVA: ${hop.router} VTY transport input (${ti.join(" ")}) nem engedi a(z) ${reqProto.toUpperCase()} belépést.`
          };
        }
      }
      let aclId = null;
      if (cfg) {
        if (hop.isVty) {
          aclId = cfg.vty && cfg.vty.in ? cfg.vty.in : null;
        } else if (cfg.interfaces && cfg.interfaces[hop.iface]) {
          aclId = cfg.interfaces[hop.iface][hop.dir] || null;
        }
      }

      if (!aclId) {
        steps.push({
          ...hop,
          aclId: null,
          action: "permit",
          reason: "Nincs ACL hozzárendelve ehhez az interfész-irányhoz – a csomag továbbhalad."
        });
        continue;
      }

      const acl = cfg.acls.get(aclId);
      const evalRes = evaluateAcl(acl, packet);
      const step = {
        ...hop,
        aclId,
        aclType: acl ? acl.type : "unknown",
        ...evalRes
      };
      steps.push(step);

      if (evalRes.action === "deny") {
        return {
          allowed: false,
          blockedStep: step,
          steps,
          summary: `ELDOBOTT csomag: ${hop.router} ${hop.iface} (${hop.dir.toUpperCase()}) – ACL "${aclId}": ${evalRes.reason}`
        };
      }
    }

    return {
      allowed: true,
      steps,
      summary: "ENGEDÉLYEZETT csomag: a forgalom sikeresen eljutott a célhoz."
    };
  }

  function describePort(num) {
    if (num == null) return "-";
    const name = PORT_NAMES_BY_NUM[num];
    return name ? `${num} (${name.toUpperCase()})` : String(num);
  }

  global.AclEngine = {
    PORT_MAP,
    PORT_NAMES_BY_NUM,
    TOPOLOGY,
    isValidIp,
    ipToInt,
    intToIp,
    ipToBinaryOctets,
    wildcardMatches,
    normalizeInterfaceName,
    parseRouterConfig,
    evaluateAcl,
    simulatePacket,
    describePort
  };
})(window);
