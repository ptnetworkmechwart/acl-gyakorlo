/**
 * Cisco IOS ACL Mester – Frontend Application Controller
 */
(function () {
  "use strict";

  const Engine = window.AclEngine;
  const Data = window.AclTasksData;
  const CmdData = window.AclCommandTasks;
  const WsData = window.AclWorksheets;

  const STORAGE_SIM_DONE = "acl_mester_sim_done_v1";
  const STORAGE_CMD_DONE = "acl_mester_cmd_done_v1";
  const STORAGE_WS_DONE = "acl_mester_ws_done_v1";
  const STORAGE_PT_CHECKS = "acl_mester_pt_checks_v1";

  let simDoneSet = new Set(JSON.parse(localStorage.getItem(STORAGE_SIM_DONE) || "[]"));
  let cmdDoneSet = new Set(JSON.parse(localStorage.getItem(STORAGE_CMD_DONE) || "[]"));
  let wsDoneSet = new Set(JSON.parse(localStorage.getItem(STORAGE_WS_DONE) || "[]"));
  let ptChecksMap = JSON.parse(localStorage.getItem(STORAGE_PT_CHECKS) || "{}");

  let activeTaskIdx = 0;
  let activeRouterTab = "R1";
  let lastPacketHighlight = null; // { allowed, blockedRouter, blockedIface, blockedDir, srcIp, dstIp }

  function escapeHtml(str) {
    return String(str)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function updateHeaderProgress() {
    const cmdTotal = CmdData.CMD_BUILDER_TASKS.length;
    const cmdDone = CmdData.CMD_BUILDER_TASKS.filter((t) => cmdDoneSet.has(t.id)).length;
    document.getElementById("cmdProgressCount").textContent = `${cmdDone}/${cmdTotal}`;

    const wsTotal = WsData.WORKSHEET_TASKS.length;
    const wsDone = WsData.WORKSHEET_TASKS.filter((t) => wsDoneSet.has(t.id)).length;
    document.getElementById("wsProgressCount").textContent = `${wsDone}/${wsTotal}`;

    const gradableCount = Data.SIMULATOR_TASKS.filter((t) => t.tests && t.tests.length > 0).length;
    const doneCount = Data.SIMULATOR_TASKS.filter((t) => t.tests && t.tests.length > 0 && simDoneSet.has(t.id)).length;
    document.getElementById("simProgressCount").textContent = `${doneCount}/${gradableCount}`;

    let totalPt = 0;
    let checkedPt = 0;
    Data.PACKET_TRACER_LAB.tasks.forEach((task) => {
      task.checks.forEach((_, idx) => {
        totalPt++;
        if (ptChecksMap[`${task.id}_${idx}`]) checkedPt++;
      });
    });
    const pct = totalPt ? Math.round((checkedPt / totalPt) * 100) : 0;
    document.getElementById("ptProgressCount").textContent = `${pct}%`;
  }

  // ==================== NAVIGATION & MODAL ====================
  function initNavigation() {
    const tabs = document.querySelectorAll(".nav-tab");
    const panels = document.querySelectorAll(".tab-panel");
    tabs.forEach((btn) => {
      btn.addEventListener("click", () => {
        const target = btn.dataset.tab;
        tabs.forEach((t) => t.classList.toggle("active", t === btn));
        panels.forEach((p) => p.classList.toggle("active", p.id === `tab-${target}`));
      });
    });

    const subBtns = document.querySelectorAll(".subnav-btn");
    const subSecs = document.querySelectorAll(".theory-section");
    subBtns.forEach((btn) => {
      btn.addEventListener("click", () => {
        const target = btn.dataset.subtheory;
        subBtns.forEach((b) => b.classList.toggle("active", b === btn));
        subSecs.forEach((s) => s.classList.toggle("active", s.id === `theory-${target}`));
      });
    });

    const modal = document.getElementById("hostModal");
    document.getElementById("btnHostGuide").addEventListener("click", () => modal.classList.add("open"));
    document.getElementById("btnCloseHostModal").addEventListener("click", () => modal.classList.remove("open"));
    modal.addEventListener("click", (e) => {
      if (e.target === modal) modal.classList.remove("open");
    });
  }

  // ==================== 1. THEORY PORT TABLE ====================
  function initPortTable() {
    const tbody = document.getElementById("portTableBody");
    const search = document.getElementById("portSearchInput");

    function render(filter) {
      const q = (filter || "").trim().toLowerCase();
      const rows = Data.PORT_REFERENCE.filter((r) => {
        if (!q) return true;
        return (
          r.port.toLowerCase().includes(q) ||
          r.keyword.toLowerCase().includes(q) ||
          r.proto.toLowerCase().includes(q) ||
          r.desc.toLowerCase().includes(q)
        );
      });
      tbody.innerHTML = rows
        .map(
          (r) => `
        <tr>
          <td><strong>${escapeHtml(r.port)}</strong></td>
          <td><span class="code-inline">${escapeHtml(r.keyword)}</span></td>
          <td><span class="badge ${r.proto.includes("TCP") && r.proto.includes("UDP") ? "badge-purple" : r.proto.includes("TCP") ? "badge-info" : "badge-warn"}">${escapeHtml(r.proto)}</span></td>
          <td>${escapeHtml(r.desc)}</td>
        </tr>`
        )
        .join("");
    }

    render("");
    search.addEventListener("input", () => render(search.value));
  }

  // ==================== 2. WILDCARD LAB ====================
  function initWildcardLab() {
    const slider = document.getElementById("wcCidrSlider");
    const cidrLabel = document.getElementById("wcCidrLabel");
    const ruleIpEl = document.getElementById("wcRuleIp");
    const ruleMaskEl = document.getElementById("wcRuleMask");
    const testIpEl = document.getElementById("wcTestIp");
    const matchBanner = document.getElementById("wcMatchBanner");
    const bitGrid = document.getElementById("wcBitGrid");
    const summaryText = document.getElementById("wcSummaryText");

    function updateVisualizer() {
      const rIp = ruleIpEl.value.trim();
      const rWc = ruleMaskEl.value.trim();
      const tIp = testIpEl.value.trim();

      if (!Engine.isValidIp(rIp) || !Engine.isValidIp(rWc) || !Engine.isValidIp(tIp)) {
        matchBanner.className = "callout warn";
        matchBanner.innerHTML = "Adj meg érvényes IPv4-címeket (pl. <code>192.168.10.0</code>, <code>0.0.0.255</code>, <code>192.168.10.42</code>)!";
        bitGrid.innerHTML = "";
        summaryText.textContent = "";
        return;
      }

      const rOct = Engine.ipToBinaryOctets(rIp);
      const wOct = Engine.ipToBinaryOctets(rWc);
      const tOct = Engine.ipToBinaryOctets(tIp);

      const matches = Engine.wildcardMatches(Engine.ipToInt(tIp), Engine.ipToInt(rIp), Engine.ipToInt(rWc));
      matchBanner.className = `callout ${matches ? "success" : "danger"}`;
      matchBanner.innerHTML = matches
        ? `<strong>✅ ILLESZKEDIK!</strong> A teszt IP (<code>${escapeHtml(tIp)}</code>) beleesik a(z) <code>${escapeHtml(rIp)} ${escapeHtml(rWc)}</code> szabályba.`
        : `<strong>❌ NEM ILLESZKEDIK!</strong> A teszt IP (<code>${escapeHtml(tIp)}</code>) legalább egy <code>0</code>-ás (ellenőrzött) wildcard biten eltér.`;

      let html = "";
      let careBits = 0;
      for (let o = 0; o < 4; o++) {
        let cells = "";
        for (let b = 0; b < 8; b++) {
          const wBit = wOct[o][b];
          const rBit = rOct[o][b];
          const tBit = tOct[o][b];
          let cls = "bit-dontcare";
          if (wBit === "0") {
            careBits++;
            cls = rBit === tBit ? "bit-care" : "bit-mismatch";
          }
          cells += `<div class="bit-cell ${cls}" title="Szabály bit: ${rBit} | Wildcard: ${wBit} | Teszt bit: ${tBit}">${wBit}<br/><span style="font-size:0.66rem;opacity:0.8;">${tBit}</span></div>`;
        }
        html += `
          <div class="octet-box">
            <div class="octet-header">
              <span>${o + 1}. oktett</span>
              <span>WC: ${rWc.split(".")[o]}</span>
            </div>
            <div class="bits-row">${cells}</div>
          </div>`;
      }
      bitGrid.innerHTML = html;

      const dontCareBits = 32 - careBits;
      const addrCount = Math.pow(2, dontCareBits);
      summaryText.innerHTML = `Felső sor a cellákban: <strong>Wildcard bit</strong> (0/1), alsó sor: <strong>Teszt IP bit</strong>. Összesen <strong>${careBits}</strong> ellenőrzött bit és <strong>${dontCareBits}</strong> szabad bit → <strong>${addrCount.toLocaleString("hu-HU")}</strong> IP-címre illeszkedik.`;
    }

    slider.addEventListener("input", () => {
      const cidr = Number(slider.value);
      cidrLabel.textContent = `/${cidr}`;
      const maskInt = cidr === 0 ? 0 : (0xffffffff << (32 - cidr)) >>> 0;
      const wcInt = (~maskInt) >>> 0;
      ruleMaskEl.value = Engine.intToIp(wcInt);
      updateVisualizer();
    });

    document.querySelectorAll(".wc-preset").forEach((btn) => {
      btn.addEventListener("click", () => {
        ruleIpEl.value = btn.dataset.ip;
        ruleMaskEl.value = btn.dataset.wc;
        updateVisualizer();
      });
    });

    [ruleIpEl, ruleMaskEl, testIpEl].forEach((el) => el.addEventListener("input", updateVisualizer));
    updateVisualizer();

    // Wildcard Villámgyakorló
    const challengePool = [
      { prompt: "Add meg a /24 (255.255.255.0) alhálózat wildcard maszkját!", answer: "0.0.0.255" },
      { prompt: "Add meg a /25 (255.255.255.128) alhálózat wildcard maszkját!", answer: "0.0.0.127" },
      { prompt: "Add meg a /26 (255.255.255.192) alhálózat wildcard maszkját!", answer: "0.0.0.63" },
      { prompt: "Add meg a /27 (255.255.255.224) alhálózat wildcard maszkját!", answer: "0.0.0.31" },
      { prompt: "Add meg a /28 (255.255.255.240) alhálózat wildcard maszkját!", answer: "0.0.0.15" },
      { prompt: "Add meg a /29 (255.255.255.248) alhálózat wildcard maszkját!", answer: "0.0.0.7" },
      { prompt: "Add meg a /30 (255.255.255.252) pont-pont link wildcard maszkját!", answer: "0.0.0.3" },
      { prompt: "Add meg a /22 (255.255.252.0) összefoglalt hálózat wildcard maszkját!", answer: "0.0.3.255" },
      { prompt: "Add meg a /16 (255.255.0.0) wildcard maszkját!", answer: "0.0.255.255" },
      { prompt: "Melyik wildcard maszk felel meg a 'host 192.168.1.5' feltételnek?", answer: "0.0.0.0" },
      { prompt: "Melyik wildcard maszk illeszkedik a 192.168.10.0/24 hálózat CSAK páratlan/páros (utolsó bit ellenőrzött) IP-címeire?", answer: "0.0.0.254" }
    ];
    let currentChallenge = challengePool[0];
    const promptEl = document.getElementById("wcChallengePrompt");
    const inputEl = document.getElementById("wcChallengeInput");
    const resEl = document.getElementById("wcChallengeResult");

    function pickNewChallenge() {
      currentChallenge = challengePool[Math.floor(Math.random() * challengePool.length)];
      promptEl.textContent = currentChallenge.prompt;
      inputEl.value = "";
      resEl.innerHTML = "";
    }

    document.getElementById("btnNewWcChallenge").addEventListener("click", pickNewChallenge);
    document.getElementById("btnCheckWcChallenge").addEventListener("click", () => {
      const val = inputEl.value.trim();
      if (val === currentChallenge.answer) {
        resEl.innerHTML = `<div class="callout success"><strong>✅ Helyes!</strong> Pontosan <code>${currentChallenge.answer}</code>.</div>`;
      } else {
        resEl.innerHTML = `<div class="callout danger"><strong>❌ Nem pontos.</strong> A helyes válasz: <code>${currentChallenge.answer}</code>.</div>`;
      }
    });
    pickNewChallenge();
  }

  // ==================== 3. INTERACTIVE SIMULATOR ====================
  function renderTopologySvg(parsedR1, parsedR2, highlight) {
    const svg = document.getElementById("topologySvg");

    function aclBadge(router, iface, dir, x, y) {
      const cfg = router === "R1" ? parsedR1 : parsedR2;
      let id = null;
      if (cfg) {
        if (iface === "VTY") id = cfg.vty && cfg.vty.in;
        else if (cfg.interfaces && cfg.interfaces[iface]) id = cfg.interfaces[iface][dir];
      }
      if (!id) return "";
      const color = dir === "in" ? "#1d4ed8" : "#6d28d9";
      const text = `${dir.toUpperCase()}: ${id}`.slice(0, 14);
      const w = Math.max(54, text.length * 6.4 + 10);
      return `
        <g transform="translate(${x}, ${y})">
          <rect x="0" y="0" width="${w}" height="17" rx="3" fill="${color}" />
          <text x="${w / 2}" y="12" text-anchor="middle" fill="#ffffff" class="acl-badge-svg">${escapeHtml(text)}</text>
        </g>`;
    }

    function linkColor(router, iface) {
      if (!highlight) return "#94a3b8";
      const used = highlight.steps && highlight.steps.some((s) => s.router === router && s.iface === iface);
      if (!used) return "#94a3b8";
      if (highlight.blockedStep && highlight.blockedStep.router === router && highlight.blockedStep.iface === iface) {
        return "#b91c1c";
      }
      return highlight.allowed ? "#15803d" : "#b45309";
    }

    const wanColor = highlight && highlight.steps && highlight.steps.some((s) => s.iface === "Gi0/2")
      ? (highlight.blockedStep && highlight.blockedStep.iface === "Gi0/2" ? "#b91c1c" : (highlight.allowed ? "#15803d" : "#b45309"))
      : "#94a3b8";

    svg.innerHTML = `
      <!-- Subnets -->
      <rect x="10" y="12" width="235" height="160" rx="6" fill="#f8fafc" stroke="#cbd5e1" stroke-dasharray="4 3"/>
      <text x="20" y="29" fill="#334155" font-size="10.5" font-weight="700">LAN1: 192.168.10.0/24</text>

      <rect x="10" y="188" width="235" height="160" rx="6" fill="#f8fafc" stroke="#cbd5e1" stroke-dasharray="4 3"/>
      <text x="20" y="205" fill="#334155" font-size="10.5" font-weight="700">LAN2: 192.168.20.0/24</text>

      <rect x="675" y="12" width="235" height="160" rx="6" fill="#f8fafc" stroke="#cbd5e1" stroke-dasharray="4 3"/>
      <text x="685" y="29" fill="#334155" font-size="10.5" font-weight="700">DMZ: 172.16.10.0/24</text>

      <rect x="675" y="188" width="235" height="160" rx="6" fill="#f8fafc" stroke="#cbd5e1" stroke-dasharray="4 3"/>
      <text x="685" y="205" fill="#334155" font-size="10.5" font-weight="700">Külső: 203.0.113.0/24</text>

      <!-- Links -->
      <line x1="230" y1="95" x2="340" y2="165" stroke="${linkColor("R1", "Gi0/0")}" stroke-width="2"/>
      <line x1="230" y1="265" x2="340" y2="195" stroke="${linkColor("R1", "Gi0/1")}" stroke-width="2"/>
      <line x1="400" y1="180" x2="520" y2="180" stroke="${wanColor}" stroke-width="2.5"/>
      <line x1="580" y1="165" x2="690" y2="95" stroke="${linkColor("R2", "Gi0/0")}" stroke-width="2"/>
      <line x1="580" y1="195" x2="690" y2="265" stroke="${linkColor("R2", "Gi0/1")}" stroke-width="2"/>

      <!-- Link Labels -->
      <text x="292" y="118" fill="#475569" font-size="10" font-family="monospace">Gi0/0 (.1)</text>
      <text x="292" y="246" fill="#475569" font-size="10" font-family="monospace">Gi0/1 (.1)</text>
      <text x="460" y="168" text-anchor="middle" fill="#475569" font-size="10" font-family="monospace">WAN 10.0.0.0/30</text>
      <text x="412" y="196" fill="#64748b" font-size="9" font-family="monospace">Gi0/2 (.1)</text>
      <text x="476" y="196" fill="#64748b" font-size="9" font-family="monospace">(.2) Gi0/2</text>
      <text x="604" y="118" fill="#475569" font-size="10" font-family="monospace">Gi0/0 (.1)</text>
      <text x="604" y="246" fill="#475569" font-size="10" font-family="monospace">Gi0/1 (.1)</text>

      <!-- End Devices LAN1 -->
      <g font-size="10.5" font-family="system-ui, sans-serif">
        <rect x="20" y="42" width="145" height="32" rx="4" fill="#ffffff" stroke="#94a3b8"/>
        <text x="28" y="57" fill="#0f172a" font-weight="700">PC1_Admin</text>
        <text x="28" y="69" fill="#475569" font-family="monospace" font-size="9.5">192.168.10.10</text>

        <rect x="20" y="82" width="145" height="32" rx="4" fill="#ffffff" stroke="#cbd5e1"/>
        <text x="28" y="97" fill="#0f172a" font-weight="700">PC2_Diak</text>
        <text x="28" y="109" fill="#475569" font-family="monospace" font-size="9.5">192.168.10.20</text>

        <rect x="20" y="122" width="145" height="32" rx="4" fill="#ffffff" stroke="#cbd5e1"/>
        <text x="28" y="137" fill="#0f172a" font-weight="700">PC3_Vendeg</text>
        <text x="28" y="149" fill="#475569" font-family="monospace" font-size="9.5">192.168.10.30</text>

        <rect x="182" y="79" width="52" height="32" rx="4" fill="#ffffff" stroke="#64748b"/>
        <text x="208" y="99" text-anchor="middle" fill="#0f172a" font-weight="700">SW1</text>
      </g>

      <!-- End Devices LAN2 -->
      <g font-size="10.5">
        <rect x="20" y="222" width="145" height="34" rx="4" fill="#ffffff" stroke="#cbd5e1"/>
        <text x="28" y="238" fill="#0f172a" font-weight="700">PC4_Iroda</text>
        <text x="28" y="250" fill="#475569" font-family="monospace" font-size="9.5">192.168.20.10</text>

        <rect x="20" y="272" width="145" height="34" rx="4" fill="#ffffff" stroke="#cbd5e1"/>
        <text x="28" y="288" fill="#0f172a" font-weight="700">PC5_Penzugy</text>
        <text x="28" y="300" fill="#475569" font-family="monospace" font-size="9.5">192.168.20.20</text>

        <rect x="182" y="249" width="52" height="32" rx="4" fill="#ffffff" stroke="#64748b"/>
        <text x="208" y="269" text-anchor="middle" fill="#0f172a" font-weight="700">SW2</text>
      </g>

      <!-- End Devices DMZ -->
      <g font-size="10.5">
        <rect x="686" y="79" width="52" height="32" rx="4" fill="#ffffff" stroke="#64748b"/>
        <text x="712" y="99" text-anchor="middle" fill="#0f172a" font-weight="700">SW3</text>

        <rect x="752" y="45" width="148" height="44" rx="4" fill="#ffffff" stroke="#94a3b8"/>
        <text x="760" y="61" fill="#0f172a" font-weight="700">WEB_DNS_SRV</text>
        <text x="760" y="73" fill="#475569" font-family="monospace" font-size="9.5">172.16.10.10</text>
        <text x="760" y="84" fill="#64748b" font-size="8.5">HTTP 80, HTTPS 443, DNS 53</text>

        <rect x="752" y="102" width="148" height="44" rx="4" fill="#ffffff" stroke="#94a3b8"/>
        <text x="760" y="118" fill="#0f172a" font-weight="700">FTP_APP_SRV</text>
        <text x="760" y="130" fill="#475569" font-family="monospace" font-size="9.5">172.16.10.20</text>
        <text x="760" y="141" fill="#64748b" font-size="8.5">FTP 20/21, SMTP 25, TFTP 69</text>
      </g>

      <!-- End Devices Kulso -->
      <g font-size="10.5">
        <rect x="686" y="249" width="52" height="32" rx="4" fill="#ffffff" stroke="#64748b"/>
        <text x="712" y="269" text-anchor="middle" fill="#0f172a" font-weight="700">SW4</text>

        <rect x="752" y="220" width="148" height="36" rx="4" fill="#ffffff" stroke="#cbd5e1"/>
        <text x="760" y="236" fill="#0f172a" font-weight="700">PC6_Kulso</text>
        <text x="760" y="249" fill="#475569" font-family="monospace" font-size="9.5">203.0.113.10</text>

        <rect x="752" y="274" width="148" height="40" rx="4" fill="#ffffff" stroke="#94a3b8"/>
        <text x="760" y="290" fill="#0f172a" font-weight="700">EXT_WEB_SRV</text>
        <text x="760" y="302" fill="#475569" font-family="monospace" font-size="9.5">203.0.113.50 (80/443)</text>
      </g>

      <!-- Routers -->
      <g>
        <circle cx="370" cy="180" r="28" fill="#ffffff" stroke="#0f172a" stroke-width="1.8"/>
        <text x="370" y="177" text-anchor="middle" fill="#0f172a" font-weight="700" font-size="13">R1</text>
        <text x="370" y="191" text-anchor="middle" fill="#64748b" font-size="9">2911</text>

        <circle cx="550" cy="180" r="28" fill="#ffffff" stroke="#0f172a" stroke-width="1.8"/>
        <text x="550" y="177" text-anchor="middle" fill="#0f172a" font-weight="700" font-size="13">R2</text>
        <text x="550" y="191" text-anchor="middle" fill="#64748b" font-size="9">2911</text>
      </g>

      <!-- Active ACL Badges -->
      ${aclBadge("R1", "Gi0/0", "in", 242, 70)}
      ${aclBadge("R1", "Gi0/0", "out", 242, 90)}
      ${aclBadge("R1", "Gi0/1", "in", 242, 250)}
      ${aclBadge("R1", "Gi0/1", "out", 242, 270)}
      ${aclBadge("R1", "Gi0/2", "in", 390, 128)}
      ${aclBadge("R1", "Gi0/2", "out", 390, 148)}
      ${aclBadge("R1", "VTY", "in", 336, 215)}

      ${aclBadge("R2", "Gi0/0", "in", 595, 70)}
      ${aclBadge("R2", "Gi0/0", "out", 595, 90)}
      ${aclBadge("R2", "Gi0/1", "in", 595, 250)}
      ${aclBadge("R2", "Gi0/1", "out", 595, 270)}
      ${aclBadge("R2", "Gi0/2", "in", 480, 128)}
      ${aclBadge("R2", "Gi0/2", "out", 480, 148)}
      ${aclBadge("R2", "VTY", "in", 516, 215)}
    `;
  }

  function initSimulator() {
    const taskListEl = document.getElementById("simTaskList");
    const edR1 = document.getElementById("cliEditorR1");
    const edR2 = document.getElementById("cliEditorR2");
    const parseFbEl = document.getElementById("cliParseFeedback");
    const testResEl = document.getElementById("taskTestResults");
    const hintsBox = document.getElementById("simHintsBox");
    const traceEl = document.getElementById("customPacketTrace");

    // Populate Packet Crafter devices
    const srcSel = document.getElementById("pktSrcSelect");
    const dstSel = document.getElementById("pktDstSelect");
    const nonRouterDevs = Engine.TOPOLOGY.devices.filter((d) => d.role !== "router");
    srcSel.innerHTML = nonRouterDevs.map((d) => `<option value="${d.ip}">${escapeHtml(d.label)} (${d.ip})</option>`).join("");
    dstSel.innerHTML = Engine.TOPOLOGY.devices.map((d) => `<option value="${d.ip}">${escapeHtml(d.label)} (${d.ip})</option>`).join("");
    dstSel.value = "172.16.10.10";

    const protoSel = document.getElementById("pktProtoSelect");
    const portWrap = document.getElementById("pktPortWrap");
    const srcPortWrap = document.getElementById("pktSrcPortWrap");
    const icmpWrap = document.getElementById("pktIcmpWrap");
    const portPreset = document.getElementById("pktPortPreset");
    const dstPortInput = document.getElementById("pktDstPort");

    protoSel.addEventListener("change", () => {
      const p = protoSel.value;
      const isPortProto = p === "tcp" || p === "udp";
      portWrap.classList.toggle("hidden", !isPortProto);
      srcPortWrap.classList.toggle("hidden", !isPortProto);
      icmpWrap.classList.toggle("hidden", p !== "icmp");
    });
    portPreset.addEventListener("change", () => {
      if (portPreset.value) dstPortInput.value = portPreset.value;
    });

    function renderTaskList() {
      taskListEl.innerHTML = Data.SIMULATOR_TASKS.map((t, idx) => {
        const isDone = simDoneSet.has(t.id);
        return `
          <button type="button" class="task-item ${idx === activeTaskIdx ? "active" : ""} ${isDone ? "done" : ""}" data-idx="${idx}">
            <div class="task-item-meta">
              <span class="badge ${t.category.includes("Standard") ? "badge-info" : t.category.includes("Extended") ? "badge-purple" : t.category.includes("Hiba") ? "badge-warn" : "badge-success"}">${escapeHtml(t.category)}</span>
              <span>${isDone ? "✅" : ""}</span>
            </div>
            <div class="task-item-title">${escapeHtml(t.title)}</div>
          </button>`;
      }).join("");

      taskListEl.querySelectorAll(".task-item").forEach((btn) => {
        btn.addEventListener("click", () => loadTask(Number(btn.dataset.idx)));
      });
    }

    function parseBothRouters() {
      const p1 = Engine.parseRouterConfig(edR1.value);
      const p2 = Engine.parseRouterConfig(edR2.value);

      const msgs = [];
      p1.errors.forEach((e) => msgs.push(`<div class="callout danger"><strong>R1 Hiba:</strong> ${escapeHtml(e)}</div>`));
      p2.errors.forEach((e) => msgs.push(`<div class="callout danger"><strong>R2 Hiba:</strong> ${escapeHtml(e)}</div>`));
      p1.warnings.forEach((w) => msgs.push(`<div class="callout warn"><strong>R1 Figyelmeztetés:</strong> ${escapeHtml(w)}</div>`));
      p2.warnings.forEach((w) => msgs.push(`<div class="callout warn"><strong>R2 Figyelmeztetés:</strong> ${escapeHtml(w)}</div>`));

      parseFbEl.innerHTML = msgs.join("");
      renderTopologySvg(p1, p2, lastPacketHighlight);
      return { R1: p1, R2: p2 };
    }

    function loadTask(idx) {
      activeTaskIdx = idx;
      lastPacketHighlight = null;
      const t = Data.SIMULATOR_TASKS[idx];
      document.getElementById("simTaskCat").textContent = t.category;
      document.getElementById("simTaskDiff").textContent = t.difficulty;
      document.getElementById("simTaskTitle").textContent = t.title;
      document.getElementById("simTaskGoal").textContent = t.goal;
      hintsBox.classList.add("hidden");
      hintsBox.innerHTML = t.hints.map((h) => `• ${escapeHtml(h)}`).join("<br/>");
      edR1.value = t.starterR1 || "";
      edR2.value = t.starterR2 || "";
      testResEl.innerHTML = "";
      traceEl.innerHTML = "";

      const isSandbox = t.tests.length === 0;
      document.getElementById("btnRunTaskTests").classList.toggle("hidden", isSandbox);
      document.getElementById("btnShowSolution").classList.toggle("hidden", isSandbox);

      renderTaskList();
      parseBothRouters();
    }

    // Router editor tabs
    document.querySelectorAll(".router-tab").forEach((btn) => {
      btn.addEventListener("click", () => {
        activeRouterTab = btn.dataset.router;
        document.querySelectorAll(".router-tab").forEach((b) => b.classList.toggle("active", b === btn));
        edR1.classList.toggle("hidden", activeRouterTab !== "R1");
        edR2.classList.toggle("hidden", activeRouterTab !== "R2");
      });
    });

    [edR1, edR2].forEach((ed) => ed.addEventListener("input", () => {
      lastPacketHighlight = null;
      parseBothRouters();
    }));

    // Snippets
    document.querySelectorAll(".cli-snippet").forEach((btn) => {
      btn.addEventListener("click", () => {
        const targetEd = activeRouterTab === "R1" ? edR1 : edR2;
        const prefix = targetEd.value.trim() ? "\n" : "";
        targetEd.value += prefix + btn.dataset.snip + "\n";
        parseBothRouters();
      });
    });

    document.getElementById("btnToggleHints").addEventListener("click", () => {
      hintsBox.classList.toggle("hidden");
    });

    document.getElementById("btnResetTask").addEventListener("click", () => loadTask(activeTaskIdx));

    document.getElementById("btnShowSolution").addEventListener("click", () => {
      const t = Data.SIMULATOR_TASKS[activeTaskIdx];
      if (!confirm("Biztosan betöltöd a minta megoldást R1 és R2 szerkesztőjébe?")) return;
      edR1.value = t.solutionR1 || "! Nincs szükség ACL-re ezen a routeren";
      edR2.value = t.solutionR2 || "! Nincs szükség ACL-re ezen a routeren";
      parseBothRouters();
    });

    function checkPlacementRule(parsedMap, placement) {
      if (!placement) return { ok: true };
      const cfg = parsedMap[placement.router];
      let aclRef = null;
      if (placement.vty) {
        aclRef = cfg.vty ? cfg.vty[placement.vty] : null;
        if (!aclRef) {
          return { ok: false, msg: `Elhelyezési hiba: ${placement.router} line vty 0 4 alá nincs bekötve 'access-class ... ${placement.vty}'!` };
        }
      } else {
        aclRef = cfg.interfaces[placement.iface] ? cfg.interfaces[placement.iface][placement.dir] : null;
        if (!aclRef) {
          return {
            ok: false,
            msg: `Elhelyezési figyelmeztetés: A legjobb gyakorlat szerint ezt az ACL-t a(z) ${placement.router} ${placement.iface} interfész ${placement.dir.toUpperCase()} irányába kell elhelyezni!`
          };
        }
      }
      const acl = cfg.acls.get(aclRef);
      if (!acl) return { ok: false, msg: `A hivatkozott "${aclRef}" ACL nincs definiálva.` };
      if (placement.aclType && acl.type !== placement.aclType) {
        return { ok: false, msg: `A feladat ${placement.aclType.toUpperCase()} ACL-t kért, de "${aclRef}" típusa: ${acl.type.toUpperCase()}.` };
      }
      if (placement.aclMode === "numbered" && !/^\d+$/.test(acl.id)) {
        return { ok: false, msg: `A feladat SZÁMOZOTT ACL-t kért, de nevezettet (${acl.id}) adtál meg.` };
      }
      if (placement.aclName && acl.id !== placement.aclName) {
        return { ok: false, msg: `A feladat a(z) "${placement.aclName}" nevet kérte (kapott: "${acl.id}").` };
      }
      return { ok: true };
    }

    document.getElementById("btnRunTaskTests").addEventListener("click", () => {
      const t = Data.SIMULATOR_TASKS[activeTaskIdx];
      const parsed = parseBothRouters();
      if (parsed.R1.errors.length || parsed.R2.errors.length) {
        testResEl.innerHTML = `<div class="callout danger">Először javítsd a fenti szintaktikai hibákat!</div>`;
        return;
      }

      let passedCount = 0;
      const rowsHtml = t.tests.map((test) => {
        const sim = Engine.simulatePacket(parsed, test.packet);
        const actual = sim.allowed ? "permit" : "deny";
        const ok = actual === test.expect;
        if (ok) passedCount++;
        return `
          <tr>
            <td>${ok ? "✅" : "❌"}</td>
            <td>${escapeHtml(test.desc)}</td>
            <td><span class="badge ${test.expect === "permit" ? "badge-success" : "badge-danger"}">${test.expect.toUpperCase()}</span></td>
            <td><span class="badge ${actual === "permit" ? "badge-success" : "badge-danger"}">${actual.toUpperCase()}</span></td>
            <td style="font-size:0.8rem; color:var(--text-muted);">${escapeHtml(sim.summary)}</td>
          </tr>`;
      }).join("");

      const placementCheck = checkPlacementRule(parsed, t.expectedPlacement);
      const allPassed = passedCount === t.tests.length && placementCheck.ok;

      if (allPassed) {
        simDoneSet.add(t.id);
        localStorage.setItem(STORAGE_SIM_DONE, JSON.stringify(Array.from(simDoneSet)));
        updateHeaderProgress();
        renderTaskList();
      }

      const banner = allPassed
        ? `<div class="callout success"><strong>🎉 GRATULÁLOK! Minden teszt (${passedCount}/${t.tests.length}) és az elhelyezési szabály is sikeres!</strong></div>`
        : `<div class="callout ${placementCheck.ok ? "warn" : "danger"}">
            <strong>Eredmény: ${passedCount}/${t.tests.length} forgalmi teszt sikeres.</strong>
            ${placementCheck.ok ? "" : `<br/>⚠️ ${escapeHtml(placementCheck.msg)}`}
           </div>`;

      testResEl.innerHTML = `
        ${banner}
        <div class="table-wrap">
          <table>
            <thead>
              <tr><th></th><th>Tesztforgalom</th><th>Elvárt</th><th>Kapott</th><th>Részletes ok</th></tr>
            </thead>
            <tbody>${rowsHtml}</tbody>
          </table>
        </div>`;
    });

    // Custom packet crafter
    document.getElementById("btnSendCustomPacket").addEventListener("click", () => {
      const parsed = parseBothRouters();
      const proto = protoSel.value;
      const packet = {
        srcIp: srcSel.value,
        dstIp: dstSel.value,
        protocol: proto,
        srcPort: proto === "tcp" || proto === "udp" ? Number(document.getElementById("pktSrcPort").value) : null,
        dstPort: proto === "tcp" || proto === "udp" ? Number(dstPortInput.value) : null,
        tcpEstablished: proto === "tcp" && document.getElementById("pktTcpEst").checked,
        icmpType: proto === "icmp" ? document.getElementById("pktIcmpType").value : null
      };

      const sim = Engine.simulatePacket(parsed, packet);
      lastPacketHighlight = sim;
      renderTopologySvg(parsed.R1, parsed.R2, sim);

      if (sim.error) {
        traceEl.innerHTML = `<div class="callout danger">${escapeHtml(sim.error)}</div>`;
        return;
      }

      const stepsHtml = sim.steps.map((st, idx) => {
        const cls = st.action === "permit" ? "permit" : "deny";
        const ruleList = (st.trace || []).map((r) =>
          `<li class="${r.matched ? "rule-hit" : ""}">[${r.seq || "-"}] ${escapeHtml(r.raw)} ${r.matched ? `← TALÁLAT (${r.action.toUpperCase()})` : "— nem illik"}</li>`
        ).join("");
        return `
          <div class="trace-step ${cls}">
            <div style="display:flex; justify-content:space-between; align-items:center; gap:8px;">
              <strong>${idx + 1}. lépés: ${escapeHtml(st.router)} ${escapeHtml(st.iface)} (${escapeHtml(st.dir.toUpperCase())})</strong>
              <span class="badge ${cls === "permit" ? "badge-success" : "badge-danger"}">${st.action.toUpperCase()}</span>
            </div>
            <div style="font-size:0.84rem; color:var(--text-muted); margin-top:4px;">
              ${st.aclId ? `ACL: <span class="code-inline">${escapeHtml(st.aclId)}</span> (${escapeHtml(st.aclType)}) • ` : ""}${escapeHtml(st.reason)}
            </div>
            ${ruleList ? `<ul class="rule-trace-list">${ruleList}</ul>` : ""}
          </div>`;
      }).join("");

      traceEl.innerHTML = `
        <div class="callout ${sim.allowed ? "success" : "danger"}">
          <strong>${sim.allowed ? "✅ CSOMAG ÁTENGEDVE" : "🛑 CSOMAG ELDOBOTT"}</strong><br/>
          ${escapeHtml(sim.summary)}
        </div>
        ${stepsHtml}`;
    });

    loadTask(0);
  }

  // ==================== 4. QUIZ GENERATOR ====================
  function initQuiz() {
    const filterEl = document.getElementById("quizCategoryFilter");
    const container = document.getElementById("quizContainer");

    function startQuiz() {
      const all = Data.generateDynamicQuestions();
      const cat = filterEl.value;
      const filtered = cat === "ALL" ? all : all.filter((q) => q.category === cat);
      const selected = filtered.sort(() => Math.random() - 0.5).slice(0, 10);

      let score = 0;
      let answered = 0;

      container.innerHTML = `
        <div class="card" id="quizScoreBanner">
          <strong>Haladás:</strong> <span id="qProg">0 / ${selected.length}</span> •
          <strong>Pontszám:</strong> <span id="qScore" style="color:var(--success);">0</span>
        </div>
        ${selected.map((q, qi) => `
          <div class="card" id="qCard-${qi}">
            <span class="badge badge-info">${escapeHtml(q.category)}</span>
            <h3 style="white-space:pre-line; margin-top:8px;">${qi + 1}. ${escapeHtml(q.q)}</h3>
            <div class="quiz-options">
              ${q.options.map((opt, oi) => `<button type="button" class="quiz-option" data-qi="${qi}" data-oi="${oi}">${escapeHtml(opt)}</button>`).join("")}
            </div>
            <div id="qExplain-${qi}" class="hidden"></div>
          </div>
        `).join("")}`;

      container.querySelectorAll(".quiz-option").forEach((btn) => {
        btn.addEventListener("click", () => {
          const qi = Number(btn.dataset.qi);
          const oi = Number(btn.dataset.oi);
          const q = selected[qi];
          const card = document.getElementById(`qCard-${qi}`);
          const allBtns = card.querySelectorAll(".quiz-option");
          if (allBtns[0].disabled) return;

          answered++;
          const isCorrect = oi === q.correct;
          if (isCorrect) score++;

          allBtns.forEach((b, idx) => {
            b.disabled = true;
            if (idx === q.correct) b.classList.add("correct");
            else if (idx === oi && !isCorrect) b.classList.add("wrong");
          });

          const exp = document.getElementById(`qExplain-${qi}`);
          exp.className = `callout ${isCorrect ? "success" : "danger"}`;
          exp.innerHTML = `<strong>${isCorrect ? "✅ Helyes!" : "❌ Hibás válasz."}</strong> ${escapeHtml(q.explain)}`;

          document.getElementById("qProg").textContent = `${answered} / ${selected.length}`;
          document.getElementById("qScore").textContent = `${score} (${Math.round((score / answered) * 100)}%)`;
        });
      });
    }

    document.getElementById("btnStartQuiz").addEventListener("click", startQuiz);
    startQuiz();
  }

  // ==================== 5. PACKET TRACER LAB ====================
  function initPacketTracerTab() {
    const lab = Data.PACKET_TRACER_LAB;
    document.getElementById("ptTitle").textContent = lab.title;

    document.getElementById("ptDeviceTable").innerHTML = lab.setupSummary
      .map(
        (d) => `
      <tr>
        <td><strong>${escapeHtml(d.device)}</strong></td>
        <td><code>${escapeHtml(d.interfaces)}</code></td>
        <td>${escapeHtml(d.extra)}</td>
      </tr>`
      )
      .join("");

    const tasksEl = document.getElementById("ptTasksContainer");
    tasksEl.innerHTML = lab.tasks
      .map(
        (t) => `
      <div class="card" style="background:var(--bg-elev);">
        <div style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:8px;">
          <h4 style="margin:0; color:var(--primary);">${escapeHtml(t.title)}</h4>
          <span class="code-inline">Ellenőrzés: ${escapeHtml(t.verifyCmd)}</span>
        </div>
        <p style="white-space:pre-line; margin:8px 0;">${escapeHtml(t.desc)}</p>
        ${t.checks
          .map((chk, idx) => {
            const key = `${t.id}_${idx}`;
            const checked = ptChecksMap[key] ? "checked" : "";
            return `
            <label class="pt-check-item">
              <input type="checkbox" class="pt-chk" data-key="${key}" ${checked} />
              <span>${escapeHtml(chk)}</span>
            </label>`;
          })
          .join("")}
      </div>`
      )
      .join("");

    tasksEl.querySelectorAll(".pt-chk").forEach((cb) => {
      cb.addEventListener("change", () => {
        ptChecksMap[cb.dataset.key] = cb.checked;
        localStorage.setItem(STORAGE_PT_CHECKS, JSON.stringify(ptChecksMap));
        updateHeaderProgress();
      });
    });

    document.getElementById("ptSolR1").textContent = lab.solutions.r1;
    document.getElementById("ptSolR2").textContent = lab.solutions.r2;

    document.getElementById("btnTogglePtSolution").addEventListener("click", () => {
      document.getElementById("ptSolutionBox").classList.toggle("hidden");
    });

    document.querySelectorAll(".copy-btn").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const txt = document.getElementById(btn.dataset.target).textContent;
        try {
          await navigator.clipboard.writeText(txt);
          const orig = btn.textContent;
          btn.textContent = "✅ Másolva!";
          setTimeout(() => (btn.textContent = orig), 1500);
        } catch (_err) {
          alert("Jelöld ki és másold Ctrl+C / Cmd+C-vel!");
        }
      });
    });
  }

  // ==================== 3. COMMAND BUILDER (32 TASKS) ====================
  function initCommandBuilder() {
    const filterEl = document.getElementById("cmdGroupFilter");
    const listEl = document.getElementById("cmdTaskList");
    const editorEl = document.getElementById("cmdEditor");
    const chipsBar = document.getElementById("cmdChipsBar");
    const fbBox = document.getElementById("cmdFeedbackBox");

    let filteredTasks = CmdData.CMD_BUILDER_TASKS;
    let currentIdx = 0;

    function renderList() {
      const grp = filterEl.value;
      filteredTasks = grp === "ALL"
        ? CmdData.CMD_BUILDER_TASKS
        : CmdData.CMD_BUILDER_TASKS.filter((t) => t.group === grp);
      if (currentIdx >= filteredTasks.length) currentIdx = 0;

      listEl.innerHTML = filteredTasks.map((t, i) => {
        const done = cmdDoneSet.has(t.id);
        return `
          <button type="button" class="task-item ${i === currentIdx ? "active" : ""} ${done ? "done" : ""}" data-ci="${i}">
            <div class="task-item-meta">
              <span class="badge ${t.group.includes("Standard") ? "badge-info" : t.group.includes("VTY") ? "badge-warn" : t.group.includes("Hiba") ? "badge-danger" : "badge-purple"}">${escapeHtml(t.group)}</span>
              <span>${done ? "OK" : ""}</span>
            </div>
            <div class="task-item-title">${escapeHtml(t.title)}</div>
          </button>`;
      }).join("");

      listEl.querySelectorAll(".task-item").forEach((btn) => {
        btn.addEventListener("click", () => loadCmdTask(Number(btn.dataset.ci)));
      });
    }

    function loadCmdTask(idx) {
      if (filteredTasks.length === 0) return;
      currentIdx = Math.max(0, Math.min(idx, filteredTasks.length - 1));
      const t = filteredTasks[currentIdx];
      document.getElementById("cmdTaskGroup").textContent = t.group;
      document.getElementById("cmdTaskTitle").textContent = t.title;
      document.getElementById("cmdTaskPrompt").textContent = t.prompt;
      editorEl.value = t.starter || "";
      fbBox.innerHTML = "";

      chipsBar.innerHTML = (t.chips || [])
        .map((ch) => `<button type="button" class="snippet-btn cmd-chip" data-chip="${escapeHtml(ch)}">${escapeHtml(ch)}</button>`)
        .join("");

      chipsBar.querySelectorAll(".cmd-chip").forEach((btn) => {
        btn.addEventListener("click", () => {
          const val = btn.dataset.chip;
          const cur = editorEl.value;
          const sep = cur && !cur.endsWith("\n") && !cur.endsWith(" ") ? " " : "";
          editorEl.value = cur + sep + val;
          editorEl.focus();
        });
      });

      renderList();
    }

    document.getElementById("btnCmdCheck").addEventListener("click", () => {
      const t = filteredTasks[currentIdx];
      const res = CmdData.evaluateCommandTask(t, editorEl.value);

      if (res.ok) {
        cmdDoneSet.add(t.id);
        localStorage.setItem(STORAGE_CMD_DONE, JSON.stringify(Array.from(cmdDoneSet)));
        updateHeaderProgress();
        renderList();
      }

      const issuesHtml = res.issues.length
        ? `<div class="callout danger"><strong>Talált hibák (${res.issues.length}):</strong><ul style="margin:6px 0 0; padding-left:18px;">${res.issues.map((m) => `<li>${escapeHtml(m)}</li>`).join("")}</ul></div>`
        : `<div class="callout success"><strong>Helyes megoldás!</strong> Minden parancssor, interfész/irány és forgalmi teszt (${res.passedTests}/${res.totalTests}) hibátlanul teljesült.</div>`;

      const warnHtml = (res.warnings || []).length
        ? `<div class="callout warn"><strong>Megjegyzések:</strong><ul style="margin:6px 0 0; padding-left:18px;">${res.warnings.map((w) => `<li>${escapeHtml(w)}</li>`).join("")}</ul></div>`
        : "";

      const tableHtml = res.testResults.length
        ? `<div class="table-wrap" style="margin-top:10px;">
            <table>
              <thead><tr><th>Állapot</th><th>Teszt eset</th><th>Elvárt</th><th>Kapott</th><th>Kiértékelés</th></tr></thead>
              <tbody>
                ${res.testResults.map((r) => `
                  <tr>
                    <td><span class="badge ${r.ok ? "badge-success" : "badge-danger"}">${r.ok ? "OK" : "HIBA"}</span></td>
                    <td>${escapeHtml(r.desc)}</td>
                    <td>${r.expect.toUpperCase()}</td>
                    <td>${r.actual.toUpperCase()}</td>
                    <td style="font-size:0.8rem; color:var(--text-muted);">${escapeHtml(r.reason)}</td>
                  </tr>`).join("")}
              </tbody>
            </table>
          </div>`
        : "";

      fbBox.innerHTML = issuesHtml + warnHtml + tableHtml;
    });

    document.getElementById("btnCmdReset").addEventListener("click", () => loadCmdTask(currentIdx));
    document.getElementById("btnCmdShowSol").addEventListener("click", () => {
      const t = filteredTasks[currentIdx];
      editorEl.value = t.sampleSolution;
      fbBox.innerHTML = `<div class="callout">Minta megoldás betöltve. Kattints a „Parancs ellenőrzése” gombra a teszteléshez!</div>`;
    });
    document.getElementById("btnCmdPrev").addEventListener("click", () => {
      if (currentIdx > 0) loadCmdTask(currentIdx - 1);
    });
    document.getElementById("btnCmdNext").addEventListener("click", () => {
      if (currentIdx < filteredTasks.length - 1) loadCmdTask(currentIdx + 1);
    });
    filterEl.addEventListener("change", () => {
      currentIdx = 0;
      renderList();
      loadCmdTask(0);
    });

    renderList();
    loadCmdTask(0);
  }

  // ==================== 4. WORKSHEETS (PDF + NEW TOPOLOGIES) ====================
  function initWorksheets() {
    const filterEl = document.getElementById("wsFilter");
    const listEl = document.getElementById("wsTaskList");
    const editorEl = document.getElementById("wsEditor");
    const fbBox = document.getElementById("wsFeedbackBox");

    let filtered = WsData.WORKSHEET_TASKS;
    let currentIdx = 0;

    function getFiltered() {
      const f = filterEl.value;
      if (f === "PDF") return WsData.WORKSHEET_TASKS.filter((t) => t.id.startsWith("ws-pdf-"));
      if (f === "STD") return WsData.WORKSHEET_TASKS.filter((t) => t.id.startsWith("ws-std-"));
      if (f === "EXT") return WsData.WORKSHEET_TASKS.filter((t) => t.id.startsWith("ws-ext-"));
      return WsData.WORKSHEET_TASKS;
    }

    function renderList() {
      filtered = getFiltered();
      if (currentIdx >= filtered.length) currentIdx = 0;
      listEl.innerHTML = filtered.map((t, i) => {
        const done = wsDoneSet.has(t.id);
        return `
          <button type="button" class="task-item ${i === currentIdx ? "active" : ""} ${done ? "done" : ""}" data-wi="${i}">
            <div class="task-item-meta">
              <span class="badge ${t.typeLabel.includes("Standard") ? "badge-info" : "badge-purple"}">${escapeHtml(t.source)}</span>
              <span>${done ? "OK" : ""}</span>
            </div>
            <div class="task-item-title">${escapeHtml(t.title)}</div>
          </button>`;
      }).join("");

      listEl.querySelectorAll(".task-item").forEach((btn) => {
        btn.addEventListener("click", () => loadWs(Number(btn.dataset.wi)));
      });
    }

    function loadWs(idx) {
      if (filtered.length === 0) return;
      currentIdx = Math.max(0, Math.min(idx, filtered.length - 1));
      const t = filtered[currentIdx];
      document.getElementById("wsTaskSource").textContent = t.source;
      document.getElementById("wsTaskType").textContent = t.typeLabel;
      document.getElementById("wsTaskTitle").textContent = t.title;
      document.getElementById("wsTaskPrompt").textContent = t.prompt;
      document.getElementById("wsNetInfo").innerHTML = t.networkInfo.map((n) => `<li>${escapeHtml(n)}</li>`).join("");
      document.getElementById("wsTopologySvg").innerHTML = t.svg;
      editorEl.value = "";
      fbBox.innerHTML = "";
      renderList();
    }

    document.getElementById("btnWsCheck").addEventListener("click", () => {
      const t = filtered[currentIdx];
      const res = WsData.evaluateWorksheetTask(t, editorEl.value);

      if (res.ok) {
        wsDoneSet.add(t.id);
        localStorage.setItem(STORAGE_WS_DONE, JSON.stringify(Array.from(wsDoneSet)));
        updateHeaderProgress();
        renderList();
      }

      const issuesHtml = res.issues.length
        ? `<div class="callout danger"><strong>Talált hibák (${res.issues.length}):</strong><ul style="margin:6px 0 0; padding-left:18px;">${res.issues.map((m) => `<li>${escapeHtml(m)}</li>`).join("")}</ul></div>`
        : `<div class="callout success"><strong>Helyes megoldás!</strong> A feladatlap minden része és forgalmi tesztje sikeres.</div>`;

      const warnHtml = (res.warnings || []).length
        ? `<div class="callout warn"><strong>Megjegyzések:</strong><ul style="margin:6px 0 0; padding-left:18px;">${res.warnings.map((w) => `<li>${escapeHtml(w)}</li>`).join("")}</ul></div>`
        : "";

      const partsHtml = res.partResults.map((pr) => `
        <div style="margin-top:10px;">
          <strong>${escapeHtml(pr.label)} (${pr.passed}/${pr.total})</strong>
          <div class="table-wrap" style="margin-top:4px;">
            <table>
              <thead><tr><th>Állapot</th><th>Teszt</th><th>Elvárt</th><th>Kapott</th><th>Indoklás</th></tr></thead>
              <tbody>
                ${pr.testsOut.map((r) => `
                  <tr>
                    <td><span class="badge ${r.ok ? "badge-success" : "badge-danger"}">${r.ok ? "OK" : "HIBA"}</span></td>
                    <td>${escapeHtml(r.desc)}</td>
                    <td>${r.expect.toUpperCase()}</td>
                    <td>${r.actual.toUpperCase()}</td>
                    <td style="font-size:0.8rem; color:var(--text-muted);">${escapeHtml(r.reason)}</td>
                  </tr>`).join("")}
              </tbody>
            </table>
          </div>
        </div>`).join("");

      fbBox.innerHTML = issuesHtml + warnHtml + partsHtml;
    });

    document.getElementById("btnWsReset").addEventListener("click", () => loadWs(currentIdx));
    document.getElementById("btnWsShowSol").addEventListener("click", () => {
      const t = filtered[currentIdx];
      editorEl.value = t.sampleSolution;
      fbBox.innerHTML = `<div class="callout">Minta megoldás betöltve. Kattints a „Feladat ellenőrzése” gombra!</div>`;
    });
    document.getElementById("btnWsPrev").addEventListener("click", () => {
      if (currentIdx > 0) loadWs(currentIdx - 1);
    });
    document.getElementById("btnWsNext").addEventListener("click", () => {
      if (currentIdx < filtered.length - 1) loadWs(currentIdx + 1);
    });
    filterEl.addEventListener("change", () => {
      currentIdx = 0;
      renderList();
      loadWs(0);
    });

    renderList();
    loadWs(0);
  }

  // ==================== BOOT ====================
  document.addEventListener("DOMContentLoaded", () => {
    initNavigation();
    initPortTable();
    initWildcardLab();
    initCommandBuilder();
    initWorksheets();
    initSimulator();
    initQuiz();
    initPacketTracerTab();
    updateHeaderProgress();
  });
})();
