"use strict";

(() => {
  const $ = (sel) => document.querySelector(sel);
  const $$ = (sel) => Array.from(document.querySelectorAll(sel));

  const esc = (s) =>
    String(s ?? "").replace(/[&<>"']/g, (c) => ({
      "&": "&amp;",
      "<": "&lt;",
      ">": "&gt;",
      '"': "&quot;",
      "'": "&#39;",
    }[c]));

  const fmtTime = (iso) => {
    if (!iso) return "—";
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return "—";
    return d.toLocaleTimeString([], { hour12: false, hour: "2-digit", minute: "2-digit", second: "2-digit" });
  };

  const fmtDateTime = (iso) => {
    if (!iso) return "—";
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return "—";
    return d.toLocaleString([], { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: false });
  };

  const fmtAge = (sec) => {
    if (typeof sec !== "number" || !Number.isFinite(sec)) return "—";
    if (sec < 60) return `${sec.toFixed(1)}s`;
    if (sec < 3600) return `${Math.floor(sec / 60)}m ${Math.floor(sec % 60)}s`;
    return `${(sec / 3600).toFixed(1)}h`;
  };

  const shortID = (id) => (id && id.length > 13 ? id.slice(0, 13) : id || "—");
  const shortSHA = (sha) => (sha && sha.length > 8 ? sha.slice(0, 8) : sha || "—");

  const POSTURE_META = {
    autonomous: { label: "AUTONOMOUS", color: "var(--ok)" },
    degraded: { label: "DEGRADED", color: "var(--warn)" },
    paused: { label: "PAUSED", color: "var(--err)" },
    safe_island: { label: "SAFE ISLAND", color: "var(--err)" },
    nats_offline: { label: "NATS OFFLINE", color: "var(--err)" },
  };

  const OUTCOME_CLASS = {
    healed: "ok",
    merged: "info",
    in_progress: "ember",
    escalated: "err",
    rolled_back: "err",
    relapsed: "err",
    approved: "ok",
    rejected: "warn",
    peer_rejected: "warn",
    undone: "warn",
    undo_failed: "err",
    failed: "err",
    in_review: "info",
    submitted: "muted",
  };

  let snap = null;
  let activeView = "console";
  let activeTab = "nodes";
  let hostFilter = null;
  let abFilter = "all";
  let streamFilter = "all";
  let streamFollow = true;
  let postureOpen = false;

  let incFilter = "all";
  let incSearch = "";
  let selectedIncID = null;
  let selectedIncDetail = null;
  let activeIncSub = "timeline";
  let liveEvents = [];

  /* ---------- Navigation & View Switching ---------- */
  function setView(view) {
    activeView = view === "incidents" ? "incidents" : "console";
    $("#view-console").hidden = activeView !== "console";
    $("#view-incidents").hidden = activeView !== "incidents";
    $$(".nav-btn").forEach((b) => {
      if (b.dataset.view === activeView) b.setAttribute("aria-current", "page");
      else b.removeAttribute("aria-current");
    });
    if (activeView === "incidents" && snap) {
      if (!selectedIncID && snap.incidents && snap.incidents.length) {
        selectIncident(snap.incidents[0].incident_id);
      } else {
        renderIncidentsList();
      }
    }
    if (activeView === "console" && snap) {
      renderConsole(snap);
    }
  }

  function setDockTab(tab) {
    activeTab = tab;
    $$("#dock-tablist button").forEach((b) => {
      b.setAttribute("aria-selected", String(b.dataset.tab === tab));
    });
    ["nodes", "wardens", "proposals", "antibodies", "perimeter", "stream"].forEach((t) => {
      $(`#pane-${t}`).hidden = t !== tab;
    });
    $("#ab-filter").hidden = tab !== "antibodies";
    $("#stream-filter").hidden = tab !== "stream";
    $("#jump-latest").hidden = tab !== "stream" || streamFollow;
    if (snap) renderActiveDockPane(snap);
    if (tab === "stream" && streamFollow) {
      const sl = $("#stream-list");
      sl.scrollTop = sl.scrollHeight;
    }
  }

  function setHostFilter(host) {
    hostFilter = hostFilter === host ? null : host;
    const chip = $("#host-filter-chip");
    if (hostFilter) {
      chip.hidden = false;
      chip.textContent = `host: ${hostFilter} ×`;
    } else {
      chip.hidden = true;
    }
    if (snap) {
      renderTopology(snap);
      renderActiveDockPane(snap);
    }
  }

  /* ---------- Sparkline SVG ---------- */
  function renderSparkline(container, points, color, fillColor, maxHint) {
    if (!points || points.length < 2) {
      container.innerHTML = `<div class="spark-empty">Waiting for 60m series</div>`;
      return;
    }
    const vals = points.map((p) => Number(p.v) || 0);
    const min = Math.min(0, ...vals);
    const max = Math.max(maxHint || 1, ...vals);
    const span = max - min || 1;
    const W = 400;
    const H = 64;
    const pts = vals.map((v, i) => {
      const x = (i / (vals.length - 1)) * W;
      const y = H - 4 - ((v - min) / span) * (H - 10);
      return `${x.toFixed(1)},${y.toFixed(1)}`;
    });
    const areaPts = `0,${H} ${pts.join(" ")} ${W},${H}`;
    container.innerHTML = `
      <svg viewBox="0 0 ${W} ${H}" preserveAspectRatio="none" aria-hidden="true">
        <line x1="0" y1="${H - 1}" x2="${W}" y2="${H - 1}" stroke="var(--line)" stroke-width="1" vector-effect="non-scaling-stroke"/>
        <line x1="0" y1="${H / 2}" x2="${W}" y2="${H / 2}" stroke="var(--line-soft)" stroke-width="1" stroke-dasharray="3 4" vector-effect="non-scaling-stroke"/>
        <polygon points="${areaPts}" fill="${fillColor}"/>
        <polyline points="${pts.join(" ")}" fill="none" stroke="${color}" stroke-width="1.6" stroke-linejoin="round" vector-effect="non-scaling-stroke"/>
      </svg>`;
  }

  /* ---------- Top Bar & Posture Popover ---------- */
  function renderTopBar(s) {
    const pm = POSTURE_META[s.posture] || { label: String(s.posture || "UNKNOWN").toUpperCase(), color: "var(--fg-muted)" };
    $("#ver-chip").textContent = s.build?.version || "dev";
    $("#brand-core").setAttribute("fill", pm.color);
    const brandPoly = $(".brand-mark polygon");
    if (brandPoly) brandPoly.setAttribute("stroke", pm.color);

    const pill = $("#posture-pill");
    pill.dataset.posture = s.posture || "nats_offline";
    $("#posture-label").textContent = pm.label;

    const activeCnt = s.counts?.active_incidents || 0;
    const critCnt = s.counts?.critical_incidents || 0;
    const totalInc = s.incidents?.length || 0;
    const navEm = $("#nav-inc-count");
    if (totalInc > 0 || activeCnt > 0) {
      navEm.hidden = false;
      navEm.textContent = String(activeCnt > 0 ? activeCnt : totalInc);
      navEm.className = "nav-count" + (critCnt > 0 ? " crit" : activeCnt > 0 ? " hot" : "");
    } else {
      navEm.hidden = true;
    }

    for (const [id, url] of [["#link-grafana", s.links?.grafana], ["#link-opik", s.links?.opik]]) {
      const link = $(id);
      link.hidden = !url;
      if (url) link.href = url;
    }

    if (postureOpen) renderPosturePopover(s);
  }

  function renderPosturePopover(s) {
    const q = s.quorum || {};
    const pop = $("#posture-pop");
    pop.innerHTML = `
      <div class="pop-title"><span>Mesh Posture</span><span class="ro-badge">READ-ONLY</span></div>
      <dl class="pop-kv">
        <div><dt>State</dt><dd>${esc(s.posture || "unknown")}</dd></div>
        <div><dt>Reason</dt><dd>${esc(s.posture_reason || "—")}</dd></div>
        <div><dt>NATS mTLS</dt><dd class="${s.nats_connected ? "c-ok" : "c-err"}">${s.nats_connected ? "CONNECTED" : "OFFLINE"}</dd></div>
        <div><dt>Raft Quorum</dt><dd>${q.online_replicas || 0}/${q.configured_replicas || 0} (${esc(q.leader || "none")})</dd></div>
        <div><dt>Prometheus</dt><dd class="${s.prom_connected ? "c-ok" : "c-warn"}">${s.prom_connected ? "OK" : "UNAVAILABLE"}</dd></div>
        <div><dt>Qdrant</dt><dd class="${s.qdrant_ok ? "c-ok" : "c-warn"}">${s.qdrant_ok ? "OK" : "UNAVAILABLE"}</dd></div>
      </dl>
      <div class="pop-hr"></div>
      <div class="pop-title"><span>Operator CLI (run on the operator host)</span></div>
      <div class="cli-row"><code>sudo rhizod status</code><button type="button" class="cli-copy" data-copy="sudo rhizod status">Copy</button></div>
      <div class="cli-row"><code>sudo rhizod pause "maintenance"</code><button type="button" class="cli-copy" data-copy='sudo rhizod pause "maintenance"'>Copy</button></div>
      <div class="cli-row"><code>sudo rhizod unpause</code><button type="button" class="cli-copy" data-copy="sudo rhizod unpause">Copy</button></div>
    `;
  }

  /* ---------- Hero ---------- */
  function renderHero(s) {
    const q = s.quorum || {};
    const cfgRep = q.configured_replicas || 0;
    const onRep = q.online_replicas || 0;
    const raftEl = $("#raft-fig");
    raftEl.innerHTML = `${onRep}<small>/${cfgRep || "–"}</small>`;
    raftEl.className = "hero-fig " + (q.ok ? "ok" : cfgRep === 0 ? "err" : onRep > 0 ? "warn" : "err");
    $("#leader-chip").textContent = `leader: ${q.leader || "none"}`;
    $("#posture-reason-short").textContent = s.posture_reason || "—";
    $("#quorum-meta").textContent = q.cluster ? `${q.cluster} · ${q.mode}` : "NATS JetStream";

    const killEl = $("#ms-kill");
    killEl.textContent = s.paused_global ? "PAUSED" : "OPEN";
    killEl.className = s.paused_global ? "c-err" : "c-ok";

    const safeN = s.counts?.safe_island_nodes || 0;
    const safeEl = $("#ms-safe");
    safeEl.textContent = String(safeN);
    safeEl.className = safeN > 0 ? "c-err" : "c-ok";

    const inhN = s.counts?.active_inhibits || 0;
    const inhEl = $("#ms-inh");
    inhEl.textContent = String(inhN);
    inhEl.className = inhN > 0 ? "c-warn" : "c-ok";

    const armN = s.counts?.armed_rollbacks || 0;
    const armEl = $("#ms-arm");
    armEl.textContent = String(armN);
    armEl.className = armN > 0 ? "c-ember" : "c-muted";

    const evPts = s.sparklines?.event_rate_60m || [];
    const evSum = evPts.reduce((acc, p) => acc + (p.v || 0), 0);
    $("#ev-rate-meta").textContent = `${evSum} events · ${s.counts?.events_buffered || 0} buffered`;
    renderSparkline($("#spark-events"), evPts, "var(--ember)", "rgba(242,116,53,0.14)", 4);

    // Col 2: Mesh Health & Memory
    const hNodes = s.counts?.healthy_nodes || 0;
    const tNodes = s.counts?.total_nodes || 0;
    const nodesEl = $("#nodes-fig");
    nodesEl.innerHTML = `${hNodes}<small>/${tNodes || "–"}</small>`;
    nodesEl.className = "hero-fig " + (tNodes > 0 && hNodes === tNodes ? "ok" : hNodes > 0 ? "warn" : "err");

    const maxAge = (s.nodes || []).reduce((m, n) => Math.max(m, n.age_seconds || 0), 0);
    $("#oldest-hb").textContent = tNodes ? `oldest hb: ${fmtAge(maxAge)}` : "oldest hb: —";
    const abV = s.counts?.antibodies_verified || 0;
    const abP = s.counts?.antibodies_provisional || 0;
    const abR = s.counts?.antibodies_relapsed || 0;
    const abL = s.counts?.antibodies_legacy || 0;
    const abTot = s.counts?.antibodies_total || 0;
    $("#ab-summary").textContent = `fixes: ${abTot} (${abV} verified${abR ? `, ${abR} relapsed` : ""})`;

    const healthyCount = hNodes;
    const inhCount = (s.nodes || []).filter((n) => n.active_inhibit && n.healthy).length;
    const degCount = Math.max(0, tNodes - healthyCount);
    const ociTotal = (s.wardens || []).reduce((n, w) => n + (w.oci_apps?.length || 0), 0);
    const segTot = Math.max(1, healthyCount + degCount + ociTotal);
    $("#domain-seg").innerHTML = `
      <i style="width:${((healthyCount - inhCount) / segTot) * 100}%;background:var(--ok)" title="Healthy nodes: ${healthyCount - inhCount}"></i>
      <i style="width:${(inhCount / segTot) * 100}%;background:var(--warn)" title="Inhibited: ${inhCount}"></i>
      <i style="width:${(degCount / segTot) * 100}%;background:var(--err)" title="Degraded: ${degCount}"></i>
      <i style="width:${(ociTotal / segTot) * 100}%;background:var(--violet)" title="Observed OCI apps: ${ociTotal}"></i>
    `;
    $("#domain-legend").innerHTML = `
      <span><i class="sw ok"></i> Nodes <b>${hNodes}/${tNodes}</b></span>
      <span><i class="sw violet"></i> Verified Fixes <b>${abV}</b></span>
      <span><i class="sw info"></i> Legacy/Prov <b>${abL + abP}</b></span>
      <span><i class="sw err"></i> Relapsed <b>${abR}</b></span>
    `;

    const pfNow = s.perimeter?.available ? Math.round(s.perimeter.pf_states || 0) : null;
    $("#pf-state-meta").textContent = pfNow != null ? `${pfNow} states · DNS ${s.perimeter.dns_ok ? "OK" : "FAIL"}` : "—";
    renderSparkline($("#spark-pf"), s.sparklines?.pf_states_60m || [], "var(--info)", "rgba(91,155,213,0.14)", 10);
  }

  /* ---------- Interactive rhizome topology ---------- */
  function nodeTone(node) {
    if (!node) return "unknown";
    if (node.safe_island || !node.healthy || node.stale || node.paused) return "err";
    if (node.active_healing) return "ember";
    if (node.active_inhibit) return "warn";
    return "ok";
  }

  function topoNode(host, label, tone, info) {
    return `<button type="button" class="topo-node" data-host="${esc(host)}"
      aria-pressed="${hostFilter === host}" aria-label="${esc(info)}">
      <i class="sw ${tone}"></i><span>${esc(label)}</span>
    </button>`;
  }

  function renderTopology(s) {
    const nodes = new Map((s.nodes || []).map((n) => [n.host, n]));
    const wardens = new Map((s.wardens || []).map((w) => [w.host, w]));
    const quorum = s.quorum || {};
    const replicas = new Map((quorum.replicas || []).map((r) => [r.name, r]));
    const focused = document.activeElement?.closest(".topo-node");

    // Keep the known peers visible during an outage. JetStream reports the leader separately.
    const peers = new Set(replicas.keys());
    if (quorum.leader) peers.add(quorum.leader);
    if (!peers.size || peers.size < quorum.configured_replicas) {
      for (const name of s.expected?.brokers || []) peers.add(name);
    }
    $("#topo-peers").innerHTML = [...peers].sort().map((name) => {
      const host = name.replace(/^rhizod-/, "");
      const leader = quorum.leader === name;
      const rep = replicas.get(name);
      const online = s.nats_connected && (leader || (rep && !rep.offline));
      const role = !online ? "OFFLINE" : leader ? "Raft LEADER" : "Raft peer";
      return topoNode(host, leader ? `${host}*` : host, !online ? "err" : leader ? "info" : "ok",
        `${name} · ${role}${rep ? ` · lag ${rep.lag}` : ""}`);
    }).join("");

    // Keep the scroll container in place across snapshots as each domain grows.
    const domains = new Set([...(s.expected?.hypervisors || []), ...wardens.keys()]);
    const guests = new Map();
    for (const n of nodes.values()) {
      if (domains.has(n.hypervisor) && n.host !== n.hypervisor) guests.set(n.host, n.hypervisor);
    }
    $("#topo-domains").innerHTML = Array.from(domains, (host) => {
      const w = wardens.get(host);
      const tone = w ? (w.up && w.zpool_healthy ? "ok" : "err") : nodeTone(nodes.get(host));
      const warden = topoNode(host, `${host} Domain`, tone,
        `${host} Warden · zpool ${w?.zpool_healthy ? "healthy" : "check"} · armed ${w?.armed_rollbacks ?? 0}`);
      const guestNodes = [];
      for (const [name, parent] of guests) {
        if (parent !== host) continue;
        const n = nodes.get(name);
        const status = n ? `${n.healthy ? "healthy" : "degraded"} · hb ${fmtAge(n.age_seconds)}` : "no hb";
        guestNodes.push(topoNode(name, name, nodeTone(n), `${name} Node · ${status}`));
      }
      const apps = (w?.oci_apps || []).map((o) =>
        topoNode(host, o.name, o.running && o.healthy ? "violet" : "err",
          `${o.name} (${host} OCI, observe_only) · ${o.running ? "running" : "stopped"} / ${o.healthy ? "healthy" : "unhealthy"}`));
      return `<div class="topo-domain">
        ${warden}
        <div class="topo-children">${guestNodes.join("")}</div>
        ${apps.length ? `<div class="topo-heading topo-apps">OCI apps · ${apps.length}</div>
          <div class="topo-children">${apps.join("")}</div>` : ""}
      </div>`;
    }).join("");

    const pf = s.perimeter;
    const fwOK = pf?.available ? pf.pf_enabled && pf.dns_ok : nodes.get("firewall")?.healthy;
    const details = pf?.available
      ? `PF ${pf.pf_unknown ? "unknown" : pf.pf_enabled ? Math.round(pf.pf_states) + " states" : "off"} · DNS ${pf.dns_ok ? "OK" : "FAIL"}`
      : "Perimeter metrics unavailable";
    const brokerHosts = new Set([...peers].map((name) => name.replace(/^rhizod-/, "")));
    const extras = [];
    for (const n of [...nodes.values()].sort((a, b) => a.host.localeCompare(b.host))) {
      if (n.host === "firewall" || domains.has(n.host) || guests.has(n.host) || brokerHosts.has(n.host)) continue;
      const status = `${n.healthy ? "healthy" : "degraded"} · hb ${fmtAge(n.age_seconds)}`;
      extras.push(topoNode(n.host, n.host, nodeTone(n), `${n.host} (${n.hypervisor || "external"} RO) · ${status}`));
    }
    $("#topo-firewall").innerHTML = [
      topoNode("firewall", "firewall", fwOK ? "ok" : "warn", `firewall (FreeBSD RO) · ${details}`),
      ...extras,
    ].join("");

    if (focused) {
      $$(".topo-node").find((node) => node.dataset.host === focused.dataset.host &&
        node.textContent === focused.textContent)?.focus({ preventScroll: true });
    }
  }

  /* ---------- Dock Panes ---------- */
  function renderDockCounts(s) {
    $("#cnt-nodes").textContent = String(s.nodes?.length || 0);
    $("#cnt-wardens").textContent = String(s.wardens?.length || 0);
    $("#cnt-proposals").textContent = String(s.proposals?.length || 0);
    $("#cnt-antibodies").textContent = String(s.antibodies?.length || 0);
    $("#cnt-perimeter").textContent = s.perimeter?.available ? (s.perimeter.dns_ok && s.perimeter.pf_enabled ? "OK" : "!") : "";
    $("#cnt-stream").textContent = String(liveEvents.length || 0);
  }

  function renderActiveDockPane(s) {
    renderDockCounts(s);
    if (activeTab === "nodes") renderNodesPane(s);
    else if (activeTab === "wardens") renderWardensPane(s);
    else if (activeTab === "proposals") renderProposalsPane(s);
    else if (activeTab === "antibodies") renderAntibodiesPane(s);
    else if (activeTab === "perimeter") renderPerimeterPane(s);
    else if (activeTab === "stream") renderStreamPane();
  }

  function renderNodesPane(s) {
    const rows = (s.nodes || []).filter((n) => !hostFilter || n.host === hostFilter);
    if (!rows.length) {
      $("#pane-nodes").innerHTML = `<div class="pane-empty">${s.nats_connected ? "No matching nodes reporting heartbeats." : "Waiting for NATS mTLS connection to list node heartbeats."}</div>`;
      return;
    }
    $("#pane-nodes").innerHTML = `
      <table class="data-table">
        <thead><tr><th>Node</th><th>Hypervisor</th><th>Health</th><th class="num">HB Age</th><th>Watched Units / Info</th><th>Flags</th></tr></thead>
        <tbody>${rows.map((n) => {
          const unitTags = (n.watched_units || []).map((u) =>
            `<span class="badge ${u.healthy ? "ok" : "err"}">${esc(u.unit)}</span>`).join(" ");
          const appTags = (n.apps || []).map((a) =>
            `<span class="badge ${a.healthy ? "ok" : "err"}">app:${esc(a.app)}</span>`).join(" ");
          const allTags = [unitTags, appTags].filter(Boolean).join(" ");
          const kvUnits = !allTags && n.units ? Object.entries(n.units).map(([k, v]) =>
            `<span class="badge muted">${esc(k)}=${esc(v)}</span>`).join(" ") : "";
          const flags = [];
          if (n.safe_island) flags.push(`<span class="badge err">SAFE ISLAND</span>`);
          if (n.paused) flags.push(`<span class="badge err">PAUSED</span>`);
          if (n.active_inhibit) flags.push(`<span class="badge warn">INHIBITING</span>`);
          if (n.active_healing) flags.push(`<span class="badge ember">RECOVERING</span>`);
          if (n.nats_connected === false) flags.push(`<span class="badge err">NATS DOWN</span>`);
          if (n.care && n.care.decision === "update") flags.push(`<span class="badge warn">UPDATE: ${esc(n.care.updates)}</span>`);
          if (n.care && n.care.decision === "hold") flags.push(`<span class="badge muted">HOLD</span>`);
          if (n.update_result) {
            const cls = n.update_result === "ok" ? "ok" : (n.update_result === "failed" || n.update_result === "unhealthy") ? "err" : "warn";
            flags.push(`<span class="badge ${cls}">UPD ${esc(n.update_result)}</span>`);
          }
          return `<tr class="clickable" data-node="${esc(n.host)}">
            <td class="mono"><b>${esc(n.host)}</b></td>
            <td class="mono c-muted">${esc(n.hypervisor || "—")}</td>
            <td><span class="badge ${n.healthy ? "ok" : "err"}">${n.healthy ? "HEALTHY" : n.stale ? "STALE" : "DEGRADED"}</span></td>
            <td class="num ${n.stale ? "c-err" : ""}">${fmtAge(n.age_seconds)}</td>
            <td>${allTags || kvUnits || `<span class="c-muted">—</span>`}</td>
            <td>${flags.join(" ") || `<span class="c-muted">—</span>`}</td>
          </tr>`;
        }).join("")}</tbody>
      </table>`;
  }

  function renderWardensPane(s) {
    const wardens = (s.wardens || []).filter((w) => !hostFilter || w.host === hostFilter);
    if (!wardens.length) {
      $("#pane-wardens").innerHTML = `<div class="pane-empty">No Hypervisor Warden metrics from Prometheus yet.</div>`;
      return;
    }
    $("#pane-wardens").innerHTML = `<div class="warden-grid">${wardens.map((w) => `
      <div class="domain-panel">
        <div class="domain-head">
          <h3>${esc(w.host)}</h3>
          <span class="badge ${w.up && w.zpool_healthy ? "ok" : "err"}">${w.up ? (w.zpool_healthy ? "ZPOOL HEALTHY" : "ZPOOL DEGRADED") : "WARDEN DOWN"}</span>
        </div>
        <dl class="stat-strip">
          <div><dt>NATS</dt><dd class="${w.nats_connected ? "c-ok" : "c-err"}">${w.nats_connected ? "OK" : "DOWN"}</dd></div>
          <div><dt>Armed Rollbacks</dt><dd class="${w.armed_rollbacks > 0 ? "c-ember" : ""}">${w.armed_rollbacks}</dd></div>
          <div><dt>Backup Replicas</dt><dd class="${w.replicas_running > 0 ? "c-warn" : "c-ok"}">${w.replicas_running}/${w.replicas?.length || 0} up</dd></div>
          <div><dt>Grants / Rollbacks</dt><dd>${Math.round(w.grants_total)} / ${Math.round(w.rollbacks_total)}</dd></div>
        </dl>
        <div>
          <div class="sub-label">External OCI Apps (observe_only)</div>
          <div class="pill-grid">${(w.oci_apps || []).map((o) =>
            `<span class="oci-chip ${o.running && o.healthy ? "ok" : "err"}"><i class="dot"></i>${esc(o.name)}</span>`).join("") || `<span class="c-muted">None</span>`}</div>
        </div>
        ${(w.recovery_probes || []).length ? `<div>
          <div class="sub-label">Cross-Host Recovery Probes</div>
          <div class="pill-grid">${w.recovery_probes.map((p) =>
            `<span class="oci-chip ${p.ok ? "ok" : "err"}" title="${p.checked_at ? esc(new Date(p.checked_at * 1000).toISOString()) : ""}"><i class="dot"></i>${esc(p.instance)} ${p.ok ? "OK" : "FAIL"}</span>`).join("")}</div>
        </div>` : ""}
        <div>
          <div class="sub-label">Standby Backup Replicas (should stay stopped)</div>
          <div class="pill-grid">${(w.replicas || []).map((r) =>
            `<span class="oci-chip ${r.running ? "warn" : "ok"}"><i class="dot"></i>${esc(r.name)}</span>`).join("") || `<span class="c-muted">None</span>`}</div>
        </div>
      </div>`).join("")}</div>`;
  }

  function renderProposalsPane(s) {
    const props = (s.proposals || []).filter((p) => !hostFilter || p.host === hostFilter || p.reviewer_host === hostFilter);
    if (!props.length) {
      $("#pane-proposals").innerHTML = `<div class="pane-empty">No Two-Key GitOps proposals recorded in MESH_PROPOSALS yet.</div>`;
      return;
    }
    $("#pane-proposals").innerHTML = `
      <table class="data-table">
        <thead><tr><th>Proposal</th><th>Host</th><th>Files</th><th>Status</th><th>Peer Reviewer</th><th>Commit</th><th>Updated</th></tr></thead>
        <tbody>${props.map((p) => `
          <tr class="clickable" data-inc="${esc(p.incident_id)}" data-sub="diff">
            <td class="mono">${esc(shortID(p.proposal_id))}</td>
            <td class="mono">${esc(p.host)}</td>
            <td class="mono col-truncate">${esc((p.files || []).join(", ") || "—")}</td>
            <td><span class="badge ${OUTCOME_CLASS[p.status] || "muted"}">${esc(p.status)}</span></td>
            <td class="mono c-muted">${esc(p.reviewer_host || "—")}</td>
            <td class="mono">${esc(shortSHA(p.commit_sha))}</td>
            <td class="mono c-muted">${fmtDateTime(p.updated_at || p.ts)}</td>
          </tr>`).join("")}</tbody>
      </table>`;
  }

  function renderAntibodiesPane(s) {
    const rows = (s.antibodies || []).filter((a) => {
      if (hostFilter && a.host !== hostFilter && !(a.hosts || []).includes(hostFilter)) return false;
      if (abFilter === "curated") return a.source === "curated";
      if (abFilter === "revoked") return a.revoked || a.status === "revoked";
      if (abFilter !== "all" && a.status !== abFilter) return false;
      return true;
    });
    if (!rows.length) {
      $("#pane-antibodies").innerHTML = `<div class="pane-empty">${s.qdrant_ok ? "No memory records match the current filter." : "Qdrant memory store unavailable."}</div>`;
      return;
    }
    $("#pane-antibodies").innerHTML = `
      <table class="data-table">
        <thead><tr><th>Host / Unit</th><th>Source</th><th>Outcome / Status</th><th>Title / Error Signature</th><th>Root Cause / Fix</th><th>Verdict</th><th>Time</th></tr></thead>
        <tbody>${rows.map((a) => {
          const isCurated = a.source === "curated";
          const isRevoked = a.revoked || a.status === "revoked";
          const stCls = isRevoked ? "err" : a.status === "verified" ? "ok" : a.status === "relapsed" ? "err" : a.status === "provisional" ? "warn" : "violet";
          const outCls = a.outcome === "cured" ? "ok" : "err";
          const srcCls = isCurated ? "info" : "muted";
          const sigLabel = a.title ? `${a.title}${a.kb_path ? ` (${a.kb_path})` : ""}` : (a.error_sig || "—");
          const causeFix = a.root_cause ? `${a.root_cause}${a.fix_summary ? ` — ${a.fix_summary}` : ""}` : (a.fix_summary || "—");
          return `<tr class="${a.incident_id ? "clickable" : ""}" ${a.incident_id ? `data-inc="${esc(a.incident_id)}" data-sub="antibody"` : ""}>
            <td class="mono"><b>${esc(a.host || (isCurated ? "fleet" : "—"))}</b><div class="c-muted">${esc(a.unit)}</div></td>
            <td><span class="badge ${srcCls}">${esc(isCurated ? "curated" : "episodic")}</span></td>
            <td><span class="badge ${outCls}">${esc(a.outcome)}</span> <span class="badge ${stCls}">${esc(isRevoked ? "revoked" : a.status)}</span></td>
            <td class="col-truncate mono" title="${esc(sigLabel)}">${esc(sigLabel)}</td>
            <td class="col-truncate" title="${esc(causeFix)}">${esc(causeFix)}</td>
            <td class="mono c-muted">${esc(a.verdict || a.model || "—")}</td>
            <td class="mono c-muted">${fmtDateTime(a.ts)}</td>
          </tr>`;
        }).join("")}</tbody>
      </table>`;
  }

  function renderPerimeterPane(s) {
    const p = s.perimeter || {};
    if (!p.available) {
      $("#pane-perimeter").innerHTML = `<div class="pane-empty">No FreeBSD perimeter metrics (rhizod_perimeter_*) available from Prometheus yet.</div>`;
      return;
    }
    $("#pane-perimeter").innerHTML = `
      <div class="perim-grid">
        <div class="domain-panel">
          <div class="domain-head"><h3>PF &amp; DNS</h3><span class="badge ${p.up ? "ok" : "err"}">${p.up ? "SENSOR UP" : "DOWN"}</span></div>
          <dl class="stat-strip" style="grid-template-columns:1fr 1fr">
            <div><dt>PF Firewall</dt><dd class="${p.pf_unknown ? "c-warn" : p.pf_enabled ? "c-ok" : "c-err"}">${p.pf_unknown ? "UNKNOWN" : p.pf_enabled ? "ENABLED" : "DISABLED"}</dd></div>
            <div><dt>PF States</dt><dd>${Math.round(p.pf_states || 0)}</dd></div>
            <div><dt>DNS Probe</dt><dd class="${p.dns_ok ? "c-ok" : "c-err"}">${p.dns_ok ? "OK" : "FAIL"}</dd></div>
            <div><dt>NATS (RO ACL)</dt><dd class="${p.nats_connected ? "c-ok" : "c-err"}">${p.nats_connected ? "OK" : "DOWN"}</dd></div>
          </dl>
        </div>
        <div class="domain-panel">
          <div class="domain-head"><h3>Interfaces</h3></div>
          <div class="pill-grid">${(p.interfaces || []).map((i) =>
            `<span class="oci-chip ${i.up ? "ok" : "err"}"><i class="dot"></i>${esc(i.name)} · ${i.up ? "UP" : "DOWN"}</span>`).join("") || `<span class="c-muted">—</span>`}</div>
        </div>
        <div class="domain-panel">
          <div class="domain-head"><h3>Core Services</h3></div>
          <div class="pill-grid">${(p.services || []).map((sv) =>
            `<span class="oci-chip ${sv.running ? "ok" : "err"}"><i class="dot"></i>${esc(sv.name)}</span>`).join("") || `<span class="c-muted">—</span>`}</div>
        </div>
      </div>`;
  }

  function eventMatchesFilter(ev) {
    if (hostFilter && ev.host !== hostFilter) return false;
    if (streamFilter === "signals") return ev.kind === "symptom" || ev.kind === "inhibit" || ev.kind === "recovered";
    if (streamFilter === "audit") return ev.kind === "audit" || ev.kind === "warden";
    if (streamFilter === "proposals") return ev.kind === "proposal" || ev.kind === "review" || ev.kind === "verdict" || ev.kind === "result";
    return true;
  }

  function renderStreamPane() {
    const list = $("#stream-list");
    const rows = liveEvents.filter(eventMatchesFilter);
    if (!rows.length) {
      list.innerHTML = `<div class="pane-empty" style="padding:14px 4px">No mesh events match the current filter.</div>`;
      return;
    }
    list.innerHTML = rows.map((ev) => `
      <div class="stream-row ${esc(ev.severity)}${ev.incident_id ? " clickable" : ""}" ${ev.incident_id ? `data-inc="${esc(ev.incident_id)}"` : ""}>
        <span class="st-ts">${fmtTime(ev.ts)}</span>
        <span class="st-kind">${esc(ev.kind)}</span>
        <span class="st-host">${esc(ev.host || "—")}</span>
        <span class="st-msg">${esc(ev.summary)}</span>
      </div>`).join("");
    if (streamFollow) list.scrollTop = list.scrollHeight;
  }

  /* ---------- Footer Ticker ---------- */
  function renderFooter(s) {
    const q = s.quorum || {};
    $("#foot-summary").textContent = `${q.online_replicas || 0}/${q.configured_replicas || 0} Raft · ${s.counts?.healthy_nodes || 0}/${s.counts?.total_nodes || 0} nodes · ${s.counts?.antibodies_total || 0} fixes · RO mTLS`;
    const latest = liveEvents[liveEvents.length - 1];
    if (latest) {
      $("#ticker-text").textContent = `${fmtTime(latest.ts)}  ${latest.host || "mesh"}  ${latest.summary}`;
    }
  }

  function renderConsole(s) {
    renderHero(s);
    renderTopology(s);
    renderActiveDockPane(s);
  }

  /* ---------- Incidents Master-Detail View ---------- */
  function filteredIncidents() {
    const list = snap?.incidents || [];
    const q = incSearch.trim().toLowerCase();
    return list.filter((inc) => {
      if (incFilter === "active" && inc.outcome !== "in_progress") return false;
      if (incFilter === "critical" && inc.severity !== "critical") return false;
      if (incFilter === "healed" && inc.outcome !== "healed" && inc.outcome !== "merged") return false;
      if (q) {
        const hay = `${inc.incident_id} ${inc.title} ${(inc.hosts || []).join(" ")} ${(inc.units || []).join(" ")}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }

  function renderIncidentsList() {
    const all = snap?.incidents || [];
    $("#inc-n-all").textContent = all.length ? String(all.length) : "";
    $("#inc-n-active").textContent = String(all.filter((x) => x.outcome === "in_progress").length || "");
    $("#inc-n-critical").textContent = String(all.filter((x) => x.severity === "critical").length || "");
    $("#inc-n-healed").textContent = String(all.filter((x) => x.outcome === "healed" || x.outcome === "merged").length || "");

    const rows = filteredIncidents();
    if (!rows.length) {
      $("#inc-rows").innerHTML = `<div class="pane-empty" style="padding:16px 8px">No matching incidents.</div>`;
      return;
    }
    $("#inc-rows").innerHTML = rows.map((inc) => `
      <button type="button" class="inc-row" role="option" data-inc="${esc(inc.incident_id)}" aria-selected="${inc.incident_id === selectedIncID}">
        <div class="inc-row-top">
          <span class="inc-row-title">${esc(inc.title)}</span>
          <span class="badge ${OUTCOME_CLASS[inc.outcome] || "muted"}">${esc(inc.outcome)}</span>
        </div>
        <div class="inc-row-meta">
          <span>${fmtDateTime(inc.updated_at)}</span>
          <span>${inc.event_count} ev</span>
          ${inc.inhibited_hosts?.length ? `<span class="c-warn">${inc.inhibited_hosts.length} inh</span>` : ""}
          ${inc.has_diff ? `<span class="c-info">diff</span>` : ""}
          ${inc.has_antibody ? `<span class="c-violet">fix</span>` : ""}
        </div>
      </button>`).join("");
  }

  async function selectIncident(id, subTab) {
    selectedIncID = id;
    if (subTab) activeIncSub = subTab;
    renderIncidentsList();
    try {
      const res = await fetch(`api/incidents/${encodeURIComponent(id)}`, { cache: "no-store" });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      selectedIncDetail = await res.json();
      renderIncidentDetail();
    } catch (err) {
      selectedIncDetail = null;
      $("#inc-empty").hidden = false;
      $("#inc-empty").textContent = `Could not load incident ${shortID(id)}: ${err.message}`;
      $("#inc-layout").hidden = true;
    }
  }

  function colorDiff(diff) {
    return String(diff || "").split("\n").map((line) => {
      if (line.startsWith("+") && !line.startsWith("+++")) return `<span class="diff-line diff-add">${esc(line)}</span>`;
      if (line.startsWith("-") && !line.startsWith("---")) return `<span class="diff-line diff-del">${esc(line)}</span>`;
      if (line.startsWith("@@")) return `<span class="diff-line diff-hunk">${esc(line)}</span>`;
      return `<span class="diff-line">${esc(line)}</span>`;
    }).join("");
  }

  function renderIncidentDetail() {
    const d = selectedIncDetail;
    $("#inc-empty").hidden = !!d;
    $("#inc-layout").hidden = !d;
    if (!d) return;

    $("#inc-kicker").innerHTML = `
      <b>${esc(d.title)}</b>
      <span class="badge ${OUTCOME_CLASS[d.outcome] || "muted"}">${esc(d.outcome)}</span>
      <span class="mono">${esc(d.incident_id)}</span>
      ${d.opik_trace_url ? `<a class="opik-link" href="${esc(d.opik_trace_url)}" target="_blank" rel="noopener noreferrer">Open in Opik &#8599;</a>` : ""}
    `;
    $$("#inc-tablist button").forEach((b) => {
      b.setAttribute("aria-selected", String(b.dataset.sub === activeIncSub));
    });

    const body = $("#inc-body");
    if (activeIncSub === "timeline") {
      body.innerHTML = `<div class="timeline">${(d.events || []).map((ev) => `
        <div class="tl-row ${esc(ev.severity)}">
          <div class="tl-gutter">
            <div>${fmtTime(ev.ts)}</div>
            <span class="tl-host">${esc(ev.host || "—")}</span>
            <div>${esc(ev.kind)}</div>
          </div>
          <div class="tl-content">
            <div class="tl-summary">${esc(ev.summary)}</div>
            ${ev.detail ? `<div class="tl-detail">${esc(ev.detail)}</div>` : ""}
          </div>
        </div>`).join("") || `<div class="pane-empty">No events recorded.</div>`}</div>`;
    } else if (activeIncSub === "diff") {
      const props = d.proposals || [];
      if (!props.length) {
        body.innerHTML = `<div class="pane-empty">No Two-Key GitOps proposals linked to this incident.</div>`;
      } else {
        body.innerHTML = props.map((p) => `
          <div class="diff-card">
            <div class="diff-head">
              <span>${esc((p.files || []).join(", ") || shortID(p.proposal_id))}</span>
              <span class="badge ${OUTCOME_CLASS[p.status] || "muted"}">${esc(p.status)}</span>
            </div>
            <div class="diff-pre">${colorDiff(p.diff || "(empty diff)")}</div>
            ${p.verdict || p.critique || p.commit_sha ? `
              <div class="verdict-box">
                ${p.reviewer_host ? `Peer reviewer: <b>${esc(p.reviewer_host)}</b> (${esc(p.reviewer_hypervisor || "")}) · Decision: <b>${esc(p.decision || p.status)}</b>` : ""}
                ${p.commit_sha ? ` · Commit: <b>${esc(shortSHA(p.commit_sha))}</b>` : ""}
                ${p.verdict && p.verdict.peer_approvals && Object.keys(p.verdict.peer_approvals).length ? ` · <span class="badge ok">Peer co-sigs: ${Object.keys(p.verdict.peer_approvals).length}</span>` : ""}
                ${p.critique ? `<div style="margin-top:6px">${esc(p.critique)}</div>` : ""}
                ${p.reason ? `<div style="margin-top:6px">${esc(p.reason)}</div>` : ""}
              </div>` : ""}
          </div>`).join("");
      }
    } else if (activeIncSub === "antibody") {
      const abs = d.antibodies || [];
      if (!abs.length) {
        body.innerHTML = `<div class="pane-empty">No Qdrant fix records linked to this incident.</div>`;
      } else {
        body.innerHTML = abs.map((a) => `
          <div class="ab-card">
            <div class="diff-head" style="background:none;border:0;padding:0">
              <span>${esc(a.title || `${a.host || "fleet"} / ${a.unit}`)}</span>
              <span>
                <span class="badge ${a.source === "curated" ? "info" : "muted"}">${esc(a.source === "curated" ? "curated" : "episodic")}</span>
                <span class="badge ${a.outcome === "cured" ? "ok" : "err"}">${esc(a.outcome)}</span>
                <span class="badge ${(a.revoked || a.status === "revoked") ? "err" : a.status === "verified" ? "ok" : a.status === "relapsed" ? "err" : "violet"}">${esc((a.revoked || a.status === "revoked") ? "revoked" : a.status)}</span>
              </span>
            </div>
            <pre>${a.kb_path ? `kb_path: ${esc(a.kb_path)}\n` : ""}verdict: ${esc(a.verdict || "—")}\nerror_sig: ${esc(a.error_sig || "—")}\nroot_cause: ${esc(a.root_cause || "—")}\nfix_summary: ${esc(a.fix_summary || "—")}${a.recalled_ids?.length ? `\nrecalled_ids: ${esc(a.recalled_ids.join(", "))}` : ""}${a.seen_count > 1 ? `\nseen_count: ${esc(a.seen_count)}` : ""}${a.diff_summary ? `\ndiff:\n${esc(a.diff_summary)}` : ""}\nmodel: ${esc(a.model || "—")}</pre>
          </div>`).join("");
      }
    } else {
      body.innerHTML = `<pre class="raw-pre">${esc(JSON.stringify(d, null, 2))}</pre>`;
    }

    $("#inc-margin").innerHTML = `
      <div><dt>Outcome</dt><dd><span class="badge ${OUTCOME_CLASS[d.outcome] || "muted"}">${esc(d.outcome)}</span></dd></div>
      <div><dt>Severity</dt><dd>${esc(d.severity)}</dd></div>
      <div><dt>Opened</dt><dd>${fmtDateTime(d.opened_at)}</dd></div>
      <div><dt>Hosts</dt><dd>${esc((d.hosts || []).join(", ") || "—")}</dd></div>
      <div><dt>Inhibited</dt><dd>${esc((d.inhibited_hosts || []).join(", ") || "none")}</dd></div>
      <div><dt>Events</dt><dd>${d.event_count}</dd></div>
      <div><dt>Commit SHA</dt><dd>${esc(shortSHA(d.commit_sha))}</dd></div>
      <div><dt>Fix Records</dt><dd>${(d.antibodies || []).length}</dd></div>
      <div><dt>Incident ID</dt><dd>${esc(d.incident_id)}</dd></div>
    `;
  }

  /* ---------- Copy helper ---------- */
  async function copyText(text) {
    try {
      if (navigator.clipboard && window.isSecureContext) {
        await navigator.clipboard.writeText(text);
        return true;
      }
    } catch (_) { /* fallback below */ }
    const ta = document.createElement("textarea");
    ta.value = text;
    ta.style.cssText = "position:fixed;opacity:0";
    document.body.appendChild(ta);
    ta.select();
    let ok = false;
    try { ok = document.execCommand("copy"); } catch (_) { ok = false; }
    ta.remove();
    return ok;
  }

  /* ---------- Event Wiring ---------- */
  $$(".nav-btn").forEach((b) => b.addEventListener("click", () => setView(b.dataset.view)));
  $("#brand-link").addEventListener("click", (e) => { e.preventDefault(); setView("console"); });
  $$("#dock-tablist button").forEach((b) => b.addEventListener("click", () => setDockTab(b.dataset.tab)));
  $("#host-filter-chip").addEventListener("click", () => setHostFilter(hostFilter));
  $("#ticker-btn").addEventListener("click", () => { setView("console"); setDockTab("stream"); });

  $("#posture-pill").addEventListener("click", () => {
    postureOpen = !postureOpen;
    $("#posture-pop").hidden = !postureOpen;
    $("#posture-pill").setAttribute("aria-expanded", String(postureOpen));
    if (postureOpen && snap) renderPosturePopover(snap);
  });
  $("#posture-pop").addEventListener("click", async (e) => {
    const b = e.target.closest(".cli-copy");
    if (!b) return;
    if (await copyText(b.dataset.copy)) {
      b.textContent = "Copied";
      setTimeout(() => { b.textContent = "Copy"; }, 1400);
    }
  });
  document.addEventListener("click", (e) => {
    if (postureOpen && !e.target.closest(".posture-wrap")) {
      postureOpen = false;
      $("#posture-pop").hidden = true;
      $("#posture-pill").setAttribute("aria-expanded", "false");
    }
  });

  $("#ab-filter").addEventListener("click", (e) => {
    const b = e.target.closest("button[data-f]");
    if (!b) return;
    abFilter = b.dataset.f;
    $$("#ab-filter button").forEach((x) => x.setAttribute("aria-pressed", String(x === b)));
    if (snap) renderAntibodiesPane(snap);
  });
  $("#stream-filter").addEventListener("click", (e) => {
    const b = e.target.closest("button[data-f]");
    if (!b) return;
    streamFilter = b.dataset.f;
    $$("#stream-filter button").forEach((x) => x.setAttribute("aria-pressed", String(x === b)));
    renderStreamPane();
  });
  $("#stream-list").addEventListener("scroll", () => {
    const el = $("#stream-list");
    streamFollow = el.scrollHeight - el.scrollTop - el.clientHeight < 20;
    $("#jump-latest").hidden = activeTab !== "stream" || streamFollow;
  });
  $("#jump-latest").addEventListener("click", () => {
    streamFollow = true;
    const el = $("#stream-list");
    el.scrollTop = el.scrollHeight;
    $("#jump-latest").hidden = true;
  });

  // Delegate clicks from topology map & tables
  const stage = $("#topo-stage");
  const tip = $("#topo-tip");
  stage.addEventListener("mouseover", (e) => {
    const node = e.target.closest(".topo-node");
    if (!node) { tip.hidden = true; return; }
    const rect = stage.getBoundingClientRect();
    const box = node.getBoundingClientRect();
    tip.textContent = node.getAttribute("aria-label");
    tip.hidden = false;
    const above = box.top - rect.top - tip.offsetHeight - 4;
    tip.style.left = `${Math.max(4, Math.min(box.left - rect.left, stage.clientWidth - tip.offsetWidth - 4))}px`;
    tip.style.top = `${above >= 4 ? above : box.bottom - rect.top + 4}px`;
  });
  stage.addEventListener("mouseleave", () => { tip.hidden = true; });
  stage.addEventListener("scroll", () => { tip.hidden = true; }, true);
  stage.addEventListener("click", (e) => {
    const node = e.target.closest(".topo-node");
    if (node && node.dataset.host) setHostFilter(node.dataset.host);
  });

  document.addEventListener("click", (e) => {
    const incEl = e.target.closest("[data-inc]");
    if (incEl && !incEl.closest("#inc-rows")) {
      const id = incEl.dataset.inc;
      const sub = incEl.dataset.sub || "timeline";
      if (id) { setView("incidents"); selectIncident(id, sub); }
      return;
    }
    const nodeRow = e.target.closest("tr[data-node]");
    if (nodeRow) setHostFilter(nodeRow.dataset.node);
  });

  $("#inc-rows").addEventListener("click", (e) => {
    const b = e.target.closest(".inc-row");
    if (b) selectIncident(b.dataset.inc);
  });
  $("#inc-search").addEventListener("input", (e) => {
    incSearch = e.target.value;
    renderIncidentsList();
  });
  $("#inc-filter").addEventListener("click", (e) => {
    const b = e.target.closest("button[data-f]");
    if (!b) return;
    incFilter = b.dataset.f;
    $$("#inc-filter button").forEach((x) => x.setAttribute("aria-pressed", String(x === b)));
    renderIncidentsList();
  });
  $$("#inc-tablist button").forEach((b) => b.addEventListener("click", () => {
    activeIncSub = b.dataset.sub;
    renderIncidentDetail();
  }));
  $("#inc-copy").addEventListener("click", async (e) => {
    if (!selectedIncDetail) return;
    if (await copyText(JSON.stringify(selectedIncDetail, null, 2))) {
      e.currentTarget.textContent = "Copied";
      setTimeout(() => { e.currentTarget.textContent = "Copy JSON"; }, 1400);
    }
  });

  document.addEventListener("keydown", (e) => {
    if (e.target.closest("input, textarea, select")) {
      if (e.key === "Escape") e.target.blur();
      return;
    }
    if (e.metaKey || e.ctrlKey || e.altKey) return;
    if (activeView === "console") {
      const tabs = ["nodes", "wardens", "proposals", "antibodies", "perimeter", "stream"];
      if (e.key >= "1" && e.key <= "6") setDockTab(tabs[Number(e.key) - 1]);
      else if (e.key.toLowerCase() === "l") setDockTab("stream");
    } else {
      const rows = filteredIncidents();
      if ((e.key === "j" || e.key === "ArrowDown") && rows.length) {
        e.preventDefault();
        const i = rows.findIndex((r) => r.incident_id === selectedIncID);
        selectIncident(rows[Math.min(rows.length - 1, i < 0 ? 0 : i + 1)].incident_id);
      } else if ((e.key === "k" || e.key === "ArrowUp") && rows.length) {
        e.preventDefault();
        const i = rows.findIndex((r) => r.incident_id === selectedIncID);
        selectIncident(rows[Math.max(0, i < 0 ? 0 : i - 1)].incident_id);
      } else if (e.key >= "1" && e.key <= "4") {
        activeIncSub = ["timeline", "diff", "antibody", "raw"][Number(e.key) - 1];
        renderIncidentDetail();
      } else if (e.key === "/") {
        e.preventDefault();
        $("#inc-search").focus();
      }
    }
  });

  /* ---------- Live SSE Stream ---------- */
  function setSSEStatus(state) {
    const b = $("#sse-badge");
    b.dataset.s = state;
    b.querySelector("span").textContent = state === "live" ? "LIVE" : state === "reconnecting" ? "RECONNECTING" : "CONNECTING";
  }

  function applySnapshot(data) {
    snap = data;
    if (Array.isArray(data.recent_events) && liveEvents.length === 0) {
      liveEvents = data.recent_events.slice(-400);
    }
    renderTopBar(data);
    renderFooter(data);
    if (activeView === "console") renderConsole(data);
    else renderIncidentsList();
  }

  function connectSSE() {
    setSSEStatus("connecting");
    const es = new EventSource("api/stream");
    es.addEventListener("open", () => setSSEStatus("live"));
    es.addEventListener("snapshot", (e) => {
      try {
        applySnapshot(JSON.parse(e.data));
        setSSEStatus("live");
      } catch (_) { /* ignore malformed frame */ }
    });
    es.addEventListener("mesh_event", (e) => {
      try {
        const ev = JSON.parse(e.data);
        liveEvents.push(ev);
        if (liveEvents.length > 400) liveEvents.shift();
        $("#cnt-stream").textContent = String(liveEvents.length);
        $("#ticker-text").textContent = `${fmtTime(ev.ts)}  ${ev.host || "mesh"}  ${ev.summary}`;
        if (activeView === "console" && activeTab === "stream") renderStreamPane();
      } catch (_) { /* ignore */ }
    });
    es.addEventListener("error", () => {
      setSSEStatus("reconnecting");
    });
  }

  connectSSE();
})();
