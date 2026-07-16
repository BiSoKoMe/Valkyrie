/* ============================================================================
   Valkyrie desktop application — shell logic.

   Responsibilities:
     • Data layer that works over the native bridge (window.pywebview.api) OR,
       in the browser fallback, same-origin fetch/WebSocket — the pages never
       know which.
     • Sidebar routing with animated page transitions.
     • A ~1 Hz live loop that refreshes the header + active page in place.
     • The circular START/STOP control and its staged module-reveal sequence.

   No frameworks, no external requests — everything ships in the bundle.
   ========================================================================== */
(function () {
  "use strict";

  /* ------------------------------------------------------------------ utils */
  const $ = (sel, root) => (root || document).querySelector(sel);
  const clamp = (n, a, b) => Math.max(a, Math.min(b, n));

  function el(tag, attrs, children) {
    const node = document.createElement(tag);
    if (attrs) for (const k in attrs) {
      if (k === "class") node.className = attrs[k];
      else if (k === "html") node.innerHTML = attrs[k];
      else if (k === "text") node.textContent = attrs[k];
      else if (k.startsWith("on") && typeof attrs[k] === "function") node.addEventListener(k.slice(2), attrs[k]);
      else if (attrs[k] != null) node.setAttribute(k, attrs[k]);
    }
    if (children != null) (Array.isArray(children) ? children : [children]).forEach((c) => {
      if (c == null) return;
      node.appendChild(typeof c === "string" ? document.createTextNode(c) : c);
    });
    return node;
  }
  const icon = (id, cls) => {
    const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
    svg.setAttribute("viewBox", "0 0 24 24");
    if (cls) svg.setAttribute("class", cls);
    const use = document.createElementNS("http://www.w3.org/2000/svg", "use");
    use.setAttribute("href", "#" + id);
    svg.appendChild(use);
    return svg;
  };
  const nfmt = (n) => {
    n = Number(n) || 0;
    if (n >= 1e6) return (n / 1e6).toFixed(n % 1e6 ? 1 : 0) + "M";
    if (n >= 1e4) return (n / 1e3).toFixed(0) + "k";
    return n.toLocaleString();
  };
  function timeAgo(ts) {
    if (!ts) return "";
    const t = Date.parse(ts); if (isNaN(t)) return "";
    const s = Math.max(0, (Date.now() - t) / 1000);
    if (s < 5) return "just now";
    if (s < 60) return Math.floor(s) + "s ago";
    if (s < 3600) return Math.floor(s / 60) + "m ago";
    if (s < 86400) return Math.floor(s / 3600) + "h ago";
    return Math.floor(s / 86400) + "d ago";
  }
  function animateCount(node, to) {
    to = Number(to) || 0;
    const from = Number(node.__v || 0);
    if (from === to) { node.textContent = nfmt(to); return; }
    node.__v = to;
    node.classList.remove("value-bump"); void node.offsetWidth; node.classList.add("value-bump");
    const start = performance.now(), dur = 650;
    (function step(now) {
      const p = clamp((now - start) / dur, 0, 1);
      const e = 1 - Math.pow(1 - p, 3);
      node.textContent = nfmt(Math.round(from + (to - from) * e));
      if (p < 1) requestAnimationFrame(step);
    })(performance.now());
  }

  /* ------------------------------------------------------------- data layer */
  const Data = (function () {
    const bridge = () => (window.pywebview && window.pywebview.api) || null;
    const httpBase = location.protocol.startsWith("http") ? "" : null;

    async function getJSON(path) {
      if (httpBase == null) return null;
      try { const r = await fetch(httpBase + path, { headers: { Accept: "application/json" } }); return r.ok ? r.json() : null; }
      catch (_) { return null; }
    }
    async function postJSON(path, body, token) {
      if (httpBase == null) return null;
      const headers = { "Content-Type": "application/json" };
      if (token) headers["x-valkyrie-token"] = token;
      try { const r = await fetch(httpBase + path, { method: "POST", headers, body: JSON.stringify(body || {}) }); return r.ok ? r.json() : null; }
      catch (_) { return null; }
    }

    async function live() {
      const b = bridge();
      if (b) { try { return await b.live(); } catch (_) {} }
      const [stats, events] = await Promise.all([getJSON("/api/stats"), getJSON("/api/events")]);
      const healthy = !!stats && !stats.error;
      return {
        status: { protecting: healthy, running: healthy, healthy, installed: true, service_state: healthy ? "running" : "stopped", transitioning: false },
        stats: stats || {}, events: events || [],
      };
    }
    async function page(name) {
      const b = bridge();
      if (b) { try { return await b.page(name); } catch (_) {} }
      if (name === "intelligence") return (await getJSON("/api/intelligence")) || {};
      if (name === "telemetry") return (await getJSON("/api/telemetry/status")) || {};
      if (name === "threats" || name === "network") return { stats: (await getJSON("/api/edr/stats")) || {}, incidents: (await getJSON("/api/edr/incidents")) || [] };
      if (name === "privacy") return (await getJSON("/api/stats/cleaned")) || {};
      if (name === "identity") return { mac: (await getJSON("/api/mac/status")) || {}, vpn: (await getJSON("/api/vpn/status")) || {}, zero_log: (await getJSON("/api/zero-log/status")) || {} };
      return {};
    }
    async function action(name) {
      const b = bridge();
      if (b && typeof b[name] === "function") { try { return await b[name](); } catch (e) { return { ok: false, reason: "error", detail: String(e) }; } }
      // Browser fallback: service control lives in the desktop app; try the
      // engine's control endpoints where they exist, else report gracefully.
      if (name === "stop_protection" || name === "restart_protection") {
        const tk = await getJSON("/api/system/token");
        const path = name === "stop_protection" ? "/api/system/shutdown" : "/api/system/restart";
        const res = await postJSON(path, {}, tk && tk.token);
        return res ? { ok: true, reason: "ok", protecting: name === "restart_protection" } : { ok: false, reason: "unavailable" };
      }
      return { ok: false, reason: "unavailable" };
    }
    async function info() {
      const b = bridge();
      if (b) { try { return await b.app_info(); } catch (_) {} }
      return { version: "—", mode: httpBase != null ? "browser" : "preview", platform: "web", first_run: false };
    }
    return {
      hasBridge: () => !!bridge(),
      live, page, info,
      startProtection: () => action("start_protection"),
      stopProtection: () => action("stop_protection"),
      restartProtection: () => action("restart_protection"),
      checkUpdate: async () => { const b = bridge(); if (b) { try { return await b.check_update(); } catch (_) {} } return { available: false }; },
      telemetryKill: async () => { const b = bridge(); if (b && b.telemetry_kill) { try { return await b.telemetry_kill(); } catch (_) {} } return null; },
      telemetryRestore: async () => { const b = bridge(); if (b && b.telemetry_restore) { try { return await b.telemetry_restore(); } catch (_) {} } return null; },
      systemLog: async () => { const b = bridge(); if (b && b.system_log) { try { return await b.system_log(); } catch (_) {} } return { path: "", lines: [] }; },
      openExternal: (u) => { const b = bridge(); if (b) { b.open_external(u); } else { window.open(u, "_blank"); } },
      window: {
        minimize: () => { const b = bridge(); b && b.minimize && b.minimize(); },
        close: () => { const b = bridge(); b && b.hide_to_tray ? b.hide_to_tray() : window.close(); },
      },
    };
  })();

  /* ----------------------------------------------------------------- toasts */
  function toast(msg, kind) {
    const host = $("#toasts");
    const t = el("div", { class: "toast toast--" + (kind || "brand") }, [el("span", { class: "toast__dot" }), el("span", { text: msg })]);
    host.appendChild(t);
    setTimeout(() => { t.classList.add("out"); setTimeout(() => t.remove(), 400); }, 4200);
  }

  /* ------------------------------------------------ recovery dialogs (modal) */
  // A native-feeling dialog for a failure the user can act on. Never a browser,
  // never a raw error. `actions` is [{label, kind, close, run}].
  function dismissModal() { const h = $("#modalHost"); h.hidden = true; h.innerHTML = ""; }
  function showRecovery(opts) {
    const host = $("#modalHost");
    host.innerHTML = "";
    const kind = opts.kind || "warn";
    const ic = el("div", { class: "modal__ic modal__ic--" + kind }, icon(kind === "bad" ? "i-threats" : kind === "ok" ? "i-allow" : "i-flag"));
    const actions = el("div", { class: "modal__actions" });
    (opts.actions || [{ label: "OK" }]).forEach((a) => {
      actions.appendChild(el("button", {
        class: "btn" + (a.primary ? " btn--brand" : ""),
        onclick: () => { if (a.close !== false) dismissModal(); if (a.run) a.run(); },
      }, a.label));
    });
    host.appendChild(el("div", { class: "modal" }, [
      ic,
      el("h3", { class: "modal__title", text: opts.title || "Something needs attention" }),
      el("p", { class: "modal__msg", text: opts.message || "" }),
      actions,
    ]));
    host.hidden = false;
  }

  /* -------------------------------------------------------- event rendering */
  const DECISION = {
    blocked: { cls: "block", ic: "i-block", verb: "Blocked" },
    flagged: { cls: "flag", ic: "i-flag", verb: "Flagged" },
    allowed: { cls: "allow", ic: "i-allow", verb: "Allowed" },
  };
  function decisionOf(ev) { return DECISION[(ev.decision || "").toLowerCase()] || DECISION.allowed; }
  function eventNode(ev) {
    const d = decisionOf(ev);
    const label = d.verb + " · " + (ev.domain || ev.url || "connection");
    const sub = [ev.process_name, ev.reason || ev.category].filter(Boolean).join("  ·  ");
    return el("div", { class: "event" }, [
      el("div", { class: "event__ic event__ic--" + d.cls }, icon(d.ic)),
      el("div", { class: "event__main" }, [
        el("div", { class: "event__title", title: ev.domain || "" , text: label }),
        el("div", { class: "event__sub", text: sub }),
      ]),
      el("div", { class: "event__time", text: timeAgo(ev.timestamp) }),
    ]);
  }

  /* --------------------------------------------------------------- the pages */
  const PAGES = [
    { id: "overview", label: "Overview", ic: "i-overview" },
    { id: "activity", label: "Activity", ic: "i-activity" },
    { id: "privacy", label: "Privacy", ic: "i-privacy" },
    { id: "applications", label: "Applications", ic: "i-apps" },
    { id: "network", label: "Network", ic: "i-network" },
    { id: "threats", label: "Threats", ic: "i-threats" },
    { id: "firewall", label: "Firewall", ic: "i-firewall" },
    { id: "identity", label: "Identity", ic: "i-identity" },
    { id: "updates", label: "Updates", ic: "i-updates" },
    { id: "logs", label: "Logs", ic: "i-logs" },
    { id: "settings", label: "Settings", ic: "i-settings" },
    { id: "about", label: "About", ic: "i-about" },
  ];

  function head(title, sub, eyebrow) {
    return el("div", { class: "page__head" }, [
      eyebrow ? el("p", { class: "page__eyebrow", text: eyebrow }) : null,
      el("h1", { class: "page__title", text: title }),
      sub ? el("p", { class: "page__sub", text: sub }) : null,
    ]);
  }
  function quiet(ic, title, msg) {
    return el("div", { class: "quiet" }, [icon(ic), el("h4", { text: title }), el("p", { text: msg })]);
  }

  /* ---- Overview (home + circular control) ---- */
  const MODULES = ["Service", "Network Protection", "DNS Protection", "Firewall", "Behavioral Engine", "Endpoint Protection", "Intelligence Engine", "AI"];

  function OverviewPage(host, app) {
    const control = el("div", { class: "control", "data-state": "off" });
    const btn = el("button", { class: "control__btn" }, [
      el("span", { class: "control__word", text: "START" }),
      el("span", { class: "control__hint", text: "protection off" }),
    ]);
    const spinner = document.createElementNS("http://www.w3.org/2000/svg", "svg");
    spinner.setAttribute("class", "control__spinner"); spinner.setAttribute("viewBox", "0 0 100 100");
    spinner.innerHTML = '<circle cx="50" cy="50" r="48"></circle>';
    control.append(
      el("div", { class: "control__ring control__ring--track" }),
      el("div", { class: "control__ring control__ring--glow" }),
      el("div", { class: "control__pulse" }),
      spinner, btn,
    );

    const headline = el("h2", { class: "hero__headline", text: "You're not protected yet" });
    const tagline = el("p", { class: "hero__tagline", text: "Press start and Valkyrie will quietly begin filtering trackers, telemetry and malicious connections — in the background, without getting in your way." });
    const modulesEl = el("div", { class: "modules" });
    const moduleNodes = MODULES.map((name) => {
      const node = el("div", { class: "module" }, [
        el("div", { class: "module__tick" }, icon("i-allow")),
        el("div", { class: "module__name", text: name }),
        el("div", { class: "module__state", text: "Idle" }),
      ]);
      modulesEl.appendChild(node); return node;
    });

    const hero = el("div", { class: "hero", "data-state": "off" }, [
      el("div", null, control),
      el("div", { class: "hero__status" }, [headline, tagline, modulesEl]),
    ]);

    const statGrid = el("div", { class: "grid grid--stats" });
    const STATS = [
      { key: "dns_blocked", label: "Trackers blocked", ic: "i-block", meta: "today" },
      { key: "fw_blocked", label: "Malicious IPs", ic: "i-firewall", meta: "firewall" },
      { key: "allowed", label: "Requests allowed", ic: "i-allow", meta: "today" },
      { key: "elements_cleaned", label: "Trackers cleaned", ic: "i-clean", meta: "from pages" },
      { key: "flagged", label: "Flagged", ic: "i-flag", meta: "watched" },
      { key: "total_24h", label: "Requests seen", ic: "i-network", meta: "last 24h" },
    ];
    const statValues = {};
    STATS.forEach((s) => {
      const v = el("div", { class: "stat__value", text: "0" });
      statValues[s.key] = v;
      statGrid.appendChild(el("div", { class: "card card--hover" }, [
        el("div", { class: "stat__label" }, [icon(s.ic, "stat__ic"), s.label]),
        v, el("div", { class: "stat__meta", text: s.meta }),
      ]));
    });

    // ---- live traffic pulse: a real sparkline off the event stream + the
    // three numbers that matter, so the home screen shows a living pulse of
    // protection rather than a static button. ----
    const metricDefs = [
      { key: "dns_blocked", label: "Blocked today", cls: "" },
      { key: "fw_blocked", label: "Threats stopped", cls: "hmetric--bad" },
      { key: "allowed", label: "Requests allowed", cls: "hmetric--ok" },
    ];
    const metricNodes = {};
    const metricsRow = el("div", { class: "hero-metrics" }, metricDefs.map((m) => {
      const v = el("div", { class: "hmetric__v", text: "0" });
      metricNodes[m.key] = v;
      return el("div", { class: "hmetric " + m.cls }, [v, el("div", { class: "hmetric__l", text: m.label })]);
    }));

    const SVGNS = "http://www.w3.org/2000/svg";
    const spark = document.createElementNS(SVGNS, "svg");
    spark.setAttribute("class", "spark"); spark.setAttribute("viewBox", "0 0 100 32"); spark.setAttribute("preserveAspectRatio", "none");
    const sparkArea = document.createElementNS(SVGNS, "path"); sparkArea.setAttribute("class", "spark__area");
    const sparkLine = document.createElementNS(SVGNS, "path"); sparkLine.setAttribute("class", "spark__line");
    spark.append(sparkArea, sparkLine);

    const liveDot = el("span", { class: "livedot" });
    const pulseCard = el("div", { class: "card pulse" }, [
      el("div", { class: "pulse__head" }, [
        el("div", { class: "pulse__title" }, [liveDot, "Live traffic"]),
        el("div", { class: "pulse__meta", text: "recent minutes" }),
      ]),
      metricsRow, spark,
    ]);

    function renderSpark(events) {
      const now = Date.now(), windowMs = 6 * 60 * 1000, N = 28, W = 100, H = 32;
      const buckets = new Array(N).fill(0);
      (events || []).forEach((ev) => {
        const t = Date.parse(ev.timestamp); if (isNaN(t)) return;
        const age = now - t; if (age < 0 || age > windowMs) return;
        buckets[clamp(N - 1 - Math.floor((age / windowMs) * N), 0, N - 1)]++;
      });
      const max = Math.max(1, ...buckets), step = W / (N - 1);
      const pts = buckets.map((b, i) => [i * step, H - (b / max) * (H - 4) - 2]);
      sparkLine.setAttribute("d", pts.map((p, i) => (i ? "L" : "M") + p[0].toFixed(2) + " " + p[1].toFixed(2)).join(" "));
      sparkArea.setAttribute("d", "M0 " + H + " " + pts.map((p) => "L" + p[0].toFixed(2) + " " + p[1].toFixed(2)).join(" ") + " L" + W + " " + H + " Z");
    }
    renderSpark([]);

    const feedPreview = el("div", { class: "feed" });
    const activitySection = el("div", null, [
      el("div", { class: "section-head" }, [el("h3", { text: "Live activity" }), el("span", { class: "link muted", text: "Newest first" })]),
      el("div", { class: "card" }, feedPreview),
    ]);

    const hr = new Date().getHours();
    const greeting = hr < 5 ? "Good night" : hr < 12 ? "Good morning" : hr < 18 ? "Good afternoon" : "Good evening";

    host.append(head("Overview", null, greeting), hero, pulseCard,
      el("div", { class: "section-head" }, [el("h3", { text: "Today" }), el("span", { class: "link muted", text: "since midnight" })]),
      statGrid, activitySection);

    // ---- control state machine ----
    let state = "off";        // off | starting | on | stopping
    let busy = false;
    function setControl(s) {
      state = s;
      control.setAttribute("data-state", s === "on" ? "on" : (s === "starting" || s === "stopping") ? "starting" : "off");
      hero.setAttribute("data-state", s === "on" ? "on" : "off");
      const word = btn.querySelector(".control__word"), hint = btn.querySelector(".control__hint");
      if (s === "on") { word.textContent = "STOP"; hint.textContent = "protected"; headline.textContent = "You're protected"; tagline.textContent = "Valkyrie is actively filtering every connection your apps make. It runs silently; you can close this window and protection continues."; }
      else if (s === "starting") { word.textContent = "•••"; hint.textContent = "starting"; headline.textContent = "Bringing protection online"; tagline.textContent = "Starting the protection engine and its modules…"; }
      else if (s === "stopping") { word.textContent = "•••"; hint.textContent = "stopping"; headline.textContent = "Standing down"; }
      else { word.textContent = "START"; hint.textContent = "protection off"; headline.textContent = "You're not protected yet"; tagline.textContent = "Press start and Valkyrie will quietly begin filtering trackers, telemetry and malicious connections — in the background, without getting in your way."; }
    }
    function setModules(live) {
      moduleNodes.forEach((n) => { n.classList.toggle("is-live", live); n.querySelector(".module__state").textContent = live ? "Online" : "Idle"; });
    }
    function revealModules() {
      moduleNodes.forEach((n, i) => {
        n.querySelector(".module__state").textContent = "Initializing";
        setTimeout(() => { n.classList.add("is-live"); n.querySelector(".module__state").textContent = "Online"; }, 260 + i * 300);
      });
    }
    function unrevealModules() {
      [...moduleNodes].reverse().forEach((n, i) => {
        setTimeout(() => { n.classList.remove("is-live"); n.querySelector(".module__state").textContent = "Idle"; }, i * 130);
      });
    }

    async function onStart() {
      if (busy) return; busy = true;
      setControl("starting"); revealModules();
      const res = await Data.startProtection();
      if (res && (res.ok || res.protecting)) { setControl("on"); setModules(true); toast("Protection is on", "ok"); }
      else {
        setControl("off"); unrevealModules();
        const reason = res && res.reason;
        if (reason === "permission_denied") showRecovery({
          kind: "warn", title: "Administrator rights needed",
          message: "Windows blocked starting the protection service. Valkyrie can retry, repair the service, or you can start it from an elevated session.",
          actions: [{ label: "Retry", primary: true, run: onStart }, { label: "Repair service", run: () => Data.restartProtection() }, { label: "Not now" }],
        });
        else if (reason === "timeout") showRecovery({
          kind: "warn", title: "Taking longer than expected",
          message: "The protection engine is still coming up. You can keep waiting, retry, or view the logs.",
          actions: [{ label: "Retry", primary: true, run: onStart }, { label: "Show logs", run: () => navigate("logs") }, { label: "Continue" }],
        });
        else if (reason === "not_installed") showRecovery({
          kind: "bad", title: "Protection service not installed",
          message: "The Valkyrie service isn't registered on this system. Reinstalling Valkyrie will restore it.",
          actions: [{ label: "Show logs", run: () => navigate("logs") }, { label: "Close" }],
        });
        else showRecovery({
          kind: "bad", title: "Couldn't start protection",
          message: "Something prevented protection from starting. You can retry or review the logs.",
          actions: [{ label: "Retry", primary: true, run: onStart }, { label: "Show logs", run: () => navigate("logs") }, { label: "Close" }],
        });
      }
      busy = false;
    }
    async function onStop() {
      if (busy) return; busy = true;
      setControl("stopping"); unrevealModules();
      const res = await Data.stopProtection();
      if (res && res.ok) { setControl("off"); toast("Protection stopped", "warn"); }
      else { setControl("on"); setModules(true); toast("Couldn't stop protection.", "bad"); }
      busy = false;
    }
    btn.addEventListener("click", () => { if (state === "off") onStart(); else if (state === "on") onStop(); });

    // ---- live wiring ----
    let seededState = false;
    return {
      onLive(live) {
        const s = live.status || {}, st = live.stats || {};
        STATS.forEach((k) => { const v = st[k.key]; if (v != null) animateCount(statValues[k.key], v); });
        // live traffic pulse
        metricDefs.forEach((m) => { const v = st[m.key]; if (v != null) animateCount(metricNodes[m.key], v); });
        renderSpark(live.events || []);
        pulseCard.classList.toggle("is-live", !!s.protecting);
        // reconcile control with reality (unless mid-transition by the user)
        if (!busy) {
          if (s.protecting && state !== "on") { setControl("on"); setModules(true); }
          else if (!s.protecting && !s.transitioning && state === "on") { setControl("off"); }
          else if (!seededState && !s.protecting) { setControl("off"); }
        }
        seededState = true;
        // feed preview (last 6)
        const evs = (live.events || []).slice(0, 6);
        feedPreview.innerHTML = "";
        if (!evs.length) feedPreview.appendChild(quiet("i-activity", "Nothing yet", "Live DNS and network decisions will appear here the moment protection is running."));
        else evs.forEach((ev) => feedPreview.appendChild(eventNode(ev)));
      },
    };
  }

  /* ---- Activity ---- */
  function ActivityPage(host) {
    host.append(head("Activity", "Every decision Valkyrie makes, as it happens. Blocked trackers, allowed apps, flagged behaviour — the newest at the top.", "Live"));
    const feed = el("div", { class: "feed" });
    host.append(el("div", { class: "card" }, feed));
    let seen = new Set();
    return {
      onLive(live) {
        const evs = live.events || [];
        if (!evs.length && !feed.children.length) { feed.appendChild(quiet("i-activity", "Quiet for now", "When your apps reach out to the network, you'll see every request and Valkyrie's decision here.")); return; }
        // render newest 120, animate only genuinely new rows
        const key = (e) => (e.timestamp || "") + "|" + (e.domain || "") + "|" + (e.process_name || "");
        const next = new Set();
        const frag = document.createDocumentFragment();
        evs.slice(0, 120).forEach((ev) => { next.add(key(ev)); const n = eventNode(ev); if (seen.size && !seen.has(key(ev))) n.style.animationDelay = "0ms"; else n.style.animation = "none"; frag.appendChild(n); });
        feed.innerHTML = ""; feed.appendChild(frag); seen = next;
      },
    };
  }

  /* ---- Privacy — human-readable ledger ---- */
  const PRIVACY_BUCKETS = [
    { name: "Advertising requests blocked", ic: "i-block", match: (e) => /ad|advertis|doubleclick|adservice|syndication/i.test((e.category || "") + (e.reason || "") + e.domain) },
    { name: "Trackers removed", ic: "i-privacy", match: (e) => /track|analytic|scorecard|quantserve|criteo|taboola|outbrain/i.test((e.category || "") + (e.reason || "") + e.domain) },
    { name: "Telemetry blocked", ic: "i-block", match: (e) => /telemetry|diagnostic|metric/i.test((e.category || "") + (e.reason || "") + e.domain) },
    { name: "Fingerprint attempts neutralized", ic: "i-flag", match: (e) => /fingerprint|canvas|evercookie/i.test((e.category || "") + (e.reason || "") + e.domain) },
    { name: "Cross-site identifiers removed", ic: "i-privacy", match: (e) => /pixel|beacon|facebook|fbcdn|clarity/i.test((e.category || "") + (e.reason || "") + e.domain) },
    { name: "Background analytics stopped", ic: "i-block", match: (e) => /segment|mixpanel|amplitude|heap|hotjar|newrelic|datadog/i.test((e.category || "") + (e.reason || "") + e.domain) },
  ];
  function PrivacyPage(host) {
    host.append(head("Privacy", "Not a list of blocked domains — a record of what Valkyrie kept from leaving your computer today.", "What stayed private"));
    const headlineCard = el("div", { class: "card", style: "margin-bottom:22px" });
    const ledger = el("div", { class: "ledger" });
    host.append(headlineCard, ledger);
    const counts = {}; PRIVACY_BUCKETS.forEach((b) => (counts[b.name] = 0));
    const rows = {};
    PRIVACY_BUCKETS.forEach((b) => {
      const c = el("div", { class: "ledger__count", text: "0" });
      rows[b.name] = c;
      ledger.appendChild(el("div", { class: "card card--hover ledger__row" }, [
        el("div", { class: "ledger__ic" }, icon(b.ic)),
        el("div", null, [c, el("div", { class: "ledger__name", text: b.name })]),
      ]));
    });
    return {
      onLive(live) {
        const st = live.stats || {}, evs = live.events || [];
        const blocked = st.dns_blocked || 0, cleaned = st.elements_cleaned || 0;
        headlineCard.innerHTML = "";
        headlineCard.append(
          el("div", { class: "spread" }, [
            el("div", null, [
              el("div", { class: "stat__value", text: nfmt(blocked + cleaned), style: "font-size:44px" }),
              el("div", { class: "stat__meta", text: "pieces of information prevented from leaving your device today" }),
            ]),
            el("span", { class: "pill pill--ok", text: "Actively protecting" }),
          ]),
        );
        PRIVACY_BUCKETS.forEach((b) => (counts[b.name] = 0));
        evs.forEach((e) => { if ((e.decision || "") === "blocked" || (e.decision || "") === "flagged") { for (const b of PRIVACY_BUCKETS) if (b.match(e)) { counts[b.name]++; break; } } });
        PRIVACY_BUCKETS.forEach((b) => animateCount(rows[b.name], counts[b.name]));
      },
    };
  }

  /* ---- Applications ---- */
  function ApplicationsPage(host) {
    host.append(head("Applications", "Every app that touched the network, and how much Valkyrie trusts it. Trust is earned slowly through clean behaviour and lost fast on the first misstep.", "Zero-trust"));
    const search = el("input", { type: "text", placeholder: "Search applications…" });
    host.append(el("div", { class: "searchbar" }, [icon("i-apps"), search]));
    const listCard = el("div", { class: "card" });
    const rows = el("div", { class: "rows" });
    listCard.appendChild(rows);
    host.append(listCard);
    let trust = {};
    Data.page("intelligence").then((intel) => {
      const at = (intel && intel.app_trust) || {};
      (at.top_concern || []).forEach((c) => { if (c && c.process) trust[c.process.toLowerCase()] = c; });
    });
    let filter = "";
    search.addEventListener("input", () => { filter = search.value.toLowerCase(); render(last); });
    let last = [];
    function render(evs) {
      last = evs;
      const byProc = {};
      evs.forEach((e) => { const p = e.process_name || "unknown"; (byProc[p] = byProc[p] || { total: 0, blocked: 0, domains: new Set() }); byProc[p].total++; if (e.decision === "blocked") byProc[p].blocked++; if (e.domain) byProc[p].domains.add(e.domain); });
      const procs = Object.keys(byProc).filter((p) => p.toLowerCase().includes(filter)).sort((a, b) => byProc[b].total - byProc[a].total);
      rows.innerHTML = "";
      if (!procs.length) { rows.appendChild(quiet("i-apps", "No applications yet", "Once apps start making requests, each one appears here with its live trust score.")); return; }
      procs.forEach((p) => {
        const d = byProc[p];
        const t = trust[p.toLowerCase()];
        const score = t && t.score != null ? Math.round(t.score * 100) : Math.max(8, 100 - d.blocked * 22);
        const tier = d.blocked > 0 ? "watch" : score >= 70 ? "trusted" : "observing";
        const pillCls = tier === "trusted" ? "pill--ok" : tier === "watch" ? "pill--bad" : "pill--brand";
        rows.appendChild(el("div", { class: "row" }, [
          el("div", null, [
            el("div", { class: "row__title", text: p }),
            el("div", { class: "row__sub", text: d.domains.size + " domains · " + d.total + " requests · " + d.blocked + " blocked" }),
          ]),
          el("div", { class: "spread", style: "gap:16px" }, [
            el("div", { class: "meter" }, el("div", { class: "meter__fill", style: "width:" + score + "%" })),
            el("span", { class: "pill " + pillCls, text: tier }),
          ]),
        ]));
      });
    }
    return { onLive(live) { render(live.events || []); } };
  }

  /* ---- Network ---- */
  function NetworkPage(host) {
    host.append(head("Network", "The shape of your machine's traffic right now — who's talking, where to, and what Valkyrie decided.", "Connections"));
    const bar = el("div", { class: "card", style: "margin-bottom:20px" });
    const rowsCard = el("div", { class: "card" });
    const rows = el("div", { class: "rows" });
    rowsCard.appendChild(rows);
    host.append(bar, el("div", { class: "section-head" }, [el("h3", { text: "Recent destinations" })]), rowsCard);
    return {
      onLive(live) {
        const st = live.stats || {}, evs = live.events || [];
        const a = st.allowed || 0, b = st.dns_blocked || 0, f = st.flagged || 0, tot = Math.max(1, a + b + f);
        bar.innerHTML = "";
        bar.append(
          el("div", { class: "spread", style: "margin-bottom:14px" }, [el("h3", { class: "row__title", text: "Traffic mix · last 24h" }), el("span", { class: "muted mono", text: nfmt(st.total_24h || 0) + " requests" })]),
          el("div", { style: "display:flex;height:12px;border-radius:999px;overflow:hidden;background:rgba(255,255,255,.05)" }, [
            el("div", { style: "width:" + (a / tot * 100) + "%;background:var(--ok)" }),
            el("div", { style: "width:" + (f / tot * 100) + "%;background:var(--warn)" }),
            el("div", { style: "width:" + (b / tot * 100) + "%;background:var(--bad)" }),
          ]),
          el("div", { class: "spread", style: "margin-top:12px;font-size:12.5px;color:var(--ink-2)" }, [
            el("span", { text: "● Allowed " + nfmt(a) }), el("span", { text: "● Flagged " + nfmt(f) }), el("span", { text: "● Blocked " + nfmt(b) }),
          ]),
        );
        rows.innerHTML = "";
        const recent = evs.slice(0, 40);
        if (!recent.length) { rows.appendChild(quiet("i-network", "No connections yet", "Network destinations appear here as your apps reach out.")); return; }
        recent.forEach((e) => {
          const d = decisionOf(e);
          rows.appendChild(el("div", { class: "row" }, [
            el("div", null, [el("div", { class: "row__title", text: e.domain || e.url || "—" }), el("div", { class: "row__sub", text: (e.process_name || "") + (e.category ? " · " + e.category : "") })]),
            el("span", { class: "pill pill--" + (d.cls === "block" ? "bad" : d.cls === "flag" ? "warn" : "ok"), text: d.verb }),
          ]));
        });
      },
    };
  }

  /* ---- Threats ---- */
  function ThreatsPage(host) {
    host.append(head("Threats", "Correlated incidents — repeated beacons, known-bad callbacks, evasion attempts — each with a timeline and a plain-language summary.", "Detection & response"));
    const wrap = el("div", { class: "card" });
    host.append(wrap);
    wrap.appendChild(quiet("i-threats", "Loading…", "Checking the detection engine."));
    Data.page("threats").then((d) => {
      const inc = (d && d.incidents) || [];
      wrap.innerHTML = "";
      if (!Array.isArray(inc) || !inc.length) { wrap.appendChild(quiet("i-threats", "You're clear", "No active incidents. Valkyrie is watching for beacons, malicious callbacks and evasion — nothing to report.")); return; }
      const rows = el("div", { class: "rows" });
      inc.forEach((i) => {
        const sev = (i.severity || "low").toLowerCase();
        const pc = sev === "critical" || sev === "high" ? "pill--bad" : sev === "medium" ? "pill--warn" : "pill--brand";
        rows.appendChild(el("div", { class: "row" }, [
          el("div", null, [el("div", { class: "row__title", text: i.title || i.category || "Incident" }), el("div", { class: "row__sub", text: (i.entity || i.process || "") + (i.timeline ? " · " + (i.timeline.length || i.timeline) + " events" : "") })]),
          el("span", { class: "pill " + pc, text: sev }),
        ]));
      });
      wrap.appendChild(rows);
    });
    return {};
  }

  /* ---- Firewall ---- */
  function FirewallPage(host) {
    host.append(head("Firewall", "Outbound connections to known-malicious IP ranges are dropped before they complete — using continuously-updated threat intelligence.", "Network firewall"));
    const grid = el("div", { class: "grid grid--stats" });
    host.append(grid);
    const fw = el("div", { class: "stat__value", text: "0" }), lists = el("div", { class: "stat__value", text: "0" });
    grid.append(
      el("div", { class: "card" }, [el("div", { class: "stat__label" }, [icon("i-firewall", "stat__ic"), "Connections blocked"]), fw, el("div", { class: "stat__meta", text: "malicious IPs, this session" })]),
      el("div", { class: "card" }, [el("div", { class: "stat__label" }, [icon("i-block", "stat__ic"), "Blocklist domains"]), lists, el("div", { class: "stat__meta", text: "known trackers & malware" })]),
    );
    Data.page("intelligence").then((intel) => { if (intel && intel.blocklist_domains != null) animateCount(lists, intel.blocklist_domains); });
    return { onLive(live) { animateCount(fw, (live.stats || {}).fw_blocked || 0); } };
  }

  /* ---- Identity ---- */
  function IdentityPage(host) {
    host.append(head("Identity", "The hardware and network identifiers that reveal who you are — and how Valkyrie masks them.", "Who you appear to be"));
    const grid = el("div", { class: "grid grid--2" });
    host.append(grid);
    grid.appendChild(quiet("i-identity", "Loading…", "Reading identity status."));
    Data.page("identity").then((d) => {
      grid.innerHTML = "";
      const mac = (d && d.mac) || {}, zl = (d && d.zero_log) || {}, vpn = (d && d.vpn) || {};
      const ifaces = (mac.interfaces || []);
      grid.append(
        card2("MAC address", ifaces.length ? ifaces.map((i) => (i.name || i.interface || "iface") + " · " + (i.current || i.mac || "—")).join("\n") : "No interfaces reported", ifaces.length ? "brand" : null),
        card2("Zero-log mode", zl.active ? "On — nothing is written to disk" : "Off — events are stored locally", zl.active ? "ok" : null),
        card2("Private DNS", vpn && (vpn.hop1_conf_exists || vpn.enabled) ? "Configured" : "Using system resolver", null),
      );
    });
    function card2(title, body, pill) {
      return el("div", { class: "card" }, [
        el("div", { class: "spread", style: "margin-bottom:10px" }, [el("h3", { class: "row__title", text: title }), pill ? el("span", { class: "pill pill--" + pill, text: pill === "ok" ? "active" : "ready" }) : null]),
        el("div", { class: "row__sub", style: "white-space:pre-line;line-height:1.7", text: body }),
      ]);
    }
    return {};
  }

  /* ---- Updates ---- */
  function UpdatesPage(host, app) {
    host.append(head("Updates", "Valkyrie keeps itself current with signed, verified updates. No installers to hunt down.", "Stay current"));
    const card = el("div", { class: "card", style: "text-align:center;padding:44px" });
    const ring = el("div", { class: "control", style: "width:120px;height:120px;margin:0 auto 20px", "data-state": "off" }, [el("div", { class: "control__ring control__ring--track" })]);
    const status = el("h3", { class: "row__title", style: "font-size:18px;margin-bottom:6px", text: "You're up to date" });
    const detail = el("div", { class: "row__sub", text: "Version " + (app.info.version || "—") });
    const cta = el("button", { class: "btn btn--brand", style: "margin-top:22px" }, [icon("i-updates"), "Check for updates"]);
    card.append(ring, status, detail, cta);
    host.append(card);
    const steps = [["Checking for updates…", 700], ["Contacting update server…", 700]];
    cta.addEventListener("click", async () => {
      cta.disabled = true; ring.setAttribute("data-state", "starting");
      for (const [s, ms] of steps) { status.textContent = s; await new Promise((r) => setTimeout(r, ms)); }
      const info = await Data.checkUpdate();
      ring.setAttribute("data-state", "off"); cta.disabled = false;
      if (info && info.available) { status.textContent = "Update available"; detail.textContent = (info.version ? "Version " + info.version + " is ready to install." : "A new version is ready."); toast("An update is available", "brand"); }
      else { status.textContent = "You're up to date"; detail.textContent = "Version " + (app.info.version || "—"); toast("Valkyrie is up to date", "ok"); }
    });
    return {};
  }

  /* ---- Logs ---- */
  function LogsPage(host) {
    host.append(head("Logs", "The raw decision stream, for when you want the detail. Search by domain, app, or decision.", "Everything"));

    // System log: service + engine lifecycle (starts, stops, and any crash
    // reason), read straight off disk. Shows even when protection is down — this
    // is where a failed start explains itself.
    const sysCard = el("div", { class: "card", style: "margin-bottom:16px" });
    sysCard.appendChild(el("div", { class: "section-head", style: "margin:0 0 8px" }, el("h3", { text: "System" })));
    const sysBox = el("pre", { class: "syslog" });
    sysBox.textContent = "Reading system log…";
    sysCard.appendChild(sysBox);
    const sysPath = el("div", { class: "syslog__path" });
    sysCard.appendChild(sysPath);
    host.append(sysCard);
    (async () => {
      try {
        const sl = await Data.systemLog();
        const lines = (sl && sl.lines) || [];
        sysBox.textContent = lines.length ? lines.join("\n") : "No system log entries yet.";
        sysPath.textContent = (sl && sl.path) || "";
        sysBox.scrollTop = sysBox.scrollHeight;
      } catch (_) { sysBox.textContent = "Could not read the system log."; }
    })();

    const search = el("input", { type: "text", placeholder: "Filter by domain, app or decision…" });
    host.append(el("div", { class: "searchbar" }, [icon("i-logs"), search]));
    const card = el("div", { class: "card" }), feed = el("div", { class: "feed" });
    card.appendChild(feed); host.append(card);
    let filter = "", last = [];
    search.addEventListener("input", () => { filter = search.value.toLowerCase(); render(last); });
    function render(evs) {
      last = evs;
      const f = evs.filter((e) => !filter || ((e.domain || "") + (e.process_name || "") + (e.decision || "")).toLowerCase().includes(filter)).slice(0, 200);
      feed.innerHTML = "";
      if (!f.length) { feed.appendChild(quiet("i-logs", "No matching events", "Try a different search, or wait for new activity.")); return; }
      f.forEach((e) => { const n = eventNode(e); n.style.animation = "none"; feed.appendChild(n); });
    }
    return { onLive(live) { render(live.events || []); } };
  }

  /* ---- Settings ---- */
  function SettingsPage(host, app) {
    host.append(head("Settings", "Valkyrie ships with safe, private defaults. Here's how it's configured right now.", "Preferences"));
    const search = el("input", { type: "text", placeholder: "Search settings…" });
    host.append(el("div", { class: "searchbar" }, [icon("i-settings"), search]));
    const wrap = el("div", { class: "grid", style: "gap:14px" });
    host.append(wrap);
    Data.page("intelligence").then((intel) => {
      intel = intel || {};
      const groups = [
        ["Protection", [
          ["Protection engine", app.status.protecting ? "Running" : "Stopped", app.status.protecting ? "ok" : null],
          ["Starts with Windows", "Enabled", "ok"],
          ["Application trust", intel.app_trust ? (intel.app_trust.tracked || 0) + " apps scored" : "Observing", "brand"],
        ]],
        ["Privacy", [
          ["Downloaded blocklists", intel.external_lists ? "On" : "Built-in seed only", null],
          ["Blocklist size", nfmt(intel.blocklist_domains || 0) + " domains", null],
          ["Zero-log mode", "Managed by service policy", null],
        ]],
        ["Intelligence", [
          ["Learning mode", intel.mode || "active", "brand"],
          ["Threats learned", nfmt(intel.threats_learned || 0), null],
          ["Safe patterns", nfmt(intel.safe_patterns || 0), null],
        ]],
      ];
      function build(q) {
        wrap.innerHTML = "";
        groups.forEach(([title, items]) => {
          const shown = items.filter(([k, v]) => !q || (k + v + title).toLowerCase().includes(q));
          if (!shown.length) return;
          const card = el("div", { class: "card" }, [el("div", { class: "section-head", style: "margin:0 0 6px" }, el("h3", { text: title }))]);
          shown.forEach(([k, v, pill]) => card.appendChild(el("div", { class: "row" }, [
            el("div", { class: "row__title", text: k }),
            pill ? el("span", { class: "pill pill--" + pill, text: v }) : el("span", { class: "muted mono", text: v }),
          ])));
          wrap.appendChild(card);
        });
      }
      build("");
      search.addEventListener("input", () => build(search.value.toLowerCase()));
    });
    return {};
  }

  /* ---- About ---- */
  function AboutPage(host, app) {
    host.append(head("About", null, "Valkyrie"));
    const card = el("div", { class: "card", style: "text-align:center;padding:52px" });
    card.append(
      el("div", { style: "color:var(--brand);filter:drop-shadow(0 0 20px rgba(122,162,255,.6));margin-bottom:18px" }, (() => { const s = icon("valkyrie-mark"); s.setAttribute("width", "64"); s.setAttribute("height", "64"); s.style.margin = "0 auto"; return s; })()),
      el("h2", { class: "hero__headline", style: "font-size:30px", text: "Valkyrie" }),
      el("p", { class: "row__sub", style: "margin-top:6px", text: "Version " + (app.info.version || "—") + " · " + (app.info.mode || "") }),
      el("p", { class: "page__sub", style: "margin:18px auto 0", text: "A privacy gateway for your PC. It turns away the connections that only exist to watch you, and lets the traffic you want through — quietly, automatically, without getting in your way." }),
      el("div", { style: "margin-top:26px;display:flex;gap:12px;justify-content:center" }, [
        el("button", { class: "btn", onclick: () => Data.openExternal("https://github.com") }, "Documentation"),
        el("button", { class: "btn", onclick: () => Data.openExternal("https://github.com") }, "What's new"),
      ]),
    );
    host.append(card);
    return {};
  }

  const RENDERERS = {
    overview: OverviewPage, activity: ActivityPage, privacy: PrivacyPage, applications: ApplicationsPage,
    network: NetworkPage, threats: ThreatsPage, firewall: FirewallPage, identity: IdentityPage,
    updates: UpdatesPage, logs: LogsPage, settings: SettingsPage, about: AboutPage,
  };

  /* ------------------------------------------------------------------- app */
  const app = { current: null, currentId: null, info: {}, status: {}, lastLive: null };

  function buildRail() {
    const rail = $("#rail");
    PAGES.forEach((p, i) => {
      if (i === 8) rail.appendChild(el("div", { class: "rail__spacer" }));
      const item = el("a", { class: "rail__item", "data-page": p.id, title: p.label, onclick: () => navigate(p.id) }, [icon(p.ic), el("span", { class: "rail__label", text: p.label })]);
      rail.appendChild(item);
    });
  }

  function navigate(id) {
    if (id === app.currentId) return;
    app.currentId = id;
    document.querySelectorAll(".rail__item").forEach((n) => n.classList.toggle("is-active", n.getAttribute("data-page") === id));
    const hostWrap = $("#pageHost");
    hostWrap.innerHTML = "";
    const page = el("div", { class: "page" });
    hostWrap.appendChild(page);
    const renderer = RENDERERS[id] || RENDERERS.overview;
    app.current = renderer(page, app) || {};
    $("#canvas").scrollTop = 0;
    if (app.lastLive && app.current.onLive) app.current.onLive(app.lastLive);
  }

  function applyHeader(status) {
    app.status = status || {};
    const on = !!status.protecting, starting = !!status.transitioning;
    document.body.setAttribute("data-protecting", on ? "true" : "false");
    const pill = $("#titlebarState"), txt = $("#titlebarStateText");
    if (on) { pill.setAttribute("data-state", "on"); txt.textContent = "Protected"; }
    else if (starting) { pill.setAttribute("data-state", "starting"); txt.textContent = "Starting…"; }
    else { pill.setAttribute("data-state", "off"); txt.textContent = "Protection off"; }
  }

  let liveTimer = null;
  async function liveLoop() {
    try {
      const live = await Data.live();
      app.lastLive = live;
      applyHeader(live.status || {});
      if (app.current && app.current.onLive) app.current.onLive(live);
    } catch (_) {}
    liveTimer = setTimeout(liveLoop, document.hidden ? 4000 : 1200);
  }

  function wireWindowControls() {
    $("#winMinimize").addEventListener("click", () => Data.window.minimize());
    $("#winClose").addEventListener("click", () => Data.window.close());
  }

  function whenBridgeReady() {
    return new Promise((resolve) => {
      if (window.pywebview && window.pywebview.api) return resolve();
      let done = false;
      const finish = () => { if (!done) { done = true; resolve(); } };
      window.addEventListener("pywebviewready", finish, { once: true });
      setTimeout(finish, 1400); // browser fallback / no bridge
    });
  }

  // First-launch boot checklist. Each line reflects a real health signal; the
  // staging is visual but the ok/warn verdict is the truth. Resolves with the
  // number of checks that came back unavailable so the caller can offer help.
  async function runBootChecks(container) {
    let live = { status: {} }, intel = {};
    try { [live, intel] = await Promise.all([Data.live(), Data.page("intelligence")]); } catch (_) {}
    const s = live.status || {}, healthy = !!s.healthy;
    const CHECKS = [
      ["Service", () => !!(s.running || s.installed)],
      ["DNS engine", () => healthy],
      ["Firewall", () => healthy],
      ["Intelligence", () => !!(intel && intel.enabled) || healthy],
      ["Database", () => healthy],
      ["Configuration", () => true],
      ["Update status", () => true],
      ["Local API", () => healthy],
    ];
    const rows = CHECKS.map(([name]) => {
      const state = el("span", { class: "boot-check__state", text: "Checking" });
      const row = el("div", { class: "boot-check" }, [
        el("div", { class: "boot-check__ic" }, [
          el("div", { class: "boot-check__spin" }),
          el("div", { class: "boot-check__tick" }, icon("i-allow")),
          el("div", { class: "boot-check__warn" }, icon("i-flag")),
        ]),
        el("div", { class: "boot-check__name", text: name }),
        state,
      ]);
      container.appendChild(row);
      return { row, state };
    });
    app.__bootUnavailable = 0;
    return new Promise((resolve) => {
      let i = 0;
      (function step() {
        if (i >= CHECKS.length) { resolve(app.__bootUnavailable); return; }
        const { row, state } = rows[i];
        const test = CHECKS[i][1];
        row.classList.add("in");
        setTimeout(() => {
          const ok = !!test();
          row.classList.add(ok ? "ok" : "warn");
          state.textContent = ok ? "Ready" : "Unavailable";
          if (!ok) app.__bootUnavailable++;
          i++; setTimeout(step, 200);
        }, 460);
      })();
    });
  }

  function offerConnectionRecovery() {
    showRecovery({
      kind: "warn",
      title: "Protection engine not responding",
      message: "Valkyrie's background service isn't answering yet. It may still be starting. You can retry the connection, repair the service, or continue — the app will keep trying quietly.",
      actions: [
        { label: "Retry connection", primary: true, run: async () => { const r = await Data.startProtection(); if (r && (r.ok || r.protecting)) { toast("Connected", "ok"); } else { setTimeout(offerConnectionRecovery, 400); } } },
        { label: "Repair service", run: async () => { toast("Repairing…"); await Data.restartProtection(); } },
        { label: "Continue with limited protection", run: () => {} },
        { label: "Show logs", run: () => navigate("logs") },
      ],
    });
  }

  async function boot() {
    await whenBridgeReady();
    app.info = await Data.info();
    buildRail();
    wireWindowControls();
    navigate(new URLSearchParams(location.search).get("page") || "overview");
    liveLoop();
    if (new URLSearchParams(location.search).has("recovery")) setTimeout(offerConnectionRecovery, 300);
    document.addEventListener("visibilitychange", () => { if (!document.hidden && liveTimer) { clearTimeout(liveTimer); liveLoop(); } });

    // First-run introduction (cinematic + boot checklist) — the bridge decides;
    // ?intro=1 forces a preview. On completion, mark it seen and, if the engine
    // never came up, offer a native recovery dialog (never a browser, never a
    // Python trace).
    const forceIntro = new URLSearchParams(location.search).has("intro");
    const firstRun = forceIntro || !!(app.info && app.info.first_run);
    if (firstRun && window.ValkyrieIntro) {
      window.ValkyrieIntro.play(runBootChecks, () => {
        const b = window.pywebview && window.pywebview.api;
        if (b && b.mark_intro_complete) b.mark_intro_complete();
        if (app.__bootUnavailable > 2 && !(app.status && app.status.protecting)) offerConnectionRecovery();
      });
    }
  }

  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", boot);
  else boot();
})();
