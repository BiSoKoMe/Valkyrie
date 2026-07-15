/* ============================================================================
   Development mock bridge — ONLY active when the page is opened with ?mock=1.
   It supplies window.pywebview.api with representative data so the UI can be
   previewed and visually verified without a running engine. It is never used by
   the shipped product (ValkyrieUI loads with no ?mock flag) and adds nothing to
   the real bridge surface.
   ========================================================================== */
(function () {
  "use strict";
  if (!new URLSearchParams(location.search).has("mock")) return;

  const DOMAINS = [
    ["doubleclick.net", "chrome.exe", "blocked", "ads", "advertising tracker"],
    ["google-analytics.com", "chrome.exe", "blocked", "analytics", "background analytics"],
    ["telemetry.microsoft.com", "svchost.exe", "blocked", "telemetry", "windows telemetry"],
    ["cdn.cloudflare.com", "chrome.exe", "allowed", "cdn", "content delivery"],
    ["store.steampowered.com", "steam.exe", "allowed", "app", "first-party"],
    ["graph.facebook.com", "chrome.exe", "blocked", "tracker", "cross-site identifier"],
    ["scorecardresearch.com", "firefox.exe", "blocked", "tracker", "comscore tracker"],
    ["fingerprintjs.com", "chrome.exe", "flagged", "fingerprint", "fingerprint attempt"],
    ["api.github.com", "code.exe", "allowed", "api", "first-party"],
    ["mixpanel.com", "slack.exe", "blocked", "analytics", "product analytics"],
    ["settings-win.data.microsoft.com", "svchost.exe", "blocked", "telemetry", "diagnostic data"],
    ["taboola.com", "msedge.exe", "blocked", "ads", "advertising network"],
    [" static.hotjar.com", "chrome.exe", "blocked", "analytics", "session replay"],
    ["1.1.1.1", "chrome.exe", "flagged", "doh", "DoH bypass attempt"],
  ];
  let t = Date.now();
  function mkEvent(i) {
    const d = DOMAINS[Math.floor(Math.random() * DOMAINS.length)];
    t -= Math.random() * 9000 + 500;
    return { timestamp: new Date(t).toISOString().replace("Z", ""), domain: d[0].trim(), process_name: d[1], decision: d[2], category: d[3], reason: d[4], suspicion: d[2] === "blocked" ? 0.8 : d[2] === "flagged" ? 0.5 : 0.1, url: "" };
  }
  function events(n) { t = Date.now(); return Array.from({ length: n }, (_, i) => mkEvent(i)); }

  const state = {
    protecting: new URLSearchParams(location.search).has("on"),
    base: { total_24h: 18432, dns_blocked: 3271, fw_blocked: 142, flagged: 88, allowed: 15073, elements_cleaned: 914, top_domain: "doubleclick.net", top_process: "chrome.exe", scanner_decisions: 4210, zero_log_active: false },
  };
  function stats() {
    if (!state.protecting) return { total_24h: 0, dns_blocked: 0, fw_blocked: 0, flagged: 0, allowed: 0, elements_cleaned: 0 };
    const j = () => Math.floor(Math.random() * 6);
    const b = state.base;
    return { ...b, dns_blocked: b.dns_blocked + j(), allowed: b.allowed + j() * 3, flagged: b.flagged + (Math.random() < .3 ? 1 : 0), elements_cleaned: b.elements_cleaned + j() };
  }
  function snapshot() {
    return { service_state: state.protecting ? "running" : "stopped", installed: true, running: state.protecting, healthy: state.protecting, protecting: state.protecting, transitioning: false };
  }
  const delay = (ms, v) => new Promise((r) => setTimeout(() => r(v), ms));

  window.pywebview = {
    api: {
      app_info: () => delay(60, { version: "0.2.0", mode: "preview", platform: "windows", web_port: 8090, first_run: false }),
      first_run: () => delay(20, false),
      mark_intro_complete: () => delay(10, true),
      status: () => delay(30, snapshot()),
      live: () => delay(40, { status: snapshot(), stats: stats(), events: state.protecting ? events(60) : [] }),
      page: (name) => {
        if (name === "intelligence") return delay(80, { enabled: true, mode: "active", threats_learned: 214, safe_patterns: 1832, blocklist_domains: 573120, seed_domains: 41000, external_lists: false, app_trust: { tracked: 37, tiers: { untrusted: 6, observing: 22, trusted: 9 }, top_concern: [{ process: "chrome.exe", score: 0.42 }, { process: "svchost.exe", score: 0.31 }] } });
        if (name === "telemetry") return delay(80, { status: "KILLED", settings: [] });
        if (name === "threats" || name === "network") return delay(80, { stats: { enabled: true, incidents: 2 }, incidents: [{ title: "Repeated beacon to unknown host", severity: "medium", entity: "svchost.exe", timeline: [1, 2, 3, 4] }, { title: "Threat-intel IP callback", severity: "high", entity: "chrome.exe", timeline: [1, 2] }] });
        if (name === "identity") return delay(80, { mac: { interfaces: [{ name: "Wi-Fi", current: "AC:BC:32:1D:4E:9F" }] }, vpn: { hop1_conf_exists: false }, zero_log: { active: false } });
        return delay(40, {});
      },
      start_protection: async () => { await delay(2600); state.protecting = true; return { ok: true, reason: "started", protecting: true, state: "running", healthy: true }; },
      stop_protection: async () => { await delay(900); state.protecting = false; return { ok: true, reason: "stopped", protecting: false, state: "stopped", healthy: false }; },
      restart_protection: async () => { await delay(1600); state.protecting = true; return { ok: true, reason: "started", protecting: true }; },
      check_update: () => delay(1400, { available: false, version: "0.2.0" }),
      telemetry_kill: () => delay(400, { results: {} }),
      telemetry_restore: () => delay(400, { results: {} }),
      open_external: () => true, minimize: () => true, hide_to_tray: () => true, show_window: () => true, quit_app: () => true,
    },
  };
  // Signal readiness the way real pywebview does.
  setTimeout(() => window.dispatchEvent(new Event("pywebviewready")), 30);
})();
