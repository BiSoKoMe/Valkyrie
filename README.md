# Valkyrie

**A privacy gateway for your Windows PC.**

---

## Install in one click — the Valkyrie app

> **Just want to use Valkyrie?** Download **`ValkyrieSetup.exe`** and double-click
> it. That's the whole install. It sets up the protection service, the desktop
> app, the updater and the CLI, configures Windows startup and service recovery,
> and starts protecting immediately — **no Python, no Git, no terminal, no
> PowerShell, no batch files, no browser.**
>
> When it finishes, the **Valkyrie desktop app** opens, introduces itself, and
> shows one large control. Protection is already on; the control is there for
> when you want to pause it. Close the window and protection keeps running in the
> background — the tray icon stays. That's it.
>
> How the app is built (native webview shell, the zero-friction start sequence,
> and how it drives the service) is documented in
> **[ADR-0023](docs/adr/0023-desktop-application-shell.md)**; how to build the
> installer is in **[packaging/README.md](packaging/README.md)**.
>
> The rest of this document covers **running Valkyrie from source** (for
> developers and for router deployments). None of it is needed to use the app.

---

## 1. What is Valkyrie

Valkyrie is a bouncer for your internet connection. Every app on your computer constantly makes hidden connections to advertisers, trackers, and data brokers — Valkyrie sits at the door and turns away the ones that are just there to watch you, while letting the traffic you actually want through. It runs quietly in the background and has no noticeable effect on normal browsing: pages load the same, your apps work the same. You just stop being followed.

---

## 2. What it protects against

Valkyrie blocks the ways your machine leaks information about you. It stops background apps from silently "phoning home," using a list of **572,000+ known tracker and ad domains** and a firewall list of **12,000+ malicious IP ranges**. When something brand new shows up that isn't on any list yet, behavioral heuristics can still flag it by the *shape* of the DNS request — an unusually random-looking (high-entropy) hostname, an abnormal burst of lookups from one app, or an abuse-prone TLD. It also switches off **16 of Windows' own built-in tracking systems** (telemetry), and — when the optional Unbound resolver is installed — it looks up website addresses privately instead of leaking every site you visit to Google or Cloudflare. Finally, it watches for apps trying to sneak around your DNS protection (DoH bypass attempts) and flags them.

To be honest about the limits: Valkyrie does **not** hide your physical location from cell towers, it does **not** hide activity from your internet provider (that needs a VPN, which is a planned feature), and it cannot inspect a handful of apps that use certificate pinning — most banking apps, for example — which deliberately refuse any inspection.

---

## 3. Requirements

1. **Windows 10 or 11.**
2. **Python 3.10 or higher**, installed from the official site: <https://www.python.org/downloads/> — **not** the Microsoft Store version, which does not work reliably for a background service. During install, tick **"Add Python to PATH."**
3. **Administrator access** on your computer (needed once, for setup).
4. **Unbound DNS resolver** — optional but recommended for fully private lookups: <https://nlnetlabs.nl/projects/unbound/download/>

---

## 4. Installation (first time only)

You only do this once.

1. Download or clone this repository to a folder on your PC.

2. Open a terminal in the Valkyrie folder. (In File Explorer, open the folder, click the address bar, type `cmd`, and press Enter.)

3. Install the dependencies:

   ```
   pip install -r requirements_modular.txt
   ```

4. Run the one-time setup. In the Valkyrie folder, right-click **`setup_task.ps1`** and choose **"Run with PowerShell."** Click **Yes** on the Administrator prompt when it appears.

   This registers Valkyrie as a Windows task so that, from now on, it can start with full privileges **without** asking you for an Administrator prompt every single time.

That's it. You never need to do step 4 again.

---

## 5. Daily use

**To start protection:**

```
Double-click start_valkyrie.bat
```

No Administrator prompt appears. Valkyrie starts automatically and your browser opens the dashboard at <http://localhost:8090>.

**To stop protection:**

```
Double-click stop_valkyrie.bat
```

Your internet settings return to normal.

That's the whole daily flow — **`start_valkyrie.bat`** to start, **`stop_valkyrie.bat`** to stop. Everything else (the live status, the Running/Stopped indicator, restart controls) is in the dashboard at <http://localhost:8090>.

---

## 6. The dashboard

The dashboard (at <http://localhost:8090>) is your live window into what Valkyrie is doing:

- **Live DNS events** — every domain your computer looks up, in real time, with the decision (allowed, blocked, or flagged).
- **DNS blocked** and **Firewall blocked** counts for the last 24 hours.
- **Which app** made each request, so you can see exactly who was phoning home.
- **MAC address** panel — randomize or restore your Wi-Fi hardware address.
- **System** panel — Windows telemetry status, file-integrity check, and whether zero-log (RAM-only) mode is on.
- **System Control** panel — one-click **Restart Valkyrie** or **Stop Protection** buttons.
- **Security · EDR** link (top-right) — opens the detection & response console.

> **Private by default.** The dashboard now binds to **loopback (`127.0.0.1`)
> only**, so its live browsing feed is *not* reachable from other devices on your
> network. To view it from another device (e.g. a router deployment), start
> Valkyrie with `--web-host 0.0.0.0`; when you do, off-loopback access requires
> the control token in `data/control_token.txt`.

---

## 6b. Security / EDR console

Beyond blocking, Valkyrie ships a **detection & response** console at
<http://localhost:8090/edr>. It interprets what Valkyrie already sees and turns it
into things a defender actually works with.

> **Scope, honestly.** This layer correlates Valkyrie's own **DNS and network
> telemetry** into incidents and lets you respond to them. It is *not* a
> kernel-level EDR: it does not (yet) collect process-tree, file, registry, or
> in-memory telemetry the way a Windows/Linux endpoint sensor would. Think of it
> as **network-layer detection & response with a SOC-style console** — genuinely
> useful, and honest about where its visibility begins and ends. Deeper endpoint
> telemetry (ETW/eBPF) is on the roadmap.

- **Incidents with timelines** — related detections (a repeated beacon, a
  threat-intel-IP callback, a DoH-bypass attempt) are correlated into a single
  incident with a running timeline and an escalating severity, instead of a flat
  wall of alerts.
- **Threat hunting** — a safe, structured query surface over your event history,
  plus one-click saved hunts ("beacon candidates", "noisiest talkers", "rare
  domains", …).
- **Response actions** — block a domain, kill a process, or network-isolate the
  endpoint — **dry-run first** (you see the exact effect before anything happens)
  and fully audited.
- **Automated investigation** — a built-in, fully-local analyst writes up every
  incident with a severity rationale, MITRE ATT&CK techniques, and recommended
  actions. This analyst is **deterministic (rule-based), not a machine-learning
  model** — it runs entirely offline and nothing leaves your machine.
- **Plugin architecture** — drop a `*.py` file into `data/plugins/` to add your
  own detections, responders, or enrichers. Plugins run as ordinary Python with
  Valkyrie's privileges, so loading is gated on trust: place an `allowed.sha256`
  manifest (one approved SHA-256 per line) in the plugin directory and only those
  exact files load — everything else is skipped (fail-closed). Without a manifest
  plugins still load, but each is flagged **unverified** and logged. Full
  sandboxing is on the roadmap.

Full details, including the privacy trade-offs and the signed remote-response
channel for managed fleets, are in **`docs/EDR.md`**.

---

## 6c. Application trust (zero-trust reputation)

Valkyrie treats **every application as untrusted until it proves otherwise**.
For each app it keeps a quiet trust score that goes **up slowly** as the app
behaves — clean, expected lookups over time — and **down fast** the moment it
misbehaves (a blocked destination roughly halves it). Becoming "trusted" takes
both a good track record *and* real observation time, so a burst of activity in
one minute can never fast-track an app; and a formerly-good app that starts
reaching bad places loses its standing immediately. This is Valkyrie's
zero-trust rule made concrete: *policies get stricter when behaviour changes.*

> **Scope, honestly.** The score is computed **entirely on your machine** from
> the DNS decisions Valkyrie already makes — it collects nothing new and sends
> nothing anywhere (and stays in RAM under `--zero-log`). Apps are identified by
> process name, which a determined piece of malware could spoof; hash-based
> identity is the roadmap hardening. By default the score is **observe-only** —
> you can see it (`python -m valkyrie --intelligence-status`), but it changes no
> block/allow outcome. Setting `APP_TRUST_ENFORCE = True` opts in to *hardening
> already-suspicious requests from untrusted apps* (an already-**flagged** lookup
> becomes a block); it will **never** turn an allowed request into a block, so it
> cannot break working software. See **`docs/adr/0015-application-trust-engine.md`**.

---

## 7. Advanced flags

If you prefer to start Valkyrie yourself from a terminal:

```
python -m valkyrie [options]
```

| Flag | What it does |
|------|--------------|
| `--port 53` | DNS listen port (default: `5300`) |
| `--web` | Enable the web dashboard |
| `--web-port 8090` | Dashboard port (default: `8080`; the start scripts use `8090`) |
| `--web-host 0.0.0.0` | Dashboard bind address (default: `127.0.0.1`, loopback-only; use `0.0.0.0` to expose on the LAN — then off-loopback calls require the control token) |
| `--no-ui` | Disable the terminal display (run headless) |
| `--zero-log` | RAM-only mode — nothing is written to disk |
| `--mac-rand` | Randomize your MAC address on reconnect |
| `--tls` | Enable HTTPS/TLS inspection (needs the optional `mitmproxy` package) |
| `--kill-telemetry` | Scan and disable Windows telemetry |
| `--no-edr` | Disable the EDR layer (incidents, hunting, response) |
| `--endpoint` | Enable endpoint telemetry — observe process starts (LOLBins, Office-spawns-shell, temp-dir execution) **and** outbound connections to threat-intel IPs (catches hard-coded-IP C2 that skips DNS), feeding both into the EDR layer |
| `--incidents` | Print current EDR incidents and exit |
| `--hunt NAME` | Run a saved threat hunt and exit (`--hunt list` to see them) |
| `--edr-plugin-dir DIR` | Load third-party EDR plugins from a directory |
| `--debug` | Show detailed DNS forwarding logs |

**Example — the full stack with everything enabled:**

```
python -m valkyrie --port 53 --web --no-ui --web-port 8090 --mac-rand --tls --debug
```

---

## 7b. Standalone executable (`Valkyrie.exe`) — one app, everything on

Prefer a single double-clickable file with no Python install on the target
machine? The **whole app** packages into one **`Valkyrie.exe`** with PyInstaller.
On a Windows machine, run **`build_exe.bat`** (or `build_exe.ps1`); the result is
`dist\Valkyrie.exe`, which keeps its `data\` folder, rules, and logs next to
itself.

**Double-click it and everything comes up at once** — DNS + firewall +
intelligence + application-trust + EDR + endpoint telemetry (process + network) +
the web console — in a single process, and the dashboard opens in your browser.
No scripts, no flags to remember. Running it with no arguments is the same as
`Valkyrie.exe --all`; pass any explicit flag (e.g. `--hunt list`) and it behaves
exactly like `python -m valkyrie`. The genuinely invasive extras — TLS inspection
(`--tls`), MAC randomization (`--mac-rand`), Windows-telemetry killing
(`--kill-telemetry`) — stay opt-in and are never enabled silently; add them on
top when you want them. Full instructions and the (honest) cross-compile caveat
are in **`docs/BUILD_EXE.md`**.

---

## 8. Hardware deployment (GL.iNet)

Valkyrie can also be installed onto a GL.iNet travel router (OpenWrt) so that **every device on the network** — phones, laptops, smart TVs — is protected automatically, with nothing to install on each device. The installer script and its instructions live in **`install_sentry.sh`**; run it on the router over SSH.

---

## 9. Emergency recovery

If anything goes wrong and your internet stops working, the simplest fix is to **double-click `stop_valkyrie.bat`**, which resets everything automatically.

If that isn't available, open **PowerShell as Administrator** and run:

```
taskkill /F /IM python.exe 2>$null
Set-DnsClientServerAddress -InterfaceAlias "Wi-Fi" -ResetServerAddresses
Set-DnsClientServerAddress -InterfaceAlias "Ethernet" -ResetServerAddresses
ipconfig /flushdns
```

This stops Valkyrie, hands your DNS back to normal, and clears the lookup cache.

---

## 10. Project structure

The files a new user actually cares about:

```
Valkyrie\
├── start_valkyrie.bat        Start protection (double-click, daily use)
├── stop_valkyrie.bat         Stop protection (double-click, daily use)
├── setup_task.ps1            One-time setup (run once as Administrator)
├── requirements_modular.txt  Python dependencies to install
├── valkyrie_rules.yaml       Your personal allow / block rules
├── install_sentry.sh         GL.iNet router installer
├── build_exe.bat             Build the single Valkyrie.exe (Windows)
├── start_all.ps1 / stop_all.ps1   The scripts the tasks actually run
├── valkyrie\                 The application itself (python -m valkyrie)
│   ├── __main__.py           Entry point and command-line flags
│   ├── dns_interceptor.py    The DNS bouncer core
│   ├── telemetry_killer.py   Disables Windows telemetry
│   └── web\
│       ├── dashboard.html    The live dashboard
│       └── launcher.html     The visual start/stop page
└── data\                     Blocklists, logs, and database (auto-created)
```

---

## 11. Packaged Windows product — the native desktop app

Valkyrie installs and runs like commercial security software — a single
`ValkyrieSetup.exe`, no Python/Git/terminal required, a background Windows
service that starts at boot, and a **native desktop application** (not a
browser). The engine and security architecture are unchanged; this is a
deployment + presentation layer on top.

**The experience.** Install → the app opens → a short cinematic introduction →
a home screen with one large circular **START/STOP** control. Press it and the
app starts the protection service itself (no scripts), waits until the engine is
healthy, and the control turns to **STOP** as the protection modules come online
one by one. A minimal icon sidebar leads to Overview, Activity, Privacy,
Applications, Network, Threats, Firewall, Identity, Updates, Logs, Settings and
About — all driven live from the engine over the existing loopback API. The
design language is black/graphite glass with thin type and 60fps motion; there
are no Windows buttons, no neon, no clutter.

- **Desktop app architecture:** [ADR-0023](docs/adr/0023-desktop-application-shell.md)
  (native webview shell, zero-friction lifecycle, service-control ACL)
- **Deployment architecture:** [`docs/adr/`](docs/adr/README.md) (ADR-0017…0022)
- **Roadmap & status:** [`docs/DEPLOYMENT_ROADMAP.md`](docs/DEPLOYMENT_ROADMAP.md)
- **Build the installer:** [`packaging/README.md`](packaging/README.md)

The four shipped executables map to `valkyrie/apps/`:
`ValkyrieService.exe` (engine host), `Valkyrie.exe` (**native desktop app +
tray**), `ValkyrieCLI.exe` (`valkyrie status|scan|doctor|…`), and
`ValkyrieUpdater.exe` (signed updates). The desktop UI itself is a bundle of
static files under `valkyrie/web/app/` rendered in a native OS webview; it
contains no engine and talks only to the service. Developer workflow
(`python -m valkyrie`, repo-local `data/`) is unchanged.

---

## 12. Where this is going — Valkyrie · NYX · Aegis

Everything above describes what **exists today**: a privacy gateway with a
network-layer detection & response console on top. The plan for what it becomes
is **[`docs/PLATFORM_ARCHITECTURE.md`](docs/PLATFORM_ARCHITECTURE.md)** — a split
into three separately-deployable planes:

- **Valkyrie** — the sensor and enforcement plane. A Rust sensor consuming
  ETW (Windows) and eBPF (Linux) replaces today's `psutil` poller, so
  short-lived processes, module loads, injection and file-operation ordering
  become visible; plus real containment (network isolation, quarantine,
  persistence rollback). ([ADR-0026](docs/adr/0026-kernel-grade-sensor-strategy.md))
- **NYX** — the intelligence plane, and the part with no incumbent equivalent:
  on-device behavioural learning, **privacy-preserving collective intelligence**
  (fleet-wide prevalence without a central data honeypot, with a tracked
  differential-privacy budget), deception (canaries and honey credentials), and
  continuous **detection assurance** that proves the detections still fire.
  ([ADR-0027](docs/adr/0027-nyx-adaptive-adversarial-intelligence.md))
- **Aegis** — the operations plane: the event lake, detection-as-code with
  tested and signed rule packs, cross-host attack stories, multi-tenancy, and
  automation. ([ADR-0025](docs/adr/0025-three-plane-platform-architecture.md))

> **Status, honestly.** None of the above is built. The three ADRs are
> **Proposed**, the plan document says exactly what exists today versus what does
> not, and this README will keep saying which is which. The reason to trust this
> project is that its documentation has never claimed a capability it did not
> have.
