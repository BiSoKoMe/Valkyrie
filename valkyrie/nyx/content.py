"""Detection content — the rule pack, as code.

Every rule here is written against the normalized schema, never against a
collector's native shape, so the same content runs over ETW, eBPF, the existing
psutil poller and a replayed test corpus without modification.

House rules for anything added to this file:

  * **Behavior, not artifacts.** ``powershell.exe ran`` is not a detection.
    ``powershell.exe ran, hidden, with an encoded payload, as a child of Word``
    is. Where a rule must name binaries, it names them as *context* for a
    behavioral condition, not as the condition itself.
  * **Command-line text is optional.** Rules read ``actor.features`` (derived by
    ``schema.cmdline_features``), so a deployment that refuses to capture command
    lines still gets the detection. This is a real privacy property, not a
    disclaimer.
  * **Every rule declares its false positives.** ``fp_notes`` is mandatory and
    validated. If you cannot name the benign activity that looks like your
    detection, you do not understand your detection yet.
  * **Every rule declares a budget.** Noisy rules get small ones; the engine
    suppresses a rule that exceeds it rather than letting it drown the console.

Coverage is intentionally broad-but-shallow across the kill chain rather than
deep in one tactic: the correlator's power comes from stage *diversity*, so
thin coverage of ten tactics detects more real intrusions than thick coverage
of two.
"""

from __future__ import annotations

from .graph import EDGE_RENAMED, ENT_DOMAIN, ENT_PROCESS
from .rules import (
    AncestryRule, BaselineRule, RarityRule, SequenceRule, SequenceStage,
    SingleEventRule, ThresholdRule,
)
from .schema import (
    EV_AUTH, EV_PRIV_CHANGE, EV_DNS_QUERY, EV_FILE_READ, EV_FILE_RENAME, EV_FILE_WRITE,
    EV_MODULE_LOAD, EV_NET_CONNECT, EV_PROCESS_START, EV_REGISTRY_SET,
    EV_SERVICE_INSTALL, EV_TASK_REGISTER, Event, integrity_rank,
)

# ---------------------------------------------------------------------------
# Shared vocabulary
# ---------------------------------------------------------------------------

# Vocabulary is deliberately cross-platform. The eBPF sensor runs on Linux, so
# a Windows-only vocabulary means excellent telemetry that no rule can match —
# the collector and the content have to cover the same platforms or neither is
# worth having.
SHELLS = frozenset({
    # Windows
    "cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe",
    "mshta.exe", "python.exe",
    # Unix
    "bash", "sh", "dash", "zsh", "ash", "ksh", "fish", "csh", "tcsh",
    "python3", "python", "perl", "ruby", "php", "node", "pwsh",
})

# Signed system binaries routinely abused to execute attacker code. Presence is
# never the detection — always presence *plus* a behavioral condition.
LOLBINS = frozenset({
    "powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe",
    "mshta.exe", "regsvr32.exe", "rundll32.exe", "certutil.exe", "bitsadmin.exe",
    "msbuild.exe", "installutil.exe", "regasm.exe", "regsvcs.exe", "wmic.exe",
    "curl.exe", "schtasks.exe", "at.exe", "sc.exe", "msiexec.exe", "forfiles.exe",
    "odbcconf.exe", "pcalua.exe", "cmstp.exe",
    # Unix equivalents: signed, present everywhere, and the standard way to
    # fetch, decode and execute without dropping a recognisable binary.
    "curl", "wget", "nc", "ncat", "netcat", "socat", "base64", "xxd",
    "openssl", "awk", "gawk", "mawk", "tclsh", "lua", "xterm", "env",
    "busybox", "systemd-run",
})

OFFICE = frozenset({
    "winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "onenote.exe",
    "msaccess.exe", "visio.exe",
})

BROWSERS = frozenset({
    "chrome.exe", "msedge.exe", "firefox.exe", "brave.exe", "opera.exe",
    "iexplore.exe", "safari",
})

DISCOVERY_TOOLS = frozenset({
    # Windows
    "whoami.exe", "net.exe", "net1.exe", "nltest.exe", "systeminfo.exe",
    "ipconfig.exe", "arp.exe", "route.exe", "netstat.exe", "quser.exe",
    "tasklist.exe", "dsquery.exe", "hostname.exe", "wmic.exe",
    # Unix. Individually these are as ordinary as breathing, which is why the
    # rule requires several DISTINCT ones from one lineage inside two minutes
    # rather than matching any single invocation.
    "whoami", "id", "hostname", "uname", "netstat", "ss", "arp", "route",
    "lsof", "getent", "last", "w", "who", "groups", "domainname",
})

# User-writable, low-trust locations.
LOW_TRUST_PATHS = (
    "/temp/", "/tmp/", "/downloads/", "/appdata/local/temp",
    "/windows/temp/", "/var/tmp/", "/public/", "/programdata/",
    "/users/public/",
)

# Names attackers impersonate: core Windows processes that must only ever run
# from a system directory, plus the abusable signed binaries. Matching on the
# NAME is never the detection — it is always name + wrong location + unsigned.
SYSTEM_BINARY_NAMES = frozenset({
    "svchost.exe", "lsass.exe", "services.exe", "csrss.exe", "winlogon.exe",
    "smss.exe", "wininit.exe", "explorer.exe", "spoolsv.exe", "taskhostw.exe",
    "dllhost.exe", "conhost.exe", "searchindexer.exe", "runtimebroker.exe",
    # Unix daemons an implant impersonates for the same reason: they are
    # expected in `ps` output and nobody looks twice.
    "systemd", "sshd", "cron", "crond", "init", "kthreadd", "dbus-daemon",
    "rsyslogd", "udevd", "systemd-journald", "kworker", "auditd",
})

# Locations only trusted, installed software should execute from.
SYSTEM_PATHS = (
    "/windows/system32/", "/windows/syswow64/", "/program files/",
    "/usr/bin/", "/usr/sbin/", "/bin/", "/sbin/", "/usr/local/bin/",
    "/usr/local/sbin/", "/usr/libexec/", "/usr/lib/", "/lib/", "/usr/lib64/",
    "/system/library/",
)

# Not every system binary lives in the system directory. explorer.exe lives in
# C:\Windows itself, and a "not in System32" rule therefore flags it on every
# Windows machine in existence — which is how a masquerade rule becomes noise
# nobody trusts. The exceptions are enumerable, so enumerate them.
CANONICAL_LOCATIONS = {
    "explorer.exe": ("/windows/explorer.exe",),
    "smss.exe":     ("/windows/system32/smss.exe",),
    "systemd":      ("/usr/lib/systemd/", "/lib/systemd/", "/sbin/init",
                     "/usr/sbin/init"),
    "init":         ("/sbin/init", "/usr/sbin/init", "/usr/lib/systemd/"),
    "udevd":        ("/usr/lib/systemd/", "/lib/systemd/"),
    "systemd-journald": ("/usr/lib/systemd/", "/lib/systemd/"),
}

# Credential material. Reading these is almost never legitimate for a
# non-system process.
CREDENTIAL_PATHS = (
    "/windows/system32/config/sam", "/windows/ntds/ntds.dit",
    "/windows/system32/config/security", "/etc/shadow",
    "/.aws/credentials", "/.ssh/id_rsa", "/.config/gcloud/credentials",
    "/login keychain", "/logins.json", "/key4.db",
)

# Fragments are FORWARD-slashed: _in() normalizes the haystack with _p(), so a
# backslashed fragment here can never match. (This is why the rule pack is
# tested against a corpus — the first version of this tuple was silently dead.)
RUN_KEYS = (
    "/software/microsoft/windows/currentversion/run",
    "/software/microsoft/windows/currentversion/runonce",
    "/system/currentcontrolset/services",
    "/software/microsoft/windows/currentversion/explorer/shell folders",
    "/library/launchagents/", "/library/launchdaemons/",
)

# Remote-administration ports: a script host reaching these is lateral movement
# until proven otherwise.
LATERAL_PORTS = {445, 135, 3389, 5985, 5986, 22}


# Binaries whose *download* behaviour is itself anomalous. certutil.exe has no
# business fetching a URL; curl does, all day, on every build machine — so the
# ubiquitous Unix fetchers are handled separately below with a discriminator
# that actually separates them (a bare IP rather than a hostname, which is the
# dropper shape and almost never the package-manager shape).
DOWNLOAD_LOLBINS = frozenset({
    "certutil.exe", "bitsadmin.exe", "mshta.exe", "regsvr32.exe",
    "msiexec.exe", "powershell.exe", "pwsh.exe", "cscript.exe", "wscript.exe",
    "nc", "ncat", "netcat", "socat", "busybox",
})
UNIX_FETCHERS = frozenset({"curl", "wget", "curl.exe"})


def _p(path: str) -> str:
    """Separator- and case-normalized path, so one fragment matches both OSes."""
    return (path or "").replace("\\", "/").lower()


def _in(path: str, fragments) -> bool:
    p = _p(path)
    return any(fr in p for fr in fragments)


def _ext(path: str) -> str:
    """Final extension of a path, lowercased ("" when there is none)."""
    tail = _p(path).rsplit("/", 1)[-1]
    return ("." + tail.rsplit(".", 1)[-1]) if "." in tail[1:] else ""


def _canonical(name: str, path: str) -> bool:
    """True when this binary is running from a location it legitimately lives in."""
    exact = CANONICAL_LOCATIONS.get(name)
    return _in(path, exact) if exact else _in(path, SYSTEM_PATHS)


def _feat(ev: Event, key: str, default=0):
    return (ev.actor.features or {}).get(key, default)


# ---------------------------------------------------------------------------
# EXECUTION / INITIAL ACCESS
# ---------------------------------------------------------------------------

office_spawns_shell = AncestryRule(
    id="nyx.exec.office_child_shell",
    title="Office application spawned a script host",
    description="A document application is an ancestor of a shell or script interpreter.",
    severity="high", confidence=0.85, stage="execution",
    technique="T1566.001 — Phishing: Spearphishing Attachment",
    data_sources=(EV_PROCESS_START,),
    fp_notes="Legitimate Office add-ins, VBA-based line-of-business macros, and "
             "some enterprise document-automation tooling spawn cmd/PowerShell. "
             "Baseline the environment before enforcing.",
    recommended=("Retrieve the originating document and its sender",
                 "Inspect the child process command line and network activity",
                 "Check whether macros are enabled by policy for this user"),
    budget=10, labels=("macro", "phishing"),
    ancestor_names=tuple(OFFICE),
    child_match=lambda ev, g: ev.actor.name in SHELLS,
)

browser_spawns_lolbin = AncestryRule(
    id="nyx.exec.browser_child_lolbin",
    title="Browser spawned a living-off-the-land binary",
    description="A browser is an ancestor of a system binary commonly abused for execution.",
    severity="medium", confidence=0.6, stage="execution",
    technique="T1204.002 — User Execution: Malicious File",
    data_sources=(EV_PROCESS_START,),
    fp_notes="Browsers legitimately launch installers (msiexec) and protocol "
             "handlers; enterprise SSO and print flows also spawn helpers.",
    recommended=("Identify the download that preceded this execution",
                 "Check the file's signature and prevalence"),
    budget=15, labels=("drive-by",),
    ancestor_names=tuple(BROWSERS),
    child_match=lambda ev, g: ev.actor.name in LOLBINS,
)

exec_from_low_trust = SingleEventRule(
    id="nyx.exec.low_trust_path",
    title="Execution from a user-writable location",
    description="A process started from temp, downloads, or another low-trust directory.",
    severity="medium", confidence=0.5, stage="execution",
    technique="T1204 — User Execution",
    data_sources=(EV_PROCESS_START,),
    fp_notes="Installers, updaters and developer build output legitimately run "
             "from temp directories. Very common on developer workstations.",
    recommended=("Check the binary's signature and hash prevalence",
                 "Determine how the file arrived on disk"),
    budget=20,
    match=lambda ev, g: bool(ev.actor.path) and _in(ev.actor.path, LOW_TRUST_PATHS),
    entity_of=lambda ev: ev.actor.path,
)

encoded_script = SingleEventRule(
    id="nyx.evasion.encoded_script",
    title="Script host launched with an encoded payload",
    description="A script interpreter was started with an encoded-command flag and "
                "a high-entropy argument blob.",
    severity="high", confidence=0.8, stage="defense_evasion",
    technique="T1027 — Obfuscated Files or Information",
    data_sources=(EV_PROCESS_START,),
    fp_notes="Some management agents (SCCM, RMM tooling) and CI runners legitimately "
             "pass base64-encoded commands. Allow-list by parent, not by flag.",
    recommended=("Decode the payload in a safe environment",
                 "Identify the parent process that supplied the command"),
    budget=12, labels=("obfuscation",),
    match=lambda ev, g: (ev.actor.name in SHELLS
                         and bool(_feat(ev, "encoded_flag"))
                         and _feat(ev, "b64_run", 0) >= 40),
    entity_of=lambda ev: ev.actor.name,
)

hidden_window_script = SingleEventRule(
    id="nyx.evasion.hidden_window",
    title="Script host launched with a hidden window",
    description="A script interpreter was started with window-hiding and profile-"
                "suppressing flags — a combination used to run without the user noticing.",
    severity="medium", confidence=0.55, stage="defense_evasion",
    technique="T1564.003 — Hide Artifacts: Hidden Window",
    data_sources=(EV_PROCESS_START,),
    fp_notes="Scheduled maintenance scripts and software updaters routinely hide "
             "their windows. On servers this fires constantly and should be scoped.",
    recommended=("Correlate with what the script did afterwards",
                 "Check whether the parent is a scheduler or a user process"),
    budget=20,
    match=lambda ev, g: ev.actor.name in SHELLS and bool(_feat(ev, "hidden_flag")),
    entity_of=lambda ev: ev.actor.name,
)

masquerading_binary = SingleEventRule(
    id="nyx.evasion.masquerade_system_name",
    title="Unsigned binary using a system binary's name",
    description="A process carries the name of a Windows system binary but is unsigned "
                "and did not start from a system directory — the cheapest and most "
                "reliable implant tell there is.",
    severity="high", confidence=0.85, stage="defense_evasion",
    technique="T1036.005 — Masquerading: Match Legitimate Name or Location",
    data_sources=(EV_PROCESS_START,),
    fp_notes="Portable copies of legitimate tools, and unsigned in-house builds "
             "named after system utilities, will match. Signature data must be "
             "present for this rule to be meaningful — it self-suppresses without it.",
    recommended=("Hash the binary and compare against the known-good system copy",
                 "Quarantine and inspect the file"),
    budget=8, labels=("masquerade",),
    match=lambda ev, g: ((ev.actor.name in SYSTEM_BINARY_NAMES or ev.actor.name in LOLBINS)
                         and bool(ev.actor.path)
                         and not _canonical(ev.actor.name, ev.actor.path)
                         and ev.actor.signed is False and bool(ev.actor.sha256)),
    entity_of=lambda ev: ev.actor.path,
)

system_name_wrong_location = SingleEventRule(
    id="nyx.evasion.system_name_wrong_path",
    title="System binary name running from a non-system directory",
    description="A process using the name of a core system binary started from a "
                "directory that system binaries never live in.",
    severity="medium", confidence=0.7, stage="defense_evasion",
    technique="T1036.005 — Masquerading: Match Legitimate Name or Location",
    data_sources=(EV_PROCESS_START,),
    fp_notes="Containers and minimal images place real system binaries in "
             "unusual prefixes; portable and vendored copies of tools do the "
             "same. Unlike the signature-based masquerade rule this one needs no "
             "hash or signer, so it works on sensors that do not hash on exec — "
             "at the cost of being weaker evidence, which its severity reflects.",
    recommended=("Compare the binary against the real system copy",
                 "Establish how the file arrived in that directory"),
    budget=12, labels=("masquerade",),
    match=lambda ev, g: (ev.actor.name in SYSTEM_BINARY_NAMES
                         and bool(ev.actor.path)
                         and not _canonical(ev.actor.name, ev.actor.path)),
    entity_of=lambda ev: ev.actor.path,
)

module_from_low_trust = SingleEventRule(
    id="nyx.evasion.module_low_trust",
    title="Module loaded from a user-writable location",
    description="A process loaded a library from temp, downloads, or another low-trust path.",
    severity="medium", confidence=0.6, stage="defense_evasion",
    technique="T1574.002 — Hijack Execution Flow: DLL Side-Loading",
    data_sources=(EV_MODULE_LOAD,),
    fp_notes="Development tooling, plugin architectures and portable applications "
             "load modules from user directories as normal behavior.",
    recommended=("Check the module's signature and origin",
                 "Compare against the vendor's expected module set"),
    budget=15,
    match=lambda ev, g: _in(ev.target_str("path"), LOW_TRUST_PATHS),
    entity_of=lambda ev: ev.target_str("path"),
)

# ---------------------------------------------------------------------------
# COMMAND & CONTROL / INGRESS
# ---------------------------------------------------------------------------

lolbin_download = SingleEventRule(
    id="nyx.c2.lolbin_download",
    title="System binary used to download a payload",
    description="A living-off-the-land binary was invoked with download semantics.",
    severity="high", confidence=0.75, stage="command_and_control",
    technique="T1105 — Ingress Tool Transfer",
    data_sources=(EV_PROCESS_START,),
    fp_notes="certutil and BITS appear in legitimate admin scripts and software "
             "updaters. curl/wget are excluded unless the destination is a bare "
             "IP, because hostname fetches are what every build machine does all "
             "day and matching them would drown a developer workstation.",
    recommended=("Identify the URL and the file written",
                 "Check whether the destination is a known-good software source"),
    budget=12,
    match=lambda ev, g: (
        (ev.actor.name in DOWNLOAD_LOLBINS
         and bool(_feat(ev, "download_hint"))
         and (bool(_feat(ev, "has_url")) or bool(_feat(ev, "has_ip"))))
        # curl/wget only when the destination is a bare IP: fetching from a
        # hostname is what every package manager and CI job does.
        or (ev.actor.name in UNIX_FETCHERS and bool(_feat(ev, "has_ip")))),
    entity_of=lambda ev: ev.actor.name,
)

rare_domain_from_script = RarityRule(
    id="nyx.c2.rare_domain_script_host",
    title="Script host resolved a domain this machine has never seen",
    description="A shell or script interpreter looked up a domain with no local history.",
    severity="medium", confidence=0.5, stage="command_and_control",
    technique="T1071.004 — Application Layer Protocol: DNS",
    data_sources=(EV_DNS_QUERY,),
    fp_notes="First run of any new tool, package installs, and CDN rotation all "
             "produce never-before-seen domains. Rarity is a weak signal alone — "
             "it earns its value inside a chain.",
    recommended=("Check domain age and reputation",
                 "Review what the script host did before and after the lookup"),
    budget=25, labels=("rarity",),
    entity_kind=ENT_DOMAIN,
    entity_of=lambda ev: ev.target_str("domain"),
    max_count=1, min_graph_age=900.0,
    extra_match=lambda ev, g: ev.actor.name in SHELLS or ev.actor.name in LOLBINS,
)

repeated_callback = ThresholdRule(
    id="nyx.c2.repeated_callback",
    title="Repeated callbacks to one destination",
    description="One process contacted the same destination many times in a short window — "
                "the shape of an automated beacon rather than user-driven traffic.",
    severity="medium", confidence=0.55, stage="command_and_control",
    technique="T1071 — Application Layer Protocol",
    data_sources=(EV_DNS_QUERY, EV_NET_CONNECT),
    fp_notes="Telemetry agents, chat clients, mail sync and monitoring software "
             "beacon by design. Prevalence and destination reputation separate them.",
    recommended=("Compare interval regularity against known-good agents",
                 "Check the destination's reputation and registration age"),
    budget=15, labels=("beacon",),
    match=lambda ev, g: bool(ev.target_str("domain", "ip")),
    count=20, window=600.0,
    group_by=lambda ev, g: f"{ev.pkey}->{ev.target_str('domain', 'ip')}",
)

exfil_volume = BaselineRule(
    id="nyx.exfil.outbound_volume",
    title="Outbound volume far above this process's baseline",
    description="A process sent substantially more data than it normally does.",
    severity="medium", confidence=0.5, stage="exfiltration",
    technique="T1041 — Exfiltration Over C2 Channel",
    data_sources=(EV_NET_CONNECT,),
    fp_notes="Backups, cloud sync, large uploads and video calls legitimately "
             "spike. Requires a long learning period to be meaningful.",
    recommended=("Identify the destination and the data volume",
                 "Confirm whether a backup or sync job was running"),
    budget=10,
    feature=lambda ev, g: float(ev.target.get("bytes_out", 0) or 0),
    group_by=lambda ev, g: f"{ev.host}:{ev.actor.name}",
    sigma=4.0, min_observations=50, direction="above",
)

# ---------------------------------------------------------------------------
# CREDENTIAL ACCESS
# ---------------------------------------------------------------------------

credential_store_read = SingleEventRule(
    id="nyx.cred.store_read",
    title="Credential store accessed",
    description="A process read a file that holds credential material.",
    severity="critical", confidence=0.9, stage="credential_access",
    technique="T1003 — OS Credential Dumping",
    data_sources=(EV_FILE_READ,),
    fp_notes="Backup software, endpoint security tooling and domain-controller "
             "maintenance legitimately read these paths. Actor identity is the "
             "discriminator — this rule is high-value precisely because the "
             "legitimate actor set is small and enumerable.",
    recommended=("Isolate the endpoint",
                 "Identify the reading process and its lineage",
                 "Force credential rotation for accounts on this host"),
    budget=5, labels=("credentials",),
    match=lambda ev, g: _in(ev.target_str("path"), CREDENTIAL_PATHS),
    entity_of=lambda ev: ev.target_str("path"),
)

auth_failure_burst = ThresholdRule(
    id="nyx.cred.auth_failure_burst",
    title="Burst of failed authentications",
    description="Many authentication failures for one host in a short window.",
    severity="medium", confidence=0.65, stage="credential_access",
    technique="T1110 — Brute Force",
    data_sources=(EV_AUTH,),
    fp_notes="Expired passwords, misconfigured services and stale mapped drives "
             "generate identical bursts. Distinct-account count is what separates "
             "password spraying from one stuck client.",
    recommended=("Check whether failures span many accounts (spray) or one (brute force)",
                 "Confirm the source address"),
    budget=10,
    match=lambda ev, g: str(ev.target.get("result", "")).lower() in ("failure", "failed", "denied"),
    count=8, window=300.0,
    group_by=lambda ev, g: f"{ev.host}:{ev.target_str('source_ip') or 'local'}",
    distinct_on=lambda ev: ev.target_str("account"),
)

# ---------------------------------------------------------------------------
# PERSISTENCE / PRIVILEGE
# ---------------------------------------------------------------------------

persistence_run_key = SingleEventRule(
    id="nyx.persist.run_key",
    title="Autostart registry key modified",
    description="A process wrote to a registry location that survives reboot.",
    severity="medium", confidence=0.6, stage="persistence",
    technique="T1547.001 — Registry Run Keys / Startup Folder",
    data_sources=(EV_REGISTRY_SET,),
    fp_notes="Every installer and updater writes autostart keys. The signal is the "
             "*actor*: a script host or a binary from a low-trust path writing one.",
    recommended=("Inspect the value written and where it points",
                 "Confirm the writing process is an expected installer"),
    budget=15,
    match=lambda ev, g: (_in(ev.target_str("key"), RUN_KEYS)
                         and (ev.actor.name in SHELLS
                              or ev.actor.name in LOLBINS
                              or _in(ev.actor.path, LOW_TRUST_PATHS))),
    entity_of=lambda ev: ev.target_str("key"),
)

persistence_service_or_task = SingleEventRule(
    id="nyx.persist.service_or_task",
    title="Service or scheduled task registered from a low-trust path",
    description="A new service or scheduled task points at a user-writable location.",
    severity="high", confidence=0.75, stage="persistence",
    technique="T1543.003 / T1053.005 — Create or Modify System Process / Scheduled Task",
    data_sources=(EV_SERVICE_INSTALL, EV_TASK_REGISTER),
    fp_notes="Some legitimate software stages services from ProgramData. "
             "Well-behaved installers target Program Files.",
    recommended=("Inspect the service/task binary path and signature",
                 "Remove the persistence if unrecognised, after collecting the binary"),
    budget=10, labels=("persistence",),
    match=lambda ev, g: _in(ev.target_str("path", "name"), LOW_TRUST_PATHS),
    entity_of=lambda ev: ev.target_str("name", "path"),
)

privilege_escalation = SingleEventRule(
    id="nyx.privesc.integrity_jump",
    title="Process gained a higher integrity level",
    description="A process moved to a higher integrity/privilege level than it started with.",
    severity="high", confidence=0.7, stage="privilege_escalation",
    technique="T1134 — Access Token Manipulation",
    data_sources=(EV_PRIV_CHANGE,),
    fp_notes="Legitimate UAC elevation by user consent looks identical at this layer, "
             "as does a service starting under a system account. Correlate with a "
             "consent prompt where the sensor can observe one. Fires only when the "
             "collector supplies both the old and the new level.",
    recommended=("Determine whether a user consented to elevation",
                 "Review what the process did after elevating"),
    budget=10, labels=("privesc",),
    # The event carries the *new* level in target; ev.actor still holds the level
    # as it was when the collector observed the process, so the comparison is
    # against pre-change state even though the graph has already advanced the node.
    match=lambda ev, g: (
        bool(ev.actor.integrity) and bool(ev.target.get("integrity"))
        and integrity_rank(str(ev.target.get("integrity"))) > integrity_rank(ev.actor.integrity)),
    entity_of=lambda ev: f"{ev.actor.name}:{ev.actor.integrity}->{ev.target.get('integrity')}",
)

# ---------------------------------------------------------------------------
# DISCOVERY / LATERAL MOVEMENT
# ---------------------------------------------------------------------------

discovery_burst = ThresholdRule(
    id="nyx.discovery.tool_burst",
    title="Rapid host and domain enumeration",
    description="One lineage ran several distinct reconnaissance utilities in a short window.",
    severity="medium", confidence=0.7, stage="discovery",
    technique="T1082 / T1087 — System and Account Discovery",
    data_sources=(EV_PROCESS_START,),
    fp_notes="Administrator troubleshooting, inventory agents and login scripts "
             "produce the same pattern. Time of day and the acting account matter.",
    recommended=("Check whether the account is an administrator performing known work",
                 "Review the full lineage for what preceded the enumeration"),
    budget=12, labels=("recon",),
    match=lambda ev, g: ev.actor.name in DISCOVERY_TOOLS,
    count=4, window=120.0,
    group_by=lambda ev, g: g.root_of(ev.pkey) or ev.host,
    distinct_on=lambda ev: ev.actor.name,
)

lateral_movement_attempt = SingleEventRule(
    id="nyx.lateral.remote_admin_port",
    title="Script host connected to a remote administration port",
    description="A shell or script interpreter opened a connection to SMB, RDP, WinRM or SSH.",
    severity="high", confidence=0.7, stage="lateral_movement",
    technique="T1021 — Remote Services",
    data_sources=(EV_NET_CONNECT,),
    fp_notes="Administrative scripting, configuration management and backup agents "
             "do exactly this all day. Scope to non-admin accounts or unusual hours "
             "before enforcing.",
    recommended=("Identify the destination host and the account used",
                 "Check whether the same lineage performed discovery first"),
    budget=12, labels=("lateral",),
    match=lambda ev, g: (ev.actor.name in SHELLS
                         and int(ev.target.get("port", 0) or 0) in LATERAL_PORTS),
    entity_of=lambda ev: f"{ev.target_str('ip')}:{ev.target.get('port', '')}",
)

# ---------------------------------------------------------------------------
# IMPACT
# ---------------------------------------------------------------------------

mass_file_rename = ThresholdRule(
    id="nyx.impact.mass_rename",
    title="Mass file rename — possible ransomware encryption",
    description="One process renamed a large number of distinct files in a short window.",
    severity="critical", confidence=0.85, stage="impact",
    technique="T1486 — Data Encrypted for Impact",
    data_sources=(EV_FILE_RENAME,),
    fp_notes="Bulk media organisers, photo importers, build systems and archive "
             "extraction produce large rename bursts. What separates them is "
             "that they do NOT converge on a single new extension, which is why "
             "the extension is part of the grouping key rather than a note here.",
    recommended=("Isolate the endpoint immediately",
                 "Terminate the renaming process and preserve it for analysis",
                 "Identify the earliest renamed file to scope the blast radius"),
    budget=5, labels=("ransomware",),
    match=lambda ev, g: bool(ev.target_str("path")),
    count=60, window=60.0,
    # Grouped by LINEAGE and by the new extension, not by process. Two reasons,
    # both learned from watching this fire (and not fire) on real telemetry:
    #
    #   * Per-process grouping misses script-driven encryption entirely. A
    #     shell loop spawns a fresh `mv` per file, so every process has exactly
    #     one rename and the threshold is never reached — while the machine is
    #     being encrypted in front of it.
    #   * Including the resulting extension in the key is the discriminator
    #     that separates encryption from bulk file work. Ransomware renames
    #     thousands of files to ONE new extension; a build or a media importer
    #     produces varied names, which split across keys and never accumulate.
    group_by=lambda ev, g: f"{g.root_of(ev.pkey)}:{_ext(ev.target_str('path'))}",
    distinct_on=lambda ev: ev.target_str("path"),
)

shadow_copy_deletion = SingleEventRule(
    id="nyx.impact.shadow_copy_delete",
    title="Backup shadow copies deleted",
    description="A process invoked shadow-copy or backup-catalog deletion — the standard "
                "precursor to ransomware encryption.",
    severity="critical", confidence=0.9, stage="impact",
    technique="T1490 — Inhibit System Recovery",
    data_sources=(EV_PROCESS_START,),
    fp_notes="Disk-cleanup utilities and some backup products legitimately prune "
             "shadow copies, though rarely with these exact invocations.",
    recommended=("Isolate the endpoint immediately",
                 "Verify backup integrity from an offline copy",
                 "Hunt for the process that spawned this"),
    budget=5, labels=("ransomware", "destructive"),
    match=lambda ev, g: (
        ev.actor.name in ("vssadmin.exe", "wbadmin.exe", "wmic.exe", "bcdedit.exe")
        and any(tok in (ev.actor.cmdline or "").lower()
                for tok in ("delete shadows", "delete catalog", "shadowcopy delete",
                            "recoveryenabled no", "ignoreallfailures"))),
    entity_of=lambda ev: ev.actor.name,
)

event_log_cleared = SingleEventRule(
    id="nyx.evasion.event_log_cleared",
    title="Security event log cleared",
    description="A process cleared an event log — destroying the record of what happened.",
    severity="high", confidence=0.85, stage="defense_evasion",
    technique="T1070.001 — Indicator Removal: Clear Windows Event Logs",
    data_sources=(EV_PROCESS_START,),
    fp_notes="Log rotation tooling and imaging/sysprep workflows clear logs "
             "legitimately, typically outside working hours.",
    recommended=("Treat the endpoint as suspect and preserve remaining telemetry",
                 "Retrieve logs from a central collector if one exists"),
    budget=5, labels=("anti-forensics",),
    match=lambda ev, g: (
        ev.actor.name in ("wevtutil.exe", "powershell.exe", "pwsh.exe")
        and any(tok in (ev.actor.cmdline or "").lower()
                for tok in ("cl security", "clear-eventlog", "cl system", "cl application"))),
    entity_of=lambda ev: ev.actor.name,
)

security_tool_exclusion = SingleEventRule(
    id="nyx.evasion.av_exclusion",
    title="Security-tool exclusion added",
    description="A process added an antivirus/EDR exclusion path — carving out a blind spot.",
    severity="high", confidence=0.8, stage="defense_evasion",
    technique="T1562.001 — Impair Defenses: Disable or Modify Tools",
    data_sources=(EV_REGISTRY_SET,),
    fp_notes="IT provisioning and some developer tooling add exclusions by policy. "
             "Legitimate changes usually come from a management agent, not a shell.",
    recommended=("Review the excluded path for hostile content",
                 "Confirm the change came from an approved management system"),
    budget=8, labels=("defense-evasion",),
    match=lambda ev, g: "exclusions" in _p(ev.target_str("key")),
    entity_of=lambda ev: ev.target_str("key"),
)

# ---------------------------------------------------------------------------
# The flagship: a multi-stage sequence
# ---------------------------------------------------------------------------

macro_to_c2 = SequenceRule(
    id="nyx.chain.document_to_c2",
    title="Document → script host → outbound connection",
    description="A document application spawned a script host, which then wrote a file "
                "and reached the network — the canonical macro-delivery chain.",
    severity="critical", confidence=0.9, stage="execution",
    technique="T1566.001 → T1059 → T1105",
    data_sources=(EV_PROCESS_START, EV_FILE_WRITE, EV_NET_CONNECT, EV_DNS_QUERY),
    fp_notes="A document-automation macro that legitimately downloads a template "
             "will complete this chain. The window (5 minutes) and the lineage "
             "scope keep unrelated activity out.",
    recommended=("Isolate the endpoint",
                 "Retrieve the originating document",
                 "Collect the written file and the network destination"),
    budget=5, labels=("macro", "chain"),
    window=300.0,
    stages=(
        SequenceStage("document spawns script host",
                      lambda ev, g: (ev.event_type == EV_PROCESS_START
                                     and ev.actor.name in SHELLS
                                     and g.has_ancestor(ev.pkey, OFFICE) is not None)),
        SequenceStage("script host writes a file",
                      lambda ev, g: (ev.event_type == EV_FILE_WRITE
                                     and ev.actor.name in SHELLS)),
        SequenceStage("script host reaches the network",
                      lambda ev, g: (ev.event_type in (EV_NET_CONNECT, EV_DNS_QUERY)
                                     and ev.actor.name in SHELLS)),
    ),
)


# ---------------------------------------------------------------------------
# The pack
# ---------------------------------------------------------------------------

def builtin_rules() -> list:
    """Every shipped rule, as FRESH instances, in a stable order.

    Two properties, both load-bearing:

    *Fresh.* Stateful rule kinds accumulate sliding windows and partial chain
    progress. The declarations above are module-level templates; handing them
    out directly would share that state across every pipeline in the process
    and make a benchmark's second run depend on its first. ``Rule.fresh()``
    rebuilds each one.

    *Stable order.* A corpus replay must be byte-reproducible, so adding a rule
    appends — it never reorders. Disabled rules are included so the console can
    show them and an operator can turn them on.
    """
    return [r.fresh() for r in _TEMPLATES]


_TEMPLATES = [
    # execution / initial access
    office_spawns_shell, browser_spawns_lolbin, exec_from_low_trust,
    # defense evasion
    encoded_script, hidden_window_script, masquerading_binary,
    system_name_wrong_location, module_from_low_trust, event_log_cleared,
    security_tool_exclusion,
    # command & control / exfiltration
    lolbin_download, rare_domain_from_script, repeated_callback, exfil_volume,
    # credential access
    credential_store_read, auth_failure_burst,
    # persistence / privilege
    persistence_run_key, persistence_service_or_task, privilege_escalation,
    # discovery / lateral movement
    discovery_burst, lateral_movement_attempt,
    # impact
    mass_file_rename, shadow_copy_deletion,
    # multi-stage
    macro_to_c2,
]


def coverage() -> dict:
    """ATT&CK-tactic coverage rendered from rule metadata.

    Publishing your own gaps is how they get closed — this feeds the console's
    coverage view and the quality report, and it is generated, never
    hand-maintained.
    """
    from .rules import STAGES
    out = {s: [] for s in STAGES}
    for r in builtin_rules():
        out.setdefault(r.stage, []).append(
            {"id": r.id, "technique": r.technique, "severity": r.severity,
             "enabled": r.enabled, "budget": r.budget})
    return out


__all__ = ["builtin_rules", "coverage", "BROWSERS", "CANONICAL_LOCATIONS",
           "DISCOVERY_TOOLS",
           "DOWNLOAD_LOLBINS", "UNIX_FETCHERS",
           "LOLBINS", "LOW_TRUST_PATHS", "OFFICE", "SHELLS",
           "SYSTEM_BINARY_NAMES"]
