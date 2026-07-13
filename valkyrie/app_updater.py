"""Application auto-update — the *apply* half, built on the verified *check* half.

``valkyrie/updater.py`` does the security-critical work: cryptographically verify
that an update manifest was signed by the Valkyrie release key, and that a
downloaded artifact matches its expected hash. It deliberately refuses to
download-and-run. This module adds the orchestration around it:

    fetch manifest + signature  ->  verify (updater.check_update)  ->  is it newer?
      ->  download the installer  ->  verify its SHA-256  ->  stage it
      ->  (only on explicit opt-in) launch it silently to upgrade in place

Security posture (inherited, on purpose): an update channel is the most dangerous
feature a security tool can have, so this stays **fail-closed and opt-in**:
  * A missing/invalid signature is an error, never "no update" — we never proceed
    on an unverified manifest or a hash-mismatched artifact.
  * Auto-*applying* an update is off by default. The default action is to verify
    and stage the signed installer and report it; actually running it requires an
    explicit opt-in from the operator.

The network fetch is injectable so the whole flow is unit-testable offline with a
real signed manifest.
"""

from __future__ import annotations

import platform
import subprocess
import urllib.request
from pathlib import Path
from typing import Callable, Optional

from .updater import (
    UpdateError, UpdateManifest, check_update, verify_artifact,
)

Fetcher = Callable[[str], bytes]


def _http_fetch(url: str, timeout: int = 30) -> bytes:
    """Default fetcher: HTTPS GET returning the body bytes (system trust store)."""
    with urllib.request.urlopen(url, timeout=timeout) as resp:
        return resp.read()


class AppUpdater:
    """Verify → stage → (opt-in) apply a signed Valkyrie installer update."""

    def __init__(self, current_version: str, channel_url: str,
                 public_key_hex: str, stage_dir: Path,
                 fetch: Optional[Fetcher] = None,
                 allow_downgrade: bool = False) -> None:
        self._current = current_version
        self._channel = channel_url.rstrip("/")
        self._pubkey = public_key_hex
        self._stage = Path(stage_dir)
        self._fetch = fetch or _http_fetch
        self._allow_downgrade = allow_downgrade

    # ------------------------------------------------------------------
    # 1. Check (verified)
    # ------------------------------------------------------------------

    def check(self) -> Optional[dict]:
        """Return a verified update descriptor if a newer signed release exists,
        else None. Raises UpdateError on any verification failure — an
        unverifiable manifest is NEVER reported as an available update.
        """
        raw = self._fetch(f"{self._channel}/manifest.json")
        sig = self._fetch(f"{self._channel}/manifest.sig")
        import json
        try:
            manifest = UpdateManifest.from_dict(json.loads(raw.decode("utf-8")))
        except (ValueError, UnicodeDecodeError) as exc:
            raise UpdateError(f"manifest is not valid JSON: {exc}")

        result = check_update(self._current, manifest, sig, self._pubkey,
                              allow_downgrade=self._allow_downgrade)
        if not result.get("update_available"):
            return None
        return {"version": manifest.version, "url": manifest.url,
                "sha256": manifest.sha256, "notes": manifest.notes}

    # ------------------------------------------------------------------
    # 2. Download + hash-verify + stage
    # ------------------------------------------------------------------

    def download(self, info: dict) -> Path:
        """Download the installer named in a verified descriptor, confirm its
        SHA-256, and write it into the staging directory. Returns the path.
        """
        data = self._fetch(info["url"])
        verify_artifact(data, info["sha256"])   # raises on mismatch
        self._stage.mkdir(parents=True, exist_ok=True)
        dest = self._stage / f"ValkyrieSetup-{info['version']}.exe"
        tmp = dest.with_suffix(".exe.part")
        tmp.write_bytes(data)
        tmp.replace(dest)                        # atomic-ish finalize
        return dest

    # ------------------------------------------------------------------
    # 3. Apply (explicit opt-in only)
    # ------------------------------------------------------------------

    def apply(self, installer_path: Path) -> None:
        """Launch the staged installer to upgrade in place. Windows-only.

        Runs Inno Setup's silent switches; the installer's stable AppId performs
        an in-place upgrade and its CloseApplications handling restarts the app.
        """
        if platform.system() != "Windows":
            raise UpdateError("applying an installer update is only supported on Windows")
        p = Path(installer_path)
        if not p.is_file():
            raise UpdateError(f"staged installer not found: {p}")
        # DETACHED so the upgrade survives this process exiting during install.
        creationflags = 0x00000008 | 0x00000200  # DETACHED_PROCESS | NEW_PROCESS_GROUP
        subprocess.Popen(
            [str(p), "/VERYSILENT", "/NORESTART", "/SUPPRESSMSGBOXES"],
            creationflags=creationflags, close_fds=True,
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )

    # ------------------------------------------------------------------
    # Orchestration
    # ------------------------------------------------------------------

    def run_once(self, auto_apply: bool = False) -> dict:
        """Check, and if an update is available, stage it (and apply it only when
        ``auto_apply`` is explicitly True). Returns a status dict; never raises on
        "no update", but propagates UpdateError on a verification failure.
        """
        info = self.check()
        if info is None:
            return {"update_available": False, "current": self._current}
        staged = self.download(info)
        status = {"update_available": True, "version": info["version"],
                  "current": self._current, "staged": str(staged),
                  "applied": False}
        if auto_apply:
            self.apply(staged)
            status["applied"] = True
        return status
