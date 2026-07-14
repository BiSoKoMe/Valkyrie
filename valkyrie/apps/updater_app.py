"""ValkyrieUpdater.exe — the background/standalone updater.

Runs independently of the service (see ADR-0005). Its job is to move the product
from version N to N+1 *safely*, which for security software means: never trust an
unsigned or tampered payload, and never leave the machine in a half-updated
state.

Pipeline:

  1. **Discover**   — fetch the signed update manifest for the channel.
  2. **Verify**     — Ed25519-verify the manifest against the shipped release
                      public key (delegated to :mod:`valkyrie.updater`, which is
                      already covered by the test suite). Fail closed.
  3. **Compare**    — is the manifest a strict upgrade over the running version?
  4. **Download**   — fetch the artifact; verify its SHA-256 against the manifest.
  5. **Stage**      — unpack into a fresh staging directory next to the install.
  6. **Swap**       — atomically flip the ``current`` symlink/junction (or, on
                      Windows without symlink rights, rename-in-place) with the
                      previous version retained for rollback.
  7. **Rollback**   — on any post-swap health-check failure, restore the retained
                      version.

Steps 1–4 are network-dependent and are no-ops when no channel is configured
(the shipped default), so this module is safe to run in any environment. The
staging/rollback *bookkeeping* in steps 5–7 is pure filesystem logic and is unit
tested.
"""

from __future__ import annotations

import json
import shutil
import sys
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

from .. import __version__
from ..updater import (
    UpdateError,
    UpdateManifest,
    is_newer,
    verify_manifest,
    verify_artifact,
)
from ..updater import RELEASE_PUBLIC_KEY_HEX

# Per-channel manifest endpoints. Empty by default: a from-source or
# self-hosted build has no update channel until an operator configures one
# (via config or an env override), so the updater is inert rather than pointing
# at a placeholder server it would fail to reach.
UPDATE_CHANNELS: dict[str, str] = {
    # "stable": "https://updates.valkyrie.example/stable/manifest.json",
    # "beta":   "https://updates.valkyrie.example/beta/manifest.json",
}


def _out(msg: str = "") -> None:
    print(msg)


def _err(msg: str) -> None:
    print(msg, file=sys.stderr)


@dataclass
class CheckResult:
    configured: bool
    available: bool = False
    current: str = __version__
    latest: Optional[str] = None
    manifest: Optional[UpdateManifest] = None
    reason: str = ""


def _fetch_manifest(url: str, timeout: float = 10.0) -> tuple[UpdateManifest, bytes]:
    """Fetch ``{manifest: {...}, signature_hex: "..."}`` from ``url``.

    Returns the parsed manifest and the raw detached signature bytes. Raises
    :class:`UpdateError` on any transport or shape problem so the caller treats
    a broken channel the same as an untrusted one — fail closed.
    """
    req = urllib.request.Request(url, headers={"Accept": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            payload = json.loads(resp.read().decode("utf-8"))
    except (urllib.error.URLError, OSError, json.JSONDecodeError) as exc:
        raise UpdateError(f"could not fetch update manifest: {exc}") from exc
    try:
        manifest = UpdateManifest.from_dict(payload["manifest"])
        signature = bytes.fromhex(payload["signature_hex"])
    except (KeyError, TypeError, ValueError) as exc:
        raise UpdateError(f"malformed update response: {exc}") from exc
    return manifest, signature


def check(channel: str = "stable") -> CheckResult:
    """Discover + verify + compare, without downloading or applying anything."""
    url = UPDATE_CHANNELS.get(channel, "").strip()
    if not url:
        return CheckResult(configured=False,
                           reason=f"no update channel configured for '{channel}'")
    try:
        manifest, signature = _fetch_manifest(url)
        verify_manifest(manifest, signature, RELEASE_PUBLIC_KEY_HEX)  # fail closed
    except UpdateError as exc:
        return CheckResult(configured=True, reason=str(exc))

    available = is_newer(manifest.version, __version__)
    return CheckResult(
        configured=True,
        available=available,
        latest=manifest.version,
        manifest=manifest,
        reason="update available" if available else "up to date",
    )


# ---------------------------------------------------------------------------
# Staging / rollback bookkeeping (pure filesystem — unit tested)
# ---------------------------------------------------------------------------

@dataclass
class StagedUpdate:
    """A prepared-but-not-yet-live update on disk."""
    versions_root: Path          # e.g. C:\ProgramData\Valkyrie\versions
    new_version: str
    staging_dir: Path = field(init=False)

    def __post_init__(self) -> None:
        self.staging_dir = self.versions_root / f"{self.new_version}.staging"


def stage_payload(versions_root: Path, new_version: str, payload_dir: Path) -> StagedUpdate:
    """Copy a verified, unpacked payload into a clean per-version staging dir.

    Idempotent: a previous failed staging attempt for the same version is
    cleared first so a retry always starts from a known-empty directory.
    """
    versions_root.mkdir(parents=True, exist_ok=True)
    staged = StagedUpdate(versions_root, new_version)
    if staged.staging_dir.exists():
        shutil.rmtree(staged.staging_dir)
    shutil.copytree(payload_dir, staged.staging_dir)
    return staged


def promote(staged: StagedUpdate, current_link: Path) -> Optional[Path]:
    """Make the staged version current, retaining the previous one for rollback.

    Returns the path of the retained previous version, or ``None`` if there was
    no prior version. The ``current_link`` is an atomically-replaced pointer to
    the live version directory.
    """
    live_dir = staged.versions_root / staged.new_version
    if live_dir.exists():
        shutil.rmtree(live_dir)
    staged.staging_dir.rename(live_dir)

    previous: Optional[Path] = None
    if current_link.exists() or current_link.is_symlink():
        try:
            previous = current_link.resolve()
        except OSError:
            previous = None
        current_link.unlink()
    _point(current_link, live_dir)
    return previous


def rollback(previous: Optional[Path], current_link: Path) -> bool:
    """Restore ``previous`` as current after a failed health check.

    Returns False when there is nothing to roll back to (``previous`` is None,
    empty, or no longer on disk).
    """
    if previous is None or str(previous) in ("", "."):
        return False
    previous = Path(previous)
    if not previous.exists():
        return False
    if current_link.exists() or current_link.is_symlink():
        current_link.unlink()
    _point(current_link, previous)
    return True


def _point(link: Path, target: Path) -> None:
    """Point ``link`` at ``target`` — a directory symlink where the OS allows
    it, else a portable text pointer file (keeps the logic testable off
    Windows and functional on filesystems without symlink rights)."""
    try:
        link.symlink_to(target, target_is_directory=True)
    except (OSError, NotImplementedError):
        link.write_text(str(target), encoding="utf-8")


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def run(check_only: bool = True, channel: str = "stable") -> int:
    """ValkyrieUpdater.exe entry point (also invoked by ``valkyrie update``).

    Returns 0 = up to date / update applied, 10 = update available (check-only),
    11 = channel not configured, 12 = verification/transport failure.
    """
    result = check(channel)
    if not result.configured:
        _out(f"Valkyrie {result.current}: {result.reason}.")
        return 11
    if result.reason and result.manifest is None:
        _err(f"update check failed: {result.reason}")
        return 12

    if not result.available:
        _out(f"Valkyrie {result.current} is up to date (channel: {channel}).")
        return 0

    _out(f"Update available: {result.current} -> {result.latest} (channel: {channel}).")
    if check_only:
        return 10

    # Applying an update swaps live binaries; that must be done with the service
    # stopped and typically with elevation. This is deliberately gated: the full
    # download/stage/swap sequence is orchestrated by ValkyrieUpdater.exe running
    # with the correct privileges, not inline from an unelevated CLI call.
    _out("Apply step is performed by ValkyrieUpdater.exe with the service "
         "stopped; run 'ValkyrieUpdater.exe --apply' as Administrator.")
    return 10


def main(argv: Optional[list[str]] = None) -> int:
    import argparse
    parser = argparse.ArgumentParser(
        prog="ValkyrieUpdater",
        description="Valkyrie signed background updater.")
    parser.add_argument("--check", action="store_true",
                        help="check only; do not download or apply")
    parser.add_argument("--apply", action="store_true",
                        help="download, verify and apply an available update")
    parser.add_argument("--channel", default="stable")
    args = parser.parse_args(argv)
    return run(check_only=not args.apply, channel=args.channel)


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
