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
from typing import Callable, Optional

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
# Apply orchestration (download -> verify -> stage -> swap -> health -> rollback)
# ---------------------------------------------------------------------------

@dataclass
class ApplyHooks:
    """Side-effectful operations the apply flow needs, injected so the
    orchestration is deterministic and unit-testable without a network, a
    service, or elevation. :func:`default_hooks` wires the real ones."""
    fetch: "Callable[[str], bytes]"                 # url -> artifact bytes
    unpack: "Callable[[bytes, Path], None]"         # (zip bytes, dest dir)
    stop_service: "Callable[[], None]"
    start_service: "Callable[[], None]"
    health_check: "Callable[[], bool]"


@dataclass
class ApplyResult:
    ok: bool
    version: str
    rolled_back: bool = False
    reason: str = ""


def _default_fetch(url: str, timeout: float = 60.0) -> bytes:
    req = urllib.request.Request(url, headers={"Accept": "application/octet-stream"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read()


def _default_unpack(blob: bytes, dest: Path) -> None:
    import io
    import zipfile
    dest.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(io.BytesIO(blob)) as zf:
        zf.extractall(dest)


def default_hooks() -> ApplyHooks:
    from ..service_manager import get_service_status
    from ..ipc import ServiceClient

    def stop_service() -> None:
        from .service import control
        control("stop")

    def start_service() -> None:
        from .service import control
        control("start")

    def health_check() -> bool:
        # Consider the update healthy once the restarted service answers the
        # loopback control API. Callers add retry/backoff around this.
        try:
            return ServiceClient(timeout=2.0).ping()
        except Exception:
            return False

    return ApplyHooks(
        fetch=_default_fetch,
        unpack=_default_unpack,
        stop_service=stop_service,
        start_service=start_service,
        health_check=health_check,
    )


def _versions_root() -> Path:
    """Where staged/live version trees live — under mutable data, never under
    the read-only install root."""
    from ..config import DATA_DIR
    return DATA_DIR / "versions"


def apply_update(manifest: UpdateManifest, hooks: ApplyHooks,
                 versions_root: Optional[Path] = None,
                 current_link: Optional[Path] = None,
                 health_retries: int = 5,
                 health_delay: float = 1.0) -> ApplyResult:
    """Download, verify, stage, atomically swap, health-check, and roll back on
    failure. This is the crash-safe core of ADR-0005.

    Every step that can fail does so *before* the swap, except the health check
    — and a failed health check triggers an automatic rollback to the retained
    previous version. Returns an :class:`ApplyResult`.
    """
    import time as _time

    versions_root = versions_root or _versions_root()
    current_link = current_link or (versions_root / "current")

    # 1. download + integrity (fail closed before touching anything on disk)
    try:
        blob = hooks.fetch(manifest.url)
        verify_artifact(blob, manifest.sha256)          # raises on mismatch
    except UpdateError as exc:
        return ApplyResult(False, manifest.version, reason=f"integrity: {exc}")
    except Exception as exc:  # transport
        return ApplyResult(False, manifest.version, reason=f"download failed: {exc}")

    # 2. unpack to a scratch payload dir, then stage into versions/<v>.staging
    import tempfile
    with tempfile.TemporaryDirectory(prefix="valkyrie-upd-") as tmp:
        payload = Path(tmp) / "payload"
        try:
            hooks.unpack(blob, payload)
            staged = stage_payload(versions_root, manifest.version, payload)
        except Exception as exc:
            return ApplyResult(False, manifest.version, reason=f"stage failed: {exc}")

        # 3. swap with the service stopped
        previous = None
        try:
            hooks.stop_service()
            previous = promote(staged, current_link)
            hooks.start_service()
        except Exception as exc:
            # Swap/boot failed — try to recover to previous and restart.
            if previous is not None and rollback(previous, current_link):
                try:
                    hooks.start_service()
                except Exception:
                    pass
                return ApplyResult(False, manifest.version, rolled_back=True,
                                   reason=f"swap failed, rolled back: {exc}")
            return ApplyResult(False, manifest.version,
                               reason=f"swap failed, no rollback target: {exc}")

    # 4. health check with retry; roll back if the new version won't come up
    healthy = False
    for _ in range(max(1, health_retries)):
        if hooks.health_check():
            healthy = True
            break
        _time.sleep(health_delay)

    if healthy:
        return ApplyResult(True, manifest.version)

    # unhealthy -> rollback
    if previous is not None and rollback(previous, current_link):
        try:
            hooks.stop_service()
            hooks.start_service()
        except Exception:
            pass
        return ApplyResult(False, manifest.version, rolled_back=True,
                           reason="post-update health check failed; rolled back")
    return ApplyResult(False, manifest.version,
                       reason="post-update health check failed; no rollback target")


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def run(check_only: bool = True, channel: str = "stable",
        hooks: Optional[ApplyHooks] = None) -> int:
    """ValkyrieUpdater.exe entry point (also invoked by ``valkyrie update``).

    Returns:
      0  up to date / update applied successfully
      10 update available (check-only)
      11 channel not configured
      12 verification/transport failure at check time
      13 apply failed (rolled back or no-op — machine remains on old version)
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

    # Applying swaps live binaries and requires the service stopped + elevation.
    _out(f"Applying update {result.current} -> {result.latest} ...")
    hooks = hooks or default_hooks()
    outcome = apply_update(result.manifest, hooks)
    if outcome.ok:
        _out(f"Update applied: now running {outcome.version}.")
        return 0
    if outcome.rolled_back:
        _err(f"Update failed and was rolled back: {outcome.reason}")
    else:
        _err(f"Update failed: {outcome.reason}")
    return 13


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
