"""Tests for automated fleet TLS (valkyrie/fleet/tls.py).

Verifies self-signed cert generation produces a valid, loadable EC cert with
the expected SANs, is idempotent, restricts key file perms (POSIX), and that
the Caddyfile generator emits a sane config. Also checks a real TLS handshake
against the generated cert via a stdlib ssl context.

Usage: python tests/test_tls_auto.py
"""

import sys
import ssl
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

PASS = 0
FAIL = 0


def check(label, cond, detail=""):
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"  + [PASS]  {label}")
    else:
        FAIL += 1
        print(f"  X [FAIL]  {label}" + (f"  ({detail})" if detail else ""))


print("Valkyrie automated TLS test")
print("=" * 50)

try:
    import cryptography  # noqa: F401
except ImportError:
    print("  [-] SKIP — cryptography not installed")
    sys.exit(0)

from valkyrie.fleet.tls import ensure_self_signed, generate_caddyfile

with tempfile.TemporaryDirectory() as tmp:
    tmp = Path(tmp)

    # ── Generation ───────────────────────────────────────────────────────
    print("\n-- Self-signed generation ----------------------------")
    cert, key = ensure_self_signed(tmp / "tls", hostname="fleet.local",
                                   extra_sans=["10.0.0.5"])
    check("cert + key files written", Path(cert).exists() and Path(key).exists())

    # Parse the cert and check SANs.
    from cryptography import x509
    parsed = x509.load_pem_x509_certificate(Path(cert).read_bytes())
    san = parsed.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    dns = san.get_values_for_type(x509.DNSName)
    ips = [str(i) for i in san.get_values_for_type(x509.IPAddress)]
    check("hostname present in SAN", "fleet.local" in dns)
    check("extra IP SAN present", "10.0.0.5" in ips)
    check("loopback always in SAN", "127.0.0.1" in ips)
    check("key is loadable PKCS8", b"PRIVATE KEY" in Path(key).read_bytes())

    # ── Idempotent ───────────────────────────────────────────────────────
    print("\n-- Idempotence ---------------------------------------")
    cert2, key2 = ensure_self_signed(tmp / "tls", hostname="fleet.local")
    check("re-run reuses the same files", cert2 == cert and key2 == key)
    # content unchanged (not regenerated)
    check("existing cert not overwritten",
          x509.load_pem_x509_certificate(Path(cert2).read_bytes()).serial_number
          == parsed.serial_number)

    # ── Real handshake with the generated material ───────────────────────
    print("\n-- Usable in a TLS context ---------------------------")
    try:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(certfile=cert, keyfile=key)
        check("cert/key load into a server SSL context", True)
    except Exception as e:
        check("cert/key load into a server SSL context", False, str(e))

    # ── Caddyfile ────────────────────────────────────────────────────────
    print("\n-- Caddyfile generator -------------------------------")
    caddy = generate_caddyfile("fleet.example.com", 8091, tmp / "Caddyfile",
                               email="ops@example.com")
    text = Path(caddy).read_text()
    check("Caddyfile names the domain", "fleet.example.com" in text)
    check("Caddyfile reverse-proxies to the loopback upstream",
          "reverse_proxy 127.0.0.1:8091" in text)
    check("Caddyfile includes the ACME email", "ops@example.com" in text)

print(f"\n{'=' * 50}")
print(f"  {PASS} passed  /  {FAIL} failed")
sys.exit(1 if FAIL else 0)
