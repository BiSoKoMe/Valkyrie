"""Automated TLS for the fleet control plane.

Two paths, so "TLS is on" is a one-flag decision instead of a manual chore:

  - `ensure_self_signed()` mints an EC self-signed cert+key (with proper SANs)
    on first run and reuses it after. Good for internal/lab deployments and to
    make the control plane HTTPS out of the box; agents pin the operator keys
    for real trust, so a self-signed transport cert is acceptable here.

  - `generate_caddyfile()` writes a Caddy config that terminates public TLS
    (automatic Let's Encrypt certificates) and reverse-proxies to the fleet
    process on loopback — the recommended production setup.

Self-signed generation needs `cryptography` (already a project dependency).
"""

from __future__ import annotations

import datetime
import ipaddress
from pathlib import Path
from typing import Optional


def ensure_self_signed(cert_dir, hostname: str = "localhost",
                       extra_sans: Optional[list] = None,
                       days: int = 825) -> tuple[str, str]:
    """Return (cert_path, key_path), generating a self-signed EC cert+key in
    cert_dir if they don't already exist. Idempotent."""
    cert_dir = Path(cert_dir)
    cert_dir.mkdir(parents=True, exist_ok=True)
    cert_path = cert_dir / "fleet_cert.pem"
    key_path = cert_dir / "fleet_key.pem"
    if cert_path.exists() and key_path.exists():
        return str(cert_path), str(key_path)

    try:
        from cryptography import x509
        from cryptography.x509.oid import NameOID
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec
    except ImportError as exc:
        raise RuntimeError("cannot generate a TLS cert: 'cryptography' is not "
                           "installed") from exc

    key = ec.generate_private_key(ec.SECP256R1())

    sans = [x509.DNSName(hostname)]
    for s in (extra_sans or []):
        try:
            sans.append(x509.IPAddress(ipaddress.ip_address(s)))
        except ValueError:
            sans.append(x509.DNSName(s))
    # Always include loopback so a proxy on the same box can connect.
    sans.append(x509.IPAddress(ipaddress.ip_address("127.0.0.1")))

    subject = issuer = x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, hostname),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Valkyrie Fleet"),
    ])
    now = datetime.datetime.utcnow()
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject).issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=days))
        .add_extension(x509.SubjectAlternativeName(sans), critical=False)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )

    key_path.write_bytes(key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption()))
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    try:
        import os
        os.chmod(key_path, 0o600)   # POSIX; no-op on Windows
    except OSError:
        pass
    return str(cert_path), str(key_path)


def generate_caddyfile(domain: str, upstream_port: int, path,
                       email: str = "") -> str:
    """Write a production Caddyfile (auto Let's Encrypt TLS -> loopback proxy)
    and return its path."""
    path = Path(path)
    email_line = f"\n\temail {email}" if email else ""
    content = f"""# Valkyrie fleet control plane — auto-HTTPS via Caddy.
# Run: caddy run --config {path.name}
# Caddy fetches + renews a real TLS cert for {domain} and proxies to the
# fleet process bound on 127.0.0.1:{upstream_port} (start it with
# --fleet-host 127.0.0.1, no --fleet-insecure-http needed).
{{{email_line}
}}

{domain} {{
\treverse_proxy 127.0.0.1:{upstream_port}
}}
"""
    path.write_text(content, encoding="utf-8")
    return str(path)
