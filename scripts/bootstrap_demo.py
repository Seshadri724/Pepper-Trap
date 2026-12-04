"""Generate local demo secrets and a development TLS certificate.

The generated files are written below the repository root and are ignored by
Git:

* ``.env``                  Compose environment (tokens, bait, HMACs)
* ``certs/ca.crt``          Test CA certificate
* ``certs/detector.crt``    Detector server certificate
* ``certs/detector.key``    Detector private key

Nothing generated here is safe for a real deployment.  Use your own secret
manager and a certificate from your PKI for production.
"""

from __future__ import annotations

import argparse
import contextlib
import ipaddress
import os
import secrets
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from services.common.security import compute_hmac

ENV_PATH = ROOT / ".env"
CERTS_DIR = ROOT / "certs"
DATA_DIR = ROOT / "data"
LOGS_DIR = ROOT / "logs"
BACKUPS_DIR = ROOT / "backups"

SENDER_IP = "172.28.0.10"

ENV_ORDER = (
    "PEPPERTRAP_LOG_LEVEL",
    "PEPPERTRAP_MAX_BODY_BYTES",
    "PEPPERTRAP_USERNAME_MAX_LENGTH",
    "PEPPERTRAP_LOG_USERNAMES",
    "PEPPERTRAP_DETECTOR_DB_PATH",
    "PEPPERTRAP_SENDER_TOKEN",
    "PEPPERTRAP_DECOY_TOKEN",
    "PEPPERTRAP_DETECTOR_SENDER_IP",
    "PEPPERTRAP_RECORD_WINDOW_SECONDS",
    "PEPPERTRAP_EARLY_TOLERANCE_SECONDS",
    "PEPPERTRAP_MISSING_AFTER_SECONDS",
    "PEPPERTRAP_DETECTOR_RATE_LIMIT_PER_MINUTE",
    "PEPPERTRAP_SWEEP_INTERVAL_SECONDS",
    "PEPPERTRAP_SWEEPER_ENABLED",
    "PEPPERTRAP_DETECTOR_API_HOST",
    "PEPPERTRAP_DETECTOR_API_PORT",
    "PEPPERTRAP_DETECTOR_METRICS_HOST",
    "PEPPERTRAP_DETECTOR_METRICS_PORT",
    "PEPPERTRAP_TLS_CERTFILE",
    "PEPPERTRAP_TLS_KEYFILE",
    "PEPPERTRAP_DETECTOR_URL",
    "PEPPERTRAP_DETECTOR_CA",
    "PEPPERTRAP_BAIT_USERNAME_HMAC_KEY",
    "PEPPERTRAP_BAIT_PASSWORD_HMAC_KEY",
    "PEPPERTRAP_EXPECTED_USERNAME_HMAC",
    "PEPPERTRAP_EXPECTED_PASSWORD_HMAC",
    "PEPPERTRAP_DECOY_QUEUE_DIR",
    "PEPPERTRAP_DECOY_QUEUE_MAX_EVENTS",
    "PEPPERTRAP_DECOY_QUEUE_MAX_BYTES",
    "PEPPERTRAP_DECOY_RATE_LIMIT_PER_MINUTE",
    "PEPPERTRAP_DECOY_LOGIN_RATE_LIMIT_PER_MINUTE",
    "PEPPERTRAP_DECOY_SESSION_TTL_SECONDS",
    "PEPPERTRAP_DECOY_SESSION_MAX",
    "PEPPERTRAP_DECOY_DELIVERY_ENABLED",
    "PEPPERTRAP_DECOY_DELIVERY_INTERVAL_SECONDS",
    "PEPPERTRAP_DECOY_DELIVERY_TIMEOUT_SECONDS",
    "PEPPERTRAP_DECOY_HTTP_HOST",
    "PEPPERTRAP_DECOY_HTTP_PORT",
    "PEPPERTRAP_DECOY_METRICS_HOST",
    "PEPPERTRAP_DECOY_METRICS_PORT",
    "PEPPERTRAP_DECOY_URL",
    "PEPPERTRAP_BAIT_USERNAME",
    "PEPPERTRAP_BAIT_PASSWORD",
    "PEPPERTRAP_SEND_INTERVAL_MIN_SECONDS",
    "PEPPERTRAP_SEND_INTERVAL_MAX_SECONDS",
    "PEPPERTRAP_HEARTBEAT_INTERVAL_SECONDS",
    "PEPPERTRAP_REQUEST_TIMEOUT_SECONDS",
    "PEPPERTRAP_SENDER_RANDOM_SEED",
    "GRAFANA_ADMIN_USER",
    "GRAFANA_ADMIN_PASSWORD",
)


def _read_env(path: Path) -> dict[str, str]:
    values: dict[str, str] = {}
    if not path.is_file():
        return values
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        values[key.strip()] = value.strip()
    return values


def _new_token() -> str:
    return secrets.token_urlsafe(32)


def _generate_certs(directory: Path) -> None:
    directory.mkdir(parents=True, exist_ok=True)
    now = datetime.now(UTC)
    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "PepperTrap Demo CA")])
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(ca_key, hashes.SHA256())
    )

    server_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    server_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "detector")])
    san = x509.SubjectAlternativeName(
        [
            x509.DNSName("detector"),
            x509.DNSName("detector.test"),
            x509.DNSName("localhost"),
            x509.IPAddress(ipaddress.ip_address("127.0.0.1")),
        ]
    )
    server_cert = (
        x509.CertificateBuilder()
        .subject_name(server_name)
        .issuer_name(ca_name)
        .public_key(server_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=30))
        .add_extension(san, critical=False)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .sign(ca_key, hashes.SHA256())
    )

    (directory / "ca.crt").write_bytes(ca_cert.public_bytes(serialization.Encoding.PEM))
    (directory / "detector.crt").write_bytes(server_cert.public_bytes(serialization.Encoding.PEM))
    key_path = directory / "detector.key"
    key_path.write_bytes(
        server_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )
    # Demo-only key bind-mounted via ./certs:/certs:ro and read by container UID 10001;
    # production Ansible deployments use chown 10001:10001 with mode 0600 instead.
    with contextlib.suppress(OSError):
        os.chmod(key_path, 0o644)


def _build_values(existing: dict[str, str], *, force: bool) -> dict[str, str]:
    def keep(key: str, factory) -> str:
        if not force and existing.get(key):
            return existing[key]
        return factory()

    sender_token = keep("PEPPERTRAP_SENDER_TOKEN", _new_token)
    decoy_token = keep("PEPPERTRAP_DECOY_TOKEN", _new_token)
    if sender_token == decoy_token:
        decoy_token = _new_token()

    bait_username = keep("PEPPERTRAP_BAIT_USERNAME", lambda: f"pepper-{secrets.token_hex(6)}")
    bait_password = keep("PEPPERTRAP_BAIT_PASSWORD", lambda: f"pt-{secrets.token_hex(16)}")
    username_key = keep("PEPPERTRAP_BAIT_USERNAME_HMAC_KEY", lambda: secrets.token_hex(32))
    password_key = keep("PEPPERTRAP_BAIT_PASSWORD_HMAC_KEY", lambda: secrets.token_hex(32))

    return {
        "PEPPERTRAP_LOG_LEVEL": "INFO",
        "PEPPERTRAP_MAX_BODY_BYTES": "32768",
        "PEPPERTRAP_USERNAME_MAX_LENGTH": "64",
        "PEPPERTRAP_LOG_USERNAMES": "false",
        "PEPPERTRAP_DETECTOR_DB_PATH": "/data/detector.sqlite3",
        "PEPPERTRAP_SENDER_TOKEN": sender_token,
        "PEPPERTRAP_DECOY_TOKEN": decoy_token,
        "PEPPERTRAP_DETECTOR_SENDER_IP": SENDER_IP,
        "PEPPERTRAP_RECORD_WINDOW_SECONDS": "10",
        "PEPPERTRAP_EARLY_TOLERANCE_SECONDS": "2",
        "PEPPERTRAP_MISSING_AFTER_SECONDS": "60",
        "PEPPERTRAP_DETECTOR_RATE_LIMIT_PER_MINUTE": "120",
        "PEPPERTRAP_SWEEP_INTERVAL_SECONDS": "5",
        "PEPPERTRAP_SWEEPER_ENABLED": "true",
        "PEPPERTRAP_DETECTOR_API_HOST": "0.0.0.0",
        "PEPPERTRAP_DETECTOR_API_PORT": "8443",
        "PEPPERTRAP_DETECTOR_METRICS_HOST": "0.0.0.0",
        "PEPPERTRAP_DETECTOR_METRICS_PORT": "9100",
        "PEPPERTRAP_TLS_CERTFILE": "/certs/detector.crt",
        "PEPPERTRAP_TLS_KEYFILE": "/certs/detector.key",
        "PEPPERTRAP_DETECTOR_URL": "https://detector:8443",
        "PEPPERTRAP_DETECTOR_CA": "/certs/ca.crt",
        "PEPPERTRAP_BAIT_USERNAME_HMAC_KEY": username_key,
        "PEPPERTRAP_BAIT_PASSWORD_HMAC_KEY": password_key,
        "PEPPERTRAP_EXPECTED_USERNAME_HMAC": compute_hmac(
            bytes.fromhex(username_key), bait_username
        ),
        "PEPPERTRAP_EXPECTED_PASSWORD_HMAC": compute_hmac(
            bytes.fromhex(password_key), bait_password
        ),
        "PEPPERTRAP_DECOY_QUEUE_DIR": "/data/decoy-queue",
        "PEPPERTRAP_DECOY_QUEUE_MAX_EVENTS": "10000",
        "PEPPERTRAP_DECOY_QUEUE_MAX_BYTES": "50000000",
        "PEPPERTRAP_DECOY_RATE_LIMIT_PER_MINUTE": "120",
        "PEPPERTRAP_DECOY_LOGIN_RATE_LIMIT_PER_MINUTE": "30",
        "PEPPERTRAP_DECOY_SESSION_TTL_SECONDS": "3600",
        "PEPPERTRAP_DECOY_SESSION_MAX": "10000",
        "PEPPERTRAP_DECOY_DELIVERY_ENABLED": "true",
        "PEPPERTRAP_DECOY_DELIVERY_INTERVAL_SECONDS": "2",
        "PEPPERTRAP_DECOY_DELIVERY_TIMEOUT_SECONDS": "10",
        "PEPPERTRAP_DECOY_HTTP_HOST": "0.0.0.0",
        "PEPPERTRAP_DECOY_HTTP_PORT": "8080",
        "PEPPERTRAP_DECOY_METRICS_HOST": "0.0.0.0",
        "PEPPERTRAP_DECOY_METRICS_PORT": "9101",
        "PEPPERTRAP_DECOY_URL": "http://decoy:8080",
        "PEPPERTRAP_BAIT_USERNAME": bait_username,
        "PEPPERTRAP_BAIT_PASSWORD": bait_password,
        "PEPPERTRAP_SEND_INTERVAL_MIN_SECONDS": "600",
        "PEPPERTRAP_SEND_INTERVAL_MAX_SECONDS": "1800",
        "PEPPERTRAP_HEARTBEAT_INTERVAL_SECONDS": "60",
        "PEPPERTRAP_REQUEST_TIMEOUT_SECONDS": "10",
        "PEPPERTRAP_SENDER_RANDOM_SEED": "",
        "GRAFANA_ADMIN_USER": "admin",
        "GRAFANA_ADMIN_PASSWORD": "peppertrap-local-only",
    }


def _write_env(path: Path, values: dict[str, str]) -> None:
    lines = [
        "# Generated by scripts/bootstrap_demo.py.  Ignored by Git.  Do not commit.",
        "# These values are for a local demo only, never for a real deployment.",
        "",
    ]
    for key in ENV_ORDER:
        lines.append(f"{key}={values[key]}")
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    with contextlib.suppress(OSError):
        os.chmod(path, 0o600)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--force",
        action="store_true",
        help="replace existing .env and certificates with new values",
    )
    parser.add_argument(
        "--non-interactive",
        action="store_true",
        help="Run without interactive prompts (default behavior).",
    )
    args = parser.parse_args(argv)

    existing = _read_env(ENV_PATH)
    values = _build_values(existing, force=args.force)

    for directory in (CERTS_DIR, DATA_DIR, LOGS_DIR, BACKUPS_DIR):
        directory.mkdir(parents=True, exist_ok=True)

    key_path = CERTS_DIR / "detector.key"
    if args.force or not (CERTS_DIR / "detector.crt").is_file():
        _generate_certs(CERTS_DIR)
    elif key_path.is_file():
        # Demo-only key bind-mounted via ./certs:/certs:ro and read by container UID 10001.
        with contextlib.suppress(OSError):
            os.chmod(key_path, 0o644)

    _write_env(ENV_PATH, values)
    print("Generated .env, certs/ and local data directories.")
    print("Demo services are configured for the 172.28.0.0/24 Compose network.")
    print("Run: docker compose up -d --build")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
