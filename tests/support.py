from __future__ import annotations

import contextlib
import ipaddress
import os
import threading
import time
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import uvicorn
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from services.common.clock import to_iso
from services.detector.models import EventData


@dataclass(frozen=True)
class TlsPaths:
    ca: Path
    cert: Path
    key: Path


def generate_tls(directory: Path) -> TlsPaths:
    directory.mkdir(parents=True, exist_ok=True)
    now = datetime.now(UTC)
    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "PepperTrap Test CA")])
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(ca_key, hashes.SHA256())
    )

    server_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    server_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    san = x509.SubjectAlternativeName(
        [
            x509.DNSName("localhost"),
            x509.DNSName("detector.test"),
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
        .not_valid_after(now + timedelta(days=1))
        .add_extension(san, critical=False)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .sign(ca_key, hashes.SHA256())
    )

    ca_path = directory / "ca.pem"
    cert_path = directory / "server.crt"
    key_path = directory / "server.key"
    ca_path.write_bytes(ca_cert.public_bytes(serialization.Encoding.PEM))
    cert_path.write_bytes(server_cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        server_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )
    with contextlib.suppress(OSError):
        os.chmod(key_path, 0o600)
    return TlsPaths(ca=ca_path, cert=cert_path, key=key_path)


@contextmanager
def run_server(app: Any, *, tls: TlsPaths | None = None) -> Iterator[str]:
    config = uvicorn.Config(
        app,
        host="127.0.0.1",
        port=0,
        log_level="warning",
        log_config=None,
        access_log=False,
        proxy_headers=False,
        server_header=False,
        lifespan="on",
        ssl_certfile=str(tls.cert) if tls else None,
        ssl_keyfile=str(tls.key) if tls else None,
    )
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    deadline = time.monotonic() + 20
    while not server.started:
        if not thread.is_alive():
            raise RuntimeError("test server thread exited during startup")
        if time.monotonic() > deadline:
            raise RuntimeError("test server did not start in time")
        time.sleep(0.01)
    sockets = server.servers[0].sockets
    port = sockets[0].getsockname()[1]
    scheme = "https" if tls else "http"
    try:
        yield f"{scheme}://127.0.0.1:{port}"
    finally:
        server.should_exit = True
        thread.join(timeout=15)


def login_event_payload(
    *,
    received_at: datetime,
    event_id: str | None = None,
    source_ip: str = "192.0.2.10",
    session_id: str = "session-1",
    username: str | None = "pepper-admin",
    username_match: bool = True,
    password_match: bool = True,
    path: str = "/login",
) -> dict[str, Any]:
    return {
        "event_id": event_id or uuid.uuid4().hex,
        "kind": "login",
        "received_at": to_iso(received_at),
        "source_ip": source_ip,
        "session_id": session_id,
        "path": path,
        "username": username,
        "username_match": username_match,
        "password_match": password_match,
    }


def page_view_payload(
    *,
    received_at: datetime,
    event_id: str | None = None,
    source_ip: str = "192.0.2.10",
    session_id: str = "session-1",
    path: str = "/admin",
) -> dict[str, Any]:
    return {
        "event_id": event_id or uuid.uuid4().hex,
        "kind": "page_view",
        "received_at": to_iso(received_at),
        "source_ip": source_ip,
        "session_id": session_id,
        "path": path,
    }


def login_event_data(
    *,
    received_at: datetime,
    event_id: str | None = None,
    source_ip: str = "192.0.2.10",
    session_id: str = "session-1",
    username: str | None = "pepper-admin",
    username_match: bool = True,
    password_match: bool = True,
    path: str = "/login",
) -> EventData:
    return EventData(
        event_id=event_id or uuid.uuid4().hex,
        kind="login",
        received_at=received_at,
        source_ip=source_ip,
        session_id=session_id,
        path=path,
        username=username,
        username_match=username_match,
        password_match=password_match,
    )


def page_view_event_data(
    *,
    received_at: datetime,
    event_id: str | None = None,
    source_ip: str = "192.0.2.10",
    session_id: str = "session-1",
    path: str = "/admin",
) -> EventData:
    return EventData(
        event_id=event_id or uuid.uuid4().hex,
        kind="page_view",
        received_at=received_at,
        source_ip=source_ip,
        session_id=session_id,
        path=path,
    )
