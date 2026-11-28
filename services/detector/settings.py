from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from pathlib import Path

from services.common.config import (
    ConfigError,
    env_bool,
    env_float,
    env_int,
    env_path,
    env_str,
    validate_secret_token,
)


@dataclass(frozen=True)
class DetectorSettings:
    db_path: Path
    sender_token: str = field(repr=False)
    decoy_token: str = field(repr=False)
    sender_ip: str
    record_window_seconds: float = 10.0
    early_tolerance_seconds: float = 2.0
    missing_after_seconds: float = 60.0
    username_max_length: int = 64
    log_usernames: bool = False
    rate_limit_per_minute: int = 120
    max_body_bytes: int = 32_768
    sweep_interval_seconds: float = 5.0
    enable_sweeper: bool = True
    api_host: str = "127.0.0.1"
    api_port: int = 8443
    metrics_host: str = "127.0.0.1"
    metrics_port: int = 9100
    tls_certfile: Path | None = None
    tls_keyfile: Path | None = None
    log_level: str = "INFO"
    log_file: Path | None = None
    log_max_bytes: int = 10_000_000
    log_backup_count: int = 5

    @classmethod
    def from_env(cls) -> DetectorSettings:
        sender_token = env_str("PEPPERTRAP_SENDER_TOKEN", required=True)
        decoy_token = env_str("PEPPERTRAP_DECOY_TOKEN", required=True)
        sender_ip = env_str("PEPPERTRAP_DETECTOR_SENDER_IP", required=True)
        settings = cls(
            db_path=env_path("PEPPERTRAP_DETECTOR_DB_PATH", Path("data/detector.sqlite3")),
            sender_token=validate_secret_token("PEPPERTRAP_SENDER_TOKEN", sender_token),
            decoy_token=validate_secret_token("PEPPERTRAP_DECOY_TOKEN", decoy_token),
            sender_ip=sender_ip,
            record_window_seconds=env_float(
                "PEPPERTRAP_RECORD_WINDOW_SECONDS", 10.0, minimum=0.001
            ),
            early_tolerance_seconds=env_float(
                "PEPPERTRAP_EARLY_TOLERANCE_SECONDS", 2.0, minimum=0.0
            ),
            missing_after_seconds=env_float("PEPPERTRAP_MISSING_AFTER_SECONDS", 60.0, minimum=0.0),
            username_max_length=env_int(
                "PEPPERTRAP_USERNAME_MAX_LENGTH", 64, minimum=1, maximum=512
            ),
            log_usernames=env_bool("PEPPERTRAP_LOG_USERNAMES", False),
            rate_limit_per_minute=env_int(
                "PEPPERTRAP_DETECTOR_RATE_LIMIT_PER_MINUTE", 120, minimum=1
            ),
            max_body_bytes=env_int(
                "PEPPERTRAP_MAX_BODY_BYTES", 32_768, minimum=1_024, maximum=10_485_760
            ),
            sweep_interval_seconds=env_float("PEPPERTRAP_SWEEP_INTERVAL_SECONDS", 5.0, minimum=0.1),
            enable_sweeper=env_bool("PEPPERTRAP_SWEEPER_ENABLED", True),
            api_host=env_str("PEPPERTRAP_DETECTOR_API_HOST", "127.0.0.1"),
            api_port=env_int("PEPPERTRAP_DETECTOR_API_PORT", 8443, minimum=1, maximum=65535),
            metrics_host=env_str("PEPPERTRAP_DETECTOR_METRICS_HOST", "127.0.0.1"),
            metrics_port=env_int(
                "PEPPERTRAP_DETECTOR_METRICS_PORT", 9100, minimum=1, maximum=65535
            ),
            tls_certfile=env_path("PEPPERTRAP_TLS_CERTFILE"),
            tls_keyfile=env_path("PEPPERTRAP_TLS_KEYFILE"),
            log_level=env_str("PEPPERTRAP_LOG_LEVEL", "INFO"),
            log_file=env_path("PEPPERTRAP_LOG_FILE"),
            log_max_bytes=env_int("PEPPERTRAP_LOG_MAX_BYTES", 10_000_000, minimum=1_024),
            log_backup_count=env_int("PEPPERTRAP_LOG_BACKUP_COUNT", 5, minimum=1, maximum=100),
        )
        settings.validate()
        return settings

    def validate(self) -> None:
        if self.sender_token == self.decoy_token:
            raise ConfigError("sender and decoy tokens must be different")
        try:
            ipaddress.ip_address(self.sender_ip)
        except ValueError as exc:
            raise ConfigError("PEPPERTRAP_DETECTOR_SENDER_IP must be an IP address") from exc
        if self.record_window_seconds <= 0:
            raise ConfigError("record window must be positive")
        if self.early_tolerance_seconds < 0:
            raise ConfigError("early tolerance cannot be negative")
        if self.missing_after_seconds < 0:
            raise ConfigError("missing-bait delay cannot be negative")
