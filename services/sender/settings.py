from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from services.common.config import (
    ConfigError,
    env_float,
    env_int,
    env_path,
    env_str,
    require_http_url,
    validate_secret_token,
)


@dataclass(frozen=True)
class SenderSettings:
    detector_url: str
    decoy_url: str
    sender_token: str = field(repr=False)
    detector_ca: Path
    bait_username: str = field(repr=False)
    bait_password: str = field(repr=False)
    send_interval_min_seconds: float = 600.0
    send_interval_max_seconds: float = 1_800.0
    heartbeat_interval_seconds: float = 60.0
    request_timeout_seconds: float = 10.0
    random_seed: int | None = None
    log_level: str = "INFO"
    log_file: Path | None = None
    log_max_bytes: int = 10_000_000
    log_backup_count: int = 5

    @classmethod
    def from_env(cls) -> SenderSettings:
        detector_url = env_str("PEPPERTRAP_DETECTOR_URL", required=True)
        decoy_url = env_str("PEPPERTRAP_DECOY_URL", required=True)
        sender_token = env_str("PEPPERTRAP_SENDER_TOKEN", required=True)
        detector_ca = env_path("PEPPERTRAP_DETECTOR_CA")
        bait_username = env_str("PEPPERTRAP_BAIT_USERNAME", required=True)
        bait_password = env_str("PEPPERTRAP_BAIT_PASSWORD", required=True)
        settings = cls(
            detector_url=require_http_url("PEPPERTRAP_DETECTOR_URL", detector_url, scheme="https"),
            decoy_url=require_http_url("PEPPERTRAP_DECOY_URL", decoy_url, scheme="http"),
            sender_token=validate_secret_token("PEPPERTRAP_SENDER_TOKEN", sender_token),
            detector_ca=detector_ca or Path(""),
            bait_username=bait_username,
            bait_password=bait_password,
            send_interval_min_seconds=env_float(
                "PEPPERTRAP_SEND_INTERVAL_MIN_SECONDS", 600.0, minimum=0.001
            ),
            send_interval_max_seconds=env_float(
                "PEPPERTRAP_SEND_INTERVAL_MAX_SECONDS", 1_800.0, minimum=0.001
            ),
            heartbeat_interval_seconds=env_float(
                "PEPPERTRAP_HEARTBEAT_INTERVAL_SECONDS", 60.0, minimum=0.1
            ),
            request_timeout_seconds=env_float(
                "PEPPERTRAP_REQUEST_TIMEOUT_SECONDS", 10.0, minimum=0.1
            ),
            random_seed=env_int("PEPPERTRAP_SENDER_RANDOM_SEED"),
            log_level=env_str("PEPPERTRAP_LOG_LEVEL", "INFO"),
            log_file=env_path("PEPPERTRAP_LOG_FILE"),
            log_max_bytes=env_int("PEPPERTRAP_LOG_MAX_BYTES", 10_000_000, minimum=1_024),
            log_backup_count=env_int("PEPPERTRAP_LOG_BACKUP_COUNT", 5, minimum=1, maximum=100),
        )
        settings.validate()
        return settings

    def validate(self) -> None:
        if not str(self.detector_ca):
            raise ConfigError("PEPPERTRAP_DETECTOR_CA is required")
        if not self.bait_username:
            raise ConfigError("PEPPERTRAP_BAIT_USERNAME is required")
        if not self.bait_password:
            raise ConfigError("PEPPERTRAP_BAIT_PASSWORD is required")
        if self.send_interval_min_seconds <= 0:
            raise ConfigError("send interval minimum must be positive")
        if self.send_interval_max_seconds < self.send_interval_min_seconds:
            raise ConfigError("send interval maximum must be >= minimum")
        if self.heartbeat_interval_seconds <= 0:
            raise ConfigError("heartbeat interval must be positive")
        if self.request_timeout_seconds <= 0:
            raise ConfigError("request timeout must be positive")
