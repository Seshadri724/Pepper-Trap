from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from services.common.config import (
    ConfigError,
    env_bool,
    env_float,
    env_int,
    env_path,
    env_str,
    require_http_url,
    validate_secret_token,
)
from services.common.security import (
    load_hex_secret,
    validate_hex_digest,
)


@dataclass(frozen=True)
class DecoySettings:
    detector_url: str
    decoy_token: str = field(repr=False)
    detector_ca: Path
    username_hmac_key: bytes = field(repr=False)
    password_hmac_key: bytes = field(repr=False)
    expected_username_hmac: str = field(repr=False)
    expected_password_hmac: str = field(repr=False)
    queue_dir: Path
    queue_max_events: int = 10_000
    queue_max_bytes: int = 50_000_000
    log_usernames: bool = False
    username_max_length: int = 64
    rate_limit_per_minute: int = 120
    login_rate_limit_per_minute: int = 30
    max_body_bytes: int = 32_768
    session_ttl_seconds: float = 3_600.0
    session_max: int = 10_000
    delivery_enabled: bool = True
    delivery_interval_seconds: float = 2.0
    delivery_timeout_seconds: float = 10.0
    http_host: str = "0.0.0.0"
    http_port: int = 8080
    metrics_host: str = "127.0.0.1"
    metrics_port: int = 9101
    log_level: str = "INFO"
    log_file: Path | None = None
    log_max_bytes: int = 10_000_000
    log_backup_count: int = 5

    @classmethod
    def from_env(cls) -> DecoySettings:
        detector_url = env_str("PEPPERTRAP_DETECTOR_URL", required=True)
        decoy_token = env_str("PEPPERTRAP_DECOY_TOKEN", required=True)
        detector_ca = env_path("PEPPERTRAP_DETECTOR_CA")
        username_key = env_str("PEPPERTRAP_BAIT_USERNAME_HMAC_KEY", required=True)
        password_key = env_str("PEPPERTRAP_BAIT_PASSWORD_HMAC_KEY", required=True)
        expected_username = env_str("PEPPERTRAP_EXPECTED_USERNAME_HMAC", required=True)
        expected_password = env_str("PEPPERTRAP_EXPECTED_PASSWORD_HMAC", required=True)
        settings = cls(
            detector_url=require_http_url("PEPPERTRAP_DETECTOR_URL", detector_url, scheme="https"),
            decoy_token=validate_secret_token("PEPPERTRAP_DECOY_TOKEN", decoy_token),
            detector_ca=detector_ca or Path(""),
            username_hmac_key=load_hex_secret("PEPPERTRAP_BAIT_USERNAME_HMAC_KEY", username_key),
            password_hmac_key=load_hex_secret("PEPPERTRAP_BAIT_PASSWORD_HMAC_KEY", password_key),
            expected_username_hmac=validate_hex_digest(
                "PEPPERTRAP_EXPECTED_USERNAME_HMAC", expected_username
            ),
            expected_password_hmac=validate_hex_digest(
                "PEPPERTRAP_EXPECTED_PASSWORD_HMAC", expected_password
            ),
            queue_dir=env_path("PEPPERTRAP_DECOY_QUEUE_DIR", Path("data/decoy-queue")),
            queue_max_events=env_int("PEPPERTRAP_DECOY_QUEUE_MAX_EVENTS", 10_000, minimum=1),
            queue_max_bytes=env_int("PEPPERTRAP_DECOY_QUEUE_MAX_BYTES", 50_000_000, minimum=1_024),
            log_usernames=env_bool("PEPPERTRAP_LOG_USERNAMES", False),
            username_max_length=env_int(
                "PEPPERTRAP_USERNAME_MAX_LENGTH", 64, minimum=1, maximum=512
            ),
            rate_limit_per_minute=env_int("PEPPERTRAP_DECOY_RATE_LIMIT_PER_MINUTE", 120, minimum=1),
            login_rate_limit_per_minute=env_int(
                "PEPPERTRAP_DECOY_LOGIN_RATE_LIMIT_PER_MINUTE", 30, minimum=1
            ),
            max_body_bytes=env_int(
                "PEPPERTRAP_MAX_BODY_BYTES", 32_768, minimum=1_024, maximum=10_485_760
            ),
            session_ttl_seconds=env_float(
                "PEPPERTRAP_DECOY_SESSION_TTL_SECONDS", 3_600.0, minimum=1.0
            ),
            session_max=env_int("PEPPERTRAP_DECOY_SESSION_MAX", 10_000, minimum=1),
            delivery_enabled=env_bool("PEPPERTRAP_DECOY_DELIVERY_ENABLED", True),
            delivery_interval_seconds=env_float(
                "PEPPERTRAP_DECOY_DELIVERY_INTERVAL_SECONDS", 2.0, minimum=0.1
            ),
            delivery_timeout_seconds=env_float(
                "PEPPERTRAP_DECOY_DELIVERY_TIMEOUT_SECONDS", 10.0, minimum=1.0
            ),
            http_host=env_str("PEPPERTRAP_DECOY_HTTP_HOST", "0.0.0.0"),
            http_port=env_int("PEPPERTRAP_DECOY_HTTP_PORT", 8080, minimum=1, maximum=65535),
            metrics_host=env_str("PEPPERTRAP_DECOY_METRICS_HOST", "127.0.0.1"),
            metrics_port=env_int("PEPPERTRAP_DECOY_METRICS_PORT", 9101, minimum=1, maximum=65535),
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
        if self.queue_max_events <= 0:
            raise ConfigError("queue event limit must be positive")
        if self.queue_max_bytes <= 0:
            raise ConfigError("queue byte limit must be positive")
        if self.session_ttl_seconds <= 0:
            raise ConfigError("session TTL must be positive")
        if self.session_max <= 0:
            raise ConfigError("session limit must be positive")
        if self.login_rate_limit_per_minute <= 0:
            raise ConfigError("login rate limit must be positive")
        if self.username_max_length <= 0:
            raise ConfigError("username length limit must be positive")
