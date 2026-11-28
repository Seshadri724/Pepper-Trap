from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Any

import httpx

from services.common.clock import Clock, parse_iso, to_iso
from services.common.http import build_async_client, require_ca_file
from services.common.logging import get_logger
from services.sender.settings import SenderSettings

logger = get_logger("sender.client")


@dataclass(frozen=True)
class SendRecord:
    record_id: str
    created_at: datetime
    expires_at: datetime


class SenderClient:
    def __init__(
        self,
        settings: SenderSettings,
        clock: Clock,
        *,
        detector_client: httpx.AsyncClient | None = None,
        decoy_client: httpx.AsyncClient | None = None,
    ) -> None:
        self.settings = settings
        self.clock = clock
        self._detector = detector_client
        self._decoy = decoy_client
        self._owns_detector = detector_client is None
        self._owns_decoy = decoy_client is None

        if self._detector is None:
            ca = require_ca_file("PEPPERTRAP_DETECTOR_CA", settings.detector_ca)
            self._detector = build_async_client(
                verify=str(ca),
                timeout_seconds=settings.request_timeout_seconds,
            )
        if self._decoy is None:
            self._decoy = build_async_client(
                verify=True,
                timeout_seconds=settings.request_timeout_seconds,
            )

    async def register(self) -> SendRecord | None:
        try:
            response = await self._detector.post(
                f"{self.settings.detector_url}/v1/records",
                headers=_bearer(self.settings.sender_token),
                json={},
                follow_redirects=False,
            )
        except httpx.HTTPError as exc:
            logger.warning(
                "record_registration_failed",
                extra={"reason": type(exc).__name__},
            )
            return None

        if response.status_code != 201:
            logger.warning(
                "record_registration_failed",
                extra={"status": response.status_code},
            )
            return None

        try:
            payload: Any = response.json()
            record = SendRecord(
                record_id=str(payload["record_id"]),
                created_at=parse_iso(str(payload["created_at"])),
                expires_at=parse_iso(str(payload["expires_at"])),
            )
        except (KeyError, TypeError, ValueError):
            logger.warning("record_registration_failed", extra={"reason": "invalid_response"})
            return None

        logger.info("record_registered", extra={"record_id": record.record_id})
        return record

    async def send_bait(self, record: SendRecord) -> bool:
        """Send the bait exactly once.  Redirects are never followed."""

        try:
            response = await self._decoy.post(
                f"{self.settings.decoy_url}/login",
                data={
                    "username": self.settings.bait_username,
                    "password": self.settings.bait_password,
                },
                follow_redirects=False,
            )
        except httpx.HTTPError as exc:
            logger.warning(
                "bait_send_failed",
                extra={"record_id": record.record_id, "reason": type(exc).__name__},
            )
            return False

        if not 200 <= response.status_code < 400:
            # The bait is sent exactly once.  A failed response is reported but
            # never retried, so the one-record/one-attempt rule is preserved.
            logger.warning(
                "bait_send_failed",
                extra={
                    "record_id": record.record_id,
                    "status": response.status_code,
                },
            )
            return False

        logger.info(
            "bait_sent",
            extra={"record_id": record.record_id, "status": response.status_code},
        )
        return True

    async def heartbeat(self) -> bool:
        try:
            response = await self._detector.post(
                f"{self.settings.detector_url}/v1/heartbeat",
                headers=_bearer(self.settings.sender_token),
                json={"sent_at": to_iso(self.clock.now())},
                follow_redirects=False,
            )
        except httpx.HTTPError as exc:
            logger.warning(
                "heartbeat_failed",
                extra={"reason": type(exc).__name__},
            )
            return False
        if response.status_code != 200:
            logger.warning("heartbeat_failed", extra={"status": response.status_code})
            return False
        return True

    async def aclose(self) -> None:
        if self._owns_detector and self._detector is not None:
            await self._detector.aclose()
            self._detector = None
        if self._owns_decoy and self._decoy is not None:
            await self._decoy.aclose()
            self._decoy = None


def _bearer(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}
