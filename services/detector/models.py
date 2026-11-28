from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator


class _EventBase(BaseModel):
    model_config = ConfigDict(extra="forbid")

    event_id: str = Field(min_length=8, max_length=128, pattern=r"^[A-Za-z0-9_.:-]+$")
    received_at: datetime
    source_ip: str = Field(min_length=1, max_length=64)
    session_id: str = Field(min_length=1, max_length=128)
    path: str = Field(min_length=1, max_length=512)

    @field_validator("received_at")
    @classmethod
    def received_at_must_be_utc(cls, value: datetime) -> datetime:
        if value.tzinfo is None:
            raise ValueError("received_at must include a timezone")
        return value.astimezone(UTC)


class LoginEventIn(_EventBase):
    kind: Literal["login"]
    username: str | None = Field(default=None, max_length=256)
    username_match: bool
    password_match: bool


class PageViewEventIn(_EventBase):
    kind: Literal["page_view"]


EventIn = Annotated[LoginEventIn | PageViewEventIn, Field(discriminator="kind")]


class RecordResponse(BaseModel):
    record_id: str
    created_at: str
    expires_at: str


class HeartbeatResponse(BaseModel):
    received_at: str


class EventResponse(BaseModel):
    event_id: str
    duplicate: bool
    classification: Literal["expected", "bait_misuse", "probe"] | None
    record_id: str | None = None


@dataclass(frozen=True)
class EventData:
    event_id: str
    kind: str
    received_at: datetime
    source_ip: str
    session_id: str
    path: str
    username: str | None = None
    username_match: bool = False
    password_match: bool = False

    @classmethod
    def from_input(cls, event: LoginEventIn | PageViewEventIn) -> EventData:
        if isinstance(event, LoginEventIn):
            return cls(
                event_id=event.event_id,
                kind="login",
                received_at=event.received_at,
                source_ip=event.source_ip,
                session_id=event.session_id,
                path=event.path,
                username=event.username,
                username_match=event.username_match,
                password_match=event.password_match,
            )
        return cls(
            event_id=event.event_id,
            kind="page_view",
            received_at=event.received_at,
            source_ip=event.source_ip,
            session_id=event.session_id,
            path=event.path,
        )
