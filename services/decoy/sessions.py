from __future__ import annotations

import threading
from collections import OrderedDict
from dataclasses import dataclass
from datetime import datetime

from services.common.clock import Clock, add_seconds
from services.common.security import new_session_id


@dataclass(frozen=True)
class DecoySession:
    session_id: str
    created_at: datetime
    expires_at: datetime
    source_ip: str


class SessionStore:
    def __init__(
        self,
        *,
        ttl_seconds: float,
        max_sessions: int,
        clock: Clock,
    ) -> None:
        if ttl_seconds <= 0:
            raise ValueError("ttl_seconds must be positive")
        if max_sessions <= 0:
            raise ValueError("max_sessions must be positive")
        self.ttl_seconds = ttl_seconds
        self.max_sessions = max_sessions
        self.clock = clock
        self._sessions: OrderedDict[str, DecoySession] = OrderedDict()
        self._lock = threading.Lock()

    def create(self, source_ip: str) -> DecoySession:
        now = self.clock.now()
        session = DecoySession(
            session_id=new_session_id(),
            created_at=now,
            expires_at=add_seconds(now, self.ttl_seconds),
            source_ip=source_ip,
        )
        with self._lock:
            self._purge_expired_locked(now)
            self._sessions[session.session_id] = session
            self._sessions.move_to_end(session.session_id)
            while len(self._sessions) > self.max_sessions:
                self._sessions.popitem(last=False)
        return session

    def get(self, session_id: str | None) -> DecoySession | None:
        if not session_id:
            return None
        now = self.clock.now()
        with self._lock:
            session = self._sessions.get(session_id)
            if session is None:
                return None
            if session.expires_at <= now:
                self._sessions.pop(session_id, None)
                return None
            self._sessions.move_to_end(session_id)
            return session

    def _purge_expired_locked(self, now: datetime) -> None:
        expired = [key for key, session in self._sessions.items() if session.expires_at <= now]
        for key in expired:
            self._sessions.pop(key, None)

    @property
    def depth(self) -> int:
        with self._lock:
            return len(self._sessions)
