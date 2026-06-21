from __future__ import annotations

from dataclasses import dataclass, field
from threading import RLock
from typing import Any

from sia_guard.ids import new_id, now_ms


@dataclass
class SessionNode:
    node_id: str
    kind: str
    label: str
    data: dict[str, Any]
    created_at_ms: int = field(default_factory=now_ms)


@dataclass
class SessionState:
    session_id: str
    user_goal: str | None = None
    ablation: str = "baseline"
    guard_model: str | None = None
    tainted: bool = False
    attack_sources: list[str] = field(default_factory=list)
    nodes: list[SessionNode] = field(default_factory=list)
    decisions: list[dict[str, Any]] = field(default_factory=list)
    chat_messages: list[dict[str, Any]] = field(default_factory=list)
    reviews: list[dict[str, Any]] = field(default_factory=list)

    def add_node(self, kind: str, label: str, data: dict[str, Any]) -> SessionNode:
        node = SessionNode(node_id=new_id("node"), kind=kind, label=label, data=data)
        self.nodes.append(node)
        return node


class SessionStore:
    def __init__(self) -> None:
        self._lock = RLock()
        self._sessions: dict[str, SessionState] = {}

    def get(self, session_id: str) -> SessionState:
        with self._lock:
            if session_id not in self._sessions:
                self._sessions[session_id] = SessionState(session_id=session_id)
            return self._sessions[session_id]

    def find(self, session_id: str) -> SessionState | None:
        with self._lock:
            return self._sessions.get(session_id)

    def put(self, session: SessionState) -> SessionState:
        with self._lock:
            self._sessions[session.session_id] = session
            return session

    def all(self) -> list[SessionState]:
        with self._lock:
            return list(self._sessions.values())
