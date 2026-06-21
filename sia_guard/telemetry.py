from __future__ import annotations

import datetime as dt
import json
import os
from pathlib import Path
from typing import Any

import httpx

from sia_guard.ids import new_id, now_ms, stable_hash


class TelemetrySink:
    def __init__(
        self,
        *,
        opensearch_url: str | None = None,
        event_file: str | None = None,
        index_prefix: str = "ai-agent-events",
    ) -> None:
        self.opensearch_url = (opensearch_url or os.environ.get("SIA_OPENSEARCH_URL") or "").rstrip("/")
        self.event_file = Path(event_file or os.environ.get("SIA_EVENT_FILE") or "data/events.jsonl")
        self.index_prefix = index_prefix
        self.event_file.parent.mkdir(parents=True, exist_ok=True)

    async def emit(self, event_type: str, **fields: Any) -> dict[str, Any]:
        event = {
            "@timestamp": dt.datetime.now(dt.timezone.utc).isoformat(),
            "event": {
                "id": new_id("evt"),
                "kind": "event",
                "category": ["ai_agent"],
                "type": [event_type.split(".")[-1]],
                "action": event_type,
                "outcome": fields.get("outcome", "unknown"),
                "risk_score": fields.get("risk_score"),
                "severity": fields.get("severity", "informational"),
            },
            "observer": {"name": "sia-guard"},
            "ai_agent": fields,
        }
        event["ai_agent"]["event_hash"] = stable_hash(event)
        with self.event_file.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(event, ensure_ascii=False) + "\n")
        if self.opensearch_url:
            await self._emit_opensearch(event)
        return event

    async def _emit_opensearch(self, event: dict[str, Any]) -> None:
        date = dt.datetime.now(dt.timezone.utc).strftime("%Y.%m.%d")
        index = f"{self.index_prefix}-{date}"
        try:
            async with httpx.AsyncClient(timeout=1.5) as client:
                await client.post(f"{self.opensearch_url}/{index}/_doc", json=event)
        except Exception:
            # Telemetry must never break the security path.
            return

    def read_events(self, limit: int = 200) -> list[dict[str, Any]]:
        if not self.event_file.exists():
            return []
        lines = self.event_file.read_text(encoding="utf-8").splitlines()
        selected = lines[-limit:]
        return [json.loads(line) for line in selected if line.strip()]

    def read_events_for_session(self, session_id: str, limit: int = 2000) -> list[dict[str, Any]]:
        events = [
            event
            for event in self.read_events(limit=limit)
            if event.get("ai_agent", {}).get("session_id") == session_id
        ]
        return sorted(events, key=lambda event: str(event.get("@timestamp", "")))
