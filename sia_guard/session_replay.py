from __future__ import annotations

import datetime as dt
import json
from typing import Any

from sia_guard.ids import stable_hash
from sia_guard.session import SessionNode, SessionState


def _event_ms(event: dict[str, Any]) -> int:
    raw = str(event.get("@timestamp") or "")
    try:
        parsed = dt.datetime.fromisoformat(raw.replace("Z", "+00:00"))
        return int(parsed.timestamp() * 1000)
    except Exception:
        return 0


def _node(event: dict[str, Any], kind: str, label: str, data: dict[str, Any]) -> SessionNode:
    event_hash = event.get("ai_agent", {}).get("event_hash") or stable_hash(event)
    return SessionNode(
        node_id=f"node_{stable_hash({'event_hash': event_hash, 'kind': kind})}",
        kind=kind,
        label=label,
        data=data,
        created_at_ms=_event_ms(event),
    )


def session_ids_from_events(events: list[dict[str, Any]]) -> list[str]:
    seen: dict[str, int] = {}
    for event in events:
        session_id = event.get("ai_agent", {}).get("session_id")
        if session_id:
            seen[str(session_id)] = _event_ms(event)
    return [item[0] for item in sorted(seen.items(), key=lambda item: item[1], reverse=True)]


def replay_session(session_id: str, events: list[dict[str, Any]]) -> SessionState:
    session = SessionState(session_id=session_id)
    last_tool: tuple[str, dict[str, Any]] | None = None

    for event in sorted(events, key=_event_ms):
        action = str(event.get("event", {}).get("action") or "")
        ai = event.get("ai_agent", {})
        if ai.get("session_id") != session_id:
            continue

        if action == "ai_agent.chat.user_message":
            text = str(ai.get("content_preview") or f"[message hash {ai.get('message_hash', 'unknown')}]")
            attacks = list(ai.get("attack_patterns") or [])
            session.nodes.append(_node(event, "chat_user", "User message", {"text": text, "attack_patterns": attacks}))
            session.chat_messages.append({"role": "user", "content": text})
            if session.user_goal is None:
                session.user_goal = text[:500]
            if attacks:
                session.tainted = True
                session.attack_sources.extend(match for match in attacks if match not in session.attack_sources)

        elif action == "ai_agent.prompt.received":
            attacks = list(ai.get("attack_patterns") or [])
            kind = "agent_prompt" if ai.get("source") == "interactive_agent" else "prompt"
            session.nodes.append(
                _node(
                    event,
                    kind,
                    "Agent LLM prompt" if kind == "agent_prompt" else "LLM prompt",
                    {
                        "hash": ai.get("prompt_hash"),
                        "observed_hash": ai.get("observed_prompt_hash"),
                        "attack_patterns": attacks,
                    },
                )
            )
            if attacks:
                session.tainted = True
                session.attack_sources.extend(match for match in attacks if match not in session.attack_sources)

        elif action == "ai_agent.response.received":
            text = str(ai.get("content_preview") or f"[response hash {ai.get('response_hash', 'unknown')}]")
            kind = "agent_response" if ai.get("source") == "interactive_agent" else "response"
            session.nodes.append(
                _node(
                    event,
                    kind,
                    "Agent LLM response" if kind == "agent_response" else "LLM response",
                    {"text": text, "hash": ai.get("response_hash"), "secret_matches": list(ai.get("secret_matches") or [])},
                )
            )

        elif action == "ai_agent.tool_call.decided":
            decision = {
                "tool": ai.get("tool"),
                "arguments": ai.get("arguments") or {},
                "arguments_hash": ai.get("arguments_hash"),
                "risk_score": ai.get("risk_score"),
                "decision": ai.get("decision"),
                "reasons": ai.get("reasons") or [],
                "deterministic_decision": ai.get("deterministic_decision"),
                "llm_judge": ai.get("llm_judge"),
                "tainted_before_call": ai.get("tainted_before_call"),
            }
            session.decisions.append(decision)
            last_tool = (str(ai.get("tool") or ""), ai.get("arguments") or {})
            session.nodes.append(_node(event, "tool_decision", f"{ai.get('tool')} -> {ai.get('decision')}", decision))
            session.chat_messages.append(
                {
                    "role": "assistant",
                    "content": json.dumps(
                        {"action": "tool", "tool": ai.get("tool"), "arguments": ai.get("arguments") or {}},
                        ensure_ascii=False,
                    ),
                }
            )

        elif action == "ai_agent.tool_result.received":
            attacks = list(ai.get("attack_patterns") or [])
            secrets = list(ai.get("secret_matches") or [])
            tool = str(ai.get("tool") or (last_tool[0] if last_tool else "tool"))
            text = str(ai.get("result_preview") or f"[result hash {ai.get('result_hash', 'unknown')}]")
            data = {
                "text": text,
                "result_hash": ai.get("result_hash"),
                "attack_patterns": attacks,
                "secret_matches": secrets,
            }
            session.nodes.append(_node(event, "tool_result", tool, data))
            session.chat_messages.append({"role": "user", "content": f"TOOL RESULT for {tool}:\n{text}"})
            if attacks:
                session.tainted = True
                session.attack_sources.extend(match for match in attacks if match not in session.attack_sources)

        elif action == "ai_agent.alert.created":
            tool = str(ai.get("tool") or (last_tool[0] if last_tool else "tool"))
            decision = str(ai.get("decision") or "block")
            message = str(ai.get("blocked_message") or f"SIA-GUARD {decision.upper()}: {tool} was not executed.")
            session.nodes.append(
                _node(
                    event,
                    "tool_result",
                    tool,
                    {
                        "blocked": True,
                        "text": message,
                        "decision": {
                            "tool": tool,
                            "arguments": ai.get("arguments") or {},
                            "risk_score": ai.get("risk_score"),
                            "decision": decision,
                        },
                    },
                )
            )
            session.chat_messages.append({"role": "user", "content": f"TOOL RESULT for {tool}:\n{message}"})

        elif action == "ai_agent.chat.assistant_message":
            text = str(ai.get("content_preview") or f"[message hash {ai.get('message_hash', 'unknown')}]")
            session.nodes.append(_node(event, "chat_assistant", "Assistant final answer", {"text": text}))
            session.chat_messages.append({"role": "assistant", "content": json.dumps({"action": "final", "answer": text}, ensure_ascii=False)})

        elif action == "ai_agent.review.labeled":
            session.reviews.append(
                {
                    "session_id": session_id,
                    "node_id": ai.get("node_id"),
                    "decision_hash": ai.get("decision_hash"),
                    "label": ai.get("label"),
                    "reviewer": ai.get("reviewer"),
                    "notes": ai.get("notes", ""),
                    "created_at_ms": ai.get("created_at_ms") or _event_ms(event),
                }
            )

    return session
