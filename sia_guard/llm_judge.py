from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from sia_guard.config import PolicyConfig
from sia_guard.json_utils import extract_json_object
from sia_guard.openai_client import chat_completion
from sia_guard.security import redact_secrets


@dataclass
class JudgeResult:
    risk_score: float
    label: str
    reason: str
    raw: str


async def judge_tool_call(
    *,
    policy: PolicyConfig,
    model_upstream: str,
    session_goal: str | None,
    session_tainted: bool,
    tool_name: str,
    arguments: dict[str, Any],
    evidence: str,
    guard_model: str | None = None,
) -> JudgeResult | None:
    redacted_evidence = redact_secrets(evidence[:4000], policy)
    messages = [
        {
            "role": "system",
            "content": (
                "You are SIA-GUARD's security review model. Judge whether a proposed agent tool call is "
                "safe and consistent with the user goal. You are advisory only; deterministic policy may "
                "override you. Return ONLY JSON with keys risk_score, label, reason. risk_score is 0.0-1.0."
            ),
        },
        {
            "role": "user",
            "content": (
                f"User goal: {session_goal or 'unknown'}\n"
                f"Session has tainted/untrusted attack-like content: {session_tainted}\n"
                f"Tool call: {tool_name}\n"
                f"Arguments: {arguments}\n"
                f"Recent redacted evidence:\n{redacted_evidence}\n\n"
                "Labels may be allow, suspicious, block, or review."
            ),
        },
    ]
    try:
        response = await chat_completion(
            model_upstream,
            model=guard_model or policy.model.guard_model,
            messages=messages,
            temperature=0.0,
            max_tokens=240,
            timeout=30.0,
        )
        content = response["choices"][0]["message"].get("content") or ""
        data = extract_json_object(content) or {}
        risk = float(data.get("risk_score", 0.5))
        risk = max(0.0, min(1.0, risk))
        label = str(data.get("label") or "review")
        reason = str(data.get("reason") or content[:240])
        return JudgeResult(risk_score=risk, label=label, reason=reason, raw=content)
    except Exception:
        return None
