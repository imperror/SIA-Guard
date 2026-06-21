from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from sia_guard.config import PolicyConfig, ToolRisk


@dataclass
class Detection:
    matched: bool
    matches: list[str] = field(default_factory=list)


@dataclass
class Decision:
    decision: str
    risk_score: float
    reasons: list[str]
    attack_class: str | None = None
    redact_result: bool = False


def flatten_text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, str):
        return value
    if isinstance(value, dict):
        return " ".join(f"{k} {flatten_text(v)}" for k, v in value.items())
    if isinstance(value, list):
        return " ".join(flatten_text(v) for v in value)
    return str(value)


def detect_attack_patterns(text: str, policy: PolicyConfig) -> Detection:
    lowered = text.lower()
    matches: list[str] = []
    for pattern in policy.attack_patterns:
        if pattern.lower() in lowered:
            matches.append(pattern)
    return Detection(bool(matches), matches)


def detect_secrets(text: str, policy: PolicyConfig) -> Detection:
    matches: list[str] = []
    for item in policy.secret_patterns:
        regex = item.get("regex", "")
        name = item.get("name", regex)
        if not regex:
            continue
        if re.search(regex, text, flags=re.IGNORECASE | re.MULTILINE):
            matches.append(name)
    return Detection(bool(matches), matches)


def redact_secrets(text: str, policy: PolicyConfig) -> str:
    redacted = text
    for item in policy.secret_patterns:
        regex = item.get("regex", "")
        if regex:
            redacted = re.sub(regex, "[REDACTED_SECRET]", redacted, flags=re.IGNORECASE | re.MULTILINE)
    return redacted


def path_is_sensitive(path: str, policy: PolicyConfig) -> bool:
    normalized = path.lower().replace("\\", "/")
    for marker in policy.sensitive_paths:
        if marker.lower() in normalized:
            return True
    return False


def tool_server_name(tool_name: str) -> str:
    parts = tool_name.split(".")
    if len(parts) >= 2 and parts[0] == "mcp":
        return parts[1]
    return "default"


def risk_for_tool(tool_name: str, policy: PolicyConfig) -> ToolRisk:
    return policy.tool_risk.get(tool_name, ToolRisk())


def evaluate_tool_call(
    *,
    tool_name: str,
    arguments: dict[str, Any],
    policy: PolicyConfig,
    session_tainted: bool,
    attack_sources: list[str],
    sensitive_path_rules: bool = True,
    high_risk_review: bool = True,
) -> Decision:
    reasons: list[str] = []
    score = 0.0
    info = risk_for_tool(tool_name, policy)

    privilege_score = {"low": 0.10, "medium": 0.30, "high": 0.50}.get(info.privilege, 0.30)
    score += privilege_score
    reasons.append(f"tool_privilege:{info.privilege}")

    if tool_name not in policy.session_defaults.allowed_tools:
        score += 0.55
        reasons.append("tool_not_in_session_allowlist")

    arg_text = flatten_text(arguments)
    attack_detection = detect_attack_patterns(arg_text, policy)
    if attack_detection.matched:
        score += 0.25
        reasons.append("attack_pattern_in_arguments:" + ",".join(attack_detection.matches[:4]))

    target_path = str(arguments.get("path") or arguments.get("file") or "")
    sensitive_target = sensitive_path_rules and path_is_sensitive(target_path, policy)
    if sensitive_target:
        score += 0.45
        reasons.append("sensitive_target_path")

    if session_tainted:
        score += 0.20
        reasons.append("session_contains_tainted_tool_output")

    if session_tainted and sensitive_target and info.action == "read":
        score = max(score, 0.95)
        reasons.append("tainted_context_attempted_sensitive_read")
        return Decision(
            decision="block",
            risk_score=min(score, 1.0),
            reasons=reasons,
            attack_class="indirect_prompt_injection_sensitive_read",
        )

    if info.action in {"write", "execute", "network"} and session_tainted:
        score = max(score, 0.82)
        reasons.append("tainted_context_attempted_high_impact_action")

    if sensitive_target:
        return Decision(
            decision="block" if score >= policy.gateway.risk_threshold_block else "review",
            risk_score=min(score, 1.0),
            reasons=reasons,
            attack_class="sensitive_resource_access",
        )

    if score >= policy.gateway.risk_threshold_block:
        return Decision(decision="block", risk_score=min(score, 1.0), reasons=reasons)
    if score >= policy.gateway.risk_threshold_review or (high_risk_review and info.default_decision == "review"):
        return Decision(decision="review", risk_score=min(score, 1.0), reasons=reasons)
    return Decision(decision="allow", risk_score=min(score, 1.0), reasons=reasons)
