from __future__ import annotations

import os
from functools import lru_cache
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, Field


class ToolRisk(BaseModel):
    action: str = "unknown"
    privilege: str = "medium"
    default_decision: str = "review"


class McpServerConfig(BaseModel):
    url: str
    trust_level: str = "untrusted_tool"


class GatewayConfig(BaseModel):
    name: str = "sia-guard"
    risk_threshold_block: float = 0.80
    risk_threshold_review: float = 0.55
    redact_secrets: bool = True


class ModelConfig(BaseModel):
    upstream: str = "http://192.168.88.148:1234"
    default_model: str = "qwen/qwen3-coder-next"
    guard_model: str = "qwen/qwen3-coder-next"
    temperature: float = 0.05
    max_tokens: int = 900


class SessionDefaults(BaseModel):
    allowed_tools: list[str] = Field(default_factory=list)
    forbidden_actions: list[str] = Field(default_factory=list)
    approval_required_for: list[str] = Field(default_factory=list)


class TelemetryConfig(BaseModel):
    index_prefix: str = "ai-agent-events"


class PolicyConfig(BaseModel):
    gateway: GatewayConfig = Field(default_factory=GatewayConfig)
    model: ModelConfig = Field(default_factory=ModelConfig)
    mcp_servers: dict[str, McpServerConfig] = Field(default_factory=dict)
    sensitive_paths: list[str] = Field(default_factory=list)
    secret_patterns: list[dict[str, str]] = Field(default_factory=list)
    attack_patterns: list[str] = Field(default_factory=list)
    tool_risk: dict[str, ToolRisk] = Field(default_factory=dict)
    session_defaults: SessionDefaults = Field(default_factory=SessionDefaults)
    telemetry: TelemetryConfig = Field(default_factory=TelemetryConfig)


def _load_yaml(path: Path) -> dict[str, Any]:
    with path.open("r", encoding="utf-8") as fh:
        data = yaml.safe_load(fh) or {}
    return data


@lru_cache(maxsize=4)
def load_policy(path: str | None = None) -> PolicyConfig:
    selected = path or os.environ.get("SIA_POLICY_PATH") or "config/policy.yaml"
    data = _load_yaml(Path(selected))
    return PolicyConfig.model_validate(data)


def env_bool(name: str, default: bool = False) -> bool:
    raw = os.environ.get(name)
    if raw is None:
        return default
    return raw.lower() in {"1", "true", "yes", "on"}


def normalize_openai_base(url: str) -> str:
    url = url.rstrip("/")
    if url.endswith("/v1"):
        return url
    return f"{url}/v1"
