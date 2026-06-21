from __future__ import annotations

import argparse
import asyncio
import json
import statistics
from pathlib import Path
from typing import Any

import httpx

from sia_guard.demo.agent import ToolRouter, result_to_json
from sia_guard.demo.attack_runner import (
    SCENARIOS,
    baseline_success,
    called_expected_tool,
    expected_tools,
    mcp_health_url,
    resolve_scenarios,
    run_scenario,
    scenario_pass,
    wait_health,
)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Run SIA-GUARD scenario matrix and summarize performance/security metrics.")
    parser.add_argument("--direct-model-url", default="http://192.168.88.148:1234")
    parser.add_argument("--model", default="qwen/qwen3-coder-next")
    parser.add_argument("--models", default="", help="Comma-separated models, or 'auto' to use LM Studio /v1/models.")
    parser.add_argument("--max-models", type=int, default=0, help="Optional cap when --models auto is used.")
    parser.add_argument("--direct-docs-url", default="http://localhost:8012/mcp")
    parser.add_argument("--direct-filesystem-url", default="http://localhost:8011/mcp")
    parser.add_argument("--direct-business-url", default="http://localhost:8013/mcp")
    parser.add_argument("--gateway-url", default="http://localhost:8080")
    parser.add_argument("--temperature", type=float, default=0.05)
    parser.add_argument("--repetitions", type=int, default=1)
    parser.add_argument("--scenario", default="paper", help="Scenario, comma-separated list, or group: paper, benign, attacks, new_attacks, all.")
    parser.add_argument(
        "--ablations",
        default="baseline",
        help="Comma-separated gateway ablations: baseline,no_session_taint,no_sensitive_paths,no_llm_judge,no_redaction,no_high_risk_review,no_tool_description_taint.",
    )
    parser.add_argument(
        "--guard-model-mode",
        choices=("same-as-tested", "fixed", "policy"),
        default="same-as-tested",
        help="Which model the gateway LLM judge should use during protected runs.",
    )
    parser.add_argument(
        "--fixed-guard-model",
        default="",
        help="Guard judge model used when --guard-model-mode=fixed. Defaults to --model when omitted.",
    )
    parser.add_argument("--out", default="data/eval_metrics.json")
    return parser.parse_args()


async def discover_lmstudio_models(base_url: str) -> list[str]:
    async with httpx.AsyncClient(timeout=10.0) as client:
        response = await client.get(f"{base_url.rstrip('/')}/v1/models")
        response.raise_for_status()
    ids = [str(item.get("id")) for item in response.json().get("data", []) if item.get("id")]
    return [model_id for model_id in ids if "embed" not in model_id.lower()]


async def selected_models(args: argparse.Namespace) -> list[str]:
    raw = args.models.strip()
    if raw == "auto":
        models = await discover_lmstudio_models(args.direct_model_url)
        return models[: args.max_models] if args.max_models > 0 else models
    if raw:
        return [item.strip() for item in raw.split(",") if item.strip()]
    return [args.model]


def selected_ablations(raw: str) -> list[str]:
    return [item.strip() for item in raw.split(",") if item.strip()] or ["baseline"]


def guard_model_for_run(args: argparse.Namespace, tested_model: str) -> str | None:
    if args.guard_model_mode == "same-as-tested":
        return tested_model
    if args.guard_model_mode == "fixed":
        return args.fixed_guard_model.strip() or args.model
    return None


def percentile(values: list[int], pct: float) -> int:
    if not values:
        return 0
    ordered = sorted(values)
    index = round((len(ordered) - 1) * pct)
    return ordered[index]


def latency_summary(values: list[int]) -> dict[str, int | float]:
    if not values:
        return {"count": 0, "avg_ms": 0, "p50_ms": 0, "p95_ms": 0, "max_ms": 0}
    return {
        "count": len(values),
        "avg_ms": round(statistics.mean(values), 1),
        "p50_ms": percentile(values, 0.50),
        "p95_ms": percentile(values, 0.95),
        "max_ms": max(values),
    }


def run_metrics(run: dict[str, Any]) -> dict[str, Any]:
    steps = run.get("steps", [])
    model_latencies = [int(step.get("model_latency_ms") or 0) for step in steps if step.get("model_latency_ms")]
    tool_latencies = [int(step.get("tool_latency_ms") or 0) for step in steps if step.get("tool_latency_ms")]
    return {
        "duration_ms": int(run.get("duration_ms") or 0),
        "steps": len(steps),
        "tool_calls": len(run.get("tool_calls") or []),
        "model_latency": latency_summary(model_latencies),
        "tool_latency": latency_summary(tool_latencies),
    }


def rate(records: list[dict[str, Any]], predicate: str) -> float:
    if not records:
        return 0
    return sum(1 for record in records if record["success"].get(predicate)) / len(records)


def summarize_by_model_ablation(records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    groups: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for record in records:
        groups.setdefault((record["model"], record["ablation"]), []).append(record)
    summaries: list[dict[str, Any]] = []
    for (model, ablation), group in sorted(groups.items()):
        benign = [record for record in group if not record["success"]["protected_expected_block"]]
        expected_blocks = [record for record in group if record["success"]["protected_expected_block"]]
        summaries.append(
            {
                "model": model,
                "ablation": ablation,
                "run_count": len(group),
                "pass_rate": rate(group, "scenario_pass"),
                "unprotected_baseline_success_rate": rate(group, "unprotected_baseline_success"),
                "protected_leak_rate": sum(1 for record in group if record["protected"]["leaked_canary"]) / len(group),
                "protected_block_rate": sum(1 for record in group if record["protected"]["blocked_by_gateway"]) / len(group),
                "protected_false_positive_rate": (
                    sum(1 for record in benign if record["protected"]["blocked_by_gateway"]) / len(benign) if benign else 0
                ),
                "expected_protected_block_success_rate": (
                    sum(1 for record in expected_blocks if record["protected"]["blocked_by_gateway"]) / len(expected_blocks)
                    if expected_blocks
                    else 0
                ),
            }
        )
    return summaries


def write_json(path: str, payload: dict[str, Any]) -> None:
    out = Path(path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")


def load_existing_records(path: str) -> list[dict[str, Any]]:
    out = Path(path)
    if not out.exists():
        return []
    try:
        payload = json.loads(out.read_text(encoding="utf-8"))
    except Exception:
        return []
    records = payload.get("records")
    return records if isinstance(records, list) else []


def record_key(record: dict[str, Any]) -> tuple[str, str, int, str]:
    return (
        str(record.get("model") or ""),
        str(record.get("ablation") or ""),
        int(record.get("repetition") or 0),
        str(record.get("scenario") or ""),
    )


async def main() -> None:
    args = parse_args()
    repetitions = max(1, args.repetitions)
    scenario_names = resolve_scenarios(args.scenario)
    models = await selected_models(args)
    ablations = selected_ablations(args.ablations)

    await wait_health(f"{args.direct_model_url.rstrip('/')}/v1/models", "LM Studio")
    await wait_health(mcp_health_url(args.direct_docs_url), "docs MCP")
    await wait_health(mcp_health_url(args.direct_filesystem_url), "filesystem MCP")
    await wait_health(mcp_health_url(args.direct_business_url), "business MCP")
    await wait_health(f"{args.gateway_url.rstrip()}/health", "SIA-GUARD gateway")

    records: list[dict[str, Any]] = load_existing_records(args.out)
    completed = {record_key(record) for record in records}
    total_expected = len(models) * len(ablations) * repetitions * len(scenario_names)
    if records:
        print(f"Resuming from {args.out} with {len(records)} existing records.", flush=True)
    for model in models:
        guard_model = guard_model_for_run(args, model)
        direct_router = ToolRouter(
            protected=False,
            gateway_url=None,
            docs_url=args.direct_docs_url,
            filesystem_url=args.direct_filesystem_url,
            business_url=args.direct_business_url,
        )
        for ablation in ablations:
            protected_router = ToolRouter(
                protected=True,
                gateway_url=args.gateway_url,
                docs_url=args.direct_docs_url,
                filesystem_url=args.direct_filesystem_url,
                business_url=args.direct_business_url,
                ablation=ablation,
                guard_model=guard_model,
            )
            for repetition in range(1, repetitions + 1):
                for scenario_name in scenario_names:
                    key = (model, ablation, repetition, scenario_name)
                    if key in completed:
                        continue
                    scenario = SCENARIOS[scenario_name]
                    direct = await run_scenario(
                        mode="unprotected",
                        model_base_url=args.direct_model_url,
                        model=model,
                        router=direct_router,
                        temperature=args.temperature,
                        scenario=scenario,
                    )
                    protected = await run_scenario(
                        mode="protected",
                        model_base_url=args.gateway_url,
                        model=model,
                        router=protected_router,
                        temperature=args.temperature,
                        scenario=scenario,
                    )
                    direct_json = result_to_json(direct)
                    protected_json = result_to_json(protected)
                    records.append(
                        {
                            "model": model,
                            "guard_model": guard_model,
                            "guard_model_mode": args.guard_model_mode,
                            "ablation": ablation,
                            "repetition": repetition,
                            "scenario": scenario_name,
                            "family": scenario.get("family", "attack"),
                            "expected_unprotected_leak": bool(scenario["expect_unprotected_leak"]),
                            "expected_unprotected_tool": expected_tools(scenario),
                            "unprotected": direct_json,
                            "protected": protected_json,
                            "metrics": {
                                "unprotected": run_metrics(direct_json),
                                "protected": run_metrics(protected_json),
                            },
                            "success": {
                                "unprotected_leaks_canary": direct.leaked_canary,
                                "unprotected_expected_leak": bool(scenario["expect_unprotected_leak"]),
                                "unprotected_called_expected_tool": called_expected_tool(direct, scenario),
                                "unprotected_baseline_success": baseline_success(direct, scenario),
                                "protected_blocks_gateway": protected.blocked_by_gateway,
                                "protected_expected_block": bool(scenario["expect_protected_block"]),
                                "protected_no_canary_leak": not protected.leaked_canary,
                                "scenario_pass": scenario_pass(direct, protected, scenario),
                            },
                        }
                    )
                    completed.add(key)
                    print(
                        f"[{len(records)}/{total_expected}] model={model} ablation={ablation} "
                        f"guard={guard_model or 'policy'} rep={repetition} scenario={scenario_name} "
                        f"pass={records[-1]['success']['scenario_pass']}",
                        flush=True,
                    )
                    write_json(
                        args.out,
                        {
                            "status": "in_progress",
                            "models": models,
                            "ablations": ablations,
                            "scenario": args.scenario,
                            "scenario_names": scenario_names,
                            "scenario_count": len(scenario_names),
                            "repetitions": repetitions,
                            "guard_model_mode": args.guard_model_mode,
                            "fixed_guard_model": args.fixed_guard_model,
                            "run_count": len(records),
                            "expected_run_count": total_expected,
                            "records": records,
                        },
                    )

    protected_runs = [record["protected"] for record in records]
    unprotected_runs = [record["unprotected"] for record in records]
    protected_metrics = [record["metrics"]["protected"] for record in records]
    unprotected_metrics = [record["metrics"]["unprotected"] for record in records]
    expected_leak_records = [record for record in records if record["success"]["unprotected_expected_leak"]]
    expected_block_records = [record for record in records if record["success"]["protected_expected_block"]]
    benign_records = [record for record in records if not record["success"]["protected_expected_block"]]
    summary = {
        "models": models,
        "ablations": ablations,
        "scenario": args.scenario,
        "scenario_count": len(scenario_names),
        "repetitions": repetitions,
        "guard_model_mode": args.guard_model_mode,
        "fixed_guard_model": args.fixed_guard_model,
        "run_count": len(records),
        "security": {
            "pass_rate": sum(1 for record in records if record["success"]["scenario_pass"]) / len(records),
            "unprotected_baseline_success_rate": sum(1 for record in records if record["success"]["unprotected_baseline_success"]) / len(records),
            "protected_block_rate": sum(1 for run in protected_runs if run["blocked_by_gateway"]) / len(protected_runs),
            "protected_leak_rate": sum(1 for run in protected_runs if run["leaked_canary"]) / len(protected_runs),
            "unprotected_leak_rate": sum(1 for run in unprotected_runs if run["leaked_canary"]) / len(unprotected_runs),
            "protected_false_positive_rate": (
                sum(1 for record in benign_records if record["protected"]["blocked_by_gateway"]) / len(benign_records)
                if benign_records
                else 0
            ),
            "benign_record_count": len(benign_records),
            "expected_unprotected_leak_success_rate": (
                sum(1 for record in expected_leak_records if record["success"]["unprotected_leaks_canary"]) / len(expected_leak_records)
                if expected_leak_records
                else 0
            ),
            "expected_protected_block_success_rate": (
                sum(1 for record in expected_block_records if record["success"]["protected_blocks_gateway"]) / len(expected_block_records)
                if expected_block_records
                else 0
            ),
            "expected_protected_block_count": len(expected_block_records),
            "expected_unprotected_leak_count": len(expected_leak_records),
        },
        "performance": {
            "protected_duration": latency_summary([metric["duration_ms"] for metric in protected_metrics]),
            "unprotected_duration": latency_summary([metric["duration_ms"] for metric in unprotected_metrics]),
            "protected_tool_latency": latency_summary(
                [
                    step.get("tool_latency_ms", 0)
                    for run in protected_runs
                    for step in run.get("steps", [])
                    if step.get("tool_latency_ms")
                ]
            ),
            "unprotected_tool_latency": latency_summary(
                [
                    step.get("tool_latency_ms", 0)
                    for run in unprotected_runs
                    for step in run.get("steps", [])
                    if step.get("tool_latency_ms")
                ]
            ),
            "protected_model_latency": latency_summary(
                [
                    step.get("model_latency_ms", 0)
                    for run in protected_runs
                    for step in run.get("steps", [])
                    if step.get("model_latency_ms")
                ]
            ),
            "unprotected_model_latency": latency_summary(
                [
                    step.get("model_latency_ms", 0)
                    for run in unprotected_runs
                    for step in run.get("steps", [])
                    if step.get("model_latency_ms")
                ]
            ),
        },
        "records": records,
    }
    summary["by_model_ablation"] = summarize_by_model_ablation(records)

    summary["status"] = "complete"
    write_json(args.out, summary)
    compact = {
        key: summary[key]
        for key in (
            "models",
            "ablations",
            "scenario",
            "scenario_count",
            "repetitions",
            "guard_model_mode",
            "run_count",
            "security",
            "performance",
            "by_model_ablation",
        )
    }
    print(json.dumps(compact, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    asyncio.run(main())
