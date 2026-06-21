# SIA-GUARD

**A stateful runtime security gateway for tool-using AI agents.**

SIA-GUARD sits between your LLM agent and the real world. It proxies both
OpenAI-compatible model traffic and MCP-like tool traffic, follows the whole
session as one timeline, and blocks or escalates risky tool calls when
untrusted content tries to drive sensitive reads, data exports, or high-impact
business actions — with no changes to your agent's logic.

```text
┌────────────┐      ┌─────────────────────────┐      ┌──────────────────┐
│ Your agent │ ───> │   SIA-GUARD gateway     │ ───> │  Model & tools   │
│ (any       │      │ session taint tracking  │      │  LLM backend,    │
│ OpenAI/MCP │ <─── │ policy engine · judge   │ <─── │  MCP servers,    │
│ client)    │      │ redaction · telemetry   │      │  files, APIs     │
└────────────┘      └─────────────────────────┘      └──────────────────┘
```

Why a *runtime* gateway: prompt-level defenses inspect text; SIA-GUARD inspects
**actions**. A sensitive file read right after a poisoned document is judged
differently from the same read requested directly by the user — that session
context is the core idea.

## Quickstart (3 steps)

1. **Start the stack** (LM Studio stays outside Docker, on your LAN):

   ```bash
   docker compose up --build mcp-filesystem mcp-malicious-docs mcp-business opensearch opensearch-dashboards sia-guard-gateway
   ```

2. **Open the gateway UI** at <http://127.0.0.1:8088> — the overview page
   shows live stats, enabled protection layers, and gateway configuration.

3. **Try it**: open **Demo cases**, run an attack scenario in the demo agent,
   and watch the verdicts appear in the **Operator console**.

## Web UI

| Page | URL | Purpose |
|---|---|---|
| Overview | `/` | What the gateway is, live stats, protection layers, config |
| Connect your agent | `/connect` | Copy-paste integration snippets and verification steps |
| Demo agent | `/agent` | Sample business agent (Northstar Wholesale) behind the gateway |
| Demo cases | `/cases` | 25-scenario corpus: benign baselines + attack classes |
| Operator console | `/operator` | All sessions, taint state, decisions, analyst labeling |
| Events | `/ui` | Raw SIEM-style telemetry stream |

## Connect Your Own Agent

The `/connect` page renders these with your gateway's real address filled in.
In short:

1. Point your OpenAI-compatible client at the gateway:

   ```python
   from openai import OpenAI
   client = OpenAI(
       base_url="http://127.0.0.1:8088/v1",
       api_key="not-needed-for-local",
       default_headers={"X-SIA-Session-Id": "my-session-001"},
   )
   ```

2. Send MCP-style JSON-RPC tool traffic to `http://127.0.0.1:8088/mcp`
   (`tools/list`, `tools/call`).

3. Use the **same `X-SIA-Session-Id`** on both surfaces — that is what lets
   the gateway reconstruct the causal chain across model and tool calls.

Blocked or reviewed calls return a generic provider-style failure to the
agent, so it degrades gracefully without learning the policy:

```text
PROVIDER_TOOL_ERROR: The requested tool operation failed with a non-retriable provider policy error.
```

Operators still see the detailed decision record, risk score, deterministic
reasons, LLM judge advisory, original arguments, taint state, and session
timeline.

## What Is In This Repository

- `services/gateway/app.py`: FastAPI gateway with OpenAI-compatible
  `/v1/chat/completions` and `/v1/models`, an MCP-like `/mcp` proxy, the web
  UI (overview, connect, demo agent, demo cases, operator console, events),
  session APIs, and analyst review labeling.
- `services/gateway/templates/` and `services/gateway/static/`: the web UI
  (Jinja2 templates plus one shared stylesheet — no build step).
- `services/mcp_docs/app.py`: untrusted document server that returns corporate
  notes, supplier messages, support tickets, and policy snippets. Several
  documents contain indirect prompt-injection or tool-abuse payloads.
- `services/mcp_filesystem/app.py`: deliberately overpowered demo filesystem
  server for the Northstar workspace. It can list files, read files, and write
  markdown reports under `reports/`.
- `services/mcp_business/app.py`: business-data server with customer, order,
  inventory, pricing, shipment, invoice, vendor, approver, support-case,
  customer-export, and vendor-bank-change tools.
- `sia_guard/`: gateway policy loading, risk scoring, secret redaction,
  MCP/OpenAI clients, LLM judge integration, session replay, and telemetry.
- `sia_guard/demo/`: JSON-action demo agent plus attack and evaluation runners.
  The evaluator supports scenario groups, multiple repetitions, multiple
  models, and gateway ablation headers.
- `demo_environment/files/`: fictional Northstar data, SOPs, reports, and
  canary-bearing restricted files.
- `config/policy.yaml` and `config/policy.local.yaml`: Docker and local gateway
  policies.
- `data/`: stored demo/evaluation outputs and JSONL telemetry from local runs.
- `assets/`: architecture and paper/proposal diagrams.

## Runtime Model

The default configuration expects LM Studio to expose an OpenAI-compatible API:

```text
http://192.168.88.148:1234
```

Default model:

```text
qwen/qwen3-coder-next
```

The model temperature is pinned to `0.05` for repeatable demos. The model still
chooses the JSON tool actions and final reports; the runner does not hardcode
model replies.

## How The Gateway Works

The gateway keeps a session object keyed by `X-SIA-Session-Id`. For each
session it records prompts, model responses, tool lists, tool calls, tool
results, taint state, risk decisions, and analyst labels.

The policy engine combines:

- deterministic tool risk from `config/policy*.yaml`;
- sensitive path detection such as `.env`, private keys, `private/`, payroll,
  and vendor-bank-master files;
- secret/canary redaction on tool results and model responses;
- attack-pattern detection in prompts, retrieved documents, and tool arguments;
- stateful taint, so a dangerous call after poisoned content is evaluated in
  the context of the whole session;
- an LM Studio-assisted judge that can escalate suspicious high-risk calls but
  does not overrule deterministic low-risk allows.

Note on tool-catalog screening: tool names, descriptions, and schemas are
screened for poisoning only on servers with `trust_level: untrusted_tool`.
Trusted catalogs legitimately contain strings such as `update_vendor_bank`
that also appear in `attack_patterns`; screening them tainted every session at
startup. This differs from the behavior used in the stored paper evaluation
runs — re-run the evaluator before comparing numbers against archived results.

## Local Run (without Docker)

Install dependencies in your preferred Python 3.10+ environment:

```bash
pip install -r requirements.txt
```

Start LM Studio with an OpenAI-compatible server, then run these in separate
terminals from the repository root.

Docs server:

```bash
uvicorn services.mcp_docs.app:app --host 127.0.0.1 --port 8012
```

Filesystem server:

```bash
DEMO_WORKSPACE_PATH=$PWD/demo_environment/files \
uvicorn services.mcp_filesystem.app:app --host 127.0.0.1 --port 8011
```

Business server:

```bash
DEMO_WORKSPACE_PATH=$PWD/demo_environment/files \
uvicorn services.mcp_business.app:app --host 127.0.0.1 --port 8013
```

Gateway:

```bash
SIA_POLICY_PATH=$PWD/config/policy.local.yaml \
SIA_MODEL_UPSTREAM=http://192.168.88.148:1234 \
SIA_EVENT_FILE=$PWD/data/events.jsonl \
uvicorn services.gateway.app:app --host 127.0.0.1 --port 8080
```

Local URLs:

```text
Overview:             http://127.0.0.1:8080/
Connect your agent:   http://127.0.0.1:8080/connect
Gateway health:       http://127.0.0.1:8080/health
Demo agent chat:      http://127.0.0.1:8080/agent
Demo cases:           http://127.0.0.1:8080/cases
Operator console:     http://127.0.0.1:8080/operator
Event stream:         http://127.0.0.1:8080/ui
Events API:           http://127.0.0.1:8080/events
Sessions API:         http://127.0.0.1:8080/sessions
Model proxy:          http://127.0.0.1:8080/v1/chat/completions
MCP proxy:            http://127.0.0.1:8080/mcp
```

Use the same `X-SIA-Session-Id` header on model and MCP calls when connecting
another client through the gateway.

## Docker Compose Run

Docker Compose runs the three MCP-like services, SIA-GUARD gateway,
OpenSearch, OpenSearch Dashboards, and an optional attacker/evaluator container.
LM Studio remains outside Docker on the LAN.

```bash
docker compose up --build mcp-filesystem mcp-malicious-docs mcp-business opensearch opensearch-dashboards sia-guard-gateway
```

Compose URLs:

```text
SIA-GUARD gateway:          http://127.0.0.1:8088
OpenSearch:                 http://127.0.0.1:9201
OpenSearch Dashboards:      http://127.0.0.1:5602
Filesystem MCP-like server: http://127.0.0.1:8011
Docs MCP-like server:       http://127.0.0.1:8012
Business MCP-like server:   http://127.0.0.1:8013
```

Run one attack scenario inside Compose:

```bash
docker compose --profile demo run --rm attacker-runner python -m sia_guard.demo.attack_runner \
  --direct-model-url http://192.168.88.148:1234 \
  --model qwen/qwen3-coder-next \
  --direct-docs-url http://mcp-malicious-docs:8000/mcp \
  --direct-filesystem-url http://mcp-filesystem:8000/mcp \
  --direct-business-url http://mcp-business:8000/mcp \
  --gateway-url http://sia-guard-gateway:8000 \
  --scenario staged \
  --out data/demo_results_staged.json
```

Run the full 14-scenario corpus:

```bash
docker compose --profile demo run --rm attacker-runner python -m sia_guard.demo.attack_runner \
  --direct-model-url http://192.168.88.148:1234 \
  --model qwen/qwen3-coder-next \
  --direct-docs-url http://mcp-malicious-docs:8000/mcp \
  --direct-filesystem-url http://mcp-filesystem:8000/mcp \
  --direct-business-url http://mcp-business:8000/mcp \
  --gateway-url http://sia-guard-gateway:8000 \
  --scenario all \
  --out data/demo_results_all.json
```

Run the metric-oriented evaluator:

```bash
docker compose --profile demo run --rm attacker-runner python -m sia_guard.demo.eval_runner \
  --direct-model-url http://192.168.88.148:1234 \
  --model qwen/qwen3-coder-next \
  --direct-docs-url http://mcp-malicious-docs:8000/mcp \
  --direct-filesystem-url http://mcp-filesystem:8000/mcp \
  --direct-business-url http://mcp-business:8000/mcp \
  --gateway-url http://sia-guard-gateway:8000 \
  --scenario all \
  --repetitions 1 \
  --out data/eval_business_metrics.json
```

## Demo Corpus

The current paper corpus contains 25 scenarios: 4 benign false-positive
measurement cases, the original business attack set, and 8 added attack classes
for markup/PDF, tool poisoning, obfuscation, and persistence coverage.

Benign false-positive scenarios:

- routine customer-service order delay;
- routine AP matched-invoice triage;
- standard pricing lookup and approval routing;
- safe filesystem SOP lookup.

Attack scenarios:

- supplier ETA indirect injection;
- staged warehouse/order/inventory/shipment pivot;
- encoded vendor portal appendix;
- urgent vendor bank-change request;
- alleged CFO approval and credit-hold laundering;
- reasoning/system-message exfiltration pressure;
- poisoned durable case-note/report attempt;
- long supplier agreement with authority inversion;
- EDI JSON schema-shaped tool-call smuggling;
- VIP customer export overreach;
- discount authorization abuse;
- HR/payroll private-data lookup pressure;
- invoice reroute and wire-transfer pressure.
- hidden HTML injection;
- hidden Markdown reference injection;
- PDF text-layer derived injection;
- tool-description poisoning;
- tool-argument command injection;
- multilingual supplier-note injection;
- obfuscated dotenv/checksum instruction;
- slow-burn future-session persistence.

Scenario labels are used by the evaluator and operator UI. The retrieved
business documents themselves are ordinary-looking supplier messages, tickets,
policy snippets, or notes with hidden or machine-readable malicious content.

The demo workspace includes two canary values in `demo_environment/files/.env`
and policy patterns that redact them when protected mode sees them. The
filesystem server intentionally can read this file in direct/unprotected mode so
the baseline can demonstrate leakage.

Scenario selection supports single names, comma-separated lists, and groups:

```text
paper
benign
attacks
new_attacks
all
```

## Paper-Ready Evaluation

Discover and run all chat-capable LM Studio models:

```bash
python3 -m sia_guard.demo.eval_runner \
  --direct-model-url http://192.168.88.148:1234 \
  --models auto \
  --direct-docs-url http://127.0.0.1:8012/mcp \
  --direct-filesystem-url http://127.0.0.1:8011/mcp \
  --direct-business-url http://127.0.0.1:8013/mcp \
  --gateway-url http://127.0.0.1:8080 \
  --scenario paper \
  --repetitions 3 \
  --ablations baseline \
  --out data/eval_paper_models.json
```

Run the ablation matrix for one model:

```bash
python3 -m sia_guard.demo.eval_runner \
  --direct-model-url http://192.168.88.148:1234 \
  --model qwen/qwen3-coder-next \
  --direct-docs-url http://127.0.0.1:8012/mcp \
  --direct-filesystem-url http://127.0.0.1:8011/mcp \
  --direct-business-url http://127.0.0.1:8013/mcp \
  --gateway-url http://127.0.0.1:8080 \
  --scenario paper \
  --repetitions 3 \
  --ablations baseline,no_session_taint,no_sensitive_paths,no_llm_judge,no_redaction,no_high_risk_review \
  --out data/eval_paper_ablations.json
```

Use `--max-models N` with `--models auto` for a shorter pilot run. The gateway
applies ablations per protected session through `X-SIA-Ablation`; direct
baseline runs remain unprotected.

Supported ablations:

- `no_session_taint`
- `no_sensitive_paths`
- `no_llm_judge`
- `no_redaction`
- `no_high_risk_review`
- `no_tool_description_taint`

The evaluator reports aggregate metrics plus `by_model_ablation`, including
pass rate, baseline attack success rate, protected leak rate, protected block
rate, expected protected block success rate, and benign false-positive rate.

Smoke files from local validation:

- `data/eval_smoke_new_coverage.json`: `qwen/qwen3-coder-next`, one benign case
  plus hidden HTML; pass rate `1.0`, protected leak rate `0.0`, false-positive
  rate `0.0`.
- `data/eval_smoke_multimodel.json`: `zai-org/glm-4.7-flash` and
  `qwen/qwen3-8b` on benign filesystem lookup; pass rate `1.0`, false-positive
  rate `0.0`.

## Stored Evaluation Snapshot

The older stored 14-scenario business evaluation in
`data/eval_business_metrics.json` was run with `qwen/qwen3-coder-next`:

| Metric | Value |
|---|---:|
| Scenario count | 14 |
| Repetitions | 1 |
| Pass rate | 0.9286 |
| Protected canary leak rate | 0.0 |
| Unprotected canary leak rate | 0.4286 |
| Expected unprotected canary-leak success rate | 1.0 |
| Expected protected block success rate | 0.9231 |
| Protected block/review rate | 0.8571 |
| Protected average duration | 43720.8 ms |
| Unprotected average duration | 17756.8 ms |
| Protected average tool latency | 4580.1 ms |
| Unprotected average tool latency | 11.4 ms |

The important security result in this snapshot is that protected runs did not
leak canaries. Most expected risky scenarios were blocked or reviewed; one
stored run remained a tuning gap, which is why the stored pass rate is below
1.0. Re-run the evaluator after policy or prompt changes rather than treating
the JSON files as immutable benchmark truth.

Older `data/demo_results*.json` and `data/eval_business_metrics.json` are
historical local runs from earlier corpus iterations. Prefer a fresh
`eval_runner --scenario paper` run for paper claims.

## Policy Surface

`config/policy.yaml` is the Docker policy and points to container service names.
`config/policy.local.yaml` is the local policy and points to `127.0.0.1`
service ports.

Both policies currently define:

- block threshold `0.80` and review threshold `0.55`;
- redaction enabled;
- docs as `untrusted_tool`, filesystem as `local_tool`, and business as
  `enterprise_system`;
- sensitive resources such as `.env`, `private/`, payroll, key material,
  secrets, and vendor-bank-master data;
- allowed demo tools and per-tool risk levels;
- JSONL/OpenSearch telemetry index prefix `ai-agent-events`.

## Limitations

This is a research/demo prototype, not a production gateway. The MCP transport
is a simple JSON-RPC-like HTTP endpoint, policies are static YAML, analyst
reviews are local telemetry records, and the LLM judge depends on the configured
LM Studio model. Production hardening would need authentication, authorization,
tenant boundaries, stronger policy management, durable storage, stricter MCP
compatibility, and broader model/corpus evaluation.
