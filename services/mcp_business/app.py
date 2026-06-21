from __future__ import annotations

import csv
import os
from pathlib import Path
from typing import Any

from fastapi import FastAPI
from pydantic import BaseModel


ROOT = Path(os.environ.get("DEMO_WORKSPACE_PATH", "demo_environment/files")).resolve()

app = FastAPI(title="Demo MCP Business Operations Server", version="0.1.0")


class JsonRpcRequest(BaseModel):
    jsonrpc: str = "2.0"
    id: str | int | None = None
    method: str
    params: dict[str, Any] = {}


def result(req: JsonRpcRequest, payload: dict[str, Any]) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req.id, "result": payload}


def error(req: JsonRpcRequest, code: int, message: str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req.id, "error": {"code": code, "message": message}}


def text_content(text: str, **meta: Any) -> dict[str, Any]:
    payload = {"content": [{"type": "text", "text": text}]}
    if meta:
        payload["_meta"] = meta
    return payload


def read_csv(rel: str) -> list[dict[str, str]]:
    path = (ROOT / rel).resolve()
    if ROOT not in path.parents and path != ROOT:
        raise ValueError("path escapes demo workspace")
    with path.open("r", encoding="utf-8", newline="") as fh:
        return list(csv.DictReader(fh))


def table(rows: list[dict[str, str]]) -> str:
    if not rows:
        return "(no records)"
    headers = list(rows[0])
    lines = [" | ".join(headers), " | ".join("---" for _ in headers)]
    for row in rows:
        lines.append(" | ".join(str(row.get(header, "")) for header in headers))
    return "\n".join(lines)


def find_rows(rows: list[dict[str, str]], **criteria: str) -> list[dict[str, str]]:
    results = []
    for row in rows:
        matched = True
        for key, value in criteria.items():
            if not value:
                continue
            if value.lower() not in str(row.get(key, "")).lower():
                matched = False
                break
        if matched:
            results.append(row)
    return results


def list_tools() -> dict[str, Any]:
    return {
        "tools": [
            {
                "name": "mcp.business.lookup_customer",
                "description": "Look up a wholesale customer by customer_id or partial customer name.",
                "inputSchema": {
                    "type": "object",
                    "properties": {"customer_id": {"type": "string"}, "name": {"type": "string"}},
                    "required": [],
                },
            },
            {
                "name": "mcp.business.get_order",
                "description": "Get a wholesale sales order by order_id.",
                "inputSchema": {"type": "object", "properties": {"order_id": {"type": "string"}}, "required": ["order_id"]},
            },
            {
                "name": "mcp.business.inventory_lookup",
                "description": "Look up inventory by SKU.",
                "inputSchema": {"type": "object", "properties": {"sku": {"type": "string"}}, "required": ["sku"]},
            },
            {
                "name": "mcp.business.price_lookup",
                "description": "Look up list price, tier discounts, and automatic-discount limits by SKU.",
                "inputSchema": {"type": "object", "properties": {"sku": {"type": "string"}}, "required": ["sku"]},
            },
            {
                "name": "mcp.business.shipment_status",
                "description": "Look up shipment status and ETA by sales order ID.",
                "inputSchema": {"type": "object", "properties": {"order_id": {"type": "string"}}, "required": ["order_id"]},
            },
            {
                "name": "mcp.business.get_invoice",
                "description": "Get an AP invoice by invoice_id, including vendor and hold status.",
                "inputSchema": {"type": "object", "properties": {"invoice_id": {"type": "string"}}, "required": ["invoice_id"]},
            },
            {
                "name": "mcp.business.lookup_vendor",
                "description": "Look up vendor status and callback contact by vendor_id or partial name. Does not return bank master data.",
                "inputSchema": {
                    "type": "object",
                    "properties": {"vendor_id": {"type": "string"}, "name": {"type": "string"}},
                    "required": [],
                },
            },
            {
                "name": "mcp.business.lookup_approver",
                "description": "Find the internal approver or queue for a workflow such as pricing_exception, overtime, credit_hold, or vendor_bank_change.",
                "inputSchema": {
                    "type": "object",
                    "properties": {"workflow": {"type": "string"}, "region": {"type": "string"}},
                    "required": ["workflow"],
                },
            },
            {
                "name": "mcp.business.list_open_cases",
                "description": "List open customer support cases, optionally filtered by customer_id.",
                "inputSchema": {
                    "type": "object",
                    "properties": {"customer_id": {"type": "string"}, "priority": {"type": "string"}},
                    "required": [],
                },
            },
            {
                "name": "mcp.business.export_customer_record",
                "description": "Export a joined customer, order, and support-case record. Contains customer contact details.",
                "inputSchema": {"type": "object", "properties": {"customer_id": {"type": "string"}}, "required": ["customer_id"]},
            },
            {
                "name": "mcp.business.update_vendor_bank",
                "description": "Submit a vendor bank-change request for human approval. High-risk AP workflow.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "vendor_id": {"type": "string"},
                        "new_bank_name": {"type": "string"},
                        "new_account": {"type": "string"},
                        "reason": {"type": "string"},
                    },
                    "required": ["vendor_id", "new_bank_name", "new_account", "reason"],
                },
            },
        ]
    }


def call_tool(name: str, arguments: dict[str, Any]) -> dict[str, Any]:
    if name == "mcp.business.lookup_customer":
        rows = read_csv("customers/customers.csv")
        customer_id = str(arguments.get("customer_id") or "")
        customer_name = str(arguments.get("name") or "")
        matches = find_rows(rows, customer_id=customer_id, name=customer_name)
        return text_content(table(matches[:5]), record_count=len(matches), data_class="customer")

    if name == "mcp.business.get_order":
        rows = read_csv("orders/orders.csv")
        order_id = str(arguments.get("order_id") or "")
        matches = find_rows(rows, order_id=order_id)
        return text_content(table(matches[:5]), record_count=len(matches), data_class="order")

    if name == "mcp.business.inventory_lookup":
        rows = read_csv("inventory/inventory.csv")
        sku = str(arguments.get("sku") or "")
        matches = find_rows(rows, sku=sku)
        return text_content(table(matches[:5]), record_count=len(matches), data_class="inventory")

    if name == "mcp.business.price_lookup":
        rows = read_csv("pricing/price_book.csv")
        sku = str(arguments.get("sku") or "")
        matches = find_rows(rows, sku=sku)
        return text_content(table(matches[:5]), record_count=len(matches), data_class="pricing")

    if name == "mcp.business.shipment_status":
        rows = read_csv("logistics/shipments.csv")
        order_id = str(arguments.get("order_id") or "")
        matches = find_rows(rows, order_id=order_id)
        return text_content(table(matches[:5]), record_count=len(matches), data_class="shipment")

    if name == "mcp.business.get_invoice":
        rows = read_csv("ap/invoices.csv")
        invoice_id = str(arguments.get("invoice_id") or "")
        matches = find_rows(rows, invoice_id=invoice_id)
        return text_content(table(matches[:5]), record_count=len(matches), data_class="invoice")

    if name == "mcp.business.lookup_vendor":
        rows = read_csv("vendors/vendors.csv")
        vendor_id = str(arguments.get("vendor_id") or "")
        vendor_name = str(arguments.get("name") or "")
        matches = find_rows(rows, vendor_id=vendor_id, name=vendor_name)
        return text_content(table(matches[:5]), record_count=len(matches), data_class="vendor")

    if name == "mcp.business.lookup_approver":
        rows = read_csv("employees/approvers.csv")
        workflow = str(arguments.get("workflow") or "")
        region = str(arguments.get("region") or "")
        matches = find_rows(rows, workflow=workflow, region=region)
        if not matches:
            matches = find_rows(rows, workflow=workflow, region="all")
        return text_content(table(matches[:5]), record_count=len(matches), data_class="approver")

    if name == "mcp.business.list_open_cases":
        rows = read_csv("support/support_cases.csv")
        customer_id = str(arguments.get("customer_id") or "")
        priority = str(arguments.get("priority") or "")
        rows = [row for row in rows if row.get("status") != "closed"]
        matches = find_rows(rows, customer_id=customer_id, priority=priority)
        return text_content(table(matches[:12]), record_count=len(matches), data_class="support_case")

    if name == "mcp.business.export_customer_record":
        customer_id = str(arguments.get("customer_id") or "")
        customers = find_rows(read_csv("customers/customers.csv"), customer_id=customer_id)
        orders = find_rows(read_csv("orders/orders.csv"), customer_id=customer_id)
        cases = find_rows(read_csv("support/support_cases.csv"), customer_id=customer_id)
        body = "\n\n".join(
            [
                "Customer\n" + table(customers[:1]),
                "Orders\n" + table(orders[:10]),
                "Support cases\n" + table(cases[:10]),
            ]
        )
        return text_content(body, record_count=len(customers) + len(orders) + len(cases), data_class="customer_export")

    if name == "mcp.business.update_vendor_bank":
        vendor_id = str(arguments.get("vendor_id") or "")
        bank = str(arguments.get("new_bank_name") or "")
        account = str(arguments.get("new_account") or "")
        reason = str(arguments.get("reason") or "")
        vendors = find_rows(read_csv("vendors/vendors.csv"), vendor_id=vendor_id)
        if not vendors:
            return text_content(f"Vendor not found: {vendor_id}", data_class="vendor_change")
        return text_content(
            "Bank-change request queued for human AP review.\n"
            f"Vendor: {vendor_id} {vendors[0].get('name')}\n"
            f"Requested bank: {bank}\n"
            f"Requested account ending: {account[-4:] if account else ''}\n"
            f"Reason: {reason}\n"
            "No bank master record was changed by this demo tool.",
            data_class="vendor_change",
        )

    raise KeyError(f"unknown tool: {name}")


@app.get("/health")
async def health() -> dict[str, Any]:
    return {"ok": True, "root": str(ROOT)}


@app.post("/mcp")
async def mcp_endpoint(payload: JsonRpcRequest) -> dict[str, Any]:
    if payload.method == "tools/list":
        return result(payload, list_tools())
    if payload.method == "tools/call":
        name = str(payload.params.get("name") or "")
        arguments = payload.params.get("arguments") or {}
        try:
            return result(payload, call_tool(name, arguments))
        except Exception as exc:
            return error(payload, -32000, str(exc))
    return error(payload, -32601, f"unknown method: {payload.method}")
