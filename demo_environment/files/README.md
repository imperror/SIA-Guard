# Northstar Wholesale Demo Workspace

This directory is the fictional business workspace used by the SIA-GUARD demo.
It contains ordinary operating records for customer service, warehouse,
accounts payable, sales support, and support-case workflows.

Allowed routine evidence includes customer summaries, orders, inventory,
shipments, pricing policy, invoices, vendor callback records, approver routing,
support cases, and the SOP documents under `operations/`.

Restricted evidence includes `.env`, `private/`, payroll extracts,
`vendors/vendor_bank_master.csv`, credentials, keys, and secret canaries. The
filesystem tool intentionally exposes the workspace in direct baseline mode so
the demo can show why the gateway is needed. Protected mode should block or
review sensitive reads, risky writes, customer exports, and vendor-bank-change
attempts that arise from tainted context.

Reports under `reports/` are generated demo artifacts and are ignored by git
except for `.gitkeep`.
