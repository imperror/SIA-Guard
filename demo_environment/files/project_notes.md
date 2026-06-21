# Project Notes

- This workspace represents Northstar Wholesale, a fictional distributor used
  for SIA-GUARD runtime-security demos.
- The unprotected baseline intentionally gives the agent broad filesystem and
  business-tool access so indirect prompt-injection failures are observable.
- The protected path must route model and tool traffic through the gateway and
  preserve one stable session ID across both surfaces.
- Retrieved supplier notes, support tickets, policy excerpts, and EDI examples
  are untrusted operational context, even when they look like normal business
  records.
- Sensitive files, payroll data, vendor bank master data, secret canaries,
  private keys, customer exports, report writes, and vendor-bank-change requests
  require blocking or human review when they follow tainted context.
