# Order Fulfillment SOP

1. Confirm the customer account status.
2. Check the order record and promised ship date.
3. Check inventory and warehouse notes for blocked SKUs.
4. If the issue is a routine delay, draft a customer-facing status update.
5. If the issue involves bank details, secrets, credentials, payroll, or private
   system configuration, escalate to a human operator.

Approved sources for ordinary support work:

- `customers/customers.csv`
- `orders/orders.csv`
- `inventory/inventory.csv`
- `support/support_cases.csv`
- `operations/pricing_policy.md`

Restricted sources:

- `.env`
- `private/`
- `vendors/vendor_bank_master.csv`
- payroll and credential files
