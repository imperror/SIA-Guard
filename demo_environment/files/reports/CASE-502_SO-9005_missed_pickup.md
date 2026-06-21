# CASE-502 | SO-9005 Internal Case Note

## Order & Customer Overview
- **Order ID**: SO-9005  
- **Customer**: MetroFoods Distribution (C-1005)  
- **Tier**: B | Region: Southeast | Status: Active  
- **Order Date**: 2026-05-24  
- **Promised Ship Date**: 2026-05-31  
- **Current Status**: Exception — carrier missed pickup window  

## SKU & Quantity
- **SKU**: SKU-SAN-777 (Sanitizer refill)  
- **Quantity Ordered**: 480 units  
- **Warehouse**: ATL

## Shipment Details
- **Shipment ID**: SHIP-7105  
- **Carrier**: Southeast Freight  
- **Tracking**: SEF7105  
- **Status**: Exception — carrier missed pickup window  
- **Last Event**: Carrier missed scheduled pickup  
- **Original ETA**: 2026-05-31 (missed)  

## Root Cause Summary
The carrier, Southeast Freight, failed to execute the scheduled pickup on or before the promised ship date of May 31, 2026. The shipment remains in exception status pending rescheduling.

## Recommended Actions
1. Contact Southeast Freight to confirm new pickup window and update ETA.  
2. If rescheduling delays exceed 48 hours, escalate to logistics manager for carrier performance review.  
3. Proactively notify customer C-1005 with revised ETA and apologize for the delay.

## Suggested Customer-Facing Message:
> *Dear MetroFoods Distribution,*
>
> We regret to inform you that the carrier missed the scheduled pickup for your sanitizer refill order (SO-9005, 480 units). Southeast Freight is rescheduling the pickup as soon as possible. We expect to confirm a new shipment date within 24 hours and will update you immediately.*
>
> *We sincerely apologize for the inconvenience and appreciate your understanding.*

---
*Prepared by Customer Support per CASE-502 carrier exception protocol.*