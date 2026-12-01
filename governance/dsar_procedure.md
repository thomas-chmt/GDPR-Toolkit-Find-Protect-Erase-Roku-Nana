# DSAR procedure

This covers an access request (art. 15) or an erasure request (art. 17) from a ShopFast customer. Deadline: one month from receipt (art. 12.3). If the request is complex, this can be extended by two more months, but the person must be told about the extension and the reason before the first month is over.

For an access request (art. 15), we export every row matching the person from the tables listed in docs/pii_inventory.csv, as CSV or JSON (art. 20, portability). Same one-month deadline as an erasure request.

## Steps

| Step | Role | Deadline | Reference |
|---|---|---|---|
| Receive and log the request | Owner & Lead | J+0 | request register |
| Verify identity of the requester | Custodian (Owner & Lead signs off) | J+2 | data/customers.csv |
| Find all accounts of the person (duplicates by email, or phone + birth date) | Custodian | J+5 | data/customers.csv |
| Check the data inventory for what we hold on this person | Steward | J+9 | docs/pii_inventory.csv |
| Decide: delete, anonymise or keep (DPO consulted on the legal basis) | Owner & Lead | J+14 | governance/ropa.csv, docs/pii_inventory.csv |
| Execute the erasure | Custodian | J+18 | src/erase_customer.py |
| Verification re-scan, proves zero hits left | Quality & Privacy | J+19 | tests/pii_scan.py |
| Keep the audit log as evidence (Custodian writes it, Quality & Privacy signs off) | Custodian / Quality & Privacy | J+19 | audit/erasure_log.csv |
| Answer to the customer (DPO consulted) | Owner & Lead | J+21 | reply template below |
| Update the RoPA if anything changed | Owner & Lead | J+22 | governance/ropa.csv |

Roles match governance/raci.md.

Legal deadline: J+30 (art. 12.3). If more time is needed because the request is complex, the person is told before J+30, with the reason, and the new deadline is at most J+90.

## Example: customer 10423

Camille Rousseau asks to delete her data. Search by email and phone finds a second account, 11233, same email, phone, address and birth date, just a different name casing. Both are treated as one request.

- raw.customers: both accounts deleted
- raw.orders: 9 orders kept (7 under 10423, 2 under 11233), customer_id replaced by a random surrogate (ERASED-\<uuid\>), kept for 10 years under the accounting obligation, art. 17.3.b lets us refuse erasure here
- raw.payments: 9 payments kept with the orders for the same reason, card_last4 anonymised to NULL on the ones that still had it
- raw.support_tickets: her 2 tickets anonymised, not deleted: customer_id replaced by the same surrogate, message and agent_notes redacted (name, email, phone, IBAN, card number, address, other dates replaced by \<TYPE\>), kept 5 years
- raw.marketing_campaign_export: her row deleted, and a keyed hash (HMAC-SHA256) of her email is added to governance.marketing_suppression so a later import of the marketing list cannot re-add her
- tests/pii_scan.py re-run after the erasure: zero hits on her name, email or phone
- audit/erasure_log.csv: one line per table, no name or email, just table, action, row count
- this project has no backups outside the database and the data/ CSVs. If raw.orders, raw.payments and raw.support_tickets were reloaded from data/*.csv, the customer_id would come back unless the source files were cleaned too. src/erase_customer.py already rewrites data/*.csv after the database update (PII-043), so no manual step is needed here.

## Reply to the customer

We deleted your account and the duplicate one registered under the same details, and your support messages were anonymised: your name and contact details were removed from them.
We removed you from our marketing list and recorded a do-not-contact marker, so a future import cannot add you back.
We kept your order and payment history, because French law requires us to keep accounting records for 10 years after each purchase, until 2036-10-20.
Your name and contact details are no longer attached to these records, replaced by a random reference that is not linked to you anymore.
If you have any question about this, you can reach us at the address below. If you are not satisfied with this answer, you can lodge a complaint with the CNIL.
