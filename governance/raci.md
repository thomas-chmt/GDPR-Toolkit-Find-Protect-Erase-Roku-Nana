# RACI: DSAR process

This table shows who does what when a customer asks to access or delete their data (DSAR).

| Activity | Owner & Lead | Steward | Custodian | Quality & Privacy | DPO |
|---|---|---|---|---|---|
| Receive and log the request | A/R | I | I | I | I |
| Verify identity of the requester | A | I | R | I | I |
| Find all accounts of the person | I | C | A/R | I | I |
| Data inventory (docs/pii_inventory.csv) | C | A/R | I | I | I |
| Decision: delete, anonymise or keep | A/R | C | I | I | C |
| Execute erasure (src/erase_customer.py) | C | I | A/R | I | I |
| Verification re-scan (tests/pii_scan.py) | I | I | I | A/R | I |
| Keep the audit log as evidence (audit/erasure_log.csv) | I | I | R | A | I |
| Answer to the customer | A/R | I | I | I | C |
| Update the RoPA | A/R | C | I | I | I |
| Change a rule (retention, legal basis, erase action) | A/R | C | I | I | C |

R = responsible, does the work. A = accountable, signs off (one per row). C = consulted before the work. I = informed after.

## Change approval

Anyone on the team can propose a change to a retention period, a legal basis or an erase action, usually after a DSAR shows something wrong in the inventory. The Steward checks the proposed change against docs/pii_inventory.csv, and Owner & Lead approves it, consulting the DPO when the change touches a legal basis or a retention period. The change goes through a pull request on the repo, and is only merged once docs/pii_inventory.csv and governance/ropa.csv are both updated to match.
