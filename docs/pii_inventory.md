# PII inventory — how to read it

| | |
|---|---|
| **File** | `docs/pii_inventory.csv` (52 lines) |
| **Owner** | Steward — Mathis Beurotte |
| **Approved by** | Owner & Lead — Mathieu Gasnier |
| **Last review** | 2026-12-01 |

## 1. What it is

The inventory lists **every column and file ShopFast stores, personal or not**. A column marked `not_pii` is a checked decision, not something we forgot.

For each line it answers five questions:

1. **What is it?** — category (`pii_type`) and sensitivity
2. **Why do we use it?** — process of the RoPA and legal basis (GDPR Art. 6)
3. **How long do we keep it?** — retention period, trigger and source
4. **What happens when a customer asks for erasure?** — `erase_action`: delete, anonymise or keep
5. **Who is responsible?** — owner and reviewer, with the review date

## 2. Who uses it

| Role | Uses the inventory to… |
|---|---|
| Owner & Lead | link each line to one of the 5 processes of the RoPA: orders, payments, support, marketing, analytics |
| Custodian | know, column by column, what `src/erase_customer.py` must do. The script quotes the line numbers (PII-001…) |
| Quality & Privacy | `tests/pii_scan.py` loads it. A Presidio hit on a column that is not in the inventory is a gap to fix |

## 3. How to read a line

| Column | Meaning |
|---|---|
| `inventory_id` | Stable number (PII-001 to PII-052). Never reused, quoted in the code and in the RoPA |
| `source_file`, `table`, `column` | Where the data is |
| `pii_type` | `direct_identifier`, `quasi_identifier`, `pseudonymous_id`, `financial`, `free_text`, `inferred`, `consent_record` or `not_pii` |
| `sensitivity` | low / medium / high |
| `data_subject` | Whose data it is: customer, employee or none |
| `process` | Process of the RoPA that uses it |
| `legal_basis` | Why we may **use** the data (GDPR Art. 6) |
| `retention`, `retention_trigger`, `retention_source` | How long we may **keep** it, from when, and the text that says so |
| `erase_action`, `erase_method` | What erasure does: `delete`, `anonymise` or `keep`, and how |
| `customer_link` | How to find the rows of one person |
| `detected_by` | `schema` (column name) or `presidio` (found in the content) |
| `owner_role`, `reviewed_by`, `last_reviewed` | Who decides, who checked, when |

## 4. Key numbers (checked on the data on 2026-12-01)

**52 lines:** 22 keep · 25 delete · 5 anonymise

| Where | Lines |
|---|---|
| 7 ShopFast source files (`data/*.csv`) | 42 |
| Files and tables created by the toolkit (database, export copy, audit log, suppression list) | 5 |
| Planned analytics table | 5 |

**Hidden personal data in `support_tickets`** (free text, invisible in the column names):

| Found in the text | Tickets |
|---|---|
| Phone numbers | 109 |
| Work e-mails, different from the account e-mail | 72 |
| Birth dates in agent notes | 62 |
| IBANs with the account holder's name | 53 |
| New postal addresses | 39 |
| **Full card numbers** (PCI-DSS forbids storing them) | 26 |

**Duplicate accounts:** 8 customer ids appear twice and 120 rows share an e-mail with another row. Erasure therefore follows linked accounts: same e-mail, or same phone + birth date. Example: customer 10423 also has account 11233.

**Minors:** at least 6 customers are under 18 (GDPR Art. 8).

## 5. Why not just delete everything?

An order has **two legal bases at two moments**:

- while the order is processed (payment, delivery, return): **contract**, Art. 6(1)(b);
- after that, it is an accounting record kept **10 years**: **legal obligation**, Art. 6(1)(c), Code de commerce L123-22. GDPR Art. 17(3)(b) allows keeping it even after an erasure request.

So `erase_customer.py` does three different things:

| Action | Data | Why |
|---|---|---|
| **Delete** | customer account, marketing rows (+ the e-mailing tool is told to delete its copy, Art. 19) | no obligation to keep them |
| **Keep** | orders, order lines, payment amounts. `customer_id` is replaced by a random `ERASED-…` id, `card_last4` is set to empty | 10-year accounting obligation, but nothing left points to the person |
| **Anonymise** | support tickets: kept 5 years (possible legal claims), text redacted to `<EMAIL>`, `<PHONE>`, `<IBAN>`… | the ticket stays useful, the person disappears |

The script also rewrites `data/*.csv`, otherwise the next load would bring the person back.

## 6. Planned lines (PII-048 to PII-052)

The RoPA plans an **analytics** process that is not built yet. Its data is documented **before** it exists (privacy by design, Art. 25):

- `customer_key`: pseudonymised customer id (keyed hash). Still personal data;
- `age_band` and `department` instead of the exact birth date and postcode;
- legal basis: legitimate interest, Art. 6(1)(f); kept 3 years.

Before go-live, `erase_customer.py` must also delete the analytics rows of the person.

## 7. Change rule

Taken from the RACI (`governance/raci.md`):

1. A new column or file is added to the inventory **before** it goes to production.
2. Anyone can propose a change, by pull request.
3. The Steward checks it against the inventory.
4. The Owner & Lead approves it, after consulting the DPO when it touches a legal basis or a retention period.
5. The pull request is merged only when `docs/pii_inventory.csv` and the RoPA are both updated.
