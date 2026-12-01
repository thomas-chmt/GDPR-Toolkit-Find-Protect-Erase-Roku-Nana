# Glossary — GDPR Toolkit (Group 5 · Roku nana)

| | |
|---|---|
| **Owner** | Steward — Mathis Beurotte |
| **Approved by** | Owner & Lead — Mathieu Gasnier |
| **Last review** | 2026-12-01 |
| **Change rule** | A term changes only by pull request, approved by the Owner & Lead (see `governance/raci.md`) |

## Personal data

| Term | Definition used in this project | Example in ShopFast | Decided by | Date |
|---|---|---|---|---|
| Personal data (PII) | Any information about a person who can be identified, directly or by combining data (GDPR Art. 4(1)). | `customers.email`; a phone number written in a ticket | Steward, approved by Owner & Lead | 2026-12-01 |
| Direct identifier | Data that identifies a person on its own. | name, e-mail, phone, street address, IBAN | Steward | 2026-12-01 |
| Quasi-identifier | Data that identifies a person only when combined with other data. | birth date + postal code + city | Steward | 2026-12-01 |
| Free-text PII | Personal data typed by a customer or an agent inside a text field. It is invisible in the column names and is found by scanning the content (Presidio). | a phone number written in `support_tickets.message` | Steward + Quality & Privacy | 2026-12-01 |

## Rules

| Term | Definition used in this project | Example in ShopFast | Decided by | Date |
|---|---|---|---|---|
| Processing / RoPA | A use of personal data for one purpose. The RoPA (Record of Processing Activities, Art. 30) lists them. ShopFast has 5: orders, payments, support, marketing, analytics. | "orders": take and deliver an order | Owner & Lead | 2026-12-01 |
| Legal basis | The GDPR Art. 6 reason that makes a processing lawful: contract, legal obligation, consent or legitimate interest. The basis for **using** data (`legal_basis` column) can differ from the basis for **keeping** it (`retention_source` column). | orders: contract (6.1.b) while processed, then legal obligation (6.1.c) for 10-year accounting retention | Owner & Lead | 2026-12-01 |
| Retention period | How long data is kept, counted from a trigger, before it must be erased or anonymised. | invoices: 10 years from the end of the financial year | Owner & Lead, proposed by Steward | 2026-12-01 |
| Privacy by design | Data protection is planned before a system is built (Art. 25). | analytics table documented in the inventory before it exists (PII-048 to 052) | Owner & Lead | 2026-12-01 |

## Erasure

| Term | Definition used in this project | Example in ShopFast | Decided by | Date |
|---|---|---|---|---|
| DSAR | Data Subject Access Request: a person asks to see, correct or erase their data. ShopFast answers within one month (Art. 12(3)). | ticket 30421: "Please delete all my data" | Owner & Lead | 2026-12-01 |
| Erasure | Removing a person's data everywhere the law does not require us to keep it (Art. 17). Decided column by column in the inventory: delete, anonymise or keep. | customer 10423 and her duplicate account 11233 | Owner & Lead | 2026-12-01 |
| Anonymisation | Irreversible change: nobody can link the data back to the person, so it is no longer personal data. | ticket text after erasure: `Please delete all my data. <PERSON>, <EMAIL>, <PHONE>` | Steward + Quality & Privacy | 2026-12-01 |
| Pseudonymisation | Identifiers are replaced, but a key still allows re-identification. It is still personal data (Recital 26). | `customer_key` in the planned analytics table (keyed hash of `customer_id`) | Steward + Quality & Privacy | 2026-12-01 |
| Surrogate id | Random replacement for `customer_id` on kept invoices, so totals still add up but point to nobody. Never a hash of the id, because a hash can be reversed by trying every id. | `ERASED-14499fc63341` in `orders.customer_id` | Custodian, validated by Steward | 2026-12-01 |
| Suppression list | Keyed hashes of the e-mails of people who objected, so they are never re-imported into marketing (Art. 21). | `governance.marketing_suppression` | Owner & Lead | 2026-12-01 |
| Audit log | Proof of each erasure: what, when, who, how many rows. It never contains the erased person's identity. | `audit/erasure_log.csv` | Custodian, approved by Owner & Lead | 2026-12-01 |
