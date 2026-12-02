# GDPR Toolkit: Find, Protect, Erase — Group 5

**Topic:** 3 · GDPR Toolkit: Find, Protect, Erase  ·  **Team:** Mathieu Gasnier (Owner & Lead), Mathis Beurotte (Steward), Thomas Chometon (Custodian), Thomas Murphy (Quality & Privacy)

## The governance problem

ShopFast collects personal data on customers through orders, payments, support tickets and marketing contacts. When a customer asks to see or delete her data, we have to find it everywhere, including free text in support tickets, and act within one month. We also have to prove what we did, and keep only what the law still requires, like ten years of accounting records.

## What we built
- Architecture diagram: `docs/architeture.png`
- Governance pack: `governance/` (RoPA, DSAR procedure, RACI)
- PII inventory: docs/pii_inventory.csv (52 lines: legal basis, retention and erase action for every column) + docs/glossary.md

## Run it on a fresh laptop (<= 15 minutes, 8 GB RAM)
1. Prerequisites: Python 3.12, the course `shopfast-kit` data (already in `data/` in this repo)
2. `python -m venv .venv` and activate it, then `pip install -r requirements.txt`
3. Run the demo on customer 10423 (request `DSAR-2026-014`), from the repo root:
   - `python src/load_db.py`: loads the 7 CSVs of `data/` into `shopfast.duckdb` and copies the marketing export to `exports/`
   - `copy shopfast.duckdb before.duckdb` (`cp` on Mac/Linux): snapshot of the data before the erasure, used by the final check
   - `python src/erase_customer.py 10423 --request DSAR-2026-014 --dry-run`: shows what would be deleted, anonymised or kept, changes nothing
   - set the secret key of the marketing suppression list (kept by the DPO, never written in Git; the script refuses to run without it, only `--dry-run` works without): `$env:ERASURE_HASH_KEY="<secret>"` in PowerShell, `export ERASURE_HASH_KEY="<secret>"` on Mac/Linux
   - `python src/erase_customer.py 10423 --request DSAR-2026-014`: runs the erasure. A column missing from `docs/pii_inventory.csv` (e.g. a CSV that gained a column) is printed as a `WARNING`, logged in the audit, and still searched for the person's identifiers
   - `python tests/pii_scan.py --output pii_after.csv`: re-scan of every CSV with Presidio (about 7 minutes; the first run also downloads the spaCy model). The scan before the erasure is already in `tests/pii_findings.csv`
   - `python tests/verify_erasure.py --sandbox .`: independent check, compares `before.duckdb` with the files after the erasure
4. Expected result:
   - the dry run finds **2 accounts** (10423 and its duplicate 11233) and lists one line per table: tickets anonymised, card digits removed, 9 orders and 9 payments kept for accounting, 2 customer rows deleted
   - the erasure ends with `RESULT: ERASED - zero hits left` and writes `audit/erasure_log.csv` (who, when, what, how many rows, legal basis; no personal data)
   - the independent check ends with `Presidio hits in retained tickets: 0` and `Failed checks: 0`
   - to run the demo again: `git restore data/` then `python src/load_db.py` (never commit `data/` after an erasure, and never commit `pii_after.csv`, which holds personal data)

## Repository map
| Folder | Owner (role) | Content |
|---|---|---|
| `governance/` | Owner & Lead | RoPA, DSAR procedure, RACI |
| `docs/` | Steward | PII inventory (pii_inventory.csv, 52 lines) and how to read it (pii_inventory.md), glossary with owner and date for each term, architecture diagram | 
| `src/` | Custodian | `load_db.py` (rebuilds the database from `data/`), `erase_customer.py` (erases one person and her duplicate accounts in the database, the source CSVs and the exports, in one transaction, following `docs/pii_inventory.csv`, with an audit log); its 4 tests in `tests/test_erase_customer.py` (`pytest tests/test_erase_customer.py`: zero hits, no key = refused, dry run changes nothing, CSV with an extra column) |
| `tests/` | Quality & Privacy | PII scanner using Microsoft Presidio and 21 inventory rules, precision evaluation (38% to 86%), 8 automated tests and 22 independent erasure checks. |

## Limits and next steps
- Inventory (Steward): the analytics table is documented in advance (PII-048 to PII-052, marked PLANNED) but not built yet; erase_customer.py must delete its rows before go-live. The inventory is updated by hand: in a company, the scanner would run on every new file and open a pull request when it finds a column that is not in the inventory.
- Duplicate accounts are found by the same email, or the same phone + birth date; a duplicate with a typo in both would be missed. The script only logs a request to the e-mailing tool and does not touch backups: both need a person to act, and a restored backup must be erased again
- Quality & Privacy: Presidio precision improved from 38% to 86% on two samples of 50 detections. Recall was not measured, and some false positives remain in person-name recognition.
