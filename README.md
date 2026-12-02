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
3. TODO Thomas C.: commands to run the pipeline (load_db.py, pii_scan.py, erase_customer.py, re-scan)
4. TODO Thomas C.: expected result

## Repository map
| Folder | Owner (role) | Content |
|---|---|---|
| `governance/` | Owner & Lead | RoPA, DSAR procedure, RACI |
| `docs/` | Steward | TODO Mathis | PII inventory (pii_inventory.csv, 52 lines) and how to read it (pii_inventory.md), glossary with owner and date for each term, architecture diagram
| `src/` | Custodian | TODO Thomas C. |
| `tests/` | Quality & Privacy | PII scanner using Microsoft Presidio and 21 inventory rules, precision evaluation (38% to 86%), 8 automated tests and 22 independent erasure checks. |

## Limits and next steps
- Inventory (Steward): the analytics table is documented in advance (PII-048 to PII-052, marked PLANNED) but not built yet; erase_customer.py must delete its rows before go-live. The inventory is updated by hand: in a company, the scanner would run on every new file and open a pull request when it finds a column that is not in the inventory.
- TODO Thomas C.
- Quality & Privacy: Presidio precision improved from 38% to 86% on two samples of 50 detections. Recall was not measured, and some false positives remain in person-name recognition.
