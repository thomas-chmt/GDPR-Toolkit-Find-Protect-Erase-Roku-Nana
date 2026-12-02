"""Tests of src/erase_customer.py, each one on a copy of data/ in a temporary folder (the repo is never touched).

    pytest tests/test_erase_customer.py
"""
import csv
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
EMAIL = "camille.rousseau@orange.fr"
PHONE_IN_TEXT = "06.12.48.93.27"


def read_rows(path):
    with path.open(newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f))


def write_rows(path, rows):
    with path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        writer.writeheader()
        writer.writerows(rows)


def run(script, *args, key="test-only-key"):
    env = {**os.environ, "PYTHONIOENCODING": "utf-8"}
    env.pop("ERASURE_HASH_KEY", None)
    if key:
        env["ERASURE_HASH_KEY"] = key
    return subprocess.run([sys.executable, str(SRC / script), *map(str, args)],
                          capture_output=True, text=True, encoding="utf-8", env=env)


@pytest.fixture
def sandbox(tmp_path):
    shutil.copytree(ROOT / "data", tmp_path / "data")
    return tmp_path


def load(sandbox):
    result = run("load_db.py", "--data", sandbox / "data", "--db", sandbox / "shop.duckdb",
                 "--exports", sandbox / "exports")
    assert result.returncode == 0, result.stderr


def erase(sandbox, *extra, key="test-only-key"):
    return run("erase_customer.py", "10423", "--request", "DSAR-TEST", "--by", "pytest",
               "--db", sandbox / "shop.duckdb", "--data", sandbox / "data", "--exports", sandbox / "exports",
               "--audit", sandbox / "audit.csv", *extra, key=key)


def all_text(sandbox):
    return "".join(p.read_text(encoding="utf-8") for folder in ("data", "exports")
                   for p in (sandbox / folder).glob("*.csv"))


def test_erase_10423_leaves_zero_hits(sandbox):
    load(sandbox)
    result = erase(sandbox)
    assert result.returncode == 0, result.stdout + result.stderr
    assert "RESULT: ERASED - zero hits left" in result.stdout
    assert EMAIL not in all_text(sandbox).lower()
    audit = (sandbox / "audit.csv").read_text(encoding="utf-8").lower()
    assert "10423" not in audit and "rousseau" not in audit  # the log holds no personal data


def test_refuses_to_run_without_hash_key(sandbox):
    load(sandbox)
    before = (sandbox / "data" / "customers.csv").read_bytes()
    result = erase(sandbox, key=None)
    assert result.returncode != 0
    assert "ERASURE_HASH_KEY is not set" in result.stderr
    assert (sandbox / "data" / "customers.csv").read_bytes() == before  # nothing changed


def test_dry_run_works_without_key_and_changes_nothing(sandbox):
    load(sandbox)
    before = (sandbox / "data" / "customers.csv").read_bytes()
    result = erase(sandbox, "--dry-run", key=None)
    assert result.returncode == 0, result.stderr
    assert "Dry run: nothing changed." in result.stdout
    assert (sandbox / "data" / "customers.csv").read_bytes() == before


def test_csv_with_an_extra_column(sandbox):
    """A source CSV gains a column that is not in the PII inventory and that holds her data."""
    tickets_path = sandbox / "data" / "support_tickets.csv"
    tickets = read_rows(tickets_path)
    for t in tickets:
        t["contact_email"] = EMAIL if t["customer_id"] == "10423" else ""
    tickets[0]["contact_email"] = f"friend of {EMAIL}"  # another customer's ticket mentions her
    write_rows(tickets_path, tickets)

    orders_path = sandbox / "data" / "orders.csv"
    orders = read_rows(orders_path)
    for o in orders:
        o["gift_message"] = f"From Camille Rousseau, call {PHONE_IN_TEXT}" if o["customer_id"] == "10423" else ""
    write_rows(orders_path, orders)

    load(sandbox)
    result = erase(sandbox)
    out = result.stdout

    # flagged for the Steward, then erased anyway, and the verification passes
    assert "WARNING: column orders.gift_message is not in pii_inventory.csv" in out
    assert "WARNING: column support_tickets.contact_email is not in pii_inventory.csv" in out
    assert result.returncode == 0, out + result.stderr
    assert "RESULT: ERASED - zero hits left" in out
    text = all_text(sandbox).lower()
    assert EMAIL not in text and PHONE_IN_TEXT not in text and "camille rousseau" not in text

    # the extra columns are kept in the rewritten files (only her values are removed)
    assert "gift_message" in read_rows(orders_path)[0]
    kept = {t["ticket_id"]: t for t in read_rows(tickets_path)}
    assert kept[tickets[0]["ticket_id"]]["contact_email"] == "friend of <PERSON>"
    assert "UNCLASSIFIED columns" in (sandbox / "audit.csv").read_text(encoding="utf-8")
