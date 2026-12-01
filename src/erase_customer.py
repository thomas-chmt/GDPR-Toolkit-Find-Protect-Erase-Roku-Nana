
import argparse
import csv
import datetime as dt
import getpass
import hashlib
import hmac
import os
import re
import sys
import uuid
from pathlib import Path

import duckdb

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_DB = ROOT / "shopfast.duckdb"
DEFAULT_DATA = ROOT / "data"
DEFAULT_EXPORTS = ROOT / "exports"
AUDIT_CSV = ROOT / "audit" / "erasure_log.csv"
AUDIT_FIELDS = ["request_id", "executed_at", "executed_by", "table_name", "action", "rows_affected", "legal_basis"]

# Legal bases, as written in docs/pii_inventory.csv (inventory ids in brackets)
CONTRACT_END = "Art. 17.1 GDPR: contract data, no retention obligation (PII-001..013)"
MARKETING = "Art. 17.1 + Art. 21 GDPR: consent withdrawn (PII-038..042)"
PROCESSOR = "Art. 19 GDPR: notify the e-mailing processor to delete its copy (PII-038)"
SUPPRESSION = "Art. 21 GDPR: objection to marketing, must never be re-imported"
ACCOUNTING = "Art. 6(1)(c) legal obligation: accounting records kept 10 years, Code de commerce L123-22 (PII-014..028)"
CARD = "Art. 17.1 GDPR: card digits not needed for accounting (PII-029)"
SUPPORT = "Art. 6(1)(f) legitimate interest: tickets kept 5 years anonymised, Code civil art. 2224 (PII-031..037)"
SOURCE_FILES = "Erase in the raw CSVs too, otherwise the next load brings the person back (PII-043)"

IDENTITY_COLS = ["customer_id", "first_name", "last_name", "email", "phone", "birth_date", "address"]
SYNCED_TABLES = ["customers", "orders", "payments", "support_tickets", "marketing_campaign_export"]

# Generic PII found in ticket free text (see PII-036 / PII-037). Order matters: IBAN before card before phone.
REDACTIONS = [
    ("<EMAIL>", re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")),
    ("<IBAN>", re.compile(r"\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,3})?\b")),
    ("<CARD>", re.compile(r"\b\d{4}(?:[ -]?\d{4}){3}\b")),
    ("<PHONE>", re.compile(r"(?:\+\d{2,3}[\s.\-]?|\b0)\d(?:[\s.\-]?\d){7,9}\b")),
    ("<DATE>", re.compile(r"\b\d{4}-\d{2}-\d{2}\b|\b\d{2}/\d{2}/\d{4}\b")),
    ("<PERSON>", re.compile(r"(?<=Name on the account: )[^.]+")),
    ("<ADDRESS>", re.compile(r"(?:\b\d{1,4},?\s+)?\b(?:rue|avenue|boulevard|chemin|place|allée|impasse|quai|route)\b"
                             r"[^,.\n]*(?:,\s*\d{5}\s+[^.,\n]+)?", re.IGNORECASE)),
]


# ---------- helpers ----------
def norm_email(email):
    return (email or "").strip().lower()


def phone_core(phone):
    """Last 9 digits: '+33 6 12 48 93 27' and '06.12.48.93.27' both give '612489327'."""
    digits = re.sub(r"\D", "", phone or "")
    return digits[-9:] if len(digits) >= 9 else ""


def placeholders(values):
    return ", ".join("?" for _ in values)


def find_accounts(con, customer_id, follow_linked):
    """The account named in the request + its duplicates (same email, or same phone + birth date)."""
    cols = ", ".join(IDENTITY_COLS)
    rows = [dict(zip(IDENTITY_COLS, r)) for r in con.execute(f"SELECT {cols} FROM raw.customers").fetchall()]
    target = next((r for r in rows if r["customer_id"] == customer_id), None)
    if target is None:
        sys.exit(f"ERROR: customer {customer_id} not found in raw.customers (unknown id or already erased)")

    accounts = [target]
    if follow_linked:
        email, phone, dob = norm_email(target["email"]), phone_core(target["phone"]), target["birth_date"]
        for r in rows:
            if r is target:
                continue
            same_email = email and norm_email(r["email"]) == email
            same_phone_dob = phone and phone_core(r["phone"]) == phone and dob and r["birth_date"] == dob
            if same_email or same_phone_dob:
                accounts.append(r)
    return {a["customer_id"] for a in accounts}, accounts


def build_pattern(accounts):
    """One regex matching the person's identifiers anywhere: email, phone, full name, street address."""
    parts = set()
    for a in accounts:
        if a["email"]:
            parts.add(re.escape(norm_email(a["email"])))
        core = phone_core(a["phone"])
        if core:
            # any prefix (+33 / 0033 / 0) and any spacing: 06 12 48 93 27, +33 6.12.48.93.27 ...
            parts.add(r"(?:(?:\+|00)\d{2,3}[\s.\-]*|\b0)?" + r"[\s.\-]*".join(core))
        first, last = (a["first_name"] or "").strip(), (a["last_name"] or "").strip()
        if first and last:
            parts.add(rf"\b{re.escape(first)}\s+{re.escape(last)}\b")
            parts.add(rf"\b{re.escape(last)}\s+{re.escape(first)}\b")
        if a["address"]:
            tokens = re.findall(r"\w+", a["address"])
            if len(tokens) >= 3:
                parts.add(r"\b" + r"\W+".join(map(re.escape, tokens)) + r"\b")
    return re.compile("|".join(sorted(parts)), re.IGNORECASE) if parts else None


def own_name_pattern(accounts):
    """First and last names alone (e.g. a sign-off 'Thanks, Camille'), used only inside the person's own tickets."""
    names = {n.strip() for a in accounts for n in (a["first_name"], a["last_name"]) if n and n.strip()}
    return re.compile(r"\b(?:" + "|".join(sorted(map(re.escape, names))) + r")\b", re.IGNORECASE) if names else None


def mentions(pattern, values):
    return bool(pattern) and bool(pattern.search(" | ".join(str(v) for v in values if v)))


def redact_own(text, pattern, names):
    """Anonymise a ticket of the person: generic PII types, then her identifiers and names."""
    if not text:
        return text
    for label, rx in REDACTIONS:
        text = rx.sub(label, text)
    if pattern:
        text = pattern.sub("<PERSON>", text)
    if names:
        text = names.sub("<PERSON>", text)
    return text


def generic_pii_left(text):
    return sum(len(rx.findall(text or "")) for label, rx in REDACTIONS)


def clean_export(path, ids, pattern):
    """Return (header, kept_rows, removed_count) for one export CSV."""
    with path.open(newline="", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        header, rows = reader.fieldnames, list(reader)
    kept = [r for r in rows if r.get("customer_id") not in ids and not mentions(pattern, r.values())]
    return header, kept, len(rows) - len(kept)


def write_csv_atomic(path, header, rows):
    tmp = path.with_suffix(".tmp")
    with tmp.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=header)
        writer.writeheader()
        writer.writerows(rows)
    tmp.replace(path)


def sync_source_csvs(con, data_dir):
    """Write the erased tables back to data/*.csv, same format and line endings as the source."""
    for table in SYNCED_TABLES:
        target = data_dir / f"{table}.csv"
        crlf = b"\r\n" in target.read_bytes()[:4096]
        tmp = target.with_suffix(".tmp")
        con.execute(f"COPY (SELECT * FROM raw.{table} ORDER BY rowid) TO '{tmp.as_posix()}' (HEADER, DELIMITER ',')")
        if crlf:
            tmp.write_bytes(tmp.read_bytes().replace(b"\r\n", b"\n").replace(b"\n", b"\r\n"))
        tmp.replace(target)


def verify(con, ids, surrogate, pattern, own_ticket_ids, data_dir, exports_dir):
    """Count what is left about the person. Every number must be 0."""
    id_list = sorted(ids)
    id_ph = placeholders(id_list)
    checks = {}
    for table in ["customers", "orders", "support_tickets", "marketing_campaign_export"]:
        checks[f"raw.{table}: rows still linked to the account id"] = con.execute(
            f"SELECT count(*) FROM raw.{table} WHERE customer_id IN ({id_ph})", id_list).fetchone()[0]
    checks["raw.payments: card digits left on the person's orders"] = con.execute(
        "SELECT count(*) FROM raw.payments WHERE card_last4 IS NOT NULL AND order_id IN "
        "(SELECT order_id FROM raw.orders WHERE customer_id = ?)", [surrogate]).fetchone()[0]
    if own_ticket_ids:
        rows = con.execute(f"SELECT message, agent_notes FROM raw.support_tickets "
                           f"WHERE ticket_id IN ({placeholders(own_ticket_ids)})", own_ticket_ids).fetchall()
        checks["raw.support_tickets: PII left in the person's kept tickets"] = sum(
            generic_pii_left(m) + generic_pii_left(a) for m, a in rows)
    # Full-text search of the person's identifiers: every DB table, every source CSV, every export file
    for (table,) in con.execute(
            "SELECT table_name FROM information_schema.tables WHERE table_schema = 'raw' ORDER BY 1").fetchall():
        checks[f"raw.{table}: identifier hits"] = sum(
            mentions(pattern, r) for r in con.execute(f"SELECT * FROM raw.{table}").fetchall())
    for folder, label in [(data_dir, "data"), (exports_dir, "exports")]:
        for path in sorted(folder.glob("*.csv")):
            with path.open(newline="", encoding="utf-8") as f:
                rows = list(csv.DictReader(f))
            checks[f"{label}/{path.name}: identifier hits"] = sum(mentions(pattern, r.values()) for r in rows)
            if rows and "customer_id" in rows[0]:
                checks[f"{label}/{path.name}: account id left"] = sum(r["customer_id"] in ids for r in rows)
    return checks


# ---------- main ----------
def main():
    parser = argparse.ArgumentParser(description="Erase one customer everywhere (GDPR art. 17) with an audit log.")
    parser.add_argument("customer_id", help="customer id named in the request, e.g. 10423")
    parser.add_argument("--request", required=True, help="DSAR request number, e.g. DSAR-2026-014")
    parser.add_argument("--by", default=getpass.getuser(), help="operator name for the audit log")
    parser.add_argument("--db", type=Path, default=DEFAULT_DB)
    parser.add_argument("--data", type=Path, default=DEFAULT_DATA, help="source CSV folder, erased too (PII-043)")
    parser.add_argument("--exports", type=Path, default=DEFAULT_EXPORTS)
    parser.add_argument("--no-linked", action="store_true", help="do not erase linked (duplicate) accounts")
    parser.add_argument("--dry-run", action="store_true", help="show what would be done, change nothing")
    args = parser.parse_args()

    if not args.db.exists():
        sys.exit(f"ERROR: {args.db} not found, run: python src/load_db.py")
    con = duckdb.connect(str(args.db))
    ids, accounts = find_accounts(con, args.customer_id, not args.no_linked)
    pattern = build_pattern(accounts)
    names = own_name_pattern(accounts)
    id_list = sorted(ids)
    id_ph = placeholders(id_list)
    emails = sorted({norm_email(a["email"]) for a in accounts if a["email"]})
    # Random surrogate, never a hash of the id: a hash can be reversed by trying every id (PII-015)
    surrogate = f"ERASED-{uuid.uuid4().hex[:12]}"
    now = dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")
    mode = "DRY RUN" if args.dry_run else "EXECUTE"
    print(f"[{mode}] request {args.request} by {args.by} - accounts to erase: {', '.join(id_list)}")

    log = []  # (table, action, rows, legal basis)

    # Export files: computed first, written only after the DB commit
    export_changes = []
    for path in sorted(args.exports.glob("*.csv")) if args.exports.exists() else []:
        header, kept, removed = clean_export(path, ids, pattern)
        export_changes.append((path, header, kept))
        log.append((f"exports/{path.name}", "DELETE rows", removed, MARKETING))

    con.execute("BEGIN TRANSACTION")
    try:
        con.execute("CREATE SCHEMA IF NOT EXISTS governance")
        con.execute("""CREATE TABLE IF NOT EXISTS governance.erasure_log (
            request_id VARCHAR, executed_at VARCHAR, executed_by VARCHAR, table_name VARCHAR,
            action VARCHAR, rows_affected INTEGER, legal_basis VARCHAR)""")
        con.execute("""CREATE TABLE IF NOT EXISTS governance.marketing_suppression (
            email_hash VARCHAR PRIMARY KEY, added_on DATE DEFAULT current_date)""")

        # 1. Suppression list (before the email disappears)
        key = os.environ.get("ERASURE_HASH_KEY", "local-dev-key-change-me").encode()
        n = 0
        for email in emails:
            digest = hmac.new(key, email.encode(), hashlib.sha256).hexdigest()
            n += len(con.execute("INSERT OR IGNORE INTO governance.marketing_suppression (email_hash) "
                                 "VALUES (?) RETURNING 1", [digest]).fetchall())
        log.append(("governance.marketing_suppression", "INSERT keyed email hash", n, SUPPRESSION))

        # 2. Marketing export table: DELETE + tell the e-mailing processor
        n = con.execute(f"""DELETE FROM raw.marketing_campaign_export
                            WHERE customer_id IN ({id_ph}) OR lower(trim(email)) IN ({placeholders(emails) or "NULL"})""",
                        id_list + emails).fetchone()[0]
        log.append(("raw.marketing_campaign_export", "DELETE", n, MARKETING))
        log.append(("e-mailing processor", "NOTIFY: delete your copy", n, PROCESSOR))

        # 3. Support tickets: KEEP 5 years, ANONYMISED (PII-031..037)
        tickets = con.execute("SELECT ticket_id, customer_id, message, agent_notes FROM raw.support_tickets").fetchall()
        own = [t for t in tickets if t[1] in ids]
        others = [t for t in tickets if t[1] not in ids and mentions(pattern, t[2:])]
        for tid, _, msg, notes in own:
            con.execute("UPDATE raw.support_tickets SET customer_id = ?, message = ?, agent_notes = ? WHERE ticket_id = ?",
                        [surrogate, redact_own(msg, pattern, names), redact_own(notes, pattern, names), tid])
        log.append(("raw.support_tickets", "ANONYMISE own tickets (surrogate id + text redacted)", len(own), SUPPORT))
        for tid, _, msg, notes in others:  # another customer's ticket mentions her: remove only her identifiers
            con.execute("UPDATE raw.support_tickets SET message = ?, agent_notes = ? WHERE ticket_id = ?",
                        [pattern.sub("<PERSON>", msg or "") or None, pattern.sub("<PERSON>", notes or "") or None, tid])
        log.append(("raw.support_tickets", "REDACT mentions in other customers' tickets", len(others), SUPPORT))

        # 4. Payments: KEEP amounts, ANONYMISE card digits
        orders_of = f"SELECT order_id FROM raw.orders WHERE customer_id IN ({id_ph})"
        n = con.execute(f"UPDATE raw.payments SET card_last4 = NULL WHERE card_last4 IS NOT NULL AND order_id IN ({orders_of})",
                        id_list).fetchone()[0]
        log.append(("raw.payments", "ANONYMISE card_last4", n, CARD))
        n = con.execute(f"SELECT count(*) FROM raw.payments WHERE order_id IN ({orders_of})", id_list).fetchone()[0]
        log.append(("raw.payments", "KEEP amounts and dates", n, ACCOUNTING))

        # 5. Orders: KEEP (invoices), customer link replaced by the surrogate; order lines untouched
        n = con.execute(f"SELECT count(*) FROM raw.order_items WHERE order_id IN ({orders_of})", id_list).fetchone()[0]
        log.append(("raw.order_items", "KEEP", n, ACCOUNTING))
        n = con.execute(f"UPDATE raw.orders SET customer_id = ? WHERE customer_id IN ({id_ph})",
                        [surrogate] + id_list).fetchone()[0]
        log.append(("raw.orders", "KEEP, customer_id -> random surrogate", n, ACCOUNTING))

        # 6. Customer accounts: DELETE rows (PII-001..013)
        n = con.execute(f"DELETE FROM raw.customers WHERE customer_id IN ({id_ph})", id_list).fetchone()[0]
        log.append(("raw.customers", "DELETE account rows", n, CONTRACT_END))

        log.append(("data/*.csv", "REWRITE source files from the erased tables", len(SYNCED_TABLES), SOURCE_FILES))
        con.executemany("INSERT INTO governance.erasure_log VALUES (?, ?, ?, ?, ?, ?, ?)",
                        [(args.request, now, args.by, t, a, r, b) for t, a, r, b in log])

        if args.dry_run:
            con.execute("ROLLBACK")
        else:
            con.execute("COMMIT")
    except Exception:
        con.execute("ROLLBACK")
        raise

    print(f"\n{'table':<34} {'rows':>5}  action")
    for t, a, r, _ in log:
        print(f"{t:<34} {r:>5}  {a}")

    if args.dry_run:
        print("\nDry run: nothing changed.")
        return 0

    # 7. Files, after the DB commit: source CSVs (PII-043) and export files
    sync_source_csvs(con, args.data)
    for path, header, kept in export_changes:
        write_csv_atomic(path, header, kept)

    # 8. Verification
    own_ids = [t[0] for t in own]
    checks = verify(con, ids, surrogate, pattern, own_ids, args.data, args.exports)
    leftover = sum(checks.values())
    print("\nVerification (every count must be 0):")
    for name, n in checks.items():
        print(f"  {'OK  ' if n == 0 else 'FAIL'} {name:<62} {n}")
    verdict = ("VERIFY", "hits left in DB tables + data/ CSVs + exports", leftover,
               "Proof of erasure" if leftover == 0 else "INCOMPLETE - escalate to DPO")
    con.execute("INSERT INTO governance.erasure_log VALUES (?, ?, ?, ?, ?, ?, ?)", (args.request, now, args.by, *verdict))
    con.close()

    # Audit CSV (kept in Git, survives a DB reset). No personal data, no customer id, no surrogate.
    AUDIT_CSV.parent.mkdir(exist_ok=True)
    new_file = not AUDIT_CSV.exists()
    with AUDIT_CSV.open("a", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        if new_file:
            writer.writerow(AUDIT_FIELDS)
        writer.writerows([(args.request, now, args.by, t, a, r, b) for t, a, r, b in log + [verdict]])
    print(f"\nAudit log appended to {AUDIT_CSV.relative_to(ROOT)}")
    print("RESULT:", "ERASED - zero hits left" if leftover == 0 else f"INCOMPLETE - {leftover} hits left")
    return 0 if leftover == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
