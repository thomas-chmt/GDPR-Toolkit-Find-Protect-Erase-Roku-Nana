
import argparse
import csv
import datetime as dt
import getpass
import hashlib
import hmac
import os
import re
import sys
from pathlib import Path

import duckdb

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_DB = ROOT / "shopfast.duckdb"
DEFAULT_EXPORTS = ROOT / "exports"
AUDIT_CSV = ROOT / "audit" / "erasure_log.csv"
AUDIT_FIELDS = ["request_id", "executed_at", "executed_by", "table_name", "action", "rows_affected", "legal_basis"]

# Legal bases quoted in the log (to be aligned with the RoPA / PII inventory)
ART17 = "Art. 17.1 GDPR: purpose ended, no retention obligation"
ART21 = "Art. 21 GDPR: objection to marketing, must never be re-imported"
ACCOUNTING = "Art. 17.3.b GDPR: accounting records kept 10 years (Code de commerce L123-22)"
LINK_ONLY = "Art. 17.1 GDPR; id + country kept only to link kept invoices (VAT)"

IDENTITY_COLS = ["customer_id", "first_name", "last_name", "email", "phone", "birth_date", "address"]
WIPED_COLS = ["first_name", "last_name", "email", "phone", "birth_date", "address", "city",
              "postal_code", "signup_date", "loyalty_tier"]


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
    """Return the set of account ids to erase and the identity rows of those accounts."""
    cols = ", ".join(IDENTITY_COLS)
    rows = [dict(zip(IDENTITY_COLS, r)) for r in con.execute(f"SELECT {cols} FROM raw.customers").fetchall()]
    target = next((r for r in rows if r["customer_id"] == customer_id), None)
    if target is None:
        sys.exit(f"ERROR: customer {customer_id} not found in raw.customers")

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
    """One regex matching the person's identifiers in free text (email, phone, full name, street address)."""
    parts = set()
    for a in accounts:
        if a["email"]:
            parts.add(re.escape(norm_email(a["email"])))
        core = phone_core(a["phone"])
        if core:
            parts.add(r"[\s.\-]*".join(core))  # tolerate any spacing: 06 12 48 93 27, 06.12.48.93.27 ...
        first, last = (a["first_name"] or "").strip(), (a["last_name"] or "").strip()
        if first and last:
            parts.add(rf"\b{re.escape(first)}\s+{re.escape(last)}\b")
            parts.add(rf"\b{re.escape(last)}\s+{re.escape(first)}\b")
        if a["address"]:
            tokens = re.findall(r"\w+", a["address"])
            if len(tokens) >= 3:
                parts.add(r"\b" + r"\W+".join(map(re.escape, tokens)) + r"\b")
    return re.compile("|".join(sorted(parts)), re.IGNORECASE) if parts else None


def mentions(pattern, values):
    return bool(pattern) and bool(pattern.search(" | ".join(str(v) for v in values if v)))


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


def verify(con, ids, pattern, exports_dir):
    """Count what is left about the person. Every number must be 0."""
    id_ph = placeholders(ids)
    checks = {}
    wiped = " OR ".join(f"{c} IS NOT NULL" for c in WIPED_COLS)
    checks["raw.customers: identity columns left"] = con.execute(
        f"SELECT count(*) FROM raw.customers WHERE customer_id IN ({id_ph}) AND ({wiped})", list(ids)).fetchone()[0]
    checks["raw.support_tickets: tickets of the account"] = con.execute(
        f"SELECT count(*) FROM raw.support_tickets WHERE customer_id IN ({id_ph})", list(ids)).fetchone()[0]
    checks["raw.marketing_campaign_export: rows of the account"] = con.execute(
        f"SELECT count(*) FROM raw.marketing_campaign_export WHERE customer_id IN ({id_ph})", list(ids)).fetchone()[0]
    checks["raw.payments: card digits left"] = con.execute(
        f"""SELECT count(*) FROM raw.payments WHERE card_last4 IS NOT NULL AND order_id IN
            (SELECT order_id FROM raw.orders WHERE customer_id IN ({id_ph}))""", list(ids)).fetchone()[0]
    # Full-text search of the identifiers in every table and every export file
    for (table,) in con.execute(
            "SELECT table_name FROM information_schema.tables WHERE table_schema = 'raw' ORDER BY 1").fetchall():
        rows = con.execute(f"SELECT * FROM raw.{table}").fetchall()
        checks[f"raw.{table}: identifier hits"] = sum(mentions(pattern, r) for r in rows)
    for path in sorted(exports_dir.glob("*.csv")):
        with path.open(newline="", encoding="utf-8") as f:
            checks[f"exports/{path.name}: identifier hits"] = sum(mentions(pattern, r) for r in csv.reader(f))
    return checks


# ---------- main ----------
def main():
    parser = argparse.ArgumentParser(description="Erase one customer everywhere (GDPR art. 17) with an audit log.")
    parser.add_argument("customer_id", help="customer id named in the request, e.g. 10423")
    parser.add_argument("--request", required=True, help="DSAR request number, e.g. DSAR-2026-014")
    parser.add_argument("--by", default=getpass.getuser(), help="operator name for the audit log")
    parser.add_argument("--db", type=Path, default=DEFAULT_DB)
    parser.add_argument("--exports", type=Path, default=DEFAULT_EXPORTS)
    parser.add_argument("--no-linked", action="store_true", help="do not erase linked (duplicate) accounts")
    parser.add_argument("--dry-run", action="store_true", help="show what would be done, change nothing")
    args = parser.parse_args()

    if not args.db.exists():
        sys.exit(f"ERROR: {args.db} not found, run: python src/load_db.py")
    con = duckdb.connect(str(args.db))
    ids, accounts = find_accounts(con, args.customer_id, not args.no_linked)
    pattern = build_pattern(accounts)
    id_list = sorted(ids)
    id_ph = placeholders(id_list)
    emails = sorted({norm_email(a["email"]) for a in accounts if a["email"]})
    now = dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")
    mode = "DRY RUN" if args.dry_run else "EXECUTE"
    print(f"[{mode}] request {args.request} by {args.by} - accounts to erase: {', '.join(id_list)}")

    log = []  # (table, action, rows, legal basis)

    # Export files: computed first, written only after the DB commit
    export_changes = []
    for path in sorted(args.exports.glob("*.csv")) if args.exports.exists() else []:
        header, kept, removed = clean_export(path, ids, pattern)
        export_changes.append((path, header, kept))
        log.append((f"exports/{path.name}", "DELETE rows", removed, ART17 + " + art. 21"))

    con.execute("BEGIN TRANSACTION")
    try:
        con.execute("CREATE SCHEMA IF NOT EXISTS governance")
        con.execute("""CREATE TABLE IF NOT EXISTS governance.erasure_log (
            request_id VARCHAR, executed_at VARCHAR, executed_by VARCHAR, table_name VARCHAR,
            action VARCHAR, rows_affected INTEGER, legal_basis VARCHAR)""")
        con.execute("""CREATE TABLE IF NOT EXISTS governance.marketing_suppression (
            email_hash VARCHAR PRIMARY KEY, added_on DATE DEFAULT current_date)""")

        # 1. Suppression list (before the email is wiped)
        key = os.environ.get("ERASURE_HASH_KEY", "local-dev-key-change-me").encode()
        n = 0
        for email in emails:
            digest = hmac.new(key, email.encode(), hashlib.sha256).hexdigest()
            n += con.execute("INSERT OR IGNORE INTO governance.marketing_suppression (email_hash) VALUES (?) RETURNING 1",
                             [digest]).fetchall().__len__()
        log.append(("governance.marketing_suppression", "INSERT keyed email hash", n, ART21))

        # 2. Support tickets: by account OR by free text mentioning the person
        tickets = con.execute("SELECT ticket_id, customer_id, subject, message, agent_notes FROM raw.support_tickets").fetchall()
        ticket_ids = [t[0] for t in tickets if t[1] in ids or mentions(pattern, t[2:])]
        if ticket_ids:
            con.execute(f"DELETE FROM raw.support_tickets WHERE ticket_id IN ({placeholders(ticket_ids)})", ticket_ids)
        by_text = sum(1 for t in tickets if t[0] in ticket_ids and t[1] not in ids)
        log.append(("raw.support_tickets", f"DELETE ({by_text} found only by free-text match)", len(ticket_ids), ART17))

        # 3. Marketing export table
        n = con.execute(f"""DELETE FROM raw.marketing_campaign_export
                            WHERE customer_id IN ({id_ph}) OR lower(trim(email)) IN ({placeholders(emails) or "NULL"})""",
                        id_list + emails).fetchone()[0]
        log.append(("raw.marketing_campaign_export", "DELETE", n, ART17 + " + art. 21"))

        # 4. Payments: keep amounts, drop card digits
        orders_of = f"SELECT order_id FROM raw.orders WHERE customer_id IN ({id_ph})"
        n = con.execute(f"UPDATE raw.payments SET card_last4 = NULL WHERE card_last4 IS NOT NULL AND order_id IN ({orders_of})",
                        id_list).fetchone()[0]
        log.append(("raw.payments", "ANONYMISE card_last4", n, ART17))
        n = con.execute(f"SELECT count(*) FROM raw.payments WHERE order_id IN ({orders_of})", id_list).fetchone()[0]
        log.append(("raw.payments", "KEEP amounts and dates", n, ACCOUNTING))

        # 5. Orders and order items: kept as invoices
        n = con.execute(f"SELECT count(*) FROM raw.orders WHERE customer_id IN ({id_ph})", id_list).fetchone()[0]
        log.append(("raw.orders", "KEEP", n, ACCOUNTING))
        n = con.execute(f"SELECT count(*) FROM raw.order_items WHERE order_id IN ({orders_of})", id_list).fetchone()[0]
        log.append(("raw.order_items", "KEEP", n, ACCOUNTING))

        # 6. Customer accounts: anonymise, keep only id + country
        sets = ", ".join(f"{c} = NULL" for c in WIPED_COLS) + ", marketing_consent = 'false'"
        n = con.execute(f"UPDATE raw.customers SET {sets} WHERE customer_id IN ({id_ph})", id_list).fetchone()[0]
        log.append(("raw.customers", f"ANONYMISE {n} account(s), id + country kept", n, LINK_ONLY))

        con.executemany("INSERT INTO governance.erasure_log VALUES (?, ?, ?, ?, ?, ?, ?)",
                        [(args.request, now, args.by, t, a, r, b) for t, a, r, b in log])

        if args.dry_run:
            con.execute("ROLLBACK")
        else:
            con.execute("COMMIT")
    except Exception:
        con.execute("ROLLBACK")
        raise

    print(f"\n{'table':<38} {'rows':>5}  action")
    for t, a, r, _ in log:
        print(f"{t:<38} {r:>5}  {a}")

    if args.dry_run:
        print("\nDry run: nothing changed.")
        return 0

    # 7. Export files, after the DB commit
    for path, header, kept in export_changes:
        write_csv_atomic(path, header, kept)

    # 8. Verification
    checks = verify(con, ids, pattern, args.exports)
    leftover = sum(checks.values())
    print("\nVerification (every count must be 0):")
    for name, n in checks.items():
        print(f"  {'OK  ' if n == 0 else 'FAIL'} {name:<55} {n}")
    verdict = ("VERIFY", "identifier hits left in all tables + exports", leftover,
               "Proof of erasure" if leftover == 0 else "INCOMPLETE - escalate to DPO")
    con.execute("INSERT INTO governance.erasure_log VALUES (?, ?, ?, ?, ?, ?, ?)", (args.request, now, args.by, *verdict))
    con.close()

    # Audit CSV (kept in Git, survives a DB reset)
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
