
import argparse
from pathlib import Path

import duckdb
import pandas as pd


def verify_erasure(sandbox):

    before = duckdb.connect(
        str(sandbox / "before.duckdb"),
        read_only=True,
    )

    after = duckdb.connect(
        str(sandbox / "shopfast.duckdb"),
        read_only=True,
    )

    customer_ids = {"10423", "11233"}

    customers = before.execute(
        "SELECT * FROM raw.customers"
    ).df()

    target = customers[
        customers["customer_id"].isin(customer_ids)
    ]

    emails = {
        str(email).strip().lower()
        for email in target["email"].dropna()
        if str(email).strip()
    }

    orders_before = before.execute(
        "SELECT * FROM raw.orders"
    ).df()

    target_orders = orders_before[
        orders_before["customer_id"].isin(customer_ids)
    ]

    order_ids = set(target_orders["order_id"])

    tickets_before = before.execute(
        "SELECT * FROM raw.support_tickets"
    ).df()

    ticket_ids = set(
        tickets_before[
            tickets_before["customer_id"].isin(customer_ids)
        ]["ticket_id"]
    )

    checks = {}

    for table in [
        "customers",
        "orders",
        "support_tickets",
        "marketing_campaign_export",
    ]:

        df = after.execute(
            f"SELECT * FROM raw.{table}"
        ).df()

        checks[f"DB {table}: original IDs"] = int(
            df["customer_id"].isin(customer_ids).sum()
        )

    for folder in ["data", "exports"]:

        for path in sorted(
            (sandbox / folder).glob("*.csv")
        ):

            df = pd.read_csv(
                path,
                dtype=str,
                keep_default_na=False,
            )

            if "customer_id" in df.columns:

                checks[f"{folder}/{path.name}: IDs"] = int(
                    df["customer_id"].isin(customer_ids).sum()
                )

            email_hits = 0

            for value in df.to_numpy().flatten():

                text = str(value).lower()

                if any(email in text for email in emails):
                    email_hits += 1

            checks[f"{folder}/{path.name}: emails"] = (
                email_hits
            )

    orders_after = after.execute(
        "SELECT * FROM raw.orders"
    ).df()

    retained_orders = orders_after[
        orders_after["order_id"].isin(order_ids)
    ]

    checks["Missing retained orders"] = len(
        order_ids - set(retained_orders["order_id"])
    )

    checks["Orders without replacement ID"] = int(
        (
            ~retained_orders["customer_id"]
            .fillna("")
            .str.startswith("ERASED-")
        ).sum()
    )

    payments_before = before.execute(
        "SELECT * FROM raw.payments"
    ).df()

    payments_after = after.execute(
        "SELECT * FROM raw.payments"
    ).df()

    target_payments = payments_before[
        payments_before["order_id"].isin(order_ids)
    ]

    retained_payments = payments_after[
        payments_after["order_id"].isin(order_ids)
    ]

    checks["Missing retained payments"] = len(
        set(target_payments["payment_id"])
        - set(retained_payments["payment_id"])
    )

    checks["Remaining card digits"] = int(
        retained_payments["card_last4"]
        .fillna("")
        .ne("")
        .sum()
    )
    
    tickets_after = pd.read_csv(
        sandbox / "data/support_tickets.csv",
        dtype=str,
        keep_default_na=False,
    )

    ticket_rows = set(
        tickets_after[
            tickets_after["ticket_id"].isin(ticket_ids)
        ].index
    )

    checks["Missing retained tickets"] = len(
        ticket_ids - set(tickets_after["ticket_id"])
    )

    findings = pd.read_csv(
        sandbox / "pii_after.csv"
    )

    remaining = findings[
        (findings["file"] == "support_tickets.csv")
        & (findings["row_index"].isin(ticket_rows))
        & (findings["detection_method"] == "presidio")
        & (
            findings["column"].isin(
                ["subject", "message", "agent_notes"]
            )
        )
    ]

    print("\n--- INDEPENDENT ERASURE CHECK ---")

    for name, count in checks.items():

        status = "PASS" if count == 0 else "FAIL"

        print(f"{status}: {name} = {count}")

    print("\nRetained orders:", len(retained_orders))
    print("Retained payments:", len(retained_payments))
    print("Presidio hits in retained tickets:", len(remaining))

    if not remaining.empty:
        print("\nRemaining findings requiring manual review:")
        print(remaining.to_string(index=False))

    print("\nFailed checks:", sum(
        count != 0 for count in checks.values()
    ))

    before.close()
    after.close()


if __name__ == "__main__":

    parser = argparse.ArgumentParser()

    parser.add_argument(
        "--sandbox",
        required=True,
        type=Path,
    )

    args = parser.parse_args()

    verify_erasure(args.sandbox)
