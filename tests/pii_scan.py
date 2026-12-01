import argparse
from functools import lru_cache
from pathlib import Path

import pandas as pd
from presidio_analyzer import AnalyzerEngine
from presidio_analyzer.predefined_recognizers import PhoneRecognizer


ENTITIES = [
    "PERSON",
    "EMAIL_ADDRESS",
    "PHONE_NUMBER",
    "LOCATION",
    "CREDIT_CARD",
    "IBAN_CODE",
    "IP_ADDRESS",
    "DATE_TIME",
]

DATE_EXCLUDED_COLUMNS = {
    "customer_id",
    "ticket_id",
    "order_id",
    "order_item_id",
    "payment_id",
    "product_id",
    "created_at",
    "order_date",
    "payment_date",
    "channel",
    "card_last4",
    "postal_code",
    "phone",
    "email",
    "address",
    "quantity",
    "unit_price_eur",
    "total_amount_eur",
    "amount",
    "status",
    "currency",
    "method",
    "sku",
    "is_active",
    "marketing_consent",
    "loyalty_tier",
    "category",
    "campaign",
}

PHONE_EXCLUDED_COLUMNS = {
    "customer_id",
    "ticket_id",
    "order_id",
    "order_item_id",
    "payment_id",
    "product_id",
    "birth_date",
    "signup_date",
    "created_at",
    "order_date",
    "payment_date",
    "unit_price_eur",
    "total_amount_eur",
    "amount",
    "quantity",
    "card_last4",
    "postal_code",
    "sku",
}


OUTPUT_COLUMNS = [
    "file",
    "row_index",
    "column",
    "entity_type",
    "start",
    "end",
    "confidence",
    "detection_method",
    "inventory_id",
]


def load_inventory(inventory_path):
    """Load structured PII rules from the Steward's inventory CSV file"""

    inventory = pd.read_csv(
        inventory_path,
        dtype=str,
        keep_default_na=False,
        encoding="utf-8-sig",
    )

    rules = {}

    for _, row in inventory.iterrows():

        if row["pii_type"] in ("not_pii", "free_text"):
            continue

        if not row["source_file"].endswith(".csv"):
            continue

        if row["column"] == "*":
            continue

        key = (row["source_file"], row["column"])

        rules[key] = {
            "inventory_id": row["inventory_id"],
            "pii_type": row["pii_type"],
        }

    return rules


def create_analyzer():
    """Initialize Presidio for phone recognition."""

    analyzer = AnalyzerEngine()

    analyzer.registry.remove_recognizer("PhoneRecognizer")

    analyzer.registry.add_recognizer(
        PhoneRecognizer(
            supported_regions=[
                "FR", "GB", "US", "DE", "ES", "IT"
            ]
        )
    )

    return analyzer


def create_detector(analyzer, threshold):

    @lru_cache(maxsize=20000)
    def detect(text):

        results = analyzer.analyze(
            text=text,
            language="en",
            entities=ENTITIES,
            score_threshold=threshold,
        )

        return results

    return detect


def is_relevant_detection(column, text, result):
    """Filter irrelevant detections using column context"""

    column = column.lower()

    detected_text = text[
        result.start:result.end
    ].strip()

    if result.entity_type == "DATE_TIME":

        if column in DATE_EXCLUDED_COLUMNS:
            return False

        if detected_text.isdigit():
            return False

    if result.entity_type == "PHONE_NUMBER":

        if column in PHONE_EXCLUDED_COLUMNS:
            return False

        digit_count = sum(
            char.isdigit()
            for char in detected_text
        )

        if digit_count < 7:
            return False

    return True


def scan_csv(file_path, detect, rules):
    """Scan the non-empty cells in the CSV files."""

    df = pd.read_csv(
        file_path,
        dtype=str,
        keep_default_na=False,
        encoding="utf-8-sig",
    )

    findings = []

    for row_index, row in df.iterrows():

        for column, value in row.items():

            text = str(value)

            if not text.strip():
                continue

            key = (file_path.name, column)
            rule = rules.get(key)

            if rule:

                findings.append({
                    "file": file_path.name,
                    "row_index": row_index,
                    "column": column,
                    "entity_type": rule["pii_type"].upper(),
                    "start": 0,
                    "end": len(text),
                    "confidence": "",
                    "detection_method": "schema_rule",
                    "inventory_id": rule["inventory_id"],
                })

            
            
            for result in detect(text):

                if not is_relevant_detection(column, text, result):
                    continue


                findings.append({
                    "file": file_path.name,
                    "row_index": row_index,
                    "column": column,
                    "entity_type": result.entity_type,
                    "start": result.start,
                    "end": result.end,
                    "confidence": round(result.score, 3),
                    "detection_method": "presidio",
                    "inventory_id": (
                        rule["inventory_id"] if rule else ""
                    ),
                })



    return findings


def main():

    parser = argparse.ArgumentParser(
        description="ShopFast personal data scanner"
    )

    parser.add_argument(
        "--data-dir",
        default="data",
    )

    parser.add_argument(
        "--inventory",
        default="docs/pii_inventory.csv",
    )

    parser.add_argument(
        "--output",
        default="tests/pii_findings.csv",
    )

    parser.add_argument(
        "--threshold",
        type=float,
        default=0.4,
    )

    args = parser.parse_args()

    if not 0 <= args.threshold <= 1:
        parser.error("Threshold must be between 0 and 1.")

    data_dir = Path(args.data_dir)
    output = Path(args.output)

    files = sorted(
        path for path in data_dir.rglob("*.csv")
        if path.resolve() != output.resolve()
    )

    if not files:
        raise SystemExit("No CSV files found.")

    print("Loading PII inventory...")

    rules = load_inventory(args.inventory)

    print(f"Structured PII rules loaded: {len(rules)}")

    print("Initializing Microsoft Presidio...")

    analyzer = create_analyzer()
    detect = create_detector(analyzer, args.threshold)

    findings = []

    for file_path in files:

        print(f"\nScanning {file_path.name}...", flush=True)

        file_findings = scan_csv(
            file_path,
            detect,
            rules,
        )

        findings.extend(file_findings)

        print(f"Findings: {len(file_findings)}")

    report = pd.DataFrame(
        findings,
        columns=OUTPUT_COLUMNS,
    )

    output.parent.mkdir(
        parents=True,
        exist_ok=True,
    )

    report.to_csv(output, index=False)

    print("\n--- SCAN SUMMARY ---")
    print(f"Files scanned: {len(files)}")
    print(f"Total findings: {len(report)}")

    if not report.empty:

        print("\nFindings by detection method:")
        print(report["detection_method"].value_counts())

        print("\nFindings by entity type:")
        print(report["entity_type"].value_counts())

    print(f"\nReport saved to: {output}")


if __name__ == "__main__":
    main()
