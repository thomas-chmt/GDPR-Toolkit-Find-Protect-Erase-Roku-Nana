
import argparse
from pathlib import Path

import pandas as pd


def generate_sample():

    findings = pd.read_csv("tests/pii_findings.csv")
    presidio_findings = findings[
        findings["detection_method"] == "presidio"
    ]

    sample = presidio_findings.sample(
        n=50,
        random_state=43,
    ).reset_index(drop=True)

    sample.insert(0, "sample_id", range(1, 51))

    sample["is_correct"] = ""
    sample["comment"] = ""

    source_values = []
    detected_values = []

    for _, row in sample.iterrows():

        source = pd.read_csv(
            Path("data") / row["file"],
            dtype=str,
            keep_default_na=False,
            encoding="utf-8-sig",
        )

        text = source.iloc[
            int(row["row_index"])
        ][row["column"]]

        detected = text[
            int(row["start"]):int(row["end"])
        ]

        source_values.append(text)
        detected_values.append(detected)
    sample.to_csv(
        "tests/precision_sample.csv",
        index=False,
    )

    review = sample.copy()
    review["source_text"] = source_values
    review["detected_text"] = detected_values

    review.to_csv(
        "tests/precision_review.local.csv",
        index=False,
        encoding="utf-8-sig",
    )

    print("Sample generated: 50 Presidio findings")
    print("Sample: tests/precision_sample.csv")
    print("Local review: tests/precision_review.local.csv")


def calculate_precision():

    sample = pd.read_csv(
        "tests/precision_sample.csv",
        dtype=str,
        keep_default_na=False,
    )

    labels = sample["is_correct"].str.strip().str.upper()

    if len(labels) != 50 or not labels.isin(
        ["TRUE", "FALSE"]
    ).all():
        raise SystemExit(
            "Please label all 50 findings TRUE or FALSE."
        )

    tp = int((labels == "TRUE").sum())
    fp = int((labels == "FALSE").sum())

    precision = tp / (tp + fp)

    print("\n--- PRECISION CHECK ---")
    print(f"Sample size: {len(sample)}")
    print(f"True positives: {tp}")
    print(f"False positives: {fp}")
    print(f"Precision: {precision:.2%}")


if __name__ == "__main__":

    parser = argparse.ArgumentParser()

    parser.add_argument(
        "action",
        choices=["sample", "evaluate"],
    )

    args = parser.parse_args()

    if args.action == "sample":
        generate_sample()
    else:
        calculate_precision()
