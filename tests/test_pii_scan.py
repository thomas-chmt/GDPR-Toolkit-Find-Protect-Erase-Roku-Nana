
import pandas as pd
import pytest

from pii_scan import (
    create_analyzer,
    create_detector,
    scan_csv,
    load_inventory,
)


@pytest.fixture(scope="module")
def detect():
    analyzer = create_analyzer()
    return create_detector(analyzer, 0.4)


def test_email_detection(detect):

    results = detect("Contact me at john@example.com")

    assert any(
        r.entity_type == "EMAIL_ADDRESS"
        for r in results
    )


def test_phone_detection(detect):

    results = detect("My phone number is +33612345678")

    assert any(
        r.entity_type == "PHONE_NUMBER"
        for r in results
    )


def test_person_detection(detect):

    results = detect("My name is John Smith.")

    assert any(
        r.entity_type == "PERSON"
        for r in results
    )


def test_empty_cell(tmp_path, detect):

    file = tmp_path / "empty.csv"

    pd.DataFrame({
        "message": [""]
    }).to_csv(file, index=False)

    assert scan_csv(file, detect, {}) == []


def test_false_date_detection(tmp_path, detect):

    file = tmp_path / "orders.csv"

    pd.DataFrame({
        "order_id": ["10423"],
        "channel": ["mobile_app"]
    }).to_csv(file, index=False)

    findings = scan_csv(file, detect, {})

    assert not any(
        f["entity_type"] == "DATE_TIME"
        for f in findings
    )


def test_birth_date_detection(tmp_path, detect):

    file = tmp_path / "customers.csv"

    pd.DataFrame({
        "birth_date": ["1991-03-08"]
    }).to_csv(file, index=False)

    findings = scan_csv(file, detect, {})

    assert any(
        f["entity_type"] == "DATE_TIME"
        for f in findings
    )


def test_structured_pii_detection(tmp_path, detect):

    file = tmp_path / "customers.csv"

    pd.DataFrame({
        "customer_id": ["10423"]
    }).to_csv(file, index=False)

    rules = load_inventory("docs/pii_inventory.csv")

    findings = scan_csv(file, detect, rules)

    assert any(
        f["entity_type"] == "PSEUDONYMOUS_ID"
        and f["detection_method"] == "schema_rule"
        for f in findings
    )


def test_pii_in_support_ticket(tmp_path, detect):

    file = tmp_path / "support_tickets.csv"

    pd.DataFrame({
        "message": [
            "Please contact me at john@example.com"
        ]
    }).to_csv(file, index=False)

    findings = scan_csv(file, detect, {})

    assert any(
        f["entity_type"] == "EMAIL_ADDRESS"
        and f["column"] == "message"
        for f in findings
    )
