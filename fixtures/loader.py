"""Load and replay labeled synthetic authentication fixtures against SprayDetector."""

from __future__ import annotations

import json
import re
from dataclasses import asdict
from datetime import datetime
from pathlib import Path
from typing import Any

from detector import SprayDetector

FIXTURES_DIR = Path(__file__).resolve().parent
ALLOWED_RECORD_KEYS = {"event", "timestamp", "ip", "account", "surface"}


def parse_iso_ms(ts: str) -> int:
    dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
    if dt.tzinfo is None:
        raise ValueError("Timestamp must include timezone")
    return round(dt.timestamp() * 1000)


def load_fixture(name: str) -> list[dict[str, Any]]:
    """Load a .jsonl fixture by scenario name (without extension)."""
    if not re.fullmatch(r"[a-z0-9_]+", name):
        raise ValueError("Invalid fixture name")
    path = FIXTURES_DIR / f"{name}.jsonl"
    return parse_records(path.read_text(encoding="utf-8"))


def parse_records(text: str) -> list[dict[str, Any]]:
    records = []
    previous = None
    for number, line in enumerate(text.splitlines(), 1):
        if not line.strip():
            continue
        try:
            row = json.loads(line)
            if (not isinstance(row, dict) or row.keys() != ALLOWED_RECORD_KEYS
                    or not all(isinstance(value, str) for value in row.values())
                    or row["event"] != "login_failed" or row["surface"] not in ("web", "api")
                    or not re.fullmatch(r"user0[1-7]", row["account"])
                    or not re.fullmatch(r"192[.]0[.]2[.][1-9][0-9]{0,2}", row["ip"])
                    or int(row["ip"].split(".")[-1]) > 254):
                raise ValueError
            current = parse_iso_ms(row["timestamp"])
            if previous is not None and current < previous:
                raise ValueError
        except ValueError:
            raise ValueError(f"Invalid synthetic event at line {number}") from None
        previous = current
        records.append(row)
    if not records:
        raise ValueError("Empty fixture")
    return records


def load_expected_outcomes() -> dict[str, Any]:
    """Load expected detector outcomes for all scenarios."""
    path = FIXTURES_DIR / "expected_outcomes.json"
    return json.loads(path.read_text(encoding="utf-8"))


def replay_fixture(name: str, *, window: int = 60, threshold: int = 5) -> dict[str, Any]:
    """Replay a labeled fixture through SprayDetector and summarize signals."""
    records = load_fixture(name)

    base_ms = parse_iso_ms(records[0]["timestamp"])
    current_ms = 0
    detector = SprayDetector(window=window, threshold=threshold, clock=lambda: current_ms / 1000.0)

    first_graph_alert_at: int | None = None
    first_graph_alert_ms: int | None = None
    ip_alert = False
    account_alert = False
    latest_signals: dict[str, Any] = {}

    for idx, rec in enumerate(records, 1):
        current_ms = parse_iso_ms(rec["timestamp"]) - base_ms
        detector.record_failure(rec["ip"], rec["account"], rec["surface"])
        latest_signals = detector.signals()
        if latest_signals["ip_threshold"]:
            ip_alert = True
        if latest_signals["account_threshold"]:
            account_alert = True
        if latest_signals["campaigns"] and first_graph_alert_at is None:
            first_graph_alert_at = idx
            first_graph_alert_ms = current_ms

    campaigns = [asdict(c) for c in latest_signals.get("campaigns", [])]
    return {
        "scenario": name,
        "events": len(records),
        "ip_alert": ip_alert,
        "account_alert": account_alert,
        "ip_threshold": latest_signals.get("ip_threshold", []),
        "account_threshold": latest_signals.get("account_threshold", []),
        "campaign_count": len(campaigns),
        "campaigns": campaigns,
        "first_graph_alert_at": first_graph_alert_at,
        "simulated_alert_ms": first_graph_alert_ms,
    }


if __name__ == "__main__":
    summary = {
        name: replay_fixture(name)
        for name in load_expected_outcomes()
    }
    print(json.dumps(summary, indent=2, ensure_ascii=False))
