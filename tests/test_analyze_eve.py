"""Unit tests for the Suricata EVE JSON log analyzer."""

import json
from pathlib import Path

from scripts.analyze_eve import export_csv, extract_alerts, load_eve_events, summarize_alerts


def test_parse_and_summarize_eve(tmp_path: Path):
    eve_file = tmp_path / "eve.json"
    rows = [
        {
            "timestamp": "2026-12-24T10:00:00+0530",
            "event_type": "alert",
            "src_ip": "192.168.1.50",
            "src_port": 40000,
            "dest_ip": "192.168.1.10",
            "dest_port": 22,
            "proto": "TCP",
            "alert": {
                "signature_id": 1000003,
                "signature": "LAB Possible SSH Brute Force Attempt",
                "category": "Attempted Admin",
                "severity": 1,
            },
        },
        {
            "timestamp": "2026-12-24T10:00:01+0530",
            "event_type": "dns",
            "src_ip": "192.168.1.10",
            "dest_ip": "8.8.8.8",
            "proto": "UDP",
        },
    ]
    eve_file.write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")

    events = load_eve_events(eve_file)
    assert len(events) == 2

    alerts = extract_alerts(events)
    assert len(alerts) == 1
    assert alerts[0]["severity_label"] == "High"

    summary = summarize_alerts(alerts)
    assert summary["total_alerts"] == 1
    assert summary["by_severity"]["High"] == 1

    csv_out = tmp_path / "alerts.csv"
    export_csv(alerts, csv_out)
    assert csv_out.exists()
    assert "LAB Possible SSH Brute Force Attempt" in csv_out.read_text(encoding="utf-8")


def test_invalid_severity_and_malformed_json(tmp_path: Path):
    import pytest

    bad_eve = tmp_path / "bad.json"
    bad_eve.write_text("{not valid json}\n", encoding="utf-8")
    with pytest.raises(ValueError):
        load_eve_events(bad_eve)

    alerts = extract_alerts(
        [
            {
                "event_type": "alert",
                "alert": {"signature": "=EVIL()", "severity": "not-a-number"},
            }
        ]
    )
    assert alerts[0]["severity"] == 3
    assert alerts[0]["severity_label"] == "Low"

    csv_out = tmp_path / "safe.csv"
    export_csv(alerts, csv_out)
    assert "'=EVIL()" in csv_out.read_text(encoding="utf-8")


def test_local_rules_syntax_sanity():
    import re

    rules_path = Path("rules/local.rules")
    lines = [
        ln.strip()
        for ln in rules_path.read_text(encoding="utf-8").splitlines()
        if ln.strip() and not ln.strip().startswith("#")
    ]
    assert len(lines) == 6
    sids = set()
    for line in lines:
        assert line.startswith("alert ")
        assert line.count("(") == line.count(")") and line.endswith(")")
        assert "msg:" in line and "rev:" in line
        match = re.search(r"sid:(\d+);", line)
        assert match is not None
        sid = match.group(1)
        assert sid not in sids
        sids.add(sid)

