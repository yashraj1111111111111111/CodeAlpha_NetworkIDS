"""Parse Suricata EVE JSON logs, summarize alerts, and export dashboard data."""

import argparse
import csv
import json
import sys
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List


SEVERITY_LABELS = {
    1: "High",
    2: "Medium",
    3: "Low",
    4: "Info",
}


def load_eve_events(eve_path: Path) -> List[Dict[str, Any]]:
    """Read newline-delimited JSON events from a Suricata eve.json file."""
    if not eve_path.exists():
        raise FileNotFoundError(f"EVE log file not found: {eve_path}")

    events: List[Dict[str, Any]] = []
    with eve_path.open("r", encoding="utf-8") as f:
        for line_no, line in enumerate(f, start=1):
            stripped = line.strip()
            if not stripped:
                continue
            try:
                events.append(json.loads(stripped))
            except json.JSONDecodeError as exc:
                raise ValueError(f"Invalid JSON on line {line_no} of {eve_path}: {exc}") from exc
    return events


def extract_alerts(events: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Filter and normalize Suricata alert events."""
    alerts: List[Dict[str, Any]] = []
    for ev in events:
        if ev.get("event_type") != "alert":
            continue
        alert_info = ev.get("alert", {})
        raw_sev = alert_info.get("severity", 3)
        try:
            severity_num = int(raw_sev)
        except (TypeError, ValueError):
            severity_num = 3
        alerts.append(
            {
                "timestamp": ev.get("timestamp", ""),
                "src_ip": ev.get("src_ip", "N/A"),
                "src_port": ev.get("src_port"),
                "dest_ip": ev.get("dest_ip", "N/A"),
                "dest_port": ev.get("dest_port"),
                "proto": ev.get("proto", "N/A"),
                "sid": alert_info.get("signature_id"),
                "signature": alert_info.get("signature", "Unknown Alert"),
                "category": alert_info.get("category", "Uncategorized"),
                "severity": severity_num,
                "severity_label": SEVERITY_LABELS.get(severity_num, "Unknown"),
            }
        )
    return alerts


def summarize_alerts(alerts: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Compute aggregate statistics over normalized alert records."""
    by_severity = Counter(a["severity_label"] for a in alerts)
    by_signature = Counter(a["signature"] for a in alerts)
    by_src_ip = Counter(a["src_ip"] for a in alerts)
    by_proto = Counter(a["proto"] for a in alerts)
    return {
        "total_alerts": len(alerts),
        "by_severity": dict(by_severity.most_common()),
        "by_signature": dict(by_signature.most_common()),
        "by_source_ip": dict(by_src_ip.most_common()),
        "by_protocol": dict(by_proto.most_common()),
        "alerts": alerts,
    }


def format_report(summary: Dict[str, Any]) -> str:
    """Format a readable terminal summary report."""
    lines = [
        "=" * 72,
        "SURICATA EVE ALERT ANALYSIS REPORT",
        "=" * 72,
        f"Total Alerts : {summary['total_alerts']}",
        "",
        "By Severity:",
    ]
    if summary["by_severity"]:
        for sev, count in summary["by_severity"].items():
            lines.append(f"  - {sev:<8} : {count}")
    else:
        lines.append("  (none)")

    if summary["by_signature"]:
        lines.append("")
        lines.append("Top Signatures:")
        for sig, count in list(summary["by_signature"].items())[:10]:
            lines.append(f"  - {sig} ({count})")

    if summary["by_source_ip"]:
        lines.append("")
        lines.append("Top Source IPs:")
        for ip, count in list(summary["by_source_ip"].items())[:10]:
            lines.append(f"  - {ip:<39} : {count}")

    lines.append("=" * 72)
    return "\n".join(lines)


def _safe_csv_cell(value: Any) -> Any:
    """Neutralize spreadsheet formula injection in string CSV cells."""
    if isinstance(value, str) and value and value[0] in ("=", "+", "-", "@", "\t", "\r"):
        return f"'{value}"
    return value


def export_csv(alerts: List[Dict[str, Any]], output_path: Path) -> None:
    """Export normalized alerts to CSV."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    fieldnames = [
        "timestamp",
        "severity",
        "severity_label",
        "sid",
        "signature",
        "category",
        "proto",
        "src_ip",
        "src_port",
        "dest_ip",
        "dest_port",
    ]
    with output_path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        for row in alerts:
            writer.writerow({k: _safe_csv_cell(v) for k, v in row.items()})


def export_dashboard_json(summary: Dict[str, Any], output_path: Path) -> None:
    """Write summary JSON consumed by the HTML dashboard."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with output_path.open("w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2)


def main() -> None:
    parser = argparse.ArgumentParser(description="Analyze Suricata EVE JSON alert logs.")
    parser.add_argument("--eve", type=Path, required=True, help="Path to Suricata eve.json file.")
    parser.add_argument("--export-csv", type=Path, help="Optional CSV output path.")
    parser.add_argument(
        "--export-json",
        type=Path,
        default=None,
        help="Optional summary JSON output path for the dashboard.",
    )
    args = parser.parse_args()

    try:
        events = load_eve_events(args.eve)
    except (FileNotFoundError, ValueError) as exc:
        print(f"[!] Error: {exc}", file=sys.stderr)
        sys.exit(1)

    alerts = extract_alerts(events)
    summary = summarize_alerts(alerts)
    print(format_report(summary))

    if args.export_csv:
        export_csv(alerts, args.export_csv)
        print(f"[+] Exported {len(alerts)} alerts to {args.export_csv}")
    if args.export_json:
        export_dashboard_json(summary, args.export_json)
        print(f"[+] Exported dashboard summary JSON to {args.export_json}")


if __name__ == "__main__":
    main()
