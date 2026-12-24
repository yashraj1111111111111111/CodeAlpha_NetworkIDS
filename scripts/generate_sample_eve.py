"""Generate a clearly labeled SYNTHETIC sample eve.json for testing the analyzer and dashboard.

Use real Suricata output (logs/eve.json) whenever Suricata is installed in your lab.
"""

import json
from pathlib import Path


SAMPLE_EVENTS = [
    {
        "timestamp": "2026-12-24T10:15:02.114000+0530",
        "event_type": "alert",
        "src_ip": "192.168.1.55",
        "src_port": 51200,
        "dest_ip": "192.168.1.10",
        "dest_port": 22,
        "proto": "TCP",
        "alert": {
            "signature_id": 1000003,
            "signature": "LAB Possible SSH Brute Force Attempt",
            "category": "Attempted Administrator Privilege Gain",
            "severity": 1,
        },
    },
    {
        "timestamp": "2026-12-24T10:15:05.332000+0530",
        "event_type": "alert",
        "src_ip": "192.168.1.72",
        "src_port": 44210,
        "dest_ip": "192.168.1.10",
        "dest_port": 80,
        "proto": "TCP",
        "alert": {
            "signature_id": 1000002,
            "signature": "LAB Possible TCP SYN Scan Detected",
            "category": "Attempted Information Leak",
            "severity": 2,
        },
    },
    {
        "timestamp": "2026-12-24T10:15:08.501000+0530",
        "event_type": "alert",
        "src_ip": "192.168.1.10",
        "src_port": 53012,
        "dest_ip": "8.8.8.8",
        "dest_port": 53,
        "proto": "UDP",
        "alert": {
            "signature_id": 1000005,
            "signature": "LAB Test DNS Query for maltest.example",
            "category": "Potential Corporate Privacy Violation",
            "severity": 2,
        },
    },
    {
        "timestamp": "2026-12-24T10:15:11.889000+0530",
        "event_type": "alert",
        "src_ip": "192.168.1.55",
        "src_port": 51204,
        "dest_ip": "192.168.1.10",
        "dest_port": 22,
        "proto": "TCP",
        "alert": {
            "signature_id": 1000003,
            "signature": "LAB Possible SSH Brute Force Attempt",
            "category": "Attempted Administrator Privilege Gain",
            "severity": 1,
        },
    },
    {
        "timestamp": "2026-12-24T10:15:14.010000+0530",
        "event_type": "alert",
        "src_ip": "192.168.1.10",
        "src_port": None,
        "dest_ip": "192.168.1.1",
        "dest_port": None,
        "proto": "ICMP",
        "alert": {
            "signature_id": 1000001,
            "signature": "LAB ICMP Echo Request Detected",
            "category": "Misc activity",
            "severity": 3,
        },
    },
    {
        "timestamp": "2026-12-24T10:15:18.225000+0530",
        "event_type": "alert",
        "src_ip": "192.168.1.10",
        "src_port": 54001,
        "dest_ip": "93.184.216.34",
        "dest_port": 80,
        "proto": "TCP",
        "alert": {
            "signature_id": 1000004,
            "signature": "LAB Test HTTP Suspicious User-Agent",
            "category": "Potential Corporate Privacy Violation",
            "severity": 2,
        },
    },
    {
        "timestamp": "2026-12-24T10:15:20.000000+0530",
        "event_type": "dns",
        "src_ip": "192.168.1.10",
        "dest_ip": "8.8.8.8",
        "proto": "UDP",
    },
]


def main() -> None:
    out_path = Path("logs/sample_eve.json")
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with out_path.open("w", encoding="utf-8") as f:
        for ev in SAMPLE_EVENTS:
            f.write(json.dumps(ev) + "\n")
    print(f"[+] Wrote {len(SAMPLE_EVENTS)} synthetic sample events to {out_path}")


if __name__ == "__main__":
    main()
