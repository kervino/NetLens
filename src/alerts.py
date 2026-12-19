"""Convert enriched network findings into structured security alerts."""

import hashlib
import json
from datetime import datetime, timezone


def build_security_alerts(capture_name, enriched_findings):
    alerts = []

    for finding in enriched_findings:
        identity = {
            "rule_id": "NL-SYN-001",
            "capture": capture_name,
            "source": finding["source"],
            "destination": finding["destination"],
            "window_start_unix": finding["window_start_unix"],
            "ports": finding["ports"],
        }
        digest = hashlib.sha256(
            json.dumps(identity, sort_keys=True).encode("utf-8")
        ).hexdigest()[:16]

        triage = finding["triage"]
        if triage["review_priority"] == "context_review":
            recommendation = (
                "Review asset ownership and expected service access. "
                "Observed TCP completion provides context, not proof of benign intent."
            )
        else:
            recommendation = (
                "Review the source asset, destination services and surrounding traffic. "
                "Check capture completeness and correlate with authorised activity."
            )

        alerts.append({
            "alert_id": f"NL-{digest}",
            "rule_id": "NL-SYN-001",
            "title": "Potential TCP SYN port scan",
            "category": "Network reconnaissance",
            "status": "open",
            "review_priority": triage["review_priority"],
            "capture": capture_name,
            "window_start_utc": datetime.fromtimestamp(
                finding["window_start_unix"], tz=timezone.utc
            ).isoformat(),
            "source": finding["source"],
            "destination": finding["destination"],
            "evidence": {
                "unique_destination_ports": finding["unique_ports"],
                "ports": finding["ports"],
                "window_seconds": finding["window_seconds"],
                "observed_syn_attempts": triage["syn_attempts_observed"],
                "completed_handshakes": triage["completed_handshakes"],
                "completed_ports": triage["completed_ports"],
            },
            "assessment": triage["evidence"],
            "recommended_action": recommendation,
            "limitation": triage["limitation"],
        })

    return alerts
