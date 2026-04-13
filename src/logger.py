"""NDJSON logger with colored console output per risk level."""

import json
import os
import sys
from datetime import datetime, timezone

from dotenv import load_dotenv

load_dotenv()

LOG_FILE = os.getenv("LOG_FILE", "logs/shadow_ai.log")

RISK_COLORS = {
    "CRITICAL": "\033[91m",  # red
    "HIGH":     "\033[93m",  # yellow
    "MEDIUM":   "\033[94m",  # blue
    "LOW":      "\033[97m",  # white
}
RESET = "\033[0m"


def _classify_risk(event):
    """Assign a default risk level if the event doesn't carry one."""
    if "risk_level" in event:
        return event["risk_level"]

    event_type = event.get("type", "")
    has_process = bool(event.get("process_name"))

    if event_type == "tcp_connection" and not has_process:
        return "CRITICAL"
    if event_type == "tcp_connection":
        return "HIGH"
    return "MEDIUM"


def _format_console(event):
    """Build a colored one-liner (+ narrative) for stderr."""
    level = _classify_risk(event)
    color = RISK_COLORS.get(level, "")
    ts = event.get("TimeGenerated") or datetime.now(timezone.utc).isoformat()

    if event.get("type") == "dns_query":
        summary = (
            f"DNS query to {event.get('domain', '?')} "
            f"(matched: {event.get('matched_rule', '?')})"
        )
    else:
        summary = (
            f"TCP {event.get('remote_ip', '?')}:{event.get('remote_port', '')} "
            f"({event.get('hostname', '')}) "
            f"proc={event.get('process_name', 'unknown')} "
            f"user={event.get('username', '?')}"
        )

    line = f"{color}[{level}] {ts} {summary}{RESET}"
    narrative = event.get("threat_narrative")
    if narrative:
        line += f"\n  {color}{narrative}{RESET}"
    return line


def log_event(event):
    """Append event as NDJSON to LOG_FILE and print colored line to stderr."""
    if not event.get("TimeGenerated"):
        event["TimeGenerated"] = datetime.now(timezone.utc).isoformat()
    event.setdefault("risk_level", _classify_risk(event))

    # NDJSON to file
    log_path = os.path.abspath(LOG_FILE)
    os.makedirs(os.path.dirname(log_path), exist_ok=True)
    with open(log_path, "a") as f:
        f.write(json.dumps(event, default=str) + "\n")

    # Colored console
    print(_format_console(event), file=sys.stderr, flush=True)