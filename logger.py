"""
logger.py
Logs WAF events (blocked requests, rate-limit blocks) to a JSON file
and keeps an in-memory list for the live dashboard.
"""

import json
import os
from datetime import datetime

LOG_FILE = "waf_logs.json"

# In-memory store for the live dashboard (most recent first)
event_log = []
MAX_MEMORY_LOGS = 200


def log_event(ip, path, reason, attack_type=None, details=None, blocked=True):
    """Record a WAF event both to memory (for dashboard) and disk (for persistence)."""
    event = {
        "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "ip": ip,
        "path": path,
        "reason": reason,
        "attack_type": attack_type,
        "details": details,
        "blocked": blocked,
    }

    event_log.insert(0, event)
    if len(event_log) > MAX_MEMORY_LOGS:
        event_log.pop()

    # Append to disk log file
    logs = []
    if os.path.exists(LOG_FILE):
        try:
            with open(LOG_FILE, "r") as f:
                logs = json.load(f)
        except (json.JSONDecodeError, FileNotFoundError):
            logs = []

    logs.append(event)
    with open(LOG_FILE, "w") as f:
        json.dump(logs, f, indent=2)

    return event


def get_recent_events(limit=50):
    return event_log[:limit]


def get_stats():
    """Compute basic stats for the dashboard."""
    total_blocked = sum(1 for e in event_log if e["blocked"])
    total_requests = len(event_log)

    attack_counts = {}
    for e in event_log:
        if e["attack_type"]:
            attack_counts[e["attack_type"]] = attack_counts.get(e["attack_type"], 0) + 1

    return {
        "total_logged": total_requests,
        "total_blocked": total_blocked,
        "attack_breakdown": attack_counts,
    }
