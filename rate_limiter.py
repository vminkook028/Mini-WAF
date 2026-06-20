"""
rate_limiter.py
Simple in-memory rate limiter to detect and block IPs sending
too many requests in a short time window (basic DDoS/scanner protection).
"""

import time
from collections import defaultdict, deque

# Configuration
MAX_REQUESTS = 20          # max requests allowed
TIME_WINDOW = 10           # seconds
BLOCK_DURATION = 60        # seconds an IP stays blocked after exceeding limit

request_log = defaultdict(deque)   # ip -> deque of timestamps
blocked_ips = {}                   # ip -> unblock_time


def is_rate_limited(ip):
    """
    Returns True if this IP should be blocked due to rate limiting.
    """
    now = time.time()

    # Check if IP is currently in a blocked state
    if ip in blocked_ips:
        if now < blocked_ips[ip]:
            return True
        else:
            del blocked_ips[ip]  # block expired

    # Record this request
    timestamps = request_log[ip]
    timestamps.append(now)

    # Remove timestamps outside the time window
    while timestamps and timestamps[0] < now - TIME_WINDOW:
        timestamps.popleft()

    # If too many requests in window, block the IP
    if len(timestamps) > MAX_REQUESTS:
        blocked_ips[ip] = now + BLOCK_DURATION
        return True

    return False


def get_blocked_ips():
    """Return currently blocked IPs with remaining block time."""
    now = time.time()
    return {
        ip: round(unblock_time - now, 1)
        for ip, unblock_time in blocked_ips.items()
        if unblock_time > now
    }
