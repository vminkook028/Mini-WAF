"""
waf_engine.py
Core detection logic for the Mini Web Application Firewall.

Scans incoming request data (query params, form data, headers, path)
against known malicious patterns: SQL Injection, XSS, Path Traversal,
and Command Injection.
"""

import re

# --- Attack signature patterns ---
SQLI_PATTERNS = [
    r"(\%27)|(\')|(\-\-)|(\%23)|(#)",
    r"((\%3D)|(=))[^\n]*((\%27)|(\')|(\-\-)|(\%3B)|(;))",
    r"\w*((\%27)|(\'))((\%6F)|o|(\%4F))((\%72)|r|(\%52))",
    r"union(.*)select",
    r"select(.*)from",
    r"drop\s+table",
    r"insert\s+into",
    r"\bor\b\s+\d+=\d+",
    r"\band\b\s+\d+=\d+",
]

XSS_PATTERNS = [
    r"<script.*?>.*?</script.*?>",
    r"<script.*?>",
    r"javascript\s*:",
    r"on\w+\s*=\s*[\"\']?",  # onerror=, onload=, onclick= etc.
    r"<iframe.*?>",
    r"<img.*?onerror.*?>",
    r"document\.cookie",
    r"<svg.*?onload.*?>",
]

PATH_TRAVERSAL_PATTERNS = [
    r"\.\./",
    r"\.\.\\",
    r"%2e%2e%2f",
    r"/etc/passwd",
    r"c:\\windows",
    r"\.\.%2f",
]

CMD_INJECTION_PATTERNS = [
    r";\s*(ls|cat|whoami|pwd|rm|wget|curl|nc|bash|sh)\b",
    r"\|\s*(ls|cat|whoami|pwd|rm)\b",
    r"`.*`",
    r"\$\(.*\)",
]

ATTACK_CATEGORIES = {
    "SQL Injection": SQLI_PATTERNS,
    "XSS (Cross-Site Scripting)": XSS_PATTERNS,
    "Path Traversal": PATH_TRAVERSAL_PATTERNS,
    "Command Injection": CMD_INJECTION_PATTERNS,
}


def scan_input(value):
    """
    Scan a single string value against all attack signature categories.
    Returns (is_malicious: bool, attack_type: str or None, matched_pattern: str or None)
    """
    if not value:
        return False, None, None

    value_lower = str(value).lower()

    for attack_type, patterns in ATTACK_CATEGORIES.items():
        for pattern in patterns:
            if re.search(pattern, value_lower, re.IGNORECASE):
                return True, attack_type, pattern

    return False, None, None


def scan_request(request):
    """
    Scan an entire Flask request object: query params, form data, and path.
    Returns a dict with scan results.
    """
    sources_to_check = {}

    # Query string parameters
    for key, value in request.args.items():
        sources_to_check[f"query:{key}"] = value

    # Form data (POST)
    for key, value in request.form.items():
        sources_to_check[f"form:{key}"] = value

    # URL path itself (for path traversal in the URL)
    sources_to_check["path"] = request.path

    for source, value in sources_to_check.items():
        is_malicious, attack_type, pattern = scan_input(value)
        if is_malicious:
            return {
                "malicious": True,
                "source": source,
                "value": value,
                "attack_type": attack_type,
                "pattern": pattern,
            }

    return {"malicious": False}
