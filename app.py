"""
app.py
Mini WAF (Web Application Firewall) - Flask Application

Demonstrates a WAF acting as middleware in front of a demo web app:
- Scans every incoming request for SQLi, XSS, Path Traversal, Command Injection
- Rate-limits abusive IPs
- Blocks malicious requests with HTTP 403
- Logs every block and shows a live dashboard
"""

from flask import Flask, request, render_template, jsonify, abort
from waf_engine import scan_request
from rate_limiter import is_rate_limited, get_blocked_ips
from logger import log_event, get_recent_events, get_stats

app = Flask(__name__)


# ---------------------------------------------------------
# WAF MIDDLEWARE - runs before every single request
# ---------------------------------------------------------
@app.before_request
def waf_middleware():
    ip = request.remote_addr
    path = request.path

    # Skip WAF checks for dashboard/static routes themselves
    if path.startswith("/dashboard") or path.startswith("/static") or path.startswith("/api/"):
        return

    # 1. Rate limiting check
    if is_rate_limited(ip):
        log_event(ip, path, reason="Rate limit exceeded", blocked=True)
        abort(429, description="Too many requests. You have been temporarily blocked.")

    # 2. Malicious pattern scan
    result = scan_request(request)
    if result["malicious"]:
        log_event(
            ip,
            path,
            reason=f"Blocked: {result['attack_type']}",
            attack_type=result["attack_type"],
            details=f"Source: {result['source']} | Value: {result['value'][:100]}",
            blocked=True,
        )
        abort(403, description=f"Request blocked by WAF: {result['attack_type']} detected.")

    # Request is clean - log as allowed (optional, keeps dashboard informative)
    log_event(ip, path, reason="Allowed", blocked=False)


# ---------------------------------------------------------
# DEMO "VULNERABLE" APP ROUTES (protected by the WAF above)
# ---------------------------------------------------------
@app.route("/")
def home():
    return render_template("home.html")


@app.route("/search")
def search():
    query = request.args.get("q", "")
    return render_template("search.html", query=query)


@app.route("/login", methods=["GET", "POST"])
def login():
    message = None
    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")
        message = f"Login attempt received for user: {username}"
    return render_template("login.html", message=message)


# ---------------------------------------------------------
# DASHBOARD ROUTES
# ---------------------------------------------------------
@app.route("/dashboard")
def dashboard():
    return render_template("dashboard.html")


@app.route("/api/events")
def api_events():
    return jsonify(get_recent_events())


@app.route("/api/stats")
def api_stats():
    stats = get_stats()
    stats["blocked_ips"] = get_blocked_ips()
    return jsonify(stats)


# ---------------------------------------------------------
# CUSTOM ERROR HANDLERS
# ---------------------------------------------------------
@app.errorhandler(403)
def forbidden(e):
    return render_template("blocked.html", message=str(e.description)), 403


@app.errorhandler(429)
def too_many_requests(e):
    return render_template("blocked.html", message=str(e.description)), 429


if __name__ == "__main__":
    app.run(debug=True, port=5000)
