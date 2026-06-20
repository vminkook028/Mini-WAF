# 🛡️ Mini WAF (Web Application Firewall)

A lightweight **Web Application Firewall** built in Python/Flask, implemented as request-level middleware. It sits in front of a demo web app, inspects every incoming request, and **blocks** malicious traffic before it reaches the application logic — unlike an IDS, which only detects and alerts.

---

## 📌 Overview

This project simulates how real-world WAFs (Cloudflare, AWS WAF, ModSecurity) protect web applications:

```
Client Request → [WAF Middleware] → Pattern Scan → Rate-Limit Check
                                          │
                          ┌───────────────┴───────────────┐
                       Malicious?                      Clean?
                          │                                │
                   403 Forbidden                    Pass to App
                   (Blocked + Logged)               (Request handled normally)
```

---

## 🚀 Features

- 🔍 **Signature-based attack detection**
  - SQL Injection
  - XSS (Cross-Site Scripting)
  - Path Traversal
  - Command Injection
- 🚦 **Rate limiting** — blocks IPs sending too many requests in a short window (basic DDoS/scanner protection)
- 📊 **Live dashboard** — real-time view of blocked/allowed requests, attack breakdown, and rate-limited IPs
- 📁 **JSON-based logging** — every blocked request is logged with timestamp, IP, path, and matched attack type
- 🧪 **Demo vulnerable-looking endpoints** (`/search`, `/login`) to safely test attacks against the WAF

---

## 🛠️ Tech Stack

| Component        | Technology   |
|-------------------|--------------|
| Backend / Middleware | Python, Flask (`before_request` hook) |
| Detection engine  | Regex-based signature matching |
| Rate limiting     | In-memory sliding window |
| Dashboard         | HTML/CSS/JS (fetch + polling, no frameworks) |
| Logging           | JSON file |

---

## 📁 Project Structure

```
mini-waf/
│
├── app.py                # Flask app + WAF middleware + demo routes
├── waf_engine.py          # Attack pattern detection (SQLi, XSS, Path Traversal, Cmd Injection)
├── rate_limiter.py        # IP-based rate limiting logic
├── logger.py               # Event logging (memory + JSON file)
├── templates/
│   ├── base.html
│   ├── home.html
│   ├── search.html         # Demo vulnerable search box
│   ├── login.html          # Demo vulnerable login form
│   ├── blocked.html        # Shown when a request is blocked
│   └── dashboard.html      # Live monitoring dashboard
├── requirements.txt
├── .gitignore
└── README.md
```

---

## ▶️ How to Run

### 1. Install dependencies
```bash
pip install -r requirements.txt
```

### 2. Start the app
```bash
python app.py
```

### 3. Open in browser
```
http://127.0.0.1:5000
```

---

## 🧪 Try Attacking It

Visit `/search` and try these in the search box (or directly in the URL):

| Attack Type        | Example Payload                              |
|---------------------|-----------------------------------------------|
| SQL Injection        | `' OR '1'='1`                                |
| XSS                   | `<script>alert(1)</script>`                  |
| Path Traversal         | `../../etc/passwd`                            |
| Command Injection      | `test; cat /etc/passwd`                       |

Each malicious request will be blocked with a **403 Forbidden** page. Then visit `/dashboard` to see it logged live.

---

## 📊 Live Dashboard

Visit `/dashboard` to see:
- Total requests logged vs. blocked
- Breakdown of attack types detected
- Currently rate-limited IPs
- A live, auto-refreshing table of recent events (allowed and blocked)

---

## 🔒 How It Works

1. **`@app.before_request`** middleware intercepts every request before it reaches a route handler.
2. The request's query parameters, form data, and URL path are scanned against regex signatures for known attack patterns (`waf_engine.py`).
3. A sliding-window rate limiter (`rate_limiter.py`) tracks requests per IP and temporarily blocks IPs that exceed the threshold.
4. If either check fails, the request is **aborted with 403/429** and never reaches the actual application route — this is the key difference from passive monitoring (IDS).
5. Every decision (blocked or allowed) is logged for the dashboard and persisted to `waf_logs.json`.

---

## ⚠️ Limitations & Notes

- This is an **educational project**, not a production-grade WAF. Real WAFs use far more sophisticated techniques (ML-based anomaly detection, behavioral analysis, TLS inspection, CDN-level filtering).
- Regex-based detection can have **false positives/negatives** — it's a teaching tool to demonstrate WAF concepts, not a replacement for tools like ModSecurity or Cloudflare WAF.
- Rate limiting is in-memory and resets when the app restarts (use Redis for persistence in production).
- `waf_logs.json` is git-ignored to avoid committing log data.

---

## 📈 Possible Future Improvements

- [ ] Persistent rate-limit storage (Redis)
- [ ] IP whitelist/blacklist management UI
- [ ] Severity scoring per request (low/medium/high risk)
- [ ] Export logs as CSV/PDF reports
- [ ] Dockerize the application

---

## 📄 License

This project is open-source and available under the MIT License.

---

## 👤 Author

      Prajapati Amisha A.

      Built as part of a personal cybersecurity portfolio project.
