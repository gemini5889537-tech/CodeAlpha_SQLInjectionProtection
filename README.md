# SQL Injection Protection System (CodeAlpha Task 2)
**LIVE DEMO:**
https://codealpha-sqlinjectionprotection.onrender.com
## Features
- Layer 1: pattern-based SQL injection detection, attempts logged in the `attacks` table
- Layer 2: parameterized queries everywhere
- AES-256-GCM encryption for sensitive data; passwords are hashed (safer than encrypting them)
- Capability code: HMAC-signed token with rights and 15 minute expiry

## Run locally
    pip install -r requirements.txt
    python app.py        # open http://127.0.0.1:5000
    pytest               # tests

## Deploy on Render
1. Push to GitHub, create a new Web Service on Render.
2. Build: `pip install -r requirements.txt`
3. Start: `gunicorn "app:create_app()"`
4. Add env vars `AES_KEY` and `CAPABILITY_KEY`, each from
   `python -c "import secrets; print(secrets.token_hex(32))"`

## Limitations
- Pattern detection can be bypassed or give false positives; parameterized queries are the real defence.
- No login rate limiting.
- SQLite on a free host may reset on restart; use a hosted database for permanent data.
