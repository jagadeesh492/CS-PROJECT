# Secure Login System with Multi-Factor Authentication (MFA)

A working Flask application demonstrating password hashing, TOTP multi-factor authentication
(Google / Microsoft Authenticator), single-use recovery codes, account lockout, rate limiting,
CSRF protection, activity monitoring and user/admin dashboards. SQLite database, no dummy auth data.

## Project structure

```
secure-mfa-system/
├── app.py                 # app factory, error handlers, CLI (init-db, create-admin)
├── config.py              # development / production / testing settings (secrets from env)
├── extensions.py          # db, login manager, CSRF, rate limiter instances
├── forms.py               # Flask-WTF forms + server-side validation
├── generate_keys.py       # creates .env with random SECRET_KEY and MFA_ENCRYPTION_KEY
├── requirements.txt  .env.example  .gitignore
├── database/models.py     # User, LoginActivity, RecoveryCode
├── routes/                # auth.py  mfa.py  dashboard.py  profile.py  admin.py
├── security/utils.py      # encryption, TOTP, recovery codes, password policy, headers, admin guard
├── templates/             # 12 pages + macros + errors/
├── static/                # css/style.css  js/main.js  images/
└── tests/                 # pytest suite (Flask test client)
```

## Setup on Windows (VS Code terminal, PowerShell)

```powershell
cd secure-mfa-system
python -m venv venv
venv\Scripts\Activate.ps1          # if blocked: Set-ExecutionPolicy -Scope Process Bypass
pip install -r requirements.txt
python generate_keys.py            # creates .env with random secrets
flask --app app init-db            # creates instance\secure_mfa.db
flask --app app create-admin       # prompts for name, username, email, password (hidden)
python app.py                      # open http://127.0.0.1:5000
```

Command Prompt: activate with `venv\Scripts\activate.bat`. The pages load Bootstrap, Bootstrap Icons,
Chart.js and Google Fonts from CDNs, so the browser needs internet access.

### Using MFA
1. Register, sign in, open **Security** and choose **Enable MFA** (asks for your password).
2. Scan the QR code with Google Authenticator or Microsoft Authenticator (or type the key), then enter the 6-digit code.
3. Save the 10 recovery codes shown once. From now on login asks for a code after the password.

## Running the tests

```powershell
python -m pytest -v
```

Covers registration, duplicates, weak passwords, hashing, valid/invalid login, lockout, rate limiting,
MFA setup, valid/invalid/replayed OTP, recovery-code single use and regeneration, MFA disable,
admin/user separation, CSRF, session invalidation and fixation, cookie flags, headers, XSS escaping.
Tests use an in-memory database and throw-away keys, and control the clock so OTP checks are deterministic.

## Security features

| Feature | Implementation |
|---|---|
| Password hashing | Werkzeug `generate_password_hash` (scrypt, per-user salt). Plaintext is never stored or logged. |
| Password policy | 12+ chars, upper, lower, digit, symbol, no common patterns, no username/email; enforced on the server (the JS meter is only a hint). |
| TOTP MFA | PyOTP, per-user random base32 secret, +/-1 step tolerance, constant-time compare, and **replay protection** (`last_totp_step`). |
| Encrypted MFA secrets | `cryptography` Fernet (AES-128-CBC + HMAC). Key lives in `MFA_ENCRYPTION_KEY`, never in the database or code. |
| Key management | Keys are read from the environment. For rotation put the new key first: `MFA_ENCRYPTION_KEY=newkey,oldkey` (MultiFernet decrypts with any, encrypts with the first). Back up the key: losing it makes stored secrets unreadable. |
| Recovery codes | 10 random codes (about 50 bits each), stored only as HMAC-SHA256 hashes, shown once, marked used with an atomic UPDATE. Regeneration invalidates the old set. |
| Lockout | 5 failures (password or OTP) lock the account for 15 minutes; the locked state returns the same generic message. |
| Rate limiting | Flask-Limiter: 10 login POSTs/min, 10 OTP POSTs/min, 10 registrations/hour per IP. |
| No account enumeration | One message for unknown user, wrong password, locked or disabled; a dummy hash check equalises timing. |
| Sessions | HttpOnly, SameSite=Lax cookies (Secure in production), 30-minute lifetime, Flask-Login `strong` protection, session cleared at login (fixation), per-user `session_nonce` checked on every request. |
| Logout / invalidation | Logout, password change, MFA disable and admin disable rotate the nonce, so stolen cookies stop working. |
| CSRF | Flask-WTF `CSRFProtect` on every POST, including logout and admin actions. |
| SQL injection | SQLAlchemy ORM only, no string-built SQL. |
| XSS | Jinja autoescaping, no `|safe`, strict Content-Security-Policy (no inline scripts or styles). |
| Other headers | X-Frame-Options, nosniff, Referrer-Policy, Permissions-Policy, no-store caching, HSTS in production. |
| Open redirects | `next` accepted only as a same-site relative path. |
| Re-authentication | Enabling/disabling MFA, regenerating codes and changing the password require the current password; failures count toward lockout. |
| Auditing | Every login attempt stores user id, time, IP, user agent, result and method; account events are stored as `security` rows. Secrets and codes are never logged. |
| Roles | `admin_required` blocks non-admins (403, logged). Admins are created only through the CLI. |

## Production notes
Set `APP_ENV=production`, serve over HTTPS (e.g. gunicorn/waitress behind a TLS proxy), set `TRUSTED_PROXY_COUNT`
to the number of proxies, and use a shared rate-limit store (`RATELIMIT_STORAGE_URI=redis://...`).
Add Subresource Integrity hashes to the CDN tags or self-host the libraries if you need stricter supply-chain control.

## Common errors

| Error | Fix |
|---|---|
| `ConfigError: Environment variable SECRET_KEY is not set` | Run `python generate_keys.py` (or copy `.env.example` to `.env`). |
| `.env already exists` | Intended: new keys would break stored MFA secrets. Delete `.env` and the database only for a fresh start. |
| `ModuleNotFoundError` | Activate the venv, then `pip install -r requirements.txt`. |
| `Activate.ps1 cannot be loaded` | `Set-ExecutionPolicy -Scope Process Bypass`, then activate again. |
| "That code is not valid" at MFA | Turn on automatic date/time on the phone and the PC; enter a fresh code (a code can be used only once). |
| `no such column` / table errors after pulling changes | Delete `instance\secure_mfa.db` and run `flask --app app init-db` (there are no migrations in this demo). |
| Page looks unstyled | The CDN assets are blocked or you are offline. |
| Locked out during testing | Wait 15 minutes, or sign in as admin and press **Unlock**. |
| MFA secret cannot be decrypted (logged) | `MFA_ENCRYPTION_KEY` changed. Restore the old key (use `new,old`) or ask an admin to **Reset MFA**. |
| Lost authenticator and recovery codes | An admin uses **Reset MFA** on the account. |
