# FortiGate IoC Management Portal

Hardened Python/Flask portal for managing Indicators of Compromise (IoCs) and synchronizing blocklists with Fortinet FortiGate firewalls — built with a **safe-by-default demo mode**, SQLite persistence, tamper-evident audit logging, and automated security testing.

> **Security notice:** `DEMO_MODE=true` and `ENABLE_LIVE_SYNC=false` are the defaults. Demo mode never contacts a firewall. Live synchronization modifies firewall objects, groups, and policies and must only be used in an explicitly authorized lab after configuration review and backup. This project is an educational/portfolio artifact and is **not certified for production**.

## Key Security Controls
- **Authentication & MFA:** Salted password hashing (Werkzeug), forced initial password change, TOTP MFA (pending secrets encrypted in SQLite via Fernet with 10-minute expiry), replay protection, and account lockout + SQLite-backed rate limiting.
- **Session & Request Hardening:** CSRF token validation, Origin/Fetch Metadata checks, `fetch()`-based login flow, restrictive Content Security Policy (CSP), and session revocation via `token_version`.
- **SSRF & TLS Protection (Live Sync):** Explicit host allowlist (`FORTIGATE_ALLOWED_HOSTS`), literal IPv4 enforcement in live mode (mitigating DNS rebinding), mandatory TLS verification (`FORTIGATE_CA_BUNDLE`), and explicit typed confirmation (`SINCRONIZAR`).
- **Tamper-Evident Audit Logging:** HMAC-chained audit log (`audit.log`) with optional external anchor export (`exportar_ancora_auditoria()`) and verification (`AUDIT_ANCHOR_FILE`).
- **Automated Verification:** Regression and security test suites (`pytest`), static analysis (`bandit`), and dependency auditing (`pip-audit`).

## Quick Start (Demo Mode)

### Linux / macOS
```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements-dev.txt
export FLASK_COOKIE_SECURE=false
export DEMO_MODE=true
python app.py
```

### Windows (PowerShell)
```powershell
py -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install -r requirements-dev.txt
$env:FLASK_COOKIE_SECURE = "false"
$env:DEMO_MODE = "true"
python app.py
```

Open `http://127.0.0.1:5000`. On first startup, the default user is `admin` and a temporary password is printed once to the terminal (unless `ADMIN_PASSWORD` is set). Change the password and configure TOTP MFA.

## Testing & Security Checks
```bash
python -m pytest -v
bandit -r app.py
pip-audit -r requirements.txt
```

`tests/conftest.py` isolates each test run in a temporary SQLite database and closes rotating log handlers cleanly on teardown (Windows-safe).

## Live Sync Configuration (Authorized Lab Only)
Live synchronization is disabled by default. To test against an authorized lab FortiGate:
- Set `DEMO_MODE=false`
- Set `ENABLE_LIVE_SYNC=true`
- Set `FORTIGATE_ALLOWED_HOSTS=192.0.2.10:443` (replace with the authorized lab IPv4 address)
- Configure a valid TLS certificate (and `FORTIGATE_CA_BUNDLE` if using a private CA)
- Never disable TLS verification

## Audit Anchor Export
The HMAC chain detects in-place tampering; pair it with an externally stored anchor to detect full-history replacement:
```bash
python -c "import app; print(app.exportar_ancora_auditoria(), end='')" > anchor.txt
```
Store `anchor.txt` in immutable external storage and point `AUDIT_ANCHOR_FILE` to a read-only copy.

## Known Limitations
- Rate limiting uses local SQLite (for multi-host deployments, use centralized Redis).
- Live-sync concurrency lock is per-process (use a distributed lock with multiple workers).
- Direct dependencies are pinned in `requirements.txt`; generate a full hash-locked lockfile before production use.

---

### Resumo (PT-PT)
Portal Python/Flask endurecido para gestão de Indicadores de Compromisso (IoCs) e sincronização com firewalls Fortinet FortiGate, com **modo de demonstração seguro por defeito** (`DEMO_MODE=true`), persistência SQLite, autenticação com MFA TOTP, proteção CSRF/XSS/CSP/SSRF, cadeia de auditoria HMAC e testes automatizados (`pytest`, `bandit`, `pip-audit`).

> **Nota:** Repositório anonimizado para fins de portfólio e demonstração. Não contém chaves, bases de dados, logs ou dados de qualquer entidade real.
