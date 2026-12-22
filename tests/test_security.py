import time
import pyotp
from werkzeug.security import check_password_hash, generate_password_hash


def test_sqli_login_not_successful(portal):
    c = portal.app.test_client()
    c.get("/login")
    with c.session_transaction() as sess:
        csrf = sess["csrf_token"]
    r = c.post(
        "/login",
        data={"csrf_token": csrf, "username": "admin' OR 1=1 --", "password": "wrong"},
        headers={"Origin": "http://localhost"},
    )
    assert r.status_code == 401
    with portal.db() as conn:
        assert conn.execute(
            "SELECT COUNT(*) FROM users WHERE username=?", ("admin' OR 1=1 --",)
        ).fetchone()[0] == 0
        assert conn.execute(
            "SELECT COUNT(*) FROM audit_events WHERE action='login_sucesso'"
        ).fetchone()[0] == 0


def test_csrf_required(portal):
    c = portal.app.test_client()
    r = c.post("/login", data={"username": "admin", "password": "wrong"})
    assert r.status_code == 400


def test_change_password_flow_with_origin(portal):
    username = "pw_flow_test"
    old_pw = "InitialPass#2026!"
    new_pw = "UpdatedPass#2026!"
    with portal.db() as conn:
        conn.execute(
            "INSERT OR IGNORE INTO users(username, password_hash, role, active, must_change_password, totp_enabled) "
            "VALUES (?, ?, 'operador', 1, 1, 0)",
            (username, generate_password_hash(old_pw)),
        )
    c = portal.app.test_client()
    c.get("/login")
    with c.session_transaction() as sess:
        csrf = sess["csrf_token"]
    r_login = c.post(
        "/login",
        data={"csrf_token": csrf, "username": username, "password": old_pw},
        headers={"Origin": "http://localhost"},
    )
    assert r_login.status_code == 302

    with c.session_transaction() as sess:
        csrf_after = sess["csrf_token"]

    r_pw = c.post(
        "/change_password",
        data={
            "csrf_token": csrf_after,
            "current_password": old_pw,
            "new_password": new_pw,
            "confirm_password": new_pw,
        },
        headers={"Origin": "http://localhost"},
        follow_redirects=False,
    )
    assert r_pw.status_code == 302

    with portal.db() as conn:
        row = conn.execute(
            "SELECT password_hash, must_change_password FROM users WHERE username=?",
            (username,),
        ).fetchone()
    assert row["must_change_password"] == 0
    assert check_password_hash(row["password_hash"], new_pw)


def test_mfa_secret_not_in_cookie_session(portal):
    username = "mfa_isolated_test"
    password = "IndependentPass#2026!"
    with portal.db() as conn:
        conn.execute(
            "INSERT OR IGNORE INTO users(username, password_hash, role, active, must_change_password, totp_enabled) "
            "VALUES (?, ?, 'leitor', 1, 0, 0)",
            (username, generate_password_hash(password)),
        )
    c = portal.app.test_client()
    c.get("/login")
    with c.session_transaction() as sess:
        csrf = sess["csrf_token"]
    response = c.post(
        "/login",
        data={"csrf_token": csrf, "username": username, "password": password},
        headers={"Origin": "http://localhost"},
    )
    assert response.status_code == 302
    r = c.get("/mfa_setup")
    assert r.status_code == 200
    with c.session_transaction() as sess:
        assert "mfa_pendente" not in sess
    with portal.db() as conn:
        row = conn.execute("SELECT secret_enc FROM mfa_pending LIMIT 1").fetchone()
    assert row is not None
    assert pyotp.TOTP(portal.decifrar(row["secret_enc"])).now().isdigit()


def test_rate_limit_persists_in_database(portal):
    key = "pytest:" + str(time.time_ns())
    limiter = portal.LimitadorTentativas(2, 60)
    limiter.falha(key)
    limiter.falha(key)
    assert portal.LimitadorTentativas(2, 60).bloqueado(key)
    limiter.limpar(key)
    assert not portal.LimitadorTentativas(2, 60).bloqueado(key)


def test_live_sync_default_disabled(portal):
    assert portal.DEMO_MODE is True
    assert portal.ENABLE_LIVE_SYNC is False


def test_audit_tampering_detected(portal):
    with portal.app.test_request_context("/"):
        portal.registar_auditoria("test_audit")
    ok, _, _ = portal.verificar_cadeia_auditoria()
    assert ok
    with portal.db() as conn:
        conn.execute(
            "UPDATE audit_events SET details='tampered' WHERE id=(SELECT MAX(id) FROM audit_events)"
        )
    ok, _, _ = portal.verificar_cadeia_auditoria()
    assert not ok