import time
import re
import pyotp
import pytest


def _client_as(portal, role='leitor'):
    from werkzeug.security import generate_password_hash
    name = 'regression_' + role
    with portal.db() as conn:
        conn.execute("INSERT OR IGNORE INTO users(username,password_hash,role,active,must_change_password,totp_enabled) VALUES (?,?,?,1,0,1)",
                     (name, generate_password_hash('ExamplePass#2026'), role))
        u = conn.execute('SELECT id,token_version FROM users WHERE username=?', (name,)).fetchone()
    c = portal.app.test_client()
    with c.session_transaction() as sess:
        sess.update(logged_in=True, uid=u['id'], tv=u['token_version'], login_ts=time.time(), csrf_token='test-csrf')
    return c, u


def test_xss_escaped_and_csp(portal):
    c, _ = _client_as(portal, 'admin')
    payload = '<script>alert(123)</script>'
    with portal.db() as conn:
        conn.execute('INSERT INTO iocs (value,type,source,obj_name) VALUES (?,?,?,?)', ('xss.example', 'DOMAIN', payload, 'TEST_XSS'))
    r = c.get('/')
    assert r.status_code == 200
    assert payload.encode() not in r.data
    assert b'&lt;script&gt;' in r.data
    csp = r.headers['Content-Security-Policy']
    assert "'unsafe-inline'" not in csp
    assert re.search(r"script-src 'self' 'nonce-[^']+'", csp)


def test_idor_reader_cannot_delete(portal):
    c, _ = _client_as(portal, 'leitor')
    with portal.db() as conn:
        conn.execute("INSERT INTO iocs(value,type,source,obj_name) VALUES ('idor.example','DOMAIN','test','TEST_IDOR')")
        iid = conn.execute("SELECT id FROM iocs WHERE value='idor.example'").fetchone()['id']
    r = c.post(f'/delete/{iid}', data={'csrf_token':'test-csrf'})
    assert r.status_code == 403
    with portal.db() as conn:
        assert conn.execute('SELECT id FROM iocs WHERE id=?',(iid,)).fetchone() is not None


@pytest.mark.parametrize('host', ['127.0.0.1', '169.254.169.254', 'localhost', '0.0.0.0'])
def test_ssrf_rejects_special_destinations(portal, host):
    _, error = portal.validar_destino_fortigate(host)
    assert error is not None


def test_revoked_session_denied(portal):
    c, u = _client_as(portal, 'operador')
    assert c.get('/').status_code == 200
    with portal.db() as conn:
        conn.execute('UPDATE users SET token_version=token_version+1 WHERE id=?',(u['id'],))
    r = c.get('/export')
    assert r.status_code == 302
    assert '/login' in r.headers['Location']


def test_totp_replay_rejected(portal):
    secret = pyotp.random_base32()
    code = pyotp.TOTP(secret).now()
    step = int(time.time()) // 30
    assert portal.verificar_totp(secret, code, step - 1) == step
    assert portal.verificar_totp(secret, code, step) is None


def test_blocked_login_is_audited(portal):
    from werkzeug.security import generate_password_hash
    with portal.db() as conn:
        conn.execute("UPDATE users SET locked_until=?,password_hash=? WHERE username='admin'",
                     (time.time()+300,generate_password_hash('SecureExample#2026!')))
        before = conn.execute("SELECT COUNT(*) FROM audit_events WHERE action='login_falhado'").fetchone()[0]
    c = portal.app.test_client()
    c.get('/login')
    with c.session_transaction() as sess:
        csrf = sess['csrf_token']
    assert c.post('/login',data={'csrf_token':csrf,'username':'admin','password':'SecureExample#2026!'}).status_code == 401
    with portal.db() as conn:
        after = conn.execute("SELECT COUNT(*) FROM audit_events WHERE action='login_falhado'").fetchone()[0]
    assert after == before + 1


def test_real_sync_disabled_at_endpoint(portal, monkeypatch):
    c, _ = _client_as(portal, 'operador')
    monkeypatch.setattr(portal, 'DEMO_MODE', False)
    monkeypatch.setattr(portal, 'ENABLE_LIVE_SYNC', False)
    try:
        r = c.post('/sync', data={'csrf_token':'test-csrf','host':'192.0.2.10',
                                  'user':'test','password':'test','vdom':'root',
                                  'group_name':'GRP_TEST','policy_name':'POL_TEST','verify_ssl':'1'})
        assert r.status_code == 403
        assert 'Sincronização real desativada'.encode() in r.data
    finally:
        monkeypatch.undo()
