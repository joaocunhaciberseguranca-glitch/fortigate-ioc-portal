def test_login_template_fetch_and_csrf(portal):
    response = portal.app.test_client().get('/login')
    assert response.status_code == 200
    assert b'id="login-form"' in response.data
    assert b'new URLSearchParams(new FormData(form))' in response.data
    assert b"credentials: 'same-origin'" in response.data
    assert "'unsafe-inline'" not in response.headers['Content-Security-Policy']


def test_null_origin_is_still_rejected(portal):
    client = portal.app.test_client()
    client.get('/login')
    with client.session_transaction() as sess:
        token = sess['csrf_token']
    response = client.post('/login', data={'csrf_token': token, 'username': 'nobody', 'password': 'wrong'},
                           headers={'Origin': 'null', 'Sec-Fetch-Site': 'same-origin'})
    assert response.status_code == 400


def test_valid_origin_reaches_authentication(portal):
    client = portal.app.test_client()
    client.get('/login')
    with client.session_transaction() as sess:
        token = sess['csrf_token']
    response = client.post('/login', data={'csrf_token': token, 'username': 'nobody', 'password': 'wrong'},
                           headers={'Origin': 'http://localhost', 'Sec-Fetch-Site': 'same-origin'},
                           base_url='http://localhost')
    assert response.status_code == 401
