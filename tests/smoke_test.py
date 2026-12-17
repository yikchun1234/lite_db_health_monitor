import os
import re
import sys
from types import SimpleNamespace

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import app
from adapters import ADAPTERS


def check(condition, message):
    if not condition:
        raise AssertionError(message)


c = app.app.test_client()
resp = c.get('/')
check(resp.status_code == 200, 'GET / failed')
html = resp.get_data(as_text=True)
match = re.search(r'name="csrf-token" content="([^"]+)"', html)
check(match is not None, 'CSRF token missing')
token = match.group(1)
headers = {'X-CSRF-Token': token}

check(c.post('/api/login', json={'username': 'x', 'password': 'y'}).status_code == 403, 'CSRF not enforced')
check(c.post('/api/login', json={'username': 'x', 'password': 'y'}, headers=headers).status_code == 401, 'bad login accepted')
check(c.post('/api/login', json={'username': app.ADMIN_USERNAME, 'password': app.ADMIN_PASSWORD}, headers=headers).status_code == 200, 'login failed')
check(c.get('/api/servers/detail').status_code == 400, 'server detail guard missing')
check(c.get('/api/metrics?server=__none__').status_code == 404, 'metrics guard missing')
check(c.post('/api/servers/test', json={'type': 'oracle', 'host': 'x', 'user': 'u', 'password': 'p'}, headers=headers).status_code == 400, 'oracle service guard missing')

check({'mysql', 'mariadb', 'postgresql', 'oracle'}.issubset(set(ADAPTERS)), 'adapter registry incomplete')
check('***' in app.redact_detail('PWD=secret;'), 'audit redaction failed')

fake = SimpleNamespace(host='127.0.0.1', port='5432', user='readonly', service_name='testdb')
check(ADAPTERS['postgresql'].connect_url(fake, 'x').get_backend_name() == 'postgresql', 'postgres URL failed')
fake.port = '1521'
check(ADAPTERS['oracle'].connect_url(fake, 'x').get_backend_name() == 'oracle', 'oracle URL failed')
check(ADAPTERS['mariadb'].connect_url(fake, 'x').get_backend_name() == 'mysql', 'mariadb URL failed')

print('smoke ok')
