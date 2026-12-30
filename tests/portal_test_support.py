"""Authenticated clients for existing API functionality tests."""
import tempfile

from admin_auth import AdminAuth


def sign_in_client(case, server, connection):
    temporary = tempfile.TemporaryDirectory(prefix='secops-test-auth-')
    case.addCleanup(temporary.cleanup)
    server.admin_auth = AdminAuth(temporary.name)
    server.admin_auth.set_password('fixture-portal-password-12345')
    token, _ = server.admin_auth.login('fixture-portal-password-12345', 'fixture')
    original = connection.request

    def request(method, url, body=None, headers=None, **kwargs):
        original(method, url, body=body,
                 headers={'Cookie': 'secops-admin-local='+token, **(headers or {})}, **kwargs)
    connection.request = request
