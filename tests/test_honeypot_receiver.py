import copy
import hashlib
import http.client
import json
from pathlib import Path
import secrets
import sqlite3
import threading
from concurrent.futures import ThreadPoolExecutor
from http.server import ThreadingHTTPServer
from types import SimpleNamespace

import pytest

import honeypot_receiver as module
from honeypot_receiver import HoneypotReceiver, ReceiverError, canonical, INGEST_PATH
from portable_secops import PortableSecOpsHandler


def event(sequence=1):
    return {'schema_version': 1, 'event': 'ids-alert', 'sequence': sequence,
            'generated_utc': '2026-12-21T00:00:00Z', 'interface': 'wlan0',
            'alert': {'signature_id': 2002157, 'severity': 1, 'signature': '<script>not HTML</script>',
                      'category': 'test', 'action': 'allowed', 'timestamp': '2026-12-21T00:00:00Z',
                      'proto': 'TCP', 'src_ip': '192.0.2.1', 'dest_ip': '198.51.100.2',
                      'src_port': 12345, 'dest_port': 80},
            'source': {'forwarder_id': '12345678-1234-1234-1234-123456789abc',
                       'device': 1, 'inode': 2, 'offset': sequence * 100, 'line_sha256': 'a' * 64}}


def envelope(value):
    key = hashlib.sha256(canonical(value)).hexdigest()
    return canonical({'schema_version': 1, 'source': 'meercata', 'event_id': key, 'event': value}), key


@pytest.fixture
def receiver(tmp_path):
    value = HoneypotReceiver(tmp_path / 'private')
    token = secrets.token_urlsafe(32)
    value.provision('test-sensor', 'wlan0', token)
    return value, 'Bearer ' + token


def test_unconfigured_receiver_has_no_state_side_effects(tmp_path):
    value = HoneypotReceiver(tmp_path / 'absent')
    assert value.snapshot()['configured'] is False
    assert not value.root.exists()


def test_durable_acceptance_survives_receiver_restart_and_duplicate(receiver):
    value, auth = receiver
    raw, key = envelope(event())
    assert value.accept(raw, auth, key)['duplicate'] is False
    reopened = HoneypotReceiver(value.root)
    assert reopened.accept(raw, auth, key)['duplicate'] is True
    snapshot = reopened.snapshot()
    assert snapshot['total'] == 1 and snapshot['events'][0]['event'] == event()
    assert snapshot['sensors'][0]['lastHealth'] is None
    assert value.root.stat().st_mode & 0o777 == 0o700
    assert value.database.stat().st_mode & 0o777 == 0o600
    assert auth[7:] not in value.settings.read_text()


def test_concurrent_duplicate_acceptance_is_one_durable_row(receiver):
    value, auth = receiver
    raw, key = envelope(event())
    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(lambda _: value.accept(raw, auth, key), range(24)))
    assert sum(not r['duplicate'] for r in results) == 1
    assert value.snapshot()['total'] == 1


@pytest.mark.parametrize('authorization', ['', 'Bearer wrong', 'Basic abc', 'Bearer ' + 'a' * 43])
def test_authentication_failure_creates_no_database(receiver, authorization):
    value, _ = receiver
    raw, key = envelope(event())
    with pytest.raises(ReceiverError) as error: value.accept(raw, authorization, key)
    assert error.value.status == 401
    assert not value.database.exists()


@pytest.mark.parametrize('mutation', ['hash', 'header', 'extra', 'interface', 'address', 'uuid', 'version', 'payload'])
def test_invalid_content_cannot_be_acknowledged(receiver, mutation):
    value, auth = receiver
    item = event()
    if mutation == 'extra': item['unbounded_data'] = 'not allowed'
    if mutation == 'interface': item['interface'] = 'eth0'
    if mutation == 'address': item['alert']['src_ip'] = 'invalid address'
    if mutation == 'uuid': item['source']['forwarder_id'] = 'invalid uuid'
    if mutation == 'version': item['schema_version'] = True
    if mutation == 'payload': item['alert']['payload'] = 'not exported by Meercata'
    raw, key = envelope(item)
    if mutation == 'hash':
        body = json.loads(raw); body['event']['sequence'] = 999; raw = canonical(body)
    if mutation == 'header': key = 'b' * 64
    with pytest.raises(ReceiverError) as error: value.accept(raw, auth, key)
    assert error.value.status == 422
    assert not value.database.exists()


@pytest.mark.parametrize('raw', [b'{"x":1,"x":2}', b'{"x":NaN}', b'\xff', b'{'])
def test_ambiguous_or_invalid_json_is_rejected(receiver, raw):
    value, auth = receiver
    with pytest.raises(ReceiverError) as error: value.accept(raw, auth, 'a' * 64)
    assert error.value.status == 400


def test_capacity_preserves_accepted_duplicates_and_rejects_new_data(receiver):
    value, auth = receiver
    value.maximum_events = 1
    raw, key = envelope(event()); value.accept(raw, auth, key)
    assert value.accept(raw, auth, key)['duplicate'] is True
    raw, key = envelope(event(2))
    with pytest.raises(ReceiverError) as error: value.accept(raw, auth, key)
    assert error.value.status == 503 and value.snapshot()['total'] == 1


def test_database_page_limit_does_not_acknowledge_an_uncommitted_event(receiver, monkeypatch):
    value, auth = receiver
    monkeypatch.setattr(module, 'MAX_DB_PAGES', 5)
    accepted = 0
    for sequence in range(1, 100):
        raw, key = envelope(event(sequence))
        try: value.accept(raw, auth, key); accepted += 1
        except sqlite3.OperationalError: break
    else: pytest.fail('page limit did not constrain storage')
    assert value.snapshot()['total'] == accepted


def test_symlinked_database_and_public_settings_are_refused(receiver, tmp_path):
    value, auth = receiver
    outside = tmp_path / 'outside'; outside.write_text('preserve')
    value.database.symlink_to(outside)
    raw, key = envelope(event())
    with pytest.raises(OSError): value.accept(raw, auth, key)
    assert outside.read_text() == 'preserve'
    value.database.unlink(); value.settings.chmod(0o644)
    with pytest.raises(OSError): value.accept(raw, auth, key)


def test_filter_pagination_and_sensor_namespaces(receiver):
    value, auth = receiver
    for seq in range(1, 5):
        raw, key = envelope(event(seq)); value.accept(raw, auth, key)
    token = secrets.token_urlsafe(32); value.provision('second', 'wlan0', token)
    raw, key = envelope(event(1)); value.accept(raw, 'Bearer ' + token, key)
    first = value.snapshot(sensor='test-sensor', limit='2')
    second = value.snapshot(sensor='test-sensor', limit='2', before=first['nextBefore'])
    assert len(first['events']) == len(second['events']) == 2
    assert not {r['id'] for r in first['events']} & {r['id'] for r in second['events']}
    assert value.snapshot(sensor='second')['total'] == 5
    assert len(value.snapshot(sensor='second')['events']) == 1


def health_event(sequence=1, timestamp='2026-12-21T00:00:00Z', status='healthy'):
    state = {'schema_version': 1, 'sequence': sequence, 'mode': 'ids', 'status': status,
             'exit_code': 0 if status == 'healthy' else 2, 'fingerprint': 'b' * 64,
             'opened_utc': timestamp, 'last_transition_utc': timestamp,
             'last_observed_utc': timestamp, 'consecutive_observations': 1,
             'health_report_sha256': 'c' * 64}
    return {'schema_version': 1, 'event': 'health-transition', 'sequence': sequence,
            'reason': 'baseline', 'generated_utc': timestamp, 'generated_local': timestamp,
            'previous': None, 'current': {'status': status, 'fingerprint': 'b' * 64},
            'affected_checks': [], 'health_report_sha256': 'c' * 64, 'state_after': state}


def test_latest_reported_health_is_not_overwritten_by_a_delayed_older_event(receiver):
    value, auth = receiver
    newer = health_event(2, '2026-12-21T00:02:00Z', 'critical')
    older = health_event()
    for item in [newer, older]:
        raw, key = envelope(item); value.accept(raw, auth, key)
    latest = value.snapshot()['sensors'][0]['lastHealth']
    assert latest['status'] == 'critical' and latest['generated'] == newer['generated_utc']


@pytest.mark.parametrize('field', ['sequence', 'current', 'hash', 'previous', 'generated_utc'])
def test_inconsistent_health_transition_is_refused(receiver, field):
    value, auth = receiver
    item = health_event()
    if field == 'sequence': item['state_after']['sequence'] = 2
    if field == 'current': item['current']['status'] = 'critical'
    if field == 'hash': item['health_report_sha256'] = 'd' * 64
    if field == 'previous': item['previous'] = copy.deepcopy(item['current'])
    if field == 'generated_utc': item['generated_utc'] = 'not a timestamp'
    raw, key = envelope(item)
    with pytest.raises(ReceiverError) as error: value.accept(raw, auth, key)
    assert error.value.status == 422


@pytest.fixture
def portal(receiver, tmp_path):
    value, auth = receiver
    class Handler(PortableSecOpsHandler):
        def log_message(self, *args): pass
    server = ThreadingHTTPServer(('127.0.0.1', 0), lambda *a, **k: Handler(*a, directory=str(tmp_path), **k))
    server.honeypot = value
    server.admin_auth = SimpleNamespace(session=lambda token: {'expiresAt': 1} if token == 'test-session' else None)
    thread = threading.Thread(target=server.serve_forever, daemon=True); thread.start()
    try: yield server, auth
    finally: server.shutdown(); server.server_close(); thread.join()


def request(portal, method='POST', *, extra=None, raw=None, path=INGEST_PATH):
    server, auth = portal
    default, key = envelope(event())
    headers = {'Authorization': auth, 'Idempotency-Key': key,
               'Content-Type': 'application/json', 'X-Forwarded-Proto': 'https'}
    headers.update(extra or {})
    headers = {key: value for key, value in headers.items() if value is not None}
    connection = http.client.HTTPConnection('127.0.0.1', server.server_port, timeout=8)
    connection.request(method, path, body=default if raw is None else raw, headers=headers)
    response = connection.getresponse(); body = response.read(); status = response.status; connection.close()
    return status, body


def test_proxy_ingestion_is_durable_and_browser_read_requires_own_session(portal):
    assert request(portal)[0] == 200
    assert request(portal, 'GET')[0] == 401  # Sensor token grants no browser read access.
    status, body = request(portal, 'GET', raw=b'', extra={'Cookie': '__Host-secops-admin=test-session'})
    assert status == 200 and len(json.loads(body)['events']) == 1
    assert portal[1][7:].encode() not in body


@pytest.mark.parametrize('extra,expected', [
    ({'X-Forwarded-Proto': 'http'}, 403),
    ({'Authorization': 'Bearer ' + 'x' * 43}, 401),
    ({'Content-Type': 'text/plain'}, 415),
    ({'Content-Length': str(module.MAX_BODY + 1)}, 413),
    ({'Transfer-Encoding': 'chunked'}, 400),
    ({'Content-Encoding': 'gzip'}, 400),
])
def test_http_rejects_invalid_transport_or_framing_before_acceptance(portal, extra, expected):
    assert request(portal, extra=extra)[0] == expected
    assert not portal[0].honeypot.database.exists()


def test_read_is_same_site_and_data_files_are_not_served(portal):
    assert request(portal, 'GET', extra={'Cookie': '__Host-secops-admin=test-session', 'Sec-Fetch-Site': 'cross-site'})[0] == 403
    assert request(portal, 'GET', path='/.local/state/secops/honeypot/events.sqlite3')[0] == 404
    assert request(portal, 'GET', raw=b'', path=INGEST_PATH + '?limit=1000', extra={'Cookie': '__Host-secops-admin=test-session'})[0] == 400


def test_untrusted_peer_cannot_assert_https_using_forwarded_header():
    handler = PortableSecOpsHandler.__new__(PortableSecOpsHandler)
    handler.client_address = ('192.0.2.4', 1234)
    handler.headers = {'X-Forwarded-Proto': 'https'}
    assert handler.request_scheme() == 'http'
