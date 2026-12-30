from datetime import datetime, timedelta, timezone
import json
from urllib.parse import urlencode

import pytest

from honeypot_heatmap import HEATMAP_PATH, alert_time, priority_heatmap
from honeypot_receiver import HoneypotReceiver, ReceiverError
from test_honeypot_receiver import event, envelope, health_event, receiver, portal, request


NOW = datetime(2026, 12, 21, 12, 30, tzinfo=timezone.utc)


def accept(receiver, sequence, timestamp=None, priority=1, authorization=None):
    value, auth = receiver
    item = event(sequence)
    item['alert']['timestamp'] = timestamp or NOW.isoformat()
    item['alert']['severity'] = priority
    raw, key = envelope(item)
    value.accept(raw, authorization or auth, key)
    return raw, key


def test_unconfigured_and_configured_empty_are_distinct(tmp_path, receiver):
    missing = HoneypotReceiver(tmp_path / 'missing')
    result = priority_heatmap(missing, now=NOW)
    assert result['configured'] is False and result['total'] == 0
    assert not missing.root.exists()
    result = priority_heatmap(receiver[0], now=NOW)
    assert result['configured'] is True and result['total'] == result['maximum'] == 0
    assert len(result['buckets']) == 24
    assert all(row['counts'] == [0] * 24 for row in result['rows'])


def test_full_history_counts_and_popup_pagination_do_not_sample_the_latest_fifty(receiver):
    for sequence in range(1, 66):
        accept(receiver, sequence)
    raw, key = accept(receiver, 65)
    assert receiver[0].accept(raw, receiver[1], key)['duplicate'] is True
    first = priority_heatmap(receiver[0], priority='1', bucket='23', now=NOW)
    assert first['total'] == first['maximum'] == first['rows'][0]['total'] == 65
    assert first['rows'][0]['counts'][-1] == 65
    assert first['selection']['total'] == 65
    assert len(first['selection']['events']) == 50
    second = priority_heatmap(receiver[0], priority='1', bucket='23',
                              before=first['selection']['nextBefore'], now=NOW)
    assert second['total'] == second['selection']['total'] == 65
    assert len(second['selection']['events']) == 15
    assert second['selection']['nextBefore'] is None
    assert not ({item['id'] for item in first['selection']['events']}
                & {item['id'] for item in second['selection']['events']})


def test_counts_use_original_detection_time_with_timezone_offsets(receiver):
    # Forwarder-generated time is midnight UTC; arrival is real wall-clock time.
    for sequence, stamp in enumerate(['2026-12-21T12:15:00Z', '2026-12-21T20:15:00+08:00',
                                      '2026-12-21T121500+0000'], 1):
        accept(receiver, sequence, stamp)
    result = priority_heatmap(receiver[0], priority='1', now=NOW)
    assert result['rows'][0]['counts'][-1] == 3
    assert sum(result['rows'][0]['counts'][:-1]) == 0
    evidence = result['selection']['events'][0]
    assert evidence['received'] != evidence['event']['alert']['timestamp']
    assert evidence['event']['generated_utc'] == '2026-12-21T00:00:00Z'


def test_myt_day_boundaries_and_partial_bucket(receiver):
    boundary = datetime(2026, 12, 21, 16, 30, tzinfo=timezone.utc)  # Dec 22, 00:30 MYT
    accept(receiver, 1, '2026-12-21T15:59:59Z', priority=2)
    accept(receiver, 2, '2026-12-21T16:00:00Z', priority=2)
    result = priority_heatmap(receiver[0], window='7d', now=boundary)
    assert result['timezone'] == 'Asia/Kuala_Lumpur'
    assert result['rows'][1]['counts'] == [0, 0, 0, 0, 0, 1, 1]
    assert result['buckets'][-1]['start'] == '2026-12-21T16:00:00+00:00'
    assert result['buckets'][-1]['end'] == boundary.isoformat()
    assert [b['partial'] for b in result['buckets']] == [False] * 6 + [True]


def test_window_boundaries_and_unknown_future_times(receiver):
    start = NOW.replace(minute=0) - timedelta(hours=23)
    stamps = [start.isoformat(), (start-timedelta(microseconds=1)).isoformat(),
              NOW.isoformat(), (NOW+timedelta(microseconds=1)).isoformat(),
              'not a timestamp', '2026-12-21T12:00:00']
    for sequence, stamp in enumerate(stamps, 1):
        accept(receiver, sequence, stamp)
    result = priority_heatmap(receiver[0], now=NOW)
    assert result['total'] == 2 and result['futureTime'] == 1 and result['unknownTime'] == 2
    assert result['rows'][0]['counts'][0] == result['rows'][0]['counts'][-1] == 1


def test_p4_and_health_do_not_inflate_priority_activity(receiver):
    accept(receiver, 1, priority=1)
    accept(receiver, 2, priority=2)
    accept(receiver, 3, priority=3)
    accept(receiver, 4, priority=4)
    raw, key = envelope(health_event()); receiver[0].accept(raw, receiver[1], key)
    result = priority_heatmap(receiver[0], now=NOW)
    assert result['total'] == 3
    assert [row['total'] for row in result['rows']] == [1, 1, 1]
    assert receiver[0].snapshot()['total'] == 5


def test_sensor_scope_and_priority_selection_are_independent(receiver):
    value, _ = receiver
    token = 'b' * 43
    value.provision('second-sensor', 'wlan0', token)
    accept(receiver, 1, priority=1)
    accept(receiver, 2, priority=2)
    accept(receiver, 3, priority=3, authorization='Bearer ' + token)
    result = priority_heatmap(value, sensor='second-sensor', priority='3', now=NOW)
    assert result['total'] == result['selection']['total'] == 1
    assert result['sensors'] == ['second-sensor', 'test-sensor']
    assert result['selection']['events'][0]['sensor'] == 'second-sensor'
    assert priority_heatmap(value, priority='2', now=NOW)['total'] == 3
    with pytest.raises(ReceiverError): priority_heatmap(value, sensor='missing', now=NOW)


def test_anchor_keeps_popup_scope_stable_across_hour_rollover(receiver):
    accept(receiver, 1)
    first = priority_heatmap(receiver[0], now=NOW)
    frozen = priority_heatmap(receiver[0], priority='1', bucket='23',
                               anchor=first['generatedAt'], now=NOW+timedelta(hours=2))
    assert frozen['buckets'] == first['buckets']
    assert frozen['selection']['total'] == 1
    with pytest.raises(ReceiverError):
        priority_heatmap(receiver[0], anchor=first['generatedAt'], now=NOW+timedelta(days=32))


@pytest.mark.parametrize('window,size', [('24h', 24), ('7d', 7), ('30d', 30)])
def test_supported_windows(receiver, window, size):
    assert len(priority_heatmap(receiver[0], window=window, now=NOW)['buckets']) == size


@pytest.mark.parametrize('filters', [
    {'sensor': "x' OR 1=1--"}, {'window': '365d'}, {'priority': '4'}, {'priority': 1},
    {'bucket': '0'}, {'priority': '1', 'bucket': '-1'}, {'priority': '1', 'bucket': '24'},
    {'priority': '1', 'window': '7d', 'bucket': '7'}, {'limit': '0'}, {'limit': '101'},
    {'limit': 'abc'}, {'limit': []}, {'before': '1'}, {'priority': '1', 'before': '9223372036854775808'},
    {'priority': '1', 'before': '1;DROP TABLE events'}, {'anchor': 'not a time'},
    {'anchor': '2026-12-21T12:30:00'}, {'anchor': (NOW+timedelta(minutes=2)).isoformat()},
])
def test_invalid_queries_are_rejected_without_collecting_or_executing(receiver, filters):
    with pytest.raises(ReceiverError) as error:
        priority_heatmap(receiver[0], **filters, now=NOW)
    assert error.value.status == 400
    assert not receiver[0].database.exists()


@pytest.mark.parametrize('stamp', [None, 123, '', 'bad', '9999-99-99', '2026-12-21T12:00:00'])
def test_unknown_detection_time_is_not_replaced_with_collection_time(stamp):
    assert alert_time(stamp) is None


def test_heatmap_http_requires_browser_session_and_same_origin(portal):
    assert request(portal, 'GET', path=HEATMAP_PATH, raw=b'')[0] == 401
    headers = {'Cookie': '__Host-secops-admin=test-session'}
    assert request(portal, 'GET', path=HEATMAP_PATH, raw=b'',
                   extra={**headers, 'Sec-Fetch-Site': 'cross-site'})[0] == 403
    assert request(portal, 'GET', path=HEATMAP_PATH, raw=b'',
                   extra={'Cookie': '__Host-secops-admin=expired'})[0] == 401
    status, body = request(portal, 'GET', path=HEATMAP_PATH, raw=b'', extra=headers)
    assert status == 200 and json.loads(body)['configured'] is True
    assert portal[1][7:].encode() not in body
    assert b'token_sha256' not in body


@pytest.mark.parametrize('query', ['window=7d&window=24h', 'unknown=x', 'priority=1&bucket=99',
                                  'limit=101', '&'.join('x='+str(i) for i in range(11))])
def test_http_refuses_duplicate_unknown_and_unbounded_parameters(portal, query):
    assert request(portal, 'GET', path=HEATMAP_PATH+'?'+query, raw=b'',
                   extra={'Cookie': '__Host-secops-admin=test-session'})[0] == 400


def test_http_selection_returns_real_evidence_with_correct_priority_and_sensor(portal):
    value = portal[0].honeypot
    accept((value, portal[1]), 1, datetime.now(timezone.utc).isoformat(), priority=2)
    path = HEATMAP_PATH+'?'+urlencode({'window': '7d', 'sensor': 'test-sensor', 'priority': '2'})
    status, body = request(portal, 'GET', path=path, raw=b'',
                           extra={'Cookie': '__Host-secops-admin=test-session'})
    payload = json.loads(body)
    assert status == 200 and payload['selection']['total'] == 1
    assert payload['selection']['events'][0]['event']['alert']['severity'] == 2


def test_storage_errors_are_safe_and_do_not_expose_internal_paths(portal, monkeypatch):
    def unavailable(): raise OSError('/private/secret/internal-path')
    monkeypatch.setattr(portal[0].honeypot, 'connect', unavailable)
    status, body = request(portal, 'GET', path=HEATMAP_PATH, raw=b'',
                           extra={'Cookie': '__Host-secops-admin=test-session'})
    assert status == 503 and b'internal-path' not in body and b'storage is unavailable' in body
