import json
import secrets
import time

import pytest

from honeypot_receiver import CAPTURE_PATH, ReceiverError, canonical
from test_honeypot_receiver import portal, receiver, request


def report(offset=0, **changes):
    payload = dict(schema_version=1, available=True, interface="wlan0",
                   sampled_ms=time.time_ns() // 1_000_000 + offset, epoch="b"*64,
                   source="iface-stat", packets=1000, drops=50, warning=1, critical=5)
    return canonical({**payload, **changes})


def reading(sensor):
    return sensor.capture_snapshot()["sensors"][0]


@pytest.mark.parametrize("lost,level", [(0, "healthy"), (1, "warning"), (4, "warning"),
                                        (5, "critical"), (100, "critical")])
def test_intervals_use_delta_and_include_drops_in_packet_total(receiver, lost, level):
    r, auth = receiver
    assert reading(r)["status"] == "waiting"
    r.accept_capture(report(-10000), auth)
    assert reading(r)["status"] == "baseline" and "percent" not in reading(r)
    r.accept_capture(report(packets=1100, drops=50+lost), auth)
    data = reading(r)
    assert data["status"] == level and data["percent"] == lost
    assert data["totalPercent"] == pytest.approx(100*(50+lost)/1100)
    assert data["packets"] == 100 and data["drops"] == lost
    assert not r.database.exists()
    assert "token_sha256" not in data and "epoch" not in data


@pytest.mark.parametrize("changes", [{"epoch":"c"*64}, {"packets":800}, {"drops":0},
                                     {"source":"dump-counters"}, {"packets":1010,"drops":61}])
def test_reset_never_crosses_an_epoch_or_inconsistent_counters(receiver, changes):
    r, auth = receiver
    r.accept_capture(report(-10000), auth)
    r.accept_capture(report(**changes), auth)
    assert reading(r)["status"] == "baseline"
    assert "percent" not in reading(r)


def test_stale_late_idle_missing_and_unavailable(receiver, monkeypatch):
    r, auth = receiver
    r.accept_capture(report(-22000), auth)
    r.accept_capture(report(-12000), auth)
    assert reading(r)["status"] == "idle" and "percent" not in reading(r)
    with pytest.raises(ReceiverError):
        r.accept_capture(report(-13000), auth)
    r.accept_capture(canonical(dict(schema_version=1,available=False,interface="wlan0",
                                   sampled_ms=time.time_ns()//1_000_000-10000)),auth)
    assert reading(r)["status"] == "unavailable"
    r.accept_capture(report(),auth)
    assert reading(r)["status"] == "baseline"
    now=time.monotonic()
    monkeypatch.setattr(time,"monotonic",lambda:now+31)
    assert reading(r)["status"] == "stale"
    assert "percent" not in reading(r)


def test_scope_and_key_rotation(receiver):
    r, auth = receiver
    r.provision('second','eth1',secrets.token_urlsafe(32))
    r.accept_capture(report(),auth)
    assert {s['id']:s['status'] for s in r.capture_snapshot()['sensors']} == {'second':'waiting','test-sensor':'baseline'}
    with pytest.raises(ReceiverError): r.accept_capture(report(interface='eth1'),auth)
    registry=json.loads(r.settings.read_text())
    registry['sensors']['test-sensor']['token_sha256']='0'*64
    r.settings.write_text(json.dumps(registry))
    assert all(s['status']=='waiting' for s in r.capture_snapshot()['sensors'])
    with pytest.raises(ReceiverError): r.accept_capture(report(),auth)
    registry['sensors']['test-sensor']['enabled']=False
    r.settings.write_text(json.dumps(registry))
    assert any(s['status']=='revoked' for s in r.capture_snapshot()['sensors'])


@pytest.mark.parametrize("bad",[dict(packets=True),dict(packets=-1),dict(packets=2**53),dict(drops=1001),
                                dict(packets=1.5),dict(warning=True),dict(critical=0),dict(schema_version=True),
                                dict(epoch="invalid"),dict(source="ip"),dict(available=1),dict(interface='eth1'),
                                dict(sensor='fake'),dict(sampled_ms=1),dict(sampled_ms=2**60)])
def test_bad_sample_never_becomes_a_good_reading(receiver,bad):
    r,auth=receiver
    with pytest.raises(ReceiverError):r.accept_capture(report(**bad),auth)
    assert reading(r)["status"]=="waiting"


def test_authenticated_ingest_and_private_poll(portal):
    def send(method='POST', raw=None, **extra):
        return request(portal,method,extra={'Idempotency-Key':None,**extra},raw=raw,path=CAPTURE_PATH)
    assert send(raw=report())[0]==200
    assert send(raw=report(), Authorization='Bearer bad')[0]==401
    assert send(raw=report(), **{'X-Forwarded-Proto':'http'})[0]==403
    assert send(raw=b' ' * 1025)[0]==413
    assert send('GET',b'')[0]==401
    signed={'Cookie':'__Host-secops-admin=test-session'}
    assert send('GET',b'',**signed,**{'Sec-Fetch-Site':'cross-site'})[0]==403
    status,data=send('GET',b'',**signed)
    assert status==200 and json.loads(data)['sensors'][0]['status']=='baseline'
    assert not portal[0].honeypot.database.exists()


NETWORK = dict(link='up', kind='ethernet', addresses=['192.0.2.2/24', '2001:db8::a/64'],
               dns=['192.0.2.1', 'fe80::1'], gateway4='192.0.2.1', gateway6='fe80::1')


@pytest.mark.parametrize('bad', [None, [], {}, {**NETWORK, 'ssid': 'private'}, {**NETWORK, 'link': []},
    {**NETWORK, 'kind': 'invalid'}, {**NETWORK, 'addresses': ['192.0.2.1']},
    {**NETWORK, 'dns': ['fe80::1%eth2']}, {**NETWORK, 'dns': ['<script>']},
    {**NETWORK, 'dns': [1]}, {**NETWORK, 'dns': ['192.0.2.1']*5}, {**NETWORK, 'dns': '192.0.2.1'},
    {**NETWORK, 'dns': ['192.0.2.1']*2}, {**NETWORK, 'gateway4': '::1'},
    {**NETWORK, 'gateway6': 'fe80::1%ethernet'}, {**NETWORK, 'gateway6': True}])
def test_unknown_network_metadata_rejected(receiver,bad):
    r, auth = receiver
    with pytest.raises(ReceiverError) as info:
        r.accept_capture(report(network=bad), auth)
    assert info.value.status == 400
    assert reading(r)['status'] == 'waiting'


def test_network_follows_capture_expiry_and_sensor_binding(receiver):
    r, auth = receiver
    r.accept_capture(report(-20000), auth)
    r.accept_capture(report(-10000, packets=1200, network=NETWORK), auth)
    assert reading(r)['network'] == NETWORK
    assert reading(r)['status'] == 'healthy'
    r.provision('other', 'eth1', secrets.token_urlsafe(32))
    assert 'network' not in next(x for x in r.capture_snapshot()['sensors'] if x['id']=='other')
    r.accept_capture(report(-5000, packets=1300), auth)
    assert all('network' not in x for x in r.capture_snapshot()['sensors'])
    r.accept_capture(canonical(dict(schema_version=1, interface='wlan0', available=False,
                                  network={**NETWORK,'link':'down','dns':None},
                                  sampled_ms=time.time_ns()//1_000_000)), auth)
    assert next(x for x in r.capture_snapshot()['sensors'] if x['id']=='test-sensor')['network']['link']=='down'
    r.capture_reports['test-sensor']['expires'] = time.monotonic()-1
    assert all('network' not in x for x in r.capture_snapshot()['sensors'])
    assert not r.database.exists()


def test_network_only_in_admin_snapshot(portal):
    def send(method='POST', raw=None, **extra):
        return request(portal,method,extra={'Idempotency-Key':None,**extra},raw=raw,path=CAPTURE_PATH)
    status,body = send(raw=report(network=NETWORK))
    assert status==200 and b'192.0.2.' not in body
    assert send('GET',b'')[0]==401
    signed={'Cookie':'__Host-secops-admin=test-session'}
    assert send('GET',b'',**signed,**{'Sec-Fetch-Site':'cross-site'})[0]==403
    status,body=send('GET',b'',**signed)
    assert status==200 and json.loads(body)['sensors'][0]['network']==NETWORK
    assert not portal[0].honeypot.database.exists()
