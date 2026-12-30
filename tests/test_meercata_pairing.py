"""Pairing is an authenticated credential change after a separate live test."""
import json
import secrets
import time

import pytest

from honeypot_receiver import ReceiverError, canonical
from meercata_management import PAIR_PATH
from test_honeypot_receiver import receiver, portal, request
from test_meercata_management import managed_portal, manager, change, post


def proposal(manager, new=False):
    snapshot = manager.snapshot()
    sensor = 'branch' if new else 'test-sensor'
    return dict(action='test-pair', token=secrets.token_urlsafe(32), interface='wlan0',
                confirmation=sensor, sensor=sensor, mode='new' if new else 'replace',
                previousRevision=snapshot['revision'] if new else snapshot['sensors'][0]['revision'])


def prove(manager, query):
    return manager.probe("Bearer " + query['token'],
                         dict(action='pair', sensor=query['sensor'], interface=query['interface']))


@pytest.mark.parametrize('new',[True,False])
def test_live_proof_and_admin_required_before_activation(manager, receiver, new):
    value, auth = receiver
    original = value.settings.read_bytes()
    q = proposal(manager,new)
    activate = dict(q, action='activate-pair')
    assert prove(manager,q)['status']=='waiting'
    assert not manager.pairings
    with pytest.raises(ReceiverError):
        manager.update(activate)
    assert manager.update(q)['status']=='waiting'
    assert prove(manager,q)['status']=='verified'
    assert manager.update(q)['status']=='verified'
    assert value.settings.read_bytes()==original
    assert value.authenticate(auth)[0]=='test-sensor'
    with pytest.raises(ReceiverError):
        value.authenticate('Bearer '+q['token'])
    result = manager.update(activate)
    assert result['status']=='activated' and 'token' not in result
    assert prove(manager,q)['status']=='active'
    assert not value.database.exists()
    assert q['token'] not in json.dumps(manager.snapshot())+value.settings.read_text()+manager.secrets.path.read_text()
    assert value.authenticate('Bearer '+q['token'])[0]==q['sensor']
    if not new:
        with pytest.raises(ReceiverError):
            value.authenticate(auth)
    with pytest.raises(ReceiverError):
        manager.update(activate)


def test_failed_stale_and_expired_probes(manager,receiver):
    q = proposal(manager)
    original = receiver[0].settings.read_bytes()
    manager.update(q)
    with pytest.raises(ReceiverError):
        prove(manager,dict(q,interface='eth1'))
    with pytest.raises(ReceiverError):
        manager.update(q)
    manager.update(q)
    prove(manager,q)
    test = next(iter(manager.pairings.values()))
    test['seen'] = time.monotonic()-30
    with pytest.raises(ReceiverError):
        manager.update(dict(q,action='activate-pair'))
    test['until'] = 0
    assert manager.update(q)['status']=='waiting'
    assert original==receiver[0].settings.read_bytes()
    prove(manager,q)
    manager.update(change(manager))
    with pytest.raises(ReceiverError):
        manager.update(dict(q,action='activate-pair'))


def test_revoked_duplicate_and_wrong_confirmation_rejected(manager,receiver):
    q = proposal(manager)
    with pytest.raises(ReceiverError):
        manager.update(dict(q,token=receiver[1][7:]))
    with pytest.raises(ValueError):
        manager.update(dict(q,confirmation='other'))
    with pytest.raises(ReceiverError):
        manager.update(dict(q,interface='eth1'))
    manager.update(change(manager,'revoke'))
    with pytest.raises(ReceiverError):
        manager.update(proposal(manager))
    assert not manager.pairings


def test_http_pairing_framing_auth_and_identity(managed_portal):
    server, auth = managed_portal
    manager = server.meercata_admin
    q = proposal(manager)
    raw = canonical(dict(action='pair',sensor=q['sensor'],interface='wlan0'))
    check = canonical(dict(action='check',interface='wlan0'))
    headers = {'Authorization':'Bearer '+q['token']}
    assert request(managed_portal, path=PAIR_PATH,raw=check)[0]==200
    assert request(managed_portal, path=PAIR_PATH,raw=check,extra=headers)[0]==401
    assert request(managed_portal, path=PAIR_PATH,raw=raw,extra={'X-Forwarded-Proto':'http'})[0]==403
    assert request(managed_portal, path=PAIR_PATH,raw=b' '*513,extra=headers)[0]==400
    assert post(managed_portal,q,extra={'Cookie':''})[0]==401
    assert post(managed_portal,q,extra={'Origin':'https://wrong.example'})[0]==403
    assert json.loads(post(managed_portal,q)[1])['status']=='waiting'
    status, body = request(managed_portal, path=PAIR_PATH,raw=raw,extra=headers)
    assert status==200 and json.loads(body)['status']=='verified'
    assert q['token'].encode() not in body
    assert json.loads(post(managed_portal,dict(q,action='activate-pair'))[1])['status']=='activated'
    assert request(managed_portal, path=PAIR_PATH,raw=check,extra=headers)[0]==200
    assert request(managed_portal, path=PAIR_PATH,raw=check)[0]==401
    assert not server.honeypot.database.exists()
