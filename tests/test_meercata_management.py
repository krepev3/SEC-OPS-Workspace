from concurrent.futures import ThreadPoolExecutor
import fcntl
import hashlib
import json
from pathlib import Path
from unittest.mock import patch

import pytest

from honeypot_receiver import HoneypotReceiver, ReceiverError, canonical
from meercata_management import MEERCATA_ADMIN_PATH, MeercataManagement
from test_honeypot_receiver import receiver, portal, request, event, envelope


@pytest.fixture
def manager(receiver):
    return MeercataManagement(receiver[0])


def change(manager, action='rotate', sensor='test-sensor', **extra):
    snapshot=manager.snapshot()
    if action=='create':
        return {'action':action,'sensor':sensor,'interface':'wlan0','previousRevision':snapshot['revision'],**extra}
    row=next(row for row in snapshot['sensors'] if row['id']==sensor)
    return {'action':action,'sensor':sensor,'confirmation':sensor,'previousRevision':row['revision'],**extra}


def test_empty_view_does_not_create_receiver_files(tmp_path):
    value=HoneypotReceiver(tmp_path/'missing');data=MeercataManagement(value).snapshot()
    assert data['sensors']==[] and data['totalEvents']==0 and not value.root.exists()


def test_legacy_credentials_are_preserved_and_never_disclosed(manager, receiver):
    value, token=receiver;before=value.settings.read_bytes();data=manager.snapshot()
    assert data['sensors'][0]['enabled'] is True
    assert value.authenticate(token)[0]=='test-sensor'
    assert value.settings.read_bytes()==before and not value.database.exists()
    encoded=json.dumps(data)
    assert token[7:] not in encoded and 'token_sha256' not in encoded
    assert value.sensors()['test-sensor']['token_sha256'] not in encoded


def test_create_issues_one_token_and_is_immediately_usable_without_browser_cookie(manager, receiver):
    result=manager.update(change(manager,'create','branch02'))
    assert len(result['token'])==43 and result['enabled'] is True
    raw,key=envelope(event())
    assert receiver[0].accept(raw,'Bearer '+result['token'],key)['accepted'] is True
    data=manager.snapshot();row=next(row for row in data['sensors'] if row['id']=='branch02')
    assert row['eventCount']==1 and row['lastReceived'] and data['totalEvents']==1
    assert result['token'] not in json.dumps(data)
    assert result['token'].encode() not in receiver[0].settings.read_bytes()
    assert receiver[0].settings.stat().st_mode&0o777==0o600


def test_rotation_and_revocation_preserve_retained_events_and_legacy_sensor_history(manager, receiver):
    value, old=receiver;raw,key=envelope(event());value.accept(raw,old,key)
    result=manager.update(change(manager));new='Bearer '+result['token']
    with pytest.raises(ReceiverError):value.authenticate(old)
    assert value.accept(raw,new,key)['duplicate'] is True
    revoked=manager.update(change(manager,'revoke'))
    assert revoked['enabled'] is False and 'token' not in revoked
    with pytest.raises(ReceiverError):value.authenticate(new)
    assert manager.snapshot()['sensors'][0]['eventCount']==1
    assert value.snapshot()['events'][0]['event']==event()
    assert value.snapshot()['sensors'][0]['enabled'] is False
    restored=manager.update(change(manager))
    assert restored['enabled'] is True and value.authenticate('Bearer '+restored['token'])[0]=='test-sensor'
    with pytest.raises(ReceiverError):value.authenticate(new)


def test_stale_or_duplicate_updates_do_not_overwrite_existing_credentials(manager, receiver):
    stale=change(manager);manager.update(change(manager));before=receiver[0].settings.read_bytes()
    with pytest.raises(ReceiverError) as error:manager.update(stale)
    assert error.value.status==409 and receiver[0].settings.read_bytes()==before
    with pytest.raises(ReceiverError):manager.update(change(manager,'create','test-sensor'))
    assert receiver[0].settings.read_bytes()==before


def test_concurrent_rotations_have_one_winner(manager, receiver):
    payload=change(manager)
    def update():
        try:return manager.update(payload)
        except ReceiverError as error:return error.status
    with ThreadPoolExecutor(max_workers=4) as pool:results=list(pool.map(lambda _:update(),range(4)))
    assert sum(isinstance(item,dict) for item in results)==1 and results.count(409)==3


def test_other_process_settings_lock_is_respected(manager, receiver):
    lock=receiver[0].root/'settings.lock'
    with lock.open('a') as held:
        fcntl.flock(held,fcntl.LOCK_EX)
        with pytest.raises(ReceiverError) as error:manager.update(change(manager))
    assert error.value.status==409


def test_atomic_save_failure_keeps_existing_sensor_token(manager, receiver):
    before=receiver[0].settings.read_bytes()
    with patch('honeypot_receiver.os.replace',side_effect=OSError('private path')):
        with pytest.raises(OSError):manager.update(change(manager))
    assert receiver[0].settings.read_bytes()==before
    assert receiver[0].authenticate(receiver[1])[0]=='test-sensor'
    assert list(receiver[0].root.glob('.receiver-*'))==[]


@pytest.mark.parametrize('payload',[None,[],{}, {'action':[]}, {'action':{}},
    {'action':'rotate','sensor':'test-sensor','confirmation':'wrong','previousRevision':'a'*64},
    {'action':'create','sensor':'../bad','interface':'wlan0','previousRevision':'a'*64},
    {'action':'create','sensor':'safe','interface':'eth0;touch bad','previousRevision':'a'*64},
    {'action':'create','sensor':'safe','interface':None,'previousRevision':'a'*64},
    {'action':'revoke','sensor':5,'confirmation':5,'previousRevision':'a'*64},
    {'action':'rotate','sensor':'test-sensor','confirmation':'test-sensor','previousRevision':None}])
def test_invalid_changes_are_rejected_without_modifying_inventory(manager,receiver,payload):
    before=receiver[0].settings.read_bytes()
    with pytest.raises(ValueError):manager.update(payload)
    assert receiver[0].settings.read_bytes()==before


def test_sensor_limit_and_collision_do_not_lose_registered_sensors(manager,receiver):
    value,_=receiver
    for i in range(31):value.provision(f's{i}','wlan0',hashlib.sha256(str(i).encode()).hexdigest()[:43])
    with pytest.raises(ReceiverError):manager.update(change(manager,'create','overflow'))
    assert len(value.sensors())==32
    with patch('meercata_management.secrets.token_urlsafe',return_value=receiver[1][7:]):
        with pytest.raises(ReceiverError):manager.update(change(manager))
    assert value.authenticate(receiver[1])[0]=='test-sensor'


def test_storage_failure_is_labelled_without_exposing_system_paths(manager,receiver):
    raw,key=envelope(event());receiver[0].accept(raw,receiver[1],key)
    with patch.object(receiver[0],'connect',side_effect=OSError('/private/server/path')):
        data=manager.snapshot()
    assert data['storageAvailable'] is False and data['totalEvents'] is None
    assert data['sensors'][0]['lastReceived'] is None
    assert '/private/server/path' not in json.dumps(data)


@pytest.fixture
def managed_portal(portal):
    portal[0].meercata_admin=MeercataManagement(portal[0].honeypot)
    return portal


def post(portal,payload,extra=None):
    headers={'Origin':f'https://127.0.0.1:{portal[0].server_port}',
             'Cookie':'__Host-secops-admin=test-session','X-SECOPS-Action':'meercata-settings',**(extra or {})}
    return request(portal,'POST',path=MEERCATA_ADMIN_PATH,raw=canonical(payload),extra=headers)


def test_http_browser_session_is_required_and_sensor_tokens_cannot_manage_access(managed_portal):
    value=managed_portal[0].meercata_admin
    assert request(managed_portal,'GET',path=MEERCATA_ADMIN_PATH,raw=b'')[0]==401
    assert post(managed_portal,change(value),{'Cookie':''})[0]==401
    status,body=request(managed_portal,'GET',path=MEERCATA_ADMIN_PATH,raw=b'',extra={'Cookie':'__Host-secops-admin=test-session'})
    assert status==200 and 'token_sha256' not in body.decode()
    assert managed_portal[1][7:].encode() not in body
    status,body=post(managed_portal,change(value,'create','http-sensor'))
    assert status==200 and len(json.loads(body)['token'])==43
    status,body=request(managed_portal,'HEAD',path=MEERCATA_ADMIN_PATH,raw=b'',extra={'Cookie':'__Host-secops-admin=test-session'})
    assert status==200 and body==b''


@pytest.mark.parametrize('headers,status',[({'Origin':'https://other.test'},403),
    ({'Sec-Fetch-Site':'cross-site'},403),({'X-SECOPS-Action':''},403),
    ({'Content-Type':'text/plain'},415),({'Content-Length':'4097'},413)])
def test_http_origin_action_type_and_size_guards(managed_portal,headers,status):
    before=managed_portal[0].honeypot.settings.read_bytes()
    assert post(managed_portal,change(managed_portal[0].meercata_admin),headers)[0]==status
    assert managed_portal[0].honeypot.settings.read_bytes()==before


def test_http_errors_do_not_expose_internal_paths(managed_portal):
    with patch.object(managed_portal[0].meercata_admin,'update',side_effect=OSError('/private/token-path')):
        status,body=post(managed_portal,change(managed_portal[0].meercata_admin))
    assert status==503 and b'token-path' not in body
