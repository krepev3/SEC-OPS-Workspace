import hashlib
import json
from pathlib import Path
from unittest.mock import patch

import pytest

from honeypot_receiver import ReceiverError, canonical
from meercata_management import MeercataManagement, MEERCATA_ADMIN_PATH
from meercata_secrets import sensor_hostname
from test_honeypot_receiver import receiver, event, envelope, request
from test_meercata_management import manager, managed_portal, post, change
from test_honeypot_receiver import portal
from backup_utils import project_files


def action(manager, kind, **values):
    row=manager.snapshot()['sensors'][0]
    return {'action':kind,'sensor':row['id'],'previousRevision':row['revision'],**values}


def test_accepted_key_copy_can_be_revealed_without_rotating_and_is_encrypted(manager,receiver):
    before=receiver[0].settings.read_bytes();token=receiver[1][7:]
    assert manager.snapshot()['sensors'][0]['apiKeyAvailable'] is False
    manager.remember_token(receiver[1])
    data=manager.snapshot()
    assert data['sensors'][0]['apiKeyAvailable'] is True and token not in json.dumps(data)
    assert receiver[0].settings.read_bytes()==before
    revealed=manager.update(action(manager,'reveal'))
    assert revealed['token']==token
    assert token.encode() not in manager.secrets.path.read_bytes()
    assert token.encode() not in manager.secrets.key_path.read_bytes()
    assert manager.secrets.path.stat().st_mode&0o777==0o600
    assert manager.secrets.key_path.stat().st_mode&0o777==0o600
    reopened=MeercataManagement(receiver[0])
    assert reopened.update(action(reopened,'reveal'))['token']==token


def test_repeated_observations_do_not_rewrite_the_vault(manager,receiver):
    manager.remember_token(receiver[1]);before=manager.secrets.path.stat().st_mtime_ns
    with patch.object(manager.secrets,'write',side_effect=AssertionError('unexpected write')):
        manager.remember_token(receiver[1])
    assert manager.secrets.path.stat().st_mtime_ns==before


def test_unknown_or_revoked_keys_cannot_be_saved_or_revealed(manager,receiver):
    with pytest.raises(ReceiverError):manager.remember_token('Bearer '+'a'*43)
    assert not manager.secrets.path.exists()
    manager.remember_token(receiver[1]);manager.update(change(manager,'revoke'))
    assert manager.snapshot()['sensors'][0]['apiKeyAvailable'] is False
    with pytest.raises(ReceiverError):manager.update(action(manager,'reveal'))
    with pytest.raises(ReceiverError):manager.remember_token(receiver[1])


def test_import_verifies_the_existing_key_and_preserves_ingestion(manager,receiver):
    before=receiver[0].settings.read_bytes()
    with pytest.raises(ValueError):manager.update(action(manager,'import',token='a'*43))
    assert not manager.secrets.path.exists()
    result=manager.update(action(manager,'import',token=receiver[1][7:]))
    assert result['saved'] is True and 'token' not in result
    assert receiver[0].settings.read_bytes()==before
    assert receiver[0].authenticate(receiver[1])[0]=='test-sensor'
    assert manager.update(action(manager,'reveal'))['token']==receiver[1][7:]


def test_hostname_is_configured_metadata_and_api_hostname_is_separate(manager,receiver):
    before=receiver[0].settings.read_bytes()
    manager.api_hostname='api.example.test'
    assert manager.snapshot()['sensors'][0]['hostname'] is None
    manager.update(action(manager,'hostname',hostname='sensor01.example.test'))
    data=manager.snapshot()
    assert data['sensors'][0]['hostname']=='sensor01.example.test'
    assert data['sensors'][0]['hostnameSource']=='configured'
    assert data['connection']['hostname']=='api.example.test'
    assert receiver[0].settings.read_bytes()==before
    assert MeercataManagement(receiver[0]).snapshot()['sensors'][0]['hostname']=='sensor01.example.test'


@pytest.mark.parametrize('value',['https://other.test','x\nmalicious','user@host','host:8080','bad host','<script>',[],{},'a'*254])
def test_invalid_hostname_does_not_change_storage(manager,receiver,value):
    before=receiver[0].settings.read_bytes()
    with pytest.raises(ValueError):manager.update(action(manager,'hostname',hostname=value))
    assert receiver[0].settings.read_bytes()==before and not manager.secrets.path.exists()


def test_created_and_replaced_keys_are_saved_and_old_key_is_not_revealed(manager,receiver):
    first=manager.update(change(manager,'create','branch02',hostname='branch02-host'))
    row=next(row for row in manager.snapshot()['sensors'] if row['id']=='branch02')
    assert row['apiKeyAvailable'] and row['hostname']=='branch02-host'
    result=manager.update({'action':'reveal','sensor':'branch02','previousRevision':row['revision']})
    assert result['token']==first['token']
    replacement=manager.update(change(manager,'rotate','branch02'))
    row=next(row for row in manager.snapshot()['sensors'] if row['id']=='branch02')
    assert manager.update({'action':'reveal','sensor':'branch02','previousRevision':row['revision']})['token']==replacement['token']


def test_registry_save_failure_preserves_the_old_display_copy(manager,receiver):
    manager.remember_token(receiver[1]);before=receiver[0].settings.read_bytes()
    with patch('meercata_management.atomic_private',side_effect=OSError('save unavailable')):
        with pytest.raises(OSError):manager.update(change(manager))
    assert receiver[0].settings.read_bytes()==before
    assert manager.update(action(manager,'reveal'))['token']==receiver[1][7:]


@pytest.mark.parametrize('damage',['bad_cipher','missing_key','public_key','symlink_key'])
def test_damaged_or_unsafe_secret_store_fails_closed_but_does_not_break_auth(manager,receiver,damage,tmp_path):
    manager.remember_token(receiver[1])
    if damage=='bad_cipher':manager.secrets.path.write_text('{"schema":1,"sealed":"invalid"}')
    if damage=='missing_key':manager.secrets.key_path.unlink()
    if damage=='public_key':manager.secrets.key_path.chmod(0o644)
    if damage=='symlink_key':
        target=tmp_path/'key';manager.secrets.key_path.rename(target);manager.secrets.key_path.symlink_to(target)
    data=manager.snapshot()
    assert data['keyStorageAvailable'] is False and data['sensors'][0]['apiKeyAvailable'] is False
    assert receiver[0].authenticate(receiver[1])[0]=='test-sensor'
    with pytest.raises(OSError):manager.update(action(manager,'reveal'))
    manager.update(change(manager,'revoke'))
    with pytest.raises(ReceiverError):receiver[0].authenticate(receiver[1])


def test_delivery_captures_the_existing_key_and_failed_vault_storage_does_not_nack(managed_portal):
    assert request(managed_portal)[0]==200
    manager=managed_portal[0].meercata_admin
    assert manager.snapshot()['sensors'][0]['apiKeyAvailable'] is True
    assert manager.update(action(manager,'reveal'))['token']==managed_portal[1][7:]
    raw,key=envelope(event(2))
    with patch.object(manager,'remember_token',side_effect=OSError('private path')):
        status,body=request(managed_portal,raw=raw,extra={'Idempotency-Key':key})
    assert status==200 and json.loads(body)['accepted'] is True
    assert managed_portal[0].honeypot.snapshot()['total']==2


def test_http_reveal_requires_session_origin_action_and_never_exposes_value_in_get(managed_portal):
    manager=managed_portal[0].meercata_admin;manager.remember_token(managed_portal[1])
    payload=action(manager,'reveal')
    assert post(managed_portal,payload,{'Cookie':''})[0]==401
    assert post(managed_portal,payload,{'Origin':'https://other.test'})[0]==403
    assert post(managed_portal,payload,{'X-SECOPS-Action':''})[0]==403
    status,body=post(managed_portal,payload)
    assert status==200 and json.loads(body)['token']==managed_portal[1][7:]
    status,body=request(managed_portal,'GET',path=MEERCATA_ADMIN_PATH,raw=b'',extra={'Cookie':'__Host-secops-admin=test-session'})
    assert status==200 and managed_portal[1][7:].encode() not in body and b'token_sha256' not in body


def test_display_key_files_are_excluded_from_project_exports(manager,receiver):
    manager.remember_token(receiver[1])
    exported=project_files(receiver[0].root)
    assert manager.secrets.path not in exported and manager.secrets.key_path not in exported


def test_invalid_encryption_key_is_detected_even_without_a_vault(manager,receiver):
    manager.secrets.key_path.write_text('invalid')
    manager.secrets.key_path.chmod(0o600)
    assert manager.snapshot()['keyStorageAvailable'] is False
    assert receiver[0].authenticate(receiver[1])[0]=='test-sensor'
