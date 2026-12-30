"""Sensor removal, API boundaries and archived Honeypot views. Temporary state only."""
from datetime import datetime, timezone
import json
from unittest.mock import patch

import pytest

from honeypot_heatmap import priority_heatmap
from honeypot_receiver import HoneypotReceiver, ReceiverError
from test_honeypot_receiver import receiver, portal, event, envelope
from test_meercata_management import change, manager, managed_portal, post
from test_meercata_pairing import proposal, prove


def test_removal_clears_key_and_pending_test_but_preserves_other_sensors(receiver, manager):
    value, auth = receiver
    manager.remember_token(auth)
    query = proposal(manager)
    manager.update(query)
    assert prove(manager, query)['status'] == 'verified'
    new = manager.update(change(manager, 'create', 'other', hostname='other.local'))
    before = manager.secrets.read()['other']
    assert manager.snapshot()['deletionAvailable']
    result = manager.update(change(manager, 'delete'))
    assert result == {'action':'delete', 'sensor':'test-sensor', 'historyPreserved':True}
    assert manager.secrets.read() == {'other':before}
    assert not manager.pairings and prove(manager, query)['status'] == 'waiting'
    with pytest.raises(ReceiverError):
        manager.update(dict(query, action='activate-pair'))
    assert list(value.sensors()) == ['other']
    assert value.authenticate('Bearer '+new['token'])[0] == 'other'
    with pytest.raises(ReceiverError) as error:
        value.authenticate(auth)
    assert error.value.status == 401 and not value.database.exists()


@pytest.mark.parametrize('revoked', [False, True])
def test_delete_last_preserves_history_filters_and_deduplication(manager, receiver, revoked):
    value, auth = receiver
    raw, key = envelope(event())
    value.accept(raw, auth, key)
    if revoked:
        manager.update(change(manager, 'revoke'))
    manager.update(change(manager, 'delete'))
    assert manager.snapshot()['sensors'] == [] and manager.snapshot()['totalEvents'] == 1
    reopened = HoneypotReceiver(value.root)
    with pytest.raises(ReceiverError) as exc:
        reopened.accept(raw, auth, key)
    assert exc.value.status == 401
    history = reopened.snapshot(sensor='test-sensor')
    assert not history['configured'] and not history['sensors']
    assert history['archivedSensorIds'] == ['test-sensor']
    assert history['total'] == 1 and history['events'][0]['event_id'] == key
    now = datetime(2026, 12, 21, 1, tzinfo=timezone.utc)
    for sensor in ('', 'test-sensor'):
        heatmap = priority_heatmap(reopened, now=now, sensor=sensor, priority='1')
        assert not heatmap['configured'] and heatmap['sensors'] == []
        assert heatmap['archivedSensorIds'] == ['test-sensor']
        assert heatmap['total'] == 1 and heatmap['selection']['events'][0]['event_id'] == key
    with pytest.raises(ReceiverError):
        priority_heatmap(reopened, now=now, sensor='unknown')
    manager.update(change(manager, 'create', 'other'))
    assert reopened.snapshot()['archivedSensorIds'] == ['test-sensor']
    replacement = manager.update(change(manager, 'create'))
    assert reopened.snapshot()['archivedSensorIds'] == []
    assert reopened.accept(raw, 'Bearer '+replacement['token'], key)['duplicate']
    with pytest.raises(ReceiverError):
        reopened.authenticate(auth)


def test_delete_cannot_use_wrong_confirmation_or_stale_revision(receiver, manager):
    value, auth = receiver
    payload = change(manager, 'delete')
    for wrong in ('', 'TEST-sensor', 'test-sensor ', None):
        with pytest.raises(ValueError):
            manager.update(dict(payload, confirmation=wrong))
    with pytest.raises(ValueError):
        manager.update(dict(payload, purge=True))
    with pytest.raises(ValueError):
        manager.update({k:v for k,v in payload.items() if k != 'confirmation'})
    assert value.authenticate(auth)[0] == 'test-sensor'
    new = manager.update(change(manager))
    with pytest.raises(ReceiverError) as error:
        manager.update(payload)
    assert error.value.status == 409
    assert value.authenticate('Bearer '+new['token'])[0] == 'test-sensor'


@pytest.mark.parametrize('failure', ['read', 'write', 'registry'])
def test_failed_save_keeps_access_and_display_copy(receiver, manager, failure):
    value, auth = receiver
    manager.remember_token(auth)
    saved = manager.secrets.read()
    payload = change(manager, 'delete')
    fault = (patch('meercata_management.atomic_private', side_effect=OSError) if failure=='registry'
             else patch.object(manager.secrets, failure, side_effect=OSError))
    with fault, pytest.raises(OSError):
        manager.update(payload)
    assert value.authenticate(auth)[0] == 'test-sensor'
    assert manager.secrets.read() == saved


def test_remove_while_validating_blocks_inflight_insert(receiver, manager):
    value, auth = receiver
    validate = value.validate
    payload = change(manager, 'delete')
    def remove_before_commit(*args):
        parsed = validate(*args)
        manager.update(payload)
        return parsed
    raw, key = envelope(event())
    with patch.object(value, 'validate', side_effect=remove_before_commit), pytest.raises(ReceiverError) as error:
        value.accept(raw, auth, key)
    assert error.value.status == 401 and not value.snapshot()['events']


def test_delete_requires_admin_and_origin_checks(managed_portal):
    admin = managed_portal[0].meercata_admin
    payload = change(admin, 'delete')
    assert post(managed_portal, payload, {'Cookie':''})[0] == 401
    assert post(managed_portal, payload, {'Origin':'https://other.test'})[0] == 403
    assert post(managed_portal, payload, {'X-SECOPS-Action':''})[0] == 403
    assert post(managed_portal, dict(payload, confirmation='oops'))[0] == 400
    assert admin.snapshot()['configured']
    status, body = post(managed_portal, payload)
    assert status == 200 and json.loads(body)['historyPreserved']
    assert post(managed_portal, payload)[0] == 409
    assert not admin.snapshot()['configured']
