import json
from unittest.mock import patch
import pytest
from meercata_management import MeercataManagement
from test_honeypot_receiver import receiver, portal, request


@pytest.mark.parametrize('host,port,endpoint', [
    ('secops.local',443,'https://secops.local/api/honeypot/meercata/events'),
    ('collector.example.test',8443,'https://collector.example.test:8443/api/honeypot/meercata/events'),
    ('2001:db8::1',9443,'https://[2001:db8::1]:9443/api/honeypot/meercata/events'),
])
def test_connection_reports_configured_api_authority_and_actual_server_without_secrets(receiver, host, port, endpoint):
    value, credential=receiver
    manager=MeercataManagement(value,host,port)
    with patch('meercata_management.socket.gethostname',return_value='receiver-machine'):
        info=manager.snapshot()['connection']
    assert info['endpoint']==endpoint and info['hostname']==host and info['port']==port
    assert info['server_hostname']=='receiver-machine'
    assert info['information_source']=='configured_https_gateway'
    assert credential[7:] not in json.dumps(info) and 'token_sha256' not in json.dumps(info)
    assert not value.database.exists()


def test_unknown_gateway_is_not_invented_from_a_browser_host_header(receiver):
    info=MeercataManagement(receiver[0]).connection()
    assert info['endpoint'] is None and info['hostname'] is None


@pytest.mark.parametrize('host,port',[('https://wrong.test',443),('user@host',443),('x\nInjected:yes',443),('collector.test',0),('collector.test',True)])
def test_invalid_gateway_configuration_is_refused(receiver, host, port):
    with pytest.raises(ValueError):MeercataManagement(receiver[0],host,port).connection()


def test_honeypot_history_reports_configured_receiver_identity_not_request_host(portal):
    server,_=portal
    server.meercata_admin=MeercataManagement(server.honeypot,'receiver.example.test',8443)
    status,body=request(portal,'GET',raw=b'',extra={'Cookie':'__Host-secops-admin=test-session','Host':'browser-alias.test'})
    assert status==200
    info=json.loads(body)['connection']
    assert info['hostname']=='receiver.example.test' and info['port']==8443
    assert info['endpoint']=='https://receiver.example.test:8443/api/honeypot/meercata/events'
