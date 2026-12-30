"""Administrator-only sensor credentials. Plaintext tokens are returned once only."""
from contextlib import closing, contextmanager
import fcntl
import hashlib
import hmac
import os
import re
import secrets
import sqlite3
import socket
import ipaddress
import logging
import time

from meercata_secrets import SensorSecrets, sensor_hostname

from honeypot_receiver import (IDENTIFIER, INTERFACE, INGEST_PATH, MAX_DB_PAGES,
    ReceiverError, atomic_private, canonical, private_directory, private_file, utc)

MEERCATA_ADMIN_PATH = '/api/admin/meercata'
PAIR_PATH = '/api/honeypot/meercata/pair'
PAIR_WINDOW = 60
LIVE_WINDOW = 10


class MeercataManagement:
    def __init__(self, receiver, api_hostname=None, api_port=443):
        self.receiver = receiver
        self.pairings = {}  # Bounded, administrator-initiated tests. No raw keys.
        self.revision_key = secrets.token_bytes(32)
        self.api_hostname = api_hostname or None
        self.api_port = api_port
        self.secrets = SensorSecrets(receiver.root)

    @contextmanager
    def settings_lock(self):
        private_directory(self.receiver.root)
        lockfile = self.receiver.root/'settings.lock'
        private_file(lockfile, missing=True)
        fd = os.open(lockfile, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        with self.receiver.lock, os.fdopen(fd, 'a') as held:
            try: fcntl.flock(held, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise ReceiverError(409, 'Sensor settings are busy. Reload settings and try again.') from None
            yield

    def sensor_revision(self, name, row, saved):
        return self.revision([name, row, saved.get(name, {}).get('hostname')])

    def inventory_revision(self, sensors, saved):
        return self.revision([sensors, {name: saved.get(name, {}).get('hostname') for name in sensors}])

    def remember_token(self, authorization):
        """Save only a successfully authenticated key. Never changes ingest credentials."""
        with self.settings_lock():
            name, row = self.receiver.authenticate(authorization)
            saved = self.secrets.read()
            entry = saved.setdefault(name, {'hostname':None, 'tokens':{}})
            if row['token_sha256'] in entry['tokens']: return
            entry['tokens'] = {row['token_sha256']:authorization[7:]}
            saved = {key:value for key,value in saved.items() if key in self.inventory()}
            self.secrets.write(saved)

    def connection(self):
        host = self.api_hostname
        if host is not None:
            if not isinstance(host, str) or len(host) > 253:
                raise ValueError('Invalid configured API hostname.')
            try:
                address = ipaddress.ip_address(host)
                authority = '[' + host + ']' if address.version == 6 else host
            except ValueError:
                if not all(re.fullmatch(r'[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?', label)
                           for label in host.split('.')):
                    raise ValueError('Invalid configured API hostname.') from None
                authority = host
            if type(self.api_port) is not int or not 1 <= self.api_port <= 65535:
                raise ValueError('Invalid configured API port.')
            endpoint = 'https://' + authority + (':' + str(self.api_port) if self.api_port != 443 else '') + INGEST_PATH
        else:
            endpoint = None
        return {'endpoint': endpoint, 'hostname': host, 'port': self.api_port if host else None,
                'path': INGEST_PATH, 'server_hostname': socket.gethostname(),
                'https_required': True, 'authentication': 'bearer',
                'information_source': 'configured_https_gateway'}

    def revision(self, value):
        return hmac.new(self.revision_key, canonical(value), hashlib.sha256).hexdigest()

    def inventory(self):
        try:
            return self.receiver.sensors()
        except ReceiverError:
            raise OSError('Receiver settings are unavailable.') from None

    def snapshot(self):
        receiver = self.receiver
        with receiver.lock:
            sensors = self.inventory()
            try: saved, secrets_available = self.secrets.read(), True
            except OSError: saved, secrets_available = {}, False
            counts, last, total, pages, available = {}, {}, 0, 0, True
            if receiver.database.exists() or receiver.database.is_symlink():
                try:
                    with closing(receiver.connect()) as db:
                        total = db.execute('SELECT count(*) FROM events').fetchone()[0]
                        pages = db.execute('PRAGMA page_count').fetchone()[0]
                        for row in db.execute('SELECT sensor,count(*) AS n,max(id) AS latest FROM events GROUP BY sensor'):
                            counts[row['sensor']] = row['n']
                            last[row['sensor']] = db.execute('SELECT received FROM events WHERE id=?', (row['latest'],)).fetchone()[0]
                except (OSError, sqlite3.Error):
                    available = False
            return {'ingestPath': INGEST_PATH, 'pairingAvailable': True, 'deletionAvailable': True,
                    'connection': self.connection(), 'receiverTime': utc(), 'maxSensors': 32,
                    'revision': self.inventory_revision(sensors, saved), 'configured': bool(sensors),
                    'keyStorageAvailable': secrets_available,
                    'totalEvents': total if available else None, 'capacity': receiver.maximum_events,
                    'storageAvailable': available, 'storageBytes': pages*4096 if available else None,
                    'storageFull': total >= receiver.maximum_events or pages >= MAX_DB_PAGES if available else None,
                    'sensors': [{'id': name, 'interface': row['interface'], 'enabled': row.get('enabled', True),
                                 'revision': self.sensor_revision(name, row, saved),
                                 'hostname': saved.get(name, {}).get('hostname'),
                                 'hostnameSource': 'configured' if saved.get(name, {}).get('hostname') else 'not_reported',
                                 'apiKeyAvailable': bool(secrets_available and row.get('enabled', True) and row['token_sha256'] in saved.get(name,{}).get('tokens',{})),
                                 'eventCount': counts.get(name, 0) if available else None,
                                 'lastReceived': last.get(name) if available else None}
                                for name, row in sorted(sensors.items())]}

    def probe(self, authorization, payload):
        """A sensor can report readiness, never change settings or create events."""
        if not isinstance(authorization, str) or not re.fullmatch(r'Bearer [A-Za-z0-9_-]{43}', authorization):
            raise ReceiverError(401, 'Sensor authentication required.')
        if not isinstance(payload, dict) or not isinstance(payload.get('interface'), str) or not INTERFACE.fullmatch(payload['interface']):
            raise ReceiverError(400, 'Invalid interface.')
        interface = payload['interface']
        if payload.get('action') == 'check' and set(payload) == {'action', 'interface'}:
            name, row = self.receiver.authenticate(authorization)
            if row['interface'] != interface:
                raise ReceiverError(409, 'Capture interface mismatch.')
            return {'status':'active', 'sensor':name, 'interface':interface}
        if (set(payload) != {'action','sensor','interface'} or payload.get('action') != 'pair'
                or not isinstance(payload['sensor'], str) or not IDENTIFIER.fullmatch(payload['sensor'])):
            raise ReceiverError(400, 'Invalid sensor pairing request.')
        name = payload['sensor']
        digest = hashlib.sha256(authorization[7:].encode('ascii')).hexdigest()
        with self.receiver.lock:
            row = self.inventory().get(name)
            if row and row.get('enabled', True) and hmac.compare_digest(row['token_sha256'], digest):
                if row['interface'] != interface:
                    raise ReceiverError(409, 'Capture interface mismatch.')
                status = 'active'
            else:
                status = 'waiting'
                test = self.pairings.get(digest)
                now = time.monotonic()
                if test and now < test['until']:
                    if (name, interface) != test['identity']:
                        test['mismatch'] = True
                        raise ReceiverError(409, 'Sensor ID or capture interface mismatch.')
                    if not test['mismatch']:
                        test['seen'] = now
                        status = 'verified'
            return {'status':status, 'sensor':name, 'interface':interface}

    def _pair(self, payload, digest, revision):
        # Called under the registry lock. Only an administrator can start a test.
        now = time.monotonic()
        self.pairings = {k:v for k,v in self.pairings.items() if now < v['until']}
        identity = (payload['sensor'], payload['interface'])
        test = self.pairings.get(digest)
        checking = payload['action'] == 'test-pair'
        if not test or test['identity'] != identity or test['revision'] != revision:
            if not checking:
                raise ReceiverError(409, 'Test the connection again before activation.')
            if len(self.pairings) >= 32:
                raise ReceiverError(429, 'Too many pending tests. Wait one minute.')
            test = self.pairings[digest] = dict(identity=identity, revision=revision,
                until=now + PAIR_WINDOW, seen=None, mismatch=False)
        if test['mismatch']:
            self.pairings.pop(digest, None)
            raise ReceiverError(409, 'The sensor ID or capture interface differs from Meercata.')
        live = test['seen'] is not None and now - test['seen'] < LIVE_WINDOW
        if checking:
            return {'status':'verified' if live else 'waiting', 'sensor':identity[0],
                    'interface':identity[1], 'expiresIn':max(0,int(test['until']-now))}
        if not live:
            raise ReceiverError(409, 'Live sensor check expired. Test the connection again.')

    def _delete(self, name, sensors, saved):
        """Remove registration under settings_lock. Event storage is independent."""
        # Fail before changing access if the encrypted display copy cannot be removed.
        if name in saved:
            self.secrets.write({key: value for key, value in saved.items() if key != name})
        del sensors[name]
        try:
            atomic_private(self.receiver.settings, {'schema_version': 1, 'sensors': sensors})
        except OSError:
            # An fsync error may occur after rename. Restore only for a still-registered sensor.
            if name in saved and name in self.inventory():
                self.secrets.write(saved)
            raise
        self.receiver.capture_reports.pop(name, None)
        self.pairings = {key: test for key, test in self.pairings.items()
                         if test['identity'][0] != name}
        return {'action': 'delete', 'sensor': name, 'historyPreserved': True}

    def update(self, payload):
        if not isinstance(payload, dict): raise ValueError('Provide a sensor management request.')
        action = payload.get('action')
        pairing = action in ('test-pair','activate-pair')
        pair_fields = {'action','sensor','interface','token','previousRevision','mode','confirmation'}
        fields = {'test-pair':pair_fields, 'activate-pair':pair_fields, 'create':{'action','sensor','interface','previousRevision'},
                  'rotate':{'action','sensor','confirmation','previousRevision'},
                  'revoke':{'action','sensor','confirmation','previousRevision'},
                  'delete':{'action','sensor','confirmation','previousRevision'},
                  'reveal':{'action','sensor','previousRevision'},
                  'import':{'action','sensor','token','previousRevision'},
                  'hostname':{'action','sensor','hostname','previousRevision'}}
        if not isinstance(action,str) or action not in fields:
            raise ValueError('Choose a supported sensor management action.')
        expected = fields[action]
        if not expected <= set(payload) <= expected | ({'hostname'} if action == 'create' else set()):
            raise ValueError('Provide the required sensor settings and current revision.')
        name = payload['sensor']
        if not isinstance(name, str) or not IDENTIFIER.fullmatch(name):
            raise ValueError('Use a sensor ID of 1–64 letters, numbers, dots, underscores or hyphens, starting with a letter or number.')
        previous = payload['previousRevision']
        if not isinstance(previous, str) or not re.fullmatch(r'[a-f0-9]{64}', previous):
            raise ValueError('Reload sensor settings before making changes.')
        creating = action == 'create' or (pairing and payload['mode'] == 'new')
        if pairing:
            if payload['mode'] not in ('new','replace') or payload['confirmation'] != name:
                raise ValueError('Type the exact sensor ID to pair this key.')
            if not isinstance(payload['token'], str) or not re.fullmatch(r'[A-Za-z0-9_-]{43}', payload['token']):
                raise ValueError('Paste the 43-character key generated by Meercata.')
        if creating or pairing:
            if not isinstance(payload['interface'], str) or not INTERFACE.fullmatch(payload['interface']):
                raise ValueError('Use a Linux capture interface name of 1–15 letters, numbers, dots, underscores, colons or hyphens.')
        elif action in {'rotate','revoke','delete'} and payload['confirmation'] != name:
            raise ValueError('Type the exact sensor ID to confirm this access change.')
        if creating or action == 'hostname': hostname = sensor_hostname(payload.get('hostname'))
        if action == 'import' and (not isinstance(payload['token'],str) or not re.fullmatch(r'[A-Za-z0-9_-]{43}',payload['token'])):
            raise ValueError('Enter the current 43-character Meercata API key.')
        receiver = self.receiver
        with self.settings_lock():
            sensors = self.inventory()
            try: saved, secrets_available = self.secrets.read(), True
            except OSError:
                if action != 'revoke': raise
                saved, secrets_available = {}, False
            saved = {key:value for key,value in saved.items() if key in sensors}
            current = self.inventory_revision(sensors,saved) if creating else self.sensor_revision(name,sensors.get(name),saved)
            if not hmac.compare_digest(current, previous):
                raise ReceiverError(409, 'Sensor settings changed in another session. Reload settings and try again.')
            if creating:
                if name in sensors: raise ReceiverError(409, 'This sensor already exists. Its credentials and history were preserved.')
                if len(sensors) >= 32: raise ReceiverError(409, 'The receiver supports at most 32 registered sensors.')
                row = {'interface': payload['interface']}
            else:
                if name not in sensors: raise ReceiverError(404, 'Sensor not found. Reload settings.')
                if action == 'delete':
                    return self._delete(name, sensors, saved)
                row = dict(sensors[name])
                if action == 'revoke' and not row.get('enabled', True):
                    raise ReceiverError(409, 'This sensor is already revoked. Reload settings.')
            entry = saved.setdefault(name, {'hostname':None,'tokens':{}})
            if action in {'reveal','import'}:
                if not row.get('enabled',True): raise ReceiverError(409, 'This sensor is revoked. Generate a replacement key to resume access.')
                if action == 'import':
                    if not hmac.compare_digest(hashlib.sha256(payload['token'].encode()).hexdigest(), row['token_sha256']):
                        raise ValueError('The supplied key does not match this sensor’s current credential.')
                    entry['tokens'] = {row['token_sha256']:payload['token']}
                    self.secrets.write(saved)
                    return {'sensor':name,'action':action,'saved':True}
                token = entry['tokens'].get(row['token_sha256'])
                if token is None: raise ReceiverError(409, 'The original key was not retained. Wait for the next accepted delivery or import the current key.')
                return {'sensor':name,'action':action,'token':token,'interface':row['interface'],'hostname':entry['hostname']}
            if action == 'hostname':
                entry['hostname'] = hostname; self.secrets.write(saved)
                return {'sensor':name,'action':action,'hostname':hostname}
            if pairing:
                if not row.get('enabled', True):
                    raise ReceiverError(409, 'Access revoked. Choose an enabled sensor.')
                if row['interface'] != payload['interface']:
                    raise ReceiverError(409, 'Capture interface differs from the registered sensor.')
                token = payload['token']
                digest = hashlib.sha256(token.encode('ascii')).hexdigest()
                if any(hmac.compare_digest(digest, other['token_sha256']) for other in sensors.values()):
                    raise ReceiverError(409, 'This key is already registered. Generate a fresh key.')
                result = self._pair(payload, digest, current)
                if result is not None:
                    return result
            # Revocation discards a replacement token too; the previous credential cannot be restored.
            else:
                for _ in range(5):
                    token = secrets.token_urlsafe(32)
                    digest = hashlib.sha256(token.encode()).hexdigest()
                    if not any(hmac.compare_digest(digest, other['token_sha256']) for other in sensors.values()): break
                else: raise ReceiverError(503, 'A unique sensor credential could not be generated. Try again.')
            row.update(token_sha256=digest, enabled=action != 'revoke')
            if creating: entry['hostname'] = hostname
            if action != 'revoke':
                previous_tokens = entry['tokens']
                existing = sensors.get(name,{}).get('token_sha256')
                entry['tokens'] = {key:value for key,value in previous_tokens.items() if key == existing}
                entry['tokens'][digest] = token
                saved = {key:value for key,value in saved.items() if key in sensors or key == name}
                self.secrets.write(saved)
            sensors[name] = row
            atomic_private(receiver.settings, {'schema_version': 1, 'sensors': sensors})
            self.receiver.capture_reports.pop(name, None)
            if action == 'revoke' and secrets_available:
                entry['tokens'] = {}
                try: self.secrets.write(saved)
                except OSError: logging.warning('Meercata revoked-key display cleanup is unavailable; display access remains disabled.')
            result = {'sensor': name, 'interface': row['interface'], 'enabled': row['enabled'],
                      'revision': self.sensor_revision(name,row,saved), 'action': action, 'hostname':entry['hostname']}
            if pairing:
                self.pairings.pop(digest, None)
                result['status'] = 'activated'
            elif action != 'revoke':
                result['token'] = token
            return result
