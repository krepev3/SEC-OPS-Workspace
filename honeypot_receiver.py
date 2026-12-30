"""Private, bounded and durable Meercata collection for the Honeypot workspace."""
from __future__ import annotations

import argparse
from contextlib import closing
import fcntl
from datetime import datetime, timezone
import hashlib
import hmac
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import sqlite3
import stat
import tempfile
import threading
import time

from jsonschema import Draft202012Validator, FormatChecker

INGEST_PATH = "/api/honeypot/meercata/events"
CAPTURE_PATH = "/api/honeypot/meercata/capture"
CAPTURE_TTL_MS = 30_000
STATUS_PATH = "/api/honeypot/meercata/status"
MAX_BODY = 256 * 1024
MAX_EVENTS = 50000
MAX_DB_PAGES = 32768  # 128 MiB with the fixed 4096-byte page size.
DEFAULT_STATE = Path.home() / ".local/state/secops/honeypot"
IDENTIFIER = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}\Z")
INTERFACE = re.compile(r"[A-Za-z0-9_.:-]{1,15}\Z")
HASH = re.compile(r"[a-f0-9]{64}\Z")


class ReceiverError(Exception):
    def __init__(self, status, message):
        super().__init__(message)
        self.status = status


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                      allow_nan=False).encode("utf-8")


def valid_capture_network(data):
    """Accept only bounded, canonical, interface-local network metadata."""
    if (not isinstance(data, dict)
            or set(data) != {"link", "kind", "addresses", "gateway4", "gateway6", "dns"}
            or data["kind"] not in ("ethernet", "wifi", "virtual")
            or data["link"] not in ("up", "down", "dormant", "lowerlayerdown", "notpresent",
                                    "testing", "unknown")):
        return False
    try:
        for field in ("addresses", "dns"):
            values = data[field]
            if values is None:
                continue
            if not isinstance(values, list) or len(values) > 4:
                return False
            for value in values:
                if not isinstance(value, str) or "%" in value or len(value) > 43:
                    return False
                parsed = ipaddress.ip_interface(value) if field == "addresses" else ipaddress.ip_address(value)
                if str(parsed) != value or parsed.is_multicast or parsed.is_unspecified:
                    return False
            if len(set(values)) != len(values):
                return False
        for version in (4, 6):
            value = data[f"gateway{version}"]
            if value is None:
                continue
            if not isinstance(value, str) or "%" in value:
                return False
            gateway = ipaddress.ip_address(value)
            if (gateway.version != version or str(gateway) != value
                    or gateway.is_multicast or gateway.is_unspecified):
                return False
    except ValueError:
        return False
    return True


def utc():
    return datetime.now(timezone.utc).isoformat()


def private_directory(path):
    if path.is_symlink():
        raise OSError("Receiver storage must not be a symlink.")
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    m = path.stat()
    if m.st_uid != os.geteuid() or stat.S_IMODE(m.st_mode) != 0o700:
        raise OSError("Receiver storage must be owned by its service user, mode 0700.")


def private_file(path, *, missing=False):
    try:
        m = path.lstat()
    except FileNotFoundError:
        if missing:
            return
        raise
    if (not stat.S_ISREG(m.st_mode) or m.st_uid != os.geteuid()
            or m.st_mode & 0o077 or m.st_nlink != 1):
        raise OSError("Receiver files must be private regular files owned by the service user.")


def atomic_private(path, value):
    fd, name = tempfile.mkstemp(prefix=".receiver-", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(canonical(value) + b"\n"); f.flush(); os.fsync(f.fileno())
        os.replace(name, path)
        fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try: os.fsync(fd)
        finally: os.close(fd)
    finally:
        Path(name).unlink(missing_ok=True)


def decode_body(raw):
    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                raise ValueError("duplicate key")
            result[key] = value
        return result
    try:
        return json.loads(raw, object_pairs_hook=pairs,
                          parse_constant=lambda _: (_ for _ in ()).throw(ValueError("non-finite")))
    except (ValueError, UnicodeError, RecursionError):
        raise ReceiverError(400, "A valid JSON event is required.") from None


class HoneypotReceiver:
    def __init__(self, state_dir=DEFAULT_STATE, *, maximum_events=MAX_EVENTS):
        self.root = Path(state_dir)
        self.settings = self.root / "sensors.json"
        self.database = self.root / "events.sqlite3"
        self.maximum_events = maximum_events
        self.lock = threading.RLock()
        self.capture_reports = {}
        self.slots = threading.BoundedSemaphore(4)
        schemas = Path(__file__).resolve().parent / "schemas"
        self.validators = {kind: Draft202012Validator(json.loads((schemas / name).read_text()),
                                                    format_checker=FormatChecker())
                           for kind, name in [("ids-alert", "meercata-ids-v1.json"),
                                              ("health-transition", "meercata-health-v1.json")]}

    def sensors(self):
        if not self.settings.exists() and not self.settings.is_symlink():
            return {}
        private_directory(self.root)
        private_file(self.settings)
        if self.settings.stat().st_size > 16384:
            raise OSError("Receiver settings are too large.")
        value = decode_body(self.settings.read_bytes())
        if not isinstance(value, dict) or set(value) != {"schema_version", "sensors"} or value['schema_version'] != 1:
            raise OSError("Invalid receiver settings.")
        result = value['sensors']
        if not isinstance(result, dict) or len(result) > 32:
            raise OSError("Invalid receiver sensor inventory.")
        for name, row in result.items():
            if (not IDENTIFIER.fullmatch(name) or not isinstance(row, dict)
                    or not {"token_sha256", "interface"} <= set(row) <= {"token_sha256", "interface", "enabled"}
                    or 'enabled' in row and type(row['enabled']) is not bool
                    or not isinstance(row['token_sha256'], str) or not HASH.fullmatch(row['token_sha256'])
                    or not isinstance(row['interface'], str) or not INTERFACE.fullmatch(row['interface'])):
                raise OSError("Invalid receiver sensor settings.")
        return result

    def provision(self, sensor, interface, token):
        if (not IDENTIFIER.fullmatch(sensor) or not INTERFACE.fullmatch(interface)
                or not isinstance(token, str) or not re.fullmatch(r"[A-Za-z0-9_-]{43}", token)):
            raise ValueError("A valid sensor, interface and 32-byte URL-safe token are required.")
        private_directory(self.root)
        lockfile = self.root / 'settings.lock'
        private_file(lockfile, missing=True)
        fd = os.open(lockfile, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        with self.lock, os.fdopen(fd, 'a') as held:
            fcntl.flock(held, fcntl.LOCK_EX)
            private_directory(self.root)
            sensors = self.sensors()
            if sensor in sensors:
                raise ValueError("Sensor already exists; preserve its credentials and history.")
            if len(sensors) >= 32:
                raise ValueError("Receiver sensor limit reached.")
            sensors[sensor] = {"interface": interface,
                               "token_sha256": hashlib.sha256(token.encode()).hexdigest()}
            atomic_private(self.settings, {"schema_version": 1, "sensors": sensors})

    def authenticate(self, authorization):
        if not isinstance(authorization, str) or not re.fullmatch(r"Bearer [A-Za-z0-9_-]{43}", authorization):
            raise ReceiverError(401, "Sensor authentication required.")
        fingerprint = hashlib.sha256(authorization[7:].encode()).hexdigest()
        sensors = self.sensors()
        matched = None
        for name, row in sensors.items():
            if hmac.compare_digest(row['token_sha256'], fingerprint) and row.get('enabled', True):
                matched = (name, row)
        if matched is None:
            raise ReceiverError(401, "Sensor authentication required.")
        return matched

    def accept_capture(self, raw, authorization):
        """Replace one volatile reading. Never append telemetry to alert history."""
        with self.lock:
            name, settings = self.authenticate(authorization)
            sample = decode_body(raw)
            if not isinstance(sample, dict) or sample.get('interface') != settings['interface']:
                raise ReceiverError(409, 'Capture interface does not match the sensor.')
            base = {'schema_version', 'interface', 'sampled_ms', 'available'}
            if 'network' in sample:
                if not valid_capture_network(sample['network']):
                    raise ReceiverError(400, 'Invalid interface network settings.')
                base.add('network')
            counters = {'epoch', 'source', 'packets', 'drops', 'warning', 'critical'}
            available = sample.get('available')
            if (type(available) is not bool or set(sample) != (base | counters if available else base)
                    or type(sample['schema_version']) is not int or sample['schema_version'] != 1
                    or type(sample['sampled_ms']) is not int):
                raise ReceiverError(400, 'Invalid capture report.')
            now_ms = time.time_ns() // 1_000_000
            delay = now_ms - sample['sampled_ms']
            if not -10000 <= delay < CAPTURE_TTL_MS:
                raise ReceiverError(409, 'Check the sensor clock and report age.')
            if available and (
                    not isinstance(sample['epoch'], str) or not HASH.fullmatch(sample['epoch'])
                    or sample['source'] not in ('iface-stat', 'dump-counters')
                    or any(type(sample[k]) is not int for k in ('packets', 'drops'))
                    or not 0 <= sample['drops'] <= sample['packets'] <= 2**53 - 1
                    or any(type(sample[k]) not in (int, float) for k in ('warning', 'critical'))
                    or not 0 <= sample['warning'] < sample['critical'] <= 100):
                raise ReceiverError(400, 'Invalid capture counters.')
            now = time.monotonic()
            previous = self.capture_reports.get(name)
            if previous and previous['binding'] != settings:
                previous = None
            if previous and sample['sampled_ms'] <= previous['sample']['sampled_ms']:
                raise ReceiverError(409, 'Capture sample has already been superseded.')
            reading = {'status': 'unavailable', 'received': utc(), 'sampledMs': sample['sampled_ms']}
            if 'network' in sample:
                reading['network'] = sample['network']
            if available:
                packets, drops = sample['packets'], sample['drops']
                reading.update(status='baseline', warning=sample['warning'], critical=sample['critical'],
                               totalPackets=packets, totalDrops=drops,
                               totalPercent=100 * drops / packets if packets else None)
                if previous and now < previous['expires']:
                    old = previous['sample']
                    elapsed = sample['sampled_ms'] - old['sampled_ms']
                    if (old['available'] and old['epoch'] == sample['epoch'] and old['source'] == sample['source']
                            and 5000 <= elapsed <= 15000):
                        count, lost = packets - old['packets'], drops - old['drops']
                        if 0 <= lost <= count:
                            reading.update(packets=count, drops=lost, intervalMs=elapsed, status='idle')
                            if count:
                                rate = 100 * lost / count
                                level = ('critical' if rate >= sample['critical'] else
                                         'warning' if rate >= sample['warning'] else 'healthy')
                                reading.update(status=level, percent=rate)
            # Prune registrations removed by another process as well as in-portal edits.
            if len(self.capture_reports) >= 32 and name not in self.capture_reports:
                sensors = self.sensors()
                self.capture_reports = {k:v for k,v in self.capture_reports.items()
                                        if sensors.get(k) == v['binding']}
            self.capture_reports[name] = dict(binding=settings, sample=sample, reading=reading,
                                              expires=now + (CAPTURE_TTL_MS - max(0, delay))/1000)
            return {'status': 'accepted', 'interface': sample['interface'], 'sampled_ms': sample['sampled_ms']}

    def capture_snapshot(self):
        with self.lock:
            sensors = self.sensors()
            now = time.monotonic()
            rows = []
            for name, settings in sensors.items():
                prev = self.capture_reports.get(name)
                if not settings.get('enabled', True):
                    reading = {'status': 'revoked'}
                elif not prev or prev['binding'] != settings:
                    reading = {'status': 'waiting'}
                elif now >= prev['expires']:
                    reading = {'status': 'stale', 'received': prev['reading']['received']}
                else:
                    reading = dict(prev['reading'], validForMs=int((prev['expires'] - now)*1000))
                rows.append(dict(id=name, interface=settings['interface'], **reading))
            return {'schema_version': 1, 'sensors': rows}

    def validate(self, envelope, event_id, sensor):
        if (not isinstance(envelope, dict) or set(envelope) != {"schema_version", "source", "event_id", "event"}
                or type(envelope['schema_version']) is not int or envelope['schema_version'] != 1
                or envelope['source'] != 'meercata' or not isinstance(event_id, str)
                or not HASH.fullmatch(event_id) or envelope['event_id'] != event_id):
            raise ReceiverError(422, "Invalid Meercata envelope or idempotency key.")
        event = envelope['event']
        kind = event.get('event') if isinstance(event, dict) else None
        validator = self.validators.get(kind) if isinstance(kind, str) else None
        if validator is None or not validator.is_valid(event):
            raise ReceiverError(422, "Unsupported or invalid Meercata event.")
        if type(event['schema_version']) is not int or type(event['sequence']) is not int:
            raise ReceiverError(422, "Invalid event version or sequence.")
        try:
            generated = datetime.fromisoformat(event['generated_utc'].replace('Z', '+00:00'))
            if not event['generated_utc'].endswith('Z') or generated.tzinfo != timezone.utc:
                raise ValueError()
        except (ValueError, AttributeError):
            raise ReceiverError(422, "An event UTC timestamp is required.") from None
        try:
            encoded = canonical(event)
        except (ValueError, UnicodeError, RecursionError):
            raise ReceiverError(422, "Invalid event encoding.") from None
        if hashlib.sha256(encoded).hexdigest() != event_id:
            raise ReceiverError(422, "Event identity does not match its content.")
        if kind == 'ids-alert':
            if event['interface'] != sensor['interface']:
                raise ReceiverError(422, "Event interface does not match this sensor.")
            for name in ['src_ip', 'dest_ip']:
                if event['alert'][name] is not None:
                    try: ipaddress.ip_address(event['alert'][name])
                    except ValueError: raise ReceiverError(422, "Invalid event address.") from None
        else:
            state = event['state_after']
            if (event['sequence'] != state['sequence'] or event['current'] != {
                    'status': state['status'], 'fingerprint': state['fingerprint']}
                    or event['health_report_sha256'] != state['health_report_sha256']
                    or (event['reason'] == 'baseline' and event['previous'] is not None)):
                raise ReceiverError(422, "Health state does not match its event or sensor.")
        return event, encoded.decode()

    def connect(self):
        private_directory(self.root)
        private_file(self.database, missing=True)
        for suffix in ['-journal', '-wal', '-shm']:
            private_file(Path(str(self.database) + suffix), missing=True)
        if not self.database.exists():
            fd = os.open(self.database, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
            os.close(fd)
        connection = sqlite3.connect(self.database, timeout=2)
        connection.row_factory = sqlite3.Row
        try:
            connection.execute('PRAGMA page_size=4096')
            connection.execute('PRAGMA journal_mode=DELETE')
            connection.execute('PRAGMA synchronous=FULL')
            connection.execute('PRAGMA max_page_count=' + str(MAX_DB_PAGES))
            connection.execute('CREATE TABLE IF NOT EXISTS events ('
                               'id INTEGER PRIMARY KEY, sensor TEXT NOT NULL, event_id TEXT NOT NULL, '
                               'received TEXT NOT NULL, kind TEXT NOT NULL, severity INTEGER, '
                               'generated TEXT NOT NULL, payload TEXT NOT NULL, UNIQUE(sensor,event_id))')
            connection.execute('CREATE INDEX IF NOT EXISTS event_filter ON events(sensor,kind,severity,id)')
            connection.commit()
        except BaseException:
            connection.close(); raise
        return connection

    def accept(self, raw, authorization, event_id):
        if len(raw) > MAX_BODY:
            raise ReceiverError(413, "Event exceeds the receiver limit.")
        name, sensor = self.authenticate(authorization)
        event, payload = self.validate(decode_body(raw), event_id, sensor)
        with self.lock, closing(self.connect()) as db:
            # Access may have changed while validating the body outside the registry lock.
            if self.authenticate(authorization) != (name, sensor):
                raise ReceiverError(401, "Sensor authentication required.")
            db.execute('BEGIN IMMEDIATE')
            duplicate = db.execute('SELECT event_id FROM events WHERE sensor=? AND event_id=?',
                                   (name, event_id)).fetchone()
            if duplicate:
                return {'accepted': True, 'duplicate': True, 'event_id': event_id}
            if db.execute('SELECT count(*) FROM events').fetchone()[0] >= self.maximum_events:
                raise ReceiverError(503, "Receiver storage is full; queued delivery should retry.")
            db.execute('INSERT INTO events(sensor,event_id,received,kind,severity,generated,payload) '
                       'VALUES(?,?,?,?,?,?,?)', (name, event_id, utc(), event['event'],
                       event.get('alert', {}).get('severity'),
                       datetime.fromisoformat(event['generated_utc'].replace('Z', '+00:00')).isoformat(timespec='microseconds'), payload))
            db.commit()  # A 2xx response is sent only after this FULL-synchronous commit.
        return {'accepted': True, 'duplicate': False, 'event_id': event_id}

    @staticmethod
    def archived_sensor_ids(db, sensors):
        return [row[0] for row in db.execute('SELECT DISTINCT sensor FROM events ORDER BY sensor')
                if row[0] not in sensors]

    def snapshot(self, *, sensor='', kind='', priority='', before='', limit='50'):
        if ((sensor and not IDENTIFIER.fullmatch(sensor)) or kind not in {'', 'ids-alert', 'health-transition'}
                or priority not in {'', '1', '2', '3', '4'} or len(limit) > 3 or not limit.isascii() or not limit.isdecimal()
                or not 1 <= int(limit) <= 100 or (before and (len(before) > 19 or not before.isascii() or not before.isdecimal()))):
            raise ReceiverError(400, "Invalid event filters.")
        sensors = self.sensors()
        if not sensors and not self.database.exists() and not self.database.is_symlink():
            return {'configured': False, 'total': 0, 'maximum': self.maximum_events,
                    'storageFull': False, 'sensors': [], 'archivedSensorIds': [], 'events': [], 'nextBefore': None}
        clauses, values = [], []
        for column, value in [('sensor', sensor), ('kind', kind), ('severity', priority)]:
            if value:
                clauses.append(column + '=?'); values.append(value)
        if before:
            if int(before) > 2**63 - 1: raise ReceiverError(400, "Invalid event cursor.")
            clauses.append('id<?'); values.append(int(before))
        with self.lock, closing(self.connect()) as db:
            total = db.execute('SELECT count(*) FROM events').fetchone()[0]
            archived = self.archived_sensor_ids(db, sensors)
            pages = db.execute('PRAGMA page_count').fetchone()[0]
            summaries = []
            for name, settings in sensors.items():
                latest = db.execute('SELECT received FROM events WHERE sensor=? ORDER BY id DESC LIMIT 1', (name,)).fetchone()
                health = db.execute("SELECT payload,received FROM events WHERE sensor=? AND kind='health-transition' ORDER BY generated DESC,id DESC LIMIT 1", (name,)).fetchone()
                summaries.append({'id': name, 'interface': settings['interface'],
                                  'enabled': settings.get('enabled', True),
                                  'lastReceived': latest[0] if latest else None,
                                  'lastHealth': {'status': json.loads(health[0])['current']['status'],
                                                 'generated': json.loads(health[0])['generated_utc'],
                                                 'received': health[1]} if health else None})
            sql = 'SELECT * FROM events' + (' WHERE ' + ' AND '.join(clauses) if clauses else '')
            rows = db.execute(sql + ' ORDER BY id DESC LIMIT ?', [*values, int(limit) + 1]).fetchall()
            items = [{'id': r['id'], 'sensor': r['sensor'], 'event_id': r['event_id'],
                      'received': r['received'], 'event': json.loads(r['payload'])} for r in rows[:int(limit)]]
        return {'configured': bool(sensors), 'archivedSensorIds': archived,
                'total': total, 'maximum': self.maximum_events,
                'storageFull': total >= self.maximum_events or pages >= MAX_DB_PAGES,
                'storageBytes': pages * 4096, 'sensors': summaries, 'events': items,
                'nextBefore': str(items[-1]['id']) if len(rows) > int(limit) else None}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('command', choices=['provision', 'status'])
    parser.add_argument('--state-dir', type=Path, default=DEFAULT_STATE)
    parser.add_argument('--sensor', default='meercata-wlan0')
    parser.add_argument('--interface', default='wlan0')
    parser.add_argument('--token-file', type=Path)
    args = parser.parse_args()
    receiver = HoneypotReceiver(args.state_dir)
    if args.command == 'status':
        value = receiver.snapshot(); value.pop('events'); print(json.dumps(value)); return
    if args.token_file is None:
        parser.error('--token-file is required; the credential is never printed')
    if args.token_file.exists() or args.token_file.is_symlink():
        raise SystemExit('Token output already exists; preserve its credential.')
    token = secrets.token_urlsafe(32)
    fd = os.open(args.token_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(fd, 'w') as f:
            f.write(token + '\n'); f.flush(); os.fsync(f.fileno())
        receiver.provision(args.sensor, args.interface, token)
    except BaseException:
        args.token_file.unlink(missing_ok=True); raise
    print('Sensor provisioned. Credential saved privately; event history is unchanged.')


if __name__ == '__main__':
    main()
