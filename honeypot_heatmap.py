"""Read-only P1/P2/P3 aggregation over the Meercata receiver's durable history."""
from __future__ import annotations

from contextlib import closing
from datetime import datetime, timedelta, timezone
import json
import re
from zoneinfo import ZoneInfo

from honeypot_receiver import IDENTIFIER, ReceiverError

HEATMAP_PATH = '/api/honeypot/meercata/heatmap'
LOCAL_ZONE = ZoneInfo('Asia/Kuala_Lumpur')
WINDOWS = {'24h': (24, timedelta(hours=1)), '7d': (7, timedelta(days=1)), '30d': (30, timedelta(days=1))}


def alert_time(value):
    """Do not substitute arrival/forwarder time when the original event time is unknown."""
    if not isinstance(value, str):
        return None
    try:
        stamp = datetime.fromisoformat(value.replace('Z', '+00:00'))
        if stamp.tzinfo is None:
            return None
        return stamp.astimezone(timezone.utc)
    except (ValueError, OverflowError):
        return None


def priority_heatmap(receiver, *, sensor='', window='24h', priority='', bucket='', before='', limit='50', anchor='', now=None):
    if not all(isinstance(value, str) for value in (sensor, window, priority, bucket, before, limit, anchor)):
        raise ReceiverError(400, 'Invalid heatmap filters.')
    if (sensor and not IDENTIFIER.fullmatch(sensor)
            or window not in WINDOWS or priority not in {'', '1', '2', '3'}
            or not isinstance(bucket, str) or bucket and not re.fullmatch(r'[0-9]{1,2}', bucket)
            or not isinstance(before, str) or before and not re.fullmatch(r'[0-9]{1,19}', before)
            or not isinstance(limit, str) or not re.fullmatch(r'[0-9]{1,3}', limit)
            or not 1 <= int(limit) <= 100
            or bucket and not priority or before and not priority):
        raise ReceiverError(400, 'Invalid heatmap filters.')
    if before and int(before) > 2**63-1:
        raise ReceiverError(400, 'Invalid heatmap cursor.')
    size, step = WINDOWS[window]
    if bucket and int(bucket) >= size:
        raise ReceiverError(400, 'Invalid time bucket.')
    now = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    if anchor:
        frozen = alert_time(anchor) if len(anchor) <= 64 else None
        if not frozen or not now-timedelta(days=31) <= frozen <= now+timedelta(minutes=1):
            raise ReceiverError(400, 'This heatmap selection has expired. Refresh the heatmap.')
        now = frozen
    local = now.astimezone(LOCAL_ZONE)
    edge = local.replace(minute=0, second=0, microsecond=0)
    if window != '24h':
        edge = edge.replace(hour=0)
    start = (edge - step*(size-1)).astimezone(timezone.utc)
    buckets = [{'start':(start+step*i).isoformat(),
                'end':min(start+step*(i+1),now).isoformat(),
                'partial':i == size-1} for i in range(size)]
    rows = [{'priority':p,'total':0,'counts':[0]*size} for p in (1,2,3)]
    selection = None
    if priority:
        selection = {'priority':int(priority),'bucket':int(bucket) if bucket else None,
                     'total':0,'events':[],'nextBefore':None}
    data = {'configured':False,'window':window,'timezone':'Asia/Kuala_Lumpur',
            'generatedAt':now.isoformat(),'start':start.isoformat(),'end':now.isoformat(),
            'buckets':buckets,'rows':rows,'total':0,'maximum':0,
            'unknownTime':0,'futureTime':0,'sensors':[],'archivedSensorIds':[],'selection':selection,
            'basis':'Original alert timestamp; unique accepted IDS events only. Health transitions and P4 are excluded.',
            'coverage':'Zero means no accepted alerts in that bucket. It does not establish continuous capture or complete delivery.'}
    sensors = receiver.sensors()
    data['sensors'] = sorted(sensors)
    if not sensors and not receiver.database.exists() and not receiver.database.is_symlink():
        return data
    data['configured'] = bool(sensors)
    clause = "kind='ids-alert' AND severity IN (1,2,3)"
    values = []
    if sensor:
        clause += ' AND sensor=?'; values.append(sensor)
    selected = []
    with receiver.lock, closing(receiver.connect()) as db:
        data['archivedSensorIds'] = receiver.archived_sensor_ids(db, sensors)
        if sensor and sensor not in sensors and sensor not in data['archivedSensorIds']:
            raise ReceiverError(400, 'Unknown sensor.')
        # Counts are independent of both history-page and popup-page cursors.
        for record in db.execute('SELECT id,sensor,event_id,received,severity,payload FROM events WHERE '+clause+' ORDER BY id DESC', values):
            event = json.loads(record['payload'])
            at = alert_time(event.get('alert',{}).get('timestamp'))
            if at is None:
                data['unknownTime'] += 1; continue
            if at > now:
                data['futureTime'] += 1; continue
            if at < start:
                continue
            index = int((at-start).total_seconds() // step.total_seconds())
            if not 0 <= index < size:
                continue
            row = rows[record['severity']-1]
            row['total'] += 1; row['counts'][index] += 1; data['total'] += 1
            if selection and record['severity'] == int(priority) and (not bucket or index == int(bucket)):
                selection['total'] += 1
                if (not before or record['id'] < int(before)) and len(selected) <= int(limit):
                    selected.append({'id':record['id'],'sensor':record['sensor'],'event_id':record['event_id'],
                                     'received':record['received'],'event':event})
    data['maximum'] = max((count for row in rows for count in row['counts']), default=0)
    if selection:
        selection['events'] = selected[:int(limit)]
        if len(selected) > int(limit):
            selection['nextBefore'] = str(selection['events'][-1]['id'])
    return data
