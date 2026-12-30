"""Conservative Linux security-event normalization. No command arguments or original raw logs persist."""
from __future__ import annotations

import hashlib
import ipaddress
import os
import pwd
import re
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import PurePosixPath

CATEGORIES = {'authentication':'Authentication', 'privilege':'Privilege Escalation', 'users':'User Management', 'services':'Service Activity', 'execution':'Process Execution', 'files':'File Integrity', 'network':'Network/Firewall', 'system':'Kernel/System', 'audit':'Audit/Security'}
SEVERITIES = ('critical', 'error', 'warning', 'info', 'debug')
OUTCOMES = ('success', 'failure', 'blocked', 'denied', 'unknown')
PRIORITIES = {0:'critical',1:'critical',2:'critical',3:'error',4:'warning',5:'info',6:'info',7:'debug'}
SOURCE_LABELS = {'journal':'System journal','auth_log':'auth.log','secure_log':'secure','syslog':'syslog','messages':'messages','auditd':'auditd'}


def now_iso():
    return datetime.now(timezone.utc).isoformat(timespec='microseconds')


def text(value, limit=2048):
    if not isinstance(value, str):
        return ''
    # Strip terminal escapes, controls and bidi controls before presentation/storage.
    value = re.sub(r'\x1b\[[0-?]*[ -/]*[@-~]', '', value)
    value = ''.join(ch if ch >= ' ' and ch not in '\x7f\u200e\u200f\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069' else ' ' for ch in value)
    return ' '.join(value.split())[:limit]


def redact(value, limit=2048):
    value = text(value, 65536)
    if re.search(r'-----BEGIN[^-]*(?:PRIVATE KEY|OPENSSH)|\b(?:Proxy-)?Authorization\s*:', value, re.I):
        return '[Sensitive log content omitted]'
    # A sudo command's arguments and the entire value tail can contain unlabelled secrets.
    value = re.sub(r'\bCOMMAND\s*=.*', 'COMMAND=[command arguments omitted]', value, flags=re.I)
    value = re.sub(r'\b(?:password|passwd|pwd|token|secret|api[-_]?key|client[-_]?secret|cookie|session[-_]?id|access[-_]?key)\s*[:=].*', '[Credential fields omitted]', value, flags=re.I)
    value = re.sub(r'https?://\S+', '[URL omitted]', value, flags=re.I)
    value = re.sub(r'\b(?:Bearer|Basic)\s+\S+', '[Authorization omitted]', value, flags=re.I)
    value = re.sub(r'\b(?:gh[pousr]_[A-Za-z0-9_]+|github_pat_[A-Za-z0-9_]+|AKIA[A-Z0-9]{16}|xox[baprs]-[A-Za-z0-9-]+|sk-[A-Za-z0-9_-]{16,}|eyJ[A-Za-z0-9_-]{12,}\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+)\b', '[Token omitted]', value)
    value = re.sub(r'(?<![A-Za-z0-9])[A-Za-z0-9+/=_-]{64,}(?![A-Za-z0-9])', '[Long value omitted]', value)
    return value[:limit]


def identity(value, limit=100):
    return redact(value, limit) if isinstance(value, str) else None


def number(value):
    try:
        parsed = int(value)
        return parsed if 0 <= parsed < 4294967295 else None
    except (ValueError, TypeError):
        return None


@lru_cache(maxsize=256)
def uid_name(value):
    uid = number(value)
    if uid is None:
        return None
    try:
        return identity(pwd.getpwuid(uid).pw_name)
    except KeyError:
        return str(uid)


def ip(value):
    try:
        return str(ipaddress.ip_address(value))
    except (ValueError, TypeError):
        return None


def timestamp(value):
    try:
        dt = datetime.fromisoformat(value.replace('Z','+00:00'))
        if dt.tzinfo is None:
            return None
        return dt.astimezone(timezone.utc).isoformat(timespec='microseconds')
    except (ValueError, TypeError, AttributeError, OverflowError):
        return None


def epoch(value):
    try:
        dt = datetime.fromtimestamp(float(value), timezone.utc)
        return dt.isoformat(timespec='microseconds') if 2000 <= dt.year <= 2200 else None
    except (ValueError, TypeError, OverflowError, OSError):
        return None


def base_event(at, host, source, process, pid, message, severity='info', unit=None, uid=None):
    received = now_iso()
    return {'timestamp': at or received, 'received_at': received, 'hostname': identity(host) or 'unknown', 'source': source, 'category':'system', 'severity': severity if severity in SEVERITIES else 'info', 'service':identity(unit or process), 'username':uid_name(uid), 'process':identity(process), 'pid':number(pid), 'action':'system_event', 'outcome':'unknown', 'message':redact(message), 'source_ip':None, 'metadata':{'timestamp_estimated':not bool(at), 'redaction':'allowlisted source fields; command arguments omitted'}, 'raw_event':{}}


def classify(event, original, transport=''):
    """Classify from transient input. Only the redacted message is retained."""
    message, proc = text(original,65536), (event['process'] or '').lower()
    lower = message.lower()
    if proc.startswith('sshd') or proc in {'ssh','login','su','su-l','gdm-password','lightdm','systemd-logind'} or ('pam_' in lower and 'sudo' not in lower):
        event.update(category='authentication', action='authentication', outcome='unknown')
        if re.search(r'failed password|failed publickey|authentication failure|invalid user|failed login|login incorrect',lower):
            event.update(action='login',outcome='failure',severity='warning')
        elif re.search(r'accepted (?:password|publickey|keyboard)|successful login',lower):
            event.update(action='login',outcome='success')
        elif 'session opened' in lower or 'new session' in lower:
            event.update(action='session_open',outcome='success')
        elif 'session closed' in lower or 'removed session' in lower:
            event.update(action='session_close',outcome='success')
        user = re.search(r'(?:for (?:invalid user |user )?|Invalid user |user=)([A-Za-z0-9_.@-]+)',message,re.I)
        if user: event['username']=identity(user.group(1))
    elif proc in {'sudo','sudo-rs','pkexec'} or 'sudo:' in lower or 'pam_unix(sudo:' in lower:
        event.update(category='privilege', action='sudo' if 'sudo' in proc or 'sudo' in lower else 'privileged_command')
        denied=bool(re.search(r'authentication failure|incorrect password|not in the sudoers|not allowed|permission denied|command not allowed|authentication failed',lower))
        event.update(outcome='failure' if denied else 'success' if 'command=' in lower or 'session opened' in lower else 'unknown',severity='warning' if denied else event['severity'])
        user=re.search(r'^\s*([A-Za-z0-9_.@-]+)\s*:',message)
        if user:event['username']=identity(user.group(1))
        event['metadata']['outcome_scope']='sudo authorization/session only; command completion not inferred'
    elif proc in {'useradd','userdel','usermod','groupadd','groupdel','groupmod','passwd','chpasswd','gpasswd','adduser','deluser'}:
        event.update(category='users',action=proc,outcome='failure' if re.search(r'fail|denied|error',lower) else 'success')
        user=re.search(r'(?:name=|for (?:user )?|user[ :]+)([A-Za-z0-9_.@-]+)',message,re.I)
        if user:event['username']=identity(user.group(1))
    elif proc in {'systemd','init'} or re.search(r'\b(?:main process exited|failed with result|scheduled restart job)\b',lower):
        event.update(category='services')
        if re.search(r'failed|failure|main process exited.*(?:failure|signal|status=[1-9])',lower):event.update(action='failure',outcome='failure',severity='error')
        elif 'restart' in lower:event.update(action='restart',outcome='unknown')
        elif re.search(r'\b(?:stopped|deactivated successfully)\b',lower):event.update(action='stop',outcome='success')
        elif re.search(r'\bstarted\b',lower):event.update(action='start',outcome='success')
        elif re.search(r'\bstarting\b',lower):event.update(action='start',outcome='unknown')
        elif re.search(r'\bstopping\b',lower):event.update(action='stop',outcome='unknown')
        elif re.search(r'\breload',lower):event.update(action='reload',outcome='success' if 'reloaded' in lower else 'unknown')
        else:return None
        unit=re.search(r'\b([A-Za-z0-9@_.:-]+\.(?:service|socket|timer|target|mount))\b',message)
        if unit:event['service']=identity(unit.group(1))
    elif re.search(r'\b(?:UFW|IPTABLES|NFTABLES)\b|\b(?:IN=\S*\s+OUT=|SRC=\S+.*DST=)',message,re.I):
        event.update(category='network',action='blocked' if re.search(r'block|drop|reject|deny',lower) else 'firewall_event',outcome='blocked' if re.search(r'block|drop|reject|deny',lower) else 'unknown')
    elif proc in {'audit','auditd','audispd'} or re.search(r'avc:.*denied|apparmor=.*denied|audit.*(?:lost|backlog)',lower):
        event.update(category='audit',action='security_event',outcome='denied' if 'denied' in lower else 'unknown')
        if 'denied' in lower:event['severity']='warning'
    elif transport=='kernel' or proc=='kernel':
        event.update(category='system',action='kernel_event')
    elif event['severity'] not in {'critical','error','warning'}:
        return None
    match=re.search(r'\bfrom ([0-9a-fA-F:.]+)|\bSRC=([0-9a-fA-F:.]+)|\brhost=([0-9a-fA-F:.]+)',message)
    if match:event['source_ip']=ip(next(value for value in match.groups() if value))
    return event


def from_journal(record, host='unknown'):
    if not isinstance(record,dict) or not isinstance(record.get('MESSAGE'),str):return None
    message=record['MESSAGE']
    try:priority=PRIORITIES.get(int(record.get('PRIORITY',6)),'info')
    except (ValueError,TypeError):priority='info'
    at=epoch(int(record['__REALTIME_TIMESTAMP'])/1000000) if isinstance(record.get('__REALTIME_TIMESTAMP'),str) and record['__REALTIME_TIMESTAMP'].isdigit() else None
    process=record.get('SYSLOG_IDENTIFIER') or record.get('_COMM') or ('kernel' if record.get('_TRANSPORT')=='kernel' else '')
    unit=record.get('UNIT') or record.get('_SYSTEMD_UNIT')
    event=base_event(at,record.get('_HOSTNAME') or host,'journal',process,record.get('_PID'),message,priority,unit,record.get('_UID'))
    event=classify(event,message,record.get('_TRANSPORT',''))
    if event:
        event['raw_event']={key:value for key,value in {'MESSAGE':event['message'],'PRIORITY':priority,'_SYSTEMD_UNIT':identity(unit),'SYSLOG_IDENTIFIER':event['process'],'_PID':event['pid'],'_HOSTNAME':event['hostname'],'__REALTIME_TIMESTAMP':event['timestamp']}.items() if value is not None}
    return event


SYSLOG=re.compile(r'^(?P<at>[A-Z][a-z]{2}\s+\d{1,2}\s+\d\d:\d\d:\d\d|\d{4}-\d\d-\d\dT\S+)\s+(?P<host>\S+)\s+(?P<proc>[^\s\[:]+)(?:\[(?P<pid>\d+)\])?:\s*(?P<msg>.*)$')


def from_syslog(line, source, host='unknown', clock=None):
    match=SYSLOG.match(line)
    if not match:return None
    values=match.groupdict();clock=clock or datetime.now().astimezone();at=timestamp(values['at']);estimated=False
    if not at:
        try:
            dt=datetime.strptime(f'{clock.year} {values["at"]}','%Y %b %d %H:%M:%S').replace(tzinfo=clock.tzinfo)
            if (dt-clock).total_seconds()>86400:dt=dt.replace(year=dt.year-1)
            at=dt.astimezone(timezone.utc).isoformat(timespec='microseconds');estimated=True
        except ValueError:return None
    msg=values['msg'];severity='error' if re.search(r'\b(?:error|failed|failure|fatal)\b',msg,re.I) else 'info'
    event=classify(base_event(at,values['host'] or host,source,values['proc'],values['pid'],msg,severity),msg,'kernel' if values['proc']=='kernel' else '')
    if event:
        event['metadata']['timestamp_estimated']=estimated
        event['metadata']['timestamp_basis']='host local timezone and inferred year' if estimated else 'source offset'
        event['raw_event']={'timestamp':event['timestamp'],'hostname':event['hostname'],'program':event['process'],'pid':event['pid'],'message':event['message']}
    return event


AUDIT_ID=re.compile(r'\btype=([A-Z0-9_]+)\b.*?\bmsg=audit\((\d+(?:\.\d+)?):(\d+)\)')
AUDIT_KV=re.compile(r'\b([A-Za-z_][A-Za-z0-9_]*)=(?:"([^"\n]*)"|\x27([^\x27\n]*)\x27|([^\s]+))')
AUDIT_FIELDS={'acct','uid','auid','pid','comm','exe','res','success','op','unit','name','nametype','addr','hostname','terminal','arch','syscall','key','a1','a2'}


def audit_record(line):
    match=AUDIT_ID.search(line)
    if not match:return None
    kind,when,serial=match.groups();fields={}
    def extract(value):
        for item in AUDIT_KV.finditer(value):
            key=item.group(1);val=next((part for part in item.groups()[1:] if part is not None),'')
            if key=='msg' and val.startswith(('op=','uid=','acct=','unit=')):extract_nested(val)
            elif key in AUDIT_FIELDS:fields.setdefault(key,val[:1024])
    def extract_nested(value):
        for item in AUDIT_KV.finditer(value):
            if item.group(1) in AUDIT_FIELDS:fields.setdefault(item.group(1),next((part for part in item.groups()[1:] if part is not None),'')[:1024])
    # EXECVE/PROCTITLE arguments are never parsed or retained.
    if kind not in {'EXECVE','PROCTITLE','EOE'}:extract(line)
    return {'type':kind,'epoch':when,'serial':serial,'fields':fields}


FILE_OPS_X64={82:'rename',83:'create_directory',84:'remove_directory',85:'create_file',86:'link',87:'delete',88:'symlink',90:'chmod',91:'chmod',92:'chown',93:'chown',94:'chown',76:'truncate',77:'truncate',258:'create_directory',260:'chown',263:'delete',264:'rename',265:'link',266:'symlink',268:'chmod',316:'rename'}
FILE_OPS_ARM64={34:'create_directory',35:'delete',36:'symlink',37:'link',38:'rename',45:'truncate',46:'truncate',53:'chmod',54:'chown',55:'chown',276:'rename'}


def from_audit(records,host='unknown',partial=False):
    if not records:return None
    kinds={row['type'] for row in records};fields={}
    for row in records:
        for key,value in row['fields'].items():fields.setdefault(key,value)
    event=base_event(epoch(records[0]['epoch']),host,'auditd',PurePosixPath(fields.get('exe','')).name or fields.get('comm','auditd'),fields.get('pid'),'Audit security event')
    event['username']=identity(fields.get('acct')) or uid_name(fields.get('auid')) or uid_name(fields.get('uid'))
    result=fields.get('res') or fields.get('success','')
    event['outcome']='success' if result.lower() in {'success','successful','yes','1'} else 'failure' if result.lower() in {'failed','failure','no','0'} else 'unknown'
    if event['outcome']=='failure':event['severity']='warning'
    if kinds & {'USER_AUTH','USER_LOGIN','USER_ACCT','USER_START','USER_END','USER_LOGOUT','LOGIN'}:
        event.update(category='authentication',action='login' if kinds & {'USER_AUTH','USER_LOGIN','LOGIN'} else 'session_open' if 'USER_START' in kinds else 'session_close' if kinds & {'USER_END','USER_LOGOUT'} else 'account_check')
    elif kinds & {'ADD_USER','DEL_USER','ADD_GROUP','DEL_GROUP','USER_MGMT','GRP_MGMT','USER_CHAUTHTOK','USER_ROLE_CHANGE'}:
        event.update(category='users',action=sorted(kinds-{'EOE','PROCTITLE'})[0].lower())
    elif kinds & {'USER_CMD','CRED_ACQ','CRED_REFR','CRED_DISP'}:
        event.update(category='privilege',action='sudo' if event['process'] in {'sudo','sudo-rs'} else 'privileged_command' if 'USER_CMD' in kinds else 'credential_event')
        event['metadata']['outcome_scope']='audit authorization/credential event; command completion not inferred'
    elif kinds & {'SERVICE_START','SERVICE_STOP'}:
        event.update(category='services',action='start' if 'SERVICE_START' in kinds else 'stop',service=identity(fields.get('unit')))
        if event['outcome']=='failure':event['severity']='error'
    elif kinds & {'CONFIG_CHANGE','DAEMON_CONFIG','DAEMON_START','DAEMON_END','DAEMON_ABORT','DAEMON_ERR','MAC_POLICY_LOAD','MAC_CONFIG_CHANGE'}:
        event.update(category='audit',action='configuration_change' if kinds & {'CONFIG_CHANGE','DAEMON_CONFIG','MAC_POLICY_LOAD','MAC_CONFIG_CHANGE'} else 'audit_daemon_event')
    elif kinds & {'AVC','USER_AVC','SELINUX_ERR','SECCOMP','ANOM_ABEND','ANOM_LOGIN_FAILURES'}:
        event.update(category='audit',action='security_denial',outcome='denied',severity='warning')
    elif 'EXECVE' in kinds or (fields.get('arch')=='c000003e' and fields.get('syscall') in {'59','322'}) or (fields.get('arch')=='c00000b7' and fields.get('syscall') in {'221','281'}) or (fields.get('arch')=='40000003' and fields.get('syscall') in {'11','358'}):
        event.update(category='execution',action='execute')
    else:
        operations=FILE_OPS_X64 if fields.get('arch')=='c000003e' else FILE_OPS_ARM64 if fields.get('arch')=='c00000b7' else {}
        operation=operations.get(number(fields.get('syscall')))
        if not operation and any(row['fields'].get('nametype') in {'CREATE','DELETE'} for row in records):operation='create_or_delete'
        if not operation and fields.get('arch')=='c000003e' and fields.get('syscall') in {'2','257'}:
            try:
                flags=int(fields.get('a1' if fields['syscall']=='2' else 'a2','0'),16)
                if flags & (1|2|64|512):operation='write_access'
            except ValueError:pass
        event.update(category='files' if operation else 'audit',action=operation or 'audited_syscall')
    event['source_ip']=ip(fields.get('addr'))
    paths=[redact(row['fields']['name'],256) for row in records if row['type']=='PATH' and row['fields'].get('name') not in {None,'(null)'}][:12]
    event['metadata'].update(audit_types=sorted(kinds),audit_serial=records[0]['serial'],uid=number(fields.get('uid')),audit_partial=bool(partial))
    if paths and event['category']=='files':event['metadata']['paths']=paths
    event['message']=redact(f"Audit {event['action'].replace('_',' ')} · {event['process'] or 'process not supplied'} · {event['outcome']}" + (' · '+', '.join(paths) if event['category']=='files' else ''))
    event['raw_event']={'record_types':sorted(kinds),'audit_timestamp':event['timestamp'],'audit_serial':records[0]['serial'],'fields':{key:redact(value,256) for key,value in fields.items() if key in {'acct','uid','auid','pid','res','success','op','unit','arch','syscall','nametype'}},'process':event['process'],'paths':paths if event['category']=='files' else [],'arguments':'omitted'}
    return event


def fingerprint(event):
    # Cross-source exact-message correlation only; repeated observations within one source stay distinct.
    proc=(event.get('process') or '').lower()
    if proc.startswith('sshd') or proc=='ssh':proc='sshd'
    parts=[event['timestamp'].split('.')[0].replace('+00:00',''),event['hostname'],proc,str(event.get('pid') or ''),event['category'],event['action'],event['outcome'],event['message']]
    return hashlib.sha256('\0'.join(parts).encode()).hexdigest()
