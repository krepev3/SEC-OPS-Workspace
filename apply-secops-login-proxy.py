#!/usr/bin/env python3
"""Operator-run Nginx login guard deployment; backs up and rolls back on failure."""
from datetime import datetime
import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import urllib.error
import urllib.request

BASELINE = 'e578d65855bd9c5daf54d2316c49815892b276bc242adee480287ae2d4ecf40c'


def main():
    if os.geteuid() != 0:
        raise SystemExit('Run this reviewed deployment with sudo python3 apply-secops-login-proxy.py.')
    target = Path('/etc/nginx/sites-available/secops')
    source = Path(__file__).resolve().with_name('secops-nginx-auth.conf')
    if target.is_symlink() or not target.is_file():
        raise SystemExit('Expected a regular SEC//OPS Nginx site file; no change made.')
    previous, desired = target.read_bytes(), source.read_bytes()
    if previous == desired:
        print('The SEC//OPS Nginx login guard is already installed.'); return
    if hashlib.sha256(previous).hexdigest() != BASELINE:
        raise SystemExit('The installed Nginx site changed since review. Merge the auth guard manually; no change made.')
    try:
        urllib.request.urlopen('http://127.0.0.1:8080/api/auth/check', timeout=5).close()
        raise SystemExit('Expected the protected session check; activate the portal update first.')
    except urllib.error.HTTPError as error:
        if error.code != 401: raise SystemExit('Activate the portal session endpoint before deploying this proxy change.')
    backup = target.with_name('secops.pre-login-' + datetime.now().strftime('%Y%m%d-%H%M%S-%f'))
    shutil.copy2(target, backup)
    descriptor, name = tempfile.mkstemp(prefix='.secops-login-', dir=target.parent)
    staged = Path(name)
    try:
        with os.fdopen(descriptor, 'wb') as stream:
            os.fchmod(stream.fileno(), 0o644); stream.write(desired); stream.flush(); os.fsync(stream.fileno())
        os.replace(staged, target)
        try:
            subprocess.run(['nginx', '-t'], check=True)
            subprocess.run(['systemctl', 'reload', 'nginx'], check=True)
        except (OSError, subprocess.CalledProcessError):
            shutil.copy2(backup, target)
            subprocess.run(['nginx', '-t'], check=True)
            subprocess.run(['systemctl', 'reload', 'nginx'], check=True)
            raise SystemExit('Proxy deployment failed and the previous site was restored.') from None
    finally:
        staged.unlink(missing_ok=True)
    print('Nginx login guards installed. Previous configuration: ' + str(backup))


if __name__ == '__main__':
    main()
