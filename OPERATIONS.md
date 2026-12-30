# SEC//OPS Operational Requirements

SEC//OPS runs as a persistent local web portal with HTTPS, browser terminals,
and an optional Apache Guacamole remote-access gateway. Normal operation
requires the host, services, network paths, and credentials below.

## Host requirements

- Linux x86_64 with systemd and Python 3.
- User and group `secops`; the current service paths assume the project is at
  `/home/secops/Documents/SEC⁄⁄OPS`.
- Nginx, Avahi, Docker Engine, and Docker Compose v2.
- Docker, SEC//OPS, Nginx, and Avahi enabled at boot.
- Sufficient disk space for Docker images and the persistent PostgreSQL volume.

## Required services

| Component | Required state | Purpose |
| --- | --- | --- |
| `secops-portal.service` | Active and enabled | Portal and Blue/Red browser terminals |
| `nginx.service` | Active and enabled | HTTPS termination and reverse proxy |
| `avahi-daemon.service` | Active and enabled | Advertises `secops.local` over mDNS |
| `docker.service` | Active and enabled | Runs the Guacamole stack |
| Guacamole, `guacd`, PostgreSQL | Running | Remote-access UI, protocol proxy, persistent configuration |

## Network requirements

| Port | Exposure | Use |
| --- | --- | --- |
| TCP 80 | LAN | Redirect to HTTPS and CA certificate download |
| TCP 443 | LAN | SEC//OPS, terminals, and Guacamole |
| UDP 5353 | LAN multicast | `.local` name resolution |
| TCP 7681, 7682, 8080, 8888 | Loopback only | Internal terminal, portal, and Guacamole backends |

LAN clients must resolve `secops.local` and trust the SEC//OPS local CA.
Guacamole also needs routed access from its Docker network to each configured
RDP, SSH, or VNC destination and port.

## Credentials and certificates

- Guacamole administrator login:
  `~/.config/secops/guacamole-admin-login.txt` (mode `0600`).
- Guacamole database secret:
  `guacamole-deployment/.db_password` (excluded from portal backups).
- Public CA certificate: `certs/secops-local-ca.crt`.
- TLS private keys remain root-only under `/etc/secops/tls`.

Change the Guacamole administrator password after first login, then update or
remove the local login file. Never place passwords in the SEC//OPS URL field.

## Health check

```bash
systemctl is-active docker secops-portal nginx avahi-daemon
docker compose -f guacamole-deployment/compose.yaml ps
curl -I https://secops.local/
curl -I https://secops.local/guacamole/
```

All system services should report `active`; PostgreSQL and `guacd` should
report `healthy`; both URLs should return HTTP 200.

## Maintenance and recovery

- The portal ZIP backup does not contain the live Guacamole PostgreSQL volume.
  Back up that database separately with `pg_dump`.
- Review logs with `journalctl -u secops-portal -u nginx` and
  `docker compose -f guacamole-deployment/compose.yaml logs`.
- Check certificate expiry with
  `openssl x509 -in /etc/secops/tls/secops.local.crt -noout -dates`.
- Recover the services with:

```bash
sudo systemctl restart docker secops-portal nginx avahi-daemon
docker compose -f guacamole-deployment/compose.yaml up -d
```

Open the portal at `https://secops.local/` and Guacamole at
`https://secops.local/guacamole/`.
