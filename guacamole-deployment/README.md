# SEC//OPS Guacamole deployment

This Docker Compose stack publishes Apache Guacamole only on the loopback
address at `127.0.0.1:8888`. PostgreSQL and `guacd` remain private to the
Compose network. The SEC//OPS Nginx gateway exposes it at
`https://kreczlyxt.local/guacamole/`.
No XRDP target is preselected; create one or more connections through the
Guacamole administration interface after deployment.

The local `.db_password` file contains only the generated Guacamole database
password and is mounted into containers as a Compose secret. It is
intentionally excluded from SEC//OPS project backups. The Guacamole web
administrator password is stored as a salted hash in PostgreSQL and is not kept
in this directory.

The generated initial `guacadmin` login for this host is stored outside the
project at `~/.config/secops/guacamole-admin-login.txt` with mode `0600`.
After changing the password through Guacamole's settings, update or remove that
local file so it cannot be mistaken for the current credential.

For a new deployment restored from the project ZIP, generate a fresh secret
without a trailing newline and make it readable only by Guacamole's container
UID:

```bash
openssl rand -hex 32 | tr -d '\n' | sudo install -o 1001 -g 1001 -m 400 /dev/stdin .db_password
docker compose up -d
```

The SEC//OPS ZIP contains this deployment definition but intentionally excludes
the live PostgreSQL volume. Back up that volume separately with `pg_dump` when
Guacamole users, connections, or history must be preserved.

## Operations

Run these commands from this directory:

```bash
docker compose ps
docker compose logs --tail=100 guacamole guacd postgres
docker compose pull
docker compose up -d
docker compose down
```

`docker compose down` preserves the database. Do not add `--volumes` unless the
Guacamole database is intentionally being destroyed.

After deployment, open `https://kreczlyxt.local/guacamole/` or use the embedded
Guacamole remote-access workspace in SEC//OPS.
