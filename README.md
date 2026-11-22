# SEC//OPS

A portable security operations portal with local Blue and Red terminals and an
embedded Apache Guacamole workspace.

## Run locally

Requires x86-64 Linux with glibc, Python 3, and `/usr/bin/bash`.

```bash
chmod +x start-secops.sh
./start-secops.sh
```

Open <http://127.0.0.1:8080>.

The bundled `ttyd` runtime and shared libraries are included under `portable/`,
along with their copyright and license notices.

## Documentation

- [Portable runtime and trusted LAN setup](PORTABLE-README.md)
- [Guacamole deployment and database secret setup](guacamole-deployment/README.md)

The terminals provide a shell as the user who starts the portal, without a
terminal login screen. Keep access limited to your machine or a trusted network.

## Local configuration

Credentials, local certificates, generated backup archives, and Python caches
are excluded from version control. Create a fresh Guacamole database secret
using the deployment instructions before starting that stack. Host-specific
Nginx and service files may need their paths and hostnames adjusted after cloning.
