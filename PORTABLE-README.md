# SEC//OPS portable runtime

This folder now contains the webpage, the terminal supervisor, and an x86-64
Linux `ttyd` runtime. The Blue and Red terminals run locally as the operating
system user who starts SEC//OPS. They do not connect to `172.16.5.5` or any
other SSH destination automatically.

## Start on the same machine

```bash
chmod +x start-secops.sh
./start-secops.sh
```

Open `http://127.0.0.1:8080`.

The sidebar's `WSL IP` field detects and displays the Linux/WSL virtual network
address even when the portal is opened through `localhost`.

The `Portal backup` button creates a fresh timestamped ZIP of the project before
starting the download. Generated archives and cache/secret files are excluded
from the next archive to prevent recursive or sensitive backups.

## Guacamole remote-access workspace

The page includes a permanent graphical workspace for an Apache Guacamole web
client. A Docker Compose deployment definition is included in
`guacamole-deployment/`; container images and database data are not bundled in
the project ZIP. Configure RDP, SSH, or VNC connections inside Guacamole, then
enter only the Guacamole web URL in the page. The URL and optional target label are
stored in that browser's local storage; passwords are not stored by SEC//OPS.

The current runtime leaves both the gateway URL and XRDP target label empty so
operators can choose a Guacamole deployment and connection. Edit
`runtime-config.js` only when a shared default is desired; otherwise the page
stores each operator's optional URL and label in that browser's local storage.

## Start for a trusted LAN

Pass the machine's LAN address and desired web port:

```bash
./start-secops.sh 192.168.1.20 8080
```

Then open `http://192.168.1.20:8080` from another device. Blue uses port 7681
and Red uses port 7682 on that same machine. Allow those three ports through
the host firewall only for trusted source networks.

## Requirements and security

- x86-64 Linux with glibc and Python 3.
- `/usr/bin/bash` must exist.
- The bundled runtime includes `ttyd` and its non-glibc shared libraries.
- Stop the application with `Ctrl+C`.
- There is no terminal login screen. Anyone who can reach the terminal ports
  receives a shell as the user who launched the application. Never bind it to
  an untrusted or public network.
