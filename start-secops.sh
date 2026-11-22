#!/usr/bin/env bash
set -euo pipefail

app_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
bind_host="${1:-127.0.0.1}"
web_port="${2:-8080}"

exec python3 "$app_dir/portable_secops.py" \
  --host "$bind_host" \
  --port "$web_port" \
  "${@:3}"
