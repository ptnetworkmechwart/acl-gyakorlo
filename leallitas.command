#!/bin/bash
export PATH="/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"

DIR="$(cd "$(dirname "$0")" && pwd)"
SERVER_PID_FILE="$DIR/.acl_server.pid"
PORT_FILE="$DIR/.acl_server.port"

if [ -f "$SERVER_PID_FILE" ]; then
  SPID=$(cat "$SERVER_PID_FILE" 2>/dev/null || true)
  [ -n "${SPID:-}" ] && kill "$SPID" 2>/dev/null || true
  rm -f "$SERVER_PID_FILE"
fi

rm -f "$PORT_FILE"

pkill -f "cloudflared.*127\.0\.0\.1:87" 2>/dev/null || true
pkill -f "ssh.*127\.0\.0\.1:87.*localhost\.run" 2>/dev/null || true
pkill -f "acl-gyakorlo/server\.py" 2>/dev/null || true

echo "A szerver es a nyilvanos eleres leallitva."
