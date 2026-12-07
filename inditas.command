#!/bin/bash
set -u
export PATH="/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"

DIR="$(cd "$(dirname "$0")" && pwd)"
cd "$DIR" || exit 1

START_PORT="${ACL_PORT:-8787}"
SERVER_PID_FILE="$DIR/.acl_server.pid"
PORT_FILE="$DIR/.acl_server.port"

cleanup() {
  echo ""
  echo "Szerver es nyilvanos eleres leallitasa..."
  "$DIR/leallitas.command" >/dev/null 2>&1 || true
  echo "Leallitva. A diakok mar nem erik el az oldalt."
  exit 0
}

trap cleanup INT TERM EXIT

# Korabbi maradek leallitasa
"$DIR/leallitas.command" >/dev/null 2>&1 || true
rm -f "$PORT_FILE"

clear
echo "=========================================================="
echo "  Cisco IOS ACL Gyakorlo - Nyilvanos inditas diakoknak"
echo "=========================================================="
echo ""

# 1. Helyi HTTP szerver inditasa (automatikusan keres szabad portot)
ACL_PORT="$START_PORT" /usr/bin/python3 "$DIR/server.py" > "$DIR/.acl_server.log" 2>&1 &
SERVER_PID=$!
echo "$SERVER_PID" > "$SERVER_PID_FILE"

PORT=""
for _ in 1 2 3 4 5 6 7 8 9 10; do
  if [ -f "$PORT_FILE" ]; then
    PORT=$(cat "$PORT_FILE" 2>/dev/null || true)
    [ -n "$PORT" ] && break
  fi
  sleep 0.3
done

if ! kill -0 "$SERVER_PID" 2>/dev/null || [ -z "$PORT" ]; then
  echo "HIBA: A helyi szerver nem tudott elindulni."
  cat "$DIR/.acl_server.log" 2>/dev/null || true
  exit 1
fi

echo "[OK] Helyi szerver fut: http://127.0.0.1:$PORT"

# 2. Cloudflare Tunnel keresese vagy telepitese
CLOUDFLARED_BIN="$(command -v cloudflared || true)"

if [ -z "$CLOUDFLARED_BIN" ] && command -v brew >/dev/null 2>&1; then
  echo ""
  echo "A mas halozatrol valo elereshez a Cloudflare Tunnel (ingyenes) szukseges."
  echo "Telepites most egyszer (brew install cloudflared)..."
  brew install cloudflared
  CLOUDFLARED_BIN="$(command -v cloudflared || true)"
fi

if [ -n "$CLOUDFLARED_BIN" ]; then
  echo "[OK] Nyilvanos HTTPS alagut inditasa (Cloudflare)..."
  echo "     (Leallitashoz: Ctrl + C ebben az ablakban)"
  echo ""
  "$CLOUDFLARED_BIN" tunnel --no-autoupdate --url "http://127.0.0.1:$PORT" 2>&1 | while IFS= read -r line; do
    echo "$line"
    CLEAN_LINE=$(printf "%s" "$line" | sed -E 's/\x1b\[[0-9;]*m//g')
    if echo "$CLEAN_LINE" | grep -qE "https://[a-zA-Z0-9-]+\.trycloudflare\.com"; then
      URL=$(echo "$CLEAN_LINE" | grep -oE "https://[a-zA-Z0-9-]+\.trycloudflare\.com" | head -n1)
      printf "%s" "$URL" | pbcopy
      echo ""
      echo "=========================================================="
      echo "  MAS HALOZATROL IS ELERHETO LINK (vagolapra masolva!):"
      echo "  $URL"
      echo "=========================================================="
      echo ""
    fi
  done
else
  echo "[OK] Nyilvanos HTTPS alagut inditasa (SSH - localhost.run)..."
  echo "     (Leallitashoz: Ctrl + C ebben az ablakban)"
  echo ""
  /usr/bin/ssh -T -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o PubkeyAuthentication=no -o ServerAliveInterval=30 -R "80:127.0.0.1:$PORT" nokey@localhost.run 2>&1 | while IFS= read -r line; do
    CLEAN_LINE=$(printf "%s" "$line" | sed -E 's/\x1b\[[0-9;]*m//g')
    echo "$CLEAN_LINE"
    if echo "$CLEAN_LINE" | grep -qE "https://[a-zA-Z0-9.-]+\.(lhr\.life|localhost\.run)"; then
      URL=$(echo "$CLEAN_LINE" | grep -oE "https://[a-zA-Z0-9.-]+\.(lhr\.life|localhost\.run)" | head -n1)
      printf "%s" "$URL" | pbcopy
      echo ""
      echo "=========================================================="
      echo "  MAS HALOZATROL IS ELERHETO LINK (vagolapra masolva!):"
      echo "  $URL"
      echo "=========================================================="
      echo ""
    fi
  done
fi
