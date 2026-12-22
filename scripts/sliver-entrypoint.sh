#!/bin/sh
set -e

export PATH="/root/.sliver/go/bin:/root/.sliver/zig:$PATH"

sliver-server daemon --lhost 0.0.0.0 --lport 31337 &
DAEMON_PID=$!
sleep 10

if [ ! -f /sliver-data/operator.cfg ]; then
    echo "[sliver] Generating operator config..."
    sliver-server operator \
        --name artex \
        --lhost sliver-server \
        --lport 31337 \
        --permissions all \
        --save /sliver-data/operator.cfg
    echo "[sliver] Config saved: $(ls -la /sliver-data/)"
fi

echo "[sliver] Server ready."
wait $DAEMON_PID
