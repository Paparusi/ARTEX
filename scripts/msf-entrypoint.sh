#!/bin/sh
set -e

# Start msfvenom HTTP service (background)
python3 /opt/msfvenom-service.py &

# Prep msf4 dirs
mkdir -p /home/msf/.msf4/logs /home/msf/.msf4/bootsnap_cache
chmod -R 777 /home/msf/.msf4

# Start msfrpcd (foreground)
exec /usr/src/metasploit-framework/msfrpcd -P msf123 -S -f -a 0.0.0.0 -p 55552
