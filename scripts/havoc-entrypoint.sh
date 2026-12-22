#!/bin/sh
BINARY=/havoc-data/havoc-server
CONFIG=/opt/havoc/havoc.yaotl

if [ ! -x "$BINARY" ]; then
    echo "[havoc] Binary not found. Build it:"
    echo "  docker run --rm --entrypoint sh -v artex_havoc-data:/havoc-data artex-havoc:local -c \\"
    echo "    'export PATH=/usr/local/go/bin:\$PATH && cd /opt/havoc/teamserver && go build -o /havoc-data/havoc-server . && chmod +x /havoc-data/havoc-server'"
    sleep infinity
fi

# Generate config nếu chưa có
if [ ! -f "$CONFIG" ]; then
    cat > "$CONFIG" << 'CFG'
Teamserver {
    Host = "0.0.0.0"
    Port = 40056

    Build {
        Compiler64 = "/usr/bin/x86_64-w64-mingw32-gcc"
        Compiler86 = "/usr/bin/i686-w64-mingw32-gcc"
        Nasm = "/usr/bin/nasm"
    }
}

Operators {
    user "artex" {
        Password = "artex_admin123!"
    }
}

Demon {
    Sleep = 2
    Jitter = 15
    TrustXForwardedFor = false
    Injection {
        Spawn64 = "C:\\Windows\\System32\\notepad.exe"
        Spawn32 = "C:\\Windows\\SysWOW64\\notepad.exe"
    }
}
CFG
fi

# Chạy từ /opt/havoc để data/ directory resolve đúng
echo "[havoc] Starting Havoc teamserver on :40056..."
cd /opt/havoc
exec "$BINARY" server --profile "$CONFIG"
