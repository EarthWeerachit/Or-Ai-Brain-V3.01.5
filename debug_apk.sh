#!/usr/bin/bash

set -euo pipefail

if [[ $# -ne 1 ]]; then
    echo "Usage: $0 /path/to/app.apk" >&2
    exit 2
fi

APK="$1"

if [[ ! -f "$APK" ]]; then
    echo "APK not found: $APK" >&2
    exit 1
fi

NAME=$(basename "$APK" .apk)

for tool in apksigner apktool jadx; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        echo "Required tool not found: $tool" >&2
        exit 127
    fi
done

echo "[*] Verifying signature..."
apksigner verify --verbose --print-certs "$APK"

echo "[*] Decompiling with apktool..."
apktool d "$APK" -o "${NAME}_apktool" -f

echo "[*] Decompiling with jadx..."
jadx "$APK" -d "${NAME}_jadx" --show-bad-code

echo "[+] Done. Output folders: ${NAME}_apktool / ${NAME}_jadx"
