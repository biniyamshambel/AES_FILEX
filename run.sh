#!/usr/bin/env bash
# Start the AES_FILEX local server. Keep this terminal window open while using the app.
cd "$(dirname "$0")" || exit 1
exec python3 -m uvicorn app.main:app --host 127.0.0.1 --port 8765
