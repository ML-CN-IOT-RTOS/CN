#!/usr/bin/env bash
URL="${1:-http://10.0.0.100:8000/}"
DUR="${2:-60}"
SLEEP="${3:-0.5}"
end=$((SECONDS + DUR))
while [ "$SECONDS" -lt "$end" ]; do
    curl -s "$URL" > /dev/null
    sleep "$SLEEP"
done
