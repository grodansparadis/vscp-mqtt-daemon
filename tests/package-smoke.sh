#!/bin/bash
#
# Smoke test of an installed mqttvscpd package: start the daemon with the
# internal broker and send a message through it with the Mosquitto clients.
#
#   bash tests/package-smoke.sh            (mqttvscpd and mosquitto-clients installed)
#
# The MIT License (MIT) - Copyright © 2000-2026 Ake Hedman, the VSCP project

set -euo pipefail

work=$(mktemp -d)
trap 'kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true; rm -rf "$work"' EXIT

cat > "$work/cfg.json" <<JSON
{
  "runasuser": "",
  "guid": "FF:FF:FF:FF:FF:FF:FF:F5:00:00:00:00:00:00:00:01",
  "servername": "package smoke test",
  "classtypedb": "$work/events.sqlite3",
  "maindb": "$work/main.sqlite3",
  "logging": { "file-enable-log": true, "file-log-level": "debug", "file-path": "$work/daemon.log",
               "console-enable-log": true, "console-log-level": "info",
               "syslog-enable-log": false, "udp-enable-log": false },
  "remoteuser": [
    { "username": "admin", "privilege": "admin",
      "password": "\$argon2id\$v=19\$m=8192,t=2,p=1\$Z2hwoEuQX4aROdiGtQFRdw\$bSDjuvFkja4Gm4S8GAb3GD0x9bj66R5vEg6sgOiCt0g" }
  ],
  "broker": { "enable": true, "sys-interval": 1,
              "listeners": [ { "type": "mqtt", "address": "127.0.0.1", "port": 18830 } ] },
  "mqtt": { "host": "internal", "clientid": "mqttvscpd-smoke",
            "subscribe": [ { "topic": "vscp/#", "qos": 0, "format": "auto" } ] }
}
JSON

mqttvscpd -s -r "$work/" -c "$work/cfg.json" > "$work/out.log" 2>&1 &
pid=$!

for _ in $(seq 1 120); do
  if mosquitto_pub -h 127.0.0.1 -p 18830 -u admin -P secret -t ping -m x 2>/dev/null; then
    break
  fi
  sleep 1
done

C=(-h 127.0.0.1 -p 18830 -u admin -P secret)
mosquitto_sub "${C[@]}" -t smoke/t -C 1 -W 60 > "$work/got" &
sub=$!
sleep 3
mosquitto_pub "${C[@]}" -q 1 -t smoke/t -m "through the internal broker"
wait "$sub" || true
version=$(mosquitto_sub "${C[@]}" -t '$SYS/broker/version' -C 1 -W 30 || true)

echo "daemon: $(mqttvscpd -v 2>&1 | head -1 || true)"
echo "\$SYS/broker/version: $version"
if [ "$(cat "$work/got")" != "through the internal broker" ]; then
  echo "FAIL: the message did not come through. Daemon output:" >&2
  tail -40 "$work/out.log" >&2
  exit 1
fi
echo "ok: message through the internal broker of the installed package"
