#!/bin/bash
# Checks alerts, entities and blueprints against a real Home Assistant, in throwaway containers.
set -euo pipefail
cd "$(dirname "$0")/.."
image=$1
id="miellat-ha-$$"
dir=$(mktemp -d)
cleanup() {
  docker rm -f "$id-ha" "$id-mqtt" "$id-sink" "$id-app" >/dev/null 2>&1 || true
  docker volume rm "$id" >/dev/null 2>&1 || true
  docker network rm "$id" >/dev/null 2>&1 || true
  docker run --rm -v "$dir:/d" python:3-alpine sh -c 'rm -rf /d/*' || true
  rmdir "$dir" || true
}
trap cleanup EXIT

mkdir -p "$dir/config/blueprints" "$dir/log"
cp scripts/ha/configuration.yaml "$dir/config/"
echo "[]" > "$dir/config/automations.yaml"
cp -R blueprints/automation "$dir/config/blueprints/"
# The fake router already has the switch of the next version of Home Assistant.
sed -i.bak 's/min_version: "2027.1.0"/min_version: "2025.10.0"/' "$dir"/config/blueprints/automation/miellat/*unifi.yaml
rm "$dir"/config/blueprints/automation/miellat/*.bak
for router in unifi netgear tplink_router; do
  mkdir -p "$dir/config/custom_components/$router"
  cp scripts/ha/router/* "$dir/config/custom_components/$router/"
  sed "s/DOMAIN/$router/" scripts/ha/router/manifest.json > "$dir/config/custom_components/$router/manifest.json"
done
printf 'listener 1883\nallow_anonymous true\n' > "$dir/mosquitto.conf"
echo '{"language":"auto","webhook_id":"test-alert","heartbeat_webhook_id":"test-beat","cooldown_seconds":1,"slow_down":false}' > "$dir/options.json"
# Same addresses as Home Assistant: the panel only answers to 172.30.32.2.
docker network create --subnet 172.30.32.0/23 --ip-range 172.30.33.0/24 "$id" >/dev/null
docker run -d --name "$id-mqtt" --network "$id" --network-alias mqtt \
  -v "$dir/mosquitto.conf:/mosquitto/config/mosquitto.conf:ro" eclipse-mosquitto:2 >/dev/null
docker run -d --name "$id-sink" --network "$id" --network-alias sink --network-alias supervisor \
  -v "$PWD/scripts/ha:/t:ro" -v "$dir/log:/log" python:3-alpine sh -c 'python /t/fakes.py > /log/sink' >/dev/null
docker run -d --name "$id-ha" --network "$id" --network-alias homeassistant \
  -v "$dir/config:/config" "${HA_IMAGE:-ghcr.io/home-assistant/home-assistant:stable}" >/dev/null
docker volume create "$id" >/dev/null
docker create --name "$id-app" --network "$id" --network-alias miellat -v "$id:/data" \
  -e SUPERVISOR_TOKEN=test-token -e MIELLAT_SUPERVISOR=http://supervisor:8000 "$image" >/dev/null
docker cp -q "$dir/options.json" "$id-app:/data/options.json"
# The app only asks again after a minute when the Supervisor does not answer.
for _ in $(seq 50); do docker exec "$id-sink" nc -z 127.0.0.1 8000 && break; sleep 0.2; done
docker start "$id-app" >/dev/null

# The checker asks for a restart of Home Assistant, then for the app to be stopped, by creating a file.
(for _ in $(seq 480); do
  if [ -e "$dir/log/restart" ]; then
    rm "$dir/log/restart"
    docker stop -t 60 "$id-ha" >/dev/null
    touch "$dir/log/stopped"
    sleep 5
    docker start "$id-ha" >/dev/null
  fi
  if [ -e "$dir/log/stop" ]; then docker stop "$id-app" >/dev/null; break; fi
  sleep 0.5
done) &
stopper=$!
if ! docker run --rm --network "$id" --ip 172.30.32.2 -v "$PWD/scripts/ha:/t:ro" -v "$dir/log:/log" python:3-alpine python -u /t/check.py; then
  kill "$stopper" && wait "$stopper" 2>/dev/null || true
  echo "--- app"; docker logs "$id-app" 2>&1 | tail -30
  echo "--- Home Assistant"; docker logs "$id-ha" 2>&1 | grep -E 'ERROR|WARNING' | tail -30
  echo "--- phone"; tail -5 "$dir/log/sink"
  exit 1
fi
docker logs "$id-ha" 2>&1 | grep -iE '(error|warning).*(miellat|honeypot|blueprint|mqtt|template)' | sort -u || true
