#!/bin/bash
# Runs the image as Home Assistant would, and checks its size, memory use and behaviour.
set -euo pipefail
cd "$(dirname "$0")/.."
image=$1
max_image_mb=10
max_memory_kb=10240
name="miellat-check-$$"
data=$(mktemp -d)
trap 'docker rm -f "$name" >/dev/null 2>&1; docker volume rm "$name" >/dev/null 2>&1 || true; rm -rf "$data"' EXIT

security=()
if [ -d /sys/kernel/security/apparmor ] && command -v apparmor_parser >/dev/null; then
  sudo apparmor_parser -r miellat/apparmor.txt
  security=(--security-opt apparmor=miellat)
  echo "AppArmor profile: loaded"
else
  echo "AppArmor profile: not available here, not tested"
fi

echo '{"language":"en","mqtt":false,"test_on_start":true}' > "$data/options.json"
docker volume create "$name" >/dev/null
docker create --name "$name" ${security[@]+"${security[@]}"} -v "$name:/data" \
  -p 127.0.0.1::8080 -p 127.0.0.1::2121 "$image" >/dev/null
docker cp -q "$data/options.json" "$name:/data/options.json"
docker start "$name" >/dev/null
# A busy computer takes longer to start it.
for _ in $(seq 20); do
  sleep 0.5
  if [[ "$(docker logs "$name" 2>&1)" == *ready* ]]; then break; fi
done
[[ "$(docker logs "$name" 2>&1)" == *ready* ]] || {
  docker logs "$name"
  sudo -n dmesg 2>/dev/null | grep 'apparmor="DENIED"' | tail -10 || true
  exit 1
}

web=$(docker port "$name" 8080/tcp)
curl -fsS "http://$web/" | grep -q NAS-Backup
curl -s -o /dev/null -d 'username=intruder&password=secret-word' "http://$web/login"
# A small flood, to measure memory under load. Insisting this much makes the answers slow.
for _ in $(seq 20); do
  (for _ in $(seq 50); do curl -s -o /dev/null -m 0.3 "http://$web/" || true; done) &
done
wait
# Its own unfinished visits must end first.
sleep 6
seconds=$(curl -s -o /dev/null -m 20 -w '%{time_total}' "http://$web/")
[ "${seconds%.*}" -ge 5 ] || { echo "not slowed down: $seconds s"; exit 1; }
memory=$(docker run --rm --pid "container:$name" alpine:3 awk '/VmHWM/{print $2}' /proc/1/status)
owner=$(docker run --rm --pid "container:$name" alpine:3 awk '/^Uid/{print $2}' /proc/1/status)
log=$(docker logs "$name" 2>&1)
grep -q 'username "intruder"' <<<"$log"
if grep -q secret-word <<<"$log"; then echo "password leaked in the log"; exit 1; fi
docker stop -t 5 "$name" >/dev/null
[ "$(docker inspect -f '{{.State.ExitCode}}' "$name")" = 0 ]
docker cp -q "$name:/data/state/state.json" "$data/state.json"
grep -q '"http":' "$data/state.json"
if [ ${#security[@]} -gt 0 ]; then
  # The profile must fit exactly: nothing the honeypot needs is refused.
  if sudo dmesg | grep 'apparmor="DENIED"' | grep 'profile="miellat"'; then exit 1; fi
fi

size=$(docker save "$image" | wc -c)
echo "image: $((size / 1024)) KB, peak memory: $memory KB, user: $owner"
[ "$size" -lt $((max_image_mb * 1024 * 1024)) ]
[ "$memory" -lt "$max_memory_kb" ]
[ "$owner" = 65534 ]
echo OK
