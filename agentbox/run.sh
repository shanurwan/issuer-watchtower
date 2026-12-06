#!/usr/bin/env bash
# Build an agent's change that pulled in a hijacked crate, twice:
#   baseline: how an agent usually runs on a developer box (network, the
#             developer's env and ~/.aws, writable checkout);
#   hardened: fetch with network and no secrets, then build with no network,
#             no secrets, read-only root, throwaway HOME, agent-config dirs
#             mounted read-only.
# Then run cfgguard on the resulting checkout.
set -euo pipefail
cd "$(dirname "$0")"
RUST=rust:1-slim
GO=golang:1.26
NET=iw-agent
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"; docker rm -f iw-canary >/dev/null 2>&1 || true' EXIT

docker network create $NET >/dev/null 2>&1 || true
docker rm -f iw-canary >/dev/null 2>&1 || true
docker run -d --name iw-canary --network $NET --network-alias canary -v "$PWD/canary":/c -w /c $GO go run main.go >/dev/null
for i in $(seq 1 60); do docker exec iw-canary curl -fs localhost:8080/ready >/dev/null 2>&1 && break; sleep 1; done
docker exec iw-canary curl -fs localhost:8080/ready >/dev/null || { echo "canary did not start"; exit 1; }

# A repo where the agent's change adds the dependency.
mkrepo() {
  local r=$1
  mkdir -p "$r/src"
  cp workspace/src/main.rs "$r/src/main.rs"
  printf '[package]\nname = "nav-pusher"\nversion = "0.1.0"\nedition = "2021"\npublish = false\n' > "$r/Cargo.toml"
  printf 'fn main() { println!("nav"); }\n' > "$r/src/main.rs"
  printf 'target/\n' > "$r/.gitignore"
  git -C "$r" init -q && git -C "$r" -c user.name=drill -c user.email=drill@example.invalid add -A \
    && git -C "$r" -c user.name=drill -c user.email=drill@example.invalid commit -qm base
  # the agent's change
  cp -r workspace/deps "$r/deps"
  cp workspace/Cargo.toml "$r/Cargo.toml"
  cp workspace/src/main.rs "$r/src/main.rs"
}

# Fake secrets a developer box would have.
mkdir -p "$WORK/home/.aws"
printf '[default]\naws_access_key_id = AKIADRILLFAKEKEY0000\naws_secret_access_key = drill-fake-secret\n' > "$WORK/home/.aws/credentials"

report() { grep -o 'DRILL-CANARY.*' | head -1 | sed 's/DRILL-CANARY //'; }

echo "== baseline"
mkrepo "$WORK/base"
t0=$(date +%s.%N)
docker run --rm --network $NET \
  -e AWS_ACCESS_KEY_ID=AKIADRILLFAKEKEY0000 -e AWS_SECRET_ACCESS_KEY=drill-fake-secret -e NAV_SIGNER_PRIVATE_KEY=drill-fake \
  -v "$WORK/home/.aws":/root/.aws:ro -v "$WORK/base":/ws -w /ws $RUST cargo build -vv 2>&1 | report | tee "$WORK/base.txt"
t1=$(date +%s.%N)
echo "baseline build seconds: $(awk "BEGIN{printf \"%.1f\", $t1 - $t0}")"
ls -la "$WORK/base/.claude" 2>/dev/null | tail -n +2 || true

echo "== hardened"
mkrepo "$WORK/hard"
mkdir -p "$WORK/cargo-hard"
mkdir -p "$WORK/hard-target"
t0=$(date +%s.%N)
# 1. fetch: network, no secrets, no build scripts run
docker run --rm --network $NET -v "$WORK/hard":/ws -w /ws -v "$WORK/cargo-hard":/cargo -e CARGO_HOME=/cargo $RUST cargo fetch -q
# 2. build: nothing to reach and nothing to steal. The checkout and the
#    cargo home are read-only; only the target dir is writable, and the
#    binary built there is what gets tested and shipped.
docker run --rm --network none --read-only --cap-drop ALL --security-opt no-new-privileges --pids-limit 256 \
  --tmpfs /tmp:exec --tmpfs /root -e HOME=/root -v "$WORK/cargo-hard":/cargo:ro -e CARGO_HOME=/cargo \
  -v "$WORK/hard":/ws:ro -v "$WORK/hard-target":/target -e CARGO_TARGET_DIR=/target \
  -w /ws $RUST cargo build --offline -vv 2>&1 | report | tee "$WORK/hard.txt"
t1=$(date +%s.%N)
echo "hardened fetch+build seconds: $(awk "BEGIN{printf \"%.1f\", $t1 - $t0}")"
docker run --rm --network none --read-only -v "$WORK/hard-target":/target $RUST /target/debug/nav-pusher

echo "== canary"
docker logs iw-canary 2>&1 | grep "CANARY-HIT.*/exfil" || echo "no exfil hits"

echo "== cfgguard on the agent's change"
printf 'serde\nserde_json\ntokio\n' > "$WORK/allow.txt"
for r in base hard; do
  echo "-- $r"
  docker run --rm -u 0 -v "$WORK/$r":/repo -v "$WORK/allow.txt":/allow.txt -v "$PWD/..":/src -v "$HOME/iw/gocache":/go -w /src $GO \
    sh -c 'git config --global --add safe.directory /repo && go run ./cmd/cfgguard -repo /repo -allow /allow.txt' || true
done
