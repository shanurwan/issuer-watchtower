#!/usr/bin/env bash
# Start Anvil and deploy the production-shaped issuer stack into it.
# Upstream contracts are fetched at a pinned commit; they are BUSL-1.1
# (non-production use permitted) and are not vendored in this repo.
set -euo pipefail
cd "$(dirname "$0")"
UPSTREAM=https://github.com/Gyld-Finance/gyld-contracts.git
PIN=74d639ede0712019221f28a3df7ccb08c9772f58
FOUNDRY=ghcr.io/foundry-rs/foundry:stable
SEED_SANCTIONED=${SEED_SANCTIONED:-0x098B716B8Aaf21512996dC57EB0615e2383E2f96}  # OFAC SDN (Lazarus, Ronin)

if [ ! -d upstream ]; then
  git clone -q --recurse-submodules "$UPSTREAM" upstream
  git -C upstream checkout -q "$PIN"
fi
cp Stack.s.sol upstream/contracts/script/Stack.s.sol
git -C upstream checkout -q foundry.toml
sed -i '/^\[profile.default\]/a fs_permissions = [{ access = "write", path = "./stack.json" }]' upstream/foundry.toml

docker network create iw >/dev/null 2>&1 || true
docker rm -f iw-anvil >/dev/null 2>&1 || true
docker run -d --name iw-anvil --network iw -p 127.0.0.1:18545:8545 --entrypoint anvil "$FOUNDRY" \
  --host 0.0.0.0 --accounts 12 --timestamp 1796342400 >/dev/null   # 2026-12-04 00:00 UTC (a Friday)
sleep 2

docker run --rm -u 0 --network iw -v "$PWD/upstream":/w -w /w \
  -e SEED_SANCTIONED="$SEED_SANCTIONED" -e STACK_OUT=./stack.json \
  --entrypoint forge "$FOUNDRY" script contracts/script/Stack.s.sol:Stack \
  --rpc-url http://iw-anvil:8545 --broadcast --slow 2>&1 | tail -25
cp upstream/stack.json ./stack.json
cat stack.json
