#!/usr/bin/env bash
# Two-node LAN stress test runner (e.g. local workstation <-> remote SSH node `deskflow`).
#
# Clones/updates the repository on the remote SSH host, compiles `--release` binaries there,
# launches live `ot-plant-sim` + `ot-fleet-server` on the remote host, and hammers them over
# the real LAN from the local machine using `ot-stress live-load`.
#
# Usage:
#   ./scripts/stress_two_node.sh deskflow 192.168.100.10

set -euo pipefail

SSH_HOST="${1:-deskflow}"
TARGET_IP="${2:-192.168.100.10}"
REPO_URL="https://github.com/Francisco-cor/ot-passive-security-monitor.git"
REMOTE_DIR="~/ot-passive-security-monitor"

echo "[G4] Checking SSH reachability of ${SSH_HOST} (${TARGET_IP})..."
ssh -o BatchMode=yes -o ConnectTimeout=5 "${SSH_HOST}" "uname -a"

echo "[G4] Syncing repo and building release binaries on ${SSH_HOST}..."
ssh "${SSH_HOST}" "
  if [ -d ${REMOTE_DIR}/.git ]; then
    cd ${REMOTE_DIR} && git pull --ff-only origin main
  else
    git clone ${REPO_URL} ${REMOTE_DIR}
  fi
  cd ${REMOTE_DIR} && cargo build --release -p ot-plant-sim -p ot-fleet-server
"

echo "[G4] Starting live ot-plant-sim + ot-fleet-server on ${SSH_HOST}..."
ssh "${SSH_HOST}" "
  cd ${REMOTE_DIR}
  pkill -f ot-plant-sim || true
  pkill -f ot-fleet-server || true
  nohup ./target/release/ot-plant-sim --mode live --http-bind 0.0.0.0:8090 --modbus-bind 0.0.0.0:5020 --opcua-bind 0.0.0.0:4840 --s7-bind 0.0.0.0:10200 --enip-bind 0.0.0.0:44818 --bacnet-bind 0.0.0.0:47808 > /tmp/ot-plant-sim.log 2>&1 &
  OT_FLEET_BIND=0.0.0.0:8080 nohup ./target/release/ot-fleet-server > /tmp/ot-fleet-server.log 2>&1 &
  sleep 2
"

trap 'echo "[G4] Stopping remote services..."; ssh "${SSH_HOST}" "pkill -f ot-plant-sim || true; pkill -f ot-fleet-server || true" >/dev/null 2>&1 || true' EXIT

echo "[G4] Building local ot-stress and running real LAN two-node stress load..."
cargo build --release -p ot-plant-sim --bin ot_stress
./target/release/ot_stress live-load \
  --target-host "${TARGET_IP}" \
  --clients 32 \
  --requests-per-client 2000
