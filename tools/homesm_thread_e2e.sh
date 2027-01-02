#!/bin/sh
# HomeSM with thsm (Thread, on OpenThread's simulated RCP) and mtsm (Matter) as its modules, end
# to end (tools/homesm_thread_e2e.py): the Matter module's Thread conversation offers thsm's
# network through thsm's credentials socket, and a commissioning takes it. Runs in thsm's
# simulator image (thsm-otsim:1, from thsm's tools/otsim). Needs:
#   HOMESM_BIN_DIR  a folder holding a static x86_64 HomeSM (with --thsm and --mtsm)
#   thsm's module role, x86_64-unknown-linux-musl debug, in the volume THSM_TARGET (thsm-target)
#   mtsm's module role, built by
#     MTSM_TARGET=mtsm-target-module sh tools/cargo.sh cargo zigbuild --locked \
#       --target x86_64-unknown-linux-musl --no-default-features --features homesm-module --bin mtsm
#   in the volume MTSM_TARGET (mtsm-target-module).
# KEEP=1 keeps the container (its logs are in /work).
set -u
here=$(cd "$(dirname "$0")" && (pwd -W 2>/dev/null || pwd))
bindir=${HOMESM_BIN_DIR:?give HOMESM_BIN_DIR, the folder holding a static homesm}
export MSYS_NO_PATHCONV=1
docker rm -f mtsm-thread-e2e >/dev/null 2>&1
docker run -d --name mtsm-thread-e2e --label mtsm.ephemeral=1 --cap-add NET_ADMIN --cap-add NET_RAW \
  --device /dev/net/tun --sysctl net.ipv6.conf.all.disable_ipv6=0 \
  -v "${THSM_TARGET:-thsm-target}":/t:ro -v "${MTSM_TARGET:-mtsm-target-module}":/m:ro \
  -v "$bindir":/homesm:ro -v "$here":/e2e:ro thsm-otsim:1 sleep 3600 >/dev/null || exit 1
docker exec mtsm-thread-e2e python3 -I /e2e/homesm_thread_e2e.py
code=$?
if [ "$code" != 0 ]; then
  echo "== HomeSM log (last 60 lines)"
  docker exec mtsm-thread-e2e tail -60 /work/homesm.log
fi
[ "${KEEP:-0}" = 1 ] || docker rm -f mtsm-thread-e2e >/dev/null
exit $code
