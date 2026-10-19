#!/usr/bin/env bash
# Three-node warren reach: a founder plus two members that join through
# node-tier fleet invites under a network-only role (what Slade's first VPN
# build did through hop's daemon). Every ordered pair must reach every other
# over the TUN within REACH_SECS of the last member coming up.
#
# The two-node vpn-e2e.sh never saw this case fail; three nodes came up with no
# reach between any pair in about one run in three (Slade's docs/technical/
# vpn.md, "Open issue carried forward"). On failure this prints each node's
# `hop debug net-stats` counters and fleet list, which name where packets die.
#
# Usage: [REBUILD=1] [RUNS=3] [PRIVSEP=1] [CHURN=1] [SEQUENTIAL=1] ./tests/e2e/vpn-three-node.sh
#        HOP_DUMP_LOGS=<dir> keeps each node's log per run.
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
NET=hop-vpn3-net
IMG=hop-vpn3
RUNS="${RUNS:-3}"
REACH_SECS="${REACH_SECS:-60}"
BIN="${HOP_BIN:-$ROOT/target/aarch64-unknown-linux-gnu/release/hop}"
NODES=(hop-vpn3-a hop-vpn3-b hop-vpn3-c)

cleanup() {
    docker rm -f "${NODES[@]}" >/dev/null 2>&1 || true
    docker network rm "$NET" >/dev/null 2>&1 || true
    rm -f "$SCRIPT_DIR/hop"
}
trap cleanup EXIT

if [ "${REBUILD:-0}" = "1" ] || [ ! -x "$BIN" ]; then
    echo "=== building aarch64 linux binary ==="
    AWS_LC_SYS_CMAKE_BUILDER=1 cross build --release --target aarch64-unknown-linux-gnu -p hop-cli || exit 1
fi
cp "$BIN" "$SCRIPT_DIR/hop"

docker build -q -t "$IMG" -f - "$SCRIPT_DIR" >/dev/null <<'DOCKERFILE' || { echo "FATAL: image build"; exit 1; }
FROM ubuntu:24.04
RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates jq iputils-ping iproute2 && rm -rf /var/lib/apt/lists/*
RUN useradd -m -s /bin/bash hop
COPY hop /usr/local/bin/hop
RUN chmod +x /usr/local/bin/hop
DOCKERFILE

COMMON=(--network "$NET" --cap-add=NET_ADMIN --device /dev/net/tun --user root
        -e HOP_VPN=1 -e RUST_LOG="${HOP_E2E_LOG:-hop=info,hop_core=info,hop_vpn=debug,hop_core::netdoc=debug}")
if [ "${PRIVSEP:-0}" = "1" ]; then
    COMMON+=(-e HOP_PRIVSEP=1 -e HOP_PRIVSEP_DROP=1)
fi

hopx() { local n="$1"; shift; docker exec "$n" hop --config /cfg "$@"; }

# Wait until `vpn: enabled` is in node $1's log; print its vIP.
wait_vip() {
    local n="$1"
    for _ in $(seq 1 120); do
        if docker exec "$n" grep -q "vpn: enabled" /cfg/log 2>/dev/null; then
            docker exec "$n" sh -c 'grep -m1 -oE "vpn: enabled, virtual IP [0-9.]+" /cfg/log | grep -oE "[0-9.]+$"'
            return 0
        fi
        sleep 1
    done
    return 1
}

dump() {
    local run="$1"
    for n in "${NODES[@]}"; do
        echo "--- $n: net-stats ---"
        hopx "$n" --json debug net-stats 2>&1 | jq -c 'del(.eg_lat, .in_lat, .health)' 2>/dev/null || hopx "$n" --json debug net-stats 2>&1 | head -3
        echo "--- $n: fleet list ---"
        hopx "$n" --json fleet list 2>&1 | jq -c '.members[] | {n: .node_id[0:10], role, vip, online}' 2>/dev/null || hopx "$n" --json fleet list 2>&1 | head -3
        docker exec "$n" sh -c 'grep -a "Invalid invite\|Rejected connection\|revok" /cfg/log | tail -5' || true
        docker exec "$n" sh -c 'test -f /cfg/join.log && tail -3 /cfg/join.log' || true
        docker exec "$n" sh -c 'test -f /cfg/churn.log && echo "--- churn: $(wc -l </cfg/churn.log) restart(s)"' || true
        echo "--- $n: VPN log markers ---"
        docker exec "$n" sh -c "grep -aE 'vpn ingress|reach DENY|UNRESOLVED|dial to|vpn_peer_ips =' /cfg/log | tail -8" || true
        if [ -n "${HOP_DUMP_LOGS:-}" ]; then
            mkdir -p "$HOP_DUMP_LOGS/run$run"
            docker exec "$n" cat /cfg/log >"$HOP_DUMP_LOGS/run$run/$n.log" 2>/dev/null || true
        fi
    done
}

one_run() {
    local run="$1"
    docker rm -f "${NODES[@]}" >/dev/null 2>&1 || true
    docker network rm "$NET" >/dev/null 2>&1 || true
    docker network create "$NET" >/dev/null

    docker run -d --name hop-vpn3-a "${COMMON[@]}" --hostname a "$IMG" bash -c \
        'mkdir -p /cfg; hop --config /cfg host --quiet >/cfg/log 2>&1' >/dev/null
    VIP_A="$(wait_vip hop-vpn3-a)" || { echo "FAIL: founder never enabled the VPN"; return 1; }

    # Each member asks for its invite and redeems it at once, both members
    # concurrently, and every invite re-runs the role create first: what
    # Slade's first driver did (`ensure_role` + `fleet-invite` per member on
    # request), so admin mutations on the founder overlap a redemption.
    # SEQUENTIAL=1 mints both invites up front instead.
    start_member() {
        local m="$1" tok
        hopx hop-vpn3-a admin self role create net --tags '*' --network-only >/dev/null 2>&1 || true
        tok="$(hopx hop-vpn3-a admin self fleet-invite --tier node --role net --max-uses 1 --expiry 600 2>&1 | awk '/Fleet invite created/{getline; print $1}')"
        [ -n "$tok" ] || { echo "FAIL: fleet-invite printed no token for $m"; return 1; }
        # CHURN=1 also mirrors that driver's restarts: every 5 s while `warren
        # status` still says pending_join, SIGKILL hop host and start a fresh one.
        docker run -d --name "hop-vpn3-$m" "${COMMON[@]}" --hostname "$m" -e TOKEN="$tok" -e CHURN="${CHURN:-0}" "$IMG" bash -c '
            mkdir -p /cfg
            hop --config /cfg connect --warren "$TOKEN" --yes --on-warren-conflict abort >/cfg/join.log 2>&1
            hop --config /cfg host --quiet >>/cfg/log 2>&1 &
            if [ "$CHURN" = 1 ]; then
                for _ in $(seq 1 24); do
                    sleep 5
                    hop --config /cfg --json warren status 2>/dev/null | grep -q "\"pending_join\":true" || break
                    pkill -9 -f "config /cfg host"; sleep 0.2
                    echo "churn: SIGKILL + restart while pending_join" >>/cfg/churn.log
                    hop --config /cfg host --quiet >>/cfg/log 2>&1 &
                done
            fi
            wait' >/dev/null
    }
    if [ "${SEQUENTIAL:-0}" = 1 ]; then
        start_member b || return 1
        start_member c || return 1
    else
        start_member b & local pb=$!
        start_member c & local pc=$!
        wait "$pb" || return 1
        wait "$pc" || return 1
    fi
    VIP_B="$(wait_vip hop-vpn3-b)" || { echo "FAIL: b never enabled the VPN"; docker exec hop-vpn3-b cat /cfg/join.log; return 1; }
    VIP_C="$(wait_vip hop-vpn3-c)" || { echo "FAIL: c never enabled the VPN"; docker exec hop-vpn3-c cat /cfg/join.log; return 1; }
    echo "run $run: a=$VIP_A b=$VIP_B c=$VIP_C"
    if [ "$VIP_A" = "$VIP_B" ] || [ "$VIP_A" = "$VIP_C" ] || [ "$VIP_B" = "$VIP_C" ]; then
        echo "FAIL: duplicate vIPs"; dump "$run"; return 1
    fi

    # bash 3 (macOS) has no associative arrays: pair results live in a string.
    vip_of() { case "$1" in a) echo "$VIP_A" ;; b) echo "$VIP_B" ;; c) echo "$VIP_C" ;; esac; }
    local start=$SECONDS pairs="ab ac ba bc ca cb" done_pairs="" times=""
    while [ $((SECONDS - start)) -lt "$REACH_SECS" ]; do
        local left=0 p
        for p in $pairs; do
            case " $done_pairs " in *" $p "*) continue ;; esac
            local s="${p:0:1}" d="${p:1:1}"
            if docker exec "hop-vpn3-$s" ping -c 1 -W 1 "$(vip_of "$d")" >/dev/null 2>&1; then
                done_pairs+=" $p"; times+=" $p=$((SECONDS - start))s"
            else
                left=$((left + 1))
            fi
        done
        [ "$left" = 0 ] && break
        sleep 1
    done
    local fails=0 p reached=$((SECONDS - start))
    for p in $pairs; do
        case " $done_pairs " in *" $p "*) ;; *) times+=" $p=FAIL"; fails=$((fails + 1)) ;; esac
    done
    # An admin mutation reconciles peers.json into the warren: a member missing
    # from it would be revoked here and lose reach.
    if [ "$fails" = 0 ]; then
        hopx hop-vpn3-a admin self role create net2 --tags '*' --network-only >/dev/null 2>&1 || true
        sleep 6
        for p in $pairs; do
            docker exec "hop-vpn3-${p:0:1}" ping -c 2 -W 2 "$(vip_of "${p:1:1}")" >/dev/null 2>&1 \
                || { times+=" $p=LOST-after-reconcile"; fails=$((fails + 1)); }
        done
    fi
    # The founder must have authorized both members (peers.json), or its next
    # admin mutation reconciles the missing one out of the warren.
    local authorized
    authorized="$(docker exec hop-vpn3-a jq '.peers | length' /cfg/peers.json 2>/dev/null || echo "?")"
    [ "$authorized" = 2 ] || { times+=" peers.json=$authorized"; fails=$((fails + 1)); }
    echo "run $run reach:$times (all pairs in ${reached}s)"
    echo "$reached $fails" >>"$SUMMARY"
    if [ "$fails" -gt 0 ]; then
        dump "$run"
        return 1
    fi
    [ -n "${HOP_DUMP_LOGS:-}" ] && dump "$run" >/dev/null
    return 0
}

SUMMARY="$(mktemp)"
PASS=0
FAILED=0
for r in $(seq 1 "$RUNS"); do
    if one_run "$r"; then PASS=$((PASS + 1)); else FAILED=$((FAILED + 1)); fi
done
# Time until every pair reached, over the runs that got that far.
read -r P50 MAX < <(awk '$2 == 0 {print $1}' "$SUMMARY" | sort -n | awk '{a[NR]=$1} END {if (NR) print a[int((NR+1)/2)], a[NR]; else print "-", "-"}')
rm -f "$SUMMARY"
echo "THREE-NODE REACH: $PASS/$RUNS runs passed; all-pairs reach p50=${P50}s max=${MAX}s"
[ "$FAILED" = 0 ]
