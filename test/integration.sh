#!/usr/bin/env bash
# Two-node test with real kernel WireGuard in network namespaces. Needs no
# root: it re-executes itself in a user namespace. Takes about thirteen minutes,
# because WireGuard's own timers decide when a key disagreement shows.
#
#   test/integration.sh
#   INITIATOR=b test/integration.sh   # choose which node initiates (a or b);
#                                     # by default the random keys decide
set -euo pipefail

if [ "${WGREKEY_IN_NS:-}" != 1 ]; then
	root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
	work=$(mktemp -d)
	trap 'rm -rf "$work"' EXIT
	(cd "$root" && CGO_ENABLED=0 go build -o "$work/wgrekey" . && CGO_ENABLED=0 go build -o "$work/wgtool" ./test/wgtool)
	WGREKEY_IN_NS=1 WORK=$work unshare --user --map-root-user --net --mount "$0"
	exit
fi

cd "$WORK"
mount -t tmpfs tmpfs /run
mkdir /run/netns
ip netns add a
ip netns add b
pids=()
cleanup() { kill "${pids[@]}" 2>/dev/null || true; }
trap cleanup EXIT

log() { printf '%s %s\n' "$(date +%T)" "$*"; }
fail() { log "FAIL: $*"; for n in a b; do echo "--- $n log"; cat "$n.log"; echo "--- $n status"; status $n || true; done; exit 1; }
status() { ip netns exec "$1" curl -fsS http://127.0.0.1:8080/status; }
field() { status "$1" | python3 -c "import json,sys; print(json.load(sys.stdin)[0]['$2'])"; }
hash() { ip netns exec "$1" ./wgtool pskhash wg0 "$2"; }
# wait_for <seconds> <description> <command...>
wait_for() {
	local deadline=$((SECONDS + $1)) what=$2
	shift 2
	until "$@" 2>/dev/null; do
		[ $SECONDS -lt $deadline ] || fail "timed out waiting for: $what"
		sleep 2
	done
	log "ok: $what"
}

# Underlay: a veth pair. Tunnel: 192.0.2.1 <-> 192.0.2.2.
ip -n a link add veth0 type veth peer name veth0 netns b
# The node with the lower public key initiates. Draw keys until the wanted
# node does, if one was asked for.
while :; do
	read -r priv_a pub_a < <(./wgtool genkey)
	read -r priv_b pub_b < <(./wgtool genkey)
	lower=$(python3 -c 'import base64, sys; print("a" if base64.b64decode(sys.argv[1]) < base64.b64decode(sys.argv[2]) else "b")' "$pub_a" "$pub_b")
	[ "${INITIATOR:-$lower}" = "$lower" ] && break
done
./wgtool genpsk >root.psk
i=1
for n in a b; do
	ip -n $n link set lo up
	ip -n $n addr add 198.51.100.$i/24 dev veth0
	ip -n $n link set veth0 up
	ip -n $n link add wg0 type wireguard
	ip -n $n addr add 192.0.2.$i/24 dev wg0
	i=$((i + 1))
done
ip netns exec a ./wgtool setup wg0 "$priv_a" 51820 "$pub_b" root.psk 198.51.100.2:51820 192.0.2.2/32
ip netns exec b ./wgtool setup wg0 "$priv_b" 51820 "$pub_a" root.psk 198.51.100.1:51820 192.0.2.1/32
ip -n a link set wg0 up
ip -n b link set wg0 up
ip netns exec a ping -c1 -W3 192.0.2.2 >/dev/null || fail "tunnel does not work on the root key"
root_hash=$(hash a "$pub_b")

config() { # <peer public key> <peer address> <node>
	cat <<JSON
{"rotation_interval": "15s", "metrics_file": "$WORK/$3.prom", "fallback_timeout": "200s",
 "pairs": [{"name": "test", "interface": "wg0", "peer_public_key": "$1",
            "peer_address": "$2", "root_key_file": "$WORK/root.psk"}]}
JSON
}
config "$pub_b" 192.0.2.2 a >a.json
config "$pub_a" 192.0.2.1 b >b.json
for n in a b; do
	ip netns exec $n ./wgrekey -config $n.json >$n.log 2>&1 &
	pids+=($!)
done

same_rotated_key() {
	local ha hb
	ha=$(hash a "$pub_b") && hb=$(hash b "$pub_a") && [ "$ha" = "$hb" ] && [ "$ha" != "$root_hash" ]
}
rotations_at_least() { [ "$(field a rotations)" -ge "$1" ] && [ "$(field b rotations)" -ge "$1" ]; }

log "1. rotation"
wait_for 40 "both sides rotated twice" rotations_at_least 2
wait_for 20 "both sides hold the same rotated key" same_rotated_key

# The keys are random, so either node can be the initiator.
if [ "$(field a role)" = initiator ]; then ini=a rsp=b; else ini=b rsp=a; fi
[ "$(field $ini role)" = initiator ] && [ "$(field $rsp role)" = responder ] || fail "roles: a=$(field a role) b=$(field b role)"
metrics_show_rotation() {
	grep -q '^wgrekey_pair_on_root_key{pair="test",interface="wg0",role="initiator"} 0$' $ini.prom &&
		grep -Eq '^wgrekey_pair_rotations_total\{pair="test",interface="wg0",role="responder"\} [1-9]' $rsp.prom
}
wait_for 30 "metrics files show the rotation" metrics_show_rotation

log "2. WireGuard handshakes on rotated keys (about 2.5 minutes)"
sleep 150
ip netns exec a ping -c1 -W3 192.0.2.2 >/dev/null || fail "tunnel broke on rotated keys"
[ "$(field a fallbacks)" = 0 ] && [ "$(field b fallbacks)" = 0 ] || fail "healthy pair fell back"
[ "$(field a rotations)" -ge 9 ] || fail "rotations were skipped: $(field a rotations) in about 3 minutes at 15s"
hs=$(field a last_handshake)
log "ok: tunnel up, no fallbacks, rotations a=$(field a rotations), last handshake $hs"

log "3. key disagreement: stop b's daemon and reset b to the root key (as wg syncconf would)"
kill "${pids[1]}"
wait "${pids[1]}" 2>/dev/null || true
ip netns exec b ./wgtool setpsk wg0 "$pub_a" root.psk
ip netns exec b ./wgrekey -config b.json >>b.log 2>&1 &
pids[1]=$!
before=$(field a rotations)
# Not "a is on the root key": when a is the responder, the initiator's pending
# connection gets through the moment the keys agree and the pair rotates again
# within a second.
fell_back() { [ "$(field a fallbacks)" -ge 1 ]; }
wait_for 420 "a fell back to the root key" fell_back

log "4. recovery"
resumed() { [ "$(field a rotations)" -gt "$before" ] && [ "$(field b rotations)" -ge 1 ]; }
wait_for 120 "rotation resumed" resumed
wait_for 20 "both sides hold the same rotated key" same_rotated_key
ip netns exec a ping -c1 -W3 192.0.2.2 >/dev/null || fail "tunnel down after recovery"

log "5. the responder's interface is recreated (as wg-quick down and up would); its listener must follow"
ip -n $rsp link del wg0
ip -n $rsp link add wg0 type wireguard
if [ $rsp = a ]; then
	ip -n a addr add 192.0.2.1/24 dev wg0
	ip netns exec a ./wgtool setup wg0 "$priv_a" 51820 "$pub_b" root.psk 198.51.100.2:51820 192.0.2.2/32
else
	ip -n b addr add 192.0.2.2/24 dev wg0
	ip netns exec b ./wgtool setup wg0 "$priv_b" 51820 "$pub_a" root.psk 198.51.100.1:51820 192.0.2.1/32
fi
ip -n $rsp link set wg0 up
before=$(field $rsp rotations)
answered_again() { [ "$(field $rsp rotations)" -gt "$before" ]; }
wait_for 480 "the responder answered an exchange on the new interface" answered_again
wait_for 20 "both sides hold the same rotated key" same_rotated_key
ip netns exec a ping -c1 -W3 192.0.2.2 >/dev/null || fail "tunnel down after the interface was recreated"
log "PASS"
