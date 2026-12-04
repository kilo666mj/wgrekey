#!/bin/sh
# check-pair.sh <interface> <peer public key> <root key file>
#
# Checks a pair's wg-quick configuration before wgrekey manages it. Prints
# only a verdict, never a key.
#   - SaveConfig = true would make wg-quick write rotated keys to disk.
#   - The peer must have a PresharedKey in the configuration, or an interface
#     restart would bring it up without one and wgrekey would not rotate it.
#   - The root key file must hold the PresharedKey that the configuration
#     gives this peer, or a fallback would install a key the peer lacks.
set -eu
conf=/etc/wireguard/$1.conf
[ -r "$conf" ] || { echo "skipped: no $conf (not a wg-quick interface)"; exit 0; }
if grep -qiE '^[[:space:]]*SaveConfig[[:space:]]*=[[:space:]]*true' "$conf"; then
	echo "FAIL: $conf has SaveConfig = true"
	exit 1
fi
psk=$(awk -v pub="$2" '
	function flush() { if (hit) print psk; hit = 0; psk = "" }
	/^[[:space:]]*\[/ { flush() }
	{
		line = $0; sub(/#.*/, "", line)
		n = index(line, "="); if (!n) next
		k = tolower(substr(line, 1, n - 1)); v = substr(line, n + 1)
		gsub(/[[:space:]]/, "", k); gsub(/[[:space:]]/, "", v)
		if (k == "publickey" && v == pub) hit = 1
		if (k == "presharedkey") psk = v
	}
	END { flush() }' "$conf")
[ -n "$psk" ] || { echo "FAIL: $conf sets no PresharedKey for this peer"; exit 1; }
if [ "$psk" != "$(tr -d '[:space:]' <"$3")" ]; then
	echo "FAIL: $3 differs from the PresharedKey for this peer in $conf"
	exit 1
fi
echo "ok"
