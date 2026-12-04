# wgrekey

wgrekey gives the post-quantum part of a WireGuard tunnel forward secrecy. For
each configured peer pair it runs an ephemeral ML-KEM-768 exchange inside the
tunnel every few minutes and installs the result, mixed with the key in use,
as the pair's preshared key. Rotated keys exist only in memory and in the
kernel.

WireGuard itself is not changed. The static preshared key in the WireGuard
configuration stays as the **root key**: a reboot or interface restart starts
from it, a pair that loses agreement returns to it, and stopping wgrekey and
restarting the interface restores exactly the previous setup. If ML-KEM is
ever broken, a pair is still as secure as its root key.

The exchange, key schedule and fallback rule are specified in
[docs/protocol.md](docs/protocol.md). It is a small protocol built only from
ML-KEM, HKDF and HMAC, and it has had no outside review.

## Requirements

- Linux with kernel WireGuard, on both ends of a pair.
- Every pair already has a preshared key configured. wgrekey refuses to
  rotate a peer without one.
- `CAP_NET_ADMIN` and read access to the root key files.
- The exchange port (TCP 51899 by default) reachable through the tunnel.
  wgrekey listens only on the WireGuard interfaces of its pairs, and answers
  only a configured peer's tunnel address on that peer's interface.
- Nothing may save the running configuration back to disk: no
  `SaveConfig = true` in a wg-quick configuration and no `wg-quick save`.
  Either would write the rotated key over the root key in the file.
- Each root key file holds the same key as `PresharedKey` for that peer in
  the WireGuard configuration. If they differ, rotation works until the first
  fallback, and then the pair stays down. The Ansible playbook checks both of
  these for wg-quick interfaces, and that the peer has a `PresharedKey` there.
- `NLDEBUG` must not be set: the netlink library would log every key.
  wgrekey refuses to start with it, and the systemd unit unsets it. The unit
  also sets `MemorySwapMax=0` (cgroup v2) to keep rotated keys out of swap.

## Configuration

```json
{
  "port": 51899,
  "rotation_interval": "10m",
  "fallback_timeout": "240s",
  "pairs": [
    {
      "name": "wg0-peer-b",
      "interface": "wg0",
      "peer_public_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
      "peer_address": "192.0.2.2",
      "root_key_file": "/etc/wireguard/psk/wg0-peer-b.psk"
    }
  ]
}
```

Run it on both ends with the same `port`. The side with the lower WireGuard
public key starts the exchanges; nothing has to be configured for that.
`fallback_timeout` cannot be below 200 seconds, because a healthy pair can go
170 seconds between handshakes.

`GET /status` on the HTTP listener (default `127.0.0.1:8080`) reports each
pair's role, rotation and fallback counts, and whether it is on the root key.
No key material is logged or served.

With `"metrics_file": "/var/lib/prometheus/node-exporter/wgrekey.prom"` the
daemon also writes that state every 15 seconds in the Prometheus text format
for the node exporter's textfile collector: `wgrekey_pair_rotations_total`,
`wgrekey_pair_fallbacks_total`, `wgrekey_pair_on_root_key`,
`wgrekey_pair_failing` and the last rotation, fallback and handshake
timestamps, each labelled with `pair`, `interface` and `role`, plus
`wgrekey_start_time_seconds` (the per-pair values reset at a restart). The file stays
behind when the daemon stops, so alert on its age
(`node_textfile_mtime_seconds`) as well as on its contents.

`monitoring/wgrekey.rules.yml` has Prometheus alert rules for those series:
a daemon that stopped reporting, a pair that has not rotated for three
intervals, and a fallback. Test them with
`promtool test rules monitoring/wgrekey.test.yml`.

## Build and test

```sh
go build ./...
go test -race ./...
go vet ./...
test/integration.sh   # real WireGuard in network namespaces, no root, ~13 min;
                      # run it with INITIATOR=a and INITIATOR=b to cover both roles
```

## Deploy

```sh
cd ansible
cp inventory.example inventory   # then set the real hosts
ansible-playbook playbook.yml
```

The playbook builds locally, installs the configuration from `wgrekey_pairs`
and a hardened systemd unit, and waits until `/version` reports the deployed
commit. Keep real inventories outside this repository.
