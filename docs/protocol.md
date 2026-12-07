# wgrekey protocol, version 1

wgrekey periodically replaces the preshared key (PSK) of a WireGuard peer pair
with a key derived from an ephemeral ML-KEM-768 exchange and the key that is
in the slot now. It uses only ML-KEM-768 (FIPS 203), HKDF-SHA256 and
HMAC-SHA256.

## Terms

- **Root key**: the static 32-byte PSK in the WireGuard configuration. wgrekey
  reads it from a file and never changes it.
- **Current key**: the PSK in the kernel's slot for the peer when an exchange
  starts. It is read from the kernel each time and never stored by wgrekey.
- **Initiator**: the side whose WireGuard public key is lower when the two
  32-byte keys are compared as byte strings. The other side is the responder.

## Transport

TCP inside the tunnel, to the peer's tunnel address. Both the listener and the
dialer are bound to the WireGuard interface (`SO_BINDTODEVICE`), one listener
per interface. The responder answers only the pair that is configured for the
interface the connection arrived on, the source address and the initiator key
in the first message together, and only when that source address is inside
the peer's AllowedIPs. At most two exchanges per source address and 16 per
interface are in progress at a time; further connections are closed. One exchange per connection, with a
deadline of 10 seconds.

## Messages

All fields are fixed length and sent in the order shown.

| Message | Direction | Fields |
|---|---|---|
| `init` | I to R | magic `wgrekey1` (8), `pub_i` (32), `pub_r` (32), `nonce_i` (32), `ek` (1184) |
| `resp` | R to I | `nonce_r` (32), `ct` (1088), `mac_r` (32) |
| `confirm` | I to R | `mac_i` (32) |

`pub_i` and `pub_r` are the WireGuard public keys of the two sides. `ek` is a
fresh ML-KEM-768 encapsulation key and `ct` the ciphertext for it; both nonces
are random.

## Key schedule

```
th    = SHA-256("wgrekey v1 transcript" || init || nonce_r || ct)
prk   = HKDF-Extract(salt = th, ikm = ss || current)
k_r   = HKDF-Expand(prk, "wgrekey v1 responder confirm", 32)
k_i   = HKDF-Expand(prk, "wgrekey v1 initiator confirm", 32)
next  = HKDF-Expand(prk, "wgrekey v1 preshared key", 32)
mac_r = HMAC-SHA256(k_r, th)
mac_i = HMAC-SHA256(k_i, th)
```

`ss` is the 32-byte ML-KEM shared secret and `current` the 32-byte current
key. `init` means the whole `init` message including the magic.

- `next` depends on both `ss` and `current`. Someone who breaks ML-KEM still
  needs the current key, so the result is never weaker than the root key.
- Both MACs need `current`. Someone who can break X25519 but does not hold
  the PSK cannot complete an exchange in either role.
- Both MACs need `ss`, so each side knows the other derived the same `next`
  before installing it.

## Installing

The responder installs `next` after it verifies `mac_i`. The initiator
installs `next` after it has verified `mac_r` and written `confirm`. A new PSK
does not disturb the running WireGuard session; it is used from the next
WireGuard handshake.

If `confirm` is lost, the initiator has installed and the responder has not.
No message order removes this case; the fallback rule below repairs it.

A failed MAC or a malformed message ends the exchange and changes nothing. It
never triggers a fallback, so a host that can merely reach the port cannot
push a pair back to the root key.

## Fallback

Each side runs the same rule independently for each pair:

> While the kernel's PSK is not the root key, send a small UDP probe to the
> peer every 20 seconds. If the latest WireGuard handshake is older than the
> fallback timeout, set the PSK to the root key.

The age is counted from the later of the latest handshake and the moment the
daemon started watching, so a restart does not cause an immediate fallback.

With probes flowing, a healthy pair completes a handshake at least every 165
to 170 seconds (WireGuard rekeys after 120 seconds on the sending side and
after 165 seconds on the receiving side). The default timeout is 240 seconds
and the minimum 200.

Why this converges: if the two slots disagree, no handshake completes, so the
timer of every side that is not on the root key expires and it returns to the
root key. A long network outage looks the same from one side and has the same
result; the pair then runs on the root key until the next rotation.

A reboot, `wg-quick` restart or `wg syncconf` resets one slot to the root key.
The other side falls back by the same rule.

## Path down

The fallback rule repairs keys that disagree. It cannot repair a network
path that does not deliver packets, and on the root key it does not run at
all. Each side therefore also reports, without acting on it, a pair whose
path is down:

> The kernel's PSK is the root key, no WireGuard handshake has completed for
> the path-down timeout, and over the last sampling window (one minute) the
> kernel's transmit counter for the peer rose while its receive counter did
> not.

The age is counted like the fallback age, from the later of the latest
handshake and the moment the daemon started watching. The default timeout is
10 minutes (`path_down_timeout`); it must be longer than the fallback
timeout. A window in which either counter went down (the interface was
recreated) only starts a new window. If the kernel sends nothing, there is no
evidence about the path and nothing is reported. Once reported, the state
lasts until a handshake completes or the pair leaves the root key, even if
the kernel stops sending in the meantime.

On the root key, keys that disagree because of wgrekey are impossible from
this side, so the cause is below WireGuard: the peer is down, or packets are
lost on the way to it or back, for example by a NAT mapping that passes them
out but drops the replies. From one side these look the same, and wgrekey
does not tell them apart. It changes nothing in response: no peer, endpoint
or key is touched.

From one side, an operator can see three look-alike cases:

| Case | What wgrekey shows |
|---|---|
| The two slots disagree (rotated key on one side) | No handshake on the rotated key; the fallback rule returns that side to the root key (`wgrekey_pair_fallbacks_total` rises). |
| The peer is down or the path is broken, on the root key | `wgrekey_pair_path_down` 1, after the path-down timeout; the initiator's exchanges also fail (`wgrekey_pair_failing` 1). |
| The exchange port is unreachable, but the tunnel works | Only `wgrekey_pair_failing` 1: handshakes continue and the pair keeps its current key, so it does not fall back. |

## Log lines for state changes

Each change of a pair's state is logged once, never on every tick. Routine
rotations are not logged; the first rotation after the daemon starts is
(`rotating`).

| Level | Message | Fields |
|---|---|---|
| WARN | `pair failing` | `err`; again only when the error changes |
| WARN | `no handshake on rotated key, fell back to root key` | `since_handshake` |
| WARN | `no handshake on root key while sending: path to peer is broken below WireGuard, or the peer is down` | `since_handshake` (or `never`), `tx_bytes`, `rx_bytes` (counter increases over the window), `window` |
| INFO | `rotation resumed after fallback` | `since_fallback`, `fallbacks` |
| INFO | `pair recovered` | `failing_for` |
| INFO | `handshake completed, path to peer works again` | `path_down_for` |

A fallback ends when a key rotated after it is installed and a WireGuard
handshake has completed on it. A failing state ends with the next
successful rotation; while a fallback has not ended, the end of a failing
state waits for it. When several states end in the same tick, one line
reports them all: its message is the first in the order of the table, and it
carries the duration fields of each.

## Scheduling

The initiator starts an exchange every rotation interval (default 10 minutes)
and retries sooner after a failure. The responder only answers. Per pair, an
exchange, an install and a fallback never run at the same time.
