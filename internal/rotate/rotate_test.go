package rotate

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/kilo666mj/wgrekey/internal/proto"
)

// fakeDev is one host's WireGuard interface "wg0" with a single peer.
type fakeDev struct {
	mu    sync.Mutex
	state PeerState
	peer  proto.Key
	sets  int
}

func (d *fakeDev) Peer(iface string, peer proto.Key) (PeerState, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if iface != "wg0" || peer != d.peer {
		return PeerState{}, errors.New("no such peer")
	}
	return d.state, nil
}

func (d *fakeDev) SetPSK(_ string, _ proto.Key, psk proto.Key) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.state.PSK = psk
	d.sets++
	return nil
}

func (d *fakeDev) psk() proto.Key {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.state.PSK
}

func (d *fakeDev) set(f func(*PeerState)) {
	d.mu.Lock()
	defer d.mu.Unlock()
	f(&d.state)
}

type addrConn struct {
	net.Conn
	remote net.Addr
}

func (c addrConn) RemoteAddr() net.Addr { return c.remote }

// fakeNet connects an initiator to the responder's manager.
type fakeNet struct {
	responder *Manager
	from      netip.Addr // source address the responder sees
	via       string     // interface the responder sees it on; "" is wg0
	probes    int
	dialErr   error
	wg        sync.WaitGroup
}

func (n *fakeNet) Dial(context.Context, string, netip.Addr) (net.Conn, error) {
	if n.dialErr != nil {
		return nil, n.dialErr
	}
	a, b := net.Pipe()
	n.wg.Go(func() {
		via := n.via
		if via == "" {
			via = "wg0"
		}
		n.responder.HandleConn(via, addrConn{b, net.TCPAddrFromAddrPort(netip.AddrPortFrom(n.from, 40000))})
	})
	return a, nil
}

func (n *fakeNet) Probe(string, netip.Addr) { n.probes++ }

type world struct {
	now        time.Time
	root       proto.Key
	devI, devR *fakeDev
	mI, mR     *Manager
	netI, netR *fakeNet
	pI, pR     *pair
}

var (
	keyLow  = proto.Key{1} // initiator
	keyHigh = proto.Key{2} // responder
	addrI   = netip.MustParseAddr("192.0.2.1")
	addrR   = netip.MustParseAddr("192.0.2.2")
)

func newWorld(t *testing.T) *world {
	t.Helper()
	w := &world{now: time.Unix(1_800_000_000, 0), root: proto.Key{0xAA}}
	w.devI = &fakeDev{peer: keyHigh, state: PeerState{Local: keyLow, PSK: w.root,
		AllowedIPs: []netip.Prefix{netip.PrefixFrom(addrR, 32)}}}
	w.devR = &fakeDev{peer: keyLow, state: PeerState{Local: keyHigh, PSK: w.root,
		AllowedIPs: []netip.Prefix{netip.PrefixFrom(addrI, 32)}}}
	opts := Options{Now: func() time.Time { return w.now }}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	w.netR = &fakeNet{}
	var err error
	w.mR, err = New(w.devR, w.netR, []Pair{{Name: "r", Interface: "wg0", Peer: keyLow, PeerAddr: addrI, Root: w.root}}, opts, logger)
	if err != nil {
		t.Fatal(err)
	}
	w.netI = &fakeNet{responder: w.mR, from: addrI}
	w.mI, err = New(w.devI, w.netI, []Pair{{Name: "i", Interface: "wg0", Peer: keyHigh, PeerAddr: addrR, Root: w.root}}, opts, logger)
	if err != nil {
		t.Fatal(err)
	}
	w.pI, w.pR = w.mI.pairs[0], w.mR.pairs[0]
	w.pI.watchStart, w.pR.watchStart = w.now, w.now
	return w
}

// tick advances the clock and runs one step on both sides.
func (w *world) tick(d time.Duration) {
	w.now = w.now.Add(d)
	w.mI.step(context.Background(), w.pI)
	w.netI.wg.Wait()
	w.mR.step(context.Background(), w.pR)
}

// handshake records a completed WireGuard handshake on both sides.
func (w *world) handshake() {
	w.devI.set(func(s *PeerState) { s.LastHandshake = w.now })
	w.devR.set(func(s *PeerState) { s.LastHandshake = w.now })
}

func (w *world) rotate(t *testing.T) proto.Key {
	t.Helper()
	before := w.mI.Status()[0].Rotations
	w.pI.nextRotation = w.now
	w.tick(0)
	if got := w.mI.Status()[0]; got.Rotations != before+1 {
		t.Fatalf("initiator did not rotate: %+v", got)
	}
	if w.devI.psk() != w.devR.psk() {
		t.Fatal("sides installed different keys")
	}
	return w.devI.psk()
}

func TestRotationInstallsSameKeyOnBothSides(t *testing.T) {
	w := newWorld(t)
	w.handshake()
	k1 := w.rotate(t)
	if k1 == w.root {
		t.Fatal("key was not rotated")
	}
	if s := w.mR.Status()[0]; s.Rotations != 1 || s.Role != "responder" || s.OnRootKey {
		t.Fatalf("responder status: %+v", s)
	}
	// Not due again until the rotation interval has passed.
	w.tick(time.Minute)
	if w.devI.psk() != k1 {
		t.Fatal("rotated before the interval")
	}
	w.handshake()
	w.tick(10 * time.Minute)
	if k2 := w.devI.psk(); k2 == k1 || k2 != w.devR.psk() {
		t.Fatal("second rotation did not happen or disagrees")
	}
}

func TestHealthyPairNeverFallsBack(t *testing.T) {
	w := newWorld(t)
	w.handshake()
	k := w.rotate(t)
	w.pI.nextRotation = w.now.Add(time.Hour)
	for range 40 {
		w.tick(30 * time.Second)
		if w.now.Unix()%120 == 0 {
			w.handshake()
		}
	}
	if w.devI.psk() != k || w.devR.psk() != k {
		t.Fatal("healthy pair changed keys")
	}
	if w.netI.probes == 0 || w.netR.probes == 0 {
		t.Fatal("rotated pair must probe on both sides")
	}
}

func TestDisagreementFallsBackToRoot(t *testing.T) {
	w := newWorld(t)
	w.handshake()
	w.rotate(t)
	w.pI.nextRotation = w.now.Add(time.Hour)
	// The responder's interface is restarted: its slot is the root key again
	// and no further handshake completes.
	w.devR.set(func(s *PeerState) { s.PSK = w.root })

	w.tick(239 * time.Second)
	if w.devI.psk() == w.root {
		t.Fatal("fell back before the timeout")
	}
	w.tick(2 * time.Second)
	if w.devI.psk() != w.root {
		t.Fatal("did not fall back after the timeout")
	}
	if s := w.mI.Status()[0]; s.Fallbacks != 1 || !s.OnRootKey {
		t.Fatalf("status: %+v", s)
	}
	// The tunnel returns on the root key and rotation resumes.
	w.handshake()
	w.rotate(t)
}

func TestBothSidesFallBackAfterOutage(t *testing.T) {
	w := newWorld(t)
	w.handshake()
	w.rotate(t)
	w.pI.nextRotation = w.now.Add(time.Hour)
	w.netI.dialErr = errors.New("unreachable")
	w.tick(241 * time.Second)
	if w.devI.psk() != w.root || w.devR.psk() != w.root {
		t.Fatal("both sides must return to the root key")
	}
}

func TestRestartDoesNotFallBackImmediately(t *testing.T) {
	w := newWorld(t)
	rotated := proto.Key{0x77}
	old := w.now.Add(-time.Hour)
	for _, d := range []*fakeDev{w.devI, w.devR} {
		d.set(func(s *PeerState) { s.PSK = rotated; s.LastHandshake = old })
	}
	w.pI.nextRotation = w.now.Add(time.Hour)
	w.tick(time.Second)
	if w.devI.psk() != rotated || w.devR.psk() != rotated {
		t.Fatal("fell back right after start")
	}
	// The daemon reads the current key from the kernel, so it can rotate
	// from a key a previous run installed.
	w.handshake()
	if k := w.rotate(t); k == rotated || k == w.root {
		t.Fatal("did not rotate from the kernel's key")
	}
}

func TestDifferentCurrentKeysChangeNothing(t *testing.T) {
	w := newWorld(t)
	w.handshake()
	other := proto.Key{0x55}
	w.devR.set(func(s *PeerState) { s.PSK = other })
	w.pI.nextRotation = w.now
	w.tick(0)
	if w.devI.psk() != w.root || w.devR.psk() != other {
		t.Fatal("a failed exchange changed a key")
	}
	if w.devI.sets != 0 || w.devR.sets != 0 {
		t.Fatal("a failed exchange wrote to the kernel")
	}
	if s := w.mI.Status()[0]; s.LastError == "" || s.Rotations != 0 {
		t.Fatalf("status: %+v", s)
	}
	// Retried after the retry interval, not on every tick.
	if !w.pI.nextRotation.Equal(w.now.Add(time.Minute)) {
		t.Fatal("retry was not scheduled")
	}
}

func TestResponderRejects(t *testing.T) {
	cases := map[string]func(w *world){
		"source outside allowed IPs": func(w *world) {
			w.devR.set(func(s *PeerState) { s.AllowedIPs = []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")} })
		},
		"unknown source address":       func(w *world) { w.netI.from = netip.MustParseAddr("203.0.113.9") },
		"arrived on another interface": func(w *world) { w.netI.via = "wg1" },
		"no preshared key":             func(w *world) { w.devR.set(func(s *PeerState) { s.PSK = proto.Key{} }) },
		"responder is the lower key": func(w *world) {
			w.devR.set(func(s *PeerState) { s.Local = proto.Key{0} })
		},
	}
	for name, breakIt := range cases {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			w.handshake()
			breakIt(w)
			w.pI.nextRotation = w.now
			w.tick(0)
			if w.devI.sets != 0 || w.devR.sets != 0 {
				t.Fatal("a rejected exchange wrote to the kernel")
			}
			if w.mI.Status()[0].Rotations != 0 || w.mR.Status()[0].Rotations != 0 {
				t.Fatal("a rejected exchange counted as a rotation")
			}
		})
	}
}

func TestNoPSKInKernelIsNeverRotated(t *testing.T) {
	w := newWorld(t)
	w.devI.set(func(s *PeerState) { s.PSK = proto.Key{} })
	w.pI.nextRotation = w.now
	w.tick(0)
	w.tick(time.Hour)
	if w.devI.sets != 0 {
		t.Fatal("wrote a key to a peer without a preshared key")
	}
}

func TestOptionsRejectShortFallbackTimeout(t *testing.T) {
	_, err := New(&fakeDev{}, &fakeNet{}, nil, Options{FallbackTimeout: time.Minute}, slog.Default())
	if err == nil {
		t.Fatal("accepted a fallback timeout below the minimum")
	}
}
