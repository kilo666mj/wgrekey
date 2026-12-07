package rotate

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/kilo666mj/wgrekey/internal/proto"
)

// fakeDev is one host's WireGuard interface "wg0" with a single peer.
type fakeDev struct {
	mu     sync.Mutex
	state  PeerState
	peer   proto.Key
	sets   int
	setErr error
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
	if d.setErr != nil {
		return d.setErr
	}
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

// logBuf collects one manager's JSON log lines.
type logBuf struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (l *logBuf) Write(b []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.Write(b)
}

// lines returns the decoded log lines whose message is msg.
func (l *logBuf) lines(msg string) []map[string]any {
	l.mu.Lock()
	defer l.mu.Unlock()
	var out []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(l.buf.String()), "\n") {
		var rec map[string]any
		if json.Unmarshal([]byte(line), &rec) == nil && rec["msg"] == msg {
			out = append(out, rec)
		}
	}
	return out
}

func (l *logBuf) count(msg string) int { return len(l.lines(msg)) }

type world struct {
	now        time.Time
	logI, logR *logBuf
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
	w.logI, w.logR = &logBuf{}, &logBuf{}
	w.netR = &fakeNet{}
	var err error
	w.mR, err = New(w.devR, w.netR, []Pair{{Name: "r", Interface: "wg0", Peer: keyLow, PeerAddr: addrI, Root: w.root}}, opts,
		slog.New(slog.NewJSONHandler(w.logR, nil)))
	if err != nil {
		t.Fatal(err)
	}
	w.netI = &fakeNet{responder: w.mR, from: addrI}
	w.mI, err = New(w.devI, w.netI, []Pair{{Name: "i", Interface: "wg0", Peer: keyHigh, PeerAddr: addrR, Root: w.root}}, opts,
		slog.New(slog.NewJSONHandler(w.logI, nil)))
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

func TestOptionsRejectPathDownTimeoutNotAboveFallback(t *testing.T) {
	_, err := New(&fakeDev{}, &fakeNet{}, nil, Options{PathDownTimeout: 240 * time.Second}, slog.Default())
	if err == nil {
		t.Fatal("accepted a path-down timeout that is not longer than the fallback timeout")
	}
}

const (
	pathDownMsg = "no handshake on root key while sending: path to peer is broken below WireGuard, or the peer is down"
	pathUpMsg   = "handshake completed, path to peer works again"
	resumedMsg  = "rotation resumed after fallback"
	recoverMsg  = "pair recovered"
)

// sending makes the initiator's kernel send to the peer on every tick and
// receive nothing, as with replies dropped on the way back. Exchanges are
// attempted and time out.
func sending(w *world) func() {
	w.netI.dialErr = errors.New("i/o timeout")
	w.pI.nextRotation = w.now
	return func() { w.devI.set(func(s *PeerState) { s.TxBytes += 148 }) }
}

// run ticks every 5 seconds until total has passed, calling each before
// every tick.
func (w *world) run(total time.Duration, each func()) {
	for range total / (5 * time.Second) {
		if each != nil {
			each()
		}
		w.tick(5 * time.Second)
	}
}

func TestPathDownOnRootKeyWhileSending(t *testing.T) {
	w := newWorld(t)
	send := sending(w)
	// First sample at 5s, windows end at 65s, 125s, ... 605s.
	w.run(600*time.Second, send)
	if w.mI.Status()[0].PathDown {
		t.Fatal("path down before the timeout")
	}
	w.run(5*time.Second, send)
	if s := w.mI.Status()[0]; !s.PathDown || !s.OnRootKey || s.LastError == "" {
		t.Fatalf("status after the timeout: %+v", s)
	}
	// The responder sends nothing, so it has no evidence about the path.
	if w.mR.Status()[0].PathDown {
		t.Fatal("responder with idle counters reported path down")
	}
	w.run(10*time.Minute, send)
	lines := w.logI.lines(pathDownMsg)
	if len(lines) != 1 {
		t.Fatalf("got %d path-down lines, want 1", len(lines))
	}
	if l := lines[0]; l["level"] != "WARN" || l["pair"] != "i" || l["since_handshake"] != "never" ||
		l["tx_bytes"] != float64(12*148) || l["rx_bytes"] != float64(0) {
		t.Fatalf("path-down line: %v", l)
	}

	// A handshake clears it at the next tick, with one line.
	w.handshake()
	w.tick(5 * time.Second)
	if w.mI.Status()[0].PathDown {
		t.Fatal("path down after a handshake")
	}
	w.run(time.Minute, send)
	lines = w.logI.lines(pathUpMsg)
	if len(lines) != 1 || lines[0]["level"] != "INFO" || lines[0]["path_down_for"] != "10m5s" {
		t.Fatalf("path-up lines: %v", lines)
	}
	if w.logR.count(pathDownMsg)+w.logR.count(pathUpMsg) != 0 {
		t.Fatal("responder logged a path state")
	}
}

func TestPathDownCountsFromRestart(t *testing.T) {
	w := newWorld(t)
	send := sending(w)
	old := w.now.Add(-time.Hour)
	w.devI.set(func(s *PeerState) { s.LastHandshake = old })
	w.run(9*time.Minute, send)
	if w.mI.Status()[0].PathDown {
		t.Fatal("path down soon after the daemon started")
	}
	w.run(2*time.Minute, send)
	if !w.mI.Status()[0].PathDown {
		t.Fatal("no path down after the timeout")
	}
	if l := w.logI.lines(pathDownMsg); len(l) != 1 || l[0]["since_handshake"] != "1h10m5s" {
		t.Fatalf("path-down lines: %v", l)
	}
}

func TestPathDownNeedsTransmitWithoutReceive(t *testing.T) {
	cases := map[string]func(*PeerState){
		"nothing sent":          func(*PeerState) {},
		"sending and receiving": func(s *PeerState) { s.TxBytes += 148; s.RxBytes += 92 },
	}
	for name, traffic := range cases {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			sending(w)
			w.run(30*time.Minute, func() { w.devI.set(traffic) })
			if w.mI.Status()[0].PathDown || w.logI.count(pathDownMsg) != 0 {
				t.Fatal("path down without evidence")
			}
		})
	}
}

func TestPathDownNotOnRotatedKey(t *testing.T) {
	w := newWorld(t)
	w.handshake()
	w.rotate(t)
	send := sending(w)
	// The fallback cannot be applied, so the pair stays on the rotated key.
	w.devI.setErr = errors.New("kernel refused")
	w.run(30*time.Minute, send)
	if s := w.mI.Status()[0]; s.PathDown || s.OnRootKey {
		t.Fatalf("status: %+v", s)
	}
}

func TestPathDownCounterResetIsNewBaseline(t *testing.T) {
	w := newWorld(t)
	send := sending(w)
	w.devI.set(func(s *PeerState) { s.RxBytes = 5000 })
	w.run(9*time.Minute+50*time.Second, send)
	// The interface is recreated just before the timeout: both counters
	// start again from zero, and the first window after that is a baseline.
	w.devI.set(func(s *PeerState) { s.TxBytes, s.RxBytes = 0, 0 })
	w.run(55*time.Second, send)
	if w.mI.Status()[0].PathDown {
		t.Fatal("a counter reset was read as a window")
	}
	w.run(10*time.Second, send)
	if !w.mI.Status()[0].PathDown {
		t.Fatal("no path down one window after the reset")
	}
}

func TestPathDownClearsWhenRotated(t *testing.T) {
	w := newWorld(t)
	send := sending(w)
	w.run(11*time.Minute, send)
	if !w.mI.Status()[0].PathDown {
		t.Fatal("no path down")
	}
	// The path returns: a handshake and an exchange in the same tick.
	w.netI.dialErr = nil
	w.handshake()
	w.rotate(t)
	if w.mI.Status()[0].PathDown {
		t.Fatal("path down on a rotated key")
	}
	// One line for both ends: the failing episode and the path state.
	if w.logI.count(recoverMsg) != 1 || w.logI.count(pathUpMsg) != 0 {
		t.Fatalf("recovery lines: %q", w.logI.buf.String())
	}
	if l := w.logI.lines(recoverMsg)[0]; l["failing_for"] == nil || l["path_down_for"] != "55s" {
		t.Fatalf("recovery line: %v", l)
	}
}

func TestRotationResumedAfterFallbackIsLoggedOnce(t *testing.T) {
	w := newWorld(t)
	w.handshake()
	w.rotate(t)
	w.pI.nextRotation = w.now.Add(time.Minute)
	w.netI.dialErr = errors.New("unreachable")
	w.run(245*time.Second, nil)
	if w.devI.psk() != w.root || w.devR.psk() != w.root {
		t.Fatal("both sides must fall back")
	}
	w.netI.dialErr = nil
	w.handshake()
	w.tick(5 * time.Second)
	w.rotate(t)
	// Installed, but not yet confirmed by a handshake on the new key.
	if w.logI.count(resumedMsg)+w.logR.count(resumedMsg)+w.logI.count(recoverMsg) != 0 {
		t.Fatal("logged a resume before a handshake on the rotated key")
	}
	w.tick(30 * time.Second)
	w.handshake()
	w.tick(5 * time.Second)
	for side, l := range map[string]*logBuf{"initiator": w.logI, "responder": w.logR} {
		lines := l.lines(resumedMsg)
		if len(lines) != 1 || lines[0]["level"] != "INFO" || lines[0]["since_fallback"] != "40s" ||
			lines[0]["fallbacks"] != float64(1) {
			t.Fatalf("%s resume lines: %v", side, lines)
		}
		if l.count(recoverMsg) != 0 {
			t.Fatalf("%s logged a second recovery line", side)
		}
	}
	// The initiator's failing episode ended with the same line.
	if w.logI.lines(resumedMsg)[0]["failing_for"] == nil {
		t.Fatal("initiator resume line does not report the failing episode")
	}
	// Routine rotations stay quiet.
	before := w.logI.buf.Len() + w.logR.buf.Len()
	for range 3 {
		w.rotate(t)
		w.tick(time.Minute)
		w.handshake()
		w.tick(5 * time.Second)
	}
	if after := w.logI.buf.Len() + w.logR.buf.Len(); after != before {
		t.Fatalf("routine rotations logged: %q %q", w.logI.buf.String(), w.logR.buf.String())
	}
}

func TestPairRecoveredReplacesRotatingLine(t *testing.T) {
	w := newWorld(t)
	w.handshake()
	w.netI.dialErr = errors.New("connection refused")
	w.pI.nextRotation = w.now
	w.tick(0)
	w.tick(time.Minute)
	if w.logI.count("pair failing") != 1 {
		t.Fatal("failure not logged once")
	}
	w.netI.dialErr = nil
	w.tick(time.Minute)
	lines := w.logI.lines(recoverMsg)
	if len(lines) != 1 || lines[0]["failing_for"] != "2m0s" {
		t.Fatalf("recovery lines: %v", lines)
	}
	if w.logI.count("rotating") != 0 {
		t.Fatal("logged rotating as well as the recovery")
	}
	// The responder never failed: its first rotation is logged as before.
	if w.logR.count("rotating") != 1 || w.logR.count(recoverMsg) != 0 {
		t.Fatalf("responder log: %q", w.logR.buf.String())
	}
}

func TestStatusReportsPathDown(t *testing.T) {
	b, err := json.Marshal(Status{Name: "wg0-b", PathDown: true})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `"path_down":true`) {
		t.Fatalf("status JSON: %s", b)
	}
}
