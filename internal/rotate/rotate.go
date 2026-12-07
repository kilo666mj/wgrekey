// Package rotate schedules exchanges for each WireGuard peer pair, installs
// the resulting preshared keys and applies the fallback rule from
// docs/protocol.md.
package rotate

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/kilo666mj/wgrekey/internal/proto"
)

// PeerState is what the kernel reports for one peer of an interface.
type PeerState struct {
	Local         proto.Key // the interface's own public key
	PSK           proto.Key // zero when no preshared key is set
	LastHandshake time.Time // zero when there has been none
	AllowedIPs    []netip.Prefix
	TxBytes       int64 // bytes sent to the peer; resets with the interface
	RxBytes       int64 // bytes received from the peer; resets with the interface
}

// Device reads and changes WireGuard kernel state.
type Device interface {
	Peer(iface string, peer proto.Key) (PeerState, error)
	SetPSK(iface string, peer, psk proto.Key) error
}

// Net reaches the peer through the tunnel.
type Net interface {
	// Dial opens the exchange connection to the peer's tunnel address.
	Dial(ctx context.Context, iface string, addr netip.Addr) (net.Conn, error)
	// Probe sends one small packet to the peer so that WireGuard keeps
	// handshaking. Errors are not interesting.
	Probe(iface string, addr netip.Addr)
}

// Pair is one configured (interface, peer) pair.
type Pair struct {
	Name      string // label for logs and status
	Interface string
	Peer      proto.Key
	PeerAddr  netip.Addr
	Root      proto.Key
}

// Options tunes the manager. Zero values select the defaults.
type Options struct {
	RotationInterval time.Duration // default 10m
	RetryInterval    time.Duration // default 1m, after a failed exchange
	FallbackTimeout  time.Duration // default 240s, minimum MinFallbackTimeout
	PathDownTimeout  time.Duration // default 10m, must exceed FallbackTimeout
	PathWindow       time.Duration // default 1m, transfer counter sampling window
	ProbeInterval    time.Duration // default 20s
	Tick             time.Duration // default 5s
	ExchangeTimeout  time.Duration // default 10s
	FirstRotation    time.Duration // default 10s after start
	Now              func() time.Time
}

// MinFallbackTimeout is above the longest gap between handshakes of a healthy
// pair with traffic (about 170 seconds).
const MinFallbackTimeout = 200 * time.Second

func (o *Options) defaults() error {
	def := func(d *time.Duration, v time.Duration) {
		if *d == 0 {
			*d = v
		}
	}
	def(&o.RotationInterval, 10*time.Minute)
	def(&o.RetryInterval, time.Minute)
	def(&o.FallbackTimeout, 240*time.Second)
	def(&o.PathDownTimeout, 10*time.Minute)
	def(&o.PathWindow, time.Minute)
	def(&o.ProbeInterval, 20*time.Second)
	def(&o.Tick, 5*time.Second)
	def(&o.ExchangeTimeout, 10*time.Second)
	def(&o.FirstRotation, 10*time.Second)
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.FallbackTimeout < MinFallbackTimeout {
		return fmt.Errorf("fallback timeout %s is below the minimum %s", o.FallbackTimeout, MinFallbackTimeout)
	}
	if o.PathDownTimeout <= o.FallbackTimeout {
		return fmt.Errorf("path-down timeout %s must be longer than the fallback timeout %s", o.PathDownTimeout, o.FallbackTimeout)
	}
	return nil
}

// Status is the observable state of one pair. It holds no key material.
type Status struct {
	Name          string    `json:"name"`
	Interface     string    `json:"interface"`
	Role          string    `json:"role"`
	OnRootKey     bool      `json:"on_root_key"`
	PathDown      bool      `json:"path_down"`
	Rotations     uint64    `json:"rotations"`
	Fallbacks     uint64    `json:"fallbacks"`
	LastRotation  time.Time `json:"last_rotation,omitzero"`
	LastFallback  time.Time `json:"last_fallback,omitzero"`
	LastHandshake time.Time `json:"last_handshake,omitzero"`
	LastError     string    `json:"last_error,omitempty"`
}

type pair struct {
	Pair

	// mu serialises exchanges, installs and fallbacks for the pair.
	mu           sync.Mutex
	watchStart   time.Time
	lastProbe    time.Time
	nextRotation time.Time
	status       Status

	// Transitions that are logged once when they end; zero when not active.
	failingSince  time.Time // first failure of the current failing episode
	fellBackAt    time.Time // first fallback not yet followed by a confirmed rotation
	pathDownSince time.Time // when path down was detected

	// sample is the kernel's transfer counters at the start of the current
	// path observation window; zero at start and after a failed read.
	sample counters
}

type counters struct {
	tx, rx int64
	at     time.Time
}

// Manager runs all pairs.
type Manager struct {
	dev    Device
	net    Net
	opts   Options
	logger *slog.Logger
	pairs  []*pair
}

// New returns a manager for pairs.
func New(dev Device, nw Net, pairs []Pair, opts Options, logger *slog.Logger) (*Manager, error) {
	if err := opts.defaults(); err != nil {
		return nil, err
	}
	m := &Manager{dev: dev, net: nw, opts: opts, logger: logger}
	seen := map[string]bool{}
	for _, p := range pairs {
		id := p.Interface + "/" + string(p.Peer[:])
		if seen[id] {
			return nil, fmt.Errorf("pair %s is configured twice", p.Name)
		}
		seen[id] = true
		if p.Root == (proto.Key{}) {
			return nil, fmt.Errorf("pair %s has no root key", p.Name)
		}
		m.pairs = append(m.pairs, &pair{Pair: p, status: Status{Name: p.Name, Interface: p.Interface}})
	}
	return m, nil
}

// Run watches every pair until ctx is done.
func (m *Manager) Run(ctx context.Context) {
	now := m.opts.Now()
	var wg sync.WaitGroup
	for _, p := range m.pairs {
		p.watchStart = now
		p.nextRotation = now.Add(m.opts.FirstRotation)
		wg.Go(func() {
			t := time.NewTicker(m.opts.Tick)
			defer t.Stop()
			for {
				m.step(ctx, p)
				select {
				case <-ctx.Done():
					return
				case <-t.C:
				}
			}
		})
	}
	wg.Wait()
}

// Options returns the options in use, with defaults filled in.
func (m *Manager) Options() Options { return m.opts }

// Status returns the state of every pair.
func (m *Manager) Status() []Status {
	out := make([]Status, 0, len(m.pairs))
	for _, p := range m.pairs {
		p.mu.Lock()
		out = append(out, p.status)
		p.mu.Unlock()
	}
	return out
}

// step is one tick for a pair: apply the fallback rule, then start an
// exchange if this side is the initiator and one is due.
func (m *Manager) step(ctx context.Context, p *pair) {
	p.mu.Lock()
	defer p.mu.Unlock()

	now := m.opts.Now()
	st, err := m.dev.Peer(p.Interface, p.Peer)
	if err != nil {
		// Interface or peer missing, for example during a wg-quick restart.
		p.sample = counters{}
		m.fail(p, fmt.Errorf("read kernel state: %w", err))
		return
	}
	// Runs after the fallback rule and any exchange below, still under p.mu.
	defer m.observe(p, st, now)
	initiator := proto.IsInitiator(st.Local, p.Peer)
	p.status.Role = "responder"
	if initiator {
		p.status.Role = "initiator"
	}
	p.status.LastHandshake = st.LastHandshake
	p.status.OnRootKey = st.PSK == p.Root

	if st.PSK == (proto.Key{}) {
		// Never rotate a pair that has no preshared key: the root key in the
		// kernel is what both ends agree on.
		m.fail(p, errors.New("peer has no preshared key in the kernel; not rotating"))
		return
	}

	if !p.status.OnRootKey {
		if now.Sub(p.lastProbe) >= m.opts.ProbeInterval {
			p.lastProbe = now
			m.net.Probe(p.Interface, p.PeerAddr)
		}
		since := st.LastHandshake
		if since.Before(p.watchStart) {
			since = p.watchStart
		}
		if now.Sub(since) > m.opts.FallbackTimeout {
			if err := m.dev.SetPSK(p.Interface, p.Peer, p.Root); err != nil {
				m.fail(p, fmt.Errorf("fall back to root key: %w", err))
				return
			}
			p.status.OnRootKey = true
			p.status.Fallbacks++
			p.status.LastFallback = now
			if p.fellBackAt.IsZero() {
				p.fellBackAt = now
			}
			// Give the pair time to handshake on the root key first.
			p.nextRotation = now.Add(m.opts.RetryInterval)
			m.logger.Warn("no handshake on rotated key, fell back to root key",
				"pair", p.Name, "since_handshake", now.Sub(since).Round(time.Second).String())
			return
		}
	}

	if !initiator || now.Before(p.nextRotation) {
		return
	}
	if err := m.initiate(ctx, p, st); err != nil {
		p.nextRotation = now.Add(m.opts.RetryInterval)
		m.fail(p, fmt.Errorf("exchange: %w", err))
		return
	}
	p.nextRotation = now.Add(m.opts.RotationInterval)
	m.rotated(p, now)
}

func (m *Manager) initiate(ctx context.Context, p *pair, st PeerState) error {
	ctx, cancel := context.WithTimeout(ctx, m.opts.ExchangeTimeout)
	defer cancel()
	conn, err := m.net.Dial(ctx, p.Interface, p.PeerAddr)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	if dl, ok := ctx.Deadline(); ok {
		if err := conn.SetDeadline(dl); err != nil {
			return err
		}
	}
	next, err := proto.Initiate(conn, st.Local, p.Peer, st.PSK)
	if err != nil {
		return err
	}
	defer proto.Zero(next[:])
	return m.dev.SetPSK(p.Interface, p.Peer, next)
}

// HandleConn answers one exchange as the responder and closes conn. iface is
// the WireGuard interface the connection arrived on; only that interface's
// pairs are considered.
func (m *Manager) HandleConn(iface string, conn net.Conn) {
	defer func() { _ = conn.Close() }()
	remote, err := remoteAddr(conn)
	if err != nil {
		return
	}
	if !m.knownAddr(iface, remote) {
		return // not a configured peer: say nothing
	}
	if err := conn.SetDeadline(time.Now().Add(m.opts.ExchangeTimeout)); err != nil {
		return
	}
	hello, err := proto.ReadHello(conn)
	if err != nil {
		m.logger.Warn("rejected exchange", "remote", remote.String(), "err", err.Error())
		return
	}
	for _, p := range m.pairs {
		if p.Interface != iface || p.Peer != hello.Initiator || p.PeerAddr != remote {
			continue
		}
		handled, err := m.respond(conn, p, hello, remote)
		if !handled {
			continue
		}
		p.mu.Lock()
		if err != nil {
			m.fail(p, fmt.Errorf("exchange: %w", err))
		} else {
			m.rotated(p, m.opts.Now())
		}
		p.mu.Unlock()
		return
	}
	m.logger.Warn("rejected exchange: no matching pair", "remote", remote.String())
}

// respond reports handled=false when p is not the pair hello is for.
func (m *Manager) respond(conn net.Conn, p *pair, hello *proto.Hello, remote netip.Addr) (handled bool, err error) {
	// The lock is only ever held briefly on the responder side (one tick).
	p.mu.Lock()
	defer p.mu.Unlock()
	st, err := m.dev.Peer(p.Interface, p.Peer)
	if err != nil || st.Local != hello.Responder {
		return false, nil
	}
	if proto.IsInitiator(st.Local, p.Peer) {
		return true, errors.New("peer initiated but this side is the initiator")
	}
	if !contains(st.AllowedIPs, remote) {
		return true, fmt.Errorf("source %s is outside the peer's allowed IPs", remote)
	}
	if st.PSK == (proto.Key{}) {
		return true, errors.New("peer has no preshared key in the kernel; not rotating")
	}
	next, err := hello.Respond(conn, st.PSK)
	if err != nil {
		return true, err
	}
	defer proto.Zero(next[:])
	return true, m.dev.SetPSK(p.Interface, p.Peer, next)
}

// knownAddr reports whether addr is the tunnel address of a peer configured
// on iface. It is a cheap filter before any parsing; the allowed-IPs check in
// respond is the one tied to the kernel's routing.
func (m *Manager) knownAddr(iface string, addr netip.Addr) bool {
	for _, p := range m.pairs {
		if p.Interface == iface && p.PeerAddr == addr {
			return true
		}
	}
	return false
}

// rotated and fail are called with p.mu held.
func (m *Manager) rotated(p *pair, now time.Time) {
	// The first rotation is logged here; an end of a failing episode or of
	// a fallback is logged once by observe instead, and routine rotations
	// stay quiet.
	if p.status.Rotations == 0 && p.failingSince.IsZero() && p.fellBackAt.IsZero() {
		m.logger.Info("rotating", "pair", p.Name)
	}
	p.status.Rotations++
	p.status.LastRotation = now
	p.status.OnRootKey = false
	p.status.LastError = ""
	// Probe at the next tick so a disagreement shows up quickly.
	p.lastProbe = time.Time{}
}

func (m *Manager) fail(p *pair, err error) {
	msg := err.Error()
	if p.failingSince.IsZero() {
		p.failingSince = m.opts.Now()
	}
	if p.status.LastError != msg {
		m.logger.Warn("pair failing", "pair", p.Name, "err", msg)
	}
	p.status.LastError = msg
}

// observe is called with p.mu held at the end of every step that read the
// kernel. It updates the path-down state and logs, at most once per step, the
// end of a fallback, a failing episode or a path-down state.
func (m *Manager) observe(p *pair, st PeerState, now time.Time) {
	m.observePath(p, st, now)

	// Several states can end in the same step; one line reports all of
	// them, under the message of the first in this order.
	var msg string
	var fields []any
	report := func(m string, kv ...any) {
		if msg == "" {
			msg = m
		}
		fields = append(fields, kv...)
	}
	// A fallback ends with a handshake on a key rotated after it. Until
	// then a cleared failure is held back so that it is reported here.
	if !p.fellBackAt.IsZero() && !p.status.OnRootKey &&
		p.status.LastRotation.After(p.fellBackAt) && st.LastHandshake.After(p.status.LastRotation) {
		report("rotation resumed after fallback",
			"since_fallback", age(now, p.fellBackAt), "fallbacks", p.status.Fallbacks)
		p.fellBackAt = time.Time{}
	}
	if !p.failingSince.IsZero() && p.status.LastError == "" && p.fellBackAt.IsZero() {
		report("pair recovered", "failing_for", age(now, p.failingSince))
		p.failingSince = time.Time{}
	}
	if !p.pathDownSince.IsZero() && !p.status.PathDown {
		report("handshake completed, path to peer works again", "path_down_for", age(now, p.pathDownSince))
		p.pathDownSince = time.Time{}
	}
	if msg != "" {
		m.logger.Info(msg, append([]any{"pair", p.Name}, fields...)...)
	}
}

// observePath applies the path-down rule from docs/protocol.md: on the root
// key, no handshake for PathDownTimeout, and over one PathWindow the kernel
// sent to the peer but received nothing. It ends when a handshake completes
// or the pair leaves the root key.
func (m *Manager) observePath(p *pair, st PeerState, now time.Time) {
	since := st.LastHandshake
	if since.Before(p.watchStart) {
		since = p.watchStart
	}
	stale := p.status.OnRootKey && now.Sub(since) >= m.opts.PathDownTimeout

	cur := counters{tx: st.TxBytes, rx: st.RxBytes, at: now}
	var sending bool
	var dtx, drx int64
	switch {
	case p.sample.at.IsZero() || cur.tx < p.sample.tx || cur.rx < p.sample.rx:
		// First sample, or the counters went back (interface recreated):
		// start a new window.
		p.sample = cur
	case now.Sub(p.sample.at) >= m.opts.PathWindow:
		dtx, drx = cur.tx-p.sample.tx, cur.rx-p.sample.rx
		sending = dtx > 0 && drx == 0
		p.sample = cur
	}

	if p.status.PathDown {
		if !stale {
			p.status.PathDown = false // pathDownSince is cleared by observe
		}
		return
	}
	if !stale || !sending {
		return
	}
	p.status.PathDown = true
	p.pathDownSince = now
	last := "never"
	if !st.LastHandshake.IsZero() {
		last = age(now, st.LastHandshake)
	}
	m.logger.Warn("no handshake on root key while sending: path to peer is broken below WireGuard, or the peer is down",
		"pair", p.Name, "since_handshake", last, "tx_bytes", dtx, "rx_bytes", drx,
		"window", m.opts.PathWindow.String())
}

func age(now, t time.Time) string { return now.Sub(t).Round(time.Second).String() }

func remoteAddr(conn net.Conn) (netip.Addr, error) {
	ap, err := netip.ParseAddrPort(conn.RemoteAddr().String())
	if err != nil {
		return netip.Addr{}, err
	}
	return ap.Addr().Unmap(), nil
}

func contains(prefixes []netip.Prefix, addr netip.Addr) bool {
	for _, p := range prefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}
