// Package wg binds the rotation manager to the kernel through wgctrl and to
// the tunnel through sockets bound to the WireGuard interface.
package wg

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/wgctrl"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/kilo666mj/wgrekey/internal/proto"
	"github.com/kilo666mj/wgrekey/internal/rotate"
)

// Client implements rotate.Device and rotate.Net.
type Client struct {
	ctl  *wgctrl.Client
	port uint16
}

// New opens a wgctrl client. port is the peers' wgrekey listen port.
func New(port uint16) (*Client, error) {
	ctl, err := wgctrl.New()
	if err != nil {
		return nil, err
	}
	return &Client{ctl: ctl, port: port}, nil
}

// Close releases the wgctrl client.
func (c *Client) Close() error { return c.ctl.Close() }

// Peer implements rotate.Device.
func (c *Client) Peer(iface string, peer proto.Key) (rotate.PeerState, error) {
	dev, err := c.ctl.Device(iface)
	if err != nil {
		return rotate.PeerState{}, err
	}
	for i := range dev.Peers {
		p := &dev.Peers[i]
		if proto.Key(p.PublicKey) != peer {
			continue
		}
		st := rotate.PeerState{
			Local:         proto.Key(dev.PublicKey),
			PSK:           proto.Key(p.PresharedKey),
			LastHandshake: p.LastHandshakeTime,
		}
		for _, n := range p.AllowedIPs {
			if pfx, err := netip.ParsePrefix(n.String()); err == nil {
				st.AllowedIPs = append(st.AllowedIPs, pfx)
			}
		}
		return st, nil
	}
	return rotate.PeerState{}, fmt.Errorf("interface %s has no such peer", iface)
}

// SetPSK implements rotate.Device. It changes only the preshared key of an
// existing peer.
func (c *Client) SetPSK(iface string, peer, psk proto.Key) error {
	k := wgtypes.Key(psk)
	return c.ctl.ConfigureDevice(iface, wgtypes.Config{Peers: []wgtypes.PeerConfig{{
		PublicKey:    wgtypes.Key(peer),
		UpdateOnly:   true,
		PresharedKey: &k,
	}}})
}

// bindTo makes a socket use only iface, so an exchange can never leave by
// another route.
func bindTo(iface string) func(network, address string, rc syscall.RawConn) error {
	return func(_, _ string, rc syscall.RawConn) error {
		var serr error
		if err := rc.Control(func(fd uintptr) {
			serr = unix.SetsockoptString(int(fd), unix.SOL_SOCKET, unix.SO_BINDTODEVICE, iface)
		}); err != nil {
			return err
		}
		return serr
	}
}

func (c *Client) target(addr netip.Addr) string {
	return net.JoinHostPort(addr.String(), strconv.Itoa(int(c.port)))
}

// Dial implements rotate.Net.
func (c *Client) Dial(ctx context.Context, iface string, addr netip.Addr) (net.Conn, error) {
	d := net.Dialer{Control: bindTo(iface)}
	return d.DialContext(ctx, "tcp", c.target(addr))
}

// Probe implements rotate.Net: one UDP datagram to the peer's wgrekey port.
// Nothing listens there on UDP; the packet only gives WireGuard traffic to
// handshake for.
func (c *Client) Probe(iface string, addr netip.Addr) {
	d := net.Dialer{Control: bindTo(iface), Timeout: time.Second}
	conn, err := d.Dial("udp", c.target(addr))
	if err != nil {
		return
	}
	_, _ = conn.Write([]byte{0})
	_ = conn.Close()
}

// Listen opens the exchange listener on addr, or on all addresses when addr
// is the zero value. IP_FREEBIND lets it start before the WireGuard interface
// has its address and keeps it across interface restarts.
func Listen(ctx context.Context, addr netip.Addr, port uint16) (net.Listener, error) {
	host := ""
	if addr.IsValid() {
		host = addr.String()
	}
	lc := net.ListenConfig{Control: func(_, _ string, rc syscall.RawConn) error {
		var serr error
		if err := rc.Control(func(fd uintptr) {
			serr = unix.SetsockoptInt(int(fd), unix.SOL_IP, unix.IP_FREEBIND, 1)
		}); err != nil {
			return err
		}
		return serr
	}}
	return lc.Listen(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(int(port))))
}
