// Package config loads the wgrekey configuration file.
package config

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"time"

	"github.com/kilo666mj/wgrekey/internal/proto"
	"github.com/kilo666mj/wgrekey/internal/rotate"
)

// DefaultPort is the TCP port exchanges use inside the tunnel.
const DefaultPort = 51899

// File is the JSON configuration file.
type File struct {
	// Port is the TCP port exchanges are accepted on and peers are dialled
	// at, so it must be the same on both ends of every pair. Default 51899.
	Port uint16 `json:"port"`
	// ListenAddresses are the local addresses exchanges are accepted on,
	// normally this host's tunnel addresses. Empty means all addresses.
	ListenAddresses []string `json:"listen_addresses"`
	// MetricsFile, if set, is rewritten every 15 seconds with pair state in
	// the Prometheus text format, for the node exporter's textfile collector.
	MetricsFile      string   `json:"metrics_file"`
	RotationInterval Duration `json:"rotation_interval"`
	FallbackTimeout  Duration `json:"fallback_timeout"`
	Pairs            []Pair   `json:"pairs"`
}

// Pair is one (interface, peer) pair.
type Pair struct {
	Name          string `json:"name"`
	Interface     string `json:"interface"`
	PeerPublicKey string `json:"peer_public_key"`
	// PeerAddress is the peer's address inside the tunnel.
	PeerAddress string `json:"peer_address"`
	// RootKeyFile holds the static preshared key in wg(8) format, the same
	// key as PresharedKey in the WireGuard configuration.
	RootKeyFile string `json:"root_key_file"`
}

// Duration is a time.Duration written as a string such as "10m".
type Duration time.Duration

// UnmarshalJSON implements json.Unmarshaler.
func (d *Duration) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return fmt.Errorf("duration must be a string such as \"10m\": %w", err)
	}
	v, err := time.ParseDuration(s)
	if err != nil {
		return err
	}
	*d = Duration(v)
	return nil
}

// Config is the validated configuration.
type Config struct {
	Port    uint16
	Listen  []netip.Addr // empty: all addresses
	Metrics string       // metrics file path, empty for none
	Options rotate.Options
	Pairs   []rotate.Pair
}

// Load reads and validates the file at path, including the root key files.
func Load(path string) (*Config, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var f File
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&f); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	cfg := &Config{Port: f.Port, Metrics: f.MetricsFile, Options: rotate.Options{
		RotationInterval: time.Duration(f.RotationInterval),
		FallbackTimeout:  time.Duration(f.FallbackTimeout),
	}}
	if cfg.Port == 0 {
		cfg.Port = DefaultPort
	}
	for _, a := range f.ListenAddresses {
		addr, err := netip.ParseAddr(a)
		if err != nil {
			return nil, fmt.Errorf("%s: listen_addresses: %w", path, err)
		}
		cfg.Listen = append(cfg.Listen, addr)
	}
	if len(f.Pairs) == 0 {
		return nil, fmt.Errorf("%s: no pairs configured", path)
	}
	for i, p := range f.Pairs {
		rp, err := p.resolve()
		if err != nil {
			return nil, fmt.Errorf("%s: pair %d (%s): %w", path, i, p.Name, err)
		}
		cfg.Pairs = append(cfg.Pairs, rp)
	}
	return cfg, nil
}

func (p Pair) resolve() (rotate.Pair, error) {
	out := rotate.Pair{Name: p.Name, Interface: p.Interface}
	if p.Interface == "" {
		return out, fmt.Errorf("interface is required")
	}
	if out.Name == "" {
		out.Name = p.Interface + "-" + p.PeerAddress
	}
	var err error
	if out.Peer, err = parseKey([]byte(p.PeerPublicKey)); err != nil {
		return out, fmt.Errorf("peer_public_key: %w", err)
	}
	if out.PeerAddr, err = netip.ParseAddr(p.PeerAddress); err != nil {
		return out, fmt.Errorf("peer_address: %w", err)
	}
	raw, err := os.ReadFile(p.RootKeyFile)
	if err != nil {
		return out, fmt.Errorf("root_key_file: %w", err)
	}
	defer proto.Zero(raw)
	if out.Root, err = parseKey(raw); err != nil {
		// Do not wrap err: it could quote key material.
		return out, fmt.Errorf("root_key_file %s: not a base64 WireGuard key", p.RootKeyFile)
	}
	if out.Root == (proto.Key{}) {
		return out, fmt.Errorf("root_key_file %s: key is all zero", p.RootKeyFile)
	}
	return out, nil
}

func parseKey(b []byte) (proto.Key, error) {
	var k proto.Key
	b = bytes.TrimSpace(b)
	if base64.StdEncoding.DecodedLen(len(b)) < proto.KeySize || len(b) != 44 {
		return k, fmt.Errorf("want 44 base64 characters, got %d", len(b))
	}
	buf := make([]byte, 33)
	defer proto.Zero(buf)
	n, err := base64.StdEncoding.Decode(buf, b)
	if err != nil || n != proto.KeySize {
		return k, fmt.Errorf("not a base64 32-byte key")
	}
	copy(k[:], buf)
	return k, nil
}
