package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const (
	testKey = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=" // 32 bytes of 0x01
	zeroKey = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
)

func write(t *testing.T, name, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestLoad(t *testing.T) {
	psk := write(t, "root.psk", testKey+"\n")
	cfg, err := Load(write(t, "config.json", `{
		"rotation_interval": "5m",
		"listen_addresses": ["192.0.2.1"],
		"pairs": [{"interface": "wg0", "peer_public_key": "`+testKey+`",
		           "peer_address": "192.0.2.2", "root_key_file": "`+psk+`"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Port != DefaultPort || cfg.Options.RotationInterval != 5*time.Minute ||
		len(cfg.Listen) != 1 || cfg.Listen[0].String() != "192.0.2.1" {
		t.Fatalf("cfg = %+v", cfg)
	}
	p := cfg.Pairs[0]
	if p.Name != "wg0-192.0.2.2" || p.Root[0] != 1 || p.Peer[31] != 1 || p.PeerAddr.String() != "192.0.2.2" {
		t.Fatalf("pair = %+v", p)
	}
}

func TestLoadRejects(t *testing.T) {
	good := write(t, "root.psk", testKey)
	pair := func(pub, addr, file string) string {
		return `{"pairs": [{"interface": "wg0", "peer_public_key": "` + pub +
			`", "peer_address": "` + addr + `", "root_key_file": "` + file + `"}]}`
	}
	cases := map[string]string{
		"no pairs":         `{"pairs": []}`,
		"unknown field":    `{"pears": []}`,
		"bad public key":   pair("short", "192.0.2.2", good),
		"bad address":      pair(testKey, "peer.example.com", good),
		"missing key file": pair(testKey, "192.0.2.2", "/nonexistent/psk"),
		"zero root key":    pair(testKey, "192.0.2.2", write(t, "zero.psk", zeroKey)),
		"bad listen":       `{"listen_addresses": ["wg0"], "pairs": []}`,
		"bad duration":     `{"rotation_interval": 600, "pairs": []}`,
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := Load(write(t, "config.json", body)); err == nil {
				t.Fatal("accepted")
			}
		})
	}
}

func TestBadRootKeyIsNotQuoted(t *testing.T) {
	secret := "not-base64-but-secret-material-0123456789ab="
	bad := write(t, "bad.psk", secret)
	_, err := Load(write(t, "config.json", `{"pairs": [{"interface": "wg0", "peer_public_key": "`+testKey+
		`", "peer_address": "192.0.2.2", "root_key_file": "`+bad+`"}]}`))
	if err == nil || strings.Contains(err.Error(), secret[:10]) {
		t.Fatalf("err = %v", err)
	}
}
