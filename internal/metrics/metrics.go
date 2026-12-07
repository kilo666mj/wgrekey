// Package metrics writes pair state in the Prometheus text format to a file
// for the node exporter's textfile collector. The file holds no key material.
package metrics

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/kilo666mj/wgrekey/internal/rotate"
)

// Info is the daemon-wide part of the metrics.
type Info struct {
	Version          string
	Started          time.Time
	RotationInterval time.Duration
	FallbackTimeout  time.Duration
	PathDownTimeout  time.Duration
}

type gauge struct {
	name, help, typ string
	value           func(rotate.Status) float64
}

func unix(t time.Time) float64 {
	if t.IsZero() {
		return 0
	}
	return float64(t.UnixMilli()) / 1000
}

func flag(b bool) float64 {
	if b {
		return 1
	}
	return 0
}

var pairMetrics = []gauge{
	{"wgrekey_pair_rotations_total", "Successful rotations since the daemon started.", "counter",
		func(s rotate.Status) float64 { return float64(s.Rotations) }},
	{"wgrekey_pair_fallbacks_total", "Fallbacks to the root key since the daemon started.", "counter",
		func(s rotate.Status) float64 { return float64(s.Fallbacks) }},
	{"wgrekey_pair_on_root_key", "1 when the kernel holds the root key for the pair.", "gauge",
		func(s rotate.Status) float64 { return flag(s.OnRootKey) }},
	{"wgrekey_pair_failing", "1 when the pair's last exchange or kernel read failed.", "gauge",
		func(s rotate.Status) float64 { return flag(s.LastError != "") }},
	{"wgrekey_pair_path_down", "1 when the pair is on the root key, has had no handshake for the path-down timeout and sends to the peer without receiving: the network path or the peer is down, not the keys.", "gauge",
		func(s rotate.Status) float64 { return flag(s.PathDown) }},
	{"wgrekey_pair_last_rotation_timestamp_seconds", "Time of the last successful rotation, 0 if none.", "gauge",
		func(s rotate.Status) float64 { return unix(s.LastRotation) }},
	{"wgrekey_pair_last_fallback_timestamp_seconds", "Time of the last fallback, 0 if none.", "gauge",
		func(s rotate.Status) float64 { return unix(s.LastFallback) }},
	{"wgrekey_pair_last_handshake_timestamp_seconds", "Time of the last WireGuard handshake seen, 0 if none.", "gauge",
		func(s rotate.Status) float64 { return unix(s.LastHandshake) }},
}

var escaper = strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`)

func num(v float64) string { return strconv.FormatFloat(v, 'f', -1, 64) }

// Render returns the metrics text.
func Render(info Info, pairs []rotate.Status) []byte {
	var b bytes.Buffer
	head := func(name, help, typ string) {
		fmt.Fprintf(&b, "# HELP %s %s\n# TYPE %s %s\n", name, help, name, typ)
	}
	head("wgrekey_info", "Running wgrekey version.", "gauge")
	fmt.Fprintf(&b, "wgrekey_info{version=\"%s\"} 1\n", escaper.Replace(info.Version))
	head("wgrekey_start_time_seconds", "Time the daemon started; the per-pair counters and timestamps reset then.", "gauge")
	fmt.Fprintf(&b, "wgrekey_start_time_seconds %s\n", num(unix(info.Started)))
	head("wgrekey_rotation_interval_seconds", "Configured rotation interval.", "gauge")
	fmt.Fprintf(&b, "wgrekey_rotation_interval_seconds %s\n", num(info.RotationInterval.Seconds()))
	head("wgrekey_fallback_timeout_seconds", "Configured fallback timeout.", "gauge")
	fmt.Fprintf(&b, "wgrekey_fallback_timeout_seconds %s\n", num(info.FallbackTimeout.Seconds()))
	head("wgrekey_path_down_timeout_seconds", "Configured path-down timeout.", "gauge")
	fmt.Fprintf(&b, "wgrekey_path_down_timeout_seconds %s\n", num(info.PathDownTimeout.Seconds()))
	for _, m := range pairMetrics {
		head(m.name, m.help, m.typ)
		for _, p := range pairs {
			fmt.Fprintf(&b, "%s{pair=\"%s\",interface=\"%s\",role=\"%s\"} %s\n", m.name,
				escaper.Replace(p.Name), escaper.Replace(p.Interface), escaper.Replace(p.Role), num(m.value(p)))
		}
	}
	return b.Bytes()
}

// Write replaces the file at path atomically, so the node exporter never
// reads a partial file. The file is world-readable: the exporter runs as
// another user.
func Write(path string, info Info, pairs []rotate.Status) (err error) {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".wgrekey-*.tmp")
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			_ = os.Remove(tmp.Name())
		}
	}()
	if _, err = tmp.Write(Render(info, pairs)); err != nil {
		_ = tmp.Close()
		return err
	}
	if err = tmp.Chmod(0o644); err != nil {
		_ = tmp.Close()
		return err
	}
	if err = tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}
