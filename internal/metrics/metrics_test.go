package metrics

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kilo666mj/wgrekey/internal/rotate"
)

func TestRender(t *testing.T) {
	out := string(Render(Info{Version: "v1", Started: time.Unix(1_799_999_000, 0), RotationInterval: 10 * time.Minute, FallbackTimeout: 240 * time.Second, PathDownTimeout: 10 * time.Minute},
		[]rotate.Status{
			{Name: "wg0-b", Interface: "wg0", Role: "initiator", Rotations: 3, Fallbacks: 1,
				LastRotation: time.Unix(1_800_000_000, 500_000_000), LastError: "x"},
			{Name: `we"ird`, Interface: "wg1", Role: "responder", OnRootKey: true, PathDown: true},
		}))
	for _, want := range []string{
		`wgrekey_info{version="v1"} 1`,
		`wgrekey_start_time_seconds 1799999000`,
		`wgrekey_rotation_interval_seconds 600`,
		`wgrekey_fallback_timeout_seconds 240`,
		`wgrekey_path_down_timeout_seconds 600`,
		`wgrekey_pair_path_down{pair="wg0-b",interface="wg0",role="initiator"} 0`,
		`wgrekey_pair_path_down{pair="we\"ird",interface="wg1",role="responder"} 1`,
		"# TYPE wgrekey_pair_path_down gauge",
		`wgrekey_pair_rotations_total{pair="wg0-b",interface="wg0",role="initiator"} 3`,
		`wgrekey_pair_fallbacks_total{pair="wg0-b",interface="wg0",role="initiator"} 1`,
		`wgrekey_pair_failing{pair="wg0-b",interface="wg0",role="initiator"} 1`,
		`wgrekey_pair_last_rotation_timestamp_seconds{pair="wg0-b",interface="wg0",role="initiator"} 1800000000.5`,
		`wgrekey_pair_on_root_key{pair="we\"ird",interface="wg1",role="responder"} 1`,
		`wgrekey_pair_last_rotation_timestamp_seconds{pair="we\"ird",interface="wg1",role="responder"} 0`,
		"# TYPE wgrekey_pair_rotations_total counter",
	} {
		if !strings.Contains(out, want+"\n") {
			t.Errorf("missing line %q in:\n%s", want, out)
		}
	}
	if strings.Contains(out, "e+") {
		t.Errorf("exponent notation in output:\n%s", out)
	}
}

func TestWriteReplacesAtomically(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "wgrekey.prom")
	for _, v := range []string{"a", "b"} {
		if err := Write(path, Info{Version: v}, nil); err != nil {
			t.Fatal(err)
		}
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(got), `version="b"`) {
		t.Fatalf("file not replaced: %s", got)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		t.Fatalf("temporary files left behind: %v", entries)
	}
	st, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o644 {
		t.Fatalf("mode = %v, want 0644", st.Mode().Perm())
	}
}

func TestWriteFailsWithoutDirectory(t *testing.T) {
	if err := Write(filepath.Join(t.TempDir(), "missing", "x.prom"), Info{}, nil); err == nil {
		t.Fatal("no error for a missing directory")
	}
}
