package main

import (
	"strings"
	"testing"
)

func TestAdmissionLimitsEachSource(t *testing.T) {
	var a admission
	for range maxExchangesPerSource {
		if !a.enter("192.0.2.1") {
			t.Fatal("refused a source below its limit")
		}
	}
	if a.enter("192.0.2.1") {
		t.Fatal("one source exceeded its limit")
	}
	if !a.enter("192.0.2.2") {
		t.Fatal("a busy source blocked another one")
	}
	a.leave("192.0.2.1")
	if !a.enter("192.0.2.1") {
		t.Fatal("slot was not released")
	}
	for i := range maxExchanges {
		a.enter(string(rune('a' + i)))
	}
	if a.total != maxExchanges || a.enter("192.0.2.9") {
		t.Fatalf("overall limit not enforced: %d in progress", a.total)
	}
}

func TestRunRefusesNetlinkDebugging(t *testing.T) {
	t.Setenv("NLDEBUG", "level=1")
	err := run(nil)
	if err == nil || !strings.Contains(err.Error(), "NLDEBUG") {
		t.Fatalf("run with NLDEBUG set: got %v, want an NLDEBUG error", err)
	}
}
