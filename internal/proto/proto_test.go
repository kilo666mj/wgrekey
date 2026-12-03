package proto

import (
	"bytes"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"testing"
)

func randKey(t *testing.T) Key {
	t.Helper()
	var k Key
	if _, err := rand.Read(k[:]); err != nil {
		t.Fatal(err)
	}
	return k
}

type result struct {
	key Key
	err error
}

// exchange runs both sides over a pipe. tamper, if set, may alter bytes the
// initiator sends (dir "i") or the responder sends (dir "r").
func exchange(t *testing.T, pubI, pubR, curI, curR Key, tamper func(dir string, b []byte)) (result, result) {
	t.Helper()
	ci, cr := net.Pipe()
	var ri io.ReadWriter = ci
	var rr io.ReadWriter = cr
	if tamper != nil {
		ri = &tamperRW{ReadWriter: ci, dir: "i", f: tamper}
		rr = &tamperRW{ReadWriter: cr, dir: "r", f: tamper}
	}
	respc := make(chan result, 1)
	go func() {
		defer func() { _ = cr.Close() }()
		h, err := ReadHello(rr)
		if err != nil {
			respc <- result{err: err}
			return
		}
		if h.Initiator != pubI || h.Responder != pubR {
			respc <- result{err: errors.New("wrong public keys in hello")}
			return
		}
		k, err := h.Respond(rr, curR)
		respc <- result{k, err}
	}()
	k, err := Initiate(ri, pubI, pubR, curI)
	_ = ci.Close()
	return result{k, err}, <-respc
}

type tamperRW struct {
	io.ReadWriter
	dir string
	f   func(dir string, b []byte)
}

func (t *tamperRW) Write(b []byte) (int, error) {
	c := bytes.Clone(b)
	t.f(t.dir, c)
	return t.ReadWriter.Write(c)
}

func TestExchangeAgrees(t *testing.T) {
	pubI, pubR, cur := randKey(t), randKey(t), randKey(t)
	i, r := exchange(t, pubI, pubR, cur, cur, nil)
	if i.err != nil || r.err != nil {
		t.Fatalf("errors: initiator %v, responder %v", i.err, r.err)
	}
	if i.key != r.key {
		t.Fatal("sides derived different keys")
	}
	if i.key == cur || i.key == (Key{}) {
		t.Fatal("next key is the current key or zero")
	}
	// A second run from the same current key must give a different key.
	i2, _ := exchange(t, pubI, pubR, cur, cur, nil)
	if i2.key == i.key {
		t.Fatal("two exchanges produced the same key")
	}
}

func TestDifferentCurrentKeysFail(t *testing.T) {
	pubI, pubR := randKey(t), randKey(t)
	i, r := exchange(t, pubI, pubR, randKey(t), randKey(t), nil)
	if !errors.Is(i.err, ErrAuth) {
		t.Fatalf("initiator error = %v, want ErrAuth", i.err)
	}
	if r.err == nil {
		t.Fatal("responder accepted without a confirmation")
	}
}

func TestTamperingFails(t *testing.T) {
	pubI, pubR, cur := randKey(t), randKey(t), randKey(t)
	// Offsets into each side's byte stream.
	cases := map[string]struct {
		dir string
		off int
	}{
		"initiator public key": {"i", len(magic) + 1},
		"responder public key": {"i", len(magic) + KeySize + 1},
		"initiator nonce":      {"i", len(magic) + 2*KeySize + 1},
		"encapsulation key":    {"i", len(magic) + 2*KeySize + nonceSize + 5},
		"confirm mac":          {"i", InitSize + 3},
		"responder nonce":      {"r", 1},
		"ciphertext":           {"r", nonceSize + 7},
		"responder mac":        {"r", RespSize - 1},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			sent := map[string]int{}
			i, r := exchange(t, pubI, pubR, cur, cur, func(dir string, b []byte) {
				start := sent[dir]
				sent[dir] += len(b)
				if dir == tc.dir && tc.off >= start && tc.off < start+len(b) {
					b[tc.off-start] ^= 0x01
				}
			})
			if i.err == nil && r.err == nil {
				t.Fatal("both sides accepted a tampered exchange")
			}
			// Only a tampered confirm lets the initiator finish, which is the
			// lost-confirm case the fallback rule repairs.
			if name != "confirm mac" && i.err == nil {
				t.Fatal("initiator accepted a tampered exchange")
			}
			if r.err == nil {
				t.Fatal("responder accepted a tampered exchange")
			}
		})
	}
}

func TestReadHelloRejectsGarbage(t *testing.T) {
	if _, err := ReadHello(bytes.NewReader(make([]byte, InitSize))); !errors.Is(err, ErrBadMessage) {
		t.Fatalf("err = %v, want ErrBadMessage", err)
	}
	if _, err := ReadHello(bytes.NewReader([]byte("short"))); err == nil {
		t.Fatal("accepted a short message")
	}
}

func TestKeyScheduleSeparation(t *testing.T) {
	ss := bytes.Repeat([]byte{1}, 32)
	initMsg := bytes.Repeat([]byte{2}, InitSize)
	nonce := bytes.Repeat([]byte{3}, nonceSize)
	ct := bytes.Repeat([]byte{4}, 1088)
	a, err := derive(initMsg, nonce, ct, ss, Key{5})
	if err != nil {
		t.Fatal(err)
	}
	b, err := derive(initMsg, nonce, ct, ss, Key{6})
	if err != nil {
		t.Fatal(err)
	}
	if a.next == b.next || bytes.Equal(a.macR, b.macR) || bytes.Equal(a.macI, b.macI) {
		t.Fatal("outputs do not depend on the current key")
	}
	if bytes.Equal(a.kr, a.ki) || bytes.Equal(a.kr, a.next[:]) || bytes.Equal(a.macR, a.macI) {
		t.Fatal("derived keys are not separated by label")
	}
	c, err := derive(initMsg, nonce, ct, bytes.Repeat([]byte{9}, 32), Key{5})
	if err != nil {
		t.Fatal(err)
	}
	if a.next == c.next {
		t.Fatal("next key does not depend on the shared secret")
	}
}

func TestIsInitiator(t *testing.T) {
	lo, hi := Key{1}, Key{2}
	if !IsInitiator(lo, hi) || IsInitiator(hi, lo) {
		t.Fatal("lower key must initiate, and only it")
	}
}
