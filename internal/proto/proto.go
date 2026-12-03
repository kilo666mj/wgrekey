// Package proto implements the wgrekey version 1 exchange described in
// docs/protocol.md: an ephemeral ML-KEM-768 exchange whose result is mixed
// with the current preshared key.
package proto

import (
	"bytes"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
)

// KeySize is the size of WireGuard public and preshared keys.
const KeySize = 32

// Key is a WireGuard public key or preshared key.
type Key [KeySize]byte

const (
	magic     = "wgrekey1"
	nonceSize = 32
	macSize   = sha256.Size

	// InitSize, RespSize and ConfirmSize are the exact message lengths.
	InitSize    = len(magic) + 2*KeySize + nonceSize + mlkem.EncapsulationKeySize768
	RespSize    = nonceSize + mlkem.CiphertextSize768 + macSize
	ConfirmSize = macSize

	labelTranscript = "wgrekey v1 transcript"
	labelResponder  = "wgrekey v1 responder confirm"
	labelInitiator  = "wgrekey v1 initiator confirm"
	labelPSK        = "wgrekey v1 preshared key"
)

var (
	// ErrBadMessage reports a message that is not a valid wgrekey message.
	ErrBadMessage = errors.New("malformed message")
	// ErrAuth reports a confirmation MAC that does not verify: the two sides
	// hold different current keys, or the peer is not who it claims to be.
	ErrAuth = errors.New("confirmation MAC mismatch")
)

// Zero overwrites b.
func Zero(b []byte) { clear(b) }

type schedule struct {
	th         [sha256.Size]byte
	kr, ki     []byte
	next       Key
	macR, macI []byte
}

func (s *schedule) zero() {
	Zero(s.kr)
	Zero(s.ki)
	Zero(s.next[:])
}

// derive computes the key schedule. initMsg is the whole init message.
func derive(initMsg, nonceR, ct, ss []byte, current Key) (*schedule, error) {
	h := sha256.New()
	h.Write([]byte(labelTranscript))
	h.Write(initMsg)
	h.Write(nonceR)
	h.Write(ct)
	s := &schedule{}
	h.Sum(s.th[:0])

	ikm := make([]byte, 0, len(ss)+KeySize)
	ikm = append(ikm, ss...)
	ikm = append(ikm, current[:]...)
	defer Zero(ikm)
	prk, err := hkdf.Extract(sha256.New, ikm, s.th[:])
	if err != nil {
		return nil, err
	}
	defer Zero(prk)

	expand := func(label string) ([]byte, error) {
		return hkdf.Expand(sha256.New, prk, label, KeySize)
	}
	if s.kr, err = expand(labelResponder); err != nil {
		return nil, err
	}
	if s.ki, err = expand(labelInitiator); err != nil {
		return nil, err
	}
	next, err := expand(labelPSK)
	if err != nil {
		return nil, err
	}
	copy(s.next[:], next)
	Zero(next)

	s.macR = mac(s.kr, s.th[:])
	s.macI = mac(s.ki, s.th[:])
	return s, nil
}

func mac(key, msg []byte) []byte {
	m := hmac.New(sha256.New, key)
	m.Write(msg)
	return m.Sum(nil)
}

// Initiate runs the initiator side over rw. local and remote are the
// WireGuard public keys of this side and the peer; current is the preshared
// key in the kernel now. It returns the next preshared key once the responder
// has proved it derived the same key and the confirmation has been written.
func Initiate(rw io.ReadWriter, local, remote, current Key) (Key, error) {
	dk, err := mlkem.GenerateKey768()
	if err != nil {
		return Key{}, err
	}

	initMsg := make([]byte, 0, InitSize)
	initMsg = append(initMsg, magic...)
	initMsg = append(initMsg, local[:]...)
	initMsg = append(initMsg, remote[:]...)
	initMsg = initMsg[:len(initMsg)+nonceSize]
	if _, err := rand.Read(initMsg[len(initMsg)-nonceSize:]); err != nil {
		return Key{}, err
	}
	initMsg = append(initMsg, dk.EncapsulationKey().Bytes()...)
	if _, err := rw.Write(initMsg); err != nil {
		return Key{}, fmt.Errorf("send init: %w", err)
	}

	resp := make([]byte, RespSize)
	if _, err := io.ReadFull(rw, resp); err != nil {
		return Key{}, fmt.Errorf("read response: %w", err)
	}
	nonceR := resp[:nonceSize]
	ct := resp[nonceSize : nonceSize+mlkem.CiphertextSize768]
	macR := resp[nonceSize+mlkem.CiphertextSize768:]

	ss, err := dk.Decapsulate(ct)
	if err != nil {
		return Key{}, fmt.Errorf("%w: %v", ErrBadMessage, err)
	}
	defer Zero(ss)
	s, err := derive(initMsg, nonceR, ct, ss, current)
	if err != nil {
		return Key{}, err
	}
	defer s.zero()
	if !hmac.Equal(macR, s.macR) {
		return Key{}, ErrAuth
	}
	if _, err := rw.Write(s.macI); err != nil {
		return Key{}, fmt.Errorf("send confirm: %w", err)
	}
	return s.next, nil
}

// Hello is the parsed init message a responder has read.
type Hello struct {
	// Initiator and Responder are the WireGuard public keys the initiator
	// claims for itself and expects of the responder.
	Initiator, Responder Key

	raw []byte
	ek  *mlkem.EncapsulationKey768
}

// ReadHello reads and parses the init message. The caller uses the claimed
// keys to find the pair and its current key, then calls Respond.
func ReadHello(r io.Reader) (*Hello, error) {
	raw := make([]byte, InitSize)
	if _, err := io.ReadFull(r, raw); err != nil {
		return nil, fmt.Errorf("read init: %w", err)
	}
	if !bytes.HasPrefix(raw, []byte(magic)) {
		return nil, fmt.Errorf("%w: bad magic", ErrBadMessage)
	}
	h := &Hello{raw: raw}
	p := raw[len(magic):]
	copy(h.Initiator[:], p[:KeySize])
	copy(h.Responder[:], p[KeySize:2*KeySize])
	ek, err := mlkem.NewEncapsulationKey768(p[2*KeySize+nonceSize:])
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrBadMessage, err)
	}
	h.ek = ek
	return h, nil
}

// Respond runs the rest of the responder side. It returns the next preshared
// key once the initiator's confirmation has verified.
func (h *Hello) Respond(rw io.ReadWriter, current Key) (Key, error) {
	ss, ct := h.ek.Encapsulate()
	defer Zero(ss)

	resp := make([]byte, nonceSize, RespSize)
	if _, err := rand.Read(resp); err != nil {
		return Key{}, err
	}
	s, err := derive(h.raw, resp[:nonceSize], ct, ss, current)
	if err != nil {
		return Key{}, err
	}
	defer s.zero()
	resp = append(resp, ct...)
	resp = append(resp, s.macR...)
	if _, err := rw.Write(resp); err != nil {
		return Key{}, fmt.Errorf("send response: %w", err)
	}

	macI := make([]byte, ConfirmSize)
	if _, err := io.ReadFull(rw, macI); err != nil {
		return Key{}, fmt.Errorf("read confirm: %w", err)
	}
	if !hmac.Equal(macI, s.macI) {
		return Key{}, ErrAuth
	}
	return s.next, nil
}

// IsInitiator reports whether the side with public key local starts the
// exchanges of the pair (local, remote): the lower key does.
func IsInitiator(local, remote Key) bool {
	return bytes.Compare(local[:], remote[:]) < 0
}
