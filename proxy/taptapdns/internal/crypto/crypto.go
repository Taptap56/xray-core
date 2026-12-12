// Package crypto implements the TaptapDNS symmetric encryption methods.
//
// The method set, key derivation, and wire overhead are adapted from
// MasterDnsVPN (MIT, see ../../LICENSE and ../../NOTICE.md) so an existing
// MasterDnsVPN account key keeps working unchanged:
//
//	0 NONE, 1 XOR, 2 ChaCha20, 3 AES-128-GCM, 4 AES-192-GCM, 5 AES-256-GCM
//
// Unlike MasterDnsVPN, TaptapDNS encrypts both directions (query labels
// and response payload) with the session's method.
package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"

	"golang.org/x/crypto/chacha20"
)

var (
	ErrInvalidMethod     = errors.New("invalid encryption method")
	ErrInvalidCiphertext = errors.New("invalid ciphertext")
)

const (
	MethodNone      = 0
	MethodXOR       = 1
	MethodChaCha20  = 2
	MethodAES128GCM = 3
	MethodAES192GCM = 4
	MethodAES256GCM = 5
)

const (
	chachaNonceSize = 16
	aesNonceSize    = 12
)

// Overhead returns the per-frame byte overhead of a method
// (nonce, plus the GCM tag for AES methods).
func Overhead(method int) int {
	switch method {
	case MethodChaCha20:
		return chachaNonceSize
	case MethodAES128GCM, MethodAES192GCM, MethodAES256GCM:
		return aesNonceSize + 16
	default:
		return 0
	}
}

func MethodName(method int) string {
	switch method {
	case MethodNone:
		return "NONE"
	case MethodXOR:
		return "XOR"
	case MethodChaCha20:
		return "ChaCha20"
	case MethodAES128GCM:
		return "AES-128-GCM"
	case MethodAES192GCM:
		return "AES-192-GCM"
	case MethodAES256GCM:
		return "AES-256-GCM"
	default:
		return "unknown"
	}
}

// ParseMethod accepts a numeric id ("2") or a name ("chacha20",
// "aes-128-gcm", "xor", "none", ...).
func ParseMethod(s string) (int, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "0", "none":
		return MethodNone, nil
	case "1", "xor":
		return MethodXOR, nil
	case "2", "chacha20", "chacha":
		return MethodChaCha20, nil
	case "3", "aes-128-gcm", "aes128", "aes-128":
		return MethodAES128GCM, nil
	case "4", "aes-192-gcm", "aes192", "aes-192":
		return MethodAES192GCM, nil
	case "5", "aes-256-gcm", "aes256", "aes-256":
		return MethodAES256GCM, nil
	default:
		return 0, ErrInvalidMethod
	}
}

type Codec struct {
	method int
	rawKey string
	key    []byte
	aead   cipher.AEAD // AES methods only
}

func NewCodec(method int, rawKey string) (*Codec, error) {
	if method < 0 || method > 5 {
		return nil, ErrInvalidMethod
	}
	c := &Codec{method: method, rawKey: rawKey, key: deriveKey(method, rawKey)}
	if method >= MethodAES128GCM {
		block, err := aes.NewCipher(c.key)
		if err != nil {
			return nil, fmt.Errorf("create aes cipher: %w", err)
		}
		aead, err := cipher.NewGCM(block)
		if err != nil {
			return nil, fmt.Errorf("create aes-gcm: %w", err)
		}
		c.aead = aead
	}
	return c, nil
}

func (c *Codec) Method() int { return c.method }

func (c *Codec) Encrypt(data []byte) ([]byte, error) {
	switch c.method {
	case MethodNone:
		return append([]byte(nil), data...), nil
	case MethodXOR:
		out := make([]byte, len(data))
		for i, b := range data {
			out[i] = b ^ c.key[i%len(c.key)]
		}
		return out, nil
	case MethodChaCha20:
		out := make([]byte, chachaNonceSize+len(data))
		nonce := out[:chachaNonceSize]
		if _, err := rand.Read(nonce); err != nil {
			return nil, fmt.Errorf("generate chacha20 nonce: %w", err)
		}
		stream, err := chacha20.NewUnauthenticatedCipher(c.key, nonce[4:])
		if err != nil {
			return nil, err
		}
		stream.SetCounter(binary.LittleEndian.Uint32(nonce[:4]))
		stream.XORKeyStream(out[chachaNonceSize:], data)
		return out, nil
	default: // AES-GCM
		out := make([]byte, aesNonceSize, aesNonceSize+len(data)+c.aead.Overhead())
		nonce := out[:aesNonceSize]
		if _, err := rand.Read(nonce); err != nil {
			return nil, fmt.Errorf("generate aes-gcm nonce: %w", err)
		}
		return c.aead.Seal(out, nonce, data, nil), nil
	}
}

func (c *Codec) Decrypt(data []byte) ([]byte, error) {
	switch c.method {
	case MethodNone:
		return append([]byte(nil), data...), nil
	case MethodXOR:
		out := make([]byte, len(data))
		for i, b := range data {
			out[i] = b ^ c.key[i%len(c.key)]
		}
		return out, nil
	case MethodChaCha20:
		if len(data) <= chachaNonceSize {
			return nil, ErrInvalidCiphertext
		}
		nonce, ciphertext := data[:chachaNonceSize], data[chachaNonceSize:]
		out := make([]byte, len(ciphertext))
		stream, err := chacha20.NewUnauthenticatedCipher(c.key, nonce[4:])
		if err != nil {
			return nil, err
		}
		stream.SetCounter(binary.LittleEndian.Uint32(nonce[:4]))
		stream.XORKeyStream(out, ciphertext)
		return out, nil
	default: // AES-GCM
		if len(data) <= aesNonceSize {
			return nil, ErrInvalidCiphertext
		}
		out, err := c.aead.Open(nil, data[:aesNonceSize], data[aesNonceSize:], nil)
		if err != nil {
			return nil, ErrInvalidCiphertext
		}
		return out, nil
	}
}

// deriveKey matches MasterDnsVPN's derivation so existing keys work.
func deriveKey(method int, rawKey string) []byte {
	bKey := []byte(rawKey)
	switch method {
	case MethodChaCha20, MethodAES256GCM:
		sum := sha256.Sum256(bKey)
		return sum[:]
	case MethodAES128GCM:
		sum := md5.Sum(bKey)
		return sum[:]
	case MethodAES192GCM:
		key := make([]byte, 24)
		copy(key, bKey)
		return key
	default:
		key := make([]byte, 32)
		copy(key, bKey)
		return key
	}
}

// MultiCodec accepts every allowed method with the same raw key. Frames
// carry no method marker, so the server detects the method per frame by
// trial decryption plus a plaintext validator supplied by the caller
// (AES-GCM is authenticated; the validator rejects false positives from
// the unauthenticated methods). Adapted from the MasterDnsVPN fork's
// multi-method server.
type MultiCodec struct {
	primary int
	allowed [6]bool
	codecs  [6]*Codec
}

// NewMultiCodec builds the sibling set. allowed lists acceptable method
// ids; nil means all six. The primary method is always allowed.
func NewMultiCodec(primary int, rawKey string, allowed []int) (*MultiCodec, error) {
	if primary < 0 || primary > 5 {
		return nil, ErrInvalidMethod
	}
	m := &MultiCodec{primary: primary}
	if allowed == nil {
		for i := range m.allowed {
			m.allowed[i] = true
		}
	} else {
		for _, a := range allowed {
			if a >= 0 && a <= 5 {
				m.allowed[a] = true
			}
		}
	}
	m.allowed[primary] = true
	for method := 0; method <= 5; method++ {
		if !m.allowed[method] {
			continue
		}
		codec, err := NewCodec(method, rawKey)
		if err != nil {
			return nil, err
		}
		m.codecs[method] = codec
	}
	return m, nil
}

func (m *MultiCodec) CodecFor(method int) *Codec {
	if method < 0 || method > 5 {
		return nil
	}
	return m.codecs[method]
}

// Order returns the trial order: primary first, then authenticated
// AES-GCM variants, then ChaCha20, XOR, NONE last (weakest last so a
// stronger method is never shadowed by a weak false positive).
func (m *MultiCodec) Order() []int {
	order := []int{m.primary}
	for _, method := range []int{5, 4, 3, 2, 1, 0} {
		if method != m.primary && m.allowed[method] {
			order = append(order, method)
		}
	}
	return order
}

// TrialDecrypt tries each allowed method until decrypt succeeds and
// validate(plaintext) returns true. Returns plaintext and method.
func (m *MultiCodec) TrialDecrypt(data []byte, validate func([]byte) bool) ([]byte, int, bool) {
	for _, method := range m.Order() {
		plain, err := m.codecs[method].Decrypt(data)
		if err != nil {
			continue
		}
		if validate == nil || validate(plain) {
			return plain, method, true
		}
	}
	return nil, 0, false
}
