package audit

import (
	"bytes"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"strconv"
)

var (
	ErrSigningKey = errors.New("the audit signing key is not usable")
	ErrPublicKey  = errors.New("the audit public key is not usable")
)

// The key the audit writer seals checkpoints with, as `openssl genpkey
// -algorithm ed25519` writes it: one PKCS#8 block and nothing else, so a file
// holding another key beside it is refused whole rather than read in part.
func ParseSigningKey(content []byte) (ed25519.PrivateKey, error) {
	block, rest := pem.Decode(content)
	switch {
	case block == nil:
		return nil, fmt.Errorf("%w: it is not PEM", ErrSigningKey)
	case block.Type != "PRIVATE KEY":
		return nil, fmt.Errorf("%w: it is a %s block, and a signing key is a PRIVATE KEY", ErrSigningKey, strconv.Quote(block.Type))
	case len(bytes.TrimSpace(rest)) > 0:
		return nil, fmt.Errorf("%w: it holds something after the key", ErrSigningKey)
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrSigningKey, err)
	}
	key, ok := parsed.(ed25519.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("%w: it is not an Ed25519 key", ErrSigningKey)
	}
	return key, nil
}

// The public half, as `openssl pkey -pubout` writes it, for whoever verifies
// the trail and must not be able to seal it.
func ParsePublicKey(content []byte) (ed25519.PublicKey, error) {
	block, rest := pem.Decode(content)
	switch {
	case block == nil:
		return nil, fmt.Errorf("%w: it is not PEM", ErrPublicKey)
	case block.Type != "PUBLIC KEY":
		return nil, fmt.Errorf("%w: it is a %s block, and a public key is a PUBLIC KEY", ErrPublicKey, strconv.Quote(block.Type))
	case len(bytes.TrimSpace(rest)) > 0:
		return nil, fmt.Errorf("%w: it holds something after the key", ErrPublicKey)
	}
	parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrPublicKey, err)
	}
	key, ok := parsed.(ed25519.PublicKey)
	if !ok {
		return nil, fmt.Errorf("%w: it is not an Ed25519 key", ErrPublicKey)
	}
	return key, nil
}
