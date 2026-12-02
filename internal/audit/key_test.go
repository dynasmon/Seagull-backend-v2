package audit_test

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"testing"

	"github.com/dynasmon/Seagull-backend-v2/internal/audit"
)

// RFC 8410's example key. The key id and the signature over "seagull" were
// computed with `openssl pkey` and `openssl pkeyutl -sign -rawin`, so a key an
// installation generates with openssl is read as openssl reads it.
const (
	rfc8410Key = "-----BEGIN PRIVATE KEY-----\n" +
		"MC4CAQAwBQYDK2VwBCIEINTuctv5E1hK1bbY8fdp+K06/nwoy/HU++CXqI9EdVhC\n" +
		"-----END PRIVATE KEY-----\n"
	rfc8410PublicKey = "-----BEGIN PUBLIC KEY-----\n" +
		"MCowBQYDK2VwAyEAGb9ECWmEzf6FQbrBZ9w7lshQhqowtrbLDFw4rXAxZuE=\n" +
		"-----END PUBLIC KEY-----\n"
	rfc8410KeyID     = "e744c0791320c3285460eddb523f14c88d857ada46b97a5690d88cf978b9191f"
	rfc8410Signature = "33e96b9a2aab55fabdae326307a5fd2249ddc3fdd3c33c9da480ac844fda7c5c" +
		"f5d9a765e398f110f6c2a1c9daa090c2d4edd957a8ee4dba7cf2b4e1506fa20b"
)

func TestASigningKeyIsReadAsOpensslWritesIt(t *testing.T) {
	key, err := audit.ParseSigningKey([]byte(rfc8410Key))
	if err != nil {
		t.Fatalf("the key openssl reads is refused: %v", err)
	}
	if got := hex.EncodeToString(audit.KeyID(key.Public().(ed25519.PublicKey))); got != rfc8410KeyID {
		t.Errorf("the key is named %s, and openssl's public key digests to %s", got, rfc8410KeyID)
	}
	if got := hex.EncodeToString(ed25519.Sign(key, []byte("seagull"))); got != rfc8410Signature {
		t.Errorf("the key signs \"seagull\" as %s, and openssl signs it as %s", got, rfc8410Signature)
	}
}

func TestAnythingButOneEd25519PrivateKeyIsRefused(t *testing.T) {
	curve, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(curve)
	if err != nil {
		t.Fatal(err)
	}
	ecdsaKey := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))

	for name, held := range map[string]string{
		"an ECDSA key":                   ecdsaKey,
		"the public half":                rfc8410PublicKey,
		"a key under another block type": "-----BEGIN ENCRYPTED PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIEINTuctv5E1hK1bbY8fdp+K06/nwoy/HU++CXqI9EdVhC\n-----END ENCRYPTED PRIVATE KEY-----\n",
		"two keys":                       rfc8410Key + ecdsaKey,
		"a key and something else":       rfc8410Key + "trailing\n",
		"something that is not PEM":      "MC4CAQAwBQYDK2VwBCIEINTuctv5E1hK1bbY8fdp+K06/nwoy/HU++CXqI9EdVhC",
		"nothing":                        "",
	} {
		if _, err := audit.ParseSigningKey([]byte(held)); !errors.Is(err, audit.ErrSigningKey) {
			t.Errorf("%s was read as a signing key: %v", name, err)
		}
	}
	if _, err := audit.ParseSigningKey([]byte(rfc8410Key + "\n\n")); err != nil {
		t.Errorf("a key followed by blank lines was refused: %v", err)
	}
}

func TestAPublicKeyIsReadAsOpensslWritesItAndNothingElseIs(t *testing.T) {
	public, err := audit.ParsePublicKey([]byte(rfc8410PublicKey))
	if err != nil {
		t.Fatalf("the public key openssl writes is refused: %v", err)
	}
	if got := hex.EncodeToString(audit.KeyID(public)); got != rfc8410KeyID {
		t.Errorf("the public key is named %s, want %s", got, rfc8410KeyID)
	}
	curve, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(curve.Public())
	if err != nil {
		t.Fatal(err)
	}
	for name, held := range map[string]string{
		"an ECDSA public key":      string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})),
		"the private half":         rfc8410Key,
		"a key and something else": rfc8410PublicKey + "trailing\n",
		"nothing":                  "",
	} {
		if _, err := audit.ParsePublicKey([]byte(held)); !errors.Is(err, audit.ErrPublicKey) {
			t.Errorf("%s was read as the public key: %v", name, err)
		}
	}
}
