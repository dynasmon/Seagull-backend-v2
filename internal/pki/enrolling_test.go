package pki_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"testing"
	"time"

	"github.com/dynasmon/Seagull-backend-v2/internal/pki"
)

func TestAnEnrollingRequestIsReadForItsKeyAndTheNameItCarries(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	spki, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}

	for name, carried := range map[string]string{"unnamed": "", "named": subject} {
		t.Run(name, func(t *testing.T) {
			read, err := pki.Enrolling(requestWithKey(t, carried, key))
			if err != nil {
				t.Fatalf("an enrolling request was refused: %v", err)
			}
			if string(read.PublicKey) != string(spki) || read.Named != carried {
				t.Fatalf("read as %q with key %x, want %q with %x", read.Named, read.PublicKey, carried, spki)
			}
		})
	}

	weak, err := ecdsa.GenerateKey(elliptic.P224(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pki.Enrolling(requestWithKey(t, "", weak)); !errors.Is(err, pki.ErrMalformedRequest) {
		t.Fatalf("a weak key was read: %v", err)
	}
	if _, err := pki.Enrolling([]byte("-----BEGIN CERTIFICATE REQUEST-----\nAAAA\n-----END CERTIFICATE REQUEST-----\n")); !errors.Is(err, pki.ErrMalformedRequest) {
		t.Fatalf("a request that is not one was read: %v", err)
	}
}

// The name an enrollment is signed under is the token's to give: a request
// naming nobody is signed under it, and one naming anybody else is refused
// rather than signed under a corrected name.
func TestAnEnrollmentIsSignedUnderTheNameTheTokenGives(t *testing.T) {
	signing := authority(t, 30*24*time.Hour)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	for name, carried := range map[string]string{"unnamed": "", "named": subject} {
		t.Run(name, func(t *testing.T) {
			issued, err := signing.Enroll(subject, requestWithKey(t, carried, key), time.Hour, time.Now())
			if err != nil {
				t.Fatalf("the enrollment was refused: %v", err)
			}
			block, _ := pem.Decode(issued.CertificatePEM)
			signed, err := x509.ParseCertificate(block.Bytes)
			if err != nil {
				t.Fatal(err)
			}
			if signed.Subject.CommonName != subject || issued.Identity.GetSubject() != subject {
				t.Fatalf("signed as %q", signed.Subject.CommonName)
			}
		})
	}

	if _, err := signing.Enroll(subject, requestWithKey(t, "another-agent", key), time.Hour, time.Now()); !errors.Is(err, pki.ErrMalformedRequest) {
		t.Fatalf("a request naming another agent was signed: %v", err)
	}
	if _, err := signing.Sign(subject, requestWithKey(t, "", key), time.Hour, time.Now()); !errors.Is(err, pki.ErrMalformedRequest) {
		t.Fatalf("an operator's issuance signed a request naming nobody: %v", err)
	}
}
