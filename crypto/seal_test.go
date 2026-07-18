package crypto_test

import (
	"bytes"
	"crypto/rand"
	"testing"

	"github.com/SDKeyDev/sdkey-go/crypto"
)

func TestAESGCMRoundTripsPlaintext(t *testing.T) {
	aesKey := make([]byte, 32)
	if _, err := rand.Read(aesKey); err != nil {
		t.Fatal(err)
	}
	plaintext := []byte(`{"ok":true}`)
	sealed, err := crypto.SealAESGCM(aesKey, plaintext)
	if err != nil {
		t.Fatal(err)
	}
	opened, err := crypto.OpenAESGCM(aesKey, sealed)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(opened, plaintext) {
		t.Fatalf("got %q want %q", opened, plaintext)
	}
}

func TestDeriveSessionAESKeyIsDeterministic(t *testing.T) {
	clientNonce := make([]byte, 32)
	serverNonce := make([]byte, 32)
	salt := make([]byte, 16)
	if _, err := rand.Read(clientNonce); err != nil {
		t.Fatal(err)
	}
	if _, err := rand.Read(serverNonce); err != nil {
		t.Fatal(err)
	}
	if _, err := rand.Read(salt); err != nil {
		t.Fatal(err)
	}
	saltB64 := crypto.BytesToBase64(salt)
	appID := "11111111-2222-3333-4444-555555555555"

	a, err := crypto.DeriveSessionAESKey(clientNonce, serverNonce, saltB64, appID)
	if err != nil {
		t.Fatal(err)
	}
	b, err := crypto.DeriveSessionAESKey(clientNonce, serverNonce, saltB64, appID)
	if err != nil {
		t.Fatal(err)
	}
	if crypto.BytesToBase64(a) != crypto.BytesToBase64(b) {
		t.Fatal("keys differ")
	}
	if len(a) != 32 {
		t.Fatalf("key len %d", len(a))
	}
}

func TestDeriveSessionAESKeyChangesWhenAppIDChanges(t *testing.T) {
	clientNonce := bytes.Repeat([]byte{1}, 32)
	serverNonce := bytes.Repeat([]byte{2}, 32)
	saltB64 := crypto.BytesToBase64(bytes.Repeat([]byte{3}, 16))

	a, err := crypto.DeriveSessionAESKey(clientNonce, serverNonce, saltB64, "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa")
	if err != nil {
		t.Fatal(err)
	}
	b, err := crypto.DeriveSessionAESKey(clientNonce, serverNonce, saltB64, "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb")
	if err != nil {
		t.Fatal(err)
	}
	if crypto.BytesToBase64(a) == crypto.BytesToBase64(b) {
		t.Fatal("expected different keys for different app IDs")
	}
}
