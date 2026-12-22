package sealedfile

import (
	"bytes"
	"encoding/base64"
	"errors"
	"testing"
)

// madeByTheBroker was sealed by the key broker's backup code (internal/kbs,
// removed): custodians' and state backups made with it still open.
const madeByTheBroker = "VERYLVNBTkRCT1gtS0JTLUJBQ0tVUC0xCg8IAQQmBAZHX6g2/Bu0cEniGONmBe0cYbjbgb4fw7CS7hCEQCzt7kGbgaVSYzCYjTix05A7ByMJ0qTbUmdh"

func TestOpensWhatTheBrokerSealed(t *testing.T) {
	pass := []byte("a passphrase for the test, long")
	doc := []byte(`{"kind":"test"}`)
	old, err := base64.StdEncoding.DecodeString(madeByTheBroker)
	if err != nil {
		t.Fatal(err)
	}
	if back, err := Unseal(old, pass); err != nil || !bytes.Equal(back, doc) {
		t.Fatalf("Unseal of the broker's file: %q %v", back, err)
	}
	a, err := Seal(doc, pass)
	if err != nil {
		t.Fatal(err)
	}
	if back, err := Unseal(a, pass); err != nil || !bytes.Equal(back, doc) {
		t.Fatalf("Unseal of Seal: %v", err)
	}
	if _, err := Unseal(old, []byte("another passphrase, also long")); !errors.Is(err, ErrAuth) {
		t.Fatalf("wrong passphrase: %v", err)
	}
}
