package crypto

import (
	"testing"
)

func TestHybridRoundTrip(t *testing.T) {
	// Static keys for A and B
	aPriv, aPub, err := GenerateStaticP384()
	if err != nil {
		t.Fatal(err)
	}
	bPriv, bPub, err := GenerateStaticP384()
	if err != nil {
		t.Fatal(err)
	}

	// A -> B
	msg := []byte("hello B")
	sealed, eph, err := EncryptMessage(aPriv, bPub, msg)
	if err != nil {
		t.Fatal(err)
	}
	pt, err := DecryptMessage(bPriv, aPub, eph, sealed)
	if err != nil {
		t.Fatal(err)
	}
	if string(pt) != "hello B" {
		t.Fatalf("got %q", string(pt))
	}

	// B -> A
	sealed2, eph2, err := EncryptMessage(bPriv, aPub, []byte("hello A"))
	if err != nil {
		t.Fatal(err)
	}
	pt2, err := DecryptMessage(aPriv, bPub, eph2, sealed2)
	if err != nil {
		t.Fatal(err)
	}
	if string(pt2) != "hello A" {
		t.Fatalf("got %q", string(pt2))
	}
}

func TestUnmarshalMarshal(t *testing.T) {
	_, pub, err := GenerateStaticP384()
	if err != nil {
		t.Fatal(err)
	}
	b64, err := MarshalUncompressed(pub)
	if err != nil {
		t.Fatal(err)
	}
	pub2, err := UnmarshalUncompressed(b64)
	if err != nil {
		t.Fatal(err)
	}
	if pub.X.Cmp(pub2.X) != 0 || pub.Y.Cmp(pub2.Y) != 0 {
		t.Fatal("mismatch after marshal/unmarshal")
	}
}

// Negative: wrong key cannot decrypt
func TestHybridFail(t *testing.T) {
	aPriv, _, _ := GenerateStaticP384()
	_, bPub, _ := GenerateStaticP384()
	otherPriv, _, _ := GenerateStaticP384()

	sealed, eph, _ := EncryptMessage(aPriv, bPub, []byte("secret"))
	if _, err := DecryptMessage(otherPriv, bPub, eph, sealed); err == nil {
		t.Fatal("expected decrypt failure")
	}
}
