package device

import (
	"testing"

	"github.com/libp2p/go-libp2p/core/peer"
)

func TestGenerateMarshalRoundTrip(t *testing.T) {
	priv, err := Generate()
	if err != nil {
		t.Fatal(err)
	}
	pid, err := PeerID(priv)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := Marshal(priv)
	if err != nil {
		t.Fatal(err)
	}
	back, err := Unmarshal(raw)
	if err != nil {
		t.Fatal(err)
	}
	backID, err := PeerID(back)
	if err != nil {
		t.Fatal(err)
	}
	if backID != pid {
		t.Fatalf("peer id = %s, want %s", backID, pid)
	}
	pub, err := PublicKeyBytes(priv)
	if err != nil || len(pub) == 0 {
		t.Fatalf("public key = %x, %v", pub, err)
	}
	if _, err := peer.IDFromBytes([]byte(pid)); err != nil {
		t.Fatalf("peer id invalid: %v", err)
	}
}

func TestUnmarshalRejectsGarbage(t *testing.T) {
	if _, err := Unmarshal(nil); err == nil {
		t.Fatal("nil key accepted")
	}
	if _, err := Unmarshal([]byte("garbage")); err == nil {
		t.Fatal("garbage key accepted")
	}
	if _, err := Marshal(nil); err == nil {
		t.Fatal("nil marshal accepted")
	}
}
