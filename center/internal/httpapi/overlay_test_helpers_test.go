package httpapi

import (
	"bytes"
	"crypto/sha256"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/peer"

	"github.com/lanmusec/teleporter/center/internal/overlay"
	"github.com/lanmusec/teleporter/center/internal/overlayapi"
)

func newOverlayTestController(t *testing.T, pools *overlay.Pools) *overlayapi.Controller {
	t.Helper()
	signer, _, err := crypto.GenerateEd25519Key(nil)
	if err != nil {
		t.Fatal(err)
	}
	controller, err := overlayapi.New(overlayapi.Options{
		Pools:         pools,
		RenewInterval: 10 * time.Second,
		Signer:        signer,
	})
	if err != nil {
		t.Fatal(err)
	}
	return controller
}

// testOverlayPeerID derives a stable, valid peer ID from a test name. Signed
// session authorizations require real libp2p peer IDs, not arbitrary strings.
func testOverlayPeerID(t *testing.T, name string) peer.ID {
	t.Helper()
	sum := sha256.Sum256([]byte(name))
	priv, _, err := crypto.GenerateEd25519Key(bytes.NewReader(sum[:]))
	if err != nil {
		t.Fatal(err)
	}
	id, err := peer.IDFromPrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return id
}
