// Package device manages the PC device's libp2p key: generated on first launch
// and later injected by Electron safeStorage; the private key is used only in
// engine memory.
package device

import (
	"crypto/rand"
	"errors"
	"fmt"

	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/peer"
)

func Generate() (crypto.PrivKey, error) {
	priv, _, err := crypto.GenerateEd25519Key(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("device: generate key: %w", err)
	}
	return priv, nil
}

func Marshal(priv crypto.PrivKey) ([]byte, error) {
	if priv == nil {
		return nil, errors.New("missing private key")
	}
	b, err := crypto.MarshalPrivateKey(priv)
	if err != nil {
		return nil, fmt.Errorf("device: marshal key: %w", err)
	}
	return b, nil
}

func Unmarshal(b []byte) (crypto.PrivKey, error) {
	if len(b) == 0 {
		return nil, errors.New("empty private key")
	}
	priv, err := crypto.UnmarshalPrivateKey(b)
	if err != nil {
		return nil, fmt.Errorf("device: unmarshal key: %w", err)
	}
	if priv.Type() != crypto.Ed25519 {
		return nil, errors.New("device key must be Ed25519")
	}
	return priv, nil
}

func PeerID(priv crypto.PrivKey) (peer.ID, error) {
	if priv == nil {
		return "", errors.New("missing private key")
	}
	id, err := peer.IDFromPrivateKey(priv)
	if err != nil {
		return "", fmt.Errorf("device: peer id: %w", err)
	}
	return id, nil
}

func PublicKeyBytes(priv crypto.PrivKey) ([]byte, error) {
	if priv == nil {
		return nil, errors.New("missing private key")
	}
	b, err := crypto.MarshalPublicKey(priv.GetPublic())
	if err != nil {
		return nil, fmt.Errorf("device: marshal public key: %w", err)
	}
	return b, nil
}
