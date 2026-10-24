package control

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
)

func (a AuthConfig) validate() error {
	if a.TokenDir != "" {
		if a.PeerID == nil {
			return errors.New("control: TokenDir requires a peer identity resolver")
		}
		return nil
	}
	if len(a.TokenHash) == 0 {
		return errors.New("control: a token or token directory is required")
	}
	if len(a.TokenHash) != sha256.Size {
		return errors.New("control: token hash must be 32 bytes")
	}
	return nil
}

func (a AuthConfig) authenticate(conn net.Conn, token string) (string, error) {
	if a.TokenDir != "" {
		peer, ok := a.PeerID(conn)
		if !ok || !validPeerID(peer) {
			return "", errors.New("cannot determine client identity")
		}
		raw, err := os.ReadFile(filepath.Join(a.TokenDir, peer))
		if err != nil {
			return "", errors.New("no net-helper authorization for this user")
		}
		want, err := hex.DecodeString(strings.TrimSpace(string(raw)))
		if err != nil || len(want) != sha256.Size {
			return "", errors.New("invalid net-helper authorization file")
		}
		if !validToken(token, want) {
			return "", errors.New("invalid net-helper token")
		}
		return peer, nil
	}
	if !validToken(token, a.TokenHash) {
		return "", errors.New("invalid net-helper token")
	}
	return "", nil
}

func validPeerID(peer string) bool {
	if peer == "" || peer == "." || peer == ".." || len(peer) > 128 {
		return false
	}
	for _, r := range peer {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		case r == '-', r == '_', r == '.':
		default:
			return false
		}
	}
	return true
}

func validToken(token string, want []byte) bool {
	if token == "" || len(want) == 0 {
		return false
	}
	got := sha256.Sum256([]byte(token))
	return subtle.ConstantTimeCompare(got[:], want) == 1
}
