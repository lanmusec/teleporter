// Package netconduit carries complete IPv4 packets over a local authenticated
// stream (Unix socket or Windows named pipe). The handshake binds a packet
// stream to one helper capture session.
package netconduit

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"

	"github.com/lanmusec/teleporter/shared/localipc"
	"github.com/lanmusec/teleporter/shared/overlaydata"
)

const (
	magic          = "TPORTER-CONDUIT/1"
	maxHandshake   = 1024
	maxTokenLength = 256
	// HandshakeTimeout bounds both the dial and the token exchange.
	HandshakeTimeout = 5 * time.Second
)

var (
	ErrHandshake    = errors.New("netconduit: handshake failed")
	ErrUnauthorized = errors.New("netconduit: invalid conduit token")
)

// Conn is an authenticated packet conduit. ReadPacket/WritePacket use the
// shared overlay IPv4 frame format; the caller owns Close.
type Conn struct {
	net.Conn
}

func (c *Conn) ReadPacket() ([]byte, error) { return overlaydata.ReadFrame(c.Conn) }
func (c *Conn) WritePacket(p []byte) error  { return overlaydata.WriteFrame(c.Conn, p) }

// Dial connects to a conduit endpoint and authenticates with token. The token
// is per helper capture session, not the long-lived control token.
func Dial(endpoint, token string, timeout time.Duration) (*Conn, error) {
	if endpoint == "" {
		return nil, errors.New("netconduit: endpoint is required")
	}
	if err := validateToken(token); err != nil {
		return nil, err
	}
	if timeout <= 0 {
		timeout = HandshakeTimeout
	}
	conn, err := localipc.Dial(endpoint, timeout)
	if err != nil {
		return nil, fmt.Errorf("netconduit: dial %s: %w", endpoint, err)
	}
	if err := clientHandshake(conn, token, timeout); err != nil {
		_ = conn.Close()
		return nil, err
	}
	return &Conn{Conn: conn}, nil
}

// ServerHandshake authenticates an accepted connection. It never echoes the
// token and uses a constant-time comparison of hashes.
func ServerHandshake(conn net.Conn, expectedToken string, timeout time.Duration) (*Conn, error) {
	if conn == nil {
		return nil, errors.New("netconduit: nil connection")
	}
	if timeout <= 0 {
		timeout = HandshakeTimeout
	}
	if err := validateToken(expectedToken); err != nil {
		return nil, err
	}
	_ = conn.SetDeadline(time.Now().Add(timeout))
	line, err := readLine(conn)
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("netconduit: read handshake: %w", err)
	}
	if !validHandshake(line, expectedToken) {
		_, _ = io.WriteString(conn, "DENY\n")
		_ = conn.Close()
		return nil, ErrUnauthorized
	}
	if _, err := io.WriteString(conn, "OK\n"); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("netconduit: write handshake: %w", err)
	}
	_ = conn.SetDeadline(time.Time{})
	return &Conn{Conn: conn}, nil
}

func clientHandshake(conn net.Conn, token string, timeout time.Duration) error {
	_ = conn.SetDeadline(time.Now().Add(timeout))
	if _, err := io.WriteString(conn, magic+" "+token+"\n"); err != nil {
		return fmt.Errorf("netconduit: write handshake: %w", err)
	}
	line, err := readLine(conn)
	if err != nil {
		return fmt.Errorf("netconduit: read handshake: %w", err)
	}
	if line != "OK" {
		return ErrUnauthorized
	}
	_ = conn.SetDeadline(time.Time{})
	return nil
}

func validHandshake(line, expectedToken string) bool {
	prefix := magic + " "
	if !strings.HasPrefix(line, prefix) {
		return false
	}
	got := strings.TrimPrefix(line, prefix)
	if len(got) == 0 || len(got) > maxTokenLength {
		return false
	}
	gotHash := sha256.Sum256([]byte(got))
	wantHash := sha256.Sum256([]byte(expectedToken))
	return subtle.ConstantTimeCompare(gotHash[:], wantHash[:]) == 1
}

func validateToken(token string) error {
	if token == "" || len(token) > maxTokenLength {
		return ErrUnauthorized
	}
	if strings.ContainsAny(token, "\r\n") {
		return ErrUnauthorized
	}
	return nil
}

// NewToken returns a random 32-byte hex conduit token.
func NewToken(random io.Reader) (string, error) {
	var b [32]byte
	if _, err := io.ReadFull(random, b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

func readLine(r io.Reader) (string, error) {
	var b strings.Builder
	buf := make([]byte, 1)
	for b.Len() <= maxHandshake {
		n, err := r.Read(buf)
		if err != nil {
			if errors.Is(err, io.EOF) {
				return "", ErrHandshake
			}
			return "", err
		}
		if n == 0 {
			continue
		}
		if buf[0] == '\n' {
			return strings.TrimSuffix(b.String(), "\r"), nil
		}
		b.WriteByte(buf[0])
	}
	return "", fmt.Errorf("%w: handshake too long", ErrHandshake)
}

// DialPipe authenticates a net.Pipe (tests/dev) using the same handshake.
func DialPipe(conn net.Conn, token string) (*Conn, error) {
	if err := validateToken(token); err != nil {
		return nil, err
	}
	if err := clientHandshake(conn, token, 5*time.Second); err != nil {
		return nil, err
	}
	return &Conn{Conn: conn}, nil
}
