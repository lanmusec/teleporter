// Package overlaydata defines the framed IPv4 packet format carried over a
// relayed libp2p stream (/teleporter/overlay-data/1.0.0).
package overlaydata

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

const (
	// Version is the current data framing version.
	Version = 1
	// TypeIPv4 marks a raw IPv4 packet payload.
	TypeIPv4 = 1

	// MaxPacket is the maximum IPv4 packet length (16-bit total length).
	MaxPacket = 65535
	// MaxBody is the version/type header plus the largest packet.
	MaxBody = 2 + MaxPacket
)

var (
	ErrShortFrame = errors.New("overlaydata: short frame")
	ErrBadVersion = errors.New("overlaydata: unsupported version")
	ErrBadType    = errors.New("overlaydata: unsupported frame type")
	ErrBadLength  = errors.New("overlaydata: invalid frame length")
	ErrBadPacket  = errors.New("overlaydata: invalid IPv4 packet")
	// ErrFragmented marks a well-formed IPv4 header carrying a fragment. The v1
	// data plane rejects fragments explicitly so callers can account for them.
	ErrFragmented = fmt.Errorf("%w: fragmented packets are not supported", ErrBadPacket)
)

// WriteFrame writes one versioned IPv4 packet frame. It rejects malformed or
// oversized packets before writing anything.
func WriteFrame(w io.Writer, packet []byte) error {
	if err := ValidateIPv4(packet); err != nil {
		return err
	}
	var hdr [6]byte
	binary.BigEndian.PutUint32(hdr[0:4], uint32(len(packet)+2))
	hdr[4] = Version
	hdr[5] = TypeIPv4
	if _, err := w.Write(hdr[:]); err != nil {
		return fmt.Errorf("overlaydata: write header: %w", err)
	}
	if _, err := w.Write(packet); err != nil {
		return fmt.Errorf("overlaydata: write packet: %w", err)
	}
	return nil
}

// ReadFrame reads exactly one frame. It validates the length before allocating
// and returns only the IPv4 packet (the version/type header is consumed).
func ReadFrame(r io.Reader) ([]byte, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		if errors.Is(err, io.ErrUnexpectedEOF) {
			return nil, ErrShortFrame
		}
		return nil, err
	}
	bodyLen := binary.BigEndian.Uint32(hdr[:])
	if bodyLen < 2 || bodyLen > MaxBody {
		return nil, fmt.Errorf("%w: %d", ErrBadLength, bodyLen)
	}
	body := make([]byte, bodyLen)
	if _, err := io.ReadFull(r, body); err != nil {
		if errors.Is(err, io.ErrUnexpectedEOF) {
			return nil, ErrShortFrame
		}
		return nil, err
	}
	if body[0] != Version {
		return nil, fmt.Errorf("%w: %d", ErrBadVersion, body[0])
	}
	if body[1] != TypeIPv4 {
		return nil, fmt.Errorf("%w: %d", ErrBadType, body[1])
	}
	packet := body[2:]
	if err := ValidateIPv4(packet); err != nil {
		return nil, err
	}
	return packet, nil
}

// ValidateIPv4 checks the fixed IPv4 header and declared total length. The
// overlay v1 data plane accepts only complete, non-fragmented packets.
func ValidateIPv4(packet []byte) error {
	if len(packet) < 20 {
		return fmt.Errorf("%w: length %d < 20", ErrBadPacket, len(packet))
	}
	if packet[0]>>4 != 4 {
		return fmt.Errorf("%w: version %d", ErrBadPacket, packet[0]>>4)
	}
	ihl := int(packet[0]&0x0f) * 4
	if ihl < 20 || ihl > len(packet) {
		return fmt.Errorf("%w: header length %d", ErrBadPacket, ihl)
	}
	total := int(binary.BigEndian.Uint16(packet[2:4]))
	if total < ihl || total != len(packet) {
		return fmt.Errorf("%w: total length %d (header %d, buffer %d)", ErrBadPacket, total, ihl, len(packet))
	}
	if packet[6]&0x20 != 0 || packet[6]&0x1f != 0 || packet[7] != 0 {
		return ErrFragmented
	}
	return nil
}
