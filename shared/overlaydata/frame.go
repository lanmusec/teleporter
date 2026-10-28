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
	// TypeSessionAuth marks a protobuf OverlaySessionAuthorization payload.
	TypeSessionAuth = 2
	// TagSize is the per-session routing tag in every client/gateway frame.
	TagSize = 16

	// MaxPacket is the maximum IPv4 packet length (16-bit total length).
	MaxPacket = 65535
	// SiteMaxBody is the maximum untagged site-mesh frame body.
	SiteMaxBody = 2 + MaxPacket
	// MaxBody is the maximum tagged IPv4 frame body.
	MaxBody = 2 + TagSize + MaxPacket
	// MaxAuthBody bounds one session authorization frame.
	MaxAuthBody = 1 << 20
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

// WriteFrame writes one untagged site-mesh frame. It rejects malformed or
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
	if bodyLen < 2 || bodyLen > SiteMaxBody {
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

// WriteSessionFrame writes one tagged client/gateway frame. The body length
// includes the version, type and 16-byte tag.
func WriteSessionFrame(w io.Writer, typ byte, tag [TagSize]byte, body []byte) error {
	if err := validateSessionBody(typ, body); err != nil {
		return err
	}
	hdr := make([]byte, 4+2+TagSize)
	binary.BigEndian.PutUint32(hdr[0:4], uint32(2+TagSize+len(body)))
	hdr[4] = Version
	hdr[5] = typ
	copy(hdr[6:], tag[:])
	if _, err := w.Write(hdr); err != nil {
		return fmt.Errorf("overlaydata: write session header: %w", err)
	}
	if _, err := w.Write(body); err != nil {
		return fmt.Errorf("overlaydata: write session body: %w", err)
	}
	return nil
}

// ReadSessionFrame reads one tagged frame without trusting the declared length
// before it checks the frame type and the per-type cap.
func ReadSessionFrame(r io.Reader) (byte, [TagSize]byte, []byte, error) {
	var zero [TagSize]byte
	var length [4]byte
	if _, err := io.ReadFull(r, length[:]); err != nil {
		if errors.Is(err, io.ErrUnexpectedEOF) {
			return 0, zero, nil, ErrShortFrame
		}
		return 0, zero, nil, err
	}
	bodyLen := binary.BigEndian.Uint32(length[:])
	if bodyLen < 2+TagSize {
		return 0, zero, nil, fmt.Errorf("%w: %d", ErrBadLength, bodyLen)
	}
	hdr := make([]byte, 2+TagSize)
	if _, err := io.ReadFull(r, hdr); err != nil {
		if errors.Is(err, io.ErrUnexpectedEOF) {
			return 0, zero, nil, ErrShortFrame
		}
		return 0, zero, nil, err
	}
	if hdr[0] != Version {
		return 0, zero, nil, fmt.Errorf("%w: %d", ErrBadVersion, hdr[0])
	}
	typ := hdr[1]
	var cap uint32
	switch typ {
	case TypeIPv4:
		cap = MaxBody
	case TypeSessionAuth:
		cap = 2 + TagSize + MaxAuthBody
	default:
		return 0, zero, nil, fmt.Errorf("%w: %d", ErrBadType, typ)
	}
	if bodyLen > cap {
		return 0, zero, nil, fmt.Errorf("%w: %d > %d", ErrBadLength, bodyLen, cap)
	}
	var tag [TagSize]byte
	copy(tag[:], hdr[2:])
	body := make([]byte, int(bodyLen)-2-TagSize)
	if _, err := io.ReadFull(r, body); err != nil {
		if errors.Is(err, io.ErrUnexpectedEOF) {
			return 0, zero, nil, ErrShortFrame
		}
		return 0, zero, nil, err
	}
	if err := validateSessionBody(typ, body); err != nil {
		return 0, zero, nil, err
	}
	return typ, tag, body, nil
}

func validateSessionBody(typ byte, body []byte) error {
	switch typ {
	case TypeIPv4:
		if len(body) > MaxPacket {
			return fmt.Errorf("%w: packet length %d", ErrBadLength, len(body))
		}
		return ValidateIPv4(body)
	case TypeSessionAuth:
		if len(body) == 0 || len(body) > MaxAuthBody {
			return fmt.Errorf("%w: auth length %d", ErrBadLength, len(body))
		}
		return nil
	default:
		return fmt.Errorf("%w: %d", ErrBadType, typ)
	}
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
