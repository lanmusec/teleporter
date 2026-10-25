package engine

import "io"

// packetCapture is a layer-3 packet device that carries complete IPv4 packets.
// DataPlane owns the capture and closes it to unblock Read.
type packetCapture interface {
	io.ReadWriteCloser
	Name() string
}
