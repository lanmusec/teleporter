package helper

import (
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/lanmusec/teleporter/shared/helperapi"
	"github.com/lanmusec/teleporter/shared/netconduit"
	"github.com/lanmusec/teleporter/shared/overlaydata"
)

const conduitWriteTimeout = 3 * time.Second

type activeCapture struct {
	srv         *Server
	cfg         *captureConfig
	token       string
	capture     *capture
	ln          net.Listener
	conduitPath string
	owner       net.Conn
	stop        chan struct{}
	stopOnce    sync.Once
	wg          sync.WaitGroup

	connMu sync.Mutex
	conn   *netconduit.Conn

	accessGrantMu      sync.RWMutex
	accessGrantAddrs   map[netip.Addr]struct{}
	accessGrantResults []helperapi.AccessGrantRouteResult

	bytesUp     atomic.Uint64
	bytesDown   atomic.Uint64
	packetsUp   atomic.Uint64
	packetsDown atomic.Uint64
}

func (a *activeCapture) setAccessGrantAccess(results []helperapi.AccessGrantRouteResult) {
	addrs := make(map[netip.Addr]struct{}, len(results))
	for _, result := range results {
		addr, err := netip.ParseAddr(result.AccessAddress)
		if err != nil || !addr.Is4() {
			continue
		}
		addrs[addr.Unmap()] = struct{}{}
	}
	a.accessGrantMu.Lock()
	a.accessGrantAddrs = addrs
	a.accessGrantResults = append([]helperapi.AccessGrantRouteResult(nil), results...)
	a.accessGrantMu.Unlock()
}

func (a *activeCapture) accessGrantResultsSnapshot() []helperapi.AccessGrantRouteResult {
	a.accessGrantMu.RLock()
	defer a.accessGrantMu.RUnlock()
	return append([]helperapi.AccessGrantRouteResult(nil), a.accessGrantResults...)
}

// allowedAddr accepts base overlay prefixes plus the exact access addresses
// selected for access grants. Access-grant real /32s are only installed when selected.
func (a *activeCapture) allowedAddr(addr netip.Addr) bool {
	if a.cfg.dstAllowed(addr) {
		return true
	}
	a.accessGrantMu.RLock()
	_, ok := a.accessGrantAddrs[addr]
	a.accessGrantMu.RUnlock()
	return ok
}

func (a *activeCapture) run() {
	a.wg.Add(2)
	go a.acceptLoop()
	go a.tunLoop()
}

func (a *activeCapture) stopCapture(reason string) {
	a.stopOnce.Do(func() {
		close(a.stop)
		_ = a.ln.Close()
		a.connMu.Lock()
		conn := a.conn
		a.conn = nil
		a.connMu.Unlock()
		if conn != nil {
			_ = conn.Close()
		}
		_ = a.capture.Close()
		a.srv.clearActive(a)
		a.wg.Wait()
		removeSocketIfOwned(a.conduitPath)
		if err := a.srv.store.clear(); err != nil {
			a.srv.log.Error("clear net-helper journal", "err", err)
		}
		a.srv.log.Info("net-helper capture stopped", "interface", a.capture.Name(), "reason", reason)
	})
}

func (a *activeCapture) acceptLoop() {
	defer a.wg.Done()
	for {
		raw, err := a.ln.Accept()
		if err != nil {
			return
		}
		if !a.srv.uidAllowed(raw) {
			a.srv.log.Warn("rejecting net-helper conduit connection from unauthorized user")
			_ = raw.Close()
			continue
		}
		go a.acceptConduit(raw)
	}
}

func (a *activeCapture) acceptConduit(raw net.Conn) {
	conn, err := netconduit.ServerHandshake(raw, a.token, netconduit.HandshakeTimeout)
	if err != nil {
		return
	}
	if stopped(a.stop) {
		_ = conn.Close()
		return
	}
	a.connMu.Lock()
	old := a.conn
	a.conn = conn
	a.connMu.Unlock()
	if old != nil {
		_ = old.Close()
	}
	a.srv.log.Info("net-helper conduit connected")
	a.readConduit(conn)
	a.connMu.Lock()
	if a.conn == conn {
		a.conn = nil
	}
	a.connMu.Unlock()
	_ = conn.Close()
	a.srv.log.Info("net-helper conduit disconnected")
}

func (a *activeCapture) sendPacket(packet []byte) bool {
	a.connMu.Lock()
	conn := a.conn
	a.connMu.Unlock()
	if conn == nil {
		return false
	}
	_ = conn.SetWriteDeadline(time.Now().Add(conduitWriteTimeout))
	err := conn.WritePacket(packet)
	_ = conn.SetWriteDeadline(time.Time{})
	if err != nil {
		a.dropConduit(conn, "write failed", err)
		return false
	}
	a.bytesUp.Add(uint64(len(packet)))
	a.packetsUp.Add(1)
	return true
}

func (a *activeCapture) dropConduit(conn *netconduit.Conn, reason string, err error) {
	a.connMu.Lock()
	if a.conn == conn {
		a.conn = nil
	}
	a.connMu.Unlock()
	_ = conn.Close()
	a.srv.log.Debug("net-helper conduit dropped", "reason", reason, "err", err)
}

func (a *activeCapture) tunLoop() {
	defer a.wg.Done()
	buf := make([]byte, 65535)
	for {
		n, err := a.capture.Read(buf)
		if err != nil {
			if !stopped(a.stop) {
				a.srv.log.Warn("net-helper TUN read failed", "err", err)
			}
			return
		}
		packet := buf[:n]
		src, dst, err := tppacketEndpoints(packet)
		if err != nil {
			continue
		}
		if src != a.cfg.VIP || !a.allowedAddr(dst) {
			continue
		}
		a.sendPacket(packet)
	}
}

func (a *activeCapture) readConduit(conn *netconduit.Conn) {
	for {
		packet, err := conn.ReadPacket()
		if err != nil {
			if !stopped(a.stop) && !errors.Is(err, net.ErrClosed) {
				a.srv.log.Debug("net-helper conduit read ended", "err", err)
			}
			return
		}
		src, dst, err := tppacketEndpoints(packet)
		if err != nil || dst != a.cfg.VIP || !a.allowedAddr(src) {
			continue
		}
		if _, err := a.capture.Write(packet); err != nil {
			a.srv.log.Warn("net-helper TUN write failed", "err", err)
			continue
		}
		a.bytesDown.Add(uint64(len(packet)))
		a.packetsDown.Add(1)
	}
}

func tppacketEndpoints(packet []byte) (netip.Addr, netip.Addr, error) {
	if err := overlaydata.ValidateIPv4(packet); err != nil {
		return netip.Addr{}, netip.Addr{}, err
	}
	src := netip.AddrFrom4([4]byte{packet[12], packet[13], packet[14], packet[15]})
	dst := netip.AddrFrom4([4]byte{packet[16], packet[17], packet[18], packet[19]})
	return src, dst, nil
}

func stopped(ch <-chan struct{}) bool {
	select {
	case <-ch:
		return true
	default:
		return false
	}
}
