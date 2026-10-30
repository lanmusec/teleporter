package control

import (
	"io"
	"net"
	"os"
	"time"
)

// StdioConn is the stdio connection used by the --control-stdio development/test mode.
func StdioConn() net.Conn {
	return &stdioConn{in: os.Stdin, out: os.Stdout}
}

type stdioConn struct {
	in  io.Reader
	out io.Writer
}

func (c *stdioConn) Read(p []byte) (int, error)  { return c.in.Read(p) }
func (c *stdioConn) Write(p []byte) (int, error) { return c.out.Write(p) }
func (c *stdioConn) Close() error                { return nil }

func (c *stdioConn) LocalAddr() net.Addr              { return stdioAddr("stdio") }
func (c *stdioConn) RemoteAddr() net.Addr             { return stdioAddr("stdio") }
func (c *stdioConn) SetDeadline(time.Time) error      { return nil }
func (c *stdioConn) SetReadDeadline(time.Time) error  { return nil }
func (c *stdioConn) SetWriteDeadline(time.Time) error { return nil }

type stdioAddr string

func (a stdioAddr) Network() string { return "stdio" }
func (a stdioAddr) String() string  { return string(a) }
