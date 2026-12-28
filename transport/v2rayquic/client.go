//go:build with_quic

package v2rayquic

import (
	"context"
	"net"
	"sync"
	"sync/atomic"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/quic-go/http3"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/tls"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-quic"
	congestion_meta2 "github.com/sagernet/sing-quic/congestion_meta2"
	"github.com/sagernet/sing/common"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"golang.org/x/sync/semaphore"
)

var _ adapter.V2RayMultiplexClientTransport = (*Client)(nil)

type Client struct {
	ctx        context.Context
	dialer     N.Dialer
	serverAddr M.Socksaddr
	tlsConfig  tls.Config
	quicConfig *quic.Config
	connAccess *semaphore.Weighted
	conn       common.TypedValue[*clientConnection]
	rawConn    net.Conn
	closeIdle  atomic.Bool
}

type clientConnection struct {
	*quic.Conn
	access    sync.Mutex
	streams   int
	closed    bool
	closeIdle *atomic.Bool
}

func (c *clientConnection) active() bool {
	c.access.Lock()
	closed := c.closed
	c.access.Unlock()
	return !closed && !common.Done(c.Context())
}

func (c *clientConnection) acquireStream() bool {
	c.access.Lock()
	defer c.access.Unlock()
	if c.closed {
		return false
	}
	c.streams++
	return true
}

func (c *clientConnection) releaseStream(keepSession bool) {
	c.access.Lock()
	c.streams--
	closed := c.closeIdle.Load() && !keepSession && c.streams == 0 && c.markClosedLocked()
	c.access.Unlock()
	if closed {
		c.CloseWithError(0, "")
	}
}

func (c *clientConnection) markClosedLocked() bool {
	if c.closed {
		return false
	}
	c.closed = true
	return true
}

func NewClient(ctx context.Context, dialer N.Dialer, serverAddr M.Socksaddr, options option.V2RayQUICOptions, tlsConfig tls.Config) (adapter.V2RayClientTransport, error) {
	quicConfig := &quic.Config{
		DisablePathMTUDiscovery: !C.IsLinux && !C.IsWindows,
	}
	if len(tlsConfig.NextProtos()) == 0 {
		tlsConfig.SetNextProtos([]string{http3.NextProtoH3})
	}
	return &Client{
		ctx:        ctx,
		dialer:     dialer,
		serverAddr: serverAddr,
		tlsConfig:  tlsConfig,
		quicConfig: quicConfig,
		connAccess: semaphore.NewWeighted(1),
	}, nil
}

func (c *Client) offer(ctx context.Context) (*clientConnection, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	conn := c.conn.Load()
	if conn != nil && conn.active() {
		return conn, nil
	}
	// Waiting for another selector's handshake must honor this caller's
	// cancellation just as dialing a new connection does.
	if err := c.connAccess.Acquire(ctx, 1); err != nil {
		return nil, err
	}
	defer c.connAccess.Release(1)
	conn = c.conn.Load()
	if conn != nil && conn.active() {
		return conn, nil
	}
	conn, err := c.offerNew(ctx)
	if err != nil {
		return nil, err
	}
	return conn, nil
}

func (c *Client) offerNew(ctx context.Context) (*clientConnection, error) {
	// A streaming UDP detour may retain its dial context. Give it the shared
	// connection's lifetime, forwarding caller cancellation only during setup.
	connectionCtx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	stopParentCancel := context.AfterFunc(c.ctx, cancel)
	stopSetupCancel := context.AfterFunc(ctx, cancel)
	cleanup := func() {
		stopSetupCancel()
		stopParentCancel()
		cancel()
	}
	udpConn, err := c.dialer.DialContext(connectionCtx, "udp", c.serverAddr)
	if err != nil {
		cleanup()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, err
	}
	quicConn, err := qtls.Dial(ctx, udpConn, c.tlsConfig, c.quicConfig, nil)
	if err != nil {
		cleanup()
		udpConn.Close()
		return nil, err
	}
	if !stopSetupCancel() {
		quicConn.CloseWithError(0, "")
		cleanup()
		udpConn.Close()
		return nil, ctx.Err()
	}
	quicConn.SetCongestionControl(congestion_meta2.NewBbrSenderWithProfile(quicConn.InitialPacketSize(), congestion_meta2.ProfileStandard))
	// quic-go does not take ownership of the conn passed to Dial:
	// when the connection ends it only stops reading.
	go func() {
		<-quicConn.Context().Done()
		cleanup()
		udpConn.Close()
	}()
	conn := &clientConnection{Conn: quicConn, closeIdle: &c.closeIdle}
	c.conn.Store(conn)
	c.rawConn = udpConn
	return conn, nil
}

func (c *Client) DialContext(ctx context.Context) (net.Conn, error) {
	ctx, cancel := context.WithCancel(ctx)
	stopCancel := context.AfterFunc(c.ctx, cancel)
	defer stopCancel()
	defer cancel()
	// QUIC detaches its established connection from the handshake context;
	// canceling this call must not terminate other streams using it.
	for {
		conn, err := c.offer(ctx)
		if err != nil {
			return nil, err
		}
		if !conn.acquireStream() {
			continue
		}
		stream, err := conn.OpenStream()
		if err != nil {
			conn.releaseStream(false)
			return nil, err
		}
		keepSession := adapter.KeepSessionFromContext(ctx)
		return &StreamWrapper{Conn: conn.Conn, Stream: stream, onClose: func() { conn.releaseStream(keepSession) }}, nil
	}
}

func (c *Client) MultiplexEnabled() bool {
	return true
}

func (c *Client) SetKeepIdleConnections(keep bool) {
	c.closeIdle.Store(!keep)
	if !keep {
		c.CloseIdleConnections()
	}
}

func (c *Client) CloseIdleConnections() {
	conn := c.conn.Load()
	if conn == nil {
		return
	}
	conn.access.Lock()
	closed := conn.streams == 0 && conn.markClosedLocked()
	conn.access.Unlock()
	if closed {
		conn.CloseWithError(0, "")
	}
}

func (c *Client) Close() error {
	if err := c.connAccess.Acquire(context.Background(), 1); err != nil {
		return err
	}
	defer c.connAccess.Release(1)
	conn := c.conn.Swap(nil)
	if conn != nil {
		conn.CloseWithError(0, "")
	}
	if c.rawConn != nil {
		c.rawConn.Close()
	}
	c.rawConn = nil
	return nil
}
