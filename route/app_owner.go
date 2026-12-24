package route

import (
	"context"
	"net"
	"net/netip"
	"slices"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/process"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// A TUN five-tuple can outlive an Android socket. Pin the UID and the package
// set that actually selected the outbound. A positive attribution must never
// survive a failed lookup. An unidentified flow was already routed under the
// protected policy, so it can only continue while it is still unidentified.
func (r *Router) pinOwner(metadata *adapter.InboundContext) func(netip.AddrPort) bool {
	source := metadata.Source.AddrPort()
	network := metadata.Network
	uid := int32(-1)
	var packages []string
	if owner := metadata.ProcessInfo; owner != nil {
		uid = owner.UserId
		packages = slices.Clone(owner.PackageNames)
	}
	return func(destination netip.AddrPort) bool {
		if !source.IsValid() || !destination.IsValid() {
			return false
		}
		if r.processSearcher == nil {
			return uid < 0 && len(packages) == 0
		}
		current, err := r.processSearcher.FindProcessInfo(r.ctx, network, source, destination, process.FindLevelOwner)
		if err != nil || current == nil {
			return uid < 0 && len(packages) == 0
		}
		return uid == current.UserId && slices.Equal(packages, current.PackageNames)
	}
}

// Connection-oriented UDP can share a NAT mapping across destinations. Match
// the actual tuple before exposing the datagram to sniffing or an outbound.
// Do not expose an Upstream method or a splice path around this reader.
type ownerPacketConn struct {
	N.PacketConn
	verify func(netip.AddrPort) bool
}

// Replies still need the space required to prepend the native TUN headers.
func (c *ownerPacketConn) FrontHeadroom() int { return N.CalculateFrontHeadroom(c.PacketConn) }
func (c *ownerPacketConn) RearHeadroom() int  { return N.CalculateRearHeadroom(c.PacketConn) }

func (c *ownerPacketConn) ReadPacket(b *buf.Buffer) (M.Socksaddr, error) {
	destination, err := c.PacketConn.ReadPacket(b)
	if err != nil {
		return destination, err
	}
	if !destination.IsIP() || !c.verify(destination.AddrPort()) {
		b.Truncate(0)
		_ = c.PacketConn.Close()
		return M.Socksaddr{}, net.ErrClosed
	}
	return destination, nil
}

func (r *Router) guardPacketConn(ctx context.Context, conn N.PacketConn, metadata *adapter.InboundContext) N.PacketConn {
	if !r.freshOwner || metadata.InboundType != C.TypeTun {
		return conn
	}
	r.searchProcessInfo(ctx, metadata)
	if metadata.ProcessInfo == nil {
		// Keep a failed lookup protected through all later matching stages.
		metadata.ProcessInfo = &adapter.ConnectionOwner{UserId: -1}
	}
	return &ownerPacketConn{PacketConn: conn, verify: r.pinOwner(metadata)}
}
