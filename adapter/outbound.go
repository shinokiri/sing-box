package adapter

import (
	"context"
	"io"
	"net/netip"

	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-tun"
	N "github.com/sagernet/sing/common/network"
)

// Note: for proxy protocols, outbound creates early connections by default.

type Outbound interface {
	Type() string
	Tag() string
	Network() []string
	Dependencies() []string
	N.Dialer
}

type OutboundWithPreferredRoutes interface {
	Outbound
	PreferredDomain(metadata *InboundContext, domain string) bool
	PreferredAddress(metadata *InboundContext, address netip.Addr) bool
}

type OutboundWithMultiplex interface {
	Outbound
	MultiplexEnabled() bool
}

// URLTestPreparer isolates a protocol's warmup/measurement session when its
// normal pool cannot guarantee that the warm session is ready for reuse.
type URLTestPreparer interface {
	NewURLTestDialer(ctx context.Context) (N.Dialer, io.Closer, error)
}

type IPOnlyOutbound interface {
	Outbound
	IPOnly(metadata *InboundContext) bool
}

type FlowOutbound interface {
	Outbound
	tun.Port
	PreMatchFlow(network string, destination netip.Addr) PreMatchAction
}

// FlowOutboundGroup selects a network-specific outbound and snapshots the
// selection's lifetime. A nil context preserves existing flows on a switch.
type FlowOutboundGroup interface {
	SelectedForFlow(network string) (Outbound, context.Context)
}

// InboundFlowOutbound isolates ports when selector allocation belongs to the
// inbound. Outbounds whose selectors are already global can use FlowOutbound.
type InboundFlowOutbound interface {
	FlowOutbound
	FlowPortForInbound(inbound string) (tun.Port, error)
}

type OutboundRegistry interface {
	option.OutboundOptionsRegistry
	CreateOutbound(ctx context.Context, router Router, logger log.ContextLogger, tag string, outboundType string, options any) (Outbound, error)
}

type OutboundManager interface {
	Lifecycle
	Outbounds() []Outbound
	Outbound(tag string) (Outbound, bool)
	Default() Outbound
	Create(ctx context.Context, router Router, logger log.ContextLogger, tag string, outboundType string, options any) error
}

type IdleConnectionKeeper interface {
	SetKeepIdleConnections(keep bool)
	CloseIdleConnections()
}

type Referrer interface {
	References() (outbounds []string, dnsServers []string)
}
