package dialer

import (
	"context"
	"net/netip"
	"sync/atomic"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/control"
	M "github.com/sagernet/sing/common/metadata"

	"github.com/database64128/tfo-go/v2"
)

func (d *DefaultDialer) newSlowOpenConn(ctx context.Context, network string, destination M.Socksaddr) *slowOpenConn {
	return newSlowOpenConn(&d.dialer, ctx, network, destination, d.netns, d)
}

// Cache the policy and network binding only. Source addresses can change
// independently of the network handle and must stay local to each dial.
type networkTFOChoice struct {
	tfo.Dialer
	networkHandle  uint64
	cellularCompat bool
}

func newNetworkTFOSelector(base *tfo.Dialer, manager adapter.NetworkManager, options option.DialerOptions, bind networkBinder, cellularCompat bool) func(netip.Addr) *networkTFOChoice {
	ordinary := networkTFOChoice{Dialer: *base}
	ordinary.DisableTFO = true
	provider, ok := manager.(adapter.NetworkTFOProvider)
	if !ok || bind == nil || options.NetNs != "" || options.RoutingMark != 0 || manager.DefaultOptions().RoutingMark != 0 {
		return func(netip.Addr) *networkTFOChoice { return &ordinary }
	}
	bindInterface := options.BindInterface
	if bindInterface == "" && options.Inet4BindAddress == nil && options.Inet6BindAddress == nil {
		bindInterface = manager.DefaultOptions().BindInterface
	}
	type choice struct {
		selection adapter.NetworkTFOSelection
		dialer    networkTFOChoice
	}
	var cached atomic.Pointer[choice]
	return func(localIP netip.Addr) *networkTFOChoice {
		selection := provider.NetworkTFOState().Select(bindInterface, localIP)
		if selection.NetworkHandle == 0 {
			// A default interface classification alone cannot establish which
			// network a destination-specific Android route will actually use.
			return &ordinary
		}
		if previous := cached.Load(); previous != nil && previous.selection == selection {
			return &previous.dialer
		}
		compat := cellularCompat && selection.Cellular && !base.DisableTFO
		next := &choice{selection: selection, dialer: networkTFOChoice{Dialer: *base, networkHandle: selection.NetworkHandle, cellularCompat: compat}}
		next.dialer.DisableTFO = base.DisableTFO || !(selection.Allowed || compat)
		next.dialer.Control = control.Append(base.Control, networkControl(bind, selection.NetworkHandle))
		cached.Store(next)
		return &next.dialer
	}
}
