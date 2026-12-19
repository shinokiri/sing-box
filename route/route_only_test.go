package route

import (
	"net/netip"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/snell"
	"github.com/sagernet/sing-box/protocol/vless"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
)

type routeOnlyGroup struct {
	adapter.OutboundGroup
	target adapter.Outbound
}

func (g routeOnlyGroup) Selected(string) adapter.Outbound { return g.target }

func TestRouteOnlyProxyDestination(t *testing.T) {
	ctx := t.Context()
	scope := adapter.NewScope(ctx, logger.NOP())
	defer scope.Close()
	server := option.ServerOptions{Server: "127.0.0.1", ServerPort: 443}
	snellProxy, err := snell.NewOutbound(ctx, nil, logger.NOP(), "snell", option.SnellOutboundOptions{
		Version: 6,
		AbstractSnellOutboundOptions: option.AbstractSnellOutboundOptions{
			ServerOptions: server, PSK: "udp-flow-test-key", UDPFlow: true,
		},
	})
	require.NoError(t, err)
	require.NoError(t, snellProxy.(adapter.Lifecycle).Start(adapter.StartStateInitialize, scope))
	newVLESS := func(encoding string, flow bool) adapter.Outbound {
		t.Helper()
		proxy, err := vless.NewOutbound(ctx, nil, logger.NOP(), "vless", option.VLESSOutboundOptions{
			ServerOptions: server, UUID: "b831381d-6324-4d53-ad4f-8cda48b30811",
			PacketEncoding: &encoding, UDPFlow: flow,
		})
		require.NoError(t, err)
		require.NoError(t, proxy.(adapter.Lifecycle).Start(adapter.StartStateInitialize, scope))
		return proxy
	}
	xudp := newVLESS("xudp", true)
	packetAddr := newVLESS("packetaddr", false)
	for _, test := range []struct {
		name    string
		target  adapter.Outbound
		network string
		needsIP bool
	}{
		{"snell_tcp", snellProxy, N.NetworkTCP, false},
		{"snell_udp", snellProxy, N.NetworkUDP, false},
		{"vless_tcp", xudp, N.NetworkTCP, false},
		{"vless_udp", xudp, N.NetworkUDP, false},
		{"packetaddr_tcp", packetAddr, N.NetworkTCP, false},
		{"packetaddr_udp", packetAddr, N.NetworkUDP, true},
		{"native_flow", &routeFlowPort{}, N.NetworkUDP, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			for _, routeOnly := range []bool{false, true} {
				destination := M.ParseSocksaddr("example.org:443")
				addresses := []netip.Addr{netip.MustParseAddr("192.0.2.1")}
				metadata := adapter.InboundContext{
					Destination: destination, Network: test.network,
					DestinationAddresses: addresses, DestinationAddressesRouteOnly: routeOnly,
				}
				chain, err := resolveOutbound(routeOnlyGroup{target: test.target}, &metadata)
				require.NoError(t, err)
				require.Len(t, chain, 2)
				require.Same(t, test.target, chain[1])
				require.Equal(t, destination, metadata.Destination)
				if routeOnly && !test.needsIP {
					require.Nil(t, metadata.DestinationAddresses)
				} else {
					require.Equal(t, addresses, metadata.DestinationAddresses)
				}
			}
		})
	}
}
