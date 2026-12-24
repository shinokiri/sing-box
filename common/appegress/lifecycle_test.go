package appegress_test

import (
	"context"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/common/appegress"
	"github.com/sagernet/sing-box/daemon"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/snell"
	tun "github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/service"
	"github.com/sagernet/sing/service/filemanager"
	"github.com/stretchr/testify/require"
)

// A restart receives a new, disconnected test TUN. No FD is obtained from Android.
type restartPlatform struct {
	*memoryPlatform
	opens int
}

func (p *restartPlatform) OpenInterface(*tun.Options, option.TunPlatformOptions) (tun.Tun, error) {
	p.opens++
	p.memoryPlatform = newMemory()
	return p.device, nil
}

func TestServicePolicyLifecycle(t *testing.T)    { testServiceLifecycle(t, false) }
func TestServiceSelectionLifecycle(t *testing.T) { testServiceLifecycle(t, true) }

func testServiceLifecycle(t *testing.T, selection bool) {
	store := appegress.LoopbackStore(t)
	p := &restartPlatform{memoryPlatform: newMemory()}
	peers := map[byte]*echoPeer{}
	registry := include.OutboundRegistry()
	// Only after the production parser has authenticated the endpoint tuples,
	// substitute actual local Snell listeners in the test constructor.
	outbound.Register[option.SnellOutboundOptions](registry, "snell", func(ctx context.Context, r adapter.Router, l log.ContextLogger, tag string, v option.SnellOutboundOptions) (adapter.Outbound, error) {
		id := map[string]byte{"v4": '4', "v6": '6', "ordinary": 'o'}[tag]
		require.NotZero(t, id)
		peers[id] = localPeer(t, id, &v)
		require.True(t, netip.MustParseAddr(v.Server).IsLoopback())
		return snell.NewOutbound(ctx, r, l, tag, v)
	})
	ctx, cancel := context.WithCancel(box.Context(context.Background(), include.InboundRegistry(), registry, include.EndpointRegistry(), include.DNSTransportRegistry(), include.ServiceRegistry(), include.CertificateProviderRegistry()))
	defer cancel()
	work := t.TempDir()
	if selection {
		data, err := store.SelectionJSON()
		require.NoError(t, err)
		require.NoError(t, store.Save([]byte(data)))
	}
	ctx = appegress.WithSelections(ctx, store)
	ctx = filemanager.WithDefault(ctx, work, work, os.Getuid(), os.Getgid())
	ctx = service.ContextWith[adapter.PlatformInterface](ctx, p)
	s := daemon.NewStartedService(daemon.ServiceOptions{Context: ctx, LogMaxLines: 8})
	defer s.Close()
	defer s.CloseService()

	const config = `{
      "log":{"disabled":true},
      "inbounds":[{"tag":"mem","type":"tun","auto_route":true,"mtu":1500,"address":["10.0.0.1/30","fd00::1/126"]}],
      "outbounds":[
        {"type":"snell","tag":"ordinary","version":6,"server":"192.0.2.3","server_port":443},
        {"type":"snell","tag":"v4","version":6,"server":"192.0.2.1","server_port":443},
        {"type":"snell","tag":"v6","version":6,"server":"2001:db8::1","server_port":443}],
      "dns":{"servers":[{"type":"udp","tag":"normal","server":"127.0.0.1","server_port":53,"detour":"ordinary"}],"final":"normal"},
      "route":{"rules":[{"action":"route","outbound":"ordinary"}],"final":"ordinary"}
    }`
	reload := func(raw string, options *daemon.OverrideOptions, want int) {
		t.Helper()
		require.NoError(t, s.StartOrReloadService(ctx, raw, options))
		require.NotNil(t, s.Instance())
		require.Equal(t, want, p.opens)
		if want == 2 || want == 3 {
			require.Empty(t, s.ActiveEgressDigest())
		} else {
			require.Equal(t, store.State(), s.ActiveEgressDigest())
		}
	}
	selectPeer := func(tag string, allowed bool) {
		t.Helper()
		_, err := s.SelectOutbound(ctx, &daemon.SelectOutboundRequest{GroupTag: "Protected", OutboundTag: tag})
		if allowed {
			require.NoError(t, err)
		} else {
			require.Error(t, err)
		}
	}
	verify := func(label string, id byte) {
		t.Helper()
		r := s.Instance().Box().Router()
		name := label + ".example"
		checkDNS := func(owner string, expected byte) {
			t.Helper()
			answer := exchange(t, r, owner, name, dns.TypeTXT)
			if expected == 0 {
				require.Equal(t, dns.RcodeNameError, answer.Rcode)
				return
			}
			require.Len(t, answer.Answer, 1)
			require.Equal(t, []string{string(expected)}, answer.Answer[0].(*dns.TXT).Txt)
		}
		checkDNS("app.control", 'o')
		prior := peers['o'].delivered.Load()
		for j, who := range []string{"app.first", "app.second", "absent"} {
			p.owner.Store(who)
			checkDNS(who, id)
			require.Equal(t, id, stream(t, r, who, name+":443", name))
			src := uint16(18430 + j)
			before := p.queries.Load()
			p.send(t, udpFrame(src, 8443, "203.0.113.2", []byte("protected")))
			if id != 0 {
				require.Equal(t, []byte{id}, p.reply(t, src))
			} else {
				require.Eventually(t, func() bool { return p.queries.Load() > before }, time.Second, time.Millisecond)
			}
		}
		require.Equal(t, prior, peers['o'].delivered.Load())
		p.owner.Store("app.control")
		p.send(t, udpFrame(18441, 8443, "203.0.113.2", []byte("ordinary")))
		require.Equal(t, []byte{'o'}, p.reply(t, 18441))
		require.Equal(t, prior+1, peers['o'].delivered.Load())
		t.Log(label, "TCP, UDP and DNS verified with an independent ordinary route")
	}

	reload(config, nil, 1)
	selectPeer("ordinary", false)
	verify("initial", '6')
	selectPeer("v4", true)
	verify("alternate", '4')

	// Keep the ordinary mock DNS service on port 53 while changing its address.
	unusable := "0.0.0.0"
	reload(strings.Replace(config, "127.0.0.1", unusable, 1), nil, 2)
	selectPeer("v6", false)
	verify("lost-dns", 0)
	reload(strings.ReplaceAll(config, `"server_port":443`, `"server_port":444`), nil, 3)
	verify("lost-peers", 0)

	require.Error(t, s.StartOrReloadService(ctx, config, &daemon.OverrideOptions{ExcludePackage: []string{"app.second"}}))
	require.Nil(t, s.Instance())
	require.Empty(t, s.ActiveEgressDigest())
	require.Equal(t, 3, p.opens)
	reload(strings.Replace(config, "2001:db8::1", "2001:db8::77", 1), nil, 4)
	selectPeer("v6", false)
	verify("only-four", '4')
	require.NoError(t, s.CloseService())
	require.Nil(t, s.Instance())
	require.Empty(t, s.ActiveEgressDigest())
	reload(config, &daemon.OverrideOptions{IncludePackage: []string{"app.first", "app.second"}}, 5)
	// Remember a previously approved selection, but never honor a stale tag
	// whose address has since moved outside the approved set.
	verify("recovered", '4')
	reload(strings.Replace(config, "192.0.2.1", "192.0.2.77", 1), nil, 6)
	selectPeer("v4", false)
	verify("stale-choice", '6')
	require.NoError(t, os.Remove(string(store)+"/policy"))
	require.NotEmpty(t, s.ActiveEgressDigest(), "receipt describes the loaded instance")
	require.Error(t, s.StartOrReloadService(ctx, config, nil))
	require.Empty(t, s.ActiveEgressDigest())
	require.Equal(t, 6, p.opens)
}
