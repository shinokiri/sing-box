package appegress

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/netip"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	R "github.com/sagernet/sing-box/route/rule"
	"github.com/sagernet/sing/common/json/badoption"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/stretchr/testify/require"
)

func fixture() (Policy, option.Options) {
	p := Policy{Schema: 1, Group: "Protected", Packages: []string{"app.first", "app.second"}, UIDs: []int32{11001, 11002},
		Relays: []string{pin("2001:db8::1", 443), pin("192.0.2.1", 443)}, Resolver: resolverPin("127.0.0.1", 53),
		Deny:        Names{Exact: []string{"deny.test"}, Keyword: []string{"blockedtoken"}, Suffix: []string{"noise.test"}},
		BlockUDP443: true, RequireName: true, RawExceptions: []string{"203.0.113.0/24"}}
	proxy := func(tag, address string) option.Outbound {
		x := &option.SnellOutboundOptions{}
		x.Server = address
		x.ServerPort = 443
		x.Version = 6
		return option.Outbound{Type: C.TypeSnell, Tag: tag, Options: x}
	}
	u := &option.RemoteDNSServerOptions{}
	u.Server = "127.0.0.1"
	u.Detour = option.OutboundReference{Tag: "ordinary"}
	o := option.Options{
		Inbounds: []option.Inbound{{Type: C.TypeTun, Options: &option.TunInboundOptions{AutoRoute: true}}},
		Outbounds: []option.Outbound{
			{Type: C.TypeDirect, Tag: "direct"}, proxy("v4", "192.0.2.1"), proxy("ordinary", "192.0.2.3"), proxy("v6", "2001:db8::1")},
		DNS: &option.DNSOptions{RawDNSOptions: option.RawDNSOptions{Servers: []option.DNSServerOptions{
			{Type: C.DNSTypeUDP, Tag: "regular", Options: u}, {Type: C.DNSTypeFakeIP, Tag: "virtual", Options: &option.FakeIPDNSServerOptions{}},
		}}},
	}
	return p, o
}

func load(t *testing.T, p Policy, o *option.Options) {
	t.Helper()
	b, err := json.Marshal(p)
	require.NoError(t, err)
	require.NoError(t, applyEncoded(o, base64.RawURLEncoding.EncodeToString(b)))
}

func TestRemoteDNSPin(t *testing.T) {
	for _, addr := range []string{"127.0.0.1", "::1"} {
		require.Empty(t, pin(addr, 53))
		require.True(t, validPin(resolverPin(addr, 53)))
		require.NotEqual(t, resolverPin(addr, 53), resolverPin(addr, 5300))
	}
	for _, addr := range []string{"::", "0.0.0.0", "localhost", "::ffff:127.0.0.1", "169.254.169.254", "ff02::1"} {
		require.Empty(t, resolverPin(addr, 53))
	}
	p, o := fixture()
	raw := o.DNS.Servers[0].Options.(*option.RemoteDNSServerOptions)
	raw.Detour = option.OutboundReference{Tag: "direct"}
	load(t, p, &o)
	resolved := o.DNS.Servers[2].Options.(*option.RemoteDNSServerOptions)
	require.Equal(t, "127.0.0.1", resolved.Server)
	require.Equal(t, option.OutboundReference{Tag: p.Group}, resolved.Detour)
	require.Equal(t, option.OutboundReference{Tag: "direct"}, raw.Detour)
}
func TestSplit(t *testing.T) {
	p, o := fixture()
	load(t, p, &o)
	require.Equal(t, "direct", o.Outbounds[0].Tag)
	require.Len(t, o.Outbounds, 5)
	group := o.Outbounds[4].Options.(*option.SelectorOutboundOptions)
	require.Equal(t, []option.OutboundReference{{Tag: "v6"}, {Tag: "v4"}}, group.Outbounds)
	require.True(t, group.InterruptExistConnections)
	require.Equal(t, option.OutboundReference{Tag: "v6"}, group.Default)
	require.Equal(t, option.OutboundReference{Tag: p.Group}, o.DNS.Servers[2].Options.(*option.RemoteDNSServerOptions).Detour)
	require.Equal(t, option.OutboundReference{Tag: "ordinary"}, o.DNS.Servers[0].Options.(*option.RemoteDNSServerOptions).Detour)
	require.Error(t, p.install(&o), "duplicate injection must fail")
}

func TestInvalid(t *testing.T) {
	for _, bad := range []string{"", "garbage", "e30", "bnVsbA", "eyJzY2hlbWEiOjF9", "e317fQ"} {
		_, o := fixture()
		require.Error(t, applyEncoded(&o, bad))
	}
	for _, mutate := range []func(*Policy, *option.Options){
		func(p *Policy, o *option.Options) { p.Packages = nil },
		func(p *Policy, o *option.Options) { p.Packages[0] = ".*" },
		func(p *Policy, o *option.Options) { p.Relays[1] = p.Relays[0] },
		func(p *Policy, o *option.Options) { p.RawExceptions = []string{"0.0.0.0/0"} },
		func(p *Policy, o *option.Options) { o.Inbounds = nil },
		func(p *Policy, o *option.Options) {
			o.Inbounds[0].Options.(*option.TunInboundOptions).ExcludePackage = p.Packages
		},
		func(p *Policy, o *option.Options) {
			o.Inbounds[0].Options.(*option.TunInboundOptions).IncludePackage = []string{"app.first"}
		},
		func(p *Policy, o *option.Options) {
			o.Inbounds[0].Options.(*option.TunInboundOptions).DNSMode = "disabled"
		},
		func(p *Policy, o *option.Options) {
			o.Inbounds[0].Options.(*option.TunInboundOptions).RouteExcludeAddress = badoption.Listable[netip.Prefix]{netip.MustParsePrefix("::/0")}
		},
		func(p *Policy, o *option.Options) { o.Outbounds[0].Tag = p.Group },
		func(p *Policy, o *option.Options) { o.Outbounds = append(o.Outbounds, o.Outbounds[1]) },
		func(p *Policy, o *option.Options) { o.DNS.Servers[0].Tag = dnsTag },
	} {
		p, o := fixture()
		mutate(&p, &o)
		require.Error(t, p.install(&o))
	}
}

func TestNoUsablePath(t *testing.T) {
	for _, mutate := range []func(*option.Options){
		func(o *option.Options) { o.Outbounds = o.Outbounds[:1] },
		func(o *option.Options) { o.DNS.Servers = o.DNS.Servers[1:] },
		func(o *option.Options) {
			for _, i := range []int{1, 3} {
				o.Outbounds[i].Options.(*option.SnellOutboundOptions).Detour = option.OutboundReference{Tag: "direct"}
			}
		},
		func(o *option.Options) {
			for _, i := range []int{1, 3} {
				o.Outbounds[i].Options.(*option.SnellOutboundOptions).ServerPort++
			}
		},
		func(o *option.Options) {
			for _, i := range []int{1, 3} {
				o.Outbounds[i].Options.(*option.SnellOutboundOptions).Server = "other.test"
			}
		},
	} {
		p, o := fixture()
		mutate(&o)
		load(t, p, &o)
		require.Len(t, o.Route.Rules, 1)
		require.Equal(t, C.RuleActionTypeReject, o.Route.Rules[0].DefaultOptions.Action)
		require.Equal(t, C.RuleActionTypePredefined, o.DNS.Rules[0].DefaultOptions.Action)
	}
}

func compileReal(t *testing.T, o *option.Options) (routes, dns []adapter.Rule) {
	t.Helper()
	ctx := context.Background()
	logger := log.NewNOPFactory().NewLogger("app-egress")
	keep := func(item adapter.Rule) {
		require.NoError(t, item.Start())
		t.Cleanup(func() { _ = item.Close() })
	}
	for _, spec := range o.Route.Rules {
		require.NoError(t, R.ValidateNoNestedRuleActions(spec))
		item, err := R.NewRule(ctx, logger, spec, true)
		require.NoError(t, err)
		keep(item)
		routes = append(routes, item)
	}
	for _, spec := range o.DNS.Rules {
		item, err := R.NewDNSRule(ctx, logger, spec, true, false)
		require.NoError(t, err)
		keep(item)
		dns = append(dns, item)
	}
	return
}

func decision(rules []adapter.Rule, metadata adapter.InboundContext) string {
	for _, rule := range rules {
		metadata.ResetRuleCache()
		if !rule.Match(&metadata) {
			continue
		}
		switch action := rule.Action().(type) {
		case *R.RuleActionSniff:
			continue
		case *R.RuleActionRoute:
			return action.Outbound
		case *R.RuleActionDNSRoute:
			return action.Server
		default:
			return action.Type()
		}
	}
	return "original"
}

func TestOwnerMatrix(t *testing.T) {
	p, o := fixture()
	load(t, p, &o)
	routes, dns := compileReal(t, &o)
	owner := func(uid int32, pkgs ...string) *adapter.ConnectionOwner {
		return &adapter.ConnectionOwner{UserId: uid, PackageNames: pkgs}
	}
	for _, test := range []struct {
		label string
		who   *adapter.ConnectionOwner
		guard bool
	}{
		{"target", owner(11001, "app.first"), true}, {"target2", owner(11002, "app.second"), true},
		{"wrongUID", owner(12000, "app.first"), true}, {"mixed", owner(12000, "other.app", "app.second"), true},
		{"uidOnly", owner(11001, "other.app"), true}, {"noPkg", owner(12345), true},
		{"missing", nil, true}, {"netd", owner(1051, "unknown"), true}, {"blank", owner(10045, ""), true},
		{"invalid", owner(-1, "app.some"), true}, {"isolated", owner(99999, "system.process"), true},
		{"sandbox1", owner(21001, "sandbox"), true}, {"sandbox2", owner(21002, "other"), true},
		{"ordinarySandbox", owner(21111, "app.other"), false},
		{"ordinary", owner(11111, "app.some"), false}, {"ordinaryShared", owner(11222, "other.app", "app.some"), false},
	} {
		t.Run(test.label, func(t *testing.T) {
			for _, v := range []struct {
				net, host string
				port      uint16
				want      string
			}{
				{"tcp", "chat.test", 443, p.Group}, {"udp", "foo.test", 8443, p.Group},
				{"udp", "foo.test", 443, "reject"}, {"udp", "10.0.0.1", 53, "hijack-dns"},
				{"tcp", "deny.test", 443, "reject"}, {"tcp", "x.noise.test", 443, "reject"},
				{"udp", "xblockedtoken.test", 80, "reject"}, {"tcp", "203.0.113.7", 443, p.Group},
				{"tcp", "8.8.8.8", 443, "reject"}, {"udp", "10.0.0.7", 8443, "reject"},
				{"tcp", "fd00::9", 80, "reject"}, {"udp", "fe80::1", 80, "reject"},
			} {
				want := v.want
				if !test.guard {
					want = "original"
				}
				m := adapter.InboundContext{Network: v.net, Destination: M.ParseSocksaddrHostPort(v.host, v.port), ProcessInfo: test.who}
				require.Equal(t, want, decision(routes, m), "%s %s", v.net, v.host)
			}
			for _, q := range []struct {
				host string
				kind uint16
				want string
			}{
				{"app.test", 1, "virtual"}, {"app.test", 28, "virtual"}, {"app.test", 65, dnsTag},
				{"deny.test", 1, "predefined"}, {"x.noise.test", 28, "predefined"},
				{"private", 1, "predefined"}, {"blockedtoken.test", 65, "predefined"},
			} {
				want := q.want
				if !test.guard {
					want = "original"
				}
				require.Equal(t, want, decision(dns, adapter.InboundContext{Domain: q.host, QueryType: q.kind, ProcessInfo: test.who}), q.host)
			}
		})
	}
}

func applyEncoded(o *option.Options, encoded string) error {
	raw, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		return invalid
	}
	policy, err := parsePolicy(raw)
	if err != nil {
		return err
	}
	return policy.install(o)
}
