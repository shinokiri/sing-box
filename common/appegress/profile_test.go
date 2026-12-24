package appegress

import (
	"testing"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/stretchr/testify/require"
)

func TestUnconditionalProfileAction(t *testing.T) {
	for _, action := range []option.RuleAction{
		{Action: C.RuleActionTypeReject},
		{Action: C.RuleActionTypeRoute, RouteOptions: option.RouteActionOptions{Outbound: option.OutboundReference{Tag: "direct"}}},
	} {
		p, o := fixture()
		o.Route = &option.RouteOptions{Rules: []option.Rule{{Type: C.RuleTypeDefault, DefaultOptions: option.DefaultRule{RuleAction: action}}}}
		o.DNS.Rules = []option.DNSRule{{Type: C.RuleTypeDefault, DefaultOptions: option.DefaultDNSRule{DNSRuleAction: option.DNSRuleAction{Action: C.RuleActionTypeReject}}}}
		require.NoError(t, p.selection().policy().install(&o))
		routes, queries := compileReal(t, &o)
		m := adapter.InboundContext{Network: "tcp", Destination: M.ParseSocksaddrHostPort("alpha.test", 443)}
		require.Equal(t, "reject", decision(routes, m))
		require.Equal(t, "predefined", decision(queries, adapter.InboundContext{Domain: "alpha.test", QueryType: 65}))
		if action.Action == C.RuleActionTypeRoute {
			m.ProcessInfo = &adapter.ConnectionOwner{UserId: 11400, PackageNames: []string{"app.other"}}
			require.Equal(t, "direct", decision(routes, m))
		}
	}
}

func TestAddingAppRetainsScopedDenyForUnknownOwners(t *testing.T) {
	p, o := fixture()
	o.Route = &option.RouteOptions{Rules: []option.Rule{{Type: C.RuleTypeDefault, DefaultOptions: option.DefaultRule{
		RawDefaultRule: option.RawDefaultRule{Domain: []string{"blocked.test"}, PackageName: []string{"app.first"}},
		RuleAction:     option.RuleAction{Action: C.RuleActionTypeReject}}}}}
	o.DNS.Rules = []option.DNSRule{{Type: C.RuleTypeDefault, DefaultOptions: option.DefaultDNSRule{
		RawDefaultDNSRule: option.RawDefaultDNSRule{Domain: []string{"blocked.test"}, PackageName: []string{"app.first"}},
		DNSRuleAction:     option.DNSRuleAction{Action: C.RuleActionTypeReject}}}}
	require.NoError(t, p.selection().policy().install(&o))
	routes, queries := compileReal(t, &o)
	for _, tc := range []struct {
		who        *adapter.ConnectionOwner
		route, dns string
	}{
		{nil, "reject", "predefined"},
		{&adapter.ConnectionOwner{UserId: 11001, PackageNames: []string{"app.first"}}, "reject", "predefined"},
		{&adapter.ConnectionOwner{UserId: 11002, PackageNames: []string{"app.second"}}, p.Group, dnsTag},
		{&adapter.ConnectionOwner{UserId: 12000, PackageNames: []string{"app.third"}}, "original", "original"},
		{&adapter.ConnectionOwner{UserId: 99004, PackageNames: []string{"isolated"}}, "reject", "predefined"},
		{&adapter.ConnectionOwner{UserId: 21001, PackageNames: []string{"other.sandbox"}}, "reject", "predefined"},
	} {
		m := adapter.InboundContext{ProcessInfo: tc.who, Network: "tcp", Destination: M.ParseSocksaddrHostPort("blocked.test", 443)}
		require.Equal(t, tc.route, decision(routes, m))
		require.Equal(t, tc.dns, decision(queries, adapter.InboundContext{ProcessInfo: tc.who, Domain: "blocked.test", QueryType: 65}))
	}
}
