package appegress

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/stretchr/testify/require"
)

func TestLocalChoicesRoundTrip(t *testing.T) {
	s := Store(t.TempDir() + "/preferences")
	s.Initialize()
	require.Equal(t, "ordinary", s.State())
	blank, err := s.SelectionJSON()
	require.NoError(t, err)
	require.JSONEq(t, `{"schema":2,"packages":[],"uids":[],"snell_pins":[],"group":"App protection"}`, blank)
	source := fixtureData(t)
	require.NoError(t, s.Save(source))
	s.Initialize()
	require.Equal(t, fingerprint(source), s.State())
	prev, err := s.SelectionJSON()
	require.NoError(t, err)
	p, o := fixture()
	want, err := json.Marshal(p.selection())
	require.NoError(t, err)
	require.JSONEq(t, string(want), prev)
	require.NotContains(t, prev, "deny")
	require.NotContains(t, prev, "resolver")
	require.NotContains(t, prev, "192.0.2.")
	ctx := WithSelections(context.Background(), s)
	d, err := Apply(ctx, &o)
	require.NoError(t, err)
	require.True(t, o.Route.AppGuard.Ready)
	require.Equal(t, fingerprint(source), d)
	require.Equal(t, []string{"v6", "v4"}, o.Route.AppGuard.Allowed)
	require.NoError(t, s.Pause())
	require.Equal(t, "ordinary", s.State())
	saved, err := s.SelectionJSON()
	require.NoError(t, err)
	require.Equal(t, prev, saved)
	_, o = fixture()
	d, err = Apply(ctx, &o)
	require.NoError(t, err)
	require.Empty(t, d)
	require.Nil(t, o.Route)
	require.NoError(t, s.Save(want))
	require.Equal(t, fingerprint(want), s.State())
	_, o = fixture()
	changed := p.selection()
	changed.Packages = []string{"app.third"}
	changed.UIDs = []int32{11222}
	changed.Relays = []string{pin("192.0.2.3", 443)}
	raw, err := json.Marshal(changed)
	require.NoError(t, err)
	require.NoError(t, CheckSelection(&o, raw))
	require.NoError(t, s.Save(raw))
	_, o = fixture()
	d, err = Apply(ctx, &o)
	require.NoError(t, err)
	require.Equal(t, fingerprint(raw), d)
	require.Equal(t, []string{"ordinary"}, o.Route.AppGuard.Allowed)
	require.False(t, o.Route.AppGuard.Scope.Protects(11001, []string{"app.first"}))
	require.True(t, o.Route.AppGuard.Scope.Protects(11222, []string{"app.third"}))
	require.NoError(t, os.Remove(s.path("mode")))
	s.Initialize()
	require.Equal(t, "locked", s.State())
	require.Error(t, s.Pause())
	_, err = s.SelectionJSON()
	require.Error(t, err)
}

func TestStrictSelection(t *testing.T) {
	p, o := fixture()
	b, err := json.Marshal(p.selection())
	require.NoError(t, err)
	for _, data := range []string{
		string(fixtureData(t)), string(b) + " {}",
		strings.Replace(string(b), "{", `{"group":"other",`, 1),
		strings.Replace(string(b), "{", `{"deny":{},`, 1),
		strings.Replace(string(b), "[11001,11002]", "[]", 1),
		strings.Replace(string(b), "[11001,11002]", "[11001,11002,11003]", 1),
		strings.Replace(string(b), "app.first", "app.second", 1),
		strings.Replace(string(b), "app.first", "@bad", 1),
		strings.Replace(string(b), p.Relays[0], p.Relays[1], 1),
	} {
		require.Error(t, CheckSelection(&o, []byte(data)))
	}
	require.Nil(t, o.Route)
	require.NoError(t, CheckSelection(&o, b))
}

func TestRelayPickerAndProfileChanges(t *testing.T) {
	p, o := fixture()
	options, err := Choices(&o)
	require.NoError(t, err)
	var all []Candidate
	require.NoError(t, json.Unmarshal([]byte(options), &all))
	require.Equal(t, []Candidate{{"v4", p.Relays[1]}, {"ordinary", pin("192.0.2.3", 443)}, {"v6", p.Relays[0]}}, all)
	o.Outbounds[2].Options.(*option.SnellOutboundOptions).Detour = option.OutboundReference{Tag: "v4"}
	o.Outbounds[1].Options.(*option.SnellOutboundOptions).Server = "node.test"
	o.Outbounds[3].Tag = "renamed"
	options, err = Choices(&o)
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal([]byte(options), &all))
	require.Equal(t, []Candidate{{"renamed", p.Relays[0]}}, all)
	raw, err := json.Marshal(p.selection())
	require.NoError(t, err)
	d := o.DNS.Servers[0].Options.(*option.RemoteDNSServerOptions)
	d.Server = "192.0.2.13"
	d.Detour = option.OutboundReference{Tag: "direct"}
	require.NoError(t, CheckSelection(&o, raw))
	require.Equal(t, []string{"renamed"}, o.Route.AppGuard.Allowed)
	upstream := o.DNS.Servers[2].Options.(*option.RemoteDNSServerOptions)
	require.Equal(t, d.Server, upstream.Server)
	require.Equal(t, option.OutboundReference{Tag: p.Group}, upstream.Detour)
	require.Equal(t, option.OutboundReference{Tag: "direct"}, d.Detour)
	for _, mutate := range []func(*option.Options){
		func(o *option.Options) { o.DNS.Final = "virtual" },
		func(o *option.Options) { o.Outbounds = o.Outbounds[:1] },
		func(o *option.Options) { o.DNS = nil },
		func(o *option.Options) {
			o.DNS.Servers[0].Options.(*option.RemoteDNSServerOptions).Server = "host.test"
		},
	} {
		_, o = fixture()
		mutate(&o)
		require.Error(t, CheckSelection(&o, raw))
		require.False(t, o.Route.AppGuard.Ready)
		require.Equal(t, C.RuleActionTypeReject, o.Route.Rules[0].DefaultOptions.Action)
		require.Equal(t, C.RuleActionTypePredefined, o.DNS.Rules[0].DefaultOptions.Action)
	}
	_, o = fixture()
	o.Outbounds = append(o.Outbounds, o.Outbounds[1])
	_, err = Choices(&o)
	require.Error(t, err)
	require.Error(t, CheckSelection(&o, raw))
}

func TestOutboundReferencesStayScoped(t *testing.T) {
	p, o := fixture()
	var detour option.OutboundReference
	require.NoError(t, json.Unmarshal([]byte(`{"tag":"wg","peer":"backup"}`), &detour))
	o.Outbounds[1].Options.(*option.SnellOutboundOptions).Detour = detour
	resolver := o.DNS.Servers[0].Options.(*option.RemoteDNSServerOptions)
	resolver.Detour = detour
	options, err := Choices(&o)
	require.NoError(t, err)
	var choices []Candidate
	require.NoError(t, json.Unmarshal([]byte(options), &choices))
	require.Equal(t, []Candidate{{"ordinary", pin("192.0.2.3", 443)}, {"v6", p.Relays[0]}}, choices)
	raw, err := json.Marshal(p.selection())
	require.NoError(t, err)
	require.NoError(t, CheckSelection(&o, raw))
	require.Equal(t, []string{"v6"}, o.Route.AppGuard.Allowed)
	group := o.Outbounds[len(o.Outbounds)-1].Options.(*option.SelectorOutboundOptions)
	require.Equal(t, []option.OutboundReference{{Tag: "v6"}}, group.Outbounds)
	protected := o.DNS.Servers[2].Options.(*option.RemoteDNSServerOptions)
	require.Equal(t, option.OutboundReference{Tag: p.Group}, protected.Detour)
	require.Equal(t, detour, resolver.Detour)

	_, o = fixture()
	for _, i := range []int{1, 3} {
		o.Outbounds[i].Options.(*option.SnellOutboundOptions).Detour = detour
	}
	require.Error(t, CheckSelection(&o, raw))
	require.False(t, o.Route.AppGuard.Ready)
	require.Equal(t, C.RuleActionTypeReject, o.Route.Rules[0].DefaultOptions.Action)
}

func TestProfileEditsAreAuthoritative(t *testing.T) {
	store := LoopbackStore(t)
	owner := &adapter.ConnectionOwner{UserId: 11001, PackageNames: []string{"app.first"}}
	other := &adapter.ConnectionOwner{UserId: 11221, PackageNames: []string{"app.other"}}
	for _, name := range []string{"one.test", "two.test"} {
		p, o := fixture()
		o.Route = &option.RouteOptions{Rules: []option.Rule{
			{Type: C.RuleTypeDefault, DefaultOptions: option.DefaultRule{
				RawDefaultRule: option.RawDefaultRule{DomainSuffix: []string{name}, PackageName: p.Packages}, RuleAction: option.RuleAction{Action: C.RuleActionTypeReject}}},
			{Type: C.RuleTypeDefault, DefaultOptions: option.DefaultRule{
				RawDefaultRule: option.RawDefaultRule{Domain: []string{"direct.test"}}, RuleAction: option.RuleAction{Action: C.RuleActionTypeRoute, RouteOptions: option.RouteActionOptions{Outbound: option.OutboundReference{Tag: "direct"}}}}},
		}}
		o.DNS.Rules = []option.DNSRule{{Type: C.RuleTypeDefault, DefaultOptions: option.DefaultDNSRule{
			RawDefaultDNSRule: option.RawDefaultDNSRule{DomainSuffix: []string{name}, PackageName: p.Packages}, DNSRuleAction: option.DNSRuleAction{Action: C.RuleActionTypeReject}}}}
		_, err := Apply(WithSelections(context.Background(), store), &o)
		require.NoError(t, err)
		routes, dns := compileReal(t, &o)
		for _, host := range []string{"one.test", "two.test", "deny.test", "direct.test"} {
			for _, who := range []*adapter.ConnectionOwner{owner, nil, other} {
				want, query := p.Group, dnsTag
				if host == name || host == "direct.test" {
					want, query = "reject", "predefined"
				}
				if who == other {
					want, query = "original", "original"
					if host == "direct.test" {
						want = "direct"
					}
				}
				m := adapter.InboundContext{Network: "tcp", ProcessInfo: who, Destination: M.ParseSocksaddrHostPort(host, 443)}
				require.Equal(t, want, decision(routes, m), host)
				require.Equal(t, query, decision(dns, adapter.InboundContext{Domain: host, QueryType: 65, ProcessInfo: who}), host)
			}
		}
	}
}
