package appegress

import (
	mDNS "github.com/miekg/dns"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json/badoption"
	"net/netip"
	"time"
)

func (p *Policy) compile(scope *option.AppScope, ready bool, fake string, profile *option.Options) ([]option.Rule, []option.DNSRule, error) {
	var routes []option.Rule
	var dns []option.DNSRule
	add := func(match option.RawDefaultRule, action option.RuleAction) {
		match.AppScope = scope
		routes = append(routes, option.Rule{Type: C.RuleTypeDefault, DefaultOptions: option.DefaultRule{RawDefaultRule: match, RuleAction: action}})
	}
	addDNS := func(match option.RawDefaultDNSRule, action option.DNSRuleAction) {
		match.AppScope = scope
		dns = append(dns, option.DNSRule{Type: C.RuleTypeDefault, DefaultOptions: option.DefaultDNSRule{RawDefaultDNSRule: match, DNSRuleAction: action}})
	}
	reject := option.RuleAction{Action: C.RuleActionTypeReject, RejectOptions: option.RejectActionOptions{Method: C.RuleActionRejectMethodDefault, NoDrop: true}}
	code := option.DNSRCode(mDNS.RcodeNameError)
	negative := option.DNSRuleAction{Action: C.RuleActionTypePredefined, PredefinedOptions: option.DNSRouteActionPredefined{Rcode: &code}}
	if !ready {
		add(option.RawDefaultRule{}, reject)
		addDNS(option.RawDefaultDNSRule{}, negative)
		return routes, dns, nil
	}
	add(option.RawDefaultRule{Port: []uint16{53}}, option.RuleAction{Action: C.RuleActionTypeHijackDNS})
	if p.BlockUDP443 {
		add(option.RawDefaultRule{Network: []string{"udp"}, Port: []uint16{443}}, reject)
	}
	add(option.RawDefaultRule{IPIsPrivate: true}, reject)
	// Block before and after sniffing. A denied destination must not be
	// made accessible through a different name or discovered too late.
	var inherited []option.Rule
	if p.Schema == 2 && profile != nil {
		inherited, dns = profileRestrictions(profile, scope, reject, negative)
	}
	denyNames := func() {
		routes = append(routes, inherited...)
		if len(p.Deny.Exact) > 0 {
			add(option.RawDefaultRule{Domain: p.Deny.Exact}, reject)
		}
		if len(p.Deny.Suffix) > 0 {
			add(option.RawDefaultRule{DomainSuffix: p.Deny.Suffix}, reject)
		}
		if len(p.Deny.Keyword) > 0 {
			add(option.RawDefaultRule{DomainKeyword: p.Deny.Keyword}, reject)
		}
	}
	denyNames()
	if p.RequireName {
		// Inversion applies to one condition at a time, never to the app scope.
		sub := func(m option.RawDefaultRule) option.Rule {
			return option.Rule{Type: C.RuleTypeDefault, DefaultOptions: option.DefaultRule{RawDefaultRule: m}}
		}
		parts := []option.Rule{sub(option.RawDefaultRule{AppScope: scope}),
			sub(option.RawDefaultRule{DomainRegex: []string{"^.+$"}, Invert: true})}
		if len(p.RawExceptions) > 0 {
			var prefixes []*badoption.Prefixable
			for _, cidr := range p.RawExceptions {
				prefix, err := netip.ParsePrefix(cidr)
				if err != nil || prefix.Bits() == 0 || prefix.Masked() != prefix {
					return nil, nil, invalid
				}
				converted := badoption.Prefixable(prefix)
				prefixes = append(prefixes, &converted)
			}
			parts = append(parts, sub(option.RawDefaultRule{IPCIDR: prefixes, Invert: true}))
		}
		routes = append(routes, option.Rule{Type: C.RuleTypeLogical, LogicalOptions: option.LogicalRule{
			RawLogicalRule: option.RawLogicalRule{Mode: C.LogicalTypeAnd, Rules: parts}, RuleAction: reject}})
	}
	add(option.RawDefaultRule{}, option.RuleAction{Action: C.RuleActionTypeSniff,
		SniffOptions: option.RouteActionSniff{Sniffer: []string{"http", "tls"}, Timeout: badoption.Duration(500 * time.Millisecond)}})
	denyNames()
	add(option.RawDefaultRule{}, option.RuleAction{Action: C.RuleActionTypeRoute, RouteOptions: option.RouteActionOptions{Outbound: option.OutboundReference{Tag: p.Group}}})

	if len(p.Deny.Exact) > 0 {
		addDNS(option.RawDefaultDNSRule{Domain: p.Deny.Exact}, negative)
	}
	if len(p.Deny.Suffix) > 0 {
		addDNS(option.RawDefaultDNSRule{DomainSuffix: p.Deny.Suffix}, negative)
	}
	if len(p.Deny.Keyword) > 0 {
		addDNS(option.RawDefaultDNSRule{DomainKeyword: p.Deny.Keyword}, negative)
	}
	addDNS(option.RawDefaultDNSRule{DomainRegex: []string{"^[^.]+$"}}, negative)
	if fake != "" {
		addDNS(option.RawDefaultDNSRule{QueryType: []option.DNSQueryType{option.DNSQueryType(mDNS.TypeA), option.DNSQueryType(mDNS.TypeAAAA)}}, option.DNSRuleAction{
			Action: C.RuleActionTypeRoute, RouteOptions: option.DNSRouteActionOptions{Server: fake}})
	}
	addDNS(option.RawDefaultDNSRule{}, option.DNSRuleAction{Action: C.RuleActionTypeRoute,
		RouteOptions: option.DNSRouteActionOptions{Server: dnsTag}})
	return routes, dns, nil
}
