package appegress

import (
	"reflect"
	"slices"

	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
)

// The profile remains the only source for user blocks. Project restrictive
// actions into the protected branch at each load. Never copy a profile's
// resolve, bypass, override or detour action into that branch. Unrecognized
// applications continue through the original rules only if their attribution
// is positive and outside the selected set.
func profileRestrictions(o *option.Options, scope *option.AppScope, reject option.RuleAction, negative option.DNSRuleAction) ([]option.Rule, []option.DNSRule) {
	var routes []option.Rule
	var dns []option.DNSRule
	direct := make(map[string]bool)
	for _, out := range o.Outbounds {
		if out.Type == C.TypeDirect || out.Type == C.TypeBlock {
			direct[out.Tag] = true
		}
	}

	apps := option.Rule{Type: C.RuleTypeDefault, DefaultOptions: option.DefaultRule{
		RawDefaultRule: option.RawDefaultRule{AppScope: scope}}}
	dnsApps := option.DNSRule{Type: C.RuleTypeDefault, DefaultOptions: option.DefaultDNSRule{
		RawDefaultDNSRule: option.RawDefaultDNSRule{AppScope: scope}}}
	denyDNS := func(condition option.DNSRule) {
		if condition.Type == C.RuleTypeDefault && !condition.IsValid() {
			only := dnsApps
			only.DefaultOptions.DNSRuleAction = negative
			dns = append(dns, only)
			return
		}
		dns = append(dns, option.DNSRule{Type: C.RuleTypeLogical, LogicalOptions: option.LogicalDNSRule{
			RawLogicalDNSRule: option.RawLogicalDNSRule{Mode: C.LogicalTypeAnd, Rules: []option.DNSRule{dnsApps, condition}},
			DNSRuleAction:     negative}})
	}
	for _, rule := range o.Route.Rules {
		action := rule.DefaultOptions.RuleAction
		if rule.Type == C.RuleTypeLogical {
			action = rule.LogicalOptions.RuleAction
		}
		if action.Action != C.RuleActionTypeReject && action.Action != C.RuleActionTypeBypass &&
			!(action.Action == C.RuleActionTypeRoute && direct[action.RouteOptions.Outbound.Tag]) {
			continue
		}
		condition := routeCondition(scope, rule)
		if condition.Type == C.RuleTypeDefault && !condition.IsValid() {
			only := apps
			only.DefaultOptions.RuleAction = reject
			routes = append(routes, only)
			continue
		}
		routes = append(routes, option.Rule{Type: C.RuleTypeLogical, LogicalOptions: option.LogicalRule{
			RawLogicalRule: option.RawLogicalRule{Mode: C.LogicalTypeAnd, Rules: []option.Rule{apps, condition}}, RuleAction: reject}})
		// A plain domain-only direct exception must not first send a query
		// to the normal resolver. Port/IP-qualified rules are not DNS rules.
		if rule.Type == C.RuleTypeDefault {
			m := rule.DefaultOptions.RawDefaultRule
			domains := option.RawDefaultRule{Domain: m.Domain, DomainKeyword: m.DomainKeyword, DomainSuffix: m.DomainSuffix, DomainRegex: m.DomainRegex}
			if len(m.Domain)+len(m.DomainKeyword)+len(m.DomainSuffix)+len(m.DomainRegex) > 0 && reflect.DeepEqual(m, domains) {
				denyDNS(option.DNSRule{Type: C.RuleTypeDefault, DefaultOptions: option.DefaultDNSRule{RawDefaultDNSRule: option.RawDefaultDNSRule{
					Domain: m.Domain, DomainKeyword: m.DomainKeyword, DomainSuffix: m.DomainSuffix, DomainRegex: m.DomainRegex}}})
			}
		}
	}
	for _, rule := range o.DNS.Rules {
		a := rule.DefaultOptions.DNSRuleAction
		if rule.Type == C.RuleTypeLogical {
			a = rule.LogicalOptions.DNSRuleAction
		}
		if a.Action == C.RuleActionTypeReject || a.Action == C.RuleActionTypePredefined &&
			(len(a.PredefinedOptions.Answer) == 0 || a.PredefinedOptions.Rcode != nil && *a.PredefinedOptions.Rcode != 0) {
			denyDNS(dnsCondition(scope, rule))
		}
	}
	return routes, dns
}

// Preserve attribution for a scoped deny even when another app is added
// to the local selection. Unknown owners are subject to each matching deny.
func denyScope(scope *option.AppScope, names []string) *option.AppScope {
	if len(names) == 0 {
		return nil
	}
	var named map[string]bool
	for _, name := range names {
		if scope.Packages[name] {
			if named == nil {
				named = make(map[string]bool)
			}
			named[name] = true
		}
	}
	if len(named) == 0 {
		return nil
	}
	if len(named) == len(scope.Packages) {
		return scope
	}
	subset := *scope
	subset.Named = named
	return &subset
}

func routeCondition(scope *option.AppScope, r option.Rule) option.Rule {
	if r.Type == C.RuleTypeLogical {
		r.LogicalOptions.RuleAction = option.RuleAction{}
		r.LogicalOptions.Rules = slices.Clone(r.LogicalOptions.Rules)
		for i, sub := range r.LogicalOptions.Rules {
			r.LogicalOptions.Rules[i] = routeCondition(scope, sub)
		}
	} else {
		r.DefaultOptions.RuleAction = option.RuleAction{}
		if selected := denyScope(scope, r.DefaultOptions.PackageName); !r.DefaultOptions.Invert && selected != nil {
			r.DefaultOptions.AppScope = selected
			r.DefaultOptions.PackageName = nil
		}
	}
	return r
}

func dnsCondition(scope *option.AppScope, r option.DNSRule) option.DNSRule {
	if r.Type == C.RuleTypeLogical {
		r.LogicalOptions.DNSRuleAction = option.DNSRuleAction{}
		r.LogicalOptions.Rules = slices.Clone(r.LogicalOptions.Rules)
		for i, sub := range r.LogicalOptions.Rules {
			r.LogicalOptions.Rules[i] = dnsCondition(scope, sub)
		}
	} else {
		r.DefaultOptions.DNSRuleAction = option.DNSRuleAction{}
		if selected := denyScope(scope, r.DefaultOptions.PackageName); !r.DefaultOptions.Invert && selected != nil {
			r.DefaultOptions.AppScope = selected
			r.DefaultOptions.PackageName = nil
		}
	}
	return r
}
