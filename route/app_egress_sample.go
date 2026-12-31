package route

import (
	"github.com/sagernet/sing-box/adapter"
	R "github.com/sagernet/sing-box/route/rule"
)

// SampleSelected checks membership in both sets. Android must separately verify the UID/package
// pair, because the policy records two sets, not an authoritative mapping.
func (r *Router) SampleSelected(owner *adapter.ConnectionOwner) bool {
	g := r.appGuard
	return g != nil && g.Ready && g.Scope != nil && owner != nil &&
		len(owner.PackageNames) == 1 && g.Scope.UIDs[owner.UserId] && g.Scope.Packages[owner.PackageNames[0]]
}

// SampleRoute tests already available name metadata, without sniffing, dialing,
// or consuming a reject action. The selected leaf must pass the live exit check.
func (r *Router) SampleRoute(m adapter.InboundContext) string {
	if !r.SampleSelected(m.ProcessInfo) || !r.protected(&m) {
		return "unavailable"
	}
	for _, rule := range r.rules {
		m.ResetRuleCache()
		if !rule.Match(&m) {
			continue
		}
		switch a := rule.Action().(type) {
		case *R.RuleActionSniff:
			// Only for the explicit already-known-name cases.
			if m.Domain == "" && m.Destination.Fqdn == "" {
				return "unknown"
			}
			continue
		case *R.RuleActionReject:
			return "refuse"
		case *R.RuleActionRoute:
			if a.Outbound != r.appGuard.Group {
				return "other"
			}
			o, ok := r.outbound.Outbound(a.Outbound)
			if !ok || o == nil {
				return "unknown"
			}
			path, err := resolveOutbound(o, &m)
			if err != nil || !r.acceptsExit(&m, path) {
				return "other"
			}
			return "relay"
		default:
			return "unknown"
		}
	}
	return "unknown"
}
