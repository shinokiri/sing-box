package dns

import (
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/appegress"
	C "github.com/sagernet/sing-box/constant"
	R "github.com/sagernet/sing-box/route/rule"

	mDNS "github.com/miekg/dns"
)

// SampleQuestion only inspects the compiled question rules. Never issue a
// lookup or report a successful check when a response would be required.
func (r *Router) SampleQuestion(m adapter.InboundContext) string {
	r.rulesAccess.RLock()
	defer r.rulesAccess.RUnlock()
	if !r.started || r.closing {
		return "unavailable"
	}
	switch m.QueryType {
	case mDNS.TypeA:
		m.IPVersion = 4
	case mDNS.TypeAAAA:
		m.IPVersion = 6
	case mDNS.TypeHTTPS:
		m.IPVersion = 0
	default:
		return "unknown"
	}
	for _, rule := range r.rules {
		if rule.WithAddressLimit() || rule.Race() || rule.MatchResponseAnonymous() || len(rule.MatchResponseTags()) != 0 {
			return "unknown"
		}
		m.ResetRuleCache()
		if r.legacyDNSMode {
			if !rule.LegacyPreMatch(&m) {
				continue
			}
		} else if !rule.Match(&m) {
			continue
		}
		switch a := rule.Action().(type) {
		case *R.RuleActionPredefined:
			if a.Rcode == mDNS.RcodeNameError && len(a.Answer) == 0 {
				return "nxdomain"
			}
		case *R.RuleActionDNSRoute:
			t, ok := r.transport.Transport(a.Server)
			if !ok || t == nil {
				return "unknown"
			}
			if t.Type() == C.DNSTypeFakeIP && m.IPVersion != 0 {
				return "fakeip"
			}
			// Compile-time label reserved by the local app-egress router.
			if t.Type() == C.DNSTypeUDP && a.Server == appegress.ProtectedDNSTag {
				return "resolver"
			}
		}
		return "unknown"
	}
	return "unknown"
}
