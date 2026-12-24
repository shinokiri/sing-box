package route

import (
	"errors"
	"slices"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
)

var errUnexpectedExit = errors.New("app protection: unexpected outbound")

func (r *Router) protected(m *adapter.InboundContext) bool {
	if r.appGuard == nil {
		return false
	}
	p := m.ProcessInfo
	return p == nil || r.appGuard.Scope.Protects(p.UserId, p.PackageNames)
}

// Check the resolved leaf immediately before handing over the connection.
// A selector name by itself is not evidence of where a packet will go.
func (r *Router) acceptsExit(m *adapter.InboundContext, chain []adapter.Outbound) bool {
	if !r.protected(m) {
		return true
	}
	g := r.appGuard
	return g.Ready && len(chain) == 2 && chain[0] != nil && chain[1] != nil &&
		chain[0].Type() == C.TypeSelector && chain[0].Tag() == g.Group &&
		chain[1].Type() == C.TypeSnell && slices.Contains(g.Allowed, chain[1].Tag())
}
