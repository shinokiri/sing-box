package route

import (
	"testing"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	"github.com/stretchr/testify/require"
)

type guardExit struct {
	adapter.Outbound
	kind, tag string
}

func (g guardExit) Type() string { return g.kind }
func (g guardExit) Tag() string  { return g.tag }

func TestAppGuardResolvedChain(t *testing.T) {
	g := &option.AppGuard{Scope: &option.AppScope{UIDs: map[int32]bool{11111: true}, Packages: map[string]bool{"app.selected": true}}, Group: "permitted", Allowed: []string{"v6", "v4"}, Ready: true}
	r := &Router{appGuard: g}
	group := guardExit{kind: C.TypeSelector, tag: "permitted"}
	node := guardExit{kind: C.TypeSnell, tag: "v6"}
	for _, who := range []*adapter.ConnectionOwner{nil, {UserId: 11111, PackageNames: []string{"other.app"}}, {UserId: 12345, PackageNames: []string{"app.selected"}}, {UserId: 21111, PackageNames: []string{"sandbox"}}} {
		m := &adapter.InboundContext{ProcessInfo: who}
		for _, invalid := range [][]adapter.Outbound{nil, {node}, {group}, {nil, node}, {group, nil}, {group, group, node}, {group, guardExit{kind: C.TypeDirect, tag: "v6"}}, {group, guardExit{kind: C.TypeSnell, tag: "outside"}}, {guardExit{kind: C.TypeSelector, tag: "primary"}, node}} {
			require.False(t, r.acceptsExit(m, invalid))
		}
		require.True(t, r.acceptsExit(m, []adapter.Outbound{group, node}))
		g.Ready = false
		require.False(t, r.acceptsExit(m, []adapter.Outbound{group, node}))
		g.Ready = true
	}
	require.True(t, r.acceptsExit(&adapter.InboundContext{ProcessInfo: &adapter.ConnectionOwner{UserId: 11222, PackageNames: []string{"app.control"}}}, nil))
	require.True(t, (&Router{}).acceptsExit(&adapter.InboundContext{}, nil))
}
