package route

import (
	"context"
	"net/netip"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/process"
	"github.com/stretchr/testify/require"
)

type changingOwner struct{ calls int }

func (s *changingOwner) FindProcessInfo(context.Context, string, netip.AddrPort, netip.AddrPort, process.FindLevel) (*adapter.ConnectionOwner, error) {
	s.calls++
	if s.calls == 3 {
		return nil, process.ErrNotFound
	}
	return &adapter.ConnectionOwner{UserId: int32(s.calls + 11000), UserName: "fixture"}, nil
}
func (*changingOwner) Close() error { return nil }
func (*changingOwner) ResetCache()  {}

func TestScopedOwnerTupleReuse(t *testing.T) {
	for _, nw := range []string{"tcp", "udp"} {
		owner := new(changingOwner)
		r := Router{processSearcher: owner, freshOwner: true}
		for call := 1; call <= 4; call++ {
			got, err := r.findProcessInfoCached(context.Background(), nw, netip.MustParseAddrPort("10.0.0.1:12345"), netip.MustParseAddrPort("192.0.2.1:443"), process.FindLevelOwner)
			if call == 3 {
				require.ErrorIs(t, err, process.ErrNotFound)
				require.Nil(t, got)
				continue
			}
			require.NoError(t, err)
			require.Equal(t, int32(call+11000), got.UserId)
		}
		require.Equal(t, 4, owner.calls)
	}
}
