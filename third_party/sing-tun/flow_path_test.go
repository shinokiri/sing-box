package tun

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"github.com/sagernet/sing-tun/gtcpip/header"
	"github.com/sagernet/sing/common/logger"
	"github.com/stretchr/testify/require"
)

type pathTestPort struct {
	*reservedFlowPort
	target netip.Addr
	mtu    uint32
}

func (p *pathTestPort) PathMTU(destination netip.Addr) uint32 {
	p.target = destination
	return p.mtu
}

type pathTestWriteback struct {
	udpHistoryWriteback
	target netip.Addr
	mtu    uint32
}

func (w *pathTestWriteback) PathMTU(destination netip.Addr) uint32 {
	w.target = destination
	return w.mtu
}

func TestForwardStagePathMTU(t *testing.T) {
	for _, tc := range []struct{ client, server, want uint32 }{
		{1420, 1350, 1350}, {1350, 1420, 1350}, {0, 1400, 1400}, {1400, 0, 1400},
	} {
		port := &pathTestPort{reservedFlowPort: newReservedFlowPort(), mtu: tc.server}
		port.ranges = []SelectorRange{{Start: 50000, Count: 1}}
		target := netip.MustParseAddrPort("192.0.2.9:53")
		w := &pathTestWriteback{mtu: tc.client}
		d := NewForwardDispatcher(udpHistoryHandler{port: port}, udpHistoryWriteback{}, logger.NOP(), time.Minute, time.Minute)
		t.Cleanup(d.Close)
		d.NewStage(nil)
		worker := d.NewStage(w).dispatcher
		raw := pendingPacket(50000, []byte("path"))
		parsed, ok := parseForwardPacket(raw)
		require.True(t, ok)
		key := parsed.flowKey()
		worker.access.Lock()
		handled, exhausted := worker.installVerdict(key, &parsed, raw, FlowVerdict{Action: ActionFlow, Port: port, Destination: target})
		worker.access.Unlock()
		require.True(t, handled)
		require.False(t, exhausted)
		require.Equal(t, key.source.Addr(), w.target)
		require.Equal(t, target.Addr(), port.target)
		require.Equal(t, tc.want, worker.table[key].flow.effectiveMTU)
	}
}

func TestPendingSelectorExhaustionOnlyRejectsCurrentBatch(t *testing.T) {
	port := newReservedFlowPort()
	port.ranges = []SelectorRange{{Start: 50000, Count: 1}}
	occupied := netip.MustParseAddrPort("127.0.0.1:50000")
	port.held[occupied] = true
	unblock := make(chan struct{})
	h := &pendingHandler{judge: func(ctx context.Context, _ netip.AddrPort, _ []byte) FlowVerdict {
		select {
		case <-unblock:
		case <-ctx.Done():
		}
		return FlowVerdict{Action: ActionFlow, Port: port}
	}}
	w := &pendingWriteback{packets: make(chan []byte, 4)}
	d := NewForwardDispatcher(h, w, logger.NOP(), time.Minute, time.Minute)
	t.Cleanup(d.Close)
	d.EnableAsyncFlow(context.Background(), func([]byte) { t.Error("unexpected stack fallback") })
	for range 2 {
		require.True(t, d.Dispatch(pendingPacket(50000, []byte("held"))))
	}
	close(unblock)
	waitPendingIdle(t, d)
	require.Len(t, w.packets, 2)
	require.Empty(t, d.table)
	delete(port.held, occupied)
	require.True(t, d.Dispatch(pendingPacket(50000, []byte("retry"))))
	waitPendingIdle(t, d)
	require.Len(t, port.sent, 1)
	require.Len(t, w.packets, 2)
}

func TestForwardStageShrinksIdleTable(t *testing.T) {
	d := NewForwardDispatcher(new(alpha13AcceptHandler), udpHistoryWriteback{}, logger.NOP(), time.Minute, time.Minute)
	t.Cleanup(d.Close)
	for i := range mapShrinkThreshold + 1 {
		key := flowKey{protocol: uint8(header.UDPProtocolNumber), source: netip.AddrPortFrom(netip.MustParseAddr("10.0.0.2"), uint16(i+1))}
		d.insertEntry(key, &flowEntry{action: ActionAccept, deadline: 1}, 0)
	}
	require.Greater(t, d.tablePeak, mapShrinkThreshold)
	keep := flowKey{protocol: uint8(header.TCPProtocolNumber)}
	live := &flowEntry{action: ActionAccept, deadline: int64(time.Minute)}
	d.insertEntry(keep, live, 0)
	d.maybeSweep(int64(flowSweepInterval))
	require.Len(t, d.table, 1)
	require.Same(t, live, d.table[keep])
	require.Equal(t, 1, d.tablePeak)
}
