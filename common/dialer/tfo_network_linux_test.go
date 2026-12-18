//go:build linux

package dialer

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/control"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/service"

	"golang.org/x/sys/unix"
)

func networkTFOListener(t *testing.T, family string) M.Socksaddr {
	t.Helper()
	address := "127.0.0.1:0"
	if family == "tcp6" {
		address = "[::1]:0"
	}
	listener, err := net.Listen(family, address)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				conn.SetDeadline(time.Now().Add(5 * time.Second))
				var payload [4]byte
				if _, err := io.ReadFull(conn, payload[:]); err == nil {
					conn.Write(payload[:])
				}
			}()
		}
	}()
	return M.ParseSocksaddr(listener.Addr().String())
}

func networkTFOExchange(conn net.Conn, want bool) error {
	if _, err := conn.Write([]byte("ping")); err != nil {
		return err
	}
	if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		return err
	}
	var response [4]byte
	if _, err := io.ReadFull(conn, response[:]); err != nil {
		return err
	}
	if string(response[:]) != "ping" {
		return fmt.Errorf("unexpected response: %q", response)
	}
	var underlying any = conn
	if wrapped, ok := underlying.(interface{ Upstream() any }); ok {
		underlying = wrapped.Upstream()
	}
	tcp, ok := underlying.(*net.TCPConn)
	if !ok {
		return fmt.Errorf("unexpected connection: %T", underlying)
	}
	raw, err := tcp.SyscallConn()
	if err != nil {
		return err
	}
	var value int
	var socketErr error
	if err = raw.Control(func(fd uintptr) {
		value, socketErr = unix.GetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_FASTOPEN_CONNECT)
	}); err != nil {
		return err
	}
	if socketErr != nil {
		return socketErr
	}
	if (value != 0) != want {
		return fmt.Errorf("TCP_FASTOPEN_CONNECT=%d, want enabled=%v", value, want)
	}
	return nil
}

func testNetworkBind(fd uintptr, handle uint64) error { return nil }

func newNetworkTFODialer(ctx context.Context, options option.DialerOptions) (*DefaultDialer, error) {
	dialer, err := NewDefault(ctx, options)
	if err != nil {
		return nil, err
	}
	dialer.androidTFO = true
	dialer.bindNetwork = testNetworkBind
	dialer.selectTFO = newNetworkTFOSelector(&dialer.dialer, dialer.networkManager, options, dialer.bindNetwork, false)
	return dialer, nil
}

func publishTFOPolicy(manager *tfoNetworkManager) {
	for i := range manager.interfaces {
		manager.interfaces[i].NetworkHandle = uint64(manager.interfaces[i].Index)
	}
	manager.tfoState.Store(adapter.NewNetworkTFOState(manager.loopback.Index, manager.interfaces))
}

func TestPlatformTFONetworkPolicy(t *testing.T) {
	for _, family := range []string{"tcp4", "tcp6"} {
		for _, configured := range []bool{false, true} {
			for _, interfaceEntry := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s/configured=%v/interface=%v", family, configured, interfaceEntry), func(t *testing.T) {
					destination := networkTFOListener(t, family)
					var protected atomic.Int32
					ctx := tfoContext(t, adapter.NetworkOptions{}, func(string, string, syscall.RawConn) error {
						protected.Add(1)
						return nil
					})
					manager := service.FromContext[adapter.NetworkManager](ctx).(*tfoNetworkManager)
					dialer, err := newNetworkTFODialer(ctx, tfoOptions(t, fmt.Sprintf(`{"tcp_fast_open":%v}`, configured)))
					if err != nil {
						t.Fatal(err)
					}
					dialer.androidTFO = true
					for _, tc := range []struct {
						name  string
						kind  C.InterfaceType
						known bool
						want  bool
					}{
						{"wifi", C.InterfaceTypeWIFI, true, true},
						{"sim1", C.InterfaceTypeCellular, true, false},
						{"sim2", C.InterfaceTypeCellular, true, false},
						{"wifi-again", C.InterfaceTypeWIFI, true, true},
						{"ethernet", C.InterfaceTypeEthernet, true, true},
						{"other-physical", C.InterfaceTypeOther, true, true},
						{"missing-policy", C.InterfaceTypeWIFI, false, false},
						{"invalid-type", C.InterfaceType(255), true, false},
					} {
						t.Run(tc.name, func(t *testing.T) {
							manager.interfaces = []adapter.NetworkInterface{
								{Interface: *manager.loopback, Type: tc.kind},
								{Interface: control.Interface{Name: "unused-cellular", Index: 12345}, Type: C.InterfaceTypeCellular},
							}
							publishTFOPolicy(manager)
							if !tc.known {
								manager.tfoState.Store(nil)
							}
							beforeProtect := protected.Load()
							var conn net.Conn
							if interfaceEntry {
								strategy := C.NetworkStrategyDefault
								conn, err = dialer.DialParallelNetwork(ctx, "tcp", destination, nil, &strategy, 0)
							} else {
								conn, err = dialer.DialContext(ctx, "tcp", destination)
							}
							if err != nil {
								t.Fatal(err)
							}
							defer conn.Close()
							reads := manager.interfaceReads.Load()
							if err := networkTFOExchange(conn, configured && tc.want); err != nil {
								t.Fatal(err)
							}
							if protected.Load()-beforeProtect != 1 {
								t.Fatal("VPN protect callback was changed")
							}
							if manager.interfaceReads.Load() != reads {
								t.Fatal("first write enumerated network interfaces")
							}
							if dialer.dialer.DisableTFO != !configured {
								t.Fatal("network policy changed the configured shared dialer")
							}
						})
					}
				})
			}
		}
	}
}

func TestPlatformTFONetworkChangesBeforeWrite(t *testing.T) {
	for _, family := range []string{"tcp4", "tcp6"} {
		for _, toCellular := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/to-cellular=%v", family, toCellular), func(t *testing.T) {
				destination := networkTFOListener(t, family)
				ctx := tfoContext(t, adapter.NetworkOptions{}, nil)
				manager := service.FromContext[adapter.NetworkManager](ctx).(*tfoNetworkManager)
				before, after := C.InterfaceTypeCellular, C.InterfaceTypeWIFI
				if toCellular {
					before, after = after, before
				}
				manager.interfaces[0].Type = before
				publishTFOPolicy(manager)
				dialer, err := newNetworkTFODialer(ctx, tfoOptions(t, `{"tcp_fast_open":true}`))
				if err != nil {
					t.Fatal(err)
				}
				dialer.androidTFO = true
				conn, err := dialer.DialContext(ctx, "tcp", destination)
				if err != nil {
					t.Fatal(err)
				}
				defer conn.Close()
				manager.interfaces[0].Type = after
				publishTFOPolicy(manager)
				if err := networkTFOExchange(conn, !toCellular); err != nil {
					t.Fatal(err)
				}
			})
		}
	}
}

func TestPlatformTFONetworkExplicitBinding(t *testing.T) {
	for _, config := range []string{
		`{"tcp_fast_open":true,"bind_interface":"lo"}`,
		`{"tcp_fast_open":true,"inet4_bind_address":"127.0.0.1"}`,
	} {
		t.Run(config, func(t *testing.T) {
			destination := networkTFOListener(t, "tcp4")
			ctx := tfoContext(t, adapter.NetworkOptions{}, nil)
			manager := service.FromContext[adapter.NetworkManager](ctx).(*tfoNetworkManager)
			manager.interfaces[0].Addresses = []netip.Prefix{netip.MustParsePrefix("127.0.0.1/8")}
			manager.loopback = &control.Interface{Name: "cellular-default", Index: 12345}
			manager.interfaces = append(manager.interfaces, adapter.NetworkInterface{Interface: *manager.loopback, Type: C.InterfaceTypeCellular})
			publishTFOPolicy(manager)
			dialer, err := newNetworkTFODialer(ctx, tfoOptions(t, config))
			if err != nil {
				t.Fatal(err)
			}
			dialer.androidTFO = true
			conn, err := dialer.DialContext(ctx, "tcp", destination)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			if err := networkTFOExchange(conn, true); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestPlatformTFONetworkPrefixBinding(t *testing.T) {
	for _, tc := range []struct {
		family  string
		address string
		config  string
	}{
		{"tcp4", "127.0.0.1/8", `{"tcp_fast_open":true,"inet4_bind_address":"127.0.0.0/8"}`},
		{"tcp6", "::1/120", `{"tcp_fast_open":true,"inet6_bind_address":"::/120"}`},
	} {
		t.Run(tc.family, func(t *testing.T) {
			destination := networkTFOListener(t, tc.family)
			ctx := tfoContext(t, adapter.NetworkOptions{}, nil)
			manager := service.FromContext[adapter.NetworkManager](ctx).(*tfoNetworkManager)
			iif := *manager.loopback
			iif.Flags = net.FlagUp | net.FlagLoopback
			iif.Addresses = []netip.Prefix{netip.MustParsePrefix(tc.address)}
			manager.sources.Update([]control.Interface{iif})
			manager.interfaces = []adapter.NetworkInterface{
				{Interface: iif, Type: C.InterfaceTypeWIFI, NetworkHandle: 101},
				{Interface: control.Interface{Name: "cellular", Index: 12345}, Type: C.InterfaceTypeCellular, NetworkHandle: 102},
			}
			manager.tfoState.Store(adapter.NewNetworkTFOState(12345, manager.interfaces))
			d, err := newNetworkTFODialer(ctx, tfoOptions(t, tc.config))
			if err != nil {
				t.Fatal(err)
			}
			dial := func() *slowOpenConn {
				t.Helper()
				conn, err := d.DialContext(ctx, tc.family, destination)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { conn.Close() })
				return conn.(*slowOpenConn)
			}
			prepared, pending := dial(), dial()
			if cellular, handle := prepared.PrepareTFO(); cellular || handle != 101 {
				t.Fatalf("prefix chose cellular=%v handle=%d, want Wi-Fi handle 101", cellular, handle)
			}
			// The prepared connection keeps its selected network and source. A
			// pending connection must recheck the prefix instead of falling back.
			manager.sources.Update([]control.Interface{})
			manager.tfoState.Store(adapter.NewNetworkTFOState(12345, manager.interfaces[1:]))
			if err := networkTFOExchange(prepared, true); err != nil {
				t.Fatal(err)
			}
			if got := prepared.dialer.LocalAddr.(*net.TCPAddr).AddrPort().Addr().Unmap(); got != iif.Addresses[0].Addr() || d.dialer.LocalAddr != nil {
				t.Fatalf("local address=%v, shared dialer=%v", got, d.dialer.LocalAddr)
			}
			if _, err := pending.Write([]byte("ping")); err == nil {
				t.Fatal("first write ignored the vanished source prefix")
			}
			if conn, err := d.DialContext(ctx, tc.family, destination); err == nil {
				conn.Close()
				t.Fatal("dial did not reject an unavailable source prefix")
			}
		})
	}
}

func TestPlatformTFONetworkMissingRecordAtFirstWrite(t *testing.T) {
	destination := networkTFOListener(t, "tcp4")
	ctx := tfoContext(t, adapter.NetworkOptions{}, nil)
	manager := service.FromContext[adapter.NetworkManager](ctx).(*tfoNetworkManager)
	publishTFOPolicy(manager)
	dialer, err := newNetworkTFODialer(ctx, tfoOptions(t, `{"tcp_fast_open":true}`))
	if err != nil {
		t.Fatal(err)
	}
	dialer.androidTFO = true
	conn, err := dialer.DialContext(ctx, "tcp", destination)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	manager.interfaces = nil
	publishTFOPolicy(manager)
	if err := networkTFOExchange(conn, false); err != nil {
		t.Fatal(err)
	}
}

func TestPlatformTFONetworkCustomMarkPreserved(t *testing.T) {
	destination := networkTFOListener(t, "tcp4")
	ctx := tfoContext(t, adapter.NetworkOptions{}, nil)
	manager := service.FromContext[adapter.NetworkManager](ctx).(*tfoNetworkManager)
	publishTFOPolicy(manager)
	dialer, err := newNetworkTFODialer(ctx, tfoOptions(t, `{"tcp_fast_open":true,"routing_mark":42}`))
	if err != nil {
		t.Fatal(err)
	}
	dialer.androidTFO = true
	conn, err := dialer.DialContext(ctx, "tcp", destination)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err := networkTFOExchange(conn, false); err != nil {
		t.Fatal(err)
	}
	raw, err := conn.(*slowOpenConn).Upstream().(*net.TCPConn).SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var mark int
	var socketErr error
	if err := raw.Control(func(fd uintptr) {
		mark, socketErr = unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK)
	}); err != nil {
		t.Fatal(err)
	}
	if socketErr != nil || mark != 42 {
		t.Fatalf("routing mark=%d err=%v", mark, socketErr)
	}
}

func TestPlatformTFONetworkPolicyNoAllocations(t *testing.T) {
	ctx := tfoContext(t, adapter.NetworkOptions{}, nil)
	manager := service.FromContext[adapter.NetworkManager](ctx).(*tfoNetworkManager)
	dialer, err := newNetworkTFODialer(ctx, tfoOptions(t, `{"tcp_fast_open":true}`))
	if err != nil {
		t.Fatal(err)
	}
	for _, kind := range []C.InterfaceType{C.InterfaceTypeWIFI, C.InterfaceTypeCellular} {
		manager.interfaces[0].Type = kind
		manager.interfaces[0].Addresses = []netip.Prefix{netip.MustParsePrefix("127.0.0.1/8"), netip.MustParsePrefix("::1/128")}
		publishTFOPolicy(manager)
		for _, ip := range []netip.Addr{{}, netip.MustParseAddr("127.0.0.1"), netip.IPv6Loopback()} {
			selectDialer := func() *networkTFOChoice { return dialer.selectTFO(ip) }
			selected := selectDialer()
			reads := manager.interfaceReads.Load()
			allocations := testing.AllocsPerRun(1000, func() { selected = selectDialer() })
			if allocations != 0 || manager.interfaceReads.Load() != reads {
				t.Fatalf("per-connection policy allocated or enumerated interfaces: allocations=%v", allocations)
			}
			if selected.DisableTFO != (kind == C.InterfaceTypeCellular) {
				t.Fatal("unexpected cached policy")
			}
		}
	}
}

func TestPlatformTFONetworkConcurrentPolicyPublication(t *testing.T) {
	ctx := tfoContext(t, adapter.NetworkOptions{}, nil)
	manager := service.FromContext[adapter.NetworkManager](ctx).(*tfoNetworkManager)
	manager.interfaces[0].NetworkHandle = uint64(manager.interfaces[0].Index)
	wifi := adapter.NewNetworkTFOState(manager.loopback.Index, manager.interfaces)
	manager.interfaces[0].Type = C.InterfaceTypeCellular
	cell := adapter.NewNetworkTFOState(manager.loopback.Index, manager.interfaces)
	manager.tfoState.Store(cell)
	dialer, err := newNetworkTFODialer(ctx, tfoOptions(t, `{"tcp_fast_open":true}`))
	if err != nil {
		t.Fatal(err)
	}
	ordinary := dialer.selectTFO(netip.Addr{})
	if !ordinary.DisableTFO {
		t.Fatal("cellular policy enabled TFO")
	}
	var group sync.WaitGroup
	group.Go(func() {
		for range 1000 {
			manager.tfoState.Store(wifi)
			manager.tfoState.Store(cell)
		}
	})
	for range 16 {
		group.Go(func() {
			for range 1000 {
				selected := dialer.selectTFO(netip.Addr{})
				before := selected.DisableTFO
				_ = dialer.selectTFO(netip.Addr{})
				if selected.DisableTFO != before || selected.Control == nil {
					t.Error("published dialer was mutated or lost binding")
				}
			}
		})
	}
	group.Wait()
}

// This measures the complete added per-connection policy selection. Dialers and
// immutable policy snapshots are prepared before timing; no Android call exists.
func BenchmarkPlatformTFONetworkPolicy(b *testing.B) {
	for _, kind := range []C.InterfaceType{C.InterfaceTypeWIFI, C.InterfaceTypeCellular} {
		b.Run(kind.String(), func(b *testing.B) {
			iif := control.Interface{Name: "physical", Index: 1}
			manager := &tfoNetworkManager{}
			manager.tfoState.Store(adapter.NewNetworkTFOState(1, []adapter.NetworkInterface{{Interface: iif, Type: kind, NetworkHandle: 1}}))
			dialer := &DefaultDialer{networkManager: manager}
			selectDialer := newNetworkTFOSelector(&dialer.dialer, manager, option.DialerOptions{}, testNetworkBind, false)
			b.ReportAllocs()
			for b.Loop() {
				selected := selectDialer(netip.Addr{})
				if selected.DisableTFO != (kind == C.InterfaceTypeCellular) {
					b.Fatal("unexpected policy")
				}
			}
		})
	}
}
