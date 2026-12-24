package appegress_test

import (
	"bytes"
	"net"
	"net/netip"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/option"
	tun "github.com/sagernet/sing-tun"
	"github.com/sagernet/sing-tun/gtcpip/checksum"
	"github.com/sagernet/sing-tun/gtcpip/header"
	"github.com/sagernet/sing/common/buf"
	"github.com/stretchr/testify/require"
)

// The actual Go packet stack reads a memory device. No system VPN, real
// app identity, private configuration or non-loopback socket is involved.
type memoryPlatform struct {
	adapter.PlatformInterface
	device  *tun.MemoryTun
	packets chan []byte
	owner   atomic.Value
	queries atomic.Int32
	socket  bool
	direct  bool
}

func newMemory() *memoryPlatform {
	p := &memoryPlatform{packets: make(chan []byte, 32)}
	p.owner.Store("app.control")
	p.device = tun.NewMemoryTun(tun.MemoryTunOptions{MTU: 1500, Outbound: func(batch []*buf.Buffer) {
		for _, frame := range batch {
			p.packets <- append([]byte(nil), frame.Bytes()...)
			frame.Release()
		}
	}})
	return p
}
func (p *memoryPlatform) Initialize(adapter.NetworkManager) error                { return nil }
func (p *memoryPlatform) UsePlatformAutoDetectInterfaceControl() bool            { return false }
func (p *memoryPlatform) UsePlatformDefaultInterfaceMonitor() bool               { return false }
func (p *memoryPlatform) UsePlatformNetworkInterfaces() bool                     { return true }
func (p *memoryPlatform) NetworkInterfaces() ([]adapter.NetworkInterface, error) { return nil, nil }
func (p *memoryPlatform) UsePlatformInterface() bool                             { return true }
func (p *memoryPlatform) OpenInterface(*tun.Options, option.TunPlatformOptions) (tun.Tun, error) {
	return p.device, nil
}
func (p *memoryPlatform) ProcessPlatformOptions(option.TunPlatformOptions) error { return nil }
func (p *memoryPlatform) UnderAppStore() bool                                    { return false }
func (p *memoryPlatform) UnderNetworkExtension() bool                            { return false }
func (p *memoryPlatform) NetworkExtensionIncludeAllNetworks() bool               { return false }
func (p *memoryPlatform) UsePlatformNotification() bool                          { return false }
func (p *memoryPlatform) UsePlatformBridge() bool                                { return false }
func (p *memoryPlatform) UsePlatformNeighborResolver() bool                      { return false }
func (p *memoryPlatform) UsePlatformAutoRedirect() bool                          { return false }
func (p *memoryPlatform) UsePlatformWIFIMonitor() bool                           { return false }
func (p *memoryPlatform) UsePlatformShell() bool                                 { return false }
func (p *memoryPlatform) ClearDNSCache()                                         {}
func (p *memoryPlatform) MyInterfaceAddress() []netip.Addr {
	return []netip.Addr{netip.MustParseAddr("10.0.0.1"), netip.MustParseAddr("fd00::1")}
}
func (p *memoryPlatform) UsePlatformConnectionOwnerFinder() bool { return true }
func (p *memoryPlatform) FindConnectionOwner(_ *adapter.FindConnectionOwnerRequest) (*adapter.ConnectionOwner, error) {
	p.queries.Add(1)
	owner := identity(p.owner.Load().(string))
	if owner == nil {
		return nil, os.ErrNotExist
	}
	return owner, nil
}

func udpFrame(src, dst uint16, addr string, data []byte) []byte {
	ip := header.IPv4(make([]byte, 28+len(data)))
	ip.Encode(&header.IPv4Fields{TotalLength: uint16(len(ip)), TTL: 64, Protocol: uint8(header.UDPProtocolNumber), SrcAddr: netip.MustParseAddr("10.0.0.1"), DstAddr: netip.MustParseAddr(addr)})
	u := header.UDP(ip.Payload())
	u.Encode(&header.UDPFields{SrcPort: src, DstPort: dst, Length: uint16(8 + len(data))})
	copy(u.Payload(), data)
	u.SetChecksum(^checksum.Checksum(u.Payload(), u.CalculateChecksum(header.PseudoHeaderChecksum(header.UDPProtocolNumber, ip.SourceAddressSlice(), ip.DestinationAddressSlice(), u.Length()))))
	ip.SetChecksum(^ip.CalculateChecksum())
	return ip
}
func (p *memoryPlatform) send(t *testing.T, pkt []byte) {
	t.Helper()
	// The stack owns each queued buffer. Some tests send the same frame again.
	require.NoError(t, p.device.WaitWriteBuffers([]*buf.Buffer{buf.As(bytes.Clone(pkt))}))
}
func (p *memoryPlatform) reply(t *testing.T, port uint16) []byte {
	t.Helper()
	deadline := time.After(3 * time.Second)
	for {
		select {
		case data := <-p.packets:
			var u header.UDP
			switch {
			case len(data) >= 28 && (data[0]>>4) == 4 && data[9] == 17:
				u = header.UDP(header.IPv4(data).Payload())
			case len(data) >= 48 && (data[0]>>4) == 6 && data[6] == 17:
				u = header.UDP(header.IPv6(data).Payload())
			default:
				continue
			}
			if u.DestinationPort() == port {
				return u.Payload()
			}
		case <-deadline:
			t.Fatalf("missing UDP reply on %d after %d owner lookups", port, p.queries.Load())
		}
	}
}

func TestMemoryTun(t *testing.T) {
	p := newMemory()
	_, peers := startPlatform(t, true, p)
	for j, owner := range []string{"app.control", "app.first", "app.second", "uid", "absent"} {
		p.owner.Store(owner)
		src := uint16(17110 + j)
		want := byte('6')
		if j == 0 {
			want = 'o'
		}
		before := p.queries.Load()
		p.send(t, udpFrame(src, 4202, "203.0.113.34", []byte("hi")))
		require.Equal(t, []byte{want}, p.reply(t, src))
		require.Greater(t, p.queries.Load(), before)
		query := new(dns.Msg).SetQuestion(dns.Fqdn(owner+".test"), dns.TypeTXT)
		raw, err := query.Pack()
		require.NoError(t, err)
		p.send(t, udpFrame(src+50, 53, "10.0.0.2", raw))
		var resp dns.Msg
		require.NoError(t, resp.Unpack(p.reply(t, src+50)))
		require.Len(t, resp.Answer, 1)
		require.Equal(t, []string{string(want)}, resp.Answer[0].(*dns.TXT).Txt)
	}
	require.Equal(t, int32(2), peers['o'].delivered.Load())
	require.Equal(t, int32(8), peers['6'].delivered.Load())
}
func TestMemoryOwnerTransition(t *testing.T) {
	for _, mode := range []string{"flow", "socket"} {
		t.Run(mode, func(t *testing.T) {
			p := newMemory()
			p.socket = mode == "socket"
			_, peers := startPlatform(t, true, p)
			for i, owner := range []string{"app.first", "uid", "absent"} {
				p.owner.Store("app.control")
				src := uint16(18771 + i)
				frame := udpFrame(src, 4311, "203.0.113.38", []byte("ok"))
				p.send(t, frame)
				require.Equal(t, []byte{'o'}, p.reply(t, src))
				p.send(t, frame)
				require.Equal(t, []byte{'o'}, p.reply(t, src))
				expected := peers['o'].delivered.Load()
				previous := p.queries.Load()
				p.owner.Store(owner)
				p.send(t, frame)
				require.Eventually(t, func() bool { return p.queries.Load() > previous }, 2*time.Second, 5*time.Millisecond, "a reused mapping needs a fresh check")
				// Drive the engine until it replies to an independent protected packet.
				p.send(t, udpFrame(src+200, 4311, "203.0.113.38", []byte("ok")))
				require.Equal(t, []byte{'6'}, p.reply(t, src+200))
				require.Equal(t, expected, peers['o'].delivered.Load(), "changed owner reached the previous outbound")
				// A subsequent packet can create a new guarded route.
				p.send(t, frame)
				require.Equal(t, []byte{'6'}, p.reply(t, src))
				require.Equal(t, expected, peers['o'].delivered.Load())
			}
		})
	}
}

// A real socket on the loopback interface is the ordinary path in this test.
// No packet in this case can reference another destination.
func TestMemoryDirectReassignment(t *testing.T) {
	local, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	defer local.Close()
	p := newMemory()
	p.direct = true
	startPlatform(t, true, p)
	dest := uint16(local.LocalAddr().(*net.UDPAddr).Port)
	data := []byte("ordinary")
	frame := udpFrame(18012, dest, "192.0.2.56", data)
	var packet [512]byte
	for range 2 {
		p.send(t, frame)
		require.NoError(t, local.SetReadDeadline(time.Now().Add(2*time.Second)))
		n, _, err := local.ReadFromUDP(packet[:])
		require.NoError(t, err)
		require.Equal(t, data, packet[:n])
	}
	before := p.queries.Load()
	p.owner.Store("app.second")
	p.send(t, frame)
	require.Eventually(t, func() bool { return p.queries.Load() > before }, time.Second, time.Millisecond)
	p.send(t, frame)
	require.NoError(t, local.SetReadDeadline(time.Now().Add(180*time.Millisecond)))
	n, _, err := local.ReadFromUDP(packet[:])
	require.Zero(t, n)
	require.ErrorIs(t, err, os.ErrDeadlineExceeded)
}
func udp6Frame(src, dst uint16, addr string, data []byte) []byte {
	ip := header.IPv6(make([]byte, 48+len(data)))
	ip.Encode(&header.IPv6Fields{PayloadLength: uint16(8 + len(data)), HopLimit: 64, TransportProtocol: header.UDPProtocolNumber, SrcAddr: netip.MustParseAddr("fd00::1"), DstAddr: netip.MustParseAddr(addr)})
	u := header.UDP(ip.Payload())
	u.Encode(&header.UDPFields{SrcPort: src, DstPort: dst, Length: uint16(8 + len(data))})
	copy(u.Payload(), data)
	sum := ^checksum.Checksum(u.Payload(), u.CalculateChecksum(header.PseudoHeaderChecksum(header.UDPProtocolNumber, ip.SourceAddressSlice(), ip.DestinationAddressSlice(), u.Length())))
	if sum == 0 {
		sum = 0xffff
	}
	u.SetChecksum(sum)
	return ip
}
func TestMemoryIPv6(t *testing.T) {
	p := newMemory()
	engine, peers := startPlatform(t, true, p)
	ob, ok := engine.Outbound().Outbound("Protected")
	require.True(t, ok)
	group := ob.(interface{ SelectOutbound(string) bool })
	for j, owner := range []string{"app.control", "app.first", "uid", "absent"} {
		p.owner.Store(owner)
		port := uint16(18044 + j)
		expected := byte('6')
		if j == 0 {
			expected = 'o'
		}
		if j >= 2 {
			expected = '4'
			require.True(t, group.SelectOutbound("v4"))
		}
		before := p.queries.Load()
		p.send(t, udp6Frame(port, 9182, "2001:db8:55::5", []byte("ok")))
		require.Equal(t, []byte{expected}, p.reply(t, port))
		require.Greater(t, p.queries.Load(), before)
		query := new(dns.Msg).SetQuestion(dns.Fqdn(owner+".v6.test"), dns.TypeTXT)
		raw, err := query.Pack()
		require.NoError(t, err)
		p.send(t, udp6Frame(port+10, 53, "fd00::2", raw))
		var res dns.Msg
		require.NoError(t, res.Unpack(p.reply(t, port+10)))
		require.Len(t, res.Answer, 1)
		require.Equal(t, []string{string(expected)}, res.Answer[0].(*dns.TXT).Txt)
	}
	require.Equal(t, int32(2), peers['o'].delivered.Load())
	require.Equal(t, int32(2), peers['6'].delivered.Load())
	require.Equal(t, int32(4), peers['4'].delivered.Load())
}
func TestMemoryDNSReassignment(t *testing.T) {
	p := newMemory()
	_, peers := startPlatform(t, true, p)
	src := uint16(18023)
	for i, owner := range []string{"app.control", "app.first", "absent", "app.control"} {
		p.owner.Store(owner)
		q := new(dns.Msg).SetQuestion("cached.example.", dns.TypeTXT)
		v, err := q.Pack()
		require.NoError(t, err)
		before := p.queries.Load()
		p.send(t, udpFrame(src, 53, "10.0.0.2", v))
		var answer dns.Msg
		require.NoError(t, answer.Unpack(p.reply(t, src)))
		require.Greater(t, p.queries.Load(), before)
		require.Len(t, answer.Answer, 1)
		expected := "6"
		if i == 0 || i == 3 {
			expected = "o"
		}
		require.Equal(t, []string{expected}, answer.Answer[0].(*dns.TXT).Txt)
	}
	require.GreaterOrEqual(t, peers['6'].delivered.Load(), int32(1))
}
