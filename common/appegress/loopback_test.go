package appegress_test

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	dns "github.com/miekg/dns"
	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/appegress"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-snell/snellv6"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/json/badoption"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
	"github.com/stretchr/testify/require"
)

// Echo peers never resolve a destination and never connect outside loopback.
// Each marks what it actually received. A route decision alone would not
// demonstrate the effects of the DNS transport, groups or a subsequent sniff.
type echoPeer struct {
	id        byte
	delivered atomic.Int32
	accepted  atomic.Int32
}

func (p *echoPeer) NewConnectionEx(_ context.Context, c net.Conn, _, _ M.Socksaddr, closed N.CloseHandlerFunc) {
	go func() {
		defer c.Close()
		var data [1]byte
		_, err := io.ReadFull(c, data[:])
		if err == nil {
			p.delivered.Add(1)
			_, err = c.Write([]byte{p.id})
		}
		if closed != nil {
			closed(err)
		}
	}()
}
func (p *echoPeer) NewPacketConnectionEx(_ context.Context, c N.PacketConn, _, _ M.Socksaddr, closed N.CloseHandlerFunc) {
	go func() {
		defer c.Close()
		var err error
		for {
			b := buf.NewPacket()
			dest, e := c.ReadPacket(b)
			if e != nil {
				b.Release()
				err = e
				break
			}
			p.delivered.Add(1)
			reply := []byte{p.id}
			if dest.Port == 53 {
				var req, res dns.Msg
				if e = req.Unpack(b.Bytes()); e != nil || len(req.Question) != 1 {
					b.Release()
					err = e
					break
				}
				res.SetReply(&req)
				q := req.Question[0]
				res.Answer = []dns.RR{&dns.TXT{Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 5}, Txt: []string{string(p.id)}}}
				reply, e = res.Pack()
				if e != nil {
					b.Release()
					err = e
					break
				}
			}
			b.Release()
			b = buf.NewPacket()
			b.Resize(N.CalculateFrontHeadroom(c), 0)
			if !dest.IsIP() {
				// The server protocol replies with a resolved IP address.
				dest = M.Socksaddr{Addr: netip.MustParseAddr("203.0.113.12"), Port: dest.Port}
			}
			_, _ = b.Write(reply)
			if err = c.WritePacket(b, dest); err != nil {
				break
			}
		}
		if closed != nil {
			closed(err)
		}
	}()
}
func localPeer(t *testing.T, id byte, endpoint *option.SnellOutboundOptions) *echoPeer {
	t.Helper()
	peer := &echoPeer{id: id}
	key := make([]byte, 24)
	_, err := rand.Read(key)
	require.NoError(t, err)
	endpoint.PSK = hex.EncodeToString(key)
	endpoint.UDPFlow = true
	server, err := snellv6.NewService(snellv6.ServerOptions{PSK: []byte(endpoint.PSK), Handler: peer})
	require.NoError(t, err)
	network, address := "tcp4", "127.0.0.1:0"
	if id == '6' {
		network, address = "tcp6", "[::1]:0"
	}
	listener, err := net.Listen(network, address)
	require.NoError(t, err)
	a := listener.Addr().(*net.TCPAddr)
	endpoint.Server, endpoint.ServerPort = a.IP.String(), uint16(a.Port)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			c, err := listener.Accept()
			if err != nil {
				return
			}
			peer.accepted.Add(1)
			_ = c.SetDeadline(time.Now().Add(15 * time.Second))
			go func() {
				if server.NewConnection(context.Background(), c, M.SocksaddrFromNet(c.RemoteAddr()), func(error) { _ = c.Close() }) != nil {
					_ = c.Close()
				}
			}()
		}
	}()
	t.Cleanup(func() { _ = listener.Close(); wg.Wait() })
	return peer
}

type packet struct {
	dest    M.Socksaddr
	sent    bool
	stopped chan struct{}
	once    sync.Once
	answers chan []byte
}

func newPacket(dest M.Socksaddr) *packet {
	return &packet{dest: dest, stopped: make(chan struct{}), answers: make(chan []byte, 1)}
}
func (p *packet) LocalAddr() net.Addr              { return &net.UDPAddr{IP: net.IPv4(10, 0, 0, 1), Port: 23147} }
func (p *packet) SetDeadline(time.Time) error      { return nil }
func (p *packet) SetReadDeadline(time.Time) error  { return nil }
func (p *packet) SetWriteDeadline(time.Time) error { return nil }
func (p *packet) Close() error                     { p.once.Do(func() { close(p.stopped) }); return nil }
func (p *packet) ReadPacket(b *buf.Buffer) (M.Socksaddr, error) {
	if !p.sent {
		p.sent = true
		_, err := b.Write([]byte("hello"))
		return p.dest, err
	}
	<-p.stopped
	return M.Socksaddr{}, io.EOF
}
func (p *packet) WritePacket(b *buf.Buffer, _ M.Socksaddr) error {
	defer b.Release()
	select {
	case p.answers <- append([]byte(nil), b.Bytes()...):
		return nil
	case <-p.stopped:
		return io.EOF
	}
}
func (p *packet) reply(t *testing.T) []byte {
	t.Helper()
	select {
	case v := <-p.answers:
		return v
	case <-p.stopped:
		return nil
	case <-time.After(4 * time.Second):
		t.Fatal("packet was neither handled nor rejected")
		return nil
	}
}
func identity(name string) *adapter.ConnectionOwner {
	if name == "absent" {
		return nil
	}
	uid := int32(12005)
	if name == "uid" {
		uid = 11002
		name = "different.package"
	}
	return &adapter.ConnectionOwner{UserId: uid, PackageNames: []string{name}}
}
func flow(owner, dest, nw string) adapter.InboundContext {
	return adapter.InboundContext{Network: nw, Source: M.ParseSocksaddr("10.0.0.1:23147"), Destination: M.ParseSocksaddr(dest), ProcessInfo: identity(owner)}
}
func exchange(t *testing.T, r adapter.Router, owner, domain string, qtype uint16) *dns.Msg {
	t.Helper()
	p := newPacket(M.ParseSocksaddr("10.0.0.2:53"))
	defer p.Close()
	req := new(dns.Msg).SetQuestion(dns.Fqdn(domain), qtype)
	data, err := req.Pack()
	require.NoError(t, err)
	r.HijackDNSPacket(context.Background(), data, p, flow(owner, "10.0.0.2:53", "udp"))
	res := new(dns.Msg)
	require.NoError(t, res.Unpack(p.reply(t)))
	require.Equal(t, req.Id, res.Id)
	return res
}
func stream(t *testing.T, r adapter.Router, owner, dest, host string) byte {
	t.Helper()
	client, conn := net.Pipe()
	defer client.Close()
	_ = client.SetDeadline(time.Now().Add(4 * time.Second))
	go r.RouteConnectionEx(context.Background(), conn, flow(owner, dest, "tcp"), nil)
	_, err := fmt.Fprintf(client, "GET / HTTP/1.1\r\nHost: %s\r\n\r\n", host)
	if err != nil {
		if e, ok := err.(net.Error); ok && e.Timeout() {
			t.Fatal(err)
		}
		return 0
	}
	var data [1]byte
	if _, err = io.ReadFull(client, data[:]); err != nil {
		if e, ok := err.(net.Error); ok && e.Timeout() {
			t.Fatal(err)
		}
		return 0
	}
	return data[0]
}
func datagram(t *testing.T, r adapter.Router, owner, dest string) byte {
	t.Helper()
	p := newPacket(M.ParseSocksaddr(dest))
	defer p.Close()
	go r.RoutePacketConnectionEx(context.Background(), p, flow(owner, dest, "udp"), nil)
	v := p.reply(t)
	if len(v) == 0 {
		return 0
	}
	return v[0]
}

func startLoop(t *testing.T, active bool) (*box.Box, map[byte]*echoPeer) {
	return startPlatform(t, active, nil)
}

func startPlatform(t *testing.T, active bool, platform adapter.PlatformInterface) (*box.Box, map[byte]*echoPeer) {
	t.Helper()
	o := appegress.LoopbackFixture(t, active)
	// TUN is supplied by Android in production. Feed authenticated synthetic
	// metadata to the same Router API, with no device VPN and no remote server.
	if platform == nil {
		o.Inbounds = nil
	} else {
		tun := o.Inbounds[0].Options.(*option.TunInboundOptions)
		tun.Address = []netip.Prefix{netip.MustParsePrefix("10.0.0.1/30"), netip.MustParsePrefix("fd00::1/126")}
		tun.MTU = 1500
	}
	o.Log = &option.LogOptions{Disabled: true}
	o.Outbounds = o.Outbounds[1:] // every peer must be local.
	if p, ok := platform.(*memoryPlatform); ok && p.direct {
		// A raw loopback frame is correctly ignored by the stack. Route the
		// documentation address in memory to a localhost-only datagram socket.
		local := new(option.DirectOutboundOptions)
		local.Inet4BindAddress = &option.BindAddress{Addr: netip.MustParseAddr("127.0.0.1")}
		o.Outbounds = append(o.Outbounds, option.Outbound{Type: "direct", Tag: "local-only", Options: local})
		action := option.RouteActionOptions{Outbound: option.OutboundReference{Tag: "local-only"}}
		action.OverrideAddress = "127.0.0.1"
		o.Route.Rules = append(o.Route.Rules, option.Rule{Type: "default", DefaultOptions: option.DefaultRule{
			RawDefaultRule: option.RawDefaultRule{Network: []string{"udp"}},
			RuleAction:     option.RuleAction{Action: "route", RouteOptions: action},
		}})
	}
	peers := map[byte]*echoPeer{}
	for _, out := range o.Outbounds {
		if endpoint, ok := out.Options.(*option.SnellOutboundOptions); ok {
			id := map[string]byte{"v6": '6', "v4": '4', "ordinary": 'o'}[out.Tag]
			require.NotZero(t, id)
			peers[id] = localPeer(t, id, endpoint)
			if p, ok := platform.(*memoryPlatform); ok && p.socket {
				endpoint.UDPFlow = false
			}
		}
	}
	require.Len(t, peers, 3)
	for _, s := range o.DNS.Servers {
		if f, ok := s.Options.(*option.FakeIPDNSServerOptions); ok {
			v4 := badoption.Prefix(netip.MustParsePrefix("198.18.0.0/15"))
			v6 := badoption.Prefix(netip.MustParsePrefix("2001:2::/48"))
			f.Inet4Range = &v4
			f.Inet6Range = &v6
		}
	}
	ctx, cancel := context.WithCancel(include.Context(context.Background()))
	t.Cleanup(cancel)
	if platform != nil {
		ctx = service.ContextWith[adapter.PlatformInterface](ctx, platform)
	}
	engine, err := box.New(box.Options{Context: ctx, Options: o})
	require.NoError(t, err)
	t.Cleanup(func() { _ = engine.Close() })
	require.NoError(t, engine.Start())
	return engine, peers
}
func TestLoopbackEgress(t *testing.T) {
	engine, peers := startLoop(t, true)
	r := engine.Router()
	ob, found := engine.Outbound().Outbound("Protected")
	require.True(t, found)
	sw := ob.(interface{ SelectOutbound(string) bool })
	require.False(t, sw.SelectOutbound("ordinary"))
	require.False(t, sw.SelectOutbound("direct"))
	verifyUDP := func(who, tag string) {
		decision := r.PreMatch(flow(who, "203.0.113.1:12345", "udp"), []byte("packet"))
		require.Equal(t, adapter.PreMatchFlow, decision.Action)
		require.NotNil(t, decision.Outbound)
		require.Equal(t, tag, decision.Outbound.Tag())
	}
	verifyUDP("app.first", "v6")
	verifyUDP("uid", "v6")
	verifyUDP("absent", "v6")
	verifyUDP("app.control", "ordinary")
	require.Equal(t, adapter.PreMatchReject, r.PreMatch(flow("app.first", "203.0.113.1:443", "udp"), []byte("packet")).Action)
	require.Equal(t, adapter.PreMatchReject, r.PreMatch(flow("app.second", "10.0.0.3:5555", "udp"), []byte("packet")).Action)
	require.Equal(t, adapter.PreMatchHijackDNS, r.PreMatch(flow("app.first", "10.0.0.2:53", "udp"), []byte("dns")).Action)
	require.Equal(t, adapter.PreMatchReject, r.PreMatch(flow("absent", "192.0.2.22:443", "tcp"), nil).Action)
	for _, test := range []struct {
		name string
		id   byte
	}{
		{"app.first", '6'}, {"app.second", '6'}, {"absent", '6'}, {"uid", '6'}, {"app.control", 'o'},
	} {
		t.Run(test.name, func(t *testing.T) {
			want := test.id
			owner := test.name
			prior := peers[want].delivered.Load()
			require.Equal(t, want, stream(t, r, owner, "test.example:443", "test.example"))
			require.Equal(t, want, datagram(t, r, owner, "test.example:2930"))
			answer := exchange(t, r, owner, owner+".txt.example", dns.TypeTXT)
			require.Len(t, answer.Answer, 1)
			require.Equal(t, []string{string(want)}, answer.Answer[0].(*dns.TXT).Txt)
			if want == 'o' {
				return
			}
			require.Equal(t, dns.RcodeNameError, exchange(t, r, owner, "deny.test", dns.TypeA).Rcode)
			require.Equal(t, byte(0), stream(t, r, owner, "deny.test:443", "test.example"))
			require.Equal(t, byte(0), stream(t, r, owner, "test.example:443", "deny.test"))
			require.Equal(t, byte(0), stream(t, r, owner, "203.0.114.1:443", "test.example"))
			require.Equal(t, byte(0), datagram(t, r, owner, "test.example:443"))
			require.Equal(t, prior+3, peers[want].delivered.Load())
		})
	}
	require.Zero(t, peers['4'].accepted.Load())
	require.True(t, sw.SelectOutbound("v4"))
	verifyUDP("app.first", "v4")
	verifyUDP("app.control", "ordinary")
	require.Equal(t, byte('4'), stream(t, r, "app.second", "test.example:443", "test.example"))
	require.Equal(t, byte('4'), datagram(t, r, "app.first", "203.0.113.1:8443"))
	require.Equal(t, byte('o'), stream(t, r, "app.control", "deny.test:443", "deny.test"))
	for _, qtype := range []uint16{dns.TypeA, dns.TypeAAAA} {
		answer := exchange(t, r, "app.first", "virtual.test", qtype)
		require.Len(t, answer.Answer, 1)
		var ip net.IP
		switch v := answer.Answer[0].(type) {
		case *dns.A:
			ip = v.A
		case *dns.AAAA:
			ip = v.AAAA
		default:
			t.Fatal("expected a synthetic address")
		}
		require.Equal(t, byte('4'), stream(t, r, "app.first", net.JoinHostPort(ip.String(), "443"), "virtual.test"))
	}
}
func TestNoApprovedLoopback(t *testing.T) {
	engine, peers := startLoop(t, false)
	r := engine.Router()
	require.Equal(t, byte(0), stream(t, r, "app.first", "pass.test:443", "pass.test"))
	require.Equal(t, byte(0), datagram(t, r, "absent", "pass.test:21000"))
	require.Equal(t, dns.RcodeNameError, exchange(t, r, "app.second", "normal.example", dns.TypeA).Rcode)
	for _, p := range peers {
		require.Zero(t, p.accepted.Load())
	}
	require.Equal(t, byte('o'), stream(t, r, "app.control", "normal.test:443", "normal.test"))
}
