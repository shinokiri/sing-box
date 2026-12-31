package appegress_test

import (
	"context"
	"encoding/json"
	"net/netip"
	"os"
	"strings"
	"testing"

	"github.com/miekg/dns"
	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/common/appegress"
	"github.com/sagernet/sing-box/daemon"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/snell"
	"github.com/sagernet/sing/service"
	"github.com/sagernet/sing/service/filemanager"
	"github.com/stretchr/testify/require"
)

func TestInProcessControl(t *testing.T) {
	store := appegress.LoopbackStore(t)
	p := &restartPlatform{memoryPlatform: newMemory()}
	peers := map[byte]*echoPeer{}
	registry := include.OutboundRegistry()
	// Only after the production parser has authenticated the endpoint tuples,
	// substitute actual local Snell listeners in the test constructor.
	outbound.Register[option.SnellOutboundOptions](registry, "snell", func(ctx context.Context, r adapter.Router, l log.ContextLogger, tag string, v option.SnellOutboundOptions) (adapter.Outbound, error) {
		id := map[string]byte{"v4": '4', "v6": '6', "ordinary": 'o'}[tag]
		require.NotZero(t, id)
		peers[id] = localPeer(t, id, &v)
		require.True(t, netip.MustParseAddr(v.Server).IsLoopback())
		return snell.NewOutbound(ctx, r, l, tag, v)
	})
	ctx, cancel := context.WithCancel(box.Context(context.Background(), include.InboundRegistry(), registry, include.EndpointRegistry(), include.DNSTransportRegistry(), include.ServiceRegistry(), include.CertificateProviderRegistry()))
	defer cancel()
	work := t.TempDir()
	ctx = appegress.WithSelections(ctx, store)
	ctx = filemanager.WithDefault(ctx, work, work, os.Getuid(), os.Getgid())
	ctx = service.ContextWith[adapter.PlatformInterface](ctx, p)
	s := daemon.NewStartedService(daemon.ServiceOptions{Context: ctx, LogMaxLines: 8})
	defer s.Close()
	defer s.CloseService()

	// Completely synthetic test. No real service name, no direct outbound,
	// no system resolver. A and AAAA use the IPv4-only fake IP pool.
	raw, err := store.SelectionJSON()
	require.NoError(t, err)
	var sel appegress.Selection
	require.NoError(t, json.Unmarshal([]byte(raw), &sel))
	sel.UIDs = []int32{12005, 12006}
	b, err := json.Marshal(sel)
	require.NoError(t, err)
	require.NoError(t, store.Save(b))
	token := store.State()
	require.Len(t, token, 64)
	names := []string{"private.sample.invalid", "chat.sample.invalid"}
	const owner = "app.first"
	answers := func() [][9]string { return s.ReadEgressSamples(token, owner, 12005, names) }
	template := `{
      "log":{"disabled":true},
      "inbounds":[{"tag":"mem","type":"tun","auto_route":true,"mtu":1500,"address":["10.0.0.1/30","fd00::1/126"]}],
      "outbounds":[
        {"type":"snell","tag":"ordinary","version":6,"server":"192.0.2.3","server_port":443},
        {"type":"snell","tag":"v4","version":6,"server":"192.0.2.1","server_port":443},
        {"type":"snell","tag":"v6","version":6,"server":"2001:db8::1","server_port":443}],
      "dns":{"servers":[{"type":"udp","tag":"normal","server":"127.0.0.1","server_port":53,"detour":"ordinary"},
        {"type":"fakeip","tag":"scratch","inet4_range":"198.18.0.0/15"}],"final":"normal","rules":[
        {"rule_set":"dns-case","action":"predefined","rcode":3},
        {"query_type":["A","AAAA"],"action":"route","server":"scratch"}]},
      "route":{"rule_set":[{"tag":"dns-case","rules":[{"domain":["dns-check.invalid"]}]},
        {"tag":"route-case","rules":[{"domain":["route-check.invalid"]}]}],
        "rules":[{"rule_set":"route-case","package_name":"app.first","action":"reject","no_drop":true},
        {"action":"route","outbound":"ordinary"}],"final":"ordinary"}
    }`
	type phase struct {
		label, dns, tcp string
		down            bool
	}
	stages := []phase{
		{"healthy", names[0], names[0], false},
		{"no-cache", names[0], names[0], false},
		{"dns-only", names[0], "unused.invalid", false},
		{"route-only", "unused.invalid", names[0], false},
		{"missing", "unused.invalid", "unused.invalid", false},
		{"no-general-udp", names[0], names[0], false},
		{"inverted", names[1], names[1], false},
		{"no-approved-relay", names[0], names[0], true},
		{"restored", names[0], names[0], false},
	}
	var history []map[string]any
	require.Nil(t, answers())
	for _, item := range stages {
		conf := strings.NewReplacer("dns-check.invalid", item.dns, "route-check.invalid", item.tcp).Replace(template)
		if item.label == "no-cache" {
			conf = strings.Replace(conf, `"dns":{"servers"`, `"dns":{"disable_cache":true,"servers"`, 1)
		}
		if item.label != "no-general-udp" {
			conf = strings.Replace(conf, `{"rule_set":"route-case","package_name"`, `{"network":"udp","port":443,"action":"reject"},{"rule_set":"route-case","package_name"`, 1)
		}
		if item.down {
			conf = strings.NewReplacer("192.0.2.1", "192.0.2.201", "2001:db8::1", "2001:db8::201").Replace(conf)
		}
		require.NoError(t, s.StartOrReloadService(ctx, conf, nil), item.label)
		require.Nil(t, s.ReadEgressSamples(token, "example.notselected", 12005, names))
		require.Nil(t, s.ReadEgressSamples(token, owner, 19999, names))
		require.Nil(t, s.ReadEgressSamples(strings.Repeat("0", 64), owner, 12005, names))
		for _, ds := range [][]string{nil, {"bad\\ninput.invalid"}, {"bad..name"}, {"-bad.name"}, {"x.-foo"}, {"bad-.example"}, {"127.0.0.1"}, {" ::1"}, {"example."}, make([]string, 33)} {
			require.Nil(t, s.ReadEgressSamples(token, owner, 12005, ds))
		}
		p.owner.Store(owner)
		r := s.Instance().Box().Router()
		for _, tag := range []string{"v4", "v6"} {
			if !item.down {
				_, err := s.SelectOutbound(ctx, &daemon.SelectOutboundRequest{GroupTag: "Protected", OutboundTag: tag})
				require.NoError(t, err)
				require.Equal(t, token, s.ActiveEgressDigest())
			} else {
				require.Empty(t, s.ActiveEgressDigest())
			}
			before := peers['o'].delivered.Load()
			rows := answers()
			if item.down {
				require.Nil(t, rows)
			} else {
				require.Len(t, rows, 2)
			}
			for j, name := range names {
				denyDNS := name == item.dns || item.down
				denyTCP := name == item.tcp || item.down
				result := map[string]any{"stage": item.label, "app": owner, "proxy": tag, "target": j, "available": rows != nil}
				if rows != nil {
					result["sample"] = rows[j]
				}
				for pos, q := range []uint16{dns.TypeA, dns.TypeAAAA, dns.TypeHTTPS} {
					n4, n6 := peers['4'].delivered.Load(), peers['6'].delivered.Load()
					ans := exchange(t, r, owner, name, q)
					inc4, inc6 := peers['4'].delivered.Load()-n4, peers['6'].delivered.Load()-n6
					if denyDNS || q != dns.TypeHTTPS {
						require.Zero(t, inc4+inc6)
					}
					key := []string{"A", "AAAA", "HTTPS"}[pos]
					if denyDNS {
						require.Equal(t, dns.RcodeNameError, ans.Rcode, "%s %s %s", item.label, key, tag)
						require.Empty(t, ans.Answer)
						if rows != nil {
							require.Equal(t, "nxdomain", rows[j][pos])
						}
						result[key] = "nxdomain"
					} else {
						require.Equal(t, dns.RcodeSuccess, ans.Rcode, "%s %s %s", item.label, key, tag)
						if q == dns.TypeHTTPS {
							require.Equal(t, "resolver", rows[j][pos])
							require.Len(t, ans.Answer, 1)
							seen := ans.Answer[0].(*dns.TXT).Txt
							if inc4 == 0 && inc6 == 0 {
								require.Equal(t, "v6", tag)
								require.NotEqual(t, "no-cache", item.label)
								require.Equal(t, []string{"4"}, seen)
								result[key] = "cache-hit"
							} else {
								require.Equal(t, int32(1), inc4+inc6)
								if tag == "v4" {
									require.Equal(t, int32(1), inc4)
								} else {
									require.Equal(t, int32(1), inc6)
								}
								require.Equal(t, []string{tag[1:]}, seen)
								result[key] = "loop-peer"
							}
						} else {
							require.Equal(t, "fakeip", rows[j][pos])
							if q == dns.TypeA {
								require.Len(t, ans.Answer, 1)
								require.True(t, netip.MustParsePrefix("198.18.0.0/15").Contains(netip.MustParseAddr(ans.Answer[0].(*dns.A).A.String())))
								result[key] = "fake-v4"
							} else {
								require.Empty(t, ans.Answer)
								result[key] = "empty"
							}
						}
					}
				}
				actual := stream(t, r, owner, name+":443", name)
				if denyTCP {
					require.Zero(t, actual, item.label)
					if rows != nil {
						require.Equal(t, "refuse", rows[j][3])
					}
					result["TCP"] = "closed"
				} else {
					require.Equal(t, tag[1], actual, item.label)
					require.Equal(t, "relay", rows[j][3])
					result["TCP"] = "loop-peer"
				}
				udp := datagram(t, r, owner, name+":443")
				if item.label == "no-general-udp" && !denyTCP {
					require.Equal(t, tag[1], udp, item.label)
					require.Equal(t, "relay", rows[j][6])
					result["UDP"] = "loop-peer"
				} else {
					require.Zero(t, udp, item.label)
					if rows != nil {
						require.Equal(t, "refuse", rows[j][6])
					}
					result["UDP"] = "closed"
				}
				history = append(history, result)
			}
			require.Equal(t, before, peers['o'].delivered.Load())
			require.Equal(t, rows, answers(), "read-only diagnostic drift")
		}
		t.Log("loopback verified", item.label)
	}
	require.NoError(t, s.CloseService())
	require.Nil(t, answers())
	require.Len(t, history, len(stages)*4)
}
