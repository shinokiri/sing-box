package daemon

import (
	"net/netip"
	"strings"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/dns"
	"github.com/sagernet/sing-box/route"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/service"

	mDNS "github.com/miekg/dns"
)

// ReadEgressSamples inspects a batch under the service read lock. Callers
// must independently verify that the selected package belongs to the UID.
// Positions 0..2 are A, AAAA, HTTPS; 3..5 are TCP by name,
// IPv4+name, IPv6+name. Positions 6..8 are the corresponding UDP cases.
func (s *StartedService) ReadEgressSamples(digest, pkg string, uid int32, names []string) [][9]string {
	if len(digest) != 64 || uid < 10000 || len(pkg) > 255 || pkg == "" || len(names) < 1 || len(names) > 32 {
		return nil
	}
	for _, host := range names {
		if len(host) > 253 || len(host) < 3 || !strings.Contains(host, ".") || strings.HasSuffix(host, ".") {
			return nil
		}
		if _, err := netip.ParseAddr(host); err == nil {
			return nil
		}
		for label := range strings.SplitSeq(host, ".") {
			if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
				return nil
			}
		}
		if _, ok := mDNS.IsDomainName(host); !ok {
			return nil
		}
		for _, ch := range host {
			if !(ch >= 'a' && ch <= 'z' || ch >= '0' && ch <= '9' || ch == '.' || ch == '-') {
				return nil
			}
		}
	}
	s.serviceAccess.RLock()
	defer s.serviceAccess.RUnlock()
	i := s.instance
	if i == nil || s.serviceStatus.Status != ServiceStatus_STARTED || digest != i.appEgressDigest {
		return nil
	}
	rr, ok := i.Box().Router().(*route.Router)
	if !ok {
		return nil
	}
	dr, ok := service.FromContext[adapter.DNSRouter](i.Context()).(*dns.Router)
	if !ok {
		return nil
	}
	owner := &adapter.ConnectionOwner{UserId: uid, PackageNames: []string{pkg}}
	if !rr.SampleSelected(owner) {
		return nil
	}
	out := make([][9]string, len(names))
	for j, host := range names {
		for k, typ := range []uint16{mDNS.TypeA, mDNS.TypeAAAA, mDNS.TypeHTTPS} {
			out[j][k] = dr.SampleQuestion(adapter.InboundContext{Network: "udp", ProcessInfo: owner, Domain: host, QueryType: typ})
		}
		for k, nw := range []string{"tcp", "udp"} {
			for h, dst := range []string{host, "192.0.2.9", "2001:db8::9"} {
				m := adapter.InboundContext{Network: nw, ProcessInfo: owner, Destination: M.ParseSocksaddrHostPort(dst, 443)}
				if h != 0 {
					m.Domain = host
					if h == 1 {
						m.IPVersion = 4
					} else {
						m.IPVersion = 6
					}
				}
				out[j][3+3*k+h] = rr.SampleRoute(m)
			}
		}
	}
	return out
}
