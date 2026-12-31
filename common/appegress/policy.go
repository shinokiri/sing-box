// Package appegress installs an Android application's independent outbound
// allowlist before a VPN instance is constructed. The on-disk profile stays intact.
package appegress

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"

	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
)

// ProtectedDNSTag is reserved for the protected resolver constructed in apply.
const ProtectedDNSTag = "app-egress.dns"

const dnsTag = ProtectedDNSTag

var (
	invalid     = errors.New("app egress: invalid local policy")
	conflict    = errors.New("app egress: routing or Android VPN scope conflicts with protection")
	packageName = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9_]*(\.[a-zA-Z0-9_]+)+$`)
)

type Policy struct {
	Schema        int      `json:"schema"`
	Group         string   `json:"group"`
	Packages      []string `json:"packages"`
	UIDs          []int32  `json:"uids,omitempty"`
	Relays        []string `json:"snell_pins"`
	Resolver      string   `json:"udp_resolver_pin"`
	Deny          Names    `json:"deny"`
	BlockUDP443   bool     `json:"block_udp_443"`
	RequireName   bool     `json:"require_name"`
	RawExceptions []string `json:"raw_exceptions,omitempty"`
}

type Names struct {
	Exact   []string `json:"exact,omitempty"`
	Suffix  []string `json:"suffix,omitempty"`
	Keyword []string `json:"keyword,omitempty"`
}

func pin(host string, port uint16) string {
	return addressPin(host, port, false)
}

// A loopback address is valid for the resolver at the far end of a pinned
// tunnel. Such an address can never identify a relay on this device.
func resolverPin(host string, port uint16) string {
	return addressPin(host, port, true)
}

func addressPin(host string, port uint16, remoteDNS bool) string {
	ip, err := netip.ParseAddr(host)
	if err != nil || ip.Zone() != "" || ip.Is4In6() || ip.IsUnspecified() || (!ip.IsGlobalUnicast() && !(remoteDNS && ip.IsLoopback())) || port == 0 {
		return ""
	}
	sum := sha256.Sum256([]byte(hex.EncodeToString(ip.AsSlice()) + "|" + strconv.Itoa(int(port))))
	return hex.EncodeToString(sum[:])
}

func validPin(pin string) bool {
	_, err := hex.DecodeString(pin)
	return len(pin) == 64 && err == nil && strings.ToLower(pin) == pin
}

func (p *Policy) scope() (*option.AppScope, error) {
	if (p.Schema != 1 && p.Schema != 2) || p.Group == "" || len(p.Group) > 80 || strings.ContainsAny(p.Group, "\r\n\x00") ||
		len(p.Packages) == 0 || len(p.Relays) == 0 || (p.Schema == 1 && !validPin(p.Resolver)) {
		return nil, invalid
	}
	for j, key := range p.Relays {
		if !validPin(key) || slices.Contains(p.Relays[:j], key) {
			return nil, invalid
		}
	}
	s := &option.AppScope{Packages: map[string]bool{}, UIDs: map[int32]bool{}}
	for _, pkg := range p.Packages {
		if !packageName.MatchString(pkg) || s.Packages[pkg] {
			return nil, invalid
		}
		s.Packages[pkg] = true
	}
	for _, uid := range p.UIDs {
		if uid < 10000 || s.UIDs[uid] {
			return nil, invalid
		}
		s.UIDs[uid] = true
	}
	for _, list := range [][]string{p.Deny.Exact, p.Deny.Suffix, p.Deny.Keyword} {
		for _, pattern := range list {
			if strings.TrimSpace(pattern) == "" {
				return nil, invalid
			}
		}
	}
	return s, nil
}

func (p *Policy) validateTunnel(o *option.Options) error {
	// Check the effective per-app overrides, not just the imported document.
	if len(o.Inbounds) != 1 || len(o.Endpoints) != 0 || len(o.Services) != 0 {
		return conflict
	}
	tun, ok := o.Inbounds[0].Options.(*option.TunInboundOptions)
	if !ok || tun == nil || !tun.AutoRoute || (tun.DNSMode != "" && tun.DNSMode != "hijack") || len(tun.RouteExcludeAddress)+len(tun.RouteExcludeAddressSet)+
		len(tun.RouteAddress)+len(tun.RouteAddressSet)+len(tun.IncludeUID)+len(tun.IncludeUIDRange)+
		len(tun.ExcludeUID)+len(tun.ExcludeUIDRange)+len(tun.IncludeAndroidUser) > 0 {
		return conflict
	}
	for _, pkg := range p.Packages {
		if slices.Contains(tun.ExcludePackage, pkg) || len(tun.IncludePackage) > 0 && !slices.Contains(tun.IncludePackage, pkg) {
			return conflict
		}
	}
	return nil
}

func (p *Policy) endpoints(o *option.Options) ([]string, *option.RemoteDNSServerOptions, string, error) {
	allowed := make([]string, len(p.Relays))
	for _, out := range o.Outbounds {
		if out.Tag == p.Group {
			return nil, nil, "", conflict
		}
		node, ok := out.Options.(*option.SnellOutboundOptions)
		if !ok || node == nil || out.Type != C.TypeSnell || out.Tag == "" || node.Detour.Tag != "" || len(node.Detour.Parameters) != 0 || node.Version != 6 {
			continue
		}
		idx := slices.Index(p.Relays, pin(node.Server, node.ServerPort))
		if idx == -1 {
			continue
		}
		if allowed[idx] != "" {
			return nil, nil, "", conflict
		}
		allowed[idx] = out.Tag
	}
	var fake string
	var resolver *option.RemoteDNSServerOptions
	for _, server := range o.DNS.Servers {
		if server.Tag == dnsTag {
			return nil, nil, "", conflict
		}
		if server.Type == C.DNSTypeFakeIP {
			if fake != "" || server.Tag == "" {
				return nil, nil, "", conflict
			}
			fake = server.Tag
		}
		remote, ok := server.Options.(*option.RemoteDNSServerOptions)
		if !ok || remote == nil || server.Type != C.DNSTypeUDP {
			continue
		}
		port := remote.ServerPort
		if port == 0 {
			port = 53
		}
		if p.Schema == 2 {
			if !isDefaultDNS(o.DNS, server.Tag) || !validPin(resolverPin(remote.Server, port)) {
				continue
			}
		} else if resolverPin(remote.Server, port) != p.Resolver {
			continue
		}
		// Reconstruct the transport from a literal address only. Do not inherit
		// profile detours, bootstrap resolvers or network binding options.
		resolver = &option.RemoteDNSServerOptions{DNSServerAddressOptions: remote.DNSServerAddressOptions}
		resolver.Detour = option.OutboundReference{Tag: p.Group}
	}
	return slices.DeleteFunc(allowed, func(s string) bool { return s == "" }), resolver, fake, nil
}

func (p *Policy) install(o *option.Options) error {
	scope, err := p.scope()
	if err != nil {
		return err
	}
	if err = p.validateTunnel(o); err != nil {
		return err
	}
	if o.Route == nil {
		o.Route = &option.RouteOptions{}
	}
	if o.DNS == nil {
		o.DNS = &option.DNSOptions{}
	}
	allowed, resolver, fake, err := p.endpoints(o)
	if err != nil {
		return err
	}
	// A profile with no approved endpoint may still serve ordinary apps.
	// The policy always contributes a terminal decision for protected traffic.
	active := len(allowed) > 0 && resolver != nil
	rules, dnsRules, err := p.compile(scope, active, fake, o)
	if err != nil {
		return err
	}
	if p.Schema == 2 {
		o.Route.AppGuard = &option.AppGuard{Scope: scope, Group: p.Group, Allowed: slices.Clone(allowed), Ready: active}
	}
	if active {
		members := make([]option.OutboundReference, len(allowed))
		for i, tag := range allowed {
			members[i].Tag = tag
		}
		group := &option.SelectorOutboundOptions{Outbounds: members, Default: members[0], InterruptExistConnections: true}
		o.Outbounds = append(o.Outbounds, option.Outbound{Type: C.TypeSelector, Tag: p.Group, Options: group})
		o.DNS.Servers = append(o.DNS.Servers, option.DNSServerOptions{Type: C.DNSTypeUDP, Tag: dnsTag, Options: resolver})
	}
	o.Route.Rules = append(rules, o.Route.Rules...)
	o.DNS.Rules = append(dnsRules, o.DNS.Rules...)
	return nil
}
