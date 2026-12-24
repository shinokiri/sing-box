package rule

import (
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/option"
)

type appScopeItem struct{ *option.AppScope }

func (i appScopeItem) Match(metadata *adapter.InboundContext) bool {
	owner := metadata.ProcessInfo
	return owner == nil || i.Protects(owner.UserId, owner.PackageNames)
}

func (appScopeItem) String() string { return "app-egress" }
