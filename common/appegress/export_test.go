package appegress

import (
	"encoding/json"
	"testing"

	"github.com/sagernet/sing-box/option"
)

// LoopbackFixture is confined to the test binary. Validate the typed tunnel,
// selector, endpoints and rules before replacing the test's physical transports.
func LoopbackFixture(t *testing.T, active bool) option.Options {
	p, o := fixture()
	p.RawExceptions = append(p.RawExceptions, "2001:db8:55::/64")
	o.Route = &option.RouteOptions{Final: option.OutboundReference{Tag: "ordinary"}}
	if !active {
		p.Relays = []string{pin("192.0.2.233", 2443)}
	}
	load(t, p, &o)
	return o
}

// Exercise the same persistent state as the Android client.
func LoopbackStore(t *testing.T) Store {
	t.Helper()
	p, _ := fixture()
	raw, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	store := Store(t.TempDir() + "/policy")
	if err = store.Save(raw); err != nil {
		t.Fatal(err)
	}
	return store
}
