package fakeip_test

import (
	"context"
	"fmt"
	"net/netip"
	"path/filepath"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/dns/transport/fakeip"
	"github.com/sagernet/sing-box/experimental/cachefile"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/logger"
	"github.com/sagernet/sing/service"
)

func newPersistentFakeIPStore(t testing.TB) (*fakeip.Store, *cachefile.CacheFile) {
	t.Helper()
	cache := cachefile.New(context.Background(), logger.NOP(), option.CacheFileOptions{
		Path: filepath.Join(t.TempDir(), "cache.db"), StoreFakeIP: true,
	})
	startTestCache(t, cache)
	ctx := service.ContextWith[adapter.CacheFile](context.Background(), cache)
	store, err := fakeip.NewStore(ctx, logger.NOP(), netip.MustParsePrefix("198.18.0.0/15"), netip.MustParsePrefix("fc00::/18"))
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := store.Close(); err != nil {
			t.Error(err)
		}
	})
	return store, cache
}

func TestFakeIPCreateAvoidsDatabaseReads(t *testing.T) {
	for _, family := range []string{"IPv4", "IPv6"} {
		t.Run(family, func(t *testing.T) {
			store, cache := newPersistentFakeIPStore(t)
			transactions := cache.DB.Stats().TxN
			isIPv6 := family == "IPv6"
			address, err := store.Create("new.example", isIPv6)
			if err != nil {
				t.Fatal(err)
			}
			if address.Is6() != isIPv6 {
				t.Fatalf("%s allocation returned %v", family, address)
			}
			if count := cache.DB.Stats().TxN - transactions; count != 0 {
				t.Fatalf("new allocation used %d read transactions", count)
			}
			if owner, found := store.Lookup(address); !found || owner != "new.example" {
				t.Fatalf("new address has wrong owner: %q %v", owner, found)
			}
		})
	}
}

// Use a fixed count to stay within the address range.
func BenchmarkFakeIPCreatePersistent(b *testing.B) {
	for _, family := range []string{"IPv4", "IPv6"} {
		b.Run(family, func(b *testing.B) {
			if b.N > 8192 {
				b.Skip("Use -benchtime=4096x to measure persistent allocations")
			}
			store, cache := newPersistentFakeIPStore(b)
			domains := make([]string, b.N)
			for i := range domains {
				domains[i] = fmt.Sprintf("fresh-%d.example", i)
			}
			isIPv6 := family == "IPv6"
			transactions := cache.DB.Stats().TxN
			b.ReportAllocs()
			b.ResetTimer()
			for _, domain := range domains {
				if _, err := store.Create(domain, isIPv6); err != nil {
					b.Fatal(err)
				}
			}
			b.StopTimer()
			b.ReportMetric(float64(cache.DB.Stats().TxN-transactions)/float64(b.N), "read-tx/op")
		})
	}
}
