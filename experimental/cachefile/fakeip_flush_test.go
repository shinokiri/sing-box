package cachefile

import (
	"fmt"
	"net/netip"
	"testing"

	"github.com/sagernet/bbolt"
)

func TestFakeIPPreservesMovedDomain(t *testing.T) {
	for _, old := range []netip.Addr{netip.MustParseAddr("198.18.0.21"), netip.MustParseAddr("fc00::21")} {
		cache := newFakeIPTestCache(t)
		storeFakeIP(t, cache, old, "linux.do")
		storeFakeIP(t, cache, old.Next(), "linux.do")
		if _, ok := cache.FakeIPLoad(old); ok {
			t.Fatal("stale reverse mapping after domain move")
		}
		storeFakeIP(t, cache, old, "ywaqstatic.yuewen.com")
		if got, ok := cache.FakeIPLoadDomain("linux.do", old.Is6()); !ok || got != old.Next() {
			t.Fatalf("domain move: %v %v", got, ok)
		}
		checkFakeIPDiskIndex(t, cache)
	}
}

func BenchmarkFakeIPLoadDomain(b *testing.B) {
	for _, count := range []int{256, 8192} {
		b.Run(fmt.Sprint(count), func(b *testing.B) {
			cache := newFakeIPTestCache(b)
			addresses, domains := fakeIPFlushInputs(count)
			if err := cache.DB.Update(func(tx *bbolt.Tx) error {
				for i, addr := range addresses {
					if err := putFakeIP(tx, addr, domains[0][i]); err != nil {
						return err
					}
				}
				return nil
			}); err != nil {
				b.Fatal(err)
			}
			if err := cache.loadFakeIP(cache.DB); err != nil {
				b.Fatal(err)
			}
			transactions := cache.DB.Stats().TxN
			b.ReportAllocs()
			i := 0
			for b.Loop() {
				n := i & (count - 1)
				got, ok := cache.FakeIPLoadDomain(domains[0][n], addresses[n].Is6())
				if !ok || got != addresses[n] {
					b.Fatal("incorrect indexed lookup")
				}
				i++
			}
			b.ReportMetric(float64(cache.DB.Stats().TxN-transactions)/float64(b.N), "read-tx/op")
		})
	}
}
