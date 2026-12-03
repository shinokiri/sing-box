package cachefile

import (
	"fmt"

	"github.com/sagernet/bbolt"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestFakeIPReadDuringDatabaseWrite(t *testing.T) {
	cache := newFakeIPTestCache(t)
	address := netip.MustParseAddr("198.18.0.2")
	storeFakeIP(t, cache, address, "disk.example")
	blocker, err := cache.DB.Begin(true)
	if err != nil {
		t.Fatal(err)
	}
	defer blocker.Rollback()
	done := make(chan error, 1)
	go func() { done <- cache.FakeIPStore(address, "replacement.example") }()
	waitFakeIP(t, func() bool {
		if cache.fakeIPWriter.TryLock() {
			cache.fakeIPWriter.Unlock()
			return false
		}
		return true
	})
	if got, found := cache.FakeIPLoadDomain("disk.example", false); !found || got != address {
		t.Fatalf("blocked writer hid committed mapping: %v %v", got, found)
	}
	if _, found := cache.FakeIPLoadDomain("replacement.example", false); found {
		t.Fatal("uncommitted mapping visible")
	}
	if err := blocker.Rollback(); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	checkFakeIPDiskIndex(t, cache)
}

func BenchmarkFakeIPMixed(b *testing.B) {
	cache := newFakeIPTestCache(b)
	const entries = 8192
	domains := make([]string, entries)
	addresses := make([]netip.Addr, entries)
	address := netip.MustParseAddr("198.18.0.2")
	for i := range domains {
		domains[i] = fmt.Sprintf("read-%d.example", i)
		addresses[i] = address
		address = address.Next()
	}
	if err := cache.DB.Update(func(tx *bbolt.Tx) error {
		for i, addr := range addresses {
			if err := putFakeIP(tx, addr, domains[i]); err != nil {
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
	writes := make([]string, 64)
	writeAddresses := make([]netip.Addr, 64)
	address = netip.MustParseAddr("198.19.0.2")
	for i := range writes {
		writes[i] = fmt.Sprintf("write-%d.example", i)
		writeAddresses[i] = address
		address = address.Next()
	}
	var sequence atomic.Uint64
	var sampleAccess sync.Mutex
	var writeSamples []int64
	b.ReportAllocs()
	b.ResetTimer()
	// Each 64th operation commits an unrelated mapping while readers use the index.
	b.RunParallel(func(pb *testing.PB) {
		localWrites := make([]int64, 0, 4096)
		for pb.Next() {
			op := sequence.Add(1)
			if op%64 != 0 {
				i := op & (entries - 1)
				if got, found := cache.FakeIPLoadDomain(domains[i], false); !found || got != addresses[i] {
					b.Errorf("stable read mapping changed: %v, %v", got, found)
				}
				continue
			}
			i := (op / 64) & 63
			start := time.Now()
			storeFakeIP(b, cache, writeAddresses[i], writes[i])
			localWrites = append(localWrites, time.Since(start).Nanoseconds())

		}
		sampleAccess.Lock()
		writeSamples = append(writeSamples, localWrites...)
		sampleAccess.Unlock()
	})
	b.StopTimer()
	slices.Sort(writeSamples)
	if len(writeSamples) > 0 {
		b.ReportMetric(float64(writeSamples[(len(writeSamples)-1)*95/100]), "commit-p95-ns")
		b.ReportMetric(float64(writeSamples[(len(writeSamples)-1)*99/100]), "commit-p99-ns")
	}
}
