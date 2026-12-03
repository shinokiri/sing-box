package cachefile

import (
	"maps"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/sagernet/bbolt"
	"github.com/sagernet/sing-box/adapter"
)

func checkFakeIPDiskIndex(t testing.TB, cache *CacheFile) {
	t.Helper()
	disk := new(CacheFile)
	if err := disk.loadFakeIP(cache.DB); err != nil {
		t.Fatal(err)
	}
	cache.fakeIPAccess.RLock()
	defer cache.fakeIPAccess.RUnlock()
	if !maps.Equal(disk.fakeIPDomain, cache.fakeIPDomain) ||
		!maps.Equal(disk.fakeIPAddress4, cache.fakeIPAddress4) ||
		!maps.Equal(disk.fakeIPAddress6, cache.fakeIPAddress6) {
		t.Fatal("committed database and live FakeIP index disagree")
	}
}

func waitFakeIP(t *testing.T, ready func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !ready() {
		if time.Now().After(deadline) {
			t.Fatal("timed out waiting for FakeIP write")
		}
		time.Sleep(time.Millisecond)
	}
}

func TestFakeIPInterleavingCommits(t *testing.T) {
	for _, address := range []netip.Addr{netip.MustParseAddr("198.18.0.21"), netip.MustParseAddr("fc00::21")} {
		for _, scenario := range []string{"move", "reset-first", "reset-last", "reserve", "invalid"} {
			t.Run(address.String()+"/"+scenario, func(t *testing.T) {
				cache := newFakeIPTestCache(t)
				storeFakeIP(t, cache, address, "initial.example")
				put := func(a netip.Addr, d string) func() error { return func() error { return cache.FakeIPStore(a, d) } }
				writes := []func() error{put(address, "old.example"), put(address.Next(), "old.example"), put(address, "new.example")}
				switch scenario {
				case "reset-first":
					writes = append([]func() error{cache.FakeIPReset}, writes...)
				case "reset-last":
					writes = append(writes, cache.FakeIPReset)
				case "reserve":
					writes = append(writes, func() error { return cache.FakeIPReserve(&adapter.FakeIPMetadata{}, address, address.Next()) })
				case "invalid":
					writes = append([]func() error{put(address, strings.Repeat("x", bbolt.MaxKeySize+1))}, writes...)
				}
				// Hold the writer and enqueue operations in a known order. Every caller
				// must wait for the same real transaction, including administrative writes.
				cache.fakeIPWriter.Lock()
				locked := true
				defer func() {
					if locked {
						cache.fakeIPWriter.Unlock()
					}
				}()
				results := make([]chan error, len(writes))
				for i, op := range writes {
					results[i] = make(chan error, 1)
					go func() { results[i] <- op() }()
					waitFakeIP(t, func() bool {
						cache.fakeIPQueueAccess.Lock()
						defer cache.fakeIPQueueAccess.Unlock()
						return cache.fakeIPNext != nil && len(cache.fakeIPNext.writes) == i+1
					})
					select {
					case err := <-results[i]:
						t.Fatalf("write %d returned before commit: %v", i, err)
					default:
					}
				}
				if owner, _ := cache.FakeIPLoad(address); owner != "initial.example" {
					t.Fatal("pending write changed the visible owner")
				}
				var before int
				if err := cache.DB.View(func(tx *bbolt.Tx) error { before = tx.ID(); return nil }); err != nil {
					t.Fatal(err)
				}
				cache.fakeIPWriter.Unlock()
				locked = false
				for i, ch := range results {
					err := <-ch
					if (err != nil) != (scenario == "invalid" && i == 0) {
						t.Fatalf("write %d: %v", i, err)
					}
				}
				if scenario != "invalid" {
					if err := cache.DB.View(func(tx *bbolt.Tx) error {
						if tx.ID() != before+1 {
							t.Errorf("queued writes took %d transactions", tx.ID()-before)
						}
						return nil
					}); err != nil {
						t.Fatal(err)
					}
				}
				checkFakeIPDiskIndex(t, cache)
				got, ok := cache.FakeIPLoadDomain("new.example", address.Is6())
				if scenario == "reset-last" {
					if ok {
						t.Fatal("late write survived reset")
					}
				} else if !ok || got != address {
					t.Fatalf("new mapping: %v %v", got, ok)
				}
				got, ok = cache.FakeIPLoadDomain("old.example", address.Is6())
				if scenario == "reset-last" || scenario == "reserve" {
					if ok {
						t.Fatal("discarded address still indexed")
					}
				} else if !ok || got != address.Next() {
					t.Fatalf("moved mapping: %v %v", got, ok)
				}
				if _, ok := cache.FakeIPLoadDomain("initial.example", address.Is6()); ok {
					t.Fatal("original mapping survived reassignment")
				}
			})
		}
	}
}
