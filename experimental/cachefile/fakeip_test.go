package cachefile

import (
	"context"
	"net/netip"
	"path/filepath"
	"testing"

	"github.com/sagernet/bbolt"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/logger"
)

func newFakeIPTestCache(t testing.TB) *CacheFile {
	t.Helper()
	cache, _ := newFakeIPTestCacheWithScope(t)
	return cache
}

func newFakeIPTestCacheWithScope(t testing.TB) (*CacheFile, *adapter.Scope) {
	t.Helper()
	cache := New(context.Background(), logger.NOP(), option.CacheFileOptions{
		Path:        filepath.Join(t.TempDir(), "cache.db"),
		StoreFakeIP: true,
	})
	scope := adapter.NewScope(context.Background(), logger.NOP())
	if err := cache.Start(adapter.StartStateInitialize, scope); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := scope.Close(); err != nil {
			t.Error(err)
		}
	})
	return cache, scope
}

func storeFakeIP(t testing.TB, cache *CacheFile, address netip.Addr, domain string) {
	t.Helper()
	if err := cache.FakeIPStore(address, domain); err != nil {
		t.Fatal(err)
	}
}

func TestFakeIPReassignment(t *testing.T) {
	for _, address := range []netip.Addr{netip.MustParseAddr("198.18.0.21"), netip.MustParseAddr("fc00::21")} {
		cache := newFakeIPTestCache(t)
		storeFakeIP(t, cache, address, "linux.do")
		storeFakeIP(t, cache, address, "ywaqstatic.yuewen.com")
		if got, ok := cache.FakeIPLoad(address); !ok || got != "ywaqstatic.yuewen.com" {
			t.Fatalf("reverse mapping: %q %v", got, ok)
		}
		if got, ok := cache.FakeIPLoadDomain("ywaqstatic.yuewen.com", address.Is6()); !ok || got != address {
			t.Fatalf("forward mapping: %v %v", got, ok)
		}
		if _, ok := cache.FakeIPLoadDomain("linux.do", address.Is6()); ok {
			t.Fatal("stale forward mapping")
		}
		checkFakeIPDiskIndex(t, cache)
	}
}

func TestFakeIPResetMissingAddressFamily(t *testing.T) {
	for _, addressText := range []string{"198.18.0.21", "fc00::21"} {
		t.Run(addressText, func(t *testing.T) {
			cache := newFakeIPTestCache(t)
			address := netip.MustParseAddr(addressText)
			if err := cache.FakeIPStore(address, "linux.do"); err != nil {
				t.Fatal(err)
			}
			if err := cache.FakeIPReset(); err != nil {
				t.Errorf("reset of a single-family cache failed: %v", err)
			}
			if domain, found := cache.FakeIPLoad(address); found {
				t.Errorf("reverse mapping survived reset: %v -> %s", address, domain)
			}
			if got, found := cache.FakeIPLoadDomain("linux.do", address.Is6()); found {
				t.Errorf("forward mapping survived reset: linux.do -> %v", got)
			}
		})
	}
}

func TestPutFakeIPPreservesMovedDomain(t *testing.T) {
	cache := newFakeIPTestCache(t)
	oldAddress := netip.MustParseAddr("198.18.0.21")
	newAddress := netip.MustParseAddr("198.18.0.22")
	err := cache.DB.Update(func(tx *bbolt.Tx) error {
		if err := putFakeIP(tx, oldAddress, "linux.do"); err != nil {
			return err
		}
		// Move the domain before reassigning the address it used to own.
		if err := putFakeIP(tx, newAddress, "linux.do"); err != nil {
			return err
		}
		return putFakeIP(tx, oldAddress, "ywaqstatic.yuewen.com")
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := cache.loadFakeIP(cache.DB); err != nil {
		t.Fatal(err)
	}
	if got, found := cache.FakeIPLoadDomain("linux.do", false); !found || got != newAddress {
		t.Errorf("replacement deleted a newer forward mapping: got %v, %v; want %v", got, found, newAddress)
	}
}

func TestFakeIPResetEmptyCache(t *testing.T) {
	cache := newFakeIPTestCache(t)
	for range 2 {
		if err := cache.FakeIPReset(); err != nil {
			t.Errorf("reset must allow absent buckets: %v", err)
		}
	}
}

func TestFakeIPMetadataSurvivesReads(t *testing.T) {
	cache := newFakeIPTestCache(t)
	metadata := &adapter.FakeIPMetadata{
		Inet4Range:   netip.MustParsePrefix("198.18.0.0/15"),
		Inet4Current: netip.MustParseAddr("198.18.4.21"),
	}
	if err := cache.FakeIPSaveMetadata(metadata); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		got := cache.FakeIPMetadata()
		if got == nil || got.Inet4Range != metadata.Inet4Range || got.Inet4Current != metadata.Inet4Current {
			t.Fatalf("metadata was consumed or changed during read: %v", got)
		}
	}
	if err := cache.FakeIPReset(); err != nil {
		t.Fatal(err)
	}
	if got := cache.FakeIPMetadata(); got != nil {
		t.Fatalf("reset retained metadata: %v", got)
	}
}
func TestPutFakeIPPreservesOwnerOfStaleForwardRecord(t *testing.T) {
	for _, addr := range []netip.Addr{netip.MustParseAddr("198.18.0.21"), netip.MustParseAddr("fc00::21")} {
		cache := newFakeIPTestCache(t)
		storeFakeIP(t, cache, addr, "owner.example")
		bucket := bucketFakeIPDomain4
		if addr.Is6() {
			bucket = bucketFakeIPDomain6
		}
		if err := cache.DB.Update(func(tx *bbolt.Tx) error {
			return tx.Bucket(bucket).Put([]byte("stale.example"), addr.AsSlice())
		}); err != nil {
			t.Fatal(err)
		}
		if err := cache.loadFakeIP(cache.DB); err != nil {
			t.Fatal(err)
		}
		storeFakeIP(t, cache, addr.Next(), "stale.example")
		if owner, ok := cache.FakeIPLoad(addr); !ok || owner != "owner.example" {
			t.Fatalf("lost existing owner: %q %v", owner, ok)
		}
		checkFakeIPDiskIndex(t, cache)
	}
}
