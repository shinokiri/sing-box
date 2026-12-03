package cachefile

import (
	"bytes"
	"net/netip"
	"os"

	"github.com/sagernet/bbolt"
	bboltErrors "github.com/sagernet/bbolt/errors"
	"github.com/sagernet/sing-box/adapter"
)

const fakeipBucketPrefix = "fakeip_"

var (
	bucketFakeIP        = []byte(fakeipBucketPrefix + "address")
	bucketFakeIPDomain4 = []byte(fakeipBucketPrefix + "domain4")
	bucketFakeIPDomain6 = []byte(fakeipBucketPrefix + "domain6")
	keyMetadata         = []byte(fakeipBucketPrefix + "metadata")
)

type deletedFakeIP struct {
	address netip.Addr
	domain  string
}

func (c *CacheFile) loadFakeIP(db *bbolt.DB) error {
	fakeIPDomain := make(map[netip.Addr]string)
	fakeIPAddress4 := make(map[string]netip.Addr)
	fakeIPAddress6 := make(map[string]netip.Addr)
	err := db.View(func(tx *bbolt.Tx) error {
		addressBucket := tx.Bucket(bucketFakeIP)
		if addressBucket == nil {
			return nil
		}
		err := addressBucket.ForEach(func(key, value []byte) error {
			if bytes.Equal(key, keyMetadata) {
				return nil
			}
			address, ok := netip.AddrFromSlice(key)
			if !ok || len(value) == 0 {
				return nil
			}
			fakeIPDomain[address] = string(value)
			return nil
		})
		if err != nil {
			return err
		}
		if domain4Bucket := tx.Bucket(bucketFakeIPDomain4); domain4Bucket != nil {
			err = domain4Bucket.ForEach(func(key, value []byte) error {
				address, ok := netip.AddrFromSlice(value)
				if !ok || !address.Is4() || len(key) == 0 {
					return nil
				}
				domain := string(key)
				if fakeIPDomain[address] == domain {
					fakeIPAddress4[domain] = address
				}
				return nil
			})
			if err != nil {
				return err
			}
		}
		if domain6Bucket := tx.Bucket(bucketFakeIPDomain6); domain6Bucket != nil {
			err = domain6Bucket.ForEach(func(key, value []byte) error {
				address, ok := netip.AddrFromSlice(value)
				if !ok || !address.Is6() || len(key) == 0 {
					return nil
				}
				domain := string(key)
				if fakeIPDomain[address] == domain {
					fakeIPAddress6[domain] = address
				}
				return nil
			})
			if err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	c.fakeIPAccess.Lock()
	c.fakeIPDomain = fakeIPDomain
	c.fakeIPAddress4 = fakeIPAddress4
	c.fakeIPAddress6 = fakeIPAddress6
	c.fakeIPAccess.Unlock()
	return nil
}

func (c *CacheFile) FakeIPMetadata() *adapter.FakeIPMetadata {
	var metadata adapter.FakeIPMetadata
	err := c.view(func(tx *bbolt.Tx) error {
		bucket := tx.Bucket(bucketFakeIP)
		if bucket == nil {
			return os.ErrNotExist
		}
		metadataBinary := bucket.Get(keyMetadata)
		if len(metadataBinary) == 0 {
			return os.ErrInvalid
		}
		return metadata.UnmarshalBinary(metadataBinary)
	})
	if err != nil {
		return nil
	}
	return &metadata
}

// A single writer commits each batch and publishes its index changes in the
// same order. Readers keep using the previous committed index during disk I/O.
// Arrivals during an active write share the next transaction without a timer.
type fakeIPWrite struct {
	save    func(*bbolt.Tx) error
	publish func()
	err     error
}

type fakeIPBatch struct {
	writes []*fakeIPWrite
	done   chan struct{}
}

func (c *CacheFile) writeFakeIP(save func(*bbolt.Tx) error, publish func()) error {
	write := &fakeIPWrite{save: save, publish: publish}
	c.fakeIPQueueAccess.Lock()
	if batch := c.fakeIPNext; batch != nil {
		batch.writes = append(batch.writes, write)
		c.fakeIPQueueAccess.Unlock()
		<-batch.done
		return write.err
	}
	batch := &fakeIPBatch{writes: []*fakeIPWrite{write}, done: make(chan struct{})}
	c.fakeIPNext = batch
	c.fakeIPQueueAccess.Unlock()

	c.fakeIPWriter.Lock()
	c.fakeIPQueueAccess.Lock()
	c.fakeIPNext = nil
	c.fakeIPQueueAccess.Unlock()
	c.commitFakeIP(batch.writes)
	close(batch.done)
	c.fakeIPWriter.Unlock()
	return write.err
}

func (c *CacheFile) commitFakeIP(writes []*fakeIPWrite) {
	var database *bbolt.DB
	var invalidWrite bool
	err := c.update(func(tx *bbolt.Tx) error {
		database = tx.DB()
		for _, write := range writes {
			if err := write.save(tx); err != nil {
				invalidWrite = true
				return err
			}
		}
		return nil
	})
	if invalidWrite && len(writes) > 1 {
		// Isolate a bad record without dropping valid writes in the same batch.
		for i := range writes {
			c.commitFakeIP(writes[i : i+1])
		}
		return
	}
	if err == nil {
		c.dbAccess.RLock()
		if c.DB == database {
			c.fakeIPAccess.Lock()
			for _, write := range writes {
				if write.publish != nil {
					write.publish()
				}
			}
			c.fakeIPAccess.Unlock()
		} else {
			err = bboltErrors.ErrDatabaseNotOpen
		}
		c.dbAccess.RUnlock()
	}
	for _, write := range writes {
		write.err = err
	}
}

func (c *CacheFile) FakeIPSaveMetadata(metadata *adapter.FakeIPMetadata) error {
	return c.writeFakeIP(func(tx *bbolt.Tx) error {
		return putFakeIPMetadata(tx, metadata)
	}, nil)
}

func (c *CacheFile) FakeIPReserve(metadata *adapter.FakeIPMetadata, current netip.Addr, reservedEnd netip.Addr) error {
	var deleted []deletedFakeIP
	return c.writeFakeIP(func(tx *bbolt.Tx) error {
		if err := putFakeIPMetadata(tx, metadata); err != nil {
			return err
		}
		var err error
		deleted, err = deleteFakeIPRange(tx, current, reservedEnd)
		return err
	}, func() {
		for _, item := range deleted {
			delete(c.fakeIPDomain, item.address)
			addresses := c.fakeIPAddress4
			if item.address.Is6() {
				addresses = c.fakeIPAddress6
			}
			if addresses[item.domain] == item.address {
				delete(addresses, item.domain)
			}
		}
	})
}

func putFakeIPMetadata(tx *bbolt.Tx, metadata *adapter.FakeIPMetadata) error {
	bucket, err := tx.CreateBucketIfNotExists(bucketFakeIP)
	if err != nil {
		return err
	}
	metadataBinary, err := metadata.MarshalBinary()
	if err != nil {
		return err
	}
	return bucket.Put(keyMetadata, metadataBinary)
}

func deleteFakeIPRange(tx *bbolt.Tx, current netip.Addr, reservedEnd netip.Addr) ([]deletedFakeIP, error) {
	bucket := tx.Bucket(bucketFakeIP)
	if bucket == nil {
		return nil, nil
	}
	var domainBucket *bbolt.Bucket
	if current.Is4() {
		domainBucket = tx.Bucket(bucketFakeIPDomain4)
	} else {
		domainBucket = tx.Bucket(bucketFakeIPDomain6)
	}
	from := current.AsSlice()
	to := reservedEnd.AsSlice()
	wrapped := bytes.Compare(to, from) <= 0
	var addresses, domains [][]byte
	cursor := bucket.Cursor()
	for key, value := cursor.Seek(from); key != nil; key, value = cursor.Next() {
		if !wrapped && bytes.Compare(key, to) > 0 {
			break
		}
		if len(key) == len(from) && !bytes.Equal(key, from) {
			addresses = append(addresses, key)
			domains = append(domains, value)
		}
	}
	if wrapped {
		for key, value := cursor.First(); key != nil && bytes.Compare(key, to) <= 0; key, value = cursor.Next() {
			if len(key) == len(from) {
				addresses = append(addresses, key)
				domains = append(domains, value)
			}
		}
	}
	deleted := make([]deletedFakeIP, 0, len(addresses))
	for i, address := range addresses {
		if parsed, ok := netip.AddrFromSlice(address); ok {
			deleted = append(deleted, deletedFakeIP{
				address: parsed,
				domain:  string(domains[i]),
			})
		}
		err := bucket.Delete(address)
		if err != nil {
			return nil, err
		}
		if domainBucket != nil && bytes.Equal(domainBucket.Get(domains[i]), address) {
			err = domainBucket.Delete(domains[i])
			if err != nil {
				return nil, err
			}
		}
	}
	return deleted, nil
}

func (c *CacheFile) FakeIPStore(address netip.Addr, domain string) error {
	return c.writeFakeIP(func(tx *bbolt.Tx) error {
		return putFakeIP(tx, address, domain)
	}, func() {
		addresses := c.fakeIPAddress4
		if address.Is6() {
			addresses = c.fakeIPAddress6
		}
		if oldDomain, ok := c.fakeIPDomain[address]; ok && addresses[oldDomain] == address {
			delete(addresses, oldDomain)
		}
		if oldAddress, ok := addresses[domain]; ok && oldAddress != address {
			delete(c.fakeIPDomain, oldAddress)
		}
		addresses[domain] = address
		c.fakeIPDomain[address] = domain
	})
}

// Reuse the writable transaction's bucket cache on repeated mapping writes.
func fakeIPBucket(tx *bbolt.Tx, name []byte) (*bbolt.Bucket, error) {
	if bucket := tx.Bucket(name); bucket != nil {
		return bucket, nil
	}
	return tx.CreateBucketIfNotExists(name)
}

func putFakeIP(tx *bbolt.Tx, address netip.Addr, domain string) error {
	addressBucket, err := fakeIPBucket(tx, bucketFakeIP)
	if err != nil {
		return err
	}
	addressBytes := address.AsSlice()
	oldDomain := addressBucket.Get(addressBytes)
	var domainBucket *bbolt.Bucket
	if address.Is4() {
		domainBucket, err = fakeIPBucket(tx, bucketFakeIPDomain4)
	} else {
		domainBucket, err = fakeIPBucket(tx, bucketFakeIPDomain6)
	}
	if err != nil {
		return err
	}
	if oldDomain != nil && !bytes.Equal(oldDomain, []byte(domain)) && bytes.Equal(domainBucket.Get(oldDomain), addressBytes) {
		err = domainBucket.Delete(oldDomain)
		if err != nil {
			return err
		}
	}
	if oldAddress := domainBucket.Get([]byte(domain)); oldAddress != nil && !bytes.Equal(oldAddress, addressBytes) && bytes.Equal(addressBucket.Get(oldAddress), []byte(domain)) {
		err = addressBucket.Delete(oldAddress)
		if err != nil {
			return err
		}
	}
	err = addressBucket.Put(addressBytes, []byte(domain))
	if err != nil {
		return err
	}
	return domainBucket.Put([]byte(domain), addressBytes)
}

func (c *CacheFile) FakeIPLoad(address netip.Addr) (string, bool) {
	c.fakeIPAccess.RLock()
	domain, loaded := c.fakeIPDomain[address]
	c.fakeIPAccess.RUnlock()
	return domain, loaded
}

func (c *CacheFile) FakeIPLoadDomain(domain string, isIPv6 bool) (netip.Addr, bool) {
	c.fakeIPAccess.RLock()
	defer c.fakeIPAccess.RUnlock()
	if isIPv6 {
		address, loaded := c.fakeIPAddress6[domain]
		return address, loaded
	}
	address, loaded := c.fakeIPAddress4[domain]
	return address, loaded
}

func (c *CacheFile) FakeIPReset() error {
	return c.writeFakeIP(func(tx *bbolt.Tx) error {
		for _, bucketName := range [][]byte{bucketFakeIP, bucketFakeIPDomain4, bucketFakeIPDomain6} {
			if tx.Bucket(bucketName) == nil {
				continue
			}
			err := tx.DeleteBucket(bucketName)
			if err != nil {
				return err
			}
		}
		return nil
	}, func() {
		clear(c.fakeIPDomain)
		clear(c.fakeIPAddress4)
		clear(c.fakeIPAddress6)
	})
}
