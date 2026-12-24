package appegress

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/sagernet/sing-box/option"
)

// Store lives in an Android application's noBackupFilesDir. The path is never
// taken from a profile, its working directory, or a command-server request.
type Store string

type storeKey struct{}

const (
	maxBytes = 48 * 1024
	ordinary = "ordinary-v1\n"
	armed    = "guard-v1\n"
	paused   = "paused-v2\n"
	blocked  = "app egress: choose a mode or repair the local policy in Settings"
)

var (
	unavailable = errors.New(blocked)
	storeMu     sync.Mutex
)

// Both migrated and newly edited selections use a single routing path.
func WithSelections(ctx context.Context, store Store) context.Context {
	return context.WithValue(ctx, storeKey{}, store)
}

// Apply returns a receipt only for a successfully constructed, usable policy.
// A missing relay or upstream resolver still installs terminal reject rules.
func Apply(ctx context.Context, o *option.Options) (string, error) {
	store, present := ctx.Value(storeKey{}).(Store)
	if !present {
		return "", nil
	} // non-Android clients
	policy, digest, err := store.read()
	if err != nil || policy == nil {
		return "", err
	}
	if err = policy.selection().policy().install(o); err != nil {
		return "", err
	}
	for _, server := range o.DNS.Servers {
		if server.Tag == dnsTag {
			return digest, nil
		}
	}
	return "", nil
}

func (s Store) path(key string) string { return filepath.Join(string(s), key) }

func (s Store) valid() bool {
	return filepath.IsAbs(string(s)) && filepath.Clean(string(s)) == string(s) && string(s) != "/"
}

func (s Store) get(key string, max int) ([]byte, error) {
	info, err := os.Lstat(s.path(key))
	if err != nil || !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > int64(max) || info.Mode().Perm()&0077 != 0 {
		return nil, unavailable
	}
	file, err := os.Open(s.path(key))
	if err != nil {
		return nil, unavailable
	}
	defer file.Close()
	check, err := file.Stat()
	if err != nil || !os.SameFile(check, info) {
		return nil, unavailable
	}
	data, err := io.ReadAll(io.LimitReader(file, int64(max)+1))
	if err != nil || int64(len(data)) != info.Size() {
		return nil, unavailable
	}
	return data, nil
}

func (s Store) present(key string) bool {
	_, err := os.Lstat(s.path(key))
	return !errors.Is(err, os.ErrNotExist)
}

// No state, partial state and unsupported state all fail closed. In particular
// uninstalling a policy file never selects ordinary mode.
func (s Store) read() (*Policy, string, error) {
	storeMu.Lock()
	defer storeMu.Unlock()
	return s.readLocked(false)
}

func (s Store) readLocked(includePaused bool) (*Policy, string, error) {
	if !s.valid() {
		return nil, "", unavailable
	}
	info, err := os.Lstat(string(s))
	if err != nil || !info.IsDir() || info.Mode().Perm()&0077 != 0 {
		return nil, "", unavailable
	}
	mode, err := s.get("mode", 32)
	if err != nil {
		return nil, "", unavailable
	}
	if string(mode) == ordinary && !s.present("required") && !s.present("policy") {
		return nil, "", nil
	}
	marker, err := s.get("required", 32)
	if (string(mode) != armed && string(mode) != paused) || err != nil || string(marker) != armed {
		return nil, "", unavailable
	}
	data, err := s.get("policy", maxBytes+65)
	if err != nil || len(data) < 67 || data[64] != '\n' {
		return nil, "", unavailable
	}
	digest := fingerprint(data[65:])
	if string(data[:64]) != digest {
		return nil, "", unavailable
	}
	policy, err := parsePolicy(data[65:])
	if err != nil {
		return nil, "", err
	}
	if string(mode) == paused && !includePaused {
		return nil, "", nil
	}
	return policy, digest, nil
}

// Returns only a digest, or a non-secret state for the settings screen.
func (s Store) State() string {
	p, digest, err := s.read()
	if err != nil {
		return "locked"
	}
	if p == nil {
		return "ordinary"
	}
	return digest
}

func fingerprint(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func (s Store) prepare() error {
	if !s.valid() {
		return unavailable
	}
	if err := os.Mkdir(string(s), 0700); err != nil && !os.IsExist(err) {
		return unavailable
	}
	d, err := os.Lstat(string(s))
	if err != nil || !d.IsDir() || d.Mode().Perm()&0077 != 0 {
		return unavailable
	}
	return nil
}

// commit() never replaces an existing file until the complete replacement is
// durable. A failed update can leave the previous policy in force or lock the
// app; it cannot enable ordinary routing.
func (s Store) commit(key string, data []byte) error {
	temp, err := os.CreateTemp(string(s), ".pending-")
	if err != nil {
		return unavailable
	}
	defer os.Remove(temp.Name())
	_, err = temp.Write(data)
	if err == nil {
		err = temp.Sync()
	}
	if closeErr := temp.Close(); err != nil || closeErr != nil {
		return unavailable
	}
	if os.Rename(temp.Name(), s.path(key)) != nil {
		return unavailable
	}
	dir, err := os.Open(string(s))
	if err != nil {
		return unavailable
	}
	defer dir.Close()
	if dir.Sync() != nil {
		return unavailable
	}
	return nil
}

// SelectOrdinary initializes only an empty directory on first run.
func (s Store) SelectOrdinary() error {
	storeMu.Lock()
	defer storeMu.Unlock()
	if s.prepare() != nil || s.present("required") || s.present("policy") || s.present("mode") {
		return unavailable
	}
	return s.commit("mode", []byte(ordinary))
}

func (s Store) Save(data []byte) error {
	if _, err := parsePolicy(data); err != nil {
		return err
	}
	storeMu.Lock()
	defer storeMu.Unlock()
	if s.prepare() != nil {
		return unavailable
	}
	if s.commit("required", []byte(armed)) != nil {
		return unavailable
	}
	if s.commit("policy", append([]byte(fingerprint(data)+"\n"), data...)) != nil {
		return unavailable
	}
	return s.commit("mode", []byte(armed))
}

// encoding/json accepts duplicate and case-insensitive members. Only the
// documented, exact field names are valid in a local security policy.
func exactObject(data []byte, keys string, nested bool) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return invalid
	}
	seen := make(map[string]bool)
	for dec.More() {
		tok, err := dec.Token()
		k, ok := tok.(string)
		if err != nil || !ok || k == "" || strings.Contains(k, "|") || seen[k] || !strings.Contains(keys, "|"+k+"|") {
			return invalid
		}
		seen[k] = true
		var raw json.RawMessage
		if dec.Decode(&raw) != nil || bytes.Equal(raw, []byte("null")) {
			return invalid
		}
		if nested && k == "deny" && exactObject(raw, "|exact|suffix|keyword|", false) != nil {
			return invalid
		}
	}
	if tok, err := dec.Token(); err != nil || tok != json.Delim('}') || dec.Decode(new(any)) != io.EOF {
		return invalid
	}
	return nil
}

func parsePolicy(data []byte) (*Policy, error) {
	var version struct{ Schema int }
	if len(data) > 0 && len(data) <= maxBytes && json.Unmarshal(data, &version) == nil && version.Schema == 2 {
		return parseSelection(data)
	}
	if len(data) == 0 || len(data) > maxBytes || !utf8.Valid(data) ||
		exactObject(data, "|schema|group|packages|uids|snell_pins|udp_resolver_pin|deny|block_udp_443|require_name|raw_exceptions|", true) != nil {
		return nil, invalid
	}
	var p Policy
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if dec.Decode(&p) != nil {
		return nil, invalid
	}
	scope, err := p.scope()
	if err != nil || (!p.RequireName && len(p.RawExceptions) > 0) {
		return nil, invalid
	}
	if _, _, err = p.compile(scope, true, "", nil); err != nil {
		return nil, invalid
	}
	return &p, nil
}
