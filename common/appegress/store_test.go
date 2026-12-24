package appegress

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
)

func fixtureData(t *testing.T) []byte {
	t.Helper()
	policy, _ := fixture()
	data, err := json.Marshal(policy)
	require.NoError(t, err)
	return data
}

func TestExplicitModeAndStickyProtection(t *testing.T) {
	store := Store(filepath.Join(t.TempDir(), "guard"))
	ctx := WithSelections(context.Background(), store)
	_, o := fixture()
	_, err := Apply(ctx, &o)
	require.Error(t, err)
	require.Equal(t, "locked", store.State())
	require.NoError(t, store.SelectOrdinary())
	require.Equal(t, "ordinary", store.State())
	digest, err := Apply(ctx, &o)
	require.NoError(t, err)
	require.Empty(t, digest)
	require.Nil(t, o.Route)
	data := fixtureData(t)
	require.NoError(t, store.Save(data))
	require.Error(t, store.SelectOrdinary())
	require.Equal(t, fingerprint(data), Store(string(store)).State())
	digest, err = Apply(ctx, &o)
	require.NoError(t, err)
	require.Equal(t, fingerprint(data), digest)
	require.NotEmpty(t, o.Route.Rules)
	require.NotEmpty(t, o.DNS.Rules)
	require.Error(t, store.Save([]byte("{}")))
	require.Equal(t, fingerprint(data), store.State())
	_, second := fixture()
	_, err = Apply(context.Background(), &second)
	require.NoError(t, err)
	require.Nil(t, second.Route)
	_, err = Apply(WithSelections(context.Background(), ""), &second)
	require.Error(t, err)
}

func TestNoPartialEnrollmentOrSilentReset(t *testing.T) {
	data := fixtureData(t)
	for _, attack := range []string{"no-mode", "no-policy", "no-marker", "downgrade", "bitflip", "truncated", "unsigned", "unknown-version", "symlink", "directory", "wide-mode", "oversized", "stale-temp", "interrupted-enrollment", "empty-policy", "parent-link"} {
		t.Run(attack, func(t *testing.T) {
			store := LoopbackStore(t)
			mode := store.path("mode")
			file := store.path("policy")
			marker := store.path("required")
			switch attack {
			case "no-mode":
				require.NoError(t, os.Remove(mode))
			case "no-policy":
				require.NoError(t, os.Remove(file))
			case "no-marker":
				require.NoError(t, os.Remove(marker))
			case "downgrade":
				require.NoError(t, os.WriteFile(mode, []byte(ordinary), 0600))
			case "bitflip":
				b, err := os.ReadFile(file)
				require.NoError(t, err)
				b[80] ^= 1
				require.NoError(t, os.WriteFile(file, b, 0600))
			case "truncated":
				require.NoError(t, os.Truncate(file, 66))
			case "empty-policy":
				require.NoError(t, os.Truncate(file, 0))
			case "unsigned":
				require.NoError(t, os.WriteFile(file, data, 0600))
			case "unknown-version":
				require.NoError(t, os.WriteFile(mode, []byte("guard-v2\n"), 0600))
			case "symlink":
				require.NoError(t, os.Rename(file, file+".bak"))
				require.NoError(t, os.Symlink(file+".bak", file))
			case "directory":
				require.NoError(t, os.Remove(file))
				require.NoError(t, os.Mkdir(file, 0700))
			case "wide-mode":
				require.NoError(t, os.Chmod(file, 0644))
			case "oversized":
				require.NoError(t, os.Truncate(file, 2*maxBytes))
			case "stale-temp":
				require.NoError(t, os.Rename(file, store.path(".pending-new")))
			case "interrupted-enrollment":
				require.NoError(t, os.WriteFile(mode, []byte(ordinary), 0600))
				require.NoError(t, os.Remove(file))
			case "parent-link":
				link := string(store) + "-link"
				require.NoError(t, os.Symlink(string(store), link))
				store = Store(link)
			}
			require.Equal(t, "locked", store.State())
			require.Error(t, store.SelectOrdinary())
			_, o := fixture()
			_, err := Apply(WithSelections(context.Background(), store), &o)
			require.Error(t, err)
			require.Nil(t, o.Route)
		})
	}
}

func TestStrictPrivatePolicy(t *testing.T) {
	raw := string(fixtureData(t))
	for _, data := range []string{
		"", "null", raw + raw, raw + "[]", strings.Repeat("x", maxBytes+1),
		strings.Replace(raw, "schema", "Schema", 1),
		strings.Replace(raw, "schema", "\\u0073chema", 1)[:len(raw)-3],
		strings.Replace(raw, "{", `{"extra":true,`, 1),
		strings.Replace(raw, "{", `{"schema":1,`, 1),
		strings.Replace(raw, "{", `{"\u0073chema":2,`, 1),
		strings.Replace(raw, "{", `{"packages":null,`, 1),
		strings.Replace(raw, "{", `{"deny":{"exact":[],"exact":[]},`, 1),
		strings.Replace(raw, "exact", "exact|suffix", 1),
		strings.Replace(raw, "exact", "exACT", 1),
		strings.Replace(raw, "exact", `exact":[],"exact`, 1),
		strings.Replace(raw, "app.first", "app.*", 1),
		strings.Replace(raw, "app.first", "app.second", 1),
		strings.Replace(raw, "203.0.113.0/24", "0.0.0.0/0", 1),
		strings.Replace(raw, "app.first", "ÿ", 1),
	} {
		_, err := parsePolicy([]byte(data))
		require.Error(t, err)
	}
}

func TestReplacePolicyWithoutUnprotectedInterval(t *testing.T) {
	store := LoopbackStore(t)
	a := fixtureData(t)
	b := bytes.Replace(a, []byte("Protected"), []byte("OtherGroup"), 1)
	var wait sync.WaitGroup
	ctx := WithSelections(context.Background(), store)
	for i := 0; i < 5; i++ {
		wait.Add(1)
		go func() {
			defer wait.Done()
			for j := 0; j < 16; j++ {
				_, o := fixture()
				digest, err := Apply(ctx, &o)
				if err != nil || digest != fingerprint(a) && digest != fingerprint(b) || o.Route == nil || len(o.Route.Rules) == 0 {
					t.Error("reader observed an unsecured or partial revision")
					return
				}
			}
		}()
	}
	for i := 0; i < 6; i++ {
		require.NoError(t, store.Save(b))
		require.NoError(t, store.Save(a))
	}
	wait.Wait()
}
