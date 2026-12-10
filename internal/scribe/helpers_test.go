package scribe

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/SiriusScan/go-api/sirius/store"
)

type memKV struct {
	mu      sync.Mutex
	values  map[string]string
	sets    int
	deletes int
}

func newMemKV() *memKV { return &memKV{values: map[string]string{}} }

func (m *memKV) SetValue(_ context.Context, key, value string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.values[key] = value
	m.sets++
	return nil
}
func (m *memKV) SetValueWithTTL(ctx context.Context, key, value string, _ int) error {
	return m.SetValue(ctx, key, value)
}
func (m *memKV) GetValue(_ context.Context, key string) (store.ValkeyResponse, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	value, ok := m.values[key]
	if !ok {
		return store.ValkeyResponse{}, store.ErrKeyNotFound
	}
	return store.ValkeyResponse{Message: store.ValkeyValue{Value: value}}, nil
}
func (m *memKV) GetTTL(context.Context, string) (int, error)   { return -1, nil }
func (m *memKV) SetExpire(context.Context, string, int) error { return nil }
func (m *memKV) ListKeys(_ context.Context, pattern string) ([]string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	prefix := strings.TrimSuffix(pattern, "*")
	var keys []string
	for key := range m.values {
		if strings.HasPrefix(key, prefix) {
			keys = append(keys, key)
		}
	}
	return keys, nil
}
func (m *memKV) DeleteValue(_ context.Context, key string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.values, key)
	m.deletes++
	return nil
}
func (m *memKV) Close() error { return nil }

func (m *memKV) get(key string) (string, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	value, ok := m.values[key]
	return value, ok
}

// fixtureRepo writes a module repo with one manifest entry per module.
type fixtureRepo struct {
	t       *testing.T
	base    string
	entries map[string]map[string]any
	version string
	schema  int
}

func newFixtureRepo(t *testing.T) *fixtureRepo {
	t.Helper()
	base := t.TempDir()
	if err := os.MkdirAll(filepath.Join(base, ModuleDir), 0o755); err != nil {
		t.Fatal(err)
	}
	return &fixtureRepo{t: t, base: base, entries: map[string]map[string]any{}, version: "1.0.0", schema: 1}
}

// add writes scribe/<id>.lua and a matching manifest entry.
func (r *fixtureRepo) add(id, source string, overrides map[string]any) map[string]any {
	r.t.Helper()
	rel := path.Join(ModuleDir, id+".lua")
	if err := os.WriteFile(filepath.Join(r.base, filepath.FromSlash(rel)), []byte(source), 0o644); err != nil {
		r.t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(source))
	entry := map[string]any{
		"id": id, "path": rel, "sha256": hex.EncodeToString(sum[:]), "dialect": "sirius",
		"min_api_version": 1, "title": "Fixture " + id, "description": "Fixture module " + id,
		"severity": "medium", "capabilities": []string{"http.get"}, "enabled_by_default": false,
	}
	for k, v := range overrides {
		entry[k] = v
	}
	r.entries[id] = entry
	return entry
}

func (r *fixtureRepo) writeManifest() {
	r.t.Helper()
	data, err := json.Marshal(map[string]any{"schema_version": r.schema, "name": "sirius-scribe", "version": r.version, "modules": r.entries})
	if err != nil {
		r.t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(r.base, ModuleDir, ManifestFile), data, 0o644); err != nil {
		r.t.Fatal(err)
	}
}

func (r *fixtureRepo) catalog(kv store.KVStore) *Catalog {
	r.t.Helper()
	r.writeManifest()
	c := NewCatalog(r.base, kv)
	if err := c.Refresh(context.Background()); err != nil {
		r.t.Fatalf("refresh: %v", err)
	}
	return c
}

func moduleIDs(c *Catalog) []string {
	var ids []string
	for _, m := range c.Modules() {
		ids = append(ids, m.ID)
	}
	return ids
}

func luaModule(body string) string {
	return fmt.Sprintf("return {\n  api_version = 1,\n%s\n}\n", body)
}
