package scribe

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"time"
)

type publishedManifest struct {
	Name     string                     `json:"name"`
	Version  string                     `json:"version"`
	Commit   string                     `json:"commit"`
	SyncedAt string                     `json:"synced_at"`
	Modules  map[string]json.RawMessage `json:"modules"`
}

type publishedModule struct {
	ID        string          `json:"id"`
	Content   string          `json:"content"`
	Metadata  json.RawMessage `json:"metadata"`
	UpdatedAt int64           `json:"updatedAt"`
}

// publish writes scribe:module:<id> for every module, then scribe:manifest,
// then removes module keys that are no longer in the catalog. Module keys go
// first so the UI never reads a manifest naming an unpublished module.
func (c *Catalog) publish(ctx context.Context, snap catalogSnapshot) error {
	now := c.now()
	manifest := publishedManifest{
		Name: snap.name, Version: snap.version, Commit: snap.commit,
		SyncedAt: now.UTC().Format(time.RFC3339),
		Modules:  make(map[string]json.RawMessage, len(snap.ids)),
	}
	for _, id := range snap.ids {
		module := snap.modules[id]
		manifest.Modules[id] = module.raw
		value, err := json.Marshal(publishedModule{ID: id, Content: string(module.Source), Metadata: module.raw, UpdatedAt: now.Unix()})
		if err != nil {
			return fmt.Errorf("encode module %s: %w", id, err)
		}
		if err := c.kv.SetValue(ctx, ValKeyModulePrefix+id, string(value)); err != nil {
			return fmt.Errorf("store module %s: %w", id, err)
		}
	}
	value, err := json.Marshal(manifest)
	if err != nil {
		return fmt.Errorf("encode manifest: %w", err)
	}
	if err := c.kv.SetValue(ctx, ValKeyManifestKey, string(value)); err != nil {
		return fmt.Errorf("store manifest: %w", err)
	}
	keys, err := c.kv.ListKeys(ctx, ValKeyModulePrefix+"*")
	if err != nil {
		return fmt.Errorf("list module keys: %w", err)
	}
	for _, key := range keys {
		id := strings.TrimPrefix(key, ValKeyModulePrefix)
		if _, ok := snap.modules[id]; ok || id == key {
			continue
		}
		if err := c.kv.DeleteValue(ctx, key); err != nil {
			slog.Warn("Failed to remove stale Scribe module key", "key", key, "error", err)
		}
	}
	return nil
}
