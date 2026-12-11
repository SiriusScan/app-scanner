# NSE (Nmap Script Engine) Package

For the current cross-component ownership, deletion, atomic update, and isolated
functional-test contract, see [NSE catalog consistency](../../documentation/nse-catalog-consistency.md).

This package manages NSE scripts in the Sirius Scanner, providing a robust synchronization system between local scripts, a global ValKey store, and Git repositories. The system ensures consistent script management across Docker containers while maintaining script integrity and version control.

## Core Components

### 1. Directory Structure

```
/opt/sirius/nse/               # Base directory in Docker
├── manifest.json            # Repository list manifest
├── sirius-scripts/             # Repository directory
│   ├── manifest.json      # Repository manifest
│   └── nse/              # NSE scripts directory (legacy checkouts: scripts/)
│       └── vulners.nse  # Example script
```

### 2. Manifest System

The NSE system uses several types of manifests that work together:

1. **Repository List Manifest** (`manifest.json`)

   - Lists all NSE script repositories
   - Example:

   ```json
   {
     "repositories": [
       {
         "name": "sirius-scripts",
         "url": "https://github.com/SiriusScan/sirius-scripts.git"
       }
     ]
   }
   ```

2. **Repository Manifest** (`<repo>/manifest.json`)

   - Source of truth for script definitions
   - Contains script metadata and paths
   - Example:

   ```json
   {
     "name": "sirius-scripts",
     "version": "0.1.0",
     "description": "NSE scripts for Sirius",
     "scripts": {
       "vulners": {
         "name": "vulners",
         "path": "nse/vulners.nse",
         "protocol": "*"
       }
     }
   }
   ```

3. **Global Manifests** (ValKey)

   - `nse:repo-manifest` - Global repository list
   - `nse:manifest` - Global script manifest
   - Take precedence over local manifests
   - Enable cross-container synchronization

4. **Local Manifests** (Memory)
   - Working copies in each container
   - Synchronized with global manifests
   - Used for script execution

### 3. Synchronization System

The sync system follows a priority-based approach:

```
Global ValKey > Local Files > Built-in Defaults
```

Key features:

- Automatic initialization of empty manifests
- Built-in repository list as fallback
- Preservation of script content during syncs
- Proper error handling for missing scripts
- Atomic updates to prevent partial states

### 3a. Runtime module updates

The scanner keeps the module repository (`NSE_BASE_PATH`, a git checkout of
`sirius-scripts`) current without an image rebuild. Each **cycle**:

1. `git fetch --quiet --no-tags --no-recurse-submodules -- <NSE_REPO_URL> <NSE_REPO_REF>`
   with a hard timeout (60s), `GIT_TERMINAL_PROMPT=0`,
   `GIT_ALLOW_PROTOCOL=https:ssh:file`, `-c safe.directory=<path>`,
   `-c core.hooksPath=/dev/null`, `-c core.fsmonitor=false` and
   `-c protocol.ext.allow=never`. URLs and refs are validated before running
   git (schemes `https`, `ssh`, `file` only; no leading `-`, whitespace or
   control characters). A full 40-hex commit SHA pins the checkout and never
   auto-moves. The fetch runs outside any lock and never touches the working
   tree. `NSE_REPO_URL` wins over the checkout's `origin` remote.
2. If the fetched commit differs from `HEAD`, validate it from the git object
   store (`git show`) before touching the working tree: root `manifest.json`
   must parse with a `scripts` object, and `scribe/manifest.json` (when present)
   must parse as a JSON object. On validation failure the installed revision
   stays in service until the next check.
3. Only while **no per-host scan is executing** in this process (a
   writer-preferring gate holds new per-host scans for up to 5 minutes while
   draining active ones, then defers until the next trigger; scan admission
   waits only for an active rewrite): detach `HEAD` and
   `git reset --hard <fetched commit> --` (rolling back to the previous commit
   on reset failure). `git clean` is never run, so untracked files (user-created
   scripts materialized by the sync) survive. The whole tree is updated,
   including `defaults.json` and `scribe/`.
4. Re-sync the NSE catalog into ValKey (`nse:manifest`, `nse:script:<id>`),
   re-run system-template initialization, update the active commit, then run
   every hook registered with `ScanManager.RegisterModuleSyncHook` (including
   the Scribe catalog refresh).
5. Log one audit line (`Module repository revision activated`) with full old
   and new SHAs whenever the revision changes, plus one cycle summary line
   (added/updated/kept/removed/skipped and duration).

Triggers: process startup (waits at most 20s for the first fetch before
listening on the installed revision; a slow first fetch completes and activates
in the background), every `NSE_SYNC_INTERVAL`, and the `scan_control` message
`{"action":"sync_modules","timestamp":"<RFC3339>"}` (no `scan_id`; requests
while one is pending are coalesced). Any failure (offline, DNS, auth, timeout,
invalid revision, not a git repository) is a warning; the existing tree stays
in use. `ScanManager.ModuleRepoCommit()` returns the checked-out commit.

| Variable | Default | Meaning |
| --- | --- | --- |
| `NSE_REPO_URL` | `https://github.com/SiriusScan/sirius-scripts.git` | Fetch source (`https`, `ssh`, `file` schemes only) |
| `NSE_BASE_PATH` | `/sirius-scripts` | Module repository checkout |
| `NSE_FETCH_TIMEOUT` | `60s` | Timeout bounding every git network fetch |
| `NSE_REPO_REF` | `main` | Branch, tag or pinned 40-hex commit SHA to follow |
| `NSE_SYNC_INTERVAL` | `1h` | Go duration between checks; `0` disables the periodic check |
| `NSE_AUTO_UPDATE` | `true` | `false` disables every network fetch (air-gapped installs) |

Without a volume, a recreated container starts from the commit baked into the
image and catches up on its startup cycle.

### 3b. Repository content vs. user edits

Script envelopes (`nse:script:<id>`) record `repoSha256`, the SHA-256 of the
last body the repository provided, and `repoCommit`, the commit it came from
(both optional; older envelopes have neither). When the repository body
differs from the stored body:

- **Hash present**: if the stored body still hashes to `repoSha256` the user
  never edited it, so the repository body replaces it in ValKey and on disk.
  Otherwise the user's body is kept, reported and rewritten to disk.
- **No hash (legacy envelope)**: the stored body is treated as unedited only if
  it equals the file at the commit checked out before this update
  (`git show <old>:<path>`). Otherwise it is kept and reported.
- **Upstream removal**: repository-owned scripts removed upstream are pruned
  from `nse:manifest` and their `nse:script:<id>` key is deleted if unedited.
  If the user modified the body, both the catalog entry and script body are
  kept, reported, and rewritten to disk. When a repository is replaced, its
  entries are pruned or re-homed under the new repository while stored bodies
  (possible user overrides) are preserved.
- **Downgrade guard**: if the stored body came from a commit that is not an
  ancestor of the checked-out tree and the tree was not just fetched (for
  example a recreated container that is offline), the stored body is kept.
- Entries explicitly owned by the UI (`source.type` other than `repository`)
  never take repository content.

Equal bodies are stamped with the repository hash so later updates can
recognise them. UI edits keep the old `repoSha256`, so they are detected.

### 3c. Invalid manifest entries

Catalog sync only reads regular files under `nse/*.nse` (or the legacy
`scripts/*.nse` layout), never symlinks and
never anything under `.git`. A manifest entry with an invalid ID, an unsafe or
symlinked path, a missing or empty file, or a duplicate canonical ID (all
colliding entries) is skipped and logged individually; the rest of the catalog
still syncs and a skipped entry keeps whatever was already published for it.
Repository-level problems (bad repository name, unreadable `manifest.json`)
still fail the sync so a broken checkout never prunes published entries.

### 4. ValKey Integration

Key naming convention:

- `nse:repo-manifest` - Global repository list storage
- `nse:manifest` - Global script manifest storage
- `nse:script:<script_name>` - Script content storage

## Usage

### Basic Initialization

```go
// Create a repo manager with Docker path
repoManager := nse.NewRepoManager("/sirius-scripts", repoURL)

// Create a sync manager
syncManager := nse.NewSyncManager(repoManager, kvStore)

// Synchronize repositories and scripts
err := syncManager.Sync(context.Background())
```

### Script Content Management

```go
// Update script content
err := syncManager.updateScriptContent(ctx, "vulners", &ScriptContent{
    Content: scriptContent,
    Metadata: Metadata{
        Author:      "Author Name",
        Tags:        []string{"vulnerability"},
        Description: "Script description",
    },
    UpdatedAt: time.Now().Unix(),
})
```

## Error Handling

The system implements comprehensive error handling:

1. **ValKey Errors**

   - Handles "nil message" errors for missing keys
   - Provides initialization for missing manifests
   - Preserves error context through wrapping

2. **File System Errors**

   - Handles missing directories
   - Manages file permissions
   - Provides cleanup for legacy paths

3. **Repository Errors**

   - Graceful handling of repository failures
   - Continues processing other repositories on error
   - Clear error messages for troubleshooting

4. **Synchronization Errors**
   - Graceful handling of missing scripts
   - Clear error messages for troubleshooting
   - Proper context preservation

## Testing

Run the NSE test program to verify the setup:

```bash
docker exec -it sirius-engine go run cmd/nse-test/main.go
```

The test program:

- Verifies ValKey connectivity
- Tests repository manifest synchronization
- Tests script manifest synchronization
- Validates script content management
- Checks directory structure
- Cleans up legacy paths

## Best Practices

1. **Docker Environment**

   - Always use `/opt/sirius/nse` as the base path
   - Ensure proper permissions (755 for directories)
   - Clean up legacy directories when found

2. **Repository Management**

   - Use the built-in repository list as a fallback
   - Let ValKey repository manifest take precedence
   - Handle repository failures gracefully

3. **Manifest Management**

   - Let global manifests take precedence
   - Initialize empty manifests when missing
   - Preserve script metadata during syncs

4. **Error Handling**

   - Check ValKey connectivity first
   - Validate paths before operations
   - Log meaningful error messages

5. **Synchronization**
   - Always sync before script execution
   - Verify script content after updates
   - Handle missing scripts gracefully
